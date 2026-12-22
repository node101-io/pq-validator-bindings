#!/usr/bin/env bash
# shellcheck disable=SC2034  # some variables are read only inside the strings that chk evaluates
# Verifies a package: its files, its signatures, its commitment on the validator's chain, and its Bitcoin timestamp.
# No secrets, no configuration. Needs openssl (>= 3.5), jq, curl and ots (opentimestamps-client).
#   scripts/verify.sh <network> [--offline] [--pre-seal]
#     --offline    skip the chain and Bitcoin queries (local checks only; the result says so)
#     --pre-seal   for a package without SHA256SUMS yet: skip the files and the timestamp
# Endpoints (defaults are public; point them at your own nodes to trust nothing else):
#   REST=<Cosmos SDK REST endpoint>          the validator's chain (default for known networks below)
#   BITCOIN_RPC=<http://user:pass@host:8332> a Bitcoin Core node; otherwise two public Esplora APIs must agree
#   ESPLORA="<api> <api>"                    the Esplora APIs (default: mempool.space and blockstream.info)
# Colour only on a terminal; NO_COLOR=1 turns it off.
set -euo pipefail

# Output. chk <test> <line if it passes> <line if it fails>
#         req <test> <line if it fails>: silent if it passes; several req share one ok line
if [ -t 1 ] && [ -z "${NO_COLOR:-}" ]; then G=$'\e[32m' R=$'\e[31m' Y=$'\e[33m' DIM=$'\e[2m' B=$'\e[1m' N=$'\e[0m'
else G='' R='' Y='' DIM='' B='' N=''; fi
F=0
die(){ printf '%s✗ error:%s %s\n' "$R" "$N" "$1" >&2; exit 1; }
pace(){ [ ! -t 1 ] || sleep "$1"; }   # on a terminal, let the results appear one by one
step(){ pace 0.4; printf '\n%s[%s/4]%s %s%s%s\n' "$DIM" "$1" "$N" "$B" "$2" "$N"; }
ok(){ pace 0.2; printf '  %s✓%s %s\n' "$G" "$N" "$1"; [ -z "${2:-}" ] || printf '    %s%s%s\n' "$DIM" "$2" "$N"; }
bad(){ pace 0.2; printf '  %s✗ %s%s\n' "$R" "$1" "$N"; [ -z "${2:-}" ] || printf '    %s%s%s\n' "$DIM" "$2" "$N"; F=$((F+1)); }
warn(){ printf '    %s! %s%s\n' "$Y" "$1" "$N"; }
from(){ printf '  %sasking %s%s\n' "$DIM" "$1" "$N"; }
skip(){ pace 0.2; printf '  %s– %s%s\n' "$DIM" "$1" "$N"; }
U=0; unreach(){ bad "could not reach ${1#https://}" "retry, or $2"; U=$((U+1)); }
req(){ eval "$1" >/dev/null 2>&1 || bad "$2"; }
chk(){ if eval "$1" >/dev/null 2>&1; then ok "$2"; else bad "$3"; fi; }
num(){ local n=$1 o=""; while [ ${#n} -gt 3 ]; do o=",${n: -3}$o"; n=${n:0:${#n}-3}; done; echo "$n$o"; }
utc(){ date -u -r "$1" '+%Y-%m-%d %H:%M:%S UTC' 2>/dev/null || date -u -d "@$1" '+%Y-%m-%d %H:%M:%S UTC'; }
get(){ curl -sf --connect-timeout 10 --max-time 30 "$@"; }
hex(){ od -An -v -tx1 | tr -d ' \n'; }

USAGE="usage: scripts/verify.sh <network> [--offline] [--pre-seal]"
cd "$(dirname "$0")/.."
NET="" ONLINE=1 SEALED=1
for a in "$@"; do case "$a" in --offline) ONLINE=0;; --pre-seal) SEALED=0;; -*) die "unknown option $a ($USAGE)";; *) NET="$a";; esac; done
[ -n "$NET" ] || die "$USAGE"
NET="${NET%/}"; NET="${NET#networks/}"; D="networks/$NET"
OPENSSL="${OPENSSL:-openssl}"
for c in jq shasum curl od "$OPENSSL"; do command -v "$c" >/dev/null || die "'$c' is not installed"; done
"$OPENSSL" list -signature-algorithms 2>/dev/null | grep -q SLH-DSA-SHA2-256s \
  || die "$OPENSSL cannot verify SLH-DSA-SHA2-256s; install OpenSSL 3.5 or later, or point OPENSSL at one"
cd "$D" 2>/dev/null && [ -f binding.json ] || die "$D/binding.json not found"
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT

H=$(shasum -a 256 binding.json | cut -d' ' -f1); C=$(jq -r .chain.chain_id binding.json); PFX=$(jq -r .version binding.json)
[[ "$PFX" =~ ^[A-Za-z0-9._-]+/pq-validator-binding/v1$ ]] || die "unknown binding version: $PFX"
for k in consensus operator authority; do jq -r .keys.$k.spki binding.json | base64 -d > "$T/$k.der"; done
for k in consensus authority; do printf %s "$PFX|$C|$k|$H" > "$T/$k.msg"; done
CONS=$(tail -c 32 "$T/consensus.der" | base64); OPER=$(tail -c 33 "$T/operator.der" | base64)
VALOPER=$(jq -r .validator.operator_address binding.json); ACC=$(jq -r .validator.account_address binding.json)
case "$C" in cosmoshub-4) REST="${REST:-https://cosmos-rest.publicnode.com}";; esac
ESPLORA="${ESPLORA:-https://mempool.space/api https://blockstream.info/api}"

WHO=$(jq -r .issuer.name binding.json)
printf "%s%s's post-quantum binding for %s%s\n" "$B" "$WHO" "$C" "$N"
printf '  %-12s %s\n' "validator" "$VALOPER" "fingerprint" "$H"
printf '  %-12s %s%s%s\n' "" "$DIM" "SHA-256 of binding.json, the statement that ties the validator's keys to a post-quantum key" "$N"
[ "$ONLINE" = 0 ] || [ -n "${REST:-}" ] || die "no default endpoint for $C; set REST=<Cosmos SDK REST endpoint>"

step 1 "Package integrity"
if [ "$SEALED" = 0 ]; then skip "checksums skipped (--pre-seal)"
else chk 'shasum -a 256 -c SHA256SUMS && [ "$(awk "{print \$2}" SHA256SUMS | tr "\n" " ")" = "binding.json operator.signdoc snapshot.json signatures/authority.sig signatures/consensus.sig signatures/operator.sig " ]' \
  "all 6 files match SHA256SUMS" \
  "files are missing, extra or changed; run: (cd networks/$NET && shasum -a 256 -c SHA256SUMS)"; fi
chk '[ "$CONS" = "$(jq -r .validator.consensus_pubkey.key snapshot.json)" ] && [ "$OPER" = "$(jq -r .account.pub_key.key snapshot.json)" ] && [ "$(jq -r .validator.operator_address snapshot.json)" = "$VALOPER" ] && [ "$(jq -r .account.account_number snapshot.json)" = "$(jq -r .account_number operator.signdoc)" ]' \
  "they all name the same validator and keys" \
  "snapshot.json names a different validator, account or key than binding.json and operator.signdoc"

step 2 "Key signatures"
chk '"$OPENSSL" pkeyutl -verify -rawin -pubin -keyform DER -inkey "$T/consensus.der" -in "$T/consensus.msg" -sigfile signatures/consensus.sig' \
  "consensus key signed the fingerprint (Ed25519)" \
  "signatures/consensus.sig is not the consensus key's signature over $PFX|$C|consensus|<fingerprint>"
chk '"$OPENSSL" dgst -sha256 -verify "$T/operator.der" -keyform DER -signature signatures/operator.sig operator.signdoc &&
     [ "$(jq -r .memo operator.signdoc)" = "$PFX:$H" ] && [ "$(jq -r .chain_id operator.signdoc)" = "$C" ] && [ "$(jq -r ".msgs[0].value.from_address" operator.signdoc)" = "$ACC" ]' \
  "operator key signed a transaction with the fingerprint in its memo (secp256k1)" \
  "signatures/operator.sig does not verify over operator.signdoc, or that is not a $C transaction from $ACC with memo $PFX:<fingerprint>"
chk '"$OPENSSL" pkeyutl -verify -rawin -pubin -keyform DER -inkey "$T/authority.der" -in "$T/authority.msg" -sigfile signatures/authority.sig' \
  "post-quantum key signed the fingerprint (SLH-DSA-SHA2-256s)" \
  "signatures/authority.sig is not the post-quantum key's signature over $PFX|$C|authority|<fingerprint>"

step 3 "On-chain record"
if [ "$ONLINE" = 0 ]; then skip "skipped (--offline)"
else
  from "${REST#https://}"
  TXH=$(jq -r .operator_tx.hash snapshot.json); TH=$(jq -r .operator_tx.height snapshot.json); BLOCKS="$REST/cosmos/base/tendermint/v1beta1/blocks"
  if [ "$(curl -s --connect-timeout 10 --max-time 30 -o /dev/null -w '%{http_code}' "$REST/cosmos/tx/v1beta1/txs/$TXH")" = 404 ]; then
    bad "the chain has no transaction $TXH" "or this node has deleted it; an archive node (REST=...) can tell"
  elif ! get "$REST/cosmos/tx/v1beta1/txs/$TXH" > "$T/tx.json" || ! get "$BLOCKS/$TH" > "$T/blk.json" || ! get "$BLOCKS/$((TH + 1))" > "$T/next.json"; then
    unreach "$REST" "set REST to another $C endpoint"
  else
    F0=$F
    req '[ "$(jq -r .tx_response.code "$T/tx.json")" = 0 ] && [ "$(jq -r .tx_response.height "$T/tx.json")" = "$TH" ] && [ "$(jq -r .tx.body.memo "$T/tx.json")" = "$PFX:$H" ]' \
      "transaction $TXH failed, is not in block $(num "$TH"), or does not carry the fingerprint"
    # The chain accepted this signature from this key; it must be the same signature as signatures/operator.sig (DER).
    RS=$("$OPENSSL" asn1parse -inform DER -in signatures/operator.sig 2>/dev/null | sed -n 's/.*INTEGER *://p' \
         | while read -r i; do printf %064s "${i: -64}" | tr ' A-F' '0a-f'; done | tr -d '\n')
    req '[ "$(jq -r ".tx.auth_info.signer_infos[0].public_key.key" "$T/tx.json")" = "$OPER" ] && [ "$(jq -r ".tx.body.messages[0].from_address" "$T/tx.json")" = "$ACC" ] && [ "$(jq -r ".tx.signatures[0]" "$T/tx.json" | base64 -d | hex)" = "$RS" ]' \
      "the on-chain transaction has another signer, sender or signature than this package"
    req '[ "$(jq -r .block_id.hash "$T/blk.json")" = "$(jq -r .block_hash snapshot.json)" ]' \
      "the chain's hash of block $(num "$TH") differs from snapshot.json"
    if [ "$F" = "$F0" ]; then
      ok "operator key published the fingerprint on chain, $(jq -r .block.header.time "$T/blk.json" | sed 's/T/ /; s/\..*//; s/Z$//') UTC" "block $(num "$TH"), tx $TXH"
    fi
    # The consensus key's address (first 20 bytes of its SHA-256) is in the commit of block TH-1 or TH.
    CADDR=$(base64 -d <<< "$CONS" | "$OPENSSL" dgst -sha256 -binary | head -c 20 | base64)
    chk 'jq -r ".block.last_commit.signatures[].validator_address" "$T/blk.json" "$T/next.json" | grep -xF "$CADDR"' \
      "consensus key was signing the chain's blocks at that time" \
      "the consensus key did not sign block $(num "$((TH - 1))") or $(num "$TH")"
    if get -H "x-cosmos-block-height: $TH" "$REST/cosmos/staking/v1beta1/validators/$VALOPER" > "$T/val.json"; then
      chk '[ "$(jq -r .validator.consensus_pubkey.key "$T/val.json")" = "$CONS" ]' "consensus key belonged to this validator at that time" \
        "the validator had another consensus key at block $(num "$TH")"
    elif get "$REST/cosmos/staking/v1beta1/validators/$VALOPER" > "$T/val.json"; then
      chk '[ "$(jq -r .validator.consensus_pubkey.key "$T/val.json")" = "$CONS" ]' "consensus key belongs to this validator today" \
        "the validator has another consensus key today; it may have changed since, so set REST to an archive node to check block $(num "$TH")"
      warn "checked today's record: this node has deleted the one from that time; an archive node (REST=...) still has it"
    else unreach "$REST" "set REST to another $C endpoint"; fi
  fi
fi

step 4 "Bitcoin timestamp"
if [ "$SEALED" = 0 ]; then skip "skipped (--pre-seal)"
else
  command -v ots >/dev/null || die "'ots' is not installed (pip install opentimestamps-client)"
  # ots computes the proof path from SHA256SUMS to a Bitcoin block's merkle root; the block itself is fetched below.
  OUT=$(ots --no-bitcoin verify SHA256SUMS.ots 2>&1 || true)
  P=$(grep -o "Bitcoin block [0-9]* has merkleroot [0-9a-f]*" <<< "$OUT" | head -1 || true)
  if [ -z "$P" ] && grep -qi pending <<< "$OUT"; then bad "the timestamp is not in a Bitcoin block yet" "it takes a few hours after sealing; then run: ots upgrade networks/$NET/SHA256SUMS.ots"; U=$((U+1))
  elif [ -z "$P" ]; then bad "SHA256SUMS.ots does not prove a Bitcoin timestamp for SHA256SUMS" "for details, run: ots --no-bitcoin verify networks/$NET/SHA256SUMS.ots"
  else
    BN=$(awk '{print $3}' <<< "$P"); ROOT=$(awk '{print $NF}' <<< "$P")
    if [ "$ONLINE" = 0 ]; then
      skip "the proof points to Bitcoin block $(num "$BN"), not looked up (--offline)"
      printf '    %sto check it yourself, compare its merkle root in any block explorer: %s%s\n' "$DIM" "$ROOT" "$N"
    elif [ -n "${BITCOIN_RPC:-}" ]; then
      from "your Bitcoin node"
      rpc(){ get -H 'content-type: application/json' --data "{\"jsonrpc\":\"1.0\",\"id\":0,\"method\":\"$1\",\"params\":$2}" "$BITCOIN_RPC" | jq -r .result; }
      if ! BH=$(rpc getblockhash "[$BN]") || ! rpc getblockheader "[\"$BH\"]" > "$T/hdr.json"; then
        unreach "your Bitcoin node, or it does not have block $(num "$BN")" "check BITCOIN_RPC and that the node is synced"
      else
        MINED=$(jq -r .time "$T/hdr.json")
        chk '[ "$(jq -r .merkleroot "$T/hdr.json")" = "$ROOT" ] && [ "$(jq -r .confirmations "$T/hdr.json")" -gt 0 ]' \
          "SHA256SUMS is timestamped in Bitcoin block $(num "$BN"), $(utc "$MINED")" \
          "your node does not confirm the timestamp: its block $(num "$BN") has another merkle root, or is not on the best chain"
      fi
    else
      from "$(sed 's#https://##g; s#/api##g; s# # and #g' <<< "$ESPLORA"), which must agree"
      F0=$F; MINED=0
      for E in $ESPLORA; do
        S=$(sed 's#https://##; s#/api$##' <<< "$E")
        if ! BH=$(get "$E/block-height/$BN") || ! get "$E/block/$BH" > "$T/b.json" || ! ST=$(get "$E/block/$BH/status"); then
          unreach "$S" "set BITCOIN_RPC to your own node"
        elif [ "$(jq -r .merkle_root "$T/b.json")" = "$ROOT" ] && [ "$(jq -r .in_best_chain <<< "$ST")" = true ]; then
          MINED=$(jq -r .timestamp "$T/b.json")
        else bad "$S does not confirm the timestamp: its block $(num "$BN") has another merkle root, or is not on the best chain"; fi
      done
      if [ "$F" = "$F0" ]; then ok "SHA256SUMS is timestamped in Bitcoin block $(num "$BN"), $(utc "$MINED")"; fi
    fi
  fi
fi

echo
if [ "$F" -gt 0 ] && [ "$F" = "$U" ]; then printf '%s%s✗ NOT VERIFIED%s  nothing contradicts the binding, but not everything could be checked (see above)\n' "$R" "$B" "$N"; exit 1; fi
if [ "$F" -gt 0 ]; then printf '%s%s✗ INVALID%s  %s\n' "$R" "$B" "$N" "$([ "$F" = 1 ] && echo "1 check failed" || echo "$F checks failed")"; exit 1; fi
if [ "$SEALED" = 0 ] && [ "$ONLINE" = 0 ]; then printf '%s%s✓ SIGNATURES VALID (offline)%s  run again without --offline before sealing\n' "$Y" "$B" "$N"; exit 0; fi
if [ "$SEALED" = 0 ]; then printf '%s%s✓ READY TO SEAL%s  every key signed, and the chain confirms it\n' "$G" "$B" "$N"; exit 0; fi
if [ "$ONLINE" = 0 ]; then printf '%s%s✓ VALID (offline)%s  local checks only; the chain and Bitcoin were not queried\n' "$Y" "$B" "$N"; exit 0; fi
printf "%s%s✓ VALID%s  %s's %s keys were bound to this post-quantum key by %s\n" "$G" "$B" "$N" "$WHO" "$C" "$(utc "$MINED")"
printf '  %sa forgery made later, even with a quantum computer, cannot get a Bitcoin timestamp this early%s\n' "$DIM" "$N"
