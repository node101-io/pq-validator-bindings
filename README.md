# pq-validator-bindings

If anyone could sign with a validator's keys, how would a chain know who is allowed to replace them?

That is the question behind **[Post Quantum Validators](https://blog.node101.io/p/post-quantum-validators)**.
Once a quantum computer breaks today's signature schemes (Q-Day), anyone can derive a validator's private key
from its public key, and a signature from that key no longer proves who operates the validator. Chains will
move to post-quantum signatures, but that takes hard forks and time.

This repo is the public record of the post's **Solution #1**. On every chain node101 validates, we bind the
validator's keys to a post-quantum key now, while classical signatures still prove something, and commit that
binding where it cannot be rewritten later.

## Published bindings

Each binding is committed twice: on the validator's own chain and in Bitcoin.

| Network | Package | Chain commitment | Bitcoin commitment |
|---|---|---|---|
| Cosmos Hub | [`networks/cosmoshub-4`](networks/cosmoshub-4/) | [tx `9E22EB22…`](https://www.mintscan.io/cosmos/tx/9E22EB220D16E3D2134081849915C6C2BEAE0F53433EDD778A6053179AA591BE), block 34,433,873 | [block 981,106](https://mempool.space/block/00000000000000000000482c81d923618fb17add703c0e8dbf3eeef760dbc992) |

More networks follow as each one is bound.

## Solution #1: one binding, two commitments

![Solution #1: Bitcoin-anchored commitment](docs/solution-1.webp)

**The binding.** For each network we write a statement, `binding.json`. It names the validator, lists every key
the validator uses on that chain, and names one SLH-DSA key (FIPS 205, hash-based, so a quantum computer gives
no shortcut) as the **authority**. It asks that, once classical signatures can no longer be trusted, requests to
replace the validator's keys be accepted only when the authority signs them. The file also carries its own
verification rules. Its fingerprint is **H**, the SHA-256 of its exact bytes.

**The signatures go both ways.** The validator's keys sign the statement that names the post-quantum key, and the
post-quantum key signs the same statement, which names the validator's keys. Neither side can be bound without its
consent. In practice every key signs H; a key that is only used to sign transactions does it with a transaction
that carries H.

**Commitment 1: the validator's chain.** A transaction from the validator's account carries H. Anyone can look
it up and check that the keys in the binding are the ones the chain had registered for that validator.

**Commitment 2: Bitcoin.** The package's file hashes are timestamped in Bitcoin with OpenTimestamps. This dates
the whole package. It matters because Q-Day breaks a chain's future but not a proof-of-work past: a
proof-of-stake chain's history could be rebuilt with forged validator signatures, Bitcoin's could not. So the
chain commitment ties the binding to the validator, and the Bitcoin commitment proves it existed before Q-Day.

After Q-Day an attacker can forge classical signatures for their own post-quantum key, but cannot place them
in a Bitcoin block from before Q-Day. The earliest binding wins.

## What is in a package

`networks/<chain-id>/`, frozen once sealed:

| File | Role |
|---|---|
| `binding.json` | The statement, the public keys (as standard SubjectPublicKeyInfo with algorithm OIDs) and the verification rules |
| `operator.signdoc` | The exact bytes the operator key signed to approve H on the chain, in the chain's own format |
| `signatures/` | One signature per key, named by role: `authority` and each validator key, for example `consensus` and `operator` |
| `snapshot.json` | The keys as the chain recorded them, and the block and transaction that carry H |
| `SHA256SUMS` | Hashes of every file above |
| `SHA256SUMS.ots` | The OpenTimestamps proof for `SHA256SUMS` |

## How verification works

Take a copy of a package, from here or any mirror. Copies need no trust: every check below runs against the
chains, not against this repo.

1. **The files are intact.** Recompute every hash in `SHA256SUMS`, and compute H over the exact bytes of
   `binding.json`. Reformatting the JSON changes H.
2. **Every key signed this binding.** Read `verification` in `binding.json`: it gives each role's message,
   `<version>|<chain-id>|<role>|<H>`. Verify each signature against its public key. For a key that signed a
   transaction, check that the signed document carries H, names this chain and comes from the validator's
   account, then verify the signature over that document.
3. **The keys were the validator's.** Using the block and transaction in `snapshot.json`, ask an independent
   node or explorer: did the transaction succeed and carry H, and were these the keys registered to this
   validator at that height? `snapshot.json` only says where to look; the chain is the authority.
4. **The binding existed before Q-Day.** Verify `SHA256SUMS.ots` against Bitcoin: it names a block whose merkle
   root commits to `SHA256SUMS`. Check that root against the block header from any Bitcoin node or explorer.
   That block's date is the binding's date.

If all four hold, the validator's keys endorsed this post-quantum key at a time when only their holder could
sign with them.

### After Q-Day

- **Find the current authority.** Among valid bindings for a validator, the one in the earliest Bitcoin block
  is the initial binding. A later binding counts only if it names its predecessor's H in `supersedes` and is
  also signed by the predecessor's authority (`verification.rotation` and `verification.precedence`).
- **Check that node101 still holds it.** Send 32 random bytes as a nonce. The authority signs
  `<version>|<chain-id>|challenge|<H>|<nonce>`; a fresh signature shows control now, not an old copy.
- **Check a replacement request.** A request for new keys is a document the authority signs, in the format
  given by `verification.request`.

Whether a chain accepts this evidence is up to its governance. A binding changes nothing on chain today, does
not protect delegators' own keys, and cannot stop forged signatures between Q-Day and a chain halting.

## Running the checks

`scripts/verify.sh` runs all four steps, online, and needs no secrets or configuration: only OpenSSL ≥ 3.5, jq,
curl and the OpenTimestamps client (`pip install opentimestamps-client`).

```bash
scripts/verify.sh cosmoshub-4
```

- **Steps 1–2** are local: hashes, H, and every signature in the package.
- **Step 3** asks the validator's chain: the commitment transaction succeeded at the recorded height and carries
  H; it was signed by the operator key with exactly the published signature; the recorded block matches; the
  consensus key was signing blocks at that height and is registered to the validator.
- **Step 4** asks Bitcoin: `ots` computes the proof path from `SHA256SUMS` to a block's merkle root, and the
  script fetches that block and checks the root and that the block is on the best chain. With
  `BITCOIN_RPC=http://user:pass@host:8332` it asks your own Bitcoin Core node; otherwise two independent public
  APIs (mempool.space and blockstream.info) must both agree.

It walks through the four steps above (it calls H the fingerprint) and ends with `✓ VALID` and the Bitcoin
block's date, or `✗ INVALID` and what failed. `✗ NOT VERIFIED` means only that a node or API could not be reached,
or that the timestamp is still pending. To trust no third party, point it at your own nodes:
`REST=<chain endpoint>` and `BITCOIN_RPC=<node>`. Public chain nodes prune old state, so the historical key
registration needs an archive node; otherwise the script checks the current registration and says so. `--offline`
runs only the local checks.
The script currently understands the Cosmos SDK packages published so far.

**Cosmos Hub notes.** The package binds the ed25519 consensus key and the secp256k1 operator key. The operator
key approved the binding with a transaction whose memo is `<version>:<H>`; `operator.signdoc` is the exact Amino
JSON document it signed (one line, as signed; `jq .` shows it readably). The chain stores that signature as 64 raw
bytes (r‖s), as `binding.json` describes; `signatures/operator.sig` holds the same signature DER-encoded, so
OpenSSL verifies it directly:

```bash
cd networks/cosmoshub-4
jq -r .keys.operator.spki binding.json | base64 -d > operator.der
openssl dgst -sha256 -verify operator.der -keyform DER -signature signatures/operator.sig operator.signdoc
```

## Solution #2: seed-derived keys

![Solution #2: seed-derived keys](docs/solution-2.webp)

Solution #1 rests on Bitcoin's proof-of-work and on chains accepting it. Solution #2, also in
[the post](https://blog.node101.io/p/post-quantum-validators), is purely cryptographic: a key derived from a
secret seed lets its holder prove, with a STARK, that the key is theirs even after Q-Day. It requires keys with a
known seed, so some keys must be rotated first. We start with Solution #1, which covers every key today, and
extend to Solution #2 gradually.

## Layout

```
networks/<chain-id>/       the packages
scripts/verify.sh          the verifier
docs/                      the diagrams from the post
```
