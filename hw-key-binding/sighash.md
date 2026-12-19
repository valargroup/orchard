# SigHash for hardware-wallet JoinSplits

Draft, 18 December 2026. Not a specification. It fills the A7 gap in [Key in the note soundness](https://valargroup.getoutline.com/doc/key-in-the-note-soundness-3taRQP2od9) and follows the rules in `probe/spend-designs/note.patch`. Names marked placeholder aren't settled.

## Summary

`SigHash` stays the transaction's signature digest for shielded signatures, built the way ZIP 244 builds it. The JoinSplits add one digest to it. For a hardware-wallet JoinSplit that digest covers:

- its kind, which carries the mode bit
- both nullifiers, both output commitments and the value balance
- every byte of both outputs' note encryption fields
- `C` on a setup spend, or the Bonsai public key on a signed spend

It doesn't cover the proofs, the Bonsai signature or the anchor. The anchor is authorizing data, as ZIP 229 makes it for the other pools. The public inputs that a mode doesn't read aren't transaction fields at all. Nodes set them to zero.

So every public input of the JoinSplit proof is covered by `SigHash`, supplied by the node, or the anchor, which nodes check is an earlier block's root. The phone, which makes the proof, picks nothing else.

On a setup spend, `SigHash` is the binding proof's message. On a signed spend, the device signs `SigHash` with Bonsai under a signing context of its own.

## Today

The [statement page](https://zcash.github.io/pqzcash/interim-pq-protocol/shielded/ironwood-joinsplit.html) makes `SigHash` a public input that no condition reads. The proof is a signature of knowledge on it. The model circuit takes it as 32 bytes in its own instance column and binds it through the transcript. Neither says how to compute it from a transaction.

The hardware-wallet JoinSplit proof keeps `SigHash` as a public input, so a proof can't be moved to another transaction. It no longer authorizes anything, because anyone with the viewing key can make that proof. The binding proof or the Bonsai signature authorizes.

## Fields

One hardware-wallet JoinSplit carries these. Effecting data is what the txid and `SigHash` cover. Authorizing data goes in the auth digest only.

| Field | Bytes | Setup spend | Signed spend | In `SigHash` |
|---|---|---|---|---|
| `kind` | 1 | `0x01` | `0x02` | Yes |
| `anchor` | 32 | Present | Present | No |
| `nf` | 2 × 32 | Present | Present | Yes |
| `cmx` | 2 × 32 | Present | Present | Yes |
| `vNet` | 8 | Present | Present | Yes |
| `enc` | Not settled | Present | Present | Yes |
| `C` | 64 | Present | Absent | Yes |
| `bonsaiPk` | 40 | Absent | Present | Yes |
| `proof` | About 63 KB | Present | Present | No |
| `bindingProof` | About 60 KB | Present | Absent | No |
| `bonsaiSig` | 7,812 | Absent | Present | No |

- `kind` values are placeholders. `0x00` is the software JoinSplit, which has no `C`, `bonsaiPk`, `bindingProof` or `bonsaiSig`. Any other value is invalid.
- `enc` is everything an output carries for note encryption, for both outputs.
- `SigHash`, the key digest `k`, the boundary and the mode's public input aren't fields. Nodes derive them, as below.

## The digest

```
joinsplits_digest = BLAKE2b-256("ZTxIdIrnJSplHash", D_1 || ... || D_n)

D_i = kind
   || nf_1 || nf_2
   || cmx_1 || cmx_2
   || vNet                 8 bytes, signed, little-endian
   || enc_1 || enc_2
   || C                    kind 0x01 only
   || bonsaiPk             kind 0x02 only
```

`kind` comes first and fixes which fields follow. Every field but `enc_j` has a fixed length, and each `enc_j` must too, or carry its own length prefix (see Open). Then the concatenation parses one way. The personalization is a placeholder. With no JoinSplits, the digest is the hash of the empty string.

## How it extends today's SigHash

Version 6 transactions (ZIP 229) build the txid digest from five children. This adds a sixth and changes none of the others.

```
txid_digest = BLAKE2b-256("ZcashTxHash_" || consensusBranchId,
                          header_digest || transparent_digest || sapling_digest_v6 ||
                          orchard_digest_v6 || ironwood_digest_v6 || joinsplits_digest)
```

`SigHash` is then ZIP 244's signature digest as a Sapling Spend or an Orchard Action uses it. With no transparent inputs it equals the txid digest. With transparent inputs, `transparent_digest` is replaced by `transparent_sig_digest` with `hash_type = SIGHASH_ALL` and `txin_sig_digest` the hash of the empty string. So `SigHash` also covers the header (version, consensus branch, lock time, expiry height), every transparent input and output, and every other pool's bundle. That is "the rest of the transaction".

`ironwood_digest_v6` still covers Ironwood actions as it does today. Compared with it, a JoinSplit has no `rk` or `cv`, carries `vNet` in the clear, and adds `kind` and `C` or `bonsaiPk`. Like it, it leaves the anchor to the auth digest.

A transaction has one `SigHash`. Every JoinSplit proof, binding proof and Bonsai signature in it uses the same one, so N5 below keeps one binding proof or signature from authorizing two JoinSplits.

## Node checks

For each hardware-wallet JoinSplit the node builds the JoinSplit proof's public inputs like this.

| Public input | Setup spend | Signed spend |
|---|---|---|
| Anchor, nullifiers, commitments, balance | From the fields | From the fields |
| `SigHash` | Computed | Computed |
| `C` | `C` | 0 |
| `k` | 0 | `BonsaiKeyDigest(bonsaiPk)` |
| Boundary | 0 | `T` |
| Mode | 0 | 1 |

**N1, setup spend.** `bindingProof` verifies for this `C` with `SigHash` as its message. `proof` verifies with the inputs above.

**N2, signed spend.**

- `k = BonsaiKeyDigest(bonsaiPk) = BLAKE2b-256("Zcash_HwBonsaiPk", bonsaiPk)`. The personalization is a placeholder. The transaction doesn't carry `k`, so there's no second copy to compare.
- `Bonsai.verify(bonsaiPk, M, ctx, bonsaiSig)` holds, where `M` is the 32-byte `SigHash` and `ctx` is the six ASCII bytes `ZcashJ`, a placeholder. Bonsai adds the prefix `00 06 5a 63 61 73 68 4a` itself, so it hashes 40 bytes. Transparent spends use `ZcashT` the same way.
- `proof` verifies with the inputs above.

**N5, every transaction.** No two JoinSplits in it carry the same `C`, and no two carry the same `bonsaiPk`.

## What the device recomputes

The device computes all of `SigHash` itself, from the transaction bytes it parsed. It never proves or signs over a digest it's given (D1). That means:

- `header_digest`, and the transparent digests. With transparent inputs it needs each spent coin's value and script, as hardware wallets already do for version 5.
- The Sapling, Orchard and Ironwood bundle digests. An absent bundle still contributes its fixed empty digest, as ZIP 229 defines it.
- `joinsplits_digest`, over every JoinSplit in the transaction.

It hashes the fields as the transaction gives them, except the first output, a setup spend's `C` and a signed spend's `bonsaiPk`, which it supplies itself. For its own JoinSplits it first fixes the fields that the soundness note's device rules name:

- **Setup spend.** `SigHash` covers `C` and the first output, and the device makes both. So the phone sends the transaction without `C`, `cmx_1` and `enc_1`. The device derives the next key for the first output's ρ, which is `nf_1`, and takes its digest as `extra` (D3). It picks `r`, computes `C`, builds the first output and its encryption fields (D2), and puts `C`, `cmx_1` and `enc_1` in the transaction. Then it computes `SigHash` and proves. It returns the binding proof, `C`, `r`, `extra`, `cmx_1` and `enc_1`. The phone needs `r` and `extra` to prove that the keys open `C` and to open the first output, in the proof it makes last. That's one trip.
- **Signed spend.** `SigHash` covers the first output, and that output is built from the next key, which only the device can derive. So the phone sends the transaction without `cmx_1` and `enc_1`. The device derives the key for the first input, puts its `bonsaiPk` in the transaction and signs with it. The phone only holds that key's digest. It derives the next key for the first output's ρ, which is `nf_1`, builds that output and its encryption fields (D2), and puts `cmx_1` and `enc_1` in the transaction. Then it computes `SigHash` and signs it under `ZcashJ`. It returns the signature, `bonsaiPk`, `cmx_1`, `enc_1` and the next key's digest. The phone needs the digest to open the first output in the proof, which it makes last, since `SigHash` doesn't cover proofs. That's one trip.
- **Both.** The first output goes to the device's own internal (change) address. Its `esk`, the one-time key its note encryption uses, is derived from the seed, ρ, the value and the diversifier, not from the seed and ρ alone as ZIP 2005 has it. The memo is fixed and left out, because a light wallet checks `esk` without the memo. A spend that's built twice gives both first outputs the same seed and ρ, since the next key comes from `nf_1`. With ZIP 2005's rule, two builds with different change would then encrypt under one key, and their ciphertexts would leak part of the change.

Before it proves or signs, it also checks the transaction against what it shows the user, as Keystone does for Orchard today. For each of its JoinSplits, `nf_1` and `nf_2` are the nullifiers of the notes it's spending, which it recomputes from the full notes, a zero-value input's too. `cmx_2` and `enc_2` match the payment it shows, and `vNet` balances the values. It checks or shows the transparent inputs and outputs and any other bundle the same way. D1 needs this, because `SigHash` fixes the transaction but not what the user was told.

Every JoinSplit in the transaction must be one of the device's own. It shows that by deriving the JoinSplit's Bonsai key from its first input, or by making its `C` itself, and it refuses the transaction otherwise. Each `vNet` is public, so a JoinSplit under another key could take in what the device's JoinSplits release, through a negative `vNet`, and the transaction's fee wouldn't show that. A phone could also have one transaction approved in two requests, calling a different one of the wallet's JoinSplits someone else's each time, so that both requests show the same payment.

The fee it shows isn't the transaction's fee. It counts everything that leaves the wallet, from its JoinSplits, its transparent inputs and its spends in other pools, and shows whatever isn't a payment it reviewed. It can review an output only when it's given the full note, since there are no value commitments to check a value against.

It makes one binding proof or signature for each of its JoinSplits, all over the same `SigHash`. With several of its JoinSplits in one transaction, it fills in every `C` and first output before it computes `SigHash`. It doesn't need `T`, and it doesn't compute `k` for nodes.

## What each part stops

| Part | Without it |
|---|---|
| Nullifiers, commitments, balance | The phone changes the first output's commitment, proves again with the viewing key and reuses the device's signature. This is the soundness note's A7 attack. |
| Note encryption fields | The phone swaps an output's ciphertext. The commitment is unchanged, but the payee can't find or open the note. |
| The rest of the transaction | The phone changes a transparent output, or replays the spend under another consensus branch. |
| `kind` | The fields wouldn't parse one way. A setup spend then a signed spend has the same length as a signed spend then a setup spend. |
| N5 | It backs up D1 and D2 at the node. If a device checked only one of a transaction's JoinSplits, the phone could add a second with the device's `C` or `bonsaiPk` and copy the binding proof or signature, which covers the whole transaction. The copy could spend another wallet note, or make an authority note with the phone's key that later spends without the device. A device that follows D1 and D2 checks every JoinSplit and refuses that transaction itself. |
| `anchor`, left out | Nothing. The argument only needs the node to accept the anchor as an earlier block's root, and the proof is made against it. Leaving it out lets the phone re-anchor a spend, for example after a reorg, without a new binding proof or signature, as for the other pools. |
| `bonsaiPk` | Bonsai's message hash already takes the public key, so a signature can't move to another key. Covering it fixes the key in the txid and lets nodes derive `k`. If `k` were a field outside `SigHash`, only the proof would tie it to the input note, through A2 for the authority byte, which nobody has checked. |
| Zeros for unread inputs | As fields outside `SigHash`, the phone could prove again with other values and change the transaction's bytes without changing what it does. As fields inside it, the device would need a rule for their values. Leaving them out avoids both. |
| Its own signing context | A `ZcashT` signature made for a transparent spend could be replayed here if a key were ever shared. |

## In the probe

`note.patch` models a transaction that holds one JoinSplit. Its `SigHash` is the transaction digest over `joinsplits_digest` alone, with a consensus branch ID of zero and no `enc`, since the fixture has no note ciphertexts.

The fixture's node builds the public inputs from the table above, computing `SigHash` and `k` and supplying the boundary and the zeros. On a signed spend it verifies a real `zpq-blake2-160` 0.4.0 signature under `ZcashJ`, and then the proof. Two break cases make a valid proof that the node rejects: `message`, a signature over another transaction's `SigHash`, and `key`, an attached key whose digest isn't the note's `k`.

On a setup spend it verifies a real binding proof for the spend's `C` with `SigHash` as its message, under the opening profile the Keystone proves with, and then the proof. Two more break cases are rejected the same way: `message`, a binding proof whose message is another transaction's `SigHash`, and `binding`, a binding proof for another `C`.

In both modes the fixture also checks that changing the mode, `C` or the Bonsai key, the order of the nullifiers or commitments, or the balance changes `SigHash`, and that moving the anchor doesn't.

Not in the probe: `enc`, N5, which needs two JoinSplits, the other children of the txid digest, and the chain state a node checks against, its accepted anchors and spent nullifiers.

## Open

- **Names.** `ZTxIdIrnJSplHash`, `Zcash_HwBonsaiPk`, `ZcashJ` and the `kind` values.
- **`enc`.** The statement page leaves note encryption open. Whatever an output carries goes in whole, with a fixed length or its own length prefix. ZIP 244 splits action data into compact, memo and noncompact digests for light clients. Doing that here changes the tree's shape, not what's covered. The first output's `esk` rule above assumes Orchard's note encryption, where `esk` and the payee fix the key and the nonce is constant.
- **Where the digest sits.** Above it's a sixth child in version 6. Under ZIP 248 it would be a new bundle's effecting digest, and each signature would carry a `sighashInfo`.
- **Software JoinSplits.** Whether they share this digest as `kind = 0x00`.

## Sources

ZIPs are at zcash/zips `f495053860b72a96f16c29a9f7f3ea36d85cd9ca`, dated 17 December 2026.

- [ZIP 244](https://github.com/zcash/zips/blob/f495053860b72a96f16c29a9f7f3ea36d85cd9ca/zips/zip-0244.rst#L531-L534), Final. `hash_type` for shielded signatures, and [`txin_sig_digest`](https://github.com/zcash/zips/blob/f495053860b72a96f16c29a9f7f3ea36d85cd9ca/zips/zip-0244.rst#L639-L642).
- [ZIP 229](https://github.com/zcash/zips/blob/f495053860b72a96f16c29a9f7f3ea36d85cd9ca/zips/zip-0229.md#L376-L413), Final. The version 6 txid digest, and anchors as authorizing data.
- [ZIP 248](https://github.com/zcash/zips/blob/f495053860b72a96f16c29a9f7f3ea36d85cd9ca/zips/zip-0248.rst#L3024-L3030), Draft. The same for version 7, with effecting and authorizing data per bundle.
- [ZIP 273](https://github.com/zcash/zips/blob/f495053860b72a96f16c29a9f7f3ea36d85cd9ca/zips/zip-0273.md#L318-L327), Draft. The `ZcashT` context and the 32-byte message for transparent spends.
- Bonsai, `zpq-blake2-160` 0.4.0, `docs/spec.md` section 3. The context encoding, and the public key in the message hash.
