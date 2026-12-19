# Note commitment binding with the authority byte

Draft, 18 December 2026. Not a specification and not a proof. It fills the "A2 for the authority byte" gap in [Key in the note soundness](https://valargroup.getoutline.com/doc/key-in-the-note-soundness-3taRQP2od9). It follows ZIP 2005's argument for ordinary notes, says what that argument relies on, and checks each part when an `rcm` can be derived under either of two bytes.

## Summary

ZIP 2005's argument carries over. Under the model it already uses, a quantum attacker can't find two different openings of one `cmx`, and that includes one ordinary and one authority opening. The bound keeps its form, with hash queries counted across both bytes.

Four things need attention:

- **The model has to cover both bytes at once.** The argument needs `PRF^expand` to be one random oracle over its whole input. "`H^rcm` is collapsing", taken for each byte on its own, says nothing about an ordinary and an authority opening of the same `cmx`.
- **The authority byte has to be a new `PRF^expand` byte.** The probe's `0xFD` is a placeholder. No assigned use has it today.
- **No statement may accept a third way to derive `rcm`.**
- **A2 is only the commitment claim.** The ZIP makes it only informally. A note having one nullifier also needs ZIP 2005's key binding, which assumes the statement derives the keys from `sk`. The hardware-wallet JoinSplit gets that from the soundness note's Step 2 instead.

## Definitions

```
noterepr        = (g*_d, pk*_d, v, ρ, ψ)
enc(noterepr)   = g*_d || pk*_d || v || ρ || ψ            136 bytes: 32, 32, 8, 32, 32
PRF^expand_k(t) = BLAKE2b-512("Zcash_ExpandSeed", k || t)  k is 32 bytes
ψ               = ToBase(PRF^expand_rseed([0x09] || ρ))
rcm under b     = ToScalar(PRF^expand_rseed([b] || enc(noterepr)))
cm              = NoteCommit_rcm(noterepr)
cmx             = Extract(cm)
```

- With `b = 0x0B` this is ZIP 2005's `H^rcm`, and the note is *ordinary*. With `b = a`, the authority byte, the note is an *authority note*.
- An *opening* of `cmx` is a triple `(b, rseed, noterepr)` where `b` is one of the two bytes, `ψ` and `rcm` are derived as above, and `cm` isn't `⊥`.
- Two openings are different when the triples differ. So one `rseed` and `noterepr` under the two bytes count as two openings.
- `r_P` is the order of the Pallas group, about 2^254.

**Claim (A2).** A quantum attacker that makes `q` hash queries finds two different openings of one `cmx` with probability `O(q³ / r_P)`. As in ZIP 2005's [accounting normalization](https://github.com/zcash/zips/blob/f495053860b72a96f16c29a9f7f3ea36d85cd9ca/zips/zip-2005.md#L1617-L1629), `q` includes the queries that derive the two openings it outputs, which adds at most two queries. Without that, an attacker that output two openings it never hashed would win with probability `2 / r_P` at `q = 0`.

## ZIP 2005's argument

| Step | What it says | What it relies on |
|---|---|---|
| 1. Form | `cm = [rcm + f(rseed, noterepr)] R`. Every Sinsemilla base is a multiple of `R`, and `f` collects those multiples for this note. An attacker who can take discrete logs knows `f`. | `NoteCommit`'s definition. `f` doesn't use `rcm`. |
| 2. Model | `H^rcm` is a random oracle with output uniform mod `r_P`. `f` and `H^ψ` never query it. | BLAKE2b-512 modelled as a random oracle, including over more than one input block. `H^rcm` and `H^ψ` kept apart by their first byte. The Sinsemilla bases don't come from `PRF^expand`. |
| 3. Sign | `Extract` keeps the x-coordinate, so `P` and `-P` give the same `cmx`. Each target has two matching `rcm` values. | Every nonzero point pairs with exactly one other. |
| 4. Bound | Two different oracle inputs give independent, uniform `rcm` values, so they share a `cmx` with probability `2 / r_P`. Over `q` queries that's `q(q-1) / r_P`. | The reduction only reads the attacker's output. |
| 5. Statement | The spend statement derives `ψ` and `rcm` from `rseed` in the proof, and requires `cm ≠ ⊥`. | A circuit that computes `NoteCommit` without assuming discrete logs are hard. |
| 6. Quantum | The reductions don't rewind and never reprogram the oracle. So the bound becomes `O(q³ / r_P)` in the quantum random oracle model. | BLAKE2b's HAIFA mode keeping the compression function's properties. |

For `q` far below 2^60, ZIP 2005 puts the quantum bound at about 2^-74.

## With two bytes

Put the byte into the oracle's input.

```
H*(b, rseed, noterepr) = ToScalar(BLAKE2b-512("Zcash_ExpandSeed", rseed || [b] || enc(noterepr)))
G(b, rseed, noterepr)  = H*(b, rseed, noterepr) + f(rseed, noterepr)   mod r_P
cm                     = [G] R
```

- The hashed string is 169 bytes under either byte: 32 for `rseed`, the byte at offset 32, then 136 for the note. So different triples hash different strings.
- Under step 2's model, `H*` is then one random oracle on triples, and `H*(0x0B, ...)` is ZIP 2005's `H^rcm`.
- `f` is the same function for both kinds of note, and still doesn't query the oracle. `H^ψ` hashes a 65-byte string under byte `0x09`, so it doesn't either.

Two openings share a `cmx` exactly when `G_1 = ±G_2 mod r_P`.

| The two openings | Why they share a `cmx` only by chance |
|---|---|
| Both ordinary, different `(rseed, noterepr)` | ZIP 2005's case, unchanged. |
| Both authority, different `(rseed, noterepr)` | The same argument with another constant byte. |
| One ordinary and one authority, any `(rseed, noterepr)` | The hashed strings differ at offset 32, so the two `rcm` values are independent and uniform. That holds even when `rseed` and `noterepr` are equal. |

So each pair of queries collides with probability `2 / r_P`. With `q` queries in total across both bytes, the bound is `q(q-1) / r_P` classically, and `O(q³ / r_P)` for a quantum attacker by ZIP 2005's own lift. There's no key-binding term, because a commitment doesn't depend on `nk`.

**Example, with made-up values.** The tree holds an authority note worth 5 ZEC, with commitment `cmx`. The attacker wants to open the same `cmx` as an ordinary note worth 500 ZEC. It can take discrete logs, so it knows `f` for any note it writes down. It still needs that note's `rcm` to be one of two exact values, and `rcm` is the hash of the note it's trying, under byte `0x0B`. Changing anything in the note gives a fresh, unrelated `rcm`. Each try succeeds with probability `2 / r_P`.

## What it relies on

- **B1. One random oracle.** `PRF^expand`, which is BLAKE2b-512 under `Zcash_ExpandSeed`, is modelled as a random oracle over its whole input, for a quantum attacker. ZIP 2005 assumes this already. It uses it to treat `H^rcm` and `H^ψ` as independent.
- **B2. A new byte.** `a` isn't the first byte of any other `PRF^expand` input. The protocol specification lists these as taken: `0x00` to `0x09`, `0x0A` (reserved), `0x0B` to `0x0D`, `0x10` to `0x18`, `0x80` to `0x83`, and `0xD0`.
- **B3. One layout.** Both rules hash `rseed`, then the byte, then the same 136-byte note encoding. The probe's circuit does this. The byte is the only difference.
- **B4. Only these two rules.** Every statement that opens an Ironwood commitment derives `ψ` and `rcm` in the proof, under `0x0B` or `a`. The soundness note has this as R2, R3, R5 and A4.
- **B5. One `NoteCommit`.** `f` is the same for both kinds of note, and the circuit computes the commitment as ZIP 2005 requires for step 5.
- **B6. `Extract`.** Unchanged.

## What doesn't carry over

1. **Collapsing for each byte isn't enough.** ZIP 2005's quantum section speaks of `H^rcm` being collapsing, which is the quantum form of collision resistance. With two bytes there are two such functions. Each one being collapsing says nothing about a relation between them, and an ordinary and an authority opening of one `cmx` is such a relation. The argument above gets it from B1. ZIP 2005's proof is also in that model, so nothing new is assumed. But A2 should be stated with B1, not with "`H^rcm` is collapsing".

2. **Commitment binding isn't a stated theorem.** ZIP 2005's Spendability theorem bounds two spend witnesses with different notes and the same nullifier. For commitments it gives an informal argument and the sentence that they "can be considered binding" on `(rseed, noterepr)`. A2 is that claim. The proof above is that theorem's proof without the key-binding term, and it's simpler. But the ZIP doesn't state it, so it needs the owners' review. This is as true for `0x0B` alone as for the authority byte.

3. **One nullifier per note needs more than A2.** The soundness note's double-spend paragraph needs it. In ZIP 2005 this is nullifier binding. The key-binding theorem makes `nk` a function of the note's `ivk`, and the `nf`-pinning lemma then fixes the nullifier from the note. ZIP 2005's Spendability theorem is the converse, that two different notes don't share a nullifier. It protects availability, which the soundness note leaves out, so it isn't lifted to two bytes here. Two parts change for nullifier binding.
   - ZIP 2005's key binding assumes the statement derives `ak`, `nk` and `rivk_ext` from `sk` or `qk` in the proof. The hardware-wallet JoinSplit takes them as witnesses. The soundness note's Step 2 shows that every accepted hardware-wallet JoinSplit's keys are derived from some `sk'`, so key binding applies to them.
   - The circuit has to reject non-canonical encodings of `ak` and `nk`, which is R1's bound. ZIP 2005 gets that for free, because its statement takes `nk` as a field element. The probe's `nk` break case is this.

4. **The bytes are placeholders.** The probe uses `0xFD` for the authority byte. The binding commitment `C` also uses `PRF^expand`, with placeholder byte `0xFE`. Both are free today. Both need assigning in the specification's list, with ZIP 2005's owners.

5. **A note plaintext no longer fixes its commitment.** The kind of note is now part of it. Wallets learn the kind from the `leadByte`, which the circuit and nodes never see. A wallet that's given the wrong `leadByte` computes another commitment, which doesn't match the one in the transaction, so decryption rejects the note. It fails closed.

6. **The old rule must stay out.** For `leadByte = 0x02`, ZIP 2005 keeps `rcm = PRF^expand_rseed([0x05] || ρ)` for wallets. That `rcm` doesn't hash the note, so it isn't binding against this attacker. ZIP 2005's statement accepts only the `0x0B` rule. B4 needs the same of every Ironwood statement.

## What A2 doesn't give

- **Who chose the opening.** A2 says a `cmx` has at most one opening. It doesn't say an honest sender chose it. Before `T`, output proofs didn't check how `rcm` was derived, so anyone could append a commitment whose one opening is an authority opening. R7 and the boundary handle that.
- **Hiding.** An authority note's `rseed` is `H(kd, k)`, and `k` becomes public when the note is spent. Binding doesn't care, since the attacker picks `rseed` anyway. Whether the commitment still hides the note from someone without the viewing key rests on `kd` staying secret. That's a privacy question for the main note.
- **The other hashes.** Collisions in the tags and the tree are A1, and `C` having one opening is A3.

## Sources

ZIPs and the protocol specification are at zcash/zips `f495053860b72a96f16c29a9f7f3ea36d85cd9ca`, dated 17 December 2026. ZIP 2005's status is Final.

- [ZIP 2005, `H^rcm`, `Derive_rcm` and `H^ψ`](https://github.com/zcash/zips/blob/f495053860b72a96f16c29a9f7f3ea36d85cd9ca/zips/zip-2005.md#L784-L795).
- [ZIP 2005, the Recovery Statement's conditions](https://github.com/zcash/zips/blob/f495053860b72a96f16c29a9f7f3ea36d85cd9ca/zips/zip-2005.md#L1092-L1114). It derives `ψ` and `rcm`, and requires `cm ≠ ⊥`.
- [ZIP 2005, the informal binding argument](https://github.com/zcash/zips/blob/f495053860b72a96f16c29a9f7f3ea36d85cd9ca/zips/zip-2005.md#L1225-L1351). The random oracle model is at [L1247](https://github.com/zcash/zips/blob/f495053860b72a96f16c29a9f7f3ea36d85cd9ca/zips/zip-2005.md#L1247-L1267), and "can be considered binding" at [L1337](https://github.com/zcash/zips/blob/f495053860b72a96f16c29a9f7f3ea36d85cd9ca/zips/zip-2005.md#L1337-L1342).
- [ZIP 2005, key binding](https://github.com/zcash/zips/blob/f495053860b72a96f16c29a9f7f3ea36d85cd9ca/zips/zip-2005.md#L1353-L1392), where nullifier binding is `nk` fixed by `ivk`, its [theorem](https://github.com/zcash/zips/blob/f495053860b72a96f16c29a9f7f3ea36d85cd9ca/zips/zip-2005.md#L1507-L1510), and the [`nf`-pinning lemma](https://github.com/zcash/zips/blob/f495053860b72a96f16c29a9f7f3ea36d85cd9ca/zips/zip-2005.md#L1772-L1788).
- [ZIP 2005, the Spendability theorem](https://github.com/zcash/zips/blob/f495053860b72a96f16c29a9f7f3ea36d85cd9ca/zips/zip-2005.md#L1790-L1813), two different notes with one nullifier.
- [ZIP 2005, the quantum setting](https://github.com/zcash/zips/blob/f495053860b72a96f16c29a9f7f3ea36d85cd9ca/zips/zip-2005.md#L1894-L1997).
- [Protocol specification, where `PRF^expand` is used](https://github.com/zcash/zips/blob/f495053860b72a96f16c29a9f7f3ea36d85cd9ca/protocol/protocol.tex#L4733-L4754), and [its definition](https://github.com/zcash/zips/blob/f495053860b72a96f16c29a9f7f3ea36d85cd9ca/protocol/protocol.tex#L10606).
- [Protocol specification, a receiver rejects a note whose commitment doesn't match](https://github.com/zcash/zips/blob/f495053860b72a96f16c29a9f7f3ea36d85cd9ca/protocol/protocol.tex#L8878-L8880).
