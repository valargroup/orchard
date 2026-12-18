# Register-once spend with an in-proof ML-DSA-44 check

Measured 2026-12-18 on the Mac Studio (Apple M3 Ultra), one thread per process (`RAYON_NUM_THREADS=1`), `cargo +1.97.1`, `RUSTFLAGS='-C target-cpu=native'`, bench profile. Orchard at `adam/hw-key-binding` `ff671a6e` plus `keystone-spend.patch` and `spend-designs/mldsa.patch`, Halo 2 at `0534936622`. Bench `mldsa_spend`. Baselines in the same passes came from `keystone_spend` with the same harness on the `direct.patch` stack (design A, binding) and the `bonsai-shrink.patch` stack (Bonsai, `BONSAI_OPTS=all`).

The JoinSplit 2×2 also opens a private `C` whose `extra` is the ML-DSA key digest `tr` (64 bytes), proves `C` sits in a depth-32 registry, and verifies a FIPS 204 ML-DSA-44 signature by that hidden key on the public sighash. Standard expands `A` from the hidden `rho` with SHAKE128 in the circuit. Shared takes `rho` as a protocol constant, so `A` is a circuit constant.

## Load-independent results

Both variants compile under the Recovery opening profile (`beep-mask-pallas-compact:6-8~14-10`, `recursive_k` 3, `query_grinding` 18, `row_log` 16). Proof bytes vary by a few hundred bytes from run to run.

| | Shared fixed matrix | Standard |
|---|---|---|
| Binary slots, total | 2,623,612 | 6,401,532 |
| JoinSplit / ML-DSA verify / `C` and registry | 1,301,396 / 854,325 / 467,891 | 1,301,396 / 4,632,245 / 467,891 |
| Prover bits: arithmetic / padding / word addition / binary only | 4,702,159 / 16,433 / 781,713 / 1,841,899 | 4,796,367 / 53,297 / 781,713 / 5,619,819 |
| Data words (bits / 128), against 2^17 − 2048 = 129,024 | about 57,361 | about 87,900 |
| Packed words (domain) | 65,536 (2^23 bits) | 131,072 (2^24 bits) |
| Opening columns | 72/128 | 74/256 |
| Proof bytes | 70,444 to 71,116 | 81,348 to 82,500 |
| Key live after compile | 190 MiB | 359 MiB |
| Compile peak | 963 MiB | 1,130 MiB |
| Peak above the key while proving and verifying | 112 MiB | 255 MiB |

## Where the ML-DSA slots go

| Part | Shared | Standard |
|---|---|---|
| SHAKE permutations (Keccak χ) | 725,568 (19 permutations) | 3,793,472 (99) |
| ExpandA rejection and compaction | none | 709,744 |
| SampleInBall acceptance, compaction and placement | 47,082 | 47,082 |
| UseHint and rounding-split range checks | 40,960 | 40,960 |
| Hint weight at most 80 | 1,033 | 1,033 |
| Challenge comparison and `bad` bit | 3,330 | 3,346 |
| Inputs (key, signature, rounding split, sighash) | 36,352 | 36,608 |
| `C` (BLAKE2b with inputs) / registry leaf and path | 72,751 / 395,140 | same |

The NTTs, pointwise products, rounding inputs and the `z` norm check run in a field chip of 15,874 rows on lazily reduced Pallas cells with 15-bit range limbs. They add 1,515,610 arithmetic bits (shared) or 1,609,818 (standard, which also binds the 4,096 entries of `Â`). That's the prover's arithmetic count minus Bonsai's 3,186,549 for the same JoinSplit. The probe's own estimate split by section (shared): `z` norm 55,296, forward NTTs 974,017, pointwise 101,888, inverse NTTs 340,772, last layer and rounding 46,840. Encoding checks cost nothing because the key and signature enter as bits.

A forward NTT butterfly built in the binary circuit instead measured 1,083 slots on average. The verifier's 13,312 butterflies alone would take about 14.4M slots, 5.5 times the whole shared spend, so the field chip layout was chosen.

## Timings, measured under load

Not comparable with `spend-uniform.md`. These are medians of 5 timed proofs after one warm-up, with other sessions loading the machine. Design A, the binding and Bonsai ran in the same pass as a control and came out 7 to 12% above their low-load figures in `spend-uniform.md`. The registry-only case lost a load spike and is left out.

| Variant | Prove ms | Verify ms | Load before → after (1/5/15 min) |
|---|---|---|---|
| Shared | 599 | 132 | 7.43 34.24 64.11 → 7.90 31.36 61.85 |
| Standard | 997 | 223 | same run |
| Design A JoinSplit (control) | 349 | 83 | 7.90 31.36 61.85 → 7.15 30.42 61.16 |
| Binding proof (control) | 98 | 16 | same run |
| Bonsai in the proof (control) | 1,689 | 581 | 7.15 30.42 61.16 → 11.01 27.34 57.76 |

An earlier pass at a 1-minute load of 38 to 50 gave shared 621 / 133 ms and standard 1,039 / 229 ms.

## Not measured

- Medians of 10 at low load, as in `spend-uniform.md`. The timing pass was stopped so it wouldn't compete with another session's measurements.
- Separate proving and verifying heap peaks. The figure above covers both.
- Native ML-DSA-44 verify. `spend-uniform.md` has it for the same crate (`ml-dsa` 0.1.3).

## Checks

Tests in `mldsa.patch` check the native FIPS 204 verifier against `ml-dsa` 0.1.3, then check that the binary gadget accepts a real signature and rejects a one-byte forgery and a changed message in both variants. The field chip passes the mock prover in both variants and fails it when one NTT output is changed. Full proofs of a real signature verify in both variants, and a one-byte forgery and a changed message don't.

The circuit reads five SHAKE128 blocks per `A` entry and one SHAKE256 block for SampleInBall. A key or signature that needs more (more than 24 rejections in an entry, or more than 89 in the challenge) fails, which a signer would only hit with negligible probability. As in the Keystone probe, the `C` keys, `r` and the registry path are unbound inputs, so their cost doesn't depend on the values.

## Shared matrix and multi-key security

With one public `A` for every key, any precomputation against `A`, such as reducing its lattice, applies to all keys at once, and a `rho` that wasn't generated in a verifiable way could hide a trapdoor. FIPS 204 derives `rho` per key to rule out both. The shared variant therefore needs a nothing-up-my-sleeve `rho` and a keygen that fixes `rho` instead of deriving it from the seed. Signing and verifying stay standard, since the public key still carries `rho`.
