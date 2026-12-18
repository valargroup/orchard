# Keystone spend variants, measured one way

Measured 2026-12-18 on the Mac Studio (Apple M3 Ultra, 20 performance and 8 efficiency cores, macOS), one thread per process. Orchard at `adam/hw-key-binding` `ff671a6e`, which is PR 605's `7a24635706` plus the 13 hw-key-binding commits on top (the binding circuit, its benches, and the probe data), Halo 2 at `0534936622`, `cargo +1.97.1`, `RUSTFLAGS='-C target-cpu=native'`, bench profile (release with debug info). Raw run output was kept locally.

## Results

All five proofs use the Recovery opening profile: ladder `beep-mask-pallas-compact:6-8~14-10`, `recursive_k` 3, `query_grinding` 18, `row_log` 16, `final_log` 0. Times are milliseconds on one core, median over 10 timed proofs after one discarded warm-up, with min and max. Prove is synthesis, proving and serialization. Verify is decoding the serialized proof and verifying it. Heap is MiB (2^20 bytes) from a counting allocator in a separate process.

| Variant | Stack | Binary slots | Packed words (domain) | Opening columns | Prove ms median (min–max) | Verify ms median (min–max) | Proof bytes (median) | Compile peak MiB | Key live MiB | Prove extra peak MiB | Verify extra peak MiB | Load before → after (1/5/15 min) |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 1. JoinSplit 2×2 today, keys from `sk` | keystone-spend + originals | 1,301,396 | 32,768 (2^22 bits) | 44/64 | 321.8 (313.6–345.7) | 75.1 (75.0–75.5) | 62,958 | 593.3 | 112.7 | 57.9 | 30.9 | 7.17 7.09 5.43 → 6.37 6.92 5.39 |
| 2. Design A JoinSplit (public `C`) | + direct | 1,276,285 | 32,768 (2^22 bits) | 43/64 | 326.7 (312.4–336.1) | 74.9 (73.7–77.0) | 62,922 | 604.3 | 123.1 | 57.5 | 30.2 | 5.78 6.78 5.36 → 5.89 6.75 5.37 |
| 3. Design B JoinSplit (private `C`, depth-32 registry, depth-8 key tree), run 1 | + linked | 1,762,747 | 65,536 (2^23 bits) | 48/128 | 430.2 (410.4–460.0) | 85.1 (84.8–85.6) | 70,650 | 621.0 | 140.9 | 82.9 | 40.2 | 5.37 6.61 5.34 → 4.86 6.46 5.30 |
| 3. Design B, rerun | + linked | 1,762,747 | 65,536 (2^23 bits) | 48/128 | 423.3 (414.0–437.1) | 85.2 (85.1–87.9) | 70,474 | 621.0 | 140.9 | 82.9 | 40.2 | 4.08 6.21 5.23 → 3.69 6.05 5.19 |
| 4. Bonsai checked in the JoinSplit (`BONSAI_OPTS=all`) | keystone-spend + bonsai-shrink | 12,860,307 | 131,072 (2^24 bits) | 49/256 | 1,519.0 (1,474.6–1,553.7) | 520.4 (519.4–526.1) | 81,570 | 1,930.6 | 1,329.6 | 467.5 | 399.0 | 3.51 5.94 5.15 → 2.33 5.24 4.94 |
| 5. Binding proof alone | keystone-spend + originals | 163,325 | 8,192 (2^20 bits) | 4/16 | 79.1 (71.5–96.9) | 14.3 (14.0–16.6) | 52,286 | 381.4 | 20.4 | 13.4 | 7.6 | 2.07 4.86 4.81 → 2.38 4.88 4.82 |

- A packed word is 128 bits, so the domain column is packed words × 128.
- Variant 4 is the probe's `KeystoneExtra::Full`: the JoinSplit (1,301,396 slots), opening `C` with a Bonsai key digest plus a depth-32 registry path (495,779), and the rebuilt Bonsai check (11,000,380 gate slots plus 62,752 transaction and signature inputs). That's the case the 1,515 ms reference figure came from.
- Key live is what stays allocated after compiling, so it includes the fixture's witness and public inputs as well as the key. They're small next to the key.
- The extra peaks are measured from the live heap just before the call, with the key loaded. The warm-up round in each heap log matches the measured round to within 0.4 MiB.
- The heap figures for today and the binding match the earlier `hw_memory` run in `hw-key-binding/data/heap.txt` to within 0.1 MiB.

### Against the reference figures

| Variant | Prove ms (ref → now) | Verify ms (ref → now) | Proof bytes (ref → now) |
|---|---|---|---|
| Today | 314 → 321.8 (+2.5%) | 73 → 75.1 (+2.9%) | 62,990 → 62,958 (−0.1%) |
| A | 320 → 326.7 (+2.1%) | 75 → 74.9 (−0.1%) | 63,162 → 62,922 (−0.4%) |
| B | 460 → 430.2 (−6.5%), rerun 423.3 (−8.0%) | 87 → 85.1 (−2.2%), rerun 85.2 | 70,634 → 70,650 (0.0%), rerun 70,474 |
| Bonsai in-proof | 1,515 → 1,519.0 (+0.3%) | 522 → 520.4 (−0.3%) | 82,002 → 81,570 (−0.5%) |
| Binding | 80 → 79.1 (−1.1%) | 14 → 14.3 (+2.1%) | 52,014 → 52,286 (+0.5%) |

Only design B's prove time moved more than 5%. Both runs agree at about 425 ms. The 460 ms reference (`hw-key-binding/data/spend-linked.txt`) came from five samples spread from 427 to 486 ms at a 1-minute load of 8.9, so it was probably inflated by load. Its verify time and proof size agree with these runs.

## Native signature verification on one core

Single-threaded release build of `sigs/`, same toolchain and `RUSTFLAGS`. Each scheme uses a real key from fixed seeds and signs 32-byte messages under the context `ZcashT`. Verification cycles through 64 message and signature pairs, with 100 untimed calls, then 2,000 timed. Verification starts from bytes (public key, message, signature). A forged signature is rejected for each scheme. Load was 2.73 4.87 4.81 before and 2.72 4.73 4.77 after.

| Scheme | Crate | Public key bytes | Signature bytes | Verify µs, median (min–max), n = 2,000 |
|---|---|---|---|---|
| Bonsai (`zpq-blake2-160`, regular key) | `zpq-blake2-160` 0.4.0 (`blake2` 0.10.6) | 40 | 7,812 | 55.2 (54.9–75.2) |
| ML-DSA-44, from bytes | `ml-dsa` 0.1.3 (`module-lattice` 0.2.7, `keccak` 0.2.4) | 1,312 | 2,420 | 41.1 (40.8–59.0) |
| ML-DSA-44, key and signature already decoded | same | | | 18.0 (17.7–25.7) |
| SLH-DSA-SHA2-128f, from bytes | `slh-dsa` 0.2.0 (`sha2` 0.11.3) | 32 | 17,088 | 227.3 (207.0–309.0) |

Decoding an ML-DSA public key expands the matrix `A`, transforms `t1` and hashes the key, so the from-bytes figure is what a verifier pays per new key. The decoded-key figure is what it pays when it caches the key.

Bonsai key generation and signing, one thread:

| Operation | Median ms (min–max) | Samples |
|---|---|---|
| Regular key generation (512-leaf top tree) | 17.3 (17.3–19.7) | 20 |
| Regular signing | 14.2 (13.4–16.5) | 200 |
| Custody key generation (full top tree, built on one thread since the crate's `std` feature is off) | 2,236.7 (2,227.4–2,262.7) | 3 |
| Custody signing | 22.5 (21.9–25.5) | 200 |

## Method

- Every proof variant runs through the same two bench targets from `measure.patch`: `uniform` (timing, system allocator) and `uniform_heap` (counting allocator). Both build the key with `benches/uniform/common.rs`, so the two processes measure the same key.
- Today and design A both build `RecoveryBenchmarkFixture::build_keystone(KeystoneExtra::Plain, None)`, which compiles the JoinSplit exactly as `RecoveryKey::from_circuit` does (same binary builder, no extra gates, Recovery profile) but skips the pinned-digest check, which design A's changed circuit wouldn't pass. On the unmodified stack this gives today's key. On the `direct.patch` stack it gives design A. Design B builds `KeystoneExtra::Batch`, in-proof Bonsai builds `KeystoneExtra::Full` with `BONSAI_OPTS=all`, and the binding builds `KeyBindingBenchmarkFixture::build()`. None of these change the circuits.
- Timing: compile, then one proof and verify that are discarded, then 10 timed proofs, each followed by its timed verification. The median of 10 is the mean of the 5th and 6th values.
- Heap: reset the peak, compile (compile peak, then key live), then a warm-up and a measured round. Each round resets the peak before proving and again before verifying.
- Binary slots are `BinaryCircuit::bit_count()`, printed by `compile_keystone` and, for the binding, by the one-line `eprintln` that `measure.patch` adds to `BindingKey::compile`.
- `HALO2_FULL_BITZ_TRACE` was unset for every run, so the prover printed no stage lines.
- Variants ran one at a time, timing then heap, with no builds of mine running. macOS can't pin a thread to a core, so "one core" means one thread (Rayon pool of one) wherever the scheduler puts it.

## Commands

The worktrees were detached at `adam/hw-key-binding` (`ff671a6e`) under this folder and have been removed. To recreate them, run from `~/Documents/orchard-hw-key-binding`, with `U` set to this folder:

```sh
P=hw-key-binding/probe
for v in orig direct linked bonsai; do git worktree add --detach $U/wt-$v adam/hw-key-binding; done
(cd $U/wt-orig   && git apply $P/keystone-spend.patch $P/spend-designs/originals.patch $U/measure.patch)
(cd $U/wt-direct && git apply $P/keystone-spend.patch $P/spend-designs/originals.patch $P/spend-designs/direct.patch $U/measure.patch)
(cd $U/wt-linked && git apply $P/keystone-spend.patch $P/spend-designs/originals.patch $P/spend-designs/linked.patch $U/measure.patch)
(cd $U/wt-bonsai && git apply $P/keystone-spend.patch $P/spend-designs/bonsai-shrink.patch $U/measure.patch)
```

`build.sh` builds all four, and `run.sh <variant> <tag>` runs one variant's timing and heap processes and records `uptime`. The exact command each one runs, from inside the worktree:

```sh
# Variants 1 (today) and 5 (binding) in wt-orig, 2 (direct) in wt-direct, 3 (linked) in wt-linked
env -u HALO2_FULL_BITZ_TRACE VARIANT=<today|direct|linked|binding> RAYON_NUM_THREADS=1 \
  RUSTFLAGS='-C target-cpu=native' CARGO_TARGET_DIR=$PWD/target \
  cargo +1.97.1 bench --locked --features recovery-circuit,uniform-originals --bench uniform
# same, with --bench uniform_heap, for heap

# Variant 4 in wt-bonsai
env -u HALO2_FULL_BITZ_TRACE VARIANT=bonsai BONSAI_OPTS=all RAYON_NUM_THREADS=1 \
  RUSTFLAGS='-C target-cpu=native' CARGO_TARGET_DIR=$PWD/target \
  cargo +1.97.1 bench --locked --features recovery-circuit --bench uniform
# same, with --bench uniform_heap, for heap

# Native signatures, in sigs/
RUSTFLAGS='-C target-cpu=native' CARGO_TARGET_DIR=$PWD/target cargo +1.97.1 run --release --locked
```

## Harness patch

`measure.patch` applies with `git apply` on top of any of the four probe stacks above, last. It adds:

- `benches/uniform.rs`, `benches/uniform_heap.rs` and `benches/uniform/common.rs`, the timing bench, heap bench and shared variant selection,
- their two `[[bench]]` entries and an empty `uniform-originals` feature in `Cargo.toml`. The feature turns on the variants that need `originals.patch`'s `Plain` and `Batch`, which don't exist on the `bonsai-shrink.patch` stack. It changes no library code,
- one `eprintln` of the binding's binary slot count in `BindingKey::compile`.
