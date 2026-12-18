# Hinoki memory and operation probe

Two patches that report, for one proof of the binding and the JoinSplit, the
live heap at each Hinoki stage, the peak since the previous stage, the
number of 64-bit carry-less and integer multiplies, and how many of the
carry-less ones are GF(2^128) products (three each) and reductions (two
each). Output for 2026-12-18 is
in `../data/hinoki-stages.txt`.

- `halo2-hinoki-probe.patch` applies to zcash/halo2 at `0534936622`. It adds
  a stage hook, multiply counters and a per-part heap report for the key.
  The counters sit on the AArch64 NEON path, so run it on Apple silicon with
  `-C target-cpu=native`.
- `orchard-probe.patch` applies to `adam/hw-key-binding`. It adds the
  `hinoki_stages` bench and points the three Halo 2 crates at
  `../halo2-hw-memprobe`.

```sh
git -C ../halo2-hw-memprobe apply halo2-hinoki-probe.patch
git apply orchard-probe.patch
RUSTFLAGS='-C target-cpu=native' cargo +1.97.1 bench --features recovery-circuit --bench hinoki_stages
```

## Keystone spend sizing

`keystone-spend.patch` applies to `adam/hw-key-binding` with no Halo 2
changes. It compiles the JoinSplit with gates a Keystone spend would add,
then proves and verifies it. One variant adds opening `C` (two BLAKE2b
compressions plus a Bonsai key digest) and a depth-32 BLAKE3 registry path.
The other also adds the Bonsai signature check, ported from
ledger-bonsai-hinoki at `ebd03c9`. Each variant tries the Recovery
opening profile, then a retuned one (first-fold rate 2^-7, second fold 4,
22 bits of query grinding) that discloses fewer masked values. The gates are not bound to field cells,
so any witness satisfies them, and cost doesn't depend on the values. Output
is in `../data/keystone-spend.txt`.

```sh
git apply keystone-spend.patch
RAYON_NUM_THREADS=1 RUSTFLAGS='-C target-cpu=native' cargo +1.97.1 bench --features recovery-circuit --bench keystone_spend
```
