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
