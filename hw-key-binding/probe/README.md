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
22 bits of query grinding) that discloses fewer masked values. The gates are not bound to
field cells, so any witness satisfies them, and cost doesn't depend on the values. Output
is in `../data/keystone-spend.txt`.

```sh
git apply keystone-spend.patch
RAYON_NUM_THREADS=1 RUSTFLAGS='-C target-cpu=native' cargo +1.97.1 bench --features recovery-circuit --bench keystone_spend
```

## Spend designs

`spend-designs/` holds probes for the spend designs. Unless noted, each is
applied on top of `keystone-spend.patch` and then `originals.patch`, which
adds a `CASES` selector to the bench.

- `direct.patch` (`CASES=plain`): prove every spend. The JoinSplit takes
  `ak`, `nk` and `rivk_ext` as witnesses in place of deriving them from `sk`,
  and checks they open a public `C`. Output in `../data/spend-direct.txt`.
- `linked.patch` (`CASES=batch`): register once with one-use keys checked
  outside the proof. The JoinSplit opens a private `C`, proves it sits in a
  depth-32 registry, and proves a public key digest sits in a depth-8 tree
  whose root is inside `C`. Output in `../data/spend-linked.txt`.
- `note.patch` (`CASES=note`): key in the note, the hardware-wallet spend.
  It is `direct.patch`'s JoinSplit plus rules on an authority note, a note
  whose seed carries a signing key. `kd` is two BLAKE3 compressions over
  `ak`, `nk` and `rivk_ext`. The first input's `rseed` must be the BLAKE3 tag
  of `kd` and a public key digest (four more public words), its root is
  compared with the anchor whatever its value, and its tree position must
  not be below a public boundary (one more public word). The first output's
  `rseed` must be a tag of `kd` and 32 free bytes. Both of those notes derive
  `rcm` under a placeholder authority domain in place of ZIP 2005's, so an
  ordinary note can't be opened as one. The second input and output are
  ordinary notes. It still opens `C`, so one circuit sizes both the setup
  spend and the signed spend. Not built: the signature check by nodes, and a
  switch between the two kinds of spend. Output in `../data/spend-note.txt`.
- `note-tagged.patch` (`CASES=tagged`): the alternative to the authority
  domain. Both outputs of today's JoinSplit, with keys still derived from
  `sk`, must have a tagged `rseed`. It fits 2^22 only with a smaller
  word-addition budget.

  `NOTE_BREAK` builds a witness that breaks one rule, and proving fails:
  `input` or `output0` for a wrong tag (and `output1` on `tagged`),
  `boundary` for a first input below the boundary, and `domain` for a first
  input that is in the tree as an ordinary note.
- `bonsai-shrink.patch` (applied on `keystone-spend.patch` alone): the
  in-proof Bonsai check rebuilt with 139 hashing rows per layer, constant
  folding and shared first rounds. `BONSAI_OPTS=all` takes it from 13.79M
  to 11.06M slots, so the spend fits the Recovery profile at 2^24. A test
  checks it still accepts real `zpq-blake2-160` 0.4.0 signatures and
  rejects forgeries. Output in `../data/spend-bonsai-shrink.txt`.
- `memory.patch`: heap counts for the in-proof Bonsai variant. Output in
  `../data/spend-bonsai-memory.txt`.

`measure.patch` applies last, on top of any of these stacks, and adds one
timing bench and one heap bench that measure every variant the same way:
medians of 10 proofs after a warm-up, and the key, proving and verifying
heap. `../data/spend-uniform.md` holds the results and exact commands, plus
native verify times for Bonsai, ML-DSA-44 and SLH-DSA-SHA2-128f.

`../data/opening-profiles-2p18.csv` lists every opening profile
`Policy::new` accepts at 2^18 packed words.

```sh
P=hw-key-binding/probe
git apply $P/keystone-spend.patch $P/spend-designs/originals.patch $P/spend-designs/direct.patch
CASES=plain RAYON_NUM_THREADS=1 RUSTFLAGS='-C target-cpu=native' cargo +1.97.1 bench --locked --features recovery-circuit --bench keystone_spend
```
