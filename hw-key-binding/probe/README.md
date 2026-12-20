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
  requires each to be canonical (`ak` and `nk` below `q_P`, `rivk_ext` below
  `r_P`), and checks they open a public `C`. Output in
  `../data/spend-direct.txt`.
- `linked.patch` (`CASES=batch`): register once with one-use keys checked
  outside the proof. The JoinSplit opens a private `C`, proves it sits in a
  depth-32 registry, and proves a public key digest sits in a depth-8 tree
  whose root is inside `C`. Output in `../data/spend-linked.txt`.
- `note.patch` (`CASES=note`): key in the note, the hardware-wallet spend.
  It is `direct.patch`'s JoinSplit plus rules on an authority note, a note
  whose seed carries a signing key, and a public mode bit (one more public
  word) that picks between two kinds of spend under one key. `kd` is two
  BLAKE3 compressions over `ak`, `nk` and `rivk_ext`.

  On a setup spend (mode 0) the keys must open the public `C`, the first
  input is an ordinary note, and the first output's `rseed` must be the
  BLAKE3 tag of `kd` and `extra`, the 32 bytes `C` commits to after the keys.
  The device puts the digest of its first one-use key there.

  On a signed spend (mode 1) `C` isn't opened. The first input's `rseed`
  must be the tag of `kd` and a public key digest (four public words), its
  root is compared with the anchor whatever its value, and its tree position
  must not be below a public boundary (one public word). The first output's
  `rseed` must be a tag of `kd` and 32 free bytes.

  An authority note derives `rcm` with a placeholder first byte (`0xfd`) in
  place of ZIP 2005's `0x0B`, so an ordinary note can't be opened as one and
  an authority note can't be opened as an ordinary one. The second input and
  output are always ordinary notes.

  The fixture also models the transaction and a node, as `../sighash.md`
  defines them. `SigHash` covers the mode, the nullifiers, the output
  commitments, the balance, and `C` or the Bonsai public key, but not the
  anchor. The node
  computes `SigHash` and the key digest, supplies the boundary, and sets the
  public inputs a mode doesn't read to zero. On a signed spend it verifies a
  `zpq-blake2-160` 0.4.0 signature over `SigHash` under its own context, then
  the proof. The patch adds that crate under the `recovery-circuit` feature.
  On a setup spend it verifies the device's binding proof for the spend's
  `C` with `SigHash` as its message, then the proof. That binding proof is
  `binding.rs`'s statement under the opening profile the Keystone proves
  with. Output in `../data/spend-note.txt`.
- `note-tagged.patch` (`CASES=tagged`): the alternative to the authority
  domain. Both outputs of today's JoinSplit, with keys still derived from
  `sk`, must have a tagged `rseed`. It fits 2^22 only with a smaller
  word-addition budget.

  `NOTE_MODE=setup` builds a setup spend on `note`, and the default is a
  signed spend. `NOTE_BREAK` builds a witness that breaks one rule, and
  proving fails. On a signed spend: `input` or `output0` for a wrong tag,
  `boundary` for a first input below the boundary, `domain` for a first
  input that is in the tree as an ordinary note with a correct tag, and
  `ordinary` for a first input that is a plain ordinary note, `zero` for a
  first input with no value that the anchor's tree doesn't hold, and `ak` or
  `nk` for a key encoding with bit 255 set. On a setup
  spend: `c` for a public `C` the keys don't open, `output0` for a wrong
  tag, `extra` for an output tagged with bytes other than `C`'s `extra`, and
  `authority` for a first input that is in the tree as an authority note.
  On `tagged`: `output0` and `output1`.

  Four more cases prove, and the node rejects them. On a signed spend:
  `message` for a signature over another transaction's `SigHash`, and `key`
  for an attached key whose digest isn't the one the note carries. On a
  setup spend: `message` for a binding proof whose message is another
  transaction's `SigHash`, and `binding` for a binding proof for another `C`.
- `shared-c.patch` (applied on top of `note.patch`): one approval per `C`,
  an experiment and not the proposed design. `C` commits to the keys only,
  so `extra` is gone from the JoinSplit and the binding circuit. Every
  hardware-wallet JoinSplit opens `C` in both modes, and `SigHash` covers
  every JoinSplit of the transaction and each one's `C`. A node accepts a
  setup-mode JoinSplit when its transaction holds a binding proof for its
  `C` and `SigHash`, or a signed spend that opens the same `C`. `CASES=note`
  still runs the one-JoinSplit cases. `TX_CASES=<case,...>` builds
  transactions of two JoinSplits: `setup-<case>` under a setup lead and
  `signed-<case>` under a signed lead, plus `setup-binding-other-c` and
  `one-trip`. The probe has no blocks, so it doesn't test the rule the
  variant needs, that a JoinSplit's anchor is an earlier block's root.
  Output in `../data/spend-shared-c.txt`.
- `bonsai-shrink.patch` (applied on `keystone-spend.patch` alone): the
  in-proof Bonsai check rebuilt with 139 hashing rows per layer, constant
  folding and shared first rounds. `BONSAI_OPTS=all` takes it from 13.79M
  to 11.06M slots, so the spend fits the Recovery profile at 2^24. A test
  checks it still accepts real `zpq-blake2-160` 0.4.0 signatures and
  rejects forgeries. Output in `../data/spend-bonsai-shrink.txt`.
- `memory.patch`: heap counts for the in-proof Bonsai variant. Output in
  `../data/spend-bonsai-memory.txt`.
- `blake2s-tree.py` (run on a stack after its patches, with the worktree as
  its argument): copies `blake2s_probe.rs` in and makes
  `RECOVERY_TREE_HASH=blake2s` hash the recovery tree with BLAKE2s, in the
  circuit and in the native tree. It edits by exact text, so it runs on the
  `originals.patch` stack and on the `note.patch` stack. The gadget repeats
  halo2's shared add and carry code, so both hashes are counted the same
  way, and a test checks it against Python's `hashlib.blake2s`. Output in
  `../data/spend-blake2s.txt`.

`measure.patch` applies last, on top of any of these stacks, and adds one
timing bench and one heap bench that measure every variant the same way:
medians of 10 proofs after a warm-up, and the key, proving and verifying
heap. `../data/spend-uniform.md` holds the results and exact commands, plus
native verify times for Bonsai, ML-DSA-44 and SLH-DSA-SHA2-128f. Its design A
row predates the canonical `rivk_ext` check. `../data/spend-note.txt` has A's
figures with it.

`../data/opening-profiles-2p18.csv` lists every opening profile
`Policy::new` accepts at 2^18 packed words.

```sh
P=hw-key-binding/probe
git apply $P/keystone-spend.patch $P/spend-designs/originals.patch $P/spend-designs/direct.patch
CASES=plain RAYON_NUM_THREADS=1 RUSTFLAGS='-C target-cpu=native' cargo +1.97.1 bench --locked --features recovery-circuit --bench keystone_spend
```

## Bench changes

`bench-changes/` measures the proofs with and without the two changes
behind the 109 s Keystone run, which are on the bench branches only:
valargroup/halo2 `adam/hinoki-lowmem` at `2151c8f1` (each XOR-rotated BLAKE
word named as a derived wire) and valargroup/orchard
`adam/hinoki-lowmem-bench` at `1702557f` (the binding statement at 2^14
rows). Here they
are environment switches on this branch's code, so baseline and changed
come from one binary. Results for 2026-12-19 are in
`../data/bench-changes.md`, with the raw output in `../data/bench-changes/`.

- `halo2-switch.patch` applies to zcash/halo2 at `0534936622`. With
  `EXP_DERIVE` set, the BLAKE mix names each XOR-rotated word as a derived
  wire.
- `switches.patch` applies last on the `note.patch` stack, after
  `measure.patch`. `EXP_ROWS=14` sets the binding circuit's `k` and the
  device profile's `row_log`, and `EXP_PROFILE` proves the binding under the
  device profile. It also gives the two benches a `note` variant and points
  the three Halo 2 crates at `../halo2-bench-changes`. The stack without
  `note.patch`, which measures today's JoinSplit, takes only its
  `Cargo.toml` part.
- `stages-switches.patch` applies after `orchard-probe.patch` and gives the
  stage probe the same switches. Its `../halo2-hw-memprobe` takes
  `halo2-switch.patch` as well as `halo2-hinoki-probe.patch`.
- `run.sh <bin-dir> <out-dir>` runs every case. `<bin-dir>` holds the bench
  binaries, copied from the paths `cargo bench --no-run` prints, as
  `today-uniform`, `today-uniform_heap`, `note-uniform`, `note-uniform_heap`
  and `stages-hinoki_stages`.

Each stack needs its own checkout of this branch, next to the two Halo 2
copies.

```sh
P=$PWD/hw-key-binding/probe
git -C ../halo2-bench-changes apply $P/bench-changes/halo2-switch.patch
git -C ../halo2-hw-memprobe apply $P/bench-changes/halo2-switch.patch $P/halo2-hinoki-probe.patch
# The today checkout
git apply $P/keystone-spend.patch $P/spend-designs/originals.patch $P/spend-designs/measure.patch
git apply --include=Cargo.toml $P/bench-changes/switches.patch
# The note checkout
git apply $P/keystone-spend.patch $P/spend-designs/originals.patch $P/spend-designs/note.patch $P/spend-designs/measure.patch $P/bench-changes/switches.patch
# The stages checkout
git apply $P/orchard-probe.patch $P/bench-changes/stages-switches.patch
# In the today and note checkouts
RUSTFLAGS='-C target-cpu=native' cargo +1.97.1 bench --no-run --features recovery-circuit,uniform-originals --bench uniform --bench uniform_heap
# In the stages checkout
RUSTFLAGS='-C target-cpu=native' cargo +1.97.1 bench --no-run --features recovery-circuit --bench hinoki_stages
```
