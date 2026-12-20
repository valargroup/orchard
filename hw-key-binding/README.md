# Hardware wallet key binding data

Raw measurements behind the Outline note [Hardware wallet key binding](https://valargroup.getoutline.com/doc/hardware-wallet-key-binding-hPzIMcCTYy), which has the proposal, what's reused and new, and how to read these numbers.

- `data/binding.json` and `data/joinsplit.json`: medians of 10 proofs, from `measure.py`.
- `data/heap.txt`: output of `benches/hw_memory.rs`.
- `data/joinsplit-baseline.log`: the full JoinSplit bench run.
- `data/provenance.json`: machine, toolchain and revisions.
- `sighash.md`: what `SigHash` covers for hardware-wallet JoinSplits, and what nodes and the device do with it.
- `note-commitment-binding.md`: why note commitments stay binding against a quantum attacker when `rcm` can be derived under ZIP 2005's byte or the authority byte.
- `probe/`: patches that reproduce each measurement. The Keystone binding prover and its two layout changes live on the bench branches, valargroup/orchard `adam/hinoki-lowmem-bench` and valargroup/halo2 `adam/hinoki-lowmem`, not on this branch. `probe/README.md` (Bench changes) says what each change does.
