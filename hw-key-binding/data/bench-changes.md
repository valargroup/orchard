# Mac figures with the two bench changes

Measured 2026-12-19 on the Mac Studio (Apple M3 Ultra, 96 GiB, macOS 27.2.1), one thread per process, Rust 1.97.1, `-C target-cpu=native`. Orchard at `adam/hw-key-binding` `65c422bd`, with halo2 at `0534936622`. Other jobs shared the machine, at load averages of 5 to 7.

The two changes are the ones behind the 109 s Keystone run. They are on the bench branches only.

- **Gadget change** (valargroup/halo2 `2151c8f1`). The BLAKE mix names each XOR-rotated word as a derived wire. It's in the shared gadget, so it changes the JoinSplit's key too.
- **Row change** (valargroup/orchard `1702557f`). The binding circuit's `k` and the device profile's `row_log` are 14 in place of 16.

Here both are environment switches on this branch's code (`EXP_DERIVE` and `EXP_ROWS=14`), so baseline and changed come from one binary. "Changed" means the gadget change for a JoinSplit and both changes for the binding proof. The patches, the script and the build steps are in `../probe/bench-changes/` and `../probe/README.md`. The raw output is in `bench-changes/`.

The raw output was recorded from a scratch tree before the patches were cut. A second run, built from the patches as committed, gave the same slots and layouts, heap figures within 800 bytes, the same stage peaks, and median times within 2.5%.

## Time and proof size

Milliseconds on one core. Each cell is the median of 30 proofs with the range in brackets, from three processes of 10 proofs each after a warm-up. The rounds alternate baseline and changed.

| Proof | Prove, baseline | Prove, changed | Verify, baseline | Verify, changed | Proof bytes, baseline | Proof bytes, changed |
|---|---|---|---|---|---|---|
| Today's JoinSplit 2×2 | 328.8 (314.9–378.3) | 290.2 (265.8–323.1) | 76.0 (74.1–81.1) | 53.3 (51.9–58.8) | 62,958 | 63,054 |
| Key in the note, signed spend | 333.5 (318.5–351.8) | 283.6 (267.9–308.0) | 78.2 (77.7–89.1) | 53.8 (53.5–58.2) | 62,970 | 63,018 |
| Key in the note, setup spend | 331.7 (314.1–359.4) | 284.4 (268.3–309.8) | 78.1 (77.6–82.8) | 53.7 (52.6–57.9) | 62,842 | 62,810 |
| Binding, Recovery profile | 81.6 (69.5–114.4) | 74.6 (60.9–92.5) | 14.4 (13.9–14.7) | 9.9 (9.6–11.0) | 52,270 | 52,190 |
| Binding, device profile | 58.1 (55.1–63.2) | 40.9 (38.0–44.1) | 14.5 (14.0–15.8) | 8.5 (8.2–9.4) | 60,110 | 59,574 |
| Binding, device profile, gadget change only | | 50.0 (47.4–54.5) | | 9.9 (9.6–11.0) | | 60,142 |

- The Recovery profile is the JoinSplit's: ladder `beep-mask-pallas-compact:6-8~14-10`, `recursive_k` 3, `query_grinding` 18, `row_log` 16. The row change leaves its `row_log` at 16, so there only the binding circuit's `k` changes and the grid stays at 4/16 columns. The raw files call these rows `binding-stock`.
- The device profile is the one the Keystone proves with: ladder `beep-mask-pallas-compact:4-7~12-11`, `recursive_k` 3, `query_grinding` 13. With the row change its grid goes from 4/16 columns to 16/64.
- The spend rows time the JoinSplit alone. A setup spend also carries a binding proof.
- Binary slots and packed words are the same with and without the changes: 1,301,396 slots for today's JoinSplit (44/64 columns), 1,316,503 for key in the note's (43/64) and 163,325 for the binding proof.
- The baseline is close to the earlier runs in `spend-uniform.md`, where today's JoinSplit took 321.8 ms and 75.1 ms and the binding proof 79.1 ms and 14.3 ms.

## Heap

MB (10^6 bytes), baseline → changed, from the counting allocator in `measure.patch`'s heap bench.

| Proof | Key live | Prove extra peak | Verify extra peak | Compile peak |
|---|---|---|---|---|
| Today's JoinSplit 2×2 | 118.2 → 83.2 | 60.7 → 62.6 | 32.5 → 45.9 | 622.2 → 587.1 |
| Key in the note, signed spend | 133.9 → 84.6 | 62.1 → 63.3 | 33.0 → 46.5 | 640.5 → 591.2 |
| Key in the note, setup spend | 155.7 → 95.1 | 62.1 → 63.3 | 33.0 → 46.5 | 662.3 → 601.8 |
| Binding, Recovery profile | 21.4 → 10.1 | 14.0 → 14.0 | 7.9 → 7.9 | 399.9 → 104.0 |
| Binding, device profile | 21.4 → 10.1 | 12.5 → 9.0 | 7.9 → 6.4 | 399.9 → 104.0 |
| Binding, device profile, gadget change only | 10.5 | 12.5 | 7.9 | 389.0 |

- Key live is what stays allocated after compiling. A setup spend's includes the binding key.
- The extra peaks are measured from the live heap just before the call, with the key loaded.
- A JoinSplit verification's extra peak rises by 13.5 MB with the gadget change. Key plus that peak still falls, from 150.7 MB to 129.1 MB for today's JoinSplit.

## Tal's prover by stage

Peak heap over one proof in MB, from the stage probe (`bench-changes/stages-*.txt`).

| Proof | Baseline | Changed |
|---|---|---|
| Binding, Recovery profile | 35.85 | 24.52 |
| Binding, device profile | 34.27 | 19.51 |
| Today's JoinSplit | 179.33 | 146.17 |

The binding key's BLAKE2b wiring (the `binary` parts) goes from 19.06 MB to 8.14 MB. `binary wire_offsets` (11.91 MB) and `binary wide_spans` (0.46 MB) are gone, and `binary derived` grows from 1.13 MB to 2.57 MB.
