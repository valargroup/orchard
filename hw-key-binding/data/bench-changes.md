# Mac figures with the two bench changes

Measured on the Mac Studio (Apple M3 Ultra, 96 GiB, macOS 27.2.1), one thread per process, Rust 1.97.1, `-C target-cpu=native`, with halo2 at `0534936622`. Times are from 2026-12-19, with Orchard at `adam/hw-key-binding` `65c422bd` and load averages of 5 to 7. Heap and stage figures are from 2026-12-20, with Orchard at `6b918c9e`.

The two changes are the ones behind the 109 s Keystone run. They are in valargroup/halo2 PR 4 and valargroup/orchard PR 26.

- **Gadget change** (valargroup/halo2 PR 4, `543395c4`). The BLAKE mix names each XOR-rotated word as one wire. It's in the shared gadget, so it changes the JoinSplit's key too.
- **Row change** (valargroup/orchard PR 26). The binding circuit's `k` and the device profile's `row_log` are 14 in place of 16.

Here both are environment switches on this branch's code (`EXP_DERIVE` and `EXP_ROWS=14`), so baseline and changed come from one binary. "Changed" means the gadget change for a JoinSplit and both changes for the binding proof. The patches, the script and the build steps are in `../probe/bench-changes/` and `../probe/README.md`. The raw output is in `bench-changes/`.

The times (`bench-changes/time.txt`) were measured with PR 4's first version, valargroup/halo2 `2151c8f1`, which this folder's earlier `halo2-switch.patch` switched in. The heap and stage figures (`heap.txt`, `stages-*.txt`) come from the committed `halo2-switch.patch`, which switches in PR 4's final version. Both versions give the same slots and layouts. In a timing run alongside the heap figures (`time-pr4.txt`), the final version's changed-to-baseline ratios match the first version's within one point for verify on every row, and within about one point for prove on all rows but the setup spend (3 points) and the binding proof under the Recovery profile (5 points, whose samples range widely on both days). That run's load averages were 12 to 13, so its absolute times run 5% to 14% above the table's and aren't used.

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
| Today's JoinSplit 2×2 | 118.2 → 80.6 | 60.7 → 60.7 | 32.5 → 42.5 | 622.2 → 584.6 |
| Key in the note, signed spend | 133.9 → 82.3 | 62.1 → 62.1 | 33.0 → 43.4 | 640.5 → 588.9 |
| Key in the note, setup spend | 155.7 → 92.4 | 62.1 → 62.1 | 33.0 → 43.4 | 662.3 → 599.0 |
| Binding, Recovery profile | 21.4 → 9.8 | 14.0 → 14.0 | 7.9 → 7.9 | 399.9 → 103.7 |
| Binding, device profile | 21.4 → 9.8 | 12.5 → 9.0 | 7.9 → 6.0 | 399.9 → 103.7 |
| Binding, device profile, gadget change only | 10.2 | 12.5 | 7.9 | 388.6 |

- Key live is what stays allocated after compiling. A setup spend's includes the binding key.
- The extra peaks are measured from the live heap just before the call, with the key loaded.
- A JoinSplit verification's extra peak rises by 10.1 MB with the gadget change. Key plus that peak still falls, from 150.7 MB to 123.2 MB for today's JoinSplit.

## Tal's prover by stage

Peak heap over one proof in MB, from the stage probe (`bench-changes/stages-*.txt`).

| Proof | Baseline | Changed |
|---|---|---|
| Binding, Recovery profile | 35.85 | 24.19 |
| Binding, device profile | 34.27 | 19.19 |
| Today's JoinSplit | 179.33 | 141.77 |

The binding key's BLAKE2b wiring (the `binary` parts) goes from 19.06 MB to 7.81 MB. `binary wire_offsets` (11.91 MB) and `binary wide_spans` (0.46 MB) are gone, and `binary derived` grows from 1.13 MB to 2.24 MB.
