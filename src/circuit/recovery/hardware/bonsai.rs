//! The Bonsai signature check inside the proof, for the `zpq-blake2-160` 0.4.0
//! profile.
//!
//! Ported from Roman's ledger-bonsai-hinoki circuit (`src/relation/bonsai.rs` at
//! `ebd03c9`) through Adam's `bonsai-shrink.patch` probe, which keeps the scheme and
//! signature format and builds fewer slots (constant folding, live-bit routing,
//! 139 hashing rows per layer and shared first rounds). The options are fixed to all
//! four. `verify_signature` returns a wire that is set when the signature fails, and
//! the caller binds it to a constant zero.

use alloc::{string::String, vec, vec::Vec};
use core::array::from_fn;
use std::{cell::RefCell, collections::BTreeMap};

use halo2_proofs::plonk::hinoki::{BinaryCircuitBuilder as Builder, BinaryWire as Wire};

use blake2::{add, hash, initial, lit as number, seeded, State};

/// Bonsai public key bytes: a 20-byte seed and a 20-byte root.
pub(crate) const PUBLIC_KEY_BYTES: usize = 40;
/// Bonsai signature bytes in the regular format.
pub(crate) const SIGNATURE_BYTES: usize = 7812;
/// The signing context of a hardware-wallet payment. The device signs `SigHash`
/// under it, and the circuit rebuilds the same message. Demo value, not assigned.
pub(crate) const CONTEXT: &[u8] = b"Zcash Ironwood HW spend";
const NODE: usize = 160;
type Bits = Vec<Wire>;
type Index = [Wire; 32];

/// Gate-count options that keep the scheme and signature format.
#[derive(Clone, Copy, Debug, Default)]
pub struct Opts {
    /// Fold constants: skip swap gates whose operands are constant, skip
    /// additions of all-zero message words, and fold constant carries.
    pub fold: bool,
    /// Route only the bits a later level or row still reads.
    pub live: bool,
    /// Hash exactly the 139 chain steps per layer instead of 191 rows.
    pub rows: bool,
    /// Share first-round column steps between hash calls with equal inputs.
    pub share: bool,
    /// Not Bonsai: a slot-count proxy for a BLAKE3-based variant. 32-bit
    /// compressions run 7 rounds, and multi-node and message hashes chain
    /// 64-byte blocks instead of BLAKE2b. Excluded from `all`.
    pub b3: bool,
}

impl Opts {
    /// Every option that keeps the scheme: the ones the payment circuit uses.
    pub const ALL: Self = Self {
        fold: true,
        live: true,
        rows: true,
        share: true,
        b3: false,
    };
}

std::thread_local! {
    static OPTS: RefCell<Opts> = RefCell::new(Opts::default());
    static METER: RefCell<BTreeMap<String, (usize, usize)>> = RefCell::new(BTreeMap::new());
    static SHARED: RefCell<BTreeMap<String, [[Wire; 32]; 4]>> = RefCell::new(BTreeMap::new());
}

fn opts() -> Opts {
    OPTS.with(|o| *o.borrow())
}

/// Add `calls` and `slots` to a meter line.
fn tally(label: &str, calls: usize, slots: usize) {
    METER.with(|m| {
        let mut m = m.borrow_mut();
        let e = m.entry(label.into()).or_default();
        e.0 += calls;
        e.1 += slots;
    })
}

/// Take the meter: label to (calls, slots).
pub fn take_meter() -> BTreeMap<String, (usize, usize)> {
    METER.with(|m| core::mem::take(&mut *m.borrow_mut()))
}

/// Run `f` and charge the slots it allocates to `label`.
fn span<R>(g: &mut Builder, label: &str, f: impl FnOnce(&mut Builder) -> R) -> R {
    let before = g.bit_count();
    let r = f(g);
    tally(label, 1, g.bit_count() - before);
    r
}

fn bytes(data: &[u8]) -> Bits {
    data.iter().flat_map(|b| number::<8>(*b as u64)).collect()
}

fn extract(data: &[Wire], start: usize, count: usize) -> Index {
    from_fn(|i| {
        if i < count {
            let bit = start + count - 1 - i;
            data[bit ^ 7].clone()
        } else {
            Wire::constant(false)
        }
    })
}

fn shift(index: &Index, k: usize) -> Index {
    from_fn(|i| {
        index
            .get(i + k)
            .cloned()
            .unwrap_or_else(|| Wire::constant(false))
    })
}

struct Position {
    layer: u8,
    tree: Index,
    leaf: Index,
}
impl Position {
    fn new(layer: u8, index: &Index, height: usize) -> Self {
        Self {
            layer,
            tree: shift(index, height),
            leaf: from_fn(|i| {
                if i < height {
                    index[i].clone()
                } else {
                    Wire::constant(false)
                }
            }),
        }
    }
    fn address(&self, kind: u8, middle: usize, last: &Index) -> Bits {
        let mut v = bytes(&[self.layer, 0, 0, 0, 0]);
        let big = |x: &Index| x.chunks_exact(8).rev().flatten().cloned().collect::<Bits>();
        v.extend(big(&self.tree));
        v.extend(bytes(&[kind]));
        if kind == 2 {
            v.extend(bytes(&[0; 4]));
        } else {
            v.extend(big(&self.leaf));
        }
        v.extend(bytes(&(middle as u32).to_be_bytes()));
        v.extend(big(last));
        v
    }
}

/// `flag ? b : a` for one bit, with constant folding when enabled.
fn select(g: &mut Builder, flag: &Wire, a: &Wire, b: &Wire) -> Wire {
    let difference = g.xor(a, b).unwrap();
    if opts().fold {
        match (flag.constant_value(), difference.constant_value()) {
            (Some(false), _) | (_, Some(false)) => return a.clone(),
            (Some(true), _) => return b.clone(),
            (None, Some(true)) => return g.derive(g.xor(a, flag).unwrap()).unwrap(),
            (None, None) => {}
        }
    }
    g.assign(a.clone(), Some([flag.clone(), difference]))
        .unwrap()
}

/// Swap rows `i` and `i + distance` when `flag` is set, for the bits in `live`.
fn conditional_swap(
    g: &mut Builder,
    slots: &mut [Bits],
    i: usize,
    distance: usize,
    flag: &Wire,
    live: impl Fn(usize) -> bool,
) {
    let (left, right) = slots.split_at_mut(i + distance);
    let fold = opts().fold;
    for (bit, (a, b)) in left[i].iter_mut().zip(&mut right[0]).enumerate() {
        if !live(bit) {
            continue;
        }
        let difference = g.xor(a, b).unwrap();
        if fold {
            match (flag.constant_value(), difference.constant_value()) {
                (Some(false), _) | (_, Some(false)) => continue,
                (Some(true), _) => {
                    core::mem::swap(a, b);
                    continue;
                }
                (None, Some(true)) => {
                    *a = g.derive(g.xor(a, flag).unwrap()).unwrap();
                    *b = g.derive(g.xor(b, flag).unwrap()).unwrap();
                    continue;
                }
                (None, None) => {}
            }
        }
        let swap = g.and(flag, &difference).unwrap();
        *a = g.derive(g.xor(a, &swap).unwrap()).unwrap();
        *b = g.derive(g.xor(b, &swap).unwrap()).unwrap();
    }
}

struct Hashes {
    short: State<32>,
    long: State<64>,
}
impl Hashes {
    fn node(&self, g: &mut Builder, label: &str, mut addr: Bits, data: &[Wire]) -> Bits {
        addr.extend_from_slice(data);
        let before = g.bit_count();
        let mut digest = if data.len() <= 2 * NODE || opts().b3 {
            hash(g, self.short.clone(), 64, &addr)
        } else {
            hash(g, self.long.clone(), 128, &addr)
        };
        tally(label, 1, g.bit_count() - before);
        digest.truncate(NODE);
        digest
    }
    fn path(
        &self,
        g: &mut Builder,
        label: &str,
        pos: &Position,
        index: &Index,
        mut node: Bits,
        path: &[Wire],
        kind: u8,
    ) -> Bits {
        for (level, other) in path.chunks_exact(NODE).enumerate() {
            let mut pair = vec![Wire::constant(false); 2 * NODE];
            let before = g.bit_count();
            for i in 0..NODE {
                let delta = g.xor(&node[i], &other[i]).unwrap();
                let swap = g.and(&index[level], &delta).unwrap();
                pair[i] = g.xor(&node[i], &swap).unwrap();
                pair[i + NODE] = g.xor(&other[i], &swap).unwrap();
            }
            tally("path order swaps", 0, g.bit_count() - before);
            let address = pos.address(kind, level + 1, &shift(index, level + 1));
            node = self.node(g, label, address, &pair);
        }
        node
    }
    fn fors(&self, g: &mut Builder, pos: &Position, digest: &[Wire], signature: &[Wire]) -> Bits {
        let mut roots = Vec::new();
        for (tree, proof) in signature.chunks_exact(11 * NODE).enumerate() {
            let mut index = extract(digest, 10 * tree, 10);
            index[10..].clone_from_slice(&number::<22>(tree as u64));
            let leaf = self.node(
                g,
                "FORS leaf F (BLAKE2s)",
                pos.address(3, 0, &index),
                &proof[..NODE],
            );
            roots.extend(self.path(
                g,
                "FORS path H (BLAKE2s)",
                pos,
                &index,
                leaf,
                &proof[NODE..],
                3,
            ));
        }
        self.node(
            g,
            "FORS roots T (BLAKE2b)",
            pos.address(4, 0, &number(0)),
            &roots,
        )
    }

    /// Digit hash, digit-sum check and leading-bit check shared by both chain layouts.
    fn digits(
        &self,
        g: &mut Builder,
        pos: &Position,
        seed: &[Wire],
        message: &[Wire],
        signature: &[Wire],
        checks: &mut Bits,
    ) -> Bits {
        let addr = pos.address(0, 0, &number(0));
        let block = [seed, &addr, message, &signature[..32]].concat();
        let before = g.bit_count();
        let digits = hash(g, initial::<32>(b"ZPQWOTv1"), 0, &block);
        tally("WOTS digit hash G (2x BLAKE2s)", 1, g.bit_count() - before);
        checks.push(digits[7].clone());
        digits
    }

    fn wots(
        &self,
        g: &mut Builder,
        pos: &Position,
        seed: &[Wire],
        message: &[Wire],
        signature: &[Wire],
        checks: &mut Bits,
    ) -> Bits {
        let digits = self.digits(g, pos, seed, message, signature, checks);
        if opts().rows {
            return self.wots_rows(g, pos, &digits, signature, checks);
        }
        // The 53 digits must sum to 232, so exactly 53 * 7 - 232 = 139
        // chain steps remain. A nine-bit accumulator fits even invalid sums.
        let before = g.bit_count();
        let mut offset = number::<9>(0);
        let mut slots = Vec::new();
        for (chain, value) in signature[32..].chunks_exact(NODE).enumerate() {
            let digit = extract(&digits, 1 + 3 * chain, 3);
            let mut row = offset[..8].to_vec();
            row.push(Wire::constant(true));
            row.extend(number::<6>(chain as u64));
            row.extend_from_slice(&digit[..3]);
            row.extend_from_slice(value);
            slots.push(row);
            let remaining = from_fn(|i| {
                if i < 3 {
                    g.xor(&digit[i], &Wire::constant(true)).unwrap()
                } else {
                    Wire::constant(false)
                }
            });
            offset = add(g, &offset, &remaining);
        }
        for (a, b) in offset.iter().zip(number::<9>(139)) {
            checks.push(g.xor(a, &b).unwrap());
        }
        tally("WOTS digit sum and offsets", 0, g.bit_count() - before);

        // Insert 7-digit empty rows after each start, using private prefix
        // offsets. Rounded-down offsets stay nondecreasing at every bit, so
        // destinations of starts stay ordered. Moving rightmost first frees
        // the destination before it is needed. Zero rows have zero offset.
        let before = g.bit_count();
        let mut sentinel = vec![Wire::constant(false); 18 + NODE];
        sentinel[..8].clone_from_slice(&offset[..8]);
        slots.push(sentinel);
        slots.resize(53 + 139 + 1, vec![Wire::constant(false); 18 + NODE]);
        let live = opts().live;
        let mut switches = Vec::new();
        for bit in (0..8).rev() {
            let distance = 1 << bit;
            for i in (0..slots.len() - distance).rev() {
                let move_right = slots[i][bit].clone();
                conditional_swap(g, &mut slots, i, distance, &move_right, |b| {
                    !live || b < bit || b >= 8
                });
                switches.push((i, distance, move_right));
            }
        }
        tally("WOTS route chain starts in", 0, g.bit_count() - before);

        // Each row either starts a chain or advances its predecessor. The
        // extra final row receives the last endpoint. Both branches are
        // synthesized for intermediate rows, even when a chain has length 0.
        let mut chain = number::<6>(0);
        let mut step = number::<3>(0);
        let mut node = vec![Wire::constant(false); NODE];
        let mut outputs = Vec::new();
        for (i, row) in slots.iter().enumerate() {
            outputs.push(node.clone());
            if i == slots.len() - 1 {
                break;
            }
            if i > 0 {
                let mut address = pos.address(0, 0, &number(0));
                address[17 * 8..17 * 8 + 6].clone_from_slice(&chain);
                address[21 * 8..21 * 8 + 3].clone_from_slice(&step);
                node = self.node(g, "WOTS chain F (BLAKE2s)", address, &node);
                let before = g.bit_count();
                step = add(g, &step, &number(1));
                tally("WOTS row muxes and counters", 0, g.bit_count() - before);
            }
            let before = g.bit_count();
            for (wire, start) in chain
                .iter_mut()
                .chain(&mut step)
                .chain(&mut node)
                .zip(&row[9..])
            {
                *wire = select(g, &row[8], wire, start);
            }
            tally("WOTS row muxes and counters", 0, g.bit_count() - before);
        }
        // The state immediately before each start is the preceding
        // endpoint. Undo exactly the switches used to insert the slots.
        let before = g.bit_count();
        for (i, distance, flag) in switches.iter().rev() {
            conditional_swap(g, &mut outputs, *i, *distance, flag, |_| true);
        }
        tally("WOTS route endpoints out", 0, g.bit_count() - before);
        let endpoints = outputs[1..=53].concat();
        self.node(
            g,
            "WOTS endpoints T (BLAKE2b)",
            pos.address(1, 0, &number(0)),
            &endpoints,
        )
    }

    /// The same one-time public key, hashing only the 139 chain steps.
    ///
    /// Chains with digit 7 need no step. They are first compacted out, the
    /// rest are spread so that chain `c` starts at row `sum_{j<c} (7 - d_j)`,
    /// and each of the 139 rows hashes either a chain start or the previous
    /// row's output. Endpoints return through the same switches in reverse,
    /// and a digit-7 chain's endpoint is its signature value.
    fn wots_rows(
        &self,
        g: &mut Builder,
        pos: &Position,
        digits: &[Wire],
        signature: &[Wire],
        checks: &mut Bits,
    ) -> Bits {
        const CHAINS: usize = 53;
        const STEPS: usize = 139;
        // Row layout: [shift bits | start | chain (6) | digit (3) | value (160)].
        const Z_BITS: usize = 6;
        const E_BITS: usize = 8;
        let before = g.bit_count();
        let values: Vec<&[Wire]> = signature[32..].chunks_exact(NODE).collect();
        let mut offset = number::<9>(0);
        let mut zeros = number::<6>(0);
        let mut spread = number::<8>(0);
        let mut kept = Vec::new();
        let mut rows = Vec::new();
        for (chain, value) in values.iter().enumerate() {
            let digit = extract(digits, 1 + 3 * chain, 3);
            // s = 7 - d, the steps this chain needs.
            let steps: [Wire; 3] = from_fn(|i| g.xor(&digit[i], &Wire::constant(true)).unwrap());
            let both = g.and(&digit[0], &digit[1]).unwrap();
            let full = g.and(&both, &digit[2]).unwrap(); // d == 7, so no steps
            let keep = g.xor(&full, &Wire::constant(true)).unwrap();
            let keep_word: [Wire; 9] = from_fn(|i| {
                if i < 3 {
                    steps[i].clone()
                } else {
                    Wire::constant(false)
                }
            });
            // Rows keep their compaction shift and spread only when kept.
            let z_shift: Vec<Wire> = zeros[..Z_BITS]
                .iter()
                .map(|b| g.and(b, &keep).unwrap())
                .collect();
            let e_shift: Vec<Wire> = spread.iter().map(|b| g.and(b, &keep).unwrap()).collect();
            let mut row = z_shift;
            row.extend(e_shift);
            row.push(keep.clone());
            row.extend(number::<6>(chain as u64));
            row.extend_from_slice(&digit[..3]);
            row.extend_from_slice(value);
            rows.push(row);
            kept.push(keep.clone());
            offset = add(g, &offset, &keep_word);
            // zeros += full
            let inc: [Wire; 6] = from_fn(|i| {
                if i == 0 {
                    full.clone()
                } else {
                    Wire::constant(false)
                }
            });
            zeros = add(g, &zeros, &inc);
            // spread += s - keep, as s + 7 * keep mod 8 widened to 8 bits.
            let k3: [Wire; 3] = from_fn(|_| keep.clone());
            let less = add(g, &steps, &k3);
            let less8: [Wire; 8] = from_fn(|i| {
                if i < 3 {
                    less[i].clone()
                } else {
                    Wire::constant(false)
                }
            });
            spread = add(g, &spread, &less8);
        }
        for (a, b) in offset.iter().zip(number::<9>(139)) {
            checks.push(g.xor(a, &b).unwrap());
        }
        // The sentinel moves with the kept rows, starts nothing, and lands
        // after the last step.
        let mut sentinel = zeros[..Z_BITS].to_vec();
        sentinel.extend(spread.iter().cloned());
        sentinel.resize(Z_BITS + E_BITS + 1 + 6 + 3 + NODE, Wire::constant(false));
        rows.push(sentinel);
        tally("WOTS digit sum and offsets", 0, g.bit_count() - before);

        let live = opts().live;
        // Stage 1: compact kept rows to the front, lowest shift bit first,
        // each row moving left when its own shift bit is set.
        let before = g.bit_count();
        let mut compact = Vec::new();
        for bit in 0..Z_BITS {
            let distance = 1 << bit;
            for i in 0..rows.len() - distance {
                let move_left = rows[i + distance][bit].clone();
                conditional_swap(g, &mut rows, i, distance, &move_left, |b| !live || b > bit);
                compact.push((i, distance, move_left));
            }
        }
        tally("WOTS route chain starts in", 0, g.bit_count() - before);

        // Stage 2: spread the kept rows over the step rows, highest bit first.
        let before = g.bit_count();
        let mut slots: Vec<Bits> = rows.into_iter().map(|row| row[Z_BITS..].to_vec()).collect();
        slots.resize(
            STEPS + 1,
            vec![Wire::constant(false); E_BITS + 1 + 6 + 3 + NODE],
        );
        let mut spreads = Vec::new();
        for bit in (0..E_BITS).rev() {
            let distance = 1 << bit;
            for i in (0..slots.len() - distance).rev() {
                let move_right = slots[i][bit].clone();
                conditional_swap(g, &mut slots, i, distance, &move_right, |b| {
                    !live || b < bit || b >= E_BITS
                });
                spreads.push((i, distance, move_right));
            }
        }
        tally("WOTS route chain starts in", 0, g.bit_count() - before);

        // Stage 3: every row hashes one step, of its own start or of the
        // previous row's output.
        let mut chain = number::<6>(0).to_vec();
        let mut step = number::<3>(0).to_vec();
        let mut node = vec![Wire::constant(false); NODE];
        let mut outputs = vec![node.clone()];
        for row in &slots[..STEPS] {
            let before = g.bit_count();
            let start = &row[E_BITS];
            let next: [Wire; 3] = add(g, &from_fn(|i| step[i].clone()), &number(1));
            let starts = &row[E_BITS + 1..];
            let current: Vec<Wire> = chain.iter().chain(&next).chain(&node).cloned().collect();
            let selected: Vec<Wire> = current
                .iter()
                .zip(starts)
                .map(|(wire, start_value)| select(g, start, wire, start_value))
                .collect();
            chain = selected[..6].to_vec();
            step = selected[6..9].to_vec();
            let input = selected[9..].to_vec();
            tally("WOTS row muxes and counters", 0, g.bit_count() - before);
            let mut address = pos.address(0, 0, &number(0));
            address[17 * 8..17 * 8 + 6].clone_from_slice(&chain);
            address[21 * 8..21 * 8 + 3].clone_from_slice(&step);
            node = self.node(g, "WOTS chain F (BLAKE2s)", address, &input);
            outputs.push(node.clone());
        }

        // Stage 4: route endpoints back. After undoing the spread, the
        // value at kept rank k + 1 is the endpoint of kept rank k.
        let before = g.bit_count();
        for (i, distance, flag) in spreads.iter().rev() {
            conditional_swap(g, &mut outputs, *i, *distance, flag, |_| true);
        }
        let mut ends: Vec<Bits> = outputs[1..=CHAINS + 1].to_vec();
        for (i, distance, flag) in compact.iter().rev() {
            conditional_swap(g, &mut ends, *i, *distance, flag, |_| true);
        }
        tally("WOTS route endpoints out", 0, g.bit_count() - before);
        let before = g.bit_count();
        let endpoints: Vec<Wire> = (0..CHAINS)
            .flat_map(|c| {
                let keep = kept[c].clone();
                let end = ends[c].clone();
                let value = values[c].to_vec();
                value
                    .into_iter()
                    .zip(end)
                    .map(|(v, e)| select(g, &keep, &v, &e))
                    .collect::<Vec<_>>()
            })
            .collect();
        tally("WOTS row muxes and counters", 0, g.bit_count() - before);
        self.node(
            g,
            "WOTS endpoints T (BLAKE2b)",
            pos.address(1, 0, &number(0)),
            &endpoints,
        )
    }
}

/// Gates that check a Bonsai signature on `tx` under the signing context
/// [`CONTEXT`], returning a bit set when it fails.
pub(super) fn verify_signature(g: &mut Builder, tx: &[Wire], pk: &[Wire], sig: &[Wire]) -> Wire {
    verify_signature_with(g, tx, pk, sig, Opts::ALL)
}

/// [`verify_signature`] with explicit options.
pub(crate) fn verify_signature_with(
    g: &mut Builder,
    tx: &[Wire],
    pk: &[Wire],
    sig: &[Wire],
    options: Opts,
) -> Wire {
    OPTS.with(|o| *o.borrow_mut() = options);
    SHARED.with(|s| s.borrow_mut().clear());
    let start = g.bit_count();
    let (seed, root) = pk.split_at(NODE);
    let (r, rest) = sig.split_at(NODE);
    let header = bytes(&[0, CONTEXT.len() as u8]);
    let message = [r, pk, &header, &bytes(CONTEXT), tx].concat();
    let digest = span(g, "message digest I, D (2x BLAKE2b)", |g| {
        let inner = hash(g, initial::<64>(b"ZPQMSGv1\0\0\0\0\0\0\0\0"), 0, &message);
        hash(
            g,
            initial::<64>(b"ZPQDGSv1\0\0\0\0\0\0\0\0"),
            0,
            &[r, seed, &inner].concat(),
        )
    });
    let mut index = extract(&digest, 180, 32);
    let hashes = span(g, "seed blocks (BLAKE2s + BLAKE2b)", |g| Hashes {
        short: seeded(g, seed),
        long: seeded(g, seed),
    });
    let (fors, mut rest) = rest.split_at(18 * 11 * NODE);
    let mut node = hashes.fors(g, &Position::new(0, &index, 8), &digest, fors);
    let mut checks = Vec::new();
    for (layer, height) in [8, 8, 16].into_iter().enumerate() {
        let pos = Position::new(layer as u8, &index, height);
        let (wots, tail) = rest.split_at(32 + 53 * NODE);
        let (path, remaining) = tail.split_at(height * NODE);
        rest = remaining;
        let leaf = hashes.wots(g, &pos, seed, &node, wots, &mut checks);
        node = hashes.path(
            g,
            "hypertree path H (BLAKE2s)",
            &pos,
            &pos.leaf,
            leaf,
            path,
            2,
        );
        index = pos.tree;
    }
    assert!(rest.is_empty());
    for (a, b) in node.iter().zip(root) {
        checks.push(g.xor(a, b).unwrap());
    }
    // Boolean OR, not parity. Any wrong root bit, nonzero leading bit or
    // incorrect digit sum makes the public zero limb impossible to satisfy.
    let bad = span(g, "final checks", |g| {
        checks.into_iter().fold(Wire::constant(false), |bad, bit| {
            let delta = g.xor(&bad, &bit).unwrap();
            g.assign(delta, Some([bad, bit])).unwrap()
        })
    });
    tally("total Bonsai gates", 1, g.bit_count() - start);
    bad
}

/// Full-output BLAKE2s and BLAKE2b. All node truncation happens after compression.
mod blake2 {
    use super::{from_fn, opts, tally, Builder, Wire, SHARED};
    use alloc::{format, vec::Vec};
    const SIGMA: [[u8; 16]; 10] = [
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
        [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
        [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
        [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
        [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
        [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
        [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
        [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
        [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
        [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
    ];
    const LANES: [[usize; 4]; 8] = [
        [0, 4, 8, 12],
        [1, 5, 9, 13],
        [2, 6, 10, 14],
        [3, 7, 11, 15],
        [0, 5, 10, 15],
        [1, 6, 11, 12],
        [2, 7, 8, 13],
        [3, 4, 9, 14],
    ];
    const IV_B: [u64; 8] = [
        0x6a09e667f3bcc908,
        0xbb67ae8584caa73b,
        0x3c6ef372fe94f82b,
        0xa54ff53a5f1d36f1,
        0x510e527fade682d1,
        0x9b05688c2b3e6c1f,
        0x1f83d9abfb41bd6b,
        0x5be0cd19137e2179,
    ];
    type Word<const W: usize> = [Wire; W];
    pub type State<const W: usize> = [Word<W>; 8];

    pub fn lit<const W: usize>(n: u64) -> Word<W> {
        from_fn(|i| Wire::constant((n >> i) & 1 == 1))
    }
    fn iv<const W: usize>() -> State<W> {
        assert!(W == 32 || W == 64);
        IV_B.map(|x| lit(x >> (64 - W)))
    }
    pub fn initial<const W: usize>(personal: &[u8]) -> State<W> {
        assert!(personal.is_empty() || personal.len() == W / 4);
        let mut h = iv::<W>();
        let parameter = 0x01010000 | W as u64;
        for i in 0..W {
            h[0][i] = h[0][i].clone().xor(&lit::<W>(parameter)[i]).unwrap();
        }
        for (i, b) in personal.iter().enumerate() {
            for j in 0..8 {
                let k = i * 8 + j;
                if b >> j & 1 != 0 {
                    let wire = &mut h[6 + k / W][k % W];
                    *wire = wire.clone().xor(&Wire::constant(true)).unwrap();
                }
            }
        }
        h
    }
    /// Ripple-carry addition. With `fold`, carries whose inputs are all
    /// constant, or whose product has a constant factor, take no slot.
    pub fn add<const W: usize>(g: &mut Builder, a: &Word<W>, b: &Word<W>) -> Word<W> {
        let fold = opts().fold;
        let mut carry = Wire::constant(false);
        from_fn(|i| {
            let p = g.xor(&a[i], &b[i]).unwrap();
            let sum = g.xor(&p, &carry).unwrap();
            if i + 1 < W {
                let other = g.xor(&a[i], &carry).unwrap();
                carry =
                    if fold && (p.constant_value().is_some() || other.constant_value().is_some()) {
                        // maj(a, b, c) = a + (a + b)(a + c): a constant factor
                        // makes it affine, so no product slot is needed.
                        match (p.constant_value(), other.constant_value()) {
                            (Some(false), _) | (_, Some(false)) => a[i].clone(),
                            (Some(true), _) => g.derive(g.xor(&a[i], &other).unwrap()).unwrap(),
                            (_, Some(true)) => g.derive(g.xor(&a[i], &p).unwrap()).unwrap(),
                            _ => unreachable!(),
                        }
                    } else {
                        g.assign(a[i].clone(), Some([p, other])).unwrap()
                    };
            }
            g.derive(sum).unwrap()
        })
    }
    fn xor<const W: usize>(a: &Word<W>, b: &Word<W>, r: usize) -> Word<W> {
        from_fn(|i| {
            let j = (i + r) % W;
            a[j].clone().xor(&b[j]).unwrap()
        })
    }
    fn is_zero<const W: usize>(w: &Word<W>) -> bool {
        w.iter().all(|b| b.constant_value() == Some(false))
    }
    fn compress<const W: usize>(
        g: &mut Builder,
        h: &State<W>,
        bits: &[Wire],
        count: usize,
        last: bool,
    ) -> State<W> {
        assert!(bits.len() <= 16 * W);
        let before = g.bit_count();
        let o = opts();
        let m: [Word<W>; 16] = from_fn(|i| {
            from_fn(|j| {
                bits.get(i * W + j)
                    .cloned()
                    .unwrap_or_else(|| Wire::constant(false))
            })
        });
        let init = iv::<W>();
        let mut v: [Word<W>; 16] = from_fn(|i| {
            if i < 8 {
                h[i].clone()
            } else {
                init[i - 8].clone()
            }
        });
        v[12] = xor(&v[12], &lit(count as u64), 0);
        if last {
            v[14] = xor(&v[14], &lit(u64::MAX), 0);
        }
        let rotations = if W == 32 {
            [(16, 12), (8, 7)]
        } else {
            [(32, 24), (16, 63)]
        };
        for round in 0..if W == 32 {
            if o.b3 {
                7
            } else {
                10
            }
        } else {
            12
        } {
            let order = SIGMA[round % 10];
            for (i, [a, b, c, d]) in LANES.into_iter().enumerate() {
                // First-round column steps read only the chaining value,
                // constants and two message words: identical inputs give
                // identical outputs, so build them once.
                let key = (o.share && W == 32 && round == 0 && i < 4).then(|| {
                    format!(
                        "{count}{last}{:?}{:?}{:?}{:?}{:?}{:?}",
                        v[a],
                        v[b],
                        v[c],
                        v[d],
                        m[order[2 * i] as usize],
                        m[order[2 * i + 1] as usize]
                    )
                });
                if let Some(key) = &key {
                    if let Some(out) = SHARED.with(|s| s.borrow().get(key).cloned()) {
                        let [na, nb, nc, nd] = out;
                        v[a] = from_fn(|k| na[k].clone());
                        v[b] = from_fn(|k| nb[k].clone());
                        v[c] = from_fn(|k| nc[k].clone());
                        v[d] = from_fn(|k| nd[k].clone());
                        continue;
                    }
                }
                for (half, (s, t)) in rotations.into_iter().enumerate() {
                    let ab = add(g, &v[a], &v[b]);
                    let index = order[2 * i + half] as usize;
                    v[a] = if index * W >= bits.len() || (o.fold && is_zero(&m[index])) {
                        ab
                    } else {
                        add(g, &ab, &m[index])
                    };
                    v[d] = xor(&v[d], &v[a], s);
                    v[c] = add(g, &v[c], &v[d]);
                    v[b] = xor(&v[b], &v[c], t);
                }
                if let Some(key) = key {
                    let out: [[Wire; 32]; 4] = [a, b, c, d].map(|x| from_fn(|k| v[x][k].clone()));
                    SHARED.with(|s| s.borrow_mut().insert(key, out));
                }
            }
        }
        let out =
            from_fn(|i| xor(&h[i], &xor(&v[i], &v[i + 8], 0), 0).map(|b| g.derive(b).unwrap()));
        tally(
            if W == 32 {
                "  (per BLAKE2s compression)"
            } else {
                "  (per BLAKE2b compression)"
            },
            1,
            g.bit_count() - before,
        );
        out
    }
    pub fn seeded<const W: usize>(g: &mut Builder, seed: &[Wire]) -> State<W> {
        compress(g, &initial(&[]), seed, 2 * W, false)
    }
    pub fn hash<const W: usize>(
        g: &mut Builder,
        mut h: State<W>,
        prefix: usize,
        bits: &[Wire],
    ) -> Vec<Wire> {
        assert!(!bits.is_empty() && bits.len() % 8 == 0);
        let blocks = bits.chunks(16 * W);
        let n = blocks.len();
        let mut count = prefix;
        for (i, block) in blocks.enumerate() {
            count += block.len() / 8;
            h = compress(g, &h, block, count, i + 1 == n);
        }
        h.into_iter().flatten().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use halo2_proofs::plonk::hinoki::BinaryCircuitBuilder;
    use zpq_blake2_160::{KeyMode, SigningKey};

    /// Deterministic test bytes.
    fn fill(state: &mut u64, out: &mut [u8]) {
        for b in out {
            *state ^= *state << 13;
            *state ^= *state >> 7;
            *state ^= *state << 17;
            *b = *state as u8;
        }
    }

    fn to_bits(data: &[u8]) -> Vec<bool> {
        data.iter()
            .flat_map(|b| (0..8).map(move |i| b >> i & 1 != 0))
            .collect()
    }

    /// Build the check, evaluate it on `(tx, pk, sig)` and return the failure bit.
    fn rejects(tx: &[u8; 32], pk: &[u8], sig: &[u8]) -> bool {
        let mut g = BinaryCircuitBuilder::new();
        let txw: Vec<_> = (0..256).map(|_| g.input().unwrap()).collect();
        let pkw: Vec<_> = (0..8 * PUBLIC_KEY_BYTES)
            .map(|_| g.input().unwrap())
            .collect();
        let sigw: Vec<_> = (0..8 * SIGNATURE_BYTES)
            .map(|_| g.input().unwrap())
            .collect();
        let bad = verify_signature(&mut g, &txw, &pkw, &sigw);
        let index = g.wire_index(&bad).unwrap();
        let circuit = g.build();
        let inputs: Vec<bool> = [to_bits(tx), to_bits(pk), to_bits(sig)].concat();
        circuit.evaluate(&inputs).unwrap()[index]
    }

    /// The gates accept a real signature from the 0.4.0 signer, and reject a one-bit
    /// change in each part of it and in the message.
    #[test]
    fn matches_the_zpq_blake2_160_signer() {
        let mut rng = 0x1234_5678_9abc_def1_u64;
        let mut secret = [0u8; 40];
        let mut pk_seed = [0u8; 20];
        fill(&mut rng, &mut secret);
        fill(&mut rng, &mut pk_seed);
        let key = SigningKey::from_seed(KeyMode::Regular, &mut secret, pk_seed);
        let pk = key.public_key();
        let mut tx = [0u8; 32];
        fill(&mut rng, &mut tx);
        let sig = key.sign(&tx, CONTEXT).unwrap();
        assert!(zpq_blake2_160::verify(&pk, &tx, CONTEXT, &sig));
        assert!(!rejects(&tx, &pk, &sig));
        // Flip one bit in R, a FORS secret, a WOTS value of each layer and the root.
        for at in [
            3,
            20 + 5,
            20 + 3960 + 4 + 21 * 20,
            20 + 3960 + 1064 + 160 + 4 + 40 * 20 + 7,
            20 + 3960 + 2 * (1064 + 160) + 4 + 52 * 20,
        ] {
            let mut forged = sig.clone();
            forged[at] ^= 0x10;
            assert!(!zpq_blake2_160::verify(&pk, &tx, CONTEXT, &forged));
            assert!(rejects(&tx, &pk, &forged), "forgery accepted at {at}");
        }
        let mut other = tx;
        other[0] ^= 1;
        assert!(rejects(&other, &pk, &sig));
    }
}
