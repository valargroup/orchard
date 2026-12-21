//! Test-only joint proof. Registration is an external fixture assumption.
use super::super::{testing::join_split_fixture, Config};
use super::*;

use core::array::from_fn;
use ff::{Field, PrimeField};
use halo2_proofs::{
    circuit::{Layouter, SimpleFloorPlanner},
    plonk::{
        hinoki::{BinaryCircuitBuilder as Builder, BinaryWire as Wire, CellAddress, CircuitLayout},
        Advice, Circuit, Column, ConstraintSystem, Error,
    },
};
mod blake2;
use blake2::{add, hash, initial, lit as number, seeded, State};
const NODE: usize = 160;
const CONTEXT: &[u8; 6] = b"ZcashT";
type Bits = Vec<Wire>;
type Index = [Wire; 32];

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

fn conditional_swap(g: &mut Builder, slots: &mut [Bits], i: usize, distance: usize, flag: &Wire) {
    let (left, right) = slots.split_at_mut(i + distance);
    for (a, b) in left[i].iter_mut().zip(&mut right[0]) {
        let difference = g.xor(a, b).unwrap();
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
    fn node(&self, g: &mut Builder, mut addr: Bits, data: &[Wire]) -> Bits {
        addr.extend_from_slice(data);
        let mut digest = if data.len() <= 2 * NODE {
            hash(g, self.short.clone(), 64, &addr)
        } else {
            hash(g, self.long.clone(), 128, &addr)
        };
        digest.truncate(NODE);
        digest
    }
    fn path(
        &self,
        g: &mut Builder,
        pos: &Position,
        index: &Index,
        mut node: Bits,
        path: &[Wire],
        kind: u8,
    ) -> Bits {
        for (level, other) in path.chunks_exact(NODE).enumerate() {
            let mut pair = vec![Wire::constant(false); 2 * NODE];
            for i in 0..NODE {
                let delta = g.xor(&node[i], &other[i]).unwrap();
                let swap = g.and(&index[level], &delta).unwrap();
                pair[i] = g.xor(&node[i], &swap).unwrap();
                pair[i + NODE] = g.xor(&other[i], &swap).unwrap();
            }
            let address = pos.address(kind, level + 1, &shift(index, level + 1));
            node = self.node(g, address, &pair);
        }
        node
    }
    fn fors(&self, g: &mut Builder, pos: &Position, digest: &[Wire], signature: &[Wire]) -> Bits {
        let mut roots = Vec::new();
        for (tree, proof) in signature.chunks_exact(11 * NODE).enumerate() {
            let mut index = extract(digest, 10 * tree, 10);
            index[10..].clone_from_slice(&number::<22>(tree as u64));
            let leaf = self.node(g, pos.address(3, 0, &index), &proof[..NODE]);
            roots.extend(self.path(g, pos, &index, leaf, &proof[NODE..], 3));
        }
        self.node(g, pos.address(4, 0, &number(0)), &roots)
    }
}
fn message_digest(g: &mut Builder, tx: &[Wire], pk: &[Wire], r: &[Wire]) -> Bits {
    let seed = &pk[..NODE];
    let header = bytes(&[0, CONTEXT.len() as u8]);
    let message = [r, pk, &header, &bytes(CONTEXT), tx].concat();
    let inner = hash(g, initial::<64>(b"ZPQMSGv1\0\0\0\0\0\0\0\0"), 0, &message);
    hash(
        g,
        initial::<64>(b"ZPQDGSv1\0\0\0\0\0\0\0\0"),
        0,
        &[r, seed, &inner].concat(),
    )
}

fn finish(g: &mut Builder, mut checks: Bits, node: &[Wire], root: &[Wire]) -> Wire {
    assert_eq!(node.len(), root.len());
    for (a, b) in node.iter().zip(root) {
        checks.push(g.xor(a, b).unwrap());
    }
    // Boolean OR, not parity. Any wrong root bit, nonzero leading bit or
    // incorrect digit sum makes the public zero limb impossible to satisfy.
    checks.into_iter().fold(Wire::constant(false), |bad, bit| {
        let delta = g.xor(&bad, &bit).unwrap();
        g.assign(delta, Some([bad, bit])).unwrap()
    })
}

const CHAINS: usize = 160;
const SUM: usize = 99;
const HASHES: usize = CHAINS - SUM;

type Switch = (usize, usize, Wire);

// The signed values travel with their original chain numbers. A zero digit
// needs an F hash. A one digit bypasses every switch unless displaced by a
// zero, and is restored by the inverse permutation after hashing.
fn compact(g: &mut Builder, digits: &[Wire], rows: &mut [Bits], checks: &mut Bits) -> Vec<Switch> {
    assert_eq!(rows.len(), CHAINS);
    let mut skipped = number::<8>(0);
    for (i, row) in rows.iter_mut().enumerate() {
        let digit = &digits[i ^ 7];
        let active = g.xor(digit, &Wire::constant(true)).unwrap();
        row.extend(number::<8>(i as u64));
        for bit in (0..7).rev() {
            row.push(g.and(&active, &skipped[bit]).unwrap());
        }
        let mut inc = number::<8>(0);
        inc[0] = digit.clone();
        skipped = add(g, &skipped, &inc);
    }
    // Eight bits cover even the all-ones input. Check the full sum before
    // relying on its bound to omit unreachable switches.
    for (a, b) in skipped.iter().zip(number::<8>(SUM as u64)) {
        checks.push(g.xor(a, &b).unwrap());
    }
    let mut switches = Vec::new();
    for bit in 0..7 {
        let d = 1 << bit;
        // At this stage a zero of rank r with x ones before it is at
        // r + d * floor(x/d). Only odd multiples of d can move. There
        // are HASHES possible ranks. Use the union in ascending order.
        let mut sources = [false; CHAINS];
        for start in (d..=SUM).step_by(2 * d) {
            sources[start..start + HASHES].fill(true);
        }
        let flags: Vec<_> = rows.iter_mut().map(|r| r.pop().unwrap()).collect();
        for (i, possible) in sources.iter().enumerate() {
            if *possible {
                conditional_swap(g, rows, i - d, d, &flags[i]);
                switches.push((i - d, d, flags[i].clone()));
            }
        }
    }
    switches
}

fn restore(g: &mut Builder, rows: &mut [Bits], switches: Vec<Switch>) {
    for (i, d, flag) in switches.into_iter().rev() {
        conditional_swap(g, rows, i, d, &flag);
    }
}

impl Hashes {
    fn compact_wots(
        &self,
        profile: Candidate,
        g: &mut Builder,
        pos: &Position,
        seed: &[Wire],
        message: &[Wire],
        sig: &[Wire],
        checks: &mut Bits,
    ) -> Bits {
        let addr = pos.address(0, 0, &number(0));
        let digit_address = if profile.short() {
            assert!(addr[14 * 8..]
                .iter()
                .all(|b| b.constant_value() == Some(false)));
            &addr[..14 * 8]
        } else {
            &addr[..]
        };
        let block = [seed, digit_address, message, &sig[..32]].concat();
        assert_eq!(block.len(), if profile.short() { 58 * 8 } else { 66 * 8 });
        let digits = hash(g, initial::<32>(b"ZPQWOTv1"), 0, &block);
        let (chains, trailing) = sig[32..].as_chunks::<NODE>();
        assert!(trailing.is_empty());
        let mut rows: Vec<_> = chains.iter().map(|chain| chain.to_vec()).collect();
        // The private witness may supply values in slot order. Derive
        // the original chain addresses and the entire inverse permutation
        // inside the circuit. Every signature element is used exactly once.
        let packed = g.folds_constants();
        let mut tags = if packed {
            vec![vec![]; CHAINS]
        } else {
            std::mem::take(&mut rows)
        };
        let switches = compact(g, &digits, &mut tags, checks);
        if !packed {
            rows = tags.iter().map(|r| r[..NODE].to_vec()).collect();
        }
        for i in 0..HASHES {
            let mut address = addr.clone();
            let start = tags[i].len() - 8;
            address[17 * 8..18 * 8].clone_from_slice(&tags[i][start..]);
            rows[i] = self.node(g, address, &rows[i]);
        }
        restore(g, &mut rows, switches);
        self.node(g, pos.address(1, 0, &number(0)), &rows.concat())
    }
}

#[derive(Clone, Copy, Debug)]
enum Candidate {
    Short,
}
impl Candidate {
    fn short(self) -> bool {
        matches!(self, Self::Short)
    }
    fn heights(self) -> [usize; 2] {
        if self.short() {
            [9, 10]
        } else {
            [11, 16]
        }
    }
    fn fors_bytes(self) -> usize {
        (if self.short() { 20 } else { 21 }) * 11 * 20
    }
    fn signature_size(self) -> usize {
        20 + self.fors_bytes() + 2 * (4 + CHAINS * 20) + self.heights().iter().sum::<usize>() * 20
    }
    fn signature(self, g: &mut Builder, tx: &[Wire], pk: &[Wire], sig: &[Wire]) -> Wire {
        let heights = self.heights();
        let (seed, root) = pk.split_at(NODE);
        let (r, rest) = sig.split_at(NODE);
        let digest = message_digest(g, &tx, &pk, r);
        let mut index = extract(&digest, 210, heights.iter().sum());
        let hashes = Hashes {
            short: seeded(g, seed),
            long: seeded(g, seed),
        };
        let (fors, mut rest) = rest.split_at(8 * self.fors_bytes());
        let mut node = hashes.fors(g, &Position::new(0, &index, heights[0]), &digest, fors);
        let mut checks = Vec::new();
        if self.short() {
            // Feed all ten bits into the same OR as the root and WOTS failures.
            checks.extend(extract(&digest, 200, 10).into_iter().take(10));
        }
        for (layer, height) in heights.into_iter().enumerate() {
            let pos = Position::new(layer as u8, &index, height);
            let (wots, tail) = rest.split_at(32 + CHAINS * NODE);
            let (path, remaining) = tail.split_at(height * NODE);
            rest = remaining;
            let leaf = hashes.compact_wots(self, g, &pos, seed, &node, wots, &mut checks);
            node = hashes.path(g, &pos, &pos.leaf, leaf, path, 2);
            index = pos.tree;
        }
        assert!(rest.is_empty());
        finish(g, checks, &node, root)
    }
}

const REG: &[u8; 16] = b"IWTestBonsaiReg1";
const REGION: &str = "Bonsai bindings";
struct Joined {
    base: IronwoodJoinSplit<true>,
}

impl Circuit<Fp> for Joined {
    type Config = (Config, Column<Advice>);
    type FloorPlanner = SimpleFloorPlanner;
    fn without_witnesses(&self) -> Self {
        Self {
            base: self.base.without_witnesses(),
        }
    }
    fn configure(meta: &mut ConstraintSystem<Fp>) -> Self::Config {
        let cfg = Config::configure::<true>(meta);
        let col = meta.advice_column();
        meta.enable_equality(col);
        meta.require_binary_binding(col);
        (cfg, col)
    }
    fn synthesize(
        &self,
        (cfg, col): Self::Config,
        mut layouter: impl Layouter<Fp>,
    ) -> Result<(), Error> {
        let tx = cfg.sighash;
        self.base
            .synthesize(cfg, layouter.namespace(|| "recovery"))?;
        layouter.assign_region(
            || REGION,
            |mut region| {
                for i in 0..4 {
                    region.assign_advice_from_instance(
                        || "digest or fixture registration",
                        tx,
                        i,
                        col,
                        i,
                    )?;
                }
                region.assign_advice_from_constant(|| "signature accepted", col, 4, Fp::ZERO)?;
                Ok(())
            },
        )
    }
}

/// Compile the joint key. Also return the binary slots of the Recovery
/// circuit, the signature check and the registration tag, in that order.
fn compile(joined: &Joined) -> (RecoveryKey, [usize; 3]) {
    let mut cells: Vec<CellAddress> = vec![];
    CircuitLayout::from_circuit(ROW_LOG, joined, |_, name, cell| {
        if name == REGION {
            cells.push(cell)
        }
    })
    .unwrap();
    cells.sort_unstable_by_key(|p| p.1);
    assert_eq!(cells.len(), 5);
    let layout = layout::Layout::from_circuit(&joined.base).unwrap();
    let mut parts = [0; 3];
    let (binary, recipe) = binary::compile_with(
        Builder::new()
            .with_constant_folding()
            .with_aligned_projection(),
        layout.leaves,
        layout.roots,
        &layout.hashes,
        RECOVERY_HASH_WORD_BUDGETS,
        |g, sk| {
            assert_eq!(sk.len(), 256);
            let start = g.bit_count();
            let mut inputs =
                |size: usize| (0..size).map(|_| g.input()).collect::<Result<Bits, _>>();
            let tx = inputs(256)?;
            let pk = inputs(320)?;
            let sig = inputs(8 * Candidate::Short.signature_size())?;
            for (cell, limb) in cells[..2].iter().zip(tx.chunks_exact(128)) {
                g.bind(*cell, limb)?;
            }
            blake2::COUNTS.set([0; 2]);
            let invalid = Candidate::Short.signature(g, &tx, &pk, &sig);
            g.bind(cells[4], &[invalid])?;
            let end = g.bit_count();
            assert_eq!(blake2::COUNTS.get(), [364, 59]);
            // External expected tag is fixed independently of the proof at fixture setup.
            // This benchmark has no authenticated enrollment tree or privacy mechanism.
            let digest = hash(g, initial::<64>(REG), 0, &[sk, &pk].concat());
            let tag = digest[..256]
                .iter()
                .map(|b| g.assign(b.clone(), None))
                .collect::<Result<Bits, _>>()?;
            for (cell, limb) in cells[2..4].iter().zip(tag.chunks_exact(128)) {
                g.bind(*cell, limb)?;
            }
            assert_eq!(blake2::COUNTS.get(), [364, 60]);
            parts = [start, end - start, g.bit_count() - end];
            Ok(tx.len() + pk.len() + sig.len())
        },
    )
    .unwrap();
    let mut columns = instance_columns();
    columns[SIGHASH_COLUMN].extend(vec![InstanceValue::Unsigned(128); 2]);
    let key = HinokiKey::from_circuit_with_separated_binary(
        ROW_LOG,
        joined,
        b"Ironwood test only recovery plus Bonsai 423 v1",
        Some(InstanceShape::new(columns)),
        binary,
        PROFILE,
    )
    .unwrap();
    (RecoveryKey { key, recipe }, parts)
}

fn public(base: &IronwoodJoinSplit<true>, pk: &[u8]) -> Vec<Fp> {
    let pre = preimages::capture(base).unwrap();
    let tag = blake2b_simd::Params::new()
        .personal(REG)
        .hash_length(64)
        .to_state()
        .update(&pre[0][..32])
        .update(pk)
        .finalize();
    tag.as_bytes()[..32]
        .chunks_exact(16)
        .map(|word| Fp::from_u128(u128::from_le_bytes(word.try_into().unwrap())))
        .collect()
}

fn prove(
    k: &RecoveryKey,
    j: &Joined,
    ins: &[Vec<Fp>],
    tx: &[u8],
    pk: &[u8],
    sig: &[u8],
) -> Result<HinokiProof, String> {
    let cols = instance_refs(ins);
    assert!(k.check_instance(&cols));
    let mut w = witness_inputs(&k.recipe, &j.base, &paths(&j.base)?)?;
    w.extend(
        tx.iter()
            .chain(pk)
            .chain(sig)
            .flat_map(|&v| (0..8).map(move |i| v >> i & 1 != 0)),
    );
    k.key.prove_circuit_with_binary(j, &cols, &w)
}
fn verify(k: &RecoveryKey, ins: &[Vec<Fp>], proof: &[u8]) -> bool {
    k.decode_proof(ins, proof)
        .is_some_and(|p| k.verify_instances(ins, &p))
}

/// The output of `scripts/packed_vectors.py Short 3`: a public key, three
/// valid (sighash, signature) records and a fourth signature over the third
/// sighash that is valid except for its tree index.
const RECORDS: &[u8] = include_bytes!("joined/bonsai.bin");

#[test]
#[ignore = "compiles the full joint key and proves it"]
fn joint_proof_round_trip() {
    let (pk, records) = RECORDS.split_at(40);
    let stride = 32 + Candidate::Short.signature_size();
    assert_eq!(records.len(), 4 * stride);
    let (raw, mut instance) = join_split_fixture();
    let j = Joined {
        base: raw.with_blake2b::<true>(),
    };
    let registration = public(&j.base, pk);
    let (key, parts) = compile(&j);
    assert_eq!(parts, [1_301_396, 7_821_630, 31_763]);

    let mut statement = |record: &[u8]| {
        let (tx, sig) = record.split_at(32);
        instance.sighash = tx.try_into().unwrap();
        let mut ins = instance.to_halo2_instance();
        ins[SIGHASH_COLUMN].extend_from_slice(&registration);
        (ins, tx.to_vec(), sig.to_vec())
    };
    let (ins, tx, sig) = statement(&records[..stride]);
    let proof = prove(&key, &j, &ins, &tx, pk, &sig).unwrap().to_bytes();
    assert!(verify(&key, &ins, &proof));
    assert!(!verify(&key, &ins, &proof[..proof.len() - 1]));
    let mut flipped = proof.clone();
    flipped[proof.len() / 2] ^= 1;
    assert!(!verify(&key, &ins, &flipped));
    let mut wrong = ins.clone();
    *wrong[SIGHASH_COLUMN].last_mut().unwrap() += Fp::ONE;
    assert!(!verify(&key, &wrong, &proof));

    // A signature with the wrong tree index has no accepting proof.
    let (ins, tx, sig) = statement(&records[3 * stride..]);
    assert!(prove(&key, &j, &ins, &tx, pk, &sig).is_err());
}
