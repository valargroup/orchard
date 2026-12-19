//! Sizing probe: BLAKE2s over binary wires. It prices a recovery tree
//! hashed with BLAKE2s instead of BLAKE3. The add and mix
//! steps repeat halo2's shared ARX gadget (`utilities::binary_arx`, which is
//! crate-private), so both hashes are counted the same way. A native twin
//! lets the membership witnesses match when the tree hash is swapped.

use core::array;

use halo2_proofs::plonk::hinoki::{BinaryCircuitBuilder, BinaryWire};

/// A 32-bit word, least significant bit first.
pub(in crate::circuit::recovery) type Word = [BinaryWire; 32];

const IV: [u32; 8] = [
    0x6A09_E667,
    0xBB67_AE85,
    0x3C6E_F372,
    0xA54F_F53A,
    0x510E_527F,
    0x9B05_688C,
    0x1F83_D9AB,
    0x5BE0_CD19,
];
const SIGMA: [[usize; 16]; 10] = [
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
const ROTATIONS: [u32; 4] = [16, 12, 8, 7];
/// Parameter word 0 of unkeyed, sequential BLAKE2s with a 32-byte digest.
const PARAMETERS: u32 = 0x0101_0020;

/// Whether `RECOVERY_TREE_HASH=blake2s` swaps the recovery tree's hash, in
/// the circuit and in the native tree alike.
pub(in crate::circuit::recovery) fn swapped() -> bool {
    std::env::var("RECOVERY_TREE_HASH").as_deref() == Ok("blake2s")
}

/// The eight-byte personalization of a tree level under the swap.
pub(in crate::circuit::recovery) fn node_personal(level: usize) -> [u8; 8] {
    let mut personal = *b"ZRcN\0\0\0\0";
    personal[4..].copy_from_slice(&(level as u32).to_le_bytes());
    personal
}

/// The personalization of a recovery leaf under the swap.
pub(in crate::circuit::recovery) const LEAF_PERSONAL: [u8; 8] = *b"ZRcLeaf\0";

/// The chaining value of unkeyed BLAKE2s-256 before its first block.
fn native_initial(personal: &[u8; 8]) -> [u32; 8] {
    let mut h = IV;
    h[0] ^= PARAMETERS;
    h[6] ^= u32::from_le_bytes([personal[0], personal[1], personal[2], personal[3]]);
    h[7] ^= u32::from_le_bytes([personal[4], personal[5], personal[6], personal[7]]);
    h
}

/// One native BLAKE2s compression. `count` is the byte count after this block.
fn native_compress(h: &mut [u32; 8], block: &[u8; 64], count: u64, last: bool) {
    let m: [u32; 16] = array::from_fn(|i| {
        u32::from_le_bytes([block[4 * i], block[4 * i + 1], block[4 * i + 2], block[4 * i + 3]])
    });
    let mut v: [u32; 16] = array::from_fn(|i| if i < 8 { h[i] } else { IV[i - 8] });
    v[12] ^= count as u32;
    v[13] ^= (count >> 32) as u32;
    if last {
        v[14] = !v[14];
    }
    for order in SIGMA {
        for (lane, [a, b, c, d]) in LANES.into_iter().enumerate() {
            v[a] = v[a].wrapping_add(v[b]).wrapping_add(m[order[2 * lane]]);
            v[d] = (v[d] ^ v[a]).rotate_right(ROTATIONS[0]);
            v[c] = v[c].wrapping_add(v[d]);
            v[b] = (v[b] ^ v[c]).rotate_right(ROTATIONS[1]);
            v[a] = v[a].wrapping_add(v[b]).wrapping_add(m[order[2 * lane + 1]]);
            v[d] = (v[d] ^ v[a]).rotate_right(ROTATIONS[2]);
            v[c] = v[c].wrapping_add(v[d]);
            v[b] = (v[b] ^ v[c]).rotate_right(ROTATIONS[3]);
        }
    }
    for i in 0..8 {
        h[i] ^= v[i] ^ v[i + 8];
    }
}

/// Native BLAKE2s-256 of exactly one 64-byte block, as [`hash_block`] computes it.
pub(in crate::circuit::recovery) fn native_block(personal: &[u8; 8], block: &[u8; 64]) -> [u8; 32] {
    let mut h = native_initial(personal);
    native_compress(&mut h, block, 64, true);
    let mut digest = [0; 32];
    for (bytes, word) in digest.chunks_exact_mut(4).zip(h) {
        bytes.copy_from_slice(&word.to_le_bytes());
    }
    digest
}

fn constant(value: u32) -> Word {
    array::from_fn(|bit| BinaryWire::constant(value >> bit & 1 != 0))
}

fn try_word(mut bit: impl FnMut(usize) -> Result<BinaryWire, &'static str>) -> Result<Word, &'static str> {
    let mut word = array::from_fn(|_| BinaryWire::default());
    for (i, output) in word.iter_mut().enumerate() {
        *output = bit(i)?;
    }
    Ok(word)
}

fn xor_rotated_right(a: &Word, b: &Word, amount: u32) -> Result<Word, &'static str> {
    try_word(|i| {
        let source = (i + amount as usize) % 32;
        a[source].clone().xor(&b[source])
    })
}

fn is_zero(word: &Word) -> bool {
    word.iter().all(|bit| bit.constant_value() == Some(false))
}

/// The majority bit of three wires, as one product slot unless two are constant.
fn carry(g: &mut BinaryCircuitBuilder, a: &BinaryWire, b: &BinaryWire, c: &BinaryWire) -> Result<BinaryWire, &'static str> {
    if g.folds_constants() {
        let fixed = |x, y, remaining: &BinaryWire| if x == y { BinaryWire::constant(x) } else { remaining.clone() };
        match (a.constant_value(), b.constant_value(), c.constant_value()) {
            (Some(x), Some(y), _) => return Ok(fixed(x, y, c)),
            (Some(x), _, Some(y)) => return Ok(fixed(x, y, b)),
            (_, Some(x), Some(y)) => return Ok(fixed(x, y, a)),
            _ => {}
        }
    }
    g.assign(a.clone(), Some([a.clone().xor(b)?, a.clone().xor(c)?]))
}

/// A wrapping sum of two words: a word addition if the budget allows, else a ripple adder.
fn add(g: &mut BinaryCircuitBuilder, a: &Word, b: &Word) -> Result<Word, &'static str> {
    if g.folds_constants() {
        if is_zero(a) {
            return Ok(b.clone());
        }
        if is_zero(b) {
            return Ok(a.clone());
        }
    }
    if g.use_word_addition(2) {
        return g.add_words(&[a, b]);
    }
    let mut carry_in = BinaryWire::default();
    try_word(|i| {
        let sum = a[i].clone().xor(&b[i])?.xor(&carry_in)?;
        if i + 1 < 32 {
            carry_in = carry(g, &carry_in, &a[i], &b[i])?;
        }
        g.derive(sum)
    })
}

/// A wrapping sum of three words: a word addition if the budget allows, else carry-save then ripple.
fn add_three(g: &mut BinaryCircuitBuilder, a: &Word, b: &Word, c: &Word) -> Result<Word, &'static str> {
    if g.folds_constants() {
        if is_zero(a) {
            return add(g, b, c);
        }
        if is_zero(b) {
            return add(g, a, c);
        }
        if is_zero(c) {
            return add(g, a, b);
        }
    }
    if g.use_word_addition(3) {
        return g.add_words(&[a, b, c]);
    }
    let parity = try_word(|i| a[i].clone().xor(&b[i])?.xor(&c[i]))?;
    let shifted = try_word(|i| {
        if i == 0 {
            Ok(BinaryWire::default())
        } else {
            carry(g, &a[i - 1], &b[i - 1], &c[i - 1])
        }
    })?;
    add(g, &parity, &shifted)
}

/// One BLAKE2s compression of sixteen message words into the chaining value
/// `h`. `count` is the byte count after this block, and `last` marks the
/// final block. The eight output words are committed to slots.
pub(in crate::circuit::recovery) fn compress(
    g: &mut BinaryCircuitBuilder,
    h: &[Word; 8],
    block: &[Word; 16],
    count: u64,
    last: bool,
) -> Result<[Word; 8], &'static str> {
    let mut v: [Word; 16] = array::from_fn(|i| if i < 8 { h[i].clone() } else { constant(IV[i - 8]) });
    v[12] = xor_rotated_right(&v[12], &constant(count as u32), 0)?;
    v[13] = xor_rotated_right(&v[13], &constant((count >> 32) as u32), 0)?;
    if last {
        v[14] = xor_rotated_right(&v[14], &constant(u32::MAX), 0)?;
    }
    for order in SIGMA {
        for (lane, [a, b, c, d]) in LANES.into_iter().enumerate() {
            v[a] = add_three(g, &v[a], &v[b], &block[order[2 * lane]])?;
            v[d] = xor_rotated_right(&v[d], &v[a], ROTATIONS[0])?;
            v[c] = add(g, &v[c], &v[d])?;
            v[b] = xor_rotated_right(&v[b], &v[c], ROTATIONS[1])?;
            v[a] = add_three(g, &v[a], &v[b], &block[order[2 * lane + 1]])?;
            v[d] = xor_rotated_right(&v[d], &v[a], ROTATIONS[2])?;
            v[c] = add(g, &v[c], &v[d])?;
            v[b] = xor_rotated_right(&v[b], &v[c], ROTATIONS[3])?;
        }
    }
    let mut out = array::from_fn(|_| constant(0));
    for (i, word) in out.iter_mut().enumerate() {
        let mixed = xor_rotated_right(&xor_rotated_right(&h[i], &v[i], 0)?, &v[i + 8], 0)?;
        *word = try_word(|bit| g.assign(mixed[bit].clone(), None))?;
    }
    Ok(out)
}

/// The constant chaining value of unkeyed BLAKE2s-256 under `personal`.
pub(in crate::circuit::recovery) fn initial(personal: &[u8; 8]) -> [Word; 8] {
    native_initial(personal).map(constant)
}

/// BLAKE2s-256 of exactly one 64-byte block: one compression.
pub(in crate::circuit::recovery) fn hash_block(
    g: &mut BinaryCircuitBuilder,
    personal: &[u8; 8],
    block: &[Word; 16],
) -> Result<[Word; 8], &'static str> {
    compress(g, &initial(personal), block, 64, true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    fn input_block(g: &mut BinaryCircuitBuilder) -> [Word; 16] {
        array::from_fn(|_| array::from_fn(|_| g.input().unwrap()))
    }

    fn bits(bytes: &[u8]) -> impl Iterator<Item = bool> + '_ {
        bytes.iter().flat_map(|&byte| (0..8).map(move |i| byte >> i & 1 != 0))
    }

    fn digest_bytes(g: BinaryCircuitBuilder, digest: &[Word; 8], input: &[bool]) -> Vec<u8> {
        let slots: Vec<_> = digest.iter().flatten().map(|bit| g.wire_index(bit).unwrap()).collect();
        let values = g.build().evaluate(input).unwrap();
        slots
            .chunks_exact(8)
            .map(|byte| byte.iter().enumerate().fold(0u8, |v, (i, &slot)| v | u8::from(values[slot]) << i))
            .collect()
    }

    /// Reference digests are from Python's `hashlib.blake2s(..., person=b"ZcashKT1")`.
    #[test]
    fn matches_reference_blake2s() {
        let one: [u8; 64] = array::from_fn(|i| (i as u8).wrapping_mul(7));
        let expected_one = [
            0x71, 0x83, 0x39, 0xa6, 0x72, 0xcb, 0xf2, 0x8d, 0x3a, 0x09, 0x3e, 0x0e, 0xb4, 0xdd, 0x35, 0xd1, 0xa9,
            0x22, 0x2b, 0x06, 0xd4, 0x40, 0xa1, 0xdc, 0x3b, 0xfc, 0x2d, 0x45, 0x6f, 0x25, 0xe1, 0x49,
        ];
        assert_eq!(native_block(b"ZcashKT1", &one), expected_one);
        for budget in [0, usize::MAX] {
            let mut g = BinaryCircuitBuilder::new().with_constant_folding().with_word_additions(budget, budget);
            let block = input_block(&mut g);
            let digest = hash_block(&mut g, b"ZcashKT1", &block).unwrap();
            let input: Vec<_> = bits(&one).collect();
            assert_eq!(digest_bytes(g, &digest, &input), expected_one);
        }

        // A full first block, then 62 bytes in the final block.
        let first: [u8; 64] = array::from_fn(|i| (i as u8).wrapping_mul(5).wrapping_add(1));
        let mut second = [0u8; 64];
        for (i, byte) in second.iter_mut().take(62).enumerate() {
            *byte = (i as u8).wrapping_mul(3).wrapping_add(2);
        }
        let expected_two = [
            0x93, 0x2c, 0x6d, 0xe3, 0xf2, 0x0b, 0x4e, 0x16, 0xd9, 0x2d, 0xa2, 0x7e, 0x0b, 0xf4, 0x53, 0x99, 0x0a,
            0x09, 0x99, 0x3a, 0xd7, 0x98, 0x47, 0xee, 0x5d, 0x06, 0x22, 0x20, 0x07, 0xb6, 0xf0, 0x44,
        ];
        let mut g = BinaryCircuitBuilder::new().with_constant_folding();
        let blocks = [input_block(&mut g), input_block(&mut g)];
        let state = compress(&mut g, &initial(b"ZcashKT1"), &blocks[0], 64, false).unwrap();
        let digest = compress(&mut g, &state, &blocks[1], 126, true).unwrap();
        let input: Vec<_> = bits(&first).chain(bits(&second)).collect();
        assert_eq!(digest_bytes(g, &digest, &input), expected_two);
    }
}
