//! Write the key-binding statement in the form the Keystone bench prover reads:
//! `binding_key_split.zst` (the device key without its binary schedule's
//! frames, zstd), `binding_frames.bin` (those frames) and `binding_witness.bin`
//! (the transcript domain, public inputs, binary inputs, advice tape,
//! randomness seed, and the length and BLAKE3 hash of the proof that seed must
//! give).
//!
//! The proof is made from the tape and checked to be byte-identical to the
//! stock prover's and accepted by the unmodified verifier.

use halo2_proofs::plonk::hinoki::FIXED_RANDOMNESS;
use orchard::circuit::KeyBindingBenchmarkFixture;

fn main() {
    let out = std::path::PathBuf::from(
        std::env::args()
            .nth(1)
            .expect("usage: hinoki_device_export <dir>"),
    );
    let seed = [0x17; 32];
    let fixture = KeyBindingBenchmarkFixture::build();
    *FIXED_RANDOMNESS.lock().unwrap() = Some((seed, 0));
    let stock = fixture.prove().expect("stock proof").to_bytes();
    assert!(
        fixture.decode_and_verify(&stock),
        "the stock proof verifies"
    );

    let mut device = fixture.lowmem_prover();
    let (key, instances, bits, tape) = device.device_inputs().expect("advice tape");
    let domain = key.domain().to_vec();
    let bits = bits.to_vec();
    let witness = postcard::to_allocvec(&(
        domain,
        instances,
        bits,
        tape.clone(),
        seed,
        stock.len() as u32,
        *blake3::hash(&stock).as_bytes(),
    ))
    .expect("witness serializes");

    *FIXED_RANDOMNESS.lock().unwrap() = Some((seed, 0));
    let proof = device
        .prove_with_tape(tape.clone())
        .expect("proof from the tape");
    assert!(
        proof == stock,
        "the tape proof matches the stock proof byte for byte"
    );

    let (key_bytes, frames) = device.split_device_key();
    let packed = zstd::bulk::compress(&key_bytes, 19).expect("zstd");
    std::fs::write(out.join("binding_key_split.zst"), &packed).unwrap();
    std::fs::write(out.join("binding_frames.bin"), &frames).unwrap();
    std::fs::write(out.join("binding_witness.bin"), &witness).unwrap();
    println!(
        "key {} bytes ({} zstd), frames {} bytes, tape {} values, witness file {} bytes, proof {} bytes blake3 {}",
        key_bytes.len(),
        packed.len(),
        frames.len(),
        tape.len(),
        witness.len(),
        stock.len(),
        blake3::hash(&stock)
    );
}
