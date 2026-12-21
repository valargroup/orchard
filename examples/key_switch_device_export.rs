//! Writes the key switch authorization statement in the form a Keystone proves it:
//! `ksa_key_split.zst` (the low-memory prover's key without its binary schedule's
//! frames, zstd) and `ksa_frames.bin` (those frames), for the Keystone's SD card.
//! It also writes `ksa_reference.bin`: made-up inputs with the public columns,
//! BLAKE2b input bits and advice tape the host computes for them, so a device's
//! own witness synthesis can be checked on a host against this one.
//!
//! A proof from the tape is checked to verify.

use ff::PrimeField;
use orchard::{
    circuit::{
        KeyCommitment, KeyCommitmentExtra, KeyCommitmentTrapdoor, KeySwitchAuthDeviceKey,
        KeySwitchAuthKey,
    },
    keys::{FullViewingKey, SpendingKey},
};

fn main() {
    let out = std::path::PathBuf::from(
        std::env::args()
            .nth(1)
            .expect("usage: key_switch_device_export <dir>"),
    );
    // Made-up inputs: any spending key, Bonsai key digest and message do.
    let sk = SpendingKey::from_bytes([0x17; 32]).expect("a valid spending key");
    let extra = KeyCommitmentExtra::from_bytes([0x2a; 32]);
    let trapdoor = KeyCommitmentTrapdoor::from_spending_key(&sk);
    let message = [0x5c; 32];

    let device = KeySwitchAuthDeviceKey::new().expect("device key");
    let (instance, bits, tape) = device
        .tape(&sk, &extra, &trapdoor, &message)
        .expect("advice tape");
    let proof = device
        .prove_with_tape((instance.clone(), bits.clone(), tape.clone()))
        .expect("tape proof");
    let commitment = KeyCommitment::derive(&FullViewingKey::from(&sk), &extra, &trapdoor);
    let stock = KeySwitchAuthKey::new().expect("key");
    assert!(
        stock.verify(&commitment, &message, &proof),
        "the tape proof verifies"
    );

    let reprs = |values: &[pasta_curves::Fp]| -> Vec<[u8; 32]> {
        values.iter().map(|value| value.to_repr()).collect()
    };
    let instance: Vec<_> = instance.iter().map(|column| reprs(column)).collect();
    let reference = postcard::to_allocvec(&(
        *sk.to_bytes(),
        extra.to_bytes(),
        trapdoor.to_bytes(),
        message,
        instance,
        bits,
        reprs(&tape),
    ))
    .expect("reference serializes");
    let (key, frames) = device.into_split();
    let packed = zstd::bulk::compress(&key, 19).expect("zstd");
    std::fs::write(out.join("ksa_key_split.zst"), &packed).unwrap();
    std::fs::write(out.join("ksa_frames.bin"), &frames).unwrap();
    std::fs::write(out.join("ksa_reference.bin"), &reference).unwrap();
    println!(
        "key {} bytes ({} zstd), frames {} bytes, tape {} values, proof {} bytes",
        key.len(),
        packed.len(),
        frames.len(),
        tape.len(),
        proof.as_bytes().len(),
    );
}
