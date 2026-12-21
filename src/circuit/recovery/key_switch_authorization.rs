#![doc = include_str!("key_switch_authorization.md")]

use alloc::{string::String, vec, vec::Vec};
use core::fmt;

use ff::PrimeField;
use halo2_gadgets::{
    blake2b::{
        binary::{message_bits, CapturedHash, CapturedHashes},
        Blake2bConfig, Blake2bHasher, DIGEST_WORDS,
    },
    ecc::chip::CompleteCurveConfig,
    utilities::reduction::ReductionConfig,
};
use halo2_proofs::{
    circuit::{Layouter, SimpleFloorPlanner, Value},
    plonk::{
        hinoki::{
            BinaryCircuit, BinaryCircuitBuilder, HinokiKey, HinokiProof, InstanceShape,
            InstanceValue, OpeningProfile,
        },
        Circuit, Column, ConstraintSystem, Error, Instance as InstanceColumn,
    },
};

use super::{
    keys::{legacy_key_limbs, spend_validating_key_x},
    prf_expand::{prf_expand, ASK_DOMAIN, LEGACY_RIVK_DOMAIN, NK_DOMAIN},
    Fp, FIELD_BYTES, KEY_BYTES,
};
pub use crate::hardware_wallet::{KeyCommitment, KeyCommitmentExtra, KeyCommitmentTrapdoor};
use crate::{
    hardware_wallet::{commitment_preimage, COMMITMENT_DOMAIN, KEY_COMMITMENT_EXTRA_BYTES},
    keys::{FullViewingKey, SpendingKey},
    note::PRF_EXPAND_PERSONALIZATION,
};

/// Separates this statement's Hinoki transcripts from the JoinSplit's. It keeps the
/// statement's earlier name until it is assigned, since it feeds the key digest.
const TRANSCRIPT_DOMAIN: &[u8] = b"zcash/ironwood-key-binding/native-pallas/v1";
/// Pins everything verification takes from the key: the transcript domain, the
/// compiled relation with its binary bindings, the witness grid and `PROFILE`.
const KEY_DIGEST: &[u8] =
    include_bytes!("../../circuit_data/circuit_description_ironwood_key_switch_authorization");

/// The byte length of the message that a key switch authorization proof signs.
const KEY_SWITCH_AUTH_MESSAGE_BYTES: usize = 32;
const COMMITMENT_WORD_BYTES: usize = size_of::<u64>();
const MESSAGE_WORD_BYTES: usize = size_of::<u128>();
const MESSAGE_WORDS: usize = KEY_SWITCH_AUTH_MESSAGE_BYTES / MESSAGE_WORD_BYTES;
/// The byte length of the raw full viewing key encoding: `ak`, `nk` and
/// `rivk_ext`, one field encoding each.
const FVK_BYTES: usize = 3 * FIELD_BYTES;
/// The byte length of a `PRF^expand` domain separator.
const DOMAIN_BYTES: usize = size_of::<u8>();

// The public inputs, by instance column. `configure` creates them in this order.
const COMMITMENT_COLUMN: usize = 0;
const MESSAGE_COLUMN: usize = 1;
const INSTANCE_COLUMNS: usize = 2;

/// The byte lengths of the BLAKE2b calls, in synthesis order: the key derivations
/// of `ask`, `nk` and `rivk_ext`, each `sk || domain`, and then the commitment.
const PREIMAGE_BYTES: [usize; 4] = [
    KEY_BYTES + DOMAIN_BYTES,
    KEY_BYTES + DOMAIN_BYTES,
    KEY_BYTES + DOMAIN_BYTES,
    KEY_BYTES + DOMAIN_BYTES + FVK_BYTES + KEY_COMMITMENT_EXTRA_BYTES,
];
/// Checks every three-operand word addition of the BLAKE2b compressions in the
/// Pallas relation rather than as bit adders. The JoinSplit caps them to leave
/// room for its proof masks. This statement's four hashes need no cap.
const WORD_ADDITIONS: usize = usize::MAX;
/// Rows of the witness grid. 2^14 rows of 64 columns take about half the field
/// products of 2^16 rows of 16, and the witness does not fit 2^12.
const ROW_LOG: u32 = 14;
/// The opening profile that the hardware wallet proves with: inverse rates 16 and
/// 128, a second fold of 3, Johnson slacks 2^-12 and 2^-11 and 13 bits of query
/// grinding. The security section of the module documentation compares it with
/// the JoinSplit's.
const PROFILE: OpeningProfile<'static> = OpeningProfile {
    ladder: "beep-mask-pallas-compact:4-7~12-11",
    recursive_k: 3,
    query_grinding: 13,
    row_log: Some(ROW_LOG as usize),
    final_log: 0,
};

/// An encoded key switch authorization proof.
#[derive(Clone, PartialEq, Eq)]
pub struct KeySwitchAuthProof(Vec<u8>);

impl fmt::Debug for KeySwitchAuthProof {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if f.alternate() {
            f.debug_tuple("KeySwitchAuthProof").field(&self.0).finish()
        } else {
            // By default, only show the proof length, as `orchard::Proof` does.
            f.debug_tuple("KeySwitchAuthProof")
                .field(&format_args!("{} bytes", self.0.len()))
                .finish()
        }
    }
}

impl KeySwitchAuthProof {
    /// Wraps an encoded proof. [`KeySwitchAuthKey::verify`] rejects one that does
    /// not decode.
    pub fn from_bytes(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    /// Returns the encoded proof.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// The compiled key switch authorization statement, shared by provers and verifiers.
///
/// Experimental: the commitment's domain byte and the transcript domain are
/// placeholders until assigned, and Hinoki's complete soundness and
/// zero-knowledge analyses are still open.
pub struct KeySwitchAuthKey {
    key: HinokiKey,
}

impl fmt::Debug for KeySwitchAuthKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeySwitchAuthKey").finish_non_exhaustive()
    }
}

impl KeySwitchAuthKey {
    /// Compiles the statement and checks it against the pinned key digest, so a
    /// prover and a verifier agree on the relation and its opening profile.
    pub fn new() -> Result<Self, String> {
        let key = compile(PROFILE)?;
        if key.key_digest() != KEY_DIGEST {
            return Err(
                "compiled key switch authorization key differs from the pinned digest".into(),
            );
        }
        Ok(Self { key })
    }

    /// Proves knowledge of `sk` such that its keys and `extra` open
    /// `KeyCommitment::derive(&FullViewingKey::from(sk), extra, trapdoor)`, signing
    /// `message`.
    pub fn prove(
        &self,
        sk: &SpendingKey,
        extra: &KeyCommitmentExtra,
        trapdoor: &KeyCommitmentTrapdoor,
        message: &[u8; KEY_SWITCH_AUTH_MESSAGE_BYTES],
    ) -> Result<KeySwitchAuthProof, String> {
        let fvk = FullViewingKey::from(sk);
        let commitment = KeyCommitment::derive(&fvk, extra, trapdoor);
        self.prove_with_preimages(
            &KeySwitchAuth::new(sk, extra, trapdoor),
            &preimages(sk, &fvk, extra, trapdoor),
            &instance(&commitment, message),
        )
        .map(|proof| KeySwitchAuthProof(proof.to_bytes()))
    }

    /// Returns whether `proof` shows knowledge of a spending key whose keys, with
    /// some `extra`, open `commitment`, and signs `message`.
    pub fn verify(
        &self,
        commitment: &KeyCommitment,
        message: &[u8; KEY_SWITCH_AUTH_MESSAGE_BYTES],
        proof: &KeySwitchAuthProof,
    ) -> bool {
        self.verify_instance(&instance(commitment, message), proof.as_bytes())
    }

    /// Proves with `preimages` as the binary trace's BLAKE2b inputs.
    fn prove_with_preimages(
        &self,
        circuit: &KeySwitchAuth,
        preimages: &[Vec<u8>],
        instance: &[Vec<Fp>],
    ) -> Result<HinokiProof, String> {
        let bits: Vec<bool> = preimages
            .iter()
            .flat_map(|preimage| message_bits(preimage))
            .collect();
        self.key
            .prove_circuit_with_binary(circuit, &instance_refs(instance), &bits)
    }

    /// Decodes `bytes` and verifies it against public columns, which need not have
    /// the statement's shape.
    fn verify_instance(&self, instance: &[Vec<Fp>], bytes: &[u8]) -> bool {
        let instance = instance_refs(instance);
        HinokiProof::from_bytes(&self.key, bytes)
            .is_some_and(|proof| self.key.verify(&instance, &proof))
    }
}

/// The statement in the form a Keystone's low-memory Hinoki prover takes it. Its
/// proofs are the ones [`KeySwitchAuthKey`] makes under the same randomness, so
/// [`KeySwitchAuthKey::verify`] checks them unchanged.
#[cfg(feature = "hinoki-device-export")]
pub struct KeySwitchAuthDeviceKey(halo2_proofs::plonk::hinoki::DeviceKey);

#[cfg(feature = "hinoki-device-export")]
impl fmt::Debug for KeySwitchAuthDeviceKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeySwitchAuthDeviceKey")
            .finish_non_exhaustive()
    }
}

/// The public columns, BLAKE2b input bits and advice tape a device proves from.
#[cfg(feature = "hinoki-device-export")]
pub type KeySwitchAuthTape = (Vec<Vec<Fp>>, Vec<bool>, Vec<Fp>);

#[cfg(feature = "hinoki-device-export")]
impl KeySwitchAuthDeviceKey {
    /// Compiles the statement, checks the pinned digest as [`KeySwitchAuthKey::new`]
    /// does, and keeps only what the low-memory prover holds.
    pub fn new() -> Result<Self, String> {
        Ok(Self(KeySwitchAuthKey::new()?.key.into_device()))
    }

    /// The inputs a device without the circuit's synthesizer proves from, for the
    /// statement [`KeySwitchAuthKey::prove`] proves: the public columns, the
    /// BLAKE2b input bits and the advice values in the order the prover reads them.
    pub fn tape(
        &self,
        sk: &SpendingKey,
        extra: &KeyCommitmentExtra,
        trapdoor: &KeyCommitmentTrapdoor,
        message: &[u8; KEY_SWITCH_AUTH_MESSAGE_BYTES],
    ) -> Result<KeySwitchAuthTape, String> {
        let fvk = FullViewingKey::from(sk);
        let commitment = KeyCommitment::derive(&fvk, extra, trapdoor);
        let instance = instance(&commitment, message);
        let bits: Vec<bool> = preimages(sk, &fvk, extra, trapdoor)
            .iter()
            .flat_map(|preimage| message_bits(preimage))
            .collect();
        let tape = self.0.witness_tape(
            &KeySwitchAuth::new(sk, extra, trapdoor),
            &instance_refs(&instance),
            &bits,
        )?;
        Ok((instance, bits, tape))
    }

    /// Proves from a [`KeySwitchAuthDeviceKey::tape`], as a Keystone does.
    pub fn prove_with_tape(
        &self,
        (instance, bits, tape): KeySwitchAuthTape,
    ) -> Result<KeySwitchAuthProof, String> {
        self.0
            .prove_with_tape(&instance_refs(&instance), &bits, tape)
            .map(|proof| KeySwitchAuthProof(proof.to_bytes()))
    }

    /// The key's bytes without its binary schedule's zstd frames, then the frames,
    /// as a Keystone reads them back.
    pub fn into_split(self) -> (Vec<u8>, Vec<u8>) {
        self.0.into_bytes_and_frames()
    }
}

/// The witness of the key switch authorization statement.
struct KeySwitchAuth {
    sk: Value<[u8; KEY_BYTES]>,
    extra: Value<[u8; KEY_COMMITMENT_EXTRA_BYTES]>,
    trapdoor: Value<[u8; KEY_BYTES]>,
}

impl KeySwitchAuth {
    /// The witness for `sk`'s keys and `extra` under `trapdoor`.
    fn new(sk: &SpendingKey, extra: &KeyCommitmentExtra, trapdoor: &KeyCommitmentTrapdoor) -> Self {
        Self {
            sk: Value::known(*sk.to_bytes()),
            extra: Value::known(extra.to_bytes()),
            trapdoor: Value::known(trapdoor.to_bytes()),
        }
    }

    /// The witness with no values, for key generation and verification.
    fn unknown() -> Self {
        Self {
            sk: Value::unknown(),
            extra: Value::unknown(),
            trapdoor: Value::unknown(),
        }
    }
}

/// The columns and chips of the key switch authorization statement.
#[derive(Clone)]
struct Config {
    commitment: Column<InstanceColumn>,
    hash: Blake2bConfig,
    reduction: ReductionConfig,
    curve: CompleteCurveConfig,
}

impl Circuit<Fp> for KeySwitchAuth {
    type Config = Config;
    type FloorPlanner = SimpleFloorPlanner;

    fn without_witnesses(&self) -> Self {
        Self::unknown()
    }

    fn configure(meta: &mut ConstraintSystem<Fp>) -> Self::Config {
        let commitment = meta.instance_column();
        meta.enable_equality(commitment);
        // No constraint reads the message: the transcript binds it.
        let message = meta.instance_column();
        meta.enable_equality(message);
        let constants = meta.fixed_column();
        meta.enable_constant(constants);
        let advices = core::array::from_fn(|_| meta.advice_column());
        for advice in advices {
            meta.enable_equality(advice);
        }
        let hash =
            Blake2bConfig::configure(meta).with_binary_capture(meta, PRF_EXPAND_PERSONALIZATION);
        Config {
            commitment,
            hash,
            reduction: ReductionConfig::configure(meta),
            curve: CompleteCurveConfig::configure(meta, advices),
        }
    }

    fn synthesize(
        &self,
        config: Self::Config,
        mut layouter: impl Layouter<Fp>,
    ) -> Result<(), Error> {
        config.hash.load_table(&mut layouter)?;
        config.curve.load(&mut layouter)?;
        let keys = legacy_key_limbs(
            // One lane hashes all three derivations: the field circuit only
            // captures them, so a second lane would add columns and no rows.
            &config.hash,
            &config.hash,
            &config.reduction,
            layouter.namespace(|| "ZIP 2005 key derivation"),
            self.sk,
        )?;
        let ak =
            spend_validating_key_x(&config.curve, &config.reduction, &mut layouter, &keys.ask)?;
        let ak = config
            .reduction
            .base_words(layouter.namespace(|| "canonical ak"), &ak)?;
        let commitment = layouter.assign_region(
            || "key commitment",
            |mut region| {
                let mut hasher = Blake2bHasher::new(&config.hash, &mut region)?;
                let trapdoor = hasher.assign_preimage(&self.trapdoor.transpose_array())?;
                let ak = hasher.encode_words(ak.iter())?;
                let nk = hasher.encode_words(keys.nk.iter())?;
                let rivk_ext = hasher.encode_words(keys.external_rivk.iter())?;
                let extra = hasher.assign_preimage(&self.extra.transpose_array())?;
                prf_expand(
                    &mut hasher,
                    &trapdoor,
                    COMMITMENT_DOMAIN,
                    &[&ak, &nk, &rivk_ext, &extra],
                )
            },
        )?;
        for (row, word) in commitment.iter().enumerate() {
            layouter.constrain_instance(word.cell(), config.commitment, row)?;
        }
        Ok(())
    }
}

/// The inputs of the statement's BLAKE2b calls, in synthesis order.
fn preimages(
    sk: &SpendingKey,
    fvk: &FullViewingKey,
    extra: &KeyCommitmentExtra,
    trapdoor: &KeyCommitmentTrapdoor,
) -> Vec<Vec<u8>> {
    let key_derivation = |domain| [sk.to_bytes().as_slice(), &[domain]].concat();
    vec![
        key_derivation(ASK_DOMAIN),
        key_derivation(NK_DOMAIN),
        key_derivation(LEGACY_RIVK_DOMAIN),
        commitment_preimage(fvk, extra, trapdoor),
    ]
}

/// The public columns: the commitment's words, then the message's.
fn instance(
    commitment: &KeyCommitment,
    message: &[u8; KEY_SWITCH_AUTH_MESSAGE_BYTES],
) -> Vec<Vec<Fp>> {
    let mut columns = vec![Vec::new(); INSTANCE_COLUMNS];
    columns[COMMITMENT_COLUMN] = commitment
        .to_bytes()
        .as_chunks::<COMMITMENT_WORD_BYTES>()
        .0
        .iter()
        .map(|word| Fp::from(u64::from_le_bytes(*word)))
        .collect();
    columns[MESSAGE_COLUMN] = message
        .as_chunks::<MESSAGE_WORD_BYTES>()
        .0
        .iter()
        .map(|word| Fp::from_u128(u128::from_le_bytes(*word)))
        .collect();
    columns
}

/// Borrows each public column as Hinoki takes it.
fn instance_refs(instance: &[Vec<Fp>]) -> Vec<&[Fp]> {
    instance.iter().map(Vec::as_slice).collect()
}

/// The public-input shape, independent of any witness.
fn instance_shape() -> InstanceShape {
    let mut columns = vec![Vec::new(); INSTANCE_COLUMNS];
    columns[COMMITMENT_COLUMN] =
        vec![
            InstanceValue::Unsigned((COMMITMENT_WORD_BYTES * u8::BITS as usize) as u8);
            DIGEST_WORDS
        ];
    columns[MESSAGE_COLUMN] =
        vec![
            InstanceValue::Unsigned((MESSAGE_WORD_BYTES * u8::BITS as usize) as u8);
            MESSAGE_WORDS
        ];
    InstanceShape::new(columns)
}

/// Finds the statement's BLAKE2b calls in its layout, without a witness, and
/// checks that their lengths are the statement's.
fn captured_hashes() -> Result<Vec<CapturedHash>, String> {
    let config = KeySwitchAuth::configure(&mut ConstraintSystem::default());
    let capture = config
        .hash
        .binary_capture()
        .ok_or("missing BLAKE2b capture")?;
    let hashes = CapturedHashes::from_circuit(ROW_LOG, &KeySwitchAuth::unknown(), capture)?;
    if hashes
        .iter()
        .map(CapturedHash::message_bytes)
        .ne(PREIMAGE_BYTES)
    {
        return Err("captured BLAKE2b calls differ from the statement".into());
    }
    Ok(hashes)
}

/// The binary trace that checks each of `hashes` on the bytes the field circuit
/// assigned to it.
fn binary_circuit(hashes: &[CapturedHash]) -> Result<BinaryCircuit, String> {
    let mut binary = BinaryCircuitBuilder::new()
        .with_constant_folding()
        .with_word_additions(0, WORD_ADDITIONS);
    for hash in hashes {
        hash.bind(&mut binary)?;
    }
    Ok(binary.build())
}

/// Compiles the statement under `profile`, without checking the pinned digest.
fn compile(profile: OpeningProfile<'_>) -> Result<HinokiKey, String> {
    HinokiKey::from_circuit_with_separated_binary(
        ROW_LOG,
        &KeySwitchAuth::unknown(),
        TRANSCRIPT_DOMAIN,
        Some(instance_shape()),
        binary_circuit(&captured_hashes()?)?,
        profile,
    )
}

#[cfg(test)]
mod tests;
