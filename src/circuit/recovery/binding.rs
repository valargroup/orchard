//! A hardware wallet's one-time key binding, as a standalone Hinoki statement.
//!
//! The wallet proves that it knows the spending key `sk` behind a commitment
//!
//! `C = PRF^expand_r(BINDING_DOMAIN || ak || nk || rivk_ext || bonsai_key)`
//!
//! where `ak`, `nk` and `rivk_ext` are the legacy (`use_qsk = false`) ZIP 2005
//! derivations from `sk`, `bonsai_key` is a digest of the wallet's post-quantum
//! public key, and `r` is the wallet's blinding key. `C` is the only public value
//! besides a 32-byte message, which the proof binds through its transcript as the
//! JoinSplit binds `SigHash`. A later spend opens `C` privately.
//!
//! This is a measurement model, not a specification: `BINDING_DOMAIN` is a
//! placeholder, and the statement reuses the JoinSplit's key derivation, chips and
//! opening profile so that its cost compares directly with the JoinSplit's.

use alloc::{format, string::String, vec, vec::Vec};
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
            BinaryCircuitBuilder, CircuitLayout, DeviceKey, HinokiKey, HinokiProof, InstanceShape,
            InstanceValue,
        },
        Advice, Circuit, Column, ConstraintSystem, Error, Instance as InstanceColumn,
    },
};
use proptest::{
    strategy::{Strategy, ValueTree},
    test_runner::TestRunner,
};

use crate::{
    keys::{
        testing::arb_spending_key, CommitIvkRandomness, NullifierDerivingKey, SpendAuthorizingKey,
        SpendValidatingKey, SpendingKey,
    },
    note::PRF_EXPAND_PERSONALIZATION,
};

use super::{
    keys::{legacy_key_limbs, spend_validating_key_x},
    prf_expand::{prf_expand, ASK_DOMAIN, LEGACY_RIVK_DOMAIN, NK_DOMAIN},
    proof::PROFILE,
    Fp, KEY_BYTES,
};

/// Placeholder `PRF^expand` domain for the binding commitment. A real deployment
/// would assign one in the protocol specification.
const BINDING_DOMAIN: u8 = 0xfe;
/// The commitment's transcript domain, distinct from the JoinSplit's.
const TRANSCRIPT_DOMAIN: &[u8] = b"valar/hardware-key-binding/measurement/v0";
/// A digest of the wallet's post-quantum public key.
const BONSAI_KEY_BYTES: usize = 32;
/// The message that the proof signs: `SigHash`, or a registration digest.
const MESSAGE_BYTES: usize = 32;
const MESSAGE_WORD_BYTES: usize = size_of::<u128>();
const MESSAGE_WORDS: usize = MESSAGE_BYTES / MESSAGE_WORD_BYTES;
/// Instance columns: the commitment's eight digest words, then the message.
const COMMITMENT_COLUMN: usize = 0;
const MESSAGE_COLUMN: usize = 1;
const INSTANCE_COLUMNS: usize = 2;
/// `ask`, `nk`, `rivk_ext` and the commitment, in synthesis order.
const HASH_CALLS: usize = 4;
/// Three-operand word additions for the delegated BLAKE2b calls. The JoinSplit
/// gives 1,400 to its sixteen compressions, and this statement has five.
const WORD_ADDITIONS: usize = 440;

/// Circuit domain size and witness grid rows. The witness is 2^20 bits either
/// way. 2^14 rows of 64 columns, the JoinSplit's width, take about half the
/// field products of the JoinSplit's 2^16 rows, and 2^12 doesn't fit.
const ROW_LOG: u32 = 14;

/// The witness of the key-binding statement.
struct KeyBinding {
    sk: Value<SpendingKey>,
    bonsai_key: Value<[u8; BONSAI_KEY_BYTES]>,
    blinding: Value<[u8; KEY_BYTES]>,
}

/// The columns and chips of the key-binding statement.
#[derive(Clone)]
struct Config {
    commitment: Column<InstanceColumn>,
    hash: Blake2bConfig,
    randomness_hash: Blake2bConfig,
    reduction: ReductionConfig,
    curve: CompleteCurveConfig,
}

impl Circuit<Fp> for KeyBinding {
    type Config = Config;
    type FloorPlanner = SimpleFloorPlanner;

    fn without_witnesses(&self) -> Self {
        Self {
            sk: Value::unknown(),
            bonsai_key: Value::unknown(),
            blinding: Value::unknown(),
        }
    }

    fn configure(meta: &mut ConstraintSystem<Fp>) -> Self::Config {
        let commitment = meta.instance_column();
        meta.enable_equality(commitment);
        // No constraint reads the message: the transcript binds it.
        let message = meta.instance_column();
        meta.enable_equality(message);
        let constants = meta.fixed_column();
        meta.enable_constant(constants);
        let advices: [Column<Advice>; 10] = core::array::from_fn(|_| meta.advice_column());
        for advice in advices {
            meta.enable_equality(advice);
        }
        let hash =
            Blake2bConfig::configure(meta).with_binary_capture(meta, PRF_EXPAND_PERSONALIZATION);
        let randomness_hash = hash.second_lane(meta);
        Config {
            commitment,
            hash,
            randomness_hash,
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
        let sk = self.sk.as_ref().map(|sk| *sk.to_bytes());
        let keys = legacy_key_limbs(
            &config.hash,
            &config.randomness_hash,
            &config.reduction,
            layouter.namespace(|| "legacy key PRFs"),
            sk,
        )?;
        let ak =
            spend_validating_key_x(&config.curve, &config.reduction, &mut layouter, &keys.ask)?;
        let ak = config
            .reduction
            .base_words(layouter.namespace(|| "canonical ak"), &ak)?;
        let digest = layouter.assign_region(
            || "binding commitment",
            |mut region| {
                let mut hasher = Blake2bHasher::new(&config.hash, &mut region)?;
                let blinding = hasher.assign_preimage(&self.blinding.transpose_array())?;
                let ak = hasher.encode_words(ak.iter())?;
                let nk = hasher.encode_words(keys.nk.iter())?;
                let rivk = hasher.encode_words(keys.external_rivk.iter())?;
                let bonsai = hasher.assign_preimage(&self.bonsai_key.transpose_array())?;
                prf_expand(
                    &mut hasher,
                    &blinding,
                    BINDING_DOMAIN,
                    &[&ak, &nk, &rivk, &bonsai],
                )
            },
        )?;
        for (row, word) in digest.iter().enumerate() {
            layouter.constrain_instance(word.cell(), config.commitment, row)?;
        }
        Ok(())
    }
}

/// The byte inputs of every delegated BLAKE2b call, in synthesis order.
fn preimages(
    sk: &SpendingKey,
    bonsai_key: &[u8; BONSAI_KEY_BYTES],
    blinding: &[u8; KEY_BYTES],
) -> [Vec<u8>; HASH_CALLS] {
    let prf = |key: &[u8; KEY_BYTES], domain: u8, inputs: &[&[u8]]| {
        let mut preimage = key.to_vec();
        preimage.push(domain);
        for input in inputs {
            preimage.extend_from_slice(input);
        }
        preimage
    };
    let ak = SpendValidatingKey::from(&SpendAuthorizingKey::from(sk)).to_bytes();
    let nk = NullifierDerivingKey::from(sk).to_bytes();
    let rivk = CommitIvkRandomness::from(sk).to_bytes();
    [
        prf(sk.to_bytes(), ASK_DOMAIN, &[]),
        prf(sk.to_bytes(), NK_DOMAIN, &[]),
        prf(sk.to_bytes(), LEGACY_RIVK_DOMAIN, &[]),
        prf(blinding, BINDING_DOMAIN, &[&ak, &nk, &rivk, bonsai_key]),
    ]
}

/// The commitment `C` as eight little-endian 64-bit words, computed natively.
fn commitment_words(
    sk: &SpendingKey,
    bonsai_key: &[u8; BONSAI_KEY_BYTES],
    blinding: &[u8; KEY_BYTES],
) -> [u64; DIGEST_WORDS] {
    let [.., binding] = preimages(sk, bonsai_key, blinding);
    let digest = blake2b_simd::Params::new()
        .personal(PRF_EXPAND_PERSONALIZATION)
        .hash(&binding);
    core::array::from_fn(|word| {
        u64::from_le_bytes(
            digest.as_bytes()[word * 8..word * 8 + 8]
                .try_into()
                .unwrap(),
        )
    })
}

/// The public inputs: the commitment's words, then the message as two 128-bit words.
fn instance(commitment: [u64; DIGEST_WORDS], message: &[u8; MESSAGE_BYTES]) -> [Vec<Fp>; 2] {
    let mut columns = [Vec::new(), Vec::new()];
    columns[COMMITMENT_COLUMN] = commitment.iter().map(|&word| Fp::from(word)).collect();
    columns[MESSAGE_COLUMN] = message
        .as_chunks::<MESSAGE_WORD_BYTES>()
        .0
        .iter()
        .map(|word| Fp::from_u128(u128::from_le_bytes(*word)))
        .collect();
    columns
}

/// Pin the public-input shape independently of any witness.
fn instance_shape() -> InstanceShape {
    let mut columns = vec![Vec::new(); INSTANCE_COLUMNS];
    columns[COMMITMENT_COLUMN] = vec![InstanceValue::Unsigned(u64::BITS as u8); DIGEST_WORDS];
    columns[MESSAGE_COLUMN] =
        vec![InstanceValue::Unsigned((MESSAGE_WORD_BYTES * 8) as u8); MESSAGE_WORDS];
    InstanceShape::new(columns)
}

/// The compiled key-binding relation, including its delegated hashes.
/// The device-friendly opening profile: inverse rates 16 and 128, second
/// fold 3, and 13 bits of query work. `HINOKI_DEVICE_PROFILE` selects it for
/// the benchmark fixture.
const DEVICE_PROFILE: halo2_proofs::plonk::hinoki::OpeningProfile<'static> =
    halo2_proofs::plonk::hinoki::OpeningProfile {
        ladder: "beep-mask-pallas-compact:4-7~12-11",
        recursive_k: 3,
        query_grinding: 13,
        row_log: Some(ROW_LOG as usize),
        final_log: 0,
    };

struct BindingKey {
    key: HinokiKey,
    hash_bytes: Vec<usize>,
    input_count: usize,
}

impl BindingKey {
    /// Compile the statement with every BLAKE2b call in the binary trace and the
    /// JoinSplit's opening profile.
    fn compile(circuit: &KeyBinding) -> Result<Self, String> {
        let config = KeyBinding::configure(&mut ConstraintSystem::default());
        let capture = config
            .hash
            .binary_capture()
            .ok_or("missing BLAKE2b capture")?;
        let mut hashes = CapturedHashes::new(capture);
        CircuitLayout::from_circuit(ROW_LOG, circuit, |region, _, cell| {
            hashes.visit(region, cell)
        })
        .map_err(|error| format!("binding layout synthesis: {error:?}"))?;
        let hashes = hashes.finish()?;
        if hashes.len() != HASH_CALLS {
            return Err(format!(
                "expected {HASH_CALLS} BLAKE2b calls, got {}",
                hashes.len()
            ));
        }
        let mut binary = BinaryCircuitBuilder::new()
            .with_constant_folding()
            .with_word_additions(0, WORD_ADDITIONS);
        for hash in &hashes {
            hash.bind(&mut binary)?;
        }
        let binary = binary.build();
        let input_count = binary.input_count();
        let key = HinokiKey::from_circuit_with_separated_binary(
            ROW_LOG,
            circuit,
            TRANSCRIPT_DOMAIN,
            Some(instance_shape()),
            binary,
            if std::env::var_os("HINOKI_DEVICE_PROFILE").is_some() {
                DEVICE_PROFILE
            } else {
                PROFILE
            },
        )?;
        Ok(Self {
            key,
            hash_bytes: hashes.iter().map(CapturedHash::message_bytes).collect(),
            input_count,
        })
    }

    /// Prove with the native hash inputs as the binary witness.
    fn prove(
        &self,
        circuit: &KeyBinding,
        inputs: &[Vec<u8>; HASH_CALLS],
        instances: &[&[Fp]],
    ) -> Result<HinokiProof, String> {
        if inputs
            .iter()
            .map(Vec::len)
            .ne(self.hash_bytes.iter().copied())
        {
            return Err("BLAKE2b preimage length mismatch".into());
        }
        let bits: Vec<bool> = inputs.iter().flat_map(|m| message_bits(m)).collect();
        if bits.len() != self.input_count {
            return Err("binary input length mismatch".into());
        }
        self.key
            .prove_circuit_with_binary(circuit, instances, &bits)
    }

    /// Decode and verify a proof against the public inputs.
    fn decode_and_verify(&self, instances: &[&[Fp]], bytes: &[u8]) -> bool {
        self.key.accepts_instance(instances)
            && HinokiProof::from_bytes(&self.key, bytes)
                .is_some_and(|proof| self.key.verify(instances, &proof))
    }
}

/// A key binding for a deterministic spending key, with its compiled key.
pub struct KeyBindingBenchmarkFixture {
    circuit: KeyBinding,
    inputs: [Vec<u8>; HASH_CALLS],
    key: BindingKey,
    instances: [Vec<Fp>; INSTANCE_COLUMNS],
}

impl fmt::Debug for KeyBindingBenchmarkFixture {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyBindingBenchmarkFixture")
            .finish_non_exhaustive()
    }
}

impl KeyBindingBenchmarkFixture {
    /// Compile the key and prepare the witness and public inputs.
    pub fn build() -> Self {
        let sk = arb_spending_key()
            .new_tree(&mut TestRunner::deterministic())
            .unwrap()
            .current();
        Self::for_key(
            sk,
            [0xb0; BONSAI_KEY_BYTES],
            [0x42; KEY_BYTES],
            [0x5a; MESSAGE_BYTES],
        )
    }

    fn for_key(
        sk: SpendingKey,
        bonsai_key: [u8; BONSAI_KEY_BYTES],
        blinding: [u8; KEY_BYTES],
        message: [u8; MESSAGE_BYTES],
    ) -> Self {
        let inputs = preimages(&sk, &bonsai_key, &blinding);
        let commitment = commitment_words(&sk, &bonsai_key, &blinding);
        let circuit = KeyBinding {
            sk: Value::known(sk),
            bonsai_key: Value::known(bonsai_key),
            blinding: Value::known(blinding),
        };
        let key = BindingKey::compile(&circuit).expect("compile key binding for Hinoki");
        Self {
            inputs,
            instances: instance(commitment, &message),
            circuit,
            key,
        }
    }

    /// Arithmetic opening columns and total columns in the commitment grid.
    pub fn opening_columns(&self) -> (usize, usize) {
        self.key.key.opening_columns()
    }

    /// Size of the masked BEEP commitment domain in packed words.
    pub fn packed_words(&self) -> usize {
        self.key.key.packed_words()
    }

    /// The compiled Hinoki key, for memory probes.
    pub fn hinoki_key(&self) -> &HinokiKey {
        &self.key.key
    }

    /// Number of bits the binary trace takes as input.
    pub fn binary_inputs(&self) -> usize {
        self.key.input_count
    }

    /// Synthesize the witness and prove with the compiled key.
    pub fn prove(&self) -> Result<HinokiProof, String> {
        self.key.prove(
            &self.circuit,
            &self.inputs,
            &self.instances.each_ref().map(Vec::as_slice),
        )
    }

    /// Decode a proof and verify it against the fixture's public inputs.
    pub fn decode_and_verify(&self, bytes: &[u8]) -> bool {
        self.key
            .decode_and_verify(&self.instances.each_ref().map(Vec::as_slice), bytes)
    }

    /// Keep only what a device prover holds: the key in device form, the
    /// witness, and the public inputs.
    pub fn lowmem_prover(self) -> KeyBindingDeviceProver {
        let bits = self.inputs.iter().flat_map(|m| message_bits(m)).collect();
        KeyBindingDeviceProver {
            key: self.key.key.into_device(),
            circuit: self.circuit,
            bits,
            instances: self.instances,
        }
    }
}

/// A key-binding prover in device form, for memory measurements.
pub struct KeyBindingDeviceProver {
    key: DeviceKey,
    circuit: KeyBinding,
    bits: Vec<bool>,
    instances: [Vec<Fp>; INSTANCE_COLUMNS],
}

impl fmt::Debug for KeyBindingDeviceProver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyBindingDeviceProver")
            .finish_non_exhaustive()
    }
}

impl KeyBindingDeviceProver {
    /// Prove with the device key and return the encoded proof.
    pub fn prove(&self) -> Result<Vec<u8>, String> {
        self.key
            .prove_circuit_with_binary(
                &self.circuit,
                &self.instances.each_ref().map(Vec::as_slice),
                &self.bits,
            )
            .map(|proof| proof.to_bytes())
    }

    /// The device key, public inputs, binary inputs and advice tape, which
    /// are all a device without the circuit needs to prove.
    pub fn device_inputs(&self) -> Result<(&DeviceKey, Vec<Vec<Fp>>, &[bool], Vec<Fp>), String> {
        let tape = self.key.witness_tape(
            &self.circuit,
            &self.instances.each_ref().map(Vec::as_slice),
            &self.bits,
        )?;
        Ok((&self.key, self.instances.to_vec(), &self.bits, tape))
    }

    /// The device key's bytes without its schedule frames, and the frames, as
    /// [`DeviceKey::to_bytes`] and [`DeviceKey::take_schedule_frames`] give
    /// them. The prover can't prove after this.
    #[cfg(feature = "hinoki-device-export")]
    pub fn split_device_key(&mut self) -> (Vec<u8>, Vec<u8>) {
        let frames = self.key.take_schedule_frames();
        (self.key.to_bytes(), frames)
    }

    /// Prove from an advice tape, as a device does, and return the encoded proof.
    pub fn prove_with_tape(&self, tape: Vec<Fp>) -> Result<Vec<u8>, String> {
        self.key
            .prove_with_tape(
                &self.instances.each_ref().map(Vec::as_slice),
                &self.bits,
                tape,
            )
            .map(|proof| proof.to_bytes())
    }
}

#[cfg(test)]
mod tests {
    use ff::Field;

    use super::*;

    #[test]
    fn binding_proof_verifies_and_binds_its_public_inputs() {
        let fixture = KeyBindingBenchmarkFixture::build();
        let bytes = fixture.prove().unwrap().to_bytes();
        assert!(fixture.decode_and_verify(&bytes));
        for column in 0..INSTANCE_COLUMNS {
            let mut changed = fixture.instances.clone();
            changed[column][0] += Fp::ONE;
            let changed = changed.each_ref().map(Vec::as_slice);
            assert!(!fixture.key.decode_and_verify(&changed, &bytes));
        }
        assert!(!fixture.decode_and_verify(&bytes[..bytes.len() - 1]));
    }

    #[test]
    fn binding_rejects_a_commitment_to_another_key() {
        let mut fixture = KeyBindingBenchmarkFixture::build();
        let other = arb_spending_key()
            .new_tree(&mut TestRunner::new_with_rng(
                Default::default(),
                proptest::test_runner::TestRng::from_seed(
                    proptest::test_runner::RngAlgorithm::ChaCha,
                    &[7; 32],
                ),
            ))
            .unwrap()
            .current();
        let wrong = commitment_words(&other, &[0xb0; BONSAI_KEY_BYTES], &[0x42; KEY_BYTES]);
        fixture.instances[COMMITMENT_COLUMN] = wrong.iter().map(|&w| Fp::from(w)).collect();
        match fixture.prove() {
            Err(_) => {}
            Ok(proof) => assert!(!fixture.decode_and_verify(&proof.to_bytes())),
        }
    }
}
