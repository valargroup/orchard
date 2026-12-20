//! The hardware-wallet form of the IronwoodJoinSplit, for a demo of the key switch.
//!
//! A hardware wallet keeps `sk` on the device, so the phone cannot prove knowledge of
//! it. Once per wallet, the device publishes a key commitment
//! `C = PRF^expand_r(0xFE || ak || nk || rivk_ext || k)`, where `k` is the digest of a
//! Bonsai public key that it derives from its seed. The device proves that `C`
//! opens to the keys of its `sk` (the key switch authorization ZKP), and the phone
//! proves the rest. This module holds the two statements that the phone proves:
//!
//! - **Validity**, for the key switch transaction: an IronwoodJoinSplit that pays its
//!   fee and opens the public `C` with the keys that it spends under. The node then
//!   appends `H_reg(C)` to the tree.
//! - **Payment**, for every later transaction: an IronwoodJoinSplit whose keys open a
//!   private `C`, with `k` the digest of a Bonsai key that signed the public
//!   `SigHash`, and `H_reg(C)` a leaf of the tree at the public anchor.
//!
//! Both are the recovery statement with `sk` replaced by witnessed `ak`, `nk` and
//! `rivk_ext`. The field circuit binds the words of those keys, and the public
//! words that the binary gates need, into one column that requires binary bindings
//! ([`bind_cells`]). The binary gates are in `gates`.
//!
//! # Demo choices
//!
//! - The mode is two separate keys, not a public mode bit in one statement.
//! - `H_reg` is BLAKE3 under its own derive-key context, and registration leaves
//!   share the rehashed note tree.
//! - The contexts, transcript domains and `PRF^expand` bytes are working values,
//!   named like the recovery tree's and not yet assigned by a ZIP.
//! - The Bonsai check follows `zpq-blake2-160` 0.4.0 ([`ZPQ_BLAKE2_160_V0_4_0`]), the
//!   newest profile with both a Rust signer and an in-circuit verifier.
//! - Nothing pins the compiled keys. Each process compiles them from this code.

use alloc::{string::String, vec, vec::Vec};

use ff::Field;
use group::Curve;
use halo2_gadgets::utilities::reduction::{le_words, CheckedWord};
use halo2_proofs::{
    circuit::{Layouter, SimpleFloorPlanner, Value},
    plonk::{
        hinoki::{BinaryCircuitBuilder, HinokiKey, HinokiProof, InstanceValue},
        Advice, Circuit, Column, ConstraintSystem, Error, Instance as InstanceColumn,
    },
};

use crate::{
    keys::{FullViewingKey, SpendingKey},
    note::{ExtractedNoteCommitment, Nullifier, RandomSeed, Rho, PRF_EXPAND_PERSONALIZATION},
    value::{NoteValue, ValueSum},
    Address, Note, NoteVersion,
};

use super::{
    join_split,
    key_switch_authorization::{
        KeyCommitment, KeyCommitmentExtra, KeyCommitmentTrapdoor, COMMITMENT_DOMAIN,
    },
    prf_expand::INTERNAL_RIVK_DOMAIN,
    proof::{
        self,
        binary::{self, Recipe},
        instance_refs, instance_shape_with,
        layout::Layout,
        preimages::{self, known, note_calls, prf},
        RecoveryKey, PROFILE, RECOVERY_HASH_WORD_BUDGETS,
    },
    tree::{LegacyLeaf, RecoveryAnchor, RecoveryPath},
    viewing_keys, Cell, Config, Fp, InputNote, Instance, IronwoodJoinSplit, OutputNote, Scalar,
    COMMITMENT_ROW, FIELD_BYTES, FIELD_WORDS, NOTES, NULLIFIER_ROW, PRIMARY_COLUMN, ROOT_LIMBS,
    ROOT_ROW, ROW_LOG, SIGHASH_WORDS,
};

mod bonsai;
mod gates;
#[cfg(test)]
mod tests;
mod tree;

pub use tree::{note_leaf, note_leaf_of_bytes, registration_leaf, HardwareTree, TreePath};

/// The personalization of the BLAKE2b-512 digest whose first 32 bytes are `k`.
const BONSAI_KEY_ID_PERSONALIZATION: &[u8; 16] = b"ZcashBonsaiKeyID";
/// `ak`, `nk` and `rivk_ext`, four 64-bit words each.
const KEY_WORDS: usize = 3 * FIELD_WORDS;
/// `C` is a BLAKE2b-512 digest, public as eight 64-bit words.
const COMMITMENT_WORDS: usize = 8;
/// The region of the cells that the binary gates bind.
const HARDWARE_REGION: &str = "hardware wallet bindings";
/// Separates the payment statement's transcripts.
const PAYMENT_DOMAIN: &[u8] = b"zcash/ironwood-hw-joinsplit-payment/native-pallas/v1";
/// Separates the validity statement's transcripts.
const VALIDITY_DOMAIN: &[u8] = b"zcash/ironwood-hw-joinsplit-validity/native-pallas/v1";
/// The leading bytes of the `PRF^expand_sk` calls in [`DeviceSecrets::derive`]. No
/// other `PRF^expand` call starts with them.
const BONSAI_SECRET_DOMAIN: u8 = 0xf0;
const BONSAI_PUBLIC_SEED_DOMAIN: u8 = 0xf1;
const TRAPDOOR_DOMAIN: u8 = 0xf2;

/// The secrets a hardware wallet derives from an account's spending key for the key
/// switch. Each is the start of `PRF^expand_sk` under its own leading byte, so a
/// device restored from the same seed derives the same Bonsai key and `C`, and
/// viewing keys alone give neither.
pub struct DeviceSecrets {
    /// The secret that the Bonsai key is built from.
    pub bonsai_secret: [u8; 40],
    /// The Bonsai key's public seed.
    pub bonsai_public_seed: [u8; 20],
    /// The trapdoor `r` of the key commitment.
    pub trapdoor: KeyCommitmentTrapdoor,
}

impl core::fmt::Debug for DeviceSecrets {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // Deliberately redacted, like the trapdoor.
        f.debug_struct("DeviceSecrets").finish_non_exhaustive()
    }
}

impl DeviceSecrets {
    /// Derives the secrets of the account whose spending key is `sk`.
    pub fn derive(sk: &SpendingKey) -> Self {
        let expand = |domain: u8| {
            *blake2b_simd::Params::new()
                .personal(PRF_EXPAND_PERSONALIZATION)
                .to_state()
                .update(sk.to_bytes())
                .update(&[domain])
                .finalize()
                .as_array()
        };
        let prefix = "a prefix of a BLAKE2b-512 digest";
        Self {
            bonsai_secret: expand(BONSAI_SECRET_DOMAIN)[..40].try_into().expect(prefix),
            bonsai_public_seed: expand(BONSAI_PUBLIC_SEED_DOMAIN)[..20]
                .try_into()
                .expect(prefix),
            trapdoor: KeyCommitmentTrapdoor::from_bytes(
                expand(TRAPDOOR_DOMAIN)[..32].try_into().expect(prefix),
            ),
        }
    }
}

/// A Bonsai signature format that the payment statement checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BonsaiProfile {
    /// The signer crate and version whose signatures the gates check.
    pub name: &'static str,
    /// The length of a public key.
    pub public_key_bytes: usize,
    /// The length of a signature.
    pub signature_bytes: usize,
    /// The context that a payment signature is made under.
    pub context: &'static [u8],
}

/// The `zpq-blake2-160` 0.4.0 profile, the only one with gates so far.
pub const ZPQ_BLAKE2_160_V0_4_0: BonsaiProfile = BonsaiProfile {
    name: "zpq-blake2-160 0.4.0",
    public_key_bytes: bonsai::PUBLIC_KEY_BYTES,
    signature_bytes: bonsai::SIGNATURE_BYTES,
    context: bonsai::CONTEXT,
};

impl BonsaiProfile {
    /// The digest `k` of a Bonsai public key, which a key commitment binds as its
    /// `extra` bytes: the first half of BLAKE2b-512 under `ZcashBonsaiKeyID`.
    pub fn key_digest(&self, public_key: &[u8]) -> KeyCommitmentExtra {
        let digest = blake2b_simd::Params::new()
            .personal(BONSAI_KEY_ID_PERSONALIZATION)
            .hash(public_key);
        KeyCommitmentExtra::from_bytes(
            digest.as_bytes()[..32]
                .try_into()
                .expect("BLAKE2b-512 has 64 bytes"),
        )
    }
}

/// The public inputs of a hardware-wallet JoinSplit, besides `SigHash` and, for
/// validity, `C`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JoinSplitPublic {
    /// The root of the tree that every nonzero input is in.
    pub anchor: [u8; 32],
    /// The nullifier of each input.
    pub nullifiers: [[u8; 32]; NOTES],
    /// The extracted commitment of each output.
    pub commitments: [[u8; 32]; NOTES],
    /// The value of the inputs minus the value of the outputs.
    pub value_balance: i64,
}

impl JoinSplitPublic {
    /// The public columns, or `None` if a nullifier or commitment does not encode a
    /// field element.
    fn instances(
        &self,
        sighash: &[u8; 32],
        commitment: Option<&KeyCommitment>,
    ) -> Option<Vec<Vec<Fp>>> {
        let nullifiers = self
            .nullifiers
            .each_ref()
            .map(|bytes| Option::from(Nullifier::from_bytes(bytes)));
        let commitments = self
            .commitments
            .each_ref()
            .map(|bytes| Option::from(ExtractedNoteCommitment::from_bytes(bytes)));
        let mut columns = Instance {
            anchor: RecoveryAnchor { root: self.anchor },
            nullifiers: [nullifiers[0]?, nullifiers[1]?],
            commitments: [commitments[0]?, commitments[1]?],
            sighash: *sighash,
            value_balance: ValueSum::from_raw(self.value_balance),
        }
        .to_halo2_instance();
        if let Some(commitment) = commitment {
            columns.push(
                commitment
                    .to_bytes()
                    .as_chunks::<8>()
                    .0
                    .iter()
                    .map(|word| Fp::from(u64::from_le_bytes(*word)))
                    .collect(),
            );
        }
        Some(columns)
    }
}

/// The notes of a hardware-wallet JoinSplit and the viewing key they are under:
/// what the phone holds.
#[derive(Clone, Debug)]
pub struct JoinSplitWitness {
    fvk: FullViewingKey,
    anchor: [u8; 32],
    inputs: [(Note, TreePath); NOTES],
    outputs: [Note; NOTES],
}

impl JoinSplitWitness {
    /// Spends `inputs`, each a note of `fvk` with its path to `anchor`, into a note
    /// for each of `outputs`: a recipient, a value and an `rseed`. Output `i` takes the
    /// nullifier of input `i` as its `rho`. A zero-value input may have any path,
    /// such as the one [`Self::dummy_input`] gives.
    pub fn new(
        fvk: FullViewingKey,
        anchor: [u8; 32],
        inputs: [(Note, TreePath); NOTES],
        outputs: [(Address, u64, [u8; 32]); NOTES],
    ) -> Result<Self, String> {
        for (note, _) in &inputs {
            if fvk.scope_for_address(&note.recipient()).is_none() {
                return Err("an input note is not for this viewing key".into());
            }
            if note.version() != NoteVersion::V3 {
                return Err("an input note is not an Ironwood note".into());
            }
        }
        let mut notes = Vec::with_capacity(NOTES);
        for ((input, _), (recipient, value, rseed)) in inputs.iter().zip(outputs) {
            let rho = Rho::from_nf_old(input.nullifier(&fvk));
            let rseed = Option::from(RandomSeed::from_bytes(rseed, &rho))
                .ok_or("this rseed gives no note for this rho; pick another")?;
            let note = Option::from(Note::from_parts(
                recipient,
                NoteValue::from_raw(value),
                rho,
                rseed,
                NoteVersion::V3,
            ))
            .ok_or("this rseed gives no note for this rho; pick another")?;
            notes.push(note);
        }
        Ok(Self {
            fvk,
            anchor,
            inputs,
            outputs: notes.try_into().expect("one output per input"),
        })
    }

    /// A zero-value note to the default address of `fvk`, for an unused input. Its
    /// `rho` comes from `rho`, which must be fresh random bytes so that its nullifier
    /// is new. Returns `None` for the rare `rseed` that gives no note.
    pub fn dummy_input(
        fvk: &FullViewingKey,
        mut rho: [u8; 32],
        rseed: [u8; 32],
    ) -> Option<(Note, TreePath)> {
        // Clear the top bits, so that the bytes encode a field element.
        rho[31] &= 0x3f;
        let rho = Option::<Rho>::from(Rho::from_bytes(&rho))?;
        let rseed = Option::from(RandomSeed::from_bytes(rseed, &rho))?;
        let address = fvk.address_at(0u32, crate::keys::Scope::External);
        let note = Option::from(Note::from_parts(
            address,
            NoteValue::ZERO,
            rho,
            rseed,
            NoteVersion::V3,
        ))?;
        Some((note, TreePath::dummy()))
    }

    /// The notes that the JoinSplit spends.
    pub fn input_notes(&self) -> [Note; NOTES] {
        self.inputs.each_ref().map(|(note, _)| *note)
    }

    /// The notes that the JoinSplit creates.
    pub fn output_notes(&self) -> [Note; NOTES] {
        self.outputs
    }

    /// The public inputs that a proof for this witness has, besides `SigHash` and `C`.
    pub fn public(&self) -> Result<JoinSplitPublic, String> {
        let total = |notes: &mut dyn Iterator<Item = &Note>| {
            notes
                .map(|note| i128::from(note.value().inner()))
                .sum::<i128>()
        };
        let balance =
            total(&mut self.inputs.iter().map(|(note, _)| note)) - total(&mut self.outputs.iter());
        Ok(JoinSplitPublic {
            anchor: self.anchor,
            nullifiers: self
                .inputs
                .each_ref()
                .map(|(note, _)| note.nullifier(&self.fvk).to_bytes()),
            commitments: self
                .outputs
                .each_ref()
                .map(|note| ExtractedNoteCommitment::from(note.commitment()).to_bytes()),
            value_balance: i64::try_from(balance).map_err(|_| "value balance out of range")?,
        })
    }

    /// The circuit with this witness.
    fn circuit<const PAYMENT: bool>(&self) -> HardwareJoinSplit<PAYMENT> {
        let keys = self.fvk.to_bytes();
        let keys = keys.as_chunks::<FIELD_BYTES>().0;
        let (inputs, outputs) = self.notes();
        HardwareJoinSplit {
            keys: Value::known([keys[0], keys[1], keys[2]]),
            inputs,
            outputs,
        }
    }

    /// The private inputs of every note, as both forms of the circuit take them.
    fn notes(&self) -> ([InputNote; NOTES], [OutputNote; NOTES]) {
        (
            self.inputs.each_ref().map(|(note, path)| InputNote {
                note: Value::known(*note),
                g_d: Value::known(note.recipient().g_d().to_affine()),
                path: Some(RecoveryPath {
                    leaf: LegacyLeaf::from(note).encoded(),
                    siblings: path.siblings,
                    position: path.position,
                }),
                scope: Value::known(
                    self.fvk
                        .scope_for_address(&note.recipient())
                        .expect("checked in new"),
                ),
            }),
            self.outputs.each_ref().map(|note| OutputNote {
                g_d: Value::known(note.recipient().g_d().to_affine()),
                pk_d: Value::known(note.recipient().pk_d().inner().to_affine()),
                value: Value::known(note.value()),
                rho: Value::known(note.rho()),
                rseed: Value::known(*note.rseed()),
            }),
        )
    }
}

/// What the device returns for a payment: its Bonsai public key and its signature
/// over `SigHash`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PaymentAuthorization {
    /// The Bonsai public key.
    pub public_key: Vec<u8>,
    /// The Bonsai signature over `SigHash`, under the profile's context.
    pub signature: Vec<u8>,
}

/// The compiled validity statement, for the key switch transaction.
#[derive(Debug)]
pub struct ValidityKey(CompiledKey);

impl ValidityKey {
    /// Compiles the statement.
    pub fn new() -> Result<Self, String> {
        CompiledKey::new::<false>().map(Self)
    }

    /// Proves the JoinSplit of `witness` over `sighash`, opening
    /// `C = KeyCommitment::derive(fvk, extra, trapdoor)`.
    pub fn prove(
        &self,
        witness: &JoinSplitWitness,
        trapdoor: &KeyCommitmentTrapdoor,
        extra: &KeyCommitmentExtra,
        sighash: &[u8; 32],
    ) -> Result<Vec<u8>, String> {
        let commitment = KeyCommitment::derive(&witness.fvk, extra, trapdoor);
        let instances = witness
            .public()?
            .instances(sighash, Some(&commitment))
            .ok_or("invalid public inputs")?;
        let keys = witness.fvk.to_bytes();
        let gates = gates::Witness {
            keys: &keys,
            trapdoor: &trapdoor.to_bytes(),
            mode: gates::WitnessMode::Validity {
                extra: &extra.to_bytes(),
            },
        };
        self.0
            .prove(&witness.circuit::<false>(), &instances, &gates)
    }

    /// Returns whether `proof` proves a JoinSplit with these public inputs whose keys
    /// open `commitment`.
    pub fn verify(
        &self,
        public: &JoinSplitPublic,
        commitment: &KeyCommitment,
        sighash: &[u8; 32],
        proof: &[u8],
    ) -> bool {
        public
            .instances(sighash, Some(commitment))
            .is_some_and(|instances| self.0.verify(&instances, proof))
    }

    /// The digest of the compiled key.
    pub fn key_digest(&self) -> [u8; 32] {
        self.0.key.key_digest()
    }
}

/// The compiled payment statement.
#[derive(Debug)]
pub struct PaymentKey {
    key: CompiledKey,
    profile: BonsaiProfile,
}

impl PaymentKey {
    /// Compiles the statement for `profile`.
    pub fn new(profile: BonsaiProfile) -> Result<Self, String> {
        if profile != ZPQ_BLAKE2_160_V0_4_0 {
            return Err(alloc::format!(
                "no gates for the Bonsai profile {}",
                profile.name
            ));
        }
        CompiledKey::new::<true>().map(|key| Self { key, profile })
    }

    /// Proves the JoinSplit of `witness` over `sighash`, with `authorization` from the
    /// device whose key commitment, under `trapdoor`, has its registration leaf at
    /// `registration`.
    pub fn prove(
        &self,
        witness: &JoinSplitWitness,
        trapdoor: &KeyCommitmentTrapdoor,
        registration: &TreePath,
        sighash: &[u8; 32],
        authorization: &PaymentAuthorization,
    ) -> Result<Vec<u8>, String> {
        let instances = witness
            .public()?
            .instances(sighash, None)
            .ok_or("invalid public inputs")?;
        let keys = witness.fvk.to_bytes();
        let gates = gates::Witness {
            keys: &keys,
            trapdoor: &trapdoor.to_bytes(),
            mode: gates::WitnessMode::Payment {
                public_key: &authorization.public_key,
                registration,
                sighash,
                signature: &authorization.signature,
            },
        };
        self.key
            .prove(&witness.circuit::<true>(), &instances, &gates)
    }

    /// Returns whether `proof` proves a JoinSplit with these public inputs, signed
    /// over `sighash` by a registered Bonsai key.
    pub fn verify(&self, public: &JoinSplitPublic, sighash: &[u8; 32], proof: &[u8]) -> bool {
        public
            .instances(sighash, None)
            .is_some_and(|instances| self.key.verify(&instances, proof))
    }

    /// The Bonsai profile that the statement checks.
    pub fn profile(&self) -> BonsaiProfile {
        self.profile
    }

    /// The digest of the compiled key.
    pub fn key_digest(&self) -> [u8; 32] {
        self.key.key.key_digest()
    }
}

/// The compiled spending-key form of the JoinSplit, which a software wallet proves:
/// the circuit derives every key from `sk`. It is the pinned Recovery key.
#[derive(Debug)]
pub struct SoftwareKey(RecoveryKey);

impl SoftwareKey {
    /// Compiles the statement. Fails if the key differs from the pinned digest.
    pub fn new() -> Result<Self, String> {
        let empty = IronwoodJoinSplit::<true> {
            sk: Value::unknown(),
            inputs: core::array::from_fn(|_| InputNote {
                note: Value::unknown(),
                g_d: Value::unknown(),
                path: None,
                scope: Value::unknown(),
            }),
            outputs: core::array::from_fn(|_| OutputNote {
                g_d: Value::unknown(),
                pk_d: Value::unknown(),
                value: Value::unknown(),
                rho: Value::unknown(),
                rseed: Value::unknown(),
            }),
        };
        RecoveryKey::from_circuit(&empty).map(Self)
    }

    /// Proves the JoinSplit of `witness`, whose viewing key must be the one of `sk`,
    /// over `sighash`.
    pub fn prove(
        &self,
        sk: &SpendingKey,
        witness: &JoinSplitWitness,
        sighash: &[u8; 32],
    ) -> Result<Vec<u8>, String> {
        if FullViewingKey::from(sk) != witness.fvk {
            return Err("the notes are not under this spending key".into());
        }
        let instances = witness
            .public()?
            .instances(sighash, None)
            .ok_or("invalid public inputs")?;
        let (inputs, outputs) = witness.notes();
        let circuit = IronwoodJoinSplit::<true> {
            sk: Value::known(sk.clone()),
            inputs,
            outputs,
        };
        let paths = proof::paths(&circuit)?;
        self.0
            .prove_with_paths(&circuit, &instance_refs(&instances), &paths)
            .map(|proof| proof.to_bytes())
    }

    /// Returns whether `proof` proves a JoinSplit with these public inputs over
    /// `sighash`.
    pub fn verify(&self, public: &JoinSplitPublic, sighash: &[u8; 32], proof: &[u8]) -> bool {
        public.instances(sighash, None).is_some_and(|instances| {
            self.0
                .decode_proof(&instances, proof)
                .is_some_and(|proof| self.0.verify_instances(&instances, &proof))
        })
    }

    /// The digest of the compiled key.
    pub fn key_digest(&self) -> [u8; 32] {
        self.0.key_digest()
    }
}

/// A compiled statement of either mode.
#[derive(Debug)]
struct CompiledKey {
    key: HinokiKey,
    recipe: Recipe,
}

impl CompiledKey {
    /// Compile the statement of the mode `PAYMENT`.
    fn new<const PAYMENT: bool>() -> Result<Self, String> {
        let circuit = HardwareJoinSplit::<PAYMENT>::empty();
        let config = HardwareJoinSplit::<PAYMENT>::configure(&mut ConstraintSystem::default());
        let lengths = &preimages::lengths()[preimages::SPENDING_KEY_CALLS..];
        let (layout, cells) = Layout::discover(
            &circuit,
            &config.base,
            Some(lengths),
            Some((HARDWARE_REGION, config.bindings)),
        )?;
        let bindings = split_cells::<PAYMENT>(cells)?;
        let (binary, recipe) = binary::compile_with(
            BinaryCircuitBuilder::new().with_constant_folding(),
            layout.leaves,
            layout.roots,
            &layout.hashes,
            RECOVERY_HASH_WORD_BUDGETS,
            |circuit| gates::add(circuit, &bindings),
        )?;
        let mut extra = Vec::new();
        if !PAYMENT {
            extra.push(vec![
                InstanceValue::Unsigned(u64::BITS as u8);
                COMMITMENT_WORDS
            ]);
        }
        let key = HinokiKey::from_circuit_with_separated_binary(
            ROW_LOG,
            &circuit,
            if PAYMENT {
                PAYMENT_DOMAIN
            } else {
                VALIDITY_DOMAIN
            },
            Some(instance_shape_with(extra)),
            binary,
            PROFILE,
        )?;
        Ok(Self { key, recipe })
    }

    /// Prove `circuit` with its hash preimages and paths, and the gates' inputs.
    fn prove<const PAYMENT: bool>(
        &self,
        circuit: &HardwareJoinSplit<PAYMENT>,
        instances: &[Vec<Fp>],
        gates: &gates::Witness<'_>,
    ) -> Result<Vec<u8>, String> {
        let instances = instance_refs(instances);
        if !self.accepts(&instances) {
            return Err("invalid public inputs".into());
        }
        let paths = circuit
            .inputs
            .each_ref()
            .map(|input| input.path.clone().expect("a witness has every path"));
        let inputs = self.recipe.witness_inputs_with(
            &paths,
            &circuit.preimages()?,
            &gates::witness(gates)?,
        )?;
        self.key
            .prove_circuit_with_binary(circuit, &instances, &inputs)
            .map(|proof| proof.to_bytes())
    }

    /// Decode `proof` and verify it against `instances`.
    fn verify(&self, instances: &[Vec<Fp>], proof: &[u8]) -> bool {
        let instances = instance_refs(instances);
        self.accepts(&instances)
            && HinokiProof::from_bytes(&self.key, proof)
                .is_some_and(|proof| self.key.verify(&instances, &proof))
    }

    /// Check the shape of the public columns, and that the nullifiers differ, which
    /// the recovery statement leaves to its verifier.
    fn accepts(&self, instances: &[&[Fp]]) -> bool {
        let Some([first, second]) = instances
            .get(PRIMARY_COLUMN)
            .and_then(|column| column.get(NULLIFIER_ROW..COMMITMENT_ROW))
        else {
            return false;
        };
        first != second && self.key.accepts_instance(instances)
    }
}

/// Split the cells of [`HARDWARE_REGION`] in the order that [`bind_cells`] assigns
/// them.
fn split_cells<const PAYMENT: bool>(
    cells: Vec<halo2_proofs::plonk::hinoki::CellAddress>,
) -> Result<gates::Bindings, &'static str> {
    let expected = KEY_WORDS
        + if PAYMENT {
            ROOT_LIMBS + SIGHASH_WORDS + 1
        } else {
            COMMITMENT_WORDS
        };
    if cells.len() != expected {
        return Err("unexpected hardware binding cells");
    }
    let (keys, rest) = cells.split_at(KEY_WORDS);
    let mode = if PAYMENT {
        let (anchor, rest) = rest.split_at(ROOT_LIMBS);
        let (sighash, accepted) = rest.split_at(SIGHASH_WORDS);
        gates::Mode::Payment {
            anchor: anchor.to_vec(),
            sighash: sighash.to_vec(),
            accepted: accepted[0],
        }
    } else {
        gates::Mode::Validity {
            commitment: rest.to_vec(),
        }
    };
    Ok(gates::Bindings {
        keys: keys.to_vec(),
        mode,
    })
}

/// The hardware-wallet JoinSplit, with its private inputs.
struct HardwareJoinSplit<const PAYMENT: bool> {
    /// `ak`, `nk` and `rivk_ext`, as [`FullViewingKey::to_bytes`] encodes them.
    keys: Value<[[u8; FIELD_BYTES]; 3]>,
    inputs: [InputNote; NOTES],
    outputs: [OutputNote; NOTES],
}

impl<const PAYMENT: bool> HardwareJoinSplit<PAYMENT> {
    /// The circuit without witnesses, for compiling keys.
    fn empty() -> Self {
        Self {
            keys: Value::unknown(),
            inputs: core::array::from_fn(|_| InputNote {
                note: Value::unknown(),
                g_d: Value::unknown(),
                path: None,
                scope: Value::unknown(),
            }),
            outputs: core::array::from_fn(|_| OutputNote {
                g_d: Value::unknown(),
                pk_d: Value::unknown(),
                value: Value::unknown(),
                rho: Value::unknown(),
                rseed: Value::unknown(),
            }),
        }
    }

    /// The preimages of the delegated BLAKE2b calls, in synthesis order: the
    /// internal `rivk`, then the recovery statement's calls for each note.
    fn preimages(&self) -> Result<Vec<Vec<u8>>, &'static str> {
        let [ak, nk, rivk] = known(self.keys)?;
        let mut preimages = Vec::with_capacity(1 + 4 * NOTES);
        preimages.push(prf(&rivk, INTERNAL_RIVK_DOMAIN, &[&ak, &nk]));
        preimages.extend(note_calls(&self.inputs, &self.outputs)?);
        Ok(preimages)
    }
}

/// The recovery configuration, and the cells for the binary gates.
#[derive(Clone)]
struct HardwareConfig {
    base: Config,
    /// Every cell of this column is bound to the binary gates.
    bindings: Column<Advice>,
    /// The words of `C`, in the validity mode.
    commitment: Option<Column<InstanceColumn>>,
}

impl<const PAYMENT: bool> Circuit<Fp> for HardwareJoinSplit<PAYMENT> {
    type Config = HardwareConfig;
    type FloorPlanner = SimpleFloorPlanner;

    fn without_witnesses(&self) -> Self {
        Self::empty()
    }

    fn configure(meta: &mut ConstraintSystem<Fp>) -> Self::Config {
        let base = Config::configure::<true>(meta);
        let commitment = (!PAYMENT).then(|| {
            let column = meta.instance_column();
            meta.enable_equality(column);
            column
        });
        let bindings = meta.advice_column();
        meta.enable_equality(bindings);
        meta.require_binary_binding(bindings);
        HardwareConfig {
            base,
            bindings,
            commitment,
        }
    }

    fn synthesize(
        &self,
        config: Self::Config,
        mut layouter: impl Layouter<Fp>,
    ) -> Result<(), Error> {
        let base = &config.base;
        base.input_hashes[0].load_table(&mut layouter)?;
        base.curve.load(&mut layouter)?;
        let (nk, ivks, keys) =
            witness_keys(base, layouter.namespace(|| "hardware keys"), self.keys)?;
        join_split(
            base,
            layouter.namespace(|| "join-split"),
            &nk,
            &ivks,
            &self.inputs,
            &self.outputs,
        )?;
        bind_cells(&config, layouter.namespace(|| "hardware bindings"), &keys)
    }
}

/// Witness `ak`, `nk` and `rivk_ext` as canonical words, and derive `nk` and the
/// incoming viewing keys from them. Returns those and the twelve key words.
fn witness_keys(
    config: &Config,
    mut layouter: impl Layouter<Fp>,
    keys: Value<[[u8; FIELD_BYTES]; 3]>,
) -> Result<(Cell, [Cell; 2], Vec<CheckedWord>), Error> {
    let reduction = &config.reduction;
    let [ak, nk, rivk] = keys.transpose_array();
    let ak = reduction.witness_words(&mut layouter, "hardware ak", ak.map(le_words))?;
    let ak = reduction.require_base_words(layouter.namespace(|| "canonical ak"), &ak)?;
    let nk = reduction.witness_words(&mut layouter, "hardware nk", nk.map(le_words))?;
    let nk = reduction.require_base_words(layouter.namespace(|| "canonical nk"), &nk)?;
    // `rivk_ext` is a scalar, which can exceed the base modulus. Reducing it as a
    // 512-bit integer gives its canonical scalar words.
    let rivk = rivk.map(|rivk| {
        let mut wide = [0; 2 * FIELD_WORDS];
        wide[..FIELD_WORDS].copy_from_slice(&le_words(rivk));
        wide
    });
    let rivk = reduction.witness_words(&mut layouter, "hardware rivk", rivk)?;
    let rivk = reduction.reduce::<Scalar>(layouter.namespace(|| "canonical rivk"), &rivk)?;
    let words = ak
        .iter()
        .chain(nk.iter())
        .chain(rivk.iter())
        .cloned()
        .collect();
    let (nk, ivks) = viewing_keys(config, layouter, &ak, &nk, &rivk)?;
    Ok((nk, ivks, words))
}

/// Assign the cells that the binary gates bind: the key words, then in the
/// validity mode the words of `C`, and in the payment mode the anchor limbs, the
/// `SigHash` words and a constant zero for the signature check.
fn bind_cells(
    config: &HardwareConfig,
    mut layouter: impl Layouter<Fp>,
    keys: &[CheckedWord],
) -> Result<(), Error> {
    let HardwareConfig {
        base,
        bindings,
        commitment,
    } = config;
    layouter.assign_region(
        || HARDWARE_REGION,
        |mut region| {
            let mut row = 0..;
            let mut next = || row.next().expect("unbounded");
            for word in keys {
                word.copy_advice(|| "key word", &mut region, *bindings, next())?;
            }
            match commitment {
                Some(column) => {
                    for word in 0..COMMITMENT_WORDS {
                        region.assign_advice_from_instance(
                            || "C word",
                            *column,
                            word,
                            *bindings,
                            next(),
                        )?;
                    }
                }
                None => {
                    for limb in 0..ROOT_LIMBS {
                        region.assign_advice_from_instance(
                            || "anchor limb",
                            base.primary,
                            ROOT_ROW + limb,
                            *bindings,
                            next(),
                        )?;
                    }
                    for word in 0..SIGHASH_WORDS {
                        region.assign_advice_from_instance(
                            || "SigHash word",
                            base.sighash,
                            word,
                            *bindings,
                            next(),
                        )?;
                    }
                    region.assign_advice_from_constant(
                        || "signature accepted",
                        *bindings,
                        next(),
                        Fp::ZERO,
                    )?;
                }
            }
            Ok(())
        },
    )
}
