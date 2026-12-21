//! The parts of the hardware-wallet key switch that need no prover: the key
//! commitment, the secrets a device derives from its seed, the Bonsai profile and
//! the public values of a JoinSplit. A hardware wallet checks requests and signs
//! payments with these alone. The statements that use them are in
//! `circuit::hardware_wallet`.

use alloc::{string::String, vec::Vec};
use core::fmt;

use crate::{
    constants::MERKLE_DEPTH_ORCHARD,
    keys::{FullViewingKey, SpendingKey},
    note::{ExtractedNoteCommitment, RandomSeed, Rho, PRF_EXPAND_PERSONALIZATION},
    value::NoteValue,
    Address, Note, NoteVersion,
};

/// The supported JoinSplit sizes: each has this many inputs and as many outputs.
pub const JOINSPLIT_SIZES: [usize; 3] = [1, 2, 5];
/// The byte length of an Orchard spending key.
pub(crate) const KEY_BYTES: usize = 32;

/// The `PRF^expand` domain `D` of the key commitment. Not yet assigned in the
/// specification: no `PRF^expand` input of § 4.1.2 or a ZIP starts with it.
pub(crate) const COMMITMENT_DOMAIN: u8 = 0xfe;
/// The `PRF^expand` domain that derives `r` from `sk`, in
/// [`KeyCommitmentTrapdoor::from_spending_key`]. Not yet assigned either.
const TRAPDOOR_DOMAIN: u8 = 0xfd;
/// The byte length of the data committed beside the keys.
pub(crate) const KEY_COMMITMENT_EXTRA_BYTES: usize = 32;
/// The byte length of a key commitment: the whole `PRF^expand` output.
pub(crate) const KEY_COMMITMENT_BYTES: usize = 64;

/// The personalization of the BLAKE2b-512 digest whose first 32 bytes are `k`.
pub(crate) const BONSAI_KEY_ID_PERSONALIZATION: &[u8; 16] = b"ZcashBonsaiKeyID";
/// The leading bytes of the `PRF^expand_sk` calls in [`DeviceSecrets::derive`]. No
/// other `PRF^expand` call starts with them.
const BONSAI_SECRET_DOMAIN: u8 = 0xf0;
const BONSAI_PUBLIC_SEED_DOMAIN: u8 = 0xf1;

/// Bits of a W375 node: an 18-byte public seed, root, chain value or path sibling.
pub(crate) const NODE: usize = 8 * 18;
/// FORS openings, each a secret and a path of this height.
pub(crate) const FORS_TREES: usize = 18;
pub(crate) const FORS_HEIGHT: usize = 10;
/// Hypertree layer heights, bottom first.
pub(crate) const HEIGHTS: [usize; 2] = [9, 11];
pub(crate) const TOTAL_HEIGHT: usize = 9 + 11;
/// One base-2 chain per bit of a node.
pub(crate) const CHAINS: usize = NODE;
/// Bits of the counter in front of each one-time signature.
pub(crate) const COUNTER: usize = 32;
/// Bonsai public key bytes: the public seed and the root.
pub(crate) const PUBLIC_KEY_BYTES: usize = 2 * NODE / 8;
/// Bonsai signature bytes: the randomizer, FORS, then a one-time signature and a path
/// for each layer.
pub(crate) const SIGNATURE_BYTES: usize = (NODE
    + FORS_TREES * (1 + FORS_HEIGHT) * NODE
    + HEIGHTS.len() * (COUNTER + CHAINS * NODE)
    + TOTAL_HEIGHT * NODE)
    / 8;
/// The signing context of a hardware-wallet payment. The device signs `SigHash`
/// under it, and the circuit rebuilds the same message. Demo value, not assigned.
pub(crate) const CONTEXT: &[u8] = b"Zcash Ironwood HW spend";

/// The commitment `C` to a wallet's keys and to `extra`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyCommitment([u8; KEY_COMMITMENT_BYTES]);

/// The `extra` bytes that a [`KeyCommitment`] binds beside the keys. What they
/// carry belongs to the spend design, for example the digest of a key that
/// authorizes later spends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyCommitmentExtra([u8; KEY_COMMITMENT_EXTRA_BYTES]);

impl KeyCommitmentExtra {
    /// Wraps the bytes to commit to.
    pub fn from_bytes(bytes: [u8; KEY_COMMITMENT_EXTRA_BYTES]) -> Self {
        Self(bytes)
    }

    /// Returns the committed bytes.
    pub fn to_bytes(&self) -> [u8; KEY_COMMITMENT_EXTRA_BYTES] {
        self.0
    }
}

impl KeyCommitment {
    /// Commits to the keys of `fvk` and to `extra` under `trapdoor`.
    ///
    /// A key switch authorization proof can open the result only if `fvk` comes from a spending
    /// key with `use_qsk = false`, since the statement derives `rivk_ext` from `sk`.
    pub fn derive(
        fvk: &FullViewingKey,
        extra: &KeyCommitmentExtra,
        trapdoor: &KeyCommitmentTrapdoor,
    ) -> Self {
        let digest = blake2b_simd::Params::new()
            .personal(PRF_EXPAND_PERSONALIZATION)
            .hash(&commitment_preimage(fvk, extra, trapdoor));
        Self(*digest.as_array())
    }

    /// Parses a commitment from its encoding. Every byte string is one.
    pub fn from_bytes(bytes: [u8; KEY_COMMITMENT_BYTES]) -> Self {
        Self(bytes)
    }

    /// Returns the encoding of the commitment.
    pub fn to_bytes(&self) -> [u8; KEY_COMMITMENT_BYTES] {
        self.0
    }
}

/// The trapdoor `r` of a [`KeyCommitment`], which is all that hides the keys. A
/// wallet derives it with [`Self::from_spending_key`].
#[derive(Clone)]
pub struct KeyCommitmentTrapdoor([u8; KEY_BYTES]);

impl fmt::Debug for KeyCommitmentTrapdoor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Deliberately redacted: the trapdoor hides the committed keys.
        f.debug_struct("KeyCommitmentTrapdoor")
            .finish_non_exhaustive()
    }
}

impl KeyCommitmentTrapdoor {
    /// Derives the wallet's trapdoor from `sk`: the first 32 bytes of
    /// `PRF^expand_sk([0xFD])`.
    ///
    /// Opening the commitment again needs `r`, so it comes from `sk` rather than
    /// a random source: a wallet restored from its seed recovers it, and a device
    /// can hand it to the phone it pairs with. It stays as secret as `sk`.
    pub fn from_spending_key(sk: &SpendingKey) -> Self {
        let digest = blake2b_simd::Params::new()
            .personal(PRF_EXPAND_PERSONALIZATION)
            .hash(&[sk.to_bytes().as_slice(), &[TRAPDOOR_DOMAIN]].concat());
        let mut bytes = [0; KEY_BYTES];
        bytes.copy_from_slice(&digest.as_bytes()[..KEY_BYTES]);
        Self(bytes)
    }

    /// Parses a trapdoor from its encoding. Every byte string is one.
    pub fn from_bytes(bytes: [u8; KEY_BYTES]) -> Self {
        Self(bytes)
    }

    /// Returns the encoding of the trapdoor.
    pub fn to_bytes(&self) -> [u8; KEY_BYTES] {
        self.0
    }
}

/// The input of `PRF^expand` that gives the commitment: `r || D || fvk || extra`.
pub(crate) fn commitment_preimage(
    fvk: &FullViewingKey,
    extra: &KeyCommitmentExtra,
    trapdoor: &KeyCommitmentTrapdoor,
) -> Vec<u8> {
    [
        trapdoor.0.as_slice(),
        &[COMMITMENT_DOMAIN],
        &fvk.to_bytes(),
        &extra.0,
    ]
    .concat()
}

/// The secrets a hardware wallet derives from an account's spending key for the key
/// switch. Each is the start of `PRF^expand_sk` under its own leading byte, and `r`
/// is [`KeyCommitmentTrapdoor::from_spending_key`]. So a device restored from the
/// same seed derives the same Bonsai key and `C`, and viewing keys alone give
/// neither.
pub struct DeviceSecrets {
    /// The secret that the Bonsai key is built from.
    pub bonsai_secret: [u8; 36],
    /// The Bonsai key's public seed.
    pub bonsai_public_seed: [u8; 18],
    /// The trapdoor `r` of the key commitment.
    pub trapdoor: KeyCommitmentTrapdoor,
}

impl fmt::Debug for DeviceSecrets {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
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
            bonsai_secret: expand(BONSAI_SECRET_DOMAIN)[..36].try_into().expect(prefix),
            bonsai_public_seed: expand(BONSAI_PUBLIC_SEED_DOMAIN)[..18]
                .try_into()
                .expect(prefix),
            trapdoor: KeyCommitmentTrapdoor::from_spending_key(sk),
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

/// The v2 profile of `zpq-blake2-160` (W375), the only one with gates.
pub const BONSAI_V2: BonsaiProfile = BonsaiProfile {
    name: "zpq-blake2-160 v2 (W375)",
    public_key_bytes: PUBLIC_KEY_BYTES,
    signature_bytes: SIGNATURE_BYTES,
    context: CONTEXT,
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

/// The path from a leaf to the root: its position and the sibling at each level,
/// from the leaf level up.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TreePath {
    /// The position of the leaf.
    pub position: u32,
    /// The sibling digest at each level, from the leaf level up.
    pub siblings: [[u8; 32]; MERKLE_DEPTH_ORCHARD],
}

impl TreePath {
    /// A path of empty siblings at position zero, for a zero-value input, whose
    /// root the statement does not compare with the anchor.
    pub fn dummy() -> Self {
        Self {
            position: 0,
            siblings: [[0; 32]; MERKLE_DEPTH_ORCHARD],
        }
    }
}

/// The public inputs of a hardware-wallet JoinSplit, besides `SigHash` and, for
/// validity, `C`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JoinSplitPublic {
    /// The root of the tree that every nonzero input is in.
    pub anchor: [u8; 32],
    /// The nullifier of each input.
    pub nullifiers: Vec<[u8; 32]>,
    /// The extracted commitment of each output.
    pub commitments: Vec<[u8; 32]>,
    /// The value of the inputs minus the value of the outputs.
    pub value_balance: i64,
}

/// The notes of a hardware-wallet JoinSplit and the viewing key they are under:
/// what the phone holds.
#[derive(Clone, Debug)]
pub struct JoinSplitWitness {
    pub(crate) fvk: FullViewingKey,
    pub(crate) anchor: [u8; 32],
    pub(crate) inputs: Vec<(Note, TreePath)>,
    pub(crate) outputs: Vec<Note>,
}

impl JoinSplitWitness {
    /// Spends `inputs`, each a note of `fvk` with its path to `anchor`, into a note
    /// for each of `outputs`: a recipient, a value and an `rseed`. Output `i` takes the
    /// nullifier of input `i` as its `rho`. A zero-value input may have any path,
    /// such as the one [`Self::dummy_input`] gives. There must be as many outputs as
    /// inputs, and that count must be one of [`JOINSPLIT_SIZES`].
    pub fn new(
        fvk: FullViewingKey,
        anchor: [u8; 32],
        inputs: Vec<(Note, TreePath)>,
        outputs: Vec<(Address, u64, [u8; 32])>,
    ) -> Result<Self, String> {
        if inputs.len() != outputs.len() {
            return Err("a JoinSplit has as many outputs as inputs".into());
        }
        if !JOINSPLIT_SIZES.contains(&inputs.len()) {
            return Err(alloc::format!(
                "no JoinSplit of {} notes; the sizes are {JOINSPLIT_SIZES:?}",
                inputs.len()
            ));
        }
        for (note, _) in &inputs {
            if fvk.scope_for_address(&note.recipient()).is_none() {
                return Err("an input note is not for this viewing key".into());
            }
            if note.version() != NoteVersion::V3 {
                return Err("an input note is not an Ironwood note".into());
            }
        }
        let mut notes = Vec::with_capacity(outputs.len());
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
            outputs: notes,
        })
    }

    /// The number of inputs, which is also the number of outputs.
    pub fn notes(&self) -> usize {
        self.inputs.len()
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
    pub fn input_notes(&self) -> Vec<Note> {
        self.inputs.iter().map(|(note, _)| *note).collect()
    }

    /// The notes that the JoinSplit creates.
    pub fn output_notes(&self) -> Vec<Note> {
        self.outputs.clone()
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
                .iter()
                .map(|(note, _)| note.nullifier(&self.fvk).to_bytes())
                .collect(),
            commitments: self
                .outputs
                .iter()
                .map(|note| ExtractedNoteCommitment::from(note.commitment()).to_bytes())
                .collect(),
            value_balance: i64::try_from(balance).map_err(|_| "value balance out of range")?,
        })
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
