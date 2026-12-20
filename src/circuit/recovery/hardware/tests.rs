use std::sync::OnceLock;

use zpq_blake2_160::{KeyMode, SigningKey};

use super::*;
use crate::keys::{Scope, SpendingKey};

/// Compile each statement once for every test.
fn validity_key() -> &'static ValidityKey {
    static KEY: OnceLock<ValidityKey> = OnceLock::new();
    KEY.get_or_init(|| ValidityKey::new().expect("compile validity"))
}

fn payment_key() -> &'static PaymentKey {
    static KEY: OnceLock<PaymentKey> = OnceLock::new();
    KEY.get_or_init(|| PaymentKey::new(ZPQ_BLAKE2_160_V0_4_0).expect("compile payment"))
}

/// Deterministic test bytes.
fn bytes(seed: u8) -> [u8; 32] {
    *blake2b_simd::Params::new()
        .hash_length(32)
        .hash(&[seed])
        .as_array()
        .first_chunk()
        .unwrap()
}

/// A wallet: its spending key, its Bonsai key and its key commitment.
struct Wallet {
    fvk: FullViewingKey,
    bonsai: SigningKey,
    public_key: Vec<u8>,
    trapdoor: KeyCommitmentTrapdoor,
    commitment: KeyCommitment,
}

impl Wallet {
    fn new(seed: u8) -> Self {
        let sk = SpendingKey::from_bytes(bytes(seed)).unwrap();
        let fvk = FullViewingKey::from(&sk);
        let mut secret = [seed; 40];
        let bonsai = SigningKey::from_seed(KeyMode::Regular, &mut secret, [seed; 20]);
        let public_key = bonsai.public_key().to_vec();
        let trapdoor = KeyCommitmentTrapdoor::from_bytes(bytes(seed.wrapping_add(100)));
        let extra = ZPQ_BLAKE2_160_V0_4_0.key_digest(&public_key);
        let commitment = KeyCommitment::derive(&fvk, &extra, &trapdoor);
        Self {
            fvk,
            bonsai,
            public_key,
            trapdoor,
            commitment,
        }
    }

    /// A note of `value` to this wallet, with fresh `rho` and `rseed` from `seed`.
    fn note(&self, value: u64, scope: Scope, seed: u8) -> Note {
        let (note, _) = JoinSplitWitness::dummy_input(&self.fvk, bytes(seed), bytes(seed ^ 0xff))
            .expect("a valid note");
        Note::from_parts(
            self.fvk.address_at(3u32, scope),
            NoteValue::from_raw(value),
            note.rho(),
            *note.rseed(),
            NoteVersion::V3,
        )
        .unwrap()
    }

    fn sign(&self, sighash: &[u8; 32]) -> PaymentAuthorization {
        PaymentAuthorization {
            public_key: self.public_key.clone(),
            signature: self
                .bonsai
                .sign(sighash, ZPQ_BLAKE2_160_V0_4_0.context)
                .unwrap()
                .to_vec(),
        }
    }
}

/// A tree with two notes of `alice`, then Alice's and Bob's registrations.
struct Chain {
    alice: Wallet,
    bob: Wallet,
    notes: [Note; 2],
    tree: HardwareTree,
}

impl Chain {
    fn new() -> Self {
        let alice = Wallet::new(1);
        let bob = Wallet::new(2);
        let notes = [
            alice.note(9, Scope::External, 3),
            alice.note(5, Scope::Internal, 4),
        ];
        let mut tree = HardwareTree::default();
        for note in &notes {
            tree.append(note_leaf(note));
        }
        tree.append(registration_leaf(&alice.commitment));
        tree.append(registration_leaf(&bob.commitment));
        Self {
            alice,
            bob,
            notes,
            tree,
        }
    }

    /// Spend both notes of Alice into a payment of 10 and change of 3.
    fn payment(&self) -> JoinSplitWitness {
        let recipient = self.bob.fvk.address_at(0u32, Scope::External);
        let change = self.alice.fvk.address_at(0u32, Scope::Internal);
        JoinSplitWitness::new(
            self.alice.fvk.clone(),
            self.tree.root(),
            [0, 1].map(|position| {
                (
                    self.notes[position],
                    self.tree.path(position as u32).unwrap(),
                )
            }),
            [(recipient, 10, bytes(20)), (change, 3, bytes(21))],
        )
        .unwrap()
    }
}

/// Whether the statement rejects: the prover fails, or the verifier rejects its proof.
fn rejected(proof: Result<Vec<u8>, String>, verify: impl Fn(&[u8]) -> bool) -> bool {
    match proof {
        Err(error) => {
            std::eprintln!("prover refused: {error}");
            true
        }
        Ok(proof) => {
            let accepted = verify(&proof);
            std::eprintln!("verifier accepted: {accepted}");
            !accepted
        }
    }
}

#[test]
fn leaf_contexts_differ() {
    let chain = Chain::new();
    let commitment = chain.alice.commitment.to_bytes();
    assert_ne!(
        registration_leaf(&chain.alice.commitment),
        note_leaf_of_bytes(&commitment)
    );
    let path = chain.tree.path(2).unwrap();
    assert_eq!(
        path.root(registration_leaf(&chain.alice.commitment)),
        chain.tree.root()
    );
    assert_ne!(
        path.root(note_leaf_of_bytes(&commitment)),
        chain.tree.root()
    );
}

#[test]
fn validity_opens_the_public_commitment() {
    let chain = Chain::new();
    let wallet = &chain.alice;
    let dummy = JoinSplitWitness::dummy_input(&wallet.fvk, bytes(30), bytes(31)).unwrap();
    let change = wallet.fvk.address_at(0u32, Scope::Internal);
    let witness = JoinSplitWitness::new(
        wallet.fvk.clone(),
        chain.tree.root(),
        [(chain.notes[0], chain.tree.path(0).unwrap()), dummy],
        [(change, 8, bytes(32)), (change, 0, bytes(33))],
    )
    .unwrap();
    let public = witness.public().unwrap();
    assert_eq!(public.value_balance, 1);
    let sighash = bytes(34);
    let extra = ZPQ_BLAKE2_160_V0_4_0.key_digest(&wallet.public_key);
    let proof = validity_key()
        .prove(&witness, &wallet.trapdoor, &extra, &sighash)
        .unwrap();
    std::eprintln!("validity proof: {} bytes", proof.len());
    assert!(validity_key().verify(&public, &wallet.commitment, &sighash, &proof));
    assert!(!validity_key().verify(&public, &chain.bob.commitment, &sighash, &proof));
    assert!(!validity_key().verify(&public, &wallet.commitment, &bytes(35), &proof));

    // A commitment to another Bonsai key does not open to the public one.
    let other = ZPQ_BLAKE2_160_V0_4_0.key_digest(&chain.bob.public_key);
    assert!(rejected(
        validity_key().prove(&witness, &wallet.trapdoor, &other, &sighash),
        |proof| validity_key().verify(&public, &wallet.commitment, &sighash, proof),
    ));
}

#[test]
fn payment_needs_a_registered_key_and_its_signature() {
    let chain = Chain::new();
    let wallet = &chain.alice;
    let key = payment_key();
    let witness = chain.payment();
    let public = witness.public().unwrap();
    let sighash = bytes(40);
    let registration = chain.tree.path(2).unwrap();
    let authorization = wallet.sign(&sighash);

    let proof = key
        .prove(
            &witness,
            &wallet.trapdoor,
            &registration,
            &sighash,
            &authorization,
        )
        .unwrap();
    std::eprintln!("payment proof: {} bytes", proof.len());
    assert!(key.verify(&public, &sighash, &proof));
    // The transaction changed after signing.
    assert!(!key.verify(&public, &bytes(41), &proof));
    let mut changed = public.clone();
    changed.value_balance += 1;
    assert!(!key.verify(&changed, &sighash, &proof));

    let verify = |proof: &[u8]| key.verify(&public, &sighash, proof);
    // A signature over another SigHash.
    let other = wallet.sign(&bytes(41));
    assert!(rejected(
        key.prove(&witness, &wallet.trapdoor, &registration, &sighash, &other),
        verify,
    ));
    // A key that the phone made, which no registered commitment binds.
    let phone = Wallet::new(9);
    assert!(rejected(
        key.prove(
            &witness,
            &wallet.trapdoor,
            &registration,
            &sighash,
            &phone.sign(&sighash)
        ),
        verify,
    ));
    // Bob's registration, and the leaf of a note passed off as a registration.
    for position in [3, 0] {
        assert!(rejected(
            key.prove(
                &witness,
                &wallet.trapdoor,
                &chain.tree.path(position).unwrap(),
                &sighash,
                &authorization,
            ),
            verify,
        ));
    }
}

#[test]
fn software_spends_from_the_shared_tree() {
    // Registration leaves sit in the same tree, and a software wallet still spends.
    let chain = Chain::new();
    let alice = SpendingKey::from_bytes(bytes(1)).unwrap();
    let key = SoftwareKey::new().expect("the pinned Recovery key");
    let witness = chain.payment();
    let public = witness.public().unwrap();
    let sighash = bytes(40);
    let proof = key.prove(&alice, &witness, &sighash).unwrap();
    std::eprintln!("software proof: {} bytes", proof.len());
    assert!(key.verify(&public, &sighash, &proof));
    assert!(!key.verify(&public, &bytes(41), &proof));
    let bob = SpendingKey::from_bytes(bytes(2)).unwrap();
    assert!(key.prove(&bob, &witness, &sighash).is_err());
}
