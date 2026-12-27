use super::*;
use ssz::{Decode, Encode};

const SEED: [u8; XMSS_SECRET_KEY_BYTES_LEN] = [0x34; XMSS_SECRET_KEY_BYTES_LEN];
const MESSAGE: [u8; XMSS_MESSAGE_BYTES_LEN] = [0xf2; XMSS_MESSAGE_BYTES_LEN];

#[test]
fn signs_only_at_the_leaves_of_the_key() {
    for (log2_leaves, last) in [(2, 3), (4, 15)] {
        let secret_key = XmssSecretKey::from_seed_pruned(&SEED, log2_leaves).unwrap();
        assert_eq!(secret_key.leaf_indices(), 0..=last);
        for leaf in [0, last] {
            let signature = secret_key.sign(&MESSAGE, leaf).unwrap();
            assert_eq!(signature.leaf_index(), leaf);
            assert!(verify(&secret_key.public_key(), &MESSAGE, &signature));
        }
        for leaf_index in [last + 1, LeafIndex::MAX] {
            assert_eq!(
                secret_key.sign(&MESSAGE, leaf_index).unwrap_err(),
                Error::LeafOutOfRange {
                    leaf_index,
                    first: 0,
                    last
                }
            );
        }
    }
    assert_eq!(
        XmssSecretKey::from_seed_pruned(&SEED, 33).unwrap_err(),
        Error::TooManyLeaves(33)
    );
    for log2_leaves in [0, 1] {
        assert_eq!(
            XmssSecretKey::from_seed_pruned(&SEED, log2_leaves).unwrap_err(),
            Error::TooFewLeaves(log2_leaves)
        );
    }
}

/// Keys of one seed with different leaf counts have different public parameters, and every
/// one-time key is hashed from the public parameter: a leaf index that both sign at is two
/// different one-time keys.
#[test]
fn keys_of_one_seed_with_different_leaf_counts_share_no_one_time_key() {
    let small = XmssSecretKey::from_seed_pruned(&SEED, 2).unwrap();
    let large = XmssSecretKey::from_seed_pruned(&SEED, 3).unwrap();
    assert_ne!(
        small.public_key().as_bytes()[..20],
        large.public_key().as_bytes()[..20]
    );
}

/// A batch, and keys that prepared or loaded their traversal, sign as a fresh key does.
#[test]
fn batches_and_loaded_states_give_the_same_signatures() {
    let fresh = XmssSecretKey::from_seed_pruned(&SEED, 11).unwrap();
    let prepared = XmssSecretKey::from_seed_pruned(&SEED, 11).unwrap();
    assert_eq!(prepared.state_to_bytes(), None);
    prepared.prepare(1020);
    let state = prepared.state_to_bytes().unwrap();
    let loaded = XmssSecretKey::from_seed_pruned(&SEED, 11).unwrap();
    assert!(!loaded.load_state(&state[1..]));
    assert!(loaded.load_state(&state));

    for key in [&prepared, &loaded] {
        let jobs: Vec<_> = (1020..1028)
            .map(|leaf| {
                (
                    key,
                    signing_root_message(Hash256::repeat_byte(leaf as u8)),
                    leaf,
                )
            })
            .collect();
        let signatures = std::sync::Mutex::new(vec![None; jobs.len()]);
        sign_many(&jobs, 3, |k, signature| {
            signatures.lock().unwrap()[k] = Some(signature)
        })
        .unwrap();
        for ((_, message, leaf), signature) in jobs.iter().zip(signatures.into_inner().unwrap()) {
            assert_eq!(signature, Some(fresh.sign(message, *leaf).unwrap()));
        }
    }

    let outside = [(&fresh, MESSAGE, 0), (&fresh, MESSAGE, 1 << 11)];
    let signed = |_, _| panic!("a job was signed");
    assert_eq!(
        sign_many(&outside, 2, signed).unwrap_err(),
        Error::LeafOutOfRange {
            leaf_index: 1 << 11,
            first: 0,
            last: (1 << 11) - 1
        }
    );
}

/// The bytes that `lean_xmss::sign` of leanVM bindings-v0.26.0 gives. A retry signs again, so
/// other bytes for the same message, after an update, would show two codewords of one leaf.
#[test]
fn signatures_are_those_of_the_original_signer() {
    let secret_key = XmssSecretKey::from_seed_pruned(&SEED, 11).unwrap();
    let signatures: Vec<u8> = [0, 1023, 1024, 2047]
        .iter()
        .flat_map(|leaf| secret_key.sign(&MESSAGE, *leaf).unwrap().to_bytes())
        .collect();
    assert_eq!(
        hex::encode(ethereum_hashing::hash_fixed(&signatures)),
        "115e428323a17feb0556bcdf10b2bdb7fae30ebae9b2d93db19568dc6c28912e"
    );
}

/// Fixture from leanVM bindings-v0.26.0, crates/lean_xmss/tests/lean_xmss/known_answer.hex.
/// The message follows known_seed_and_message in crates/lean_xmss/src/scheme.rs.
#[test]
fn verifies_the_lean_xmss_known_answer() {
    let mut lines = include_str!("../test_vectors/known_answer.hex").lines();
    let public_key =
        XmssPublicKey::from_bytes(&hex::decode(lines.next().unwrap()).unwrap()).unwrap();
    let signature =
        XmssSignature::from_bytes(&hex::decode(lines.next().unwrap()).unwrap()).unwrap();
    let message = std::array::from_fn(|i| (7 * i + 3) as u8);
    assert_eq!(signature.leaf_index(), 0xA5C3_7E19);
    assert!(verify(&public_key, &message, &signature));

    assert!(!verify(&public_key, &MESSAGE, &signature));
    let mut other_key = public_key.to_bytes();
    other_key[0] ^= 1;
    assert!(!verify(&other_key.into(), &message, &signature));
    // One byte of the leaf index, randomizer, chain values and Merkle path.
    for i in [3, 4, 24, 1624] {
        let mut corrupted = signature.to_bytes();
        corrupted[i] ^= 1;
        assert!(
            !verify(&public_key, &message, &corrupted.into()),
            "byte {i}"
        );
    }
}

/// Public keys and SHA-256 digests of signatures from py-lean-pq 0.26.0. Its cache file is not
/// the tree file of a key here, which keeps another level.
#[test]
fn matches_python_bindings() {
    let vectors = [
        (
            4,
            3,
            "0x13bb80d0acbf1419e2bc24cc8770229036f262b06852db0526b7f3fe67601bc02cf56bb642ccd43e",
            "9c47332a8b83a735bcfc4820752430841dd68eeef5d59a040ff13d6977add341",
        ),
        // A key that spans two of the subtrees that a signature recomputes.
        (
            11,
            1024,
            "0xb301c72c6ef85f2fd13b6311971de296d7c46854b8175023797697dbc1353a11b4d06170f59c0379",
            "30090b3c1265d95db8e0877dafacdeeb67fa900a41b48e68fb9c669bc82d20a8",
        ),
    ];
    let digest = |bytes: &[u8]| hex::encode(ethereum_hashing::hash_fixed(bytes));
    for (log2_leaves, leaf, public_key, signature_digest) in vectors {
        let secret_key = XmssSecretKey::from_seed_pruned(&SEED, log2_leaves).unwrap();
        let signature = secret_key.sign(&MESSAGE, leaf).unwrap();
        assert_eq!(secret_key.public_key().to_string(), public_key);
        assert_eq!(digest(signature.as_bytes()), signature_digest);
    }
}

#[test]
fn cache_reloads_the_key() {
    let key = XmssSecretKey::from_seed_pruned(&SEED, 11).unwrap();
    let public_key = key.public_key();
    let bytes = key.cache_to_bytes();

    let restored = XmssSecretKey::from_cache_bytes(&SEED, public_key, &bytes).unwrap();
    assert_eq!(restored.public_key(), public_key);
    assert_eq!(restored.leaf_indices(), key.leaf_indices());
    // Either side of the boundary between the two cached subtrees.
    for leaf in [1023, 1024] {
        assert_eq!(
            restored.sign(&MESSAGE, leaf).unwrap(),
            key.sign(&MESSAGE, leaf).unwrap()
        );
    }

    let mut tampered = bytes.clone();
    tampered[8] ^= 1;
    for (seed, public_key, bytes) in [
        (SEED, public_key, &bytes[..7]),
        (SEED, public_key, &bytes[..bytes.len() - 1]),
        (SEED, public_key, &tampered),
        (SEED, XmssPublicKey::empty(), &bytes),
        ([0x35; XMSS_SECRET_KEY_BYTES_LEN], public_key, &bytes),
    ] {
        assert!(XmssSecretKey::from_cache_bytes(&seed, public_key, bytes).is_none());
    }
}

#[test]
fn loads_keys_below_2_20_leaves_from_tree_files_of_expanded_keys() {
    // A key of `2^20` leaves or more converts one: `initialized_validators` tests that.
    let key = XmssSecretKey::from_seed_pruned(&SEED, 11).unwrap();
    let old_tree = lean_xmss::LeanXmssExpandedSecretKey::pruned(&SEED, 11)
        .unwrap()
        .cache_to_bytes();
    let loaded = XmssSecretKey::from_expanded_cache_bytes(&SEED, key.public_key(), &old_tree);
    assert_eq!(loaded.unwrap().cache_to_bytes(), key.cache_to_bytes());
    // Its own tree file, another public key, or the old file with a node changed: refused.
    let mut changed = old_tree.clone();
    *changed.last_mut().unwrap() ^= 1;
    for (public_key, bytes) in [
        (key.public_key(), &key.cache_to_bytes()),
        (XmssPublicKey::empty(), &old_tree),
        (key.public_key(), &changed),
    ] {
        assert!(XmssSecretKey::from_expanded_cache_bytes(&SEED, public_key, bytes).is_none());
    }
}

#[test]
fn ssz_and_tree_hash() {
    let raw: Vec<u8> = (0..2264).map(|i| i as u8).collect();
    assert!(<XmssPublicKey as Encode>::is_ssz_fixed_len());
    assert!(<XmssSignature as Encode>::is_ssz_fixed_len());
    assert_eq!(<XmssPublicKey as Encode>::ssz_fixed_len(), 40);
    assert_eq!(<XmssSignature as Encode>::ssz_fixed_len(), 2264);
    assert!(XmssPublicKey::from_bytes(&raw[..39]).is_err());

    let public_key = XmssPublicKey::from_ssz_bytes(&raw[..40]).unwrap();
    assert_eq!(public_key.as_ssz_bytes(), raw[..40]);
    assert!(XmssPublicKey::from_ssz_bytes(&raw[..39]).is_err());
    assert_eq!(
        hex::encode(public_key.tree_hash_root()),
        "6032bb14a2dc38d055bb806a766a1082c6c56d2b2662c42eabce7c25a3cf157d"
    );

    let signature = XmssSignature::from_ssz_bytes(&raw).unwrap();
    assert_eq!(signature.as_ssz_bytes(), raw);
    assert!(XmssSignature::from_ssz_bytes(&raw[..2263]).is_err());
    assert_eq!(
        hex::encode(signature.tree_hash_root()),
        "68ce5eed00e196e45a9873d4034f4c06d721459a954bc9e21bac4303864f84bb"
    );
}

#[test]
fn serde_uses_prefixed_hex() {
    let public_key = XmssPublicKey::from([0xab; XMSS_PUBLIC_KEY_BYTES_LEN]);
    let json = format!("\"0x{}\"", "ab".repeat(40));
    assert_eq!(serde_json::to_string(&public_key).unwrap(), json);
    assert_eq!(
        serde_json::from_str::<XmssPublicKey>(&json).unwrap(),
        public_key
    );

    // No prefix, bad hex, wrong length.
    for invalid in [
        "ab".repeat(40),
        format!("0x{}", "zz".repeat(40)),
        "0xab".to_string(),
    ] {
        assert!(invalid.parse::<XmssPublicKey>().is_err());
    }
}
