//! Signs with XMSS keys, only at leaves that the slashing protection database has reserved.

use parking_lot::Mutex;
use slashing_protection::ReservedLeaf;
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};
use std::{fs, io};
use types::Hash256;
use xmss::{LeafIndex, XmssPublicKey, XmssSecretKey, XmssSignature, signing_root_message};

/// The XMSS key of a validator, and what it keeps between signatures to sign faster. How it does
/// that is private to this type: callers only prepare, sign and save.
pub struct XmssSigner {
    key: XmssSecretKey,
    public_key: XmssPublicKey,
    frontier_path: PathBuf,
    saved_frontier: Mutex<Option<Vec<u8>>>,
}

impl XmssSigner {
    /// `frontier_path` is where [`Self::save_frontier`] keeps public nodes of the key. A file that
    /// is missing or not the key's costs time, not safety.
    pub fn new(key: XmssSecretKey, frontier_path: PathBuf) -> Self {
        let saved_frontier = fs::read(&frontier_path)
            .ok()
            .filter(|frontier| key.load_frontier(frontier));
        Self {
            public_key: key.public_key(),
            key,
            frontier_path,
            saved_frontier: Mutex::new(saved_frontier),
        }
    }

    pub fn public_key(&self) -> XmssPublicKey {
        self.public_key
    }

    pub fn last_leaf(&self) -> LeafIndex {
        *self.key.leaf_indices().end()
    }

    /// Computes ahead what the signature at `leaf_index` needs. Blocking.
    pub fn prepare(&self, leaf_index: LeafIndex) {
        if self.key.leaf_indices().contains(&leaf_index) {
            self.key.prepare(leaf_index);
        }
    }

    /// Writes what [`Self::prepare`] computed to disk, if it changed, for the next start.
    pub fn save_frontier(&self) -> io::Result<()> {
        let mut saved = self.saved_frontier.lock();
        let frontier = self.key.frontier_to_bytes();
        if let Some(frontier) = &frontier
            && *saved != Some(frontier.clone())
        {
            let partial = self.frontier_path.with_extension("frontier.partial");
            fs::write(&partial, frontier)?;
            fs::rename(&partial, &self.frontier_path)?;
            *saved = Some(frontier.clone());
        }
        Ok(())
    }
}

/// Signs each leaf's signing root with the signer beside it, on up to `threads` threads of a pool
/// that all calls share. `None` for a leaf that gave no signature that verifies: the leaf is
/// spent. Blocking.
pub fn sign_reserved_leaves(
    jobs: Vec<(Arc<XmssSigner>, ReservedLeaf)>,
    threads: usize,
) -> Vec<Option<XmssSignature>> {
    let signatures: Vec<OnceLock<XmssSignature>> = jobs.iter().map(|_| OnceLock::new()).collect();
    let (indices, to_sign): (Vec<_>, Vec<_>) = jobs
        .iter()
        .enumerate()
        .filter(|(_, (signer, leaf))| *leaf.xmss_public_key() == signer.public_key)
        .map(|(i, (signer, leaf))| {
            let message = signing_root_message(leaf.signing_root());
            (i, (&signer.key, message, leaf.leaf_index()))
        })
        .unzip();
    let result = xmss::sign_many(&to_sign, threads, |k, signature| {
        let (_, message, leaf_index) = &to_sign[k];
        let (signer, _) = &jobs[indices[k]];
        if signature.leaf_index() == *leaf_index
            && xmss::verify(&signer.public_key, message, &signature)
        {
            let _ = signatures[indices[k]].set(signature);
        }
    });
    if let Err(error) = result {
        tracing::error!(?error, "XMSS signing failed");
    }
    signatures.into_iter().map(OnceLock::into_inner).collect()
}

/// Whether `signature` is the key's signature of `signing_root`.
pub fn verify_signing_root(
    public_key: &XmssPublicKey,
    signing_root: Hash256,
    signature: &XmssSignature,
) -> bool {
    xmss::verify(public_key, &signing_root_message(signing_root), signature)
}

#[cfg(test)]
mod tests {
    use super::*;
    use slashing_protection::{SlashingDatabase, XmssKeyToLoad};
    use tempfile::{TempDir, tempdir};
    use xmss_leaf_counter::Window;

    fn signer(dir: &TempDir, i: u8) -> XmssSigner {
        let key = XmssSecretKey::from_seed_pruned(&[i; 32], 10).unwrap();
        XmssSigner::new(key, dir.path().join(format!("{i}.frontier")))
    }

    fn database(dir: &TempDir, signers: &[&XmssSigner]) -> SlashingDatabase {
        let database = SlashingDatabase::create(&dir.path().join("slashing.sqlite")).unwrap();
        let validator = bls::PublicKeyBytes::empty();
        database.register_validator(validator).unwrap();
        for signer in signers {
            let xmss_public_key = signer.public_key();
            database
                .raise_xmss_leaf_counters(&[(validator, xmss_public_key)], 1)
                .unwrap();
            let key = XmssKeyToLoad {
                validator,
                xmss_public_key,
                window: Window {
                    first: 1,
                    limit: 1 << 10,
                },
            };
            database.load_xmss_keys(&[key]).unwrap();
        }
        database
    }

    fn reserve(database: &SlashingDatabase, signer: &XmssSigner, root: u8) -> ReservedLeaf {
        let message = (signer.public_key(), Hash256::repeat_byte(root));
        let mut leaves = database.reserve_xmss_leaves(&[message]);
        leaves.pop().unwrap().unwrap()
    }

    /// What a fault in the signer looks like: its signatures do not verify.
    #[test]
    fn a_signature_that_does_not_verify_is_not_released_and_spends_its_leaf() {
        let dir = tempdir().unwrap();
        let good = signer(&dir, 1);
        let mut faulty = signer(&dir, 2);
        faulty.public_key = signer(&dir, 3).public_key();
        let database = database(&dir, &[&good, &faulty]);
        let (good, faulty) = (Arc::new(good), Arc::new(faulty));
        let jobs = [&faulty, &good, &faulty]
            .iter()
            .zip(1..)
            .map(|(signer, root)| ((*signer).clone(), reserve(&database, signer, root)))
            .collect();
        let signatures = sign_reserved_leaves(jobs, 2);
        assert_eq!((&signatures[0], &signatures[2]), (&None, &None));
        let signature = signatures[1].as_ref().unwrap();
        let root = Hash256::repeat_byte(2);
        assert!(verify_signing_root(&good.public_key(), root, signature));
        assert_eq!(reserve(&database, &faulty, 9).leaf_index(), 3);
    }

    #[test]
    fn a_leaf_of_another_key_is_not_signed() {
        let dir = tempdir().unwrap();
        let (one, two) = (signer(&dir, 1), signer(&dir, 2));
        let database = database(&dir, &[&one, &two]);
        let leaf = reserve(&database, &one, 1);
        assert_eq!(
            sign_reserved_leaves(vec![(Arc::new(two), leaf)], 2),
            vec![None]
        );
    }

    #[test]
    fn a_frontier_file_that_is_not_the_keys_is_not_used() {
        let dir = tempdir().unwrap();
        let other = signer(&dir, 1);
        other.prepare(5);
        other.save_frontier().unwrap();
        std::fs::rename(dir.path().join("1.frontier"), dir.path().join("2.frontier")).unwrap();
        let signer = signer(&dir, 2);
        assert_eq!(*signer.saved_frontier.lock(), None);
        signer.prepare(5);
        signer.save_frontier().unwrap();
        let reloaded = super::tests::signer(&dir, 2);
        assert!(reloaded.saved_frontier.lock().is_some());
    }
}
