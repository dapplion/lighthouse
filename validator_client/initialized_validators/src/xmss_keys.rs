//! Loads the XMSS keys that `xmss_definitions.yml` gives to validators.

use crate::Error;
use account_utils::read_password;
use bls::PublicKeyBytes;
use eth2_keystore::PqKeystore;
use serde::{Deserialize, Serialize};
use signing_method::XmssSigner;
use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use tracing::{info, warn};
use xmss::{XmssPublicKey, XmssSecretKey};

/// The file in the validators directory that lists the XMSS keys. Without it no validator has one.
pub const XMSS_DEFINITIONS_FILENAME: &str = "xmss_definitions.yml";
/// The directory in the validators directory that holds the public nodes of the keys.
const XMSS_DIRNAME: &str = "xmss";

#[derive(Debug)]
pub enum XmssKeyError {
    Definitions(String),
    Keystore(PathBuf, String),
    /// The keystore, or the tree in `xmss/<public key>.tree`, is of another key.
    WrongKey(XmssPublicKey),
    Tree(PathBuf, String),
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XmssKeyDefinition {
    pub voting_public_key: PublicKeyBytes,
    pub xmss_public_key: XmssPublicKey,
    /// An ERC-8519 keystore.
    pub keystore_path: PathBuf,
    pub keystore_password_path: PathBuf,
    /// The key has 2^`log2_leaves` leaves. Keys of one seed with different values are different
    /// keys, with different public keys and no one-time key in common.
    pub log2_leaves: u32,
}

/// Opens the keys in `validators_dir` of the validators that are enabled. Hashes the tree of a key
/// that has no tree file yet, which takes time linear in its leaves. Blocking.
pub fn load_xmss_signers(
    validators_dir: &Path,
    is_enabled: impl Fn(&PublicKeyBytes) -> bool,
) -> Result<Vec<(PublicKeyBytes, XmssSigner)>, Error> {
    let path = validators_dir.join(XMSS_DEFINITIONS_FILENAME);
    if !path.exists() {
        return Ok(vec![]);
    }
    let mut definitions: Vec<XmssKeyDefinition> = fs::read(&path)
        .map_err(|e| e.to_string())
        .and_then(|yaml| yaml_serde::from_slice(&yaml).map_err(|e| e.to_string()))
        .map_err(|e| Error::XmssKey(XmssKeyError::Definitions(e)))?;
    let mut validators = HashSet::new();
    for XmssKeyDefinition {
        voting_public_key, ..
    } in &definitions
    {
        if !validators.insert(*voting_public_key) {
            let error = format!("two XMSS keys for validator {voting_public_key}");
            return Err(Error::XmssKey(XmssKeyError::Definitions(error)));
        }
    }
    definitions.retain(|definition| {
        let validator = definition.voting_public_key;
        let enabled = is_enabled(&validator);
        if !enabled {
            warn!(%validator, "XMSS key of a validator that is not enabled");
        }
        enabled
    });
    let xmss_dir = validators_dir.join(XMSS_DIRNAME);
    definitions
        .into_iter()
        .map(|definition| {
            let signer = open_signer(&definition, &xmss_dir).map_err(Error::XmssKey)?;
            Ok((definition.voting_public_key, signer))
        })
        .collect()
}

fn open_signer(
    definition: &XmssKeyDefinition,
    xmss_dir: &Path,
) -> Result<XmssSigner, XmssKeyError> {
    let public_key = definition.xmss_public_key;
    let keystore_error = |e| XmssKeyError::Keystore(definition.keystore_path.clone(), e);
    let keystore = PqKeystore::from_json_file(&definition.keystore_path)
        .map_err(|e| keystore_error(format!("{e:?}")))?;
    if keystore.pubkey() != public_key.as_bytes() {
        return Err(XmssKeyError::WrongKey(public_key));
    }
    let password = read_password(&definition.keystore_password_path)
        .map_err(|e| keystore_error(format!("{e:?}")))?;
    let seed = keystore
        .decrypt(password.as_bytes())
        .and_then(|account_seed| account_seed.xmss_seed())
        .map_err(|e| keystore_error(format!("{e:?}")))?;

    let tree_path = xmss_dir.join(format!("{public_key}.tree"));
    let tree_error = |e: String| XmssKeyError::Tree(tree_path.clone(), e);
    if tree_path.exists() {
        let tree = fs::read(&tree_path).map_err(|e| tree_error(e.to_string()))?;
        XmssSecretKey::from_cache_bytes(&seed, public_key, &tree)
            .map(XmssSigner::new)
            .ok_or(XmssKeyError::WrongKey(public_key))
    } else {
        info!(%public_key, log2_leaves = definition.log2_leaves, "Hashing the tree of an XMSS key");
        let key = XmssSecretKey::from_seed_pruned(&seed, definition.log2_leaves)
            .map_err(|e| tree_error(e.to_string()))?;
        if key.public_key() != public_key {
            return Err(XmssKeyError::WrongKey(public_key));
        }
        write_tree(xmss_dir, &tree_path, &key).map_err(|e| tree_error(e.to_string()))?;
        Ok(XmssSigner::new(key))
    }
}

/// Writes the tree file of `key` at `tree_path` in `xmss_dir`.
fn write_tree(xmss_dir: &Path, tree_path: &Path, key: &XmssSecretKey) -> io::Result<()> {
    fs::create_dir_all(xmss_dir)?;
    // Synced before it gets its name: a tree cut short by a power loss would stop the next start.
    let partial = tree_path.with_extension("tree.partial");
    let mut file = File::create(&partial)?;
    file.write_all(&key.cache_to_bytes())?;
    file.sync_all()?;
    fs::rename(&partial, tree_path)?;
    // Its name, and the directory's if it is new: without its tree a start hashes it again.
    sync_dir(xmss_dir)?;
    xmss_dir.parent().map_or(Ok(()), sync_dir)
}

/// Syncs directory `dir`, so that the names just given in it survive a power loss. Only on Unix,
/// where a directory opens as a file.
fn sync_dir(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    File::open(dir)?.sync_all()?;
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use eth2_keystore::{PqAccountSeed, PqKdf, Uuid};
    use tempfile::{TempDir, tempdir};

    const LOG2_LEAVES: u32 = 11;

    fn write_definition(dir: &TempDir, change: impl FnOnce(&mut XmssKeyDefinition)) {
        let account_seed = PqAccountSeed::from_bytes([7; 32]);
        let seed = account_seed.xmss_seed().unwrap();
        let key = XmssSecretKey::from_seed_pruned(&seed, LOG2_LEAVES).unwrap();
        let public_key = key.public_key();
        let keystore = PqKeystore::encrypt(
            &account_seed,
            b"password",
            public_key.to_bytes(),
            None,
            PqKdf::Pbkdf2,
            [1; 32],
            [2; 16],
            Uuid::nil(),
        )
        .unwrap();
        let mut definition = XmssKeyDefinition {
            voting_public_key: PublicKeyBytes::empty(),
            xmss_public_key: public_key,
            keystore_path: dir.path().join("keystore.json"),
            keystore_password_path: dir.path().join("password.txt"),
            log2_leaves: LOG2_LEAVES,
        };
        fs::write(
            &definition.keystore_path,
            keystore.to_json_string().unwrap(),
        )
        .unwrap();
        fs::write(&definition.keystore_password_path, "password\n").unwrap();
        change(&mut definition);
        fs::write(
            dir.path().join(XMSS_DEFINITIONS_FILENAME),
            yaml_serde::to_string(&vec![definition]).unwrap(),
        )
        .unwrap();
    }

    fn load_error(dir: &TempDir) -> XmssKeyError {
        match load_xmss_signers(dir.path(), |_| true) {
            Err(Error::XmssKey(error)) => error,
            Err(error) => panic!("{error:?}"),
            Ok(_) => panic!("loaded"),
        }
    }

    #[test]
    fn loads_a_key_and_keeps_its_tree() {
        let dir = tempdir().unwrap();
        assert!(load_xmss_signers(dir.path(), |_| true).unwrap().is_empty());

        write_definition(&dir, |_| {});
        let public_key = load_xmss_signers(dir.path(), |_| true).unwrap()[0]
            .1
            .public_key();
        let tree_path = dir.path().join(format!("xmss/{public_key}.tree"));
        let mut tree = fs::read(&tree_path).unwrap();
        let signers = load_xmss_signers(dir.path(), |_| true).unwrap();
        assert_eq!(signers[0].1.public_key(), public_key);
        assert_eq!(signers[0].1.last_leaf(), (1 << LOG2_LEAVES) - 1);

        *tree.last_mut().unwrap() ^= 1;
        fs::write(&tree_path, tree).unwrap();
        assert!(matches_wrong_key(load_error(&dir), public_key));
    }

    #[test]
    fn refuses_a_key_that_is_not_the_one_in_the_definition() {
        let dir = tempdir().unwrap();
        let other = XmssPublicKey::from([9; 40]);
        write_definition(&dir, |definition| definition.xmss_public_key = other);
        assert!(matches_wrong_key(load_error(&dir), other));

        // The same seed with fewer leaves is another key.
        let mut public_key = other;
        write_definition(&dir, |definition| {
            definition.log2_leaves -= 1;
            public_key = definition.xmss_public_key;
        });
        assert!(matches_wrong_key(load_error(&dir), public_key));
    }

    /// The public key of the definition must be the one under the keystore's checksum: a tree file
    /// alone does not show that it is the seed's.
    #[test]
    fn refuses_a_keystore_of_another_public_key_beside_a_tree_file() {
        let dir = tempdir().unwrap();
        write_definition(&dir, |_| {});
        let public_key = load_xmss_signers(dir.path(), |_| true).unwrap()[0]
            .1
            .public_key();
        write_definition(&dir, |definition| {
            let keystore = PqKeystore::encrypt(
                &PqAccountSeed::from_bytes([7; 32]),
                b"password",
                [9; 40],
                None,
                PqKdf::Pbkdf2,
                [1; 32],
                [2; 16],
                Uuid::nil(),
            )
            .unwrap();
            let json = keystore.to_json_string().unwrap();
            fs::write(&definition.keystore_path, json).unwrap();
        });
        assert!(matches_wrong_key(load_error(&dir), public_key));
    }

    #[test]
    fn opens_one_key_for_each_enabled_validator() {
        let dir = tempdir().unwrap();
        write_definition(&dir, |definition| {
            definition.keystore_path = dir.path().join("missing.json");
        });
        // A key that cannot be opened does not matter if its validator is not enabled.
        assert!(load_xmss_signers(dir.path(), |_| false).unwrap().is_empty());
        assert!(load_xmss_signers(dir.path(), |_| true).is_err());

        let path = dir.path().join(XMSS_DEFINITIONS_FILENAME);
        let definition = fs::read_to_string(&path).unwrap();
        fs::write(&path, definition.repeat(2)).unwrap();
        match load_error(&dir) {
            XmssKeyError::Definitions(error) => assert!(error.contains("two XMSS keys")),
            error => panic!("{error:?}"),
        }
    }

    fn matches_wrong_key(error: XmssKeyError, expected: XmssPublicKey) -> bool {
        match error {
            XmssKeyError::WrongKey(public_key) => public_key == expected,
            XmssKeyError::Definitions(_) | XmssKeyError::Keystore(..) | XmssKeyError::Tree(..) => {
                false
            }
        }
    }
}
