//! Signs with XMSS keys, only at leaves that the slashing protection database has reserved.

use crate::Error;
use slashing_protection::ReservedLeaf;
use types::Hash256;
use xmss::{LeafIndex, XMSS_MESSAGE_BYTES_LEN, XmssPublicKey, XmssSecretKey, XmssSignature};

/// The XMSS key of a validator, which signs only at a [`ReservedLeaf`].
pub struct XmssSigner {
    key: XmssSecretKey,
    public_key: XmssPublicKey,
}

impl XmssSigner {
    pub fn new(key: XmssSecretKey) -> Self {
        Self {
            public_key: key.public_key(),
            key,
        }
    }

    pub fn public_key(&self) -> XmssPublicKey {
        self.public_key
    }

    pub fn last_leaf(&self) -> LeafIndex {
        *self.key.leaf_indices().end()
    }

    /// Signs the leaf's signing root, and verifies the signature before it releases it. On an
    /// error the leaf is spent. Blocking.
    pub fn sign(&self, leaf: ReservedLeaf) -> Result<XmssSignature, Error> {
        if *leaf.xmss_public_key() != self.public_key {
            return Err(Error::XmssSigningFailed);
        }
        let message = signing_root_message(leaf.signing_root());
        let signature = self
            .key
            .sign(&message, leaf.leaf_index())
            .map_err(|_| Error::XmssSigningFailed)?;
        if signature.leaf_index() == leaf.leaf_index()
            && xmss::verify(&self.public_key, &message, &signature)
        {
            Ok(signature)
        } else {
            Err(Error::XmssSigningFailed)
        }
    }
}

/// The message that a key signs for a 32-byte signing root: the root, padded with zeros.
pub fn signing_root_message(signing_root: Hash256) -> [u8; XMSS_MESSAGE_BYTES_LEN] {
    let mut message = [0; XMSS_MESSAGE_BYTES_LEN];
    message[..signing_root.len()].copy_from_slice(signing_root.as_slice());
    message
}

#[cfg(test)]
mod tests {
    use super::*;
    use slashing_protection::{NotSafe, SlashingDatabase, XmssKey};
    use tempfile::{TempDir, tempdir};
    use xmss_leaf_counter::Window;

    fn signer(i: u8) -> XmssSigner {
        XmssSigner::new(XmssSecretKey::from_seed_pruned(&[i; 32], 4).unwrap())
    }

    /// Reserves leaves of the signer's key for signing root 1.
    fn reserver(
        dir: &TempDir,
        signer: &XmssSigner,
    ) -> impl Fn() -> Result<ReservedLeaf, NotSafe> + use<> {
        let database = SlashingDatabase::create(&dir.path().join("slashing.sqlite")).unwrap();
        let key = XmssKey {
            validator: bls::PublicKeyBytes::empty(),
            xmss_public_key: signer.public_key(),
            window: Window {
                first: 1,
                limit: 1 << 4,
            },
        };
        database.register_validator(key.validator).unwrap();
        database
            .raise_xmss_leaf_counters(std::slice::from_ref(&key), 1)
            .unwrap();
        move || database.reserve_xmss_leaf(&key, Hash256::repeat_byte(1))
    }

    #[test]
    fn signs_the_root_at_the_leaf() {
        let dir = tempdir().unwrap();
        let signer = signer(1);
        let reserve = reserver(&dir, &signer);
        let message = signing_root_message(Hash256::repeat_byte(1));
        assert_eq!(message, [[1; 32].as_slice(), &[0; 8]].concat()[..]);
        for leaf in [1, 2] {
            let signature = signer.sign(reserve().unwrap()).unwrap();
            assert_eq!(signature, signer.key.sign(&message, leaf).unwrap());
        }
    }

    /// What a fault in the signer looks like: its signatures do not verify.
    #[test]
    fn a_signature_that_does_not_verify_is_not_released_and_spends_its_leaf() {
        let dir = tempdir().unwrap();
        let mut faulty = signer(1);
        faulty.public_key = signer(2).public_key();
        let reserve = reserver(&dir, &faulty);
        let refused = Err(Error::XmssSigningFailed);
        assert_eq!(faulty.sign(reserve().unwrap()), refused);
        assert_eq!(reserve().unwrap().leaf_index(), 2);
    }

    #[test]
    fn a_leaf_of_another_key_is_not_signed() {
        let dir = tempdir().unwrap();
        let leaf = reserver(&dir, &signer(1))().unwrap();
        assert_eq!(signer(2).sign(leaf), Err(Error::XmssSigningFailed));
    }
}
