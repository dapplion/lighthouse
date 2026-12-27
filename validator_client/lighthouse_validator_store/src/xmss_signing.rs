//! Signs signing roots with the XMSS keys of the validators.

use super::*;
use signing_method::XmssSigner;
use slashing_protection::XmssKey;
use std::collections::HashMap;
use xmss_leaf_counter::Window;

/// Leaf 0 of a key signs its registration, which the validator client does not make.
const FIRST_LEAF: u64 = 1;

pub(crate) type XmssSigners = HashMap<PublicKeyBytes, Arc<XmssSigner>>;

pub(crate) fn xmss_key(validator: PublicKeyBytes, signer: &XmssSigner) -> XmssKey {
    XmssKey {
        validator,
        xmss_public_key: signer.public_key(),
        window: Window {
            first: FIRST_LEAF,
            limit: u64::from(signer.last_leaf()) + 1,
        },
    }
}

impl<T: SlotClock + 'static, E: EthSpec> LighthouseValidatorStore<T, E> {
    /// Gives validators their XMSS keys. Fails if the slashing protection database does not know
    /// the leaf counter of a key: `floor` starts the counters that are missing, and raises all
    /// lower ones. Blocking.
    pub fn load_xmss_signers(
        &self,
        signers: Vec<(PublicKeyBytes, XmssSigner)>,
        floor: Option<u64>,
    ) -> Result<(), NotSafe> {
        let keys: Vec<_> = signers
            .iter()
            .map(|(validator, signer)| xmss_key(*validator, signer))
            .collect();
        if let Some(floor) = floor {
            self.slashing_protection
                .raise_xmss_leaf_counters(&keys, floor)?;
        }
        self.slashing_protection.check_xmss_leaf_counters(&keys)?;
        self.xmss_signers.write().extend(
            signers
                .into_iter()
                .map(|(validator, signer)| (validator, Arc::new(signer))),
        );
        Ok(())
    }

    /// A validator under doppelganger protection does not sign: a second client with its key would
    /// sign at the same leaves.
    pub(crate) async fn sign_with_xmss_key(
        &self,
        validator_pubkey: PublicKeyBytes,
        signing_root: Hash256,
    ) -> Result<XmssSignature, Error> {
        self.doppelganger_checked_signing_method(validator_pubkey)?;
        let signer = self
            .xmss_signers
            .read()
            .get(&validator_pubkey)
            .cloned()
            .ok_or(SigningError::NoXmssKey)?;
        let database = self.slashing_protection.clone();
        self.task_executor
            .spawn_blocking_handle(
                move || {
                    let leaf = database
                        .reserve_xmss_leaf(&xmss_key(validator_pubkey, &signer), signing_root)
                        .map_err(Error::Slashable)?;
                    Ok(signer.sign(leaf)?)
                },
                "xmss_signing",
            )
            .ok_or(Error::ExecutorError)?
            .await
            .map_err(|_| Error::ExecutorError)?
    }
}
