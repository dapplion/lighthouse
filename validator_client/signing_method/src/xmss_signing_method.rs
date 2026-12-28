use lockfile::Lockfile;
use parking_lot::Mutex;
use std::sync::Arc;
use xmss::XmssSecretKey;

/// A method used by a validator to sign messages with its XMSS key. See `SigningMethod` for BLS.
pub enum XmssSigningMethod {
    /// A key that is defined by an ERC-8519 keystore on the local filesystem.
    LocalKeystore {
        key: Arc<XmssSecretKey>,
        lockfile: Mutex<Option<Lockfile>>,
    },
}
