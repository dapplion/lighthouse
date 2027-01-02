use bls::PublicKeyBytes;
use ssz_types::{FixedVector, ProgressiveVariableList};
use typenum::U33;
use xmss::{XMSS_PUBLIC_KEY_BYTES_LEN, XmssPublicKey, XmssSignature};

use crate::core::{Bytes40, EthSpec};

/// [New in Izar:EIP8530] The secret of a leaf of the proposer's VRF tree, then its Merkle branch.
pub type VrfProof = FixedVector<Bytes40, U33>;

/// [New in Izar:EIP8558] One signature per attester, in the order of their validator indices.
pub type XmssSignatures<E> =
    ProgressiveVariableList<XmssSignature, <E as EthSpec>::AttestingSetLimitPerSlot>;

/// Return the XMSS public key derived from the BLS public key `pubkey`, which is its first 40 bytes.
pub fn compute_legacy_xmss_pubkey(pubkey: &PublicKeyBytes) -> XmssPublicKey {
    let mut bytes = [0; XMSS_PUBLIC_KEY_BYTES_LEN];
    bytes.copy_from_slice(&pubkey.serialize()[..XMSS_PUBLIC_KEY_BYTES_LEN]);
    bytes.into()
}
