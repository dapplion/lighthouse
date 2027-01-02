use crate::{Address, BeaconStateError, ChainSpec, Epoch, ForkName, Hash256};
use bls::PublicKeyBytes;
use context_deserialize::context_deserialize;
use serde::{Deserialize, Serialize};
use ssz_derive::{Decode, Encode};
use superstruct::superstruct;
use tree_hash_derive::TreeHash;
use xmss::XmssPublicKey;

pub type BuilderIndex = u64;

#[superstruct(
    variants(Base, Izar),
    variant_attributes(
        derive(
            Debug,
            Clone,
            PartialEq,
            Eq,
            Serialize,
            Deserialize,
            Encode,
            Decode,
            TreeHash
        ),
        context_deserialize(ForkName),
        cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary)),
    )
)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Builder {
    #[superstruct(only(Base), partial_getter(rename = "pubkey_base"))]
    pub pubkey: PublicKeyBytes,
    #[superstruct(only(Izar), partial_getter(rename = "pubkey_izar"))]
    pub pubkey: XmssPublicKey,
    #[serde(with = "serde_utils::quoted_u8")]
    #[superstruct(getter(copy))]
    pub version: u8,
    #[superstruct(getter(copy))]
    pub execution_address: Address,
    #[serde(with = "serde_utils::quoted_u64")]
    #[superstruct(getter(copy))]
    pub balance: u64,
    #[superstruct(getter(copy))]
    pub deposit_epoch: Epoch,
    #[superstruct(getter(copy))]
    pub withdrawable_epoch: Epoch,
}

impl<'a> BuilderRef<'a> {
    /// The pre-Izar record. Errors for an Izar builder.
    pub fn as_base(self) -> Result<&'a BuilderBase, BeaconStateError> {
        match self {
            Self::Base(builder) => Ok(builder),
            Self::Izar(_) => Err(BeaconStateError::IncorrectStateVariant),
        }
    }
}

impl BuilderBase {
    /// Construct a new registry entry from deposit data, extracting the execution address
    /// from the withdrawal credentials.
    pub fn from_deposit(
        pubkey: PublicKeyBytes,
        version: u8,
        withdrawal_credentials: Hash256,
        amount: u64,
        deposit_epoch: Epoch,
        spec: &ChainSpec,
    ) -> Result<Self, BeaconStateError> {
        let execution_address = withdrawal_credentials
            .as_slice()
            .get(12..)
            .and_then(|bytes| Address::try_from(bytes).ok())
            .ok_or(BeaconStateError::WithdrawalCredentialMissingAddress)?;

        Ok(Self {
            pubkey,
            version,
            execution_address,
            balance: amount,
            deposit_epoch,
            withdrawable_epoch: spec.far_future_epoch,
        })
    }
}
