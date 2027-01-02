use bls::PublicKeyBytes;
use context_deserialize::context_deserialize;
use fixed_bytes::FixedBytesExtended;
use serde::{Deserialize, Serialize};
use ssz_derive::{Decode, Encode};
use superstruct::superstruct;
use tree_hash_derive::TreeHash;
use xmss::XmssPublicKey;

use crate::{
    attestation::Checkpoint,
    core::{Address, Bytes40, ChainSpec, Epoch, EthSpec, Hash256},
    fork::ForkName,
    state::{BeaconState, BeaconStateError},
};

/// Information about a `BeaconChain` validator.
///
/// Spec v0.12.1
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
    ),
    specific_variant_attributes(Izar(tree_hash(
        struct_behaviour = "progressive_container",
        active_fields(1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1)
    ))),
    partial_getter_error(
        ty = "BeaconStateError",
        expr = "BeaconStateError::IncorrectStateVariant"
    )
)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub struct Validator {
    #[superstruct(only(Izar))]
    #[serde(with = "serde_utils::quoted_u8")]
    pub version: u8,
    #[superstruct(only(Base), partial_getter(rename = "pubkey_base"))]
    pub pubkey: PublicKeyBytes,
    #[superstruct(only(Base))]
    pub withdrawal_credentials: Hash256,
    #[superstruct(only(Izar), partial_getter(rename = "pubkey_izar"))]
    pub pubkey: XmssPublicKey,
    #[superstruct(only(Izar))]
    pub vrf_root: Bytes40,
    #[superstruct(only(Izar))]
    pub execution_address: Address,
    #[superstruct(only(Izar))]
    #[serde(with = "serde_utils::quoted_u64")]
    pub max_effective_balance: u64,
    #[serde(with = "serde_utils::quoted_u64")]
    #[superstruct(getter(copy))]
    pub effective_balance: u64,
    #[superstruct(getter(copy))]
    pub slashed: bool,
    #[superstruct(getter(copy))]
    pub activation_eligibility_epoch: Epoch,
    #[superstruct(getter(copy))]
    pub activation_epoch: Epoch,
    #[superstruct(getter(copy))]
    pub exit_epoch: Epoch,
    #[superstruct(getter(copy))]
    pub withdrawable_epoch: Epoch,
}

impl ValidatorRef<'_> {
    pub fn clone_as_validator(self) -> Validator {
        match self {
            Self::Base(validator) => Validator::Base(validator.clone()),
            Self::Izar(validator) => Validator::Izar(validator.clone()),
        }
    }

    pub fn is_active_at(&self, epoch: Epoch) -> bool {
        self.activation_epoch() <= epoch && epoch < self.exit_epoch()
    }

    pub fn is_slashable_at(&self, epoch: Epoch) -> bool {
        !self.slashed() && self.activation_epoch() <= epoch && epoch < self.withdrawable_epoch()
    }

    pub fn is_exited_at(&self, epoch: Epoch) -> bool {
        self.exit_epoch() <= epoch
    }

    pub fn is_withdrawable_at(&self, epoch: Epoch) -> bool {
        epoch >= self.withdrawable_epoch()
    }

    /// Returns `true` if the validator is eligible to join the activation queue.
    ///
    /// Calls the correct function depending on the provided `fork_name`.
    pub fn is_eligible_for_activation_queue(
        &self,
        spec: &ChainSpec,
        current_fork: ForkName,
    ) -> bool {
        if current_fork.electra_enabled() {
            self.is_eligible_for_activation_queue_electra(spec)
        } else {
            self.is_eligible_for_activation_queue_base(spec)
        }
    }

    /// Returns `true` if the validator is eligible to join the activation queue.
    ///
    /// Spec v0.12.1
    fn is_eligible_for_activation_queue_base(&self, spec: &ChainSpec) -> bool {
        self.activation_eligibility_epoch() == spec.far_future_epoch
            && self.effective_balance() == spec.max_effective_balance
    }

    /// Returns `true` if the validator is eligible to join the activation queue.
    ///
    /// Modified in electra as part of EIP 7251.
    fn is_eligible_for_activation_queue_electra(&self, spec: &ChainSpec) -> bool {
        self.activation_eligibility_epoch() == spec.far_future_epoch
            && self.effective_balance() >= spec.min_activation_balance
    }

    /// Returns `true` if the validator is eligible to be activated.
    pub fn is_eligible_for_activation<E: EthSpec>(
        &self,
        state: &BeaconState<E>,
        spec: &ChainSpec,
    ) -> bool {
        self.is_eligible_for_activation_with_finalized_checkpoint(
            &state.finalized_checkpoint(),
            spec,
        )
    }

    /// Returns `true` if the validator is eligible to be activated.
    pub fn is_eligible_for_activation_with_finalized_checkpoint(
        &self,
        finalized_checkpoint: &Checkpoint,
        spec: &ChainSpec,
    ) -> bool {
        // Placement in queue is finalized
        self.activation_eligibility_epoch() <= finalized_checkpoint.epoch
        // Has not yet been activated
        && self.activation_epoch() == spec.far_future_epoch
    }

    /// Returns `true` if the validator *could* be eligible for activation at `epoch`.
    ///
    /// Eligibility depends on finalization, so we assume best-possible finalization. This function
    /// returning true is a necessary but *not sufficient* condition for a validator to activate in
    /// the epoch transition at the end of `epoch`.
    pub fn could_be_eligible_for_activation_at(&self, epoch: Epoch, spec: &ChainSpec) -> bool {
        // Has not yet been activated
        self.activation_epoch() == spec.far_future_epoch
        // Placement in queue could be finalized.
        //
        // NOTE: the epoch distance is 1 rather than 2 because we consider the activations that
        // occur at the *end* of `epoch`, after `process_justification_and_finalization` has already
        // updated the state's checkpoint.
        && self.activation_eligibility_epoch() < epoch
    }

    /// Returns `true` if the validator has eth1 withdrawal credential.
    ///
    /// An Izar validator cannot switch to compounding, so it is `false`.
    pub fn has_eth1_withdrawal_credential(&self, spec: &ChainSpec) -> bool {
        match self {
            Self::Base(validator) => validator.has_eth1_withdrawal_credential(spec),
            Self::Izar(_) => false,
        }
    }

    /// Check if ``validator`` has an 0x02 prefixed "compounding" withdrawal credential.
    ///
    /// Every Izar validator can do what needs this credential before Izar, so it is `true`.
    pub fn has_compounding_withdrawal_credential(&self, spec: &ChainSpec) -> bool {
        match self {
            Self::Base(validator) => validator.has_compounding_withdrawal_credential(spec),
            Self::Izar(_) => true,
        }
    }

    /// Returns `true` if the validator has a 0x01 or 0x02 prefixed withdrawal credential.
    ///
    /// An Izar validator has an execution address instead, which is zero if it has none.
    pub fn has_execution_withdrawal_credential(&self, spec: &ChainSpec) -> bool {
        match self {
            Self::Base(validator) => validator.has_execution_withdrawal_credential(spec),
            Self::Izar(validator) => validator.execution_address != Address::ZERO,
        }
    }

    /// Get the execution withdrawal address if this validator has one initialized.
    pub fn get_execution_withdrawal_address(&self, spec: &ChainSpec) -> Option<Address> {
        match self {
            Self::Base(validator) => validator.get_execution_withdrawal_address(spec),
            Self::Izar(validator) => (validator.execution_address != Address::ZERO)
                .then_some(validator.execution_address),
        }
    }

    /// Returns `true` if the validator is fully withdrawable at some epoch.
    pub fn is_fully_withdrawable_validator(
        &self,
        balance: u64,
        epoch: Epoch,
        spec: &ChainSpec,
        current_fork: ForkName,
    ) -> bool {
        match self {
            Self::Base(validator) => {
                validator.is_fully_withdrawable_validator(balance, epoch, spec, current_fork)
            }
            Self::Izar(validator) => {
                validator.execution_address != Address::ZERO
                    && validator.withdrawable_epoch <= epoch
                    && balance > 0
            }
        }
    }

    /// Returns `true` if the validator is partially withdrawable.
    pub fn is_partially_withdrawable_validator(
        &self,
        balance: u64,
        spec: &ChainSpec,
        current_fork: ForkName,
    ) -> bool {
        match self {
            Self::Base(validator) => {
                validator.is_partially_withdrawable_validator(balance, spec, current_fork)
            }
            Self::Izar(validator) => {
                validator.execution_address != Address::ZERO
                    && validator.effective_balance == validator.max_effective_balance
                    && balance > validator.max_effective_balance
            }
        }
    }

    /// Returns the max effective balance for a validator in gwei.
    pub fn get_max_effective_balance(&self, spec: &ChainSpec, current_fork: ForkName) -> u64 {
        match self {
            Self::Base(validator) => validator.get_max_effective_balance(spec, current_fork),
            Self::Izar(validator) => validator.max_effective_balance,
        }
    }
}

impl ValidatorBase {
    #[allow(clippy::arithmetic_side_effects)]
    pub fn from_deposit(
        pubkey: PublicKeyBytes,
        withdrawal_credentials: Hash256,
        amount: u64,
        fork_name: ForkName,
        spec: &ChainSpec,
    ) -> Self {
        let mut validator = ValidatorBase {
            pubkey,
            withdrawal_credentials,
            activation_eligibility_epoch: spec.far_future_epoch,
            activation_epoch: spec.far_future_epoch,
            exit_epoch: spec.far_future_epoch,
            withdrawable_epoch: spec.far_future_epoch,
            effective_balance: 0,
            slashed: false,
        };

        let max_effective_balance = validator.get_max_effective_balance(spec, fork_name);
        // safe math is unnecessary here since the spec.effective_balance_increment is never <= 0
        validator.effective_balance = std::cmp::min(
            amount - (amount % spec.effective_balance_increment),
            max_effective_balance,
        );

        validator
    }

    /// Returns `true` if the validator is considered active at some epoch.
    pub fn is_active_at(&self, epoch: Epoch) -> bool {
        ValidatorRef::Base(self).is_active_at(epoch)
    }

    /// Returns `true` if the validator is slashable at some epoch.
    pub fn is_slashable_at(&self, epoch: Epoch) -> bool {
        ValidatorRef::Base(self).is_slashable_at(epoch)
    }

    /// Returns `true` if the validator is considered exited at some epoch.
    pub fn is_exited_at(&self, epoch: Epoch) -> bool {
        ValidatorRef::Base(self).is_exited_at(epoch)
    }

    /// Returns `true` if the validator is able to withdraw at some epoch.
    pub fn is_withdrawable_at(&self, epoch: Epoch) -> bool {
        ValidatorRef::Base(self).is_withdrawable_at(epoch)
    }

    /// Returns `true` if the validator has eth1 withdrawal credential.
    pub fn has_eth1_withdrawal_credential(&self, spec: &ChainSpec) -> bool {
        self.withdrawal_credentials
            .as_slice()
            .first()
            .map(|byte| *byte == spec.eth1_address_withdrawal_prefix_byte)
            .unwrap_or(false)
    }

    /// Check if ``validator`` has an 0x02 prefixed "compounding" withdrawal credential.
    pub fn has_compounding_withdrawal_credential(&self, spec: &ChainSpec) -> bool {
        is_compounding_withdrawal_credential(self.withdrawal_credentials, spec)
    }

    /// Get the execution withdrawal address if this validator has one initialized.
    pub fn get_execution_withdrawal_address(&self, spec: &ChainSpec) -> Option<Address> {
        self.has_execution_withdrawal_credential(spec)
            .then(|| {
                self.withdrawal_credentials
                    .as_slice()
                    .get(12..)
                    .map(Address::from_slice)
            })
            .flatten()
    }

    /// Returns `true` if the validator is fully withdrawable at some epoch.
    ///
    /// Calls the correct function depending on the provided `fork_name`.
    pub fn is_fully_withdrawable_validator(
        &self,
        balance: u64,
        epoch: Epoch,
        spec: &ChainSpec,
        current_fork: ForkName,
    ) -> bool {
        if current_fork.electra_enabled() {
            self.is_fully_withdrawable_validator_electra(balance, epoch, spec)
        } else {
            self.is_fully_withdrawable_validator_capella(balance, epoch, spec)
        }
    }

    /// Returns `true` if the validator is fully withdrawable at some epoch.
    fn is_fully_withdrawable_validator_capella(
        &self,
        balance: u64,
        epoch: Epoch,
        spec: &ChainSpec,
    ) -> bool {
        self.has_eth1_withdrawal_credential(spec) && self.withdrawable_epoch <= epoch && balance > 0
    }

    /// Returns `true` if the validator is fully withdrawable at some epoch.
    ///
    /// Modified in electra as part of EIP 7251.
    fn is_fully_withdrawable_validator_electra(
        &self,
        balance: u64,
        epoch: Epoch,
        spec: &ChainSpec,
    ) -> bool {
        self.has_execution_withdrawal_credential(spec)
            && self.withdrawable_epoch <= epoch
            && balance > 0
    }

    /// Returns `true` if the validator is partially withdrawable.
    ///
    /// Calls the correct function depending on the provided `fork_name`.
    pub fn is_partially_withdrawable_validator(
        &self,
        balance: u64,
        spec: &ChainSpec,
        current_fork: ForkName,
    ) -> bool {
        if current_fork.electra_enabled() {
            self.is_partially_withdrawable_validator_electra(balance, spec, current_fork)
        } else {
            self.is_partially_withdrawable_validator_capella(balance, spec)
        }
    }

    /// Returns `true` if the validator is partially withdrawable.
    fn is_partially_withdrawable_validator_capella(&self, balance: u64, spec: &ChainSpec) -> bool {
        self.has_eth1_withdrawal_credential(spec)
            && self.effective_balance == spec.max_effective_balance
            && balance > spec.max_effective_balance
    }

    /// Returns `true` if the validator is partially withdrawable.
    ///
    /// Modified in electra as part of EIP 7251.
    pub fn is_partially_withdrawable_validator_electra(
        &self,
        balance: u64,
        spec: &ChainSpec,
        current_fork: ForkName,
    ) -> bool {
        let max_effective_balance = self.get_max_effective_balance(spec, current_fork);
        let has_max_effective_balance = self.effective_balance == max_effective_balance;
        let has_excess_balance = balance > max_effective_balance;
        self.has_execution_withdrawal_credential(spec)
            && has_max_effective_balance
            && has_excess_balance
    }

    /// Returns `true` if the validator has a 0x01 or 0x02 prefixed withdrawal credential.
    pub fn has_execution_withdrawal_credential(&self, spec: &ChainSpec) -> bool {
        self.has_compounding_withdrawal_credential(spec)
            || self.has_eth1_withdrawal_credential(spec)
    }

    /// Returns the max effective balance for a validator in gwei.
    pub fn get_max_effective_balance(&self, spec: &ChainSpec, current_fork: ForkName) -> u64 {
        if current_fork >= ForkName::Electra {
            if self.has_compounding_withdrawal_credential(spec) {
                spec.max_effective_balance_electra
            } else {
                spec.min_activation_balance
            }
        } else {
            spec.max_effective_balance
        }
    }
}

impl Default for ValidatorBase {
    /// Yields a "default" `Validator`. Primarily used for testing.
    fn default() -> Self {
        Self {
            pubkey: PublicKeyBytes::empty(),
            withdrawal_credentials: Hash256::zero(),
            activation_eligibility_epoch: Epoch::from(u64::MAX),
            activation_epoch: Epoch::from(u64::MAX),
            exit_epoch: Epoch::from(u64::MAX),
            withdrawable_epoch: Epoch::from(u64::MAX),
            slashed: false,
            effective_balance: u64::MAX,
        }
    }
}

pub fn is_compounding_withdrawal_credential(
    withdrawal_credentials: Hash256,
    spec: &ChainSpec,
) -> bool {
    withdrawal_credentials
        .as_slice()
        .first()
        .map(|prefix_byte| *prefix_byte == spec.compounding_withdrawal_prefix_byte)
        .unwrap_or(false)
}

pub fn is_builder_withdrawal_credential(withdrawal_credentials: Hash256, spec: &ChainSpec) -> bool {
    withdrawal_credentials
        .as_slice()
        .first()
        .map(|prefix_byte| *prefix_byte == spec.builder_withdrawal_prefix_byte)
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default() {
        let v = ValidatorBase::default();

        let epoch = Epoch::new(0);

        assert!(!v.is_active_at(epoch));
        assert!(!v.is_exited_at(epoch));
        assert!(!v.is_withdrawable_at(epoch));
        assert!(!v.slashed);
    }

    #[test]
    fn is_active_at() {
        let epoch = Epoch::new(10);

        let v = ValidatorBase {
            activation_epoch: epoch,
            ..ValidatorBase::default()
        };

        assert!(!v.is_active_at(epoch - 1));
        assert!(v.is_active_at(epoch));
        assert!(v.is_active_at(epoch + 1));
    }

    #[test]
    fn is_exited_at() {
        let epoch = Epoch::new(10);

        let v = ValidatorBase {
            exit_epoch: epoch,
            ..ValidatorBase::default()
        };

        assert!(!v.is_exited_at(epoch - 1));
        assert!(v.is_exited_at(epoch));
        assert!(v.is_exited_at(epoch + 1));
    }

    #[test]
    fn is_withdrawable_at() {
        let epoch = Epoch::new(10);

        let v = ValidatorBase {
            withdrawable_epoch: epoch,
            ..ValidatorBase::default()
        };

        assert!(!v.is_withdrawable_at(epoch - 1));
        assert!(v.is_withdrawable_at(epoch));
        assert!(v.is_withdrawable_at(epoch + 1));
    }

    #[test]
    fn json_round_trip() {
        let base = Validator::Base(ValidatorBase::default());
        let base_json = format!(
            concat!(
                r#"{{"pubkey":"0x{}","withdrawal_credentials":"0x{}","#,
                r#""effective_balance":"18446744073709551615","slashed":false,"#,
                r#""activation_eligibility_epoch":"18446744073709551615","#,
                r#""activation_epoch":"18446744073709551615","#,
                r#""exit_epoch":"18446744073709551615","#,
                r#""withdrawable_epoch":"18446744073709551615"}}"#
            ),
            "00".repeat(48),
            "00".repeat(32)
        );
        assert_eq!(serde_json::to_string(&base).unwrap(), base_json);
        assert_eq!(serde_json::from_str::<Validator>(&base_json).unwrap(), base);

        let izar = Validator::Izar(crate::test_utils::test_arbitrary_instance());
        let izar_json = serde_json::to_string(&izar).unwrap();
        assert_eq!(serde_json::from_str::<Validator>(&izar_json).unwrap(), izar);
    }

    #[test]
    fn izar_credential_checks() {
        let spec = &crate::core::MainnetEthSpec::default_spec();
        let mut validator: ValidatorIzar = crate::test_utils::test_arbitrary_instance();

        for (execution_address, has_execution) in
            [(Address::repeat_byte(1), true), (Address::ZERO, false)]
        {
            validator.execution_address = execution_address;
            let validator = ValidatorRef::Izar(&validator);
            assert!(!validator.has_eth1_withdrawal_credential(spec));
            assert!(validator.has_compounding_withdrawal_credential(spec));
            assert_eq!(
                validator.has_execution_withdrawal_credential(spec),
                has_execution
            );
        }
    }

    ssz_and_tree_hash_tests!(ValidatorBase);

    mod izar {
        use super::*;
        ssz_and_tree_hash_tests!(ValidatorIzar);
    }
}
