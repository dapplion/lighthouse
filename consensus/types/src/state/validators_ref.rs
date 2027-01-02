use milhouse::{AnyListIter, AnyListIterCow, AnyListMut, AnyListRef, Cow, Error as MilhouseError};
use std::collections::BTreeMap;
use tree_hash::Hash256;

use crate::{
    attestation::Checkpoint,
    core::{ChainSpec, Epoch, EthSpec},
    fork::ForkName,
    state::BeaconStateError,
    validator::{ValidatorBase, ValidatorIzar, ValidatorRef, ValidatorRefMut},
};

pub type ValidatorsBaseRef<'a, E> = AnyListRef<
    'a,
    ValidatorBase,
    <E as EthSpec>::ValidatorRegistryLimit,
    BTreeMap<usize, ValidatorBase>,
>;
pub type ValidatorsIzarRef<'a, E> = AnyListRef<
    'a,
    ValidatorIzar,
    <E as EthSpec>::ValidatorRegistryLimit,
    BTreeMap<usize, ValidatorIzar>,
>;
pub type ValidatorsBaseMut<'a, E> = AnyListMut<
    'a,
    ValidatorBase,
    <E as EthSpec>::ValidatorRegistryLimit,
    BTreeMap<usize, ValidatorBase>,
>;
pub type ValidatorsIzarMut<'a, E> = AnyListMut<
    'a,
    ValidatorIzar,
    <E as EthSpec>::ValidatorRegistryLimit,
    BTreeMap<usize, ValidatorIzar>,
>;

/// Read-only view over the validator registry of any fork.
#[derive(Debug)]
pub enum ValidatorsRef<'a, E: EthSpec> {
    Base(ValidatorsBaseRef<'a, E>),
    Izar(ValidatorsIzarRef<'a, E>),
}

// Manual `Clone`/`Copy` impls to avoid spurious `E: Clone`/`E: Copy` bounds from the derive.
impl<E: EthSpec> Clone for ValidatorsRef<'_, E> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<E: EthSpec> Copy for ValidatorsRef<'_, E> {}

impl<'a, E: EthSpec> ValidatorsRef<'a, E> {
    pub fn len(self) -> usize {
        match self {
            Self::Base(list) => list.len(),
            Self::Izar(list) => list.len(),
        }
    }

    pub fn is_empty(self) -> bool {
        self.len() == 0
    }

    pub fn get(self, index: usize) -> Option<ValidatorRef<'a>> {
        match self {
            Self::Base(list) => list.get(index).map(ValidatorRef::Base),
            Self::Izar(list) => list.get(index).map(ValidatorRef::Izar),
        }
    }

    pub fn iter(self) -> ValidatorsIter<'a> {
        match self {
            Self::Base(list) => ValidatorsIter::Base(list.iter()),
            Self::Izar(list) => ValidatorsIter::Izar(list.iter()),
        }
    }

    pub fn iter_from(self, index: usize) -> Result<ValidatorsIter<'a>, MilhouseError> {
        match self {
            Self::Base(list) => list.iter_from(index).map(ValidatorsIter::Base),
            Self::Izar(list) => list.iter_from(index).map(ValidatorsIter::Izar),
        }
    }

    pub fn tree_hash_root(self) -> Hash256 {
        match self {
            Self::Base(list) => list.tree_hash_root(),
            Self::Izar(list) => list.tree_hash_root(),
        }
    }
}

impl<'a, E: EthSpec> IntoIterator for ValidatorsRef<'a, E> {
    type Item = ValidatorRef<'a>;
    type IntoIter = ValidatorsIter<'a>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

/// Mutable view over the validator registry of any fork.
#[derive(Debug)]
pub enum ValidatorsMut<'a, E: EthSpec> {
    Base(ValidatorsBaseMut<'a, E>),
    Izar(ValidatorsIzarMut<'a, E>),
}

impl<'a, E: EthSpec> ValidatorsMut<'a, E> {
    pub fn as_ref(&self) -> ValidatorsRef<'_, E> {
        match self {
            Self::Base(list) => ValidatorsRef::Base(list.as_ref()),
            Self::Izar(list) => ValidatorsRef::Izar(list.as_ref()),
        }
    }

    pub fn get_cow(&mut self, index: usize) -> Option<ValidatorCow<'_>> {
        match self {
            Self::Base(list) => list.get_cow(index).map(ValidatorCow::Base),
            Self::Izar(list) => list.get_cow(index).map(ValidatorCow::Izar),
        }
    }

    pub fn iter_cow(&mut self) -> ValidatorsIterCow<'_> {
        match self {
            Self::Base(list) => ValidatorsIterCow::Base(list.iter_cow()),
            Self::Izar(list) => ValidatorsIterCow::Izar(list.iter_cow()),
        }
    }

    /// Append a pre-Izar record. Errors for an Izar state.
    pub fn push(self, validator: ValidatorBase) -> Result<(), BeaconStateError> {
        match self {
            Self::Base(mut list) => Ok(list.push(validator)?),
            Self::Izar(_) => Err(BeaconStateError::IncorrectStateVariant),
        }
    }

    pub fn into_get_mut(self, index: usize) -> Option<ValidatorRefMut<'a>> {
        match self {
            Self::Base(list) => list.into_get_mut(index).map(ValidatorRefMut::Base),
            Self::Izar(list) => list.into_get_mut(index).map(ValidatorRefMut::Izar),
        }
    }

    pub fn apply_updates(&mut self) -> Result<(), BeaconStateError> {
        match self {
            Self::Base(list) => list.apply_updates()?,
            Self::Izar(list) => list.apply_updates()?,
        }
        Ok(())
    }
}

#[derive(Debug)]
pub enum ValidatorsIter<'a> {
    Base(AnyListIter<'a, ValidatorBase, BTreeMap<usize, ValidatorBase>>),
    Izar(AnyListIter<'a, ValidatorIzar, BTreeMap<usize, ValidatorIzar>>),
}

impl<'a> Iterator for ValidatorsIter<'a> {
    type Item = ValidatorRef<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Base(iter) => iter.next().map(ValidatorRef::Base),
            Self::Izar(iter) => iter.next().map(ValidatorRef::Izar),
        }
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            Self::Base(iter) => iter.size_hint(),
            Self::Izar(iter) => iter.size_hint(),
        }
    }
}

impl ExactSizeIterator for ValidatorsIter<'_> {}

pub enum ValidatorsIterCow<'a> {
    Base(AnyListIterCow<'a, ValidatorBase, BTreeMap<usize, ValidatorBase>>),
    Izar(AnyListIterCow<'a, ValidatorIzar, BTreeMap<usize, ValidatorIzar>>),
}

impl ValidatorsIterCow<'_> {
    pub fn next_cow(&mut self) -> Option<(usize, ValidatorCow<'_>)> {
        match self {
            Self::Base(iter) => iter
                .next_cow()
                .map(|(index, validator)| (index, ValidatorCow::Base(validator))),
            Self::Izar(iter) => iter
                .next_cow()
                .map(|(index, validator)| (index, ValidatorCow::Izar(validator))),
        }
    }
}

/// Copy-on-write access to a validator of any fork.
pub enum ValidatorCow<'a> {
    Base(Cow<'a, ValidatorBase>),
    Izar(Cow<'a, ValidatorIzar>),
}

impl ValidatorCow<'_> {
    pub fn to_ref(&self) -> ValidatorRef<'_> {
        match self {
            Self::Base(validator) => ValidatorRef::Base(validator),
            Self::Izar(validator) => ValidatorRef::Izar(validator),
        }
    }

    pub fn effective_balance(&self) -> u64 {
        self.to_ref().effective_balance()
    }

    pub fn slashed(&self) -> bool {
        self.to_ref().slashed()
    }

    pub fn exit_epoch(&self) -> Epoch {
        self.to_ref().exit_epoch()
    }

    pub fn withdrawable_epoch(&self) -> Epoch {
        self.to_ref().withdrawable_epoch()
    }

    pub fn is_active_at(&self, epoch: Epoch) -> bool {
        self.to_ref().is_active_at(epoch)
    }

    pub fn is_eligible_for_activation_queue(
        &self,
        spec: &ChainSpec,
        current_fork: ForkName,
    ) -> bool {
        self.to_ref()
            .is_eligible_for_activation_queue(spec, current_fork)
    }

    pub fn is_eligible_for_activation_with_finalized_checkpoint(
        &self,
        finalized_checkpoint: &Checkpoint,
        spec: &ChainSpec,
    ) -> bool {
        self.to_ref()
            .is_eligible_for_activation_with_finalized_checkpoint(finalized_checkpoint, spec)
    }

    pub fn get_max_effective_balance(&self, spec: &ChainSpec, current_fork: ForkName) -> u64 {
        self.to_ref().get_max_effective_balance(spec, current_fork)
    }

    pub fn make_mut(&mut self) -> Result<ValidatorRefMut<'_>, MilhouseError> {
        match self {
            Self::Base(validator) => validator.make_mut().map(ValidatorRefMut::Base),
            Self::Izar(validator) => validator.make_mut().map(ValidatorRefMut::Izar),
        }
    }
}

#[cfg(all(test, feature = "arbitrary"))]
mod tests {
    use super::*;
    use crate::{core::MinimalEthSpec, test_utils::test_arbitrary_instance};
    use milhouse::ProgressiveList;
    use tree_hash::TreeHash;

    type E = MinimalEthSpec;

    #[test]
    fn izar_validators() {
        let validators = (0..3).map(|i| ValidatorIzar {
            effective_balance: i,
            ..test_arbitrary_instance()
        });
        let mut list =
            ProgressiveList::<_, BTreeMap<usize, ValidatorIzar>>::try_from_iter(validators)
                .unwrap();

        let registry = ValidatorsRef::<E>::Izar(AnyListRef::Progressive(&list));
        assert_eq!(registry.len(), 3);
        assert_eq!(registry.get(2).unwrap().effective_balance(), 2);
        assert!(registry.get(3).is_none());
        let balances =
            |iter: ValidatorsIter| iter.map(|v| v.effective_balance()).collect::<Vec<_>>();
        assert_eq!(balances(registry.iter()), [0, 1, 2]);
        assert_eq!(balances(registry.iter_from(1).unwrap()), [1, 2]);
        assert_eq!(registry.tree_hash_root(), list.tree_hash_root());
        assert_eq!(
            registry.get(0).unwrap().pubkey_base(),
            Err(BeaconStateError::IncorrectStateVariant)
        );

        *ValidatorsMut::<E>::Izar(AnyListMut::Progressive(&mut list))
            .into_get_mut(1)
            .unwrap()
            .effective_balance_mut() = 32;
        assert_eq!(
            ValidatorsMut::<E>::Izar(AnyListMut::Progressive(&mut list))
                .into_get_mut(1)
                .unwrap()
                .withdrawal_credentials_mut(),
            Err(BeaconStateError::IncorrectStateVariant)
        );
        assert_eq!(list.get(1).unwrap().effective_balance, 32);

        list.apply_updates().unwrap();
        let mut registry = ValidatorsMut::<E>::Izar(AnyListMut::Progressive(&mut list));
        let mut iter = registry.iter_cow();
        while let Some((index, validator)) = iter.next_cow() {
            assert_eq!(validator.to_ref().effective_balance(), [0, 32, 2][index]);
        }
        let mut validator = registry.get_cow(2).unwrap();
        assert_eq!(validator.to_ref().effective_balance(), 2);
        assert!(!list.has_pending_updates());

        let mut registry = ValidatorsMut::<E>::Izar(AnyListMut::Progressive(&mut list));
        validator = registry.get_cow(2).unwrap();
        *validator.make_mut().unwrap().effective_balance_mut() = 33;
        assert_eq!(validator.to_ref().effective_balance(), 33);
        assert!(list.has_pending_updates());
    }
}
