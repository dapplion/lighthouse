use milhouse::{AnyListIter, AnyListRef};
use std::collections::BTreeMap;
use tree_hash::Hash256;

use crate::{
    core::EthSpec,
    state::BeaconStateError,
    validator::{ValidatorBase, ValidatorIzar, ValidatorRef},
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
    /// The registry as a list of pre-Izar records. Errors for an Izar state.
    pub fn as_base(self) -> Result<ValidatorsBaseRef<'a, E>, BeaconStateError> {
        match self {
            Self::Base(list) => Ok(list),
            Self::Izar(_) => Err(BeaconStateError::IncorrectStateVariant),
        }
    }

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
