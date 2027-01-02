use itertools::Either;
use milhouse::ProgressiveList;

use crate::{
    builder::{BuilderBase, BuilderIzar, BuilderRef, BuilderRefMut},
    state::BeaconStateError,
};

/// Read-only view over the builder registry of any fork.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum BuildersRef<'a> {
    Base(&'a ProgressiveList<BuilderBase>),
    Izar(&'a ProgressiveList<BuilderIzar>),
}

impl<'a> BuildersRef<'a> {
    /// The registry as a list of pre-Izar records. Errors for an Izar state.
    pub fn as_base(self) -> Result<&'a ProgressiveList<BuilderBase>, BeaconStateError> {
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

    pub fn get(self, index: usize) -> Option<BuilderRef<'a>> {
        match self {
            Self::Base(list) => list.get(index).map(BuilderRef::Base),
            Self::Izar(list) => list.get(index).map(BuilderRef::Izar),
        }
    }

    pub fn iter(self) -> impl Iterator<Item = BuilderRef<'a>> {
        match self {
            Self::Base(list) => Either::Left(list.iter().map(BuilderRef::Base)),
            Self::Izar(list) => Either::Right(list.iter().map(BuilderRef::Izar)),
        }
    }
}

/// Mutable view over the builder registry of any fork.
#[derive(Debug)]
pub enum BuildersMut<'a> {
    Base(&'a mut ProgressiveList<BuilderBase>),
    Izar(&'a mut ProgressiveList<BuilderIzar>),
}

impl<'a> BuildersMut<'a> {
    pub fn into_get_mut(self, index: usize) -> Option<BuilderRefMut<'a>> {
        match self {
            Self::Base(list) => list.get_mut(index).map(BuilderRefMut::Base),
            Self::Izar(list) => list.get_mut(index).map(BuilderRefMut::Izar),
        }
    }
}
