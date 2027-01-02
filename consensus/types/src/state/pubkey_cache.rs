use bls::PublicKeyBytes;
use rpds::HashTrieMapSync as HashTrieMap;
use std::hash::Hash;

type ValidatorIndex = usize;

#[allow(clippy::len_without_is_empty)]
#[derive(Debug, PartialEq, Clone)]
pub struct PubkeyCache<K: Eq + Hash = PublicKeyBytes> {
    /// Maintain the number of keys added to the map. It is not sufficient to just use the
    /// HashTrieMap len, as it does not increase when duplicate keys are added. Duplicate keys are
    /// used during testing.
    len: usize,
    map: HashTrieMap<K, ValidatorIndex>,
}

// Manual impl to avoid a spurious `K: Default` bound from the derive.
impl<K: Eq + Hash> Default for PubkeyCache<K> {
    fn default() -> Self {
        Self {
            len: 0,
            map: HashTrieMap::default(),
        }
    }
}

impl<K: Eq + Hash + Clone> PubkeyCache<K> {
    /// Returns the number of validator indices added to the map so far.
    #[allow(clippy::len_without_is_empty)]
    pub fn len(&self) -> ValidatorIndex {
        self.len
    }

    /// Inserts a validator index into the map.
    ///
    /// The added index must equal the number of validators already added to the map. This ensures
    /// that an index is never skipped.
    pub fn insert(&mut self, pubkey: K, index: ValidatorIndex) -> bool {
        if index == self.len {
            self.map.insert_mut(pubkey, index);
            self.len = self
                .len
                .checked_add(1)
                .expect("map length cannot exceed usize");
            true
        } else {
            false
        }
    }

    /// Looks up a validator index's by their public key.
    pub fn get(&self, pubkey: &K) -> Option<ValidatorIndex> {
        self.map.get(pubkey).copied()
    }
}

#[cfg(feature = "arbitrary")]
impl<K: Eq + Hash> arbitrary::Arbitrary<'_> for PubkeyCache<K> {
    fn arbitrary(_u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self> {
        Ok(Self::default())
    }
}
