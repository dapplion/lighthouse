use lean_vrf::{VRF_VALUE_LEN, verify_vrf_proof};
use std::fs;
use std::io;
use std::path::PathBuf;
use types::{Slot, VrfProof};
use zeroize::Zeroizing;

/// The first bytes of a VRF cache file: its magic, then its version.
const VRF_CACHE_PREFIX: &[u8; 6] = b"LHVRF\x01";

#[derive(Debug)]
pub enum VrfError {
    UnableToReadCache(PathBuf, io::Error),
    /// The cache is malformed, or is not the one of the key in the keystore.
    InvalidCache(PathBuf),
    /// The key has no value for this slot.
    SlotOutOfRange(Slot),
}

/// The VRF key of a local validator. Its tree stays in a cache file, which each proof reads.
///
/// The file is `VRF_CACHE_PREFIX`, the root of the tree, then the nodes as `lean_vrf` encodes them.
pub struct VrfKey {
    seed: Zeroizing<[u8; 32]>,
    cache_path: PathBuf,
}

impl VrfKey {
    /// Checks that the cache file belongs to `seed`. Blocking.
    pub fn open(seed: Zeroizing<[u8; 32]>, cache_path: PathBuf) -> Result<Self, VrfError> {
        let key = Self { seed, cache_path };
        key.read_cache()?;
        Ok(key)
    }

    /// The contents of the cache file of `key`.
    pub fn cache_file(key: &lean_vrf::VrfKey) -> Vec<u8> {
        [&VRF_CACHE_PREFIX[..], &key.root(), &key.cache_to_bytes()].concat()
    }

    /// The RANDAO reveal of a block at `slot`. Blocking.
    pub fn proof(&self, slot: Slot) -> Result<VrfProof, VrfError> {
        let key = self.read_cache()?;
        let proof = u32::try_from(slot.as_u64())
            .ok()
            .and_then(|slot| key.proof(slot))
            .ok_or(VrfError::SlotOutOfRange(slot))?;
        if !verify_vrf_proof(&key.root(), slot.as_u64(), &proof) {
            return Err(VrfError::InvalidCache(self.cache_path.clone()));
        }
        let mut reveal = VrfProof::default();
        for (value, bytes) in reveal.iter_mut().zip(proof) {
            *value = bytes.into();
        }
        Ok(reveal)
    }

    fn read_cache(&self) -> Result<lean_vrf::VrfKey, VrfError> {
        let path = || self.cache_path.clone();
        let file =
            fs::read(&self.cache_path).map_err(|e| VrfError::UnableToReadCache(path(), e))?;
        let (root, nodes) = file
            .strip_prefix(VRF_CACHE_PREFIX)
            .and_then(|bytes| bytes.split_first_chunk::<VRF_VALUE_LEN>())
            .ok_or_else(|| VrfError::InvalidCache(path()))?;
        lean_vrf::VrfKey::from_cache_bytes(*self.seed, root, nodes)
            .ok_or_else(|| VrfError::InvalidCache(path()))
    }
}
