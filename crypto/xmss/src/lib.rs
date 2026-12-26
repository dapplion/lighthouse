//! Lighthouse bindings for [leanXMSS](https://github.com/ethereum/lean-xmss).
//!
//! Each leaf of an XMSS key is a one-time signing key. The caller must durably reserve
//! the leaf before signing and never use it for another message, even after a restart.
//! This crate does not track used leaves.
//!
//! For SSZ and tree hashing, public keys and signatures are fixed byte vectors of 40
//! and 2264 bytes respectively. A signature carries its own big-endian leaf index.

pub use lean_xmss::LeafIndex;
use lean_xmss::{
    LeanXmssExpandedSecretKey, LeanXmssPublicKey, LeanXmssSignature, LeanXmssTraversalKey,
};
use serde::de::{Deserialize, Deserializer};
use serde::ser::{Serialize, Serializer};
use ssz_derive::{Decode, Encode};
use std::fmt;
use std::num::NonZeroUsize;
use std::ops::RangeInclusive;
use std::str::FromStr;
use tree_hash::{Hash256, PackedEncoding, TreeHash, TreeHashType};

/// Length of a serialized public key (public parameter followed by Merkle root).
pub const XMSS_PUBLIC_KEY_BYTES_LEN: usize = lean_xmss::PUB_KEY_SIZE;
/// Length of a signature, including its leaf index.
pub const XMSS_SIGNATURE_BYTES_LEN: usize = lean_xmss::SIG_SIZE;
/// Length of a secret key seed.
pub const XMSS_SECRET_KEY_BYTES_LEN: usize = lean_xmss::SECRET_KEY_LEN;
/// Length of a signed message.
pub const XMSS_MESSAGE_BYTES_LEN: usize = lean_xmss::MESSAGE_LEN;
/// The fewest leaves a key can have, `2^2`: a shorter tree has no traversal.
pub const XMSS_MIN_LOG2_LEAVES: u32 = 2;
/// The most leaves a key can have, `2^32`: a full key.
pub const XMSS_MAX_LOG2_LEAVES: u32 = lean_xmss::LOG_LIFETIME as u32;

/// The level of its tree that a key keeps in memory and in its tree file: `2^10` nodes, 20 KB,
/// level 22 of a full key. Only a rebuild of the key's traversal reads it, and a rebuild hashes
/// about `3 * 2^level` one-time keys: the level trades memory against the time of a rebuild.
fn top_level(log2_leaves: usize) -> usize {
    log2_leaves.saturating_sub(10)
}

/// The traversal's parameter `k`: the smallest that the key's height allows, which keeps the
/// fewest nodes, about 3.5 KB for a full key.
fn traversal_k(log2_leaves: usize) -> usize {
    2 + log2_leaves % 2
}

fn threads() -> usize {
    std::thread::available_parallelism().map_or(1, NonZeroUsize::get)
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("invalid byte length: got {len}, expected {expected}")]
    InvalidByteLength { len: usize, expected: usize },
    #[error("invalid hex string: {0}")]
    InvalidHex(String),
    #[error("signing failed")]
    SigningFailed,
    #[error("a key cannot have 2^{0} leaves, the maximum is 2^32")]
    TooManyLeaves(u32),
    #[error("a key cannot have 2^{0} leaves, the minimum is 2^2")]
    TooFewLeaves(u32),
    #[error("leaf {leaf_index} is outside the leaves {first}..={last} of the key")]
    LeafOutOfRange {
        leaf_index: LeafIndex,
        first: LeafIndex,
        last: LeafIndex,
    },
}

fn decode_hex<const N: usize>(string: &str) -> Result<[u8; N], Error> {
    let stripped = string
        .strip_prefix("0x")
        .ok_or_else(|| Error::InvalidHex("must start with 0x".to_string()))?;
    let mut bytes = [0; N];
    hex::decode_to_slice(stripped, &mut bytes).map_err(|e| Error::InvalidHex(e.to_string()))?;
    Ok(bytes)
}

fn fixed_bytes<const N: usize>(bytes: &[u8]) -> Result<[u8; N], Error> {
    bytes.try_into().map_err(|_| Error::InvalidByteLength {
        len: bytes.len(),
        expected: N,
    })
}

/// Shared conversions, 0x-prefixed hex encoding and SSZ byte-vector tree hashing.
macro_rules! impl_bytes_traits {
    ($type: ident, $byte_size: expr) => {
        impl $type {
            pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
                fixed_bytes(bytes).map(Self)
            }

            pub fn as_bytes(&self) -> &[u8; $byte_size] {
                &self.0
            }

            pub fn to_bytes(&self) -> [u8; $byte_size] {
                self.0
            }

            /// The all-zero value, used as a placeholder before signing and as the SSZ default.
            pub fn empty() -> Self {
                Self([0; $byte_size])
            }
        }

        #[cfg(feature = "arbitrary")]
        impl arbitrary::Arbitrary<'_> for $type {
            fn arbitrary(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self> {
                let mut bytes = [0u8; $byte_size];
                u.fill_buffer(&mut bytes)?;
                Ok(Self(bytes))
            }
        }

        impl From<[u8; $byte_size]> for $type {
            fn from(bytes: [u8; $byte_size]) -> Self {
                Self(bytes)
            }
        }

        impl AsRef<[u8]> for $type {
            fn as_ref(&self) -> &[u8] {
                &self.0
            }
        }

        impl fmt::Display for $type {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "0x{}", hex::encode(self.as_bytes()))
            }
        }

        impl fmt::Debug for $type {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                fmt::Display::fmt(self, f)
            }
        }

        impl FromStr for $type {
            type Err = Error;

            fn from_str(string: &str) -> Result<Self, Self::Err> {
                decode_hex(string).map(Self)
            }
        }

        impl Serialize for $type {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.collect_str(self)
            }
        }

        impl<'de> Deserialize<'de> for $type {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                let string = String::deserialize(deserializer)?;
                Self::from_str(&string).map_err(serde::de::Error::custom)
            }
        }

        impl TreeHash for $type {
            fn tree_hash_type() -> TreeHashType {
                <[u8; $byte_size]>::tree_hash_type()
            }

            fn tree_hash_packed_encoding(&self) -> PackedEncoding {
                self.0.tree_hash_packed_encoding()
            }

            fn tree_hash_packing_factor() -> usize {
                <[u8; $byte_size]>::tree_hash_packing_factor()
            }

            fn tree_hash_root(&self) -> Hash256 {
                self.0.tree_hash_root()
            }
        }
    };
}

/// The 40-byte public key. Every byte string of this length decodes.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Encode, Decode)]
#[ssz(struct_behaviour = "transparent")]
pub struct XmssPublicKey([u8; XMSS_PUBLIC_KEY_BYTES_LEN]);

impl_bytes_traits!(XmssPublicKey, XMSS_PUBLIC_KEY_BYTES_LEN);

/// The 2264-byte signature. Call [`verify`] after decoding to check its validity.
#[derive(Clone, PartialEq, Eq, Hash, Encode, Decode)]
#[ssz(struct_behaviour = "transparent")]
pub struct XmssSignature([u8; XMSS_SIGNATURE_BYTES_LEN]);

impl_bytes_traits!(XmssSignature, XMSS_SIGNATURE_BYTES_LEN);

impl XmssSignature {
    /// The leaf index claimed by this signature.
    pub fn leaf_index(&self) -> LeafIndex {
        LeanXmssSignature::from_bytes(&self.0).leaf_index()
    }
}

/// A seed ready to sign: one level of its tree, and a traversal that keeps the paths of the next
/// leaves, about 66 KB for a full key. Deliberately neither `Clone` nor serializable.
pub struct XmssSecretKey(
    LeanXmssTraversalKey,
    /// [`Self::seed_id`].
    [u8; 32],
);

/// The start of a seed's fingerprint, apart from every other hash of the seed.
const SEED_ID_DOMAIN: &[u8] = b"lighthouse xmss seed id";

/// `SHA256(SEED_ID_DOMAIN | seed)`.
fn seed_id(seed: &[u8; XMSS_SECRET_KEY_BYTES_LEN]) -> [u8; 32] {
    ethereum_hashing::hash32_concat(SEED_ID_DOMAIN, seed)
}

impl XmssSecretKey {
    /// Builds a key with leaves `0..2^log2_leaves`, from `2^2` leaves to `2^32` (a full key).
    /// Never use one seed with two values of `log2_leaves`: the keys share leaves. The slashing
    /// protection database loads one key for each [`Self::seed_id`].
    ///
    /// This hashes every one-time key over every thread, and can take hours for a full key.
    /// Run it off the async executor and save the tree file ([`Self::cache_to_bytes`]) for future
    /// use.
    pub fn from_seed_pruned(
        seed: &[u8; XMSS_SECRET_KEY_BYTES_LEN],
        log2_leaves: u32,
    ) -> Result<Self, Error> {
        if log2_leaves > XMSS_MAX_LOG2_LEAVES {
            return Err(Error::TooManyLeaves(log2_leaves));
        }
        if log2_leaves < XMSS_MIN_LOG2_LEAVES {
            return Err(Error::TooFewLeaves(log2_leaves));
        }
        let height = log2_leaves as usize;
        let (k, level) = (traversal_k(height), top_level(height));
        LeanXmssTraversalKey::generate(seed, height, k, level, threads())
            .map(|key| Self(key, seed_id(seed)))
            .ok_or(Error::TooManyLeaves(log2_leaves))
    }

    /// A full key whose tree file is made up but for its first node, for tests and benchmarks: its
    /// signatures at the first `2^22` leaves verify under its own public key, which is not the
    /// seed's. It hashes `2^22` one-time keys, where a real full key hashes `2^32`.
    #[cfg(feature = "stand-in-keys")]
    pub fn stand_in_full_key(seed: &[u8; XMSS_SECRET_KEY_BYTES_LEN]) -> Option<Self> {
        let height = XMSS_MAX_LOG2_LEAVES as usize;
        let (k, level) = (traversal_k(height), top_level(height));
        LeanXmssTraversalKey::stand_in(seed, k, level, threads())
            .map(|key| Self(key, seed_id(seed)))
    }

    /// Reloads a key from its seed and its tree file. Returns `None` if the file's nodes do not
    /// hash to `public_key`. The key has no traversal yet: [`Self::load_state`] gives it the one
    /// saved, and the first [`Self::prepare`] or signature moves on from there, or rebuilds it.
    ///
    /// The caller must authenticate `public_key` independently of the file. An attacker
    /// who can replace both could cause reuse of a one-time key.
    pub fn from_cache_bytes(
        seed: &[u8; XMSS_SECRET_KEY_BYTES_LEN],
        public_key: XmssPublicKey,
        bytes: &[u8],
    ) -> Option<Self> {
        let public_key = LeanXmssPublicKey::from_bytes(public_key.as_bytes());
        LeanXmssTraversalKey::from_top_bytes(seed, &public_key, bytes)
            .map(|key| Self(key, seed_id(seed)))
    }

    /// Reloads a key from its seed and the tree file that the expanded key kept before this one
    /// (level 10 of the tree, 80 MiB for a full key). A key of `2^20` leaves or more hashes the
    /// level it keeps from it in seconds, where [`Self::from_seed_pruned`] takes hours for a full
    /// key; a smaller key keeps more than the file holds, and hashes its tree again, in seconds.
    /// Save its own tree file ([`Self::cache_to_bytes`]) in place of the old one. Returns `None` as
    /// [`Self::from_cache_bytes`] does, with the same caution about `public_key`.
    pub fn from_expanded_cache_bytes(
        seed: &[u8; XMSS_SECRET_KEY_BYTES_LEN],
        public_key: XmssPublicKey,
        bytes: &[u8],
    ) -> Option<Self> {
        let last = LeafIndex::from_le_bytes(bytes.get(4..8)?.try_into().ok()?);
        let height = (u64::from(last) + 1).checked_ilog2()? as usize;
        let public_key = LeanXmssPublicKey::from_bytes(public_key.as_bytes());
        let (k, level) = (traversal_k(height), top_level(height));
        let converted =
            LeanXmssTraversalKey::from_expanded_cache_bytes(seed, &public_key, bytes, k, level);
        if converted.is_some() || height >= 20 {
            return converted.map(|key| Self(key, seed_id(seed)));
        }
        LeanXmssExpandedSecretKey::from_cache_bytes(seed, &public_key, bytes)?;
        LeanXmssTraversalKey::generate(seed, height, k, level, threads())
            .filter(|key| key.public_key() == public_key)
            .map(|key| Self(key, seed_id(seed)))
    }

    /// The tree file: the leaf range, the traversal's parameter and the level of public nodes the
    /// key keeps. This contains no signing history.
    pub fn cache_to_bytes(&self) -> Vec<u8> {
        self.0.top_to_bytes()
    }

    pub fn public_key(&self) -> XmssPublicKey {
        XmssPublicKey(self.0.public_key().to_bytes())
    }

    pub fn leaf_indices(&self) -> RangeInclusive<LeafIndex> {
        self.0.leaf_indices()
    }

    /// Moves the key's traversal on to `leaf_index`, so that a signature there takes its path
    /// without hashing. A leaf far ahead rebuilds the traversal there instead, over every thread,
    /// and a key without a traversal makes it there; a leaf below the last 1,024 signed or prepared
    /// leaves it as it is. Signatures do not depend on it. Blocking.
    pub fn prepare(&self, leaf_index: LeafIndex) {
        self.0.prepare_on(leaf_index, threads())
    }

    /// The traversal's state, public nodes and a tag keyed by the seed, up to 44 KB for a full
    /// key, to give to [`Self::load_state`] after a restart. `None` until the key has signed or
    /// prepared a leaf.
    pub fn state_to_bytes(&self) -> Option<Vec<u8>> {
        self.0.state_to_bytes()
    }

    /// Takes the state of [`Self::state_to_bytes`] in place of the traversal. Returns `false`,
    /// and keeps nothing, if its tag is not this key's. A state that is old costs moving on at the
    /// next prepare or signature, or a rebuild; one that is wrong anyway costs a rebuild: every
    /// signature is verified before it is returned.
    pub fn load_state(&self, bytes: &[u8]) -> bool {
        self.0.load_state(bytes)
    }

    /// The bytes of memory the key holds beside itself: its level of the tree and its traversal.
    pub fn heap_bytes(&self) -> usize {
        self.0.heap_bytes()
    }

    /// A fingerprint of the key's seed: the same for every key made from one seed, whatever its
    /// leaves, and different for another seed. It reveals nothing of the seed.
    pub fn seed_id(&self) -> [u8; 32] {
        self.1
    }

    /// The rebuilds of the key's traversal since it was made or its state loaded, not counting its
    /// first making.
    pub fn traversal_rebuilds(&self) -> u64 {
        self.0.traversal_counts().1
    }

    /// Signs deterministically. Never sign two different messages at the same leaf.
    pub fn sign(
        &self,
        message: &[u8; XMSS_MESSAGE_BYTES_LEN],
        leaf_index: LeafIndex,
    ) -> Result<XmssSignature, Error> {
        self.check_leaf(leaf_index)?;
        // The upstream signer can panic if it exhausts all randomizer trials.
        std::panic::catch_unwind(|| self.0.sign(message, leaf_index))
            .map(|signature| XmssSignature(signature.to_bytes()))
            .map_err(|_| Error::SigningFailed)
    }

    fn check_leaf(&self, leaf_index: LeafIndex) -> Result<(), Error> {
        let leaves = self.leaf_indices();
        if !leaves.contains(&leaf_index) {
            return Err(Error::LeafOutOfRange {
                leaf_index,
                first: *leaves.start(),
                last: *leaves.end(),
            });
        }
        Ok(())
    }
}

/// Signs each job, a key, a message and a leaf, over up to `threads` threads, and gives job `k`'s
/// signature to `each(k, signature)` as soon as it is made. The signatures are those of
/// [`XmssSecretKey::sign`]. Threads without a job join the grinds still running, so one job uses
/// every thread too. Signs nothing if a leaf is outside its key. Never sign two different
/// messages at the same leaf.
pub fn sign_many(
    jobs: &[(&XmssSecretKey, [u8; XMSS_MESSAGE_BYTES_LEN], LeafIndex)],
    threads: usize,
    each: impl Fn(usize, XmssSignature) + Sync,
) -> Result<(), Error> {
    for (key, _, leaf_index) in jobs {
        key.check_leaf(*leaf_index)?;
    }
    let jobs: Vec<_> = jobs
        .iter()
        .map(|(key, message, leaf_index)| (&key.0, message, *leaf_index))
        .collect();
    // The upstream signer can panic if it exhausts all randomizer trials.
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        lean_xmss::sign_many_traversal_while(
            &jobs,
            threads,
            |_| true,
            |k, signature| each(k, XmssSignature(signature.to_bytes())),
        )
    }))
    .map_err(|_| Error::SigningFailed)
}

/// The message that a key signs for a 32-byte signing root: the root, padded with zeros.
pub fn signing_root_message(signing_root: Hash256) -> [u8; XMSS_MESSAGE_BYTES_LEN] {
    let mut message = [0; XMSS_MESSAGE_BYTES_LEN];
    message[..signing_root.len()].copy_from_slice(signing_root.as_slice());
    message
}

impl fmt::Debug for XmssSecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("XmssSecretKey")
            .field("public_key", &self.public_key())
            .field("leaf_indices", &self.leaf_indices())
            .finish_non_exhaustive()
    }
}

/// Verifies the signature using the leaf index encoded in it.
#[must_use]
pub fn verify(
    public_key: &XmssPublicKey,
    message: &[u8; XMSS_MESSAGE_BYTES_LEN],
    signature: &XmssSignature,
) -> bool {
    lean_xmss::verify(
        &LeanXmssPublicKey::from_bytes(public_key.as_bytes()),
        message,
        &LeanXmssSignature::from_bytes(signature.as_bytes()),
    )
}

#[cfg(test)]
mod tests;
