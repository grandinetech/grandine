//! leanXMSS signatures for the PQ fork (`specs/_features/pq`).
//!
//! A key signs at most once at each of its leaves. Signing two different messages at one leaf
//! breaks the key. Nothing here tracks used leaves: callers pick the leaf and must never reuse one.
//! Consensus accepts a signature at any leaf.
//!
//! A full key spans `2^32` leaves and takes hours to build, so keys here are pruned to a range of
//! leaves. A pruned key's public key is not the full key's.
//!
//! The scheme is `lean_xmss` from leanVM, pinned to one revision in the workspace manifest. All
//! nodes of a network must agree on it.

use core::{
    fmt::{Debug, Display, Formatter, Result as FmtResult},
    ops::RangeInclusive,
    str::FromStr,
};

use serde::{Deserialize, Deserializer, Serialize, Serializer, de::Error as _};
use ssz::{H256, MerkleTree, ReadError, Size, SszHash, SszRead, SszSize, SszWrite};
use thiserror::Error;
use typenum::{U1, U7};
use zeroize::Zeroizing;

#[cfg(feature = "fake_crypto")]
use fake as backend;
#[cfg(not(feature = "fake_crypto"))]
use lean as backend;

#[cfg(feature = "fake_crypto")]
mod fake;
#[cfg(not(feature = "fake_crypto"))]
mod lean;

pub const PUBLIC_KEY_SIZE: usize = 40;
pub const SIGNATURE_SIZE: usize = 2264;
pub const SEED_SIZE: usize = 32;
pub const MESSAGE_SIZE: usize = 40;

/// Whether this build uses the insecure `fake_crypto` stand-in.
pub const FAKE_CRYPTO: bool = cfg!(feature = "fake_crypto");

/// The spec's `Uint64` leaf indices must fit in this.
pub type LeafIndex = u32;

/// The spec's `Bytes40` messages.
pub type Message = [u8; MESSAGE_SIZE];

const LEAF_INDEX_SIZE: usize = size_of::<LeafIndex>();

#[derive(Debug, Error)]
pub enum Error {
    #[error("invalid length: expected {expected}, got {actual}")]
    InvalidLength { expected: usize, actual: usize },
    #[error("invalid hex: {0}")]
    InvalidHex(#[from] hex::FromHexError),
    #[error("empty leaf range")]
    EmptyLeafRange,
    #[error("leaf {leaf_index} is outside the key's leaves {first}..={last}")]
    LeafOutOfRange {
        leaf_index: LeafIndex,
        first: LeafIndex,
        last: LeafIndex,
    },
    #[error("signing failed")]
    SigningFailed,
}

/// The spec's `Bytes40`: the messages leanXMSS signs, and VRF roots and nodes.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Bytes40([u8; MESSAGE_SIZE]);

impl Default for Bytes40 {
    fn default() -> Self {
        Self::zero()
    }
}

impl Bytes40 {
    #[must_use]
    pub const fn from_array(bytes: [u8; MESSAGE_SIZE]) -> Self {
        Self(bytes)
    }

    #[must_use]
    pub const fn as_array(&self) -> &[u8; MESSAGE_SIZE] {
        &self.0
    }

    #[must_use]
    pub const fn zero() -> Self {
        Self([0; MESSAGE_SIZE])
    }
}

/// The spec's `XMSSPubkey`: the public parameter followed by the Merkle root.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct XmssPublicKey([u8; PUBLIC_KEY_SIZE]);

/// The spec's `XMSSSignature`: the leaf index (big-endian `u32`), the randomizer, the chain
/// values and the Merkle path.
///
/// Boxed so that containers holding one stay small enough to move around cheaply.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct XmssSignature(Box<[u8; SIGNATURE_SIZE]>);

impl Default for XmssPublicKey {
    fn default() -> Self {
        Self::empty()
    }
}

impl Default for XmssSignature {
    fn default() -> Self {
        Self::empty()
    }
}

impl XmssPublicKey {
    #[must_use]
    pub const fn from_array(bytes: [u8; PUBLIC_KEY_SIZE]) -> Self {
        Self(bytes)
    }

    #[must_use]
    pub const fn as_array(&self) -> &[u8; PUBLIC_KEY_SIZE] {
        &self.0
    }

    #[must_use]
    pub const fn empty() -> Self {
        Self([0; PUBLIC_KEY_SIZE])
    }
}

impl XmssSignature {
    #[must_use]
    pub fn from_array(bytes: [u8; SIGNATURE_SIZE]) -> Self {
        Self(Box::new(bytes))
    }

    #[must_use]
    pub fn as_array(&self) -> &[u8; SIGNATURE_SIZE] {
        &self.0
    }

    /// The all-zero signature, which the spec requires of self-built bids.
    #[must_use]
    pub fn empty() -> Self {
        Self::from_array([0; SIGNATURE_SIZE])
    }

    /// The leaf index the signature carries.
    #[must_use]
    pub fn leaf_index(&self) -> LeafIndex {
        let mut leaf_index = [0; LEAF_INDEX_SIZE];
        leaf_index.copy_from_slice(&self.0[..LEAF_INDEX_SIZE]);
        LeafIndex::from_be_bytes(leaf_index)
    }
}

macro_rules! impl_bytes {
    ($type: ident, $size: expr) => {
        impl $type {
            pub fn from_slice(bytes: &[u8]) -> Result<Self, Error> {
                <[u8; $size]>::try_from(bytes)
                    .map(Self::from_array)
                    .map_err(|_| Error::InvalidLength {
                        expected: $size,
                        actual: bytes.len(),
                    })
            }

            #[must_use]
            pub fn is_empty(&self) -> bool {
                *self.as_array() == [0; $size]
            }
        }

        impl From<[u8; $size]> for $type {
            fn from(bytes: [u8; $size]) -> Self {
                Self::from_array(bytes)
            }
        }

        impl AsRef<[u8]> for $type {
            fn as_ref(&self) -> &[u8] {
                self.as_array()
            }
        }

        impl Display for $type {
            fn fmt(&self, formatter: &mut Formatter) -> FmtResult {
                write!(formatter, "0x{}", hex::encode(self.as_array()))
            }
        }

        impl Debug for $type {
            fn fmt(&self, formatter: &mut Formatter) -> FmtResult {
                Display::fmt(self, formatter)
            }
        }

        impl FromStr for $type {
            type Err = Error;

            fn from_str(string: &str) -> Result<Self, Self::Err> {
                let digits = string.strip_prefix("0x").unwrap_or(string);
                Self::from_slice(&hex::decode(digits)?)
            }
        }

        impl Serialize for $type {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.collect_str(self)
            }
        }

        impl<'de> Deserialize<'de> for $type {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                let string = <std::borrow::Cow<'de, str>>::deserialize(deserializer)?;
                string.parse().map_err(D::Error::custom)
            }
        }

        impl SszSize for $type {
            const SIZE: Size = Size::Fixed { size: $size };
        }

        impl<C> SszRead<C> for $type {
            fn from_ssz_unchecked(_context: &C, bytes: &[u8]) -> Result<Self, ReadError> {
                Self::from_slice(bytes).map_err(|_| ReadError::FixedSizeMismatch {
                    expected: $size,
                    actual: bytes.len(),
                })
            }
        }

        impl SszWrite for $type {
            fn write_fixed(&self, bytes: &mut [u8]) {
                bytes.copy_from_slice(self.as_array());
            }
        }
    };
}

impl_bytes!(Bytes40, MESSAGE_SIZE);
impl_bytes!(XmssPublicKey, PUBLIC_KEY_SIZE);
impl_bytes!(XmssSignature, SIGNATURE_SIZE);

impl SszHash for Bytes40 {
    type PackingFactor = U1;

    // 40 bytes are 2 chunks.
    fn hash_tree_root(&self) -> H256 {
        MerkleTree::<U1>::merkleize_bytes(self.as_array())
    }
}

impl SszHash for XmssPublicKey {
    type PackingFactor = U1;

    // 40 bytes are 2 chunks.
    fn hash_tree_root(&self) -> H256 {
        MerkleTree::<U1>::merkleize_bytes(self.as_array())
    }
}

impl SszHash for XmssSignature {
    type PackingFactor = U1;

    // 2264 bytes are 71 chunks, padded to 128 = 2^7.
    fn hash_tree_root(&self) -> H256 {
        MerkleTree::<U7>::merkleize_bytes(self.as_array())
    }
}

/// A leanXMSS secret key expanded from its seed.
///
/// Deliberately not `Clone`: two live copies of a stateful key are how leaves get reused.
pub struct XmssSecretKey {
    public_key: XmssPublicKey,
    expanded: backend::ExpandedKey,
}

impl Debug for XmssSecretKey {
    fn fmt(&self, formatter: &mut Formatter) -> FmtResult {
        formatter
            .debug_struct("XmssSecretKey")
            .field("public_key", &self.public_key)
            .finish_non_exhaustive()
    }
}

impl XmssSecretKey {
    /// The key of `seed` over `leaf_indices` only. Hashes every one-time key of the range, so
    /// it takes time proportional to the range. Do not call on an async executor thread.
    pub fn pruned(
        seed: &[u8; SEED_SIZE],
        leaf_indices: RangeInclusive<LeafIndex>,
    ) -> Result<Self, Error> {
        let (expanded, public_key) =
            backend::pruned(seed, leaf_indices).ok_or(Error::EmptyLeafRange)?;

        Ok(Self {
            public_key: XmssPublicKey(public_key),
            expanded,
        })
    }

    pub fn pruned_from_seed_slice(
        seed: &[u8],
        leaf_indices: RangeInclusive<LeafIndex>,
    ) -> Result<Self, Error> {
        let seed = Zeroizing::new(<[u8; SEED_SIZE]>::try_from(seed).map_err(|_| {
            Error::InvalidLength {
                expected: SEED_SIZE,
                actual: seed.len(),
            }
        })?);

        Self::pruned(&seed, leaf_indices)
    }

    /// The key `public_key` from its seed and [`Self::cache_to_bytes`], which saves hashing its
    /// one-time keys again. `None` if the cache is not the key's.
    ///
    /// `public_key` must be authentic, not read from beside the cache: a forged public key and
    /// cache can make the key sign again at a leaf it used. Do not call on an async executor
    /// thread.
    #[must_use]
    pub fn from_cache_bytes(
        seed: &[u8; SEED_SIZE],
        public_key: XmssPublicKey,
        bytes: &[u8],
    ) -> Option<Self> {
        backend::from_cache_bytes(seed, &public_key.0, bytes).map(|expanded| Self {
            public_key,
            expanded,
        })
    }

    /// The key's leaves and one level of its tree, for [`Self::from_cache_bytes`].
    #[must_use]
    pub fn cache_to_bytes(&self) -> Vec<u8> {
        backend::cache_to_bytes(&self.expanded)
    }

    #[must_use]
    pub const fn public_key(&self) -> XmssPublicKey {
        self.public_key
    }

    /// The leaves the key can sign at.
    #[must_use]
    pub fn leaf_indices(&self) -> RangeInclusive<LeafIndex> {
        backend::leaf_indices(&self.expanded)
    }

    /// The spec's `xmss.Sign`. Deterministic.
    pub fn sign(&self, message: &Message, leaf_index: LeafIndex) -> Result<XmssSignature, Error> {
        let leaf_indices = self.leaf_indices();

        if !leaf_indices.contains(&leaf_index) {
            return Err(Error::LeafOutOfRange {
                leaf_index,
                first: *leaf_indices.start(),
                last: *leaf_indices.end(),
            });
        }

        backend::sign(&self.expanded, &self.public_key.0, message, leaf_index)
            .map(XmssSignature::from_array)
    }
}

/// The spec's `xmss.Verify`: `signature` is `public_key`'s signature of `message` at the leaf
/// that `signature` carries.
#[must_use]
pub fn verify(public_key: &XmssPublicKey, message: &Message, signature: &XmssSignature) -> bool {
    backend::verify(&public_key.0, message, &signature.0)
}

#[cfg(test)]
mod tests {
    use ssz::SszReadDefault as _;

    use super::*;

    // The leaves of the pyspec's test keys: `TEST_KEY_LEAVES` from `TEST_KEY_FIRST_LEAF` on.
    const FIRST_LEAF: LeafIndex = (1 << 15) - (1 << 9);
    const LAST_LEAF: LeafIndex = FIRST_LEAF + (1 << 10) - 1;
    const LEAF: LeafIndex = FIRST_LEAF + 7;

    fn test_key(seed: u8) -> XmssSecretKey {
        let mut seed_bytes = [0; SEED_SIZE];
        *seed_bytes.last_mut().expect("seeds are not empty") = seed;
        XmssSecretKey::pruned(&seed_bytes, FIRST_LEAF..=LAST_LEAF).expect("range is not empty")
    }

    #[test]
    fn signature_root_matches_byte_vector_merkleization() {
        let signature = XmssSignature::from_array(core::array::from_fn(|index| {
            u8::try_from(index % 251).expect("remainder fits in u8")
        }));

        let byte_vector = ssz::ByteVector::<typenum::Sum<typenum::U2048, typenum::U216>>::try_from(
            signature.as_ref(),
        )
        .expect("length matches");

        assert_eq!(signature.hash_tree_root(), byte_vector.hash_tree_root());

        let public_key = XmssPublicKey::from_array(core::array::from_fn(|index| {
            u8::try_from(index).expect("index fits in u8")
        }));

        let byte_vector =
            ssz::ByteVector::<typenum::U40>::try_from(public_key.as_ref()).expect("length matches");

        assert_eq!(public_key.hash_tree_root(), byte_vector.hash_tree_root());
    }

    #[test]
    fn ssz_and_serde_round_trip() -> Result<(), Box<dyn core::error::Error>> {
        let signature = XmssSignature::from_array([0xcd; SIGNATURE_SIZE]);
        let bytes = signature.to_ssz()?;

        assert_eq!(XmssSignature::from_ssz_default(&bytes)?, signature);
        XmssSignature::from_ssz_default(&bytes[1..]).expect_err("one byte short");

        let public_key = XmssPublicKey::from_array([0xab; PUBLIC_KEY_SIZE]);
        let json = serde_json::to_string(&public_key)?;

        assert_eq!(json, format!("\"0x{}\"", "ab".repeat(PUBLIC_KEY_SIZE)));
        assert_eq!(serde_json::from_str::<XmssPublicKey>(&json)?, public_key);

        Ok(())
    }

    #[test]
    fn keys_load_from_their_cache_only() -> Result<(), Error> {
        let mut seed = [0; SEED_SIZE];
        seed[0] = 3;
        let key = XmssSecretKey::pruned(&seed, FIRST_LEAF..=LAST_LEAF)?;
        let public_key = key.public_key();
        let cache = key.cache_to_bytes();
        let loaded = XmssSecretKey::from_cache_bytes(&seed, public_key, &cache)
            .expect("a key loads from its own cache");
        let message = [5; MESSAGE_SIZE];

        assert_eq!(loaded.leaf_indices(), FIRST_LEAF..=LAST_LEAF);
        assert_eq!(loaded.sign(&message, LEAF)?, key.sign(&message, LEAF)?);

        let other_public_key = test_key(4).public_key();

        assert!(XmssSecretKey::from_cache_bytes(&seed, other_public_key, &cache).is_none());

        Ok(())
    }

    #[test]
    fn sign_and_verify_bind_key_and_message() -> Result<(), Error> {
        let secret_key = test_key(1);
        let public_key = secret_key.public_key();
        let signature = secret_key.sign(&[2; MESSAGE_SIZE], LEAF)?;

        assert_eq!(signature.leaf_index(), LEAF);
        assert!(verify(&public_key, &[2; MESSAGE_SIZE], &signature));
        assert_eq!(secret_key.sign(&[2; MESSAGE_SIZE], LEAF)?, signature);

        assert!(!verify(&public_key, &[3; MESSAGE_SIZE], &signature));
        assert!(!verify(
            &test_key(9).public_key(),
            &[2; MESSAGE_SIZE],
            &signature
        ));

        let mut relabelled = *signature.as_array();
        relabelled[..LEAF_INDEX_SIZE].copy_from_slice(&(LEAF + 1).to_be_bytes());

        assert!(!verify(
            &public_key,
            &[2; MESSAGE_SIZE],
            &XmssSignature::from_array(relabelled),
        ));

        Ok(())
    }

    #[test]
    fn signing_outside_the_leaves_fails() {
        let secret_key = test_key(1);

        secret_key
            .sign(&[2; MESSAGE_SIZE], FIRST_LEAF - 1)
            .expect_err("leaf is below the range");
        secret_key
            .sign(&[2; MESSAGE_SIZE], LAST_LEAF + 1)
            .expect_err("leaf is above the range");
    }

    // The first two public keys of the pyspec's `xmss_pubkeys.bin`, pruned to its first 1024
    // leaves.
    #[cfg(not(feature = "fake_crypto"))]
    #[test]
    fn pyspec_test_keys() -> Result<(), Error> {
        let pyspec_key = |seed| {
            let mut seed_bytes = [0; SEED_SIZE];
            *seed_bytes.last_mut().expect("seeds are not empty") = seed;
            XmssSecretKey::pruned(&seed_bytes, 0..=1023).expect("range is not empty")
        };

        assert_eq!(
            pyspec_key(1).public_key(),
            "0xa025ca32d70f9c2b88123139248bf8214b3b59b8142bf2a05dd1c3ed530ced00017404969bc43a96"
                .parse()?,
        );
        assert_eq!(
            pyspec_key(2).public_key(),
            "0x66775468f07c7e2883c6e77169c6d50a670f6c1ee2c88548fd4b40818f52da05c242fab515260117"
                .parse()?,
        );

        Ok(())
    }
}
