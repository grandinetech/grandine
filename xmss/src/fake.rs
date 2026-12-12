//! An insecure stand-in for leanXMSS. Anyone can sign for any public key, but a signature only
//! verifies for the key, leaf index and message it was made for:
//!
//! - public key: `sha256("fake-xmss-pk" ‖ seed ‖ first leaf ‖ last leaf)`, then 4 zero bytes
//! - signature: `leaf_index (u32 LE) ‖ sha256(public key ‖ leaf_index (u32 LE) ‖ message)`,
//!   zero-padded

use core::ops::RangeInclusive;

use sha2::{Digest as _, Sha256};

use crate::{
    Error, LEAF_INDEX_SIZE, LeafIndex, MESSAGE_SIZE, PUBLIC_KEY_SIZE, SEED_SIZE, SIGNATURE_SIZE,
};

const PUBLIC_KEY_DOMAIN: &[u8] = b"fake-xmss-pk";

pub struct ExpandedKey(RangeInclusive<LeafIndex>);

fn public_key(
    seed: &[u8; SEED_SIZE],
    leaf_indices: &RangeInclusive<LeafIndex>,
) -> [u8; PUBLIC_KEY_SIZE] {
    let digest = Sha256::new()
        .chain_update(PUBLIC_KEY_DOMAIN)
        .chain_update(seed)
        .chain_update(leaf_indices.start().to_le_bytes())
        .chain_update(leaf_indices.end().to_le_bytes())
        .finalize();

    let mut public_key = [0; PUBLIC_KEY_SIZE];
    public_key[..digest.len()].copy_from_slice(&digest);
    public_key
}

pub fn pruned(
    seed: &[u8; SEED_SIZE],
    leaf_indices: RangeInclusive<LeafIndex>,
) -> Option<(ExpandedKey, [u8; PUBLIC_KEY_SIZE])> {
    if leaf_indices.is_empty() {
        return None;
    }

    let public_key = public_key(seed, &leaf_indices);
    Some((ExpandedKey(leaf_indices), public_key))
}

pub fn from_cache_bytes(
    seed: &[u8; SEED_SIZE],
    public_key: &[u8; PUBLIC_KEY_SIZE],
    bytes: &[u8],
) -> Option<ExpandedKey> {
    let (first, rest) = bytes.split_first_chunk()?;
    let (last, _) = rest.split_first_chunk()?;
    let (expanded, derived) = pruned(
        seed,
        LeafIndex::from_le_bytes(*first)..=LeafIndex::from_le_bytes(*last),
    )?;
    (derived == *public_key).then_some(expanded)
}

pub fn cache_to_bytes(key: &ExpandedKey) -> Vec<u8> {
    [key.0.start().to_le_bytes(), key.0.end().to_le_bytes()].concat()
}

pub fn leaf_indices(key: &ExpandedKey) -> RangeInclusive<LeafIndex> {
    key.0.clone()
}

fn fake_signature(
    public_key: &[u8; PUBLIC_KEY_SIZE],
    message: &[u8; MESSAGE_SIZE],
    leaf_index: LeafIndex,
) -> [u8; SIGNATURE_SIZE] {
    let leaf_bytes = leaf_index.to_le_bytes();

    let digest = Sha256::new()
        .chain_update(public_key)
        .chain_update(leaf_bytes)
        .chain_update(message)
        .finalize();

    let mut signature = [0; SIGNATURE_SIZE];
    signature[..LEAF_INDEX_SIZE].copy_from_slice(&leaf_bytes);
    signature[LEAF_INDEX_SIZE..][..digest.len()].copy_from_slice(&digest);
    signature
}

#[expect(clippy::unnecessary_wraps)]
pub fn sign(
    _key: &ExpandedKey,
    public_key: &[u8; PUBLIC_KEY_SIZE],
    message: &[u8; MESSAGE_SIZE],
    leaf_index: LeafIndex,
) -> Result<[u8; SIGNATURE_SIZE], Error> {
    Ok(fake_signature(public_key, message, leaf_index))
}

pub fn verify(
    public_key: &[u8; PUBLIC_KEY_SIZE],
    message: &[u8; MESSAGE_SIZE],
    signature: &[u8; SIGNATURE_SIZE],
) -> bool {
    let mut leaf_bytes = [0; LEAF_INDEX_SIZE];
    leaf_bytes.copy_from_slice(&signature[..LEAF_INDEX_SIZE]);
    let leaf_index = LeafIndex::from_le_bytes(leaf_bytes);

    fake_signature(public_key, message, leaf_index) == *signature
}
