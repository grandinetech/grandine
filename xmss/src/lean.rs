use core::{ops::RangeInclusive, panic::AssertUnwindSafe};
use std::panic::catch_unwind;

use lean_xmss::{LeanXmssExpandedSecretKey, LeanXmssPublicKey, LeanXmssSignature};

use crate::{Error, LeafIndex, MESSAGE_SIZE, PUBLIC_KEY_SIZE, SEED_SIZE, SIGNATURE_SIZE};

const _: () = assert!(lean_xmss::PUB_KEY_SIZE == PUBLIC_KEY_SIZE);
const _: () = assert!(lean_xmss::SIG_SIZE == SIGNATURE_SIZE);
const _: () = assert!(lean_xmss::SECRET_KEY_LEN == SEED_SIZE);
const _: () = assert!(lean_xmss::MESSAGE_LEN == MESSAGE_SIZE);

pub struct ExpandedKey(LeanXmssExpandedSecretKey);

pub fn pruned(
    seed: &[u8; SEED_SIZE],
    leaf_indices: RangeInclusive<LeafIndex>,
) -> Option<(ExpandedKey, [u8; PUBLIC_KEY_SIZE])> {
    let secret_key = LeanXmssExpandedSecretKey::pruned(seed, leaf_indices)?;
    let public_key = secret_key.public_key().to_bytes();
    Some((ExpandedKey(secret_key), public_key))
}

pub fn from_cache_bytes(
    seed: &[u8; SEED_SIZE],
    public_key: &[u8; PUBLIC_KEY_SIZE],
    bytes: &[u8],
) -> Option<ExpandedKey> {
    catch_unwind(AssertUnwindSafe(|| {
        LeanXmssExpandedSecretKey::from_cache_bytes(
            seed,
            &LeanXmssPublicKey::from_bytes(public_key),
            bytes,
        )
    }))
    .ok()
    .flatten()
    .map(ExpandedKey)
}

pub fn cache_to_bytes(key: &ExpandedKey) -> Vec<u8> {
    key.0.cache_to_bytes()
}

pub fn leaf_indices(key: &ExpandedKey) -> RangeInclusive<LeafIndex> {
    key.0.leaf_indices()
}

pub fn sign(
    key: &ExpandedKey,
    _public_key: &[u8; PUBLIC_KEY_SIZE],
    message: &[u8; MESSAGE_SIZE],
    leaf_index: LeafIndex,
) -> Result<[u8; SIGNATURE_SIZE], Error> {
    catch_unwind(AssertUnwindSafe(|| {
        lean_xmss::sign(&key.0, message, leaf_index).to_bytes()
    }))
    .map_err(|_| Error::SigningFailed)
}

pub fn verify(
    public_key: &[u8; PUBLIC_KEY_SIZE],
    message: &[u8; MESSAGE_SIZE],
    signature: &[u8; SIGNATURE_SIZE],
) -> bool {
    lean_xmss::verify(
        &LeanXmssPublicKey::from_bytes(public_key),
        message,
        &LeanXmssSignature::from_bytes(signature),
    )
}
