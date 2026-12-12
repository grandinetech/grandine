//! Helpers added or modified by PQ (`specs/_features/pq/beacon-chain.md`).

use bls::PublicKeyBytes;
use ssz::{H256, SszHash};
use tiny_keccak::{Hasher as _, Shake, Xof as _};
use types::{
    electra::containers::PendingDeposit,
    phase0::primitives::{Domain, Slot},
    pq::{
        consts::{LEGACY_VRF_ROOT_DOMAIN, LEGACY_XMSS_PUBKEY_DOMAIN, VRF_LEAF_DOMAIN},
        primitives::{VrfProof, VrfRoot},
        validator_list::unpadded_pubkey,
    },
};
use xmss::{Bytes36, Message, XmssPublicKey};

use crate::misc;

/// [`shake256`](https://github.com/ethereum/consensus-specs/blob/152c7cdd0c/specs/_features/pq/beacon-chain.md#new-shake256)
#[must_use]
pub fn shake256(parts: &[&[u8]]) -> Bytes36 {
    let mut output = [0; 36];
    shake256_xof(parts).squeeze(&mut output);
    Bytes36::from_array(output)
}

/// A SHAKE256 reader over `parts`, for outputs longer than 36 bytes.
#[must_use]
pub fn shake256_xof(parts: &[&[u8]]) -> Shake {
    let mut hasher = Shake::v256();

    for part in parts {
        hasher.update(part);
    }

    hasher
}

/// [`compute_signing_root`](https://github.com/ethereum/consensus-specs/blob/152c7cdd0c/specs/_features/pq/beacon-chain.md#modified-compute_signing_root)
#[must_use]
pub fn compute_signing_root(object: &(impl SszHash + ?Sized), domain: Domain) -> Message {
    signing_root_message(misc::compute_signing_root(object, domain))
}

/// The 36 bytes leanXMSS signs for a 32-byte signing root.
#[must_use]
pub fn signing_root_message(signing_root: H256) -> Message {
    let mut message = [0; 36];
    message[..H256::len_bytes()].copy_from_slice(signing_root.as_bytes());
    message
}

/// [`is_legacy_pubkey`](https://github.com/ethereum/consensus-specs/blob/152c7cdd0c/specs/_features/pq/beacon-chain.md#new-is_legacy_pubkey)
#[must_use]
pub fn is_legacy_pubkey(pubkey: &PublicKeyBytes) -> bool {
    unpadded_pubkey(pubkey).is_none()
}

/// [`compute_legacy_xmss_pubkey`](https://github.com/ethereum/consensus-specs/blob/152c7cdd0c/specs/_features/pq/beacon-chain.md#new-compute_legacy_xmss_pubkey)
#[must_use]
pub fn compute_legacy_xmss_pubkey(pubkey: &PublicKeyBytes) -> XmssPublicKey {
    XmssPublicKey::from_array(
        *shake256(&[pubkey.as_bytes(), &[LEGACY_XMSS_PUBKEY_DOMAIN]]).as_array(),
    )
}

/// [`compute_legacy_vrf_root`](https://github.com/ethereum/consensus-specs/blob/152c7cdd0c/specs/_features/pq/beacon-chain.md#new-compute_legacy_vrf_root)
#[must_use]
pub fn compute_legacy_vrf_root(pubkey: &PublicKeyBytes) -> VrfRoot {
    shake256(&[pubkey.as_bytes(), &[LEGACY_VRF_ROOT_DOMAIN]])
}

/// [`compute_deposit_pubkey`](https://github.com/ethereum/consensus-specs/blob/152c7cdd0c/specs/_features/pq/beacon-chain.md#new-compute_deposit_pubkey)
#[must_use]
pub fn compute_deposit_pubkey(pubkey: &PublicKeyBytes) -> XmssPublicKey {
    unpadded_pubkey(pubkey).unwrap_or_else(|| compute_legacy_xmss_pubkey(pubkey))
}

/// [`compute_deposit_vrf_root`](https://github.com/ethereum/consensus-specs/blob/152c7cdd0c/specs/_features/pq/beacon-chain.md#new-compute_deposit_vrf_root)
#[must_use]
pub fn compute_deposit_vrf_root(deposit: &PendingDeposit) -> VrfRoot {
    if is_legacy_pubkey(&deposit.pubkey) {
        return compute_legacy_vrf_root(&deposit.pubkey);
    }

    vrf_root_from_signature_field(deposit.signature.as_bytes())
}

/// The first 36 bytes of a deposit's 96-byte signature field, which hold the VRF root in PQ.
#[must_use]
pub fn vrf_root_from_signature_field(signature: &[u8]) -> VrfRoot {
    let mut bytes = [0; 36];
    bytes.copy_from_slice(&signature[..36]);
    VrfRoot::from_array(bytes)
}

/// [`compute_vrf_leaf`](https://github.com/ethereum/consensus-specs/blob/152c7cdd0c/specs/_features/pq/beacon-chain.md#new-compute_vrf_leaf)
#[must_use]
pub fn compute_vrf_leaf(secret: Bytes36, index: u64) -> Bytes36 {
    shake256(&[VRF_LEAF_DOMAIN, secret.as_array(), &index.to_le_bytes()])
}

/// [`is_valid_vrf_proof`](https://github.com/ethereum/consensus-specs/blob/152c7cdd0c/specs/_features/pq/beacon-chain.md#new-is_valid_vrf_proof)
/// with the VRF root of the validator.
#[must_use]
pub fn is_valid_vrf_proof(vrf_root: VrfRoot, slot: Slot, proof: &VrfProof) -> bool {
    let (secret, branch) = proof
        .split_first()
        .expect("a VRF proof always has VRF_TREE_DEPTH + 1 entries");

    vrf_root_from_branch(*secret, slot, branch) == vrf_root
}

/// The root of a VRF tree whose leaf at `index` commits to `secret`, given the leaf's branch.
pub(crate) fn vrf_root_from_branch(secret: Bytes36, index: u64, branch: &[Bytes36]) -> Bytes36 {
    branch.iter().zip(0..).fold(
        compute_vrf_leaf(secret, index),
        |value, (sibling, height)| {
            if index >> height & 1 == 1 {
                shake256(&[sibling.as_array(), value.as_array()])
            } else {
                shake256(&[value.as_array(), sibling.as_array()])
            }
        },
    )
}

#[cfg(test)]
mod tests {
    use hex_literal::hex;

    use super::*;

    // `shake_256(b"").hexdigest(36)` in Python.
    #[test]
    fn shake256_of_nothing() {
        assert_eq!(
            shake256(&[]),
            Bytes36::from_array(hex!(
                "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762fd75dc4dd"
            )),
        );
    }

    #[test]
    fn signing_root_message_pads_with_zeros() {
        let message = signing_root_message(H256::repeat_byte(0xab));

        assert_eq!(message[..32], [0xab; 32]);
        assert_eq!(message[32..], [0; 4]);
    }
}
