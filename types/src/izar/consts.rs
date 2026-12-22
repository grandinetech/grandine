use hex_literal::hex;

use crate::{
    altair::consts::{
        TIMELY_HEAD_FLAG_INDEX, TIMELY_SOURCE_FLAG_INDEX, TIMELY_TARGET_FLAG_INDEX,
        TIMELY_TARGET_WEIGHT,
    },
    phase0::primitives::{DomainType, H32},
};

// Domains
pub const DOMAIN_ORBIT: DomainType = H32(hex!("12000000"));

// Attesting set
pub const ATTESTING_SET_EPOCHS: u64 = 3;

// XMSS
pub const XMSS_KEY_LEAVES: u64 = 1 << 32;

// VRF
pub const VRF_TREE_DEPTH: u64 = 32;
pub const VRF_LEAF_DOMAIN: &[u8] = b"VRF_LEAF";

// Deposits
pub const XMSS_DEPOSIT_PREFIX: [u8; 8] = [0; 8];

// Not in the spec: marks the withdrawal credentials that hold Izar validator fields.
// See `izar_withdrawal_credentials`.
pub const IZAR_VALIDATOR_PREFIX: u8 = 0xff;

// Legacy domains
pub const LEGACY_XMSS_PUBKEY_DOMAIN: u8 = 0x00;
pub const LEGACY_VRF_ROOT_DOMAIN: u8 = 0x01;
pub const LEGACY_DEPOSIT_PUBKEY_DOMAIN: u8 = 0x02;

// Execution-layer triggered requests
pub const VALIDATOR_PQ_REGISTRATION_REQUEST_TYPE: u8 = 0x05;
pub const BUILDER_PQ_REGISTRATION_REQUEST_TYPE: u8 = 0x06;
pub const VOLUNTARY_EXIT_REQUEST_TYPE: u8 = 0x07;
pub const SWEEP_THRESHOLD_REQUEST_TYPE: u8 = 0x08;

// Incentivization weights
pub const TIMELY_SOURCE_WEIGHT_IZAR: u64 = 15;
pub const TIMELY_HEAD_WEIGHT_IZAR: u64 = 15;

// Participation flag weights
pub const PARTICIPATION_FLAG_WEIGHTS_IZAR: [(usize, u64); 3] = [
    (TIMELY_SOURCE_FLAG_INDEX, TIMELY_SOURCE_WEIGHT_IZAR),
    (TIMELY_TARGET_FLAG_INDEX, TIMELY_TARGET_WEIGHT),
    (TIMELY_HEAD_FLAG_INDEX, TIMELY_HEAD_WEIGHT_IZAR),
];
