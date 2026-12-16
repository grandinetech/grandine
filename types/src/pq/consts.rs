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
pub const VRF_SECRET_DOMAIN: &[u8] = b"VRF_SECRET";
pub const VRF_SECRET_BATCH_SIZE: u64 = 1 << 10;

// Deposits
pub const XMSS_DEPOSIT_PREFIX: [u8; 8] = [0; 8];

// Legacy domains
pub const LEGACY_XMSS_PUBKEY_DOMAIN: u8 = 0x00;
pub const LEGACY_VRF_ROOT_DOMAIN: u8 = 0x01;
pub const LEGACY_DEPOSIT_PUBKEY_DOMAIN: u8 = 0x02;

// Execution-layer triggered requests
pub const VALIDATOR_PQ_REGISTRATION_REQUEST_TYPE: u8 = 0x05;
pub const BUILDER_PQ_REGISTRATION_REQUEST_TYPE: u8 = 0x06;
pub const VALIDATOR_PREREGISTRATION_REQUEST_TYPE: u8 = 0x07;
pub const BUILDER_PREREGISTRATION_REQUEST_TYPE: u8 = 0x08;
pub const VOLUNTARY_EXIT_REQUEST_TYPE: u8 = 0x09;

// Incentivization weights
pub const TIMELY_SOURCE_WEIGHT_PQ: u64 = 15;
pub const TIMELY_HEAD_WEIGHT_PQ: u64 = 15;

// Participation flag weights
pub const PARTICIPATION_FLAG_WEIGHTS_PQ: [(usize, u64); 3] = [
    (TIMELY_SOURCE_FLAG_INDEX, TIMELY_SOURCE_WEIGHT_PQ),
    (TIMELY_TARGET_FLAG_INDEX, TIMELY_TARGET_WEIGHT),
    (TIMELY_HEAD_FLAG_INDEX, TIMELY_HEAD_WEIGHT_PQ),
];
