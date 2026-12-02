use core::{cmp::Ordering, num::NonZeroU64, time::Duration};
use std::{borrow::Cow, collections::BTreeMap};

use arithmetic::{NonZeroExt as _, UsizeExt as _};
use derive_more::Constructor;
use enum_iterator::Sequence as _;
use hex_literal::hex;
use itertools::Itertools as _;
use nonzero_ext::nonzero;
use once_cell::sync::OnceCell;
use serde::{Deserialize, Serialize, de::IgnoredAny};
use serde_with::{As, DurationMilliSeconds};
use ssz::{ContiguousList, DynamicList, SszWrite};
use thiserror::Error;
use typenum::Unsigned as _;

use crate::{
    bellatrix::primitives::{Difficulty, Gas},
    fulu::containers::DataColumnsByRootIdentifier,
    gloas::containers::DataColumnSidecar as GloasDataColumnSidecar,
    nonstandard::{CustodyMode, Phase, Toption},
    phase0::{
        consts::{AttestationSubnetCount, BASIS_POINTS, FAR_FUTURE_EPOCH, GENESIS_EPOCH},
        containers::Fork,
        primitives::{
            ChainId, DomainType, Epoch, ExecutionAddress, ExecutionBlockHash, Gwei, H32, H160,
            H256, NetworkId, Slot, UnixSeconds, Version,
        },
    },
    preset::{Preset, PresetName},
};

/// Gas limit to propose with when neither the operator nor gas limit schedule configured.
pub const PREFERRED_EXECUTION_GAS_LIMIT: Gas = 60_000_000;

/// Configuration variables customizable at runtime.
///
/// See [configurations in `consensus-specs`](https://github.com/ethereum/consensus-specs/tree/aac851f860fa384916f62027b2dbe3318a354c5b/configs).
///
/// The `*_fork_epoch` fields have type `Epoch` for compatibility with standard configurations.
/// `Toption<Epoch>` would be more appropriate.
#[expect(
    clippy::unsafe_derive_deserialize,
    reason = "A false positive triggered by `nonzero!`. \
             `Config` has no invariants. It is intended to be deserialized from user input. \
              The `unsafe` block in `nonzero!` only operates on the literal passed to it."
)]
#[expect(
    clippy::struct_field_names,
    reason = "struct_field_name is allowed to have config_name, as it starts with the same name as struct"
)]
#[derive(Debug, Deserialize, Serialize)]
#[serde(default, rename_all = "SCREAMING_SNAKE_CASE")]
pub struct Config {
    // Meta
    pub config_name: Cow<'static, str>,
    pub preset_base: PresetName,

    // Genesis
    #[serde(with = "serde_utils::string_or_native")]
    pub genesis_delay: u64,
    pub genesis_fork_version: Version,
    #[serde(with = "serde_utils::string_or_native")]
    pub min_genesis_active_validator_count: NonZeroU64,
    #[serde(with = "serde_utils::string_or_native")]
    pub min_genesis_time: UnixSeconds,

    // Forking
    #[serde(with = "serde_utils::string_or_native")]
    pub altair_fork_epoch: Epoch,
    pub altair_fork_version: Version,
    #[serde(with = "serde_utils::string_or_native")]
    pub bellatrix_fork_epoch: Epoch,
    pub bellatrix_fork_version: Version,
    #[serde(with = "serde_utils::string_or_native")]
    pub capella_fork_epoch: Epoch,
    pub capella_fork_version: Version,
    #[serde(with = "serde_utils::string_or_native")]
    pub deneb_fork_epoch: Epoch,
    pub deneb_fork_version: Version,
    #[serde(with = "serde_utils::string_or_native")]
    pub electra_fork_epoch: Epoch,
    pub electra_fork_version: Version,
    #[serde(with = "serde_utils::string_or_native")]
    pub fulu_fork_epoch: Epoch,
    pub fulu_fork_version: Version,
    #[serde(with = "serde_utils::string_or_native")]
    pub gloas_fork_epoch: Epoch,
    pub gloas_fork_version: Version,
    #[serde(with = "serde_utils::string_or_native")]
    pub pq_fork_epoch: Epoch,
    pub pq_fork_version: Version,

    // Time parameters
    #[serde(with = "serde_utils::string_or_native")]
    pub eth1_follow_distance: u64,
    #[serde(with = "serde_utils::string_or_native")]
    pub min_validator_withdrawability_delay: u64,
    #[serde(with = "serde_utils::string_or_native")]
    pub seconds_per_eth1_block: u64,
    #[serde(with = "serde_utils::string_or_native")]
    pub shard_committee_period: u64,
    #[serde(with = "As::<DurationMilliSeconds<String>>")]
    pub slot_duration_ms: Duration,
    #[serde(with = "serde_utils::string_or_native")]
    pub proposer_reorg_cutoff_bps: u64,
    #[serde(with = "serde_utils::string_or_native")]
    pub attestation_due_bps: u64,
    #[serde(with = "serde_utils::string_or_native")]
    pub aggregate_due_bps: u64,
    #[serde(with = "serde_utils::string_or_native")]
    pub sync_message_due_bps: u64,
    #[serde(with = "serde_utils::string_or_native")]
    pub contribution_due_bps: u64,

    // Gloas
    #[serde(with = "serde_utils::string_or_native")]
    pub min_builder_withdrawability_delay: u64,
    #[serde(with = "serde_utils::string_or_native")]
    pub attestation_due_bps_gloas: u64,
    #[serde(with = "serde_utils::string_or_native")]
    pub aggregate_due_bps_gloas: u64,
    #[serde(with = "serde_utils::string_or_native")]
    pub sync_message_due_bps_gloas: u64,
    #[serde(with = "serde_utils::string_or_native")]
    pub contribution_due_bps_gloas: u64,
    #[serde(with = "serde_utils::string_or_native")]
    pub payload_attestation_due_bps: u64,
    #[serde(with = "serde_utils::string_or_native")]
    pub payload_due_bps: u64,

    // PQ
    #[serde(with = "serde_utils::string_or_native")]
    pub unregistered_validator_withdrawability_delay: u64,
    #[serde(with = "serde_utils::string_or_native")]
    pub aggregation_cutoff_bps: u64,
    #[serde(with = "serde_utils::string_or_native")]
    pub aggregate_due_bps_pq: u64,
    #[serde(with = "serde_utils::string_or_native")]
    pub aggregator_delay_bps: u64,
    #[serde(with = "serde_utils::string_or_native")]
    pub x_max_committee_count_per_slot: NonZeroU64,
    #[serde(with = "serde_utils::string_or_native_sequence")]
    pub x_committee_counts: Vec<u64>,

    // Validator cycle
    #[serde(with = "serde_utils::string_or_native")]
    pub churn_limit_quotient: NonZeroU64,
    #[serde(with = "serde_utils::string_or_native")]
    pub churn_limit_quotient_gloas: NonZeroU64,
    #[serde(with = "serde_utils::string_or_native")]
    pub consolidation_churn_limit_quotient: NonZeroU64,
    #[serde(with = "serde_utils::string_or_native")]
    pub ejection_balance: Gwei,
    #[serde(with = "serde_utils::string_or_native")]
    pub inactivity_score_bias: NonZeroU64,
    #[serde(with = "serde_utils::string_or_native")]
    pub inactivity_score_recovery_rate: u64,
    #[serde(with = "serde_utils::string_or_native")]
    pub min_per_epoch_churn_limit: u64,
    #[serde(with = "serde_utils::string_or_native")]
    pub max_per_epoch_activation_churn_limit: u64,
    #[serde(with = "serde_utils::string_or_native")]
    pub min_per_epoch_churn_limit_electra: Gwei,
    #[serde(with = "serde_utils::string_or_native")]
    pub max_per_epoch_activation_exit_churn_limit: Gwei,
    #[serde(with = "serde_utils::string_or_native")]
    pub max_per_epoch_activation_churn_limit_gloas: Gwei,

    // Fork choice
    #[serde(with = "serde_utils::string_or_native")]
    pub proposer_score_boost: u64,
    #[serde(with = "serde_utils::string_or_native")]
    pub reorg_head_weight_threshold: u64,
    #[serde(with = "serde_utils::string_or_native")]
    pub reorg_max_epochs_since_finalization: u64,
    #[serde(with = "serde_utils::string_or_native")]
    pub reorg_parent_weight_threshold: u64,

    // Fast confirmation rule
    #[serde(with = "serde_utils::string_or_native")]
    pub confirmation_byzantine_threshold: u64,

    // Deposit contract
    #[serde(with = "serde_utils::string_or_native")]
    pub deposit_chain_id: ChainId,
    pub deposit_contract_address: ExecutionAddress,
    #[serde(with = "serde_utils::string_or_native")]
    pub deposit_network_id: NetworkId,

    // Networking
    #[serde(with = "serde_utils::string_or_native")]
    pub attestation_subnet_count_pq: NonZeroU64,
    #[serde(with = "serde_utils::string_or_native")]
    pub attestation_subnet_extra_bits: u8,
    #[serde(with = "serde_utils::string_or_native")]
    pub epochs_per_subnet_subscription: NonZeroU64,
    #[serde(with = "serde_utils::string_or_native")]
    pub max_payload_size: usize,
    #[serde(with = "As::<DurationMilliSeconds<String>>")]
    pub maximum_gossip_clock_disparity: Duration,
    pub message_domain_invalid_snappy: DomainType,
    pub message_domain_valid_snappy: DomainType,
    #[serde(with = "serde_utils::string_or_native")]
    pub subnets_per_node: u64,
    #[serde(with = "serde_utils::string_or_native")]
    pub max_blobs_per_block: usize,
    #[serde(with = "serde_utils::string_or_native")]
    pub max_blobs_per_block_electra: usize,
    #[serde(with = "serde_utils::string_or_native")]
    pub max_request_blocks: u64,
    #[serde(with = "serde_utils::string_or_native")]
    pub max_request_blocks_deneb: u64,
    #[serde(with = "serde_utils::string_or_native")]
    pub min_epochs_for_blob_sidecars_requests: u64,
    #[serde(with = "serde_utils::string_or_native")]
    pub blob_sidecar_subnet_count: NonZeroU64,
    #[serde(with = "serde_utils::string_or_native")]
    pub min_epochs_for_data_column_sidecars_requests: u64,
    #[serde(with = "serde_utils::string_or_native")]
    pub data_column_sidecar_subnet_count: u64,
    #[serde(with = "serde_utils::string_or_native")]
    pub blob_sidecar_subnet_count_electra: NonZeroU64,
    #[serde(with = "serde_utils::string_or_native")]
    pub max_request_blob_sidecars_fulu: u64,
    #[serde(with = "serde_utils::string_or_native")]
    pub max_request_payloads: u64,
    #[serde(with = "serde_utils::string_or_native")]
    pub min_transaction_gas: NonZeroU64,
    pub blob_schedule: Vec<BlobScheduleEntry>,
    pub gas_limit_schedule: Vec<GasLimitScheduleEntry>,

    // Transition
    pub terminal_block_hash: ExecutionBlockHash,
    #[serde(with = "serde_utils::string_or_native")]
    pub terminal_block_hash_activation_epoch: Epoch,
    pub terminal_total_difficulty: Difficulty,

    // Custody
    #[serde(with = "serde_utils::string_or_native")]
    pub custody_requirement: u64,
    #[serde(with = "serde_utils::string_or_native")]
    pub number_of_custody_groups: u64,
    #[serde(with = "serde_utils::string_or_native")]
    pub samples_per_slot: u64,
    #[serde(with = "serde_utils::string_or_native")]
    pub validator_custody_requirement: u64,
    #[serde(with = "serde_utils::string_or_native")]
    pub balance_per_additional_custody_group: Gwei,

    #[serde(skip_serializing)]
    pub blacklisted_blocks: Vec<H256>,

    // Derived
    #[serde(skip)]
    pub max_data_columns_by_root_request: OnceCell<usize>,
    #[serde(skip)]
    pub max_data_column_sidecar_size: OnceCell<usize>,

    // Later phases and other unknown variables
    //
    // Collect unknown variables in a map so we can log a warning about them.
    // The downside to this is that we can no longer define `Config`s as constants.
    #[expect(
        clippy::zero_sized_map_values,
        reason = "False positive. Serde can only flatten structs and maps."
    )]
    #[serde(flatten, skip_serializing)]
    pub unknown: BTreeMap<String, IgnoredAny>,
}

impl Default for Config {
    #[expect(clippy::too_many_lines)]
    fn default() -> Self {
        Self {
            // Meta
            //
            // Use `default` as the default `config_name` and override it in `Config::mainnet`.
            // This way custom network data will be kept separate from mainnet data if a user
            // forgets to specify a custom `CONFIG_NAME`.
            config_name: Cow::Borrowed("default"),
            preset_base: PresetName::Mainnet,

            // Genesis
            genesis_delay: 604_800,
            genesis_fork_version: H32(hex!("00000000")),
            min_genesis_active_validator_count: nonzero!(1_u64 << 14),
            min_genesis_time: 0,

            // Forking
            altair_fork_epoch: FAR_FUTURE_EPOCH,
            altair_fork_version: H32(hex!("01000000")),
            bellatrix_fork_epoch: FAR_FUTURE_EPOCH,
            bellatrix_fork_version: H32(hex!("02000000")),
            capella_fork_epoch: FAR_FUTURE_EPOCH,
            capella_fork_version: H32(hex!("03000000")),
            deneb_fork_epoch: FAR_FUTURE_EPOCH,
            deneb_fork_version: H32(hex!("04000000")),
            electra_fork_epoch: FAR_FUTURE_EPOCH,
            electra_fork_version: H32(hex!("05000000")),
            fulu_fork_epoch: FAR_FUTURE_EPOCH,
            fulu_fork_version: H32(hex!("06000000")),
            gloas_fork_epoch: FAR_FUTURE_EPOCH,
            gloas_fork_version: H32(hex!("07000000")),
            pq_fork_epoch: FAR_FUTURE_EPOCH,
            pq_fork_version: H32(hex!("e0000000")),

            // Time parameters
            eth1_follow_distance: 2048,
            min_validator_withdrawability_delay: 256,
            seconds_per_eth1_block: 14,
            shard_committee_period: 256,
            slot_duration_ms: Duration::from_secs(12),
            proposer_reorg_cutoff_bps: 1667,
            attestation_due_bps: 3333,
            aggregate_due_bps: 6667,
            sync_message_due_bps: 3333,
            contribution_due_bps: 6667,

            // Gloas
            min_builder_withdrawability_delay: 64,
            attestation_due_bps_gloas: 2500,
            aggregate_due_bps_gloas: 5000,
            sync_message_due_bps_gloas: 2500,
            contribution_due_bps_gloas: 5000,
            payload_attestation_due_bps: 7500,
            payload_due_bps: 5000,

            // PQ
            unregistered_validator_withdrawability_delay: 0x4000, // 16_384
            aggregation_cutoff_bps: 4000,
            aggregate_due_bps_pq: 6000,
            aggregator_delay_bps: 500,
            x_max_committee_count_per_slot: nonzero!(16_u64),
            x_committee_counts: vec![],

            // Validator cycle
            churn_limit_quotient: nonzero!(1_u64 << 16),
            churn_limit_quotient_gloas: nonzero!(0x8000_u64), // 32_768
            consolidation_churn_limit_quotient: nonzero!(0x0001_0000_u64), // 65_536
            ejection_balance: 16_000_000_000,
            inactivity_score_bias: nonzero!(4_u64),
            inactivity_score_recovery_rate: 16,
            max_per_epoch_activation_churn_limit: 8,
            min_per_epoch_churn_limit: 4,
            min_per_epoch_churn_limit_electra: 128_000_000_000,
            max_per_epoch_activation_exit_churn_limit: 256_000_000_000,
            max_per_epoch_activation_churn_limit_gloas: 256_000_000_000,

            // Fork choice
            proposer_score_boost: 40,
            reorg_head_weight_threshold: 20,
            reorg_max_epochs_since_finalization: 2,
            reorg_parent_weight_threshold: 160,

            // Fast confirmation rule
            confirmation_byzantine_threshold: 25,

            // Deposit contract
            deposit_chain_id: 0,
            deposit_contract_address: ExecutionAddress::zero(),
            deposit_network_id: 0,

            // Networking
            attestation_subnet_count_pq: nonzero!(16_u64),
            attestation_subnet_extra_bits: 0,
            epochs_per_subnet_subscription: nonzero!(256_u64),
            max_payload_size: 10_485_760,
            maximum_gossip_clock_disparity: Duration::from_millis(500),
            message_domain_invalid_snappy: H32::zero(),
            message_domain_valid_snappy: H32(hex!("01000000")),
            subnets_per_node: 2,
            max_blobs_per_block: 6,
            max_blobs_per_block_electra: 9,
            max_request_blocks: 1024,
            max_request_blocks_deneb: 128,
            min_epochs_for_blob_sidecars_requests: 4096,
            blob_sidecar_subnet_count: nonzero!(6_u64),
            min_epochs_for_data_column_sidecars_requests: 4096,
            data_column_sidecar_subnet_count: 128,
            blob_sidecar_subnet_count_electra: nonzero!(9_u64),
            max_request_blob_sidecars_fulu: 1536,
            max_request_payloads: 128,
            min_transaction_gas: nonzero!(4096_u64),
            blob_schedule: vec![],
            gas_limit_schedule: vec![],

            // Transition
            terminal_block_hash: ExecutionBlockHash::zero(),
            terminal_block_hash_activation_epoch: FAR_FUTURE_EPOCH,
            terminal_total_difficulty: Difficulty::from_be_bytes(hex!(
                "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffc00"
            )),

            // Custody
            custody_requirement: 4,
            number_of_custody_groups: 128,
            samples_per_slot: 8,
            validator_custody_requirement: 8,
            balance_per_additional_custody_group: 32_000_000_000,

            blacklisted_blocks: vec![],

            max_data_columns_by_root_request: OnceCell::new(),
            max_data_column_sidecar_size: OnceCell::new(),

            // Later phases and other unknown variables
            unknown: BTreeMap::new(),
        }
    }
}

#[derive(Constructor, Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub struct BlobScheduleEntry {
    #[serde(with = "serde_utils::string_or_native")]
    pub epoch: Epoch,
    #[serde(with = "serde_utils::string_or_native")]
    pub max_blobs_per_block: usize,
}

#[derive(Constructor, Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub struct GasLimitScheduleEntry {
    #[serde(with = "serde_utils::string_or_native")]
    pub epoch: Epoch,
    #[serde(with = "serde_utils::string_or_native")]
    pub gas_limit: Gas,
}

// TODO(Grandine Team): Consider adding the linked repositories as submodules and adding
//                      tests that verify built-in configurations match YAML files in them.

impl Config {
    /// [Mainnet configuration](https://github.com/eth-clients/mainnet/blob/e94bf5f2b5032ddba01d030173be89039f980e28/metadata/config.yaml).
    #[must_use]
    pub fn mainnet() -> Self {
        Self {
            // Meta
            config_name: Cow::Borrowed("mainnet"),

            // Genesis
            min_genesis_time: 1_606_824_000,

            // Forking
            altair_fork_epoch: 74240,
            bellatrix_fork_epoch: 144_896,
            capella_fork_epoch: 194_048,
            deneb_fork_epoch: 269_568,
            electra_fork_epoch: 364_032,
            fulu_fork_epoch: 411_392,

            // Deposit contract
            deposit_chain_id: 1,
            deposit_contract_address: H160(hex!("00000000219ab540356cBB839Cbe05303d7705Fa")),
            deposit_network_id: 1,

            // Networking
            blob_schedule: vec![
                BlobScheduleEntry {
                    epoch: 412_672,
                    max_blobs_per_block: 15,
                },
                BlobScheduleEntry {
                    epoch: 419_072,
                    max_blobs_per_block: 21,
                },
            ],

            // Transition
            terminal_total_difficulty: Difficulty::from_u128(58_750_000_000_000_000_000_000),

            ..Self::default()
        }
    }

    /// [Minimal configuration](https://github.com/ethereum/consensus-specs/blob/aac851f860fa384916f62027b2dbe3318a354c5b/configs/minimal.yaml).
    #[must_use]
    pub fn minimal() -> Self {
        Self {
            // Meta
            config_name: Cow::Borrowed("minimal"),
            preset_base: PresetName::Minimal,

            // Genesis
            genesis_delay: 300,
            genesis_fork_version: H32(hex!("00000001")),
            min_genesis_active_validator_count: nonzero!(64_u64),
            min_genesis_time: 1_578_009_600,

            // Forking
            altair_fork_version: H32(hex!("01000001")),
            bellatrix_fork_version: H32(hex!("02000001")),
            capella_fork_version: H32(hex!("03000001")),
            deneb_fork_version: H32(hex!("04000001")),
            electra_fork_version: H32(hex!("05000001")),
            fulu_fork_version: H32(hex!("06000001")),
            gloas_fork_version: H32(hex!("07000001")),
            pq_fork_version: H32(hex!("e0000001")),

            // Time parameters
            eth1_follow_distance: 16,
            shard_committee_period: 64,
            slot_duration_ms: Duration::from_secs(6),

            // Gloas
            min_builder_withdrawability_delay: 2,

            // PQ
            x_max_committee_count_per_slot: nonzero!(4_u64),

            // Validator cycle
            churn_limit_quotient: nonzero!(32_u64),
            churn_limit_quotient_gloas: nonzero!(16_u64),
            consolidation_churn_limit_quotient: nonzero!(32_u64),
            max_per_epoch_activation_churn_limit: 4,
            min_per_epoch_churn_limit: 2,
            min_per_epoch_churn_limit_electra: 64_000_000_000,
            max_per_epoch_activation_exit_churn_limit: 128_000_000_000,
            max_per_epoch_activation_churn_limit_gloas: 128_000_000_000,

            // Deposit contract
            deposit_chain_id: 5,
            deposit_contract_address: H160(hex!("1234567890123456789012345678901234567890")),
            deposit_network_id: 5,

            ..Self::default()
        }
    }

    /// [Medalla configuration](https://github.com/eth-clients/eth2-networks/blob/674f7a1d01d9c18345456eab76e3871b3df2126b/shared/medalla/config.yaml).
    ///
    /// Also available at <https://github.com/goerli/medalla/blob/124fe40d26e8a10fa44dbe48dcba828ea1237054/medalla/chain.yaml>.
    #[must_use]
    pub fn medalla() -> Self {
        Self {
            // Meta
            config_name: Cow::Borrowed("medalla"),
            preset_base: PresetName::Medalla,

            // Genesis
            genesis_delay: 172_800,
            genesis_fork_version: H32(hex!("00000001")),
            min_genesis_time: 1_596_546_008,

            // Time parameters
            eth1_follow_distance: 1024,

            // Deposit contract
            deposit_chain_id: 5,
            deposit_contract_address: H160(hex!("07b39F4fDE4A38bACe212b546dAc87C58DfE3fDC")),
            deposit_network_id: 5,

            ..Self::default()
        }
    }

    /// [Goerli configuration](https://github.com/eth-clients/goerli/blob/6522ac6684693740cd4ddcc2a0662e03702aa4a1/prater/config.yaml)
    ///
    /// Formerly known as Prater.
    #[must_use]
    pub fn goerli() -> Self {
        Self {
            // Meta
            config_name: Cow::Borrowed("goerli"),

            // Genesis
            genesis_delay: 1_919_188,
            genesis_fork_version: H32(hex!("00001020")),
            min_genesis_time: 1_614_588_812,

            // Forking
            altair_fork_epoch: 36660,
            altair_fork_version: H32(hex!("01001020")),
            bellatrix_fork_epoch: 112_260,
            bellatrix_fork_version: H32(hex!("02001020")),
            capella_fork_epoch: 162_304,
            capella_fork_version: H32(hex!("03001020")),
            deneb_fork_epoch: 231_680,
            deneb_fork_version: H32(hex!("04001020")),

            // Deposit contract
            deposit_chain_id: 5,
            deposit_contract_address: H160(hex!("ff50ed3d0ec03aC01D4C79aAd74928BFF48a7b2b")),
            deposit_network_id: 5,

            // Transition
            terminal_total_difficulty: Difficulty::from_u64(10_790_000),

            // Networking
            max_request_blocks: 1024,

            ..Self::default()
        }
    }

    /// [Sepolia configuration](https://github.com/eth-clients/sepolia/blob/237ad0dcfa4b93921fbfb178b2317b52d3c3e767/metadata/config.yaml)
    #[must_use]
    pub fn sepolia() -> Self {
        Self {
            // Meta
            config_name: Cow::Borrowed("sepolia"),

            // Genesis
            genesis_delay: 86_400,
            genesis_fork_version: H32(hex!("90000069")),
            min_genesis_active_validator_count: nonzero!(1300_u64),
            min_genesis_time: 1_655_647_200,

            // Forking
            altair_fork_epoch: 50,
            altair_fork_version: H32(hex!("90000070")),
            bellatrix_fork_epoch: 100,
            bellatrix_fork_version: H32(hex!("90000071")),
            capella_fork_epoch: 56832,
            capella_fork_version: H32(hex!("90000072")),
            deneb_fork_epoch: 132_608,
            deneb_fork_version: H32(hex!("90000073")),
            electra_fork_epoch: 222_464,
            electra_fork_version: H32(hex!("90000074")),
            fulu_fork_epoch: 272_640,
            fulu_fork_version: H32(hex!("90000075")),
            gloas_fork_epoch: 353_024,
            gloas_fork_version: H32(hex!("90000076")),

            // Deposit contract
            deposit_chain_id: 11_155_111,
            deposit_contract_address: H160(hex!("7f02C3E3c98b133055B8B348B2Ac625669Ed295D")),
            deposit_network_id: 11_155_111,

            // Transition
            terminal_total_difficulty: Difficulty::from_u128(17_000_000_000_000_000),

            // Networking
            blob_schedule: vec![
                BlobScheduleEntry {
                    epoch: 274_176,
                    max_blobs_per_block: 15,
                },
                BlobScheduleEntry {
                    epoch: 275_712,
                    max_blobs_per_block: 21,
                },
            ],
            gas_limit_schedule: vec![GasLimitScheduleEntry {
                epoch: 353_024,
                gas_limit: 200_000_000,
            }],

            ..Self::default()
        }
    }

    /// [Withdrawal devnet 3 configuration](https://github.com/ethpandaops/withdrawals-testnet/blob/a87272d32cc69766629f4a10b1d5183637747914/withdrawal-devnet-3/custom_config_data/config.yaml).
    #[must_use]
    pub fn withdrawal_devnet_3() -> Self {
        Self {
            // Meta
            config_name: Cow::Borrowed("testnet"),

            // Genesis
            genesis_delay: 120,
            genesis_fork_version: H32(hex!("10000040")),
            min_genesis_active_validator_count: nonzero!(47000_u64),
            min_genesis_time: 1_673_953_200,

            // Forking
            altair_fork_epoch: 0,
            altair_fork_version: H32(hex!("20000040")),
            bellatrix_fork_epoch: 0,
            bellatrix_fork_version: H32(hex!("30000040")),
            capella_fork_epoch: 20,
            capella_fork_version: H32(hex!("40000040")),

            // Time parameters
            eth1_follow_distance: 12,

            // Deposit contract
            deposit_chain_id: 1_337_807,
            deposit_contract_address: ExecutionAddress::repeat_byte(0x42),
            deposit_network_id: 1_337_807,

            // Transition
            terminal_total_difficulty: Difficulty::ZERO,

            ..Self::default()
        }
    }

    /// [Withdrawal devnet 4 configuration](https://github.com/ethpandaops/withdrawals-testnet/blob/a87272d32cc69766629f4a10b1d5183637747914/withdrawal-devnet-4/custom_config_data/config.yaml).
    #[must_use]
    pub fn withdrawal_devnet_4() -> Self {
        Self {
            // Meta
            config_name: Cow::Borrowed("testnet"),

            // Genesis
            genesis_delay: 120,
            genesis_fork_version: H32(hex!("10000041")),
            min_genesis_active_validator_count: nonzero!(565_000_u64),
            min_genesis_time: 1_674_635_400,

            // Forking
            altair_fork_epoch: 0,
            altair_fork_version: H32(hex!("20000041")),
            bellatrix_fork_epoch: 0,
            bellatrix_fork_version: H32(hex!("30000041")),
            capella_fork_epoch: 20,
            capella_fork_version: H32(hex!("40000041")),

            // Time parameters
            eth1_follow_distance: 12,

            // Deposit contract
            deposit_chain_id: 1_337_808,
            deposit_contract_address: ExecutionAddress::repeat_byte(0x42),
            deposit_network_id: 1_337_808,

            // Transition
            terminal_total_difficulty: Difficulty::ZERO,

            ..Self::default()
        }
    }

    /// [Holesky configuration](https://github.com/eth-clients/holesky/blob/8aec65f11f0c986d6b76b2eb902420635eb9b815/metadata/config.yaml)
    #[must_use]
    pub fn holesky() -> Self {
        Self {
            // Meta
            config_name: Cow::Borrowed("holesky"),

            // Genesis
            genesis_delay: 300,
            genesis_fork_version: H32(hex!("01017000")),
            min_genesis_time: 1_695_902_100,

            // Forking
            altair_fork_epoch: 0,
            altair_fork_version: H32(hex!("02017000")),
            bellatrix_fork_epoch: 0,
            bellatrix_fork_version: H32(hex!("03017000")),
            capella_fork_epoch: 256,
            capella_fork_version: H32(hex!("04017000")),
            deneb_fork_epoch: 29_696,
            deneb_fork_version: H32(hex!("05017000")),
            electra_fork_epoch: 115_968,
            electra_fork_version: H32(hex!("06017000")),
            fulu_fork_epoch: 165_120,
            fulu_fork_version: H32(hex!("07017000")),

            // Validator cycle
            ejection_balance: 28_000_000_000,

            // Deposit contract
            deposit_chain_id: 17_000,
            deposit_contract_address: ExecutionAddress::repeat_byte(0x42),
            deposit_network_id: 17_000,

            // Transition
            terminal_total_difficulty: Difficulty::ZERO,

            // Networking
            blob_schedule: vec![
                BlobScheduleEntry {
                    epoch: 166_400,
                    max_blobs_per_block: 15,
                },
                BlobScheduleEntry {
                    epoch: 167_936,
                    max_blobs_per_block: 21,
                },
            ],

            blacklisted_blocks: vec![H256(hex!(
                "2db899881ed8546476d0b92c6aa9110bea9a4cd0dbeb5519eb0ea69575f1f359"
            ))],

            ..Self::default()
        }
    }

    /// [Holesky devnet configuration](https://github.com/ethpandaops/holesky-test/blob/00bb216f79f986276e4eb1cbeb1da0fa5fb21309/network-configs/devnet-2m-test/config.yaml).
    #[must_use]
    pub fn holesky_devnet() -> Self {
        Self {
            // Meta
            config_name: Cow::Borrowed("holesky-devnet"),

            // Genesis
            genesis_delay: 300,
            genesis_fork_version: H32(hex!("10759732")),
            min_genesis_time: 1_690_992_000,
            min_genesis_active_validator_count: nonzero!(2_100_000_u64),

            // Forking
            altair_fork_epoch: 0,
            altair_fork_version: H32(hex!("20759732")),
            bellatrix_fork_epoch: 0,
            bellatrix_fork_version: H32(hex!("30759732")),
            capella_fork_epoch: 5,
            capella_fork_version: H32(hex!("40759732")),

            // Deposit contract
            deposit_chain_id: 7_094_445_817,
            deposit_contract_address: H160(hex!("6f22fFbC56eFF051aECF839396DD1eD9aD6BBA9D")),
            deposit_network_id: 7_094_445_817,

            // Transition
            terminal_total_difficulty: Difficulty::ZERO,

            // Eth1
            seconds_per_eth1_block: 12,

            // Time
            min_validator_withdrawability_delay: 1,
            shard_committee_period: 1,
            eth1_follow_distance: 12,

            // Validator cycle
            ejection_balance: 31_000_000_000,

            ..Self::default()
        }
    }

    /// [Hoodi configuration](https://github.com/eth-clients/hoodi/blob/615af5e5c734f1515f1ee1b9f935220bb2601b50/metadata/config.yaml)
    #[must_use]
    pub fn hoodi() -> Self {
        Self {
            // Meta
            config_name: Cow::Borrowed("hoodi"),

            // Genesis
            genesis_delay: 600,
            genesis_fork_version: H32(hex!("10000910")),
            min_genesis_time: 1_742_212_800,

            // Forking
            altair_fork_epoch: 0,
            altair_fork_version: H32(hex!("20000910")),
            bellatrix_fork_epoch: 0,
            bellatrix_fork_version: H32(hex!("30000910")),
            capella_fork_epoch: 0,
            capella_fork_version: H32(hex!("40000910")),
            deneb_fork_epoch: 0,
            deneb_fork_version: H32(hex!("50000910")),
            electra_fork_epoch: 2048,
            electra_fork_version: H32(hex!("60000910")),
            fulu_fork_epoch: 50_688,
            fulu_fork_version: H32(hex!("70000910")),
            gloas_fork_epoch: 143_616,
            gloas_fork_version: H32(hex!("80000910")),

            // Time parameters
            seconds_per_eth1_block: 12,

            // Deposit contract
            deposit_chain_id: 560_048,
            deposit_contract_address: ExecutionAddress::from_slice(
                &hex::decode("00000000219ab540356cBB839Cbe05303d7705Fa")
                    .expect("Hoodi deposit contract address contains invalid bytes"),
            ),
            deposit_network_id: 560_048,

            // Networking
            data_column_sidecar_subnet_count: 128,
            blob_schedule: vec![
                BlobScheduleEntry {
                    epoch: 52_480,
                    max_blobs_per_block: 15,
                },
                BlobScheduleEntry {
                    epoch: 54_016,
                    max_blobs_per_block: 21,
                },
            ],
            gas_limit_schedule: vec![GasLimitScheduleEntry {
                epoch: 143_616,
                gas_limit: 200_000_000,
            }],

            // Transition
            terminal_total_difficulty: Difficulty::ZERO,
            // Custody
            samples_per_slot: 8,

            ..Self::default()
        }
    }

    // [Pectra devnet 6 configuration](https://github.com/ethpandaops/pectra-devnets/blob/8bb780acb223896287ffb034db571455c876e56d/network-configs/devnet-6/metadata/config.yaml)
    #[must_use]
    pub fn pectra_devnet_6() -> Self {
        Self {
            // Meta
            config_name: Cow::Borrowed("testnet"),

            // Genesis
            genesis_delay: 60,
            genesis_fork_version: H32(hex!("10585557")),
            min_genesis_active_validator_count: nonzero!(71_000_u64),
            min_genesis_time: 1_738_603_800,

            // Forking
            altair_fork_epoch: 0,
            altair_fork_version: H32(hex!("20585557")),
            bellatrix_fork_epoch: 0,
            bellatrix_fork_version: H32(hex!("30585557")),
            capella_fork_epoch: 0,
            capella_fork_version: H32(hex!("40585557")),
            deneb_fork_epoch: 0,
            deneb_fork_version: H32(hex!("50585557")),
            electra_fork_epoch: 10,
            electra_fork_version: H32(hex!("60585557")),

            // Time parameters
            min_validator_withdrawability_delay: 2,
            seconds_per_eth1_block: 12,
            shard_committee_period: 256,

            // Validator cycle
            churn_limit_quotient: nonzero!(128_u64),

            // Deposit contract
            deposit_chain_id: 7_072_151_312,
            deposit_contract_address: H160(hex!("4242424242424242424242424242424242424242")),
            deposit_network_id: 7_072_151_312,

            // Networking
            max_request_blocks: 1024,

            // Transition
            terminal_block_hash: ExecutionBlockHash::zero(),
            terminal_block_hash_activation_epoch: FAR_FUTURE_EPOCH,
            terminal_total_difficulty: Difficulty::from_be_bytes(hex!(
                "0000000000000000000000000000000000000000000000000000000000000000"
            )),

            // Custody
            samples_per_slot: 8,

            ..Self::default()
        }
    }

    /// Modifies `self` to start in `phase` but never upgrade.
    ///
    /// This is needed to run `consensus-spec-tests`.
    /// They contain data that is arguably invalid: containers in slots that don't match the phase.
    /// This sort of thing is possible with the right configuration, but the tests use the default
    /// values of `*_FORK_EPOCH` in both mainnet and minimal configurations, so they're still wrong.
    #[must_use]
    pub fn start_and_stay_in(mut self, phase: Phase) -> Self {
        self.config_name = Cow::Owned(format!("{phase}-{}", self.config_name));
        self.upgrade_once(phase, GENESIS_EPOCH)
    }

    #[must_use]
    pub fn upgrade_once(mut self, post_phase: Phase, fork_epoch: Epoch) -> Self {
        for (phase, field) in self.fork_epochs_mut() {
            *field = match phase.cmp(&post_phase) {
                Ordering::Less => GENESIS_EPOCH,
                Ordering::Equal => fork_epoch,
                Ordering::Greater => FAR_FUTURE_EPOCH,
            };
        }

        self
    }

    #[must_use]
    pub fn rapid_upgrade(mut self) -> Self {
        self.config_name.to_mut().insert_str(0, "rapid-upgrade-");

        // There is no upgrade to PQ. PQ networks start at PQ.
        let upgrades = self
            .fork_epochs_mut()
            .filter(|(phase, _)| *phase != Phase::Pq);

        for ((_, field), epoch) in upgrades.zip(1..) {
            *field = epoch;
        }

        self
    }

    // TODO(Grandine Team): Validate more. See the following for properties that must hold:
    //                      - <https://github.com/ethereum/consensus-specs/issues/407>
    //                      - <https://github.com/ethereum/consensus-specs/pull/2444>
    pub fn validate(&self) -> Result<(), Error> {
        if self.config_name.is_empty() {
            return Err(Error::NameEmpty);
        }

        // See <https://github.com/ethereum/consensus-specs/blob/aac851f860fa384916f62027b2dbe3318a354c5b/configs/mainnet.yaml#L10>.
        for character in self.config_name.chars() {
            if !matches!(character, 'a'..='z' | '0'..='9' | '-') {
                return Err(Error::NameContainsIllegalCharacters);
            }
        }

        // The clock splits slots into intervals at these due points.
        // Out-of-order due points would make intervals overlap and the clock drift.
        let pre_gloas_due_bps = [self.attestation_due_bps, self.aggregate_due_bps];

        let gloas_due_bps = [
            self.attestation_due_bps_gloas,
            self.aggregate_due_bps_gloas,
            self.payload_attestation_due_bps,
        ];

        let pq_due_bps = [
            self.attestation_due_bps_gloas,
            self.aggregation_cutoff_bps,
            self.aggregate_due_bps_pq,
            self.payload_attestation_due_bps,
        ];

        for due_bps in [
            pre_gloas_due_bps.as_slice(),
            gloas_due_bps.as_slice(),
            pq_due_bps.as_slice(),
        ] {
            let in_order = core::iter::once(&0)
                .chain(due_bps)
                .chain(core::iter::once(&BASIS_POINTS))
                .tuple_windows()
                .all(|(earlier, later)| earlier <= later);

            if !in_order {
                return Err(Error::DueBpsOutOfOrder);
            }
        }

        // Contributions aggregate this slot's sync committee messages.
        // They cannot be due before the messages.
        let sync_committee_due_bps = [
            (self.sync_message_due_bps, self.contribution_due_bps),
            (
                self.sync_message_due_bps_gloas,
                self.contribution_due_bps_gloas,
            ),
        ];

        for (sync_message_due_bps, contribution_due_bps) in sync_committee_due_bps {
            if !(sync_message_due_bps <= contribution_due_bps
                && contribution_due_bps <= BASIS_POINTS)
            {
                return Err(Error::SyncCommitteeDueBpsOutOfOrder);
            }
        }

        // Not an interval start, so it has no place in the ordering above.
        // It must still fall within the slot.
        if self.payload_due_bps > BASIS_POINTS {
            return Err(Error::PayloadDueBpsAfterSlotEnd);
        }

        Ok(())
    }

    #[must_use]
    pub fn genesis_phase(&self) -> Phase {
        self.phase_at_epoch(GENESIS_EPOCH)
    }

    #[must_use]
    pub fn attestation_subnet_prefix_bits(&self) -> u8 {
        self.attestation_subnet_prefix_bits_at(Phase::Phase0)
    }

    #[must_use]
    pub fn attestation_subnet_count_at(&self, phase: Phase) -> NonZeroU64 {
        if phase < Phase::Pq {
            AttestationSubnetCount::non_zero()
        } else {
            self.attestation_subnet_count_pq
        }
    }

    /// [`compute_attestation_subnet_prefix_bits`](https://github.com/ethereum/consensus-specs/blob/pq/specs/_features/pq/p2p-interface.md#modified-compute_attestation_subnet_prefix_bits)
    #[must_use]
    pub fn attestation_subnet_prefix_bits_at(&self, phase: Phase) -> u8 {
        usize::try_from(self.attestation_subnet_count_at(phase).get())
            .unwrap_or(usize::MAX)
            .ilog2_ceil()
            .saturating_add(self.attestation_subnet_extra_bits)
    }

    #[inline]
    #[must_use]
    pub const fn version(&self, phase: Phase) -> Version {
        match phase {
            Phase::Phase0 => self.genesis_fork_version,
            Phase::Altair => self.altair_fork_version,
            Phase::Bellatrix => self.bellatrix_fork_version,
            Phase::Capella => self.capella_fork_version,
            Phase::Deneb => self.deneb_fork_version,
            Phase::Electra => self.electra_fork_version,
            Phase::Fulu => self.fulu_fork_version,
            Phase::Gloas => self.gloas_fork_version,
            Phase::Pq => self.pq_fork_version,
        }
    }

    #[must_use]
    pub fn version_at_epoch(&self, epoch: Epoch) -> Version {
        let phase = self.phase_at_epoch(epoch);
        self.version(phase)
    }

    #[must_use]
    pub fn fork_at_epoch(&self, epoch: Epoch) -> Fork {
        let phase = self.phase_at_epoch(epoch);

        Fork {
            previous_version: self.version(phase.previous().unwrap_or(phase)),
            current_version: self.version(phase),
            epoch: self.fork_epoch(phase),
        }
    }

    #[must_use]
    pub fn attestation_due_bps_at(&self, phase: Phase) -> u64 {
        if phase < Phase::Gloas {
            self.attestation_due_bps
        } else {
            self.attestation_due_bps_gloas
        }
    }

    #[must_use]
    pub fn aggregate_due_bps_at(&self, phase: Phase) -> u64 {
        if phase < Phase::Gloas {
            self.aggregate_due_bps
        } else if phase < Phase::Pq {
            self.aggregate_due_bps_gloas
        } else {
            self.aggregate_due_bps_pq
        }
    }

    /// [`get_aggregate_due_ms`] for the aggregator at `position` in its aggregation committee.
    ///
    /// [`get_aggregate_due_ms`]: https://github.com/ethereum/consensus-specs/blob/pq/specs/_features/pq/fork-choice.md#modified-get_aggregate_due_ms
    #[must_use]
    pub fn aggregate_due_pq(&self, position: u32) -> Duration {
        self.slot_component_duration(self.aggregator_delay_bps)
            .saturating_mul(position)
            .saturating_add(self.slot_component_duration(self.aggregate_due_bps_pq))
    }

    /// [`get_aggregation_cutoff_ms`] for the aggregator at `position` in its aggregation committee.
    ///
    /// [`get_aggregation_cutoff_ms`]: https://github.com/ethereum/consensus-specs/blob/pq/specs/_features/pq/fork-choice.md#new-get_aggregation_cutoff_ms
    #[must_use]
    pub fn aggregation_cutoff(&self, position: u32) -> Duration {
        self.slot_component_duration(self.aggregator_delay_bps)
            .saturating_mul(position)
            .saturating_add(self.slot_component_duration(self.aggregation_cutoff_bps))
    }

    #[must_use]
    pub fn sync_message_due_bps_at(&self, phase: Phase) -> u64 {
        if phase < Phase::Gloas {
            self.sync_message_due_bps
        } else {
            self.sync_message_due_bps_gloas
        }
    }

    #[must_use]
    pub fn contribution_due_bps_at(&self, phase: Phase) -> u64 {
        if phase < Phase::Gloas {
            self.contribution_due_bps
        } else {
            self.contribution_due_bps_gloas
        }
    }

    /// <https://github.com/ethereum/consensus-specs/blob/v1.7.0-beta.5/specs/phase0/fork-choice.md#get_slot_component_duration_ms>
    #[must_use]
    pub fn slot_component_duration(&self, bps: u64) -> Duration {
        // Rounds to the nearest whole millisecond, like the spec.
        let millis = self
            .slot_duration_ms
            .as_millis()
            .saturating_mul(bps.into())
            .saturating_add((BASIS_POINTS / 2).into())
            .checked_div(BASIS_POINTS.into())
            .and_then(|millis| millis.try_into().ok())
            .unwrap_or(u64::MAX);

        Duration::from_millis(millis)
    }

    #[inline]
    #[must_use]
    pub const fn fork_epoch(&self, phase: Phase) -> Epoch {
        match phase {
            Phase::Phase0 => GENESIS_EPOCH,
            Phase::Altair => self.altair_fork_epoch,
            Phase::Bellatrix => self.bellatrix_fork_epoch,
            Phase::Capella => self.capella_fork_epoch,
            Phase::Deneb => self.deneb_fork_epoch,
            Phase::Electra => self.electra_fork_epoch,
            Phase::Fulu => self.fulu_fork_epoch,
            Phase::Gloas => self.gloas_fork_epoch,
            Phase::Pq => self.pq_fork_epoch,
        }
    }

    #[must_use]
    pub fn fork_slot<P: Preset>(&self, phase: Phase) -> Toption<Slot> {
        self.fork_epoch(phase)
            .checked_mul(P::SlotsPerEpoch::U64)
            .map_or(Toption::None, Toption::Some)
    }

    #[must_use]
    pub fn is_phase_enabled<P: Preset>(&self, phase: Phase) -> bool {
        self.fork_slot::<P>(phase).into_option().is_some()
    }

    #[must_use]
    pub fn phase_at_epoch(&self, epoch: Epoch) -> Phase {
        self.fork_epochs()
            .take_while(|(_, fork_epoch)| *fork_epoch <= epoch)
            .map(|(phase, _)| phase)
            .last()
            .unwrap_or(Phase::Phase0)
    }

    #[must_use]
    pub fn phase_at_slot<P: Preset>(&self, slot: Slot) -> Phase {
        self.fork_slots::<P>()
            .take_while(|(_, fork_slot)| *fork_slot <= Toption::Some(slot))
            .map(|(phase, _)| phase)
            .last()
            .unwrap_or(Phase::Phase0)
    }

    #[must_use]
    pub fn next_phase_at_slot<P: Preset>(&self, slot: Slot) -> Option<Phase> {
        self.fork_slots::<P>()
            .find(|(_, fork_slot)| Some(slot) < fork_slot.into_option())
            .map(|(phase, _)| phase)
    }

    #[must_use]
    pub const fn is_peerdas_scheduled(&self) -> bool {
        self.fulu_fork_epoch != FAR_FUTURE_EPOCH
    }

    #[must_use]
    pub const fn max_request_blocks(&self, phase: Phase) -> u64 {
        match phase {
            Phase::Phase0 | Phase::Altair | Phase::Bellatrix | Phase::Capella => {
                self.max_request_blocks
            }
            Phase::Deneb | Phase::Electra | Phase::Fulu | Phase::Gloas | Phase::Pq => {
                self.max_request_blocks_deneb
            }
        }
    }

    #[must_use]
    pub const fn max_request_data_column_sidecars<P: Preset>(&self) -> u64 {
        self.max_request_blocks_deneb
            .saturating_mul(P::NumberOfColumns::U64)
    }

    #[must_use]
    pub const fn blob_sidecar_subnet_count(&self, phase: Phase) -> NonZeroU64 {
        match phase {
            Phase::Phase0 | Phase::Altair | Phase::Bellatrix | Phase::Capella | Phase::Deneb => {
                self.blob_sidecar_subnet_count
            }
            Phase::Electra | Phase::Fulu | Phase::Gloas | Phase::Pq => {
                self.blob_sidecar_subnet_count_electra
            }
        }
    }

    #[must_use]
    pub fn max_request_blob_sidecars(&self, phase: Phase) -> u64 {
        let max_blobs_per_block_for_phase = match phase {
            Phase::Phase0 | Phase::Altair | Phase::Bellatrix | Phase::Capella | Phase::Deneb => {
                self.max_blobs_per_block
            }
            Phase::Electra | Phase::Fulu | Phase::Gloas | Phase::Pq => {
                self.max_blobs_per_block_electra
            }
        };

        self.max_request_blocks(phase).saturating_mul(
            u64::try_from(max_blobs_per_block_for_phase)
                .expect("max_blobs_per_block parameter should always fit in u64"),
        )
    }

    #[must_use]
    pub fn max_message_size(&self) -> usize {
        core::cmp::max(
            self.max_payload_size_compressed()
                .checked_add(1024)
                .expect("max_message_size should not overflow"),
            1024 * 1024,
        )
    }

    #[must_use]
    pub fn max_payload_size_compressed(&self) -> usize {
        Self::max_compressed_len(self.max_payload_size)
            .expect("max_compressed_len for max_payload_size should not overflow")
    }

    #[must_use]
    pub fn max_compressed_len(n: usize) -> Option<usize> {
        32_usize.checked_add(n)?.checked_add(n / 6)
    }

    #[must_use]
    pub fn max_blob_sideacar_subnet_count(&self) -> u64 {
        self.blob_sidecar_subnet_count
            .get()
            .max(self.blob_sidecar_subnet_count_electra.get())
    }

    #[must_use]
    pub fn min_epochs_for_block_requests(&self, phase: Phase) -> u64 {
        let churn_limit_quotient = if phase >= Phase::Gloas {
            let numerator = self
                .churn_limit_quotient_gloas
                .saturating_mul(self.consolidation_churn_limit_quotient)
                .get()
                .saturating_mul(3);

            let denominator = self
                .consolidation_churn_limit_quotient
                .saturating_mul(nonzero!(2_u64))
                .saturating_add(self.churn_limit_quotient_gloas.get().saturating_mul(3));

            numerator / denominator
        } else {
            self.churn_limit_quotient.get()
        };

        self.min_validator_withdrawability_delay
            .saturating_add(churn_limit_quotient / 2)
    }

    #[must_use]
    pub const fn custody_group_count(&self, custody_mode: CustodyMode) -> u64 {
        match custody_mode {
            CustodyMode::Super => self.number_of_custody_groups,
            CustodyMode::Semi => self.number_of_custody_groups / 2,
            CustodyMode::Minimal => self.custody_requirement,
        }
    }

    /// Return the number of custody group to sample per slot.
    #[must_use]
    pub fn sampling_size_custody_groups(&self, custody_group_count: u64) -> u64 {
        core::cmp::max(custody_group_count, self.samples_per_slot)
    }

    /// Return the number of data column sidecar to download per slot.
    #[must_use]
    pub fn sampling_column_count<P: Preset>(&self, custody_group_count: u64) -> u64 {
        let sampling_size = self.sampling_size_custody_groups(custody_group_count);

        sampling_size.saturating_mul(self.columns_per_group::<P>())
    }

    #[must_use]
    pub const fn custody_size<P: Preset>(&self, sampling_column_count: u64) -> u64 {
        sampling_column_count
            .checked_div(self.columns_per_group::<P>())
            .expect("self.columns_per_group should not be zero")
    }

    #[must_use]
    pub const fn columns_per_group<P: Preset>(&self) -> u64 {
        P::NumberOfColumns::U64
            .checked_div(self.number_of_custody_groups)
            .expect("number_of_custody_groups should not be zero")
    }

    #[must_use]
    pub fn get_blob_schedule_entry(&self, epoch: Epoch) -> BlobScheduleEntry {
        self.blob_schedule
            .iter()
            .sorted_by(|a, b| b.epoch.cmp(&a.epoch))
            .find_map(|entry| (epoch >= entry.epoch).then_some(entry.clone()))
            .unwrap_or_else(|| {
                BlobScheduleEntry::new(self.electra_fork_epoch, self.max_blobs_per_block_electra)
            })
    }

    #[must_use]
    pub fn gas_limit(&self, configured: Option<Gas>, epoch: Epoch) -> Gas {
        configured
            .or_else(|| self.get_scheduled_gas_limit(epoch))
            .unwrap_or(PREFERRED_EXECUTION_GAS_LIMIT)
    }

    #[must_use]
    pub fn get_scheduled_gas_limit(&self, epoch: Epoch) -> Option<Gas> {
        if epoch < self.gloas_fork_epoch {
            return None;
        }

        self.gas_limit_schedule
            .iter()
            .sorted_by(|a, b| b.epoch.cmp(&a.epoch))
            .find_map(|entry| (epoch >= entry.epoch).then_some(entry.gas_limit))
    }

    #[must_use]
    pub fn max_blobs_per_block(&self, epoch: Epoch) -> u64 {
        let phase = self.phase_at_epoch(epoch);
        let max_blobs = match phase {
            Phase::Phase0 | Phase::Altair | Phase::Bellatrix | Phase::Capella | Phase::Deneb => {
                self.max_blobs_per_block
            }
            Phase::Electra => self.max_blobs_per_block_electra,
            Phase::Fulu | Phase::Gloas | Phase::Pq => {
                self.get_blob_schedule_entry(epoch).max_blobs_per_block
            }
        };

        max_blobs
            .try_into()
            .expect("number of max blobs in block should fit in u64")
    }

    #[must_use]
    pub fn max_gossip_future_slots(&self) -> Slot {
        let disparity = self.maximum_gossip_clock_disparity.as_millis();
        let slot_duration = self.slot_duration_ms.as_millis();

        disparity
            .div_ceil(slot_duration)
            .try_into()
            .expect("max gossip future slots should fit in u64")
    }

    #[must_use]
    pub fn max_data_columns_by_root_request<P: Preset>(&self) -> usize {
        *self.max_data_columns_by_root_request.get_or_init(|| {
            DynamicList::<DataColumnsByRootIdentifier<P>>::full(
                DataColumnsByRootIdentifier {
                    block_root: H256::zero(),
                    columns: ContiguousList::full(0),
                },
                usize::try_from(self.max_request_blocks_deneb).expect("u64 to usize"),
            )
            .to_ssz()
            .expect("Unable to get DataColumnSidecarsByRoot full length")
            .len()
        })
    }

    pub fn max_blobs(&self) -> usize {
        self.blob_schedule
            .iter()
            .map(|entry| entry.max_blobs_per_block)
            .fold(self.max_blobs_per_block_electra, core::cmp::max)
    }

    #[must_use]
    pub fn max_data_column_sidecar_size<P: Preset>(&self) -> usize {
        *self.max_data_column_sidecar_size.get_or_init(|| {
            let max_blobs = self.max_blobs();

            GloasDataColumnSidecar::<P>::with_max_blobs(max_blobs)
                .to_ssz()
                .expect("Unable to get DataColumnSidecar max length")
                .len()
        })
    }

    fn fork_slots<P: Preset>(&self) -> impl Iterator<Item = (Phase, Toption<Slot>)> + '_ {
        enum_iterator::all().map(|phase| (phase, self.fork_slot::<P>(phase)))
    }

    fn fork_epochs(&self) -> impl Iterator<Item = (Phase, Epoch)> {
        // Do not remove the type annotation.
        // It ensures that this method is up to date when new phases are added.
        let fields: [_; Phase::CARDINALITY - 1] = [
            self.altair_fork_epoch,
            self.bellatrix_fork_epoch,
            self.capella_fork_epoch,
            self.deneb_fork_epoch,
            self.electra_fork_epoch,
            self.fulu_fork_epoch,
            self.gloas_fork_epoch,
            self.pq_fork_epoch,
        ];

        enum_iterator::all().skip(1).zip(fields)
    }

    fn fork_epochs_mut(&mut self) -> impl Iterator<Item = (Phase, &mut Epoch)> {
        // Do not remove the type annotation.
        // It ensures that this method is up to date when new phases are added.
        let fields: [_; Phase::CARDINALITY - 1] = [
            &mut self.altair_fork_epoch,
            &mut self.bellatrix_fork_epoch,
            &mut self.capella_fork_epoch,
            &mut self.deneb_fork_epoch,
            &mut self.electra_fork_epoch,
            &mut self.fulu_fork_epoch,
            &mut self.gloas_fork_epoch,
            &mut self.pq_fork_epoch,
        ];

        enum_iterator::all().skip(1).zip(fields)
    }
}

#[derive(Debug, Error)]
pub enum Error {
    #[error("configuration name is empty")]
    NameEmpty,
    #[error("configuration name contains illegal characters")]
    NameContainsIllegalCharacters,
    #[error("blob schedule is not defined")]
    BlobScheduleUndefined,
    #[error("interval due points are not in order between 0 and BASIS_POINTS")]
    DueBpsOutOfOrder,
    #[error("PAYLOAD_DUE_BPS is after the end of the slot")]
    PayloadDueBpsAfterSlotEnd,
    #[error("sync committee message due point is after the contribution due point or the slot end")]
    SyncCommitteeDueBpsOutOfOrder,
}

#[expect(
    clippy::needless_pass_by_value,
    reason = "Refactoring worsens readability, which is more important in tests."
)]
#[cfg(test)]
mod tests {
    use test_case::test_case;

    use super::*;

    #[test]
    fn min_epochs_for_block_requests_matches_specification() {
        let config = Config::mainnet();

        assert_eq!(config.min_epochs_for_block_requests(Phase::Fulu), 33024);
        assert_eq!(config.min_epochs_for_block_requests(Phase::Gloas), 14299);
    }

    #[test_case(Config::mainnet())]
    #[test_case(Config::minimal())]
    #[test_case(Config::medalla())]
    #[test_case(Config::goerli())]
    #[test_case(Config::sepolia())]
    #[test_case(Config::withdrawal_devnet_3())]
    #[test_case(Config::withdrawal_devnet_4())]
    #[test_case(Config::holesky())]
    #[test_case(Config::holesky_devnet())]
    fn config_is_valid(config: Config) -> Result<(), Error> {
        config.validate()
    }

    #[test_case(Config { attestation_due_bps: 7000, ..Config::mainnet() };        "attestation after aggregate")]
    #[test_case(Config { aggregate_due_bps: 12_000, ..Config::mainnet() };        "aggregate after slot end")]
    #[test_case(Config { aggregate_due_bps_gloas: 8000, ..Config::mainnet() };    "aggregate after payload attestation")]
    #[test_case(Config { payload_attestation_due_bps: 12_000, ..Config::mainnet() }; "payload attestation after slot end")]
    fn config_with_due_bps_out_of_order_is_invalid(config: Config) {
        assert!(matches!(config.validate(), Err(Error::DueBpsOutOfOrder)));
    }

    #[test]
    fn config_with_payload_due_bps_after_slot_end_is_invalid() {
        let config = Config {
            payload_due_bps: 12_000,
            ..Config::mainnet()
        };

        assert!(matches!(
            config.validate(),
            Err(Error::PayloadDueBpsAfterSlotEnd),
        ));
    }

    #[test_case(Config { sync_message_due_bps: 7000, ..Config::mainnet() };           "sync message after contribution")]
    #[test_case(Config { contribution_due_bps_gloas: 12_000, ..Config::mainnet() };   "contribution after slot end")]
    #[test_case(Config { sync_message_due_bps_gloas: 6000, ..Config::mainnet() };     "sync message after contribution post-Gloas")]
    fn config_with_sync_committee_due_bps_out_of_order_is_invalid(config: Config) {
        assert!(matches!(
            config.validate(),
            Err(Error::SyncCommitteeDueBpsOutOfOrder),
        ));
    }

    #[test]
    fn committee_counts_are_written_as_decimal_strings() -> anyhow::Result<()> {
        let config = Config {
            x_committee_counts: vec![2, 1],
            ..Config::mainnet()
        };

        let json = serde_json::to_value(&config)?;

        assert_eq!(json["X_MAX_COMMITTEE_COUNT_PER_SLOT"], "16");
        assert_eq!(json["X_COMMITTEE_COUNTS"], serde_json::json!(["2", "1"]));

        let empty = serde_json::to_value(Config::mainnet())?;

        assert_eq!(empty["X_COMMITTEE_COUNTS"], serde_json::json!([]));

        Ok(())
    }

    #[test_case(Config::mainnet())]
    #[test_case(Config::minimal())]
    #[test_case(Config::medalla())]
    #[test_case(Config::goerli())]
    #[test_case(Config::sepolia())]
    #[test_case(Config::withdrawal_devnet_3())]
    #[test_case(Config::withdrawal_devnet_4())]
    #[test_case(Config::holesky())]
    #[test_case(Config::holesky_devnet())]
    fn config_max_gossip_future_slots_is_one(config: Config) {
        assert_eq!(config.max_gossip_future_slots(), 1)
    }

    #[test_case(Config::mainnet())]
    fn config_max_gossip_future_slots_is_zero_when_disparity_is_zero(mut config: Config) {
        config.maximum_gossip_clock_disparity = Duration::ZERO;
        assert_eq!(config.max_gossip_future_slots(), 0)
    }

    #[test_case(Config::mainnet())]
    fn config_max_gossip_future_slots_increases_when_disparity_is_above_slot_duration(
        mut config: Config,
    ) {
        config.maximum_gossip_clock_disparity = config.slot_duration_ms.saturating_mul(2);
        assert_eq!(config.max_gossip_future_slots(), 2)
    }

    #[test]
    fn get_scheduled_gas_limit_returns_none_with_empty_schedule() {
        assert_eq!(Config::mainnet().get_scheduled_gas_limit(1_000_000), None);
    }

    #[test]
    fn gas_limit_falls_back_to_preferred_without_schedule() {
        assert_eq!(
            Config::mainnet().gas_limit(None, 1_000_000),
            PREFERRED_EXECUTION_GAS_LIMIT,
        );
    }

    #[test_case(99 => None)]
    #[test_case(100 => Some(75_000_000))]
    #[test_case(149 => Some(75_000_000))]
    #[test_case(150 => Some(90_000_000))]
    #[test_case(1_000_000 => Some(90_000_000))]
    fn get_scheduled_gas_limit_resolves_unsorted_schedule(epoch: Epoch) -> Option<Gas> {
        let mut config = Config::mainnet();

        config.gloas_fork_epoch = 100;
        config.gas_limit_schedule = vec![
            GasLimitScheduleEntry::new(150, 90_000_000),
            GasLimitScheduleEntry::new(100, 75_000_000),
        ];

        config.get_scheduled_gas_limit(epoch)
    }

    #[test_case(Some(12345), 99  => 12345)]
    #[test_case(Some(12345), 100 => 12345)]
    #[test_case(None,        99  => PREFERRED_EXECUTION_GAS_LIMIT)]
    #[test_case(None,        100 => 75_000_000)]
    fn gas_limit_prefers_configured_over_schedule(configured: Option<Gas>, epoch: Epoch) -> Gas {
        let mut config = Config::mainnet();

        config.gloas_fork_epoch = 100;
        config.gas_limit_schedule = vec![GasLimitScheduleEntry::new(100, 75_000_000)];

        config.gas_limit(configured, epoch)
    }

    #[test_case(Config::mainnet())]
    #[test_case(Config::minimal())]
    #[test_case(Config::medalla())]
    #[test_case(Config::goerli())]
    #[test_case(Config::sepolia())]
    #[test_case(Config::holesky())]
    #[test_case(Config::holesky_devnet())]
    fn config_fork_at_epoch_agrees_with_version_at_epoch(config: Config) {
        let boundaries = config
            .fork_epochs()
            .map(|(_, fork_epoch)| fork_epoch)
            .filter(|fork_epoch| *fork_epoch != FAR_FUTURE_EPOCH)
            .flat_map(|fork_epoch| {
                [
                    fork_epoch.saturating_sub(1),
                    fork_epoch,
                    fork_epoch.saturating_add(1),
                ]
            })
            .chain([GENESIS_EPOCH])
            .collect_vec();

        for epoch in boundaries {
            assert_eq!(
                config.fork_at_epoch(epoch).current_version,
                config.version_at_epoch(epoch),
                "fork at epoch {epoch} names the wrong current version",
            );
        }
    }

    fn fork_schedule() -> Config {
        Config {
            altair_fork_epoch: 2,
            bellatrix_fork_epoch: 4,
            // Never scheduled, so nothing may fall back to their versions.
            capella_fork_epoch: FAR_FUTURE_EPOCH,
            deneb_fork_epoch: FAR_FUTURE_EPOCH,
            electra_fork_epoch: FAR_FUTURE_EPOCH,
            fulu_fork_epoch: FAR_FUTURE_EPOCH,
            gloas_fork_epoch: FAR_FUTURE_EPOCH,
            ..Config::mainnet()
        }
    }

    #[test]
    fn config_fork_at_epoch_is_genesis_before_the_first_fork() {
        let config = fork_schedule();

        for epoch in [GENESIS_EPOCH, 1] {
            let fork = config.fork_at_epoch(epoch);

            assert_eq!(fork.previous_version, config.genesis_fork_version);
            assert_eq!(fork.current_version, config.genesis_fork_version);
            assert_eq!(fork.epoch, GENESIS_EPOCH);
        }
    }

    #[test]
    fn config_fork_at_epoch_switches_in_the_epoch_of_the_fork() {
        let config = fork_schedule();
        let fork = config.fork_at_epoch(2);

        assert_eq!(fork.previous_version, config.genesis_fork_version);
        assert_eq!(fork.current_version, config.altair_fork_version);
        assert_eq!(fork.epoch, 2);
    }

    #[test]
    fn config_fork_at_epoch_carries_the_version_of_the_fork_before() {
        let config = fork_schedule();
        let fork = config.fork_at_epoch(4);

        assert_eq!(fork.previous_version, config.altair_fork_version);
        assert_eq!(fork.current_version, config.bellatrix_fork_version);
        assert_eq!(fork.epoch, 4);
    }

    // `phase_at_epoch` stops at the first phase that is not scheduled, so the one before the
    // current phase is always scheduled too.
    #[test]
    fn config_fork_at_epoch_ignores_phases_that_are_never_scheduled() {
        let config = fork_schedule();
        let fork = config.fork_at_epoch(FAR_FUTURE_EPOCH - 1);

        assert_eq!(fork.previous_version, config.altair_fork_version);
        assert_eq!(fork.current_version, config.bellatrix_fork_version);
        assert_eq!(fork.epoch, 4);
    }

    // A custom config's slot duration or bps saturates the duration rather than panicking.
    #[test_case(Duration::from_secs(12), 2_500 => Duration::from_secs(3))]
    #[test_case(Duration::from_secs(12), 3_333 => Duration::from_millis(4_000); "rounds up to the nearest millisecond")]
    #[test_case(Duration::from_secs(12), 6_667 => Duration::from_millis(8_000); "rounds 8000.4 down to the nearest millisecond")]
    #[test_case(Duration::from_millis(1), 4_999 => Duration::ZERO; "rounds 0.4999 down")]
    #[test_case(Duration::from_millis(1), 5_000 => Duration::from_millis(1); "rounds half up")]
    #[test_case(Duration::MAX, BASIS_POINTS => Duration::from_millis(u64::MAX))]
    #[test_case(Duration::from_secs(12), u64::MAX => Duration::from_millis(u64::MAX))]
    fn slot_component_duration_scales_and_saturates(
        slot_duration_ms: Duration,
        bps: u64,
    ) -> Duration {
        Config {
            slot_duration_ms,
            ..Config::mainnet()
        }
        .slot_component_duration(bps)
    }
}
