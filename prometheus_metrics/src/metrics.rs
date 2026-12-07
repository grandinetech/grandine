use core::time::Duration;
use std::sync::Arc;

use anyhow::Result;
use logging::warn_with_peers;
use once_cell::sync::OnceCell;
use prometheus::{
    Gauge, GaugeVec, Histogram, HistogramVec, IntCounter, IntCounterVec, IntGauge, IntGaugeVec,
    exponential_buckets, histogram_opts, opts,
};
use types::{
    nonstandard::SystemStats,
    phase0::primitives::{Epoch, Gwei, Slot, UnixSeconds},
};

use crate::helpers;

pub static METRICS: OnceCell<Arc<Metrics>> = OnceCell::new();

#[derive(Debug)]
pub struct Metrics {
    // Overview
    beacon_clock_slot: IntGauge,
    grandine_version: IntGaugeVec,
    live: IntGauge,
    pub metrics_requests_since_last_update: IntCounter,

    // System stats
    cores: IntGauge,
    disk_usage: IntGauge,
    used_memory: IntGauge,
    rx_bytes: IntGauge,
    tx_bytes: IntGauge,
    system_cpu_percentage: Gauge,
    system_used_memory: IntGauge,
    system_total_memory: IntGauge,
    total_cpu_percentage: Gauge,
    total_cpu_seconds: IntGauge,
    grandine_thread_count: IntGauge,

    // Collection Lengths
    collection_lengths: IntGaugeVec,

    // HTTP API metrics
    http_api_response_times: HistogramVec,

    // Metrics server metrics
    metrics_api_response_times: HistogramVec,

    // Validator API metrics
    validator_api_response_times: HistogramVec,

    // Dedicated Executor
    pub dedicated_executor_task_times: Histogram,
    dedicated_executor_task_count: IntGauge,
    dedicated_executor_thread_count: IntGauge,

    // Network / Gossip stats
    gossip_objects: IntCounterVec,
    pub received_sync_contribution_subsets: IntCounter,
    pub received_aggregated_attestation_subsets: IntCounter,

    // Custody Subnets / PeerDAS
    pub data_column_sidecars_submitted_for_processing: IntCounter,
    pub verified_gossip_data_column_sidecar: IntCounter,
    pub data_column_sidecar_verification_times: Histogram,
    pub reconstructed_columns: IntCounter,
    pub columns_reconstruction_time: Histogram,
    pub data_column_sidecar_computation: Histogram,
    pub data_column_sidecar_inclusion_proof_verification: Histogram,
    pub data_column_sidecar_kzg_verification_batch: Histogram,
    pub data_column_sidecar_kzg_verification_single: Histogram,
    beacon_custody_groups: IntGauge,
    beacon_custody_groups_backfilled: IntGauge,
    pub engine_get_blobs_v2_requests_count: IntCounter,
    pub engine_get_blobs_v2_responses_count: IntCounter,
    pub engine_get_blobs_v2_request_time: Histogram,

    // PQ signatures (leanMetrics names)
    pub pq_attestation_signatures: IntCounter,
    pub pq_attestation_signatures_valid: IntCounter,
    pub pq_attestation_signatures_invalid: IntCounter,
    pub pq_attestation_signing_time: Histogram,
    pub pq_attestation_verification_time: Histogram,
    pub pq_aggregated_signatures_building_time: HistogramVec,
    pub pq_aggregated_signatures: IntCounter,
    pub pq_attestations_in_aggregated_signatures: IntCounter,
    pub pq_aggregated_signatures_verification_time: Histogram,
    pub pq_aggregated_signatures_valid: IntCounter,
    pub pq_aggregated_signatures_invalid: IntCounter,
    pub pq_block_building_payload_aggregation_time: Histogram,
    pq_gossip_aggregation_size: Histogram,
    pq_gossip_aggregation_arrival_delay: Histogram,
    pq_gossip_aggregation_arrivals: IntCounterVec,

    // Extra Network stats
    gossip_block_slot_start_delay_time: Histogram,

    // Mutator
    mutator_attestations: IntCounterVec,
    mutator_aggregate_and_proofs: IntCounterVec,
    mutator_execution_payload_envelopes: IntCounterVec,
    mutator_payload_attestations: IntCounterVec,
    mutator_proposer_preferences: IntCounterVec,

    pub block_insertion_times: Histogram,
    pub block_processing_times: Histogram,
    pub block_post_processing_times: Histogram,

    // Attestation Verifier
    // attestation_verifier_active_task_count: IntGaugeVec,
    attestation_verifier_active_task_count: IntGauge,

    pub attestation_verifier_process_attestation_batch_times: Histogram,
    pub attestation_verifier_process_aggregate_batch_times: Histogram,
    pub attestation_verifier_verify_agg_batch_signature_times: Histogram,

    // Payload Attestation Verifier
    payload_attestation_verifier_active_task_count: IntGauge,
    pub payload_attestation_verifier_process_attestation_batch_times: Histogram,

    // Validator ticks + Epoch processing
    pub validator_propose_tick_times: Histogram,
    pub validator_attest_tick_times: Histogram,
    pub validator_aggregate_tick_times: Histogram,
    pub validator_epoch_processing_times: Histogram,

    // Attestations
    pub validator_own_attestations_init_times: Histogram,
    pub validator_attest_times: Histogram,
    pub validator_attest_slashing_protector_times: Histogram,

    // Payload Attestations
    pub validator_own_payload_attestations_init_times: Histogram,
    pub validator_attest_payload_times: Histogram,

    // eth/v1/validator/attestation_data
    pub validator_api_attestation_data_times: Histogram,

    // eth/v1/validator/payload_attestation_data
    pub validator_api_payload_attestation_data_times: Histogram,

    // Blocks
    pub validator_propose_times: Histogram,
    pub validator_propose_successes: IntCounter,
    pub validator_proposal_slashing_protector_times: Histogram,

    // Build beacon block times
    pub build_beacon_block_times: Histogram,
    pub local_execution_payload_times: Histogram,
    pub process_sync_committee_contribution_times: Histogram,
    pub prepare_bls_to_execution_changes_times: Histogram,
    pub prepare_attester_slashings_times: Histogram,
    pub prepare_proposer_slashings_times: Histogram,
    pub prepare_voluntary_exits_times: Histogram,

    // Pools
    pub att_pool_insert_attestation_task_times: Histogram,
    pub att_pool_attestation_tracking_times: Histogram,
    pub att_pool_best_proposable_attestations_times: Histogram,
    pub att_pool_pack_proposable_attestations_times: Histogram,

    pub sync_pool_add_own_contribution_times: Histogram,
    pub sync_pool_aggregate_own_messages_times: Histogram,
    pub sync_pool_handle_external_contribution_times: Histogram,
    pub sync_pool_handle_external_message_times: Histogram,
    pub sync_pool_handle_slot_times: Histogram,

    pub bls_pool_discard_old_changes_times: Histogram,
    pub bls_pool_handle_external_change_times: Histogram,

    pub payload_att_pool_insert_message_times: Histogram,
    pub payload_att_pool_aggregate_own_messages_times: Histogram,
    pub payload_att_pool_handle_slot_times: Histogram,

    // Fork choice tasks
    pub fc_block_task_times: HistogramVec,
    pub fc_aggregate_and_proof_task_times: HistogramVec,
    pub fc_attestation_task_times: HistogramVec,
    pub fc_payload_attestation_task_times: HistogramVec,
    pub fc_payload_attestation_batch_task_times: HistogramVec,

    pub fc_blob_sidecar_task_times: Histogram,
    pub fc_data_column_sidecar_task_times: Histogram,
    pub fc_execution_payload_envelope_task_times: Histogram,
    pub fc_blob_sidecar_persist_task_times: Histogram,
    pub fc_data_column_sidecar_persist_task_times: Histogram,
    pub fc_execution_payload_envelope_persist_task_times: Histogram,
    pub fc_block_attestation_task_times: Histogram,
    pub fc_attester_slashing_task_times: Histogram,
    pub fc_preprocess_state_task_times: Histogram,
    pub fc_checkpoint_state_task_times: Histogram,
    pub fc_fast_confirmation_times: Histogram,
    pub fc_persist_pubkey_cache_task_times: Histogram,
    pub fc_cache_deposit_signatures_task_times: Histogram,
    pub fc_block_payload_attestation_task_times: Histogram,

    // Cache metrics
    pub active_validator_indices_ordered_init_count: IntCounter,
    pub active_validator_indices_shuffled_init_count: IntCounter,
    pub beacon_proposer_index_init_count: IntCounter,
    pub deposit_signature_cache_hit_count: IntCounter,
    pub deposit_signature_cache_miss_count: IntCounter,
    pub total_active_balance_init_count: IntCounter,

    // Transition function metrics
    pub blinded_block_transition_times: Histogram,
    pub block_transition_times: Histogram,
    pub epoch_processing_times: Histogram,
    pub process_slot_times: Histogram,

    // EF interop metrics
    beacon_head_slot: IntGauge,
    beacon_finalized_epoch: IntGauge,
    beacon_fast_confirmed_slot: IntGauge,
    beacon_current_justified_epoch: IntGauge,
    beacon_previous_justified_epoch: IntGauge,
    beacon_current_active_validators: IntGauge,

    pub beacon_reorgs_total: IntCounter,

    beacon_processed_deposits_total: IntGauge,

    // Extra EF interop metrics: not available in the docs yet
    beacon_participation_prev_epoch_active_gwei_total: IntGauge,
    beacon_participation_prev_epoch_target_attesting_gwei_total: IntGauge,
    validator_count: IntGauge,

    // Builder API
    pub builder_register_validator_times: Histogram,
    pub builder_post_blinded_block_times: Histogram,
    pub builder_get_execution_payload_header_times: Histogram,
    pub builder_get_execution_payload_bid_times: Histogram,
    pub builder_submit_builder_preferences_times: Histogram,
    pub builder_submit_signed_beacon_block_times: Histogram,

    // WebSigner
    pub web3signer_load_keys_times: Histogram,
    pub web3signer_sign_times: Histogram,

    // Eth1 API
    pub eth1_api_request_times: HistogramVec,
    pub eth1_api_errors_count: IntCounter,
    pub eth1_api_reset_count: IntCounter,

    // Jemalloc stats
    pub jemalloc_bytes_allocated: IntGauge,
    pub jemalloc_bytes_active: IntGauge,
    pub jemalloc_bytes_metadata: IntGauge,
    pub jemalloc_bytes_resident: IntGauge,
    pub jemalloc_bytes_mapped: IntGauge,
    pub jemalloc_bytes_retained: IntGauge,

    // Tick delay metrics
    tick_delay_times: GaugeVec,
}

impl Metrics {
    pub fn new() -> Result<Self> {
        Ok(Self {
            // Overview
            beacon_clock_slot: IntGauge::new("beacon_clock_slot", "Beacon clock slot")?,

            grandine_version: IntGaugeVec::new(
                opts!("GRANDINE_VERSION", "Grandine client version"),
                &["version"],
            )?,

            live: IntGauge::new("IS_LIVE", "Grandine status")?,

            metrics_requests_since_last_update: IntCounter::new(
                "METRICS_REQUESTS_SINCE_LAST_UPDATE",
                "Number of requests to get metrics since last metrics update",
            )?,

            // System stats
            cores: IntGauge::new("CORE_COUNT", "Number of core in the node")?,
            disk_usage: IntGauge::new("GRANDINE_DISK_USAGE", "Grandine disk usage")?,
            used_memory: IntGauge::new("GRANDINE_USED_MEMORY", "Grandine memory usage")?,
            rx_bytes: IntGauge::new("NODE_RX_BYTES", "Node total bytes received")?,
            tx_bytes: IntGauge::new("NODE_TX_BYTES", "Node total bytes sent")?,

            system_cpu_percentage: Gauge::new(
                "SYSTEM_CPU_PERCENTAGE",
                "Node CPU load usage measured in percentage",
            )?,

            total_cpu_percentage: Gauge::new(
                "GRANDINE_TOTAL_CPU_PERCENTAGE",
                "Grandine CPU load usage measured in percentage",
            )?,

            total_cpu_seconds: IntGauge::new(
                "GRANDINE_TOTAL_CPU_SECONDS",
                "Grandine CPU load usage measured in seconds",
            )?,

            grandine_thread_count: IntGauge::new("GRANDINE_THREAD_COUNT", "Grandine task count")?,
            system_used_memory: IntGauge::new("SYSTEM_USED_MEMORY", "Node memory usage")?,
            system_total_memory: IntGauge::new("SYSTEM_TOTAL_MEMORY", "Total node mmeory")?,

            // Collection Lengths
            collection_lengths: IntGaugeVec::new(
                opts!("COLLECTION_LENGTHS", "Number of items in each collection"),
                &["module", "type", "name"],
            )?,

            // HTTP API metrics
            http_api_response_times: HistogramVec::new(
                histogram_opts!(
                    "HTTP_API_RESPONSE_TIMES",
                    "Response times for HTTP API responses",
                ),
                &["request_path"],
            )?,

            // Metrics server metrics
            metrics_api_response_times: HistogramVec::new(
                histogram_opts!(
                    "METRICS_API_RESPONSE_TIMES",
                    "Response times for metrics server responses",
                ),
                &["request_path"],
            )?,

            // Validator API metrics
            validator_api_response_times: HistogramVec::new(
                histogram_opts!(
                    "VALIDATOR_API_RESPONSE_TIMES",
                    "Response times for Validator API responses",
                ),
                &["request_path"],
            )?,

            // Dedicated Executor
            dedicated_executor_task_times: Histogram::with_opts(histogram_opts!(
                "DEDICATED_EXECUTOR_TASK_TIMES",
                "Dedicated executor task times",
            ))?,

            dedicated_executor_task_count: IntGauge::new(
                "DEDICATED_EXECUTOR_TASK_COUNT",
                "Number of currently active tasks in dedicated executor",
            )?,

            dedicated_executor_thread_count: IntGauge::new(
                "DEDICATED_EXECUTOR_THREAD_COUNT",
                "Number of threads that back dedicated executor",
            )?,

            // Network / Gossip stats
            gossip_objects: IntCounterVec::new(
                opts!(
                    "RECEIVED_OBJECTS_OVER_GOSSIP",
                    "Counter for different objects received via gossip",
                ),
                &["type"],
            )?,

            received_sync_contribution_subsets: IntCounter::new(
                "RECEIVED_SYNC_CONTRIBUTION_SUBSETS",
                "Number of received sync contributions that are subsets of already known aggregates",
            )?,

            received_aggregated_attestation_subsets: IntCounter::new(
                "RECEIVED_AGGREGATED_ATTESTATION_SUBSETS",
                "Number of received aggregated attestations that are subsets of \
                 already known aggregates",
            )?,

            // Custody Subnets / PeerDAS
            data_column_sidecars_submitted_for_processing: IntCounter::new(
                "beacon_data_column_sidecar_processing_requests_total",
                "Number of data column sidecars submitted for processing",
            )?,

            verified_gossip_data_column_sidecar: IntCounter::new(
                "beacon_data_column_sidecar_processing_successes_total",
                "Number of data column sidecars verified for gossip",
            )?,

            data_column_sidecar_verification_times: Histogram::with_opts(histogram_opts!(
                "beacon_data_column_sidecar_gossip_verification_seconds",
                "Full runtime of data column sidecars gossip verification",
            ))?,

            reconstructed_columns: IntCounter::new(
                "beacon_data_availability_reconstructed_columns_total",
                "Total count of reconstructed columns",
            )?,

            columns_reconstruction_time: Histogram::with_opts(histogram_opts!(
                "beacon_data_availability_reconstruction_time_seconds",
                "Time taken to reconstruct columns",
            ))?,

            data_column_sidecar_computation: Histogram::with_opts(histogram_opts!(
                "beacon_data_column_sidecar_computation_seconds",
                "Time taken to compute data column sidecar, including cells, proofs and inclusion proof",
                vec![0.1, 0.15, 0.25, 0.35, 0.5, 0.7, 1.0, 2.5, 5.0, 10.0],
            ))?,

            data_column_sidecar_inclusion_proof_verification: Histogram::with_opts(
                histogram_opts!(
                    "beacon_data_column_sidecar_inclusion_proof_verification_seconds",
                    "Time taken to verify data column sidecar inclusion proof",
                ),
            )?,

            data_column_sidecar_kzg_verification_batch: Histogram::with_opts(histogram_opts!(
                "beacon_kzg_verification_data_column_batch_seconds",
                "Runtime of batched data column kzg verification",
                exponential_buckets(0.002, 2.0, 7)?,
            ))?,

            data_column_sidecar_kzg_verification_single: Histogram::with_opts(histogram_opts!(
                "beacon_kzg_verification_data_column_single_seconds",
                "Runtime of single data column kzg verification",
                exponential_buckets(0.002, 2.0, 7)?,
            ))?,

            beacon_custody_groups: IntGauge::new(
                "beacon_custody_groups",
                "Total number of custody groups within a node",
            )?,

            beacon_custody_groups_backfilled: IntGauge::new(
                "beacon_custody_groups_backfilled",
                "Total number of custody groups backfilled by a node",
            )?,

            engine_get_blobs_v2_requests_count: IntCounter::new(
                "beacon_engine_getBlobsV2_requests_total",
                "Total number of engine_getBlobsV2 requests sent",
            )?,

            engine_get_blobs_v2_responses_count: IntCounter::new(
                "beacon_engine_getBlobsV2_responses_total",
                "Total number of engine_getBlobsV2 successful responses received",
            )?,

            engine_get_blobs_v2_request_time: Histogram::with_opts(histogram_opts!(
                "beacon_engine_getBlobsV2_request_duration_seconds",
                "Duration of engine_getBlobsV2 requests",
            ))?,

            // PQ signatures (leanMetrics names)
            pq_attestation_signatures: IntCounter::new(
                "lean_pq_sig_attestation_signatures_total",
                "Total number of individual attestation signatures",
            )?,

            pq_attestation_signatures_valid: IntCounter::new(
                "lean_pq_sig_attestation_signatures_valid_total",
                "Total number of valid individual attestation signatures",
            )?,

            pq_attestation_signatures_invalid: IntCounter::new(
                "lean_pq_sig_attestation_signatures_invalid_total",
                "Total number of invalid individual attestation signatures",
            )?,

            pq_attestation_signing_time: Histogram::with_opts(histogram_opts!(
                "lean_pq_sig_attestation_signing_time_seconds",
                "Time taken to sign an attestation",
                vec![0.005, 0.01, 0.025, 0.05, 0.1, 1.0],
            ))?,

            pq_attestation_verification_time: Histogram::with_opts(histogram_opts!(
                "lean_pq_sig_attestation_verification_time_seconds",
                "Time taken to verify an attestation signature",
                vec![0.005, 0.01, 0.025, 0.05, 0.1, 1.0],
            ))?,

            pq_aggregated_signatures_building_time: HistogramVec::new(
                histogram_opts!(
                    "lean_pq_sig_aggregated_signatures_building_time_seconds",
                    "Time taken to build an aggregated attestation signature",
                    vec![0.1, 0.25, 0.5, 0.75, 1.0, 1.25, 1.5, 2.0, 4.0],
                ),
                &["kind"],
            )?,

            pq_aggregated_signatures: IntCounter::new(
                "lean_pq_sig_aggregated_signatures_total",
                "Total number of aggregated signatures",
            )?,

            pq_attestations_in_aggregated_signatures: IntCounter::new(
                "lean_pq_sig_attestations_in_aggregated_signatures_total",
                "Total number of attestations included into aggregated signatures",
            )?,

            pq_aggregated_signatures_verification_time: Histogram::with_opts(histogram_opts!(
                "lean_pq_sig_aggregated_signatures_verification_time_seconds",
                "Time taken to verify an aggregated attestation signature",
                vec![0.1, 0.25, 0.5, 0.75, 1.0, 1.25, 1.5, 2.0, 4.0],
            ))?,

            pq_aggregated_signatures_valid: IntCounter::new(
                "lean_pq_sig_aggregated_signatures_valid_total",
                "Total number of valid aggregated signatures",
            )?,

            pq_aggregated_signatures_invalid: IntCounter::new(
                "lean_pq_sig_aggregated_signatures_invalid_total",
                "Total number of invalid aggregated signatures",
            )?,

            pq_block_building_payload_aggregation_time: Histogram::with_opts(histogram_opts!(
                "lean_block_building_payload_aggregation_time_seconds",
                "Time taken to build aggregated_payloads during block building",
                vec![0.1, 0.25, 0.5, 0.75, 1.0, 2.0, 3.0, 4.0],
            ))?,

            pq_gossip_aggregation_size: Histogram::with_opts(histogram_opts!(
                "lean_gossip_aggregation_size_bytes",
                "Byte size of a gossip aggregated attestation message",
                vec![
                    1024.0,
                    4096.0,
                    16384.0,
                    65536.0,
                    131_072.0,
                    262_144.0,
                    524_288.0,
                    1_048_576.0,
                ],
            ))?,

            pq_gossip_aggregation_arrival_delay: Histogram::with_opts(histogram_opts!(
                "lean_gossip_aggregation_arrival_delay_seconds",
                "Delay between a gossip aggregate's arrival and the most recent \
                 aggregation-interval boundary at or before it",
                vec![0.05, 0.1, 0.2, 0.4, 0.8, 1.2, 1.6, 2.4, 4.0, 8.0, 16.0],
            ))?,

            pq_gossip_aggregation_arrivals: IntCounterVec::new(
                opts!(
                    "lean_gossip_aggregation_arrival_total",
                    "Gossip aggregates by arrival position relative to the most recent \
                     aggregation-interval boundary",
                ),
                &["position"],
            )?,

            // Extra Network stats
            gossip_block_slot_start_delay_time: Histogram::with_opts(histogram_opts!(
                "beacon_block_gossip_slot_start_delay_time",
                "Duration between when the block is received and the \
                 start of the slot it belongs to.",
            ))?,

            // Mutator
            mutator_attestations: IntCounterVec::new(
                opts!(
                    "MUTATOR_ATTESTATIONS",
                    "Counter for different attestations (delayed/ignored etc) for Mutator",
                ),
                &["type"],
            )?,

            mutator_aggregate_and_proofs: IntCounterVec::new(
                opts!(
                    "MUTATOR_AGGREGATE_AND_PROOFS",
                    "Counter for different aggregate and proofs (delayed/ignored etc) for Mutator",
                ),
                &["type"],
            )?,

            mutator_execution_payload_envelopes: IntCounterVec::new(
                opts!(
                    "MUTATOR_EXECUTION_PAYLOAD_ENVELOPES",
                    "Counter for different execution payload envelopes (delayed/ignored etc) for Mutator",
                ),
                &["type"],
            )?,

            mutator_payload_attestations: IntCounterVec::new(
                opts!(
                    "MUTATOR_PAYLOAD_ATTESTATIONS",
                    "Counter for different payload attestations (delayed/ignored etc) for Mutator",
                ),
                &["type"],
            )?,

            mutator_proposer_preferences: IntCounterVec::new(
                opts!(
                    "MUTATOR_PROPOSER_PREFERENCES",
                    "Counter for different proposer preferences (accepted/ignored/rejected etc) for Mutator",
                ),
                &["type"],
            )?,

            block_insertion_times: Histogram::with_opts(histogram_opts!(
                "MUTATOR_BLOCK_INSERTION_TIMES",
                "Mutator Block insertion times (from submission)",
            ))?,

            block_processing_times: Histogram::with_opts(histogram_opts!(
                "MUTATOR_BLOCK_PROCESSING_TIMES",
                "Mutator Block processing times",
            ))?,

            block_post_processing_times: Histogram::with_opts(histogram_opts!(
                "MUTATOR_BLOCK_POST_PROCESSING_TIMES",
                "Mutator Block post processing times",
            ))?,

            // Attestation Verifier
            attestation_verifier_active_task_count: IntGauge::new(
                "ATTESTATION_VERIFIER_ACTIVE_TASK_COUNT",
                "Attestation verifier active task count",
            )?,

            attestation_verifier_process_attestation_batch_times: Histogram::with_opts(
                histogram_opts!(
                    "ATTESTATION_VERIFIER_PROCESS_ATTESTATION_BATCH_TIMES",
                    "Attestation verifier process attestation batch task times",
                ),
            )?,

            attestation_verifier_process_aggregate_batch_times: Histogram::with_opts(
                histogram_opts!(
                    "ATTESTATION_VERIFIER_PROCESS_AGGREGATE_BATCH_TIMES",
                    "Attestation verifier process aggregate batch task times",
                ),
            )?,

            attestation_verifier_verify_agg_batch_signature_times: Histogram::with_opts(
                histogram_opts!(
                    "ATTESTATION_VERIFIER_VERIFY_AGG_BATCH_SIGNATURES_TIMES",
                    "Attestation verifier verify aggregate batch signature times",
                ),
            )?,

            // Payload Attestation Verifier
            payload_attestation_verifier_active_task_count: IntGauge::new(
                "PAYLOAD_ATTESTATION_VERIFIER_ACTIVE_TASK_COUNT",
                "Payload attestation verifier active task count",
            )?,

            payload_attestation_verifier_process_attestation_batch_times: Histogram::with_opts(
                histogram_opts!(
                    "PAYLOAD_ATTESTATION_VERIFIER_PROCESS_ATTESTATION_BATCH_TIMES",
                    "Payload attestation verifier process attestation batch task times",
                ),
            )?,

            // Validator ticks + Epoch processing
            validator_propose_tick_times: Histogram::with_opts(histogram_opts!(
                "VALIDATOR_PROPOSE_TICK_TIMES",
                "Validator propose tick times",
            ))?,

            validator_attest_tick_times: Histogram::with_opts(histogram_opts!(
                "VALIDATOR_ATTEST_TICK_TIMES",
                "Validator attest tick times",
            ))?,

            validator_aggregate_tick_times: Histogram::with_opts(histogram_opts!(
                "VALIDATOR_AGGREGATE_TICK_TIMES",
                "Validator aggregate tick times",
            ))?,

            validator_epoch_processing_times: Histogram::with_opts(histogram_opts!(
                "VALIDATOR_EPOCH_PROCESSING_TIMES",
                "Validator epoch processing times",
            ))?,

            // Attestations
            validator_own_attestations_init_times: Histogram::with_opts(histogram_opts!(
                "VALIDATOR_OWN_ATTESTATIONS_INIT_TIMES",
                "Validator own_singular_attestations init times",
            ))?,

            validator_attest_times: Histogram::with_opts(histogram_opts!(
                "VALIDATOR_ATTEST_TIMES",
                "Attest duty times",
            ))?,

            validator_attest_slashing_protector_times: Histogram::with_opts(histogram_opts!(
                "VALIDATOR_ATTEST_SLASHING_PROTECTOR_TIMES",
                "Slashing protection times when attesting",
            ))?,

            // Payload Attestations
            validator_own_payload_attestations_init_times: Histogram::with_opts(histogram_opts!(
                "VALIDATOR_OWN_PAYLOAD_ATTESTATIONS_INIT_TIMES",
                "Validator own_payload_attestations init times",
            ))?,

            validator_attest_payload_times: Histogram::with_opts(histogram_opts!(
                "VALIDATOR_ATTEST_PAYLOAD_TIMES",
                "Validator attest payload duty times",
            ))?,

            // eth/v1/validator/attestation_data
            validator_api_attestation_data_times: Histogram::with_opts(histogram_opts!(
                "VALIDATOR_API_ATTESTATION_DATA_TIMES",
                "Singular attestation data production times in HTTP API",
            ))?,

            // eth/v1/validator/payload_attestation_data
            validator_api_payload_attestation_data_times: Histogram::with_opts(histogram_opts!(
                "VALIDATOR_API_PAYLOAD_ATTESTATION_DATA_TIMES",
                "Payload attestation data production times in HTTP API",
            ))?,

            // Blocks
            validator_propose_times: Histogram::with_opts(histogram_opts!(
                "VALIDATOR_PROPOSE_TIMES",
                "Beacon block production times",
            ))?,

            validator_propose_successes: IntCounter::new(
                "VALIDATOR_PROPOSE_SUCCESSES",
                "Number of validator propose duties successes",
            )?,

            validator_proposal_slashing_protector_times: Histogram::with_opts(histogram_opts!(
                "VALIDATOR_PROPOSAL_SLASHING_PROTECTOR_TIMES",
                "Slashing protection times when checking block proposal",
            ))?,

            // Build beacon block times
            build_beacon_block_times: Histogram::with_opts(histogram_opts!(
                "BUILD_BEACON_BLOCK_TIMES",
                "Build beacon block times",
            ))?,

            local_execution_payload_times: Histogram::with_opts(histogram_opts!(
                "LOCAL_EXECUTION_PAYLOAD_TIMES",
                "Local execution payload times",
            ))?,

            process_sync_committee_contribution_times: Histogram::with_opts(histogram_opts!(
                "PROCESS_SYNC_COMMITTEE_CONTRIBUTION_TIMES",
                "Sync committee contribution processing times",
            ))?,

            prepare_bls_to_execution_changes_times: Histogram::with_opts(histogram_opts!(
                "PREPARE_BLS_TO_EXECUTION_CHANGES_TIMES",
                "Prepare BLS to execution changes times",
            ))?,

            prepare_attester_slashings_times: Histogram::with_opts(histogram_opts!(
                "PREPARE_ATTESTER_SLASHINGS_TIMES",
                "Prepare attester slashing times",
            ))?,

            prepare_proposer_slashings_times: Histogram::with_opts(histogram_opts!(
                "PREPARE_PROPOSER_SLASHINGS_TIMES",
                "Prepare proposer slashing times",
            ))?,

            prepare_voluntary_exits_times: Histogram::with_opts(histogram_opts!(
                "PREPARE_VOLUNTARY_EXIT_TIMES",
                "Prepare voluntary exit times",
            ))?,

            // Pools
            att_pool_insert_attestation_task_times: Histogram::with_opts(histogram_opts!(
                "ATT_POOL_INSERT_ATTESTATION_TASK_TIMES",
                "Attestation agg pool insert attestation task times",
            ))?,

            att_pool_attestation_tracking_times: Histogram::with_opts(histogram_opts!(
                "ATT_POOL_ATTESTATION_TRACKING_TIMES",
                "Attestation agg pool track attestation times",
            ))?,

            att_pool_best_proposable_attestations_times: Histogram::with_opts(histogram_opts!(
                "ATT_POOL_BEST_PROPOSABLE_ATTESTATIONS_TIMES",
                "Attestation agg pool best proposable attestations task times",
                exponential_buckets(0.01, 3.0, 9)?,
            ))?,

            att_pool_pack_proposable_attestations_times: Histogram::with_opts(histogram_opts!(
                "ATT_POOL_PACK_PROPOSABLE_ATTESTATIONS_TIMES",
                "Attestation agg pool pack proposable attestations task times",
                exponential_buckets(0.01, 3.0, 9)?,
            ))?,

            sync_pool_add_own_contribution_times: Histogram::with_opts(histogram_opts!(
                "SYNC_POOL_ADD_OWN_CONTRIBUTION_TIMES",
                "Sync committee contribution agg pool add own contribution task times",
            ))?,

            sync_pool_aggregate_own_messages_times: Histogram::with_opts(histogram_opts!(
                "SYNC_POOL_AGGREGATE_OWN_MESSAGES_TIMES",
                "Sync committee contribution agg pool aggregate own message task times",
            ))?,

            sync_pool_handle_external_contribution_times: Histogram::with_opts(histogram_opts!(
                "SYNC_POOL_HANDLE_EXTERNAL_CONTRIBUTION_TIMES",
                "Sync committee contribution agg pool handle external contribution task times",
            ))?,

            sync_pool_handle_external_message_times: Histogram::with_opts(histogram_opts!(
                "SYNC_POOL_HANDLE_EXTERNAL_MESSAGE_TIMES",
                "Sync committee contribution agg pool handle external message task times",
            ))?,

            sync_pool_handle_slot_times: Histogram::with_opts(histogram_opts!(
                "SYNC_POOL_HANDLE_SLOT_TIMES",
                "Sync committee contribution agg pool handle slot times",
            ))?,

            bls_pool_discard_old_changes_times: Histogram::with_opts(histogram_opts!(
                "BLS_POOL_DISCARD_OLD_CHANGES_TIMES",
                "Bls to Execution changes pool discard old change times",
            ))?,

            bls_pool_handle_external_change_times: Histogram::with_opts(histogram_opts!(
                "BLS_POOL_HANDLE_EXTERNAL_CHANGE_TIMES",
                "Bls to Execution changes pool handle exertnal change times",
            ))?,

            payload_att_pool_insert_message_times: Histogram::with_opts(histogram_opts!(
                "PAYLOAD_ATT_POOL_INSERT_MESSAGE_TIMES",
                "Payload attestation agg pool insert message task times"
            ))?,

            payload_att_pool_aggregate_own_messages_times: Histogram::with_opts(histogram_opts!(
                "PAYLOAD_ATT_POOL_AGGREGATE_OWN_MESSAGES_TIMES",
                "Payload attestation agg pool aggregate own messages task times"
            ))?,

            payload_att_pool_handle_slot_times: Histogram::with_opts(histogram_opts!(
                "PAYLOAD_ATT_POOL_HANDLE_SLOT_TIMES",
                "Payload attestation agg pool handle slot times",
            ))?,

            // Fork choice tasks
            fc_block_task_times: HistogramVec::new(
                histogram_opts!("FC_BLOCK_TASK_TIMES", "Forkchoice BlockTask times"),
                &["origin"],
            )?,

            fc_aggregate_and_proof_task_times: HistogramVec::new(
                histogram_opts!(
                    "FC_AGGREGATE_AND_PROOF_TASK_TIMES",
                    "Forkchoice AggregateAndProofTask times",
                ),
                &["origin"],
            )?,

            fc_attestation_task_times: HistogramVec::new(
                histogram_opts!(
                    "FC_ATTESTATION_TASK_TIMES",
                    "Forkchoice AttestationTask times",
                ),
                &["origin"],
            )?,

            fc_payload_attestation_task_times: HistogramVec::new(
                histogram_opts!(
                    "FC_PAYLOAD_ATTESTATION_TASK_TIMES",
                    "Forkchoice PayloadAttestationTask times",
                ),
                &["origin"],
            )?,

            fc_payload_attestation_batch_task_times: HistogramVec::new(
                histogram_opts!(
                    "FC_PAYLOAD_ATTESTATION_BATCH_TASK_TIMES",
                    "Forkchoice PayloadAttestationBatchTask times",
                ),
                &["origin"],
            )?,

            fc_blob_sidecar_task_times: Histogram::with_opts(histogram_opts!(
                "FC_BLOB_SIDECAR_TASK_TIMES",
                "Forkchoice BlobSidecar times",
            ))?,

            fc_blob_sidecar_persist_task_times: Histogram::with_opts(histogram_opts!(
                "FC_BLOB_SIDECAR_PERSIST_TASK_TIMES",
                "Forkchoice BlobSidecar persist task times",
            ))?,

            fc_data_column_sidecar_task_times: Histogram::with_opts(histogram_opts!(
                "FC_DATA_COLUMN_SIDECAR_TASK_TIMES",
                "Forkchoice DataColumnSidecar times",
            ))?,

            fc_execution_payload_envelope_task_times: Histogram::with_opts(histogram_opts!(
                "FC_EXECUTION_PAYLOAD_ENVELOPE_TASK_TIMES",
                "Forkchoice ExecutionPayloadEnvelopeTask times",
            ))?,

            fc_data_column_sidecar_persist_task_times: Histogram::with_opts(histogram_opts!(
                "FC_DATA_COLUMN_SIDECAR_PERSIST_TASK_TIMES",
                "Forkchoice DataColumnSidecar persist task times",
            ))?,

            fc_execution_payload_envelope_persist_task_times: Histogram::with_opts(
                histogram_opts!(
                    "FC_EXECUTION_PAYLOAD_ENVELOPE_PERSIST_TASK_TIMES",
                    "Forkchoice ExecutionPayloadEnvelope persist task times",
                ),
            )?,

            fc_block_attestation_task_times: Histogram::with_opts(histogram_opts!(
                "FC_BLOCK_ATTESTATION_TASK_TIMES",
                "Forkchoice BlockAttesttionTask times",
            ))?,

            fc_attester_slashing_task_times: Histogram::with_opts(histogram_opts!(
                "FC_ATTESTER_SLASHING_TASK_TIMES",
                "Forkchoice AttesterSlashingTask times",
            ))?,

            fc_preprocess_state_task_times: Histogram::with_opts(histogram_opts!(
                "FC_PREPROCESS_STATE_TASK_TIMES",
                "Forkchoice PreprocessStateTask times",
            ))?,

            fc_persist_pubkey_cache_task_times: Histogram::with_opts(histogram_opts!(
                "FC_PERSIST_PUBKEY_CACHE_TASK_TIMES",
                "Forkchoice PersistPubkeyCacheTask times",
            ))?,

            fc_cache_deposit_signatures_task_times: Histogram::with_opts(histogram_opts!(
                "FC_CACHE_DEPOSIT_SIGNATURES_TASK_TIMES",
                "Forkchoice CacheDepositSignaturesTask times",
            ))?,

            fc_checkpoint_state_task_times: Histogram::with_opts(histogram_opts!(
                "FC_CHECKPOINT_STATE_TASK_TIMES",
                "Forkchoice CheckpointStateTask times",
            ))?,

            fc_fast_confirmation_times: Histogram::with_opts(histogram_opts!(
                "FC_FAST_CONFIRMATION_TIMES",
                "Forkchoice Fast Confirmation Rule times",
            ))?,

            fc_block_payload_attestation_task_times: Histogram::with_opts(histogram_opts!(
                "FC_BLOCK_PAYLOAD_ATTESTATION_TASK_TIMES",
                "Forkchoice BlockPayloadAttesttionTask times",
            ))?,

            // Cache metrics
            active_validator_indices_ordered_init_count: IntCounter::new(
                "ACTIVE_VALIDATOR_INDICES_ORDERED_INIT_COUNT",
                "Active validator indices ordered cache init count",
            )?,

            active_validator_indices_shuffled_init_count: IntCounter::new(
                "ACTIVE_VALIDATOR_INDICES_SHUFFLED_INIT_COUNT",
                "Active validator indices shuffled cache init count",
            )?,

            beacon_proposer_index_init_count: IntCounter::new(
                "BEACON_PROPOSER_INDEX_INIT_COUNT",
                "Beacon proposer index cache init count",
            )?,

            deposit_signature_cache_hit_count: IntCounter::new(
                "DEPOSIT_SIGNATURE_CACHE_HIT_COUNT",
                "Number of pending deposit signature checks served from the cache",
            )?,

            deposit_signature_cache_miss_count: IntCounter::new(
                "DEPOSIT_SIGNATURE_CACHE_MISS_COUNT",
                "Number of pending deposit signature checks that missed the cache \
                 and were verified inline",
            )?,

            total_active_balance_init_count: IntCounter::new(
                "TOTAL_ACTIVE_BALANCE_INIT_COUNT",
                "Total active balance cache init count",
            )?,

            // Transition function metrics
            blinded_block_transition_times: Histogram::with_opts(histogram_opts!(
                "BLINDED_BLOCK_TRANSITION_TIMES",
                "Transition function blinded block processing times",
            ))?,

            block_transition_times: Histogram::with_opts(histogram_opts!(
                "BLOCK_TRANSITION_TIMES",
                "Transition function block processing times",
            ))?,

            epoch_processing_times: Histogram::with_opts(histogram_opts!(
                "EPOCH_PROCESSING_TIMES",
                "Transition function epoch processing times",
            ))?,

            process_slot_times: Histogram::with_opts(histogram_opts!(
                "PROCESS_SLOT_TIMES",
                "Transition function empty slots processing times",
            ))?,

            // EF interop metrics
            beacon_head_slot: IntGauge::new("beacon_head_slot", "Latest slot of the beacon chain")?,

            beacon_finalized_epoch: IntGauge::new(
                "beacon_finalized_epoch",
                "Current finalized epoch",
            )?,

            beacon_fast_confirmed_slot: IntGauge::new(
                "beacon_fast_confirmed_slot",
                "Slot of the latest block confirmed by the Fast Confirmation Rule",
            )?,

            beacon_current_justified_epoch: IntGauge::new(
                "beacon_current_justified_epoch",
                "Current justified epoch",
            )?,

            beacon_previous_justified_epoch: IntGauge::new(
                "beacon_previous_justified_epoch",
                "Current previously justified epoch",
            )?,

            beacon_current_active_validators: IntGauge::new(
                "beacon_current_active_validators",
                "Current total active validators",
            )?,

            beacon_reorgs_total: IntCounter::new(
                "beacon_reorgs_total",
                "Total number of chain reorganizations",
            )?,

            beacon_processed_deposits_total: IntGauge::new(
                "beacon_processed_deposits_total",
                "Total number of deposits processed",
            )?,

            // Extra EF interop metrics
            beacon_participation_prev_epoch_active_gwei_total: IntGauge::new(
                "beacon_participation_prev_epoch_active_gwei_total",
                "Total effective balance of previous epoch active validators",
            )?,

            beacon_participation_prev_epoch_target_attesting_gwei_total: IntGauge::new(
                "beacon_participation_prev_epoch_target_attesting_gwei_total",
                "Total effective balance of previous epoch attesters",
            )?,

            validator_count: IntGauge::new("validator_count", "Number of total validators")?,

            // Builder API
            builder_register_validator_times: Histogram::with_opts(histogram_opts!(
                "BUILDER_REGISTER_VALIDATORS_TIMES",
                "Builder register validators times",
            ))?,

            builder_post_blinded_block_times: Histogram::with_opts(histogram_opts!(
                "BUILDER_POST_BLINDED_BLOCK_TIMES",
                "Builder post blinded block times",
            ))?,

            builder_get_execution_payload_header_times: Histogram::with_opts(histogram_opts!(
                "BUILDER_GET_EXECUTION_PAYLOAD_HEADER_TIMES",
                "Builder get execution payload header times",
            ))?,

            builder_get_execution_payload_bid_times: Histogram::with_opts(histogram_opts!(
                "BUILDER_GET_EXECUTION_PAYLOAD_BID_TIMES",
                "Builder get execution payload bid times",
            ))?,

            builder_submit_builder_preferences_times: Histogram::with_opts(histogram_opts!(
                "BUILDER_SUBMIT_BUILDER_PREFERENCES_TIMES",
                "Builder submit builder preferences times",
            ))?,

            builder_submit_signed_beacon_block_times: Histogram::with_opts(histogram_opts!(
                "BUILDER_SUBMIT_SIGNED_BEACON_BLOCK_TIMES",
                "Builder submit signed beacon block times",
            ))?,

            // WebSigner
            web3signer_load_keys_times: Histogram::with_opts(histogram_opts!(
                "WEB3SIGNER_LOAD_KEYS_TIMES",
                "Web3Signer load keys times",
            ))?,

            web3signer_sign_times: Histogram::with_opts(histogram_opts!(
                "WEB3SIGNER_SIGN_TIMES",
                "Web3Signer sign times",
            ))?,

            // Eth1 API
            eth1_api_request_times: HistogramVec::new(
                histogram_opts!("ETH1_API_REQUEST_TIMES", "Times for ETH1 API calls"),
                &["method"],
            )?,

            eth1_api_errors_count: IntCounter::new(
                "ETH1_API_RESET_COUNT",
                "Number of times ETH1 API endpoints have been reset",
            )?,

            eth1_api_reset_count: IntCounter::new(
                "ETH1_API_ERRORS_COUNT",
                "Number of ETH1 API errors",
            )?,

            // Jemalloc stats
            jemalloc_bytes_allocated: IntGauge::new(
                "JEMALLOC_BYTES_ALLOCATED",
                "Total number of bytes allocated by the application",
            )?,

            jemalloc_bytes_active: IntGauge::new(
                "JEMALLOC_BYTES_ACTIVE",
                "Total number of bytes in active pages allocated by the application",
            )?,

            jemalloc_bytes_metadata: IntGauge::new(
                "JEMALLOC_BYTES_METADATA",
                "Total number of bytes dedicated to `jemalloc` metadata",
            )?,

            jemalloc_bytes_resident: IntGauge::new(
                "JEMALLOC_BYTES_RESIDENT",
                "Total number of bytes in physically resident data pages mapped by the allocator",
            )?,

            jemalloc_bytes_mapped: IntGauge::new(
                "JEMALLOC_BYTES_MAPPED",
                "Total number of bytes in active extents mapped by the allocator",
            )?,

            jemalloc_bytes_retained: IntGauge::new(
                "JEMALLOC_BYTES_RETAINED",
                "Total number of bytes in virtual memory mappings that were retained \
                 rather than being returned to the operating system",
            )?,

            // Tick delay metrics
            tick_delay_times: GaugeVec::new(
                opts!("TICK_DELAY_TIMES", "Tick delay times"),
                &["tick"],
            )?,
        })
    }

    pub fn register_with_default_metrics(&self) -> Result<()> {
        let default_registry = prometheus::default_registry();

        default_registry.register(Box::new(self.beacon_clock_slot.clone()))?;
        default_registry.register(Box::new(self.grandine_version.clone()))?;
        default_registry.register(Box::new(self.live.clone()))?;
        default_registry.register(Box::new(self.cores.clone()))?;
        default_registry.register(Box::new(self.disk_usage.clone()))?;
        default_registry.register(Box::new(self.used_memory.clone()))?;
        default_registry.register(Box::new(self.rx_bytes.clone()))?;
        default_registry.register(Box::new(self.tx_bytes.clone()))?;
        default_registry.register(Box::new(self.system_cpu_percentage.clone()))?;
        default_registry.register(Box::new(self.system_used_memory.clone()))?;
        default_registry.register(Box::new(self.system_total_memory.clone()))?;
        default_registry.register(Box::new(self.total_cpu_percentage.clone()))?;
        default_registry.register(Box::new(self.total_cpu_seconds.clone()))?;
        default_registry.register(Box::new(self.grandine_thread_count.clone()))?;
        default_registry.register(Box::new(self.collection_lengths.clone()))?;
        default_registry.register(Box::new(self.metrics_api_response_times.clone()))?;
        default_registry.register(Box::new(self.validator_api_response_times.clone()))?;
        default_registry.register(Box::new(self.dedicated_executor_task_times.clone()))?;
        default_registry.register(Box::new(self.dedicated_executor_task_count.clone()))?;
        default_registry.register(Box::new(self.dedicated_executor_thread_count.clone()))?;
        default_registry.register(Box::new(self.validator_propose_tick_times.clone()))?;
        default_registry.register(Box::new(self.validator_attest_tick_times.clone()))?;
        default_registry.register(Box::new(self.validator_aggregate_tick_times.clone()))?;
        default_registry.register(Box::new(self.validator_epoch_processing_times.clone()))?;
        default_registry.register(Box::new(self.validator_own_attestations_init_times.clone()))?;
        default_registry.register(Box::new(self.validator_attest_times.clone()))?;
        default_registry.register(Box::new(
            self.validator_attest_slashing_protector_times.clone(),
        ))?;
        default_registry.register(Box::new(
            self.validator_own_payload_attestations_init_times.clone(),
        ))?;
        default_registry.register(Box::new(self.validator_attest_payload_times.clone()))?;
        default_registry.register(Box::new(self.validator_propose_times.clone()))?;
        default_registry.register(Box::new(self.validator_propose_successes.clone()))?;
        default_registry.register(Box::new(
            self.validator_proposal_slashing_protector_times.clone(),
        ))?;
        default_registry.register(Box::new(self.web3signer_load_keys_times.clone()))?;
        default_registry.register(Box::new(self.web3signer_sign_times.clone()))?;
        default_registry.register(Box::new(self.jemalloc_bytes_allocated.clone()))?;
        default_registry.register(Box::new(self.jemalloc_bytes_active.clone()))?;
        default_registry.register(Box::new(self.jemalloc_bytes_metadata.clone()))?;
        default_registry.register(Box::new(self.jemalloc_bytes_resident.clone()))?;
        default_registry.register(Box::new(self.jemalloc_bytes_mapped.clone()))?;
        default_registry.register(Box::new(self.jemalloc_bytes_retained.clone()))?;
        default_registry.register(Box::new(self.tick_delay_times.clone()))?;
        Ok(())
    }

    pub fn register_beacon_node_metrics(&self) -> Result<()> {
        let default_registry = prometheus::default_registry();

        default_registry.register(Box::new(self.http_api_response_times.clone()))?;
        default_registry.register(Box::new(self.gossip_objects.clone()))?;
        default_registry.register(Box::new(self.received_sync_contribution_subsets.clone()))?;
        default_registry.register(Box::new(
            self.received_aggregated_attestation_subsets.clone(),
        ))?;
        default_registry.register(Box::new(
            self.data_column_sidecars_submitted_for_processing.clone(),
        ))?;
        default_registry.register(Box::new(self.verified_gossip_data_column_sidecar.clone()))?;
        default_registry.register(Box::new(
            self.data_column_sidecar_verification_times.clone(),
        ))?;
        default_registry.register(Box::new(self.reconstructed_columns.clone()))?;
        default_registry.register(Box::new(self.columns_reconstruction_time.clone()))?;
        default_registry.register(Box::new(self.data_column_sidecar_computation.clone()))?;
        default_registry.register(Box::new(
            self.data_column_sidecar_inclusion_proof_verification
                .clone(),
        ))?;
        default_registry.register(Box::new(
            self.data_column_sidecar_kzg_verification_batch.clone(),
        ))?;
        default_registry.register(Box::new(
            self.data_column_sidecar_kzg_verification_single.clone(),
        ))?;
        default_registry.register(Box::new(self.beacon_custody_groups.clone()))?;
        default_registry.register(Box::new(self.beacon_custody_groups_backfilled.clone()))?;
        default_registry.register(Box::new(self.engine_get_blobs_v2_requests_count.clone()))?;
        default_registry.register(Box::new(self.engine_get_blobs_v2_responses_count.clone()))?;
        default_registry.register(Box::new(self.engine_get_blobs_v2_request_time.clone()))?;
        default_registry.register(Box::new(self.pq_attestation_signatures.clone()))?;
        default_registry.register(Box::new(self.pq_attestation_signatures_valid.clone()))?;
        default_registry.register(Box::new(self.pq_attestation_signatures_invalid.clone()))?;
        default_registry.register(Box::new(self.pq_attestation_signing_time.clone()))?;
        default_registry.register(Box::new(self.pq_attestation_verification_time.clone()))?;
        default_registry.register(Box::new(
            self.pq_aggregated_signatures_building_time.clone(),
        ))?;
        default_registry.register(Box::new(self.pq_aggregated_signatures.clone()))?;
        default_registry.register(Box::new(
            self.pq_attestations_in_aggregated_signatures.clone(),
        ))?;
        default_registry.register(Box::new(
            self.pq_aggregated_signatures_verification_time.clone(),
        ))?;
        default_registry.register(Box::new(self.pq_aggregated_signatures_valid.clone()))?;
        default_registry.register(Box::new(self.pq_aggregated_signatures_invalid.clone()))?;
        default_registry.register(Box::new(
            self.pq_block_building_payload_aggregation_time.clone(),
        ))?;
        default_registry.register(Box::new(self.pq_gossip_aggregation_size.clone()))?;
        default_registry.register(Box::new(self.pq_gossip_aggregation_arrival_delay.clone()))?;
        default_registry.register(Box::new(self.pq_gossip_aggregation_arrivals.clone()))?;
        default_registry.register(Box::new(self.gossip_block_slot_start_delay_time.clone()))?;
        default_registry.register(Box::new(self.mutator_attestations.clone()))?;
        default_registry.register(Box::new(self.mutator_aggregate_and_proofs.clone()))?;
        default_registry.register(Box::new(self.mutator_execution_payload_envelopes.clone()))?;
        default_registry.register(Box::new(self.mutator_payload_attestations.clone()))?;
        default_registry.register(Box::new(self.mutator_proposer_preferences.clone()))?;
        default_registry.register(Box::new(self.block_insertion_times.clone()))?;
        default_registry.register(Box::new(self.block_processing_times.clone()))?;
        default_registry.register(Box::new(self.block_post_processing_times.clone()))?;
        default_registry.register(Box::new(
            self.attestation_verifier_active_task_count.clone(),
        ))?;
        default_registry.register(Box::new(
            self.attestation_verifier_process_attestation_batch_times
                .clone(),
        ))?;
        default_registry.register(Box::new(
            self.attestation_verifier_process_aggregate_batch_times
                .clone(),
        ))?;
        default_registry.register(Box::new(
            self.attestation_verifier_verify_agg_batch_signature_times
                .clone(),
        ))?;
        default_registry.register(Box::new(
            self.payload_attestation_verifier_active_task_count.clone(),
        ))?;
        default_registry.register(Box::new(
            self.payload_attestation_verifier_process_attestation_batch_times
                .clone(),
        ))?;
        default_registry.register(Box::new(self.validator_api_attestation_data_times.clone()))?;
        default_registry.register(Box::new(
            self.validator_api_payload_attestation_data_times.clone(),
        ))?;
        default_registry.register(Box::new(self.build_beacon_block_times.clone()))?;
        default_registry.register(Box::new(self.local_execution_payload_times.clone()))?;
        default_registry.register(Box::new(
            self.process_sync_committee_contribution_times.clone(),
        ))?;
        default_registry.register(Box::new(
            self.prepare_bls_to_execution_changes_times.clone(),
        ))?;
        default_registry.register(Box::new(self.prepare_attester_slashings_times.clone()))?;
        default_registry.register(Box::new(self.prepare_proposer_slashings_times.clone()))?;
        default_registry.register(Box::new(self.prepare_voluntary_exits_times.clone()))?;
        default_registry.register(Box::new(
            self.att_pool_insert_attestation_task_times.clone(),
        ))?;
        default_registry.register(Box::new(self.att_pool_attestation_tracking_times.clone()))?;
        default_registry.register(Box::new(
            self.att_pool_best_proposable_attestations_times.clone(),
        ))?;
        default_registry.register(Box::new(
            self.att_pool_pack_proposable_attestations_times.clone(),
        ))?;
        default_registry.register(Box::new(self.sync_pool_add_own_contribution_times.clone()))?;
        default_registry.register(Box::new(
            self.sync_pool_aggregate_own_messages_times.clone(),
        ))?;
        default_registry.register(Box::new(
            self.sync_pool_handle_external_contribution_times.clone(),
        ))?;
        default_registry.register(Box::new(
            self.sync_pool_handle_external_message_times.clone(),
        ))?;
        default_registry.register(Box::new(self.sync_pool_handle_slot_times.clone()))?;
        default_registry.register(Box::new(self.bls_pool_discard_old_changes_times.clone()))?;
        default_registry.register(Box::new(self.bls_pool_handle_external_change_times.clone()))?;
        default_registry.register(Box::new(
            self.payload_att_pool_aggregate_own_messages_times.clone(),
        ))?;
        default_registry.register(Box::new(self.payload_att_pool_insert_message_times.clone()))?;
        default_registry.register(Box::new(self.payload_att_pool_handle_slot_times.clone()))?;
        default_registry.register(Box::new(self.fc_block_task_times.clone()))?;
        default_registry.register(Box::new(self.fc_aggregate_and_proof_task_times.clone()))?;
        default_registry.register(Box::new(self.fc_attestation_task_times.clone()))?;
        default_registry.register(Box::new(self.fc_payload_attestation_task_times.clone()))?;
        default_registry.register(Box::new(
            self.fc_payload_attestation_batch_task_times.clone(),
        ))?;
        default_registry.register(Box::new(self.fc_blob_sidecar_task_times.clone()))?;
        default_registry.register(Box::new(
            self.fc_execution_payload_envelope_task_times.clone(),
        ))?;
        default_registry.register(Box::new(self.fc_blob_sidecar_persist_task_times.clone()))?;
        default_registry.register(Box::new(self.fc_data_column_sidecar_task_times.clone()))?;
        default_registry.register(Box::new(
            self.fc_data_column_sidecar_persist_task_times.clone(),
        ))?;
        default_registry.register(Box::new(
            self.fc_execution_payload_envelope_persist_task_times
                .clone(),
        ))?;
        default_registry.register(Box::new(self.fc_block_attestation_task_times.clone()))?;
        default_registry.register(Box::new(self.fc_attester_slashing_task_times.clone()))?;
        default_registry.register(Box::new(self.fc_preprocess_state_task_times.clone()))?;
        default_registry.register(Box::new(self.fc_checkpoint_state_task_times.clone()))?;
        default_registry.register(Box::new(self.fc_fast_confirmation_times.clone()))?;
        default_registry.register(Box::new(self.fc_persist_pubkey_cache_task_times.clone()))?;
        default_registry.register(Box::new(
            self.fc_cache_deposit_signatures_task_times.clone(),
        ))?;
        default_registry.register(Box::new(
            self.fc_block_payload_attestation_task_times.clone(),
        ))?;
        default_registry.register(Box::new(
            self.active_validator_indices_ordered_init_count.clone(),
        ))?;
        default_registry.register(Box::new(
            self.active_validator_indices_shuffled_init_count.clone(),
        ))?;
        default_registry.register(Box::new(self.beacon_proposer_index_init_count.clone()))?;
        default_registry.register(Box::new(self.deposit_signature_cache_hit_count.clone()))?;
        default_registry.register(Box::new(self.deposit_signature_cache_miss_count.clone()))?;
        default_registry.register(Box::new(self.total_active_balance_init_count.clone()))?;
        default_registry.register(Box::new(self.blinded_block_transition_times.clone()))?;
        default_registry.register(Box::new(self.block_transition_times.clone()))?;
        default_registry.register(Box::new(self.epoch_processing_times.clone()))?;
        default_registry.register(Box::new(self.process_slot_times.clone()))?;
        default_registry.register(Box::new(self.beacon_head_slot.clone()))?;
        default_registry.register(Box::new(self.beacon_finalized_epoch.clone()))?;
        default_registry.register(Box::new(self.beacon_fast_confirmed_slot.clone()))?;
        default_registry.register(Box::new(self.beacon_current_justified_epoch.clone()))?;
        default_registry.register(Box::new(self.beacon_previous_justified_epoch.clone()))?;
        default_registry.register(Box::new(self.beacon_current_active_validators.clone()))?;
        default_registry.register(Box::new(self.beacon_reorgs_total.clone()))?;
        default_registry.register(Box::new(self.beacon_processed_deposits_total.clone()))?;
        default_registry.register(Box::new(
            self.beacon_participation_prev_epoch_active_gwei_total
                .clone(),
        ))?;
        default_registry.register(Box::new(
            self.beacon_participation_prev_epoch_target_attesting_gwei_total
                .clone(),
        ))?;
        default_registry.register(Box::new(self.validator_count.clone()))?;
        default_registry.register(Box::new(self.builder_register_validator_times.clone()))?;
        default_registry.register(Box::new(self.builder_post_blinded_block_times.clone()))?;
        default_registry.register(Box::new(
            self.builder_get_execution_payload_header_times.clone(),
        ))?;
        default_registry.register(Box::new(
            self.builder_get_execution_payload_bid_times.clone(),
        ))?;
        default_registry.register(Box::new(
            self.builder_submit_builder_preferences_times.clone(),
        ))?;
        default_registry.register(Box::new(
            self.builder_submit_signed_beacon_block_times.clone(),
        ))?;
        default_registry.register(Box::new(self.eth1_api_request_times.clone()))?;
        default_registry.register(Box::new(self.eth1_api_errors_count.clone()))?;
        default_registry.register(Box::new(self.eth1_api_reset_count.clone()))?;
        Ok(())
    }

    pub fn system_stats(&self) -> SystemStats {
        SystemStats {
            core_count: self.cores.get() as usize,
            grandine_used_memory: self.used_memory.get() as u64,
            grandine_total_cpu_percentage: self.total_cpu_percentage.get() as f32,
            rx_bytes: self.rx_bytes.get() as u64,
            tx_bytes: self.tx_bytes.get() as u64,
            system_cpu_percentage: self.system_cpu_percentage.get() as f32,
            system_used_memory: self.system_used_memory.get() as u64,
            system_total_memory: self.system_total_memory.get() as u64,
        }
    }

    // Overview
    pub fn set_beacon_clock_slot(&self, slot: Slot) {
        self.beacon_clock_slot.set(slot as i64);
    }

    pub fn set_grandine_version(&self, version: &str) {
        self.grandine_version
            .get_metric_with_label_values(&[version])
            .expect(
                "the number of label values should match the number \
                 of labels that grandine_version was created with",
            )
            .set(1)
    }

    pub fn set_live(&self) {
        self.live.set(1)
    }

    // System stats
    pub fn set_cores(&self, core_count: usize) {
        self.cores.set(core_count as i64)
    }

    pub fn set_disk_usage(&self, disk_usage: u64) {
        self.disk_usage.set(disk_usage as i64)
    }

    pub fn set_used_memory(&self, used_memory: u64) {
        self.used_memory.set(used_memory as i64)
    }

    pub fn set_rx_bytes(&self, bytes: u64) {
        self.rx_bytes.set(bytes as i64)
    }

    pub fn set_tx_bytes(&self, bytes: u64) {
        self.tx_bytes.set(bytes as i64)
    }

    pub fn set_system_cpu_percentage(&self, cpu_percentage: f32) {
        self.system_cpu_percentage.set(cpu_percentage as f64)
    }

    pub fn set_total_cpu_percentage(&self, cpu_percentage: f32) {
        self.total_cpu_percentage.set(cpu_percentage as f64)
    }

    pub fn set_total_cpu_seconds(&self, total_cpu_seconds: u64) {
        self.total_cpu_seconds.set(total_cpu_seconds as i64)
    }

    pub fn set_system_used_memory(&self, used_memory: u64) {
        self.system_used_memory.set(used_memory as i64)
    }

    pub fn set_system_total_memory(&self, total_memory: u64) {
        self.system_total_memory.set(total_memory as i64)
    }

    pub fn set_grandine_thread_count(&self, thread_count: usize) {
        self.grandine_thread_count.set(thread_count as i64)
    }

    // Collection Lengths
    pub fn set_collection_length(
        &self,
        module_name: &str,
        typename: &str,
        collection_name: &str,
        value: usize,
    ) {
        self.collection_lengths
            .get_metric_with_label_values(&[module_name, typename, collection_name])
            .expect(
                "the number of label values should match the number \
                 of labels that collection_lengths was created with",
            )
            .set(value as i64)
    }

    // HTTP API metrics
    pub fn set_http_api_response_time(&self, labels: &[&str], response_duration: Duration) {
        match self
            .http_api_response_times
            .get_metric_with_label_values(labels)
        {
            Ok(metrics) => metrics.observe(response_duration.as_secs_f64()),
            Err(error) => {
                warn_with_peers!("unable to track HTTP API response time for {labels:?}: {error:?}")
            }
        }
    }

    // Metrics server metrics
    pub fn set_metrics_api_response_time(&self, labels: &[&str], response_duration: Duration) {
        match self
            .metrics_api_response_times
            .get_metric_with_label_values(labels)
        {
            Ok(metrics) => metrics.observe(response_duration.as_secs_f64()),
            Err(error) => {
                warn_with_peers!(
                    "unable to track metrics server response time for {labels:?}: {error:?}"
                )
            }
        }
    }

    // Validator API metrics
    pub fn set_validator_api_response_time(&self, labels: &[&str], response_duration: Duration) {
        match self
            .validator_api_response_times
            .get_metric_with_label_values(labels)
        {
            Ok(metrics) => metrics.observe(response_duration.as_secs_f64()),
            Err(error) => {
                warn_with_peers!(
                    "unable to track Validator API response time for {labels:?}: {error:?}"
                )
            }
        }
    }

    // Dedicated Executor
    pub fn set_dedicated_exutor_task_count(&self, task_count: usize) {
        self.dedicated_executor_task_count.set(task_count as i64)
    }

    pub fn set_dedicated_exutor_thread_count(&self, thread_count: usize) {
        self.dedicated_executor_thread_count
            .set(thread_count as i64)
    }

    // Network / Gossip stats
    pub fn register_gossip_object(&self, labels: &[&str]) {
        match self.gossip_objects.get_metric_with_label_values(labels) {
            Ok(counter) => counter.inc(),
            Err(error) => {
                warn_with_peers!(
                    "unable to register received object over gossip for {labels:?}: {error:?}"
                )
            }
        }
    }

    pub fn set_beacon_custody_groups(&self, group_count: u64) {
        self.beacon_custody_groups.set(group_count as i64);
    }

    pub fn set_beacon_custody_groups_backfilled(&self, backfilled: u64) {
        self.beacon_custody_groups_backfilled.set(backfilled as i64);
    }

    // Extra Network stats
    pub fn observe_block_duration_to_slot(&self, block_slot_timestamp: UnixSeconds) {
        match helpers::duration_from_now_to(block_slot_timestamp) {
            Ok(duration) => self
                .gossip_block_slot_start_delay_time
                .observe(duration.as_secs_f64()),
            Err(error) => warn_with_peers!("unable to observe block duration to slot: {error:?}"),
        }
    }

    pub fn observe_pq_gossip_aggregate(&self, size: usize, delay: Duration, inside: bool) {
        self.pq_gossip_aggregation_size.observe(size as f64);
        self.pq_gossip_aggregation_arrival_delay
            .observe(delay.as_secs_f64());

        let position = if inside { "inside" } else { "after" };

        match self
            .pq_gossip_aggregation_arrivals
            .get_metric_with_label_values(&[position])
        {
            Ok(counter) => counter.inc(),
            Err(error) => warn_with_peers!("unable to count gossip aggregate arrival: {error:?}"),
        }
    }

    // Mutator
    pub fn register_mutator_attestation(&self, labels: &[&str]) {
        match self
            .mutator_attestations
            .get_metric_with_label_values(labels)
        {
            Ok(counter) => counter.inc(),
            Err(error) => {
                warn_with_peers!("unable to register mutator attestation for {labels:?}: {error:?}")
            }
        }
    }

    pub fn register_mutator_aggregate_and_proof(&self, labels: &[&str]) {
        match self
            .mutator_aggregate_and_proofs
            .get_metric_with_label_values(labels)
        {
            Ok(counter) => counter.inc(),
            Err(error) => {
                warn_with_peers!(
                    "unable to register mutator aggregate_and_proof for {labels:?}: {error:?}"
                )
            }
        }
    }

    pub fn register_mutator_execution_payload_envelope(&self, labels: &[&str]) {
        match self
            .mutator_execution_payload_envelopes
            .get_metric_with_label_values(labels)
        {
            Ok(counter) => counter.inc(),
            Err(error) => {
                warn_with_peers!(
                    "unable to register mutator execution payload envelope for {labels:?}: {error:?}"
                )
            }
        }
    }

    pub fn register_mutator_payload_attestation(&self, labels: &[&str]) {
        match self
            .mutator_payload_attestations
            .get_metric_with_label_values(labels)
        {
            Ok(counter) => counter.inc(),
            Err(error) => {
                warn_with_peers!(
                    "unable to register mutator payload attestation for {labels:?}: {error:?}"
                )
            }
        }
    }

    pub fn register_mutator_proposer_preferences(&self, labels: &[&str]) {
        match self
            .mutator_proposer_preferences
            .get_metric_with_label_values(labels)
        {
            Ok(counter) => counter.inc(),
            Err(error) => {
                warn_with_peers!(
                    "unable to register mutator proposer preferences for {labels:?}: {error:?}"
                )
            }
        }
    }

    // Attestation Verifier
    pub fn set_attestation_verifier_active_task_count(&self, task_count: usize) {
        self.attestation_verifier_active_task_count
            .set(task_count as i64)
    }

    // Payload Attestation Verifier
    pub fn set_payload_attestation_verifier_active_task_count(&self, task_count: usize) {
        self.payload_attestation_verifier_active_task_count
            .set(task_count as i64)
    }

    // EF interop metrics
    pub fn set_beacon_head_slot(&self, slot: Slot) {
        self.beacon_head_slot.set(slot as i64);
    }

    pub fn set_beacon_finalized_epoch(&self, epoch: Epoch) {
        self.beacon_finalized_epoch.set(epoch as i64);
    }

    pub fn set_beacon_fast_confirmed_slot(&self, slot: Slot) {
        self.beacon_fast_confirmed_slot.set(slot as i64);
    }

    pub fn set_beacon_current_justified_epoch(&self, epoch: Epoch) {
        self.beacon_current_justified_epoch.set(epoch as i64);
    }

    pub fn set_beacon_previous_justified_epoch(&self, epoch: Epoch) {
        self.beacon_previous_justified_epoch.set(epoch as i64);
    }

    pub fn set_beacon_current_active_validators(&self, validator_count: usize) {
        self.beacon_current_active_validators
            .set(validator_count as i64);
    }

    pub fn set_beacon_processed_deposits_total(&self, total_deposits: u64) {
        self.beacon_processed_deposits_total
            .set(total_deposits as i64);
    }

    pub fn set_beacon_participation_prev_epoch_active_gwei_total(&self, gwei: Gwei) {
        self.beacon_participation_prev_epoch_active_gwei_total
            .set(gwei as i64);
    }

    pub fn set_beacon_participation_prev_epoch_target_attesting_gwei_total(&self, gwei: Gwei) {
        self.beacon_participation_prev_epoch_target_attesting_gwei_total
            .set(gwei as i64);
    }

    pub fn set_validator_count(&self, validator_count: usize) {
        self.validator_count.set(validator_count as i64);
    }

    // Jemalloc stats
    pub fn set_jemalloc_bytes_allocated(&self, bytes: usize) {
        self.jemalloc_bytes_allocated.set(bytes as i64)
    }

    pub fn set_jemalloc_bytes_active(&self, bytes: usize) {
        self.jemalloc_bytes_active.set(bytes as i64)
    }

    pub fn set_jemalloc_bytes_metadata(&self, bytes: usize) {
        self.jemalloc_bytes_metadata.set(bytes as i64)
    }

    pub fn set_jemalloc_bytes_resident(&self, bytes: usize) {
        self.jemalloc_bytes_resident.set(bytes as i64)
    }

    pub fn set_jemalloc_bytes_mapped(&self, bytes: usize) {
        self.jemalloc_bytes_mapped.set(bytes as i64)
    }

    pub fn set_jemalloc_bytes_retained(&self, bytes: usize) {
        self.jemalloc_bytes_retained.set(bytes as i64)
    }

    // Tick delay metrics
    pub fn set_tick_delay(&self, tick_kind: &str, delay: Duration) {
        self.tick_delay_times
            .get_metric_with_label_values(&[tick_kind])
            .expect(
                "the number of label values should match the number \
                 of labels that tick_delay_times was created with",
            )
            .set(delay.as_secs_f64())
    }
}
