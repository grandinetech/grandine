use core::panic::AssertUnwindSafe;
use std::{
    sync::{Arc, Mutex, mpsc::Sender},
    time::Instant,
};

use anyhow::{Result, anyhow};
use eth2_libp2p::GossipId;
use execution_engine::{ExecutionEngine, NullExecutionEngine};
use features::Feature;
use fork_choice_store::{
    AggregateAndProofOrigin, AttestationItem, AttestationOrigin, AttesterSlashingOrigin,
    BlobSidecarOrigin, BlockAction, BlockItem, BlockOrigin, DataColumnSidecarAction,
    DataColumnSidecarOrigin, ExecutionPayloadBidOrigin, ExecutionPayloadEnvelopeAction,
    ExecutionPayloadEnvelopeOrigin, ExecutionPayloadEnvelopeVerificationStatus,
    PayloadAttestationItem, PayloadAttestationOrigin, ProposerPreferencesOrigin,
    StateCacheProcessor, Store,
};
use futures::channel::mpsc::Sender as MultiSender;
use helper_functions::{
    accessors, deposit_signatures, misc,
    verifier::{MultiVerifier, NullVerifier},
};
use logging::{debug_with_peers, warn_with_peers};
use prometheus_metrics::Metrics;
use pubkey_cache::PubkeyCache;
use spec_test_utils::BlsSetting;
use ssz::SszHash as _;
use tracing::{Span, instrument};
use types::{
    combined::{
        AttesterSlashing, BeaconState as CombinedBeaconState, DataColumnSidecar,
        SignedAggregateAndProof, SignedBeaconBlock, SignedExecutionPayloadBid,
        SignedExecutionPayloadEnvelope, SignedProposerPreferences,
    },
    config::Config,
    deneb::containers::{BlobIdentifier, BlobSidecar},
    fulu::containers::DataColumnIdentifier,
    nonstandard::{RelativeEpoch, ValidationOutcome},
    phase0::{
        containers::Checkpoint,
        primitives::{H256, Slot},
    },
    preset::Preset,
    traits::{BeaconState, SignedBeaconBlock as _},
};

use crate::{
    block_processor::BlockProcessor,
    messages::MutatorMessage,
    misc::{ProcessingTimings, VerifyAggregateAndProofResult},
    storage::Storage,
};

pub trait Run {
    fn run(self);

    fn run_and_handle_panics(self)
    where
        Self: Sized,
    {
        // All tasks should be unwind safe.
        // Running a task consumes it, making it impossible to observe any invalid state.
        std::panic::catch_unwind(AssertUnwindSafe(|| self.run())).unwrap_or_else(panics::log)
    }
}

// TODO(Grandine Team): Now that the time measuring logic has become permanent, consider refactoring
//                      the tasks to contain `*Pending` structs instead of duplicating their fields.

pub struct BlockTask<P: Preset, E, W> {
    pub store_snapshot: Arc<Store<P, Storage<P>>>,
    pub block_processor: Arc<BlockProcessor<P>>,
    pub execution_engine: E,
    pub mutator_tx: Sender<MutatorMessage<P, W>>,
    pub wait_group: W,
    pub block: BlockItem<P>,
    pub origin: BlockOrigin,
    pub processing_timings: ProcessingTimings,
    pub metrics: Option<Arc<Metrics>>,
    pub tracing_span: Span,
}

impl<P: Preset, E: ExecutionEngine<P> + Send, W> Run for BlockTask<P, E, W> {
    #[expect(clippy::too_many_lines)]
    #[instrument(
        skip_all,
        name = "BlockTask::run",
        parent = &self.tracing_span,
        fields(
            origin = ?&self.origin,
            slot = self.block.item.message().slot()
        ),
    )]
    fn run(self) {
        let Self {
            store_snapshot,
            block_processor,
            execution_engine,
            mutator_tx,
            wait_group,
            block,
            origin,
            processing_timings,
            metrics,
            tracing_span,
        } = self;

        let _timer = metrics.as_ref().map(|metrics| {
            prometheus_metrics::start_timer_vec(&metrics.fc_block_task_times, origin.as_ref())
        });

        let started_at = Instant::now();
        let block_root = block.item.message().hash_tree_root();
        let telemetry_started = pq_telemetry::now();

        let result = match origin {
            // > [IGNORE] The block is the first block with valid signature received for the proposer
            // > for the slot, `signed_beacon_block.message.slot`.
            //
            // Blocks in the store passed validation, so their signatures are valid.
            // Requested blocks are still imported, so fork choice can see every equivocation.
            BlockOrigin::Gossip(_)
                if store_snapshot.exhibits_equivocation_on_blocks(
                    block.item.message().slot(),
                    block.item.message().proposer_index(),
                    block_root,
                    |_| true,
                ) =>
            {
                Ok(BlockAction::Ignore(false))
            }
            BlockOrigin::Gossip(_) | BlockOrigin::Requested(_) | BlockOrigin::Api(_) => {
                block_processor.validate_block(
                    &store_snapshot,
                    block,
                    origin.state_root_policy(),
                    origin.data_availability_policy(),
                    execution_engine,
                    MultiVerifier::default(),
                )
            }
            BlockOrigin::Own => {
                if Feature::TrustOwnBlockSignatures.is_enabled() {
                    block_processor.validate_block(
                        &store_snapshot,
                        block,
                        origin.state_root_policy(),
                        origin.data_availability_policy(),
                        execution_engine,
                        NullVerifier,
                    )
                } else {
                    block_processor.validate_block(
                        &store_snapshot,
                        block,
                        origin.state_root_policy(),
                        origin.data_availability_policy(),
                        execution_engine,
                        MultiVerifier::default(),
                    )
                }
            }
            BlockOrigin::Persisted => block_processor.validate_block(
                &store_snapshot,
                block,
                origin.state_root_policy(),
                origin.data_availability_policy(),
                NullExecutionEngine,
                NullVerifier,
            ),
            BlockOrigin::Test(bls_setting) => match bls_setting {
                BlsSetting::Required | BlsSetting::Optional => block_processor.validate_block(
                    &store_snapshot,
                    block,
                    origin.state_root_policy(),
                    origin.data_availability_policy(),
                    execution_engine,
                    MultiVerifier::default(),
                ),
                BlsSetting::Ignored => block_processor.validate_block(
                    &store_snapshot,
                    block.into_base_verified(),
                    origin.state_root_policy(),
                    origin.data_availability_policy(),
                    execution_engine,
                    NullVerifier,
                ),
            },
        };

        if let Some(gossip_id) = origin.gossip_id_ref() {
            pq_telemetry::object_validated(
                &gossip_id.message_id.0,
                telemetry_started,
                Some(block_root),
            );
        }

        features::log!(
            LogBlockProcessingTime,
            "block {block_root:?} validated in {:?} ms",
            started_at.elapsed().as_millis(),
        );

        // A block delayed until blobs stays marked.
        // Its blobs often arrive within milliseconds, and the retry imports it.
        // Unmarking it here lets duties in that gap skip waiting and vote for its parent.
        if !matches!(result, Ok(BlockAction::DelayUntilBlobs(_, _))) {
            store_snapshot.unmark_current_slot_block_in_processing(block_root);
        }

        MutatorMessage::Block {
            wait_group,
            result: result.into(),
            origin,
            processing_timings,
            block_root,
            tracing_span,
        }
        .send(&mutator_tx);
    }
}

pub struct BlockVerifyForGossipTask<P: Preset, W> {
    pub store_snapshot: Arc<Store<P, Storage<P>>>,
    pub block_processor: Arc<BlockProcessor<P>>,
    pub wait_group: W,
    pub block: Arc<SignedBeaconBlock<P>>,
    pub sender: MultiSender<Result<ValidationOutcome>>,
}

impl<P: Preset, W> Run for BlockVerifyForGossipTask<P, W> {
    #[instrument(
        skip_all,
        name = "BlockVerifyForGossipTask::run",
        level = "debug",
        fields(
            slot = self.block.message().slot()
        ),
    )]
    fn run(self) {
        let Self {
            store_snapshot,
            block_processor,
            wait_group,
            block,
            mut sender,
        } = self;

        let validation_outcome = block_processor
            .validate_block_for_gossip(&store_snapshot, &block)
            .map(|block_action| match block_action {
                Some(BlockAction::Accept(_, _)) | None => ValidationOutcome::Accept,
                Some(BlockAction::Ignore(publishable)) => ValidationOutcome::Ignore(publishable),
                Some(_) => ValidationOutcome::Ignore(false),
            });

        if let Err(reply) = sender.try_send(validation_outcome) {
            debug_with_peers!(
                "reply to HTTP API failed because the receiver was dropped: {reply:?}"
            );
        }

        drop(wait_group);
    }
}

pub struct ExecutionPayloadEnvelopeVerifyForGossipTask<P: Preset, W> {
    pub store_snapshot: Arc<Store<P, Storage<P>>>,
    pub wait_group: W,
    pub execution_payload_envelope: Arc<SignedExecutionPayloadEnvelope<P>>,
    pub sender: MultiSender<Result<ValidationOutcome>>,
}

impl<P: Preset, W> Run for ExecutionPayloadEnvelopeVerifyForGossipTask<P, W> {
    #[instrument(
        skip_all,
        name = "ExecutionPayloadEnvelopeVerifyForGossipTask::run",
        level = "debug",
        fields(
            slot = self.execution_payload_envelope.slot()
        ),
    )]
    fn run(self) {
        let Self {
            store_snapshot,
            wait_group,
            execution_payload_envelope,
            mut sender,
        } = self;

        let validation_outcome = store_snapshot
            .validate_execution_payload_envelope_for_gossip(
                &execution_payload_envelope,
                &ExecutionPayloadEnvelopeOrigin::Api(None),
            )
            .and_then(|action| match action {
                ExecutionPayloadEnvelopeAction::Accept(_) => Ok(ValidationOutcome::Accept),
                ExecutionPayloadEnvelopeAction::Ignore(publishable) => {
                    Ok(ValidationOutcome::Ignore(publishable))
                }
                ExecutionPayloadEnvelopeAction::DelayUntilBeaconBlock(_, block_root) => {
                    Err(anyhow!(
                        "execution payload envelope block is unknown (block root: {block_root:?})"
                    ))
                }
                _ => Err(anyhow!(
                    "execution payload envelope cannot be validated yet"
                )),
            });

        if let Err(reply) = sender.try_send(validation_outcome) {
            debug_with_peers!(
                "reply to HTTP API failed because the receiver was dropped: {reply:?}"
            );
        }

        drop(wait_group);
    }
}

pub struct AggregateAndProofTask<P: Preset, W> {
    pub store_snapshot: Arc<Store<P, Storage<P>>>,
    pub mutator_tx: Sender<MutatorMessage<P, W>>,
    pub wait_group: W,
    pub aggregate_and_proof: Arc<SignedAggregateAndProof<P>>,
    pub origin: AggregateAndProofOrigin<GossipId>,
    pub metrics: Option<Arc<Metrics>>,
}

impl<P: Preset, W> Run for AggregateAndProofTask<P, W> {
    #[instrument(skip_all, level = "debug", name = "AggregateAndProofTask::run")]
    fn run(self) {
        let Self {
            store_snapshot,
            mutator_tx,
            wait_group,
            aggregate_and_proof,
            origin,
            metrics,
        } = self;

        let _timer = metrics.as_ref().map(|metrics| {
            prometheus_metrics::start_timer_vec(
                &metrics.fc_aggregate_and_proof_task_times,
                origin.as_ref(),
            )
        });

        let result =
            store_snapshot.validate_aggregate_and_proof(aggregate_and_proof, &origin, false);

        let result = VerifyAggregateAndProofResult { result, origin };

        MutatorMessage::AggregateAndProof { wait_group, result }.send(&mutator_tx);
    }
}

pub struct AttestationTask<P: Preset, W> {
    pub store_snapshot: Arc<Store<P, Storage<P>>>,
    pub mutator_tx: Sender<MutatorMessage<P, W>>,
    pub wait_group: W,
    pub attestation: AttestationItem<P, GossipId>,
    pub metrics: Option<Arc<Metrics>>,
}

impl<P: Preset, W> Run for AttestationTask<P, W> {
    #[instrument(skip_all, level = "debug", name = "AttestationTask::run")]
    fn run(self) {
        let Self {
            store_snapshot,
            mutator_tx,
            wait_group,
            attestation,
            metrics,
        } = self;

        let _timer = metrics.as_ref().map(|metrics| {
            prometheus_metrics::start_timer_vec(
                &metrics.fc_attestation_task_times,
                attestation.origin.as_ref(),
            )
        });

        let result = store_snapshot.validate_attestation(attestation, false);

        MutatorMessage::Attestation { wait_group, result }.send(&mutator_tx);
    }
}

// TODO(Grandine Team): Merge this with `BlockTask` and benchmark.
pub struct BlockAttestationsTask<P: Preset, W> {
    pub store_snapshot: Arc<Store<P, Storage<P>>>,
    pub mutator_tx: Sender<MutatorMessage<P, W>>,
    pub wait_group: W,
    pub block_root: H256,
    pub block: Arc<SignedBeaconBlock<P>>,
    pub from_test_block: bool,
    pub metrics: Option<Arc<Metrics>>,
}

impl<P: Preset, W> Run for BlockAttestationsTask<P, W> {
    #[instrument(skip_all, level = "debug", name = "BlockAttestationTask::run")]
    fn run(self) {
        let Self {
            store_snapshot,
            mutator_tx,
            wait_group,
            block_root,
            block,
            from_test_block,
            metrics,
        } = self;

        let _timer = metrics
            .as_ref()
            .map(|metrics| metrics.fc_block_attestation_task_times.start_timer());

        // TODO(Grandine Team): Consider turning the pipeline into a new method in `Store`.
        let results = block
            .message()
            .body()
            .combined_attestations()
            .map(|attestation| {
                store_snapshot.validate_attestation(
                    AttestationItem::verified(
                        Arc::new(attestation),
                        AttestationOrigin::Block(block_root),
                    ),
                    true,
                )
            })
            .collect();

        MutatorMessage::BlockAttestations {
            wait_group,
            from_test_block,
            results,
        }
        .send(&mutator_tx);
    }
}

pub struct BlockPayloadAttestationsTask<P: Preset, W> {
    pub store_snapshot: Arc<Store<P, Storage<P>>>,
    pub mutator_tx: Sender<MutatorMessage<P, W>>,
    pub wait_group: W,
    pub block_root: H256,
    pub block: Arc<SignedBeaconBlock<P>>,
    pub metrics: Option<Arc<Metrics>>,
}

impl<P: Preset, W> Run for BlockPayloadAttestationsTask<P, W> {
    #[instrument(skip_all, level = "debug", name = "BlockPayloadAttestationsTask::run")]
    fn run(self) {
        let Self {
            store_snapshot,
            mutator_tx,
            wait_group,
            block_root,
            block,
            metrics,
        } = self;

        let _timer = metrics.as_ref().map(|metrics| {
            metrics
                .fc_block_payload_attestation_task_times
                .start_timer()
        });

        let Some(body) = block.message().body().with_payload_attestations() else {
            return;
        };

        // TODO(Grandine Team): Consider turning the pipeline into a new method in `Store`.
        let results = body
            .payload_attestations()
            .iter()
            .map(|payload_attestation| {
                store_snapshot.validate_payload_attestation(
                    PayloadAttestationItem::verified(
                        Arc::new((*payload_attestation).into()),
                        PayloadAttestationOrigin::Block(block_root),
                    ),
                    true,
                )
            })
            .collect();

        MutatorMessage::BlockPayloadAttestations {
            wait_group,
            results,
        }
        .send(&mutator_tx);
    }
}

pub struct AttesterSlashingTask<P: Preset, W> {
    pub store_snapshot: Arc<Store<P, Storage<P>>>,
    pub mutator_tx: Sender<MutatorMessage<P, W>>,
    pub wait_group: W,
    pub attester_slashing: Box<AttesterSlashing<P>>,
    pub origin: AttesterSlashingOrigin,
    pub metrics: Option<Arc<Metrics>>,
}

impl<P: Preset, W> Run for AttesterSlashingTask<P, W> {
    #[instrument(skip_all, level = "debug", name = "AttesterSlashingTask::run")]
    fn run(self) {
        let Self {
            store_snapshot,
            mutator_tx,
            wait_group,
            attester_slashing,
            origin,
            metrics,
        } = self;

        let _timer = metrics
            .as_ref()
            .map(|metrics| metrics.fc_attester_slashing_task_times.start_timer());

        let result = store_snapshot.validate_attester_slashing(&*attester_slashing, origin);

        MutatorMessage::AttesterSlashing {
            wait_group,
            result,
            origin,
        }
        .send(&mutator_tx);
    }
}

pub struct BlobSidecarTask<P: Preset, W> {
    pub store_snapshot: Arc<Store<P, Storage<P>>>,
    pub mutator_tx: Sender<MutatorMessage<P, W>>,
    pub wait_group: W,
    pub blob_sidecar: Arc<BlobSidecar<P>>,
    pub state: Option<Arc<CombinedBeaconState<P>>>,
    pub block_seen: bool,
    pub origin: BlobSidecarOrigin,
    pub submission_time: Instant,
    pub metrics: Option<Arc<Metrics>>,
}

impl<P: Preset, W> Run for BlobSidecarTask<P, W> {
    #[instrument(skip_all, level = "debug", name = "BlobSidecarTask::run")]
    fn run(self) {
        let Self {
            store_snapshot,
            mutator_tx,
            wait_group,
            blob_sidecar,
            state,
            block_seen,
            origin,
            submission_time,
            metrics,
        } = self;

        let _timer = metrics
            .as_ref()
            .map(|metrics| metrics.fc_blob_sidecar_task_times.start_timer());

        let block_root = blob_sidecar.signed_block_header.message.hash_tree_root();
        let index = blob_sidecar.index;
        let blob_identifier = BlobIdentifier { block_root, index };

        let result = store_snapshot.validate_blob_sidecar(blob_sidecar, state, block_seen, &origin);

        MutatorMessage::BlobSidecar {
            wait_group,
            result,
            origin,
            blob_identifier,
            block_seen,
            submission_time,
        }
        .send(&mutator_tx);
    }
}

pub struct DataColumnSidecarTask<P: Preset, W> {
    pub store_snapshot: Arc<Store<P, Storage<P>>>,
    pub mutator_tx: Sender<MutatorMessage<P, W>>,
    pub wait_group: W,
    pub data_column_sidecar: Arc<DataColumnSidecar<P>>,
    pub state: Option<Arc<CombinedBeaconState<P>>>,
    pub block_seen: bool,
    pub origin: DataColumnSidecarOrigin,
    pub submission_time: Instant,
    pub validate_block_presence: bool,
    pub metrics: Option<Arc<Metrics>>,
}

impl<P: Preset, W> Run for DataColumnSidecarTask<P, W> {
    #[instrument(skip_all, level = "debug", name = "DataColumnSidecarTask::run")]
    fn run(self) {
        let Self {
            store_snapshot,
            mutator_tx,
            wait_group,
            data_column_sidecar,
            state,
            block_seen,
            origin,
            submission_time,
            validate_block_presence,
            metrics,
        } = self;

        let _data_column_sidecar_verification_timer = metrics
            .as_ref()
            .map(|metrics| metrics.data_column_sidecar_verification_times.start_timer());

        let _timer = metrics
            .as_ref()
            .map(|metrics| metrics.fc_data_column_sidecar_task_times.start_timer());

        let data_column_identifier = DataColumnIdentifier {
            block_root: data_column_sidecar.beacon_block_root(),
            index: data_column_sidecar.index(),
        };

        let result = store_snapshot.validate_data_column_sidecar(
            data_column_sidecar,
            state,
            block_seen,
            &origin,
            validate_block_presence,
            metrics.as_ref(),
        );

        if result.is_err()
            && let Some(metrics) = metrics.as_ref()
        {
            metrics.data_column_sidecars_submitted_for_processing.inc();
        }

        if let Ok(DataColumnSidecarAction::Accept(_)) = result
            && let Some(metrics) = metrics.as_ref()
        {
            metrics.data_column_sidecars_submitted_for_processing.inc();
            metrics.verified_gossip_data_column_sidecar.inc();
        }

        MutatorMessage::DataColumnSidecar {
            wait_group,
            result,
            origin,
            data_column_identifier,
            block_seen,
            submission_time,
        }
        .send(&mutator_tx);
    }
}

pub struct RetryDataColumnSidecarTask<P: Preset, W> {
    pub task: DataColumnSidecarTask<P, W>,
}

impl<P: Preset, W> Run for RetryDataColumnSidecarTask<P, W> {
    #[instrument(skip_all, level = "debug", name = "RetryDataColumnSidecarTask::run")]
    fn run(self) {
        self.task.run()
    }
}

pub struct ExecutionPayloadEnvelopeTask<P: Preset, E, W> {
    pub store_snapshot: Arc<Store<P, Storage<P>>>,
    pub mutator_tx: Sender<MutatorMessage<P, W>>,
    pub execution_engine: E,
    pub wait_group: W,
    pub execution_payload_envelope: Arc<SignedExecutionPayloadEnvelope<P>>,
    pub origin: ExecutionPayloadEnvelopeOrigin,
    pub verification_status: ExecutionPayloadEnvelopeVerificationStatus,
    pub gossip_outcome_reported: bool,
    pub seen_before_deadline: bool,
    pub processing_timings: ProcessingTimings,
    pub metrics: Option<Arc<Metrics>>,
    pub tracing_span: Span,
}

impl<P: Preset, E: ExecutionEngine<P> + Send, W> Run for ExecutionPayloadEnvelopeTask<P, E, W> {
    #[instrument(
        skip_all,
        name = "ExecutionPayloadEnvelopeTask::run",
        parent = &self.tracing_span,
        fields(
            origin = ?&self.origin,
            slot = self.execution_payload_envelope.slot()
        ),
    )]
    fn run(self) {
        let Self {
            store_snapshot,
            mutator_tx,
            execution_engine,
            wait_group,
            execution_payload_envelope,
            origin,
            verification_status,
            gossip_outcome_reported,
            seen_before_deadline,
            processing_timings,
            metrics,
            tracing_span,
        } = self;

        let _timer = metrics.as_ref().map(|metrics| {
            metrics
                .fc_execution_payload_envelope_task_times
                .start_timer()
        });

        let payload_envelope_identifier = execution_payload_envelope.as_ref().into();
        let telemetry_started = pq_telemetry::now();

        let result = store_snapshot.validate_execution_payload_envelope(
            &execution_payload_envelope,
            &origin,
            verification_status,
            &execution_engine,
            MultiVerifier::default(),
        );

        if let Some(gossip_id) = origin.gossip_id_ref() {
            pq_telemetry::object_validated(&gossip_id.message_id.0, telemetry_started, None);
        }

        MutatorMessage::ExecutionPayloadEnvelope {
            wait_group,
            result,
            origin,
            gossip_outcome_reported,
            payload_envelope_identifier,
            seen_before_deadline,
            processing_timings,
            tracing_span,
        }
        .send(&mutator_tx);
    }
}

pub struct ExecutionPayloadBidTask<P: Preset, W> {
    pub store_snapshot: Arc<Store<P, Storage<P>>>,
    pub mutator_tx: Sender<MutatorMessage<P, W>>,
    pub payload_bid: Arc<SignedExecutionPayloadBid<P>>,
    pub origin: ExecutionPayloadBidOrigin,
    pub received_before_payload_attestation_deadline: bool,
}

impl<P: Preset, W> Run for ExecutionPayloadBidTask<P, W> {
    #[instrument(skip_all, level = "debug", name = "ExecutionPayloadBidTask::run")]
    fn run(self) {
        let Self {
            store_snapshot,
            mutator_tx,
            payload_bid,
            origin,
            received_before_payload_attestation_deadline,
        } = self;

        let result = store_snapshot.validate_execution_payload_bid(
            payload_bid,
            &origin,
            received_before_payload_attestation_deadline,
        );

        MutatorMessage::PayloadBid { result, origin }.send(&mutator_tx);
    }
}

pub struct PayloadAttestationTask<P: Preset, W> {
    pub store_snapshot: Arc<Store<P, Storage<P>>>,
    pub mutator_tx: Sender<MutatorMessage<P, W>>,
    pub wait_group: W,
    pub payload_attestation: PayloadAttestationItem<P>,
    pub metrics: Option<Arc<Metrics>>,
}

impl<P: Preset, W> Run for PayloadAttestationTask<P, W> {
    #[instrument(skip_all, level = "debug", name = "PayloadAttestationTask::run")]
    fn run(self) {
        let Self {
            store_snapshot,
            mutator_tx,
            wait_group,
            payload_attestation,
            metrics,
        } = self;

        let _timer = metrics.as_ref().map(|metrics| {
            prometheus_metrics::start_timer_vec(
                &metrics.fc_payload_attestation_task_times,
                payload_attestation.origin.as_ref(),
            )
        });

        let result = store_snapshot.validate_payload_attestation(payload_attestation, false);

        MutatorMessage::PayloadAttestation { wait_group, result }.send(&mutator_tx);
    }
}

pub struct PayloadAttestationBatchTask<P: Preset, W> {
    pub store_snapshot: Arc<Store<P, Storage<P>>>,
    pub mutator_tx: Sender<MutatorMessage<P, W>>,
    pub wait_group: W,
    pub payload_attestations: Vec<PayloadAttestationItem<P>>,
    pub metrics: Option<Arc<Metrics>>,
}

impl<P: Preset, W> Run for PayloadAttestationBatchTask<P, W> {
    #[instrument(skip_all, level = "debug", name = "PayloadAttestationBatchTask::run")]
    fn run(self) {
        let Self {
            store_snapshot,
            mutator_tx,
            wait_group,
            payload_attestations,
            metrics,
        } = self;

        let Some(origin_label) = payload_attestations
            .first()
            .map(|attestation| attestation.origin.as_ref())
        else {
            return;
        };

        let _timer = metrics.as_ref().map(|metrics| {
            prometheus_metrics::start_timer_vec(
                &metrics.fc_payload_attestation_batch_task_times,
                origin_label,
            )
        });

        let results = payload_attestations
            .into_iter()
            .map(|payload_attestation| {
                store_snapshot.validate_payload_attestation(payload_attestation, false)
            })
            .collect();

        MutatorMessage::PayloadAttestationBatch {
            wait_group,
            results,
        }
        .send(&mutator_tx);
    }
}

pub struct ProposerPreferencesTask<P: Preset, W> {
    pub store_snapshot: Arc<Store<P, Storage<P>>>,
    pub mutator_tx: Sender<MutatorMessage<P, W>>,
    pub wait_group: W,
    pub signed_preferences: Arc<SignedProposerPreferences>,
    pub origin: ProposerPreferencesOrigin,
}

impl<P: Preset, W> Run for ProposerPreferencesTask<P, W> {
    #[instrument(skip_all, level = "debug", name = "ProposerPreferencesTask::run")]
    fn run(self) {
        let Self {
            store_snapshot,
            mutator_tx,
            wait_group,
            signed_preferences,
            origin,
        } = self;

        let result = store_snapshot.validate_proposer_preferences(signed_preferences, &origin);

        MutatorMessage::ProposerPreferences {
            wait_group,
            result,
            origin,
        }
        .send(&mutator_tx);
    }
}

pub struct PersistBlobSidecarsTask<P: Preset, W> {
    pub store_snapshot: Arc<Store<P, Storage<P>>>,
    pub storage: Arc<Storage<P>>,
    pub mutator_tx: Sender<MutatorMessage<P, W>>,
    pub wait_group: W,
    pub metrics: Option<Arc<Metrics>>,
}

impl<P: Preset, W> Run for PersistBlobSidecarsTask<P, W> {
    #[instrument(skip_all, level = "debug", name = "PersistBlobSidecarTask::run")]
    fn run(self) {
        let Self {
            store_snapshot,
            storage,
            mutator_tx,
            wait_group,
            metrics,
        } = self;

        let _timer = metrics
            .as_ref()
            .map(|metrics| metrics.fc_blob_sidecar_persist_task_times.start_timer());

        let blob_sidecars = store_snapshot.unpersisted_blob_sidecars();

        match storage.append_blob_sidecars(blob_sidecars) {
            Ok(persisted_blob_ids) => {
                MutatorMessage::FinishedPersistingBlobSidecars {
                    wait_group,
                    persisted_blob_ids,
                }
                .send(&mutator_tx);
            }
            Err(error) => {
                warn_with_peers!("failed to persist blob sidecars to storage: {error:?}");
            }
        }
    }
}

pub struct PruneStateCacheTask<P: Preset, W> {
    pub store_snapshot: Arc<Store<P, Storage<P>>>,
    pub preserve_unfinalized_fork_tips: bool,
    pub wait_group: W,
}

impl<P: Preset, W> Run for PruneStateCacheTask<P, W> {
    #[instrument(skip_all, level = "debug", name = "PruneStateCacheTask::run")]
    fn run(self) {
        let Self {
            store_snapshot,
            preserve_unfinalized_fork_tips,
            wait_group,
        } = self;

        store_snapshot.prune_state_cache(preserve_unfinalized_fork_tips);

        drop(wait_group);
    }
}

pub struct PersistDataColumnSidecarsTask<P: Preset, W> {
    pub slot: Slot,
    pub store_snapshot: Arc<Store<P, Storage<P>>>,
    pub storage: Arc<Storage<P>>,
    pub mutator_tx: Sender<MutatorMessage<P, W>>,
    pub wait_group: W,
    pub metrics: Option<Arc<Metrics>>,
}

impl<P: Preset, W> Run for PersistDataColumnSidecarsTask<P, W> {
    #[instrument(skip_all, level = "debug", name = "PersistDataColumnSidecarTask::run")]
    fn run(self) {
        let Self {
            slot,
            storage,
            store_snapshot,
            mutator_tx,
            wait_group,
            metrics,
        } = self;

        let _timer = metrics.as_ref().map(|metrics| {
            metrics
                .fc_data_column_sidecar_persist_task_times
                .start_timer()
        });

        let data_column_sidecars = store_snapshot.unpersisted_data_column_sidecars();

        match storage.append_data_column_sidecars(data_column_sidecars) {
            Ok(persisted_data_column_ids) => {
                MutatorMessage::FinishedPersistingDataColumnSidecars {
                    wait_group,
                    persisted_data_column_ids,
                    slot,
                }
                .send(&mutator_tx);
            }
            Err(error) => {
                warn_with_peers!("failed to persist data column sidecars to storage: {error:?}");
            }
        }
    }
}

pub struct PersistExecutionPayloadEnvelopesTask<P: Preset, W> {
    pub store_snapshot: Arc<Store<P, Storage<P>>>,
    pub storage: Arc<Storage<P>>,
    pub mutator_tx: Sender<MutatorMessage<P, W>>,
    pub wait_group: W,
    pub metrics: Option<Arc<Metrics>>,
}

impl<P: Preset, W> Run for PersistExecutionPayloadEnvelopesTask<P, W> {
    fn run(self) {
        let Self {
            store_snapshot,
            storage,
            mutator_tx,
            wait_group,
            metrics,
        } = self;

        let _timer = metrics.as_ref().map(|metrics| {
            metrics
                .fc_execution_payload_envelope_persist_task_times
                .start_timer()
        });

        let mut envelopes_to_delete = store_snapshot.rejected_envelopes().collect::<Vec<_>>();

        if !envelopes_to_delete.is_empty()
            && let Err(error) =
                storage.delete_execution_payload_envelopes(envelopes_to_delete.iter().copied())
        {
            warn_with_peers!("failed to delete invalid execution payload envelopes: {error:?}");
            envelopes_to_delete.clear();
        }

        let deleted_block_roots = envelopes_to_delete
            .into_iter()
            .map(|(_, block_root)| block_root)
            .collect::<Vec<_>>();

        let envelopes = store_snapshot.unpersisted_envelopes().map(|envelope| {
            let is_timely = store_snapshot.is_payload_present_timely(envelope.block_root());
            (envelope, is_timely)
        });

        match storage.append_execution_payload_envelopes(envelopes) {
            Ok(persisted_block_roots) => {
                MutatorMessage::FinishedPersistingExecutionPayloadEnvelopes {
                    wait_group,
                    persisted_block_roots,
                    deleted_block_roots,
                }
                .send(&mutator_tx);
            }
            Err(error) => {
                warn_with_peers!(
                    "failed to persist execution payload envelopes to storage: {error:?}"
                );
            }
        }
    }
}

pub struct CheckpointStateTask<P: Preset, W> {
    pub store_snapshot: Arc<Store<P, Storage<P>>>,
    pub state_cache: Arc<StateCacheProcessor<P>>,
    pub mutator_tx: Sender<MutatorMessage<P, W>>,
    pub wait_group: W,
    pub checkpoint: Checkpoint,
    pub pubkey_cache: Arc<PubkeyCache>,
    pub metrics: Option<Arc<Metrics>>,
}

impl<P: Preset, W> Run for CheckpointStateTask<P, W> {
    #[instrument(skip_all, level = "debug", name = "CheckpointStateTask::run")]
    fn run(self) {
        let Self {
            store_snapshot,
            state_cache,
            mutator_tx,
            wait_group,
            checkpoint,
            pubkey_cache,
            metrics,
        } = self;

        let _timer = metrics
            .as_ref()
            .map(|metrics| metrics.fc_checkpoint_state_task_times.start_timer());

        let Checkpoint { epoch, root } = checkpoint;

        let slot = misc::compute_start_slot_at_epoch::<P>(epoch);

        let checkpoint_state = match state_cache.try_state_at_slot(
            &pubkey_cache,
            &store_snapshot,
            root,
            slot,
            store_snapshot.is_forward_synced(),
        ) {
            Ok(state) => state,
            Err(error) => {
                warn_with_peers!("failed to compute checkpoint state: {error:?}");
                return;
            }
        };

        MutatorMessage::CheckpointState {
            wait_group,
            checkpoint,
            checkpoint_state,
        }
        .send(&mutator_tx);
    }
}

pub struct FastConfirmationTask<P: Preset, W> {
    pub store_snapshot: Arc<Store<P, Storage<P>>>,
    pub mutator_tx: Sender<MutatorMessage<P, W>>,
    pub wait_group: W,
    pub metrics: Option<Arc<Metrics>>,
}

impl<P: Preset, W> Run for FastConfirmationTask<P, W> {
    #[instrument(skip_all, level = "debug", name = "FastConfirmationTask::run")]
    fn run(self) {
        let Self {
            store_snapshot,
            mutator_tx,
            wait_group,
            metrics,
        } = self;

        let _timer = metrics
            .as_ref()
            .map(|metrics| metrics.fc_fast_confirmation_times.start_timer());

        MutatorMessage::FastConfirmedRoot {
            wait_group,
            slot: store_snapshot.slot(),
            confirmed_root: store_snapshot.latest_fast_confirmed_root(),
        }
        .send(&mutator_tx);
    }
}

pub struct PreprocessStateTask<P: Preset, W> {
    pub store_snapshot: Arc<Store<P, Storage<P>>>,
    pub state_cache: Arc<StateCacheProcessor<P>>,
    pub mutator_tx: Sender<MutatorMessage<P, W>>,
    pub head_block_root: H256,
    pub next_slot: Slot,
    // Set if `head_block_root` is the parent of this head, which a proposal may re-org.
    pub reorged_head_root: Option<H256>,
    pub pubkey_cache: Arc<PubkeyCache>,
    pub metrics: Option<Arc<Metrics>>,
}

impl<P: Preset, W> Run for PreprocessStateTask<P, W> {
    #[instrument(skip_all, level = "debug", name = "PreprocessStateTask::run")]
    fn run(self) {
        let Self {
            store_snapshot,
            state_cache,
            mutator_tx,
            head_block_root,
            next_slot,
            reorged_head_root,
            pubkey_cache,
            metrics,
        } = self;

        let _timer = metrics
            .as_ref()
            .map(|metrics| metrics.fc_preprocess_state_task_times.start_timer());

        match state_cache.state_at_slot_quiet(
            &pubkey_cache,
            &store_snapshot,
            head_block_root,
            next_slot,
        ) {
            Ok(state) => {
                if let Err(error) =
                    initialize_preprocessed_state_cache(store_snapshot.chain_config(), &state)
                {
                    warn_with_peers!(
                        "failed to initialize preprocessed state's cache values: {error:?}"
                    );
                }

                MutatorMessage::PreprocessedBeaconState {
                    block_root: head_block_root,
                    state,
                    reorged_head_root,
                }
                .send(&mutator_tx);
            }
            Err(error) => {
                warn_with_peers!("failed to preprocess beacon state for the next slot: {error:?}");
            }
        }
    }
}

pub struct PersistFastConfirmedRootTask<P: Preset, W> {
    pub storage: Arc<Storage<P>>,
    // Tasks may run out of order. The slot keeps an older root from overwriting a newer one.
    pub last_persisted_slot: Arc<Mutex<Option<Slot>>>,
    pub slot: Slot,
    pub confirmed_root: H256,
    pub wait_group: W,
}

impl<P: Preset, W> Run for PersistFastConfirmedRootTask<P, W> {
    #[instrument(skip_all, level = "debug", name = "PersistFastConfirmedRootTask::run")]
    fn run(self) {
        let Self {
            storage,
            last_persisted_slot,
            slot,
            confirmed_root,
            wait_group,
        } = self;

        // Holding the lock during the write keeps writes in slot order.
        let mut last_persisted_slot = last_persisted_slot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        if last_persisted_slot.is_some_and(|last_slot| last_slot > slot) {
            return drop(wait_group);
        }

        match storage.save_fast_confirmed_root(confirmed_root) {
            Ok(()) => *last_persisted_slot = Some(slot),
            Err(error) => warn_with_peers!("failed to persist fast confirmed block: {error:?}"),
        }

        drop(wait_group);
    }
}

pub struct PersistPubkeyCacheTask<P: Preset, W> {
    pub pubkey_cache: Arc<PubkeyCache>,
    pub state: Arc<CombinedBeaconState<P>>,
    pub wait_group: W,
    pub metrics: Option<Arc<Metrics>>,
}

impl<P: Preset, W> Run for PersistPubkeyCacheTask<P, W> {
    #[instrument(skip_all, level = "debug", name = "PersistPubkeyCacheTask::run")]
    fn run(self) {
        let Self {
            pubkey_cache,
            state,
            wait_group,
            metrics,
        } = self;

        let _timer = metrics
            .as_ref()
            .map(|metrics| metrics.fc_persist_pubkey_cache_task_times.start_timer());

        if let Err(error) = pubkey_cache.persist(&state) {
            warn_with_peers!("failed to persist pubkey cache to disk: {error:?}");
        }

        drop(wait_group);
    }
}

/// Verifies the deposit signatures added to `pending_deposits` by the block just processed.
pub struct CacheDepositSignaturesTask<P: Preset, W> {
    pub config: Arc<Config>,
    pub pubkey_cache: Arc<PubkeyCache>,
    pub state: Arc<CombinedBeaconState<P>>,
    pub wait_group: W,
    pub metrics: Option<Arc<Metrics>>,
}

impl<P: Preset, W> Run for CacheDepositSignaturesTask<P, W> {
    #[instrument(skip_all, level = "debug", name = "CacheDepositSignaturesTask::run")]
    fn run(self) {
        let Self {
            config,
            pubkey_cache,
            state,
            wait_group,
            metrics,
        } = self;

        let _timer = metrics
            .as_ref()
            .map(|metrics| metrics.fc_cache_deposit_signatures_task_times.start_timer());

        let verified = deposit_signatures::cache_new_pending_deposit_signatures(
            &config,
            &pubkey_cache,
            &state,
        );

        if verified > 0 {
            debug_with_peers!(
                "verified {verified} new pending deposit signatures (slot: {})",
                state.slot(),
            );
        }

        drop(wait_group);
    }
}

fn initialize_preprocessed_state_cache<P: Preset>(
    config: &Config,
    state: &impl BeaconState<P>,
) -> Result<()> {
    accessors::get_or_try_init_beacon_proposer_index(config, state, false)?;
    accessors::get_or_init_active_validator_indices_shuffled(state, RelativeEpoch::Current, false)?;
    accessors::get_or_init_active_validator_indices_shuffled(state, RelativeEpoch::Next, false)?;
    accessors::get_or_init_total_active_balance(state, false);

    Ok(())
}
