// `Mutator::run` is executed in a background thread and performs all mutations on a uniquely owned
// copy of `Store` as an alternative to locking.
//
// Some of the earlier designs used `RwLock`s, but they caused all sorts of trouble. Switching from
// a read lock to a write lock must be done carefully to not introduce deadlocks or race conditions.
// `parking_lot` implements upgradable `RwLock`s, but they deadlock when 2 threads try to upgrade
// simultaneously (the other option would be to make one of them successfully lock, but no one seems
// to have proposed that).
//
// There is a number of alternate designs possible. This is just the first one that worked and
// fulfilled our requirements (see the comment in the `controller` module).
//
// The mutator's workload could be reduced by moving the handling of ignored and rejected objects to
// tasks as well, but that would complicate code and would most likely not improve performance much
// (in fact, the opposite may be true because `p2p_tx` would have to be cloned for each task).

use core::{hash::Hash, panic::AssertUnwindSafe};
use std::{
    collections::{BTreeMap, HashMap, HashSet, hash_map::Entry},
    sync::{
        Arc, Mutex,
        mpsc::{Receiver, Sender},
    },
    thread::Builder,
    time::Instant,
};

use anyhow::{Error as AnyhowError, Result, anyhow};
use arc_swap::ArcSwap;
use clock::{Tick, TickKind};
use eth2_libp2p::GossipId;
use execution_engine::{
    EngineGetBlobsParams, EngineGetBlobsV1Params, EngineGetBlobsV2Params, ExecutionEngine,
    PayloadStatusV1,
};
use fork_choice_store::{
    AggregateAndProofAction, ApplyBlockChanges, ApplyTickChanges, AttestationAction,
    AttestationItem, AttestationOrigin, AttestationValidationError, AttesterSlashingOrigin,
    BlobSidecarAction, BlobSidecarOrigin, BlockAction, BlockItem, BlockOrigin, ChainLink,
    DataColumnSidecarAction, DataColumnSidecarOrigin, Error, ExecutionPayloadBidAction,
    ExecutionPayloadBidOrigin, ExecutionPayloadBidOutcome, ExecutionPayloadEnvelopeAction,
    ExecutionPayloadEnvelopeOrigin, ExecutionPayloadEnvelopeVerificationStatus, PayloadAction,
    PayloadAttestationAction, PayloadAttestationItem, PayloadAttestationOrigin, PayloadPresence,
    ProposerPreferencesAction, ProposerPreferencesOrigin, StateCacheProcessor, Store,
    ValidAttestation, ValidPayloadAttestation,
};
use futures::channel::{mpsc::Sender as MultiSender, oneshot::Sender as OneshotSender};
use helper_functions::{accessors, misc, predicates, verifier::NullVerifier};
use itertools::{Either, Itertools as _};
use logging::{
    debug_with_peers, error_with_peers, info_with_peers, trace_with_peers, warn_with_peers,
};
use num_traits::identities::Zero as _;
use prometheus_metrics::Metrics;
use pubkey_cache::PubkeyCache;
use spec_test_utils::BlsSetting;
use ssz::SszHash as _;
use std_ext::ArcExt as _;
use tracing::{Span, instrument};
use typenum::Unsigned as _;
use types::{
    combined::{
        Attestation, BeaconState, DataColumnSidecar, ExecutionPayloadParams, SignedBeaconBlock,
    },
    deneb::containers::{BlobIdentifier, BlobSidecar},
    fulu::{containers::DataColumnIdentifier, primitives::ColumnIndex},
    gloas::containers::{PayloadEnvelopeIdentifier, SignedExecutionPayloadEnvelope},
    nonstandard::{
        PayloadStatus, Phase, RelativeEpoch, ValidationOutcome, ValidationOutcomeWithReason,
    },
    phase0::{
        consts::FAR_FUTURE_EPOCH,
        containers::Checkpoint,
        primitives::{ExecutionBlockHash, H256, Slot, ValidatorIndex},
    },
    preset::Preset,
    traits::{self, BeaconState as _, SignedBeaconBlock as _},
};

use crate::{
    MutatorIgnoreReason, SidecarsPendingReconstruction,
    archival_pool::ArchivalPool,
    block_processor::BlockProcessor,
    events::{DependentRootsBundle, EventChannels},
    messages::{
        AttestationVerifierMessage, MutatorMessage, P2pMessage, PoolMessage, SubnetMessage,
        SyncMessage, ValidatorMessage,
    },
    misc::{
        BlockBlobAvailability, BlockDataColumnAvailability, Delayed, MutatorRejectionReason,
        PendingAggregateAndProof, PendingAttestation, PendingBlobSidecar, PendingBlock,
        PendingChainLink, PendingDataColumnSidecar, PendingExecutionPayloadEnvelope,
        PendingProposerPreferences, ProcessingTimings, ReorgSource, VerifyAggregateAndProofResult,
        VerifyAttestationResult, VerifyPayloadAttestationResult, WaitingForCheckpointState,
    },
    storage::{Storage, StoredEnvelope},
    tasks::{
        AttestationTask, BlobSidecarTask, BlockAttestationsTask, BlockPayloadAttestationsTask,
        BlockTask, CacheDepositSignaturesTask, CheckpointStateTask, DataColumnSidecarTask,
        ExecutionPayloadEnvelopeTask, FastConfirmationTask, PayloadAttestationTask,
        PersistBlobSidecarsTask, PersistDataColumnSidecarsTask,
        PersistExecutionPayloadEnvelopesTask, PersistFastConfirmedRootTask, PersistPubkeyCacheTask,
        PreprocessStateTask, ProposerPreferencesTask, PruneStateCacheTask,
        RetryDataColumnSidecarTask,
    },
    thread_pool::{Spawn, ThreadPool},
    unbounded_sink::UnboundedSink,
    wait::Wait,
};

const DATA_COLUMN_RETAIN_DURATION_IN_SLOTS: Slot = 2;
const MAX_DELAYED_FUTURE_BLOCKS_PER_SLOT: usize = 16;
pub const MAX_DELAYED_BLOCKS_UNTIL_BLOCK: usize = 64;

// Gossip blocks with a verified signature parked until their parent.
// Any validator can sign blocks with made-up parents for its own index, and only finalization
// prunes them. Honest proposers rarely have more than one block waiting.
//
// Requested blocks are not limited. Range sync parks them when batches arrive out of order, and a
// cap could stall it. A peer answering parent lookups can still make us park blocks it signed.
pub const MAX_DELAYED_GOSSIP_BLOCKS_UNTIL_BLOCK: usize = 64;
pub const MAX_DELAYED_GOSSIP_BLOCKS_UNTIL_BLOCK_PER_PROPOSER: usize = 2;
// Failed archives keep their blocks in memory, so a persistent failure must not keep them forever.
const MAX_CONSECUTIVE_FAILED_ARCHIVES: u8 = 2;
// Room for requested envelopes waiting for their blocks.
// Forward sync runs many 32-slot batches ahead of the head.
// 64 was too small: envelopes near the head got dropped and sync stalled.
const MAX_DELAYED_REQUESTED_ENVELOPES_UNTIL_BLOCK_IN_EPOCHS: usize = 16;
// Room for sync data column sidecars waiting for their blocks, per sampling column.
// Lower than for envelopes: evicted columns are re-requested by root.
const MAX_DELAYED_REQUESTED_DATA_COLUMNS_UNTIL_BLOCK_IN_EPOCHS: usize = 8;

#[expect(clippy::struct_field_names)]
pub struct Mutator<P: Preset, E, W, TS, PS, LS, NS, SS, VS> {
    pubkey_cache: Arc<PubkeyCache>,
    store: Arc<Store<P, Storage<P>>>,
    store_snapshot: Arc<ArcSwap<Store<P, Storage<P>>>>,
    state_cache: Arc<StateCacheProcessor<P>>,
    block_processor: Arc<BlockProcessor<P>>,
    event_channels: Arc<EventChannels<P>>,
    execution_engine: E,
    delayed_until_blobs: HashMap<H256, PendingBlock<P>>,
    delayed_until_block: HashMap<H256, Delayed<P>>,
    // Gossip payload attestations in `delayed_until_block`.
    // Counted here so the cap can be checked without scanning the map.
    delayed_gossip_payload_attestations_until_block: usize,
    // Gossip proposer preferences in `delayed_until_block`, counted for the same reason.
    delayed_gossip_proposer_preferences_until_block: usize,
    delayed_until_data: HashMap<H256, PendingExecutionPayloadEnvelope<P>>,
    delayed_until_envelope: HashMap<H256, Delayed<P>>,
    delayed_until_slot: BTreeMap<Slot, Delayed<P>>,
    // `Mutator.delayed_until_payload` is needed mainly to run optimistic sync test cases, but the
    // problem it solves can occur in normal operation as well. The execution layer may finish
    // validating the payload before the fork choice store processes the block containing it.
    delayed_until_payload: HashMap<ExecutionBlockHash, Vec<(PayloadStatusV1, Slot)>>,
    delayed_until_state: HashMap<(H256, Slot), Delayed<P>>,
    // The specification doesn't explicitly state it, but `Store.checkpoint_states` is effectively a
    // cache, as its contents can be recomputed at any time using data from other fields.
    //
    // Advancing a `BeaconState` through slots for each attestation independently results in a
    // massive slowdown. A naive implementation (one that matches `consensus-specs` exactly) could
    // avoid this by processing attestations sequentially and mutating `Store.checkpoint_states`
    // after each one. We cannot do this because we want to process attestations in parallel.
    // We previously solved this for attestations in blocks by extracting their targets and lazily
    // computing the checkpoint state for each target. Individual attestations received in quick
    // succession would still perform slot processing independently.
    waiting_for_checkpoint_states: HashMap<Checkpoint, WaitingForCheckpointState<P>>,
    sidecars_pending_reconstruction: SidecarsPendingReconstruction<P>,
    storage: Arc<Storage<P>>,
    archival_pool: ArchivalPool,
    thread_pool: ThreadPool<P, E, W>,
    metrics: Option<Arc<Metrics>>,
    finished_loading_from_storage: bool,
    has_pending_archive_tasks: bool,
    is_archiving_finalized: bool,
    consecutive_failed_archives: u8,
    fast_confirmed_root_restoration: FastConfirmedRootRestoration,
    last_persisted_fast_confirmed_slot: Arc<Mutex<Option<Slot>>>,
    pending_state_cache_prune: Option<bool>,
    mutator_tx: Sender<MutatorMessage<P, W>>,
    mutator_rx: Receiver<MutatorMessage<P, W>>,
    attestation_verifier_tx: TS,
    p2p_tx: PS,
    pool_tx: LS,
    subnet_tx: NS,
    sync_tx: SS,
    validator_tx: VS,
}

// The block confirmed by the Fast Confirmation Rule before a restart is restored at most once,
// the first time the rule runs while the node is synced.
#[derive(Clone, Copy, PartialEq, Eq)]
enum FastConfirmedRootRestoration {
    Pending,
    Done,
}

impl<P, E, W, TS, PS, LS, NS, SS, VS> Mutator<P, E, W, TS, PS, LS, NS, SS, VS>
where
    P: Preset,
    E: ExecutionEngine<P> + Clone + Send + Sync + 'static,
    W: Wait,
    TS: UnboundedSink<AttestationVerifierMessage<P, W>> + Sync,
    PS: UnboundedSink<P2pMessage<P>>,
    LS: UnboundedSink<PoolMessage<P, W>>,
    NS: UnboundedSink<SubnetMessage<W>>,
    SS: UnboundedSink<SyncMessage<P>>,
    VS: UnboundedSink<ValidatorMessage<P, W>>,
{
    #[expect(clippy::too_many_arguments)]
    pub fn new(
        pubkey_cache: Arc<PubkeyCache>,
        store_snapshot: Arc<ArcSwap<Store<P, Storage<P>>>>,
        state_cache: Arc<StateCacheProcessor<P>>,
        block_processor: Arc<BlockProcessor<P>>,
        event_channels: Arc<EventChannels<P>>,
        execution_engine: E,
        sidecars_pending_reconstruction: SidecarsPendingReconstruction<P>,
        storage: Arc<Storage<P>>,
        thread_pool: ThreadPool<P, E, W>,
        metrics: Option<Arc<Metrics>>,
        mutator_tx: Sender<MutatorMessage<P, W>>,
        mutator_rx: Receiver<MutatorMessage<P, W>>,
        attestation_verifier_tx: TS,
        p2p_tx: PS,
        pool_tx: LS,
        subnet_tx: NS,
        sync_tx: SS,
        validator_tx: VS,
    ) -> Self {
        Self {
            pubkey_cache,
            store: store_snapshot.load_full(),
            store_snapshot,
            state_cache,
            block_processor,
            event_channels,
            execution_engine,
            delayed_until_blobs: HashMap::new(),
            delayed_until_block: HashMap::new(),
            delayed_gossip_payload_attestations_until_block: 0,
            delayed_gossip_proposer_preferences_until_block: 0,
            delayed_until_data: HashMap::new(),
            delayed_until_envelope: HashMap::new(),
            delayed_until_slot: BTreeMap::new(),
            delayed_until_payload: HashMap::new(),
            delayed_until_state: HashMap::new(),
            waiting_for_checkpoint_states: HashMap::new(),
            sidecars_pending_reconstruction,
            storage,
            archival_pool: ArchivalPool::default(),
            thread_pool,
            metrics,
            finished_loading_from_storage: false,
            has_pending_archive_tasks: false,
            is_archiving_finalized: false,
            consecutive_failed_archives: 0,
            fast_confirmed_root_restoration: FastConfirmedRootRestoration::Pending,
            last_persisted_fast_confirmed_slot: Arc::default(),
            pending_state_cache_prune: None,
            mutator_tx,
            mutator_rx,
            attestation_verifier_tx,
            p2p_tx,
            pool_tx,
            subnet_tx,
            sync_tx,
            validator_tx,
        }
    }

    #[expect(clippy::too_many_lines)]
    pub fn run(&mut self) -> Result<()> {
        loop {
            match self
                .mutator_rx
                .recv()
                .expect("sender in Controller is not dropped until mutator thread exits")
            {
                MutatorMessage::Tick { wait_group, tick } => self.handle_tick(&wait_group, tick)?,
                MutatorMessage::BackSyncStatus {
                    wait_group,
                    is_back_synced,
                } => self.handle_back_sync_status(wait_group, is_back_synced),
                #[cfg(test)]
                MutatorMessage::FastConfirmation { wait_group } => {
                    self.handle_fast_confirmation(wait_group);
                }
                MutatorMessage::FastConfirmedRoot {
                    wait_group,
                    slot,
                    confirmed_root,
                } => self.handle_fast_confirmed_root(wait_group, slot, confirmed_root),
                MutatorMessage::Block {
                    wait_group,
                    result,
                    origin,
                    processing_timings,
                    block_root,
                    tracing_span,
                } => self.handle_block(
                    wait_group,
                    result,
                    origin,
                    processing_timings,
                    block_root,
                    tracing_span,
                )?,
                MutatorMessage::AggregateAndProof { wait_group, result } => {
                    self.handle_aggregate_and_proof(&wait_group, result)?
                }
                MutatorMessage::AggregateAndProofBatch {
                    wait_group,
                    results,
                } => self.handle_aggregate_and_proof_batch(&wait_group, results)?,
                MutatorMessage::Attestation { wait_group, result } => {
                    self.handle_attestation(&wait_group, result)?
                }
                MutatorMessage::AttestationBatch {
                    wait_group,
                    results,
                } => self.handle_attestation_batch(&wait_group, results)?,
                MutatorMessage::BlockAttestations {
                    wait_group,
                    from_test_block,
                    results,
                } => self.handle_block_attestations(&wait_group, from_test_block, results)?,
                MutatorMessage::BlockPayloadAttestations {
                    wait_group,
                    results,
                } => self.handle_block_payload_attestations(&wait_group, results),
                MutatorMessage::AttesterSlashing {
                    wait_group,
                    result,
                    origin,
                } => self.handle_attester_slashing(&wait_group, result, origin)?,
                MutatorMessage::BlobSidecar {
                    wait_group,
                    result,
                    origin,
                    blob_identifier,
                    block_seen,
                    submission_time,
                } => self.handle_blob_sidecar(
                    wait_group,
                    result,
                    origin,
                    blob_identifier,
                    block_seen,
                    submission_time,
                ),
                MutatorMessage::CheckpointState {
                    wait_group,
                    checkpoint,
                    checkpoint_state,
                } => self.handle_checkpoint_state(&wait_group, checkpoint, checkpoint_state)?,
                MutatorMessage::DataColumnSidecar {
                    wait_group,
                    result,
                    origin,
                    data_column_identifier,
                    block_seen,
                    submission_time,
                } => self.handle_data_column_sidecar(
                    wait_group,
                    result,
                    origin,
                    data_column_identifier,
                    block_seen,
                    submission_time,
                ),
                MutatorMessage::FinishedPersistingBlobSidecars {
                    wait_group,
                    persisted_blob_ids,
                } => {
                    self.handle_finish_persisting_blob_sidecars(wait_group, persisted_blob_ids);
                }
                MutatorMessage::FinishedPersistingDataColumnSidecars {
                    wait_group,
                    persisted_data_column_ids,
                    slot,
                } => {
                    self.handle_finish_persisting_data_column_sidecars(
                        wait_group,
                        persisted_data_column_ids,
                        slot,
                    );
                }
                MutatorMessage::FinishedPersistingExecutionPayloadEnvelopes {
                    wait_group,
                    persisted_block_roots,
                    deleted_block_roots,
                } => {
                    self.handle_finish_persisting_execution_payload_envelopes(
                        &wait_group,
                        persisted_block_roots,
                        deleted_block_roots,
                    );
                }
                MutatorMessage::FinishedArchivingFinalized {
                    wait_group,
                    new_anchor_index,
                    saved,
                } => {
                    self.handle_finish_archiving_finalized(&wait_group, new_anchor_index, saved)?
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
                } => self.handle_execution_payload_envelope(
                    wait_group,
                    result,
                    origin,
                    gossip_outcome_reported,
                    payload_envelope_identifier,
                    seen_before_deadline,
                    processing_timings,
                    tracing_span,
                ),
                MutatorMessage::PayloadBid { result, origin } => {
                    self.handle_payload_bid(result, origin)
                }
                MutatorMessage::PayloadAttestation { wait_group, result } => {
                    self.handle_payload_attestation(&wait_group, result)
                }
                MutatorMessage::PayloadAttestationBatch {
                    wait_group,
                    results,
                } => self.handle_payload_attestation_batch(&wait_group, results),
                MutatorMessage::ProposerPreferences {
                    wait_group,
                    result,
                    origin,
                } => self.handle_proposer_preferences(&wait_group, result, origin),
                MutatorMessage::PreprocessedBeaconState {
                    block_root,
                    state,
                    reorged_head_root,
                } => self.handle_preprocessed_state(block_root, &state, reorged_head_root),
                MutatorMessage::NotifiedForkChoiceUpdate {
                    wait_group,
                    head_execution_block_hash,
                    payload_status,
                } => self.handle_notified_forkchoice_update_result(
                    &wait_group,
                    head_execution_block_hash,
                    payload_status,
                ),
                MutatorMessage::NotifiedNewPayload {
                    wait_group,
                    beacon_block_root,
                    execution_block_hash,
                    payload_status,
                } => self.handle_notified_new_payload(
                    &wait_group,
                    beacon_block_root,
                    execution_block_hash,
                    payload_status,
                ),
                MutatorMessage::OverrideFinalizedCheckpoint {
                    wait_group,
                    checkpoint,
                } => {
                    self.store_mut().override_finalized_checkpoint(checkpoint);
                    self.update_store_snapshot();
                    drop(wait_group);
                }
                MutatorMessage::Stop { save_to_storage } => {
                    break self.handle_stop(save_to_storage);
                }
                MutatorMessage::StoreSamplingColumns { sampling_columns } => {
                    self.handle_store_sampling_columns(sampling_columns)
                }
                MutatorMessage::FailedToReconstructMissingColumns {
                    wait_group,
                    block_root,
                } => self.handle_failed_reconstruction(&wait_group, block_root),
                MutatorMessage::ReconstructedMissingColumns {
                    wait_group,
                    block_root,
                    block,
                    data_column_sidecars,
                } => self.handle_reconstructed_missing_columns(
                    &wait_group,
                    block_root,
                    &block,
                    data_column_sidecars,
                ),
            }
        }
    }

    pub fn process_unfinalized_blocks(
        &mut self,
        mut blocks: impl DoubleEndedIterator<Item = Result<Arc<SignedBeaconBlock<P>>>>,
    ) -> Result<()> {
        let wait_group = W::default();

        // The first unfinalized block builds on the anchor, so the anchor's payload has to be
        // replayed as well for that block to pass `BlockAction::DelayUntilPayload`. This has to be
        // done before unfinalized blocks exist check below
        if self.store.anchor().is_post_gloas() {
            self.process_persisted_execution_payload_envelope(
                &wait_group,
                self.store.anchor().block_root,
            )?;
        }

        let Some(last_block) = blocks.next_back().transpose()? else {
            self.finished_loading_from_storage = true;
            return Ok(());
        };

        self.handle_tick(
            &wait_group,
            Tick::start_of_slot(last_block.message().slot()),
        )?;

        for result in blocks.chain(core::iter::once(Ok(last_block))) {
            let block = result?;
            let origin = BlockOrigin::Persisted;
            let processing_timings = ProcessingTimings::new();
            let block_root = block.message().hash_tree_root();

            // There is no point in spawning `BlockTask`s to validate persisted blocks.
            // State transitions within a single fork must be performed sequentially.
            // Other validations may be performed in parallel, but they take very little time.
            let result = self
                .block_processor
                .validate_block(
                    &self.store,
                    BlockItem::verified(block),
                    origin.state_root_policy(),
                    origin.data_availability_policy(),
                    &self.execution_engine,
                    NullVerifier,
                )
                .into();

            self.handle_block(
                wait_group.clone(),
                result,
                origin,
                processing_timings,
                block_root,
                tracing::debug_span!("handle_unfinalized_block"),
            )?;
        }

        self.finished_loading_from_storage = true;

        Ok(())
    }

    fn process_persisted_execution_payload_envelope(
        &mut self,
        wait_group: &W,
        block_root: H256,
    ) -> Result<()> {
        match self.storage.envelope_by_root(block_root)? {
            Some(StoredEnvelope::Full(envelope)) => self
                .validate_and_handle_persisted_execution_payload_envelope(
                    wait_group, block_root, &envelope,
                ),
            Some(StoredEnvelope::Blinded(envelope)) => self
                .validate_and_handle_persisted_execution_payload_envelope(
                    wait_group, block_root, &envelope,
                ),
            None => Ok(()),
        }
    }

    fn validate_and_handle_persisted_execution_payload_envelope(
        &mut self,
        wait_group: &W,
        block_root: H256,
        envelope: &Arc<impl traits::SignedExecutionPayloadEnvelope<P>>,
    ) -> Result<()> {
        let origin = ExecutionPayloadEnvelopeOrigin::Persisted;

        let seen_before_deadline = self
            .storage
            .is_execution_payload_envelope_timely(block_root)?;

        let result = self.store.validate_execution_payload_envelope(
            envelope,
            &origin,
            ExecutionPayloadEnvelopeVerificationStatus::Unverified,
            &self.execution_engine,
            NullVerifier,
        );

        self.handle_execution_payload_envelope(
            wait_group.clone(),
            result,
            origin,
            false,
            PayloadEnvelopeIdentifier {
                beacon_block_root: block_root,
                builder_index: envelope.message().builder_index(),
            },
            seen_before_deadline,
            ProcessingTimings::new(),
            tracing::debug_span!("handle_persisted_execution_payload_envelope"),
        );

        Ok(())
    }

    #[expect(clippy::too_many_lines)]
    fn handle_tick(&mut self, wait_group: &W, tick: Tick) -> Result<()> {
        if tick.epoch::<P>() > self.store.current_epoch() {
            let checkpoint = self.store.unrealized_justified_checkpoint();

            if !self.store.contains_checkpoint_state(checkpoint) {
                debug_with_peers!(
                    "tick waiting for checkpoint state \
                     (tick: {tick:?}, checkpoint: {checkpoint:?})",
                );

                let waiting = self
                    .waiting_for_checkpoint_states
                    .entry(checkpoint)
                    .or_default();

                let new = waiting.is_empty();

                waiting.ticks.push(tick);

                if new {
                    self.spawn_checkpoint_state_task(wait_group.clone(), checkpoint);
                }

                return Ok(());
            }
        }

        if tick.is_start_of_epoch::<P>() {
            self.execution_engine.exchange_capabilities();
        }

        // Query the execution engine for the current status of the head
        // if it is still optimistic 1 second before the next interval.
        if tick.is_end_of_interval() {
            let head = self.store.head();

            if head.is_optimistic() {
                let mut params = None;

                if let Some(body) = head.block.message().body().with_blob_kzg_commitments() {
                    let versioned_hashes = body
                        .blob_kzg_commitments()
                        .iter()
                        .copied()
                        .map(misc::kzg_commitment_to_versioned_hash)
                        .collect();

                    let execution_payload_opt = if head.block.phase() >= Phase::Gloas {
                        // TODO(Gloas): review if this is still needed: notify new payload should only happen after validating payload envelope

                        self.store
                            .cached_execution_payload_envelope_by_root(head.block_root)
                            .map(|envelope| {
                                params = Some(ExecutionPayloadParams::Gloas {
                                    versioned_hashes,
                                    parent_beacon_block_root: head.block.message().parent_root(),
                                    execution_requests: envelope.message.execution_requests.clone(),
                                });

                                envelope.message.payload.clone().into()
                            })
                    } else {
                        head.block
                            .as_ref()
                            .clone()
                            .execution_payload()
                            .inspect(|_| {
                                params = if let Some(body) = body.with_execution_requests() {
                                    Some(ExecutionPayloadParams::Electra {
                                        versioned_hashes,
                                        parent_beacon_block_root: head
                                            .block
                                            .message()
                                            .parent_root(),
                                        execution_requests: body.execution_requests().clone(),
                                    })
                                } else {
                                    Some(ExecutionPayloadParams::Deneb {
                                        versioned_hashes,
                                        parent_beacon_block_root: head
                                            .block
                                            .message()
                                            .parent_root(),
                                    })
                                };
                            })
                    };

                    if let Some(execution_payload) = execution_payload_opt {
                        self.execution_engine.notify_new_payload(
                            head.block_root,
                            execution_payload,
                            params,
                            None,
                        )?;
                    }
                }
            }
        }

        let old_head_root = self.store.head().block_root;
        let head_was_optimistic = self.store.head_node_payload_status().is_optimistic();

        let Some(changes) = self.store_mut().apply_tick(tick)? else {
            return Ok(());
        };

        // `Store::apply_tick` has applied attestations from past slots by now.
        // Running the Fast Confirmation Rule while syncing would be useless and expensive.
        //
        // Only the variables have to be updated at the start of the slot.
        // Finding the confirmed block takes tens of milliseconds with a mainnet validator set,
        // so it is done in a task to avoid delaying blocks arriving at the start of the slot.
        if changes.is_slot_updated() && self.store.store_config().fast_confirmation {
            if self.store.is_forward_synced() {
                self.store_mut().update_fast_confirmation_variables();

                self.spawn(FastConfirmationTask {
                    store_snapshot: self.owned_store(),
                    mutator_tx: self.owned_mutator_tx(),
                    wait_group: wait_group.clone(),
                    metrics: self.metrics.clone(),
                });
            } else {
                // Without this the block confirmed before falling behind would stay safe.
                // `get_latest_confirmed` would revert it to the finalized block.
                let old_confirmed_root = self.store.fast_confirmation().confirmed_root;
                let old_safe_block_hash = self.store.safe_execution_payload_hash();

                self.store_mut().revert_outdated_fast_confirmed_root();
                self.after_fast_confirmation(wait_group, old_confirmed_root, old_safe_block_hash);
            }
        }

        // schedule state cache prune task on a new slot, but not at the beginning of the slot
        if changes.is_slot_updated() {
            // preserve unfinalized fork tips if not finalized or epoch did not change
            self.pending_state_cache_prune =
                Some(!changes.is_finalized_checkpoint_updated() || !changes.is_epoch_updated());
        } else if let Some(preserve_unfinalized_fork_tips) = self.pending_state_cache_prune.take() {
            self.spawn_state_cache_prune_task(preserve_unfinalized_fork_tips, wait_group.clone());
        }

        if changes.is_finalized_checkpoint_updated() {
            self.has_pending_archive_tasks = true;
        } else if self.has_pending_archive_tasks && tick.kind == TickKind::Aggregate {
            self.has_pending_archive_tasks = false;

            self.archive_finalized(wait_group)?;
            self.prune_delayed_until_payload();
            self.persist_pubkey_cache(wait_group);
            self.prune_delayed_after_finalization();

            let finalized_slot = self.store.finalized_slot();

            self.event_channels.prune_after_finalization(finalized_slot);

            if self.store.head().block.phase().is_peerdas_activated() {
                self.try_spawn_persist_data_columns_task(finalized_slot, wait_group.clone());
            }
        } else if changes.is_slot_updated()
            && self.store.head().block.phase().is_peerdas_activated()
        {
            self.try_spawn_persist_data_columns_task(
                self.store
                    .head()
                    .slot()
                    .saturating_sub(DATA_COLUMN_RETAIN_DURATION_IN_SLOTS),
                wait_group.clone(),
            )
        }

        self.update_store_snapshot();

        self.send_to_validator(ValidatorMessage::Tick(wait_group.clone(), tick));
        self.send_to_pool(PoolMessage::Tick(tick));

        if changes.is_slot_updated() {
            let slot = tick.slot;

            debug_with_peers!("retrying objects delayed until slot {slot}");

            for delayed in self.take_delayed_until_slot(slot) {
                self.retry_delayed(delayed, wait_group);
            }

            self.send_to_pool(PoolMessage::Slot(slot));
            self.send_to_p2p(P2pMessage::Slot(slot));
            self.send_to_subnet_service(SubnetMessage::Slot(wait_group.clone(), slot));

            for gossip_id in self.prune_payload_attestation_messages_delayed_until_block() {
                self.send_to_p2p(P2pMessage::Ignore(gossip_id));
            }

            for gossip_id in self.prune_proposer_preferences_delayed_until_block() {
                self.send_to_p2p(P2pMessage::Ignore(gossip_id));
            }
        }

        if changes.is_finalized_checkpoint_updated() {
            self.notify_about_finalized_checkpoint();
        }

        if let ApplyTickChanges::Reorganized { old_head, .. } = changes {
            self.notify_about_reorganization(wait_group.clone(), &old_head, ReorgSource::Tick);
            self.spawn_preprocess_head_state_for_next_slot_task();
        } else {
            self.send_head_events_if_head_node_became_valid(old_head_root, head_was_optimistic);

            if self.store.tick().kind == TickKind::Attest {
                self.spawn_preprocess_head_state_for_next_slot_task();
            }
        }

        if self.store.is_forward_synced() && misc::slots_since_epoch_start::<P>(tick.slot) == 0 {
            if tick.kind == TickKind::AttestFourth {
                self.prune_old_records()?;
            }

            if let Some(metrics) = self.metrics.as_ref()
                && let Err(error) = Self::track_epoch_transition_metrics(
                    &self.store.head().state(&self.store),
                    metrics,
                )
            {
                debug_with_peers!("unable to track epoch transition metrics: {error:?}")
            }
        }

        if tick.is_last_tick::<P>(self.store.chain_config()) {
            let head_root = self.store.head().block_root;
            let proposer_head = self.store.predicted_proposer_head();

            // A proposal for the next slot may re-org the head and build on its parent.
            // Whether it does is only known once the slot starts, so a payload is prepared on both.
            // The head goes last for the execution engine to be left on the fork choice head.
            if proposer_head != head_root {
                debug_with_peers!(
                    "preparing execution payload for slot {} on {proposer_head:?} \
                     in case head {head_root:?} is re-orged",
                    tick.slot.saturating_add(1),
                );

                self.prepare_execution_payload_for_possible_reorg(proposer_head, head_root);
            }

            self.prepare_execution_payload_for_head(head_root);
            self.track_collection_metrics();
        }

        Ok(())
    }

    fn handle_back_sync_status(&mut self, wait_group: W, is_back_synced: bool) {
        if self.store.is_back_synced() != is_back_synced {
            self.store_mut().set_back_synced(is_back_synced);
            self.update_store_snapshot();
        }

        drop(wait_group);
    }

    // Runs the Fast Confirmation Rule synchronously.
    #[cfg(test)]
    fn handle_fast_confirmation(&mut self, wait_group: W) {
        let old_confirmed_root = self.store.fast_confirmation().confirmed_root;
        let old_safe_block_hash = self.store.safe_execution_payload_hash();

        self.store_mut().update_fast_confirmation_variables();

        let confirmed_root = self.store.latest_fast_confirmed_root();

        self.store_mut().set_fast_confirmed_root(confirmed_root);
        self.after_fast_confirmation(&wait_group, old_confirmed_root, old_safe_block_hash);
        self.update_store_snapshot();

        drop(wait_group);
    }

    fn handle_fast_confirmed_root(&mut self, wait_group: W, slot: Slot, confirmed_root: H256) {
        // The variables have been updated for a later slot by now.
        // The next result will be computed from the current confirmed block, which is still safe.
        if slot != self.store.slot() {
            debug_with_peers!(
                "discarding fast confirmed block computed for an earlier slot \
                 (slot: {slot}, current slot: {})",
                self.store.slot(),
            );

            return drop(wait_group);
        }

        let old_confirmed_root = self.store.fast_confirmation().confirmed_root;
        let old_safe_block_hash = self.store.safe_execution_payload_hash();

        self.store_mut().set_fast_confirmed_root(confirmed_root);
        self.after_fast_confirmation(&wait_group, old_confirmed_root, old_safe_block_hash);
        self.update_store_snapshot();

        drop(wait_group);
    }

    fn after_fast_confirmation(
        &mut self,
        wait_group: &W,
        old_confirmed_root: H256,
        old_safe_block_hash: ExecutionBlockHash,
    ) {
        // > `get_restart_resilient_confirmed_root` MUST be called once the node is fully synced
        // > and `on_fast_confirmation` has been called.
        //
        // `Store::is_forward_synced` alone is not enough. It is true while the head is up to
        // `StoreConfig.max_empty_slots` behind, so right after a restart the head could still be
        // where it was before the restart and the canonicality check would be meaningless.
        if self.fast_confirmed_root_restoration == FastConfirmedRootRestoration::Pending
            && self.store.finished_initial_forward_sync()
            && self.store.is_forward_synced()
        {
            self.fast_confirmed_root_restoration = FastConfirmedRootRestoration::Done;

            match self.storage.fast_confirmed_root() {
                Ok(Some(root_before_restart)) => {
                    self.store_mut()
                        .restore_fast_confirmed_root(root_before_restart);
                }
                Ok(None) => {}
                Err(error) => {
                    warn_with_peers!("failed to load fast confirmed block: {error:?}");
                }
            }
        }

        let confirmed_root = self.store.fast_confirmation().confirmed_root;
        let confirmed_slot = self.store.chain_link(confirmed_root).map(ChainLink::slot);

        // Set the gauge even if the confirmed block has not changed.
        // Otherwise it would read 0 after a restart until the rule confirms a newer block.
        if let Some(metrics) = self.metrics.as_ref()
            && let Some(confirmed_slot) = confirmed_slot
        {
            metrics.set_beacon_fast_confirmed_slot(confirmed_slot);
        }

        if confirmed_root != old_confirmed_root {
            if let Some(confirmed_slot) = confirmed_slot {
                debug_with_peers!(
                    "fast confirmed block at slot {confirmed_slot}: {confirmed_root:?}"
                );
            }

            // Until the block confirmed before the restart has been restored, the stored root is
            // that block. Overwriting it while syncing would prevent restoring it.
            if self.fast_confirmed_root_restoration == FastConfirmedRootRestoration::Done {
                // Writing to the database in the mutator thread could block it behind other writers.
                self.spawn(PersistFastConfirmedRootTask {
                    storage: self.storage.clone_arc(),
                    last_persisted_slot: self.last_persisted_fast_confirmed_slot.clone_arc(),
                    slot: self.store.slot(),
                    confirmed_root,
                    wait_group: wait_group.clone(),
                });
            }
        }

        // The safe block is only sent to the execution engine along with the head.
        // The head usually changes every slot, but the safe block should not wait for it.
        if self.store.safe_execution_payload_hash() != old_safe_block_hash {
            self.notify_forkchoice_updated(self.store.head());
        }
    }

    fn spawn_state_cache_prune_task(&self, preserve_unfinalized_fork_tips: bool, wait_group: W) {
        self.spawn(PruneStateCacheTask {
            store_snapshot: self.owned_store(),
            preserve_unfinalized_fork_tips,
            wait_group,
        });
    }

    fn try_spawn_persist_data_columns_task(&mut self, slot: Slot, wait_group: W) {
        if self.storage.prune_storage_enabled() {
            return self.store_mut().prune_data_columns(slot);
        }

        self.spawn(PersistDataColumnSidecarsTask {
            slot,
            store_snapshot: self.owned_store(),
            storage: self.storage.clone_arc(),
            mutator_tx: self.owned_mutator_tx(),
            wait_group,
            metrics: self.metrics.clone(),
        });
    }

    #[expect(clippy::cognitive_complexity)]
    #[expect(clippy::too_many_lines)]
    #[instrument(
        skip_all,
        parent = &tracing_span,
        level = "debug",
        fields(
            block_root = ?block_root,
        ),
    )]
    fn handle_block(
        &mut self,
        wait_group: W,
        result: Box<Result<BlockAction<P>>>,
        origin: BlockOrigin,
        processing_timings: ProcessingTimings,
        block_root: H256,
        tracing_span: Span,
    ) -> Result<()> {
        match *result {
            Ok(BlockAction::Accept(chain_link, attester_slashing_results)) => {
                let block_root = chain_link.block_root;

                if origin.should_send_gossip_event() {
                    self.event_channels
                        .send_block_gossip_event(chain_link.slot(), block_root);
                }

                let pending_chain_link = PendingChainLink {
                    chain_link,
                    attester_slashing_results,
                    origin,
                    processing_timings,
                };

                self.accept_block(&wait_group, pending_chain_link)?;
            }
            Ok(BlockAction::Ignore(publishable)) => {
                let (gossip_id, sender) = origin.split();

                // `publishable` means the block is already known. Nothing to refetch.
                if publishable {
                    if let Some(gossip_id) = gossip_id {
                        self.send_to_p2p(P2pMessage::Ignore(gossip_id));
                    }
                } else {
                    debug_with_peers!("block ignored: {block_root:?}");

                    self.send_to_p2p(P2pMessage::IgnoreWithReason(
                        gossip_id,
                        MutatorIgnoreReason::BlockIgnored { block_root },
                    ));
                }

                reply_block_validation_result_to_http_api(
                    sender,
                    Ok(ValidationOutcome::Ignore(publishable)),
                );
            }
            Ok(BlockAction::DelayUntilBlobs(block, state)) => {
                let processing_timings = processing_timings.delayed();

                let pending_block = PendingBlock {
                    block,
                    origin,
                    processing_timings,
                    tracing_span,
                };

                if pending_block.block.item.phase().is_peerdas_activated() {
                    let block_data_column_availability = self.block_data_column_availability(
                        &pending_block.block.item,
                        self.delayed_until_state
                            .get(&(block_root, state.slot()))
                            .iter()
                            .flat_map(|delayed| delayed.data_column_sidecars.iter())
                            .map(|pending| pending.data_column_sidecar.as_ref()),
                    );

                    debug_with_peers!(
                        "availability for block: {:?} with origin: {:?} at slot: {}: {block_data_column_availability:?}",
                        pending_block.block.item.message().hash_tree_root(),
                        pending_block.origin,
                        pending_block.block.item.message().slot(),
                    );

                    match block_data_column_availability {
                        BlockDataColumnAvailability::Complete => {
                            self.retry_block(wait_group, pending_block);
                        }
                        BlockDataColumnAvailability::AnyPending => {
                            self.delay_block_until_blobs(block_root, pending_block);

                            self.take_delayed_until_state(block_root, state.slot())
                                .unwrap_or_default()
                                .data_column_sidecars
                                .into_iter()
                                .for_each(|pending_data_column| {
                                    self.retry_data_column_sidecar(
                                        wait_group.clone(),
                                        pending_data_column,
                                        Some(state.clone_arc()),
                                    );
                                });
                        }
                        BlockDataColumnAvailability::CompleteWithReconstruction {
                            import_block,
                        } => {
                            if let Some(gossip_id) = pending_block.origin.gossip_id() {
                                self.send_to_p2p(P2pMessage::Accept(gossip_id));
                            }

                            let missing_indices = self
                                .store
                                .indices_of_missing_data_columns(&pending_block.block.item);

                            if missing_indices.is_empty() {
                                self.retry_block(wait_group, pending_block);
                            } else {
                                // TODO(peerdas-fulu): NEED REVIEW! if block proposed by itself, therefore all sampling
                                // columns should be arrived soon or later, so no need to trigger reconstruction.
                                if !matches!(pending_block.origin, BlockOrigin::Own)
                                    && !self.store.is_sidecars_construction_started(&block_root)
                                {
                                    let slot = pending_block.block.item.message().slot();

                                    self.store
                                        .mark_sidecar_construction_started(block_root, slot);

                                    if import_block {
                                        for index in missing_indices {
                                            self.mark_sidecar_as_being_reconstructed(
                                                DataColumnIdentifier { block_root, index },
                                                slot,
                                            );
                                        }
                                    }

                                    self.send_to_pool(PoolMessage::ReconstructDataColumns {
                                        wait_group: wait_group.clone(),
                                        block_root,
                                        block: pending_block.block.item.clone_arc(),
                                        slot: pending_block.block.item.message().slot(),
                                        is_from_requested: pending_block.origin.is_requested(),
                                    })
                                }

                                if import_block {
                                    self.retry_block(wait_group, pending_block);
                                } else {
                                    self.delay_block_until_blobs(block_root, pending_block);
                                }
                            }
                        }
                        BlockDataColumnAvailability::Missing(missing_column_indices) => {
                            debug_with_peers!(
                                "block delayed until sufficient data column sidecars are available \
                                 (missing columns: {missing_column_indices:?}, pending block root: {block_root:?})",
                            );

                            if let Some(gossip_id) = pending_block.origin.gossip_id() {
                                self.send_to_p2p(P2pMessage::Accept(gossip_id));
                            }

                            let pending_block = reply_delayed_block_validation_result(
                                pending_block,
                                Ok(ValidationOutcome::Ignore(false)),
                            );

                            if self.store.is_forward_synced()
                                && !self.store.has_requested_blobs_from_el(&block_root)
                                && !self.store.is_sidecars_construction_started(&block_root)
                            {
                                self.store_mut().mark_requested_blobs_from_el(
                                    block_root,
                                    pending_block.block.item.message().slot(),
                                );
                                self.update_store_snapshot();

                                let data_column_identifiers = missing_column_indices
                                    .into_iter()
                                    .map(|index| DataColumnIdentifier { block_root, index })
                                    .collect_vec();

                                self.request_blobs_from_execution_engine(
                                    EngineGetBlobsV2Params {
                                        block_or_sidecar: pending_block
                                            .block
                                            .item
                                            .clone_arc()
                                            .into(),
                                        data_column_identifiers,
                                    }
                                    .into(),
                                );
                            }

                            self.delay_block_until_blobs(block_root, pending_block);
                        }
                        BlockDataColumnAvailability::Irrelevant => {
                            unreachable!("block without blobs should not be delayed until blobs")
                        }
                    }
                } else {
                    let block_blob_availability = self.block_blob_availability(
                        &pending_block.block.item,
                        self.delayed_until_state
                            .get(&(block_root, state.slot()))
                            .iter()
                            .flat_map(|delayed| delayed.blob_sidecars.iter())
                            .map(|pending_blob_sidecar| pending_blob_sidecar.blob_sidecar.as_ref()),
                    );

                    match block_blob_availability {
                        BlockBlobAvailability::Complete => {
                            self.retry_block(wait_group, pending_block);
                        }
                        BlockBlobAvailability::CompleteWithPending => {
                            self.delay_block_until_blobs(block_root, pending_block);

                            self.take_delayed_until_state(block_root, state.slot())
                                .unwrap_or_default()
                                .blob_sidecars
                                .into_iter()
                                .for_each(|pending_blob| {
                                    self.retry_blob_sidecar(
                                        wait_group.clone(),
                                        pending_blob,
                                        Some(state.clone_arc()),
                                    );
                                });
                        }
                        BlockBlobAvailability::Missing(missing_blob_indices) => {
                            debug_with_peers!("block delayed until blobs: {block_root:?}");
                            trace_with_peers!("block delayed until blobs: {pending_block:?}");

                            if let Some(gossip_id) = pending_block.origin.gossip_id() {
                                self.send_to_p2p(P2pMessage::Accept(gossip_id));
                            }

                            let pending_block = reply_delayed_block_validation_result(
                                pending_block,
                                Ok(ValidationOutcome::Ignore(false)),
                            );

                            let blob_identifiers = missing_blob_indices
                                .into_iter()
                                .map(|index| BlobIdentifier { block_root, index })
                                .collect_vec();

                            let peer_id = pending_block.origin.peer_id();

                            self.request_blobs_from_execution_engine(
                                EngineGetBlobsV1Params {
                                    block: pending_block.block.item.clone_arc(),
                                    blob_identifiers,
                                    peer_id,
                                }
                                .into(),
                            );

                            self.delay_block_until_blobs(block_root, pending_block);
                        }
                        BlockBlobAvailability::Irrelevant => {
                            unreachable!("block without blobs should not be delayed until blobs")
                        }
                    }
                }
            }
            Ok(BlockAction::DelayUntilParent(block)) => {
                let processing_timings = processing_timings.delayed();
                let parent_root = block.item.message().parent_root();

                let pending_block = PendingBlock {
                    block,
                    origin,
                    processing_timings,
                    tracing_span,
                };

                if self.store.contains_block(parent_root) {
                    self.retry_block(wait_group, pending_block);
                } else {
                    let pending_block = reply_delayed_block_validation_result(
                        pending_block,
                        Ok(ValidationOutcome::Ignore(false)),
                    );

                    let peer_id = pending_block.origin.peer_id();

                    // Spec test runners queue early blocks and redeliver them later.
                    // Parking them here too would import them in a different order.
                    // The order decides which block attestations count as from-block.
                    if matches!(pending_block.origin, BlockOrigin::Test(_)) {
                        self.send_to_p2p(P2pMessage::BlockNeeded(parent_root, peer_id));
                        debug_with_peers!("test block with unknown parent dropped: {block_root:?}");
                        return Ok(());
                    }

                    trace_with_peers!("attempting to delay block until parent: {pending_block:?}");

                    let gossip_id = pending_block.origin.gossip_id_ref().cloned();

                    match self.try_delay_block_until_parent(pending_block) {
                        Ok(evicted) => {
                            debug_with_peers!("block delayed until parent: {block_root:?}");

                            // Sync forgets the evicted root.
                            // Do that first, in case it is the root requested below.
                            if let Some((evicted, evicted_root)) = evicted {
                                debug_with_peers!(
                                    "block delayed until parent evicted: {evicted_root:?}"
                                );

                                self.send_to_p2p(P2pMessage::IgnoreWithReason(
                                    evicted.origin.gossip_id(),
                                    MutatorIgnoreReason::BlockQueueFull {
                                        block_root: evicted_root,
                                    },
                                ));
                            }

                            // Request the parent only for parked blocks.
                            // A peer could otherwise make us look up any number of made-up roots.
                            self.send_to_p2p(P2pMessage::BlockNeeded(parent_root, peer_id));

                            if let Some(gossip_id) = gossip_id {
                                self.send_to_p2p(P2pMessage::GossipBlockDelayed(gossip_id));
                            }
                        }
                        Err(error) => {
                            debug_with_peers!(
                                "unable to delay block until parent: {block_root:?} {error:?}"
                            );

                            self.send_to_p2p(P2pMessage::IgnoreWithReason(
                                gossip_id,
                                MutatorIgnoreReason::BlockQueueFull { block_root },
                            ));
                        }
                    }
                }
            }
            Ok(BlockAction::DelayUntilPayload(block)) => {
                let processing_timings = processing_timings.delayed();
                let parent_root = block.item.message().parent_root();

                let pending_block = PendingBlock {
                    block,
                    origin,
                    processing_timings,
                    tracing_span,
                };

                if self.store.is_payload_verified(parent_root) {
                    self.retry_block(wait_group, pending_block);
                } else {
                    let pending_block = reply_delayed_block_validation_result(
                        pending_block,
                        Ok(ValidationOutcome::Ignore(false)),
                    );

                    debug_with_peers!("block delayed until parent payload: {block_root:?}");
                    trace_with_peers!("block delayed until parent payload: {pending_block:?}");

                    let peer_id = pending_block.origin.peer_id();

                    self.send_to_p2p(P2pMessage::PayloadEnvelopeNeeded(parent_root, peer_id));

                    let gossip_id = pending_block.origin.gossip_id_ref().cloned();

                    self.delay_block_until_payload_envelope(parent_root, pending_block);

                    if let Some(gossip_id) = gossip_id {
                        self.send_to_p2p(P2pMessage::GossipBlockDelayed(gossip_id));
                    }
                }
            }
            Ok(BlockAction::DelayUntilSlot(block)) => {
                let processing_timings = processing_timings.delayed();
                let slot = block.item.message().slot();

                let pending_block = PendingBlock {
                    block,
                    origin,
                    processing_timings,
                    tracing_span,
                };

                if slot <= self.store.slot() {
                    self.retry_block(wait_group, pending_block);
                } else if matches!(pending_block.origin, BlockOrigin::Test(_)) {
                    // Spec test runners drop blocks from future slots.
                    // They redeliver them explicitly once the slot arrives.
                    // Delaying here would import blocks the runner never does.
                    debug_with_peers!("test block from future slot dropped: {block_root:?}");
                } else {
                    let pending_block = reply_delayed_block_validation_result(
                        pending_block,
                        Ok(ValidationOutcome::Ignore(false)),
                    );

                    let gossip_id = pending_block.origin.gossip_id_ref().cloned();

                    if let Err(error) = self.try_delay_block_until_slot(pending_block) {
                        debug_with_peers!("failed to delay block until slot: {error}");

                        self.send_to_p2p(P2pMessage::IgnoreWithReason(
                            gossip_id,
                            MutatorIgnoreReason::BlockQueueFull { block_root },
                        ));
                    } else {
                        debug_with_peers!("block delayed until slot: {block_root:?}");
                        trace_with_peers!("block delayed until slot");

                        // `delayed_until_slot` has its own cap.
                        // Holding a gossip limit place until the slot would let future blocks
                        // crowd out blocks of the current slot.
                        if let Some(gossip_id) = gossip_id {
                            self.send_to_p2p(P2pMessage::GossipBlockDelayed(gossip_id));
                        }
                    }
                }
            }
            Ok(BlockAction::WaitForJustifiedState(
                chain_link,
                attester_slashing_results,
                checkpoint,
            )) => {
                let processing_timings = processing_timings.delayed();
                let pending_chain_link = PendingChainLink {
                    chain_link,
                    attester_slashing_results,
                    origin,
                    processing_timings,
                };

                if self.store.contains_checkpoint_state(checkpoint) {
                    self.accept_block(&wait_group, pending_chain_link)?;
                } else {
                    self.wait_for_checkpoint_state(&wait_group, pending_chain_link, checkpoint);
                }
            }
            Err(error) => self.reject_block(error, block_root, origin),
        }

        Ok(())
    }

    #[expect(clippy::too_many_lines)]
    fn accept_aggregate_and_proof(
        &mut self,
        wait_group: &W,
        verify_result: VerifyAggregateAndProofResult<P>,
    ) -> Option<ValidAttestation> {
        let VerifyAggregateAndProofResult { result, origin } = verify_result;

        match result {
            Ok(AggregateAndProofAction::Accept {
                aggregate_and_proof,
                attesting_indices,
            }) => {
                if let Some(metrics) = self.metrics.as_ref() {
                    metrics.register_mutator_aggregate_and_proof(&["accepted"]);
                }

                trace_with_peers!(
                    "aggregate and proof accepted \
                     (aggregate_and_proof: {aggregate_and_proof:?}, origin: {origin:?})",
                );

                if origin.send_to_validator() {
                    let attestation = Arc::new(aggregate_and_proof.message().aggregate());

                    self.send_to_validator(ValidatorMessage::ValidAttestation(
                        wait_group.clone(),
                        attestation,
                    ));
                }

                let message = aggregate_and_proof.message();
                let aggregate = message.aggregate();

                self.store.observe_gossip_aggregator(
                    message.aggregator_index(),
                    aggregate.data().target.epoch,
                );

                // Aggregates validated concurrently are not observed until they reach the mutator.
                let is_subset_aggregate = self.store.is_gossip_aggregate_subset_known(&aggregate);

                self.store.observe_gossip_aggregate(&aggregate);

                let (gossip_id, sender) = origin.split();

                if let Some(gossip_id) = gossip_id {
                    if is_subset_aggregate {
                        self.send_to_p2p(P2pMessage::Ignore(gossip_id));
                    } else {
                        self.send_to_p2p(P2pMessage::Accept(gossip_id));
                    }
                }

                reply_to_http_api(sender, Ok(ValidationOutcome::Accept));

                let valid_attestation = ValidAttestation {
                    data: aggregate_and_proof.message().aggregate().data(),
                    attesting_indices,
                    is_from_block: false,
                };

                return Some(valid_attestation);
            }
            Ok(AggregateAndProofAction::Ignore) => {
                if let Some(metrics) = self.metrics.as_ref() {
                    metrics.register_mutator_aggregate_and_proof(&["ignored"]);
                }

                let (gossip_id, sender) = origin.split();

                if let Some(gossip_id) = gossip_id {
                    self.send_to_p2p(P2pMessage::Ignore(gossip_id));
                }

                reply_to_http_api(sender, Ok(ValidationOutcome::Ignore(false)));
            }
            Ok(AggregateAndProofAction::DelayUntilBlock(aggregate_and_proof, block_root)) => {
                if let Some(metrics) = self.metrics.as_ref() {
                    metrics.register_mutator_aggregate_and_proof(&["delayed_until_block"]);
                }

                let pending_aggregate_and_proof = PendingAggregateAndProof {
                    aggregate_and_proof,
                    origin,
                };

                self.delay_aggregate_and_proof_until_block(
                    wait_group,
                    pending_aggregate_and_proof,
                    block_root,
                );
            }
            Ok(AggregateAndProofAction::DelayUntilPayload(aggregate_and_proof, block_root)) => {
                if let Some(metrics) = self.metrics.as_ref() {
                    metrics.register_mutator_aggregate_and_proof(&["delayed_until_payload"]);
                }

                let pending_aggregate_and_proof = PendingAggregateAndProof {
                    aggregate_and_proof,
                    origin,
                };

                if self.store.is_payload_verified(block_root) {
                    self.retry_aggregate_and_proof(wait_group.clone(), pending_aggregate_and_proof);
                } else {
                    let peer_id = pending_aggregate_and_proof
                        .origin
                        .gossip_id_ref()
                        .map(|gossip_id| gossip_id.source);
                    self.send_to_p2p(P2pMessage::PayloadEnvelopeNeeded(block_root, peer_id));

                    self.delayed_until_envelope
                        .entry(block_root)
                        .or_default()
                        .aggregates
                        .push(pending_aggregate_and_proof);
                }
            }
            Ok(AggregateAndProofAction::DelayUntilSlot(aggregate_and_proof)) => {
                if let Some(metrics) = self.metrics.as_ref() {
                    metrics.register_mutator_aggregate_and_proof(&["delayed_until_slot"]);
                }

                let pending_aggregate_and_proof = PendingAggregateAndProof {
                    aggregate_and_proof,
                    origin,
                };

                self.delay_aggregate_and_proof_until_slot(wait_group, pending_aggregate_and_proof);
            }
            Ok(AggregateAndProofAction::WaitForTargetState(aggregate_and_proof)) => {
                if let Some(metrics) = self.metrics.as_ref() {
                    metrics.register_mutator_aggregate_and_proof(&["delayed_until_state"]);
                }

                let checkpoint = aggregate_and_proof.message().aggregate().data().target;

                let pending_aggregate_and_proof = PendingAggregateAndProof {
                    aggregate_and_proof,
                    origin,
                };

                if self.store.contains_checkpoint_state(checkpoint) {
                    self.retry_aggregate_and_proof(wait_group.clone(), pending_aggregate_and_proof);
                } else {
                    let waiting = self
                        .waiting_for_checkpoint_states
                        .entry(checkpoint)
                        .or_default();

                    let new = waiting.is_empty();

                    waiting.aggregates.push(pending_aggregate_and_proof);

                    if new {
                        self.spawn_checkpoint_state_task(wait_group.clone(), checkpoint);
                    }
                }
            }
            Err(error) => {
                if let Some(metrics) = self.metrics.as_ref() {
                    metrics.register_mutator_aggregate_and_proof(&["rejected"]);
                }

                let downcasted_error = error.downcast_ref::<Error<P>>();

                if matches!(
                    downcasted_error,
                    Some(Error::AggregatorNotInCommittee { .. }),
                ) || matches!(downcasted_error, Some(Error::ValidatorNotAggregator { .. }))
                {
                    debug_with_peers!(
                        "aggregate and proof rejected (error: {error}, origin: {origin:?})"
                    );
                } else {
                    warn_with_peers!(
                        "aggregate and proof rejected (error: {error}, origin: {origin:?})"
                    );
                }

                let (gossip_id, sender) = origin.split();

                if gossip_id.is_some() {
                    self.send_to_p2p(P2pMessage::Reject(
                        gossip_id,
                        MutatorRejectionReason::InvalidAggregateAndProof,
                    ));
                }

                reply_to_http_api(sender, Err(error));
            }
        }

        None
    }

    fn handle_aggregate_and_proof(
        &mut self,
        wait_group: &W,
        verify_result: VerifyAggregateAndProofResult<P>,
    ) -> Result<()> {
        let accepted = self
            .accept_aggregate_and_proof(wait_group, verify_result)
            .into_iter()
            .collect_vec();

        self.apply_attestations(wait_group, accepted, ReorgSource::AggregateAndProof)
    }

    fn handle_aggregate_and_proof_batch(
        &mut self,
        wait_group: &W,
        results: Vec<VerifyAggregateAndProofResult<P>>,
    ) -> Result<()> {
        let mut accepted = Vec::with_capacity(results.len());

        for result in results {
            if let Some(valid_attestation) = self.accept_aggregate_and_proof(wait_group, result) {
                accepted.push(valid_attestation);
            }
        }

        self.apply_attestations(wait_group, accepted, ReorgSource::AggregateAndProof)
    }

    #[expect(clippy::too_many_lines)]
    fn accept_attestation(
        &mut self,
        wait_group: &W,
        result: VerifyAttestationResult<P>,
    ) -> Option<ValidAttestation> {
        match result {
            Ok(AttestationAction::Accept {
                attestation,
                attesting_indices,
            }) => {
                if let Some(metrics) = self.metrics.as_ref() {
                    metrics.register_mutator_attestation(&["accepted"]);
                }

                trace_with_peers!("attestation accepted (attestation: {attestation:?})");

                if attestation.origin.should_generate_event() {
                    if let Attestation::Single(single_attestation) = attestation.item.as_ref() {
                        self.event_channels
                            .send_single_attestation_event(*single_attestation);
                    } else {
                        self.event_channels
                            .send_attestation_event(attestation.item.clone_arc());
                    }
                }

                if attestation.origin.send_to_validator() {
                    let attestation = attestation.item.clone_arc();

                    self.send_to_validator(ValidatorMessage::ValidAttestation(
                        wait_group.clone(),
                        attestation,
                    ));
                }

                let is_from_block = attestation.origin.is_from_block();
                let is_singular = attestation.origin.must_be_singular();

                let AttestationItem {
                    item: attestation,
                    origin,
                    ..
                } = attestation;

                let (gossip_id, sender) = origin.split();

                if let Some(gossip_id) = gossip_id {
                    self.send_to_p2p(P2pMessage::Accept(gossip_id));
                }

                reply_to_http_api(sender, Ok(ValidationOutcome::Accept));

                let valid_attestation = ValidAttestation {
                    data: attestation.data(),
                    attesting_indices,
                    is_from_block,
                };

                if is_singular {
                    let target_epoch = valid_attestation.data.target.epoch;

                    for &validator_index in &valid_attestation.attesting_indices {
                        self.store
                            .observe_gossip_attester(validator_index, target_epoch);
                    }
                }

                return Some(valid_attestation);
            }
            Ok(AttestationAction::Ignore(attestation)) => {
                if let Some(metrics) = self.metrics.as_ref() {
                    metrics.register_mutator_attestation(&["ignored"]);
                }

                let (gossip_id, sender) = attestation.origin.split();

                if let Some(gossip_id) = gossip_id {
                    self.send_to_p2p(P2pMessage::Ignore(gossip_id));
                }

                reply_to_http_api(sender, Ok(ValidationOutcome::Ignore(false)));
            }
            Ok(AttestationAction::DelayUntilBlock(attestation, block_root)) => {
                if let Some(metrics) = self.metrics.as_ref() {
                    metrics.register_mutator_attestation(&["delayed_until_block"]);
                }

                self.delay_attestation_until_block(wait_group, attestation, block_root);
            }
            Ok(AttestationAction::DelayUntilPayload(attestation, block_root)) => {
                // Spec test runners drop attestations for payloads that aren't verified yet.
                // Unlike early messages, they never redeliver them.
                // Applying them once the payload arrives would count votes the runner never does.
                if matches!(attestation.origin, AttestationOrigin::Test(_)) {
                    debug_with_peers!("test attestation for unverified payload dropped");
                    return None;
                }

                if let Some(metrics) = self.metrics.as_ref() {
                    metrics.register_mutator_attestation(&["delayed_until_payload"]);
                }

                self.delay_attestation_until_payload(wait_group, attestation, block_root);
            }
            Ok(AttestationAction::DelayUntilSlot(attestation)) => {
                if let Some(metrics) = self.metrics.as_ref() {
                    metrics.register_mutator_attestation(&["delayed_until_slot"]);
                }

                self.delay_attestation_until_slot(wait_group, attestation);
            }
            Ok(AttestationAction::WaitForTargetState(attestation)) => {
                if let Some(metrics) = self.metrics.as_ref() {
                    metrics.register_mutator_attestation(&["delayed_until_state"]);
                }

                let checkpoint = attestation.data().target;

                if self.store.contains_checkpoint_state(checkpoint) {
                    self.retry_attestation(wait_group.clone(), attestation);
                } else {
                    let waiting = self
                        .waiting_for_checkpoint_states
                        .entry(checkpoint)
                        .or_default();

                    let new = waiting.is_empty();

                    waiting.attestations.push(attestation);

                    if new {
                        self.spawn_checkpoint_state_task(wait_group.clone(), checkpoint);
                    }
                }
            }
            Err(error) => {
                if let Some(metrics) = self.metrics.as_ref() {
                    metrics.register_mutator_attestation(&["rejected"]);
                }

                let source = error.to_string();
                warn_with_peers!("attestation rejected (error: {error:?})");

                let attestation = error.attestation();
                let (gossip_id, sender) = attestation.origin.split();

                if gossip_id.is_some() {
                    self.send_to_p2p(P2pMessage::Reject(
                        gossip_id,
                        MutatorRejectionReason::InvalidAttestation,
                    ));
                }

                reply_to_http_api(sender, Err(anyhow!(source)));
            }
        }

        None
    }

    fn handle_attestation(
        &mut self,
        wait_group: &W,
        result: VerifyAttestationResult<P>,
    ) -> Result<()> {
        let accepted = self
            .accept_attestation(wait_group, result)
            .into_iter()
            .collect_vec();

        self.apply_attestations(wait_group, accepted, ReorgSource::Attestation)
    }

    fn handle_attestation_batch(
        &mut self,
        wait_group: &W,
        results: Vec<VerifyAttestationResult<P>>,
    ) -> Result<()> {
        let mut accepted = Vec::with_capacity(results.len());

        for result in results {
            if let Some(valid_attestation) = self.accept_attestation(wait_group, result) {
                accepted.push(valid_attestation);
            }
        }

        self.apply_attestations(wait_group, accepted, ReorgSource::Attestation)
    }

    fn handle_block_attestations(
        &mut self,
        wait_group: &W,
        from_test_block: bool,
        results: Vec<
            Result<AttestationAction<P, GossipId>, AttestationValidationError<P, GossipId>>,
        >,
    ) -> Result<()> {
        let accepted = results
            .into_iter()
            .filter_map(|result| match result {
                Ok(AttestationAction::Accept {
                    attestation,
                    attesting_indices,
                }) => Some(ValidAttestation {
                    data: attestation.data(),
                    attesting_indices,
                    is_from_block: true,
                }),
                Ok(AttestationAction::Ignore(_)) => None,
                Ok(AttestationAction::DelayUntilBlock(mut attestation, block_root)) => {
                    // Spec test runners retry these as plain attestations.
                    // They lose the from-block exemption from the target epoch check.
                    // Old ones are then dropped instead of counted.
                    if from_test_block {
                        attestation.origin = AttestationOrigin::Test(BlsSetting::Ignored);
                    }

                    self.delay_attestation_until_block(wait_group, attestation, block_root);
                    None
                }
                Ok(AttestationAction::DelayUntilPayload(attestation, block_root)) => {
                    // Spec test runners drop full votes from blocks for unverified payloads.
                    // Delaying and later processing them would count votes the runner never does.
                    if !from_test_block {
                        self.delay_attestation_until_payload(wait_group, attestation, block_root);
                    }

                    None
                }
                Ok(AttestationAction::DelayUntilSlot(attestation)) => {
                    self.delay_attestation_until_slot(wait_group, attestation);
                    None
                }
                Ok(AttestationAction::WaitForTargetState(pending_attestation)) => {
                    let checkpoint = pending_attestation.data().target;

                    if self.store.contains_checkpoint_state(checkpoint) {
                        self.retry_attestation(wait_group.clone(), pending_attestation)
                    } else {
                        let waiting = self
                            .waiting_for_checkpoint_states
                            .entry(checkpoint)
                            .or_default();

                        let new = waiting.is_empty();

                        waiting.attestations.push(pending_attestation);

                        if new {
                            self.spawn_checkpoint_state_task(wait_group.clone(), checkpoint);
                        }
                    }

                    None
                }
                Err(error) => {
                    warn_with_peers!("block attestation rejected (error: {error})");
                    None
                }
            })
            .collect_vec();

        self.apply_attestations(wait_group, accepted, ReorgSource::BlockAttestation)
    }

    fn handle_block_payload_attestations(
        &mut self,
        wait_group: &W,
        results: Vec<VerifyPayloadAttestationResult<P>>,
    ) {
        let accepted = results
            .into_iter()
            .filter_map(|result| match result {
                Ok(PayloadAttestationAction::Accept {
                    payload_attestation,
                    attesting_indices_positions,
                }) => Some(ValidPayloadAttestation {
                    data: payload_attestation.data(),
                    attesting_indices_positions,
                    is_from_block: true,
                }),
                Ok(PayloadAttestationAction::Ignore(_)) => None,
                Ok(PayloadAttestationAction::DelayUntilBlock(payload_attestation, block_root)) => {
                    self.delay_payload_attestation_until_block(
                        wait_group,
                        payload_attestation,
                        block_root,
                        false,
                    );
                    None
                }
                Err(error) => {
                    warn_with_peers!("block payload attestation rejected (error: {error})");
                    None
                }
            })
            .collect_vec();

        self.apply_payload_attestations(wait_group, accepted);
    }

    // Attestations are applied in bulk because every call to `Store::apply_attestation_batch`
    // propagates balance differences and recomputes the head across the whole unfinalized chain.
    // That work is proportional to the number of unfinalized blocks, so doing it once per
    // attestation instead of once per batch is what makes the mutator fall behind when finality
    // is delayed.
    fn apply_attestations(
        &mut self,
        wait_group: &W,
        valid_attestations: Vec<ValidAttestation>,
        reorg_source: ReorgSource,
    ) -> Result<()> {
        if valid_attestations.is_empty() {
            return Ok(());
        }

        let old_head_root = self.store.head().block_root;
        let head_was_optimistic = self.store.head_node_payload_status().is_optimistic();

        let old_head = self
            .store_mut()
            .apply_attestation_batch(valid_attestations)?;

        self.update_store_snapshot();

        if let Some(old_head) = old_head {
            self.notify_about_reorganization(wait_group.clone(), &old_head, reorg_source);

            self.spawn_preprocess_head_state_for_next_slot_task();
        } else {
            self.send_head_events_if_head_node_became_valid(old_head_root, head_was_optimistic);
        }

        Ok(())
    }

    fn apply_payload_attestations(
        &mut self,
        wait_group: &W,
        valid_payload_attestations: Vec<ValidPayloadAttestation>,
    ) {
        if valid_payload_attestations.is_empty() {
            return;
        }

        let old_head_root = self.store.head().block_root;
        let head_was_optimistic = self.store.head_node_payload_status().is_optimistic();

        let old_head = self
            .store_mut()
            .apply_payload_attestation_batch(valid_payload_attestations);

        self.update_store_snapshot();

        if let Some(old_head) = old_head {
            self.notify_about_reorganization(
                wait_group.clone(),
                &old_head,
                ReorgSource::PayloadAttestation,
            );

            self.spawn_preprocess_head_state_for_next_slot_task();
        } else {
            self.send_head_events_if_head_node_became_valid(old_head_root, head_was_optimistic);
        }
    }

    fn handle_attester_slashing(
        &mut self,
        wait_group: &W,
        result: Result<Vec<ValidatorIndex>>,
        origin: AttesterSlashingOrigin,
    ) -> Result<()> {
        match result {
            Ok(slashable_indices) => {
                let old_head_root = self.store.head().block_root;
                let head_was_optimistic = self.store.head_node_payload_status().is_optimistic();

                let old_head = self
                    .store_mut()
                    .apply_attester_slashing(slashable_indices)?;

                self.update_store_snapshot();

                if let Some(old_head) = old_head {
                    self.notify_about_reorganization(
                        wait_group.clone(),
                        &old_head,
                        ReorgSource::AttesterSlashing,
                    );

                    self.spawn_preprocess_head_state_for_next_slot_task();
                } else {
                    self.send_head_events_if_head_node_became_valid(
                        old_head_root,
                        head_was_optimistic,
                    );
                }
            }
            Err(error) => {
                debug_with_peers!("attester slashing rejected (error: {error}, origin: {origin:?})")
            }
        }

        Ok(())
    }

    #[expect(clippy::too_many_lines)]
    fn handle_blob_sidecar(
        &mut self,
        wait_group: W,
        result: Result<BlobSidecarAction<P>>,
        origin: BlobSidecarOrigin,
        blob_identifier: BlobIdentifier,
        block_seen: bool,
        submission_time: Instant,
    ) {
        match result {
            Ok(BlobSidecarAction::Accept(blob_sidecar)) => {
                let (gossip_id, sender) = origin.split();

                if let Some(gossip_id) = gossip_id {
                    self.send_to_p2p(P2pMessage::Accept(gossip_id));
                }

                reply_to_http_api(sender, Ok(ValidationOutcome::Accept));

                self.accept_blob_sidecar(&wait_group, &blob_sidecar);
            }
            Ok(BlobSidecarAction::Ignore(publishable)) => {
                let (gossip_id, sender) = origin.split();

                if let Some(gossip_id) = gossip_id {
                    self.send_to_p2p(P2pMessage::Ignore(gossip_id));
                }

                reply_to_http_api(sender, Ok(ValidationOutcome::Ignore(publishable)));
            }
            Ok(BlobSidecarAction::DelayUntilState(blob_sidecar, block_root)) => {
                let slot = blob_sidecar.signed_block_header.message.slot;

                let pending_blob_sidecar = PendingBlobSidecar {
                    blob_sidecar,
                    block_seen,
                    origin,
                    submission_time,
                };

                if let Some(state) =
                    self.state_cache
                        .existing_state_at_slot(&self.store, block_root, slot)
                {
                    self.retry_blob_sidecar(wait_group, pending_blob_sidecar, Some(state));
                } else {
                    debug_with_peers!(
                        "blob sidecar delayed until state at same slot is ready \
                         (block_root: {block_root:?}, slot: {slot})",
                    );
                    trace_with_peers!(
                        "blob sidecar delayed until state at same slot is ready \
                         (blob_sidecar: {:?}, block_root: {block_root:?}, slot: {slot})",
                        pending_blob_sidecar.blob_sidecar,
                    );

                    let peer_id = pending_blob_sidecar.origin.peer_id();

                    let pending_blob_sidecar = reply_delayed_blob_sidecar_validation_result(
                        pending_blob_sidecar,
                        Ok(ValidationOutcome::Ignore(false)),
                    );

                    self.delay_blob_sidecar_until_state(pending_blob_sidecar, block_root);

                    // During block validation the necessary beacon state should have been built
                    // and stored in state cache despite block being delayed due to incomplete data availability.
                    // If there is a delayed until blobs block and no corresponding state in state cache,
                    // it means cache got pruned and it needs to rebuild necessary beacon state.
                    if let Some(delayed_block) = self.take_delayed_until_blobs(block_root) {
                        self.retry_block(wait_group, delayed_block);
                    } else {
                        self.send_to_p2p(P2pMessage::BlockNeeded(block_root, peer_id));
                    }
                }
            }
            Ok(BlobSidecarAction::DelayUntilParent(blob_sidecar)) => {
                let parent_root = blob_sidecar.signed_block_header.message.parent_root;

                let pending_blob_sidecar = PendingBlobSidecar {
                    blob_sidecar,
                    block_seen,
                    origin,
                    submission_time,
                };

                if self.store.contains_block(parent_root) {
                    self.retry_blob_sidecar(wait_group, pending_blob_sidecar, None);
                } else {
                    let peer_id = pending_blob_sidecar.origin.peer_id();

                    self.send_to_p2p(P2pMessage::BlockNeeded(parent_root, peer_id));

                    let pending_blob_sidecar = reply_delayed_blob_sidecar_validation_result(
                        pending_blob_sidecar,
                        Ok(ValidationOutcome::Ignore(false)),
                    );

                    let gossip_id = pending_blob_sidecar.origin.gossip_id_ref().cloned();

                    if let Err(error) =
                        self.try_delay_blob_sidecar_until_parent(pending_blob_sidecar)
                    {
                        debug_with_peers!(
                            "unable to delay blob sidecar until block parent: {parent_root:?} \
                            (identifier: {blob_identifier:?}) {error:?}"
                        );

                        self.send_to_p2p(P2pMessage::IgnoreWithReason(
                            gossip_id,
                            MutatorIgnoreReason::BlobQueueFull { blob_identifier },
                        ));
                    } else {
                        debug_with_peers!(
                            "blob sidecar delayed until block parent: {parent_root:?}"
                        );
                    }
                }
            }
            Ok(BlobSidecarAction::DelayUntilSlot(blob_sidecar)) => {
                let slot = blob_sidecar.signed_block_header.message.slot;

                let pending_blob_sidecar = PendingBlobSidecar {
                    blob_sidecar,
                    block_seen,
                    origin,
                    submission_time,
                };

                if slot <= self.store.slot() {
                    self.retry_blob_sidecar(wait_group, pending_blob_sidecar, None);
                } else {
                    let pending_blob_sidecar = reply_delayed_blob_sidecar_validation_result(
                        pending_blob_sidecar,
                        Ok(ValidationOutcome::Ignore(false)),
                    );

                    let gossip_id = pending_blob_sidecar.origin.gossip_id_ref().cloned();

                    if let Err(error) = self.try_delay_blob_sidecar_until_slot(pending_blob_sidecar)
                    {
                        debug_with_peers!("failed to delay blob sidecar until slot: {error}");

                        self.send_to_p2p(P2pMessage::IgnoreWithReason(
                            gossip_id,
                            MutatorIgnoreReason::BlobQueueFull { blob_identifier },
                        ));
                    } else {
                        debug_with_peers!("blob sidecar delayed until slot: {slot}");
                    }
                }
            }
            Err(error) => {
                warn_with_peers!("blob sidecar rejected (error: {error}, origin: {origin:?})");

                let (gossip_id, sender) = origin.split();

                self.send_to_p2p(P2pMessage::Reject(
                    gossip_id,
                    MutatorRejectionReason::InvalidBlobSidecar { blob_identifier },
                ));

                reply_to_http_api(sender, Err(error));
            }
        }
    }

    #[expect(clippy::too_many_lines)]
    fn handle_data_column_sidecar(
        &mut self,
        wait_group: W,
        result: Result<DataColumnSidecarAction<P>>,
        origin: DataColumnSidecarOrigin,
        data_column_identifier: DataColumnIdentifier,
        block_seen: bool,
        submission_time: Instant,
    ) {
        match result {
            Ok(DataColumnSidecarAction::Accept(data_column_sidecar)) => {
                if origin.is_from_el() {
                    self.send_to_p2p(P2pMessage::PublishDataColumnSidecar(
                        data_column_sidecar.clone_arc(),
                    ));
                }

                if self
                    .store
                    .accepted_data_column_sidecar(&data_column_sidecar)
                {
                    let (_, sender) = origin.split();

                    reply_to_http_api(sender, Ok(ValidationOutcome::Accept));
                } else {
                    let block_root = data_column_sidecar.beacon_block_root();

                    if self.store.is_forward_synced()
                        && !matches!(
                            origin,
                            DataColumnSidecarOrigin::Own | DataColumnSidecarOrigin::ExecutionLayer
                        )
                        && !self.store.has_requested_blobs_from_el(&block_root)
                        && !self.store.is_sidecars_construction_started(&block_root)
                    {
                        // resolve through the block since post-Gloas sidecar carries no commitments
                        let block_or_sidecar = match self.store.block(block_root) {
                            Some(block) => block.value.clone_arc().into(),
                            None => data_column_sidecar.clone_arc().into(),
                        };

                        self.store_mut()
                            .mark_requested_blobs_from_el(block_root, data_column_sidecar.slot());
                        self.update_store_snapshot();

                        let data_column_identifiers = self
                            .store
                            .sampling_columns()
                            .iter()
                            .map(|index| DataColumnIdentifier {
                                block_root,
                                index: *index,
                            })
                            .collect::<Vec<_>>();

                        self.request_blobs_from_execution_engine(
                            EngineGetBlobsV2Params {
                                block_or_sidecar,
                                data_column_identifiers,
                            }
                            .into(),
                        )
                    }

                    let origin =
                        self.accept_data_column_sidecar(&wait_group, &data_column_sidecar, origin);

                    let (gossip_id, sender) = origin.split();

                    if let Some(gossip_id) = gossip_id {
                        self.send_to_p2p(P2pMessage::Accept(gossip_id));
                    }

                    reply_to_http_api(sender, Ok(ValidationOutcome::Accept));
                }
            }
            Ok(DataColumnSidecarAction::Ignore(publishable)) => {
                debug_with_peers!(
                    "data column sidecar ignored (identifier: {data_column_identifier:?})"
                );

                let (gossip_id, sender) = origin.split();

                if let Some(gossip_id) = gossip_id {
                    self.send_to_p2p(P2pMessage::Ignore(gossip_id));
                }

                reply_to_http_api(sender, Ok(ValidationOutcome::Ignore(publishable)));
            }
            Ok(DataColumnSidecarAction::IgnoreTooFarInFuture) => {
                debug_with_peers!(
                    "data column sidecar ignored: too far in the future \
                    (identifier: {data_column_identifier:?})"
                );

                let (gossip_id, sender) = origin.split();

                self.send_to_p2p(P2pMessage::IgnoreWithReason(
                    gossip_id,
                    MutatorIgnoreReason::DataColumnIgnored {
                        data_column_identifier,
                    },
                ));

                reply_to_http_api(sender, Ok(ValidationOutcome::Ignore(false)));
            }
            Ok(DataColumnSidecarAction::DelayUntilBlock(data_column_sidecar)) => {
                let block_root = data_column_sidecar.beacon_block_root();

                let pending_data_column_sidecar = PendingDataColumnSidecar {
                    data_column_sidecar,
                    block_seen,
                    origin,
                    submission_time,
                };

                if self.store.contains_block(block_root) {
                    self.retry_data_column_sidecar(wait_group, pending_data_column_sidecar, None);
                } else {
                    let peer_id = pending_data_column_sidecar.origin.peer_id();
                    let gossip_id = pending_data_column_sidecar.origin.gossip_id_ref().cloned();

                    self.send_to_p2p(P2pMessage::BlockNeeded(block_root, peer_id));

                    let pending_data_column_sidecar =
                        reply_delayed_data_column_sidecar_validation_result(
                            pending_data_column_sidecar,
                            Ok(ValidationOutcome::Ignore(false)),
                        );

                    if let Err(error) = self.try_delay_data_column_sidecar_until_block(
                        pending_data_column_sidecar,
                        block_root,
                    ) {
                        debug_with_peers!(
                            "failed to delay data column sidecar until block: \
                            (identifier: {data_column_identifier:?}) {error}"
                        );

                        self.send_to_p2p(P2pMessage::IgnoreWithReason(
                            gossip_id,
                            MutatorIgnoreReason::DataColumnQueueFull {
                                data_column_identifier,
                            },
                        ));
                    } else {
                        debug_with_peers!(
                            "data column sidecar delayed until block: {block_root:?}, \
                            identifier: {data_column_identifier:?}",
                        );
                    }
                }
            }
            Ok(DataColumnSidecarAction::DelayUntilState(data_column_sidecar, block_root)) => {
                let slot = data_column_sidecar.slot();

                let pending_data_column_sidecar = PendingDataColumnSidecar {
                    data_column_sidecar,
                    block_seen,
                    origin,
                    submission_time,
                };

                if let Some(state) =
                    self.state_cache
                        .existing_state_at_slot(&self.store, block_root, slot)
                {
                    self.retry_data_column_sidecar(
                        wait_group,
                        pending_data_column_sidecar,
                        Some(state),
                    );
                } else {
                    debug_with_peers!(
                        "data column sidecar delayed until state at same slot is ready \
                        (identifier: {data_column_identifier:?}, slot: {slot})",
                    );

                    let peer_id = pending_data_column_sidecar.origin.peer_id();

                    let pending_data_column_sidecar =
                        reply_delayed_data_column_sidecar_validation_result(
                            pending_data_column_sidecar,
                            Ok(ValidationOutcome::Ignore(false)),
                        );

                    let gossip_id = pending_data_column_sidecar.origin.gossip_id_ref().cloned();

                    let delayed = self.try_delay_data_column_sidecar_until_state(
                        pending_data_column_sidecar,
                        block_root,
                    );

                    if let Err(error) = &delayed {
                        debug_with_peers!(
                            "failed to delay data column sidecar until state: \
                            (identifier: {data_column_identifier:?}) {error}"
                        );

                        self.send_to_p2p(P2pMessage::IgnoreWithReason(
                            gossip_id,
                            MutatorIgnoreReason::DataColumnQueueFull {
                                data_column_identifier,
                            },
                        ));
                    }

                    // During block validation the necessary beacon state should have been built
                    // and stored in state cache despite block being delayed due to incomplete data availability.
                    // If there is a delayed until blobs block and no corresponding state in state cache,
                    // it means cache got pruned and it needs to rebuild necessary beacon state.
                    // That is needed even if this sidecar was refused.
                    if let Some(delayed_block) = self.take_delayed_until_blobs(block_root) {
                        self.retry_block(wait_group, delayed_block);
                    } else if delayed.is_ok() {
                        self.send_to_p2p(P2pMessage::BlockNeeded(block_root, peer_id));
                    }
                }
            }
            Ok(DataColumnSidecarAction::DelayUntilParent(data_column_sidecar)) => {
                // Delay until parent block imported only for Fulu data column sidecar
                let Some(parent_root) = data_column_sidecar
                    .pre_gloas()
                    .map(|sidecar| sidecar.signed_block_header.message.parent_root)
                else {
                    return;
                };

                let pending_data_column_sidecar = PendingDataColumnSidecar {
                    data_column_sidecar,
                    block_seen,
                    origin,
                    submission_time,
                };

                if self.store.contains_block_and_data_available(parent_root) {
                    self.retry_data_column_sidecar(wait_group, pending_data_column_sidecar, None);
                } else {
                    let peer_id = pending_data_column_sidecar.origin.peer_id();
                    let gossip_id = pending_data_column_sidecar.origin.gossip_id_ref().cloned();

                    self.send_to_p2p(P2pMessage::BlockNeeded(parent_root, peer_id));

                    let pending_data_column_sidecar =
                        reply_delayed_data_column_sidecar_validation_result(
                            pending_data_column_sidecar,
                            Ok(ValidationOutcome::Ignore(false)),
                        );

                    if let Err(error) =
                        self.try_delay_data_column_sidecar_until_parent(pending_data_column_sidecar)
                    {
                        debug_with_peers!(
                            "failed to delay data column sidecar until parent: \
                            (identifier: {data_column_identifier:?}) {error}"
                        );

                        self.send_to_p2p(P2pMessage::IgnoreWithReason(
                            gossip_id,
                            MutatorIgnoreReason::DataColumnQueueFull {
                                data_column_identifier,
                            },
                        ));
                    } else {
                        debug_with_peers!(
                            "data column sidecar delayed until block parent: \
                            {parent_root:?}, identifier: {data_column_identifier:?}",
                        );
                    }
                }
            }
            Ok(DataColumnSidecarAction::DelayUntilSlot(data_column_sidecar)) => {
                let slot = data_column_sidecar.slot();

                let pending_data_column_sidecar = PendingDataColumnSidecar {
                    data_column_sidecar,
                    block_seen,
                    origin,
                    submission_time,
                };

                if slot <= self.store.slot() {
                    self.retry_data_column_sidecar(wait_group, pending_data_column_sidecar, None);
                } else {
                    let pending_data_column_sidecar =
                        reply_delayed_data_column_sidecar_validation_result(
                            pending_data_column_sidecar,
                            Ok(ValidationOutcome::Ignore(false)),
                        );

                    let gossip_id = pending_data_column_sidecar.origin.gossip_id_ref().cloned();
                    let data_column_identifier = DataColumnIdentifier::from(
                        pending_data_column_sidecar.data_column_sidecar.as_ref(),
                    );

                    if let Err(error) =
                        self.try_delay_data_column_sidecar_until_slot(pending_data_column_sidecar)
                    {
                        debug_with_peers!(
                            "failed to delay data column sidecar until slot: {error}"
                        );

                        self.send_to_p2p(P2pMessage::IgnoreWithReason(
                            gossip_id,
                            MutatorIgnoreReason::DataColumnQueueFull {
                                data_column_identifier,
                            },
                        ));
                    } else {
                        debug_with_peers!("data column sidecar delayed until slot: {slot}");
                    }
                }
            }
            Err(error) => {
                warn_with_peers!(
                    "data column sidecar rejected (error: {error}, origin: {origin:?})"
                );

                let (gossip_id, sender) = origin.split();

                self.send_to_p2p(P2pMessage::Reject(
                    gossip_id,
                    MutatorRejectionReason::InvalidDataColumnSidecar {
                        data_column_identifier,
                    },
                ));

                reply_to_http_api(sender, Err(error));
            }
        }
    }

    #[expect(clippy::too_many_lines)]
    #[expect(clippy::too_many_arguments)]
    fn handle_execution_payload_envelope(
        &mut self,
        wait_group: W,
        result: Result<
            ExecutionPayloadEnvelopeAction<P, impl traits::SignedExecutionPayloadEnvelope<P>>,
        >,
        origin: ExecutionPayloadEnvelopeOrigin,
        gossip_outcome_reported: bool,
        payload_envelope_identifier: PayloadEnvelopeIdentifier,
        seen_before_deadline: bool,
        processing_timings: ProcessingTimings,
        tracing_span: Span,
    ) {
        match result {
            Ok(ExecutionPayloadEnvelopeAction::Accept(envelope)) => {
                if let Some(metrics) = self.metrics.as_ref() {
                    metrics.register_mutator_execution_payload_envelope(&["accepted"]);
                }

                let beacon_block_root = envelope.message().block_root();
                let slot = envelope.message().slot();
                let builder_index = envelope.message().builder_index();
                let block_hash = envelope.message().block_hash();
                let should_send_gossip_event = origin.should_send_gossip_event();
                let should_generate_event = origin.should_generate_event();
                let is_persisted = origin.is_persisted();

                if self.store.is_forward_synced() {
                    debug_with_peers!(
                        "execution payload envelope accepted (\
                            block root: {beacon_block_root:?}, \
                            slot: {slot}, \
                            seen before deadline: {seen_before_deadline}\
                        )",
                    );
                } else {
                    debug_with_peers!(
                        "execution payload envelope accepted (\
                            block root: {beacon_block_root:?}, \
                            slot: {slot} \
                        )",
                    );
                }

                if should_send_gossip_event {
                    self.event_channels.send_execution_payload_gossip_event(
                        slot,
                        builder_index,
                        block_hash,
                        beacon_block_root,
                    );
                }

                let (gossip_id, sender) = origin.split();

                if let Some(gossip_id) = gossip_id
                    && !gossip_outcome_reported
                {
                    self.send_to_p2p(P2pMessage::Accept(gossip_id));
                }

                reply_payload_envelope_validation_result_to_http_api(
                    sender,
                    Ok(ValidationOutcome::Accept),
                );

                let head_notified = self.accept_execution_payload_envelope(
                    &wait_group,
                    envelope,
                    seen_before_deadline,
                    is_persisted,
                );

                // Sent only once the envelope is applied and the snapshot updated.
                // Validator clients request payload attestation data as soon as they see it,
                // and the data says whether the payload is present.
                if should_generate_event {
                    self.event_channels
                        .send_execution_payload_available_event(slot, beacon_block_root);
                }

                if should_generate_event
                    && let Some(chain_link) = self.store.chain_link(beacon_block_root)
                {
                    self.event_channels.send_execution_payload_event(
                        slot,
                        builder_index,
                        block_hash,
                        beacon_block_root,
                        chain_link.is_optimistic(),
                    );

                    // Emit a second `head_v2` event reflecting the head's payload
                    // status transitioning from empty to full once its envelope is
                    // available.
                    // The head stays optimistic until the execution engine rules on the payload.
                    // Post-Gloas head events go out regardless, like everywhere else.
                    // The events are sent again once the verdict validates the payload.
                    // See `Mutator::handle_potential_head_change`.
                    //
                    // A head that moved to this block has had its events sent already.
                    let head = self.store.head();

                    if head.block_root == beacon_block_root && !head_notified {
                        let head = head.clone();
                        let payload_status = self.store.head_payload_status();
                        let execution_optimistic =
                            self.store.head_node_payload_status().is_optimistic();

                        match self.calculate_dependent_roots(&head) {
                            Ok(dependent_roots) => self.event_channels.send_head_v2_event(
                                &head,
                                payload_status,
                                dependent_roots,
                                execution_optimistic,
                            ),
                            Err(error) => {
                                warn_with_peers!(
                                    "unable to calculate dependent roots for head event: {error}"
                                )
                            }
                        }
                    }
                }
            }
            Ok(ExecutionPayloadEnvelopeAction::Ignore(publishable)) => {
                if let Some(metrics) = self.metrics.as_ref() {
                    metrics.register_mutator_execution_payload_envelope(&["ignored"]);
                }

                let (gossip_id, sender) = origin.split();
                let gossip_id = gossip_id.filter(|_| !gossip_outcome_reported);

                // `publishable` means a valid envelope is already known. Nothing to refetch.
                if publishable {
                    if let Some(gossip_id) = gossip_id {
                        self.send_to_p2p(P2pMessage::Ignore(gossip_id));
                    }
                } else {
                    debug_with_peers!(
                        "execution payload envelope ignored \
                         (identifier: {payload_envelope_identifier:?})"
                    );

                    self.send_to_p2p(P2pMessage::IgnoreWithReason(
                        gossip_id,
                        MutatorIgnoreReason::ExecutionPayloadEnvelopeIgnored {
                            payload_envelope_identifier,
                        },
                    ));
                }

                reply_payload_envelope_validation_result_to_http_api(
                    sender,
                    Ok(ValidationOutcome::Ignore(publishable)),
                );
            }
            Ok(ExecutionPayloadEnvelopeAction::DelayUntilBeaconBlock(
                execution_payload_envelope,
                beacon_block_root,
            )) => {
                if let Some(metrics) = self.metrics.as_ref() {
                    metrics.register_mutator_execution_payload_envelope(&["delayed_until_block"]);
                }

                let Some(execution_payload_envelope) =
                    full_envelope_to_delay(execution_payload_envelope)
                else {
                    return;
                };

                let processing_timings = processing_timings.delayed();
                let pending_envelope = reply_delayed_payload_envelope_validation_result(
                    PendingExecutionPayloadEnvelope {
                        execution_payload_envelope,
                        origin,
                        verification_status: ExecutionPayloadEnvelopeVerificationStatus::Unverified,
                        gossip_outcome_reported,
                        seen_before_deadline,
                        processing_timings,
                        tracing_span,
                    },
                    Ok(ValidationOutcome::Ignore(false)),
                );

                let gossip_id = pending_envelope
                    .origin
                    .gossip_id_ref()
                    .filter(|_| !gossip_outcome_reported)
                    .cloned();

                if let Err(error) = self.try_delay_execution_payload_envelope_until_block(
                    wait_group,
                    pending_envelope,
                    beacon_block_root,
                ) {
                    debug_with_peers!(
                        "unable to delay execution payload envelope until block \
                         (beacon_block_root: {beacon_block_root:?}): {error:?}"
                    );

                    self.send_to_p2p(P2pMessage::IgnoreWithReason(
                        gossip_id,
                        MutatorIgnoreReason::ExecutionPayloadEnvelopeQueueFull {
                            payload_envelope_identifier,
                        },
                    ));
                }
            }
            Ok(ExecutionPayloadEnvelopeAction::DelayUntilState(
                execution_payload_envelope,
                beacon_block_root,
            )) => {
                if let Some(metrics) = self.metrics.as_ref() {
                    metrics.register_mutator_execution_payload_envelope(&["delayed_until_state"]);
                }

                let Some(execution_payload_envelope) =
                    full_envelope_to_delay(execution_payload_envelope)
                else {
                    return;
                };

                let slot = execution_payload_envelope.slot();
                let processing_timings = processing_timings.delayed();
                let pending_envelope = PendingExecutionPayloadEnvelope {
                    execution_payload_envelope,
                    origin,
                    verification_status: ExecutionPayloadEnvelopeVerificationStatus::Unverified,
                    gossip_outcome_reported,
                    seen_before_deadline,
                    processing_timings,
                    tracing_span,
                };

                if let Some(_state) =
                    self.state_cache
                        .existing_state_at_slot(&self.store, beacon_block_root, slot)
                {
                    self.retry_execution_payload_envelope(wait_group, pending_envelope);
                } else {
                    debug_with_peers!(
                        "execution payload envelope delayed until state at same slot is ready \
                         (block_root: {beacon_block_root:?}, slot: {slot})",
                    );

                    let pending_envelope = reply_delayed_payload_envelope_validation_result(
                        pending_envelope,
                        Ok(ValidationOutcome::Ignore(false)),
                    );

                    self.delayed_until_state
                        .entry((beacon_block_root, slot))
                        .or_default()
                        .execution_payload_envelopes
                        .push(pending_envelope);
                }
            }
            Ok(ExecutionPayloadEnvelopeAction::DelayUntilData(
                execution_payload_envelope,
                block,
            )) => {
                if let Some(metrics) = self.metrics.as_ref() {
                    metrics.register_mutator_execution_payload_envelope(&["delayed_until_data"]);
                }

                let Some(execution_payload_envelope) =
                    full_envelope_to_delay(execution_payload_envelope)
                else {
                    return;
                };

                let slot = execution_payload_envelope.slot();
                let block_root = execution_payload_envelope.block_root();
                let processing_timings = processing_timings.delayed();
                let mut pending_payload_envelope = PendingExecutionPayloadEnvelope {
                    execution_payload_envelope,
                    origin,
                    // The data check comes after the signature and block hash checks.
                    verification_status: ExecutionPayloadEnvelopeVerificationStatus::Verified,
                    gossip_outcome_reported,
                    seen_before_deadline,
                    processing_timings,
                    tracing_span,
                };

                let envelope_data_column_availability = self.block_data_column_availability(
                    &block,
                    self.delayed_until_state
                        .get(&(block_root, slot))
                        .iter()
                        .flat_map(|delayed| delayed.data_column_sidecars.iter())
                        .map(|pending| pending.data_column_sidecar.as_ref()),
                );

                debug_with_peers!(
                    "data availability for block: {:?} with origin: {:?} at slot: {}: {envelope_data_column_availability:?}",
                    block_root,
                    pending_payload_envelope.origin,
                    slot,
                );

                match envelope_data_column_availability {
                    BlockDataColumnAvailability::Complete => {
                        self.retry_execution_payload_envelope(wait_group, pending_payload_envelope);
                    }
                    BlockDataColumnAvailability::AnyPending => {
                        let pending_payload_envelope =
                            reply_delayed_payload_envelope_validation_result(
                                pending_payload_envelope,
                                Ok(ValidationOutcome::Ignore(false)),
                            );

                        self.delay_execution_payload_envelope_until_data(
                            block_root,
                            pending_payload_envelope,
                        );

                        self.take_delayed_until_state(block_root, slot)
                            .unwrap_or_default()
                            .data_column_sidecars
                            .into_iter()
                            .for_each(|pending_data_column| {
                                self.retry_data_column_sidecar(
                                    wait_group.clone(),
                                    pending_data_column,
                                    None,
                                );
                            });
                    }
                    BlockDataColumnAvailability::CompleteWithReconstruction {
                        import_block: import_envelope,
                    } => {
                        self.accept_unless_already_delayed_until_data(
                            block_root,
                            &mut pending_payload_envelope,
                        );

                        let missing_indices = self.store.indices_of_missing_data_columns(&block);

                        if missing_indices.is_empty() {
                            self.retry_execution_payload_envelope(
                                wait_group,
                                pending_payload_envelope,
                            );
                        } else {
                            self.reconstruct_data_columns_for_envelope(
                                &wait_group,
                                block_root,
                                block,
                                slot,
                                missing_indices,
                                import_envelope,
                                &pending_payload_envelope.origin,
                            );

                            // The envelope is retried once all sampling columns are accepted.
                            // Retrying it now would only have it delayed again.
                            //
                            // The columns should be reconstructed soon if forward synced, so
                            // HTTP API is not answered until then. It would answer 202 instead
                            // of 200 after `Ignore(false)`.
                            let pending_payload_envelope = if import_envelope {
                                pending_payload_envelope
                            } else {
                                reply_delayed_payload_envelope_validation_result(
                                    pending_payload_envelope,
                                    Ok(ValidationOutcome::Ignore(false)),
                                )
                            };

                            self.delay_execution_payload_envelope_until_data(
                                block_root,
                                pending_payload_envelope,
                            );
                        }
                    }
                    BlockDataColumnAvailability::Missing(missing_column_indices) => {
                        debug_with_peers!(
                            "payload envelope delayed until sufficient data column sidecars are available \
                             (missing columns: {missing_column_indices:?}, block root: {block_root:?})",
                        );

                        self.accept_unless_already_delayed_until_data(
                            block_root,
                            &mut pending_payload_envelope,
                        );

                        let pending_payload_envelope =
                            reply_delayed_payload_envelope_validation_result(
                                pending_payload_envelope,
                                Ok(ValidationOutcome::Ignore(false)),
                            );

                        if self.store.is_forward_synced()
                            && !self.store.has_requested_blobs_from_el(&block_root)
                            && !self.store.is_sidecars_construction_started(&block_root)
                        {
                            self.store_mut()
                                .mark_requested_blobs_from_el(block_root, slot);
                            self.update_store_snapshot();

                            let data_column_identifiers = missing_column_indices
                                .into_iter()
                                .map(|index| DataColumnIdentifier { block_root, index })
                                .collect_vec();

                            self.request_blobs_from_execution_engine(
                                EngineGetBlobsV2Params {
                                    block_or_sidecar: block.into(),
                                    data_column_identifiers,
                                }
                                .into(),
                            );
                        }

                        self.delay_execution_payload_envelope_until_data(
                            block_root,
                            pending_payload_envelope,
                        );
                    }
                    BlockDataColumnAvailability::Irrelevant => {
                        unreachable!(
                            "envelope of block without blobs should not be delayed until data"
                        )
                    }
                }
            }
            Err(error) => {
                if let Some(metrics) = self.metrics.as_ref() {
                    metrics.register_mutator_execution_payload_envelope(&["rejected"]);
                }

                let source = error.to_string();
                warn_with_peers!(
                    "execution payload envelope rejected \
                     (identifier: {payload_envelope_identifier:?}, error: {error:?})",
                );

                let (gossip_id, sender) = origin.split();

                self.send_to_p2p(P2pMessage::Reject(
                    gossip_id.filter(|_| !gossip_outcome_reported),
                    MutatorRejectionReason::InvalidExecutionPayloadEnvelope {
                        payload_envelope_identifier,
                    },
                ));

                reply_payload_envelope_validation_result_to_http_api(sender, Err(anyhow!(source)));
            }
        }
    }

    fn handle_payload_bid(
        &mut self,
        result: Result<ExecutionPayloadBidAction<P>>,
        origin: ExecutionPayloadBidOrigin,
    ) {
        // Bids are only applied here, so this decides the outcome of bids validated concurrently.
        let result = result.map(|action| match action {
            ExecutionPayloadBidAction::Accept {
                payload_bid,
                bid_limit,
            } => {
                let outcome = self
                    .store_mut()
                    .apply_execution_payload_bid(payload_bid.clone_arc(), bid_limit);

                match outcome {
                    ExecutionPayloadBidOutcome::Accepted => {
                        self.update_store_snapshot();
                        Ok(payload_bid)
                    }
                    ExecutionPayloadBidOutcome::KeptForProposer(message) => {
                        self.update_store_snapshot();

                        debug_with_peers!(
                            "payload bid past the builder's bid limit kept for the proposer \
                             (payload_bid: {payload_bid:?})",
                        );

                        Err(ValidationOutcomeWithReason::Ignore(message))
                    }
                    ExecutionPayloadBidOutcome::Ignored(message) => {
                        Err(ValidationOutcomeWithReason::Ignore(message))
                    }
                }
            }
            ExecutionPayloadBidAction::Ignore(message) => {
                Err(ValidationOutcomeWithReason::Ignore(message))
            }
            ExecutionPayloadBidAction::Unusable(message) => {
                Err(ValidationOutcomeWithReason::Unusable(message))
            }
        });

        match result {
            Ok(Ok(payload_bid)) => {
                trace_with_peers!("payload bid accepted (payload_bid: {payload_bid:?})");

                let phase = self
                    .store
                    .chain_config()
                    .phase_at_slot::<P>(payload_bid.message.slot);

                self.event_channels
                    .send_execution_payload_bid_event(phase, payload_bid);

                let (gossip_id, sender) = origin.split();

                if let Some(gossip_id) = gossip_id {
                    self.send_to_p2p(P2pMessage::Accept(gossip_id));
                }

                reply_execution_payload_bid_validation_result_to_http_api(
                    sender,
                    Ok(ValidationOutcomeWithReason::Accept),
                );
            }
            Ok(Err(outcome)) => {
                debug_with_peers!("payload bid ignored (outcome: {outcome:?})");

                let (gossip_id, sender) = origin.split();

                if let Some(gossip_id) = gossip_id {
                    self.send_to_p2p(P2pMessage::Ignore(gossip_id));
                }

                reply_execution_payload_bid_validation_result_to_http_api(sender, Ok(outcome));
            }
            Err(error) => {
                let source = error.to_string();
                warn_with_peers!("payload bid rejected (error: {error:?})",);

                let (gossip_id, sender) = origin.split();

                if gossip_id.is_some() {
                    self.send_to_p2p(P2pMessage::Reject(
                        gossip_id,
                        MutatorRejectionReason::InvalidPayloadBid,
                    ));
                }

                reply_execution_payload_bid_validation_result_to_http_api(
                    sender,
                    Err(anyhow!(source)),
                );
            }
        }
    }

    fn accept_payload_attestation(
        &mut self,
        wait_group: &W,
        result: VerifyPayloadAttestationResult<P>,
    ) -> Option<ValidPayloadAttestation> {
        match result {
            Ok(PayloadAttestationAction::Accept {
                payload_attestation,
                attesting_indices_positions,
            }) => {
                // > [IGNORE] This is the first valid payload attestation from this validator index
                // Two messages from one validator may pass validation in parallel.
                // Only the first one to get here counts.
                if payload_attestation.origin.must_be_first_from_validator()
                    && let Some(message) = payload_attestation.item.message()
                    && !self
                        .store
                        .observe_payload_attester(message.validator_index, message.data.slot)
                {
                    if let Some(metrics) = self.metrics.as_ref() {
                        metrics.register_mutator_payload_attestation(&["ignored"]);
                    }

                    let (gossip_id, sender) = payload_attestation.origin.split();

                    if let Some(gossip_id) = gossip_id {
                        self.send_to_p2p(P2pMessage::Ignore(gossip_id));
                    }

                    reply_to_http_api(sender, Ok(ValidationOutcome::Ignore(false)));

                    return None;
                }

                if let Some(metrics) = self.metrics.as_ref() {
                    metrics.register_mutator_payload_attestation(&["accepted"]);
                }

                trace_with_peers!(
                    "payload attestation accepted (payload_attestation: {payload_attestation:?})"
                );

                let PayloadAttestationItem {
                    item: payload_attestation,
                    origin,
                    ..
                } = payload_attestation;
                let data = payload_attestation.data();
                let is_from_block = origin.is_from_block();

                if let Some(payload_attestation_message) = payload_attestation.message() {
                    if origin.should_generate_event() {
                        let phase = self.store.chain_config().phase_at_slot::<P>(data.slot);

                        self.event_channels
                            .send_payload_attestation_event(phase, payload_attestation_message);
                    }

                    if origin.send_to_validator() {
                        self.send_to_validator(ValidatorMessage::ValidPayloadAttestation(
                            wait_group.clone(),
                            payload_attestation_message.clone_arc(),
                        ));
                    }
                }

                let (gossip_id, sender) = origin.split();

                if let Some(gossip_id) = gossip_id {
                    self.send_to_p2p(P2pMessage::Accept(gossip_id));
                }

                reply_to_http_api(sender, Ok(ValidationOutcome::Accept));

                let valid_payload_attestation = ValidPayloadAttestation {
                    data,
                    attesting_indices_positions,
                    is_from_block,
                };

                return Some(valid_payload_attestation);
            }
            Ok(PayloadAttestationAction::Ignore(payload_attestation)) => {
                if let Some(metrics) = self.metrics.as_ref() {
                    metrics.register_mutator_payload_attestation(&["ignored"]);
                }

                let (gossip_id, sender) = payload_attestation.origin.split();

                if let Some(gossip_id) = gossip_id {
                    self.send_to_p2p(P2pMessage::Ignore(gossip_id));
                }

                reply_to_http_api(sender, Ok(ValidationOutcome::Ignore(false)));
            }
            Ok(PayloadAttestationAction::DelayUntilBlock(payload_attestation, block_root)) => {
                self.delay_payload_attestation_until_block(
                    wait_group,
                    payload_attestation,
                    block_root,
                    true,
                );
            }
            Err(error) => {
                if let Some(metrics) = self.metrics.as_ref() {
                    metrics.register_mutator_payload_attestation(&["rejected"]);
                }

                let source = error.to_string();
                warn_with_peers!("payload attestation rejected (error: {error:?})",);

                let payload_attestation = error.payload_attestation();
                let (gossip_id, sender) = payload_attestation.origin.split();

                if gossip_id.is_some() {
                    self.send_to_p2p(P2pMessage::Reject(
                        gossip_id,
                        MutatorRejectionReason::InvalidPayloadAttestation,
                    ));
                }

                reply_to_http_api(sender, Err(anyhow!(source)));
            }
        }

        None
    }

    fn handle_payload_attestation(
        &mut self,
        wait_group: &W,
        result: VerifyPayloadAttestationResult<P>,
    ) {
        let accepted = self
            .accept_payload_attestation(wait_group, result)
            .into_iter()
            .collect_vec();

        self.apply_payload_attestations(wait_group, accepted);
    }

    fn handle_payload_attestation_batch(
        &mut self,
        wait_group: &W,
        results: Vec<VerifyPayloadAttestationResult<P>>,
    ) {
        let mut accepted = Vec::with_capacity(results.len());

        for result in results {
            if let Some(valid_payload_attestation) =
                self.accept_payload_attestation(wait_group, result)
            {
                accepted.push(valid_payload_attestation);
            }
        }

        self.apply_payload_attestations(wait_group, accepted);
    }

    fn handle_proposer_preferences(
        &mut self,
        wait_group: &W,
        result: Result<ProposerPreferencesAction>,
        origin: ProposerPreferencesOrigin,
    ) {
        match result {
            Ok(ProposerPreferencesAction::Accept(signed_preferences)) => {
                let phase = self
                    .store
                    .chain_config()
                    .phase_at_slot::<P>(signed_preferences.message.proposal_slot);

                if let Some(metrics) = self.metrics.as_ref() {
                    metrics.register_mutator_proposer_preferences(&["accepted"]);
                }

                trace_with_peers!(
                    "proposer preferences accepted (validator_index: {}, proposal_slot: {})",
                    signed_preferences.message.validator_index,
                    signed_preferences.message.proposal_slot
                );

                let (gossip_id, sender) = origin.split();

                if let Some(gossip_id) = gossip_id {
                    self.send_to_p2p(P2pMessage::Accept(gossip_id));
                }

                reply_to_http_api(sender, Ok(ValidationOutcome::Accept));

                self.event_channels
                    .send_proposer_preferences_event(phase, signed_preferences.clone_arc());

                self.store_mut()
                    .apply_proposer_preferences(signed_preferences);

                self.update_store_snapshot();
            }
            Ok(ProposerPreferencesAction::Ignore(publishable)) => {
                if let Some(metrics) = self.metrics.as_ref() {
                    metrics.register_mutator_proposer_preferences(&["ignored"]);
                }

                let (gossip_id, sender) = origin.split();

                if let Some(gossip_id) = gossip_id {
                    self.send_to_p2p(P2pMessage::Ignore(gossip_id));
                }

                reply_to_http_api(sender, Ok(ValidationOutcome::Ignore(publishable)));
            }
            Ok(ProposerPreferencesAction::DelayUntilBlock(signed_preferences)) => {
                let dependent_root = signed_preferences.message.dependent_root;

                self.delay_proposer_preferences_until_block(
                    wait_group.clone(),
                    PendingProposerPreferences {
                        signed_preferences,
                        origin,
                    },
                    dependent_root,
                );
            }
            Err(error) => {
                if let Some(metrics) = self.metrics.as_ref() {
                    metrics.register_mutator_proposer_preferences(&["rejected"]);
                }

                warn_with_peers!("proposer preferences rejected (error: {error:?})");

                let (gossip_id, sender) = origin.split();

                if gossip_id.is_some() {
                    self.send_to_p2p(P2pMessage::Reject(
                        gossip_id,
                        MutatorRejectionReason::InvalidProposerPreferences,
                    ));
                }

                reply_to_http_api(sender, Err(anyhow!(error)));
            }
        }
    }

    fn handle_checkpoint_state(
        &mut self,
        wait_group: &W,
        checkpoint: Checkpoint,
        checkpoint_state: Option<Arc<BeaconState<P>>>,
    ) -> Result<()> {
        let Some(state) = checkpoint_state else {
            // The data required to compute the checkpoint state has been pruned.
            // The state and any objects waiting for it are no longer needed.
            // The objects waiting for it should have been pruned as well.
            // No further action is necessary.
            return Ok(());
        };

        let Some(waiting) = self.waiting_for_checkpoint_states.remove(&checkpoint) else {
            // The corresponding element in `Mutator.waiting_for_checkpoint_states` has been pruned.
            return Ok(());
        };

        self.store_mut().insert_checkpoint_state(checkpoint, state);

        // `Mutator::accept_block` also updates the snapshot, but only if the block isn't orphaned.
        self.update_store_snapshot();

        let WaitingForCheckpointState {
            ticks,
            chain_links,
            aggregates,
            attestations,
        } = waiting;

        for tick in ticks {
            self.retry_tick(wait_group, tick)?;
        }

        for pending_chain_link in chain_links {
            self.accept_block(wait_group, pending_chain_link)?;
        }

        for pending_aggregate_and_proof in aggregates {
            self.retry_aggregate_and_proof(wait_group.clone(), pending_aggregate_and_proof);
        }

        // This spawns a separate task for each attestation.
        // Retrying them in batches did not improve performance during initial development.
        for pending_attestation in attestations {
            self.retry_attestation(wait_group.clone(), pending_attestation);
        }

        Ok(())
    }

    fn handle_finish_persisting_blob_sidecars(
        &mut self,
        wait_group: W,
        persisted_blob_ids: Vec<BlobIdentifier>,
    ) {
        self.store_mut().mark_persisted_blobs(persisted_blob_ids);

        self.update_store_snapshot();

        if self.store.has_unpersisted_blob_sidecars() {
            self.spawn(PersistBlobSidecarsTask {
                store_snapshot: self.owned_store(),
                storage: self.storage.clone_arc(),
                mutator_tx: self.owned_mutator_tx(),
                wait_group,
                metrics: self.metrics.clone(),
            });
        }
    }

    fn handle_finish_persisting_data_column_sidecars(
        &mut self,
        _wait_group: W,
        persisted_data_column_ids: Vec<DataColumnIdentifier>,
        slot: Slot,
    ) {
        self.store_mut()
            .mark_persisted_data_columns(persisted_data_column_ids);

        self.store_mut().prune_persisted_data_columns(slot);

        self.update_store_snapshot();
    }

    fn handle_finish_archiving_finalized(
        &mut self,
        wait_group: &W,
        new_anchor_index: usize,
        saved: bool,
    ) -> Result<()> {
        self.is_archiving_finalized = false;

        if !saved {
            self.consecutive_failed_archives = self.consecutive_failed_archives.saturating_add(1);

            // The blocks stay for the next finalization to retry.
            if self.consecutive_failed_archives < MAX_CONSECUTIVE_FAILED_ARCHIVES {
                return Ok(());
            }

            error_with_peers!(
                "dropping finalized blocks that failed to be archived \
                 {MAX_CONSECUTIVE_FAILED_ARCHIVES} times in a row",
            );
        }

        self.consecutive_failed_archives = 0;

        self.store_mut().archive_finalized(new_anchor_index);
        self.update_store_snapshot();
        self.archive_finalized(wait_group)
    }

    fn handle_finish_persisting_execution_payload_envelopes(
        &mut self,
        wait_group: &W,
        persisted_block_roots: Vec<H256>,
        deleted_block_roots: Vec<H256>,
    ) {
        self.store_mut()
            .mark_persisted_envelopes(persisted_block_roots, deleted_block_roots);

        self.update_store_snapshot();

        if self.store.has_unpersisted_envelopes() {
            self.spawn_persist_execution_payload_envelopes_task(wait_group);
        }
    }

    fn handle_reconstructed_missing_columns(
        &mut self,
        wait_group: &W,
        block_root: H256,
        block: &Arc<SignedBeaconBlock<P>>,
        mut data_column_sidecars: Vec<Arc<DataColumnSidecar<P>>>,
    ) {
        let missing_indices = self.store.indices_of_missing_data_columns(block);
        if missing_indices.is_empty() {
            return;
        }

        // > The following data column sidecars, where they exist, MUST be sent in (slot, column_index) order.
        data_column_sidecars.sort_by_key(|sidecar| (sidecar.slot(), sidecar.index()));

        debug_with_peers!(
            "storing data column sidecars from reconstruction (block: {block_root:?}, columns: {missing_indices:?})",
        );

        for data_column_sidecar in data_column_sidecars {
            if missing_indices.contains(&data_column_sidecar.index()) {
                self.accept_data_column_sidecar(
                    wait_group,
                    &data_column_sidecar,
                    DataColumnSidecarOrigin::Own,
                );
            }

            if self.store.is_forward_synced() {
                self.send_to_p2p(P2pMessage::PublishDataColumnSidecar(data_column_sidecar));
            }
        }
    }

    fn handle_failed_reconstruction(&self, wait_group: &W, block_root: H256) {
        // If forward synced, the delayed envelope waits for the reconstructed columns.
        // No more columns may arrive to start reconstruction again.
        if self.store.is_forward_synced() {
            self.reconstruct_data_columns_for_delayed_envelope(wait_group, block_root);
        }
    }

    // Reconstruction is otherwise only started when an envelope is handled.
    // An envelope may have been delayed before enough columns were accepted for it.
    fn reconstruct_data_columns_for_delayed_envelope(&self, wait_group: &W, block_root: H256) {
        let Some(pending_payload_envelope) = self.delayed_until_data.get(&block_root) else {
            return;
        };

        if self.store.is_sidecars_construction_started(&block_root) {
            return;
        }

        let Some(chain_link) = self.store.chain_link(block_root) else {
            return;
        };

        let block = chain_link.block.clone_arc();

        if let BlockDataColumnAvailability::CompleteWithReconstruction {
            import_block: import_envelope,
        } = self.block_data_column_availability(&block, core::iter::empty())
        {
            let slot = block.message().slot();
            let missing_indices = self.store.indices_of_missing_data_columns(&block);

            self.reconstruct_data_columns_for_envelope(
                wait_group,
                block_root,
                block,
                slot,
                missing_indices,
                import_envelope,
                &pending_payload_envelope.origin,
            );
        }
    }

    #[expect(clippy::too_many_arguments)]
    fn reconstruct_data_columns_for_envelope(
        &self,
        wait_group: &W,
        block_root: H256,
        block: Arc<SignedBeaconBlock<P>>,
        slot: Slot,
        missing_indices: Vec<ColumnIndex>,
        import_envelope: bool,
        origin: &ExecutionPayloadEnvelopeOrigin,
    ) {
        if origin.is_own() || self.store.is_sidecars_construction_started(&block_root) {
            return;
        }

        self.store
            .mark_sidecar_construction_started(block_root, slot);

        if import_envelope {
            for index in missing_indices {
                self.mark_sidecar_as_being_reconstructed(
                    DataColumnIdentifier { block_root, index },
                    slot,
                );
            }
        }

        self.send_to_pool(PoolMessage::ReconstructDataColumns {
            wait_group: wait_group.clone(),
            block_root,
            block,
            slot,
            is_from_requested: origin.is_requested(),
        })
    }

    fn handle_notified_forkchoice_update_result(
        &mut self,
        wait_group: &W,
        head_execution_block_hash: ExecutionBlockHash,
        payload_status: PayloadStatusV1,
    ) {
        // INVALID condemns the head payload, same as from `engine_newPayload`.
        // `latest_valid_hash` alone only validates its ancestors.
        // Post-Gloas the hash may be an ancestor's payload if the head is empty.
        // The lookup finds the block that carries it.
        if payload_status.status.is_invalid()
            && let Some(chain_link) = self
                .store
                .unfinalized_chain_link_by_execution_block_hash(head_execution_block_hash)
        {
            let beacon_block_root = chain_link.block_root;

            self.handle_notified_new_payload(
                wait_group,
                beacon_block_root,
                head_execution_block_hash,
                payload_status,
            );

            return;
        }

        let Some(latest_valid_hash) = payload_status.latest_valid_hash else {
            return;
        };

        let old_head = self.store.head().clone();
        let head_was_optimistic = self.store.head_node_payload_status().is_optimistic();

        self.store_mut()
            .update_chain_payload_statuses(latest_valid_hash, None);
        self.update_store_snapshot();

        self.handle_potential_head_change(
            wait_group,
            &old_head,
            head_was_optimistic,
            ReorgSource::PayloadResponse,
        );
    }

    fn handle_notified_new_payload(
        &mut self,
        wait_group: &W,
        beacon_block_root: H256,
        execution_block_hash: ExecutionBlockHash,
        payload_status: PayloadStatusV1,
    ) {
        if !self.store.contains_block(beacon_block_root) {
            self.delay_payload_status_until_block(beacon_block_root, payload_status);

            return;
        }

        let old_head = self.store.head().clone();
        let head_was_optimistic = self.store.head_node_payload_status().is_optimistic();
        let latest_valid_hash = payload_status.latest_valid_hash;

        let payload_action = if let Some(valid_hash) = latest_valid_hash {
            self.store_mut()
                .update_chain_payload_statuses(valid_hash, Some(execution_block_hash))
        } else {
            PayloadAction::Accept
        };

        let status = payload_status.status;

        if status.is_valid() {
            // According to the [Engine API specification], if the payload is valid,
            // `latest_valid_hash` must equal `execution_block_hash`.
            //
            // [Engine API specification]: https://github.com/ethereum/execution-apis/blob/b7c5d3420e00648f456744d121ffbd929862924d/src/engine/paris.md#payload-validation
            if latest_valid_hash != Some(execution_block_hash) {
                warn_with_peers!(
                    "execution engine returned inconsistent response \
                     (execution_block_hash: {execution_block_hash:?}, \
                     payload_status: {payload_status:?})",
                );
            }

            // The call to `Store::update_chain_payload_statuses` above will set the payload
            // statuses of the block and its ancestors to `PayloadStatus::Valid`.
        } else if status.is_invalid() {
            let invalidated_envelopes = self
                .store_mut()
                .invalidate_payload_and_descendant_payloads(beacon_block_root);

            // Only post-Gloas blocks have an envelope to refetch.
            if invalidated_envelopes
                .iter()
                .any(|(_, block_root)| *block_root == beacon_block_root)
            {
                self.send_to_p2p(P2pMessage::PayloadEnvelopeInvalidated(beacon_block_root));
            }
        } else {
            return;
        }

        match payload_action {
            PayloadAction::Accept => {}
            PayloadAction::DelayUntilBlock(hash) => {
                if !hash.is_zero() {
                    self.delayed_until_payload
                        .entry(hash)
                        .or_default()
                        .push((payload_status, self.store.slot()));
                }
            }
        }

        self.update_store_snapshot();

        // the replacement may not come, so delete the rejected envelopes from storage immediately
        // after EL invalidates them
        if status.is_invalid() {
            self.spawn_persist_execution_payload_envelopes_task(wait_group);
        }

        // Do not send API events about optimistic blocks.
        // Vouch treats all head events as non-optimistic.
        if let Some(chain_link) = self
            .store
            .unfinalized_chain_link_by_execution_block_hash(execution_block_hash)
            && chain_link.is_valid()
            && !chain_link.is_post_gloas()
        {
            self.event_channels.send_block_event(
                chain_link.slot(),
                chain_link.block_root,
                false,
                None,
            );
        }

        self.handle_potential_head_change(
            wait_group,
            &old_head,
            head_was_optimistic,
            ReorgSource::PayloadResponse,
        );
    }

    // Returns whether the head moved to another block.
    // `Mutator::notify_about_reorganization` has then notified everyone about the new head.
    fn handle_potential_head_change(
        &self,
        wait_group: &W,
        old_head: &ChainLink<P>,
        head_was_optimistic: bool,
        reorg_source: ReorgSource,
    ) -> bool {
        let head = self.store.head();
        let head_changed = head.block_root != old_head.block_root;

        // Do not send API events about optimistic blocks.
        // Vouch treats all head events as non-optimistic.
        // Post-Gloas head events go out regardless, so they are sent again here
        // to tell clients the head is no longer optimistic.
        if self.head_node_became_valid(old_head.block_root, head_was_optimistic) {
            self.send_head_events(head);

            // Post-Gloas the validator polls payload statuses itself.
            // The call to `Store::notify_about_reorganization` below sends
            // a `ValidatorMessage::Head` message if the head changed.
            if !head.is_post_gloas() {
                self.send_to_validator(ValidatorMessage::Head(wait_group.clone(), head.clone()));
            }
        }

        if head_changed {
            self.notify_about_reorganization(wait_group.clone(), old_head, reorg_source);

            self.spawn_preprocess_head_state_for_next_slot_task();
        }

        head_changed
    }

    // Post-Gloas fork choice can move the head between the nodes of one block.
    // That is no reorg, but the head can stop being optimistic:
    // its full node rests on its own unvalidated payload, its empty node on a valid one.
    // Head events go out again then, like in `handle_potential_head_change`.
    // They also send a chain reorg event held back while the head was optimistic.
    fn send_head_events_if_head_node_became_valid(
        &self,
        old_head_root: H256,
        head_was_optimistic: bool,
    ) {
        if self.head_node_became_valid(old_head_root, head_was_optimistic) {
            self.send_head_events(self.store.head());
        }
    }

    // Whether the head block stayed the same and the payload its node rests on became valid.
    // `head_was_optimistic` is about the payload the head rests on.
    // Post-Gloas that depends on the node fork choice resolves the head to.
    fn head_node_became_valid(&self, old_head_root: H256, head_was_optimistic: bool) -> bool {
        self.store.head().block_root == old_head_root
            && head_was_optimistic
            && self.store.head_node_payload_status().is_valid()
    }

    fn handle_stop(&self, save_to_storage: bool) -> Result<()> {
        // Send messages to services directly (i.e. not using wrapper methods)
        // to ensure the messages are sent unconditionally
        AttestationVerifierMessage::Stop.send(&self.attestation_verifier_tx);
        P2pMessage::Stop.send(&self.p2p_tx);
        PoolMessage::Stop.send(&self.pool_tx);
        SubnetMessage::Stop.send(&self.subnet_tx);
        ValidatorMessage::Stop.send(&self.validator_tx);

        self.execution_engine.stop();

        if save_to_storage {
            let slots = self.storage.append(
                self.store.unfinalized_canonical_chain(),
                self.store.finalized().iter(),
                &self.store,
            )?;

            info_with_peers!(
                "chain saved (finalized blocks: {}, unfinalized blocks: {})",
                slots.finalized.len(),
                slots.unfinalized.len(),
            );

            debug_with_peers!("appended block slots: {slots:?}");
        }

        Ok(())
    }

    fn handle_store_sampling_columns(&mut self, sampling_columns: HashSet<ColumnIndex>) {
        debug_with_peers!(
            "storing index of column sidecars to sample: {sampling_columns:?} \
            for further data availability check",
        );

        self.store_mut().store_sampling_columns(sampling_columns);
        self.update_store_snapshot();
    }

    fn wait_for_checkpoint_state(
        &mut self,
        wait_group: &W,
        pending_chain_link: PendingChainLink<P>,
        checkpoint: Checkpoint,
    ) {
        debug_with_peers!(
            "block waiting for checkpoint state \
             (block_root: {:?}, checkpoint: {checkpoint:?})",
            pending_chain_link.chain_link.block_root,
        );

        trace_with_peers!(
            "block waiting for checkpoint state \
             (block_root: {:?}, block: {:?}, checkpoint: {checkpoint:?})",
            pending_chain_link.chain_link.block_root,
            pending_chain_link.chain_link.block,
        );

        let waiting = self
            .waiting_for_checkpoint_states
            .entry(checkpoint)
            .or_default();

        let new = waiting.is_empty();

        waiting.chain_links.push(pending_chain_link);

        if new {
            self.spawn_checkpoint_state_task(wait_group.clone(), checkpoint);
        }
    }

    #[expect(clippy::cognitive_complexity)]
    #[expect(clippy::too_many_lines)]
    #[instrument(level = "debug", skip_all)]
    fn accept_block(
        &mut self,
        wait_group: &W,
        pending_chain_link: PendingChainLink<P>,
    ) -> Result<()> {
        let PendingChainLink {
            mut chain_link,
            attester_slashing_results,
            origin,
            processing_timings,
        } = pending_chain_link;

        let processing_timings = processing_timings.processing();
        let block_root = chain_link.block_root;
        let block = &chain_link.block;

        // Check if the block is already present in the store.
        // This is done here primarily to avoid spawning redundant `BlockAttestationsTask`s.
        if self.store.contains_block(block_root) {
            let (gossip_id, sender) = origin.split();

            if let Some(gossip_id) = gossip_id {
                self.send_to_p2p(P2pMessage::Ignore(gossip_id));
            }

            reply_block_validation_result_to_http_api(sender, Ok(ValidationOutcome::Ignore(true)));

            return Ok(());
        }

        // A block may become orphaned while being processed.
        // The fork choice store is not designed to accommodate blocks like that.
        if block.message().slot() <= self.store.finalized_slot() {
            debug_with_peers!(
                "block became orphaned while being processed \
                 (block_root: {block_root:?}, \
                  origin: {origin:?}, finalized slot: {})",
                self.store.finalized_slot(),
            );
            trace_with_peers!(
                "block became orphaned while being processed \
                 (block_root: {block_root:?}, block: {block:?}, \
                  origin: {origin:?}, finalized slot: {})",
                self.store.finalized_slot(),
            );

            let (gossip_id, sender) = origin.split();

            if let Some(gossip_id) = gossip_id {
                self.send_to_p2p(P2pMessage::Ignore(gossip_id));
            }

            reply_block_validation_result_to_http_api(sender, Ok(ValidationOutcome::Ignore(false)));

            return Ok(());
        }

        // The block's parent may have been orphaned while the block was being processed or waiting
        // in a delay queue. The fork choice store is not designed to insert blocks with missing parents.
        let parent_root = chain_link.parent_root();
        if !self.store.contains_block(parent_root) {
            debug_with_peers!(
                "block's parent was orphaned while block was being processed \
                 (block_root: {block_root:?}, parent_root: {parent_root:?}, \
                  origin: {origin:?})",
            );

            let (gossip_id, sender) = origin.split();

            if let Some(gossip_id) = gossip_id {
                self.send_to_p2p(P2pMessage::Ignore(gossip_id));
            }

            reply_block_validation_result_to_http_api(sender, Ok(ValidationOutcome::Ignore(false)));

            return Ok(());
        }

        // Applied here rather than when the block is validated, so that a status
        // that arrives while the block waits for a checkpoint state is not lost.
        if let Some(delayed) = self.delayed_until_block.get_mut(&block_root)
            && let Some((payload_status, _)) = delayed.payload_status.take()
        {
            debug_with_peers!(
                "applying delayed payload status \
                        (payload_status: {payload_status:?}, beacon_block_root: {block_root:?})",
            );

            if let Some(valid_hash) = payload_status.latest_valid_hash
                && let Some(parent) = self.store.chain_link(parent_root)
            {
                let parent_execution_block_hash = parent.block.execution_block_hash();

                self.store_mut()
                    .update_chain_payload_statuses(valid_hash, parent_execution_block_hash);

                self.update_store_snapshot();
            }

            if payload_status.status.is_valid() {
                chain_link.payload_status = PayloadStatus::Valid;
            }

            if payload_status.status.is_invalid() && chain_link.block.phase() < Phase::Gloas {
                self.reject_block(
                    Error::<P>::InvalidExecutionPayload.into(),
                    block_root,
                    origin,
                );
                return Ok(());
            }
        }

        // The block was validated against a snapshot. If an epoch started since, it is now from
        // a prior epoch, and its unrealized justified checkpoint may become the justified one.
        if let Some(checkpoint) = self.store.justified_state_to_wait_for(&chain_link) {
            let pending_chain_link = PendingChainLink {
                chain_link,
                attester_slashing_results,
                origin,
                processing_timings: processing_timings.delayed(),
            };

            self.wait_for_checkpoint_state(wait_group, pending_chain_link, checkpoint);

            return Ok(());
        }

        debug_with_peers!("block accepted (block_root: {block_root:?}, origin: {origin:?})");
        trace_with_peers!(
            "block accepted (block_root: {block_root:?}, block: {block:?}, origin: {origin:?})"
        );

        let block_slot = chain_link.slot();

        if let Some(existing_link) = self.store.chain_link_before_or_at(block_slot)
            && block_slot == existing_link.slot()
        {
            warn_with_peers!(
                "the store accepted a new block at slot {block_slot}, \
                    although it already contains one at the same slot on the canonical chain \
                    (existing canonical block: {:?}, new block: {:?})",
                existing_link.block,
                chain_link.block,
            );
        }

        let block = block.clone_arc();
        let is_post_gloas = chain_link.is_post_gloas();
        let is_persisted = matches!(origin, BlockOrigin::Persisted);
        let is_valid = chain_link.is_valid();
        let post_state = chain_link.state.clone();
        let changes = self.store_mut().apply_block(chain_link)?;

        // Verify the deposit signatures now, a block at a time.
        // The Gloas fork transition would otherwise verify the whole queue at once.
        if !is_post_gloas
            && self.store.chain_config().gloas_fork_epoch != FAR_FUTURE_EPOCH
            && let Some(state) = post_state
        {
            self.spawn(CacheDepositSignaturesTask {
                config: self.store.owned_chain_config(),
                pubkey_cache: self.pubkey_cache.clone_arc(),
                state,
                wait_group: wait_group.clone(),
                metrics: self.metrics.clone(),
            });
        }
        let insertion_time = Instant::now();

        let unfinalized_states_in_memory = self.store.store_config().unfinalized_states_in_memory;
        let head_slot = self.store.head().slot();

        let block_epoch = misc::compute_epoch_at_slot::<P>(block_slot);
        let parent_epoch = self
            .store
            .chain_link(block.message().parent_root())
            .map(|chain_link| misc::compute_epoch_at_slot::<P>(chain_link.slot()));

        if parent_epoch
            .map(|epoch| epoch < block_epoch)
            .unwrap_or(true)
        {
            if !changes.is_finalized_checkpoint_updated() {
                self.spawn_state_cache_prune_task(true, wait_group.clone());
            }

            info_with_peers!("unloading old beacon states (head slot: {head_slot})");

            let unloaded = self
                .store_mut()
                .unload_old_states(unfinalized_states_in_memory);

            let store = self.owned_store();
            let storage = self.storage.clone_arc();
            let wait_group = wait_group.clone();

            if !unloaded.is_empty() {
                let unload = move || {
                    let finalized_validators = store.finalized_validators();

                    debug_with_peers!("persisting unloaded old beacon states…");

                    let states_with_block_roots = unloaded
                        .iter()
                        .map(|chain_link| (chain_link.state(&store), chain_link.block_root));

                    match storage.append_states(states_with_block_roots, &*finalized_validators) {
                        Ok(slots) => {
                            debug_with_peers!(
                                "unloaded old beacon states persisted \
                                 (state slots: {slots:?})",
                            )
                        }
                        Err(error) => {
                            error_with_peers!(
                                "persisting unloaded old beacon states to storage failed: {error:?}"
                            )
                        }
                    }

                    drop(wait_group);
                };

                self.archival_pool.submit(unload)?;
            }
        }

        let ProcessingTimings {
            delay_duration,
            submission_time,
            ..
        } = processing_timings;

        let insertion_duration = insertion_time.duration_since(submission_time);
        let processing_duration = insertion_duration.saturating_sub(delay_duration);

        features::log!(
            LogBlockProcessingTime,
            "block {block_root:?} inserted in {insertion_duration:?}, \
            processed in {processing_duration:?}",
        );

        if let Some(metrics) = self.metrics.as_ref() {
            metrics
                .block_insertion_times
                .observe(insertion_duration.as_secs_f64());

            metrics
                .block_processing_times
                .observe(processing_duration.as_secs_f64());
        }

        if let Some(hash) = block.execution_block_hash()
            && let Some(payload_statuses) = self.delayed_until_payload.remove(&hash)
        {
            for (payload_status, _) in payload_statuses {
                self.handle_notified_new_payload(wait_group, block_root, hash, payload_status);
            }
        }

        let from_test_block = matches!(origin, BlockOrigin::Test(_));

        // TODO(Grandine Team): Performing the validation here results in the block being added to the
        //                      fork choice store even though it is already known to be invalid.
        //                      The validation should be in `Store::validate_block`,
        //                      but that makes it harder to retry payload statuses.
        //                      That is also why the message sending and task spawning was moved here.
        //                      One possible solution is to check `Mutator.delayed_until_payload` in
        //                      this method before calling `Store::apply_block`.
        // > - If `execution_payload` verification of block's parent by an execution node is *not*
        // >   complete:
        // >   - [REJECT] The block's parent (defined by `block.parent_root`) passes all validation
        // >     (excluding execution node verification of the `block.body.execution_payload`).
        // > - otherwise:
        // >   - [IGNORE] The block's parent (defined by `block.parent_root`) passes all validation
        // >     (including execution node verification of the `block.body.execution_payload`).
        // > Changes in Gloas:
        // > - If `execution_payload` verification of block's execution payload parent by an execution node **is complete**:
        // >   - [REJECT] The block's execution payload parent (defined by `bid.parent_block_hash`) passes all validation.
        let block_api_reply = if let Some(body) = block.message().body().with_payload_bid() {
            let parent_block_hash = body
                .signed_execution_payload_bid()
                .message
                .parent_block_hash;

            // Request payload envelope if fork choice hasn't accepted yet.
            if !origin.is_own() && !self.store.is_payload_verified(block_root) {
                let peer_id = origin.peer_id();
                self.send_to_p2p(P2pMessage::PayloadEnvelopeNeeded(block_root, peer_id));
            }

            // Only check in unfinalized path
            if self
                .store
                .unfinalized_chain_link_by_execution_block_hash(parent_block_hash)
                .is_some_and(ChainLink::is_invalid)
            {
                let (gossip_id, sender) = origin.split();

                if let Some(gossip_id) = gossip_id {
                    self.send_to_p2p(P2pMessage::Ignore(gossip_id));
                }

                (sender, ValidationOutcome::Ignore(false))
            } else {
                let (gossip_id, sender) = origin.split();

                if let Some(gossip_id) = gossip_id {
                    self.send_to_p2p(P2pMessage::Accept(gossip_id));
                }

                (sender, ValidationOutcome::Accept)
            }
        } else if self
            .store
            .chain_link(block_root)
            .is_some_and(ChainLink::is_invalid)
        {
            let (gossip_id, sender) = origin.split();

            if let Some(gossip_id) = gossip_id {
                self.send_to_p2p(P2pMessage::Ignore(gossip_id));
            }

            (sender, ValidationOutcome::Ignore(false))
        } else {
            let (gossip_id, sender) = origin.split();

            if let Some(gossip_id) = gossip_id {
                self.send_to_p2p(P2pMessage::Accept(gossip_id));
            }

            (sender, ValidationOutcome::Accept)
        };

        self.maybe_spawn_block_attestations_task(wait_group, block_root, &block, from_test_block);
        self.maybe_spawn_block_payload_attestations_task(wait_group, block_root, &block);

        if changes.is_finalized_checkpoint_updated() {
            self.has_pending_archive_tasks = false;

            self.archive_finalized(wait_group)?;
            self.prune_delayed_until_payload();
            self.persist_pubkey_cache(wait_group);
            self.spawn_state_cache_prune_task(false, wait_group.clone());

            let finalized_slot = self.store.finalized_slot();

            self.event_channels.prune_after_finalization(finalized_slot);

            if block.phase().is_peerdas_activated() {
                self.try_spawn_persist_data_columns_task(finalized_slot, wait_group.clone());
            }
        }

        let slashable_indices = attester_slashing_results
            .into_iter()
            .flat_map(|result| {
                let origin = AttesterSlashingOrigin::Block;

                result
                    .map_err(|error| {
                        debug_with_peers!(
                            "attester slashing rejected (error: {error}, origin: {origin:?})"
                        )
                    })
                    .unwrap_or_default()
            })
            .collect_vec();

        if !slashable_indices.is_empty() {
            self.store_mut()
                .apply_attester_slashing(slashable_indices)?;
        }

        // The snapshot should be updated before spawning tasks to retry delayed objects or
        // notifying other components to ensure that they cannot observe the store in an
        // inconsistent state.
        self.update_store_snapshot();

        // Reply after the snapshot update so that a block accepted by the API is visible to tasks.
        let (sender, outcome) = block_api_reply;

        reply_block_validation_result_to_http_api(sender, Ok(outcome));

        // Pre-Gloas, do not send API events about optimistic blocks.
        // Clients treat all head events as non-optimistic.
        // Post-Gloas they go out regardless, flagged like head events.
        // A new block has no payload of its own yet.
        // It is optimistic if the payload it rests on is.
        if is_valid || is_post_gloas {
            let execution_optimistic = self
                .store
                .node_payload_status(block_root, false)
                .is_some_and(PayloadStatus::is_optimistic);

            self.event_channels.send_block_event(
                block_slot,
                block_root,
                execution_optimistic,
                block.message().payload_bid(),
            );
        }

        if let Some(objects) = self.take_delayed_until_block(block_root) {
            debug_with_peers!("retrying objects delayed until block {block_root:?}");
            debug_with_peers!(
                "retrying {} pending data column sidecars after block {block_root:?} imported",
                objects.data_column_sidecars.len(),
            );
            self.retry_delayed(objects, wait_group);
        }

        if changes.is_finalized_checkpoint_updated() {
            self.notify_about_finalized_checkpoint();
            self.prune_delayed_after_finalization();
        }

        match changes {
            ApplyBlockChanges::CanonicalChainExtended { .. } => {
                let new_head = self.store.head().clone();

                if let Some(metrics) = self.metrics.as_ref() {
                    Self::track_head_metrics(&new_head, metrics);
                }

                self.send_to_p2p(P2pMessage::HeadChanged(new_head.block_root));

                if new_head.is_valid() || new_head.is_post_gloas() {
                    self.send_head_events(&new_head);

                    self.send_to_validator(ValidatorMessage::Head(
                        wait_group.clone(),
                        new_head.clone(),
                    ));
                }

                // Post-Gloas the payload of the block is processed separately, which sends another
                // update. This one still helps with recovering from temporary EL problems.
                self.notify_forkchoice_updated(&new_head);

                self.maybe_spawn_preprocess_head_state_for_current_slot_task(block_slot);
                self.spawn_preprocess_head_state_for_next_slot_task();
            }
            ApplyBlockChanges::Reorganized { old_head, .. } => {
                self.notify_about_reorganization(wait_group.clone(), &old_head, ReorgSource::Block);
                self.maybe_spawn_preprocess_head_state_for_current_slot_task(block_slot);
                self.spawn_preprocess_head_state_for_next_slot_task();
            }
            ApplyBlockChanges::AlternateChainExtended { .. } => {}
        }

        let post_processing_duration = insertion_time.elapsed();

        features::log!(
            LogBlockProcessingTime,
            "block {block_root:?} post-processed in {post_processing_duration:?}",
        );

        if let Some(metrics) = self.metrics.as_ref() {
            metrics
                .block_post_processing_times
                .observe(post_processing_duration.as_secs_f64());
        }

        // Persisted blocks can be accepted after `process_unfinalized_blocks` has moved on,
        // so the envelope has to be replayed here rather than in that loop.
        if is_persisted && is_post_gloas {
            self.process_persisted_execution_payload_envelope(wait_group, block_root)?;
        }

        Ok(())
    }

    fn reject_block(&mut self, error: AnyhowError, block_root: H256, origin: BlockOrigin) {
        warn_with_peers!(
            "block rejected (error: {error:#}, block root: {block_root:?}, origin: {origin:?})"
        );

        // A bad signature condemns this copy, not the root.
        // Remembering the root would turn away the genuine block and its descendants.
        let condemns_root = !matches!(
            error.downcast_ref(),
            Some(Error::<P>::BlockWithoutValidProposerSignature { .. }),
        );

        // The block or one of its ancestors has an invalid execution payload, so it cannot be
        // imported. Optimistic peers forward such blocks without fault, so they are ignored rather
        // than rejected, and the peer is not penalized:
        //
        // > transmission of an INVALID execution payload via the Req/Resp domain SHOULD NOT cause
        // > a node to be down-scored or disconnected.
        let invalid_payload = matches!(
            error.downcast_ref(),
            Some(
                Error::<P>::InvalidExecutionPayload
                    | Error::<P>::BlockParentHasInvalidPayload { .. }
            ),
        );

        let rejection_reason = if condemns_root {
            MutatorRejectionReason::InvalidBlock
        } else {
            MutatorRejectionReason::InvalidBlockSignature { block_root }
        };

        let sender = match origin {
            BlockOrigin::Gossip(gossip_id) => {
                if invalid_payload {
                    self.send_to_p2p(P2pMessage::Ignore(gossip_id));
                } else {
                    self.send_to_p2p(P2pMessage::Reject(Some(gossip_id), rejection_reason));
                }

                None
            }
            BlockOrigin::Api(sender) => sender,
            BlockOrigin::Requested(peer_id) => {
                if let Some(peer_id) = peer_id
                    && !invalid_payload
                {
                    // During block sync (and especially during non-finality events)
                    // it's important to drop peers that send invalid blocks
                    self.send_to_p2p(P2pMessage::PenalizePeer(peer_id, rejection_reason));
                }

                None
            }
            BlockOrigin::Own | BlockOrigin::Persisted => None,
            BlockOrigin::Test(_) => {
                self.send_to_p2p(P2pMessage::Reject(None, rejection_reason));

                None
            }
        };

        if invalid_payload {
            self.store_mut()
                .register_block_with_invalid_payload(block_root);
            self.update_store_snapshot();
        } else if condemns_root {
            self.store_mut().register_rejected_block(block_root);
            self.update_store_snapshot();
        }

        reply_block_validation_result_to_http_api(sender, Err(error));
    }

    // Returns whether the execution engine and event subscribers have already been notified about
    // the current head, so that callers do not notify them again.
    fn accept_execution_payload_envelope(
        &mut self,
        wait_group: &W,
        envelope: Arc<impl traits::SignedExecutionPayloadEnvelope<P>>,
        is_before_deadline: bool,
        is_persisted: bool,
    ) -> bool {
        let beacon_block_root = envelope.message().block_root();
        let execution_block_hash = envelope.message().block_hash();
        let old_head = self.store.head().clone();
        let head_was_optimistic = self.store.head_node_payload_status().is_optimistic();

        // A verified payload adds the full node of its block to fork choice, so the head may move.
        self.store_mut().apply_execution_payload_envelope(
            envelope,
            is_before_deadline,
            is_persisted,
        );

        self.update_store_snapshot();

        // Handled before the delayed payload statuses, which compare against the head after this.
        let head_changed = self.handle_potential_head_change(
            wait_group,
            &old_head,
            head_was_optimistic,
            ReorgSource::ExecutionPayloadEnvelope,
        );

        let mut payload_statuses_replayed = false;

        // `notify_new_payload` is called during the envelope validation, so the payload status
        // may arrive before the payload is even handled in the mutator
        if let Some(payload_statuses) = self.delayed_until_payload.remove(&execution_block_hash) {
            payload_statuses_replayed = true;

            for (payload_status, _) in payload_statuses {
                self.handle_notified_new_payload(
                    wait_group,
                    beacon_block_root,
                    execution_block_hash,
                    payload_status,
                );
            }
        }

        // A reorganization notifies the execution engine and event subscribers about the new head.
        // Payload statuses replayed after it may change the head's status, so they are told again.
        let head_notified = head_changed && !payload_statuses_replayed;

        if !head_notified {
            self.notify_forkchoice_updated(self.store.head());
        }

        if self.store.head().block_root == beacon_block_root {
            self.prepare_execution_payload_for_head(beacon_block_root);
        }

        self.send_to_validator(ValidatorMessage::PayloadStatusUpdated(
            wait_group.clone(),
            self.store.head().clone(),
        ));

        if let Some(delayed) = self.take_delayed_until_envelope(beacon_block_root) {
            self.retry_delayed(delayed, wait_group);
        }

        self.spawn_persist_execution_payload_envelopes_task(wait_group);

        head_notified
    }

    fn accept_blob_sidecar(&mut self, wait_group: &W, blob_sidecar: &Arc<BlobSidecar<P>>) {
        let block_root = blob_sidecar.signed_block_header.message.hash_tree_root();

        self.store_mut()
            .apply_blob_sidecar(blob_sidecar.clone_arc());

        self.update_store_snapshot();

        if let Some(pending_block) = self.take_delayed_until_blobs(block_root) {
            self.retry_block(wait_group.clone(), pending_block);
        }

        self.event_channels
            .send_blob_sidecar_event(block_root, blob_sidecar);

        if !self.storage.prune_storage_enabled() {
            self.spawn(PersistBlobSidecarsTask {
                store_snapshot: self.owned_store(),
                storage: self.storage.clone_arc(),
                mutator_tx: self.owned_mutator_tx(),
                wait_group: wait_group.clone(),
                metrics: self.metrics.clone(),
            });
        }
    }

    fn accept_data_column_sidecar(
        &mut self,
        wait_group: &W,
        data_column_sidecar: &Arc<DataColumnSidecar<P>>,
        origin: DataColumnSidecarOrigin,
    ) -> DataColumnSidecarOrigin {
        let block_root = data_column_sidecar.beacon_block_root();

        self.store_mut()
            .apply_data_column_sidecar(data_column_sidecar.clone_arc());

        self.update_store_snapshot();

        let accepted_data_columns = self
            .store
            .accepted_data_column_sidecars_count(data_column_sidecar);
        let reconstruction_or_early_import_available = self
            .store
            .is_reconstruction_or_early_import_available_for(&block_root, accepted_data_columns);

        let all_sampling_columns_available =
            accepted_data_columns >= self.store.sampling_columns_count();
        let should_retry_block =
            reconstruction_or_early_import_available || all_sampling_columns_available;

        debug_with_peers!(
            "accepted data column sidecar: {block_root:?}, index: {}, slot: {}, \
            accepted data columns: {accepted_data_columns}, sampling columns count: {}, \
            reconstruction or early import available: {reconstruction_or_early_import_available}, \
            should_retry_block: {should_retry_block}, \
            reconstruction started: {}, origin: {origin:?}",
            data_column_sidecar.index(),
            data_column_sidecar.slot(),
            self.store.sampling_columns_count(),
            self.store.is_sidecars_construction_started(&block_root),
        );

        // During syncing, if we retry everytime when receiving a sidecar, this might spamming the
        // queue, leading to delaying other data column sidecar tasks
        if should_retry_block && let Some(pending_block) = self.take_delayed_until_blobs(block_root)
        {
            self.retry_block(wait_group.clone(), pending_block);
        }

        let identifier: DataColumnIdentifier = data_column_sidecar.as_ref().into();

        if let Some((_, (_, sender))) = self
            .sidecars_pending_reconstruction
            .remove_sync(&identifier)
            && sender.receiver_count() > 0
            && let Err(error) = sender.send(data_column_sidecar.clone_arc())
        {
            debug_with_peers!(
                "unable to send reconstructed data column sidecar to pending requests: \
                {identifier:?}, error: {error:?}",
            )
        }

        // Once all sampling columns are available, retry pending payload envelope.
        if all_sampling_columns_available {
            if let Some(pending_payload_envelope) = self.take_delayed_until_data(block_root) {
                self.retry_execution_payload_envelope(wait_group.clone(), pending_payload_envelope);
            }
        } else if reconstruction_or_early_import_available {
            self.reconstruct_data_columns_for_delayed_envelope(wait_group, block_root);
        }

        self.event_channels
            .send_data_column_sidecar_event(block_root, data_column_sidecar);

        origin
    }

    fn notify_about_finalized_checkpoint(&self) {
        let finalized_checkpoint = self.store.finalized_checkpoint();
        let justified_checkpoint = self.store.justified_checkpoint();
        let head = self.store.head();

        info_with_peers!(
            "new finalized checkpoint \
             (epoch: {}, root: {:?}, head slot: {}, head root: {:?})",
            finalized_checkpoint.epoch,
            finalized_checkpoint.root,
            head.slot(),
            head.block_root,
        );

        self.send_to_p2p(P2pMessage::FinalizedCheckpoint(finalized_checkpoint));
        self.send_to_validator(ValidatorMessage::FinalizedCheckpoint(finalized_checkpoint));

        if let Some(metrics) = self.metrics.as_ref() {
            let state = head.state(&self.store);
            let previous_justified_checkpoint = state.previous_justified_checkpoint();

            metrics.set_beacon_current_justified_epoch(justified_checkpoint.epoch);
            metrics.set_beacon_finalized_epoch(finalized_checkpoint.epoch);
            metrics.set_beacon_previous_justified_epoch(previous_justified_checkpoint.epoch);
        }

        self.event_channels.send_finalized_checkpoint_event(
            head.block_root,
            finalized_checkpoint,
            self.store.head_node_payload_status().is_optimistic(),
        );
    }

    fn notify_about_reorganization(
        &self,
        wait_group: W,
        old_head: &ChainLink<P>,
        reorg_source: ReorgSource,
    ) {
        let new_head = self.store.head().clone();

        self.event_channels.send_chain_reorg_event(
            &self.store,
            &new_head,
            old_head,
            self.store.head_node_payload_status(),
        );

        if let Some(metrics) = self.metrics.as_ref() {
            metrics.beacon_reorgs_total.inc();
        }

        info_with_peers!(
            "chain reorganized (old head: {:?}, new head: {:?}), cause: {reorg_source:?}",
            old_head.block_root,
            new_head.block_root,
        );

        if let Some(metrics) = self.metrics.as_ref() {
            Self::track_head_metrics(&new_head, metrics);
        }

        self.send_to_p2p(P2pMessage::HeadChanged(new_head.block_root));

        if new_head.is_valid() || new_head.is_post_gloas() {
            // Do not send API events about optimistic blocks.
            // Vouch treats all head events as non-optimistic.
            self.send_head_events(&new_head);

            self.send_to_validator(ValidatorMessage::Head(wait_group, new_head.clone()));
        }

        self.notify_forkchoice_updated(&new_head);
    }

    fn request_blobs_from_execution_engine(&self, params: EngineGetBlobsParams<P>) {
        self.execution_engine.get_blobs(params);
    }

    fn notify_forkchoice_updated(&self, new_head: &ChainLink<P>) {
        let store = &self.store;

        let new_head_state = new_head.state(store);

        let Some(state) = new_head_state.post_bellatrix() else {
            return;
        };

        if !predicates::is_merge_transition_complete(state) {
            return;
        }

        let safe_block_hash = store.safe_execution_payload_hash();
        let finalized_block_hash = store.finalized_execution_payload_hash();

        let head_block_hash = if let Some(post_gloas_state) = new_head_state.post_gloas() {
            // Match the branch a proposer building on the head will use.
            if store.should_build_on_full(store.slot()) {
                post_gloas_state.latest_execution_payload_bid().block_hash
            } else {
                post_gloas_state.latest_block_hash()
            }
        } else {
            state.latest_execution_payload_header().block_hash()
        };

        let head_block_root = store.block_root_with_payload(new_head.block_root, head_block_hash);

        if store.phase() >= Phase::Gloas {
            let head_root = new_head.block_root;

            debug_with_peers!(
                "fork choice head at slot {}: {head_root:?} (\
                    block hash: {head_block_hash:?}, \
                    payload status: {:?}, \
                    payload verified: {}, \
                    payload timely: {}, \
                    build on full: {}\
                )",
                new_head.slot(),
                PayloadPresence::from(store.head_payload_status()),
                store.is_payload_verified(head_root),
                store.is_payload_present_timely(head_root),
                store.should_build_on_full(store.slot()),
            );
        }

        self.execution_engine.notify_forkchoice_updated(
            head_block_hash,
            head_block_root,
            safe_block_hash,
            finalized_block_hash,
            Either::Left(new_head.block.phase()),
            None,
        );
    }

    fn send_head_events(&self, head: &ChainLink<P>) {
        match self.calculate_dependent_roots(head) {
            Ok(dependent_roots) => {
                let head_node_payload_status = self.store.head_node_payload_status();
                let execution_optimistic = head_node_payload_status.is_optimistic();

                self.event_channels.send_head_event(
                    head,
                    dependent_roots,
                    head_node_payload_status,
                );

                self.event_channels.send_head_v2_event(
                    head,
                    self.store.head_payload_status(),
                    dependent_roots,
                    execution_optimistic,
                );
            }
            Err(error) => {
                warn_with_peers!("unable to calculate dependent roots for head events: {error}")
            }
        }
    }

    // This may even involve a DB lookup so it would be best
    // if we can avoid making it if no event listeners are present
    fn calculate_dependent_roots(&self, head: &ChainLink<P>) -> Result<DependentRootsBundle> {
        let state = head.state(&self.store);
        let current_epoch = accessors::get_current_epoch(&state);
        let previous_epoch = accessors::get_previous_epoch(&state);

        let current_duty_dependent_root =
            self.storage
                .dependent_root(&self.store, &state, current_epoch)?;

        let previous_duty_dependent_root =
            self.storage
                .dependent_root(&self.store, &state, previous_epoch)?;

        Ok(DependentRootsBundle {
            current_duty_dependent_root,
            previous_duty_dependent_root,
        })
    }

    fn delay_block_until_blobs(&mut self, beacon_block_root: H256, pending_block: PendingBlock<P>) {
        self.store_mut()
            .delay_block_at_slot(pending_block.block.item.message().slot(), beacon_block_root);
        self.update_store_snapshot();

        self.delayed_until_blobs
            .insert(beacon_block_root, pending_block);
    }

    fn total_unverified_delayed_blocks_until_block(&self) -> usize {
        self.delayed_until_block
            .values()
            .map(|delayed| delayed.unverified_blocks.len())
            .sum::<usize>()
    }

    // Gossip blocks with a verified signature parked until their parent:
    // in total and from `proposer_index`.
    fn delayed_gossip_blocks_until_block(&self, proposer_index: ValidatorIndex) -> (usize, usize) {
        self.delayed_until_block
            .values()
            .flat_map(|delayed| &delayed.blocks)
            .filter(|pending| matches!(pending.origin, BlockOrigin::Gossip(_)))
            .fold((0, 0), |(total, from_proposer), pending| {
                let same_proposer = pending.block.item.message().proposer_index() == proposer_index;

                (
                    total.saturating_add(1),
                    from_proposer.saturating_add(usize::from(same_proposer)),
                )
            })
    }

    // Removes the verified gossip block with the lowest slot below `slot` parked until its parent,
    // only from `proposer_index` if given. Returns it with its root.
    // Low slots go first: their parents are the least likely to arrive.
    // Blocks that other parked blocks wait for are kept, so importing them still cascades.
    fn evict_delayed_gossip_block_until_block(
        &mut self,
        slot: Slot,
        proposer_index: Option<ValidatorIndex>,
    ) -> Option<(PendingBlock<P>, H256)> {
        let candidates = self
            .delayed_until_block
            .iter()
            .flat_map(|(parent_root, delayed)| {
                delayed
                    .blocks
                    .iter()
                    .enumerate()
                    .map(move |(index, pending)| (*parent_root, index, pending))
            })
            .filter(|(_, _, pending)| {
                let message = pending.block.item.message();

                matches!(pending.origin, BlockOrigin::Gossip(_))
                    && message.slot() < slot
                    && proposer_index.is_none_or(|index| message.proposer_index() == index)
            })
            .sorted_by_key(|(_, _, pending)| pending.block.item.message().slot());

        // Block roots are cached after gossip validation, so hashing here is cheap.
        // Only verified blocks protect their parent: anyone can park an unverified one.
        let (parent_root, index, block_root) = candidates
            .map(|(parent_root, index, pending)| {
                (
                    parent_root,
                    index,
                    pending.block.item.message().hash_tree_root(),
                )
            })
            .find(|(_, _, block_root)| {
                self.delayed_until_block
                    .get(block_root)
                    .is_none_or(|delayed| delayed.blocks.is_empty())
            })?;

        let delayed = self.delayed_until_block.get_mut(&parent_root)?;
        let evicted = delayed.blocks.swap_remove(index);

        if delayed.is_empty() {
            self.delayed_until_block.remove(&parent_root);
        }

        Some((evicted, block_root))
    }

    // Returns a block evicted to make room and its root, if any.
    fn try_delay_block_until_parent(
        &mut self,
        pending_block: PendingBlock<P>,
    ) -> Result<Option<(PendingBlock<P>, H256)>> {
        // Blocks produced by the application itself should never be delayed.
        assert!(!matches!(pending_block.origin, BlockOrigin::Own));

        let parent_root = pending_block.block.item.message().parent_root();
        let mut evicted = None;

        if pending_block.block.base_signature_status.is_verified() {
            if matches!(pending_block.origin, BlockOrigin::Gossip(_)) {
                let proposer_index = pending_block.block.item.message().proposer_index();
                let slot = pending_block.block.item.message().slot();
                let (total, from_proposer) = self.delayed_gossip_blocks_until_block(proposer_index);

                // Without eviction, stale blocks would hold the places until finalization.
                // Making room in the proposer's quota also makes room in the total.
                let evict_from =
                    if from_proposer >= MAX_DELAYED_GOSSIP_BLOCKS_UNTIL_BLOCK_PER_PROPOSER {
                        Some(Some(proposer_index))
                    } else if total >= MAX_DELAYED_GOSSIP_BLOCKS_UNTIL_BLOCK {
                        Some(None)
                    } else {
                        None
                    };

                if let Some(proposer_index) = evict_from {
                    evicted = Some(
                        self.evict_delayed_gossip_block_until_block(slot, proposer_index)
                            .ok_or(Error::<P>::DelayedUntilParentQueueFull)?,
                    );
                }
            }

            self.delayed_until_block
                .entry(parent_root)
                .or_default()
                .blocks
                .push(pending_block);
        } else if self.total_unverified_delayed_blocks_until_block()
            < MAX_DELAYED_BLOCKS_UNTIL_BLOCK
        {
            self.delayed_until_block
                .entry(parent_root)
                .or_default()
                .unverified_blocks
                .push(pending_block);
        } else {
            return Err(Error::<P>::DelayedUntilParentQueueFull.into());
        }

        Ok(evicted)
    }

    fn delay_block_until_payload_envelope(
        &mut self,
        parent_root: H256,
        pending_block: PendingBlock<P>,
    ) {
        self.delayed_until_envelope
            .entry(parent_root)
            .or_default()
            .blocks
            .push(pending_block);
    }

    fn delay_aggregate_and_proof_until_block(
        &mut self,
        wait_group: &W,
        pending_aggregate_and_proof: PendingAggregateAndProof<P>,
        block_root: H256,
    ) {
        if self.store.contains_block(block_root) {
            self.retry_aggregate_and_proof(wait_group.clone(), pending_aggregate_and_proof);
        } else {
            trace_with_peers!(
                "aggregate and proof delayed until block \
                 (pending_aggregate_and_proof: {pending_aggregate_and_proof:?}, \
                  block_root: {block_root:?})",
            );

            let peer_id = pending_aggregate_and_proof
                .origin
                .gossip_id_ref()
                .map(|gossip_id| gossip_id.source);

            self.send_to_p2p(P2pMessage::BlockNeeded(block_root, peer_id));

            self.delayed_until_block
                .entry(block_root)
                .or_default()
                .aggregates
                .push(pending_aggregate_and_proof);
        }
    }

    fn delay_attestation_until_block(
        &mut self,
        wait_group: &W,
        pending_attestation: PendingAttestation<P>,
        block_root: H256,
    ) {
        if self.store.contains_block(block_root) {
            self.retry_attestation(wait_group.clone(), pending_attestation);
        } else {
            trace_with_peers!(
                "attestation delayed until block \
                 (pending_attestation: {pending_attestation:?}, block_root: {block_root:?})",
            );

            let peer_id = pending_attestation
                .origin
                .gossip_id_ref()
                .map(|gossid_id| gossid_id.source);

            self.send_to_p2p(P2pMessage::BlockNeeded(block_root, peer_id));

            // Attestations produced by the application itself should never be delayed.
            assert!(!matches!(
                pending_attestation.origin,
                AttestationOrigin::Own(_),
            ));

            self.delayed_until_block
                .entry(block_root)
                .or_default()
                .attestations
                .push(pending_attestation);
        }
    }

    fn delay_attestation_until_payload(
        &mut self,
        wait_group: &W,
        attestation: PendingAttestation<P>,
        block_root: H256,
    ) {
        if self.store.is_payload_verified(block_root) {
            self.retry_attestation(wait_group.clone(), attestation);
        } else {
            let peer_id = attestation
                .origin
                .gossip_id_ref()
                .map(|gossip_id| gossip_id.source);
            self.send_to_p2p(P2pMessage::PayloadEnvelopeNeeded(block_root, peer_id));

            self.delayed_until_envelope
                .entry(block_root)
                .or_default()
                .attestations
                .push(attestation);
        }
    }

    fn try_delay_execution_payload_envelope_until_block(
        &mut self,
        wait_group: W,
        pending_execution_payload_envelope: PendingExecutionPayloadEnvelope<P>,
        beacon_block_root: H256,
    ) -> Result<()> {
        if self.store.contains_block(beacon_block_root) {
            self.retry_execution_payload_envelope(wait_group, pending_execution_payload_envelope);
            return Ok(());
        }

        let evicted = make_room_for_delayed_execution_payload_envelope(
            &mut self.delayed_until_block,
            &pending_execution_payload_envelope,
        )?;

        if let Some((evicted_block_root, evicted)) = evicted {
            let evicted_slot = evicted.execution_payload_envelope.slot();
            let slot = pending_execution_payload_envelope
                .execution_payload_envelope
                .slot();

            debug_with_peers!(
                "evicted execution payload envelope delayed until block \
                 (beacon_block_root: {evicted_block_root:?}, slot: {evicted_slot}) \
                 to make room for envelope at slot {slot}"
            );

            self.send_to_p2p(P2pMessage::IgnoreWithReason(
                evicted
                    .origin
                    .gossip_id()
                    .filter(|_| !evicted.gossip_outcome_reported),
                MutatorIgnoreReason::ExecutionPayloadEnvelopeQueueFull {
                    payload_envelope_identifier: evicted.execution_payload_envelope.as_ref().into(),
                },
            ));
        }

        trace_with_peers!(
            "execution payload envelope delayed until block \
             (beacon_block_root: {beacon_block_root:?})",
        );

        let peer_id = pending_execution_payload_envelope
            .origin
            .gossip_id_ref()
            .map(|gossip_id| gossip_id.source);
        self.send_to_p2p(P2pMessage::BlockNeeded(beacon_block_root, peer_id));

        self.delayed_until_block
            .entry(beacon_block_root)
            .or_default()
            .execution_payload_envelopes
            .push(pending_execution_payload_envelope);

        Ok(())
    }

    // Must be called before `Mutator::delay_execution_payload_envelope_until_data`.
    // That reports the outcome of a duplicate, which would otherwise be reported twice.
    fn accept_unless_already_delayed_until_data(
        &self,
        beacon_block_root: H256,
        pending_execution_payload_envelope: &mut PendingExecutionPayloadEnvelope<P>,
    ) {
        if self.delayed_until_data.contains_key(&beacon_block_root)
            || pending_execution_payload_envelope.gossip_outcome_reported
        {
            return;
        }

        if let Some(gossip_id) = pending_execution_payload_envelope.origin.gossip_id() {
            self.send_to_p2p(P2pMessage::Accept(gossip_id));
            pending_execution_payload_envelope.gossip_outcome_reported = true;
        }
    }

    fn delay_execution_payload_envelope_until_data(
        &mut self,
        beacon_block_root: H256,
        pending_execution_payload_envelope: PendingExecutionPayloadEnvelope<P>,
    ) {
        match self.delayed_until_data.entry(beacon_block_root) {
            // Envelopes are only delayed after they have been validated, so this is a duplicate.
            // The first one is kept because it may have been seen before the deadline.
            Entry::Occupied(mut entry) => {
                debug_with_peers!(
                    "duplicate execution payload envelope is already delayed until data \
                     (beacon_block_root: {beacon_block_root:?})"
                );

                let delayed = entry.get_mut();

                // Events are only sent for envelopes from some origins, such as gossip.
                // An envelope fetched by root does not send them, so it takes the duplicate's
                // origin. The duplicate is accepted at once, as it would be if it had come first.
                if !delayed.origin.should_generate_event()
                    && pending_execution_payload_envelope
                        .origin
                        .should_generate_event()
                {
                    let PendingExecutionPayloadEnvelope {
                        origin,
                        gossip_outcome_reported,
                        ..
                    } = pending_execution_payload_envelope;

                    let gossip_id = origin.gossip_id().filter(|_| !gossip_outcome_reported);

                    delayed.origin = origin;
                    delayed.gossip_outcome_reported =
                        gossip_outcome_reported || gossip_id.is_some();

                    if let Some(gossip_id) = gossip_id {
                        self.send_to_p2p(P2pMessage::Accept(gossip_id));
                    }

                    return;
                }

                let (gossip_id, sender) = pending_execution_payload_envelope.origin.split();

                if let Some(gossip_id) = gossip_id
                    && !pending_execution_payload_envelope.gossip_outcome_reported
                {
                    self.send_to_p2p(P2pMessage::Ignore(gossip_id));
                }

                // A valid envelope is already known, so this one may be published.
                reply_payload_envelope_validation_result_to_http_api(
                    sender,
                    Ok(ValidationOutcome::Ignore(true)),
                );
            }
            Entry::Vacant(entry) => {
                entry.insert(pending_execution_payload_envelope);
            }
        }
    }

    fn delay_proposer_preferences_until_block(
        &mut self,
        wait_group: W,
        pending_proposer_preferences: PendingProposerPreferences,
        block_root: H256,
    ) {
        if self.store.contains_block(block_root) {
            self.retry_proposer_preferences(wait_group, pending_proposer_preferences);
        } else {
            let from_gossip = is_gossip_proposer_preferences(&pending_proposer_preferences);

            // Their signatures are checked only once the dependent block is known.
            if from_gossip
                && self.delayed_gossip_proposer_preferences_until_block
                    >= max_delayed_gossip_proposer_preferences_until_block::<P>()
            {
                if let Some(metrics) = self.metrics.as_ref() {
                    metrics.register_mutator_proposer_preferences(&["delayed_until_block_full"]);
                }

                debug_with_peers!(
                    "proposer preferences dropped: too many delayed until block \
                     (block_root: {block_root:?})",
                );

                if let Some(gossip_id) = pending_proposer_preferences.origin.gossip_id_ref() {
                    self.send_to_p2p(P2pMessage::Ignore(gossip_id.clone()));
                }

                return;
            }

            // Counted here, after the cap check.
            if let Some(metrics) = self.metrics.as_ref() {
                metrics.register_mutator_proposer_preferences(&["delayed_until_block"]);
            }

            trace_with_peers!(
                "proposer preferences delayed until checkpoint block (block_root: {block_root:?})",
            );

            let peer_id = pending_proposer_preferences
                .origin
                .gossip_id_ref()
                .map(|gossip_id| gossip_id.source);

            self.send_to_p2p(P2pMessage::BlockNeeded(block_root, peer_id));

            self.delayed_until_block
                .entry(block_root)
                .or_default()
                .proposer_preferences
                .push(pending_proposer_preferences);

            if from_gossip {
                self.delayed_gossip_proposer_preferences_until_block = self
                    .delayed_gossip_proposer_preferences_until_block
                    .saturating_add(1);
            }
        }
    }

    fn retry_proposer_preferences(&self, wait_group: W, pending: PendingProposerPreferences) {
        trace_with_peers!("retrying delayed proposer preferences");

        self.spawn(ProposerPreferencesTask {
            store_snapshot: self.owned_store(),
            mutator_tx: self.owned_mutator_tx(),
            wait_group,
            signed_preferences: pending.signed_preferences,
            origin: pending.origin,
        });
    }

    fn delay_payload_attestation_until_block(
        &mut self,
        wait_group: &W,
        pending_payload_attestation: PayloadAttestationItem<P>,
        block_root: H256,
        request_envelope: bool,
    ) {
        let peer_id = pending_payload_attestation.origin.peer_id();

        if self.store.contains_block(block_root) {
            if request_envelope {
                self.send_to_p2p(P2pMessage::PayloadEnvelopeNeeded(block_root, peer_id));
            }

            self.retry_payload_attestation(wait_group.clone(), pending_payload_attestation);
        } else {
            let from_gossip = is_gossip_payload_attestation(&pending_payload_attestation);

            if from_gossip
                && self.delayed_gossip_payload_attestations_until_block
                    >= max_delayed_gossip_payload_attestations_until_block::<P>()
            {
                if let Some(metrics) = self.metrics.as_ref() {
                    metrics.register_mutator_payload_attestation(&["delayed_until_block_full"]);
                }

                debug_with_peers!(
                    "payload attestation dropped: too many delayed until block \
                     (block_root: {block_root:?})",
                );

                if let Some(gossip_id) = pending_payload_attestation.origin.gossip_id() {
                    self.send_to_p2p(P2pMessage::Ignore(gossip_id));
                }

                return;
            }

            // Messages are counted here, after the cap check. Votes from blocks are not.
            if request_envelope && let Some(metrics) = self.metrics.as_ref() {
                metrics.register_mutator_payload_attestation(&["delayed_until_block"]);
            }

            if request_envelope {
                self.send_to_p2p(P2pMessage::PayloadEnvelopeNeeded(block_root, peer_id));
            }

            trace_with_peers!(
                "payload attestation delayed until block \
                 (pending_payload_attestation: {pending_payload_attestation:?}, block_root: {block_root:?})",
            );

            let peer_id = pending_payload_attestation
                .origin
                .gossip_id_ref()
                .map(|gossid_id| gossid_id.source);

            self.send_to_p2p(P2pMessage::BlockNeeded(block_root, peer_id));

            self.delayed_until_block
                .entry(block_root)
                .or_default()
                .payload_attestations
                .push(pending_payload_attestation);

            if from_gossip {
                self.delayed_gossip_payload_attestations_until_block = self
                    .delayed_gossip_payload_attestations_until_block
                    .saturating_add(1);
            }
        }
    }

    fn delay_payload_status_until_block(
        &mut self,
        beacon_block_root: H256,
        payload_status: PayloadStatusV1,
    ) {
        debug_with_peers!(
            "payload status handling delayed until block \
             (payload_status: {payload_status:?}, beacon_block_root: {beacon_block_root:?})",
        );

        let pending_payload_status = (payload_status, self.store.head().slot());

        self.delayed_until_block
            .entry(beacon_block_root)
            .or_default()
            .payload_status = Some(pending_payload_status);
    }

    fn try_delay_block_until_slot(&mut self, pending_block: PendingBlock<P>) -> Result<()> {
        // Requested blocks can also be delayed until a slot if the slot isn't updated on time.
        // Blocks produced by the application itself should never be delayed.
        assert!(!matches!(pending_block.origin, BlockOrigin::Own));

        let slot = pending_block.block.item.message().slot();
        let entry = self.delayed_until_slot.entry(slot).or_default();

        if entry.blocks.len() < MAX_DELAYED_FUTURE_BLOCKS_PER_SLOT {
            entry.blocks.push(pending_block);
        } else {
            return Err(Error::<P>::BlockSlotQueueFull { slot }.into());
        }

        Ok(())
    }

    fn delay_aggregate_and_proof_until_slot(
        &mut self,
        wait_group: &W,
        pending_aggregate_and_proof: PendingAggregateAndProof<P>,
    ) {
        let slot = pending_aggregate_and_proof
            .aggregate_and_proof
            .message()
            .aggregate()
            .data()
            .slot;

        if slot <= self.store.slot() {
            self.retry_aggregate_and_proof(wait_group.clone(), pending_aggregate_and_proof);
        } else {
            trace_with_peers!(
                "aggregate and proof delayed until slot: {pending_aggregate_and_proof:?}"
            );

            self.delayed_until_slot
                .entry(slot)
                .or_default()
                .aggregates
                .push(pending_aggregate_and_proof);
        }
    }

    fn delay_attestation_until_slot(
        &mut self,
        wait_group: &W,
        pending_attestation: PendingAttestation<P>,
    ) {
        let slot = pending_attestation.slot();

        if slot <= self.store.slot() {
            self.retry_attestation(wait_group.clone(), pending_attestation);
        } else {
            trace_with_peers!("attestation delayed until slot: {pending_attestation:?}");

            // Attestations produced by the application itself should never be delayed.
            // Attestations included in blocks should never be delayed until a slot
            // because at least one slot must have passed since they were published.
            assert!(!matches!(
                pending_attestation.origin,
                AttestationOrigin::Own(_) | AttestationOrigin::Block(_),
            ));

            self.delayed_until_slot
                .entry(pending_attestation.slot())
                .or_default()
                .attestations
                .push(pending_attestation);
        }
    }

    fn delay_blob_sidecar_until_state(
        &mut self,
        pending_blob_sidecar: PendingBlobSidecar<P>,
        block_root: H256,
    ) {
        let slot = pending_blob_sidecar
            .blob_sidecar
            .signed_block_header
            .message
            .slot;

        self.delayed_until_state
            .entry((block_root, slot))
            .or_default()
            .blob_sidecars
            .push(pending_blob_sidecar);
    }

    fn try_delay_blob_sidecar_until_parent(
        &mut self,
        pending_blob_sidecar: PendingBlobSidecar<P>,
    ) -> Result<()> {
        let parent_root = pending_blob_sidecar
            .blob_sidecar
            .signed_block_header
            .message
            .parent_root;

        let epoch = misc::compute_epoch_at_slot::<P>(
            pending_blob_sidecar
                .blob_sidecar
                .signed_block_header
                .message
                .slot,
        );

        let max_delayed_blobs_until_block = MAX_DELAYED_BLOCKS_UNTIL_BLOCK.saturating_mul(
            usize::try_from(self.store.chain_config().max_blobs_per_block(epoch))?,
        );

        let total_delayed_blobs_until_block = self
            .delayed_until_block
            .values()
            .map(|delayed| delayed.blob_sidecars.len())
            .sum::<usize>();

        if total_delayed_blobs_until_block < max_delayed_blobs_until_block {
            self.delayed_until_block
                .entry(parent_root)
                .or_default()
                .blob_sidecars
                .push(pending_blob_sidecar);
        } else {
            return Err(Error::<P>::DelayedUntilParentQueueFull.into());
        }

        Ok(())
    }

    fn try_delay_blob_sidecar_until_slot(
        &mut self,
        pending_blob_sidecar: PendingBlobSidecar<P>,
    ) -> Result<()> {
        let slot = pending_blob_sidecar
            .blob_sidecar
            .signed_block_header
            .message
            .slot;

        let epoch = misc::compute_epoch_at_slot::<P>(slot);

        let max_blobs_per_slot = MAX_DELAYED_FUTURE_BLOCKS_PER_SLOT.saturating_mul(
            usize::try_from(self.store.chain_config().max_blobs_per_block(epoch))?,
        );

        let entry = self.delayed_until_slot.entry(slot).or_default();

        if entry.blob_sidecars.len() < max_blobs_per_slot {
            entry.blob_sidecars.push(pending_blob_sidecar);
        } else {
            return Err(Error::<P>::BlobSidecarSlotQueueFull { slot }.into());
        }

        Ok(())
    }

    fn try_delay_data_column_sidecar_until_state(
        &mut self,
        pending_data_column_sidecar: PendingDataColumnSidecar<P>,
        block_root: H256,
    ) -> Result<()> {
        // Gossip sidecars are evicted oldest first.
        // One for a block that has not arrived within a few slots is rarely needed,
        // and fake ones at a low slot must not hold the queue until finalization.
        // Sync needs the lowest slots first, so its sidecars keep the usual policy.
        let eviction = if pending_data_column_sidecar.origin.is_from_sync() {
            Eviction::HighestSlot
        } else {
            Eviction::LowestSlot
        };

        let evicted = make_room_for_delayed_data_column_sidecar(
            &mut self.delayed_until_state,
            &pending_data_column_sidecar,
            self.store.sampling_columns_count(),
            eviction,
        )
        .map_err(|_| Error::<P>::DelayedUntilStateQueueFull)?;

        if let Some(((evicted_block_root, evicted_slot), evicted)) = evicted {
            let slot = pending_data_column_sidecar.data_column_sidecar.slot();

            debug_with_peers!(
                "evicted data column sidecar delayed until state \
                 (block_root: {evicted_block_root:?}, slot: {evicted_slot}) \
                 to make room for data column sidecar at slot {slot}"
            );

            self.send_to_p2p(P2pMessage::IgnoreWithReason(
                evicted.origin.gossip_id(),
                MutatorIgnoreReason::DataColumnQueueFull {
                    data_column_identifier: evicted.data_column_sidecar.as_ref().into(),
                },
            ));
        }

        let slot = pending_data_column_sidecar.data_column_sidecar.slot();

        self.delayed_until_state
            .entry((block_root, slot))
            .or_default()
            .data_column_sidecars
            .push(pending_data_column_sidecar);

        Ok(())
    }

    fn try_delay_data_column_sidecar_until_parent(
        &mut self,
        pending_data_column_sidecar: PendingDataColumnSidecar<P>,
    ) -> Result<()> {
        let Some(parent_root) = pending_data_column_sidecar
            .data_column_sidecar
            .pre_gloas()
            .map(|sidecar| sidecar.signed_block_header.message.parent_root)
        else {
            return Ok(());
        };

        self.try_delay_data_column_sidecar_until_block(pending_data_column_sidecar, parent_root)
            .map_err(|_| Error::<P>::DelayedUntilParentQueueFull.into())
    }

    fn try_delay_data_column_sidecar_until_block(
        &mut self,
        pending_data_column_sidecar: PendingDataColumnSidecar<P>,
        block_root: H256,
    ) -> Result<()> {
        // Gossip sidecars waiting for their block (Gloas) or their parent (before Gloas) are
        // evicted oldest first, as in the until-state queue. Sync keeps the lowest slots.
        // Gloas sidecars are queued after only a shape check, so anyone can fill the queue.
        // Junk at a low slot must not keep newer gossip sidecars out until finalization.
        let eviction = if pending_data_column_sidecar.origin.is_from_sync() {
            Eviction::HighestSlot
        } else {
            Eviction::LowestSlot
        };

        let evicted = make_room_for_delayed_data_column_sidecar(
            &mut self.delayed_until_block,
            &pending_data_column_sidecar,
            self.store.sampling_columns_count(),
            eviction,
        )?;

        if let Some((evicted_block_root, evicted)) = evicted {
            let evicted_slot = evicted.data_column_sidecar.slot();
            let slot = pending_data_column_sidecar.data_column_sidecar.slot();

            debug_with_peers!(
                "evicted data column sidecar delayed until block \
                 (block_root: {evicted_block_root:?}, slot: {evicted_slot}) \
                 to make room for data column sidecar at slot {slot}"
            );

            self.send_to_p2p(P2pMessage::IgnoreWithReason(
                evicted.origin.gossip_id(),
                MutatorIgnoreReason::DataColumnQueueFull {
                    data_column_identifier: evicted.data_column_sidecar.as_ref().into(),
                },
            ));
        }

        self.delayed_until_block
            .entry(block_root)
            .or_default()
            .data_column_sidecars
            .push(pending_data_column_sidecar);

        Ok(())
    }

    fn try_delay_data_column_sidecar_until_slot(
        &mut self,
        pending_data_column_sidecar: PendingDataColumnSidecar<P>,
    ) -> Result<()> {
        let slot = pending_data_column_sidecar.data_column_sidecar.slot();
        let entry = self.delayed_until_slot.entry(slot).or_default();

        let max_data_columns_per_slot =
            MAX_DELAYED_FUTURE_BLOCKS_PER_SLOT.saturating_mul(P::NumberOfColumns::USIZE);

        if entry.data_column_sidecars.len() < max_data_columns_per_slot {
            entry.data_column_sidecars.push(pending_data_column_sidecar);
        } else {
            return Err(Error::<P>::DataColumnSidecarSlotQueueFull { slot }.into());
        }

        Ok(())
    }

    fn take_delayed_until_blobs(&mut self, block_root: H256) -> Option<PendingBlock<P>> {
        self.delayed_until_blobs.remove(&block_root)
    }

    fn take_delayed_until_block(&mut self, block_root: H256) -> Option<Delayed<P>> {
        let delayed = self.delayed_until_block.remove(&block_root)?;

        let payload_attestations = delayed
            .payload_attestations
            .iter()
            .filter(|pending| is_gossip_payload_attestation(pending))
            .count();

        self.delayed_gossip_payload_attestations_until_block = self
            .delayed_gossip_payload_attestations_until_block
            .saturating_sub(payload_attestations);

        let proposer_preferences = delayed
            .proposer_preferences
            .iter()
            .filter(|pending| is_gossip_proposer_preferences(pending))
            .count();

        self.delayed_gossip_proposer_preferences_until_block = self
            .delayed_gossip_proposer_preferences_until_block
            .saturating_sub(proposer_preferences);

        Some(delayed)
    }

    fn take_delayed_until_slot(
        &mut self,
        slot: Slot,
    ) -> impl Iterator<Item = Delayed<P>> + use<P, E, W, TS, PS, LS, NS, SS, VS> {
        match slot.checked_add(1) {
            Some(next_slot) => {
                let later = self.delayed_until_slot.split_off(&next_slot);
                core::mem::replace(&mut self.delayed_until_slot, later)
            }
            None => core::mem::take(&mut self.delayed_until_slot),
        }
        .into_values()
    }

    fn take_delayed_until_state(&mut self, block_root: H256, slot: Slot) -> Option<Delayed<P>> {
        self.delayed_until_state.remove(&(block_root, slot))
    }

    fn take_delayed_until_data(
        &mut self,
        block_root: H256,
    ) -> Option<PendingExecutionPayloadEnvelope<P>> {
        self.delayed_until_data.remove(&block_root)
    }

    fn take_delayed_until_envelope(&mut self, beacon_block_root: H256) -> Option<Delayed<P>> {
        self.delayed_until_envelope.remove(&beacon_block_root)
    }

    // `wait_group` is a reference not just to pass Clippy lints but for correctness as well.
    // The referenced value must not be dropped before the current message is handled.
    fn retry_delayed(&self, delayed: Delayed<P>, wait_group: &W) {
        let Delayed {
            blocks,
            unverified_blocks,
            // Delayed payload status update is applied before accepting block,
            // so a bit earlier than the other delayed items.
            payload_status: _,
            aggregates,
            attestations,
            execution_payload_envelopes,
            payload_attestations,
            blob_sidecars,
            data_column_sidecars,
            proposer_preferences,
        } = delayed;

        for pending_block in blocks {
            self.retry_block(wait_group.clone(), pending_block);
        }

        for pending_block in unverified_blocks {
            self.retry_block(wait_group.clone(), pending_block);
        }

        for pending_aggregate_and_proof in aggregates {
            self.retry_aggregate_and_proof(wait_group.clone(), pending_aggregate_and_proof);
        }

        for pending_attestation in attestations {
            self.retry_attestation(wait_group.clone(), pending_attestation);
        }

        for pending_execution_payload_envelope in execution_payload_envelopes {
            self.retry_execution_payload_envelope(
                wait_group.clone(),
                pending_execution_payload_envelope,
            );
        }

        for pending_payload_attestation in payload_attestations {
            self.retry_payload_attestation(wait_group.clone(), pending_payload_attestation);
        }

        for pending_blob_sidecar in blob_sidecars {
            self.retry_blob_sidecar(wait_group.clone(), pending_blob_sidecar, None);
        }

        for pending_data_column_sidecar in data_column_sidecars {
            self.retry_data_column_sidecar(wait_group.clone(), pending_data_column_sidecar, None);
        }

        for pending_proposer_preferences in proposer_preferences {
            self.retry_proposer_preferences(wait_group.clone(), pending_proposer_preferences);
        }
    }

    #[instrument(skip_all, level = "debug", parent = &pending_block.tracing_span)]
    fn retry_block(&self, wait_group: W, pending_block: PendingBlock<P>) {
        debug_with_peers!(
            "retrying delayed block: {:?}",
            pending_block.block.item.message().hash_tree_root(),
        );

        let PendingBlock {
            block,
            origin,
            processing_timings,
            tracing_span,
        } = pending_block;

        let processing_timings = processing_timings.processing();

        self.spawn(BlockTask {
            store_snapshot: self.owned_store(),
            block_processor: self.block_processor.clone_arc(),
            execution_engine: self.execution_engine.clone(),
            mutator_tx: self.owned_mutator_tx(),
            wait_group,
            block,
            origin,
            processing_timings,
            metrics: self.metrics.clone(),
            tracing_span,
        });
    }

    fn retry_attestation(&self, wait_group: W, attestation: PendingAttestation<P>) {
        trace_with_peers!("retrying delayed attestation: {attestation:?}");

        if attestation.verify_signatures() {
            self.send_to_attestation_verifier(AttestationVerifierMessage::Attestation {
                wait_group,
                attestation,
            });
        } else {
            self.spawn(AttestationTask {
                store_snapshot: self.owned_store(),
                mutator_tx: self.owned_mutator_tx(),
                wait_group,
                attestation,
                metrics: self.metrics.clone(),
            });
        }
    }

    fn retry_execution_payload_envelope(
        &self,
        wait_group: W,
        pending_execution_payload_envelope: PendingExecutionPayloadEnvelope<P>,
    ) {
        trace_with_peers!("retrying delayed execution payload envelope");

        let PendingExecutionPayloadEnvelope {
            execution_payload_envelope,
            origin,
            verification_status,
            gossip_outcome_reported,
            seen_before_deadline,
            processing_timings,
            tracing_span,
        } = pending_execution_payload_envelope;

        self.spawn(ExecutionPayloadEnvelopeTask {
            store_snapshot: self.owned_store(),
            mutator_tx: self.owned_mutator_tx(),
            execution_engine: self.execution_engine.clone(),
            wait_group,
            execution_payload_envelope,
            origin,
            verification_status,
            gossip_outcome_reported,
            seen_before_deadline,
            processing_timings,
            metrics: self.metrics.clone(),
            tracing_span,
        });
    }

    fn retry_payload_attestation(
        &self,
        wait_group: W,
        payload_attestation: PayloadAttestationItem<P>,
    ) {
        trace_with_peers!("retrying delayed payload attestation: {payload_attestation:?}");

        self.spawn(PayloadAttestationTask {
            store_snapshot: self.owned_store(),
            mutator_tx: self.owned_mutator_tx(),
            wait_group,
            payload_attestation,
            metrics: self.metrics.clone(),
        });
    }

    fn retry_tick(&mut self, wait_group: &W, tick: Tick) -> Result<()> {
        debug_with_peers!("retrying delayed tick: {tick:?}");

        self.handle_tick(wait_group, tick)
    }

    fn retry_aggregate_and_proof(
        &self,
        wait_group: W,
        pending_aggregate_and_proof: PendingAggregateAndProof<P>,
    ) {
        trace_with_peers!("retrying delayed aggregate and proof: {pending_aggregate_and_proof:?}");

        let PendingAggregateAndProof {
            aggregate_and_proof,
            origin,
        } = pending_aggregate_and_proof;

        self.send_to_attestation_verifier(AttestationVerifierMessage::AggregateAndProof {
            wait_group,
            aggregate_and_proof,
            origin,
        });
    }

    fn retry_blob_sidecar(
        &self,
        wait_group: W,
        pending_blob_sidecar: PendingBlobSidecar<P>,
        state: Option<Arc<BeaconState<P>>>,
    ) {
        trace_with_peers!("retrying delayed blob sidecar: {pending_blob_sidecar:?}");

        let PendingBlobSidecar {
            blob_sidecar,
            block_seen,
            origin,
            submission_time,
        } = pending_blob_sidecar;

        self.spawn(BlobSidecarTask {
            store_snapshot: self.owned_store(),
            mutator_tx: self.owned_mutator_tx(),
            wait_group,
            blob_sidecar,
            state,
            block_seen,
            origin,
            submission_time,
            metrics: self.metrics.clone(),
        });
    }

    fn retry_data_column_sidecar(
        &self,
        wait_group: W,
        pending_data_column_sidecar: PendingDataColumnSidecar<P>,
        state: Option<Arc<BeaconState<P>>>,
    ) {
        trace_with_peers!("retrying delayed data column sidecar: {pending_data_column_sidecar:?}");

        let PendingDataColumnSidecar {
            data_column_sidecar,
            block_seen,
            origin,
            submission_time,
        } = pending_data_column_sidecar;

        // disable block presence validation if block has been imported early with reconstruction promise
        let validate_block_presence = !self
            .sidecars_pending_reconstruction
            .contains_sync::<DataColumnIdentifier>(&data_column_sidecar.as_ref().into());

        self.spawn(RetryDataColumnSidecarTask {
            task: DataColumnSidecarTask {
                store_snapshot: self.owned_store(),
                mutator_tx: self.owned_mutator_tx(),
                wait_group,
                data_column_sidecar,
                state,
                block_seen,
                origin,
                submission_time,
                validate_block_presence,
                metrics: self.metrics.clone(),
            },
        });
    }

    fn prune_delayed_until_blobs(&mut self) -> Vec<GossipId> {
        let finalized_slot = self.store.finalized_slot();

        let mut gossip_ids = vec![];

        self.delayed_until_blobs.retain(|_, pending_block| {
            if pending_block.block.item.message().slot() > finalized_slot {
                return true;
            }

            if let Some(gossip_id) = pending_block.origin.gossip_id() {
                gossip_ids.push(gossip_id);
            }

            false
        });

        gossip_ids
    }

    // Entries are taken only when their block or envelope waits for missing data.
    // All others stay until they fall below finality.
    // That includes ones for blocks that never come, and leftovers for blocks that did.
    fn prune_delayed_until_state(&mut self) -> Vec<GossipId> {
        let finalized_slot = self.store.finalized_slot();

        let mut gossip_ids = vec![];

        self.delayed_until_state.retain(|(_, slot), delayed| {
            // Post-Gloas the finalized block's envelope is still accepted.
            // It can be waiting here for its state.
            if *slot >= finalized_slot {
                return true;
            }

            let Delayed {
                blocks,
                unverified_blocks,
                payload_status: _,
                aggregates,
                attestations,
                payload_attestations,
                blob_sidecars,
                data_column_sidecars,
                execution_payload_envelopes,
                proposer_preferences,
            } = core::mem::take(delayed);

            gossip_ids.extend(
                blocks
                    .into_iter()
                    .chain(unverified_blocks)
                    .filter_map(|pending| pending.origin.gossip_id()),
            );

            gossip_ids.extend(
                aggregates
                    .into_iter()
                    .filter_map(|pending| pending.origin.gossip_id()),
            );

            gossip_ids.extend(
                attestations
                    .into_iter()
                    .filter_map(|pending| pending.origin.gossip_id()),
            );

            gossip_ids.extend(
                payload_attestations
                    .into_iter()
                    .filter_map(|pending| pending.origin.gossip_id()),
            );

            gossip_ids.extend(
                blob_sidecars
                    .into_iter()
                    .filter_map(|pending| pending.origin.gossip_id()),
            );

            gossip_ids.extend(
                data_column_sidecars
                    .into_iter()
                    .filter_map(|pending| pending.origin.gossip_id()),
            );

            gossip_ids.extend(
                proposer_preferences
                    .into_iter()
                    .filter_map(|pending| pending.origin.gossip_id()),
            );

            gossip_ids.extend(
                execution_payload_envelopes
                    .into_iter()
                    .filter(|pending| !pending.gossip_outcome_reported)
                    .filter_map(|pending| pending.origin.gossip_id()),
            );

            false
        });

        gossip_ids
    }

    fn prune_delayed_after_finalization(&mut self) {
        let delayed = self.prune_delayed_until_block();
        let delayed_until_envelope = self.prune_delayed_until_envelope();
        let delayed_until_blobs = self.prune_delayed_until_blobs();
        let delayed_until_data = self.prune_delayed_until_data();
        let delayed_until_state = self.prune_delayed_until_state();
        let waiting = self.prune_waiting_for_checkpoint_states();

        for gossip_id in delayed
            .into_iter()
            .chain(delayed_until_envelope)
            .chain(delayed_until_blobs)
            .chain(delayed_until_data)
            .chain(delayed_until_state)
            .chain(waiting)
        {
            self.send_to_p2p(P2pMessage::Ignore(gossip_id));
        }
    }

    // Some objects may be delayed until a block that is itself delayed.
    // If the latter is pruned, objects depending on it could be pruned as well.
    // We don't bother doing this. It's tricky to implement and might not even be worth it.
    //
    // It may be possible to prune delayed objects in a background thread.
    // We don't bother doing that either.
    #[expect(clippy::too_many_lines)]
    fn prune_delayed_until_block(&mut self) -> Vec<GossipId> {
        let finalized_slot = self.store.finalized_slot();
        let previous_epoch = self.store.previous_epoch();

        let mut gossip_ids = vec![];
        let mut pruned_gossip_payload_attestations = 0_usize;
        let mut pruned_gossip_proposer_preferences = 0_usize;

        self.delayed_until_block.retain(|_, delayed| {
            let Delayed {
                blocks,
                unverified_blocks,
                payload_status,
                aggregates,
                attestations,
                execution_payload_envelopes,
                payload_attestations,
                blob_sidecars,
                data_column_sidecars,
                proposer_preferences,
            } = delayed;

            gossip_ids.extend(
                blocks
                    .extract_if(.., |pending| {
                        // The parent of a delayed block cannot be in a finalized slot.
                        pending.block.item.message().slot().saturating_sub(1) <= finalized_slot
                    })
                    .filter_map(|pending| pending.origin.gossip_id()),
            );

            gossip_ids.extend(
                unverified_blocks
                    .extract_if(.., |pending| {
                        // The parent of a delayed block cannot be in a finalized slot.
                        pending.block.item.message().slot().saturating_sub(1) <= finalized_slot
                    })
                    .filter_map(|pending| pending.origin.gossip_id()),
            );

            if let Some((_, slot)) = payload_status
                && *slot <= finalized_slot
            {
                payload_status.take();
            }

            gossip_ids.extend(
                aggregates
                    .extract_if(.., |pending| {
                        let epoch = pending
                            .aggregate_and_proof
                            .message()
                            .aggregate()
                            .data()
                            .target
                            .epoch;

                        epoch < previous_epoch
                    })
                    .filter_map(|pending| pending.origin.gossip_id()),
            );

            gossip_ids.extend(
                attestations
                    .extract_if(.., |pending| {
                        let epoch = pending.data().target.epoch;

                        epoch < previous_epoch
                    })
                    .filter_map(|pending| pending.origin.gossip_id()),
            );

            gossip_ids.extend(
                execution_payload_envelopes
                    .extract_if(.., |pending| {
                        pending
                            .execution_payload_envelope
                            .message
                            .payload
                            .slot_number
                            .saturating_sub(1)
                            <= finalized_slot
                    })
                    .filter(|pending| !pending.gossip_outcome_reported)
                    .filter_map(|pending| pending.origin.gossip_id()),
            );

            for pending in payload_attestations.extract_if(.., |pending| {
                pending.data().slot.saturating_sub(1) <= finalized_slot
            }) {
                if is_gossip_payload_attestation(&pending) {
                    pruned_gossip_payload_attestations =
                        pruned_gossip_payload_attestations.saturating_add(1);
                }

                gossip_ids.extend(pending.origin.gossip_id());
            }

            // TODO(feature/deneb): Does the condition and comment apply to blob sidecars?
            gossip_ids.extend(
                blob_sidecars
                    .extract_if(.., |pending| {
                        // The parent of a delayed block cannot be in a finalized slot.
                        pending
                            .blob_sidecar
                            .signed_block_header
                            .message
                            .slot
                            .saturating_sub(1)
                            <= finalized_slot
                    })
                    .filter_map(|pending| pending.origin.gossip_id()),
            );

            gossip_ids.extend(
                data_column_sidecars
                    .extract_if(.., |pending| {
                        // The parent of a delayed block cannot be in a finalized slot.
                        pending.data_column_sidecar.slot().saturating_sub(1) <= finalized_slot
                    })
                    .filter_map(|pending| pending.origin.gossip_id()),
            );

            for pending in proposer_preferences.extract_if(.., |pending| {
                pending.signed_preferences.message.proposal_slot <= finalized_slot
            }) {
                if is_gossip_proposer_preferences(&pending) {
                    pruned_gossip_proposer_preferences =
                        pruned_gossip_proposer_preferences.saturating_add(1);
                }

                gossip_ids.extend(pending.origin.gossip_id());
            }

            !delayed.is_empty()
        });

        self.delayed_gossip_payload_attestations_until_block = self
            .delayed_gossip_payload_attestations_until_block
            .saturating_sub(pruned_gossip_payload_attestations);

        self.delayed_gossip_proposer_preferences_until_block = self
            .delayed_gossip_proposer_preferences_until_block
            .saturating_sub(pruned_gossip_proposer_preferences);

        gossip_ids
    }

    // Payload attestation messages are only valid in their own slot.
    // Queued ones from earlier slots would be ignored when retried, so they are dropped every slot.
    // Otherwise junk ones would hold the capped queue until finalization.
    // Payload attestations from blocks still count when retried and are kept.
    fn prune_payload_attestation_messages_delayed_until_block(&mut self) -> Vec<GossipId> {
        let current_slot = self.store.slot();

        let mut gossip_ids = vec![];
        let mut pruned_gossip_payload_attestations = 0_usize;

        self.delayed_until_block.retain(|_, delayed| {
            for pending in delayed.payload_attestations.extract_if(.., |pending| {
                !matches!(
                    pending.origin,
                    PayloadAttestationOrigin::Block(_) | PayloadAttestationOrigin::Test(_),
                ) && pending.data().slot < current_slot
            }) {
                if is_gossip_payload_attestation(&pending) {
                    pruned_gossip_payload_attestations =
                        pruned_gossip_payload_attestations.saturating_add(1);
                }

                gossip_ids.extend(pending.origin.gossip_id());
            }

            !delayed.is_empty()
        });

        self.delayed_gossip_payload_attestations_until_block = self
            .delayed_gossip_payload_attestations_until_block
            .saturating_sub(pruned_gossip_payload_attestations);

        gossip_ids
    }

    // Proposer preferences for a slot that has started would be ignored when retried.
    // They are dropped every slot, so junk ones cannot hold the capped queue until finalization.
    fn prune_proposer_preferences_delayed_until_block(&mut self) -> Vec<GossipId> {
        let current_slot = self.store.slot();

        let mut gossip_ids = vec![];
        let mut pruned_gossip_proposer_preferences = 0_usize;

        self.delayed_until_block.retain(|_, delayed| {
            for pending in delayed.proposer_preferences.extract_if(.., |pending| {
                pending.signed_preferences.message.proposal_slot <= current_slot
            }) {
                if is_gossip_proposer_preferences(&pending) {
                    pruned_gossip_proposer_preferences =
                        pruned_gossip_proposer_preferences.saturating_add(1);
                }

                let (gossip_id, sender) = pending.origin.split();

                gossip_ids.extend(gossip_id);
                reply_to_http_api(sender, Ok(ValidationOutcome::Ignore(false)));
            }

            !delayed.is_empty()
        });

        self.delayed_gossip_proposer_preferences_until_block = self
            .delayed_gossip_proposer_preferences_until_block
            .saturating_sub(pruned_gossip_proposer_preferences);

        gossip_ids
    }

    fn prune_delayed_until_envelope(&mut self) -> Vec<GossipId> {
        let finalized_slot = self.store.finalized_slot();
        let previous_epoch = self.store.previous_epoch();

        let mut gossip_ids = vec![];

        self.delayed_until_envelope.retain(|_, delayed| {
            let Delayed {
                aggregates,
                attestations,
                blocks,
                ..
            } = delayed;

            gossip_ids.extend(
                aggregates
                    .extract_if(.., |pending| {
                        let epoch = pending
                            .aggregate_and_proof
                            .message()
                            .aggregate()
                            .data()
                            .target
                            .epoch;

                        epoch < previous_epoch
                    })
                    .filter_map(|pending| pending.origin.gossip_id()),
            );

            gossip_ids.extend(
                attestations
                    .extract_if(.., |pending| {
                        let epoch = pending.data().target.epoch;

                        epoch < previous_epoch
                    })
                    .filter_map(|pending| pending.origin.gossip_id()),
            );

            gossip_ids.extend(
                blocks
                    .extract_if(.., |pending| {
                        // The parent of a delayed block cannot be in a finalized slot.
                        pending.block.item.message().slot().saturating_sub(1) <= finalized_slot
                    })
                    .filter_map(|pending| pending.origin.gossip_id()),
            );

            !delayed.is_empty()
        });

        gossip_ids
    }

    fn prune_delayed_until_data(&mut self) -> Vec<GossipId> {
        let finalized_slot = self.store.finalized_slot();

        let mut gossip_ids = vec![];

        self.delayed_until_data
            .retain(|_, pending_payload_envelope| {
                // Envelopes and their columns are still accepted at the finalized slot.
                if pending_payload_envelope.execution_payload_envelope.slot() >= finalized_slot {
                    return true;
                }

                if let Some(gossip_id) = pending_payload_envelope.origin.gossip_id_ref()
                    && !pending_payload_envelope.gossip_outcome_reported
                {
                    gossip_ids.push(gossip_id.clone());
                }

                false
            });

        gossip_ids
    }

    fn prune_delayed_until_payload(&mut self) {
        let finalized_slot = self.store.finalized_slot();

        self.delayed_until_payload.retain(|_, statuses| {
            statuses.retain(|(_, slot)| *slot > finalized_slot);
            !statuses.is_empty()
        });
    }

    fn prune_waiting_for_checkpoint_states(&mut self) -> Vec<GossipId> {
        let finalized_epoch = self.store.finalized_epoch();

        self.waiting_for_checkpoint_states
            .extract_if(|target, _| target.epoch < finalized_epoch)
            .flat_map(|(_, waiting)| {
                let WaitingForCheckpointState {
                    ticks: _,
                    chain_links,
                    aggregates,
                    attestations,
                } = waiting;

                let chain_link_ids = chain_links
                    .into_iter()
                    .filter_map(|pending| pending.origin.gossip_id());

                let aggregate_ids = aggregates
                    .into_iter()
                    .filter_map(|pending| pending.origin.gossip_id());

                let attestation_ids = attestations
                    .into_iter()
                    .filter_map(|pending| pending.origin.gossip_id());

                chain_link_ids.chain(aggregate_ids).chain(attestation_ids)
            })
            .collect()
    }

    // Attestations in blocks must be processed just like gossiped ones.
    // The docstring for `on_attestation` in the Fork Choice specification says:
    // > Run ``on_attestation`` upon receiving a new ``attestation`` from either within a
    // > block or directly on the wire.
    //
    // Also see <https://github.com/ethereum/consensus-specs/issues/1887#issuecomment-643522589>.
    fn maybe_spawn_block_attestations_task(
        &self,
        wait_group: &W,
        block_root: H256,
        block: &Arc<SignedBeaconBlock<P>>,
        from_test_block: bool,
    ) {
        // `BlockAttestationsTask`s have a surprisingly large amount of overhead.
        // Avoid spawning them if possible.
        if block.message().body().attestations_len().is_zero() {
            return;
        }

        self.spawn(BlockAttestationsTask {
            store_snapshot: self.owned_store(),
            mutator_tx: self.owned_mutator_tx(),
            wait_group: wait_group.clone(),
            block_root,
            block: block.clone_arc(),
            from_test_block,
            metrics: self.metrics.clone(),
        });
    }

    fn maybe_spawn_block_payload_attestations_task(
        &self,
        wait_group: &W,
        block_root: H256,
        block: &Arc<SignedBeaconBlock<P>>,
    ) {
        // `BlockPayloadAttestationsTask`s have a surprisingly large amount of overhead.
        // Avoid spawning them if possible.
        let Some(body) = block.message().body().with_payload_attestations() else {
            return;
        };

        if body.payload_attestations().is_empty() {
            return;
        }

        self.spawn(BlockPayloadAttestationsTask {
            store_snapshot: self.owned_store(),
            mutator_tx: self.owned_mutator_tx(),
            wait_group: wait_group.clone(),
            block_root,
            block: block.clone_arc(),
            metrics: self.metrics.clone(),
        });
    }

    fn handle_preprocessed_state(
        &self,
        block_root: H256,
        state: &Arc<BeaconState<P>>,
        reorged_head_root: Option<H256>,
    ) {
        let head_root = self.store.head().block_root;

        match reorged_head_root {
            // The task may finish after the head changed.
            // Preparing a payload on the old head would move the execution engine back to it.
            None if block_root == head_root => {
                self.prepare_execution_payload_for_next_slot(block_root, state);
            }
            Some(reorged_head_root)
                if reorged_head_root == head_root
                    && state.slot() == self.store.slot().saturating_add(1) =>
            {
                self.prepare_execution_payload_for_next_slot(block_root, state);

                // Leave the execution engine on the fork choice head.
                self.prepare_execution_payload_for_head(head_root);
            }
            _ => debug_with_peers!(
                "not preparing execution payload on {block_root:?} \
                 because it is outdated (head: {head_root:?})",
            ),
        }
    }

    // The state is usually not cached if the head was imported before the `Attest` tick.
    fn prepare_execution_payload_for_possible_reorg(&self, parent_root: H256, head_root: H256) {
        let store = &self.store;
        let next_slot = store.slot().saturating_add(1);

        if let Some(state) = self
            .state_cache
            .existing_state_at_slot(store, parent_root, next_slot)
        {
            self.prepare_execution_payload_for_next_slot(parent_root, &state);
        } else if store.is_forward_synced() {
            self.spawn(PreprocessStateTask {
                store_snapshot: self.owned_store(),
                state_cache: self.state_cache.clone_arc(),
                mutator_tx: self.owned_mutator_tx(),
                head_block_root: parent_root,
                next_slot,
                reorged_head_root: Some(head_root),
                pubkey_cache: self.pubkey_cache.clone_arc(),
                metrics: self.metrics.clone(),
            });
        }
    }

    fn prepare_execution_payload_for_head(&self, head_block_root: H256) {
        let store = &self.store;

        if let Some(state) = self.state_cache.existing_state_at_slot(
            store,
            head_block_root,
            store.slot().saturating_add(1),
        ) {
            self.prepare_execution_payload_for_next_slot(head_block_root, &state);
        }
    }

    fn prepare_execution_payload_for_next_slot(
        &self,
        block_root: H256,
        next_slot_state: &Arc<BeaconState<P>>,
    ) {
        let Some(state) = next_slot_state.post_bellatrix() else {
            return;
        };

        if !self.store.is_forward_synced() || !predicates::is_merge_transition_complete(state) {
            return;
        }

        let safe_block_hash = self.store.safe_execution_payload_hash();
        let finalized_block_hash = self.store.finalized_execution_payload_hash();

        self.send_to_validator(ValidatorMessage::PrepareExecutionPayload(
            state.slot(),
            block_root,
            next_slot_state.clone_arc(),
            safe_block_hash,
            finalized_block_hash,
        ));
    }

    fn spawn_checkpoint_state_task(&self, wait_group: W, checkpoint: Checkpoint) {
        self.spawn(CheckpointStateTask {
            store_snapshot: self.owned_store(),
            state_cache: self.state_cache.clone_arc(),
            mutator_tx: self.owned_mutator_tx(),
            wait_group,
            checkpoint,
            pubkey_cache: self.pubkey_cache.clone_arc(),
            metrics: self.metrics.clone(),
        });
    }

    fn maybe_spawn_preprocess_head_state_for_current_slot_task(&self, block_slot: Slot) {
        if !self.store.is_forward_synced() {
            return;
        }

        let current_tick = self.store.tick();

        if current_tick.slot == block_slot.saturating_add(1)
            && current_tick.is_before_attesting_interval()
        {
            debug_with_peers!(
                "spawn preprocess state task for current slot: {block_slot}: {current_tick:?}"
            );

            self.spawn(PreprocessStateTask {
                store_snapshot: self.owned_store(),
                state_cache: self.state_cache.clone_arc(),
                mutator_tx: self.owned_mutator_tx(),
                head_block_root: self.store.head().block_root,
                next_slot: self.store.slot(),
                reorged_head_root: None,
                pubkey_cache: self.pubkey_cache.clone_arc(),
                metrics: self.metrics.clone(),
            })
        }
    }

    fn spawn_preprocess_head_state_for_next_slot_task(&self) {
        if !self.store.is_forward_synced() {
            return;
        }

        self.spawn(PreprocessStateTask {
            store_snapshot: self.owned_store(),
            state_cache: self.state_cache.clone_arc(),
            mutator_tx: self.owned_mutator_tx(),
            head_block_root: self.store.head().block_root,
            next_slot: self.store.slot().saturating_add(1),
            reorged_head_root: None,
            pubkey_cache: self.pubkey_cache.clone_arc(),
            metrics: self.metrics.clone(),
        })
    }

    fn spawn_pubkey_cache_persist_task(
        &self,
        pubkey_cache: Arc<PubkeyCache>,
        wait_group: W,
        state: Arc<BeaconState<P>>,
    ) {
        self.spawn(PersistPubkeyCacheTask {
            pubkey_cache,
            state,
            wait_group,
            metrics: self.metrics.clone(),
        })
    }

    fn spawn_persist_execution_payload_envelopes_task(&self, wait_group: &W) {
        if self.storage.prune_storage_enabled()
            || !(self.store.has_unpersisted_envelopes() || self.store.has_rejected_envelopes())
            || !self.finished_loading_from_storage
        {
            return;
        }

        self.spawn(PersistExecutionPayloadEnvelopesTask {
            store_snapshot: self.owned_store(),
            storage: self.storage.clone_arc(),
            mutator_tx: self.owned_mutator_tx(),
            wait_group: wait_group.clone(),
            metrics: self.metrics.clone(),
        });
    }

    fn archive_finalized(&mut self, wait_group: &W) -> Result<()> {
        if self.is_archiving_finalized {
            return Ok(());
        }

        if let Some(latest_archivable_index) = self.store.latest_archivable_index() {
            debug_with_peers!("archiving finalized blocks and anchor state…");

            let store = self.owned_store();
            let storage = self.storage.clone_arc();
            let sync_tx = self.sync_tx.clone();
            let mutator_tx = self.owned_mutator_tx();
            let wait_group = wait_group.clone();
            let finished_loading_from_storage = self.finished_loading_from_storage;

            // The blocks stay in the store until they are in storage, so queries never miss them.
            let archived = self.store.archivable_finalized(latest_archivable_index);

            let last_finalized_slot = self.store.last_finalized().slot();

            let archive = move || {
                // Storage writes are transactional and a panic counts as a failed save, so the
                // blocks stay in the store for the next archive to write again, unless saving
                // fails `MAX_CONSECUTIVE_FAILED_ARCHIVES` times in a row and they are dropped.
                let result = std::panic::catch_unwind(AssertUnwindSafe(|| {
                    debug_with_peers!("saving finalized blocks and anchor state…");

                    let saved = match storage.append(core::iter::empty(), archived.iter(), &store) {
                        Ok(slots) => {
                            if finished_loading_from_storage
                                && let Some(chain_link) = archived.back()
                            {
                                SyncMessage::Finalized(chain_link.block.clone_arc()).send(&sync_tx);
                            }

                            debug_with_peers!(
                                "finalized blocks and anchor state saved \
                                     (appended block slots: {slots:?})",
                            );

                            true
                        }
                        Err(error) => {
                            error_with_peers!("saving to storage failed: {error:?}");
                            false
                        }
                    };

                    debug_with_peers!("removing unfinalized blocks");

                    if !storage.archive_storage_enabled() {
                        match storage.prune_unfinalized_blocks(last_finalized_slot) {
                            Ok(slots) => {
                                debug_with_peers!(
                                    "unfinalized block pruning complete: pruned slots: {slots:?}"
                                );
                            }
                            Err(error) => {
                                error_with_peers!("unfinalized block pruning failed: {error:?}")
                            }
                        }
                    }

                    saved
                }));

                let saved = result.unwrap_or_else(|payload| {
                    panics::log(payload);
                    false
                });

                MutatorMessage::FinishedArchivingFinalized {
                    wait_group,
                    new_anchor_index: latest_archivable_index,
                    saved,
                }
                .send(&mutator_tx);
            };

            self.archival_pool.submit(archive)?;

            self.is_archiving_finalized = true;
        }

        Ok(())
    }

    fn prune_old_records(&self) -> Result<()> {
        if self.storage.archive_storage_enabled() {
            return Ok(());
        }

        let storage = self.storage.clone_arc();
        let data_up_to_epoch = self
            .store
            .min_checked_data_availability_epoch(self.store.slot());
        let data_up_to_slot = misc::compute_start_slot_at_epoch::<P>(data_up_to_epoch);
        let blocks_up_to_epoch = self.store.min_checked_block_availability_epoch();
        let blocks_up_to_slot = misc::compute_start_slot_at_epoch::<P>(blocks_up_to_epoch);
        let data_phase = self
            .store
            .chain_config()
            .phase_at_slot::<P>(data_up_to_slot);

        Builder::new()
            .name("old-data-pruner".to_owned())
            .spawn(move || {
                if data_phase.is_peerdas_activated() {
                    debug_with_peers!("pruning old data column sidecars from storage up to slot {data_up_to_slot}…");

                    match storage.prune_old_data_column_sidecars(data_up_to_slot) {
                        Ok(()) => {
                            debug_with_peers!(
                                "pruned old data column sidecars from storage up to slot {data_up_to_slot}"
                            );
                        }
                        Err(error) => {
                            error_with_peers!("pruning old data column sidecars from storage failed: {error:?}")
                        }
                    }
                } else {
                    debug_with_peers!("pruning old blob sidecars from storage up to slot {data_up_to_slot}…");

                    match storage.prune_old_blob_sidecars(data_up_to_slot) {
                        Ok(()) => {
                            debug_with_peers!(
                                "pruned old blob sidecars from storage up to slot {data_up_to_slot}"
                            );
                        }
                        Err(error) => {
                            error_with_peers!("pruning old blob sidecars from storage failed: {error:?}")
                        }
                    }
                }

                debug_with_peers!("pruning old execution payload envelopes from storage up to slot {blocks_up_to_slot}…");

                match storage.prune_old_execution_payload_envelopes(blocks_up_to_slot) {
                    Ok(()) => {
                        debug_with_peers!(
                            "pruned old execution payload envelopes from storage up to slot {blocks_up_to_slot}"
                        );
                    }
                    Err(error) => {
                        error_with_peers!("pruning old execution payload envelopes from storage failed: {error:?}")
                    }
                }

                debug_with_peers!("pruning old blocks and states from storage up to slot {blocks_up_to_slot}…");

                match storage.prune_old_blocks_and_states(blocks_up_to_slot) {
                    Ok(()) => {
                        debug_with_peers!(
                            "pruned old blocks and states from storage up to slot {blocks_up_to_slot}"
                        );
                    }
                    Err(error) => {
                        error_with_peers!("pruning old blocks and states from storage failed: {error:?}")
                    }
                }

                debug_with_peers!("pruning old state roots from storage up to slot {blocks_up_to_slot}…");

                match storage.prune_old_state_roots(blocks_up_to_slot) {
                    Ok(()) => {
                        debug_with_peers!(
                            "pruned old state roots from storage up to slot {blocks_up_to_slot}"
                        );
                    }
                    Err(error) => {
                        error_with_peers!("pruning old state roots from storage failed: {error:?}")
                    }
                }
            })?;

        Ok(())
    }

    fn persist_pubkey_cache(&self, wait_group: &W) {
        let store = &self.store;
        let chain_link = store.last_finalized();

        self.spawn_pubkey_cache_persist_task(
            self.pubkey_cache.clone_arc(),
            wait_group.clone(),
            chain_link.state(store),
        );
    }

    // This method should only be called when `Mutator.store` is in a consistent state.
    fn update_store_snapshot(&self) {
        // `ArcSwap::rcu` is not necessary here because there is only one thread mutating the store.
        self.store_snapshot.store(self.owned_store());
    }

    fn spawn(&self, task: impl Spawn<P, E, W>) {
        self.thread_pool.spawn(task);
    }

    fn store_mut(&mut self) -> &mut Store<P, Storage<P>> {
        self.store.make_mut()
    }

    // This uses `Mutator.store` instead of `Mutator.store_snapshot` for better performance.
    // `ArcSwap::load` and `ArcSwap::load_full` are surprisingly slow, to the point where it's
    // faster to clone a `Store` with all the `Arc`s inside it and allocate another `Arc`.
    //
    // As a result, this method should only be called when `Mutator.store` is in a consistent state.
    fn owned_store(&self) -> Arc<Store<P, Storage<P>>> {
        self.store.clone_arc()
    }

    fn owned_mutator_tx(&self) -> Sender<MutatorMessage<P, W>> {
        self.mutator_tx.clone()
    }

    fn send_to_attestation_verifier(&self, message: AttestationVerifierMessage<P, W>) {
        if self.finished_loading_from_storage {
            message.send(&self.attestation_verifier_tx);
        }
    }

    fn send_to_p2p(&self, message: P2pMessage<P>) {
        if self.finished_loading_from_storage {
            message.send(&self.p2p_tx);
        }
    }

    fn mark_sidecar_as_being_reconstructed(
        &self,
        data_column_identifier: DataColumnIdentifier,
        slot: Slot,
    ) {
        self.sidecars_pending_reconstruction.upsert_sync(
            data_column_identifier,
            (slot, tokio::sync::broadcast::channel(1).0),
        );
    }

    fn send_to_pool(&self, message: PoolMessage<P, W>) {
        if self.finished_loading_from_storage {
            message.send(&self.pool_tx);
        }
    }

    fn send_to_subnet_service(&self, message: SubnetMessage<W>) {
        if self.finished_loading_from_storage {
            message.send(&self.subnet_tx);
        }
    }

    fn send_to_validator(&self, message: ValidatorMessage<P, W>) {
        if self.finished_loading_from_storage {
            message.send(&self.validator_tx);
        }
    }

    fn track_epoch_transition_metrics(
        head_state: &Arc<BeaconState<P>>,
        metrics: &Arc<Metrics>,
    ) -> Result<()> {
        metrics.set_beacon_processed_deposits_total(head_state.eth1_deposit_index());
        metrics.set_validator_count(head_state.validators().len_usize());
        metrics.set_beacon_current_active_validators(
            accessors::get_active_validator_indices(head_state, RelativeEpoch::Current)?.count(),
        );

        Ok(())
    }

    fn track_head_metrics(head: &ChainLink<P>, metrics: &Arc<Metrics>) {
        metrics.set_beacon_head_slot(head.slot());
    }

    #[expect(clippy::too_many_lines)]
    fn track_collection_metrics(&self) {
        if let Some(metrics) = self.metrics.as_ref() {
            let type_name = tynm::type_name::<Self>();

            let (high_priority_tasks, mid_priority_tasks, low_priority_tasks) =
                self.thread_pool.task_counts();

            metrics.set_collection_length(
                module_path!(),
                &type_name,
                "delayed_until_blobs",
                self.delayed_until_blobs.len(),
            );

            metrics.set_collection_length(
                module_path!(),
                &type_name,
                "delayed_until_block",
                self.delayed_until_block.len(),
            );

            metrics.set_collection_length(
                module_path!(),
                &type_name,
                "delayed_until_data",
                self.delayed_until_data.len(),
            );

            metrics.set_collection_length(
                module_path!(),
                &type_name,
                "delayed_until_block_blob_sidecars",
                self.delayed_until_block
                    .values()
                    .map(|delayed| delayed.blob_sidecars.len())
                    .sum(),
            );

            metrics.set_collection_length(
                module_path!(),
                &type_name,
                "delayed_until_block_data_columns",
                self.delayed_until_block
                    .values()
                    .map(|delayed| delayed.data_column_sidecars.len())
                    .sum(),
            );

            metrics.set_collection_length(
                module_path!(),
                &type_name,
                "delayed_until_block_blocks",
                self.delayed_until_block
                    .values()
                    .map(|delayed| delayed.blocks.len())
                    .sum(),
            );

            metrics.set_collection_length(
                module_path!(),
                &type_name,
                "delayed_until_block_unverified_blocks",
                self.delayed_until_block
                    .values()
                    .map(|delayed| delayed.unverified_blocks.len())
                    .sum(),
            );

            metrics.set_collection_length(
                module_path!(),
                &type_name,
                "delayed_until_block_attestations",
                self.delayed_until_block
                    .values()
                    .map(|delayed| delayed.attestations.len())
                    .sum(),
            );

            metrics.set_collection_length(
                module_path!(),
                &type_name,
                "delayed_until_block_aggregates",
                self.delayed_until_block
                    .values()
                    .map(|delayed| delayed.aggregates.len())
                    .sum(),
            );

            metrics.set_collection_length(
                module_path!(),
                &type_name,
                "delayed_until_block_execution_payload_envelopes",
                self.delayed_until_block
                    .values()
                    .map(|delayed| delayed.execution_payload_envelopes.len())
                    .sum(),
            );

            metrics.set_collection_length(
                module_path!(),
                &type_name,
                "delayed_until_block_payload_attestations",
                self.delayed_until_block
                    .values()
                    .map(|delayed| delayed.payload_attestations.len())
                    .sum(),
            );

            metrics.set_collection_length(
                module_path!(),
                &type_name,
                "delayed_until_block_proposer_preferences",
                self.delayed_until_block
                    .values()
                    .map(|delayed| delayed.proposer_preferences.len())
                    .sum(),
            );

            metrics.set_collection_length(
                module_path!(),
                &type_name,
                "delayed_until_payload",
                self.delayed_until_payload.len(),
            );

            metrics.set_collection_length(
                module_path!(),
                &type_name,
                "delayed_until_slot",
                self.delayed_until_slot.len(),
            );

            metrics.set_collection_length(
                module_path!(),
                &type_name,
                "delayed_until_slot_blocks",
                self.delayed_until_slot
                    .values()
                    .map(|delayed| delayed.blocks.len())
                    .sum(),
            );

            metrics.set_collection_length(
                module_path!(),
                &type_name,
                "delayed_until_slot_attestations",
                self.delayed_until_slot
                    .values()
                    .map(|delayed| delayed.attestations.len())
                    .sum(),
            );

            metrics.set_collection_length(
                module_path!(),
                &type_name,
                "delayed_until_slot_aggregates",
                self.delayed_until_slot
                    .values()
                    .map(|delayed| delayed.aggregates.len())
                    .sum(),
            );

            metrics.set_collection_length(
                module_path!(),
                &type_name,
                "delayed_until_slot_blob_sidecars",
                self.delayed_until_slot
                    .values()
                    .map(|delayed| delayed.blob_sidecars.len())
                    .sum(),
            );

            metrics.set_collection_length(
                module_path!(),
                &type_name,
                "delayed_until_slot_data_column_sidecars",
                self.delayed_until_slot
                    .values()
                    .map(|delayed| delayed.data_column_sidecars.len())
                    .sum(),
            );

            metrics.set_collection_length(
                module_path!(),
                &type_name,
                "delayed_until_state",
                self.delayed_until_state.len(),
            );

            metrics.set_collection_length(
                module_path!(),
                &type_name,
                "high_priority_tasks",
                high_priority_tasks,
            );

            metrics.set_collection_length(
                module_path!(),
                &type_name,
                "mid_priority_tasks",
                mid_priority_tasks,
            );

            metrics.set_collection_length(
                module_path!(),
                &type_name,
                "low_priority_tasks",
                low_priority_tasks,
            );

            metrics.set_collection_length(
                module_path!(),
                &type_name,
                "sidecars_pending_reconstruction",
                self.sidecars_pending_reconstruction.len(),
            );

            self.event_channels.track_collection_metrics(metrics);
            self.pubkey_cache.track_collection_metrics(metrics);
            self.store.track_collection_metrics(metrics);
        }
    }

    fn block_blob_availability<'blob>(
        &self,
        block: &SignedBeaconBlock<P>,
        pending_blobs_for_block: impl Iterator<Item = &'blob BlobSidecar<P>>,
    ) -> BlockBlobAvailability {
        let Some(body) = block.message().body().with_blob_kzg_commitments() else {
            return BlockBlobAvailability::Irrelevant;
        };

        let missing_blob_indices = self.store.indices_of_missing_blobs(block);

        if missing_blob_indices.is_empty() {
            return BlockBlobAvailability::Complete;
        }

        let pending_missing_blobs = pending_blobs_for_block
            .filter(|blob_sidecar| missing_blob_indices.contains(&blob_sidecar.index))
            .collect_vec();

        let all_blobs_downloaded = body
            .blob_kzg_commitments()
            .into_iter()
            .zip(0..)
            .filter(|(_, index)| missing_blob_indices.contains(index))
            .all(|(block_commitment, index)| {
                pending_missing_blobs.iter().any(|blob_sidecar| {
                    blob_sidecar.index == index && blob_sidecar.kzg_commitment == *block_commitment
                })
            });

        if all_blobs_downloaded {
            return BlockBlobAvailability::CompleteWithPending;
        }

        BlockBlobAvailability::Missing(missing_blob_indices)
    }

    fn block_data_column_availability<'column>(
        &self,
        block: &SignedBeaconBlock<P>,
        mut pending_data_columns_for_block: impl Iterator<Item = &'column DataColumnSidecar<P>>,
    ) -> BlockDataColumnAvailability {
        if !block.phase().is_peerdas_activated() {
            return BlockDataColumnAvailability::Irrelevant;
        }

        let Some(body) = block.message().body().with_blob_kzg_commitments() else {
            return BlockDataColumnAvailability::Irrelevant;
        };

        let missing_indices = self.store.indices_of_missing_data_columns(block);

        if missing_indices.is_empty() {
            return BlockDataColumnAvailability::Complete;
        }

        let available_columns_count = self
            .store
            .sampling_columns_count()
            .saturating_sub(missing_indices.len());

        let any_pending_columns = pending_data_columns_for_block.any(|data_column_sidecar| {
            missing_indices.contains(&data_column_sidecar.index())
                && data_column_sidecar
                    .kzg_commitments()
                    .is_none_or(|kzg_commiments| {
                        itertools::equal(kzg_commiments, body.blob_kzg_commitments())
                    })
        });

        if any_pending_columns {
            return BlockDataColumnAvailability::AnyPending;
        }

        if available_columns_count.saturating_mul(2) >= P::NumberOfColumns::USIZE
            && (self.store.is_forward_synced()
                || !self.store.store_config().sync_without_reconstruction)
        {
            return BlockDataColumnAvailability::CompleteWithReconstruction {
                import_block: self.store.is_forward_synced(),
            };
        }

        BlockDataColumnAvailability::Missing(missing_indices)
    }
}

fn reply_to_http_api(
    sender: Option<OneshotSender<Result<ValidationOutcome>>>,
    reply: Result<ValidationOutcome>,
) {
    if let Some(sender) = sender
        && let Err(reply) = sender.send(reply)
    {
        debug_with_peers!("reply to HTTP API failed because the receiver was dropped: {reply:?}");
    }
}

fn reply_block_validation_result_to_http_api(
    sender: Option<MultiSender<Result<ValidationOutcome>>>,
    reply: Result<ValidationOutcome>,
) {
    if let Some(mut sender) = sender
        && let Err(reply) = sender.try_send(reply)
    {
        debug_with_peers!("reply to HTTP API failed because the receiver was dropped: {reply:?}");
    }
}

fn reply_execution_payload_bid_validation_result_to_http_api(
    sender: Option<OneshotSender<Result<ValidationOutcomeWithReason>>>,
    reply: Result<ValidationOutcomeWithReason>,
) {
    if let Some(sender) = sender
        && let Err(reply) = sender.send(reply)
    {
        debug_with_peers!("reply to HTTP API failed because the receiver was dropped: {reply:?}");
    }
}

fn reply_payload_envelope_validation_result_to_http_api(
    sender: Option<MultiSender<Result<ValidationOutcome>>>,
    reply: Result<ValidationOutcome>,
) {
    if let Some(mut sender) = sender
        && let Err(reply) = sender.try_send(reply)
    {
        debug_with_peers!("reply to HTTP API failed because the receiver was dropped: {reply:?}");
    }
}

fn full_envelope_to_delay<P: Preset, E: traits::SignedExecutionPayloadEnvelope<P>>(
    envelope: Arc<E>,
) -> Option<Arc<SignedExecutionPayloadEnvelope<P>>> {
    let block_root = envelope.message().block_root();
    let full_envelope = envelope.into_full();

    if full_envelope.is_none() {
        warn_with_peers!(
            "blinded execution payload envelope cannot be delayed (block root: {block_root:?})"
        );
    }

    full_envelope
}

fn reply_delayed_block_validation_result<P: Preset>(
    pending_block: PendingBlock<P>,
    reply: Result<ValidationOutcome>,
) -> PendingBlock<P> {
    let PendingBlock {
        block,
        origin,
        processing_timings,
        tracing_span,
    } = pending_block;

    if let BlockOrigin::Api(Some(sender)) = origin {
        reply_block_validation_result_to_http_api(Some(sender), reply);

        PendingBlock {
            block,
            origin: BlockOrigin::Api(None),
            processing_timings,
            tracing_span,
        }
    } else {
        PendingBlock {
            block,
            origin,
            processing_timings,
            tracing_span,
        }
    }
}

// Room for two slots of messages from every PTC member.
// Payload attestation messages are queued before their signatures are checked.
const fn max_delayed_gossip_payload_attestations_until_block<P: Preset>() -> usize {
    P::PtcSize::USIZE.saturating_mul(2)
}

const fn is_gossip_payload_attestation<P: Preset>(pending: &PayloadAttestationItem<P>) -> bool {
    matches!(pending.origin, PayloadAttestationOrigin::Gossip(_))
}

// Room for two messages for every slot proposer preferences can be sent for:
// the current epoch and `MIN_SEED_LOOKAHEAD` epochs after it.
const fn max_delayed_gossip_proposer_preferences_until_block<P: Preset>() -> usize {
    P::SlotsPerEpoch::USIZE
        .saturating_mul(P::MinSeedLookahead::USIZE.saturating_add(1))
        .saturating_mul(2)
}

const fn is_gossip_proposer_preferences(pending: &PendingProposerPreferences) -> bool {
    matches!(pending.origin, ProposerPreferencesOrigin::Gossip(_))
}

const fn is_requested_envelope<P: Preset>(pending: &PendingExecutionPayloadEnvelope<P>) -> bool {
    matches!(pending.origin, ExecutionPayloadEnvelopeOrigin::Requested(_))
}

// Requested (sync) and other envelopes have separate limits.
// So a sync backlog can't crowd out gossip, and the other way round.
const fn delayed_execution_payload_envelopes_until_block_limit<P: Preset>(
    requested: bool,
) -> usize {
    if requested {
        MAX_DELAYED_REQUESTED_ENVELOPES_UNTIL_BLOCK_IN_EPOCHS
            .saturating_mul(P::SlotsPerEpoch::USIZE)
    } else {
        MAX_DELAYED_BLOCKS_UNTIL_BLOCK
    }
}

fn count_delayed_execution_payload_envelopes_until_block<P: Preset>(
    delayed_until_block: &HashMap<H256, Delayed<P>>,
    requested: bool,
) -> usize {
    delayed_until_block
        .values()
        .flat_map(|delayed| &delayed.execution_payload_envelopes)
        .filter(|pending| is_requested_envelope(pending) == requested)
        .count()
}

// Makes room for `pending` in the delayed until block queue.
// Returns the envelope evicted to make room, if any.
// Fails if the queue is full and nothing can be evicted.
fn make_room_for_delayed_execution_payload_envelope<P: Preset>(
    delayed_until_block: &mut HashMap<H256, Delayed<P>>,
    pending: &PendingExecutionPayloadEnvelope<P>,
) -> Result<Option<(H256, PendingExecutionPayloadEnvelope<P>)>> {
    // Envelopes produced by the application itself should never be dropped.
    if matches!(pending.origin, ExecutionPayloadEnvelopeOrigin::Own) {
        return Ok(None);
    }

    let requested = is_requested_envelope(pending);

    if count_delayed_execution_payload_envelopes_until_block(delayed_until_block, requested)
        < delayed_execution_payload_envelopes_until_block_limit::<P>(requested)
    {
        return Ok(None);
    }

    let slot = pending.execution_payload_envelope.slot();

    evict_delayed_execution_payload_envelope_until_block(delayed_until_block, requested, slot)
        .map(Some)
        .ok_or_else(|| Error::<P>::DelayedUntilBlockQueueFull.into())
}

// Frees a queue slot by dropping the highest-slot envelope.
// Only drops it if it is above `slot`.
// The head needs the lowest slots first, so those are kept.
// Own envelopes are never dropped.
fn evict_delayed_execution_payload_envelope_until_block<P: Preset>(
    delayed_until_block: &mut HashMap<H256, Delayed<P>>,
    requested: bool,
    slot: Slot,
) -> Option<(H256, PendingExecutionPayloadEnvelope<P>)> {
    let (block_root, index, _) = delayed_until_block
        .iter()
        .flat_map(|(block_root, delayed)| {
            delayed
                .execution_payload_envelopes
                .iter()
                .enumerate()
                .map(move |(index, pending)| (*block_root, index, pending))
        })
        .filter(|(_, _, pending)| {
            is_requested_envelope(pending) == requested
                && !matches!(pending.origin, ExecutionPayloadEnvelopeOrigin::Own)
        })
        .map(|(block_root, index, pending)| {
            (block_root, index, pending.execution_payload_envelope.slot())
        })
        .filter(|(_, _, evicted_slot)| *evicted_slot > slot)
        .max_by_key(|(_, _, evicted_slot)| *evicted_slot)?;

    let delayed = delayed_until_block.get_mut(&block_root)?;
    let evicted = delayed.execution_payload_envelopes.swap_remove(index);

    if delayed.is_empty() {
        delayed_until_block.remove(&block_root);
    }

    Some((block_root, evicted))
}

fn count_delayed_data_column_sidecars<P: Preset, K>(
    delayed: &HashMap<K, Delayed<P>>,
    from_sync: bool,
) -> usize {
    delayed
        .values()
        .flat_map(|delayed| &delayed.data_column_sidecars)
        .filter(|pending| pending.origin.is_from_sync() == from_sync)
        .count()
}

// Sync and other sidecars have separate limits, scaled by the sampling columns count.
const fn delayed_data_column_sidecars_until_block_limit<P: Preset>(
    from_sync: bool,
    sampling_columns_count: usize,
) -> usize {
    let blocks = if from_sync {
        MAX_DELAYED_REQUESTED_DATA_COLUMNS_UNTIL_BLOCK_IN_EPOCHS
            .saturating_mul(P::SlotsPerEpoch::USIZE)
    } else {
        MAX_DELAYED_BLOCKS_UNTIL_BLOCK
    };

    blocks.saturating_mul(sampling_columns_count)
}

#[derive(Clone, Copy)]
enum Eviction {
    // Evict the highest-slot sidecar above the incoming one. The head needs the lowest slots.
    HighestSlot,
    // Evict the lowest-slot sidecar below the incoming one. Old gossip ones are least likely needed.
    LowestSlot,
}

// With `Eviction::HighestSlot`, same policy as `make_room_for_delayed_execution_payload_envelope`.
// Used for sidecars waiting for their block and for those waiting for a state.
// They are queued before their signatures are checked, so both queues need a limit.
fn make_room_for_delayed_data_column_sidecar<P: Preset, K: Copy + Eq + Hash>(
    delayed: &mut HashMap<K, Delayed<P>>,
    pending: &PendingDataColumnSidecar<P>,
    sampling_columns_count: usize,
    eviction: Eviction,
) -> Result<Option<(K, PendingDataColumnSidecar<P>)>> {
    // Data columns produced by the application itself should never be dropped.
    if matches!(pending.origin, DataColumnSidecarOrigin::Own) {
        return Ok(None);
    }

    let from_sync = pending.origin.is_from_sync();
    let limit =
        delayed_data_column_sidecars_until_block_limit::<P>(from_sync, sampling_columns_count);

    if count_delayed_data_column_sidecars(delayed, from_sync) < limit {
        return Ok(None);
    }

    let slot = pending.data_column_sidecar.slot();

    evict_delayed_data_column_sidecar(delayed, from_sync, slot, eviction)
        .map(Some)
        .ok_or_else(|| Error::<P>::DelayedUntilBlockQueueFull.into())
}

fn evict_delayed_data_column_sidecar<P: Preset, K: Copy + Eq + Hash>(
    delayed_map: &mut HashMap<K, Delayed<P>>,
    from_sync: bool,
    slot: Slot,
    eviction: Eviction,
) -> Option<(K, PendingDataColumnSidecar<P>)> {
    let candidates = delayed_map
        .iter()
        .flat_map(|(key, delayed)| {
            delayed
                .data_column_sidecars
                .iter()
                .enumerate()
                .map(move |(index, pending)| (*key, index, pending))
        })
        .filter(|(_, _, pending)| {
            pending.origin.is_from_sync() == from_sync
                && !matches!(pending.origin, DataColumnSidecarOrigin::Own)
        })
        .map(|(key, index, pending)| (key, index, pending.data_column_sidecar.slot()));

    let (key, index, _) = match eviction {
        Eviction::HighestSlot => candidates
            .filter(|(_, _, evicted_slot)| *evicted_slot > slot)
            .max_by_key(|(_, _, evicted_slot)| *evicted_slot)?,
        Eviction::LowestSlot => candidates
            .filter(|(_, _, evicted_slot)| *evicted_slot < slot)
            .min_by_key(|(_, _, evicted_slot)| *evicted_slot)?,
    };

    let delayed = delayed_map.get_mut(&key)?;
    let evicted = delayed.data_column_sidecars.swap_remove(index);

    if delayed.is_empty() {
        delayed_map.remove(&key);
    }

    Some((key, evicted))
}

fn reply_delayed_payload_envelope_validation_result<P: Preset>(
    pending_envelope: PendingExecutionPayloadEnvelope<P>,
    reply: Result<ValidationOutcome>,
) -> PendingExecutionPayloadEnvelope<P> {
    let PendingExecutionPayloadEnvelope {
        execution_payload_envelope,
        origin,
        verification_status,
        gossip_outcome_reported,
        seen_before_deadline,
        processing_timings,
        tracing_span,
    } = pending_envelope;

    if let ExecutionPayloadEnvelopeOrigin::Api(Some(sender)) = origin {
        reply_payload_envelope_validation_result_to_http_api(Some(sender), reply);

        PendingExecutionPayloadEnvelope {
            execution_payload_envelope,
            origin: ExecutionPayloadEnvelopeOrigin::Api(None),
            verification_status,
            gossip_outcome_reported,
            seen_before_deadline,
            processing_timings,
            tracing_span,
        }
    } else {
        PendingExecutionPayloadEnvelope {
            execution_payload_envelope,
            origin,
            verification_status,
            gossip_outcome_reported,
            seen_before_deadline,
            processing_timings,
            tracing_span,
        }
    }
}

fn reply_delayed_blob_sidecar_validation_result<P: Preset>(
    pending_blob_sidecar: PendingBlobSidecar<P>,
    reply: Result<ValidationOutcome>,
) -> PendingBlobSidecar<P> {
    let PendingBlobSidecar {
        blob_sidecar,
        block_seen,
        origin,
        submission_time,
    } = pending_blob_sidecar;

    if let BlobSidecarOrigin::Api(Some(sender)) = origin {
        reply_to_http_api(Some(sender), reply);

        PendingBlobSidecar {
            blob_sidecar,
            block_seen,
            origin: BlobSidecarOrigin::Api(None),
            submission_time,
        }
    } else {
        PendingBlobSidecar {
            blob_sidecar,
            block_seen,
            origin,
            submission_time,
        }
    }
}

fn reply_delayed_data_column_sidecar_validation_result<P: Preset>(
    pending_data_column_sidecar: PendingDataColumnSidecar<P>,
    reply: Result<ValidationOutcome>,
) -> PendingDataColumnSidecar<P> {
    let PendingDataColumnSidecar {
        data_column_sidecar,
        block_seen,
        origin,
        submission_time,
    } = pending_data_column_sidecar;

    if let DataColumnSidecarOrigin::Api(Some(sender)) = origin {
        reply_to_http_api(Some(sender), reply);

        PendingDataColumnSidecar {
            data_column_sidecar,
            block_seen,
            origin: DataColumnSidecarOrigin::Api(None),
            submission_time,
        }
    } else {
        PendingDataColumnSidecar {
            data_column_sidecar,
            block_seen,
            origin,
            submission_time,
        }
    }
}

#[cfg(test)]
mod tests {
    use eth2_libp2p::PeerId;
    use types::{
        gloas::containers::SignedExecutionPayloadEnvelope,
        phase0::primitives::SubnetId,
        preset::{Mainnet, Minimal},
    };

    use super::*;

    type Queue = HashMap<H256, Delayed<Minimal>>;

    fn requested_envelope() -> ExecutionPayloadEnvelopeOrigin {
        ExecutionPayloadEnvelopeOrigin::Requested(PeerId::random())
    }

    fn gossip_envelope() -> ExecutionPayloadEnvelopeOrigin {
        ExecutionPayloadEnvelopeOrigin::Gossip(GossipId::default())
    }

    fn requested_envelope_limit() -> usize {
        delayed_execution_payload_envelopes_until_block_limit::<Minimal>(true)
    }

    fn gossip_envelope_limit() -> usize {
        delayed_execution_payload_envelopes_until_block_limit::<Minimal>(false)
    }

    fn pending_envelope(
        origin: ExecutionPayloadEnvelopeOrigin,
        slot: Slot,
    ) -> PendingExecutionPayloadEnvelope<Minimal> {
        let mut envelope = SignedExecutionPayloadEnvelope::<Minimal>::default();
        envelope.message.payload.slot_number = slot;

        PendingExecutionPayloadEnvelope {
            execution_payload_envelope: Arc::new(envelope),
            origin,
            verification_status: ExecutionPayloadEnvelopeVerificationStatus::Unverified,
            gossip_outcome_reported: false,
            seen_before_deadline: false,
            processing_timings: ProcessingTimings::new(),
            tracing_span: Span::none(),
        }
    }

    // One block root per slot, like forward sync.
    fn root(slot: Slot) -> H256 {
        H256::from_low_u64_be(slot)
    }

    fn insert_into_queue(queue: &mut Queue, pending: PendingExecutionPayloadEnvelope<Minimal>) {
        let slot = pending.execution_payload_envelope.slot();

        queue
            .entry(root(slot))
            .or_default()
            .execution_payload_envelopes
            .push(pending);
    }

    // Fills `count` envelopes at slots `first_slot..first_slot + count`.
    fn fill_queue(
        queue: &mut Queue,
        origin: impl Fn() -> ExecutionPayloadEnvelopeOrigin,
        first_slot: Slot,
        count: usize,
    ) {
        for slot in (first_slot..).take(count) {
            insert_into_queue(queue, pending_envelope(origin(), slot));
        }
    }

    fn assert_queue_full(result: Result<Option<(H256, PendingExecutionPayloadEnvelope<Minimal>)>>) {
        let error = result.expect_err("envelope should be rejected");

        assert!(matches!(
            error.downcast_ref(),
            Some(Error::<Minimal>::DelayedUntilBlockQueueFull),
        ));
    }

    fn queued_slots(queue: &Queue) -> Vec<Slot> {
        let mut slots = queue
            .values()
            .flat_map(|delayed| &delayed.execution_payload_envelopes)
            .map(|pending| pending.execution_payload_envelope.slot())
            .collect_vec();

        slots.sort_unstable();
        slots
    }

    #[test]
    fn requested_limit_covers_many_sync_batches() {
        // 16 epochs, well above the old shared limit of 64 on mainnet.
        assert_eq!(requested_envelope_limit(), 16 * 8);
        assert_eq!(gossip_envelope_limit(), MAX_DELAYED_BLOCKS_UNTIL_BLOCK);
    }

    #[test]
    fn admits_envelope_below_limit() -> Result<()> {
        let mut queue = Queue::new();

        fill_queue(
            &mut queue,
            requested_envelope,
            100,
            requested_envelope_limit() - 1,
        );

        let evicted = make_room_for_delayed_execution_payload_envelope(
            &mut queue,
            &pending_envelope(requested_envelope(), 1),
        )?;

        assert!(evicted.is_none());
        assert_eq!(queued_slots(&queue).len(), requested_envelope_limit() - 1);

        Ok(())
    }

    #[test]
    fn evicts_highest_slot_when_full() -> Result<()> {
        let mut queue = Queue::new();
        let limit = requested_envelope_limit() as Slot;

        fill_queue(
            &mut queue,
            requested_envelope,
            100,
            requested_envelope_limit(),
        );

        let (evicted_root, evicted) = make_room_for_delayed_execution_payload_envelope(
            &mut queue,
            &pending_envelope(requested_envelope(), 50),
        )?
        .expect("an envelope should be evicted");

        let highest_slot = 100 + limit - 1;

        assert_eq!(evicted.execution_payload_envelope.slot(), highest_slot);
        assert_eq!(evicted_root, root(highest_slot));

        // Emptied entries are removed.
        assert!(!queue.contains_key(&root(highest_slot)));
        assert_eq!(queued_slots(&queue), (100..highest_slot).collect_vec());

        Ok(())
    }

    #[test]
    fn rejects_envelope_above_all_queued_when_full() {
        let mut queue = Queue::new();

        fill_queue(
            &mut queue,
            requested_envelope,
            100,
            requested_envelope_limit(),
        );

        let before = queued_slots(&queue);
        let result = make_room_for_delayed_execution_payload_envelope(
            &mut queue,
            &pending_envelope(requested_envelope(), 10_000),
        );

        assert_queue_full(result);
        assert_eq!(queued_slots(&queue), before);
    }

    #[test]
    fn rejects_envelope_at_same_slot_as_highest_when_full() {
        let mut queue = Queue::new();
        let highest_slot = 100 + requested_envelope_limit() as Slot - 1;

        fill_queue(
            &mut queue,
            requested_envelope,
            100,
            requested_envelope_limit(),
        );

        let result = make_room_for_delayed_execution_payload_envelope(
            &mut queue,
            &pending_envelope(requested_envelope(), highest_slot),
        );

        assert_queue_full(result);
    }

    #[test]
    fn full_requested_queue_does_not_block_gossip() -> Result<()> {
        let mut queue = Queue::new();

        fill_queue(
            &mut queue,
            requested_envelope,
            100,
            requested_envelope_limit(),
        );

        let evicted = make_room_for_delayed_execution_payload_envelope(
            &mut queue,
            &pending_envelope(gossip_envelope(), 10_000),
        )?;

        assert!(evicted.is_none());

        Ok(())
    }

    #[test]
    fn full_gossip_queue_does_not_block_requested() -> Result<()> {
        let mut queue = Queue::new();

        fill_queue(&mut queue, gossip_envelope, 100, gossip_envelope_limit());

        let evicted = make_room_for_delayed_execution_payload_envelope(
            &mut queue,
            &pending_envelope(requested_envelope(), 10_000),
        )?;

        assert!(evicted.is_none());

        Ok(())
    }

    #[test]
    fn evicts_only_from_same_class() -> Result<()> {
        let mut queue = Queue::new();

        fill_queue(&mut queue, gossip_envelope, 100, gossip_envelope_limit());

        // Higher than every gossip envelope, but in the other class.
        insert_into_queue(&mut queue, pending_envelope(requested_envelope(), 10_000));

        let (_, evicted) = make_room_for_delayed_execution_payload_envelope(
            &mut queue,
            &pending_envelope(gossip_envelope(), 50),
        )?
        .expect("an envelope should be evicted");

        assert_eq!(
            evicted.execution_payload_envelope.slot(),
            100 + gossip_envelope_limit() as Slot - 1,
        );
        assert!(queue.contains_key(&root(10_000)));

        Ok(())
    }

    #[test]
    fn never_evicts_own_envelopes() {
        let mut queue = Queue::new();

        fill_queue(
            &mut queue,
            || ExecutionPayloadEnvelopeOrigin::Own,
            100,
            gossip_envelope_limit(),
        );

        let before = queued_slots(&queue);
        let result = make_room_for_delayed_execution_payload_envelope(
            &mut queue,
            &pending_envelope(gossip_envelope(), 1),
        );

        assert_queue_full(result);
        assert_eq!(queued_slots(&queue), before);
    }

    #[test]
    fn always_admits_own_envelopes() -> Result<()> {
        let mut queue = Queue::new();

        fill_queue(&mut queue, gossip_envelope, 100, gossip_envelope_limit());

        let evicted = make_room_for_delayed_execution_payload_envelope(
            &mut queue,
            &pending_envelope(ExecutionPayloadEnvelopeOrigin::Own, 10_000),
        )?;

        assert!(evicted.is_none());
        assert_eq!(queued_slots(&queue).len(), gossip_envelope_limit());

        Ok(())
    }

    #[test]
    fn keeps_entry_that_still_has_objects() -> Result<()> {
        let mut queue = Queue::new();

        fill_queue(
            &mut queue,
            requested_envelope,
            100,
            requested_envelope_limit() - 1,
        );

        // Two envelopes for the same block, e.g. from different peers.
        let shared_slot = 1_000;
        insert_into_queue(
            &mut queue,
            pending_envelope(requested_envelope(), shared_slot),
        );
        insert_into_queue(
            &mut queue,
            pending_envelope(requested_envelope(), shared_slot),
        );

        let (evicted_root, _) = make_room_for_delayed_execution_payload_envelope(
            &mut queue,
            &pending_envelope(requested_envelope(), 50),
        )?
        .expect("an envelope should be evicted");

        assert_eq!(evicted_root, root(shared_slot));
        assert_eq!(
            queue[&root(shared_slot)].execution_payload_envelopes.len(),
            1,
        );

        Ok(())
    }

    fn pending_data_column_sidecar(
        origin: DataColumnSidecarOrigin,
        slot: Slot,
    ) -> PendingDataColumnSidecar<Minimal> {
        let sidecar = types::gloas::containers::DataColumnSidecar {
            slot,
            beacon_block_root: root(slot),
            ..Default::default()
        };

        PendingDataColumnSidecar {
            data_column_sidecar: Arc::new(DataColumnSidecar::Gloas(sidecar)),
            block_seen: false,
            origin,
            submission_time: Instant::now(),
        }
    }

    const SAMPLING_COLUMNS_COUNT: usize = 8;

    fn data_column_limit() -> usize {
        delayed_data_column_sidecars_until_block_limit::<Minimal>(false, SAMPLING_COLUMNS_COUNT)
    }

    fn sync_data_column_limit() -> usize {
        delayed_data_column_sidecars_until_block_limit::<Minimal>(true, SAMPLING_COLUMNS_COUNT)
    }

    fn fill_data_column_queue(
        queue: &mut Queue,
        origin: impl Fn() -> DataColumnSidecarOrigin,
        first_slot: Slot,
        count: usize,
    ) {
        for slot in (first_slot..).take(count) {
            queue
                .entry(root(slot))
                .or_default()
                .data_column_sidecars
                .push(pending_data_column_sidecar(origin(), slot));
        }
    }

    fn gossip_data_column() -> DataColumnSidecarOrigin {
        DataColumnSidecarOrigin::Gossip(SubnetId::default(), GossipId::default())
    }

    fn requested_data_column() -> DataColumnSidecarOrigin {
        DataColumnSidecarOrigin::Requested(PeerId::random())
    }

    #[test]
    fn evicts_highest_slot_data_column_when_full() -> Result<()> {
        let mut queue = Queue::new();
        let limit = data_column_limit();

        fill_data_column_queue(&mut queue, gossip_data_column, 100, limit);

        let (evicted_root, evicted) = make_room_for_delayed_data_column_sidecar(
            &mut queue,
            &pending_data_column_sidecar(gossip_data_column(), 50),
            SAMPLING_COLUMNS_COUNT,
            Eviction::HighestSlot,
        )?
        .expect("a data column sidecar should be evicted");

        let highest_slot = 100 + limit as Slot - 1;

        assert_eq!(evicted.data_column_sidecar.slot(), highest_slot);
        assert_eq!(evicted_root, root(highest_slot));
        assert!(!queue.contains_key(&root(highest_slot)));

        Ok(())
    }

    #[test]
    fn evicts_lowest_slot_data_column_when_full() -> Result<()> {
        let mut queue = Queue::new();
        let limit = data_column_limit();

        fill_data_column_queue(&mut queue, gossip_data_column, 100, limit);

        let (evicted_root, evicted) = make_room_for_delayed_data_column_sidecar(
            &mut queue,
            &pending_data_column_sidecar(gossip_data_column(), 100 + limit as Slot),
            SAMPLING_COLUMNS_COUNT,
            Eviction::LowestSlot,
        )?
        .expect("a data column sidecar should be evicted");

        assert_eq!(evicted.data_column_sidecar.slot(), 100);
        assert_eq!(evicted_root, root(100));
        assert!(!queue.contains_key(&root(100)));

        Ok(())
    }

    #[test]
    fn rejects_data_column_above_every_queued_slot() {
        let mut queue = Queue::new();
        let limit = data_column_limit();

        fill_data_column_queue(&mut queue, gossip_data_column, 100, limit);

        let result = make_room_for_delayed_data_column_sidecar(
            &mut queue,
            &pending_data_column_sidecar(gossip_data_column(), 100 + limit as Slot),
            SAMPLING_COLUMNS_COUNT,
            Eviction::HighestSlot,
        );

        let error = result.expect_err("data column sidecar should be rejected");

        assert!(matches!(
            error.downcast_ref(),
            Some(Error::<Minimal>::DelayedUntilBlockQueueFull),
        ));
    }

    #[test]
    fn sync_data_columns_do_not_crowd_out_gossip() -> Result<()> {
        let mut queue = Queue::new();

        fill_data_column_queue(
            &mut queue,
            requested_data_column,
            100,
            sync_data_column_limit(),
        );

        let evicted = make_room_for_delayed_data_column_sidecar(
            &mut queue,
            &pending_data_column_sidecar(gossip_data_column(), 10_000),
            SAMPLING_COLUMNS_COUNT,
            Eviction::HighestSlot,
        )?;

        assert!(evicted.is_none());

        Ok(())
    }

    #[test]
    fn data_column_limits_scale_with_sampling_columns() {
        // 8 epochs of sync blocks and 64 gossip blocks, per sampling column.
        assert_eq!(sync_data_column_limit(), 8 * 8 * SAMPLING_COLUMNS_COUNT);
        assert_eq!(
            data_column_limit(),
            MAX_DELAYED_BLOCKS_UNTIL_BLOCK * SAMPLING_COLUMNS_COUNT,
        );
        assert_eq!(
            delayed_data_column_sidecars_until_block_limit::<Minimal>(true, 128),
            16 * sync_data_column_limit(),
        );
        // 256 sync blocks on mainnet.
        assert_eq!(
            delayed_data_column_sidecars_until_block_limit::<Mainnet>(true, 128),
            256 * 128,
        );
    }

    #[test]
    fn own_data_columns_are_never_evicted() -> Result<()> {
        let mut queue = Queue::new();
        let limit = data_column_limit();

        fill_data_column_queue(&mut queue, gossip_data_column, 100, limit - 1);
        fill_data_column_queue(
            &mut queue,
            || DataColumnSidecarOrigin::Own,
            100 + limit as Slot,
            1,
        );

        let (_, evicted) = make_room_for_delayed_data_column_sidecar(
            &mut queue,
            &pending_data_column_sidecar(gossip_data_column(), 50),
            SAMPLING_COLUMNS_COUNT,
            Eviction::HighestSlot,
        )?
        .expect("a data column sidecar should be evicted");

        assert_eq!(evicted.data_column_sidecar.slot(), 100 + limit as Slot - 2);

        Ok(())
    }
}
