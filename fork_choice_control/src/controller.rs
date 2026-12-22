// Instead of mutating `Store` directly, the `on_*` methods spawn tasks that do so in the
// background. Query methods operate on a recent but potentially out-of-date snapshot of `Store`.
// All of this serves to accomplish 3 things:
// - Independent blocks and attestations can be processed in parallel.
// - Query methods do not need to wait.
// - The `on_*` methods return quickly and can thus be called from `async` tasks.
//
// The downside is that submitting the same object multiple times in quick succession will result in
// it being processed multiple times in parallel redundantly.

use core::{panic::AssertUnwindSafe, sync::atomic::AtomicBool};
use std::{
    collections::HashSet,
    sync::{Arc, mpsc::Sender},
    thread::{Builder, JoinHandle},
    time::{Instant, SystemTime},
};

use anyhow::{Context as _, Result};
use arc_swap::{ArcSwap, Guard};
use clock::Tick;
use eth2_libp2p::{GossipId, PeerId};
use execution_engine::{ExecutionEngine, PayloadStatusV1};
use fork_choice_store::{
    AggregateAndProofOrigin, AttestationItem, AttestationOrigin, AttesterSlashingOrigin,
    BlobSidecarOrigin, BlockItem, BlockOrigin, DataColumnSidecarOrigin, ExecutionPayloadBidOrigin,
    ExecutionPayloadEnvelopeOrigin, ExecutionPayloadEnvelopeVerificationStatus,
    PayloadAttestationItem, PayloadAttestationOrigin, ProposerPreferencesOrigin,
    StateCacheProcessor, Store, StoreConfig,
};
use futures::channel::{mpsc::Sender as MultiSender, oneshot::Sender as OneshotSender};
use genesis::AnchorCheckpointProvider;
use logging::debug_with_peers;
use prometheus_metrics::Metrics;
use pubkey_cache::PubkeyCache;
use scc::HashMap as SccHashMap;
use spec_test_utils::BlsSetting;
use std_ext::ArcExt as _;
use thiserror::Error;
use tracing::{Span, instrument};
use types::{
    combined::{
        Attestation, AttesterSlashing, BeaconState, DataColumnSidecar, SignedAggregateAndProof,
        SignedBeaconBlock, SignedExecutionPayloadBid, SignedExecutionPayloadEnvelope,
        SignedProposerPreferences,
    },
    config::Config as ChainConfig,
    deneb::containers::BlobSidecar,
    fulu::{containers::DataColumnIdentifier, primitives::ColumnIndex},
    gloas::containers::CombinedPayloadAttestation,
    nonstandard::{ValidationOutcome, ValidationOutcomeWithReason},
    phase0::{
        containers::Checkpoint,
        primitives::{ExecutionBlockHash, H256, Slot, SubnetId},
    },
    preset::Preset,
    traits::{BeaconState as _, SignedBeaconBlock as _},
};

use crate::{
    block_processor::BlockProcessor,
    era_sync::EraSyncer,
    events::EventChannels,
    messages::{
        AttestationVerifierMessage, MutatorMessage, P2pMessage, PoolMessage, SubnetMessage,
        SyncMessage, ValidatorMessage,
    },
    misc::{
        ProcessingTimings, SidecarsPendingReconstruction, VerifyAggregateAndProofResult,
        VerifyAttestationResult,
    },
    mutator::Mutator,
    storage::Storage,
    tasks::{
        AggregateAndProofTask, AttestationTask, AttesterSlashingTask, BlobSidecarTask, BlockTask,
        BlockVerifyForGossipTask, DataColumnSidecarTask, ExecutionPayloadBidTask,
        ExecutionPayloadEnvelopeTask, ExecutionPayloadEnvelopeVerifyForGossipTask,
        PayloadAttestationBatchTask, PayloadAttestationTask, ProposerPreferencesTask,
    },
    thread_pool::{Spawn, ThreadPool},
    unbounded_sink::UnboundedSink,
    wait::Wait,
};

pub struct Controller<P: Preset, E, A, W: Wait> {
    // The latest consistent snapshot of the store.
    store_snapshot: Arc<ArcSwap<Store<P, Storage<P>>>>,
    block_processor: Arc<BlockProcessor<P>>,
    execution_engine: E,
    pubkey_cache: Arc<PubkeyCache>,
    sidecars_pending_reconstruction: SidecarsPendingReconstruction<P>,
    state_cache: Arc<StateCacheProcessor<P>>,
    storage: Arc<Storage<P>>,
    thread_pool: ThreadPool<P, E, W>,
    wait_group: W::Swappable,
    metrics: Option<Arc<Metrics>>,
    mutator_tx: Sender<MutatorMessage<P, W>>,
    attestation_verifier_tx: A,
}

impl<P: Preset, E, A, W: Wait> Drop for Controller<P, E, A, W> {
    fn drop(&mut self) {
        let save_to_storage = !std::thread::panicking();
        MutatorMessage::Stop { save_to_storage }.send(&self.mutator_tx);
    }
}

impl<P, E, A, W> Controller<P, E, A, W>
where
    P: Preset,
    E: ExecutionEngine<P> + Clone + Send + Sync + 'static,
    A: UnboundedSink<AttestationVerifierMessage<P, W>> + Sync,
    W: Wait,
{
    #[expect(clippy::too_many_arguments)]
    pub fn new(
        chain_config: Arc<ChainConfig>,
        pubkey_cache: Arc<PubkeyCache>,
        store_config: StoreConfig,
        anchor_block: Arc<SignedBeaconBlock<P>>,
        anchor_state: Arc<BeaconState<P>>,
        tick: Tick,
        event_channels: Arc<EventChannels<P>>,
        execution_engine: E,
        metrics: Option<Arc<Metrics>>,
        attestation_verifier_tx: A, // impl UnboundedSink<AttestationVerifierMessage<P, W>>,
        p2p_tx: impl UnboundedSink<P2pMessage<P>>,
        pool_tx: impl UnboundedSink<PoolMessage<P, W>>,
        subnet_tx: impl UnboundedSink<SubnetMessage<W>>,
        sync_tx: impl UnboundedSink<SyncMessage<P>>,
        validator_tx: impl UnboundedSink<ValidatorMessage<P, W>>,
        storage: Arc<Storage<P>>,
        unfinalized_blocks: impl DoubleEndedIterator<Item = Result<Arc<SignedBeaconBlock<P>>>>,
        finished_back_sync: bool,
        blacklisted_blocks: HashSet<H256>,
        sidecars_construction_started: Arc<SccHashMap<H256, Slot>>,
        thread_pool_size: Option<usize>,
    ) -> Result<(Arc<Self>, MutatorHandle<P, W>)> {
        // Accessors assume what PQ state transitions maintain. An anchor did not come from one.
        if let BeaconState::Izar(state) = &*anchor_state {
            helper_functions::izar::validate_attesting_sets(state)
                .context("PQ anchor state has invalid attesting sets")?;
        }

        let finished_initial_forward_sync = anchor_block.message().slot() >= tick.slot;

        let mut store = Store::new(
            chain_config.clone_arc(),
            pubkey_cache.clone_arc(),
            store_config,
            anchor_block,
            anchor_state,
            storage.clone_arc(),
            finished_initial_forward_sync,
            finished_back_sync,
            blacklisted_blocks,
            sidecars_construction_started,
        );

        store.apply_tick(tick)?;

        let state_cache = store.state_cache();
        let store_snapshot = Arc::new(ArcSwap::from_pointee(store));
        let thread_pool =
            ThreadPool::with_worker_count(thread_pool_size.unwrap_or_else(num_cpus::get))?;
        let (mutator_tx, mutator_rx) = std::sync::mpsc::channel();

        let block_processor = Arc::new(BlockProcessor::new(
            chain_config,
            pubkey_cache.clone_arc(),
            state_cache.clone_arc(),
        ));

        let sidecars_pending_reconstruction = Arc::new(SccHashMap::new());

        let mut mutator = Mutator::new(
            pubkey_cache.clone_arc(),
            store_snapshot.clone_arc(),
            state_cache.clone_arc(),
            block_processor.clone_arc(),
            event_channels,
            execution_engine.clone(),
            sidecars_pending_reconstruction.clone_arc(),
            storage.clone_arc(),
            thread_pool.clone(),
            metrics.clone(),
            mutator_tx.clone(),
            mutator_rx,
            attestation_verifier_tx.clone(),
            p2p_tx,
            pool_tx,
            subnet_tx,
            sync_tx,
            validator_tx,
        );

        mutator.process_unfinalized_blocks(unfinalized_blocks)?;

        let join_handle = Builder::new().name("store-mutator".to_owned()).spawn(|| {
            // The closure should be unwind safe.
            // The synchronization primitives used by the mutator are unlikely to panic.
            // The instance of `Store` used by the mutator may become inconsistent but cannot be
            // observed because the shared snapshot is only updated with values that are consistent.
            std::panic::catch_unwind(AssertUnwindSafe(move || mutator.run()))
                .map_err(panics::payload_into_error)
                .context(Error::MutatorPanicked)?
                .context(Error::MutatorFailed)
        })?;

        let controller = Arc::new(Self {
            store_snapshot,
            block_processor,
            execution_engine,
            pubkey_cache,
            sidecars_pending_reconstruction,
            state_cache,
            storage,
            thread_pool,
            wait_group: W::Swappable::default(),
            metrics,
            mutator_tx: mutator_tx.clone(),
            attestation_verifier_tx,
        });

        let mutator_handle = MutatorHandle {
            join_handle: Some(join_handle),
            mutator_tx,
        };

        Ok((controller, mutator_handle))
    }

    pub const fn sidecars_pending_reconstruction(&self) -> &SidecarsPendingReconstruction<P> {
        &self.sidecars_pending_reconstruction
    }

    pub fn chain_config(&self) -> &Arc<ChainConfig> {
        self.storage().config()
    }

    pub fn on_store_sampling_columns(&self, sampling_columns: HashSet<ColumnIndex>) {
        MutatorMessage::StoreSamplingColumns { sampling_columns }.send(&self.owned_mutator_tx());
    }

    pub fn is_sidecars_construction_started(&self, block_root: &H256) -> bool {
        self.store_snapshot()
            .is_sidecars_construction_started(block_root)
    }

    pub fn mark_sidecar_construction_started(&self, block_root: H256, slot: Slot) {
        self.store_snapshot()
            .mark_sidecar_construction_started(block_root, slot);
    }

    pub async fn mark_sidecar_construction_failed(&self, block_root: &H256) {
        self.store_snapshot()
            .mark_sidecar_construction_failed(block_root)
            .await
    }

    // This should be called at the start of every tick.
    // More or less frequent calls are allowed but may worsen performance and quality of the head.
    // According to the Fork Choice specification, `on_tick` should be called every second,
    // but doing so would be redundant. The fork choice rule does not need a precise timestamp.
    pub fn on_tick(&self, tick: Tick) {
        // Don't spawn a new task because it would have very little to do.
        // Don't check if the tick is newer because `Store` will have to do it anyway.
        // Assume that sending to an unbounded channel never blocks.
        MutatorMessage::Tick {
            wait_group: self.owned_wait_group(),
            tick,
        }
        .send(&self.mutator_tx);
    }

    /// Queues a run of the Fast Confirmation Rule in the mutator thread, without a separate task.
    /// Use `Controller::wait_for_tasks` before looking at the result.
    ///
    /// `consensus-spec-tests` run the rule at specific steps.
    /// A running node does so in `Mutator::handle_tick`.
    #[cfg(test)]
    pub fn on_fast_confirmation(&self) {
        MutatorMessage::FastConfirmation {
            wait_group: self.owned_wait_group(),
        }
        .send(&self.mutator_tx)
    }

    pub fn on_back_sync_status(&self, is_back_synced: bool) {
        MutatorMessage::BackSyncStatus {
            wait_group: self.owned_wait_group(),
            is_back_synced,
        }
        .send(&self.mutator_tx)
    }

    #[instrument(
        parent = None,
        skip_all
        fields(gossip_id = ?gossip_id, slot = block.message().slot())
    )]
    pub fn on_gossip_block(&self, block: Arc<SignedBeaconBlock<P>>, gossip_id: GossipId) {
        self.spawn_block_task(block, BlockOrigin::Gossip(gossip_id))
    }

    #[instrument(
        parent = None,
        skip_all
        fields(peer_id = ?peer_id, slot = block.message().slot())
    )]
    pub fn on_requested_block(&self, block: Arc<SignedBeaconBlock<P>>, peer_id: Option<PeerId>) {
        self.spawn_block_task(block, BlockOrigin::Requested(peer_id))
    }

    #[instrument(
        parent = None,
        skip_all
        fields(slot = block.message().slot())
    )]
    pub fn on_own_block(&self, wait_group: W, block: Arc<SignedBeaconBlock<P>>) {
        self.spawn_block_task_with_wait_group(wait_group, block, BlockOrigin::Own)
    }

    pub fn on_test_block(&self, block: Arc<SignedBeaconBlock<P>>, bls_setting: BlsSetting) {
        self.spawn_block_task(block, BlockOrigin::Test(bls_setting))
    }

    pub fn on_own_blob_sidecar(&self, wait_group: W, blob_sidecar: Arc<BlobSidecar<P>>) {
        self.spawn_blob_sidecar_task_with_wait_group(
            wait_group,
            blob_sidecar,
            true,
            BlobSidecarOrigin::Own,
        )
    }

    pub fn on_api_blob_sidecar(
        &self,
        blob_sidecar: Arc<BlobSidecar<P>>,
        sender: Option<OneshotSender<Result<ValidationOutcome>>>,
    ) {
        self.spawn_blob_sidecar_task(blob_sidecar, true, BlobSidecarOrigin::Api(sender))
    }

    pub async fn on_own_data_column_sidecar(
        &self,
        wait_group: W,
        data_column_sidecar: Arc<DataColumnSidecar<P>>,
    ) {
        self.spawn_data_column_sidecar_task_with_wait_group(
            wait_group,
            data_column_sidecar,
            true,
            DataColumnSidecarOrigin::Own,
        )
        .await
    }

    pub async fn on_api_data_column_sidecar(
        &self,
        data_column_sidecar: Arc<DataColumnSidecar<P>>,
        sender: Option<OneshotSender<Result<ValidationOutcome>>>,
    ) {
        self.spawn_data_column_sidecar_task(
            data_column_sidecar,
            true,
            DataColumnSidecarOrigin::Api(sender),
        )
        .await
    }

    pub fn on_own_execution_payload_envelope(
        &self,
        execution_payload_envelope: Arc<SignedExecutionPayloadEnvelope<P>>,
    ) {
        self.spawn_execution_payload_envelope_task(
            execution_payload_envelope,
            ExecutionPayloadEnvelopeOrigin::Own,
            ExecutionPayloadEnvelopeVerificationStatus::Unverified,
        );
    }

    #[instrument(
        parent = None,
        skip_all
        fields(slot = block.message().slot())
    )]
    pub fn on_api_block(
        &self,
        block: Arc<SignedBeaconBlock<P>>,
        sender: MultiSender<Result<ValidationOutcome>>,
    ) {
        self.spawn_block_task(block, BlockOrigin::Api(Some(sender)))
    }

    pub fn on_api_block_for_gossip(
        &self,
        block: Arc<SignedBeaconBlock<P>>,
        sender: MultiSender<Result<ValidationOutcome>>,
    ) {
        self.spawn(BlockVerifyForGossipTask {
            store_snapshot: self.owned_store_snapshot(),
            block_processor: self.block_processor.clone_arc(),
            wait_group: self.owned_wait_group(),
            block,
            sender,
        })
    }

    pub fn on_gossip_execution_payload_bid(
        &self,
        payload_bid: Arc<SignedExecutionPayloadBid<P>>,
        gossip_id: GossipId,
    ) {
        self.spawn_execution_payload_bid_task(
            payload_bid,
            ExecutionPayloadBidOrigin::Gossip(gossip_id),
        );
    }

    pub fn on_api_execution_payload_bid(
        &self,
        payload_bid: Arc<SignedExecutionPayloadBid<P>>,
        sender: OneshotSender<Result<ValidationOutcomeWithReason>>,
    ) {
        self.spawn_execution_payload_bid_task(payload_bid, ExecutionPayloadBidOrigin::Api(sender))
    }

    /// Pass `Verified` only if the envelope has already passed the gossip checks.
    pub fn on_api_execution_payload_envelope(
        &self,
        execution_payload_envelope: Arc<SignedExecutionPayloadEnvelope<P>>,
        verification_status: ExecutionPayloadEnvelopeVerificationStatus,
        sender: MultiSender<Result<ValidationOutcome>>,
    ) {
        self.spawn_execution_payload_envelope_task(
            execution_payload_envelope,
            ExecutionPayloadEnvelopeOrigin::Api(Some(sender)),
            verification_status,
        );
    }

    pub fn on_api_execution_payload_envelope_for_gossip(
        &self,
        execution_payload_envelope: Arc<SignedExecutionPayloadEnvelope<P>>,
        sender: MultiSender<Result<ValidationOutcome>>,
    ) {
        self.spawn(ExecutionPayloadEnvelopeVerifyForGossipTask {
            store_snapshot: self.owned_store_snapshot(),
            wait_group: self.owned_wait_group(),
            execution_payload_envelope,
            sender,
        })
    }

    pub fn on_gossip_proposer_preferences(
        &self,
        signed_preferences: Arc<SignedProposerPreferences>,
        gossip_id: GossipId,
    ) {
        self.spawn(ProposerPreferencesTask {
            store_snapshot: self.owned_store_snapshot(),
            mutator_tx: self.owned_mutator_tx(),
            wait_group: self.owned_wait_group(),
            signed_preferences,
            origin: ProposerPreferencesOrigin::Gossip(gossip_id),
        })
    }

    pub fn on_own_proposer_preferences(&self, signed_preferences: Arc<SignedProposerPreferences>) {
        self.spawn(ProposerPreferencesTask {
            store_snapshot: self.owned_store_snapshot(),
            mutator_tx: self.owned_mutator_tx(),
            wait_group: self.owned_wait_group(),
            signed_preferences,
            origin: ProposerPreferencesOrigin::Own,
        })
    }

    pub fn on_api_proposer_preferences(
        &self,
        signed_preferences: Arc<SignedProposerPreferences>,
        sender: OneshotSender<Result<ValidationOutcome>>,
    ) {
        self.spawn(ProposerPreferencesTask {
            store_snapshot: self.owned_store_snapshot(),
            mutator_tx: self.owned_mutator_tx(),
            wait_group: self.owned_wait_group(),
            signed_preferences,
            origin: ProposerPreferencesOrigin::Api(sender),
        })
    }

    pub fn on_notified_fork_choice_update(
        &self,
        head_execution_block_hash: ExecutionBlockHash,
        payload_status: PayloadStatusV1,
    ) {
        MutatorMessage::NotifiedForkChoiceUpdate {
            wait_group: self.owned_wait_group(),
            head_execution_block_hash,
            payload_status,
        }
        .send(&self.mutator_tx);
    }

    pub fn on_gossip_execution_payload(
        &self,
        execution_payload_envelope: Arc<SignedExecutionPayloadEnvelope<P>>,
        gossip_id: GossipId,
    ) {
        self.spawn_execution_payload_envelope_task(
            execution_payload_envelope,
            ExecutionPayloadEnvelopeOrigin::Gossip(gossip_id),
            ExecutionPayloadEnvelopeVerificationStatus::Unverified,
        );
    }

    pub fn on_test_execution_payload(
        &self,
        execution_payload_envelope: Arc<SignedExecutionPayloadEnvelope<P>>,
        bls_setting: BlsSetting,
        seen_before_deadline: bool,
    ) {
        self.spawn_execution_payload_envelope_task_with_timeliness(
            self.owned_store_snapshot(),
            execution_payload_envelope,
            ExecutionPayloadEnvelopeOrigin::Test(bls_setting),
            ExecutionPayloadEnvelopeVerificationStatus::Unverified,
            seen_before_deadline,
        );
    }

    pub fn on_notified_new_payload(
        &self,
        beacon_block_root: H256,
        execution_block_hash: ExecutionBlockHash,
        payload_status: PayloadStatusV1,
    ) {
        MutatorMessage::NotifiedNewPayload {
            wait_group: self.owned_wait_group(),
            beacon_block_root,
            execution_block_hash,
            payload_status,
        }
        .send(&self.mutator_tx);
    }

    pub fn on_api_aggregate_and_proof(
        &self,
        aggregate_and_proof: Arc<SignedAggregateAndProof<P>>,
        sender: OneshotSender<Result<ValidationOutcome>>,
    ) {
        AttestationVerifierMessage::AggregateAndProof {
            wait_group: self.owned_wait_group(),
            aggregate_and_proof,
            origin: AggregateAndProofOrigin::Api(sender),
        }
        .send(&self.attestation_verifier_tx);
    }

    pub fn on_api_singular_attestation(
        &self,
        attestation: Arc<Attestation<P>>,
        subnet_id: SubnetId,
        sender: OneshotSender<Result<ValidationOutcome>>,
    ) {
        AttestationVerifierMessage::Attestation {
            wait_group: self.owned_wait_group(),
            attestation: AttestationItem::unverified(
                attestation,
                AttestationOrigin::Api(subnet_id, sender),
            ),
        }
        .send(&self.attestation_verifier_tx);
    }

    pub fn on_api_singular_attestation_batch(
        &self,
        attestations: Vec<AttestationItem<P, GossipId>>,
    ) {
        AttestationVerifierMessage::AttestationBatch {
            wait_group: self.owned_wait_group(),
            attestations,
        }
        .send(&self.attestation_verifier_tx);
    }

    pub fn on_gossip_aggregate_and_proof(
        &self,
        aggregate_and_proof: Arc<SignedAggregateAndProof<P>>,
        gossip_id: GossipId,
    ) {
        AttestationVerifierMessage::AggregateAndProof {
            wait_group: self.owned_wait_group(),
            aggregate_and_proof,
            origin: AggregateAndProofOrigin::Gossip(gossip_id),
        }
        .send(&self.attestation_verifier_tx);
    }

    pub fn on_gossip_singular_attestation(
        &self,
        attestation: Arc<Attestation<P>>,
        subnet_id: SubnetId,
        gossip_id: GossipId,
    ) {
        AttestationVerifierMessage::Attestation {
            wait_group: self.owned_wait_group(),
            attestation: AttestationItem::unverified(
                attestation,
                AttestationOrigin::Gossip(subnet_id, gossip_id),
            ),
        }
        .send(&self.attestation_verifier_tx);
    }

    pub fn on_aggregate_and_proof(
        &self,
        wait_group: W,
        aggregate_and_proof: Arc<SignedAggregateAndProof<P>>,
        origin: AggregateAndProofOrigin<GossipId>,
    ) {
        self.spawn(AggregateAndProofTask {
            store_snapshot: self.owned_store_snapshot(),
            mutator_tx: self.owned_mutator_tx(),
            wait_group,
            aggregate_and_proof,
            origin,
            metrics: self.metrics.clone(),
        })
    }

    pub fn on_singular_attestation(
        &self,
        wait_group: W,
        attestation: AttestationItem<P, GossipId>,
    ) {
        self.spawn(AttestationTask {
            store_snapshot: self.owned_store_snapshot(),
            mutator_tx: self.owned_mutator_tx(),
            wait_group,
            attestation,
            metrics: self.metrics.clone(),
        })
    }

    pub fn on_aggregate_and_proof_batch(
        &self,
        wait_group: W,
        results: Vec<VerifyAggregateAndProofResult<P>>,
    ) {
        if results.is_empty() {
            return;
        }

        MutatorMessage::AggregateAndProofBatch {
            wait_group,
            results,
        }
        .send(&self.mutator_tx)
    }

    pub fn on_attestation_batch(&self, wait_group: W, results: Vec<VerifyAttestationResult<P>>) {
        if results.is_empty() {
            return;
        }

        MutatorMessage::AttestationBatch {
            wait_group,
            results,
        }
        .send(&self.mutator_tx)
    }

    pub fn on_test_attester_slashing(
        &self,
        attester_slashing: Box<AttesterSlashing<P>>,
        bls_setting: BlsSetting,
    ) {
        self.spawn(AttesterSlashingTask {
            store_snapshot: self.owned_store_snapshot(),
            mutator_tx: self.owned_mutator_tx(),
            wait_group: self.owned_wait_group(),
            attester_slashing,
            origin: AttesterSlashingOrigin::Test(bls_setting),
            metrics: self.metrics.clone(),
        })
    }

    pub fn on_gossip_attester_slashing(&self, attester_slashing: Box<AttesterSlashing<P>>) {
        self.spawn(AttesterSlashingTask {
            store_snapshot: self.owned_store_snapshot(),
            mutator_tx: self.owned_mutator_tx(),
            wait_group: self.owned_wait_group(),
            attester_slashing,
            origin: AttesterSlashingOrigin::Gossip,
            metrics: self.metrics.clone(),
        })
    }

    pub fn on_own_attester_slashing(&self, attester_slashing: Box<AttesterSlashing<P>>) {
        self.spawn(AttesterSlashingTask {
            store_snapshot: self.owned_store_snapshot(),
            mutator_tx: self.owned_mutator_tx(),
            wait_group: self.owned_wait_group(),
            attester_slashing,
            origin: AttesterSlashingOrigin::Own,
            metrics: self.metrics.clone(),
        })
    }

    pub fn on_el_blob_sidecar(&self, blob_sidecar: Arc<BlobSidecar<P>>) {
        self.spawn_blob_sidecar_task(blob_sidecar, true, BlobSidecarOrigin::ExecutionLayer)
    }

    pub async fn on_el_data_column_sidecar(&self, data_column_sidecar: Arc<DataColumnSidecar<P>>) {
        self.spawn_data_column_sidecar_task(
            data_column_sidecar,
            true,
            DataColumnSidecarOrigin::ExecutionLayer,
        )
        .await
    }

    pub fn on_gossip_blob_sidecar(
        &self,
        blob_sidecar: Arc<BlobSidecar<P>>,
        subnet_id: SubnetId,
        gossip_id: GossipId,
        block_seen: bool,
    ) {
        self.spawn_blob_sidecar_task(
            blob_sidecar,
            block_seen,
            BlobSidecarOrigin::Gossip(subnet_id, gossip_id),
        )
    }

    pub async fn on_gossip_data_column_sidecar(
        &self,
        data_column_sidecar: Arc<DataColumnSidecar<P>>,
        subnet_id: SubnetId,
        gossip_id: GossipId,
        block_seen: bool,
    ) {
        self.spawn_data_column_sidecar_task(
            data_column_sidecar,
            block_seen,
            DataColumnSidecarOrigin::Gossip(subnet_id, gossip_id),
        )
        .await
    }

    pub fn on_requested_blob_sidecar(
        &self,
        blob_sidecar: Arc<BlobSidecar<P>>,
        block_seen: bool,
        peer_id: PeerId,
    ) {
        self.spawn(BlobSidecarTask {
            store_snapshot: self.owned_store_snapshot(),
            mutator_tx: self.owned_mutator_tx(),
            wait_group: self.owned_wait_group(),
            blob_sidecar,
            state: None,
            block_seen,
            origin: BlobSidecarOrigin::Requested(peer_id),
            submission_time: Instant::now(),
            metrics: self.metrics.clone(),
        })
    }

    pub async fn on_requested_data_column_sidecar(
        &self,
        data_column_sidecar: Arc<DataColumnSidecar<P>>,
        block_seen: bool,
        peer_id: PeerId,
    ) {
        self.spawn_data_column_sidecar_task_with_wait_group(
            self.owned_wait_group(),
            data_column_sidecar,
            block_seen,
            DataColumnSidecarOrigin::Requested(peer_id),
        )
        .await
    }

    pub fn on_requested_execution_payload_envelope(
        &self,
        execution_payload_envelope: Arc<SignedExecutionPayloadEnvelope<P>>,
        peer_id: PeerId,
    ) {
        self.spawn_execution_payload_envelope_task(
            execution_payload_envelope,
            ExecutionPayloadEnvelopeOrigin::Requested(peer_id),
            ExecutionPayloadEnvelopeVerificationStatus::Unverified,
        );
    }

    pub fn on_payload_attestation(
        &self,
        wait_group: W,
        payload_attestation: PayloadAttestationItem<P>,
    ) {
        self.spawn(PayloadAttestationTask {
            store_snapshot: self.owned_store_snapshot(),
            mutator_tx: self.owned_mutator_tx(),
            wait_group,
            payload_attestation,
            metrics: self.metrics.clone(),
        })
    }

    pub fn on_gossip_payload_attestation(
        &self,
        payload_attestation: impl Into<CombinedPayloadAttestation<P>>,
        gossip_id: GossipId,
    ) {
        self.spawn(PayloadAttestationTask {
            store_snapshot: self.owned_store_snapshot(),
            mutator_tx: self.owned_mutator_tx(),
            wait_group: self.owned_wait_group(),
            payload_attestation: PayloadAttestationItem::unverified(
                Arc::new(payload_attestation.into()),
                PayloadAttestationOrigin::Gossip(gossip_id),
            ),
            metrics: self.metrics.clone(),
        })
    }

    pub fn on_payload_attestation_batch(
        &self,
        payload_attestations: Vec<PayloadAttestationItem<P>>,
    ) {
        if payload_attestations.is_empty() {
            return;
        }

        self.spawn(PayloadAttestationBatchTask {
            store_snapshot: self.owned_store_snapshot(),
            mutator_tx: self.owned_mutator_tx(),
            wait_group: self.owned_wait_group(),
            payload_attestations,
            metrics: self.metrics.clone(),
        })
    }

    pub fn on_reconstruction(
        &self,
        wait_group: W,
        block_root: H256,
        block: Arc<SignedBeaconBlock<P>>,
        data_column_sidecars: Vec<Arc<DataColumnSidecar<P>>>,
    ) {
        MutatorMessage::ReconstructedMissingColumns {
            wait_group,
            block_root,
            block,
            data_column_sidecars,
        }
        .send(&self.mutator_tx)
    }

    // `Controller::mark_sidecar_construction_failed` should be called first.
    pub fn on_failed_reconstruction(&self, wait_group: W, block_root: H256) {
        MutatorMessage::FailedToReconstructMissingColumns {
            wait_group,
            block_root,
        }
        .send(&self.mutator_tx)
    }

    pub fn store_back_sync_blob_sidecars(
        &self,
        blob_sidecars: impl IntoIterator<Item = Arc<BlobSidecar<P>>>,
    ) -> Result<()> {
        self.storage.store_back_sync_blob_sidecars(blob_sidecars)
    }

    pub fn store_back_sync_data_column_sidecars(
        &self,
        data_column_sidecars: impl IntoIterator<Item = Arc<DataColumnSidecar<P>>>,
    ) -> Result<()> {
        self.storage
            .store_back_sync_data_column_sidecars(data_column_sidecars)
    }

    pub fn store_back_sync_blocks(
        &self,
        blocks: impl IntoIterator<Item = Arc<SignedBeaconBlock<P>>>,
    ) -> Result<()> {
        self.storage.store_back_sync_blocks(blocks)
    }

    pub fn store_back_sync_execution_payload_envelopes(
        &self,
        execution_payload_envelopes: impl IntoIterator<Item = Arc<SignedExecutionPayloadEnvelope<P>>>,
    ) -> Result<()> {
        self.storage
            .store_back_sync_execution_payload_envelopes(execution_payload_envelopes)
    }

    pub async fn sync_eras(&self, era_syncer: Arc<EraSyncer<P>>) -> Result<()> {
        era_syncer
            .run(self.storage.clone_arc(), self.store_snapshot.clone_arc())
            .await
    }

    pub fn archive_back_sync_states(
        &self,
        start_slot: Slot,
        end_slot: Slot,
        anchor_checkpoint_provider: &AnchorCheckpointProvider<P>,
        is_exiting: &Arc<AtomicBool>,
    ) -> Result<()> {
        let store = self.store_snapshot();

        self.storage.archive_back_sync_states(
            start_slot,
            end_slot,
            anchor_checkpoint_provider,
            is_exiting,
            &*store.finalized_validators(),
        )
    }

    fn spawn_blob_sidecar_task(
        &self,
        blob_sidecar: Arc<BlobSidecar<P>>,
        block_seen: bool,
        origin: BlobSidecarOrigin,
    ) {
        self.spawn_blob_sidecar_task_with_wait_group(
            self.owned_wait_group(),
            blob_sidecar,
            block_seen,
            origin,
        )
    }

    fn spawn_blob_sidecar_task_with_wait_group(
        &self,
        wait_group: W,
        blob_sidecar: Arc<BlobSidecar<P>>,
        block_seen: bool,
        origin: BlobSidecarOrigin,
    ) {
        self.spawn(BlobSidecarTask {
            store_snapshot: self.owned_store_snapshot(),
            mutator_tx: self.owned_mutator_tx(),
            wait_group,
            blob_sidecar,
            state: None,
            block_seen,
            origin,
            submission_time: Instant::now(),
            metrics: self.metrics.clone(),
        })
    }

    async fn spawn_data_column_sidecar_task(
        &self,
        data_column_sidecar: Arc<DataColumnSidecar<P>>,
        block_seen: bool,
        origin: DataColumnSidecarOrigin,
    ) {
        self.spawn_data_column_sidecar_task_with_wait_group(
            self.owned_wait_group(),
            data_column_sidecar,
            block_seen,
            origin,
        )
        .await
    }

    async fn spawn_data_column_sidecar_task_with_wait_group(
        &self,
        wait_group: W,
        data_column_sidecar: Arc<DataColumnSidecar<P>>,
        block_seen: bool,
        origin: DataColumnSidecarOrigin,
    ) {
        // During syncing, prevent spawning task if the sidecar has been accepted.
        // On the other hand, forward it to the `mutator` to allow distributed publishing if it is synced.
        if !self.store_snapshot().is_forward_synced()
            && self
                .store_snapshot()
                .accepted_data_column_sidecar(&data_column_sidecar)
        {
            debug_with_peers!(
                "received data column sidecar has been accepted, ignore this one from {origin:?} \
                 (index: {}, slot: {})",
                data_column_sidecar.index(),
                data_column_sidecar.slot(),
            );
            return;
        }

        // disable block presence validation if block has been imported early with reconstruction promise
        let validate_block_presence = !self
            .sidecars_pending_reconstruction
            .contains_async::<DataColumnIdentifier>(&data_column_sidecar.as_ref().into())
            .await;

        self.spawn(DataColumnSidecarTask {
            store_snapshot: self.owned_store_snapshot(),
            mutator_tx: self.owned_mutator_tx(),
            wait_group,
            data_column_sidecar,
            state: None,
            block_seen,
            origin,
            submission_time: Instant::now(),
            validate_block_presence,
            metrics: self.metrics.clone(),
        })
    }

    fn spawn_execution_payload_bid_task(
        &self,
        payload_bid: Arc<SignedExecutionPayloadBid<P>>,
        origin: ExecutionPayloadBidOrigin,
    ) {
        let store_snapshot = self.owned_store_snapshot();

        // Use the arrival time, not the store tick.
        // Pre-Gloas slots have no tick at `PAYLOAD_ATTESTATION_DUE_BPS`.
        let received_before_payload_attestation_deadline = payload_bid
            .message()
            .slot
            .checked_sub(1)
            .zip(
                SystemTime::now()
                    .duration_since(SystemTime::UNIX_EPOCH)
                    .ok(),
            )
            .is_some_and(|(previous_slot, now)| {
                clock::is_before_due_bps_in_slot(
                    store_snapshot.chain_config(),
                    store_snapshot
                        .last_finalized()
                        .state(&store_snapshot)
                        .genesis_time(),
                    previous_slot,
                    store_snapshot.chain_config().payload_attestation_due_bps,
                    now,
                )
            });

        self.spawn(ExecutionPayloadBidTask {
            store_snapshot,
            mutator_tx: self.owned_mutator_tx(),
            payload_bid,
            origin,
            received_before_payload_attestation_deadline,
        })
    }

    fn spawn_block_task(&self, block: Arc<SignedBeaconBlock<P>>, origin: BlockOrigin) {
        self.spawn_block_task_with_wait_group(self.owned_wait_group(), block, origin)
    }

    fn spawn_block_task_with_wait_group(
        &self,
        wait_group: W,
        block: Arc<SignedBeaconBlock<P>>,
        origin: BlockOrigin,
    ) {
        if let Some(gossip_id) = origin.gossip_id_ref() {
            pq_telemetry::object_admitted(&gossip_id.message_id.0, block.as_ref().into());
        }

        self.spawn(BlockTask {
            store_snapshot: self.owned_store_snapshot(),
            block_processor: self.block_processor.clone_arc(),
            execution_engine: self.execution_engine.clone(),
            mutator_tx: self.owned_mutator_tx(),
            wait_group,
            block: BlockItem::unverified(block),
            origin,
            processing_timings: ProcessingTimings::new(),
            metrics: self.metrics.clone(),
            tracing_span: Span::current(),
        })
    }

    fn spawn_execution_payload_envelope_task(
        &self,
        execution_payload_envelope: Arc<SignedExecutionPayloadEnvelope<P>>,
        origin: ExecutionPayloadEnvelopeOrigin,
        verification_status: ExecutionPayloadEnvelopeVerificationStatus,
    ) {
        if let Some(gossip_id) = origin.gossip_id_ref() {
            pq_telemetry::object_admitted(
                &gossip_id.message_id.0,
                execution_payload_envelope.as_ref().into(),
            );
        }

        let store_snapshot = self.owned_store_snapshot();

        // Use the arrival time, not the store tick.
        // `PAYLOAD_DUE_BPS` need not be an interval start, so ticks cannot place it exactly.
        let seen_before_deadline = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .is_ok_and(|now| {
                clock::is_before_due_bps_in_slot(
                    store_snapshot.chain_config(),
                    store_snapshot
                        .last_finalized()
                        .state(&store_snapshot)
                        .genesis_time(),
                    execution_payload_envelope.slot(),
                    store_snapshot.chain_config().payload_due_bps,
                    now,
                )
            });

        self.spawn_execution_payload_envelope_task_with_timeliness(
            store_snapshot,
            execution_payload_envelope,
            origin,
            verification_status,
            seen_before_deadline,
        );
    }

    fn spawn_execution_payload_envelope_task_with_timeliness(
        &self,
        store_snapshot: Arc<Store<P, Storage<P>>>,
        execution_payload_envelope: Arc<SignedExecutionPayloadEnvelope<P>>,
        origin: ExecutionPayloadEnvelopeOrigin,
        verification_status: ExecutionPayloadEnvelopeVerificationStatus,
        seen_before_deadline: bool,
    ) {
        self.spawn(ExecutionPayloadEnvelopeTask {
            store_snapshot,
            mutator_tx: self.owned_mutator_tx(),
            execution_engine: self.execution_engine.clone(),
            wait_group: self.owned_wait_group(),
            execution_payload_envelope,
            origin,
            verification_status,
            gossip_outcome_reported: false,
            seen_before_deadline,
            processing_timings: ProcessingTimings::new(),
            metrics: self.metrics.clone(),
            tracing_span: Span::current(),
        })
    }

    pub(crate) fn spawn(&self, task: impl Spawn<P, E, W>) {
        self.thread_pool.spawn(task);
    }

    pub fn stop(&self) {
        let save_to_storage = !std::thread::panicking();
        MutatorMessage::Stop { save_to_storage }.send(&self.mutator_tx);
    }

    pub fn override_finalized_checkpoint(&self, checkpoint: Checkpoint) {
        MutatorMessage::OverrideFinalizedCheckpoint {
            wait_group: self.owned_wait_group(),
            checkpoint,
        }
        .send(&self.mutator_tx);
    }

    pub const fn block_processor(&self) -> &Arc<BlockProcessor<P>> {
        &self.block_processor
    }

    pub const fn pubkey_cache(&self) -> &Arc<PubkeyCache> {
        &self.pubkey_cache
    }

    pub(crate) const fn state_cache(&self) -> &Arc<StateCacheProcessor<P>> {
        &self.state_cache
    }

    pub fn store_config(&self) -> StoreConfig {
        self.store_snapshot().store_config()
    }

    pub fn sampling_columns(&self) -> HashSet<ColumnIndex> {
        self.store_snapshot().sampling_columns().clone()
    }

    pub fn sampling_columns_count(&self) -> usize {
        self.store_snapshot().sampling_columns_count()
    }

    pub(crate) fn store_snapshot(&self) -> Guard<Arc<Store<P, Storage<P>>>> {
        self.store_snapshot.load()
    }

    pub(crate) fn owned_store_snapshot(&self) -> Arc<Store<P, Storage<P>>> {
        self.store_snapshot.load_full()
    }

    pub(crate) fn owned_storage(&self) -> Arc<Storage<P>> {
        self.storage.clone_arc()
    }

    pub(crate) fn storage(&self) -> &Storage<P> {
        &self.storage
    }

    pub(crate) const fn execution_engine(&self) -> &E {
        &self.execution_engine
    }

    pub(crate) const fn wait_group(&self) -> &W::Swappable {
        &self.wait_group
    }

    pub(crate) const fn thread_pool(&self) -> &ThreadPool<P, E, W> {
        &self.thread_pool
    }

    pub(crate) fn owned_wait_group(&self) -> W {
        Wait::load_and_clone(&self.wait_group)
    }

    pub(crate) fn owned_mutator_tx(&self) -> Sender<MutatorMessage<P, W>> {
        self.mutator_tx.clone()
    }
}

/// A wrapper over [`JoinHandle`] that can be used to wait for the mutator thread to finish.
///
/// We previously used [`std::process::exit`] to terminate the process when the mutator thread
/// failed. This makes tests and benchmarks less verbose but seems to lose buffered log messages.
///
/// In normal operation the mutator thread should be joined explicitly using
/// [`MutatorHandle::join`]. Tests and benchmarks may drop [`MutatorHandle`],
/// at which point the mutator thread will be joined implicitly.
pub struct MutatorHandle<P: Preset, W> {
    join_handle: Option<JoinHandle<Result<()>>>,
    mutator_tx: Sender<MutatorMessage<P, W>>,
}

impl<P: Preset, W> Drop for MutatorHandle<P, W> {
    fn drop(&mut self) {
        // Stop the mutator thread to avoid a deadlock if the corresponding `Controller` hasn't been
        // dropped yet. This only matters in tests and benchmarks. In normal operation `Controller`
        // and `MutatorHandle` are owned by different tasks, so their drop order is independent.
        self.stop();

        let result = self.join_internal();

        if !std::thread::panicking() {
            result.expect("mutator thread should succeed when joined implicitly")
        }
    }
}

impl<P: Preset, W> MutatorHandle<P, W> {
    pub fn join(mut self) -> Result<()> {
        self.join_internal()
    }

    fn stop(&self) {
        let save_to_storage = !std::thread::panicking();
        MutatorMessage::Stop { save_to_storage }.send(&self.mutator_tx);
    }

    fn join_internal(&mut self) -> Result<()> {
        // Don't use `Option::expect` here.
        // `MutatorHandle::join_internal` is called twice in normal operation.
        match self.join_handle.take() {
            Some(join_handle) => join_handle
                .join()
                .expect("mutator thread handles panics internally"),
            None => Ok(()),
        }
    }
}

#[derive(Debug, Error)]
enum Error {
    #[error("mutator panicked")]
    MutatorPanicked,
    #[error("mutator failed")]
    MutatorFailed,
}
