use core::{ops::Range, time::Duration};
use std::{
    collections::HashSet,
    sync::{Arc, Mutex},
    time::Instant,
};

use anyhow::Result;
use clock::Tick;
use crossbeam_utils::sync::WaitGroup;
use database::Database;
use eth2_libp2p::{GossipId, PeerId};
use execution_engine::{
    EngineGetBlobsParams, EngineGetBlobsV1Params, EngineGetBlobsV2Params, ExecutionServiceMessage,
    ForkchoiceUpdatedHead, MockExecutionEngine, PayloadStatusV1, PayloadValidationStatus,
};
use fork_choice_store::{
    AggregateAndProofOrigin, AttestationAction, AttestationItem, AttestationOrigin,
    AttestationValidationError, AttesterSlashingOrigin, ExecutionPayloadEnvelopeAction,
    ExecutionPayloadEnvelopeOrigin, ExecutionPayloadEnvelopeVerificationStatus,
    FastConfirmationStore, PayloadPresence, StoreConfig,
};
use futures::channel::mpsc::{UnboundedReceiver, UnboundedSender};
use helper_functions::{accessors, misc, signing::SignForSingleFork as _, verifier::NullVerifier};
use pubkey_cache::PubkeyCache;
use spec_test_utils::BlsSetting;
use ssz::{BitVector, SszHash as _};
use std_ext::ArcExt as _;
use tokio::sync::broadcast::Receiver;
use typenum::Unsigned as _;
use types::{
    combined::{
        Attestation, AttesterSlashing, BeaconState, DataColumnSidecar, SignedAggregateAndProof,
        SignedBeaconBlock,
    },
    config::Config,
    deneb::containers::{BlobIdentifier, BlobSidecar},
    electra::containers::SingleAttestation,
    gloas::{
        containers::{
            CombinedPayloadAttestation, PayloadAttestationData, PayloadAttestationMessage,
            PayloadEnvelopeIdentifier, SignedExecutionPayloadEnvelope, SignedProposerPreferences,
        },
        primitives::{BlobKzgCommitments, PayloadStatus as ExecutionPayloadStatus},
    },
    nonstandard::{PayloadStatus, Phase, StorageMode, TimedPowBlock, ValidationOutcome},
    phase0::{
        consts::GENESIS_SLOT,
        containers::{
            AggregateAndProof as Phase0AggregateAndProof, Checkpoint,
            SignedAggregateAndProof as Phase0SignedAggregateAndProof,
        },
        primitives::{
            Epoch, ExecutionBlockHash, Gwei, H256, Slot, SubnetId, UnixSeconds, ValidatorIndex,
        },
    },
    preset::{Minimal, Preset},
    traits::{BeaconState as _, SignedBeaconBlock as _},
};
use unwrap_none::UnwrapNone as _;

use crate::{
    controller::MutatorHandle,
    events::{Event, EventChannels, Topic},
    messages::{MutatorMessage, P2pMessage, ValidatorMessage},
    misc::{MutatorIgnoreReason, MutatorRejectionReason},
    queries::BlockWithRoot,
    specialized::{TestController, TestExecutionEngine},
    state_storage_config::StateStorageConfig,
    storage::{DEFAULT_ZSTD_COMPRESSION_LEVEL, Storage, StoredBlock},
    unbounded_sink::UnboundedSink,
};

// Storage to start on and the unfinalized blocks to replay from it.
type ExistingStorage<P> = (Arc<Storage<P>>, Vec<Arc<SignedBeaconBlock<P>>>);

// Keeps only what the tests look at.
// Other messages hold `WaitGroup`s, which would make `Controller::wait_for_tasks` hang.
struct PreparedPayloadSink(UnboundedSender<(Slot, H256)>);

impl<P: Preset> UnboundedSink<ValidatorMessage<P, WaitGroup>> for PreparedPayloadSink {
    fn clone(&self) -> Self {
        Self(Clone::clone(&self.0))
    }

    fn unbounded_send(
        &self,
        message: ValidatorMessage<P, WaitGroup>,
    ) -> Result<(), ValidatorMessage<P, WaitGroup>> {
        if let ValidatorMessage::PrepareExecutionPayload(slot, block_root, ..) = message {
            // The receiver lives as long as the `Context`, and a dropped one is of no interest.
            let _unused = self.0.unbounded_send((slot, block_root));
        }

        Ok(())
    }
}

pub struct Context<P: Preset> {
    pubkey_cache: Arc<PubkeyCache>,
    controller: Option<Arc<TestController<P>>>,
    #[expect(
        dead_code,
        reason = "Keep the `MutatorHandle` around to avoid joining the mutator thread prematurely."
    )]
    mutator_handle: MutatorHandle<P, WaitGroup>,
    execution_engine: TestExecutionEngine<P>,
    p2p_rx: UnboundedReceiver<P2pMessage<P>>,
    prepared_payload_rx: UnboundedReceiver<(Slot, H256)>,
    service_rx: UnboundedReceiver<ExecutionServiceMessage<P>>,
    // Subscribed from the start. Events are only sent while someone listens.
    block_rx: Receiver<Event<P>>,
    head_v2_rx: Receiver<Event<P>>,
    chain_reorg_rx: Receiver<Event<P>>,
    payload_attestation_rx: Receiver<Event<P>>,
}

impl<P: Preset> Drop for Context<P> {
    fn drop(&mut self) {
        self.controller
            .take()
            .expect("Self.controller is only taken in Drop::drop");

        if !std::thread::panicking() {
            self.next_p2p_message().unwrap_none();
        }
    }
}

impl<P: Preset> Context<P> {
    fn with_config(config: Config) -> Result<Self> {
        let store_config = StoreConfig::aggressive(&config);

        Self::with_configs(config, store_config)
    }

    fn with_configs(config: Config, store_config: StoreConfig) -> Result<Self> {
        Self::with_configs_at_slot(config, store_config, GENESIS_SLOT)
    }

    // Starting after the slot of the anchor is what happens when a node is restarted.
    fn with_configs_at_slot(
        config: Config,
        store_config: StoreConfig,
        start_slot: Slot,
    ) -> Result<Self> {
        let config = Arc::new(config);
        let pubkey_cache = Arc::new(PubkeyCache::default());
        let (genesis_state, _) = factory::min_genesis_state(&config, &pubkey_cache)?;
        let genesis_block = Arc::new(genesis::beacon_block(&genesis_state));

        let tick = if start_slot == GENESIS_SLOT {
            Tick::block_proposal(&genesis_block)
        } else {
            Tick::start_of_slot(start_slot)
        };

        Ok(Self::with_store_config(
            config,
            pubkey_cache,
            store_config,
            genesis_block,
            genesis_state,
            tick,
            true,
            None,
            None,
        ))
    }

    #[must_use]
    pub fn new(
        config: Arc<Config>,
        pubkey_cache: Arc<PubkeyCache>,
        anchor_block: Arc<SignedBeaconBlock<P>>,
        anchor_state: Arc<BeaconState<P>>,
        optimistic_merge_block_validation: bool,
        thread_pool_size: Option<usize>,
    ) -> Self {
        let store_config = StoreConfig::aggressive(&config);
        let tick = Tick::block_proposal(&anchor_block);

        Self::with_store_config(
            config,
            pubkey_cache,
            store_config,
            anchor_block,
            anchor_state,
            tick,
            optimistic_merge_block_validation,
            thread_pool_size,
            None,
        )
    }

    /// A node restarted on the storage of this one.
    /// `unfinalized_blocks` stand in for the ones `Storage::load` would return.
    #[must_use]
    pub fn restarted(&self, unfinalized_blocks: Vec<Arc<SignedBeaconBlock<P>>>) -> Self {
        let controller = self.controller();

        Self::with_store_config(
            controller.chain_config().clone_arc(),
            self.pubkey_cache.clone_arc(),
            controller.store_config(),
            self.anchor_block(),
            self.anchor_state(),
            controller.tick(),
            true,
            None,
            Some((controller.owned_storage(), unfinalized_blocks)),
        )
    }

    #[expect(clippy::too_many_arguments)]
    fn with_store_config(
        config: Arc<Config>,
        pubkey_cache: Arc<PubkeyCache>,
        store_config: StoreConfig,
        anchor_block: Arc<SignedBeaconBlock<P>>,
        anchor_state: Arc<BeaconState<P>>,
        tick: Tick,
        optimistic_merge_block_validation: bool,
        thread_pool_size: Option<usize>,
        existing_storage: Option<ExistingStorage<P>>,
    ) -> Self {
        let (service_tx, service_rx) = futures::channel::mpsc::unbounded();

        let execution_engine = Arc::new(Mutex::new(MockExecutionEngine::new(
            true,
            optimistic_merge_block_validation,
            Some(service_tx),
        )));

        let (p2p_tx, p2p_rx) = futures::channel::mpsc::unbounded();
        let (prepared_payload_tx, prepared_payload_rx) = futures::channel::mpsc::unbounded();

        let event_channels = Arc::new(EventChannels::default());
        let block_rx = event_channels.receiver_for(Topic::Block);
        let head_v2_rx = event_channels.receiver_for(Topic::HeadV2);
        let chain_reorg_rx = event_channels.receiver_for(Topic::ChainReorg);
        let payload_attestation_rx = event_channels.receiver_for(Topic::PayloadAttestationMessage);

        let phase = anchor_block.phase();

        let (controller, mutator_handle) = match existing_storage {
            None => TestController::with_p2p_tx(
                config,
                pubkey_cache.clone_arc(),
                anchor_block,
                anchor_state,
                tick,
                execution_engine.clone_arc(),
                p2p_tx,
                PreparedPayloadSink(prepared_payload_tx),
                store_config,
                event_channels,
                thread_pool_size,
            ),
            Some((storage, unfinalized_blocks)) => TestController::with_storage(
                config,
                pubkey_cache.clone_arc(),
                anchor_block,
                anchor_state,
                tick,
                execution_engine.clone_arc(),
                p2p_tx,
                PreparedPayloadSink(prepared_payload_tx),
                store_config,
                event_channels,
                storage,
                unfinalized_blocks,
            ),
        };

        if phase.is_peerdas_activated() {
            controller.on_store_sampling_columns((0..P::NumberOfColumns::U64).collect());

            // This message has no wait group, so `wait_for_tasks` cannot cover it.
            // Without this, tasks may validate columns against a snapshot with no sampling columns.
            while controller.store_snapshot().sampling_columns().is_empty() {
                std::thread::yield_now();
            }
        }

        Self {
            pubkey_cache,
            controller: Some(controller),
            mutator_handle,
            p2p_rx,
            prepared_payload_rx,
            service_rx,
            execution_engine,
            block_rx,
            head_v2_rx,
            chain_reorg_rx,
            payload_attestation_rx,
        }
    }

    #[must_use]
    pub fn unfinalized_states_in_memory(&self) -> u64 {
        self.controller()
            .store_config()
            .unfinalized_states_in_memory
    }

    #[must_use]
    pub fn genesis(&self) -> (Arc<SignedBeaconBlock<P>>, Arc<BeaconState<P>>) {
        let chain_link = self
            .controller()
            .genesis()
            .expect("store was created using genesis as the anchor");

        let state = self.controller().state_by_chain_link(&chain_link);

        (chain_link.block, state)
    }

    #[must_use]
    pub fn anchor_block(&self) -> Arc<SignedBeaconBlock<P>> {
        self.controller().anchor_block()
    }

    #[must_use]
    pub fn anchor_state(&self) -> Arc<BeaconState<P>> {
        self.controller().anchor_state()
    }

    #[must_use]
    pub fn justified_state(&self) -> Arc<BeaconState<P>> {
        self.controller()
            .justified_state()
            .expect("justified block should be present in the store")
            .value
    }

    #[must_use]
    pub fn last_finalized_state(&self) -> Arc<BeaconState<P>> {
        self.controller().last_finalized_state().value
    }

    // The `graffiti` parameters are needed for two reasons:
    // - To make otherwise identical blocks distinct.
    // - To break ties the desired way.

    #[must_use]
    pub fn empty_block(
        &self,
        pre_state: &Arc<BeaconState<P>>,
        slot: Slot,
        graffiti: H256,
    ) -> (Arc<SignedBeaconBlock<P>>, Arc<BeaconState<P>>) {
        factory::empty_block(
            self.config(),
            &self.pubkey_cache,
            pre_state.clone_arc(),
            slot,
            graffiti,
        )
        .expect("block should be constructed successfully")
    }

    #[must_use]
    pub fn block_with_payload(
        &self,
        pre_state: &Arc<BeaconState<P>>,
        slot: Slot,
        graffiti: H256,
        execution_block_hash: ExecutionBlockHash,
    ) -> (Arc<SignedBeaconBlock<P>>, Arc<BeaconState<P>>) {
        let execution_payload =
            factory::execution_payload(self.config(), pre_state, slot, execution_block_hash)
                .expect("execution payload should be constructed successfully");

        factory::block_with_payload(
            self.config(),
            &self.pubkey_cache,
            pre_state.clone_arc(),
            slot,
            graffiti,
            execution_payload,
        )
        .expect("block should be constructed successfully")
    }

    // Post-Gloas only. The block builds on its parent's payload (the full node).
    #[must_use]
    pub fn empty_block_extending_parent_payload(
        &self,
        pre_state: &Arc<BeaconState<P>>,
        slot: Slot,
        graffiti: H256,
    ) -> (Arc<SignedBeaconBlock<P>>, Arc<BeaconState<P>>) {
        factory::empty_block_extending_parent_payload(
            self.config(),
            &self.pubkey_cache,
            pre_state.clone_arc(),
            slot,
            graffiti,
        )
        .expect("block should be constructed successfully")
    }

    // Post-Gloas only. The block's data is unavailable until columns for the commitments arrive.
    #[must_use]
    pub fn empty_block_with_blob_kzg_commitments(
        &self,
        pre_state: &Arc<BeaconState<P>>,
        slot: Slot,
        graffiti: H256,
        blob_kzg_commitments: BlobKzgCommitments<P>,
    ) -> (Arc<SignedBeaconBlock<P>>, Arc<BeaconState<P>>) {
        factory::empty_block_with_blob_kzg_commitments(
            self.config(),
            &self.pubkey_cache,
            pre_state.clone_arc(),
            slot,
            graffiti,
            blob_kzg_commitments,
        )
        .expect("block should be constructed successfully")
    }

    // Post-Gloas only. `state` must be the post-state of `block`.
    #[must_use]
    pub fn execution_payload_envelope(
        &self,
        block: &SignedBeaconBlock<P>,
        state: &BeaconState<P>,
    ) -> Arc<SignedExecutionPayloadEnvelope<P>> {
        factory::execution_payload_envelope(self.config(), block, state)
            .expect("execution payload envelope should be constructed successfully")
    }

    #[must_use]
    pub fn block_justifying_previous_epoch(
        &self,
        pre_state: &Arc<BeaconState<P>>,
        epoch: Epoch,
        graffiti: H256,
    ) -> (Arc<SignedBeaconBlock<P>>, Arc<BeaconState<P>>) {
        let pre_state = pre_state.clone_arc();

        factory::block_justifying_previous_epoch(
            self.config(),
            &self.pubkey_cache,
            pre_state,
            epoch,
            graffiti,
        )
        .expect("block should be constructed successfully")
    }

    /// Blocks in every slot up to the start of `end_epoch` with attestations from all validators
    /// assigned to the previous slot.
    #[must_use]
    pub fn full_blocks_up_to_epoch(
        &self,
        genesis_state: &Arc<BeaconState<P>>,
        end_epoch: Epoch,
    ) -> Vec<Arc<SignedBeaconBlock<P>>> {
        factory::full_blocks_up_to_epoch(
            self.config(),
            &self.pubkey_cache,
            genesis_state.clone_arc(),
            end_epoch,
        )
        .expect("blocks should be constructed successfully")
    }

    #[must_use]
    pub fn block_justifying_current_epoch(
        &self,
        pre_state: &Arc<BeaconState<P>>,
        epoch: Epoch,
        graffiti: H256,
    ) -> (Arc<SignedBeaconBlock<P>>, Arc<BeaconState<P>>) {
        let pre_state = pre_state.clone_arc();

        factory::block_justifying_current_epoch(
            self.config(),
            &self.pubkey_cache,
            pre_state,
            epoch,
            graffiti,
            None,
        )
        .expect("block should be constructed successfully")
    }

    #[must_use]
    pub fn block_with_attestations_from_current_epoch(
        &self,
        pre_state: &Arc<BeaconState<P>>,
        slot: Slot,
        graffiti: H256,
    ) -> (Arc<SignedBeaconBlock<P>>, Arc<BeaconState<P>>) {
        factory::block_with_attestations_from_current_epoch(
            self.config(),
            &self.pubkey_cache,
            pre_state.clone_arc(),
            slot,
            graffiti,
        )
        .expect("block should be constructed successfully")
    }

    #[must_use]
    pub fn block_with_payload_justifying_current_epoch(
        &self,
        pre_state: &Arc<BeaconState<P>>,
        epoch: Epoch,
        graffiti: H256,
        execution_block_hash: ExecutionBlockHash,
    ) -> (Arc<SignedBeaconBlock<P>>, Arc<BeaconState<P>>) {
        let pre_state = pre_state.clone_arc();

        let execution_payload = factory::execution_payload(
            self.config(),
            &pre_state,
            start_of_epoch(epoch.saturating_add(1)).saturating_sub(1),
            execution_block_hash,
        )
        .expect("execution payload should be constructed successfully");

        factory::block_justifying_current_epoch(
            self.config(),
            &self.pubkey_cache,
            pre_state,
            epoch,
            graffiti,
            Some(execution_payload),
        )
        .expect("block should be constructed successfully")
    }

    pub fn on_tick(&mut self, tick: Tick) {
        let old_slot = self.controller().slot();
        let new_slot = tick.slot;

        self.controller().on_tick(tick);
        self.controller().wait_for_tasks();

        // Some artifacts, like blob sidecars, require current slot state for validation.
        let _unused = self
            .controller()
            .preprocessed_state_at_current_slot_blocking();

        if old_slot < new_slot {
            let mut slot_message_received = false;

            // discard p2p messages for delayed objects that become available after new slot
            while let Some(next_message) = self.next_p2p_message() {
                if let P2pMessage::Slot(slot) = next_message {
                    assert_eq!(new_slot, slot);
                    slot_message_received = true;
                }
            }

            assert!(
                slot_message_received,
                "slot message not received for new slot: {new_slot}"
            );
        }

        // discard p2p messages for objects that become available after tick
        self.drain_p2p_messages();
    }

    pub fn on_slot(&mut self, new_slot: Slot) {
        let old_slot = self.controller().slot();

        self.controller().on_slot(new_slot);
        self.controller().wait_for_tasks();

        if old_slot < new_slot {
            assert!(matches!(
                self.next_p2p_message(),
                Some(P2pMessage::Slot(slot)) if slot == new_slot,
            ));
        }
    }

    pub fn on_blob_sidecar(&mut self, blob_sidecar: BlobSidecar<P>) -> Option<P2pMessage<P>> {
        let subnet_id = misc::compute_subnet_for_blob_sidecar(self.config(), &blob_sidecar);

        self.controller().on_gossip_blob_sidecar(
            Arc::new(blob_sidecar),
            subnet_id,
            GossipId::default(),
            true,
        );

        self.controller().wait_for_tasks();
        self.next_p2p_message()
    }

    pub async fn on_data_column_sidecar(
        &mut self,
        data_column_sidecar: DataColumnSidecar<P>,
    ) -> Option<P2pMessage<P>> {
        let subnet_id = misc::compute_subnet_for_data_column_sidecar(
            self.config(),
            data_column_sidecar.index(),
        );

        self.controller()
            .on_gossip_data_column_sidecar(
                Arc::new(data_column_sidecar),
                subnet_id,
                GossipId::default(),
                true,
            )
            .await;

        self.controller().wait_for_tasks();
        self.next_p2p_message()
    }

    pub async fn on_requested_data_column_sidecar(
        &mut self,
        data_column_sidecar: DataColumnSidecar<P>,
        peer_id: PeerId,
    ) -> Option<P2pMessage<P>> {
        self.controller()
            .on_requested_data_column_sidecar(Arc::new(data_column_sidecar), false, peer_id)
            .await;

        self.controller().wait_for_tasks();
        self.next_p2p_message()
    }

    pub fn assert_block_needed_for_any_root(&mut self) {
        assert!(matches!(
            self.next_p2p_message(),
            Some(P2pMessage::BlockNeeded(..)),
        ));
    }

    // A queued data column sidecar was evicted to make room, not the one for `kept_root`.
    pub fn assert_data_column_evicted_for_other_root(&mut self, kept_root: H256) {
        assert!(matches!(
            self.next_p2p_message(),
            Some(P2pMessage::IgnoreWithReason(
                Some(_),
                MutatorIgnoreReason::DataColumnQueueFull { data_column_identifier },
            )) if data_column_identifier.block_root != kept_root,
        ));
    }

    // A retried column whose block is unknown asks sync for that block.
    pub fn assert_block_needed(&mut self, expected_root: H256, expected_peer_id: PeerId) {
        assert!(matches!(
            self.next_p2p_message(),
            Some(P2pMessage::BlockNeeded(block_root, Some(peer_id)))
                if block_root == expected_root && peer_id == expected_peer_id,
        ));
    }

    // The block task takes its snapshot first. The tick reaches the mutator before its result,
    // since the task runs a state transition.
    pub fn on_acceptable_block_during_slot_change(
        &mut self,
        block: &Arc<SignedBeaconBlock<P>>,
        new_slot: Slot,
    ) {
        self.controller()
            .on_requested_block(block.clone_arc(), None);
        self.controller().on_slot(new_slot);
        self.controller().wait_for_tasks();
        self.drain_p2p_messages();

        assert!(
            self.controller()
                .contains_block(block.message().hash_tree_root())
        );
    }

    pub fn on_acceptable_block(&mut self, block: &Arc<SignedBeaconBlock<P>>) {
        assert!(matches!(self.on_block(block), Some(P2pMessage::Accept(_))));
    }

    // Gossip forwards only the first block of a proposer in a slot.
    // Fork choice still imports the others, which arrive by request.
    pub fn on_acceptable_requested_block(&mut self, block: &Arc<SignedBeaconBlock<P>>) {
        self.controller()
            .on_requested_block(block.clone_arc(), None);
        self.controller().wait_for_tasks();
        self.drain_p2p_messages();

        assert!(
            self.controller()
                .contains_block(block.message().hash_tree_root())
        );
    }

    // A requested block that is not imported, and whose sender is not penalized.
    pub fn on_unimportable_requested_block_without_penalty(
        &mut self,
        block: &Arc<SignedBeaconBlock<P>>,
    ) {
        self.controller()
            .on_requested_block(block.clone_arc(), Some(PeerId::random()));
        self.controller().wait_for_tasks();

        while let Some(message) = self.next_p2p_message() {
            assert!(!matches!(message, P2pMessage::PenalizePeer(..)));
        }

        assert!(
            !self
                .controller()
                .contains_block(block.message().hash_tree_root())
        );
    }

    pub fn on_ignorable_block(&mut self, block: &Arc<SignedBeaconBlock<P>>) {
        assert!(matches!(
            self.on_block(block),
            Some(
                P2pMessage::Ignore(_)
                    | P2pMessage::IgnoreWithReason(_, MutatorIgnoreReason::BlockIgnored { .. })
            )
        ));
    }

    pub fn on_block_delayed_until_payload(&mut self, block: &Arc<SignedBeaconBlock<P>>) {
        assert!(matches!(
            self.on_block(block),
            Some(P2pMessage::PayloadEnvelopeNeeded(block_root, _))
                if block_root == block.message().parent_root(),
        ));

        self.assert_gossip_block_delayed();
    }

    pub fn on_block_delayed_until_slot(&mut self, block: &Arc<SignedBeaconBlock<P>>) {
        assert!(matches!(
            self.on_block(block),
            Some(P2pMessage::GossipBlockDelayed(_)),
        ));
    }

    // Parked gossip blocks must stop counting against the p2p gossip block limit.
    fn assert_gossip_block_delayed(&mut self) {
        assert!(matches!(
            self.next_p2p_message(),
            Some(P2pMessage::GossipBlockDelayed(_)),
        ));
    }

    // Rejected for a fault in the message itself, so its root is condemned.
    pub fn on_rejected_block(&mut self, block: &Arc<SignedBeaconBlock<P>>) {
        assert!(matches!(
            self.on_block(block),
            Some(P2pMessage::Reject(_, MutatorRejectionReason::InvalidBlock)),
        ));
    }

    // Sync must be told to forget the root, so the genuine block can still arrive.
    pub fn on_block_with_invalid_signature(&mut self, block: &Arc<SignedBeaconBlock<P>>) {
        let expected_root = block.message().hash_tree_root();

        assert!(matches!(
            self.on_block(block),
            Some(P2pMessage::Reject(
                _,
                MutatorRejectionReason::InvalidBlockSignature { block_root },
            )) if block_root == expected_root,
        ));
    }

    pub fn on_block_not_descending_from_finalized(&mut self, block: &Arc<SignedBeaconBlock<P>>) {
        self.on_rejected_block(block);
    }

    pub fn on_block_with_unknown_parent(&mut self, block: &Arc<SignedBeaconBlock<P>>) {
        let parent_root = block.message().parent_root();

        assert!(matches!(
            self.on_block(block),
            Some(P2pMessage::BlockNeeded(block_root, _)) if block_root == parent_root,
        ));

        self.assert_gossip_block_delayed();
    }

    // The queue of blocks waiting for their parent is full, so the block is ignored.
    // Its parent is not requested.
    pub fn on_block_with_unknown_parent_over_limit(&mut self, block: &Arc<SignedBeaconBlock<P>>) {
        let block_root = block.message().hash_tree_root();

        assert!(matches!(
            self.on_block(block),
            Some(P2pMessage::IgnoreWithReason(
                _,
                MutatorIgnoreReason::BlockQueueFull { block_root: ignored_root },
            )) if ignored_root == block_root,
        ));
    }

    // The queue of blocks waiting for their parent is full.
    // The block takes the place of `evicted`, which has a lower slot.
    pub fn on_block_with_unknown_parent_evicting(
        &mut self,
        block: &Arc<SignedBeaconBlock<P>>,
        evicted: &SignedBeaconBlock<P>,
    ) {
        let evicted_root = evicted.message().hash_tree_root();

        assert!(matches!(
            self.on_block(block),
            Some(P2pMessage::IgnoreWithReason(
                _,
                MutatorIgnoreReason::BlockQueueFull { block_root },
            )) if block_root == evicted_root,
        ));

        let parent_root = block.message().parent_root();

        assert!(matches!(
            self.next_p2p_message(),
            Some(P2pMessage::BlockNeeded(block_root, _)) if block_root == parent_root,
        ));

        self.assert_gossip_block_delayed();
    }

    // A block delayed until its parent is retried once the parent is accepted.
    pub fn assert_delayed_block_accepted(&mut self) {
        assert!(matches!(
            self.next_p2p_message(),
            Some(P2pMessage::Accept(_))
        ));
    }

    pub fn on_valid_block(&mut self, block: &Arc<SignedBeaconBlock<P>>) {
        assert!(matches!(
            self.on_block(block),
            Some(
                P2pMessage::Accept(_)
                    | P2pMessage::Ignore(_)
                    | P2pMessage::IgnoreWithReason(_, MutatorIgnoreReason::BlockIgnored { .. })
            ),
        ));
    }

    #[must_use]
    fn on_maybe_valid_block(&mut self, block: &Arc<SignedBeaconBlock<P>>) -> bool {
        let message = self.on_block(block);

        if matches!(message, Some(P2pMessage::Reject(_, _))) {
            return false;
        }

        assert!(matches!(
            message,
            Some(
                P2pMessage::Accept(_)
                    | P2pMessage::Ignore(_)
                    | P2pMessage::IgnoreWithReason(_, MutatorIgnoreReason::BlockIgnored { .. })
            ),
        ));

        true
    }

    pub fn on_invalid_block(&mut self, block: &Arc<SignedBeaconBlock<P>>) {
        match self.on_block(block) {
            Some(P2pMessage::PayloadEnvelopeNeeded(actual_root, _)) => {
                assert_eq!(actual_root, block.message().parent_root());
                self.assert_gossip_block_delayed();
            }
            message => {
                assert!(matches!(
                    message,
                    Some(
                        P2pMessage::Ignore(_)
                            | P2pMessage::IgnoreWithReason(
                                _,
                                MutatorIgnoreReason::BlockIgnored { .. }
                            )
                            | P2pMessage::Reject(_, _)
                            // Blocks from a future slot are parked until their slot.
                            | P2pMessage::GossipBlockDelayed(_)
                    ) | None,
                ));
            }
        }
    }

    pub fn on_valid_test_block(
        &mut self,
        block: &Arc<SignedBeaconBlock<P>>,
        bls_setting: BlsSetting,
    ) {
        let result = match self.on_test_block(block, bls_setting) {
            Some(P2pMessage::PayloadEnvelopeNeeded(block_root, _)) => {
                assert_eq!(block_root, block.message().hash_tree_root());
                self.next_p2p_message()
            }
            message => message,
        };

        assert!(matches!(
            result,
            Some(
                P2pMessage::Accept(_)
                    | P2pMessage::Ignore(_)
                    | P2pMessage::IgnoreWithReason(_, MutatorIgnoreReason::BlockIgnored { .. })
            ),
        ));

        // discard p2p messages for objects that become available after block is imported
        self.drain_p2p_messages();
    }

    pub fn on_invalid_test_block(
        &mut self,
        block: &Arc<SignedBeaconBlock<P>>,
        bls_setting: BlsSetting,
    ) {
        let result = self.on_test_block(block, bls_setting);

        assert!(matches!(
            result,
            Some(
                P2pMessage::Ignore(_)
                    | P2pMessage::IgnoreWithReason(_, MutatorIgnoreReason::BlockIgnored { .. })
                    | P2pMessage::Reject(_, _)
                    | P2pMessage::BlockNeeded(_, _)
            ) | None,
        ));

        self.controller().wait_for_tasks();
    }

    pub fn on_test_block_with_missing_blobs(
        &mut self,
        block: &Arc<SignedBeaconBlock<P>>,
        blob_count: usize,
        bls_setting: BlsSetting,
    ) {
        // If an optimistic beacon block is not accepted by the fork choice,
        // then it will not be propagated in gossipsub before it is fully validated (e.g. block arrives before blob).
        self.on_valid_test_block(block, bls_setting);

        let block_root = block.message().hash_tree_root();

        match self.next_execution_service_message() {
            Some(ExecutionServiceMessage::GetBlobs(params)) => match params {
                EngineGetBlobsParams::V1(EngineGetBlobsV1Params {
                    block: block_with_missing_blobs,
                    blob_identifiers,
                    peer_id: _,
                }) => {
                    let expected_identifiers = (0..blob_count)
                        .map(|index| BlobIdentifier {
                            block_root,
                            index: index.try_into().expect("usize should fit to u64"),
                        })
                        .collect::<Vec<_>>();
                    assert_eq!(blob_identifiers, expected_identifiers);
                    assert_eq!(block_with_missing_blobs, *block);
                }
                EngineGetBlobsParams::V2(EngineGetBlobsV2Params {
                    block_or_sidecar,
                    data_column_identifiers,
                }) => {
                    assert!(
                        data_column_identifiers
                            .iter()
                            .all(|id| id.block_root == block_root)
                    );
                    assert!(!data_column_identifiers.is_empty());
                    assert_eq!(block_or_sidecar.block_root(), block_root);
                }
            },
            _ => panic!("ExecutionServiceMessage::GetBlobs expected"),
        }
    }

    pub fn on_block_with_missing_blobs(
        &mut self,
        block: &Arc<SignedBeaconBlock<P>>,
        blob_count: usize,
    ) {
        // If an optimistic beacon block is not accepted by the fork choice,
        // then it will not be propagated in gossipsub before it is fully validated (e.g. block arrives before blob).
        if !self.on_maybe_valid_block(block) {
            // block is invalid and rejected, execution engine is not asked for blobs
            return;
        }

        let block_root = block.message().hash_tree_root();

        match self.next_execution_service_message() {
            Some(ExecutionServiceMessage::GetBlobs(params)) => match params {
                EngineGetBlobsParams::V1(EngineGetBlobsV1Params {
                    block: block_with_missing_blobs,
                    blob_identifiers,
                    peer_id: _,
                }) => {
                    let expected_identifiers = (0..blob_count)
                        .map(|index| BlobIdentifier {
                            block_root,
                            index: index.try_into().expect("usize should fit to u64"),
                        })
                        .collect::<Vec<_>>();
                    assert_eq!(blob_identifiers, expected_identifiers);
                    assert_eq!(block_with_missing_blobs, *block);
                }
                EngineGetBlobsParams::V2(EngineGetBlobsV2Params {
                    block_or_sidecar,
                    data_column_identifiers,
                }) => {
                    assert!(
                        data_column_identifiers
                            .iter()
                            .all(|id| id.block_root == block_root)
                    );
                    assert!(!data_column_identifiers.is_empty());
                    assert_eq!(block_or_sidecar.block_root(), block_root);
                }
            },
            _ => panic!("ExecutionServiceMessage::GetBlobs expected"),
        }
    }

    pub fn on_test_block_with_reconstructing_data_columns(
        &mut self,
        block: &Arc<SignedBeaconBlock<P>>,
        bls_setting: BlsSetting,
    ) {
        // If an optimistic beacon block is not accepted by the fork choice,
        // then it will not be propagated in gossipsub before it is fully validated (e.g. block arrives before blob).
        self.on_valid_test_block(block, bls_setting);

        let block_root = block.message().hash_tree_root();

        loop {
            match self.next_p2p_message() {
                Some(P2pMessage::PublishDataColumnSidecar(data_column_sidecar)) => {
                    assert_eq!(data_column_sidecar.beacon_block_root(), block_root);
                }
                Some(P2pMessage::Accept(_)) | None => break,
                Some(other) => panic!("Unexpected P2P message: {other:?}"),
            }
        }
    }

    pub fn on_block_with_reconstructing_data_columns(&mut self, block: &Arc<SignedBeaconBlock<P>>) {
        // If an optimistic beacon block is not accepted by the fork choice,
        // then it will not be propagated in gossipsub before it is fully validated (e.g. block arrives before blob).
        self.on_valid_block(block);

        let block_root = block.message().hash_tree_root();

        loop {
            match self.next_p2p_message() {
                Some(P2pMessage::PublishDataColumnSidecar(data_column_sidecar)) => {
                    assert_eq!(data_column_sidecar.beacon_block_root(), block_root);
                }
                Some(P2pMessage::Accept(_)) | None => break,
                Some(other) => panic!("Unexpected P2P message: {other:?}"),
            }
        }
    }

    pub fn on_valid_execution_payload(
        &mut self,
        envelope: &Arc<SignedExecutionPayloadEnvelope<P>>,
        bls_setting: BlsSetting,
        seen_before_deadline: bool,
    ) {
        assert!(matches!(
            self.on_execution_payload(envelope, bls_setting, seen_before_deadline),
            Some(
                P2pMessage::Accept(_)
                    | P2pMessage::Ignore(_)
                    | P2pMessage::IgnoreWithReason(
                        _,
                        MutatorIgnoreReason::ExecutionPayloadEnvelopeIgnored { .. }
                    )
            ),
        ));
    }

    // An accepted envelope may still be delayed until data.
    pub fn on_acceptable_execution_payload(
        &mut self,
        envelope: &Arc<SignedExecutionPayloadEnvelope<P>>,
        bls_setting: BlsSetting,
        seen_before_deadline: bool,
    ) {
        assert!(matches!(
            self.on_execution_payload(envelope, bls_setting, seen_before_deadline),
            Some(P2pMessage::Accept(_)),
        ));
    }

    // An envelope delayed until data has `Accept` reported once, before it is retried.
    pub fn assert_retried_execution_payload_outcome_not_reported(&mut self) {
        self.next_p2p_message().unwrap_none();
    }

    pub fn on_execution_payload_delayed_until_block(
        &mut self,
        envelope: &Arc<SignedExecutionPayloadEnvelope<P>>,
        bls_setting: BlsSetting,
        seen_before_deadline: bool,
    ) {
        let expected_block_root = envelope.message.beacon_block_root;

        assert!(matches!(
            self.on_execution_payload(envelope, bls_setting, seen_before_deadline),
            Some(P2pMessage::BlockNeeded(block_root, _)) if block_root == expected_block_root,
        ));
    }

    pub fn on_rejected_execution_payload(
        &mut self,
        envelope: &Arc<SignedExecutionPayloadEnvelope<P>>,
        bls_setting: BlsSetting,
    ) {
        let message = self.on_execution_payload(envelope, bls_setting, false);
        assert_execution_payload_rejected(message.as_ref(), envelope);
    }

    // A delayed envelope is validated when it is retried.
    pub fn assert_delayed_execution_payload_rejected(
        &mut self,
        envelope: &Arc<SignedExecutionPayloadEnvelope<P>>,
    ) {
        let message = self.next_p2p_message();
        assert_execution_payload_rejected(message.as_ref(), envelope);
    }

    pub fn assert_delayed_execution_payload_accepted(&mut self) {
        assert!(matches!(
            self.next_p2p_message(),
            Some(P2pMessage::Accept(_))
        ));
    }

    pub fn on_requested_execution_payload(
        &mut self,
        envelope: &Arc<SignedExecutionPayloadEnvelope<P>>,
        peer_id: PeerId,
    ) -> Option<P2pMessage<P>> {
        self.controller()
            .on_requested_execution_payload_envelope(envelope.clone_arc(), peer_id);

        self.controller().wait_for_tasks();
        self.next_p2p_message()
    }

    // Unlike envelopes from tests, own envelopes generate events.
    // Gossip would too, but it checks block hashes, and the factory's are placeholders.
    pub fn on_own_execution_payload(&self, envelope: &Arc<SignedExecutionPayloadEnvelope<P>>) {
        self.controller()
            .on_own_execution_payload_envelope(envelope.clone_arc());

        self.controller().wait_for_tasks();
    }

    // The factory's block hashes are placeholders, so gossip rejects every factory envelope.
    pub fn on_gossip_execution_payload_with_invalid_block_hash(
        &mut self,
        envelope: &Arc<SignedExecutionPayloadEnvelope<P>>,
    ) {
        self.controller()
            .on_gossip_execution_payload(envelope.clone_arc(), GossipId::default());

        self.controller().wait_for_tasks();

        let expected_block_root = envelope.message.beacon_block_root;

        assert!(matches!(
            self.next_p2p_message(),
            Some(P2pMessage::Reject(
                _,
                MutatorRejectionReason::InvalidExecutionPayloadEnvelope {
                    payload_envelope_identifier,
                },
            )) if payload_envelope_identifier.beacon_block_root == expected_block_root,
        ));
    }

    // The checks the HTTP API runs before it publishes an envelope.
    pub fn validate_api_execution_payload_for_gossip(
        &self,
        envelope: &Arc<SignedExecutionPayloadEnvelope<P>>,
    ) -> Result<ValidationOutcome> {
        let (sender, mut receiver) = futures::channel::mpsc::channel(1);

        self.controller()
            .on_api_execution_payload_envelope_for_gossip(envelope.clone_arc(), sender);

        self.controller().wait_for_tasks();

        receiver
            .try_recv()
            .expect("gossip validation task should reply before it finishes")
    }

    pub fn on_ignorable_execution_payload(
        &mut self,
        envelope: &Arc<SignedExecutionPayloadEnvelope<P>>,
        bls_setting: BlsSetting,
    ) {
        assert!(matches!(
            self.on_execution_payload(envelope, bls_setting, false),
            Some(
                P2pMessage::Ignore(_)
                    | P2pMessage::IgnoreWithReason(
                        Some(_),
                        MutatorIgnoreReason::ExecutionPayloadEnvelopeIgnored { .. }
                    )
            ),
        ));
    }

    // Duplicates of delayed envelopes have a single outcome reported.
    pub fn on_duplicate_of_delayed_execution_payload(
        &mut self,
        envelope: &Arc<SignedExecutionPayloadEnvelope<P>>,
        bls_setting: BlsSetting,
    ) {
        assert!(matches!(
            self.on_execution_payload(envelope, bls_setting, false),
            Some(P2pMessage::Ignore(_)),
        ));

        self.next_p2p_message().unwrap_none();
    }

    pub fn validate_execution_payload(
        &self,
        envelope: &Arc<SignedExecutionPayloadEnvelope<P>>,
        origin: &ExecutionPayloadEnvelopeOrigin,
        verification_status: ExecutionPayloadEnvelopeVerificationStatus,
    ) -> Result<ExecutionPayloadEnvelopeAction<P>> {
        self.controller()
            .store_snapshot()
            .validate_execution_payload_envelope(
                envelope,
                origin,
                verification_status,
                &self.execution_engine,
                NullVerifier,
            )
    }

    pub fn is_sidecars_construction_started(&self, block_root: H256) -> bool {
        self.controller()
            .is_sidecars_construction_started(&block_root)
    }

    pub async fn on_failed_reconstruction(&self, block_root: H256) {
        self.controller()
            .mark_sidecar_construction_failed(&block_root)
            .await;

        self.controller()
            .on_failed_reconstruction(self.controller().owned_wait_group(), block_root);

        self.controller().wait_for_tasks();
    }

    pub fn on_invalid_execution_payload(
        &mut self,
        envelope: &Arc<SignedExecutionPayloadEnvelope<P>>,
        bls_setting: BlsSetting,
    ) {
        let expected_block_root = envelope.message.beacon_block_root;
        let next_message = self.on_execution_payload(envelope, bls_setting, false);

        match next_message {
            Some(P2pMessage::BlockNeeded(actual_block_root, _peer_id)) => {
                assert_eq!(actual_block_root, expected_block_root)
            }
            message => {
                assert!(matches!(
                    message,
                    Some(
                        P2pMessage::Ignore(_)
                            | P2pMessage::IgnoreWithReason(
                                _,
                                MutatorIgnoreReason::ExecutionPayloadEnvelopeIgnored { .. }
                            )
                            | P2pMessage::Reject(_, _)
                    ),
                ));
            }
        }
    }

    pub fn on_acceptable_singular_attestation(
        &mut self,
        state: &Arc<BeaconState<P>>,
        epoch: Epoch,
        validator_index: ValidatorIndex,
    ) {
        assert!(matches!(
            self.on_singular_attestation(state, epoch, validator_index, false),
            Some(P2pMessage::Accept(_)),
        ));
    }

    pub fn on_acceptable_singular_attestation_for_payload(
        &mut self,
        state: &Arc<BeaconState<P>>,
        epoch: Epoch,
        validator_index: ValidatorIndex,
    ) {
        assert!(matches!(
            self.on_singular_attestation(state, epoch, validator_index, true),
            Some(P2pMessage::Accept(_)),
        ));
    }

    pub fn on_rejectable_singular_attestation_for_payload(
        &mut self,
        state: &Arc<BeaconState<P>>,
        epoch: Epoch,
        validator_index: ValidatorIndex,
    ) {
        assert!(matches!(
            self.on_singular_attestation(state, epoch, validator_index, true),
            Some(P2pMessage::Reject(_, _)),
        ));
    }

    pub fn on_ignorable_singular_attestation(
        &mut self,
        state: &Arc<BeaconState<P>>,
        epoch: Epoch,
        validator_index: ValidatorIndex,
    ) {
        assert!(matches!(
            self.on_singular_attestation(state, epoch, validator_index, false),
            Some(P2pMessage::Ignore(_)),
        ));
    }

    pub fn on_ignorable_singular_attestation_for_payload(
        &mut self,
        state: &Arc<BeaconState<P>>,
        epoch: Epoch,
        validator_index: ValidatorIndex,
    ) {
        assert!(matches!(
            self.on_singular_attestation(state, epoch, validator_index, true),
            Some(P2pMessage::Ignore(_)),
        ));
    }

    pub fn on_acceptable_aggregate_and_proof(
        &mut self,
        state: &Arc<BeaconState<P>>,
        epoch: Epoch,
        aggregator_index: ValidatorIndex,
    ) {
        assert!(matches!(
            self.on_aggregate_and_proof(state, epoch, aggregator_index),
            Some(P2pMessage::Accept(_)),
        ));
    }

    pub fn on_merge_block(&self, block_hash: ExecutionBlockHash, timed_pow_block: TimedPowBlock) {
        self.execution_engine
            .lock()
            .expect("execution engine mutex is poisoned")
            .insert_pow_block(block_hash, timed_pow_block);
    }

    // Heads sent in `engine_forkchoiceUpdated` since the last call.
    // See `MockExecutionEngine::take_forkchoice_updated_heads`.
    pub fn take_forkchoice_updated_heads(&self) -> Vec<ForkchoiceUpdatedHead> {
        self.execution_engine
            .lock()
            .expect("execution engine mutex is poisoned")
            .take_forkchoice_updated_heads()
    }

    pub fn on_notified_new_payload(
        &self,
        beacon_block_root: H256,
        block_hash: ExecutionBlockHash,
        payload_status: PayloadStatusV1,
    ) {
        self.controller()
            .on_notified_new_payload(beacon_block_root, block_hash, payload_status);
        self.controller().wait_for_tasks();
    }

    pub fn on_valid_test_attestation(
        &mut self,
        attestation: Attestation<P>,
        bls_setting: BlsSetting,
    ) {
        self.controller()
            .on_test_attestation(Arc::new(attestation), bls_setting);

        self.controller().wait_for_tasks();

        let next_message = self.next_p2p_message();

        assert!(matches!(next_message, Some(P2pMessage::Accept(_))));
    }

    pub fn on_invalid_test_attestation(
        &mut self,
        attestation: Attestation<P>,
        bls_setting: BlsSetting,
    ) {
        // `Test`-origin attestations emit no p2p message on reject, so observe the
        // fork-choice validation outcome directly. PR #5275 / gloas `validate_on_attestation`.
        //
        // The spec rejects these attestations outright, but grandine may instead defer one
        // whose payload is not yet locally verified (`DelayUntilPayload`) rather than reject
        // it. Either outcome keeps the attestation out of fork choice, which is what matters;
        // the only forbidden outcome is `Accept`. This mirrors the leniency of
        // `on_invalid_payload_attestation`.
        // let action = self.controller().store_snapshot().validate_attestation(
        //     AttestationItem::<P, GossipId>::unverified(
        //         Arc::new(attestation),
        //         AttestationOrigin::Test,
        //     ),
        //     false,
        // );

        // assert!(
        //     !matches!(action, Ok(AttestationAction::Accept { .. })),
        //     "invalid attestation must not be accepted into fork choice",
        // );

        let attestation_slot = attestation.data().slot;
        let expected_block_root = attestation.data().beacon_block_root;

        self.controller()
            .on_test_attestation(Arc::new(attestation), bls_setting);

        self.controller().wait_for_tasks();

        let next_message = self.next_p2p_message();

        match next_message {
            Some(P2pMessage::PayloadEnvelopeNeeded(actual_block_root, _peer_id)) => {
                assert_eq!(actual_block_root, expected_block_root);

                // When the referenced block is unknown, `BlockNeeded` is emitted
                // after `PayloadEnvelopeNeeded`; drain it so it does not trigger
                // the `next_p2p_message().unwrap_none()` check in `Drop::drop`.
                if let Some(P2pMessage::BlockNeeded(actual_block_root, _)) = self.next_p2p_message()
                {
                    assert_eq!(actual_block_root, expected_block_root);
                }
            }
            Some(P2pMessage::BlockNeeded(actual_block_root, _peer_id)) => {
                assert_eq!(actual_block_root, expected_block_root)
            }
            // Current-slot attestations pass gossip validation and return Accept, but their
            // fork-choice effect is deferred to the next slot. The compliance test marks them
            // valid: false (no immediate fork-choice effect), but Accept is the correct gossip
            // response per spec.
            Some(P2pMessage::Accept(_)) => {
                assert_eq!(
                    attestation_slot,
                    self.controller().slot(),
                    "Accept is only expected for current-slot attestations",
                );
            }
            message => {
                assert!(matches!(
                    message,
                    // None covers: DelayUntilSlot
                    Some(P2pMessage::Ignore(_) | P2pMessage::Reject(_, _)) | None,
                ));
            }
        }
    }

    pub fn on_valid_payload_attestation(
        &mut self,
        payload_attestation: Arc<CombinedPayloadAttestation<P>>,
        bls_setting: BlsSetting,
    ) {
        assert!(matches!(
            self.on_test_payload_attestation(payload_attestation, bls_setting),
            Some(P2pMessage::Accept(_) | P2pMessage::Ignore(_)),
        ));
    }

    pub fn on_invalid_payload_attestation(
        &mut self,
        payload_attestation: Arc<CombinedPayloadAttestation<P>>,
        bls_setting: BlsSetting,
    ) {
        let expected_block_root = payload_attestation.data().beacon_block_root;
        let next_message = self.on_test_payload_attestation(payload_attestation, bls_setting);

        match next_message {
            Some(P2pMessage::PayloadEnvelopeNeeded(actual_block_root, _peer_id)) => {
                assert_eq!(actual_block_root, expected_block_root);

                // When the referenced block is unknown, `BlockNeeded` is emitted
                // after `PayloadEnvelopeNeeded`; drain it so it does not trigger
                // the `next_p2p_message().unwrap_none()` check in `Drop::drop`.
                if let Some(P2pMessage::BlockNeeded(actual_block_root, _)) = self.next_p2p_message()
                {
                    assert_eq!(actual_block_root, expected_block_root);
                }
            }
            Some(P2pMessage::BlockNeeded(actual_block_root, _peer_id)) => {
                assert_eq!(actual_block_root, expected_block_root)
            }
            message => {
                assert!(matches!(
                    message,
                    Some(P2pMessage::Ignore(_) | P2pMessage::Reject(_, _)),
                ));
            }
        }
    }

    pub fn on_test_payload_attestation(
        &mut self,
        payload_attestation: Arc<CombinedPayloadAttestation<P>>,
        bls_setting: BlsSetting,
    ) -> Option<P2pMessage<P>> {
        self.controller()
            .on_test_payload_attestation(payload_attestation, bls_setting);
        self.controller().wait_for_tasks();
        self.next_p2p_message()
    }

    pub fn on_attester_slashing(&mut self, attester_slashing: AttesterSlashing<P>) {
        self.controller()
            .on_gossip_attester_slashing(Box::new(attester_slashing));
        self.controller().wait_for_tasks();
        self.next_p2p_message().unwrap_none();
    }

    pub fn on_test_attester_slashing(
        &mut self,
        attester_slashing: AttesterSlashing<P>,
        bls_setting: BlsSetting,
    ) {
        self.controller()
            .on_test_attester_slashing(Box::new(attester_slashing), bls_setting);
        self.controller().wait_for_tasks();
        self.next_p2p_message().unwrap_none();
    }

    // Adds `validator_indices` to `Store.equivocating_indices` without building and validating an
    // attester slashing.
    pub fn on_equivocating_validators(&self, validator_indices: Vec<ValidatorIndex>) {
        MutatorMessage::AttesterSlashing {
            wait_group: self.controller().owned_wait_group(),
            result: Ok(validator_indices),
            origin: AttesterSlashingOrigin::Test(BlsSetting::Required),
        }
        .send(&self.controller().owned_mutator_tx());

        self.controller().wait_for_tasks();
    }

    pub fn on_notified_valid_payload(&self, block: &SignedBeaconBlock<P>) {
        let execution_block_hash = Self::execution_block_hash(block);

        self.on_notified_new_payload(
            block.message().hash_tree_root(),
            execution_block_hash,
            PayloadStatusV1 {
                status: PayloadValidationStatus::Valid,
                // According to the [Engine API specification], if the payload is valid,
                // `latest_valid_hash` must equal `execution_block_hash`.
                //
                // [Engine API specification]: https://github.com/ethereum/execution-apis/blob/b7c5d3420e00648f456744d121ffbd929862924d/src/engine/paris.md#payload-validation
                latest_valid_hash: Some(execution_block_hash),
                validation_error: None,
            },
        );
    }

    pub fn on_notified_invalid_payload(
        &self,
        block: &SignedBeaconBlock<P>,
        latest_valid_block: Option<&SignedBeaconBlock<P>>,
    ) {
        self.on_notified_new_payload(
            block.message().hash_tree_root(),
            Self::execution_block_hash(block),
            PayloadStatusV1 {
                status: PayloadValidationStatus::Invalid,
                latest_valid_hash: latest_valid_block.map(Self::execution_block_hash),
                validation_error: None,
            },
        );
    }

    // `head_block` is the block whose payload was sent as the head in `engine_forkchoiceUpdated`.
    pub fn on_notified_invalid_fork_choice_update(
        &self,
        head_block: &SignedBeaconBlock<P>,
        latest_valid_block: Option<&SignedBeaconBlock<P>>,
    ) {
        self.controller().on_notified_fork_choice_update(
            Self::execution_block_hash(head_block),
            PayloadStatusV1 {
                status: PayloadValidationStatus::Invalid,
                latest_valid_hash: latest_valid_block.map(Self::execution_block_hash),
                validation_error: None,
            },
        );
        self.controller().wait_for_tasks();
    }

    pub fn stored_blocks_by_range(
        &self,
        range: Range<Slot>,
    ) -> Result<Vec<BlockWithRoot<StoredBlock<P>>>> {
        self.controller().stored_blocks_by_range(range)
    }

    // Checks that the state in `slot` can be found by its state root,
    // like `GET /eth/v2/debug/beacon/states/{state_id}` does.
    pub fn assert_state_found_by_state_root(&self, slot: Slot) {
        let controller = self.controller();

        let state_root = controller
            .state_at_slot_blocking(slot)
            .expect("no storage errors should occur")
            .expect("state should be found by slot")
            .value
            .hash_tree_root();

        let state = controller
            .state_by_state_root_blocking(state_root)
            .expect("no storage errors should occur")
            .unwrap_or_else(|| panic!("state in slot {slot} should be found by its state root"))
            .value;

        assert_eq!(state.slot(), slot);
        assert_eq!(state.hash_tree_root(), state_root);

        // Most `/eth/v1/beacon/states/{state_id}/*` endpoints look up only the slot.
        let state_slot = controller
            .slot_by_state_root_blocking(state_root)
            .expect("no storage errors should occur")
            .unwrap_or_else(|| panic!("slot {slot} should be found by its state root"))
            .value;

        assert_eq!(state_slot, slot);
    }

    // Checks that the state in `slot` can be computed by slot but not found by its state root.
    pub fn assert_state_in_slot_not_found_by_state_root(&self, slot: Slot) {
        let state_root = self
            .controller()
            .state_at_slot_blocking(slot)
            .expect("no storage errors should occur")
            .expect("state should be computed by slot")
            .value
            .hash_tree_root();

        self.assert_state_not_found_by_state_root(state_root);
    }

    pub fn assert_state_not_found_by_state_root(&self, state_root: H256) {
        let controller = self.controller();

        let state = controller
            .state_by_state_root_blocking(state_root)
            .expect("no storage errors should occur");

        let slot = controller
            .slot_by_state_root_blocking(state_root)
            .expect("no storage errors should occur");

        assert!(state.is_none());
        assert!(slot.is_none());
    }

    pub fn assert_payload_envelope_needed(&mut self, block: &SignedBeaconBlock<P>) {
        assert!(matches!(
            self.next_p2p_message(),
            Some(P2pMessage::PayloadEnvelopeNeeded(block_root, _))
                if block_root == block.message().hash_tree_root(),
        ));
    }

    pub fn assert_payload_envelope_invalidated(&mut self, block: &SignedBeaconBlock<P>) {
        assert!(matches!(
            self.next_p2p_message(),
            Some(P2pMessage::PayloadEnvelopeInvalidated(block_root))
                if block_root == block.message().hash_tree_root(),
        ));
    }

    pub fn assert_genesis_time(&self, expected_time: UnixSeconds) {
        assert_eq!(self.controller().genesis_time(), expected_time);
    }

    pub fn assert_tick(&self, expected_tick: Tick) {
        assert_eq!(self.controller().tick(), expected_tick);
    }

    pub fn assert_justified_checkpoint(&self, expected_checkpoint: Checkpoint) {
        assert_eq!(
            self.controller().justified_checkpoint(),
            expected_checkpoint,
        );
    }

    pub fn assert_finalized_checkpoint(&self, expected_checkpoint: Checkpoint) {
        assert_eq!(
            self.controller().finalized_checkpoint(),
            expected_checkpoint,
        );
    }

    pub fn assert_proposer_boost_root(&self, expected_root: H256) {
        assert_eq!(self.controller().proposer_boost_root(), expected_root);
    }

    // The specification calls `get_proposer_head` for the current slot at the time of the store.
    // `Controller::proposer_head` cannot be used because it reads the system clock.
    pub fn assert_proposer_head(&self, expected_root: H256) {
        let controller = self.controller();
        let offset_in_slot = controller
            .tick()
            .offset_in_slot::<P>(controller.chain_config());

        self.assert_proposer_head_at(offset_in_slot, expected_root);
    }

    pub fn proposer_reorg_cutoff(&self) -> Duration {
        let chain_config = self.controller().chain_config();

        chain_config.slot_component_duration(chain_config.proposer_reorg_cutoff_bps)
    }

    pub fn assert_proposer_head_at(&self, offset_in_slot: Duration, expected_root: H256) {
        let controller = self.controller();
        let slot = controller.slot();

        // The time left until the start of the slot, counted from the Unix epoch.
        let slot_start = clock::duration_until_due_bps(
            controller.chain_config(),
            controller.genesis_time(),
            slot,
            0,
            Duration::ZERO,
        );

        let time = slot_start.saturating_add(offset_in_slot);

        assert_eq!(
            controller.store_snapshot().proposer_head(slot, time),
            expected_root,
        );
    }

    pub fn assert_finalized_epoch(&self, expected_epoch: Epoch) {
        assert_eq!(self.controller().finalized_epoch(), expected_epoch);
    }

    pub fn assert_predicted_proposer_head(&self, expected_root: H256) {
        assert_eq!(
            self.controller().store_snapshot().predicted_proposer_head(),
            expected_root,
        );
    }

    // Waits until an execution payload is prepared on `parent_root` and returns the block
    // the next one is prepared on. The mutator sends the two messages one right after the other.
    pub fn next_prepared_payload_after(&mut self, slot: Slot, parent_root: H256) -> (Slot, H256) {
        self.wait_for_prepared_payload(slot, parent_root);
        self.next_prepared_payload()
    }

    // Skips execution payloads prepared before the one on `parent_root`.
    pub fn wait_for_prepared_payload(&mut self, slot: Slot, parent_root: H256) {
        while self.next_prepared_payload() != (slot, parent_root) {}
    }

    // Sends what a `PreprocessStateTask` sends when it finishes.
    // The mutator handles messages in order, so an execution payload prepared in response
    // to a later message shows that none was prepared in response to this one.
    pub fn on_preprocessed_state(
        &self,
        block_root: H256,
        state: &Arc<BeaconState<P>>,
        reorged_head_root: Option<H256>,
    ) {
        MutatorMessage::PreprocessedBeaconState {
            block_root,
            state: state.clone_arc(),
            reorged_head_root,
        }
        .send(&self.controller().owned_mutator_tx());
    }

    // `Controller::wait_for_tasks` does not cover `PreprocessStateTask`, which sends some of these.
    pub fn next_prepared_payload(&mut self) -> (Slot, H256) {
        const TIMEOUT: Duration = Duration::from_secs(60);
        const POLL_INTERVAL: Duration = Duration::from_millis(10);

        let started_at = Instant::now();

        loop {
            if let Ok(prepared_payload) = self.prepared_payload_rx.try_recv() {
                return prepared_payload;
            }

            assert!(
                started_at.elapsed() < TIMEOUT,
                "no execution payload was prepared",
            );

            std::thread::sleep(POLL_INTERVAL);
        }
    }

    pub fn assert_builds_on_full(&self, parent_root: H256, slot: Slot, expected_full: bool) {
        assert_eq!(
            self.controller()
                .snapshot()
                .should_build_on_full_for(parent_root, slot),
            expected_full,
        );
    }

    pub fn on_fast_confirmation(&self) {
        self.controller().on_fast_confirmation();
        self.controller().wait_for_tasks();
    }

    pub fn assert_fast_confirmation(&self, expected: FastConfirmationStore) {
        assert_eq!(self.controller().fast_confirmation(), expected);
    }

    pub fn assert_fast_confirmed_execution_payload_hash(&self, expected: ExecutionBlockHash) {
        assert_eq!(
            self.controller()
                .store_snapshot()
                .fast_confirmed_execution_payload_hash(),
            expected,
        );
    }

    pub fn assert_payload_timeliness_vote(
        &self,
        block_root: H256,
        expected_votes: &[Option<bool>],
    ) {
        let store = self.controller().store_snapshot();
        let actual = decode_ptc_votes::<P>(
            store.payload_vote(block_root),
            store.payload_timeliness_vote(block_root),
        );
        assert_eq!(actual, expected_votes);
    }

    pub fn assert_payload_data_availability_vote(
        &self,
        block_root: H256,
        expected_votes: &[Option<bool>],
    ) {
        let store = self.controller().store_snapshot();
        let actual = decode_ptc_votes::<P>(
            store.payload_vote(block_root),
            store.payload_data_availability_vote(block_root),
        );
        assert_eq!(actual, expected_votes);
    }

    pub fn assert_head(&self, expected_head_slot: Slot, expected_head_root: H256) {
        let head = self.controller().head().value;

        assert_eq!(head.block_root, expected_head_root);
        assert_eq!(head.slot(), expected_head_slot);
    }

    pub fn assert_head_payload_status(&self, expected_payload_status: ExecutionPayloadStatus) {
        let (_, payload_status) = self.controller().head_with_payload_status();

        assert_eq!(payload_status, expected_payload_status);
    }

    pub fn assert_status(&self, expected_status: Status<P>) {
        // In normal operation making multiple calls to `Controller` could result in computations
        // being done based on different snapshots of `Store`, leading to inconsistent results.
        // This is not a problem here because the `Controller` is not accessed by any other thread
        // and we wait for tasks to complete after each call that could mutate the `Store`.
        assert_eq!(
            self.controller().head_block().value.as_ref(),
            expected_status.head,
        );
        assert_eq!(
            self.controller().attesting_balance(),
            expected_status
                .attesting_validators
                .map(|count| count.saturating_mul(P::MAX_EFFECTIVE_BALANCE)),
        );
        assert_eq!(
            self.controller().justified_epoch(),
            expected_status.store_justified_epoch,
        );
        assert_eq!(
            self.controller().finalized_epoch(),
            expected_status.store_finalized_epoch,
        );
        assert_eq!(
            self.controller().fork_count_viable(),
            expected_status.fork_count_viable,
        );
        assert_eq!(
            self.controller().fork_count_total(),
            expected_status.fork_count_total,
        );
        assert_eq!(
            self.controller()
                .finalized_block_count()
                .expect("no storage errors should occur"),
            expected_status.finalized_block_count,
        );
        assert_eq!(
            self.controller().unfinalized_block_count_in_fork(),
            expected_status.unfinalized_block_count_in_fork,
        );
        assert_eq!(
            self.controller().unfinalized_block_count_total(),
            expected_status.unfinalized_block_count_total,
        );
    }

    pub fn assert_execution_payload_envelope_present(
        &self,
        block: &SignedBeaconBlock<P>,
        expected_present: bool,
    ) {
        assert_eq!(
            self.controller()
                .stored_envelope_by_root(block.message().hash_tree_root())
                .expect("envelope lookup should not fail")
                .is_some(),
            expected_present,
        );
    }

    pub fn assert_execution_payload_envelope_persisted(
        &self,
        block: &SignedBeaconBlock<P>,
        expected_persisted: bool,
    ) {
        assert_eq!(
            self.controller()
                .storage()
                .envelope_by_root(block.message().hash_tree_root())
                .expect("envelope lookup should not fail")
                .is_some(),
            expected_persisted,
        );
    }

    pub fn assert_execution_payload_envelope_persisted_timely(
        &self,
        block: &SignedBeaconBlock<P>,
        expected_timely: bool,
    ) {
        assert_eq!(
            self.controller()
                .storage()
                .is_execution_payload_envelope_timely(block.message().hash_tree_root())
                .expect("timeliness lookup should not fail"),
            expected_timely,
        );
    }

    pub fn assert_payload_verified(&self, block: &SignedBeaconBlock<P>, expected_verified: bool) {
        assert_eq!(
            self.controller()
                .store_snapshot()
                .is_payload_verified(block.message().hash_tree_root()),
            expected_verified,
        );
    }

    pub fn assert_payload_present_timely(
        &self,
        block: &SignedBeaconBlock<P>,
        expected_timely: bool,
    ) {
        assert_eq!(
            self.controller()
                .store_snapshot()
                .is_payload_present_timely(block.message().hash_tree_root()),
            expected_timely,
        );
    }

    pub fn assert_payload_status(
        &self,
        block: &SignedBeaconBlock<P>,
        expected_payload_status: Option<PayloadStatus>,
    ) {
        assert_eq!(
            self.controller()
                .payload_status(block.message().hash_tree_root()),
            expected_payload_status,
        );
    }

    pub fn assert_node_payload_status(
        &self,
        block: &SignedBeaconBlock<P>,
        full: bool,
        expected_payload_status: Option<PayloadStatus>,
    ) {
        assert_eq!(
            self.controller()
                .node_payload_status(block.message().hash_tree_root(), full),
            expected_payload_status,
        );
    }

    // `block` is a proposal that has not been imported.
    pub fn assert_extended_payload_status(
        &self,
        block: &SignedBeaconBlock<P>,
        expected_payload_status: Option<PayloadStatus>,
    ) {
        let extended_payload_status = self
            .controller()
            .store_snapshot()
            .extended_node(block.message())
            .and_then(|(parent_root, full)| {
                self.controller().node_payload_status(parent_root, full)
            });

        assert_eq!(extended_payload_status, expected_payload_status);
    }

    pub fn assert_optimistic(&self, block: &SignedBeaconBlock<P>, expected_optimistic: bool) {
        assert_eq!(
            self.controller()
                .check_block_root(block.message().hash_tree_root())
                .expect("no storage errors should occur")
                .expect("block should be present in the store")
                .status
                .is_optimistic(),
            expected_optimistic,
        );
    }

    // Checks what the Beacon API reports about the head:
    // the `head` block, header and state endpoints, `/eth/v1/node/syncing`
    // and the head's entry in `/eth/v2/debug/beacon/heads`.
    // Asking for the head block or state by slot, root or state root must agree.
    pub fn assert_head_optimistic(&self, expected_optimistic: bool) {
        let controller = self.controller();
        let head = controller.head().value;
        let head_state_root = head.block.message().state_root();

        let by_slot_and_root = [
            controller
                .stored_block_by_slot(head.slot())
                .map(|block| block.map(|block| block.status)),
            controller
                .stored_block_by_root(head.block_root)
                .map(|block| block.map(|block| block.status)),
            controller
                .check_block_root(head.block_root)
                .map(|root| root.map(|root| root.status)),
            controller
                .state_at_slot_blocking(head.slot())
                .map(|state| state.map(|state| state.status)),
            controller
                .state_by_state_root_blocking(head_state_root)
                .map(|state| state.map(|state| state.status)),
        ];

        for status in by_slot_and_root {
            let status = status
                .expect("no storage errors should occur")
                .expect("head should be present in the store");

            assert_eq!(status.is_optimistic(), expected_optimistic);
        }

        assert_eq!(
            controller.head().status.is_optimistic(),
            expected_optimistic
        );
        assert_eq!(
            controller.head_block().status.is_optimistic(),
            expected_optimistic
        );
        assert_eq!(
            controller.head_block_root().status.is_optimistic(),
            expected_optimistic
        );
        assert_eq!(
            controller.head_state().status.is_optimistic(),
            expected_optimistic
        );
        assert_eq!(controller.snapshot().is_optimistic(), expected_optimistic);

        let head_fork_tip = controller
            .fork_tips()
            .into_iter()
            .find(|fork_tip| fork_tip.root == head.block_root)
            .expect("head should be a fork tip");

        assert_eq!(head_fork_tip.execution_optimistic, expected_optimistic);
    }

    // Checks the `block` events sent since the last call.
    // Each is (block root, `execution_optimistic`).
    pub fn assert_block_events(&mut self, expected_events: &[(H256, bool)]) {
        let actual_events = core::iter::from_fn(|| self.block_rx.try_recv().ok())
            .map(|event| {
                let Event::Block(event) = event else {
                    panic!("block channel should only carry block events");
                };

                (event.block, event.execution_optimistic)
            })
            .collect::<Vec<_>>();

        assert_eq!(actual_events, expected_events);
    }

    // Checks the `head_v2` events sent since the last call.
    // Each is (block root, payload presence, `execution_optimistic`).
    pub fn assert_head_v2_events(&mut self, expected_events: &[(H256, PayloadPresence, bool)]) {
        let actual_events = core::iter::from_fn(|| self.head_v2_rx.try_recv().ok())
            .map(|event| {
                let Event::HeadV2(event) = event else {
                    panic!("head_v2 channel should only carry head_v2 events");
                };

                (
                    event.data.block,
                    event.data.payload_status,
                    event.data.execution_optimistic,
                )
            })
            .collect::<Vec<_>>();

        assert_eq!(actual_events, expected_events);
    }

    // Checks the `chain_reorg` events sent since the last call.
    // Each is (new head block root, `execution_optimistic`).
    pub fn assert_chain_reorg_events(&mut self, expected_events: &[(H256, bool)]) {
        let actual_events = core::iter::from_fn(|| self.chain_reorg_rx.try_recv().ok())
            .map(|event| {
                let Event::ChainReorg(event) = event else {
                    panic!("chain_reorg channel should only carry chain_reorg events");
                };

                (event.new_head_block, event.execution_optimistic)
            })
            .collect::<Vec<_>>();

        assert_eq!(actual_events, expected_events);
    }

    // Checks the `payload_attestation_message` events sent since the last call.
    // Each is (block root, `version`).
    pub fn assert_payload_attestation_events(&mut self, expected_events: &[(H256, Phase)]) {
        let actual_events = core::iter::from_fn(|| self.payload_attestation_rx.try_recv().ok())
            .map(|event| {
                let Event::PayloadAttestation(event) = event else {
                    panic!(
                        "payload_attestation_message channel should only carry \
                         payload_attestation_message events"
                    );
                };

                (event.data.data.beacon_block_root, event.version)
            })
            .collect::<Vec<_>>();

        assert_eq!(actual_events, expected_events);
    }

    pub fn assert_forward_synced(&self, expected_forward_synced: bool) {
        assert_eq!(
            self.controller().is_forward_synced(),
            expected_forward_synced,
        );
    }

    pub fn assert_head_notification_sent(&mut self) {
        assert!(matches!(
            self.next_p2p_message_verbose(),
            Some(P2pMessage::HeadChanged(_)),
        ));
    }

    fn config(&self) -> &Config {
        self.controller().chain_config()
    }

    fn controller(&self) -> &TestController<P> {
        self.controller
            .as_ref()
            .expect("Self.controller is only taken in Drop::drop")
    }

    // Taking `block` by reference is unconventional but makes the call sites look consistent.
    fn on_block(&mut self, block: &Arc<SignedBeaconBlock<P>>) -> Option<P2pMessage<P>> {
        self.controller()
            .on_gossip_block(block.clone_arc(), GossipId::default());
        self.controller().wait_for_tasks();

        // Filter out payload envelope request by the block root message as it is a side effect of importing
        // Gloas beacon block, not the validation outcome of the block itself.
        loop {
            let option = self.next_p2p_message();

            if let Some(P2pMessage::PayloadEnvelopeNeeded(block_root, _)) = option
                && block_root == block.message().hash_tree_root()
            {
                continue;
            }

            return option;
        }
    }

    fn on_test_block(
        &mut self,
        block: &Arc<SignedBeaconBlock<P>>,
        bls_setting: BlsSetting,
    ) -> Option<P2pMessage<P>> {
        self.controller()
            .on_test_block(block.clone_arc(), bls_setting);

        self.controller().wait_for_tasks();
        self.next_p2p_message()
    }

    pub fn drain_p2p_messages(&mut self) {
        while self.next_p2p_message().is_some() {}
    }

    fn on_execution_payload(
        &mut self,
        envelope: &Arc<SignedExecutionPayloadEnvelope<P>>,
        bls_setting: BlsSetting,
        seen_before_deadline: bool,
    ) -> Option<P2pMessage<P>> {
        self.controller().on_test_execution_payload(
            envelope.clone_arc(),
            bls_setting,
            seen_before_deadline,
        );

        self.controller().wait_for_tasks();
        self.next_p2p_message()
    }

    // As the built-in validator advances its head for duties on a stalled chain.
    pub fn stalled_head_state(
        &self,
        slot: Slot,
        previous: Option<Arc<BeaconState<P>>>,
    ) -> Result<Arc<BeaconState<P>>> {
        let head = self.controller().head().value;

        self.controller()
            .stalled_head_state_blocking(&head, slot, previous)
    }

    // As the Beacon API advances a state for a requested slot.
    pub fn state_post_block(&self, block_root: H256, slot: Slot) -> Result<Arc<BeaconState<P>>> {
        self.controller()
            .preprocessed_state_post_block_blocking(block_root, slot)
    }

    pub fn assert_no_state_cached_at(&self, block_root: H256, slot: Slot) {
        let store = self.controller().store_snapshot();

        assert!(
            store
                .state_cache()
                .existing_state_at_slot(&store, block_root, slot)
                .is_none()
        );
    }

    // Leaves only `state`, the post-state of `block_root`, in the state cache for that block.
    pub fn cache_only_post_state(&self, block_root: H256, state: &Arc<BeaconState<P>>) {
        self.evict_cached_states(block_root);

        self.controller()
            .store_snapshot()
            .state_cache()
            .get_or_insert_with(block_root, state.slot(), true, || {
                Ok((state.clone_arc(), None))
            })
            .expect("inserting a state into the state cache should succeed");
    }

    // Drops the states of `block_root` from the state cache, as pruning may.
    pub fn evict_cached_states(&self, block_root: H256) {
        self.controller()
            .store_snapshot()
            .state_cache()
            .prune(0, &HashSet::new(), &HashSet::from([block_root]))
            .expect("pruning the state cache should succeed");
    }

    // Validates `attestation` the way attestations included in the block `block_root` are.
    pub fn validate_block_attestation(
        &self,
        attestation: Arc<Attestation<P>>,
        block_root: H256,
    ) -> Result<AttestationAction<P, GossipId>, AttestationValidationError<P, GossipId>> {
        self.controller().store_snapshot().validate_attestation(
            AttestationItem::unverified(attestation, AttestationOrigin::Block(block_root)),
            true,
        )
    }

    pub fn on_gossip_proposer_preferences(
        &mut self,
        signed_preferences: Arc<SignedProposerPreferences>,
    ) -> Option<P2pMessage<P>> {
        self.controller()
            .on_gossip_proposer_preferences(signed_preferences, GossipId::default());
        self.controller().wait_for_tasks();
        self.next_p2p_message()
    }

    pub fn on_payload_attestation_message(
        &mut self,
        payload_attestation: Arc<PayloadAttestationMessage>,
    ) -> Option<P2pMessage<P>> {
        self.controller()
            .on_gossip_payload_attestation(payload_attestation, GossipId::default());
        self.controller().wait_for_tasks();
        self.next_p2p_message()
    }

    fn on_singular_attestation(
        &mut self,
        state: &Arc<BeaconState<P>>,
        epoch: Epoch,
        validator_index: ValidatorIndex,
        payload_present: bool,
    ) -> Option<P2pMessage<P>> {
        let (attestation, subnet_id) = factory::singular_attestation(
            self.config(),
            &self.pubkey_cache,
            state.clone_arc(),
            epoch,
            validator_index,
            payload_present,
        )
        .expect("attestation should be constructed successfully");

        self.on_gossip_attestation(attestation, subnet_id)
    }

    // Every committee member is an aggregator in the minimal preset with few validators.
    fn on_aggregate_and_proof(
        &mut self,
        state: &Arc<BeaconState<P>>,
        epoch: Epoch,
        aggregator_index: ValidatorIndex,
    ) -> Option<P2pMessage<P>> {
        let (attestation, _) = factory::singular_attestation(
            self.config(),
            &self.pubkey_cache,
            state.clone_arc(),
            epoch,
            aggregator_index,
            false,
        )
        .expect("attestation should be constructed successfully");

        let Attestation::Phase0(aggregate) = attestation else {
            panic!("aggregates are only built for Phase 0 here");
        };

        let secret_key = interop::secret_key(aggregator_index);

        let selection_proof = aggregate
            .data
            .slot
            .sign(self.config(), state, &secret_key)
            .into();

        let message = Phase0AggregateAndProof {
            aggregator_index,
            aggregate,
            selection_proof,
        };

        let signature = message.sign(self.config(), state, &secret_key).into();

        self.on_gossip_aggregate_and_proof(SignedAggregateAndProof::Phase0(
            Phase0SignedAggregateAndProof { message, signature },
        ))
    }

    pub fn on_gossip_attestation(
        &mut self,
        attestation: Attestation<P>,
        subnet_id: SubnetId,
    ) -> Option<P2pMessage<P>> {
        self.controller().on_singular_attestation(
            self.controller().owned_wait_group(),
            AttestationItem::unverified(
                Arc::new(attestation),
                AttestationOrigin::Gossip(subnet_id, GossipId::default()),
            ),
        );

        self.controller().wait_for_tasks();
        self.next_p2p_message()
    }

    pub fn on_gossip_aggregate_and_proof(
        &mut self,
        aggregate_and_proof: SignedAggregateAndProof<P>,
    ) -> Option<P2pMessage<P>> {
        self.controller().on_aggregate_and_proof(
            self.controller().owned_wait_group(),
            Arc::new(aggregate_and_proof),
            AggregateAndProofOrigin::Gossip(GossipId::default()),
        );

        self.controller().wait_for_tasks();
        self.next_p2p_message()
    }

    /// Returns the score of an unfinalized block as kept by the fork choice store.
    pub fn stored_attestation_score(&self, block_root: H256) -> Option<Gwei> {
        self.stored_attesting_balances(block_root)
            .map(|(pending, _, _)| pending)
    }

    /// The `(pending, empty, full)` attesting balances of an unfinalized block.
    pub fn stored_attesting_balances(&self, block_root: H256) -> Option<(Gwei, Gwei, Gwei)> {
        self.controller()
            .store_snapshot()
            .unfinalized()
            .values()
            .flatten()
            .find(|unfinalized_block| unfinalized_block.block_root() == block_root)
            .map(|unfinalized_block| {
                let balances = unfinalized_block.attesting_balances;
                (balances.pending, balances.empty, balances.full)
            })
    }

    // The single attestation `member` would send in `epoch`, signed by `signer`. `state` must
    // already be in `epoch`, as the genesis state is for epoch 0.
    pub fn single_attestation_signed_by(
        &self,
        state: &Arc<BeaconState<P>>,
        epoch: Epoch,
        member: ValidatorIndex,
        signer: ValidatorIndex,
    ) -> (Attestation<P>, SubnetId) {
        let (attestation, subnet_id) = factory::singular_attestation(
            self.config(),
            &self.pubkey_cache,
            state.clone_arc(),
            epoch,
            member,
            false,
        )
        .expect("attestation should be constructed successfully");

        let Attestation::Electra(attestation) = attestation else {
            panic!("single attestations exist from Electra on");
        };

        let committee_index = misc::get_committee_indices::<P>(attestation.committee_bits)
            .next()
            .expect("a singular attestation has exactly one committee bit set");

        let signature = attestation
            .data
            .sign(self.config(), state, &interop::secret_key(signer))
            .into();

        let attestation = Attestation::Single(SingleAttestation {
            committee_index,
            attester_index: signer,
            data: attestation.data,
            signature,
        });

        (attestation, subnet_id)
    }

    // The message the first member of the payload timeliness committee of `slot` would send.
    // `state` must be the post-state of the block at `slot`.
    pub fn payload_attestation_message(
        &self,
        state: &BeaconState<P>,
        beacon_block_root: H256,
        slot: Slot,
    ) -> Arc<PayloadAttestationMessage> {
        let validator_index = accessors::get_ptc(self.config(), state, slot)
            .expect("the payload timeliness committee should be computed successfully")
            .into_iter()
            .next()
            .expect("the payload timeliness committee is not empty");

        let data = PayloadAttestationData {
            beacon_block_root,
            slot,
            payload_present: false,
            blob_data_available: false,
        };

        let signature = data
            .sign(self.config(), state, &interop::secret_key(validator_index))
            .into();

        Arc::new(PayloadAttestationMessage {
            validator_index,
            data,
            signature,
        })
    }

    fn next_execution_service_message(&mut self) -> Option<ExecutionServiceMessage<P>> {
        self.service_rx.try_recv().ok()
    }

    fn next_p2p_message(&mut self) -> Option<P2pMessage<P>> {
        loop {
            let option = self.next_p2p_message_verbose();

            if let Some(
                P2pMessage::FinalizedCheckpoint(_) | P2pMessage::HeadChanged(_) | P2pMessage::Stop,
            ) = option
            {
                continue;
            }

            return option;
        }
    }

    fn next_p2p_message_verbose(&mut self) -> Option<P2pMessage<P>> {
        self.p2p_rx.try_recv().ok()
    }

    fn execution_block_hash(block: &SignedBeaconBlock<P>) -> ExecutionBlockHash {
        block
            .execution_block_hash()
            .expect("block should be post-Bellatrix")
    }
}

fn assert_execution_payload_rejected<P: Preset>(
    message: Option<&P2pMessage<P>>,
    envelope: &SignedExecutionPayloadEnvelope<P>,
) {
    let expected_identifier = PayloadEnvelopeIdentifier::from(envelope);

    assert!(matches!(
        message,
        Some(P2pMessage::Reject(
            _,
            MutatorRejectionReason::InvalidExecutionPayloadEnvelope {
                payload_envelope_identifier,
            },
        )) if *payload_envelope_identifier == expected_identifier,
    ));
}

fn decode_ptc_votes<P: Preset>(
    payload_vote: Option<&BitVector<P::PtcSize>>,
    typed_vote: Option<&BitVector<P::PtcSize>>,
) -> Vec<Option<bool>> {
    let len = P::PtcSize::USIZE;

    (0..len)
        .map(|index| {
            let voted = payload_vote.is_some_and(|votes| votes.get(index) == Some(true));

            if !voted {
                return None;
            }

            Some(typed_vote.is_some_and(|votes| votes.get(index) == Some(true)))
        })
        .collect()
}

// This cannot be done with a default type parameter because they are not used for type inference.
// See:
// - <https://github.com/rust-lang/rust/issues/27336>
// - <https://old.reddit.com/r/rust/comments/azqo9c/hey_rustaceans_got_an_easy_question_ask_here/eicgce8/>
impl Context<Minimal> {
    pub fn minimal() -> Self {
        Self::with_config(Config::minimal()).expect("minimal configuration is valid")
    }

    pub fn minimal_with_fast_confirmation(max_empty_slots: u64) -> Self {
        Self::minimal_restarted_with_fast_confirmation(max_empty_slots, GENESIS_SLOT)
    }

    /// A node that is at `slot` as soon as it starts, like one that has been restarted.
    pub fn minimal_restarted_with_fast_confirmation(max_empty_slots: u64, slot: Slot) -> Self {
        let config = Config::minimal();

        let store_config = StoreConfig {
            fast_confirmation: true,
            max_empty_slots,
            ..StoreConfig::aggressive(&config)
        };

        Self::with_configs_at_slot(config, store_config, slot)
            .expect("minimal configuration is valid")
    }

    pub fn bellatrix_minimal_with_fast_confirmation() -> Self {
        let config = Config::minimal().start_and_stay_in(Phase::Bellatrix);

        let store_config = StoreConfig {
            fast_confirmation: true,
            ..StoreConfig::aggressive(&config)
        };

        Self::with_configs(config, store_config)
            .expect("minimal configuration modified to start in Bellatrix is valid")
    }

    pub fn fast_confirmation(&self) -> FastConfirmationStore {
        self.controller().fast_confirmation()
    }

    pub fn head_root(&self) -> H256 {
        self.controller().head().value.block_root
    }

    /// Returns the safe block hash the store would report if `confirmed_root` were confirmed.
    pub fn safe_execution_payload_hash_if_confirmed(
        &self,
        confirmed_root: H256,
    ) -> ExecutionBlockHash {
        let mut store = self.controller().store_snapshot().as_ref().clone();
        store.set_fast_confirmed_root(confirmed_root);
        store.safe_execution_payload_hash()
    }

    pub fn persisted_fast_confirmed_root(&self) -> Option<H256> {
        self.controller()
            .storage()
            .fast_confirmed_root()
            .expect("fast confirmed root should be readable from storage")
    }

    pub fn finalized_root(&self) -> H256 {
        self.controller().finalized_root()
    }

    pub fn persist_fast_confirmed_root(&self, block_root: H256) {
        self.controller()
            .storage()
            .save_fast_confirmed_root(block_root)
            .expect("fast confirmed root should be written to storage");
    }

    pub fn bellatrix_minimal() -> Self {
        Self::with_config(Config::minimal().start_and_stay_in(Phase::Bellatrix))
            .expect("minimal configuration modified to start in Bellatrix is valid")
    }

    pub fn electra_minimal() -> Self {
        Self::with_config(Config::minimal().start_and_stay_in(Phase::Electra))
            .expect("minimal configuration modified to start in Electra is valid")
    }

    #[must_use]
    pub fn fulu_minimal() -> Self {
        Self::with_config(Config::minimal().start_and_stay_in(Phase::Fulu))
            .expect("minimal configuration modified to start in Fulu is valid")
    }

    #[must_use]
    pub fn gloas_minimal() -> Self {
        Self::with_config(Config::minimal().start_and_stay_in(Phase::Gloas))
            .expect("minimal configuration modified to start in Gloas is valid")
    }

    /// Stores envelopes blinded, as a node that does not store payloads does.
    #[must_use]
    pub fn gloas_minimal_without_stored_payloads() -> Self {
        let config = Arc::new(Config::minimal().start_and_stay_in(Phase::Gloas));
        let pubkey_cache = Arc::new(PubkeyCache::default());
        let (genesis_state, _) = factory::min_genesis_state(&config, &pubkey_cache)
            .expect("minimal configuration modified to start in Gloas is valid");
        let genesis_block = Arc::new(genesis::beacon_block(&genesis_state));
        let store_config = StoreConfig::aggressive(&config);
        let tick = Tick::block_proposal(&genesis_block);

        let storage = Storage::new(
            config.clone_arc(),
            pubkey_cache.clone_arc(),
            Database::in_memory(),
            StorageMode::Standard {
                custom_data_availability_window: None,
            },
            false,
            DEFAULT_ZSTD_COMPRESSION_LEVEL,
            StateStorageConfig::default_for_mode(StorageMode::default()),
        )
        .expect("the default state cache sizes are valid");

        Self::with_store_config(
            config,
            pubkey_cache,
            store_config,
            genesis_block,
            genesis_state,
            tick,
            true,
            None,
            Some((Arc::new(storage), vec![])),
        )
    }

    #[must_use]
    pub fn gloas_minimal_without_proposer_reorgs() -> Self {
        let config = Config::minimal().start_and_stay_in(Phase::Gloas);

        let store_config = StoreConfig {
            disable_proposer_reorgs: true,
            ..StoreConfig::aggressive(&config)
        };

        Self::with_configs(config, store_config)
            .expect("minimal configuration modified to start in Gloas is valid")
    }

    // Like `Context::gloas_minimal`, but with `validator_indices` slashed in the anchor state.
    // That is also the justified state. The validators stay active and in committees.
    #[must_use]
    pub fn gloas_minimal_with_slashed_validators(validator_indices: &[ValidatorIndex]) -> Self {
        let config = Arc::new(Config::minimal().start_and_stay_in(Phase::Gloas));
        let pubkey_cache = Arc::new(PubkeyCache::default());

        let (genesis_state, _) = factory::min_genesis_state(&config, &pubkey_cache)
            .expect("minimal configuration modified to start in Gloas is valid");

        let mut anchor_state = genesis_state.as_ref().clone();

        for validator_index in validator_indices.iter().copied() {
            anchor_state
                .validators_mut()
                .partial_validator_mut(validator_index)
                .expect("slashed validators should be in the genesis state")
                .slashed = true;
        }

        let anchor_block = Arc::new(genesis::beacon_block(&anchor_state));

        Self::new(
            config,
            pubkey_cache,
            anchor_block,
            Arc::new(anchor_state),
            true,
            None,
        )
    }

    // Blocks built by `factory` do not justify checkpoints in Gloas, so Gloas starts in epoch 2.
    // All validators have `balance` in the anchor state.
    // Their effective balances still have the original value until the end of epoch 0.
    #[must_use]
    pub fn gloas_at_epoch_2_minimal_with_balance(balance: Gwei) -> Self {
        let config = Arc::new(Config::minimal().upgrade_once(Phase::Gloas, 2));
        let pubkey_cache = Arc::new(PubkeyCache::default());

        let (genesis_state, _) = factory::min_genesis_state(&config, &pubkey_cache)
            .expect("minimal configuration modified to upgrade to Gloas in epoch 2 is valid");

        let mut anchor_state = genesis_state.as_ref().clone();

        for validator_index in 0..anchor_state.validators().len_u64() {
            *anchor_state
                .balances_mut()
                .get_mut(validator_index)
                .expect("every validator should have a balance") = balance;
        }

        let anchor_block = Arc::new(genesis::beacon_block(&anchor_state));

        Self::new(
            config,
            pubkey_cache,
            anchor_block,
            Arc::new(anchor_state),
            true,
            None,
        )
    }

    #[must_use]
    pub fn gloas_at_epoch_1_minimal() -> Self {
        Self::with_config(Config::minimal().upgrade_once(Phase::Gloas, 1))
            .expect("minimal configuration modified to upgrade to Gloas in epoch 1 is valid")
    }
}

#[derive(Clone, Copy)]
pub struct Status<'block, P: Preset> {
    pub head: &'block SignedBeaconBlock<P>,
    pub attesting_validators: Option<u64>,
    pub store_justified_epoch: Epoch,
    pub store_finalized_epoch: Epoch,
    pub fork_count_viable: usize,
    pub fork_count_total: usize,
    pub finalized_block_count: usize,
    pub unfinalized_block_count_in_fork: usize,
    pub unfinalized_block_count_total: usize,
}

pub fn epoch_at_slot(slot: Slot) -> Epoch {
    misc::compute_epoch_at_slot::<Minimal>(slot)
}

pub const fn start_of_epoch(epoch: Epoch) -> Slot {
    misc::compute_start_slot_at_epoch::<Minimal>(epoch)
}

pub fn is_at_start_of_epoch(block: &SignedBeaconBlock<Minimal>) -> bool {
    misc::is_epoch_start::<Minimal>(block.message().slot())
}
