use std::{
    collections::HashSet,
    sync::{Arc, mpsc::Sender},
    time::Instant,
};

use anyhow::Result;
use clock::Tick;
use eth2_libp2p::{GossipId, PeerId};
use execution_engine::PayloadStatusV1;
use fork_choice_store::{
    AggregateAndProofOrigin, AttestationAction, AttestationItem, AttestationValidationError,
    AttesterSlashingOrigin, BlobSidecarAction, BlobSidecarOrigin, BlockAction, BlockOrigin,
    ChainLink, DataColumnSidecarAction, DataColumnSidecarOrigin, ExecutionPayloadBidAction,
    ExecutionPayloadBidOrigin, ExecutionPayloadEnvelopeAction, ExecutionPayloadEnvelopeOrigin,
    ProposerPreferencesAction, ProposerPreferencesOrigin,
};
use logging::debug_with_peers;
use serde::Serialize;
use tracing::Span;
use types::{
    combined::{
        Attestation, BeaconState, DataColumnSidecar, SignedAggregateAndProof, SignedBeaconBlock,
    },
    deneb::containers::BlobIdentifier,
    fulu::{containers::DataColumnIdentifier, primitives::ColumnIndex},
    gloas::containers::{PayloadAttestationMessage, PayloadEnvelopeIdentifier},
    phase0::{
        containers::Checkpoint,
        primitives::{ExecutionBlockHash, H256, Slot, ValidatorIndex},
    },
    preset::Preset,
};

use crate::{
    MutatorIgnoreReason,
    misc::{
        MutatorRejectionReason, ProcessingTimings, VerifyAggregateAndProofResult,
        VerifyAttestationResult, VerifyPayloadAttestationResult,
    },
    unbounded_sink::UnboundedSink,
};

#[cfg(test)]
use core::fmt::Debug;

#[cfg(test)]
use derivative::Derivative;

pub enum AttestationVerifierMessage<P: Preset, W> {
    AggregateAndProof {
        wait_group: W,
        aggregate_and_proof: Arc<SignedAggregateAndProof<P>>,
        origin: AggregateAndProofOrigin<GossipId>,
    },
    Attestation {
        wait_group: W,
        attestation: AttestationItem<P, GossipId>,
    },
    AttestationBatch {
        wait_group: W,
        attestations: Vec<AttestationItem<P, GossipId>>,
    },
    Stop,
}

impl<P: Preset, W> AttestationVerifierMessage<P, W> {
    pub fn send(self, tx: &impl UnboundedSink<Self>) {
        if tx.unbounded_send(self).is_err() {
            debug_with_peers!(
                "send to attestation verifier failed because the receiver was dropped"
            );
        }
    }
}

// Attestations cannot result in delayed objects being retried, but a `wait_group` field is still
// needed in the attestation variants to make `Controller::wait_for_tasks` work.
pub enum MutatorMessage<P: Preset, W> {
    Tick {
        wait_group: W,
        tick: Tick,
    },
    BackSyncStatus {
        wait_group: W,
        is_back_synced: bool,
    },
    #[cfg(test)]
    FastConfirmation {
        wait_group: W,
    },
    FastConfirmedRoot {
        wait_group: W,
        // The slot of the store snapshot the root was computed from.
        slot: Slot,
        confirmed_root: H256,
    },
    Block {
        wait_group: W,
        result: Box<Result<BlockAction<P>>>,
        origin: BlockOrigin,
        processing_timings: ProcessingTimings,
        block_root: H256,
        tracing_span: Span,
    },
    AggregateAndProof {
        wait_group: W,
        result: VerifyAggregateAndProofResult<P>,
    },
    AggregateAndProofBatch {
        wait_group: W,
        results: Vec<VerifyAggregateAndProofResult<P>>,
    },
    Attestation {
        wait_group: W,
        result: VerifyAttestationResult<P>,
    },
    AttestationBatch {
        wait_group: W,
        results: Vec<VerifyAttestationResult<P>>,
    },
    BlockAttestations {
        wait_group: W,
        from_test_block: bool,
        results:
            Vec<Result<AttestationAction<P, GossipId>, AttestationValidationError<P, GossipId>>>,
    },
    BlockPayloadAttestations {
        wait_group: W,
        results: Vec<VerifyPayloadAttestationResult<P>>,
    },
    AttesterSlashing {
        wait_group: W,
        result: Result<Vec<ValidatorIndex>>,
        origin: AttesterSlashingOrigin,
    },
    BlobSidecar {
        wait_group: W,
        result: Result<BlobSidecarAction<P>>,
        origin: BlobSidecarOrigin,
        blob_identifier: BlobIdentifier,
        block_seen: bool,
        submission_time: Instant,
    },
    CheckpointState {
        wait_group: W,
        // `checkpoint` can be computed from the checkpoint state using
        // `helper_functions::accessors::get_current_epoch` and
        // `helper_functions::accessors::latest_block_root`, but the latter may involve hashing.
        checkpoint: Checkpoint,
        checkpoint_state: Option<Arc<BeaconState<P>>>,
    },
    DataColumnSidecar {
        wait_group: W,
        result: Result<DataColumnSidecarAction<P>>,
        origin: DataColumnSidecarOrigin,
        data_column_identifier: DataColumnIdentifier,
        block_seen: bool,
        submission_time: Instant,
    },
    FinishedPersistingBlobSidecars {
        wait_group: W,
        persisted_blob_ids: Vec<BlobIdentifier>,
    },
    FinishedPersistingDataColumnSidecars {
        wait_group: W,
        persisted_data_column_ids: Vec<DataColumnIdentifier>,
        slot: Slot,
    },
    ExecutionPayloadEnvelope {
        wait_group: W,
        result: Result<ExecutionPayloadEnvelopeAction<P>>,
        origin: ExecutionPayloadEnvelopeOrigin,
        gossip_outcome_reported: bool,
        payload_envelope_identifier: PayloadEnvelopeIdentifier,
        seen_before_deadline: bool,
        processing_timings: ProcessingTimings,
        tracing_span: Span,
    },
    FinishedPersistingExecutionPayloadEnvelopes {
        wait_group: W,
        persisted_block_roots: Vec<H256>,
        deleted_block_roots: Vec<H256>,
    },
    FinishedArchivingFinalized {
        wait_group: W,
        new_anchor_index: usize,
        saved: bool,
    },
    PayloadBid {
        result: Result<ExecutionPayloadBidAction<P>>,
        origin: ExecutionPayloadBidOrigin,
    },
    PayloadAttestation {
        wait_group: W,
        result: VerifyPayloadAttestationResult<P>,
    },
    PayloadAttestationBatch {
        wait_group: W,
        results: Vec<VerifyPayloadAttestationResult<P>>,
    },
    ProposerPreferences {
        wait_group: W,
        result: Result<ProposerPreferencesAction>,
        origin: ProposerPreferencesOrigin,
    },
    PreprocessedBeaconState {
        block_root: H256,
        state: Arc<BeaconState<P>>,
        // Set if `block_root` is the parent of this head, which a proposal may re-org.
        reorged_head_root: Option<H256>,
    },
    NotifiedForkChoiceUpdate {
        wait_group: W,
        head_execution_block_hash: ExecutionBlockHash,
        payload_status: PayloadStatusV1,
    },
    NotifiedNewPayload {
        wait_group: W,
        beacon_block_root: H256,
        execution_block_hash: ExecutionBlockHash,
        payload_status: PayloadStatusV1,
    },
    // Dropping `Controller.mutator_tx` is not enough to stop the mutator thread because `Mutator`
    // itself keeps a sender in `Mutator.mutator_tx` for spawning tasks.
    //
    // The sender could instead be wrapped in an `Arc` and some other primitive, allowing
    // `Controller` to stop the mutator thread by swapping it out or dropping it. However, that
    // would force the mutator to process messages from all currently running tasks before stopping.
    //
    // It doesn't make sense for this to have a `wait_group` field because this is only sent when
    // the corresponding `Controller` is dropped. There is no way to call
    // `Controller::wait_for_tasks` after that.
    Stop {
        save_to_storage: bool,
    },
    StoreSamplingColumns {
        sampling_columns: HashSet<ColumnIndex>,
    },
    ReconstructedMissingColumns {
        wait_group: W,
        block_root: H256,
        block: Arc<SignedBeaconBlock<P>>,
        data_column_sidecars: Vec<Arc<DataColumnSidecar<P>>>,
    },
    FailedToReconstructMissingColumns {
        wait_group: W,
        block_root: H256,
    },
    OverrideFinalizedCheckpoint {
        wait_group: W,
        checkpoint: Checkpoint,
    },
}

impl<P: Preset, W> MutatorMessage<P, W> {
    pub(crate) fn send(self, tx: &Sender<Self>) {
        // Don't log the value because it can contain entire `BeaconState`s.
        if tx.send(self).is_err() {
            // This can happen if the mutator thread exits early due to failure or if a task
            // is completed after the `Controller` is dropped and stops the mutator thread.
            debug_with_peers!("send to mutator failed because the receiver was dropped");
        }
    }
}

#[derive(Debug, Serialize)]
#[serde(bound = "")]
#[cfg_attr(test, derive(Derivative))]
pub enum P2pMessage<P: Preset> {
    Slot(Slot),
    Accept(GossipId),
    Ignore(GossipId),
    IgnoreWithReason(Option<GossipId>, MutatorIgnoreReason),
    PublishDataColumnSidecar(Arc<DataColumnSidecar<P>>),
    PenalizePeer(PeerId, MutatorRejectionReason),
    Reject(Option<GossipId>, MutatorRejectionReason),
    /// A gossip block was parked until its parent, parent payload or slot arrives.
    /// Its result comes later, so it should stop counting as waiting for validation.
    GossipBlockDelayed(GossipId),
    BlockNeeded(H256, Option<PeerId>),
    PayloadEnvelopeNeeded(H256, Option<PeerId>),
    PayloadEnvelopeInvalidated(H256),
    FinalizedCheckpoint(Checkpoint),
    HeadChanged(H256),
    Stop,
}

impl<P: Preset> P2pMessage<P> {
    pub(crate) fn send(self, tx: &impl UnboundedSink<Self>) {
        // Don't log the value because it can contain entire `BeaconState`s.
        if tx.unbounded_send(self).is_err() {
            debug_with_peers!("send to p2p failed because the receiver was dropped");
        }
    }
}

pub enum PoolMessage<P: Preset, W> {
    Slot(Slot),
    Tick(Tick),
    Stop,
    ReconstructDataColumns {
        wait_group: W,
        block_root: H256,
        block: Arc<SignedBeaconBlock<P>>,
        slot: Slot,
        is_from_requested: bool,
    },
}

impl<P: Preset, W> PoolMessage<P, W> {
    pub(crate) fn send(self, tx: &impl UnboundedSink<Self>) {
        if tx.unbounded_send(self).is_err() {
            debug_with_peers!("send to operation pools failed because the receiver was dropped");
        }
    }
}

pub enum ValidatorMessage<P: Preset, W> {
    Tick(W, Tick),
    Head(W, ChainLink<P>),
    PayloadStatusUpdated(W, ChainLink<P>),
    FinalizedCheckpoint(Checkpoint),
    ValidAttestation(W, Arc<Attestation<P>>),
    ValidPayloadAttestation(W, Arc<PayloadAttestationMessage>),
    // The block to build on, its state at the slot, and the safe and finalized block hashes.
    PrepareExecutionPayload(
        Slot,
        H256,
        Arc<BeaconState<P>>,
        ExecutionBlockHash,
        ExecutionBlockHash,
    ),
    Stop,
}

impl<P: Preset, W> ValidatorMessage<P, W> {
    pub fn send(self, tx: &impl UnboundedSink<Self>) {
        // Don't log the value because it can contain entire `BeaconState`s.
        if tx.unbounded_send(self).is_err() {
            debug_with_peers!("send to validator failed because the receiver was dropped");
        }
    }
}

pub enum SubnetMessage<W> {
    Slot(W, Slot),
    Stop,
}

impl<W> SubnetMessage<W> {
    pub(crate) fn send(self, tx: &impl UnboundedSink<Self>) {
        if tx.unbounded_send(self).is_err() {
            debug_with_peers!("send to subnet service failed because the receiver was dropped");
        }
    }
}

#[derive(Debug, Serialize)]
#[serde(bound = "")]
pub enum SyncMessage<P: Preset> {
    Finalized(Arc<SignedBeaconBlock<P>>),
}

impl<P: Preset> SyncMessage<P> {
    pub(crate) fn send(self, tx: &impl UnboundedSink<Self>) {
        if let Err(message) = tx.unbounded_send(self) {
            debug_with_peers!(
                "send to block sync service failed because the receiver was dropped: {message:?}"
            );
        }
    }
}
