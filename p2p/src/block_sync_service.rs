use core::{
    fmt::Debug,
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    sync::Arc,
    time::Instant,
};

use anyhow::Result;
use bls::SignatureBytes;
use data_dumper::DataDumper;
use database::{Database, PrefixableKey as _};
use debug_info::HealthCheck;
use dedicated_executor::DedicatedExecutor;
use eth1_api::RealController;
use eth2_libp2p::{
    NetworkGlobals, PeerAction, PeerId, ReportSource, service::api_types::AppRequestId,
};
use fork_choice_control::SyncMessage;
use futures::{
    StreamExt as _,
    channel::mpsc::{UnboundedReceiver, UnboundedSender},
    future::Either,
};
use genesis::AnchorCheckpointProvider;
use helper_functions::misc;
use itertools::Itertools as _;
use logging::{debug_with_peers, info_with_peers, warn_with_peers};
use prometheus_metrics::Metrics;
use scc::HashMap as SccHashMap;
use ssz::{ContiguousList, SszReadDefault};
use std_ext::ArcExt as _;
use thiserror::Error;
use tokio::select;
use tokio_stream::wrappers::IntervalStream;
use tracing::info;
use try_from_iterator::TryFromIterator as _;
use typenum::Unsigned as _;
use types::{
    config::Config,
    deneb::containers::BlobIdentifier,
    fulu::containers::{DataColumnIdentifier, DataColumnsByRootIdentifier},
    gloas::containers::PayloadEnvelopeIdentifier,
    nonstandard::StorageMode,
    phase0::{
        consts::GENESIS_SLOT,
        primitives::{H256, Slot},
    },
    preset::Preset,
    traits::SignedBeaconBlock as _,
};
use validator_statistics::ValidatorStatistics;

use crate::{
    back_sync::{
        BackSync, BackSyncDataBySlot, Data as BackSyncData, Error as BackSyncError, SyncCheckpoint,
        SyncMode as BackSyncMode,
    },
    messages::{
        ArchiverToSync, BlockSyncServiceMessage, P2pToSync, SyncToApi, SyncToMetrics, SyncToP2p,
    },
    misc::{PeerReportReason, RPCRequestType},
    sync_manager::{SyncBatch, SyncManager, SyncTarget},
};

const LATEST_FINALIZED_BACK_SYNC_CHECKPOINT_KEY: &str = "latest_finalized_back_sync_checkpoint";
const NETWORK_EVENT_INTERVAL: Duration = Duration::from_secs(1);
const MISSED_SLOTS_TO_TRIGGER_SYNC: u64 = 2;
// Batches are only removed from `RangeAndRootRequests` when a request finishes or expires. A request
// that is sent but never finishes is retried on every expiry, which keeps its target permanently
// busy and stalls every other request by range. Give up on such a batch and let it be rebuilt.
const MAX_SYNC_BATCH_RETRIES: usize = 10;

#[derive(Debug, Error)]
#[error("ran out of request IDs")]
struct Error;

#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub enum SyncDirection {
    Forward,
    Back,
}

pub struct Channels<P: Preset> {
    pub fork_choice_to_sync_rx: Option<UnboundedReceiver<SyncMessage<P>>>,
    pub p2p_to_sync_rx: UnboundedReceiver<P2pToSync<P>>,
    pub sync_to_p2p_tx: UnboundedSender<SyncToP2p<P>>,
    pub sync_to_api_tx: UnboundedSender<SyncToApi>,
    pub sync_to_metrics_tx: Option<UnboundedSender<SyncToMetrics>>,
}

pub struct BlockSyncService<P: Preset> {
    config: Arc<Config>,
    database: Arc<Database>,
    sync_direction: SyncDirection,
    back_sync: Option<BackSync<P>>,
    anchor_checkpoint_provider: AnchorCheckpointProvider<P>,
    controller: RealController<P>,
    sync_manager: SyncManager<P>,
    metrics: Option<Arc<Metrics>>,
    validator_statistics: Option<Arc<ValidatorStatistics>>,
    next_request_id: usize,
    slot: Slot,
    storage_mode: StorageMode,
    is_back_synced: bool,
    is_forward_synced: bool,
    is_exiting: Arc<AtomicBool>,
    received_blob_sidecars: Arc<SccHashMap<BlobIdentifier, Slot>>,
    received_block_roots: HashMap<H256, ReceivedBlock>,
    received_data_column_sidecars: Arc<SccHashMap<DataColumnIdentifier, Slot>>,
    received_envelopes: HashMap<PayloadEnvelopeIdentifier, Slot>,
    data_dumper: Arc<DataDumper>,
    network_globals: Arc<NetworkGlobals>,
    delayed_batches: BTreeMap<Instant, Vec<SyncBatch<P>>>,
    fork_choice_to_sync_rx: Option<UnboundedReceiver<SyncMessage<P>>>,
    p2p_to_sync_rx: UnboundedReceiver<P2pToSync<P>>,
    sync_to_p2p_tx: UnboundedSender<SyncToP2p<P>>,
    sync_to_api_tx: UnboundedSender<SyncToApi>,
    sync_to_metrics_tx: Option<UnboundedSender<SyncToMetrics>>,
    archiver_to_sync_tx: Option<UnboundedSender<ArchiverToSync>>,
    archiver_to_sync_rx: Option<UnboundedReceiver<ArchiverToSync>>,
    self_tx: UnboundedSender<BlockSyncServiceMessage<P>>,
    self_rx: UnboundedReceiver<BlockSyncServiceMessage<P>>,
    dedicated_executor: Arc<DedicatedExecutor>,
}

impl<P: Preset> Drop for BlockSyncService<P> {
    fn drop(&mut self) {
        self.is_exiting.store(true, Ordering::Relaxed)
    }
}

impl<P: Preset> BlockSyncService<P> {
    #[expect(clippy::too_many_arguments)]
    #[expect(clippy::too_many_lines)]
    pub async fn new(
        config: Arc<Config>,
        db: Database,
        anchor_checkpoint_provider: AnchorCheckpointProvider<P>,
        controller: RealController<P>,
        metrics: Option<Arc<Metrics>>,
        validator_statistics: Option<Arc<ValidatorStatistics>>,
        channels: Channels<P>,
        back_sync_enabled: bool,
        loaded_from_remote: bool,
        storage_mode: StorageMode,
        target_peers: usize,
        received_blob_sidecars: Arc<SccHashMap<BlobIdentifier, u64>>,
        received_data_column_sidecars: Arc<SccHashMap<DataColumnIdentifier, Slot>>,
        data_dumper: Arc<DataDumper>,
        network_globals: Arc<NetworkGlobals>,
        dedicated_executor: Arc<DedicatedExecutor>,
    ) -> Result<Self> {
        let back_sync;

        let (archiver_to_sync_tx, archiver_to_sync_rx) = if back_sync_enabled {
            if loaded_from_remote {
                let anchor_checkpoint = controller.anchor_block().as_ref().into();

                let latest_finalized_back_sync_checkpoint =
                    get_latest_finalized_back_sync_checkpoint(&db)?;

                // Checkpoint sync completed. Now we need to back-sync to one of the following:
                // - The previously stored latest finalized checkpoint (if the node was offline)
                // - Genesis, if the storage mode is set to Archive
                // - Config::min_epochs_for_block_request back, if the storage mode is Standard
                let back_sync_terminus =
                    latest_finalized_back_sync_checkpoint.unwrap_or_else(|| {
                        if storage_mode.is_archive() {
                            anchor_checkpoint_provider
                                .checkpoint()
                                .value
                                .block
                                .as_ref()
                                .into()
                        } else {
                            let terminus_epoch = controller.min_checked_block_availability_epoch();

                            SyncCheckpoint {
                                slot: misc::compute_start_slot_at_epoch::<P>(terminus_epoch),
                                // Options don't go along well with our SSZ implementation
                                // And also for compatibility reasons
                                block_root: H256::zero(),
                                parent_root: H256::zero(),
                            }
                        }
                    });

                let back_sync_process = BackSync::<P>::new(
                    BackSyncData {
                        current: anchor_checkpoint,
                        high: anchor_checkpoint,
                        low: back_sync_terminus,
                    },
                    BackSyncMode::Default,
                    storage_mode,
                );

                if !back_sync_process.is_finished(&controller) {
                    back_sync_process.save(&db)?;
                }

                if latest_finalized_back_sync_checkpoint.is_none() {
                    save_latest_finalized_back_sync_checkpoint(&db, anchor_checkpoint)?;
                }
            }

            back_sync = BackSync::load(&db, storage_mode)?;

            let (sync_tx, sync_rx) = futures::channel::mpsc::unbounded();

            (Some(sync_tx), Some(sync_rx))
        } else {
            back_sync = None;
            (None, None)
        };

        let Channels {
            fork_choice_to_sync_rx,
            p2p_to_sync_rx,
            sync_to_p2p_tx,
            sync_to_api_tx,
            sync_to_metrics_tx,
        } = channels;

        let (self_tx, self_rx) = futures::channel::mpsc::unbounded();

        // `is_back_synced` is set correctly only when back-sync is enabled. Otherwise it is set
        // to `true` and users can attempt to query historical data even after checkpoint sync.
        let is_back_synced = back_sync.is_none();
        let is_forward_synced = controller.is_forward_synced();
        let slot = controller.slot();

        controller.on_back_sync_status(is_back_synced);

        let mut service = Self {
            config,
            database: Arc::new(db),
            sync_direction: SyncDirection::Forward,
            back_sync,
            anchor_checkpoint_provider,
            controller,
            sync_manager: SyncManager::new(
                network_globals.clone_arc(),
                target_peers,
                received_data_column_sidecars.clone_arc(),
                storage_mode,
            ),
            metrics,
            validator_statistics,
            next_request_id: 0,
            slot,
            storage_mode,
            is_back_synced,
            // Initialize `is_forward_synced` to `false`. This is needed to make
            // `BlockSyncService::set_forward_synced` subscribe to core topics on startup.
            is_forward_synced: false,
            is_exiting: Arc::new(AtomicBool::new(false)),
            received_blob_sidecars,
            received_block_roots: HashMap::new(),
            received_data_column_sidecars,
            received_envelopes: HashMap::new(),
            data_dumper,
            network_globals,
            delayed_batches: BTreeMap::new(),
            fork_choice_to_sync_rx,
            p2p_to_sync_rx,
            sync_to_p2p_tx,
            sync_to_api_tx,
            sync_to_metrics_tx,
            archiver_to_sync_tx,
            archiver_to_sync_rx,
            self_tx,
            self_rx,
            dedicated_executor,
        };

        service.set_back_synced(is_back_synced);
        service.set_forward_synced(is_forward_synced).await;

        Ok(service)
    }

    #[expect(clippy::too_many_lines)]
    pub async fn run(mut self) -> Result<()> {
        let mut health_check = HealthCheck::new("block_sync_service");

        let mut interval =
            IntervalStream::new(tokio::time::interval(NETWORK_EVENT_INTERVAL)).fuse();

        loop {
            select! {
                _ = health_check.interval.select_next_some() => {
                    health_check.check();
                },

                _ = interval.select_next_some() => {
                    let mut batches = self.delayed_batches.split_off(&Instant::now());
                    core::mem::swap(&mut self.delayed_batches, &mut batches);

                    self.request_batches(batches.into_values().flatten().collect())?;
                    self.request_blobs_and_blocks_if_ready();

                    if self.sync_direction == SyncDirection::Back
                        && let Some(back_sync) = &self.back_sync {
                            SyncToP2p::UpdateEarliestAvailableSlot(back_sync.current_slot())
                                .send(&self.sync_to_p2p_tx);
                    }
                },

                message = match self.archiver_to_sync_rx.as_mut() {
                    Some(receiver) => Either::Left(receiver.select_next_some()),
                    None => Either::Right(futures::future::pending()),
                }, if self.archiver_to_sync_rx.is_some() => match message {
                    ArchiverToSync::BackSyncStatesArchived => {
                        debug_with_peers!("received back-sync states archived message");

                        self.finish_back_sync()?;
                        self.controller.on_back_sync_status(true);
                    }
                },

                message = match self.fork_choice_to_sync_rx.as_mut() {
                    Some(receiver) => Either::Left(receiver.select_next_some()),
                    None => Either::Right(futures::future::pending()),
                }, if self.fork_choice_to_sync_rx.is_some() => match message {
                    SyncMessage::Finalized(block) => {
                        let checkpoint = block.as_ref().into();

                        debug_with_peers!("saving latest finalized back-sync checkpoint: {checkpoint:?}");

                        save_latest_finalized_back_sync_checkpoint(&self.database, checkpoint)?;
                    }
                },

                message = self.p2p_to_sync_rx.select_next_some() => {
                    match message {
                        P2pToSync::Slot(slot) => {
                            self.slot = slot;
                            self.track_collection_metrics();

                            if let Some(metrics) = self.metrics.as_ref() {
                                self.sync_manager.track_collection_metrics(metrics);
                            }
                        }
                        P2pToSync::AddPeer(peer_id, status) => {
                            self.sync_manager.add_peer(peer_id, status);
                            self.request_blobs_and_blocks_if_ready();
                        }
                        P2pToSync::RemovePeer(peer_id) => {
                            let batches_to_retry = self.sync_manager.remove_peer(&peer_id);
                            self.retry_sync_batches(batches_to_retry).await?;
                        }
                        P2pToSync::RequestFailed(peer_id) => {
                            if !self.is_forward_synced || !self.controller.is_back_synced() {
                                let batches_to_retry = self.sync_manager.remove_peer(&peer_id);
                                self.retry_sync_batches(batches_to_retry).await?;
                            }
                        }
                        P2pToSync::StatusPeer(peer_id) => {
                            self.request_peer_status(peer_id)?;
                        }
                        P2pToSync::BlobsNeeded(identifiers, slot, peer_id) => {
                            self.request_needed_blob_sidecars(identifiers, slot, peer_id)?;
                        }
                        P2pToSync::BlockNeeded(block_root, peer_id) => {
                            self.request_needed_block(block_root, peer_id)?;
                        }
                        P2pToSync::PayloadEnvelopeNeeded(block_root, peer_id) => {
                            self.request_needed_execution_payload_envelope(block_root, peer_id)?;
                        }
                        P2pToSync::PayloadEnvelopeInvalidated(block_root) => {
                            self.received_envelopes
                                .retain(|identifier, _| identifier.beacon_block_root != block_root);

                            self.request_needed_execution_payload_envelope(block_root, None)?;
                        }
                        P2pToSync::BlockNotConsidered(block_root) => {
                            self.received_block_roots.remove(&block_root);
                        }
                        P2pToSync::DataColumnsNeeded(data_columns_by_root, slot) => {
                            self.request_needed_data_columns(data_columns_by_root, slot).await?;
                        }
                        P2pToSync::RequestedBlobSidecar(blob_sidecar, peer_id, request_id, request_type) => {
                            let blob_identifier = blob_sidecar.as_ref().into();

                            self.sync_manager.record_received_blob_sidecar_response(blob_identifier, peer_id, request_id);

                            // Back sync does not issue BlobSidecarsByRoot requests
                            let request_direction = match request_type {
                                RPCRequestType::Root => SyncDirection::Forward,
                                RPCRequestType::Range => self
                                    .sync_manager
                                    .request_direction(request_id)
                                    .unwrap_or(self.sync_direction),
                            };

                            match request_direction {
                                SyncDirection::Forward => {
                                    let blob_sidecar_slot = blob_sidecar.signed_block_header.message.slot;

                                    if !self.controller.contains_block(blob_identifier.block_root)
                                        && self.register_new_received_blob_sidecar(blob_identifier, blob_sidecar_slot).await
                                    {
                                        self.data_dumper.dump_blob_sidecar(blob_sidecar.clone_arc());

                                        let block_seen = self
                                            .received_block_roots
                                            .contains_key(&blob_identifier.block_root);

                                        self.controller
                                            .on_requested_blob_sidecar(blob_sidecar, block_seen, peer_id);
                                    }
                                }
                                SyncDirection::Back => {
                                    if let Some(back_sync) = self.back_sync.as_mut() {
                                        back_sync.push_blob_sidecar(&self.controller, blob_sidecar);
                                    }
                                }
                            }
                        }
                        P2pToSync::GossipBlock(beacon_block, peer_id, gossip_id) => {
                            let block_root = beacon_block.message().hash_tree_root();
                            let block_slot = beacon_block.message().slot();

                            if self.register_new_received_block(
                                block_root,
                                beacon_block.signature(),
                                block_slot,
                            ) {
                                self.data_dumper.dump_signed_beacon_block(beacon_block.clone_arc());

                                if let Some(metrics) = self.metrics.as_ref() {
                                    match misc::compute_timestamp_at_slot(
                                        self.controller.chain_config(),
                                        &self.controller.head_state().value(),
                                        block_slot,
                                    ) {
                                        Ok(block_slot_timestamp) => {
                                            metrics.observe_block_duration_to_slot(block_slot_timestamp);
                                        },
                                        Err(error) => {
                                            warn_with_peers!("failed to compute timestamp for block slot {block_slot}: {error}");
                                        }
                                    }
                                }

                                debug_with_peers!(
                                    "received beacon block as gossip (slot: {block_slot}, root: {block_root:?}, \
                                    peer_id: {peer_id})"
                                );

                                self.controller
                                    .on_gossip_block(beacon_block, gossip_id);
                            } else {
                                // Report it so gossipsub and the network task's limit let it go.
                                SyncToP2p::Ignore(gossip_id).send(&self.sync_to_p2p_tx);
                            }
                        }
                        P2pToSync::RequestedBlock(block, peer_id, request_id, request_type) => {
                            let block_root = block.message().hash_tree_root();

                            self.sync_manager.record_received_block_response(block_root, peer_id, request_id);

                            // Back sync does not issue BeaconBlocksByRoot requests
                            let request_direction = match request_type {
                                RPCRequestType::Root => SyncDirection::Forward,
                                RPCRequestType::Range => self
                                    .sync_manager
                                    .request_direction(request_id)
                                    .unwrap_or(self.sync_direction),
                            };

                            match request_direction {
                                SyncDirection::Forward => {
                                    if self.register_new_received_block(
                                        block_root,
                                        block.signature(),
                                        block.message().slot(),
                                    ) {
                                        self.data_dumper.dump_signed_beacon_block(block.clone_arc());
                                        self.controller.on_requested_block(block, Some(peer_id));
                                    }
                                }
                                SyncDirection::Back => {
                                    // Back-sync only requests blocks by range.
                                    let requested_slots = self.sync_manager.block_request_slots(request_id);

                                    // A block outside the requested range breaks the protocol.
                                    // Keeping it would also let a peer fill slots asked of others.
                                    if let Some(requested) = &requested_slots
                                        && !requested.contains(&block.message().slot())
                                    {
                                        SyncToP2p::ReportPeer(
                                            peer_id,
                                            PeerAction::LowToleranceError,
                                            ReportSource::SyncService,
                                            PeerReportReason::InvalidBackSyncBatch,
                                        )
                                        .send(&self.sync_to_p2p_tx);
                                    } else if let Some(back_sync) = self.back_sync.as_mut() {
                                        back_sync.push_block(&self.controller, block, peer_id, requested_slots);
                                    }
                                }
                            }
                        }
                        P2pToSync::GossipDataColumnSidecar(data_column_sidecar, subnet_id, gossip_id) => {
                            let data_column_identifier: DataColumnIdentifier = data_column_sidecar.as_ref().into();
                            let data_column_sidecar_slot = data_column_sidecar.slot();

                            self.register_new_received_data_column_sidecar(
                                data_column_identifier,
                                data_column_sidecar_slot,
                            ).await;

                            let block_seen = self
                                .received_block_roots
                                .contains_key(&data_column_identifier.block_root);

                            self.controller.on_gossip_data_column_sidecar(
                                data_column_sidecar,
                                subnet_id,
                                gossip_id,
                                block_seen,
                            ).await;
                        }
                        P2pToSync::RequestedDataColumnSidecar(data_column_sidecar, peer_id, request_id, request_type) => {
                            let data_column_identifier = data_column_sidecar.as_ref().into();

                            self.sync_manager.record_received_data_column_sidecar_response(
                                data_column_identifier,
                                peer_id,
                                request_id,
                            );

                            // Back sync does not issue DataColumnSidecarsByRoot requests
                            let request_direction = match request_type {
                                RPCRequestType::Root => SyncDirection::Forward,
                                RPCRequestType::Range => self
                                    .sync_manager
                                    .request_direction(request_id)
                                    .unwrap_or(self.sync_direction),
                            };

                            match request_direction {
                                SyncDirection::Forward => {
                                    let data_column_sidecar_slot = data_column_sidecar.slot();

                                    if !self.controller.contains_block_and_data_available(data_column_identifier.block_root)
                                        && self.register_new_received_data_column_sidecar(
                                            data_column_identifier,
                                            data_column_sidecar_slot,
                                        ).await
                                    {
                                        let block_seen = self
                                            .received_block_roots
                                            .contains_key(&data_column_identifier.block_root);

                                        self.controller.on_requested_data_column_sidecar(
                                            data_column_sidecar,
                                            block_seen,
                                            peer_id,
                                        ).await;
                                    } else {
                                        debug_with_peers!(
                                            "received known data column sidecar: {data_column_identifier:?}, \
                                            slot: {data_column_sidecar_slot}, request_id: {request_id:?}"
                                        );
                                    }
                                }
                                SyncDirection::Back => {
                                    if let Some(back_sync) = self.back_sync.as_mut() {
                                        back_sync.push_data_column_sidecar(&self.controller, data_column_sidecar);
                                    }
                                }
                            }
                        }
                        P2pToSync::BlobsByRangeRequestFinished(request_id) => {
                            let request_direction = self.sync_manager.request_direction(request_id);

                            self.sync_manager.blobs_by_range_request_finished(request_id, request_direction);

                            if request_direction == Some(SyncDirection::Back) {
                                self.check_back_sync_progress().await;
                            }

                            self.request_blobs_and_blocks_if_ready();
                        }
                        P2pToSync::BlocksByRangeRequestFinished(peer_id, request_id) => {
                            let request_direction = self.sync_manager.request_direction(request_id);

                            self.sync_manager.blocks_by_range_request_finished(
                                &self.controller,
                                peer_id,
                                request_id,
                                request_direction,
                            );

                            if request_direction == Some(SyncDirection::Back) {
                                self.check_back_sync_progress().await;
                            }

                            self.request_blobs_and_blocks_if_ready();
                        }
                        P2pToSync::DataColumnsByRangeRequestFinished(request_id) => {
                            let request_direction = self.sync_manager.request_direction(request_id);

                            self.sync_manager.data_columns_by_range_request_finished(request_id, request_direction);

                            if request_direction == Some(SyncDirection::Back) {
                                self.check_back_sync_progress().await;
                            }

                            self.request_blobs_and_blocks_if_ready();
                        }
                        P2pToSync::RequestedExecutionPayloadEnvelope(envelope, peer_id, request_id, request_type) => {
                            let block_root = envelope.block_root();

                            // A peer must not be able to register envelopes for other blocks.
                            if request_type == RPCRequestType::Root
                                && !self.check_execution_payload_envelope_response(
                                    block_root,
                                    peer_id,
                                    request_id,
                                )
                            {
                                continue;
                            }

                            self.sync_manager.record_received_execution_payload_envelope_response(
                                block_root,
                                peer_id,
                                request_id,
                            );

                            let request_direction = match request_type {
                                RPCRequestType::Root => SyncDirection::Forward,
                                RPCRequestType::Range => self
                                    .sync_manager
                                    .request_direction(request_id)
                                    .unwrap_or(self.sync_direction),
                            };

                            match request_direction {
                                SyncDirection::Forward => {
                                    let envelope_slot = envelope.slot();
                                    let identifier = envelope.as_ref().into();

                                    if self.register_new_received_envelope(identifier, envelope_slot) {
                                        self.controller.on_requested_execution_payload_envelope(envelope, peer_id);

                                        debug_with_peers!(
                                            "received execution payload envelope (block_root: {block_root:?}, \
                                             slot: {envelope_slot}, peer_id: {peer_id}, request_id: {request_id:?})"
                                        );
                                    }
                                }
                                SyncDirection::Back => {
                                    if let Some(back_sync) = self.back_sync.as_mut() {
                                        back_sync.push_execution_payload_envelope(&self.controller, envelope);
                                        debug_with_peers!(
                                            "received execution payload envelope for back sync (block_root: {block_root:?}, \
                                             peer_id: {peer_id})"
                                        );
                                    }
                                }
                            }
                        }
                        P2pToSync::ExecutionPayloadEnvelopesByRangeRequestFinished(peer_id, request_id) => {
                            let request_direction = self.sync_manager.request_direction(request_id);

                            self.sync_manager.execution_payload_envelopes_by_range_request_finished(
                                &self.controller,
                                peer_id,
                                request_id,
                                request_direction,
                            );

                            if request_direction == Some(SyncDirection::Back) {
                                self.check_back_sync_progress().await;
                            }

                            self.request_blobs_and_blocks_if_ready();
                        }
                        P2pToSync::FinalizedCheckpoint(finalized_checkpoint) => {
                            let start_of_epoch = misc::compute_start_slot_at_epoch::<P>(finalized_checkpoint.epoch);
                            if self.controller.chain_config().fulu_fork_epoch <= finalized_checkpoint.epoch {
                                self.received_data_column_sidecars.retain_async(|_, slot| *slot >= start_of_epoch).await;
                            } else {
                                self.received_blob_sidecars.retain_async(|_, slot| *slot >= start_of_epoch).await;
                            }

                            self.received_block_roots.retain(|_, block| block.slot >= start_of_epoch);

                            if !self.controller.sidecars_pending_reconstruction().is_empty() {
                                let availability_slot = misc::data_column_serve_range_slot::<P>(
                                    self.controller.chain_config(),
                                    self.slot,
                                    self.storage_mode,
                                );

                                let sidecars_pending_reconstruction = self
                                    .controller
                                    .sidecars_pending_reconstruction()
                                    .clone_arc();

                                tokio::task::spawn_blocking(move || {
                                    sidecars_pending_reconstruction.retain_sync(|_, value| value.0 >= availability_slot);
                                });
                            }

                            self.received_envelopes.retain(|_, slot| *slot >= start_of_epoch);
                        }
                        P2pToSync::BlobSidecarRejected(blob_identifier) | P2pToSync::BlobSidecarNotConsidered(blob_identifier) => {
                            // In case blob sidecar is not valid (e.g. someone spams fake blob sidecars)
                            // Grandine should not dismiss newer valid blob sidecars with the same blob identifier
                            self.received_blob_sidecars.remove_async(&blob_identifier).await;
                        }
                        P2pToSync::DataColumnSidecarRejected(data_column_identifier) | P2pToSync::DataColumnSidecarNotConsidered(data_column_identifier) => {
                            self.received_data_column_sidecars.remove_async(&data_column_identifier).await;
                        }
                        P2pToSync::PayloadEnvelopeRejected(payload_envelope_identifier) | P2pToSync::PayloadEnvelopeNotConsidered(payload_envelope_identifier) => {
                            self.received_envelopes.remove(&payload_envelope_identifier);
                        }
                        P2pToSync::PeerCgcUpdated(peer_id) => {
                            self.sync_manager.update_peer_cgc(peer_id);
                        }
                        P2pToSync::RequestCustodyGroupBackfill(column_indices, previous_earliest_available_slot) => {
                            if let Err(error) = self.request_custody_group_backfill(
                                column_indices,
                                previous_earliest_available_slot,
                            ) {
                                warn_with_peers!("failed to start data column backfill: {error}");
                            }
                        }
                        P2pToSync::Stop => {
                            SyncToApi::Stop.send(&self.sync_to_api_tx);

                            if let Some(sync_to_metrics_tx) = &self.sync_to_metrics_tx {
                                SyncToMetrics::Stop.send(sync_to_metrics_tx);
                            }

                            break;
                        }
                    }
                },

                message = self.self_rx.select_next_some() => {
                    match message {
                        BlockSyncServiceMessage::BackSync { back_sync } => {
                            self.back_sync = *back_sync;

                            if let Err(error) = self.try_to_spawn_back_sync_states_archiver() {
                                warn_with_peers!("error while trying to spawn back states archiver: {error:?}");
                            }
                        }
                        BlockSyncServiceMessage::RequestData => {
                            if let Err(error) = self.request_data().await {
                                warn_with_peers!("unable to request new data from the network: {error:?}");
                            }
                        }
                    }
                },
            }
        }

        Ok(())
    }

    pub async fn check_back_sync_progress(&mut self) {
        if let Err(error) = self.request_expired_data().await {
            warn_with_peers!("unable to request expired requests: {error:?}");
        }

        // Check if batch has finished
        if !self.sync_manager.ready_to_request_by_range() || !self.delayed_batches.is_empty() {
            return;
        }

        let Some(mut back_sync) = self.back_sync.take() else {
            return;
        };

        let self_tx = self.self_tx.clone();
        let sync_to_p2p_tx = self.sync_to_p2p_tx.clone();
        let config = self.config.clone_arc();
        let database = self.database.clone_arc();
        let controller = self.controller.clone_arc();
        let storage_mode = self.storage_mode;

        self.dedicated_executor
            .spawn(async move {
                if let Err(error) = back_sync.verify_blocks(&config, &database, &controller) {
                    warn_with_peers!("error occurred while verifying back-sync data: {error:?}");

                    // Without a penalty the batch is requested again from the same peers.
                    if let Some(peer_id) = back_sync.faulty_peer(&error) {
                        SyncToP2p::ReportPeer(
                            peer_id,
                            PeerAction::LowToleranceError,
                            ReportSource::SyncService,
                            PeerReportReason::InvalidBackSyncBatch,
                        )
                        .send(&sync_to_p2p_tx);
                    }

                    if let Some(BackSyncError::FinalCheckpointMismatch::<P> { .. }) =
                        error.downcast_ref()
                    {
                        if let Err(error) = back_sync.remove(&database) {
                            warn_with_peers!(
                                "error occurred while removing back-sync from database: {error:?}"
                            );
                        }

                        match BackSync::load(&database, storage_mode) {
                            Ok(mut back_sync) => {
                                if let Some(back_sync) = back_sync.as_mut() {
                                    back_sync.reset_batch();
                                }

                                return BlockSyncServiceMessage::BackSync {
                                    back_sync: Box::new(back_sync),
                                }
                                .send(&self_tx);
                            }
                            Err(error) => {
                                warn_with_peers!(
                                    "error occurred while load back-sync from database: {error:?}"
                                );
                            }
                        }
                    }
                }

                back_sync.reset_batch();

                BlockSyncServiceMessage::BackSync {
                    back_sync: Box::new(Some(back_sync)),
                }
                .send(&self_tx)
            })
            .detach()
    }

    fn finish_back_sync(&mut self) -> Result<()> {
        if let Some(back_sync) = self.back_sync.as_mut() {
            back_sync.remove(&self.database)?;

            debug_with_peers!("finishing back-sync: {:?}", back_sync.data());

            match back_sync.sync_mode() {
                BackSyncMode::Default => {
                    SyncToP2p::UpdateEarliestAvailableSlot(back_sync.current_slot())
                        .send(&self.sync_to_p2p_tx);
                }
                BackSyncMode::DataColumnsOnly {
                    previous_earliest_available_slot,
                    ..
                } => {
                    SyncToP2p::UpdateEarliestAvailableSlot(*previous_earliest_available_slot)
                        .send(&self.sync_to_p2p_tx);

                    if let Some(metrics) = self.metrics.as_ref() {
                        let custody_groups_count = self
                            .controller
                            .chain_config()
                            .custody_size::<P>(self.controller.sampling_columns_count() as u64);

                        metrics.set_beacon_custody_groups_backfilled(custody_groups_count);
                    }
                }
            }

            if let Some(sync) = BackSync::load(&self.database, self.storage_mode)? {
                self.back_sync = Some(sync);
                self.try_to_spawn_back_sync_states_archiver()?;
                self.request_blobs_and_blocks_if_ready();
            } else {
                self.set_back_synced(true);
            }
        }

        Ok(())
    }

    pub fn try_to_spawn_back_sync_states_archiver(&mut self) -> Result<()> {
        if let Some(back_sync) = self.back_sync.as_mut() {
            if let Some(archiver_to_sync_tx) = self.archiver_to_sync_tx.as_ref() {
                back_sync.try_to_spawn_state_archiver(
                    self.controller.clone_arc(),
                    self.anchor_checkpoint_provider.clone(),
                    self.is_exiting.clone_arc(),
                    archiver_to_sync_tx.clone(),
                )?;
            } else if back_sync.is_finished(&self.controller) {
                // Trigger back sync finish & clean-up without archiving
                self.finish_back_sync()?;
            }
        }

        Ok(())
    }

    #[expect(clippy::too_many_lines)]
    pub async fn retry_sync_batches(&mut self, batches: Vec<SyncBatch<P>>) -> Result<()> {
        let mut peers_to_request = self.sync_manager.find_available_custodial_peers();
        let sampling_columns = self.controller.sampling_columns();

        for batch in batches {
            if batch.retry_count >= MAX_SYNC_BATCH_RETRIES {
                debug_with_peers!(
                    "dropping batch after {MAX_SYNC_BATCH_RETRIES} retries: {batch:?}"
                );

                continue;
            }

            let SyncBatch {
                target,
                direction,
                peer_id,
                mut start_slot,
                mut count,
                ..
            } = batch;

            let mut should_penalize_peer = true;

            if direction == SyncDirection::Back && target == SyncTarget::BlobSidecar
                || target == SyncTarget::DataColumnSidecar
            {
                let chain_config = self.controller.chain_config();
                let data_serve_range_slot = if chain_config
                    .phase_at_slot::<P>(start_slot)
                    .is_peerdas_activated()
                {
                    misc::data_column_serve_range_slot::<P>(
                        chain_config,
                        self.slot,
                        self.storage_mode,
                    )
                } else {
                    misc::blob_serve_range_slot::<P>(chain_config, self.slot, self.storage_mode)
                };

                if start_slot.saturating_add(count) < data_serve_range_slot {
                    debug_with_peers!(
                        "skipping batch retry: blob back-sync batch is no longer relevant: \
                         {start_slot} + {count} < {data_serve_range_slot}"
                    );

                    continue;
                }

                if start_slot < data_serve_range_slot {
                    count = start_slot
                        .saturating_add(count)
                        .checked_sub(data_serve_range_slot)
                        .unwrap_or(1);

                    start_slot = data_serve_range_slot;
                    should_penalize_peer = false;
                }
            }

            if should_penalize_peer {
                SyncToP2p::ReportPeer(
                    peer_id,
                    PeerAction::MidToleranceError,
                    ReportSource::SyncService,
                    PeerReportReason::ExpiredSyncBatch,
                )
                .send(&self.sync_to_p2p_tx);
            }

            match target {
                SyncTarget::BlobSidecar
                | SyncTarget::Block
                | SyncTarget::ExecutionPayloadEnvelope => {
                    let request_id = self.request_id()?;
                    let peer = self
                        .sync_manager
                        .random_peer(direction == SyncDirection::Back);

                    if let Some(peer_id) = peer {
                        if target == SyncTarget::BlobSidecar {
                            SyncToP2p::RequestBlobsByRange(request_id, peer_id, start_slot, count)
                                .send(&self.sync_to_p2p_tx);
                        } else if target == SyncTarget::ExecutionPayloadEnvelope {
                            SyncToP2p::RequestExecutionPayloadEnvelopesByRange(
                                request_id, peer_id, start_slot, count,
                            )
                            .send(&self.sync_to_p2p_tx);
                        } else {
                            SyncToP2p::RequestBlocksByRange(request_id, peer_id, start_slot, count)
                                .send(&self.sync_to_p2p_tx);
                        }
                    }

                    self.sync_manager.retry_batch(request_id, batch, peer);
                }
                SyncTarget::DataColumnSidecar => {
                    if let Some(ref data_columns) = batch.data_columns {
                        let mut request_id = self.request_id()?;
                        let missing_indices = self
                            .sync_manager
                            .missing_column_indices_by_range(&sampling_columns, start_slot, count)
                            .await;

                        let missing_column_indices = data_columns
                            .iter()
                            .filter(|index| missing_indices.contains(index))
                            .copied()
                            .collect::<HashSet<_>>();

                        if missing_column_indices.is_empty() {
                            continue;
                        }

                        debug_with_peers!(
                            "requesting columns ({}): [{}] at start slot: {start_slot}",
                            missing_column_indices.len(),
                            missing_column_indices.iter().join(", "),
                        );

                        let peer_custody_columns_mapping =
                            match self.sync_manager.map_peer_custody_columns(
                                missing_column_indices,
                                start_slot,
                                &mut peers_to_request,
                            ) {
                                Ok(mapping) => mapping,
                                Err(error) => {
                                    debug_with_peers!("retry_sync_batches: {error:?}");

                                    self.sync_manager.retry_batch(request_id, batch, None);
                                    continue;
                                }
                            };

                        debug_with_peers!(
                            "retrying batch {batch:?}, request_id: {request_id:?}, mappings: {:?}, \
                            new peers: [{peer_custody_columns_mapping:?}]",
                            peer_custody_columns_mapping.len(),
                        );

                        for (peer_id, columns) in peer_custody_columns_mapping {
                            let columns = ContiguousList::try_from_iter(columns)
                                .map(Arc::new)
                                .expect("column indices must not be more than NUMBER_OF_COLUMNS");

                            let batch = SyncBatch {
                                target: batch.target,
                                direction: batch.direction,
                                peer_id,
                                start_slot: batch.start_slot,
                                count: batch.count,
                                retry_count: batch.retry_count.saturating_add(1),
                                response_received: batch.response_received,
                                data_columns: Some(columns.clone_arc()),
                                is_delayed: false,
                            };

                            SyncToP2p::RequestDataColumnsByRange(
                                request_id, peer_id, start_slot, count, columns,
                            )
                            .send(&self.sync_to_p2p_tx);

                            self.sync_manager
                                .retry_batch(request_id, batch, Some(peer_id));

                            request_id = self.request_id()?;
                        }
                    }
                }
            }
        }

        Ok(())
    }

    async fn request_expired_blob_range_requests(&mut self) -> Result<()> {
        let expired_batches = self
            .sync_manager
            .expired_blob_range_batches()
            .map(|(batch, _)| batch)
            .collect();

        self.retry_sync_batches(expired_batches).await
    }

    async fn request_expired_block_range_requests(&mut self) -> Result<()> {
        let expired_batches = self
            .sync_manager
            .expired_block_range_batches()
            .map(|(batch, _)| batch)
            .collect();

        self.retry_sync_batches(expired_batches).await
    }

    async fn request_expired_data_column_range_requests(&mut self) -> Result<()> {
        let expired_batches = self
            .sync_manager
            .expired_data_column_range_batches()
            .map(|(batch, _)| batch)
            .collect();

        self.retry_sync_batches(expired_batches).await
    }

    async fn request_expired_execution_payload_envelope_range_requests(&mut self) -> Result<()> {
        let expired_batches = self
            .sync_manager
            .expired_execution_payload_envelope_range_batches()
            .map(|(batch, _)| batch)
            .collect();

        self.retry_sync_batches(expired_batches).await
    }

    fn request_blobs_and_blocks_if_ready(&self) {
        BlockSyncServiceMessage::RequestData.send(&self.self_tx);
    }

    async fn request_expired_data(&mut self) -> Result<()> {
        self.request_expired_blob_range_requests().await?;
        self.request_expired_block_range_requests().await?;
        self.request_expired_data_column_range_requests().await?;
        self.request_expired_execution_payload_envelope_range_requests()
            .await
    }

    async fn request_data(&mut self) -> Result<()> {
        self.request_expired_data().await?;

        if !self.sync_manager.ready_to_request_by_range() {
            return Ok(());
        }

        let is_peerdas_activated = self
            .controller
            .chain_config()
            .phase_at_slot::<P>(self.slot)
            .is_peerdas_activated();

        // Batch request data columns by root for missing columns if any
        if !self.is_forward_synced && is_peerdas_activated {
            self.batch_request_missing_data_columns().await?;
        }

        let snapshot = self.controller.snapshot();
        let head_slot = snapshot.head_slot();
        let local_finalized_slot =
            misc::compute_start_slot_at_epoch::<P>(snapshot.finalized_epoch());
        let sampling_columns = self.controller.sampling_columns();

        self.set_forward_synced(snapshot.is_forward_synced()).await;

        let batches = match self.sync_direction {
            SyncDirection::Forward => {
                if self.is_forward_synced
                    && self.slot.saturating_sub(head_slot) < MISSED_SLOTS_TO_TRIGGER_SYNC
                {
                    return Ok(());
                }

                self.sync_manager
                    .build_forward_sync_batches(
                        self.controller.chain_config(),
                        self.slot,
                        head_slot,
                        local_finalized_slot,
                        self.is_forward_synced,
                        &sampling_columns,
                    )
                    .await
            }
            SyncDirection::Back => {
                if !self.delayed_batches.is_empty() {
                    return Ok(());
                }

                let data_availability_serve_range_slot =
                    misc::data_availability_serve_range_slot::<P>(
                        self.controller.chain_config(),
                        self.slot,
                        self.slot,
                        self.storage_mode,
                    );

                if let Some(back_sync) = self
                    .back_sync
                    .as_ref()
                    .filter(|back_sync| !back_sync.is_finished(&self.controller))
                {
                    self.sync_manager
                        .build_back_sync_batches(
                            self.controller.chain_config(),
                            data_availability_serve_range_slot,
                            back_sync.current_slot(),
                            // download one extra block for parent validation
                            back_sync.low_slot_with_parent(),
                            &sampling_columns,
                            back_sync.sync_mode(),
                        )
                        .await
                } else {
                    vec![]
                }
            }
        };

        self.request_batches(batches)
    }

    fn request_batches(&mut self, batches: Vec<SyncBatch<P>>) -> Result<()> {
        let now = Instant::now();

        for (batch_index, batch) in (1u64..).zip(batches) {
            let request_id = self.request_id()?;
            let SyncBatch {
                target,
                direction,
                peer_id,
                start_slot,
                count,
                is_delayed,
                ..
            } = batch;

            if direction == SyncDirection::Back && !is_delayed {
                self.delayed_batches
                    .entry(
                        now.checked_add(Duration::from_secs(batch_index.saturating_mul(5)))
                            .unwrap_or(now),
                    )
                    .or_default()
                    .push(SyncBatch {
                        is_delayed: true,
                        ..batch
                    });

                continue;
            }

            match target {
                SyncTarget::DataColumnSidecar => {
                    let columns = batch.data_columns.clone().unwrap_or_default();

                    self.sync_manager
                        .add_data_columns_request_by_range(request_id, batch);

                    SyncToP2p::RequestDataColumnsByRange(
                        request_id, peer_id, start_slot, count, columns,
                    )
                    .send(&self.sync_to_p2p_tx);
                }
                SyncTarget::BlobSidecar => {
                    self.sync_manager
                        .add_blob_request_by_range(request_id, batch);

                    SyncToP2p::RequestBlobsByRange(request_id, peer_id, start_slot, count)
                        .send(&self.sync_to_p2p_tx);
                }
                SyncTarget::Block => {
                    self.sync_manager
                        .add_block_request_by_range(request_id, batch);

                    SyncToP2p::RequestBlocksByRange(request_id, peer_id, start_slot, count)
                        .send(&self.sync_to_p2p_tx);
                }
                SyncTarget::ExecutionPayloadEnvelope => {
                    self.sync_manager
                        .add_execution_payload_envelope_request_by_range(request_id, batch);

                    SyncToP2p::RequestExecutionPayloadEnvelopesByRange(
                        request_id, peer_id, start_slot, count,
                    )
                    .send(&self.sync_to_p2p_tx);
                }
            }
        }

        Ok(())
    }

    fn request_custody_group_backfill(
        &mut self,
        column_indices: HashSet<u64>,
        previous_earliest_available_slot: Slot,
    ) -> Result<()> {
        let current: SyncCheckpoint = self.controller.head().value.block.as_ref().into();

        if current.slot == GENESIS_SLOT {
            return Ok(());
        }

        let high = current;

        let low = match &self.back_sync {
            Some(back_sync) => back_sync.data().current,
            // If back sync does not exist, that means all the back sync is completed
            None => {
                let terminus_epoch = self
                    .controller
                    .min_checked_data_availability_epoch(current.slot);

                SyncCheckpoint {
                    slot: misc::compute_start_slot_at_epoch::<P>(terminus_epoch),
                    block_root: H256::zero(),
                    parent_root: H256::zero(),
                }
            }
        };

        let no_blocks = self
            .controller
            .stored_blocks_by_range(
                low.slot.saturating_sub(P::SlotsPerEpoch::U64)..low.slot.saturating_add(1),
            )?
            .is_empty();

        let back_sync_mode = if no_blocks {
            BackSyncMode::Default
        } else {
            BackSyncMode::DataColumnsOnly {
                column_indices,
                previous_earliest_available_slot,
            }
        };

        let back_sync_process = BackSync::<P>::new(
            BackSyncData { current, high, low },
            back_sync_mode,
            self.storage_mode,
        );

        if !back_sync_process.is_finished(&self.controller) {
            back_sync_process.save(&self.database)?;
        }

        self.back_sync = Some(back_sync_process);

        if self.is_forward_synced {
            self.sync_direction = SyncDirection::Back;
            self.set_back_synced(false);
        }

        self.request_blobs_and_blocks_if_ready();

        Ok(())
    }

    fn request_needed_blob_sidecars(
        &mut self,
        identifiers: Vec<BlobIdentifier>,
        slot: Slot,
        peer_id: Option<PeerId>,
    ) -> Result<()> {
        let blob_serve_slot = misc::blob_serve_range_slot::<P>(
            self.controller.chain_config(),
            self.controller.slot(),
            self.storage_mode,
        );

        if slot < blob_serve_slot {
            debug_with_peers!(
                "Ignoring needed blob sidecar request: slot: {slot} < blob_serve_slot: {blob_serve_slot}"
            );
            return Ok(());
        }

        let identifiers = identifiers
            .into_iter()
            .filter(|blob_identifier| {
                !self.received_blob_sidecars.contains_sync(blob_identifier)
                    && !self.controller.contains_block(blob_identifier.block_root)
                    && self
                        .sync_manager
                        .ready_to_request_blob_by_root(blob_identifier, peer_id)
            })
            .collect::<Vec<_>>();

        if identifiers.is_empty() {
            debug_with_peers!(
                "cannot request BlobSidecarsByRoot: all requested blob sidecars have been received",
            );

            return Ok(());
        }

        let request_id = self.request_id()?;
        let peer_id = self.ensure_peer_connected(peer_id);

        let Some(peer_id) = peer_id.or_else(|| self.sync_manager.random_peer(false)) else {
            return Ok(());
        };

        let blob_ids = self
            .sync_manager
            .add_blobs_request_by_root(identifiers, peer_id);

        if !blob_ids.is_empty() {
            SyncToP2p::RequestBlobsByRoot(request_id, peer_id, blob_ids).send(&self.sync_to_p2p_tx);
        }

        Ok(())
    }

    fn request_needed_block(&mut self, block_root: H256, peer_id: Option<PeerId>) -> Result<()> {
        if !self.is_forward_synced {
            return Ok(());
        }

        if !self
            .sync_manager
            .ready_to_request_block_by_root(block_root, peer_id)
        {
            return Ok(());
        }

        if self.received_block_roots.contains_key(&block_root) {
            debug_with_peers!(
                "cannot request BeaconBlocksByRoot: requested block has been received:\
                 {block_root:?}"
            );

            return Ok(());
        }

        let request_id = self.request_id()?;
        let peer_id = self.ensure_peer_connected(peer_id);

        let Some(peer_id) = peer_id.or_else(|| self.sync_manager.random_peer(false)) else {
            return Ok(());
        };

        if self
            .sync_manager
            .add_block_request_by_root(block_root, peer_id)
        {
            SyncToP2p::RequestBlockByRoot(request_id, peer_id, block_root)
                .send(&self.sync_to_p2p_tx);
        }

        Ok(())
    }

    fn request_needed_execution_payload_envelope(
        &mut self,
        block_root: H256,
        peer_id: Option<PeerId>,
    ) -> Result<()> {
        if !self.is_forward_synced {
            return Ok(());
        }

        if !self
            .sync_manager
            .ready_to_request_execution_payload_envelope_by_root(block_root, peer_id)
        {
            return Ok(());
        }

        if self
            .received_envelopes
            .keys()
            .any(|identifier| identifier.beacon_block_root == block_root)
        {
            debug_with_peers!(
                "cannot request ExecutionPayloadEnvelopesByRoot: envelope for block has been \
                 received: {block_root:?}"
            );

            return Ok(());
        }

        let request_id = self.request_id()?;
        let peer_id = self.ensure_peer_connected(peer_id);

        let Some(peer_id) = peer_id.or_else(|| self.sync_manager.random_peer(false)) else {
            return Ok(());
        };

        if self
            .sync_manager
            .add_execution_payload_envelope_request_by_root(request_id, block_root, peer_id)
        {
            SyncToP2p::RequestExecutionPayloadEnvelopesByRoot(
                request_id,
                peer_id,
                vec![block_root],
            )
            .send(&self.sync_to_p2p_tx);
        }

        Ok(())
    }

    fn check_execution_payload_envelope_response(
        &mut self,
        block_root: H256,
        peer_id: PeerId,
        request_id: AppRequestId,
    ) -> bool {
        let Some(requested_block_root) = self
            .sync_manager
            .take_execution_payload_envelope_request_by_root(request_id)
        else {
            // The request may have been forgotten, so the peer is not necessarily at fault.
            debug_with_peers!(
                "ignoring execution payload envelope for unknown request \
                 (block_root: {block_root:?}, peer_id: {peer_id}, request_id: {request_id:?})"
            );

            return false;
        };

        if block_root == requested_block_root {
            return true;
        }

        debug_with_peers!(
            "ignoring unrequested execution payload envelope \
             (block_root: {block_root:?}, requested: {requested_block_root:?}, \
             peer_id: {peer_id}, request_id: {request_id:?})"
        );

        SyncToP2p::ReportPeer(
            peer_id,
            PeerAction::LowToleranceError,
            ReportSource::SyncService,
            PeerReportReason::UnrequestedExecutionPayloadEnvelope,
        )
        .send(&self.sync_to_p2p_tx);

        false
    }

    async fn request_needed_data_columns(
        &mut self,
        data_columns_by_root: DataColumnsByRootIdentifier<P>,
        slot: Slot,
    ) -> Result<()> {
        let data_column_serve_range_slot = misc::data_column_serve_range_slot::<P>(
            self.controller.chain_config(),
            self.controller.slot(),
            self.storage_mode,
        );

        if slot < data_column_serve_range_slot {
            debug_with_peers!(
                "Ignoring needed data column sidecar request: slot: {slot} < data_column_serve_range_slot: {data_column_serve_range_slot}"
            );
            return Ok(());
        }

        let DataColumnsByRootIdentifier {
            block_root,
            columns: indices,
        } = data_columns_by_root;

        if self
            .controller
            .contains_block_and_data_available(block_root)
        {
            debug_with_peers!("data is already available for block {block_root:?}");
            return Ok(());
        }

        let mut missing_indices = futures::stream::iter(indices)
            .filter(|index| {
                let index = *index;
                let received_data_column_sidecars = self.received_data_column_sidecars.clone_arc();

                async move {
                    let identifier = DataColumnIdentifier { block_root, index };

                    !received_data_column_sidecars
                        .contains_async(&identifier)
                        .await
                }
            })
            .collect::<HashSet<_>>()
            .await;

        missing_indices.retain(|index| {
            let identifier = DataColumnIdentifier {
                block_root,
                index: *index,
            };

            self.sync_manager
                .ready_to_request_data_column_by_root(&identifier, None)
        });

        if missing_indices.is_empty() {
            debug_with_peers!(
                "cannot request DataColumnSidecarsByRoot: all requested data column sidecars have been received",
            );

            return Ok(());
        }

        let mut peers_to_request = self.sync_manager.find_available_custodial_peers();
        let peer_custody_columns_mapping = match self.sync_manager.map_peer_custody_columns(
            missing_indices,
            slot,
            &mut peers_to_request,
        ) {
            Ok(mapping) => mapping,
            Err(error) => {
                debug_with_peers!("request_needed_data_columns: {error:?}");
                return Ok(());
            }
        };

        for (peer_id, column_indices) in peer_custody_columns_mapping {
            let request_id = self.request_id()?;

            let data_columns_by_root = DataColumnsByRootIdentifier {
                block_root,
                columns: ContiguousList::try_from_iter(column_indices)
                    .expect("column indices must not be more than NUMBER_OF_COLUMNS"),
            };

            if let Some(data_columns_by_root) = self
                .sync_manager
                .add_data_columns_request_by_root(data_columns_by_root, peer_id)
            {
                debug_with_peers!(
                    "add data column request by root (data_columns_by_root: {data_columns_by_root:?}, peer_id: {peer_id})"
                );

                SyncToP2p::RequestDataColumnsByRoot(
                    request_id,
                    peer_id,
                    vec![data_columns_by_root],
                )
                .send(&self.sync_to_p2p_tx);
            }
        }

        Ok(())
    }

    async fn batch_request_missing_data_columns(&mut self) -> Result<()> {
        let snapshot = self.controller.snapshot();
        let head_slot = snapshot.head_slot();
        let earliest_data_unavailable_slot = snapshot.earliest_data_unavailable_slot();

        let Some(missing_column_indices_by_root) = self
            .sync_manager
            .missing_column_indices_by_root(
                snapshot.sampling_columns(),
                head_slot,
                earliest_data_unavailable_slot,
            )
            .await
        else {
            return Ok(());
        };

        let missing_column_by_indices = missing_column_indices_by_root
            .into_iter()
            .filter(|(block_root, _)| {
                !self
                    .controller
                    .contains_block_and_data_available(*block_root)
            })
            .fold(HashMap::new(), |mut acc, (block_root, indices)| {
                for index in indices {
                    acc.entry(index)
                        .or_insert_with(HashSet::new)
                        .insert(block_root);
                }
                acc
            });

        // Early return if no missing columns
        if missing_column_by_indices.is_empty() {
            return Ok(());
        }

        // Find the best peer coverage for these missing columns
        let missing_column_indices = missing_column_by_indices.keys().copied().collect();
        let mut peers_to_request = self.sync_manager.find_available_custodial_peers();
        let peer_custody_columns_mapping = match self.sync_manager.map_peer_custody_columns(
            missing_column_indices,
            head_slot,
            &mut peers_to_request,
        ) {
            Ok(mapping) => mapping,
            Err(error) => {
                debug_with_peers!("batch_request_missing_data_columns: {error:?}");
                return Ok(());
            }
        };

        for (peer_id, column_indices) in peer_custody_columns_mapping {
            let request_id = self.request_id()?;

            let mut column_indices_by_root = HashMap::new();
            for index in column_indices {
                if let Some(block_roots) = missing_column_by_indices.get(&index) {
                    for block_root in block_roots {
                        column_indices_by_root
                            .entry(*block_root)
                            .or_insert_with(Vec::new)
                            .push(index);
                    }
                }
            }

            let by_roots_request = column_indices_by_root
                .into_iter()
                .filter_map(|(block_root, column_indices)| {
                    let data_columns_by_root = DataColumnsByRootIdentifier {
                        block_root,
                        columns: ContiguousList::try_from(column_indices)
                            .expect("column indices must not be more than NUMBER_OF_COLUMNS"),
                    };

                    self.sync_manager
                        .add_data_columns_request_by_root(data_columns_by_root, peer_id)
                })
                .collect::<Vec<_>>();

            if !by_roots_request.is_empty() {
                debug_with_peers!(
                    "sending batched DataColumnsByRoot request to {peer_id}: {} blocks, {} total columns",
                    by_roots_request.len(),
                    by_roots_request
                        .iter()
                        .map(|r| r.columns.len())
                        .sum::<usize>()
                );

                SyncToP2p::RequestDataColumnsByRoot(request_id, peer_id, by_roots_request)
                    .send(&self.sync_to_p2p_tx);
            }
        }

        Ok(())
    }

    fn ensure_peer_connected(&self, peer_id: Option<PeerId>) -> Option<PeerId> {
        peer_id
            .filter(|peer_id| self.network_globals.is_peer_connected(peer_id))
            .or_else(|| {
                if let Some(peer_id) = peer_id {
                    debug_with_peers!(
                        "Peer {peer_id:?} is no longer connected, will find a new peer"
                    );
                }

                None
            })
    }

    fn request_peer_status(&mut self, peer_id: PeerId) -> Result<()> {
        SyncToP2p::RequestPeerStatus(self.request_id()?, peer_id).send(&self.sync_to_p2p_tx);
        Ok(())
    }

    fn request_id(&mut self) -> Result<AppRequestId> {
        let request_id = self.next_request_id;
        self.next_request_id = self.next_request_id.checked_add(1).ok_or(Error)?;
        Ok(AppRequestId::Application(request_id))
    }

    fn set_back_synced(&mut self, is_back_synced: bool) {
        debug_with_peers!("set back-synced: {is_back_synced}");

        let was_back_synced = self.is_back_synced;
        self.is_back_synced = is_back_synced;

        if was_back_synced != is_back_synced && is_back_synced {
            info_with_peers!("back-sync completed");

            self.sync_manager.cache_clear();
            self.sync_direction = SyncDirection::Forward;
        }
    }

    async fn set_forward_synced(&mut self, is_forward_synced: bool) {
        debug_with_peers!("set forward synced: {is_forward_synced}");

        let was_forward_synced = self.is_forward_synced;
        self.is_forward_synced = is_forward_synced;

        if was_forward_synced && !is_forward_synced {
            // Stop back-sync and sync forward.
            if self.sync_direction == SyncDirection::Back {
                self.sync_direction = SyncDirection::Forward;
                self.sync_manager.cache_clear();
                self.request_blobs_and_blocks_if_ready();
            }
        }

        if !was_forward_synced && is_forward_synced {
            SyncToP2p::SubscribeToCoreTopics.send(&self.sync_to_p2p_tx);

            if self.back_sync.is_some() {
                self.received_block_roots = HashMap::new();
                self.received_blob_sidecars.clear_async().await;
                self.received_data_column_sidecars.clear_async().await;
                self.received_envelopes = HashMap::new();
                self.sync_direction = SyncDirection::Back;
                self.sync_manager.cache_clear();
                self.request_blobs_and_blocks_if_ready();
            }

            if let Some(validator_statistics) = self.validator_statistics.as_ref() {
                validator_statistics
                    .set_tracking_start(misc::compute_epoch_at_slot::<P>(self.controller.slot()));
            }
        }

        if was_forward_synced != is_forward_synced {
            SyncToApi::SyncStatus(is_forward_synced).send(&self.sync_to_api_tx);

            if let Some(sync_to_metrics_tx) = self.sync_to_metrics_tx.as_ref() {
                SyncToMetrics::SyncStatus(is_forward_synced).send(sync_to_metrics_tx);
            }
        }
    }

    fn register_new_received_block(
        &mut self,
        block_root: H256,
        signature: SignatureBytes,
        slot: Slot,
    ) -> bool {
        register_new_received_block(&mut self.received_block_roots, block_root, signature, slot)
    }

    async fn register_new_received_blob_sidecar(
        &self,
        blob_identifier: BlobIdentifier,
        slot: Slot,
    ) -> bool {
        self.received_blob_sidecars
            .upsert_async(blob_identifier, slot)
            .await
            .is_none()
    }

    async fn register_new_received_data_column_sidecar(
        &self,
        data_column_identifier: DataColumnIdentifier,
        slot: Slot,
    ) -> bool {
        self.received_data_column_sidecars
            .upsert_async(data_column_identifier, slot)
            .await
            .is_none()
    }

    fn register_new_received_envelope(
        &mut self,
        payload_envelope_identifier: PayloadEnvelopeIdentifier,
        slot: Slot,
    ) -> bool {
        self.received_envelopes
            .insert(payload_envelope_identifier, slot)
            .is_none()
    }

    fn track_collection_metrics(&self) {
        if let Some(metrics) = self.metrics.as_ref() {
            let type_name = tynm::type_name::<Self>();

            metrics.set_collection_length(
                module_path!(),
                &type_name,
                "received_blob_sidecars",
                self.received_blob_sidecars.len(),
            );

            metrics.set_collection_length(
                module_path!(),
                &type_name,
                "received_block_roots",
                self.received_block_roots.len(),
            );

            metrics.set_collection_length(
                module_path!(),
                &type_name,
                "received_data_column_sidecars",
                self.received_data_column_sidecars.len(),
            );

            metrics.set_collection_length(
                module_path!(),
                &type_name,
                "received_envelopes",
                self.received_envelopes.len(),
            );
        }
    }
}

fn get_latest_finalized_back_sync_checkpoint(
    database: &Database,
) -> Result<Option<SyncCheckpoint>> {
    fork_choice_control::get(database, LATEST_FINALIZED_BACK_SYNC_CHECKPOINT_KEY)
}

fn save_latest_finalized_back_sync_checkpoint(
    database: &Database,
    checkpoint: SyncCheckpoint,
) -> Result<()> {
    fork_choice_control::save(
        database,
        LATEST_FINALIZED_BACK_SYNC_CHECKPOINT_KEY,
        checkpoint,
    )
}

pub fn print_sync_database_info(database: &Database) -> Result<()> {
    info!("sync database info:");
    info!(
        "latest finalized back-sync checkpoint: {:#?}",
        get_latest_finalized_back_sync_checkpoint(database)?,
    );

    let results = database.iterator_descending(..=BackSyncDataBySlot(Slot::MAX).to_string())?;

    for result in results {
        let (key_bytes, value_bytes) = result?;

        if !BackSyncDataBySlot::has_prefix(&key_bytes) {
            break;
        }

        info!(
            "{} : {:#?}",
            String::from_utf8_lossy(&key_bytes),
            BackSyncData::from_ssz_default(value_bytes)?,
        );
    }

    Ok(())
}

// Copies with other signatures are forwarded to fork choice while the first copy is validated.
// A copy whose signature fails makes sync forget the root, so a few copies are enough,
// and the cap keeps a flood of forged copies from growing the list.
const MAX_SIGNATURES_PER_BLOCK_ROOT: usize = 4;

// Signatures of the copies received for one block root.
struct ReceivedBlock {
    slot: Slot,
    signatures: Vec<SignatureBytes>,
}

// A block root does not cover the signature.
// A copy with another signature is a different message and must be validated on its own.
// Dropping it would let a copy with an invalid signature hide the genuine block
// until the copy fails validation.
fn register_new_received_block(
    received_block_roots: &mut HashMap<H256, ReceivedBlock>,
    block_root: H256,
    signature: SignatureBytes,
    slot: Slot,
) -> bool {
    let received_block = received_block_roots
        .entry(block_root)
        .or_insert_with(|| ReceivedBlock {
            slot,
            signatures: vec![],
        });

    if received_block.signatures.contains(&signature)
        || received_block.signatures.len() >= MAX_SIGNATURES_PER_BLOCK_ROOT
    {
        return false;
    }

    received_block.signatures.push(signature);

    true
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use bls::SignatureBytes;
    use types::phase0::primitives::H256;

    use super::register_new_received_block;

    #[test]
    fn copy_with_another_signature_is_new() {
        let mut received_block_roots = HashMap::new();

        let block_root = H256::repeat_byte(1);
        let invalid_signature = SignatureBytes::zero();
        let valid_signature = SignatureBytes::repeat_byte(1);

        let mut register = |signature| {
            register_new_received_block(&mut received_block_roots, block_root, signature, 1)
        };

        assert!(register(invalid_signature));
        assert!(register(valid_signature));
        assert!(!register(invalid_signature));
        assert!(!register(valid_signature));
    }

    #[test]
    fn copies_of_one_root_are_capped() {
        let mut received_block_roots = HashMap::new();
        let block_root = H256::repeat_byte(1);

        let mut register = |byte| {
            register_new_received_block(
                &mut received_block_roots,
                block_root,
                SignatureBytes::repeat_byte(byte),
                1,
            )
        };

        for byte in 1..=4 {
            assert!(register(byte));
        }

        assert!(!register(5));
    }
}
