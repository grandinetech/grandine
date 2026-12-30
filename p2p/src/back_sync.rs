use core::sync::atomic::AtomicBool;
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    sync::Arc,
    thread::Builder,
};

use anyhow::{Context as _, Error as AnyhowError, Result, bail, ensure};
use database::{Database, PrefixableKey};
use derive_more::Display;
use eth1_api::RealController;
use eth2_libp2p::PeerId;
use fork_choice_control::StoredBlock;
use fork_choice_store::{
    BlobSidecarAction, BlobSidecarOrigin, DataColumnSidecarAction, DataColumnSidecarOrigin,
    PayloadPresence,
};
use futures::channel::mpsc::UnboundedSender;
use genesis::AnchorCheckpointProvider;
use helper_functions::misc;
use itertools::Itertools as _;
use logging::{debug_with_peers, info_with_peers, warn_with_peers};
use ssz::{Ssz, SszHash as _, SszReadDefault as _, SszWrite as _};
use std_ext::ArcExt as _;
use thiserror::Error;
use types::{
    combined::{DataColumnSidecar, SignedBeaconBlock},
    config::Config,
    deneb::{
        containers::{BlobIdentifier, BlobSidecar},
        primitives::BlobIndex,
    },
    fulu::{containers::DataColumnIdentifier, primitives::ColumnIndex},
    gloas::containers::SignedExecutionPayloadEnvelope,
    nonstandard::{PayloadStatus, Phase, StorageMode, WithStatus},
    phase0::{
        consts::GENESIS_SLOT,
        primitives::{H256, Slot},
    },
    preset::Preset,
    traits::{self, BeaconBlock, BeaconState as _, SignedBeaconBlock as _},
};
use wincode::{SchemaRead, SchemaWrite};

use crate::{
    messages::ArchiverToSync,
    sync_manager::{SyncBatch, SyncTarget},
};

#[derive(Debug)]
pub struct BackSync<P: Preset> {
    batch: Batch<P>,
    data: Data,
    archiving: bool,
    sync_mode: SyncMode,
    storage_mode: StorageMode,
}

impl<P: Preset> BackSync<P> {
    pub fn load(database: &Database, storage_mode: StorageMode) -> Result<Option<Self>> {
        let data = Data::find(database)?;

        debug_with_peers!("loaded back-sync: {data:?}");

        let Some(data) = data else {
            return Ok(None);
        };

        let sync_mode = SyncMode::load(database, data.low.slot)?;

        info_with_peers!(
            "starting {} from {} to {} slot",
            sync_mode.name(),
            data.current.slot,
            data.low.slot
        );

        Ok(Some(Self::new(data, sync_mode, storage_mode)))
    }

    pub fn new(data: Data, sync_mode: SyncMode, storage_mode: StorageMode) -> Self {
        Self {
            data,
            batch: Batch::default(),
            archiving: false,
            sync_mode,
            storage_mode,
        }
    }

    pub const fn data(&self) -> Data {
        self.data
    }

    pub const fn current_slot(&self) -> Slot {
        self.data.current.slot
    }

    pub const fn high_slot(&self) -> Slot {
        self.data.high.slot
    }

    pub const fn low_slot(&self) -> Slot {
        self.data.low.slot
    }

    pub fn low_slot_with_parent(&self) -> Slot {
        self.data.low.slot.checked_sub(1).unwrap_or(GENESIS_SLOT)
    }

    pub fn is_finished(&self, controller: &RealController<P>) -> bool {
        self.data.is_finished()
            || match self.sync_mode() {
                SyncMode::Default => {
                    !self.storage_mode.is_archive()
                        && self.data.current.slot
                            <= misc::block_serve_range_slot::<P>(
                                controller.chain_config(),
                                controller.slot(),
                            )
                }
                SyncMode::DataColumnsOnly { .. } => {
                    self.data.current.slot
                        <= misc::data_column_serve_range_slot::<P>(
                            controller.chain_config(),
                            controller.slot(),
                            self.storage_mode,
                        )
                }
            }
    }

    pub fn remove(&self, database: &Database) -> Result<()> {
        self.sync_mode.remove(database, self.data.low.slot)?;
        self.data.remove(database)
    }

    pub fn reset_batch(&mut self) {
        self.batch = Batch::default();
    }

    pub fn record_request(&mut self, batch: SyncBatch<P>) {
        self.batch.requests.push(batch);
    }

    // Invalid data is blamed on the peer that sent it, missing data on the last peer asked for it.
    pub fn peer_to_blame(&self, error: &AnyhowError) -> Option<PeerId> {
        match error.downcast_ref::<Error<P>>()? {
            Error::DataColumnInvalid {
                block_root, index, ..
            }
            | Error::DataColumnNotAccepted {
                block_root, index, ..
            } => self
                .batch
                .data_column_sidecars
                .get(&DataColumnIdentifier {
                    block_root: *block_root,
                    index: *index,
                })
                .map(|(_, peer_id)| *peer_id),
            Error::ExecutionPayloadEnvelopeInvalid { block_root, .. } => self
                .batch
                .execution_payload_envelopes
                .get(block_root)
                .map(|(_, peer_id)| *peer_id),
            Error::DataColumnMissing { slot, index, .. } => {
                self.last_peer_asked(SyncTarget::DataColumnSidecar, *slot, Some(*index))
            }
            Error::ExecutionPayloadEnvelopeMissing { slot, .. } => {
                self.last_peer_asked(SyncTarget::ExecutionPayloadEnvelope, *slot, None)
            }
            _ => None,
        }
    }

    fn last_peer_asked(
        &self,
        target: SyncTarget,
        slot: Slot,
        index: Option<ColumnIndex>,
    ) -> Option<PeerId> {
        self.batch
            .requests
            .iter()
            .rev()
            .find(|request| {
                request.covers(target, slot)
                    && index.is_none_or(|index| {
                        request
                            .data_columns
                            .as_ref()
                            .is_some_and(|columns| columns.contains(&index))
                    })
            })
            .map(|request| request.peer_id)
    }

    pub fn push_blob_sidecar(
        &mut self,
        controller: &RealController<P>,
        blob_sidecar: Arc<BlobSidecar<P>>,
    ) {
        let slot = blob_sidecar.signed_block_header.message.slot;

        if slot <= self.high_slot() && !self.is_finished(controller) {
            self.batch.push_blob_sidecar(blob_sidecar);
        } else {
            let blob_identifier: BlobIdentifier = blob_sidecar.as_ref().into();
            debug_with_peers!("ignoring blob sidecar: {blob_identifier:?}, slot: {slot}");
        }
    }

    pub fn push_block(&mut self, controller: &RealController<P>, block: Arc<SignedBeaconBlock<P>>) {
        let slot = block.message().slot();

        if slot <= self.high_slot() && !self.is_finished(controller) {
            self.batch.push_block(block);
        } else {
            debug_with_peers!("ignoring block: {slot}");
        }
    }

    pub fn push_data_column_sidecar(
        &mut self,
        controller: &RealController<P>,
        data_column_sidecar: Arc<DataColumnSidecar<P>>,
        peer_id: PeerId,
    ) {
        let slot = data_column_sidecar.slot();

        if slot <= self.high_slot() && !self.is_finished(controller) {
            self.batch
                .push_data_column_sidecar(data_column_sidecar, peer_id);
        } else {
            let data_column_id: DataColumnIdentifier = data_column_sidecar.as_ref().into();
            debug_with_peers!("ignoring data column sidecar: {data_column_id:?}, slot: {slot}");
        }
    }

    pub fn push_execution_payload_envelope(
        &mut self,
        controller: &RealController<P>,
        envelope: Arc<SignedExecutionPayloadEnvelope<P>>,
        peer_id: PeerId,
    ) {
        let slot = envelope.slot();

        if slot <= self.high_slot() && !self.is_finished(controller) {
            self.batch
                .push_execution_payload_envelope(envelope, peer_id);
        } else {
            let block_root = envelope.block_root();
            debug_with_peers!(
                "ignoring execution payload envelope: block_root {block_root:?}, slot: {slot}"
            );
        }
    }

    pub fn save(&self, database: &Database) -> Result<()> {
        self.sync_mode.save(database, self.data.low.slot)?;
        self.data.save(database)
    }

    pub const fn sync_mode(&self) -> &SyncMode {
        &self.sync_mode
    }

    pub fn try_to_spawn_state_archiver(
        &mut self,
        controller: RealController<P>,
        anchor_checkpoint_provider: AnchorCheckpointProvider<P>,
        is_exiting: Arc<AtomicBool>,
        sync_tx: UnboundedSender<ArchiverToSync>,
    ) -> Result<()> {
        if !self.is_finished(&controller) {
            debug_with_peers!("not spawning state archiver: back-sync not yet finished");
            return Ok(());
        }

        if self.archiving {
            debug_with_peers!("not spawning state archiver: state archiver already started");
            return Ok(());
        }

        let start_slot = self.low_slot();
        let end_slot = self.high_slot();

        Builder::new()
            .name("state-archiver".to_owned())
            .spawn(move || {
                info_with_peers!("archiving back-synced states from {start_slot} to {end_slot}");

                match controller.archive_back_sync_states(
                    start_slot,
                    end_slot,
                    &anchor_checkpoint_provider,
                    &is_exiting,
                ) {
                    Ok(()) => {
                        info_with_peers!("back-sync state archiver thread finished successfully")
                    }
                    Err(error) => {
                        warn_with_peers!("unable to archive back back-sync states: {error:?}")
                    }
                }

                ArchiverToSync::BackSyncStatesArchived.send(&sync_tx);
            })?;

        self.archiving = true;

        Ok(())
    }

    pub fn verify_blocks(
        &mut self,
        config: &Config,
        database: &Database,
        controller: &RealController<P>,
    ) -> Result<()> {
        let last_block_checkpoint = self.data.current;

        let (checkpoint, blocks, blob_sidecars, data_column_sidecars, execution_payload_envelopes) =
            match &self.sync_mode {
                SyncMode::Default => self.batch.verify_from_checkpoint(
                    config,
                    controller,
                    last_block_checkpoint,
                    self.storage_mode,
                )?,
                SyncMode::DataColumnsOnly { column_indices, .. } => {
                    self.batch.verify_extra_data_columns_from_checkpoint(
                        config,
                        controller,
                        last_block_checkpoint,
                        column_indices,
                        self.low_slot(),
                        self.storage_mode,
                    )?
                }
            };

        info_with_peers!("back-synced to {} slot", checkpoint.slot);

        if self.sync_mode.validate_checkpoint_slot() && checkpoint.slot == self.low_slot() {
            let expected = self.data.low;
            let actual = checkpoint;

            if !expected.block_root.is_zero() {
                ensure!(
                    actual == expected,
                    Error::FinalCheckpointMismatch::<P> { expected, actual },
                );
            }
        }

        // Store back-synced blocks in fork choice db.
        controller.store_back_sync_blocks(blocks)?;
        controller.store_back_sync_blob_sidecars(blob_sidecars)?;
        controller.store_back_sync_data_column_sidecars(data_column_sidecars)?;
        controller.store_back_sync_execution_payload_envelopes(execution_payload_envelopes)?;

        // Update back-sync progress in sync database.
        self.data.current = checkpoint;
        self.save(database)?;

        debug_with_peers!("back-sync batch saved {checkpoint:?}");

        Ok(())
    }
}

#[derive(Default, Debug)]
struct Batch<P: Preset> {
    blocks: BTreeMap<Slot, Arc<SignedBeaconBlock<P>>>,
    blob_sidecars: HashMap<BlobIdentifier, Arc<BlobSidecar<P>>>,
    data_column_sidecars: HashMap<DataColumnIdentifier, (Arc<DataColumnSidecar<P>>, PeerId)>,
    execution_payload_envelopes: HashMap<H256, (Arc<SignedExecutionPayloadEnvelope<P>>, PeerId)>,
    requests: Vec<SyncBatch<P>>,
}

impl<P: Preset> Batch<P> {
    fn push_blob_sidecar(&mut self, blob_sidecar: Arc<BlobSidecar<P>>) {
        self.blob_sidecars
            .insert(blob_sidecar.as_ref().into(), blob_sidecar);
    }

    fn push_block(&mut self, block: Arc<SignedBeaconBlock<P>>) {
        self.blocks.insert(block.message().slot(), block);
    }

    fn push_data_column_sidecar(
        &mut self,
        data_column_sidecar: Arc<DataColumnSidecar<P>>,
        peer_id: PeerId,
    ) {
        self.data_column_sidecars.insert(
            data_column_sidecar.as_ref().into(),
            (data_column_sidecar, peer_id),
        );
    }

    fn push_execution_payload_envelope(
        &mut self,
        envelope: Arc<SignedExecutionPayloadEnvelope<P>>,
        peer_id: PeerId,
    ) {
        self.execution_payload_envelopes
            .insert(envelope.block_root(), (envelope, peer_id));
    }

    pub fn valid_blob_sidecars_for(
        &self,
        config: &Config,
        controller: &RealController<P>,
        block: &impl traits::SignedBeaconBlock<P>,
        parent: &impl traits::SignedBeaconBlock<P>,
        storage_mode: StorageMode,
    ) -> Result<Vec<Arc<BlobSidecar<P>>>> {
        let block = block.message();

        let Some(body) = block.body().with_blob_kzg_commitments() else {
            return Ok(vec![]);
        };

        let head_state = controller.head_state().value;
        let block_root = block.hash_tree_root();
        let slot = block.slot();
        let head_slot = head_state.slot();

        if slot < misc::blob_serve_range_slot::<P>(config, head_slot, storage_mode) {
            return Ok(vec![]);
        }

        body.blob_kzg_commitments()
            .into_iter()
            .zip(0..)
            .map(|(_block_commitment, index)| {
                let Some(blob_sidecar) = self
                    .blob_sidecars
                    .get(&BlobIdentifier { block_root, index })
                else {
                    bail!(Error::BlobMissing::<P> {
                        block_root,
                        slot,
                        index,
                    })
                };

                let action = tokio::task::block_in_place(|| {
                    controller.validate_blob_sidecar_with_state(
                        blob_sidecar.clone_arc(),
                        true,
                        &BlobSidecarOrigin::BackSync,
                        || Some((parent.message().slot(), PayloadStatus::Optimistic)),
                        || Some(head_state.clone_arc()),
                    )
                })?;

                if !action.accepted() {
                    bail!(Error::BlobNotAccepted::<P> {
                        action,
                        block_root,
                        slot,
                        index
                    })
                }

                Ok(blob_sidecar.clone_arc())
            })
            .collect()
    }

    #[expect(clippy::too_many_arguments)]
    fn valid_data_column_sidecars_for(
        &self,
        config: &Config,
        controller: &RealController<P>,
        block: &impl traits::SignedBeaconBlock<P>,
        block_root: H256,
        parent_slot: Slot,
        storage_mode: StorageMode,
        validatable_columns: &HashSet<ColumnIndex>,
        validate_block_presence: bool,
    ) -> Result<Vec<Arc<DataColumnSidecar<P>>>> {
        let block = block.message();

        // `block.phase` has already been checked
        let Some(body) = block.body().with_blob_kzg_commitments() else {
            return Ok(vec![]);
        };

        if body.blob_kzg_commitments().len_usize() == 0 {
            return Ok(vec![]);
        }

        let head_state = controller.head_state().value;
        let slot = block.slot();
        let head_slot = head_state.slot();

        if slot < misc::data_column_serve_range_slot::<P>(config, head_slot, storage_mode) {
            return Ok(vec![]);
        }

        validatable_columns
            .iter()
            .copied()
            .map(|index| {
                let Some((data_column_sidear, _)) = self
                    .data_column_sidecars
                    .get(&DataColumnIdentifier { block_root, index })
                else {
                    bail!(Error::DataColumnMissing::<P> {
                        block_root,
                        slot,
                        index,
                    })
                };

                let action = tokio::task::block_in_place(|| {
                    controller.validate_data_column_sidecar_with_state(
                        data_column_sidear.clone_arc(),
                        true,
                        &DataColumnSidecarOrigin::BackSync,
                        validate_block_presence,
                        || Some(block),
                        || Some((parent_slot, PayloadStatus::Optimistic)),
                        || Some(head_state.clone_arc()),
                    )
                })
                .context(Error::DataColumnInvalid::<P> {
                    block_root,
                    slot,
                    index,
                })?;

                if !action.accepted() {
                    bail!(Error::DataColumnNotAccepted::<P> {
                        action,
                        block_root,
                        slot,
                        index
                    })
                }

                Ok(data_column_sidear.clone_arc())
            })
            .collect()
    }

    fn valid_execution_payload_envelopes_for(
        &self,
        config: &Config,
        controller: &RealController<P>,
        block: &Arc<SignedBeaconBlock<P>>,
        block_root: H256,
        payload_presence: Option<PayloadPresence>,
    ) -> Result<Option<Arc<SignedExecutionPayloadEnvelope<P>>>> {
        let slot = block.message().slot();

        // Only process envelopes for Gloas phase
        if config.phase_at_slot::<P>(slot) < Phase::Gloas {
            return Ok(None);
        }

        let envelope = self
            .execution_payload_envelopes
            .get(&block_root)
            .map(|(envelope, _)| envelope);

        let envelope = match (payload_presence, envelope) {
            (Some(PayloadPresence::Full), Some(envelope)) => envelope,
            (Some(PayloadPresence::Full), None) => {
                bail!(Error::ExecutionPayloadEnvelopeMissing::<P> { block_root, slot })
            }
            // Nothing requests finalized envelopes again, so this leaves a gap in the history.
            // Failing the batch instead would request the same range again and again.
            (None, Some(_)) => {
                warn_with_peers!(
                    "dropping back-synced execution payload envelope without the next block \
                     (block_root: {block_root:?}, slot: {slot})",
                );

                return Ok(None);
            }
            _ => return Ok(None),
        };

        controller
            .validate_back_synced_execution_payload_envelope(
                envelope,
                block,
                &controller.head_state().value,
            )
            .context(Error::ExecutionPayloadEnvelopeInvalid::<P> { block_root, slot })?;

        debug_with_peers!(
            "validated execution payload envelope for back sync (block_root: {:?}, slot: {})",
            block_root,
            slot,
        );

        Ok(Some(envelope.clone_arc()))
    }

    #[expect(clippy::type_complexity)]
    fn verify_from_checkpoint(
        &self,
        config: &Config,
        controller: &RealController<P>,
        mut checkpoint: SyncCheckpoint,
        storage_mode: StorageMode,
    ) -> Result<(
        SyncCheckpoint,
        Vec<Arc<SignedBeaconBlock<P>>>,
        Vec<Arc<BlobSidecar<P>>>,
        Vec<Arc<DataColumnSidecar<P>>>,
        Vec<Arc<SignedExecutionPayloadEnvelope<P>>>,
    )> {
        debug_with_peers!("verify back-sync batch from: {checkpoint:?}");

        let mut next_parent_root = checkpoint.parent_root;
        let mut verified_blob_sidecars = vec![];
        let mut verified_blocks = vec![];
        let mut verified_data_column_sidecars = vec![];
        let mut verified_execution_payload_envelopes = vec![];
        let head_state = controller.head_state().value();

        let mut child = controller
            .stored_block_by_root(checkpoint.block_root)?
            .map(WithStatus::value);

        let mut blocks = self
            .blocks
            .values()
            .rev()
            .skip_while(|block| block.message().slot() >= checkpoint.slot)
            .peekable();

        while let Some(block) = blocks.next() {
            let message = block.message();
            let actual = message.hash_tree_root();

            // `None` when the next block is unknown.
            let payload_presence = child
                .as_ref()
                .map(|child| PayloadPresence::of_parent(child.message(), message));

            if block.message().slot() == GENESIS_SLOT {
                // The genesis block has no signature to verify, but it must still be
                // the parent of the next block.
                // The final checkpoint validation does not cover it when the
                // back-sync terminus has no known block root.
                ensure!(
                    actual == next_parent_root,
                    Error::BlockRootMismatch::<P> {
                        actual,
                        expected: next_parent_root,
                        slot: message.slot(),
                    },
                );

                verified_blocks.push(block.clone_arc());
            } else if let Some(parent) = blocks.peek() {
                debug_with_peers!("back-sync batch block: {} {:?}", message.slot(), actual);

                ensure!(
                    actual == next_parent_root,
                    Error::BlockRootMismatch::<P> {
                        actual,
                        expected: next_parent_root,
                        slot: message.slot(),
                    },
                );

                if config
                    .phase_at_slot::<P>(block.message().slot())
                    .is_peerdas_activated()
                {
                    if has_data_columns(block, actual, payload_presence) {
                        let mut data_columns = self.valid_data_column_sidecars_for(
                            config,
                            controller,
                            block,
                            actual,
                            parent.message().slot(),
                            storage_mode,
                            &controller.sampling_columns(),
                            false,
                        )?;

                        verified_data_column_sidecars.append(&mut data_columns);
                    }
                } else {
                    let mut blobs = self.valid_blob_sidecars_for(
                        config,
                        controller,
                        block,
                        *parent,
                        storage_mode,
                    )?;

                    verified_blob_sidecars.append(&mut blobs);
                }

                // Validate execution payload envelopes for Gloas phase
                if let Some(envelope) = self.valid_execution_payload_envelopes_for(
                    config,
                    controller,
                    block,
                    actual,
                    payload_presence,
                )? {
                    verified_execution_payload_envelopes.push(envelope);
                }

                transition_functions::combined::verify_base_signature_with_head_state(
                    config,
                    controller.pubkey_cache(),
                    &head_state,
                    block,
                )?;

                verified_blocks.push(block.clone_arc());

                next_parent_root = message.parent_root();
                child = Some(StoredBlock::Full(block.clone_arc()));
            }
        }

        if let Some(earliest_block) = verified_blocks.last() {
            checkpoint = earliest_block.as_ref().into();
        }

        debug_with_peers!("next batch checkpoint: {checkpoint:?}");

        Ok((
            checkpoint,
            verified_blocks,
            verified_blob_sidecars,
            verified_data_column_sidecars,
            verified_execution_payload_envelopes,
        ))
    }

    #[expect(clippy::type_complexity)]
    fn verify_extra_data_columns_from_checkpoint(
        &self,
        config: &Config,
        controller: &RealController<P>,
        mut checkpoint: SyncCheckpoint,
        column_indices: &HashSet<ColumnIndex>,
        low_slot: Slot,
        storage_mode: StorageMode,
    ) -> Result<(
        SyncCheckpoint,
        Vec<Arc<SignedBeaconBlock<P>>>,
        Vec<Arc<BlobSidecar<P>>>,
        Vec<Arc<DataColumnSidecar<P>>>,
        Vec<Arc<SignedExecutionPayloadEnvelope<P>>>,
    )> {
        debug_with_peers!("verify back-sync batch from: {checkpoint:?}");

        let mut verified_data_column_sidecars = vec![];

        // Walk every stored block in the requested range, so a block without columns is not skipped.
        let Some(lowest_requested_slot) = self
            .requests
            .iter()
            .filter(|request| request.target == SyncTarget::DataColumnSidecar)
            .map(|request| request.start_slot)
            .min()
        else {
            return Ok((checkpoint, vec![], vec![], vec![], vec![]));
        };

        let lowest_slot = lowest_requested_slot.max(low_slot);

        let mut child = controller
            .stored_block_by_root(checkpoint.block_root)?
            .map(WithStatus::value);

        let mut next_block = controller
            .stored_block_by_root(checkpoint.parent_root)?
            .map(WithStatus::value);

        while let Some(block) = next_block {
            let block_root = block.message().hash_tree_root();
            let block_slot = block.message().slot();

            if block_slot < lowest_slot {
                break;
            }

            // Only the lowest stored block has no stored parent. It is the last block to walk.
            let parent = controller
                .stored_block_by_root(block.message().parent_root())?
                .map(WithStatus::value);

            let payload_presence = child
                .as_ref()
                .map(|child| PayloadPresence::of_parent(child.message(), block.message()));

            if config.phase_at_slot::<P>(block_slot).is_peerdas_activated()
                && has_data_columns(&block, block_root, payload_presence)
            {
                // Every custody column must be stored or received.
                let unreceived_ids = column_indices
                    .iter()
                    .map(|index| DataColumnIdentifier {
                        block_root,
                        index: *index,
                    })
                    .filter(|id| !self.data_column_sidecars.contains_key(id))
                    .collect_vec();

                let stored_columns = controller
                    .accepted_data_column_sidecars_by_ids(unreceived_ids.iter().copied())?
                    .into_iter()
                    .map(|data_column_sidecar| data_column_sidecar.index())
                    .collect::<HashSet<_>>();

                // A column nobody was asked for is left to the next round, which starts here.
                let requested_columns = self.requested_columns_at(block_slot);

                if unreceived_ids.iter().any(|id| {
                    !stored_columns.contains(&id.index) && !requested_columns.contains(&id.index)
                }) {
                    break;
                }

                let required_columns = column_indices
                    .difference(&stored_columns)
                    .copied()
                    .collect();

                // The parent only has to be older. The block was validated against it when stored.
                let parent_slot = parent.as_ref().map_or_else(
                    || block_slot.saturating_sub(1),
                    |parent| parent.message().slot(),
                );

                let mut data_columns = self.valid_data_column_sidecars_for(
                    config,
                    controller,
                    &block,
                    block_root,
                    parent_slot,
                    storage_mode,
                    &required_columns,
                    false,
                )?;

                verified_data_column_sidecars.append(&mut data_columns);
            }

            checkpoint = SyncCheckpoint {
                slot: block_slot,
                block_root,
                parent_root: block.message().parent_root(),
            };

            child = Some(block);
            next_block = parent;
        }

        debug_with_peers!("next batch checkpoint: {checkpoint:?}");

        Ok((
            checkpoint,
            vec![],
            vec![],
            verified_data_column_sidecars,
            vec![],
        ))
    }

    fn requested_columns_at(&self, slot: Slot) -> HashSet<ColumnIndex> {
        self.requests
            .iter()
            .filter(|request| request.covers(SyncTarget::DataColumnSidecar, slot))
            .filter_map(|request| request.data_columns.as_ref())
            .flat_map(|columns| columns.iter().copied())
            .collect()
    }
}

#[derive(Clone, Copy, Debug, Ssz)]
#[ssz(derive_hash = false)]
#[cfg_attr(test, derive(PartialEq, Eq))]
pub struct Data {
    pub current: SyncCheckpoint,
    pub high: SyncCheckpoint,
    pub low: SyncCheckpoint,
}

impl Data {
    const fn is_finished(&self) -> bool {
        self.current.slot <= self.low.slot
    }

    fn save(&self, database: &Database) -> Result<()> {
        database.put(self.db_key(), self.to_ssz()?)
    }

    fn remove(&self, database: &Database) -> Result<()> {
        database.delete(self.db_key())
    }

    fn find(database: &Database) -> Result<Option<Self>> {
        database
            .prev(BackSyncDataBySlot(Slot::MAX).to_string())?
            .filter(|(key_bytes, _)| key_bytes.starts_with(BackSyncDataBySlot::PREFIX.as_bytes()))
            .map(|(_, value_bytes)| Self::from_ssz_default(value_bytes))
            .transpose()
            .map_err(Into::into)
    }

    fn db_key(&self) -> String {
        BackSyncDataBySlot(self.low.slot).to_string()
    }
}

#[derive(Debug, SchemaWrite, SchemaRead)]
pub enum SyncMode {
    Default,
    DataColumnsOnly {
        column_indices: HashSet<ColumnIndex>,
        // Data column backfill resets earliest available slot, so this field is used to preserve
        // previous earliest available slot (either from previously finished back-sync or anchor block).
        // After data column backfill is finished, earliest available slot is restored to its previous value.
        previous_earliest_available_slot: Slot,
    },
}

impl SyncMode {
    fn name(&self) -> String {
        match self {
            Self::Default => "back-sync".into(),
            Self::DataColumnsOnly { column_indices, .. } => {
                format!("data column backfill (columns: {column_indices:?})")
            }
        }
    }

    fn save(&self, database: &Database, low_slot: Slot) -> Result<()> {
        // Due to backwards compatibility and simplicity, back sync without additional sync mode record
        // is treated as default back sync
        if self.is_default() {
            return Ok(());
        }

        database.put(Self::db_key(low_slot), wincode::serialize(&self)?)
    }

    fn remove(&self, database: &Database, low_slot: Slot) -> Result<()> {
        if self.is_default() {
            return Ok(());
        }

        database.delete(Self::db_key(low_slot))
    }

    fn load(database: &Database, low_slot: Slot) -> Result<Self> {
        database
            .get(Self::db_key(low_slot))?
            .as_deref()
            .map(wincode::deserialize)
            .unwrap_or(Ok(Self::Default))
            .map_err(Into::into)
    }

    fn db_key(low_slot: Slot) -> String {
        SyncModeBySlot(low_slot).to_string()
    }

    pub const fn is_default(&self) -> bool {
        matches!(self, Self::Default)
    }

    const fn validate_checkpoint_slot(&self) -> bool {
        match self {
            Self::Default => true,
            Self::DataColumnsOnly { .. } => false,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Ssz)]
#[cfg_attr(test, derive(Default))]
pub struct SyncCheckpoint {
    pub slot: Slot,
    pub block_root: H256,
    pub parent_root: H256,
}

impl<P: Preset> From<&SignedBeaconBlock<P>> for SyncCheckpoint {
    fn from(block: &SignedBeaconBlock<P>) -> Self {
        block.message().into()
    }
}

impl<P: Preset> From<&dyn BeaconBlock<P>> for SyncCheckpoint {
    fn from(message: &dyn BeaconBlock<P>) -> Self {
        Self {
            slot: message.slot(),
            block_root: message.hash_tree_root(),
            parent_root: message.parent_root(),
        }
    }
}

#[derive(Display)]
#[display("{}{_0:020}", Self::PREFIX)]
pub struct BackSyncDataBySlot(pub Slot);

impl PrefixableKey for BackSyncDataBySlot {
    const PREFIX: &'static str = "b";
}

#[derive(Display)]
#[display("{}{_0:020}", Self::PREFIX)]
pub struct SyncModeBySlot(pub Slot);

impl PrefixableKey for SyncModeBySlot {
    const PREFIX: &'static str = "m";
}

#[derive(Debug, Error)]
pub enum Error<P: Preset> {
    #[error("blob {index} for block {block_root:?} in slot {slot} not accepted: {action:?}")]
    BlobNotAccepted {
        action: BlobSidecarAction<P>,
        block_root: H256,
        slot: Slot,
        index: BlobIndex,
    },
    #[error("missing blob {index} for block {block_root:?} in slot {slot}")]
    BlobMissing {
        block_root: H256,
        slot: Slot,
        index: BlobIndex,
    },
    #[error(
        "invalid block batch: block root mismatch \
         (slot: {slot}, expected: {expected:?}, actual: {actual:?})"
    )]
    BlockRootMismatch {
        actual: H256,
        expected: H256,
        slot: Slot,
    },
    #[error("data column {index} for block {block_root:?} in slot {slot} not accepted: {action:?}")]
    DataColumnNotAccepted {
        action: DataColumnSidecarAction<P>,
        block_root: H256,
        slot: Slot,
        index: ColumnIndex,
    },
    #[error("invalid data column {index} for block {block_root:?} in slot {slot}")]
    DataColumnInvalid {
        block_root: H256,
        slot: Slot,
        index: ColumnIndex,
    },
    #[error("missing data column {index} for block {block_root:?} in slot {slot}")]
    DataColumnMissing {
        block_root: H256,
        slot: Slot,
        index: ColumnIndex,
    },
    #[error("invalid execution payload envelope for block {block_root:?} in slot {slot}")]
    ExecutionPayloadEnvelopeInvalid { block_root: H256, slot: Slot },
    #[error("missing execution payload envelope for block {block_root:?} in slot {slot}")]
    ExecutionPayloadEnvelopeMissing { block_root: H256, slot: Slot },
    #[error("final back-sync checkpoint mismatch (expected: {expected:?}, actual: {actual:?})")]
    FinalCheckpointMismatch {
        expected: SyncCheckpoint,
        actual: SyncCheckpoint,
    },
}

// The columns of a payload that the next block does not build on are not required,
// even if it was revealed late. Without the next block, they are skipped like the envelope.
fn has_data_columns<P: Preset>(
    block: &impl traits::SignedBeaconBlock<P>,
    block_root: H256,
    payload_presence: Option<PayloadPresence>,
) -> bool {
    let has_blobs = block
        .message()
        .body()
        .with_blob_kzg_commitments()
        .is_some_and(|body| body.blob_kzg_commitments().len_usize() > 0);

    if !has_blobs {
        return false;
    }

    if block.message().payload_bid().is_none() {
        return true;
    }

    match payload_presence {
        Some(payload_presence) => payload_presence.is_full(),
        None => {
            warn_with_peers!(
                "skipping back-synced data columns without the next block \
                 (block_root: {block_root:?}, slot: {})",
                block.message().slot(),
            );

            false
        }
    }
}

#[cfg(test)]
mod tests {
    use anyhow::anyhow;
    use database::Database;
    use ssz::ContiguousList;
    use types::preset::Minimal;

    use crate::block_sync_service::SyncDirection;

    use super::*;

    #[test]
    fn test_back_sync_data_find() -> Result<()> {
        let database = Database::in_memory();

        assert_eq!(None, Data::find(&database)?);

        build_sync_data(120, 0).save(&database)?;
        build_sync_data(30, 2).save(&database)?;
        build_sync_data(140, 0).save(&database)?;
        build_sync_data(200, 160).save(&database)?;

        let selected = Data::find(&database)?;

        assert_eq!(selected, Some(build_sync_data(200, 160)));

        Ok(())
    }

    #[test]
    fn test_back_sync_data_remove() -> Result<()> {
        let database = Database::in_memory();

        build_sync_data(120, 0).save(&database)?;

        let selected = Data::find(&database)?;

        assert_eq!(selected, Some(build_sync_data(120, 0)));

        selected
            .expect("back-sync data is saved earlier in the test")
            .remove(&database)?;

        assert_eq!(Data::find(&database)?, None);

        Ok(())
    }

    #[test]
    fn test_back_sync_blames_peer_asked_for_missing_data_column() {
        let asked = PeerId::random();
        let other = PeerId::random();
        let mut back_sync = build_back_sync();

        back_sync.record_request(build_request(
            other,
            SyncTarget::DataColumnSidecar,
            32,
            &[1],
        ));
        back_sync.record_request(build_request(
            other,
            SyncTarget::DataColumnSidecar,
            48,
            &[1],
        ));
        back_sync.record_request(build_request(
            asked,
            SyncTarget::DataColumnSidecar,
            48,
            &[1],
        ));
        back_sync.record_request(build_request(
            other,
            SyncTarget::DataColumnSidecar,
            48,
            &[2],
        ));

        let error = Error::<Minimal>::DataColumnMissing {
            block_root: H256::zero(),
            slot: 50,
            index: 1,
        }
        .into();

        assert_eq!(back_sync.peer_to_blame(&error), Some(asked));
    }

    // A peer can send data for a range another peer was asked for.
    #[test]
    fn test_back_sync_blames_peer_that_sent_invalid_envelope() {
        let asked = PeerId::random();
        let sender = PeerId::random();
        let mut back_sync = build_back_sync();

        back_sync.record_request(build_request(
            asked,
            SyncTarget::ExecutionPayloadEnvelope,
            48,
            &[],
        ));

        let envelope = Arc::new(SignedExecutionPayloadEnvelope::<Minimal>::default());
        let block_root = envelope.block_root();

        back_sync
            .batch
            .push_execution_payload_envelope(envelope, sender);

        let error = anyhow!("invalid signature").context(
            Error::<Minimal>::ExecutionPayloadEnvelopeInvalid {
                block_root,
                slot: 50,
            },
        );

        assert_eq!(back_sync.peer_to_blame(&error), Some(sender));
    }

    fn build_back_sync() -> BackSync<Minimal> {
        BackSync::new(
            build_sync_data(64, 0),
            SyncMode::Default,
            StorageMode::default(),
        )
    }

    fn build_request(
        peer_id: PeerId,
        target: SyncTarget,
        start_slot: Slot,
        columns: &[ColumnIndex],
    ) -> SyncBatch<Minimal> {
        SyncBatch {
            target,
            direction: SyncDirection::Back,
            peer_id,
            start_slot,
            count: 16,
            retry_count: 0,
            response_received: false,
            data_columns: ContiguousList::try_from(columns.to_vec())
                .map(Arc::new)
                .ok(),
            is_delayed: false,
        }
    }

    fn build_sync_data(high_slot: Slot, low_slot: Slot) -> Data {
        Data {
            current: SyncCheckpoint {
                slot: high_slot,
                ..SyncCheckpoint::default()
            },
            high: SyncCheckpoint {
                slot: high_slot,
                ..SyncCheckpoint::default()
            },
            low: SyncCheckpoint {
                slot: low_slot,
                ..SyncCheckpoint::default()
            },
        }
    }
}
