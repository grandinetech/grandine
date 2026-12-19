use core::{ops::Range, sync::atomic::AtomicBool};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    sync::Arc,
    thread::Builder,
};

use anyhow::{Error as AnyhowError, Result, bail, ensure};
use database::{Database, PrefixableKey};
use derive_more::Display;
use eth1_api::RealController;
use eth2_libp2p::PeerId;
use execution_engine::NullExecutionEngine;
use fork_choice_control::StoredBlock;
use fork_choice_store::{
    BlobSidecarAction, BlobSidecarOrigin, DataColumnSidecarAction, DataColumnSidecarOrigin,
    ExecutionPayloadEnvelopeAction, ExecutionPayloadEnvelopeOrigin,
};
use futures::channel::mpsc::UnboundedSender;
use genesis::AnchorCheckpointProvider;
use helper_functions::misc;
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

use crate::messages::ArchiverToSync;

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

    /// `requested_slots` are the slots requested from `peer_id`, if the request is still known.
    pub fn push_block(
        &mut self,
        controller: &RealController<P>,
        block: Arc<SignedBeaconBlock<P>>,
        peer_id: PeerId,
        requested_slots: Option<Range<Slot>>,
    ) {
        let slot = block.message().slot();

        if slot <= self.high_slot() && !self.is_finished(controller) {
            self.batch.push_block(
                block,
                BlockSource {
                    peer_id,
                    requested_slots,
                },
            );
        } else {
            debug_with_peers!("ignoring block: {slot}");
        }
    }

    /// The peers that sent the blocks that made the batch fail with `error`.
    pub fn faulty_peers(&self, error: &AnyhowError) -> Vec<PeerId> {
        self.batch.faulty_peers(error)
    }

    pub fn push_data_column_sidecar(
        &mut self,
        controller: &RealController<P>,
        data_column_sidecar: Arc<DataColumnSidecar<P>>,
    ) {
        let slot = data_column_sidecar.slot();

        if slot <= self.high_slot() && !self.is_finished(controller) {
            self.batch.push_data_column_sidecar(data_column_sidecar);
        } else {
            let data_column_id: DataColumnIdentifier = data_column_sidecar.as_ref().into();
            debug_with_peers!("ignoring data column sidecar: {data_column_id:?}, slot: {slot}");
        }
    }

    pub fn push_execution_payload_envelope(
        &mut self,
        controller: &RealController<P>,
        envelope: Arc<SignedExecutionPayloadEnvelope<P>>,
    ) {
        let slot = envelope.slot();

        if slot <= self.high_slot() && !self.is_finished(controller) {
            self.batch.push_execution_payload_envelope(envelope);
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

#[derive(Debug)]
struct BlockSource {
    peer_id: PeerId,
    requested_slots: Option<Range<Slot>>,
}

#[derive(Default, Debug)]
struct Batch<P: Preset> {
    blocks: BTreeMap<Slot, Arc<SignedBeaconBlock<P>>>,
    block_sources: HashMap<Slot, BlockSource>,
    blob_sidecars: HashMap<BlobIdentifier, Arc<BlobSidecar<P>>>,
    data_column_sidecars: HashMap<DataColumnIdentifier, Arc<DataColumnSidecar<P>>>,
    execution_payload_envelopes: HashMap<H256, Arc<SignedExecutionPayloadEnvelope<P>>>,
}

impl<P: Preset> Batch<P> {
    fn push_blob_sidecar(&mut self, blob_sidecar: Arc<BlobSidecar<P>>) {
        self.blob_sidecars
            .insert(blob_sidecar.as_ref().into(), blob_sidecar);
    }

    fn push_block(&mut self, block: Arc<SignedBeaconBlock<P>>, source: BlockSource) {
        let slot = block.message().slot();

        self.blocks.insert(slot, block);
        self.block_sources.insert(slot, source);
    }

    // Verification starts from a trusted checkpoint, so every block above a failure is trusted.
    //
    // A block whose signature does not verify links to them, so its sender forged it.
    //
    // A block whose root is not the parent root expected from above is wrong, or the parent was
    // left out between them. If its sender was asked for every slot from the block up to the one
    // above, that sender is at fault either way. Otherwise the parent may belong to another
    // peer's range, and nobody is blamed. An honest peer that cut its response short may be
    // blamed too, which needs a short response to a request of at most an epoch.
    fn faulty_peers(&self, error: &AnyhowError) -> Vec<PeerId> {
        let source = match error.downcast_ref::<Error<P>>() {
            Some(Error::BlockSignatureInvalid { slot, .. }) => self.block_sources.get(slot),
            Some(Error::BlockRootMismatch {
                slot, slot_above, ..
            }) => self.block_sources.get(slot).filter(|source| {
                source.requested_slots.as_ref().is_some_and(|requested| {
                    requested.start <= *slot && *slot_above <= requested.end
                })
            }),
            _ => None,
        };

        source.map(|source| source.peer_id).into_iter().collect()
    }

    fn push_data_column_sidecar(&mut self, data_column_sidecar: Arc<DataColumnSidecar<P>>) {
        self.data_column_sidecars
            .insert(data_column_sidecar.as_ref().into(), data_column_sidecar);
    }

    fn push_execution_payload_envelope(
        &mut self,
        envelope: Arc<SignedExecutionPayloadEnvelope<P>>,
    ) {
        let block_root = envelope.block_root();
        self.execution_payload_envelopes
            .insert(block_root, envelope);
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
        parent: &impl traits::SignedBeaconBlock<P>,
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
        let block_root = block.hash_tree_root();
        let slot = block.slot();
        let head_slot = head_state.slot();

        if slot < misc::data_column_serve_range_slot::<P>(config, head_slot, storage_mode) {
            return Ok(vec![]);
        }

        validatable_columns
            .iter()
            .copied()
            .map(|index| {
                let Some(data_column_sidear) = self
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
                        || Some((parent.message().slot(), PayloadStatus::Optimistic)),
                        || Some(head_state.clone_arc()),
                    )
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
    ) -> Result<Option<Arc<SignedExecutionPayloadEnvelope<P>>>> {
        let block_root = block.message().hash_tree_root();
        let slot = block.message().slot();

        // Only process envelopes for Gloas phase
        if config.phase_at_slot::<P>(slot) < Phase::Gloas {
            return Ok(None);
        }

        // Check if envelope exists for this block
        let Some(envelope) = self.execution_payload_envelopes.get(&block_root) else {
            // Envelope might not exist if block was empty (no payload)
            return Ok(None);
        };

        let head_state = controller.head_state().value;

        let action = tokio::task::block_in_place(|| {
            controller.validate_execution_payload_envelope_with_state(
                envelope.clone_arc(),
                &ExecutionPayloadEnvelopeOrigin::BackSync,
                || Some(block.clone_arc()),
                || Some(head_state.clone_arc()),
                // TODO(Gloas): not sure if we should notify execution engine when we do back sync
                &NullExecutionEngine,
            )
        })?;

        if !action.accepted() {
            bail!(Error::ExecutionPayloadEnvelopeNotAccepted::<P> {
                action,
                block_root,
                slot,
            })
        }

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
        let mut slot_above = checkpoint.slot;
        let mut verified_blob_sidecars = vec![];
        let mut verified_blocks = vec![];
        let mut verified_data_column_sidecars = vec![];
        let mut verified_execution_payload_envelopes = vec![];
        let head_state = controller.head_state().value();

        let mut blocks = self
            .blocks
            .values()
            .rev()
            .skip_while(|block| block.message().slot() >= checkpoint.slot)
            .peekable();

        while let Some(block) = blocks.next() {
            let message = block.message();
            let actual = message.hash_tree_root();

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
                        slot_above,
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
                        slot_above,
                    },
                );

                if config
                    .phase_at_slot::<P>(block.message().slot())
                    .is_peerdas_activated()
                {
                    let mut data_columns = self.valid_data_column_sidecars_for(
                        config,
                        controller,
                        block,
                        *parent,
                        storage_mode,
                        &controller.sampling_columns(),
                        false,
                    )?;

                    verified_data_column_sidecars.append(&mut data_columns);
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
                if let Some(envelope) =
                    self.valid_execution_payload_envelopes_for(config, controller, block)?
                {
                    verified_execution_payload_envelopes.push(envelope);
                }

                transition_functions::combined::verify_base_signature_with_head_state(
                    config,
                    controller.pubkey_cache(),
                    &head_state,
                    block,
                )
                .map_err(|error| Error::BlockSignatureInvalid::<P> {
                    slot: message.slot(),
                    error,
                })?;

                verified_blocks.push(block.clone_arc());

                next_parent_root = message.parent_root();
                slot_above = message.slot();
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

        let block_roots = self
            .data_column_sidecars
            .keys()
            .map(|key| key.block_root)
            .collect::<HashSet<_>>();

        let mut blocks_with_roots = HashMap::new();
        let mut earliest_block: Option<StoredBlock<P>> = None;

        for root in block_roots {
            if let Some(block) = controller
                .stored_block_by_root(root)?
                .map(WithStatus::value)
            {
                blocks_with_roots.insert(root, block);
            }
        }

        for block in blocks_with_roots.values() {
            let parent_root = block.message().parent_root();

            let parent = match blocks_with_roots.get(&parent_root) {
                Some(parent) => parent,
                None => &match controller
                    .stored_block_by_root(parent_root)?
                    .map(WithStatus::value)
                {
                    Some(parent) => parent,
                    None => continue,
                },
            };

            let block_slot = block.message().slot();

            if !config.phase_at_slot::<P>(block_slot).is_peerdas_activated() {
                continue;
            }

            let mut data_columns = self.valid_data_column_sidecars_for(
                config,
                controller,
                block,
                parent,
                storage_mode,
                column_indices,
                false,
            )?;

            verified_data_column_sidecars.append(&mut data_columns);

            if earliest_block
                .as_ref()
                .map(|block| block_slot < block.message().slot())
                .unwrap_or(true)
            {
                earliest_block = Some(block.clone());
            }
        }

        if let Some(mut earliest_block) = earliest_block {
            // Iterate through ancestor blocks without blobs if any to find the earliest block
            loop {
                let parent_root = earliest_block.message().parent_root();

                if let Some(parent) = controller.stored_block_by_root(parent_root)? {
                    let parent = parent.value;

                    // TODO: (gloas): get `blob_kzg_commitments` from post-gloas payload envelope
                    if let Some(body) = parent.message().body().with_blob_kzg_commitments()
                        && parent.message().slot() >= low_slot
                        && body.blob_kzg_commitments().len_usize() == 0
                    {
                        // Set earliest block without blobs as earliest block
                        earliest_block = parent;
                        continue;
                    }
                }

                break;
            }

            checkpoint = earliest_block.message().into();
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
        /// The slot of the trusted block or checkpoint the expected root came from.
        slot_above: Slot,
    },
    #[error("invalid block batch: block in slot {slot} has an invalid signature: {error}")]
    BlockSignatureInvalid { slot: Slot, error: AnyhowError },
    #[error("data column {index} for block {block_root:?} in slot {slot} not accepted: {action:?}")]
    DataColumnNotAccepted {
        action: DataColumnSidecarAction<P>,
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
    #[error(
        "execution payload envelope for block {block_root:?} in slot {slot} not accepted: {action:?}"
    )]
    ExecutionPayloadEnvelopeNotAccepted {
        action: ExecutionPayloadEnvelopeAction<P>,
        block_root: H256,
        slot: Slot,
    },
    #[error("final back-sync checkpoint mismatch (expected: {expected:?}, actual: {actual:?})")]
    FinalCheckpointMismatch {
        expected: SyncCheckpoint,
        actual: SyncCheckpoint,
    },
}

#[cfg(test)]
mod tests {
    use database::Database;
    use types::{
        phase0::containers::{
            BeaconBlock as Phase0BeaconBlock, SignedBeaconBlock as Phase0SignedBeaconBlock,
        },
        preset::Minimal,
    };

    use super::*;

    fn batch_with_blocks(sources: &[(Slot, PeerId, Option<Range<Slot>>)]) -> Batch<Minimal> {
        let mut batch = Batch::default();

        for (slot, peer_id, requested_slots) in sources.iter().cloned() {
            let block = SignedBeaconBlock::Phase0(Phase0SignedBeaconBlock {
                message: Phase0BeaconBlock {
                    slot,
                    ..Phase0BeaconBlock::default()
                }
                .into(),
                ..Phase0SignedBeaconBlock::default()
            });

            batch.push_block(
                Arc::new(block),
                BlockSource {
                    peer_id,
                    requested_slots,
                },
            );
        }

        batch
    }

    fn mismatch(slot: Slot, slot_above: Slot) -> AnyhowError {
        Error::<Minimal>::BlockRootMismatch {
            actual: H256::zero(),
            expected: H256::repeat_byte(1),
            slot,
            slot_above,
        }
        .into()
    }

    // The block with the forged signature links to trusted blocks, so its sender forged it.
    #[test]
    fn invalid_signature_blames_the_sender() {
        let (honest, attacker) = (PeerId::random(), PeerId::random());

        let batch = batch_with_blocks(&[
            (1, honest, Some(0..2)),
            (2, attacker, Some(2..4)),
            (3, attacker, Some(2..4)),
        ]);

        let error = Error::<Minimal>::BlockSignatureInvalid {
            slot: 2,
            error: anyhow::anyhow!("invalid signature"),
        };

        assert_eq!(batch.faulty_peers(&error.into()), [attacker]);
    }

    // The sender was asked for every slot from the bad block up to the trusted one above it.
    #[test]
    fn root_mismatch_within_one_request_blames_its_sender() {
        let (attacker, honest) = (PeerId::random(), PeerId::random());

        let batch = batch_with_blocks(&[(2, attacker, Some(0..8)), (9, honest, Some(8..16))]);

        assert_eq!(batch.faulty_peers(&mismatch(2, 8)), [attacker]);
    }

    // The parent may belong to a slot asked of another peer, so nobody can be blamed.
    #[test]
    fn root_mismatch_across_requests_blames_nobody() {
        let (first, second) = (PeerId::random(), PeerId::random());

        let batch = batch_with_blocks(&[(2, first, Some(0..4)), (9, second, Some(8..16))]);

        assert!(batch.faulty_peers(&mismatch(2, 9)).is_empty());
    }

    // Without the request, the range the sender was asked for is unknown.
    #[test]
    fn root_mismatch_of_an_unknown_request_blames_nobody() {
        let batch = batch_with_blocks(&[(2, PeerId::random(), None)]);

        assert!(batch.faulty_peers(&mismatch(2, 3)).is_empty());
    }

    // Missing sidecars may come from other peers. They are not blamed on block senders.
    #[test]
    fn other_errors_blame_nobody() {
        let batch = batch_with_blocks(&[(1, PeerId::random(), Some(0..2))]);

        assert!(
            batch
                .faulty_peers(&anyhow::anyhow!("something else"))
                .is_empty()
        );
    }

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
