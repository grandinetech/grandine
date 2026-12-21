use std::path::PathBuf;

use anyhow::Result;
use bytesize::ByteSize;
use database::{DatabaseMode, PrefixableKey as _};
use fork_choice_control::{
    BlobSidecarByBlobId, BlockCheckpoint, BlockRootBySlot, DataColumnSidecarByColumnId,
    EnvelopeByBlockRoot, EnvelopeRootBySlot, ExecutionPayloadBySlotAndRoot, FastConfirmedRoot,
    FinalizedBlockByRoot, FinalizedValidatorCount, FinalizedValidators, SlotBlobId,
    SlotByStateRoot, SlotColumnId, StateByBlockRoot, StateCheckpoint, TimelyEnvelopeByBlockRoot,
    UnfinalizedBlockByRoot,
};
use tracing::{info, warn};
use types::preset::Preset;

use crate::misc::StorageConfig;

#[derive(Default, Debug)]
struct EntriesInfo {
    title: &'static str,
    key_size: usize,
    value_size: usize,
    count: usize,
}

impl EntriesInfo {
    fn new(title: &'static str) -> Self {
        Self {
            title,
            ..Default::default()
        }
    }

    const fn total_size(&self) -> usize {
        self.key_size.saturating_add(self.value_size)
    }

    const fn track(&mut self, key: &[u8], length: usize) {
        self.key_size = self.key_size.saturating_add(key.len());
        self.value_size = self.value_size.saturating_add(length);
        self.count = self.count.saturating_add(1);
    }

    fn print_report(&self) -> Result<()> {
        let key_size = ByteSize(self.key_size.try_into()?).display().si();
        let value_size = ByteSize(self.value_size.try_into()?).display().si();
        let total_size = ByteSize(self.total_size().try_into()?).display().si();

        info!(
            "{}: {} entries, key_size: {key_size}, value_size: {value_size}, total_size: {total_size}",
            self.title, self.count
        );

        Ok(())
    }
}

pub fn print<P: Preset>(
    storage_config: &StorageConfig,
    custom_path: Option<PathBuf>,
) -> Result<()> {
    let storage_database =
        storage_config.beacon_fork_choice_database(custom_path, DatabaseMode::ReadOnly, None)?;

    info!("collecting beacon_fork_choice database stats..");

    let mut total_size: usize = 0;
    let mut finalized_block_root_entries = EntriesInfo::new("finalized_block_roots");
    let mut unfinalized_block_root_entries = EntriesInfo::new("unfinalized_block_roots");
    let mut execution_payload_entries = EntriesInfo::new("execution_payloads_by_slot_and_root");
    let mut state_by_block_root_entries = EntriesInfo::new("states_by_block_root");
    let mut slot_by_state_root_entries = EntriesInfo::new("slots_by_state_root");
    let mut slot_by_blob_id_entries = EntriesInfo::new("slots_by_blob_id");
    let mut blob_sidecar_by_blob_id_entries = EntriesInfo::new("blob_sidecars_by_blob_id");
    let mut block_root_by_slot_entries = EntriesInfo::new("block_roots_by_slot");
    let mut slot_by_column_id_entries = EntriesInfo::new("slots_by_column_id");
    let mut data_column_sidecar_by_column_id =
        EntriesInfo::new("data_column_sidecars_by_column_id");
    let mut state_checkpoint_entries = EntriesInfo::new("state_checkpoint");
    let mut block_checkpoint_entries = EntriesInfo::new("block_checkpoint");
    let mut envelope_by_block_root_entries = EntriesInfo::new("envelopes_by_block_root");
    let mut envelope_root_by_slot_entries = EntriesInfo::new("envelope_roots_by_slot");
    let mut timely_envelope_by_block_root_entries =
        EntriesInfo::new("timely_envelopes_by_block_root");
    let mut finalized_validator_entries = EntriesInfo::new("finalized_validators");
    let mut fast_confirmed_root_entries = EntriesInfo::new("fast_confirmed_root");

    for result in storage_database.iterate_all_keys_with_lengths()? {
        let (key, length) = result?;

        total_size = total_size.saturating_add(key.len().saturating_add(length));

        if UnfinalizedBlockByRoot::has_prefix(&key) {
            unfinalized_block_root_entries.track(&key, length);
        } else if FinalizedBlockByRoot::has_prefix(&key) {
            finalized_block_root_entries.track(&key, length);
        } else if ExecutionPayloadBySlotAndRoot::has_prefix(&key) {
            execution_payload_entries.track(&key, length);
        } else if StateByBlockRoot::has_prefix(&key) {
            state_by_block_root_entries.track(&key, length);
        } else if SlotByStateRoot::has_prefix(&key) {
            slot_by_state_root_entries.track(&key, length);
        } else if SlotBlobId::has_prefix(&key) {
            slot_by_blob_id_entries.track(&key, length);
        } else if BlobSidecarByBlobId::has_prefix(&key) {
            blob_sidecar_by_blob_id_entries.track(&key, length);
        } else if BlockRootBySlot::has_prefix(&key) {
            block_root_by_slot_entries.track(&key, length);
        } else if StateCheckpoint::<P>::has_prefix(&key) {
            state_checkpoint_entries.track(&key, length);
        } else if BlockCheckpoint::<P>::has_prefix(&key) {
            block_checkpoint_entries.track(&key, length);
        } else if SlotColumnId::has_prefix(&key) {
            slot_by_column_id_entries.track(&key, length);
        } else if DataColumnSidecarByColumnId::has_prefix(&key) {
            data_column_sidecar_by_column_id.track(&key, length);
        } else if EnvelopeByBlockRoot::has_prefix(&key) {
            envelope_by_block_root_entries.track(&key, length);
        } else if EnvelopeRootBySlot::has_prefix(&key) {
            envelope_root_by_slot_entries.track(&key, length);
        } else if TimelyEnvelopeByBlockRoot::has_prefix(&key) {
            timely_envelope_by_block_root_entries.track(&key, length);
        } else if FinalizedValidators::has_prefix(&key) || FinalizedValidatorCount::has_prefix(&key)
        {
            finalized_validator_entries.track(&key, length);
        } else if FastConfirmedRoot::has_prefix(&key) {
            fast_confirmed_root_entries.track(&key, length);
        } else {
            warn!("unknown database key: {}", String::from_utf8_lossy(&key));
        }
    }

    info!("{:#?}", storage_database.db_stats());
    info!("{:#?}", storage_database.env_info());

    let mut entries = [
        block_root_by_slot_entries,
        finalized_block_root_entries,
        unfinalized_block_root_entries,
        execution_payload_entries,
        state_by_block_root_entries,
        slot_by_state_root_entries,
        slot_by_blob_id_entries,
        blob_sidecar_by_blob_id_entries,
        slot_by_column_id_entries,
        data_column_sidecar_by_column_id,
        state_checkpoint_entries,
        block_checkpoint_entries,
        envelope_by_block_root_entries,
        envelope_root_by_slot_entries,
        timely_envelope_by_block_root_entries,
        finalized_validator_entries,
        fast_confirmed_root_entries,
    ];

    entries.sort_by_key(EntriesInfo::total_size);

    for entry in entries {
        entry.print_report()?;
    }

    info!(
        "total size: {}",
        ByteSize(total_size.try_into()?).display().si()
    );

    if let Some(free_bytes) = storage_database.free_bytes()? {
        let free_space = ByteSize(free_bytes).display().si();

        info!("free space reclaimable by compaction: {free_space}");
    }

    Ok(())
}
