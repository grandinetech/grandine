mod downloader;

use core::{mem, num::NonZeroUsize, ops::Range, sync::atomic::Ordering};
use std::{path::PathBuf, sync::Arc};

use anyhow::{Result, anyhow, ensure};
use arc_swap::ArcSwap;
use dedicated_executor::DedicatedExecutor;
use derive_more::Display;
use fork_choice_store::Store;
use futures::TryStreamExt as _;
use helper_functions::misc;
use logging::info_with_peers;
use pubkey_cache::PubkeyCache;
use reqwest::Client;
use ssz::SszHash as _;
use std_ext::ArcExt as _;
use tokio::sync::{Mutex, watch};
use tokio_util::sync::CancellationToken;
use transition_functions::combined;
use typenum::Unsigned as _;
use types::{
    combined::{BeaconState, SignedBeaconBlock},
    config::Config,
    nonstandard::FinalizedCheckpoint,
    phase0::primitives::Slot,
    preset::{Preset, SlotsPerHistoricalRoot},
    redacting_url::RedactingUrl,
    traits::{BeaconState as _, SignedBeaconBlock as _},
};

use crate::{
    derived_fields::{DerivedFieldsBuilder, ProposerRewards},
    era_sync::downloader::{EraDownloader, EraFile},
    storage::{
        self, ARCHIVED_STATES_BEFORE_FLUSH, BlockRootBySlot, BlockRootBySlotValue, Error,
        SlotByStateRoot, Storage, serialize,
    },
};

pub struct EraSyncer<P: Preset> {
    downloader: EraDownloader<P>,
    concurrent_imports: Option<NonZeroUsize>,
}

impl<P: Preset> EraSyncer<P> {
    #[expect(clippy::too_many_arguments)]
    #[must_use]
    pub const fn new(
        config: Arc<Config>,
        client: Client,
        url: Option<RedactingUrl>,
        era_dir: Option<PathBuf>,
        keep_downloaded: bool,
        concurrent_imports: Option<NonZeroUsize>,
        concurrent_downloads: NonZeroUsize,
        download_dir: PathBuf,
    ) -> Self {
        Self {
            downloader: EraDownloader::new(
                config,
                client,
                url,
                keep_downloaded,
                concurrent_downloads,
                era_dir,
                download_dir,
            ),
            concurrent_imports,
        }
    }

    pub(crate) async fn anchor(
        &self,
        pubkey_cache: &PubkeyCache,
    ) -> Result<FinalizedCheckpoint<P>> {
        self.downloader.anchor(pubkey_cache).await
    }

    pub(crate) async fn run(
        self: Arc<Self>,
        storage: Arc<Storage<P>>,
        store_snapshot: Arc<ArcSwap<Store<P, Storage<P>>>>,
    ) -> Result<()> {
        let concurrent_imports = self
            .concurrent_imports
            .map_or_else(|| (num_cpus::get() / 2).max(1), NonZeroUsize::get);
        let executor = DedicatedExecutor::new("era-sync", concurrent_imports, None, None);
        let cancel = CancellationToken::new();
        let _cancel_on_drop = cancel.clone().drop_guard();

        let importer = EraImporter::new(
            self,
            storage,
            store_snapshot,
            concurrent_imports,
            cancel.clone(),
        );

        let result = Arc::new(importer).run(&executor).await;

        cancel.cancel();
        executor.join().await;

        result
    }
}

struct EraImporter<P: Preset> {
    syncer: Arc<EraSyncer<P>>,
    storage: Arc<Storage<P>>,
    store_snapshot: Arc<ArcSwap<Store<P, Storage<P>>>>,
    concurrent_imports: usize,
    state_decoding: Mutex<()>,
    cancel: CancellationToken,
    synced_up_to: watch::Sender<u64>,
}

#[derive(Display)]
#[display("era_sync")]
pub struct EraSyncProgress;

pub const fn era_start_slot<P: Preset>(era: u64) -> Slot {
    era.saturating_sub(1)
        .saturating_mul(SlotsPerHistoricalRoot::<P>::U64)
}

impl<P: Preset> EraImporter<P> {
    fn new(
        syncer: Arc<EraSyncer<P>>,
        storage: Arc<Storage<P>>,
        store_snapshot: Arc<ArcSwap<Store<P, Storage<P>>>>,
        concurrent_imports: usize,
        cancel: CancellationToken,
    ) -> Self {
        Self {
            syncer,
            storage,
            store_snapshot,
            concurrent_imports,
            state_decoding: Mutex::new(()),
            cancel,
            synced_up_to: watch::Sender::new(0),
        }
    }

    async fn run(self: Arc<Self>, executor: &DedicatedExecutor) -> Result<()> {
        let storage = &self.storage;
        let anchor_slot = storage.anchor_slot.load(Ordering::SeqCst);
        let last_era = anchor_slot.div_ceil(SlotsPerHistoricalRoot::<P>::U64);
        let first_era = storage::get(&storage.database, EraSyncProgress)?.unwrap_or(1);

        if first_era > last_era {
            return Ok(());
        }

        storage
            .database
            .put_batch_raw(vec![serialize(EraSyncProgress, first_era)?])?;

        storage.set_era_synced_up_to(first_era);
        self.synced_up_to.send_replace(first_era);

        self.syncer
            .downloader
            .launch(first_era, last_era)
            .await?
            .map_ok(|(previous, current)| {
                let era = current.era();
                let import = self.clone_arc().import(previous, current);
                let job = executor.spawn(import);

                async move {
                    job.await
                        .map_err(|error| anyhow!("era {era} import task failed: {error}"))?
                }
            })
            .try_buffered(self.concurrent_imports)
            .try_for_each(|era| {
                let syncer = self.clone_arc();
                let job = executor.spawn(async move { syncer.finish(era) });

                async move {
                    job.await
                        .map_err(|error| anyhow!("era {era} finish task failed: {error}"))?
                }
            })
            .await?;

        let synced_up_to = *self.synced_up_to.borrow();

        ensure!(
            synced_up_to > last_era,
            "era file {synced_up_to} is missing"
        );

        Ok(())
    }

    async fn import(
        self: Arc<Self>,
        previous: Arc<EraFile<P>>,
        current: Arc<EraFile<P>>,
    ) -> Result<u64> {
        let era = current.era();
        let slots = self.slots(era);

        self.store_blocks(&current, &slots).await?;
        self.wait_for_parent(slots.start).await?;

        let finalized_state = self.finalized_state();
        let state = self.start_state(&previous, &finalized_state).await?;

        ensure!(
            state.slot() == slots.start,
            "era {era} starts at slot {}",
            state.slot(),
        );

        self.replay(state, &current, slots, &finalized_state)
            .await?;

        Ok(era)
    }

    fn finish(&self, era: u64) -> Result<()> {
        let storage = &self.storage;
        let config = storage.config();
        let anchor_slot = storage.anchor_slot.load(Ordering::SeqCst);
        let slots = self.slots(era);
        let finalized_state = self.finalized_state();

        let boundary_slots = slots
            .clone()
            .filter(|slot| storage.hierarchy.contains::<P>(config, anchor_slot, *slot))
            .take(2)
            .chain((slots.end == anchor_slot).then_some(slots.end));

        let spine = storage.temporary_spine(anchor_slot);
        let mut batch = vec![];

        for slot in boundary_slots {
            let state = storage
                .stored_state(slot, Some(finalized_state.validators()))?
                .ok_or(Error::StateNotFound { state_slot: slot })?;

            storage.append_derived_fields(
                &state,
                slot,
                anchor_slot,
                finalized_state.validators(),
                &spine,
                &mut batch,
            )?;
        }

        let synced_up_to = era.saturating_add(1);

        batch.push(serialize(EraSyncProgress, synced_up_to)?);
        storage.database.put_batch_raw(batch)?;
        storage.set_era_synced_up_to(synced_up_to);

        self.synced_up_to.send_replace(synced_up_to);

        info_with_peers!("imported era {era}");

        Ok(())
    }

    fn slots(&self, era: u64) -> Range<Slot> {
        let anchor_slot = self.storage.anchor_slot.load(Ordering::SeqCst);
        let start_slot = era_start_slot::<P>(era);

        start_slot..era_start_slot::<P>(era.saturating_add(1)).min(anchor_slot)
    }

    fn finalized_state(&self) -> Arc<BeaconState<P>> {
        let store = self.store_snapshot.load_full();

        store.last_finalized().state(&store)
    }

    async fn store_blocks(&self, file: &EraFile<P>, slots: &Range<Slot>) -> Result<()> {
        let storage = &self.storage;
        let mut reader = file.reader().await?;
        let mut blocks = Box::pin(reader.blocks());
        let mut batch = vec![];

        while let Some(block) = blocks.try_next().await? {
            if block.message().slot() >= slots.end {
                break;
            }

            let block_root = block.message().hash_tree_root();

            batch.push(serialize(
                BlockRootBySlot(block.message().slot()),
                BlockRootBySlotValue::Block(block_root),
            )?);

            storage.append_finalized_block_to_batch(&mut batch, block_root, &block, false)?;

            if batch.len() >= 256 {
                storage.database.put_batch_raw(mem::take(&mut batch))?;
            }
        }

        storage.database.put_batch_raw(batch)
    }

    async fn wait_for_parent(&self, start_slot: Slot) -> Result<()> {
        let storage = &self.storage;
        let anchor_slot = storage.anchor_slot.load(Ordering::SeqCst);

        let parent = storage
            .hierarchy
            .spine::<P>(storage.config(), anchor_slot, start_slot)
            .into_iter()
            .filter(|slot| *slot < start_slot)
            .max();

        if let Some(parent) = parent {
            self.synced_up_to
                .subscribe()
                .wait_for(|synced_up_to| parent < self.slots(*synced_up_to).start)
                .await?;
        }

        Ok(())
    }

    async fn start_state(
        &self,
        file: &EraFile<P>,
        finalized_state: &BeaconState<P>,
    ) -> Result<Arc<BeaconState<P>>> {
        let _decoding = self.state_decoding.lock().await;
        let mut state = Arc::new(file.reader().await?.state().await?);

        state
            .make_mut()
            .validators_mut()
            .restore_pubkeys_in(finalized_state.validators().pubkeys(), 0..usize::MAX)?;

        Ok(state)
    }

    async fn replay(
        &self,
        mut state: Arc<BeaconState<P>>,
        file: &EraFile<P>,
        slots: Range<Slot>,
        finalized_state: &BeaconState<P>,
    ) -> Result<()> {
        let storage = &self.storage;
        let config = storage.config();
        let hierarchy = &storage.hierarchy;
        let anchor_slot = storage.anchor_slot.load(Ordering::SeqCst);
        let spine = storage.temporary_spine(anchor_slot);

        let mut reader = file.reader().await?;
        let mut blocks = Box::pin(reader.blocks());
        let mut next_block = blocks.try_next().await?;

        let mut batch = vec![];
        let mut deleted_keys = vec![];
        let mut update_finalized_validators = false;
        let mut states_in_batch: u64 = 0;
        let mut derived_fields: Option<(Slot, DerivedFieldsBuilder<P>)> = None;

        for slot in slots.clone() {
            ensure!(!self.cancel.is_cancelled(), "era sync cancelled");

            let block = next_block.take_if(|block| block.message().slot() == slot);

            if block.is_some() {
                next_block = blocks.try_next().await?;
            }

            let rewards = self.advance(&mut state, slot, block.as_ref())?;
            let state_root = state.hash_tree_root();

            batch.push(serialize(SlotByStateRoot(state_root), slot)?);

            if !hierarchy.contains::<P>(config, anchor_slot, slot) {
                derived_fields = derived_fields.filter(|(previous_slot, _)| {
                    misc::compute_epoch_at_slot::<P>(*previous_slot)
                        == misc::compute_epoch_at_slot::<P>(slot)
                });

                if let Some((_, builder)) = &mut derived_fields {
                    builder.push(state.clone_arc(), rewards.unwrap_or_default())?;
                }

                continue;
            }

            let block_root = match block {
                Some(block) => block.message().hash_tree_root(),
                None => {
                    let value = BlockRootBySlotValue::blockless(state_root);

                    batch.push(serialize(BlockRootBySlot(slot), value)?);

                    value.state_key_root()
                }
            };

            if let Some((previous_slot, builder)) = derived_fields.take()
                && storage.derived_fields_needed(previous_slot, slot)?
            {
                batch.push(storage.derived_fields_row(previous_slot, builder.finish(config)?)?);
            }

            if slot > slots.start {
                derived_fields =
                    Some((slot, DerivedFieldsBuilder::new(state.clone_arc(), rewards)));
            }

            let to_delete = storage.append_state_row(
                state.clone_arc(),
                slot,
                block_root,
                anchor_slot,
                finalized_state.validators(),
                &spine,
                &mut batch,
                &mut update_finalized_validators,
                rewards,
            )?;

            deleted_keys.extend(to_delete);
            states_in_batch = states_in_batch.saturating_add(1);

            if states_in_batch.is_multiple_of(ARCHIVED_STATES_BEFORE_FLUSH) {
                storage.flush(
                    &mut batch,
                    &mut deleted_keys,
                    &mut update_finalized_validators,
                    finalized_state.validators(),
                )?;
            }
        }

        storage.flush(
            &mut batch,
            &mut deleted_keys,
            &mut update_finalized_validators,
            finalized_state.validators(),
        )
    }

    fn advance(
        &self,
        state: &mut Arc<BeaconState<P>>,
        slot: Slot,
        block: Option<&SignedBeaconBlock<P>>,
    ) -> Result<Option<ProposerRewards>> {
        let storage = &self.storage;
        let config = storage.config();

        let Some(block) = block else {
            if state.slot() < slot {
                combined::process_slots(config, &storage.pubkey_cache, state.make_mut(), slot)?;
            }

            return Ok(Some(ProposerRewards::default()));
        };

        if slot <= state.latest_block_header().slot {
            return Ok(None);
        }

        let rewards = combined::trusted_state_transition_for_rewards(
            config,
            &storage.pubkey_cache,
            state.make_mut(),
            block,
        )?;

        Ok(Some(rewards.into()))
    }
}
