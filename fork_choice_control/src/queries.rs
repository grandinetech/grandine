use core::{fmt::Debug, ops::Range, sync::atomic::Ordering, time::Duration};
use std::{
    collections::HashSet,
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{Context as _, Result, anyhow, bail, ensure};
use arc_swap::Guard;
use bitvec::vec::BitVec;
use diff::Patch as _;
use eth2_libp2p::GossipId;
use execution_engine::{ExecutionEngine, MAX_PAYLOAD_BODIES_PER_REQUEST};
#[cfg(test)]
use fork_choice_store::FastConfirmationStore;
use fork_choice_store::{
    AggregateAndProofOrigin, AttestationItem, BlobSidecarAction, BlobSidecarOrigin, ChainLink,
    DataColumnSidecarAction, DataColumnSidecarOrigin, ExecutionPayloadEnvelopeAction,
    ExecutionPayloadEnvelopeOrigin, ExecutionPayloadEnvelopeVerificationStatus, PayloadPresence,
    StateCacheProcessor, Store,
};
use futures::{Future, StreamExt, channel::oneshot};
use helper_functions::{accessors, misc};
use itertools::{Either, Itertools as _};
use pubkey_cache::PubkeyCache;
use serde::Serialize;
use ssz::{Hc, SszHash as _, SszListMut};
use std_ext::ArcExt;
use thiserror::Error;
use tokio::time::{sleep, timeout};
use tracing::instrument;
use transition_functions::altair::EpochRewardScalars;
use typenum::Unsigned as _;
use types::{
    BuilderPendingPayments, BuilderPendingWithdrawals, Builders, ProposerLookahead, RandaoMixes,
    altair::containers::SyncCommittee,
    cache::PackedIndices,
    combined::{
        BeaconState, DataColumnSidecar, SignedAggregateAndProof, SignedBeaconBlock,
        SignedExecutionPayloadBid, SignedExecutionPayloadEnvelope, SignedProposerPreferences,
        UnblindError,
    },
    deneb::containers::{BlobIdentifier, BlobSidecar},
    electra::containers::{PendingConsolidation, PendingDeposit, PendingPartialWithdrawal},
    fulu::{containers::DataColumnIdentifier, primitives::ColumnIndex},
    gloas::{consts::PAYLOAD_STATUS_FULL, primitives::PayloadStatus as ExecutionPayloadStatus},
    nonstandard::{
        BlockRewards, EffectiveBalanceList, ExecutionPayloadBody, PartialValidatorList,
        PayloadStatus, Phase, PubkeyList, RawValidatorList, WithStatus,
    },
    phase0::{
        consts::{DOMAIN_BEACON_ATTESTER, GENESIS_SLOT},
        containers::Checkpoint,
        primitives::{Epoch, ExecutionBlockHash, Gwei, H256, Slot, UnixSeconds, ValidatorIndex},
    },
    preset::{Preset, SlotsPerHistoricalRoot},
    traits::{self, BeaconState as _, PostGloasBeaconState, SignedBeaconBlock as _},
};

use crate::{
    controller::Controller,
    derived_fields::{
        AttestationRewardColumns, DerivedFields, ValidatorRecords, ValidatorSnapshot,
    },
    messages::AttestationVerifierMessage,
    misc::{VerifyAggregateAndProofResult, VerifyAttestationResult},
    storage::{StateRow, Storage, StoredBlock, StoredEnvelope},
    unbounded_sink::UnboundedSink,
    wait::Wait,
};

#[cfg(test)]
use ::{clock::Tick, fork_choice_store::Segment};

// TODO(Grandine Team): There is currently no way to persist payload statuses.
//                      We previously treated blocks loaded from the database as optimistic.
//                      Doing so is safe but produces misleading API responses for finalized blocks.
//                      We now store only valid blocks in the database.

// Some of the methods defined here may take a while to execute.
// Do not call them directly in `async` tasks. Use something like `tokio::task::spawn_blocking`.
impl<P, E, A, W> Controller<P, E, A, W>
where
    P: Preset,
    E: ExecutionEngine<P> + Clone + Send + Sync + 'static,
    A: UnboundedSink<AttestationVerifierMessage<P, W>> + Sync,
    W: Wait,
{
    #[must_use]
    pub fn slot(&self) -> Slot {
        self.store_snapshot().slot()
    }

    #[must_use]
    pub fn phase(&self) -> Phase {
        self.store_snapshot().phase()
    }

    #[must_use]
    pub fn accepted_proposer_preferences(
        &self,
        min_slot: Slot,
        slot: Option<Slot>,
        dependent_root: Option<H256>,
    ) -> Vec<Arc<SignedProposerPreferences>> {
        self.store_snapshot()
            .accepted_proposer_preferences()
            .filter(|signed_preferences| {
                let preferences = signed_preferences.message();

                preferences.proposal_slot >= min_slot
                    && slot.is_none_or(|slot| preferences.proposal_slot == slot)
                    && dependent_root
                        .is_none_or(|dependent_root| preferences.dependent_root == dependent_root)
            })
            .cloned()
            .sorted_by_key(|signed_preferences| {
                (
                    signed_preferences.message().proposal_slot,
                    signed_preferences.message().validator_index,
                )
            })
            .collect()
    }

    #[must_use]
    pub fn justified_checkpoint(&self) -> Checkpoint {
        self.store_snapshot().justified_checkpoint()
    }

    /// Returns the block most recently confirmed by the Fast Confirmation Rule.
    ///
    /// This is only updated when the Fast Confirmation Rule is enabled.
    #[must_use]
    pub fn fast_confirmed_chain_link(&self) -> Option<ChainLink<P>> {
        let store = self.store_snapshot();

        store
            .chain_link(store.fast_confirmation().confirmed_root)
            .cloned()
    }

    #[must_use]
    pub fn finalized_epoch(&self) -> Epoch {
        self.store_snapshot().finalized_epoch()
    }

    #[must_use]
    pub fn finalized_root(&self) -> H256 {
        self.store_snapshot().finalized_root()
    }

    #[must_use]
    pub fn genesis_time(&self) -> UnixSeconds {
        let store = self.store_snapshot();
        store.last_finalized().state(&store).genesis_time()
    }

    #[must_use]
    pub fn genesis_time_in_ms(&self) -> u64 {
        self.genesis_time().saturating_mul(1000)
    }

    #[must_use]
    pub fn anchor_block(&self) -> Arc<SignedBeaconBlock<P>> {
        self.store_snapshot().anchor().block.clone_arc()
    }

    /// Returns the post-state of the justified block.
    ///
    /// The returned state may be older than the target state of the justified checkpoint.
    /// It's not clear which of them `justified` refers to in the [Eth Beacon Node API].
    ///
    /// [Eth Beacon Node API]: https://ethereum.github.io/beacon-APIs/
    pub fn justified_state(&self) -> Result<WithStatus<Arc<BeaconState<P>>>> {
        let store = self.store_snapshot();

        // `rustfmt` formats the method chain below in a surprising and counterproductive way.
        // <https://github.com/rust-lang/rustfmt/issues/2961> describes a similar problem.
        // <https://github.com/rust-lang/rustfmt/issues/3514> proposes adding an option.
        // <https://github.com/rust-lang/rustfmt/pull/4886> implements the option.
        #[rustfmt::skip]
        let chain_link = store
            .justified_chain_link()
            .ok_or_else(|| Error::JustifiedBlockPruned {
                justified_checkpoint: store.justified_checkpoint(),
                finalized_checkpoint: store.finalized_checkpoint(),
            })?;

        Ok(WithStatus {
            value: chain_link.state(&store),
            status: chain_link.payload_status,
            finalized: store.is_slot_finalized(chain_link.slot()),
        })
    }

    pub fn status_at_slot(&self, slot: Slot) -> Result<Option<WithStatus<()>>> {
        self.ensure_slot_reachable(slot)?;

        let store = self.store_snapshot();

        if let Some(chain_link) = store.chain_link_before_or_at(slot) {
            return Ok(Some(WithStatus {
                value: (),
                status: chain_link.payload_status,
                finalized: store.is_slot_finalized(slot),
            }));
        }

        if slot < self.storage().pruned_up_to_slot()? {
            return Ok(None);
        }

        Ok(self
            .storage()
            .block_root_before_or_at_slot(slot)?
            .map(|_| WithStatus::valid_and_finalized(())))
    }

    fn slot_before_or_at(&self, slot: Slot) -> Result<Option<WithStatus<Slot>>> {
        self.ensure_slot_reachable(slot)?;

        let store = self.store_snapshot();

        if let Some(stored_slot) = self.storage().stored_slot_before_or_at(slot)?
            && store.is_slot_finalized(stored_slot)
        {
            return Ok(Some(WithStatus {
                value: stored_slot,
                status: store
                    .chain_link_before_or_at(slot)
                    .map_or(PayloadStatus::Valid, |chain_link| chain_link.payload_status),
                finalized: store.is_slot_finalized(slot),
            }));
        }

        Ok(None)
    }

    pub fn finality_checkpoints_at_slot(
        &self,
        slot: Slot,
    ) -> Result<Option<WithStatus<FinalityCheckpoints>>> {
        self.ensure_slot_reachable(slot)?;

        if let Some(state) = self.state_in_memory(slot)? {
            return Ok(Some(state.map(Into::into)));
        }

        let requested_epoch = misc::compute_epoch_at_slot::<P>(slot);

        if let Some(stored_slot) = self.slot_before_or_at(slot)?
            && misc::compute_epoch_at_slot::<P>(stored_slot.value) == requested_epoch
        {
            let mut previous_justified = None;
            let mut current_justified = None;
            let mut finalized = None;

            let walker = self.storage().walk(stored_slot.value)?;

            for row in &walker {
                match row? {
                    StateRow::State(state) => {
                        previous_justified
                            .get_or_insert_with(|| state.previous_justified_checkpoint());
                        current_justified
                            .get_or_insert_with(|| state.current_justified_checkpoint());
                        finalized.get_or_insert_with(|| state.finalized_checkpoint());
                    }
                    StateRow::Frame(frame) => {
                        previous_justified.get_or_insert(frame.previous_justified_checkpoint()?);
                        current_justified.get_or_insert(frame.current_justified_checkpoint()?);
                        finalized.get_or_insert(frame.finalized_checkpoint()?);
                    }
                    StateRow::Delta(delta) => {
                        previous_justified = previous_justified
                            .or(delta.previous_justified_checkpoint()?.into_changed());

                        current_justified = current_justified
                            .or(delta.current_justified_checkpoint()?.into_changed());

                        finalized = finalized.or(delta.finalized_checkpoint()?.into_changed());
                    }
                }

                if let Some(previous_justified) = previous_justified
                    && let Some(current_justified) = current_justified
                    && let Some(finalized) = finalized
                {
                    return Ok(Some(stored_slot.map(|_| FinalityCheckpoints {
                        previous_justified,
                        current_justified,
                        finalized,
                    })));
                }
            }
        }

        Ok(self
            .state_at_slot_blocking(slot)?
            .map(|state| state.map(Into::into)))
    }

    #[expect(clippy::type_complexity)]
    pub fn sync_committees_at_slot(
        &self,
        slot: Slot,
    ) -> Result<Option<WithStatus<(Arc<Hc<SyncCommittee<P>>>, Arc<Hc<SyncCommittee<P>>>)>>> {
        self.ensure_slot_reachable(slot)?;

        if let Some(state) = self.state_in_memory(slot)? {
            let Some(altair) = state.value.post_altair() else {
                bail!("Pre-Altair states don't have sync committees")
            };

            return Ok(Some(WithStatus {
                value: (
                    altair.current_sync_committee().clone_arc(),
                    altair.next_sync_committee().clone_arc(),
                ),
                status: state.status,
                finalized: state.finalized,
            }));
        }

        if self.chain_config().phase_at_slot::<P>(slot) < Phase::Altair {
            bail!("Pre-Altair states don't have sync committees");
        }

        let requested_epoch = misc::compute_epoch_at_slot::<P>(slot);

        if let Some(stored_slot) = self.slot_before_or_at(slot)?
            && misc::compute_epoch_at_slot::<P>(stored_slot.value) == requested_epoch
        {
            let mut current = None;
            let mut next = None;

            let walker = self.storage().walk(stored_slot.value)?;

            for row in &walker {
                match row? {
                    StateRow::State(state) => {
                        let state = state.post_altair().context(Error::FieldMissing)?;

                        if current.is_none() {
                            current = Some(state.current_sync_committee().clone_arc());
                        }

                        if next.is_none() {
                            next = Some(state.next_sync_committee().clone_arc());
                        }
                    }
                    StateRow::Frame(frame) => {
                        if current.is_none() {
                            current = Some(
                                frame
                                    .current_sync_committee()?
                                    .context(Error::FieldMissing)?,
                            );
                        }

                        if next.is_none() {
                            next = Some(frame.next_sync_committee()?.context(Error::FieldMissing)?);
                        }
                    }
                    StateRow::Delta(delta) => {
                        if current.is_none() {
                            current = delta
                                .current_sync_committee()?
                                .context(Error::FieldMissing)?
                                .into_changed();
                        }

                        if next.is_none() {
                            next = delta
                                .next_sync_committee()?
                                .context(Error::FieldMissing)?
                                .into_changed();
                        }
                    }
                }

                if let Some(current) = &current
                    && let Some(next) = &next
                {
                    return Ok(Some(
                        stored_slot.map(|_| (current.clone_arc(), next.clone_arc())),
                    ));
                }
            }
        }

        let Some(state) = self.state_at_slot_blocking(slot)? else {
            return Ok(None);
        };

        let Some(altair) = state.value.post_altair() else {
            bail!("Pre-Altair states don't have sync committees")
        };

        Ok(Some(WithStatus {
            value: (
                altair.current_sync_committee().clone_arc(),
                altair.next_sync_committee().clone_arc(),
            ),
            status: state.status,
            finalized: state.finalized,
        }))
    }

    pub fn proposer_lookahead_at_slot(
        &self,
        slot: Slot,
    ) -> Result<Option<WithStatus<ProposerLookahead<P>>>> {
        self.ensure_slot_reachable(slot)?;

        if let Some(state) = self.state_in_memory(slot)? {
            let Some(fulu) = state.value.post_fulu() else {
                bail!("Pre-Fulu states don't have proposer lookahead")
            };

            return Ok(Some(WithStatus {
                value: fulu.proposer_lookahead().clone(),
                status: state.status,
                finalized: state.finalized,
            }));
        }

        if self.chain_config().phase_at_slot::<P>(slot) < Phase::Fulu {
            bail!("Pre-Fulu states don't have proposer lookahead");
        }

        let requested_epoch = misc::compute_epoch_at_slot::<P>(slot);

        if let Some(stored_slot) = self.slot_before_or_at(slot)?
            && misc::compute_epoch_at_slot::<P>(stored_slot.value) == requested_epoch
        {
            let mut patches = vec![];

            let walker = self.storage().walk(stored_slot.value)?;

            for row in &walker {
                let mut proposer_lookahead = match row? {
                    StateRow::Delta(delta) => {
                        patches.push(delta.proposer_lookahead()?.context(Error::FieldMissing)?);
                        continue;
                    }
                    StateRow::Frame(frame) => {
                        frame.proposer_lookahead()?.context(Error::FieldMissing)?
                    }
                    StateRow::State(state) => state
                        .post_fulu()
                        .context(Error::FieldMissing)?
                        .proposer_lookahead()
                        .clone(),
                };

                for patch in patches.into_iter().rev() {
                    patch.apply(&mut proposer_lookahead)?;
                }

                return Ok(Some(stored_slot.map(|_| proposer_lookahead)));
            }
        }

        let Some(state) = self.state_at_slot_blocking(slot)? else {
            return Ok(None);
        };

        let Some(fulu) = state.value.post_fulu() else {
            bail!("Pre-Fulu states don't have proposer lookahead")
        };

        Ok(Some(WithStatus {
            value: fulu.proposer_lookahead().clone(),
            status: state.status,
            finalized: state.finalized,
        }))
    }

    pub fn ptc_at_slot(
        &self,
        slot: Slot,
        ptc_slot: Slot,
    ) -> Result<Option<WithStatus<Vec<ValidatorIndex>>>> {
        self.ensure_slot_reachable(slot)?;

        if let Some(state) = self.state_in_memory(slot)? {
            let ptc = accessors::get_ptc(self.chain_config(), &*state.value, ptc_slot)?.to_vec();

            return Ok(Some(state.map(|_| ptc)));
        }

        let requested_epoch = misc::compute_epoch_at_slot::<P>(slot);

        // TODO(PQ): Read PQ committees from storage too, instead of loading the whole state.
        if self.chain_config().phase_at_slot::<P>(slot) < Phase::Izar
            && let Some(stored_slot) = self.slot_before_or_at(slot)?
            && misc::compute_epoch_at_slot::<P>(stored_slot.value) == requested_epoch
        {
            let mut index =
                accessors::ptc_window_index::<P>(self.chain_config(), requested_epoch, ptc_slot)?;

            let walker = self.storage().walk(stored_slot.value)?;

            for row in &walker {
                let ptc = match row? {
                    StateRow::Delta(delta) => {
                        let patch = delta
                            .ptc_window()?
                            .context(Error::FieldMissing)?
                            .into_inner();

                        match patch.committee(index)? {
                            Either::Left(ptc) => ptc,
                            Either::Right(base_index) => {
                                index = base_index;
                                continue;
                            }
                        }
                    }
                    StateRow::Frame(frame) => frame
                        .ptc_window()?
                        .context(Error::FieldMissing)?
                        .get(index)?
                        .clone(),
                    StateRow::State(state) => state
                        .post_gloas()
                        .and_then(PostGloasBeaconState::ptc_window)
                        .context(Error::FieldMissing)?
                        .get(index)?
                        .clone(),
                };

                return Ok(Some(stored_slot.map(|_| ptc.into_iter().collect())));
            }
        }

        let Some(state) = self.state_at_slot_blocking(slot)? else {
            return Ok(None);
        };

        let ptc = accessors::get_ptc(self.chain_config(), &*state.value, ptc_slot)?.to_vec();

        Ok(Some(state.map(|_| ptc)))
    }

    #[expect(clippy::type_complexity)]
    pub fn balances_at_slot(
        &self,
        slot: Slot,
    ) -> Result<Option<WithStatus<(PubkeyList, Box<dyn SszListMut<Gwei>>)>>> {
        self.ensure_slot_reachable(slot)?;

        if let Some(state) = self.state_in_memory(slot)? {
            return Ok(Some(state.map(|state| {
                (
                    state.validators().pubkeys().clone(),
                    state.balances().clone_boxed_mut(),
                )
            })));
        }

        if self.finalized_pubkeys_fit(slot)
            && let Some(stored_slot) = self.slot_before_or_at(slot)?
            && let Some(derived_patches) = self.storage().slot_patches(
                stored_slot.value,
                slot,
                DerivedFields::balance_patches,
            )?
        {
            let mut patches = vec![];

            let walker = self.storage().walk(stored_slot.value)?;

            for row in &walker {
                let mut balances = match row? {
                    StateRow::Delta(delta) => {
                        patches.push(delta.balances()?);
                        continue;
                    }
                    StateRow::Frame(frame) => frame.balances()?,
                    StateRow::State(state) => state.balances().clone_boxed_mut(),
                };

                for patch in patches.into_iter().rev() {
                    patch.apply(&mut *balances)?;
                }

                for patch in derived_patches {
                    patch.apply(&mut *balances)?;
                }

                return Ok(Some(
                    stored_slot.map(|_| (self.finalized_pubkeys(), balances)),
                ));
            }
        }

        Ok(self.state_at_slot_blocking(slot)?.map(|state| {
            state.map(|state| {
                (
                    state.validators().pubkeys().clone(),
                    state.balances().clone_boxed_mut(),
                )
            })
        }))
    }

    #[expect(clippy::type_complexity)]
    pub fn validators_and_balances_at_slot(
        &self,
        slot: Slot,
    ) -> Result<Option<WithStatus<(RawValidatorList, Box<dyn SszListMut<Gwei>>)>>> {
        self.ensure_slot_reachable(slot)?;

        if let Some(state) = self.state_in_memory(slot)? {
            return Ok(Some(state.map(|state| {
                let (pubkeys, effective_balances, partial_validators) =
                    state.validators().columns();

                let validators = RawValidatorList::from_columns(
                    pubkeys.clone(),
                    effective_balances.clone(),
                    partial_validators.clone(),
                );

                (validators, state.balances().clone_boxed_mut())
            })));
        }

        if self.finalized_pubkeys_fit(slot)
            && let Some(stored_slot) = self.slot_before_or_at(slot)?
            && let Some((derived_validator_patches, derived_balance_patches)) = self
                .storage()
                .slot_patches(stored_slot.value, slot, |fields, count| {
                    fields
                        .validator_patches(count)
                        .zip(fields.balance_patches(count))
                })?
        {
            let mut validator_patches = vec![];
            let mut balance_patches = vec![];

            let walker = self.storage().walk(stored_slot.value)?;

            for row in &walker {
                let (mut columns, mut balances) = match row? {
                    StateRow::Delta(delta) => {
                        validator_patches.push(delta.validators()?);
                        balance_patches.push(delta.balances()?);
                        continue;
                    }
                    StateRow::Frame(frame) => (
                        (frame.partial_validators()?, frame.effective_balances()?),
                        frame.balances()?,
                    ),
                    StateRow::State(state) => {
                        let (_, effective_balances, partial_validators) =
                            state.validators().columns();

                        (
                            (partial_validators.clone(), effective_balances.clone()),
                            state.balances().clone_boxed_mut(),
                        )
                    }
                };

                for patch in validator_patches.into_iter().rev() {
                    patch.apply(&mut columns)?;
                }

                for patch in balance_patches.into_iter().rev() {
                    patch.apply(&mut *balances)?;
                }

                for patch in derived_validator_patches {
                    patch.apply(&mut columns)?;
                }

                for patch in derived_balance_patches {
                    patch.apply(&mut *balances)?;
                }

                let (partial_validators, effective_balances) = columns;
                let pubkeys = self.finalized_pubkeys().prefix(partial_validators.len());

                let validators =
                    RawValidatorList::from_columns(pubkeys, effective_balances, partial_validators);

                return Ok(Some(stored_slot.map(|_| (validators, balances))));
            }
        }

        Ok(self.state_at_slot_blocking(slot)?.map(|state| {
            state.map(|state| {
                let (pubkeys, effective_balances, partial_validators) =
                    state.validators().columns();

                let validators = RawValidatorList::from_columns(
                    pubkeys.clone(),
                    effective_balances.clone(),
                    partial_validators.clone(),
                );

                (validators, state.balances().clone_boxed_mut())
            })
        }))
    }

    #[expect(clippy::type_complexity)]
    pub fn validators_and_randao_mixes_at_slot(
        &self,
        slot: Slot,
    ) -> Result<Option<WithStatus<((PartialValidatorList, EffectiveBalanceList), RandaoMixes<P>)>>>
    {
        self.ensure_slot_reachable(slot)?;

        if let Some(state) = self.state_in_memory(slot)? {
            return Ok(Some(state.map(|state| {
                let (_, effective_balances, partial_validators) = state.validators().columns();

                (
                    (partial_validators.clone(), effective_balances.clone()),
                    state.randao_mixes().clone(),
                )
            })));
        }

        if let Some(stored_slot) = self.slot_before_or_at(slot)?
            && let Some((derived_validator_patches, randao_mix)) =
                self.storage()
                    .slot_patches(stored_slot.value, slot, |fields, count| {
                        fields
                            .validator_patches(count)
                            .zip(fields.randao_mix(count))
                            .map(|(patches, mix)| (patches, Some(mix)))
                    })?
        {
            let mut validator_patches = vec![];
            let mut randao_patches = vec![];

            let walker = self.storage().walk(stored_slot.value)?;

            for row in &walker {
                let (mut columns, mut randao_mixes) = match row? {
                    StateRow::Delta(delta) => {
                        validator_patches.push(delta.validators()?);
                        randao_patches.push(delta.randao_mixes()?);
                        continue;
                    }
                    StateRow::Frame(frame) => (
                        (frame.partial_validators()?, frame.effective_balances()?),
                        frame.randao_mixes()?,
                    ),
                    StateRow::State(state) => {
                        let (_, effective_balances, partial_validators) =
                            state.validators().columns();

                        (
                            (partial_validators.clone(), effective_balances.clone()),
                            state.randao_mixes().clone(),
                        )
                    }
                };

                for patch in validator_patches.into_iter().rev() {
                    patch.apply(&mut columns)?;
                }

                for patch in randao_patches.into_iter().rev() {
                    patch.apply(&mut randao_mixes)?;
                }

                for patch in derived_validator_patches {
                    patch.apply(&mut columns)?;
                }

                if let Some(randao_mix) = randao_mix {
                    *randao_mixes.mod_index_mut(misc::compute_epoch_at_slot::<P>(slot)) =
                        randao_mix;
                }

                return Ok(Some(stored_slot.map(|_| (columns, randao_mixes))));
            }
        }

        Ok(self.state_at_slot_blocking(slot)?.map(|state| {
            state.map(|state| {
                let (_, effective_balances, partial_validators) = state.validators().columns();

                (
                    (partial_validators.clone(), effective_balances.clone()),
                    state.randao_mixes().clone(),
                )
            })
        }))
    }

    /// The shuffled active validators of `epoch`, computed from the state at `slot`.
    pub fn shuffled_active_validator_indices(
        &self,
        slot: Slot,
        epoch: Epoch,
    ) -> Result<Option<PackedIndices>> {
        // The active validators of PQ are its attesting sets, not those active in the registry.
        // TODO(PQ): Read them from stored fields instead of loading the state.
        if self.chain_config().phase_at_slot::<P>(slot) >= Phase::Izar {
            let Some(WithStatus { value: state, .. }) =
                self.state_at_slot_checked_blocking(slot)?
            else {
                return Ok(None);
            };

            let relative_epoch = accessors::relative_epoch(&state, epoch)?;
            let indices = accessors::active_validator_indices_shuffled(&state, relative_epoch)?;

            return Ok(Some(indices.clone()));
        }

        if let Some((active, seed_mix)) = self.active_validators_and_seed_mix_at_epoch(epoch)? {
            let seed = accessors::compute_seed_from_mix(seed_mix, epoch, DOMAIN_BEACON_ATTESTER);

            let ordered = accessors::pack_indices(
                active.iter_ones().map(|index| {
                    ValidatorIndex::try_from(index).expect("validator indices fit in u64")
                }),
                active.len(),
            );

            return Ok(Some(accessors::shuffle_indices::<P>(&ordered, seed)));
        }

        let Some(WithStatus { value, .. }) = self.validators_and_randao_mixes_at_slot(slot)? else {
            return Ok(None);
        };

        let ((partial_validators, _), randao_mixes) = value;

        accessors::compute_shuffled_active_validator_indices::<P>(
            &partial_validators,
            &randao_mixes,
            epoch,
        )
        .map(Some)
    }

    pub fn pending_deposits_at_slot(
        &self,
        slot: Slot,
    ) -> Result<Option<WithStatus<Box<dyn SszListMut<PendingDeposit>>>>> {
        self.ensure_slot_reachable(slot)?;

        if let Some(state) = self.state_in_memory(slot)? {
            let Some(electra) = state.value.post_electra() else {
                bail!("Pre-Electra states don't have pending deposits")
            };

            return Ok(Some(WithStatus {
                value: electra.pending_deposits().clone_boxed_mut(),
                status: state.status,
                finalized: state.finalized,
            }));
        }

        if self.chain_config().phase_at_slot::<P>(slot) < Phase::Electra {
            bail!("Pre-Electra states don't have pending deposits");
        }

        if let Some(stored_slot) = self.slot_before_or_at(slot)?
            && let Some(derived_patches) = self.storage().slot_patches(
                stored_slot.value,
                slot,
                DerivedFields::pending_deposit_patches,
            )?
        {
            let mut patches = vec![];

            let walker = self.storage().walk(stored_slot.value)?;

            for row in &walker {
                let mut pending_deposits = match row? {
                    StateRow::Delta(delta) => {
                        patches.push(delta.pending_deposits()?.context(Error::FieldMissing)?);
                        continue;
                    }
                    StateRow::Frame(frame) => {
                        frame.pending_deposits()?.context(Error::FieldMissing)?
                    }
                    StateRow::State(state) => state
                        .post_electra()
                        .context(Error::FieldMissing)?
                        .pending_deposits()
                        .clone_boxed_mut(),
                };

                for patch in patches.into_iter().rev() {
                    patch.apply(&mut *pending_deposits)?;
                }

                for patch in derived_patches {
                    patch.apply(&mut *pending_deposits)?;
                }

                return Ok(Some(stored_slot.map(|_| pending_deposits)));
            }
        }

        let Some(state) = self.state_at_slot_blocking(slot)? else {
            return Ok(None);
        };

        let Some(electra) = state.value.post_electra() else {
            bail!("Pre-Electra states don't have pending deposits")
        };

        Ok(Some(WithStatus {
            value: electra.pending_deposits().clone_boxed_mut(),
            status: state.status,
            finalized: state.finalized,
        }))
    }

    pub fn pending_partial_withdrawals_at_slot(
        &self,
        slot: Slot,
    ) -> Result<Option<WithStatus<Box<dyn SszListMut<PendingPartialWithdrawal>>>>> {
        self.ensure_slot_reachable(slot)?;

        if let Some(state) = self.state_in_memory(slot)? {
            let Some(electra) = state.value.post_electra() else {
                bail!("Pre-Electra states don't have pending partial withdrawals")
            };

            return Ok(Some(WithStatus {
                value: electra.pending_partial_withdrawals().clone_boxed_mut(),
                status: state.status,
                finalized: state.finalized,
            }));
        }

        if self.chain_config().phase_at_slot::<P>(slot) < Phase::Electra {
            bail!("Pre-Electra states don't have pending partial withdrawals");
        }

        if let Some(stored_slot) = self.slot_before_or_at(slot)?
            && let Some(derived_patches) = self.storage().slot_patches(
                stored_slot.value,
                slot,
                DerivedFields::pending_partial_withdrawal_patches,
            )?
        {
            let mut patches = vec![];

            let walker = self.storage().walk(stored_slot.value)?;

            for row in &walker {
                let mut pending_partial_withdrawals = match row? {
                    StateRow::Delta(delta) => {
                        patches.push(
                            delta
                                .pending_partial_withdrawals()?
                                .context(Error::FieldMissing)?,
                        );
                        continue;
                    }
                    StateRow::Frame(frame) => frame
                        .pending_partial_withdrawals()?
                        .context(Error::FieldMissing)?,
                    StateRow::State(state) => state
                        .post_electra()
                        .context(Error::FieldMissing)?
                        .pending_partial_withdrawals()
                        .clone_boxed_mut(),
                };

                for patch in patches.into_iter().rev() {
                    patch.apply(&mut *pending_partial_withdrawals)?;
                }

                for patch in derived_patches {
                    patch.apply(&mut *pending_partial_withdrawals)?;
                }

                return Ok(Some(stored_slot.map(|_| pending_partial_withdrawals)));
            }
        }

        let Some(state) = self.state_at_slot_blocking(slot)? else {
            return Ok(None);
        };

        let Some(electra) = state.value.post_electra() else {
            bail!("Pre-Electra states don't have pending partial withdrawals")
        };

        Ok(Some(WithStatus {
            value: electra.pending_partial_withdrawals().clone_boxed_mut(),
            status: state.status,
            finalized: state.finalized,
        }))
    }

    pub fn pending_consolidations_at_slot(
        &self,
        slot: Slot,
    ) -> Result<Option<WithStatus<Box<dyn SszListMut<PendingConsolidation>>>>> {
        self.ensure_slot_reachable(slot)?;

        if let Some(state) = self.state_in_memory(slot)? {
            let Some(electra) = state.value.post_electra() else {
                bail!("Pre-Electra states don't have pending consolidations")
            };

            return Ok(Some(WithStatus {
                value: electra.pending_consolidations().clone_boxed_mut(),
                status: state.status,
                finalized: state.finalized,
            }));
        }

        if self.chain_config().phase_at_slot::<P>(slot) < Phase::Electra {
            bail!("Pre-Electra states don't have pending consolidations");
        }

        if let Some(stored_slot) = self.slot_before_or_at(slot)?
            && let Some(derived_patches) = self.storage().slot_patches(
                stored_slot.value,
                slot,
                DerivedFields::pending_consolidation_patches,
            )?
        {
            let mut patches = vec![];

            let walker = self.storage().walk(stored_slot.value)?;

            for row in &walker {
                let mut pending_consolidations = match row? {
                    StateRow::Delta(delta) => {
                        patches.push(
                            delta
                                .pending_consolidations()?
                                .context(Error::FieldMissing)?,
                        );
                        continue;
                    }
                    StateRow::Frame(frame) => frame
                        .pending_consolidations()?
                        .context(Error::FieldMissing)?,
                    StateRow::State(state) => state
                        .post_electra()
                        .context(Error::FieldMissing)?
                        .pending_consolidations()
                        .clone_boxed_mut(),
                };

                for patch in patches.into_iter().rev() {
                    patch.apply(&mut *pending_consolidations)?;
                }

                for patch in derived_patches {
                    patch.apply(&mut *pending_consolidations)?;
                }

                return Ok(Some(stored_slot.map(|_| pending_consolidations)));
            }
        }

        let Some(state) = self.state_at_slot_blocking(slot)? else {
            return Ok(None);
        };

        let Some(electra) = state.value.post_electra() else {
            bail!("Pre-Electra states don't have pending consolidations")
        };

        Ok(Some(WithStatus {
            value: electra.pending_consolidations().clone_boxed_mut(),
            status: state.status,
            finalized: state.finalized,
        }))
    }

    pub fn builders_and_finalized_epoch_at_slot(
        &self,
        slot: Slot,
    ) -> Result<Option<WithStatus<(Builders, Epoch)>>> {
        self.ensure_slot_reachable(slot)?;

        if let Some(state) = self.state_in_memory(slot)? {
            let Some(gloas) = state.value.post_gloas() else {
                bail!("Pre-Gloas states don't have builders")
            };

            return Ok(Some(WithStatus {
                value: (gloas.builders().clone(), gloas.finalized_checkpoint().epoch),
                status: state.status,
                finalized: state.finalized,
            }));
        }

        if self.chain_config().phase_at_slot::<P>(slot) < Phase::Gloas {
            bail!("Pre-Gloas states don't have builders");
        }

        if let Some(stored_slot) = self.slot_before_or_at(slot)?
            && misc::compute_epoch_at_slot::<P>(stored_slot.value)
                == misc::compute_epoch_at_slot::<P>(slot)
            && let Some(derived_patches) = self.storage().slot_patches(
                stored_slot.value,
                slot,
                DerivedFields::builder_patches,
            )?
        {
            let mut patches = vec![];
            let mut finalized_checkpoint = None;

            let walker = self.storage().walk(stored_slot.value)?;

            for row in &walker {
                let (mut builders, checkpoint) = match row? {
                    StateRow::Delta(delta) => {
                        patches.push(delta.builders()?.context(Error::FieldMissing)?);
                        finalized_checkpoint =
                            finalized_checkpoint.or(delta.finalized_checkpoint()?.into_changed());
                        continue;
                    }
                    StateRow::Frame(frame) => (
                        frame.builders()?.context(Error::FieldMissing)?,
                        match finalized_checkpoint {
                            Some(checkpoint) => checkpoint,
                            None => frame.finalized_checkpoint()?,
                        },
                    ),
                    StateRow::State(state) => (
                        state
                            .post_gloas()
                            .context(Error::FieldMissing)?
                            .builders()
                            .clone(),
                        finalized_checkpoint.unwrap_or_else(|| state.finalized_checkpoint()),
                    ),
                };

                for patch in patches.into_iter().rev() {
                    patch.apply(&mut builders)?;
                }

                for patch in derived_patches {
                    patch.apply(&mut builders)?;
                }

                return Ok(Some(stored_slot.map(|_| (builders, checkpoint.epoch))));
            }
        }

        let Some(state) = self.state_at_slot_blocking(slot)? else {
            return Ok(None);
        };

        let Some(gloas) = state.value.post_gloas() else {
            bail!("Pre-Gloas states don't have builders")
        };

        Ok(Some(WithStatus {
            value: (gloas.builders().clone(), gloas.finalized_checkpoint().epoch),
            status: state.status,
            finalized: state.finalized,
        }))
    }

    pub fn builder_pending_payments_at_slot(
        &self,
        slot: Slot,
    ) -> Result<Option<WithStatus<BuilderPendingPayments<P>>>> {
        self.ensure_slot_reachable(slot)?;

        if let Some(state) = self.state_in_memory(slot)? {
            let Some(gloas) = state.value.post_gloas() else {
                bail!("Pre-Gloas states don't have builder pending payments")
            };

            return Ok(Some(WithStatus {
                value: gloas.builder_pending_payments().clone(),
                status: state.status,
                finalized: state.finalized,
            }));
        }

        if self.chain_config().phase_at_slot::<P>(slot) < Phase::Gloas {
            bail!("Pre-Gloas states don't have builder pending payments");
        }

        if let Some(stored_slot) = self.slot_before_or_at(slot)?
            && let Some(derived_patches) = self.storage().slot_patches(
                stored_slot.value,
                slot,
                DerivedFields::builder_pending_payment_patches,
            )?
        {
            let mut patches = vec![];

            let walker = self.storage().walk(stored_slot.value)?;

            for row in &walker {
                let mut builder_pending_payments = match row? {
                    StateRow::Delta(delta) => {
                        patches.push(
                            delta
                                .builder_pending_payments()?
                                .context(Error::FieldMissing)?,
                        );
                        continue;
                    }
                    StateRow::Frame(frame) => frame
                        .builder_pending_payments()?
                        .context(Error::FieldMissing)?,
                    StateRow::State(state) => state
                        .post_gloas()
                        .context(Error::FieldMissing)?
                        .builder_pending_payments()
                        .clone(),
                };

                for patch in patches.into_iter().rev() {
                    patch.apply(&mut builder_pending_payments)?;
                }

                for patch in derived_patches {
                    patch.apply(&mut builder_pending_payments)?;
                }

                return Ok(Some(stored_slot.map(|_| builder_pending_payments)));
            }
        }

        let Some(state) = self.state_at_slot_blocking(slot)? else {
            return Ok(None);
        };

        let Some(gloas) = state.value.post_gloas() else {
            bail!("Pre-Gloas states don't have builder pending payments")
        };

        Ok(Some(WithStatus {
            value: gloas.builder_pending_payments().clone(),
            status: state.status,
            finalized: state.finalized,
        }))
    }

    pub fn builder_pending_withdrawals_at_slot(
        &self,
        slot: Slot,
    ) -> Result<Option<WithStatus<BuilderPendingWithdrawals>>> {
        self.ensure_slot_reachable(slot)?;

        if let Some(state) = self.state_in_memory(slot)? {
            let Some(gloas) = state.value.post_gloas() else {
                bail!("Pre-Gloas states don't have builder pending withdrawals")
            };

            return Ok(Some(WithStatus {
                value: gloas.builder_pending_withdrawals().clone(),
                status: state.status,
                finalized: state.finalized,
            }));
        }

        if self.chain_config().phase_at_slot::<P>(slot) < Phase::Gloas {
            bail!("Pre-Gloas states don't have builder pending withdrawals");
        }

        if let Some(stored_slot) = self.slot_before_or_at(slot)?
            && let Some(derived_patches) = self.storage().slot_patches(
                stored_slot.value,
                slot,
                DerivedFields::builder_pending_withdrawal_patches,
            )?
        {
            let mut patches = vec![];

            let walker = self.storage().walk(stored_slot.value)?;

            for row in &walker {
                let mut builder_pending_withdrawals = match row? {
                    StateRow::Delta(delta) => {
                        patches.push(
                            delta
                                .builder_pending_withdrawals()?
                                .context(Error::FieldMissing)?,
                        );
                        continue;
                    }
                    StateRow::Frame(frame) => frame
                        .builder_pending_withdrawals()?
                        .context(Error::FieldMissing)?,
                    StateRow::State(state) => state
                        .post_gloas()
                        .context(Error::FieldMissing)?
                        .builder_pending_withdrawals()
                        .clone(),
                };

                for patch in patches.into_iter().rev() {
                    patch.apply(&mut builder_pending_withdrawals)?;
                }

                for patch in derived_patches {
                    patch.apply(&mut builder_pending_withdrawals)?;
                }

                return Ok(Some(stored_slot.map(|_| builder_pending_withdrawals)));
            }
        }

        let Some(state) = self.state_at_slot_blocking(slot)? else {
            return Ok(None);
        };

        let Some(gloas) = state.value.post_gloas() else {
            bail!("Pre-Gloas states don't have builder pending withdrawals")
        };

        Ok(Some(WithStatus {
            value: gloas.builder_pending_withdrawals().clone(),
            status: state.status,
            finalized: state.finalized,
        }))
    }

    pub fn randao_mix_at_slot(&self, slot: Slot, epoch: Epoch) -> Result<Option<WithStatus<H256>>> {
        self.ensure_slot_reachable(slot)?;

        if let Some(state) = self.state_in_memory(slot)? {
            return Ok(Some(
                state.map(|state| accessors::get_randao_mix(&*state, epoch)),
            ));
        }

        let mix_slot = if epoch == misc::compute_epoch_at_slot::<P>(slot) {
            // If mix is requested for current epoch, then we need to return
            // what randao_mix was so far for current slot.
            slot
        } else {
            // If mix is requested for past epoch, then such mix is frozen
            // already - we can read the value directly from last slot at
            // requested epoch.
            misc::compute_start_slot_at_epoch::<P>(epoch.saturating_add(1)).saturating_sub(1)
        };

        let storage = self.storage();

        if let Some(status) = self.finalized_status(slot)
            && let Some(stored_slot) = storage.stored_slot_before_or_at(mix_slot)?
            && let Some(fields) = storage.derived_fields(stored_slot)?
            && let Some(randao_mix) =
                fields.randao_mix(usize::try_from(mix_slot.saturating_sub(stored_slot))?)
        {
            return Ok(Some(WithStatus {
                value: randao_mix,
                status,
                finalized: true,
            }));
        }

        Ok(self
            .state_at_slot_blocking(slot)?
            .map(|state| state.map(|state| accessors::get_randao_mix(&*state, epoch))))
    }

    pub fn total_active_balance_at_slot(&self, slot: Slot) -> Result<Option<WithStatus<Gwei>>> {
        self.ensure_slot_reachable(slot)?;

        if let Some(state) = self.state_in_memory(slot)? {
            return Ok(Some(
                state.map(|state| accessors::total_active_balance(&*state)),
            ));
        }

        let requested_epoch = misc::compute_epoch_at_slot::<P>(slot);

        if let Some(stored_slot) = self.slot_before_or_at(slot)?
            && misc::compute_epoch_at_slot::<P>(stored_slot.value) == requested_epoch
            && let Some(fields) = self.storage().derived_fields(stored_slot.value)?
        {
            return Ok(Some(stored_slot.map(|_| fields.total_active_balance())));
        }

        Ok(self
            .state_at_slot_blocking(slot)?
            .map(|state| state.map(|state| accessors::total_active_balance(&*state))))
    }

    pub fn active_validators_and_seed_mix_at_epoch(
        &self,
        epoch: Epoch,
    ) -> Result<Option<(BitVec<u8>, H256)>> {
        let slot = misc::compute_start_slot_at_epoch::<P>(epoch);

        if !self.store_snapshot().is_slot_finalized(slot) {
            return Ok(None);
        }

        // PQ committees are drawn from attesting sets and proposers from candidates.
        // Neither is the set of active validators.
        if self.chain_config().phase_at_slot::<P>(slot) >= Phase::Izar {
            return Ok(None);
        }

        let Some(mix_epoch) = epoch.checked_sub(P::MinSeedLookahead::U64.saturating_add(1)) else {
            return Ok(None);
        };

        let mix_slot =
            misc::compute_start_slot_at_epoch::<P>(mix_epoch.saturating_add(1)).saturating_sub(1);

        let storage = self.storage();

        let Some(mix_stored_slot) = storage.stored_slot_before_or_at(mix_slot)? else {
            return Ok(None);
        };

        let Some(mix_fields) = storage.derived_fields(mix_stored_slot)? else {
            return Ok(None);
        };

        let Some(seed_mix) =
            mix_fields.randao_mix(usize::try_from(mix_slot.saturating_sub(mix_stored_slot))?)
        else {
            return Ok(None);
        };

        let snapshot_slot = misc::compute_start_slot_at_epoch::<P>(ValidatorSnapshot::epoch(
            self.chain_config(),
            epoch,
        ));

        let Some(snapshot_fields) = storage.derived_fields(snapshot_slot)? else {
            return Ok(None);
        };

        let Some(snapshot) = snapshot_fields.validator_snapshot() else {
            return Ok(None);
        };

        let mut active = snapshot.active.to_bitvec();

        if slot != snapshot_slot {
            let Some(fields) = storage.derived_fields(slot)? else {
                return Ok(None);
            };

            fields.apply_active_changes(&mut active)?;
        }

        Ok(Some((active, seed_mix)))
    }

    pub fn validator_records_at_slot(&self, slot: Slot) -> Result<Option<ValidatorRecords>> {
        if !self.store_snapshot().is_slot_finalized(slot) {
            return Ok(None);
        }

        let config = self.chain_config();
        let storage = self.storage();
        let epoch = misc::compute_epoch_at_slot::<P>(slot);
        let epoch_slot = misc::compute_start_slot_at_epoch::<P>(epoch);

        let snapshot_slot =
            misc::compute_start_slot_at_epoch::<P>(ValidatorSnapshot::epoch(config, epoch));

        let anchor_slot = storage.anchor_slot.load(Ordering::SeqCst);

        let Some(state_diffs) = core::iter::once(epoch_slot)
            .chain(
                storage
                    .hierarchy
                    .spine::<P>(config, anchor_slot, epoch_slot),
            )
            .position(|node| node == snapshot_slot)
        else {
            return Ok(None);
        };

        let Some(snapshot_fields) = storage.derived_fields(snapshot_slot)? else {
            return Ok(None);
        };

        let Some(snapshot) = snapshot_fields.validator_snapshot() else {
            return Ok(None);
        };

        let epoch_fields = if epoch_slot == snapshot_slot {
            None
        } else {
            let Some(fields) = storage.derived_fields(epoch_slot)? else {
                return Ok(None);
            };

            Some(fields)
        };

        let epoch_fields = epoch_fields.as_ref().unwrap_or(&snapshot_fields);

        let Some(slot_patches) =
            epoch_fields.validator_patches(usize::try_from(slot.saturating_sub(epoch_slot))?)
        else {
            return Ok(None);
        };

        let mut state_diff_patches = vec![];
        let mut columns = None;

        let walker = storage.walk(epoch_slot)?;

        for row in (&walker).into_iter().take(state_diffs) {
            match row? {
                StateRow::Delta(delta) => state_diff_patches.push(delta.validators()?.into_inner()),
                StateRow::Frame(_) => return Ok(None),
                StateRow::State(state) => {
                    let (_, effective_balances, validators) = state.validators().columns();

                    columns = Some((
                        effective_balances.iter().copied().collect(),
                        validators
                            .iter()
                            .map(|validator| validator.slashed)
                            .collect(),
                    ));

                    break;
                }
            }
        }

        let (mut effective_balances, mut slashed) = columns.unwrap_or_else(|| {
            (
                snapshot.effective_balances.iter().copied().collect(),
                snapshot.slashed.to_bitvec(),
            )
        });

        for patch in state_diff_patches.into_iter().rev().chain(slot_patches) {
            patch.apply_to_effective_balances_and_slashed(&mut effective_balances, &mut slashed)?;
        }

        let mut active = snapshot.active.to_bitvec();

        epoch_fields.apply_active_changes(&mut active)?;

        active.resize(effective_balances.len(), false);

        Ok(Some(ValidatorRecords {
            effective_balances,
            active,
            slashed,
        }))
    }

    pub fn attestation_reward_columns(
        &self,
        epoch: Epoch,
    ) -> Result<Option<AttestationRewardColumns>> {
        let start_slot = misc::compute_start_slot_at_epoch::<P>(epoch.saturating_add(1));
        let next_start_slot = misc::compute_start_slot_at_epoch::<P>(epoch.saturating_add(2));

        if !self.store_snapshot().is_slot_finalized(next_start_slot) {
            return Ok(None);
        }

        let storage = self.storage();

        if storage.stored_slot_before_or_at(start_slot)? != Some(start_slot)
            || storage.stored_slot_before_or_at(next_start_slot)? != Some(next_start_slot)
        {
            return Ok(None);
        }

        let Some(fields) = storage.derived_fields(start_slot)? else {
            return Ok(None);
        };

        let Some(reward_inputs) = fields.reward_inputs() else {
            return Ok(None);
        };

        let Some((nonzero_score_positions, nonzero_scores)) = storage
            .derived_fields(next_start_slot)?
            .and_then(|fields| fields.inactivity_scores())
        else {
            return Ok(None);
        };

        let Some(checkpoints) = self.finality_checkpoints_at_slot(next_start_slot)? else {
            return Ok(None);
        };

        let mut patches = vec![];

        let walker = storage.walk(start_slot)?;

        for row in &walker {
            let mut participation = match row? {
                StateRow::Delta(delta) => {
                    patches.push(
                        delta
                            .previous_epoch_participation()?
                            .context(Error::FieldMissing)?,
                    );
                    continue;
                }
                StateRow::Frame(frame) => frame
                    .previous_epoch_participation()?
                    .context(Error::FieldMissing)?,
                StateRow::State(state) => state
                    .post_altair()
                    .context(Error::FieldMissing)?
                    .previous_epoch_participation()
                    .clone_boxed_mut(),
            };

            for patch in patches.into_iter().rev() {
                patch.apply(&mut *participation)?;
            }

            reward_inputs
                .late_participation
                .apply(&mut *participation)?;

            let mut inactivity_scores = vec![0; participation.len_usize()];
            let mut nonzero_scores = nonzero_scores.into_iter();

            nonzero_score_positions.apply_by_index(|index| {
                let score = usize::try_from(index)
                    .ok()
                    .and_then(|index| inactivity_scores.get_mut(index))
                    .ok_or(diff::Error::PatchIndexOutOfBounds)?;

                *score = nonzero_scores
                    .next()
                    .ok_or(diff::Error::InvalidPatchEncoding)?;

                Ok(())
            })?;

            return Ok(Some(AttestationRewardColumns {
                scalars: EpochRewardScalars {
                    in_inactivity_leak: epoch.saturating_sub(checkpoints.value.finalized.epoch)
                        > P::MIN_EPOCHS_TO_INACTIVITY_PENALTY,
                    total_active_balance: fields.total_active_balance(),
                    source_balance: reward_inputs.source_balance,
                    target_balance: reward_inputs.target_balance,
                    head_balance: reward_inputs.head_balance,
                },
                participation: participation.iter().copied().collect(),
                inactivity_scores,
                eligibility_edits: reward_inputs.eligibility_edits,
            }));
        }

        Ok(None)
    }

    pub fn block_rewards(
        &self,
        block: WithStatus<StoredBlock<P>>,
    ) -> Result<WithStatus<BlockRewards>> {
        let WithStatus {
            value: block,
            status,
            finalized,
        } = block;

        let slot = block.message().slot();
        let storage = self.storage();

        if finalized
            && let Some(stored_slot) = storage.stored_slot_before_or_at(slot)?
            && misc::compute_epoch_at_slot::<P>(stored_slot)
                == misc::compute_epoch_at_slot::<P>(slot)
            && let Some(count) = slot.checked_sub(stored_slot)
            && let Some(fields) = storage.derived_fields(stored_slot)?
            && let Some(rewards) = fields.rewards(usize::try_from(count)?)
        {
            return Ok(WithStatus {
                value: rewards.into(),
                status,
                finalized,
            });
        }

        if slot == GENESIS_SLOT {
            return Ok(WithStatus {
                value: BlockRewards::default(),
                status,
                finalized,
            });
        }

        let state =
            self.preprocessed_state_post_block_blocking(block.message().parent_root(), slot)?;

        let (_, rewards) = match block {
            StoredBlock::Full(block) => self
                .block_processor()
                .process_trusted_block_with_report(state, &Arc::unwrap_or_clone(block).into())?,
            StoredBlock::Blinded(block) => {
                let (block, _) = Arc::unwrap_or_clone(block).split();

                self.block_processor()
                    .process_trusted_blinded_block_with_report(state, &block)?
            }
        };

        Ok(WithStatus {
            value: rewards.unwrap_or_default(),
            status,
            finalized,
        })
    }

    /// Whether the finalized public keys are of the kind a state at `slot` has. The Izar upgrade
    /// replaces BLS keys with XMSS ones, so other slots take the slow path.
    fn finalized_pubkeys_fit(&self, slot: Slot) -> bool {
        let post_izar = self.chain_config().phase_at_slot::<P>(slot) >= Phase::Izar;

        post_izar
            == self
                .store_snapshot()
                .finalized_validators()
                .has_xmss_pubkeys()
    }

    #[must_use]
    pub fn finalized_pubkeys(&self) -> PubkeyList {
        self.store_snapshot()
            .finalized_validators()
            .pubkeys()
            .clone()
    }

    pub fn slot_by_state_root_blocking(
        &self,
        state_root: H256,
    ) -> Result<Option<WithStatus<Slot>>> {
        let snapshot = self.snapshot();
        let store = &snapshot.store_snapshot;

        if let Some(chain_link) = store.chain_link_by_state_root(state_root) {
            return Ok(Some(WithStatus {
                value: chain_link.slot(),
                status: chain_link.payload_status,
                finalized: store.is_slot_finalized(chain_link.slot()),
            }));
        }

        let pruned_up_to_slot = self.storage().pruned_up_to_slot()?;

        if let Some(slot) = self
            .storage()
            .slot_by_state_root(state_root)?
            .filter(|slot| *slot >= pruned_up_to_slot)
        {
            return Ok(Some(WithStatus::valid(slot, store.is_slot_finalized(slot))));
        }

        Ok(
            slot_in_memory_state_roots(&snapshot, state_root)?.map(|slot| WithStatus {
                value: slot,
                status: store
                    .chain_link_before_or_at(slot)
                    .map_or(PayloadStatus::Valid, |chain_link| {
                        store.reported_payload_status(chain_link)
                    }),
                finalized: store.is_slot_finalized(slot),
            }),
        )
    }

    #[must_use]
    pub fn last_finalized_block_root(&self) -> WithStatus<H256> {
        let store = self.store_snapshot();
        let chain_link = store.last_finalized();

        WithStatus {
            value: chain_link.block_root,
            status: chain_link.payload_status,
            finalized: true,
        }
    }

    #[must_use]
    pub fn last_finalized_block(&self) -> WithStatus<Arc<SignedBeaconBlock<P>>> {
        let store = self.store_snapshot();
        let chain_link = store.last_finalized();

        WithStatus {
            value: chain_link.block.clone_arc(),
            status: chain_link.payload_status,
            finalized: true,
        }
    }

    /// Returns the post-state of the finalized block.
    ///
    /// The returned state may be older than the target state of the finalized checkpoint.
    /// It's not clear which of them `finalized` refers to in the [Eth Beacon Node API].
    ///
    /// [Eth Beacon Node API]: https://ethereum.github.io/beacon-APIs/
    #[must_use]
    pub fn last_finalized_state(&self) -> WithStatus<Arc<BeaconState<P>>> {
        let store = self.store_snapshot();
        let chain_link = store.last_finalized();

        WithStatus {
            value: chain_link.state(&store),
            status: chain_link.payload_status,
            finalized: true,
        }
    }

    pub fn finalized_block_root_before_or_at(&self, slot: Slot) -> Result<Option<H256>> {
        match self.store_snapshot().finalized_before_or_at(slot) {
            Some(chain_link) => Ok(Some(chain_link.block_root)),
            None => self.storage().block_root_before_or_at_slot(slot),
        }
    }

    pub fn block_root_before_or_at_slot(&self, slot: Slot) -> Result<Option<H256>> {
        match self.store_snapshot().chain_link_before_or_at(slot) {
            Some(chain_link) => Ok(Some(chain_link.block_root)),
            None => self.storage().block_root_before_or_at_slot(slot),
        }
    }

    #[must_use]
    pub fn checkpoint_state_before_or_at(
        &self,
        checkpoint: Checkpoint,
    ) -> Option<Arc<BeaconState<P>>> {
        self.snapshot().checkpoint_state_before_or_at(checkpoint)
    }

    pub fn checkpoint_state_blocking(
        &self,
        checkpoint: Checkpoint,
    ) -> Result<Option<Arc<BeaconState<P>>>> {
        self.snapshot().checkpoint_state_blocking(checkpoint)
    }

    #[must_use]
    pub fn finalized_checkpoint(&self) -> Checkpoint {
        self.store_snapshot().finalized_checkpoint()
    }

    // The [Eth Beacon Node API specification] does not say if `GET /eth/v2/debug/beacon/heads`
    // should return non-viable forks. We return all of them.
    //
    // [Eth Beacon Node API specification]: https://ethereum.github.io/beacon-APIs/
    #[must_use]
    pub fn fork_tips(&self) -> Vec<ForkTip> {
        let store = self.store_snapshot();

        if store.unfinalized().is_empty() {
            return vec![
                (
                    store.head(),
                    store.head_node_payload_status().is_optimistic(),
                )
                    .into(),
            ];
        }

        // See `Store::reported_payload_status`.
        store
            .unfinalized_fork_tips()
            .map(|chain_link| {
                let is_optimistic = store.reported_payload_status(chain_link).is_optimistic();
                (chain_link, is_optimistic)
            })
            .map_into()
            .collect_vec()
    }

    #[must_use]
    pub fn fork_choice_context(&self) -> ForkChoiceContext {
        let store = self.store_snapshot();

        let fork_choice_nodes = store
            .unfinalized()
            .values()
            .flatten()
            .map(|unfinalized_block| {
                let chain_link = &unfinalized_block.chain_link;

                FCNode {
                    slot: chain_link.slot(),
                    block_root: chain_link.block_root,
                    parent_root: chain_link.parent_root(),
                    justified_epoch: chain_link.current_justified_checkpoint.epoch,
                    finalized_epoch: chain_link.finalized_checkpoint.epoch,
                    validity: chain_link.payload_status,
                    weight: unfinalized_block.attesting_balances.pending,
                    execution_block_hash: chain_link.execution_block_hash().unwrap_or_default(),
                }
            })
            .collect();

        ForkChoiceContext {
            justified_checkpoint: store.justified_checkpoint(),
            finalized_checkpoint: store.finalized_checkpoint(),
            fork_choice_nodes,
        }
    }

    #[must_use]
    pub fn has_current_slot_blocks_in_processing(&self) -> bool {
        self.store_snapshot()
            .has_current_slot_blocks_in_processing()
    }

    // The `head*` methods report the status of the payload the head rests on.
    // Post-Gloas that depends on the node fork choice resolves the head to.
    // Head events report the same. See `Store::head_node_payload_status`.
    // Queries by slot, root or state root report the same for the head.
    // See `Store::reported_payload_status`.
    #[must_use]
    pub fn head(&self) -> WithStatus<ChainLink<P>> {
        let store = self.store_snapshot();
        let head = store.head();

        WithStatus {
            value: head.clone(),
            status: store.head_node_payload_status(),
            finalized: store.is_slot_finalized(head.slot()),
        }
    }

    #[must_use]
    pub fn head_before_or_at(&self, slot: Slot) -> Option<ChainLink<P>> {
        let store = self.store_snapshot();
        let head = store.head();

        if head.slot() <= slot {
            return Some(head.clone());
        }

        store.chain_link_before_or_at(slot).cloned()
    }

    #[must_use]
    pub fn head_with_payload_status(&self) -> (ChainLink<P>, ExecutionPayloadStatus) {
        let store = self.store_snapshot();
        let (head, payload_status) = store.head_with_payload_status();

        (head.clone(), payload_status)
    }

    #[must_use]
    pub fn head_slot(&self) -> Slot {
        self.store_snapshot().head().slot()
    }

    #[must_use]
    pub fn head_block_root(&self) -> WithStatus<H256> {
        let store = self.store_snapshot();
        let head = store.head();

        WithStatus {
            value: head.block_root,
            status: store.head_node_payload_status(),
            finalized: store.is_slot_finalized(head.slot()),
        }
    }

    /// The root of the block a proposal for `slot` should build on.
    ///
    /// That is the head, or its parent if the head is to be re-orged.
    /// See [`Store::proposer_head`] for the conditions.
    #[must_use]
    pub fn proposer_head(&self, slot: Slot) -> H256 {
        // A clock before the Unix epoch makes the proposal count as late, which keeps the head.
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();

        self.store_snapshot().proposer_head(slot, now)
    }

    #[must_use]
    pub fn head_block(&self) -> WithStatus<Arc<SignedBeaconBlock<P>>> {
        let store = self.store_snapshot();
        let head = store.head();

        WithStatus {
            value: head.block.clone_arc(),
            status: store.head_node_payload_status(),
            finalized: store.is_slot_finalized(head.slot()),
        }
    }

    #[must_use]
    pub fn head_state(&self) -> WithStatus<Arc<BeaconState<P>>> {
        let store = self.store_snapshot();
        let head = store.head();

        WithStatus {
            value: head.state(&store),
            status: store.head_node_payload_status(),
            finalized: store.is_slot_finalized(head.slot()),
        }
    }

    #[must_use]
    pub fn is_back_synced(&self) -> bool {
        self.store_snapshot().is_back_synced()
    }

    #[must_use]
    pub fn is_forward_synced(&self) -> bool {
        self.store_snapshot().is_forward_synced()
    }

    #[must_use]
    pub fn finished_initial_forward_sync(&self) -> bool {
        self.store_snapshot().finished_initial_forward_sync()
    }

    #[must_use]
    pub fn is_last_slot_of_epoch(&self) -> bool {
        let store = self.store_snapshot();

        store.slot()
            == misc::compute_start_slot_at_epoch::<P>(store.current_epoch().saturating_add(1))
                .saturating_sub(1)
    }

    #[must_use]
    #[instrument(level = "debug", skip_all)]
    pub fn state_by_chain_link(&self, chain_link: &ChainLink<P>) -> Arc<BeaconState<P>> {
        chain_link.state(&self.store_snapshot())
    }

    pub fn state_at_slot_blocking(
        &self,
        slot: Slot,
    ) -> Result<Option<WithStatus<Arc<BeaconState<P>>>>> {
        self.snapshot().state_at_slot_blocking(slot)
    }

    pub fn state_at_slot_checked_blocking(
        &self,
        slot: Slot,
    ) -> Result<Option<WithStatus<Arc<BeaconState<P>>>>> {
        self.ensure_slot_reachable(slot)?;
        self.state_at_slot_blocking(slot)
    }

    fn ensure_slot_reachable(&self, slot: Slot) -> Result<()> {
        let store_epoch = self.store_snapshot().current_epoch();
        let requested_epoch = misc::compute_epoch_at_slot::<P>(slot);
        let max_allowed_epoch = store_epoch.saturating_add(P::MinSeedLookahead::U64);

        // If it is the last slot of an epoch,
        // state at this slot can be used to precompute states for next + P::MIN_SEED_LOOKAHEAD epoch
        if !(requested_epoch == max_allowed_epoch.saturating_add(1) && self.is_last_slot_of_epoch())
        {
            ensure!(
                requested_epoch <= max_allowed_epoch,
                Error::EpochTooFarInTheFuture {
                    requested_epoch,
                    store_epoch,
                },
            );
        }

        Ok(())
    }

    fn state_in_memory(&self, slot: Slot) -> Result<Option<WithStatus<Arc<BeaconState<P>>>>> {
        let store = self.store_snapshot();
        let state_cache = self.state_cache();

        let chain_link = store.chain_link_before_or_at(slot);

        if let Some(chain_link) = chain_link
            && let Some(state) = state_cache
                .before_or_at_slot_in_cache_only(chain_link.block_root, slot)
                .or_else(|| chain_link.state.clone())
        {
            let state = state_cache.process_slots(
                self.pubkey_cache(),
                &store,
                state,
                chain_link.block_root,
                slot,
            )?;

            return Ok(Some(WithStatus {
                value: state,
                status: chain_link.payload_status,
                finalized: store.is_slot_finalized(slot),
            }));
        }

        if store.is_slot_finalized(slot)
            && let Some(state) = self.storage().state_in_memory(slot)?
        {
            return Ok(Some(WithStatus {
                value: state,
                status: chain_link
                    .map_or(PayloadStatus::Valid, |chain_link| chain_link.payload_status),
                finalized: true,
            }));
        }

        Ok(None)
    }

    fn finalized_status(&self, slot: Slot) -> Option<PayloadStatus> {
        let store = self.store_snapshot();

        store.is_slot_finalized(slot).then(|| {
            store
                .chain_link_before_or_at(slot)
                .map_or(PayloadStatus::Valid, |chain_link| chain_link.payload_status)
        })
    }

    pub fn state_before_or_at_slot(
        &self,
        block_root: H256,
        slot: Slot,
    ) -> Option<Arc<BeaconState<P>>> {
        self.store_snapshot()
            .state_before_or_at_slot(block_root, slot)
    }

    // TODO(Grandine Team): This will perform linear search on states still stored in memory.
    //                      It will also only search the canonical chain.
    //                      `Store` used to have an index mapping state roots to block roots.
    //                      Consider bringing that back.
    pub fn state_by_state_root_blocking(
        &self,
        state_root: H256,
    ) -> Result<Option<WithStatus<Arc<BeaconState<P>>>>> {
        let snapshot = self.snapshot();
        let store = &snapshot.store_snapshot;

        if let Some(with_status) = store.state_by_state_root(state_root) {
            return Ok(Some(with_status));
        }

        if let Some(state) = self
            .storage()
            .stored_state_by_state_root(state_root, &*store.finalized_validators())?
        {
            let finalized = store.is_slot_finalized(state.slot());
            return Ok(Some(WithStatus::valid(state, finalized)));
        }

        if let Some(slot) = slot_in_memory_state_roots(&snapshot, state_root)? {
            return snapshot.state_at_slot_blocking(slot);
        }

        Ok(None)
    }

    pub fn exhibits_equivocation(&self, block: &Arc<SignedBeaconBlock<P>>) -> bool {
        let block_slot = block.message().slot();
        let store = self.store_snapshot();

        if store.is_slot_finalized(block_slot) {
            return false;
        }

        let block_proposer_index = block.message().proposer_index();
        let block_root = block.message().hash_tree_root();

        store.exhibits_equivocation_on_blobs(block_slot, block_proposer_index, block_root)
            || store.exhibits_equivocation_on_blocks(
                block_slot,
                block_proposer_index,
                block_root,
                |_| true,
            )
    }

    pub fn exhibits_equivocation_on_execution_payload_envelope(
        &self,
        envelope: &Arc<SignedExecutionPayloadEnvelope<P>>,
    ) -> bool {
        self.store_snapshot()
            .chain_link(envelope.block_root())
            .is_some_and(|chain_link| self.exhibits_equivocation(&chain_link.block))
    }

    pub fn check_block_root(&self, block_root: H256) -> Result<Option<WithStatus<H256>>> {
        let store = self.store_snapshot();

        if let Some(chain_link) = store.chain_link(block_root) {
            return Ok(Some(WithStatus {
                value: block_root,
                status: store.reported_payload_status(chain_link),
                finalized: store.is_slot_finalized(chain_link.slot()),
            }));
        }

        if self.storage().contains_finalized_block(block_root)? {
            return Ok(Some(WithStatus::valid_and_finalized(block_root)));
        }

        if self.storage().contains_unfinalized_block(block_root)? {
            return Ok(Some(WithStatus::valid_and_unfinalized(block_root)));
        }

        Ok(None)
    }

    pub fn contains_block(&self, block_root: H256) -> bool {
        self.store_snapshot().contains_block(block_root)
    }

    pub fn contains_block_and_data_available(&self, block_root: H256) -> bool {
        self.store_snapshot()
            .contains_block_and_data_available(block_root)
    }

    pub async fn block_by_root(
        &self,
        block_root: H256,
    ) -> Result<Option<WithStatus<Arc<SignedBeaconBlock<P>>>>, BlockError> {
        let Some(WithStatus {
            value,
            status,
            finalized,
        }) = self.stored_block_by_root(block_root)?
        else {
            return Ok(None);
        };

        let value = self.unblind_block(value).await?;

        Ok(Some(WithStatus {
            value,
            status,
            finalized,
        }))
    }

    pub fn stored_block_by_root(
        &self,
        block_root: H256,
    ) -> Result<Option<WithStatus<StoredBlock<P>>>> {
        self.snapshot().stored_block_by_root(block_root)
    }

    pub async fn block_by_slot(
        &self,
        slot: Slot,
    ) -> Result<Option<WithStatus<BlockWithRoot<Arc<SignedBeaconBlock<P>>>>>, BlockError> {
        let Some(WithStatus {
            value: BlockWithRoot { block, root },
            status,
            finalized,
        }) = self.stored_block_by_slot(slot)?
        else {
            return Ok(None);
        };

        let block = self.unblind_block(block).await?;

        Ok(Some(WithStatus {
            value: BlockWithRoot { block, root },
            status,
            finalized,
        }))
    }

    pub fn stored_block_by_slot(
        &self,
        slot: Slot,
    ) -> Result<Option<WithStatus<BlockWithRoot<StoredBlock<P>>>>> {
        let store = self.store_snapshot();

        if let Some(chain_link) = store.chain_link_before_or_at(slot)
            && chain_link.slot() == slot
        {
            let block = StoredBlock::Full(chain_link.block.clone_arc());
            let root = chain_link.block_root;

            return Ok(Some(WithStatus {
                value: BlockWithRoot { block, root },
                status: store.reported_payload_status(chain_link),
                finalized: store.is_slot_finalized(chain_link.slot()),
            }));
        }

        if let Some((block, root)) = self.storage().finalized_block_by_slot(slot)? {
            let block_with_root = BlockWithRoot { block, root };
            return Ok(Some(WithStatus::valid_and_finalized(block_with_root)));
        }

        Ok(None)
    }

    pub fn block_root_by_slot(&self, slot: Slot) -> Result<Option<H256>> {
        self.storage()
            .block_root_by_slot_with_store(self.store_snapshot().as_ref(), slot)
    }

    pub async fn blocks_by_range(
        &self,
        range: Range<Slot>,
    ) -> Vec<Result<BlockWithRoot<Arc<SignedBeaconBlock<P>>>, BlockError>> {
        let blocks_with_roots = match self.stored_blocks_by_range(range) {
            Ok(blocks_with_roots) => blocks_with_roots,
            Err(error) => return vec![Err(error.into())],
        };

        let (blocks, roots): (Vec<_>, Vec<_>) = blocks_with_roots
            .into_iter()
            .map(|BlockWithRoot { block, root }| (block, root))
            .unzip();

        self.unblind_blocks(blocks)
            .await
            .into_iter()
            .zip(roots)
            .map(|(block, root)| block.map(|block| BlockWithRoot { block, root }))
            .take_while_inclusive(Result::is_ok)
            .collect()
    }

    pub fn stored_blocks_by_range(
        &self,
        range: Range<Slot>,
    ) -> Result<Vec<BlockWithRoot<StoredBlock<P>>>> {
        self.snapshot().stored_blocks_by_range(range)
    }

    pub fn blob_sidecars_by_ids(
        &self,
        blob_ids: impl IntoIterator<Item = BlobIdentifier> + Send,
    ) -> Result<Vec<Arc<BlobSidecar<P>>>> {
        let snapshot = self.snapshot();
        let storage = self.storage();

        let blob_sidecars = blob_ids
            .into_iter()
            .map(
                |blob_id| match snapshot.cached_blob_sidecar_by_id(blob_id) {
                    Some(blob_sidecar) => Ok(Some(blob_sidecar)),
                    None => storage.blob_sidecar_by_id(blob_id),
                },
            )
            .collect::<Result<Vec<_>>>()?
            .into_iter()
            .flatten()
            .collect_vec();

        Ok(blob_sidecars)
    }

    pub fn blob_sidecars_by_range(&self, range: Range<Slot>) -> Result<Vec<Arc<BlobSidecar<P>>>> {
        let canonical_chain_blocks = self.stored_blocks_by_range(range)?;

        let blob_ids =
            canonical_chain_blocks
                .into_iter()
                .flat_map(|BlockWithRoot { block, root }| {
                    let block_kzg_commitment_indices = block
                        .message()
                        .body()
                        .with_blob_kzg_commitments()
                        .map(|body| {
                            (0..)
                                .zip(body.blob_kzg_commitments())
                                .map(|(index, _)| index)
                                .collect_vec()
                        })
                        .unwrap_or_default();

                    block_kzg_commitment_indices
                        .into_iter()
                        .map(move |index| BlobIdentifier {
                            block_root: root,
                            index,
                        })
                });

        self.blob_sidecars_by_ids(blob_ids)
    }

    pub async fn envelopes_by_range(
        &self,
        range: Range<Slot>,
    ) -> Vec<Result<Arc<SignedExecutionPayloadEnvelope<P>>, BlockError>> {
        let block_roots = match self.snapshot().canonical_payload_block_roots(range) {
            Ok(block_roots) => block_roots,
            Err(error) => return vec![Err(error.into())],
        };

        self.envelopes_by_roots(block_roots)
            .await
            .into_iter()
            .take_while_inclusive(Result::is_ok)
            .collect()
    }

    pub async fn envelopes_by_roots(
        &self,
        block_roots: impl IntoIterator<Item = H256> + Send,
    ) -> Vec<Result<Arc<SignedExecutionPayloadEnvelope<P>>, BlockError>> {
        let envelopes = {
            let snapshot = self.snapshot();

            match block_roots
                .into_iter()
                .filter_map(|block_root| snapshot.stored_envelope_by_root(block_root).transpose())
                .collect()
            {
                Ok(envelopes) => envelopes,
                Err(error) => return vec![Err(error.into())],
            }
        };

        self.unblind_envelopes(envelopes).await
    }

    pub async fn envelope_by_root(
        &self,
        block_root: H256,
    ) -> Result<Option<Arc<SignedExecutionPayloadEnvelope<P>>>, BlockError> {
        let Some(envelope) = self.snapshot().stored_envelope_by_root(block_root)? else {
            return Ok(None);
        };

        self.unblind_envelope(envelope).await.map(Some)
    }

    pub fn stored_envelope_by_root(&self, block_root: H256) -> Result<Option<StoredEnvelope<P>>> {
        self.snapshot().stored_envelope_by_root(block_root)
    }

    pub fn indices_of_missing_data_columns(
        &self,
        block: &impl traits::SignedBeaconBlock<P>,
    ) -> Vec<ColumnIndex> {
        self.store_snapshot().indices_of_missing_data_columns(block)
    }

    pub fn is_payload_verified(&self, block_root: H256) -> bool {
        self.store_snapshot().is_payload_verified(block_root)
    }

    // Status of the payload a duty relies on when it uses the block's full or empty node.
    // `None` if fork choice no longer holds the block.
    pub fn node_payload_status(&self, block_root: H256, full: bool) -> Option<PayloadStatus> {
        self.store_snapshot().node_payload_status(block_root, full)
    }

    // Waits for the payload a new block extends to be validated, for at most 1 second.
    // A proposal must never extend a payload the execution engine has not validated.
    // Production can pick a payload whose verdict is still on its way,
    // e.g. when its envelope arrived just before. A short wait saves the proposal.
    // Returns the last status seen. Only `Valid` makes the block safe to sign.
    // `None` if fork choice no longer holds the parent.
    // Used by the validator and the Beacon API alike, so they decide the same way.
    pub fn wait_for_valid_extended_payload(
        &self,
        block: &(impl traits::BeaconBlock<P> + ?Sized),
    ) -> impl Future<Output = Option<PayloadStatus>> + Send + '_ {
        const TIMEOUT: Duration = Duration::from_secs(1);
        const POLL_INTERVAL: Duration = Duration::from_millis(50);

        // Taken before the first `await`. A `dyn` block is not `Sync`, so the future cannot hold it.
        let extended_node = self.store_snapshot().extended_node(block);

        async move {
            let (parent_root, full) = extended_node?;
            let status = || self.node_payload_status(parent_root, full);

            let wait_for_verdict = async {
                loop {
                    let status = status();

                    if !status.is_some_and(PayloadStatus::is_optimistic) {
                        break status;
                    }

                    sleep(POLL_INTERVAL).await;
                }
            };

            timeout(TIMEOUT, wait_for_verdict)
                .await
                .unwrap_or_else(|_| status())
        }
    }

    pub fn is_payload_present_timely(&self, block_root: H256) -> bool {
        self.store_snapshot().is_payload_present_timely(block_root)
    }

    #[must_use]
    pub fn head_root_with_payload_status(&self) -> (H256, ExecutionPayloadStatus) {
        self.store_snapshot().head_root_with_payload_status()
    }

    pub async fn blocks_by_root(
        &self,
        block_roots: impl IntoIterator<Item = H256> + Send,
    ) -> Vec<Result<WithStatus<Arc<SignedBeaconBlock<P>>>, BlockError>> {
        let blocks_with_status = match block_roots
            .into_iter()
            .filter_map(|root| self.stored_block_by_root(root).transpose())
            .collect::<Result<Vec<_>>>()
        {
            Ok(blocks_with_status) => blocks_with_status,
            Err(error) => return vec![Err(error.into())],
        };

        let blocks = blocks_with_status
            .iter()
            .map(|with_status| with_status.value.clone())
            .collect();

        self.unblind_blocks(blocks)
            .await
            .into_iter()
            .zip(blocks_with_status)
            .map(|(block, with_status)| block.map(|block| with_status.map(|_| block)))
            .collect()
    }

    pub fn data_column_sidecars_by_ids<'a>(
        &'a self,
        data_column_ids: impl IntoIterator<Item = DataColumnIdentifier> + Send + 'a,
    ) -> impl Iterator<Item = impl Future<Output = Result<Option<Arc<DataColumnSidecar<P>>>>> + 'a> + 'a
    {
        let snapshot = Arc::new(self.snapshot());

        data_column_ids.into_iter().map(move |data_column_id| {
            let snapshot = snapshot.clone_arc();
            let sidecars_pending_reconstruction =
                self.sidecars_pending_reconstruction().clone_arc();

            async move {
                match snapshot.cached_data_column_sidecar_by_id(data_column_id) {
                    Some(data_column_sidecar) => Ok(Some(data_column_sidecar)),
                    None => {
                        if let Some(mut receiver) = sidecars_pending_reconstruction
                            .get_sync(&data_column_id)
                            .map(|entry| {
                                let (_, sender) = entry.get();
                                sender.subscribe()
                            })
                        {
                            Ok(Some(receiver.recv().await?))
                        } else {
                            snapshot.storage.data_column_sidecar_by_id(data_column_id)
                        }
                    }
                }
            }
        })
    }

    pub fn accepted_data_column_sidecars_by_ids(
        &self,
        data_column_ids: impl IntoIterator<Item = DataColumnIdentifier> + Send,
    ) -> Result<Vec<Arc<DataColumnSidecar<P>>>> {
        let snapshot = self.snapshot();
        let storage = self.storage();

        let data_columns = data_column_ids
            .into_iter()
            .map(
                |data_column_id| match snapshot.cached_data_column_sidecar_by_id(data_column_id) {
                    Some(data_column_sidecar) => Ok(Some(data_column_sidecar)),
                    None => storage.data_column_sidecar_by_id(data_column_id),
                },
            )
            .collect::<Result<Vec<_>>>()?
            .into_iter()
            .flatten()
            .collect_vec();

        Ok(data_columns)
    }

    pub fn data_column_sidecars_by_root(
        &self,
        block_root: H256,
    ) -> Result<Vec<Arc<DataColumnSidecar<P>>>> {
        self.accepted_data_column_sidecars_by_ids(
            (0..P::NumberOfColumns::U64).map(|index| DataColumnIdentifier { block_root, index }),
        )
    }

    pub fn data_column_sidecars_by_range(
        &self,
        range: Range<Slot>,
        columns: &[ColumnIndex],
        max_request_data_column_sidecars: usize,
    ) -> Result<
        impl Iterator<Item = impl Future<Output = Result<Option<Arc<DataColumnSidecar<P>>>>> + '_> + '_,
    > {
        let canonical_chain_blocks = self.stored_blocks_by_range(range)?;

        let data_column_ids = canonical_chain_blocks
            .iter()
            .filter_map(|BlockWithRoot { block, root }| {
                block.phase().is_peerdas_activated().then_some({
                    columns.iter().copied().map(|index| DataColumnIdentifier {
                        index,
                        block_root: *root,
                    })
                })
            })
            .flatten()
            .take(max_request_data_column_sidecars)
            .collect_vec();

        Ok(self.data_column_sidecars_by_ids(data_column_ids))
    }

    pub async fn preprocessed_state_at_current_slot(&self) -> Result<Arc<BeaconState<P>>> {
        let store = self.store_snapshot();
        let pubkey_cache = self.pubkey_cache().clone_arc();
        let state_cache = self.state_cache().clone_arc();

        tokio::task::spawn_blocking(move || {
            state_cache.state_at_slot(&pubkey_cache, &store, store.head().block_root, store.slot())
        })
        .await?
    }

    pub fn preprocessed_state_at_current_slot_blocking(&self) -> Result<Arc<BeaconState<P>>> {
        let store = self.store_snapshot();
        let head = store.head();

        self.state_cache()
            .state_at_slot(self.pubkey_cache(), &store, head.block_root, store.slot())
    }

    // The state of `block_root` at the slot after the current one.
    pub fn preprocessed_state_at_next_slot_blocking(
        &self,
        block_root: H256,
    ) -> Result<Arc<BeaconState<P>>> {
        let store = self.store_snapshot();

        self.state_cache().state_at_slot(
            self.pubkey_cache(),
            &store,
            block_root,
            store.slot().saturating_add(1),
        )
    }

    /// The blocks a proposal for the next slot may build on.
    ///
    /// The head comes first. Its parent follows if [`Store::predicted_proposer_head`] says
    /// a proposal may re-org the head. Use [`Self::proposer_head`] once the slot starts.
    #[must_use]
    pub fn possible_proposal_parents_at_next_slot(&self) -> Vec<H256> {
        let store = self.store_snapshot();
        let head_root = store.head().block_root;
        let proposer_head = store.predicted_proposer_head();

        core::iter::once(head_root)
            .chain((proposer_head != head_root).then_some(proposer_head))
            .collect()
    }

    // The `block_root` and `state` parameters are needed
    // to avoid a race condition in `Validator::slot_head`.
    pub fn preprocessed_state_post_block_blocking(
        &self,
        block_root: H256,
        slot: Slot,
    ) -> Result<Arc<BeaconState<P>>> {
        let store = self.store_snapshot();
        let pubkey_cache = self.pubkey_cache();
        let state_cache = self.state_cache();

        if let Some(state) =
            state_cache.try_state_at_slot(pubkey_cache, &store, block_root, slot, true)?
        {
            return Ok(state);
        }

        if let Some(state) = self
            .storage()
            .state_post_block(block_root, &*store.finalized_validators())?
        {
            return state_cache.process_slots(pubkey_cache, &store, state, block_root, slot);
        }

        bail!(Error::StateNotFound { block_root })
    }

    // Modified `preprocessed_state_post_block` method to be used for block production.
    pub async fn preprocessed_state_for_block_production(
        &self,
        block_root: H256,
        slot: Slot,
    ) -> Result<Arc<BeaconState<P>>> {
        let store = self.store_snapshot();
        let pubkey_cache = self.pubkey_cache().clone_arc();
        let state_cache = self.state_cache().clone_arc();
        let storage = self.owned_storage();

        tokio::task::spawn_blocking(move || {
            if let Some(state) = state_cache.try_state_at_slot_for_block_sync(
                &pubkey_cache,
                &store,
                block_root,
                slot,
            )? {
                return Ok(state);
            }

            if let Some(state) =
                storage.state_post_block(block_root, &*store.finalized_validators())?
            {
                return state_cache.process_slots(&pubkey_cache, &store, state, block_root, slot);
            }

            bail!(Error::StateNotFound { block_root })
        })
        .await?
    }

    pub async fn preprocessed_state_at_epoch(
        &self,
        requested_epoch: Epoch,
    ) -> Result<WithStatus<Arc<BeaconState<P>>>> {
        let store = self.store_snapshot();
        let store_epoch = store.current_epoch();
        let max_allowed_epoch = store_epoch.saturating_add(P::MinSeedLookahead::U64);

        // If it is the last slot of an epoch,
        // state at this slot can be used to precompute states for next + P::MIN_SEED_LOOKAHEAD epoch
        if !(requested_epoch == max_allowed_epoch.saturating_add(1) && self.is_last_slot_of_epoch())
        {
            ensure!(
                requested_epoch <= max_allowed_epoch,
                Error::EpochTooFarInTheFuture {
                    requested_epoch,
                    store_epoch,
                },
            );
        }

        let requested_slot = misc::compute_start_slot_at_epoch::<P>(requested_epoch);
        let pubkey_cache = self.pubkey_cache().clone_arc();
        let state_cache = self.state_cache().clone_arc();

        let state = tokio::task::spawn_blocking(move || {
            let head = store.head();

            state_cache
                .state_at_slot(&pubkey_cache, &store, head.block_root, requested_slot)
                .unwrap_or_else(|_| head.state(&store))
        })
        .await?;

        let store = self.store_snapshot();
        let head = store.head();

        Ok(WithStatus {
            value: state,
            status: store.head_node_payload_status(),
            finalized: store.is_slot_finalized(head.slot()),
        })
    }

    pub fn dependent_root(&self, state: &BeaconState<P>, epoch: Epoch) -> Result<H256> {
        self.storage()
            .dependent_root(self.store_snapshot().as_ref(), state, epoch)
    }

    #[must_use]
    pub fn shuffling_dependent_root(&self, head_root: H256, epoch: Epoch) -> Option<H256> {
        self.store_snapshot()
            .shuffling_dependent_root(head_root, epoch)
    }

    #[instrument(skip_all, level = "debug", fields(slot = slot))]
    pub fn attestation_committee_dependent_root_for_slot(
        &self,
        state: &BeaconState<P>,
        slot: Slot,
    ) -> Result<H256> {
        let epoch = misc::compute_epoch_at_slot::<P>(slot);

        // The state has committees for 3 epochs only.
        accessors::relative_epoch(state, epoch)?;

        self.dependent_root(
            state,
            misc::attester_dependent_epoch(self.chain_config(), epoch),
        )
    }

    #[must_use]
    pub fn snapshot(&self) -> Snapshot<'_, P> {
        Snapshot {
            pubkey_cache: self.pubkey_cache().clone_arc(),
            store_snapshot: self.store_snapshot(),
            state_cache: self.state_cache().clone_arc(),
            storage: self.storage(),
        }
    }

    pub fn min_checked_block_availability_epoch(&self) -> Epoch {
        self.store_snapshot().min_checked_block_availability_epoch()
    }

    pub fn min_checked_blob_availability_epoch(&self) -> Epoch {
        self.store_snapshot().min_checked_blob_availability_epoch()
    }

    pub fn min_checked_data_column_availability_epoch(&self) -> Epoch {
        self.store_snapshot()
            .min_checked_data_column_availability_epoch()
    }

    pub fn min_checked_data_availability_epoch(&self, slot: Slot) -> Epoch {
        self.store_snapshot()
            .min_checked_data_availability_epoch(slot)
    }

    #[must_use]
    pub fn unfinalized_chain_link_by_execution_block_hash(
        &self,
        block_hash: ExecutionBlockHash,
    ) -> Option<ChainLink<P>> {
        self.store_snapshot()
            .unfinalized_chain_link_by_execution_block_hash(block_hash)
            .cloned()
    }

    pub fn validate_blob_sidecar_with_state(
        &self,
        blob_sidecar: Arc<BlobSidecar<P>>,
        block_seen: bool,
        origin: &BlobSidecarOrigin,
        parent_fn: impl FnOnce() -> Option<(Slot, PayloadStatus)>,
        state_fn: impl FnOnce() -> Option<Arc<BeaconState<P>>>,
    ) -> Result<BlobSidecarAction<P>> {
        self.store_snapshot().validate_blob_sidecar_with_state(
            blob_sidecar,
            block_seen,
            origin,
            parent_fn,
            state_fn,
        )
    }

    #[expect(clippy::too_many_arguments)]
    #[instrument(ret(level = "debug"), level = "debug", skip_all)]
    pub fn validate_data_column_sidecar_with_state<'block>(
        &self,
        data_column_sidecar: Arc<DataColumnSidecar<P>>,
        block_seen: bool,
        origin: &DataColumnSidecarOrigin,
        validate_block_presence: bool,
        block_info: impl FnOnce() -> Option<&'block SignedBeaconBlock<P>>,
        parent_fn: impl FnOnce() -> Option<(Slot, PayloadStatus)>,
        state_fn: impl FnOnce() -> Option<Arc<BeaconState<P>>>,
    ) -> Result<DataColumnSidecarAction<P>> {
        self.store_snapshot()
            .validate_data_column_sidecar_with_state(
                data_column_sidecar,
                block_seen,
                origin,
                validate_block_presence,
                block_info,
                parent_fn,
                state_fn,
                None,
            )
    }

    pub fn validate_back_synced_execution_payload_envelope(
        &self,
        envelope: &SignedExecutionPayloadEnvelope<P>,
        block: &SignedBeaconBlock<P>,
        next_parent_block_hash: ExecutionBlockHash,
        state: &BeaconState<P>,
    ) -> Result<()> {
        self.store_snapshot()
            .validate_back_synced_execution_payload_envelope(
                envelope,
                block,
                next_parent_block_hash,
                state,
            )
    }

    pub fn validate_execution_payload_envelope_with_state(
        &self,
        envelope: Arc<SignedExecutionPayloadEnvelope<P>>,
        origin: &ExecutionPayloadEnvelopeOrigin,
        block_info: impl FnOnce() -> Option<Arc<SignedBeaconBlock<P>>>,
        state_fn: impl FnOnce() -> Option<Arc<BeaconState<P>>>,
        execution_engine: &(impl ExecutionEngine<P> + Send),
    ) -> Result<ExecutionPayloadEnvelopeAction<P>> {
        self.store_snapshot()
            .validate_execution_payload_envelope_with_state(
                envelope,
                origin,
                ExecutionPayloadEnvelopeVerificationStatus::Unverified,
                block_info,
                state_fn,
                execution_engine,
            )
    }

    async fn unblind_block(
        &self,
        block: StoredBlock<P>,
    ) -> Result<Arc<SignedBeaconBlock<P>>, BlockError> {
        self.unblind_blocks(vec![block])
            .await
            .pop()
            .expect("unblind_blocks returns one block per input block")
    }

    async fn unblind_blocks(
        &self,
        blocks: Vec<StoredBlock<P>>,
    ) -> Vec<Result<Arc<SignedBeaconBlock<P>>, BlockError>> {
        let mut output = Vec::with_capacity(blocks.len());
        let mut pending_payloads = Vec::new();

        for block in blocks {
            let block = match block {
                StoredBlock::Blinded(block) => block,
                StoredBlock::Full(block) => {
                    output.push(Ok(block));
                    continue;
                }
            };

            let execution_block_hash = block.execution_payload_header().block_hash();

            // Pre-merge blocks and genesis blocks of post-merge networks have empty payloads.
            if execution_block_hash.is_zero() {
                let payload_body = ExecutionPayloadBody {
                    withdrawals: (block.phase() >= Phase::Capella).then(Default::default),
                    ..ExecutionPayloadBody::default()
                };

                output.push(
                    Arc::unwrap_or_clone(block)
                        .unblind(payload_body)
                        .map(Arc::new)
                        .map_err(|error| BlockError::Other(error.into())),
                );
                continue;
            }

            pending_payloads.push((output.len(), block, execution_block_hash));
            output.push(Err(BlockError::PayloadBodyNotFound {
                block_hash: execution_block_hash,
            }));
        }

        let payload_bodies = self
            .payload_bodies_by_hash(pending_payloads.iter().map(|(_, _, hash)| *hash).collect())
            .await;

        for ((index, block, _), payload_body) in pending_payloads.into_iter().zip(payload_bodies) {
            output[index] = match payload_body {
                Ok(Some(payload_body)) => Arc::unwrap_or_clone(block)
                    .unblind(payload_body)
                    .map(Arc::new)
                    .map_err(|error| BlockError::Other(error.into())),
                Ok(None) => continue,
                Err(unknown) => Err(unknown.into()),
            }
        }

        output
    }

    async fn unblind_envelope(
        &self,
        envelope: StoredEnvelope<P>,
    ) -> Result<Arc<SignedExecutionPayloadEnvelope<P>>, BlockError> {
        self.unblind_envelopes(vec![envelope])
            .await
            .pop()
            .expect("unblind_envelopes returns one envelope per input envelope")
    }

    async fn unblind_envelopes(
        &self,
        envelopes: Vec<StoredEnvelope<P>>,
    ) -> Vec<Result<Arc<SignedExecutionPayloadEnvelope<P>>, BlockError>> {
        let mut output = Vec::with_capacity(envelopes.len());
        let mut pending_payloads = Vec::new();

        for envelope in envelopes {
            let envelope = match envelope {
                StoredEnvelope::Blinded(envelope) => envelope,
                StoredEnvelope::Full(envelope) => {
                    output.push(Ok(envelope));
                    continue;
                }
            };

            let execution_block_hash = envelope.message().block_hash();

            pending_payloads.push((output.len(), envelope, execution_block_hash));
            output.push(Err(BlockError::PayloadBodyNotFound {
                block_hash: execution_block_hash,
            }));
        }

        let payload_bodies = self
            .payload_bodies_by_hash(pending_payloads.iter().map(|(_, _, hash)| *hash).collect())
            .await;

        for ((index, envelope, block_hash), payload_body) in
            pending_payloads.into_iter().zip(payload_bodies)
        {
            output[index] = match payload_body {
                Ok(Some(payload_body)) => {
                    match Arc::unwrap_or_clone(envelope).unblind(payload_body) {
                        Ok(envelope) => Ok(Arc::new(envelope)),
                        // The execution engine answered without a block access list:
                        // it either serves only `engine_getPayloadBodiesByHashV1` or has pruned it.
                        Err(UnblindError::MissingBlockAccessList) => {
                            Err(BlockError::PayloadBodyNotFound { block_hash })
                        }
                        Err(error) => Err(BlockError::Other(error.into())),
                    }
                }
                Ok(None) => continue,
                Err(unknown) => Err(unknown.into()),
            }
        }

        output
    }

    async fn payload_bodies_by_hash(
        &self,
        block_hashes: Vec<ExecutionBlockHash>,
    ) -> Vec<Result<Option<ExecutionPayloadBody<P>>>> {
        futures::stream::iter(
            block_hashes
                .chunks(MAX_PAYLOAD_BODIES_PER_REQUEST)
                .map(<[_]>::to_vec),
        )
        .map(|block_hashes| async move {
            let requested = block_hashes.len();
            let (sender, receiver) = oneshot::channel();

            self.execution_engine()
                .get_payload_bodies_by_hash(block_hashes, sender);

            let result = receiver
                .await
                .context("execution engine dropped the payload bodies request")
                .flatten();

            match result {
                Ok(payload_bodies) => payload_bodies.into_iter().map(Ok).collect_vec(),
                Err(error) => (0..requested)
                    .map(|_| Err(anyhow!("{error:?}")))
                    .collect_vec(),
            }
        })
        .buffered(3)
        .concat()
        .await
    }
}

#[cfg(test)]
impl<P, E, A, W> Controller<P, E, A, W>
where
    P: Preset,
    E: ExecutionEngine<P> + Clone + Send + Sync + 'static,
    A: UnboundedSink<AttestationVerifierMessage<P, W>> + Sync,
    W: Wait,
{
    #[must_use]
    pub fn tick(&self) -> Tick {
        self.store_snapshot().tick()
    }

    #[must_use]
    pub fn fast_confirmation(&self) -> FastConfirmationStore {
        *self.store_snapshot().fast_confirmation()
    }

    #[must_use]
    pub fn justified_epoch(&self) -> Epoch {
        self.store_snapshot().justified_epoch()
    }

    #[must_use]
    pub fn proposer_boost_root(&self) -> H256 {
        self.store_snapshot().proposer_boost_root()
    }

    #[must_use]
    pub fn genesis(&self) -> Option<ChainLink<P>> {
        self.store_snapshot()
            .finalized_before_or_at(GENESIS_SLOT)
            .cloned()
    }

    #[must_use]
    pub fn anchor_state(&self) -> Arc<BeaconState<P>> {
        let store = self.store_snapshot();
        store.anchor().state(&store)
    }

    #[must_use]
    pub fn attesting_balance(&self) -> Option<Gwei> {
        self.store_snapshot()
            .unfinalized_head()
            .map(|unfinalized_block| unfinalized_block.attesting_balances.pending)
    }

    #[must_use]
    pub fn fork_count_viable(&self) -> usize {
        let store = self.store_snapshot();

        store
            .unfinalized()
            .values()
            .filter(|segment| store.is_segment_viable(segment))
            .count()
            .max(1)
    }

    #[must_use]
    pub fn fork_count_total(&self) -> usize {
        self.store_snapshot().unfinalized().len().max(1)
    }

    pub fn finalized_block_count(&self) -> Result<usize> {
        let in_database = self.storage().finalized_block_count()?;
        let overlap = usize::from(in_database > 0);
        let in_memory = self.store_snapshot().finalized().len();

        Ok(in_database
            .saturating_sub(overlap)
            .saturating_add(in_memory))
    }

    #[must_use]
    pub fn unfinalized_block_count_in_fork(&self) -> usize {
        self.store_snapshot()
            .canonical_chain_segments()
            .map(|(segment, position)| {
                let len = segment.len_up_to(position).get();
                let non_invalid_len = segment.non_invalid_len();
                len.min(non_invalid_len)
            })
            .sum()
    }

    #[must_use]
    pub fn unfinalized_block_count_total(&self) -> usize {
        self.store_snapshot()
            .unfinalized()
            .values()
            .map(Segment::non_invalid_len)
            .sum()
    }

    #[must_use]
    pub fn payload_status(&self, block_root: H256) -> Option<PayloadStatus> {
        self.store_snapshot()
            .chain_link(block_root)
            .map(|chain_link| chain_link.payload_status)
    }
}

#[derive(Serialize)]
pub struct ForkTip {
    pub(crate) root: H256,
    #[serde(with = "serde_utils::string_or_native")]
    slot: Slot,
    pub(crate) execution_optimistic: bool,
}

#[derive(Serialize)]
pub struct ForkChoiceContext {
    justified_checkpoint: Checkpoint,
    finalized_checkpoint: Checkpoint,
    fork_choice_nodes: Vec<FCNode>,
}

#[derive(Serialize)]
struct FCNode {
    #[serde(with = "serde_utils::string_or_native")]
    slot: Slot,
    block_root: H256,
    parent_root: H256,
    #[serde(with = "serde_utils::string_or_native")]
    justified_epoch: Epoch,
    #[serde(with = "serde_utils::string_or_native")]
    finalized_epoch: Epoch,
    #[serde(with = "serde_utils::string_or_native")]
    weight: Gwei,
    validity: PayloadStatus,
    // `execution_block_hash` is not nullable in the [Eth Beacon Node API].
    // [`protovis`] expects `execution_block_hash` to be 0x00…00 for pre-Merge blocks.
    //
    // [Eth Beacon Node API]: https://ethereum.github.io/beacon-APIs/#/Debug/getDebugForkChoice
    // [`protovis`]:          https://github.com/tbenr/protovis
    execution_block_hash: ExecutionBlockHash,
}

impl<P: Preset> From<(&ChainLink<P>, bool)> for ForkTip {
    fn from(chain_link_with_status: (&ChainLink<P>, bool)) -> Self {
        let (chain_link, execution_optimistic) = chain_link_with_status;

        Self {
            root: chain_link.block_root,
            slot: chain_link.slot(),
            execution_optimistic,
        }
    }
}

pub struct BlockWithRoot<B> {
    pub block: B,
    pub root: H256,
}

impl<P: Preset> From<&ChainLink<P>> for BlockWithRoot<StoredBlock<P>> {
    fn from(chain_link: &ChainLink<P>) -> Self {
        Self {
            block: StoredBlock::Full(chain_link.block.clone_arc()),
            root: chain_link.block_root,
        }
    }
}

impl<B> From<(B, H256)> for BlockWithRoot<B> {
    fn from((block, root): (B, H256)) -> Self {
        Self { block, root }
    }
}

/// A snapshot of the fork choice store that can also look up values in the database.
///
/// Note that the contents of the database are not snapshotted.
/// They may change between calls to methods of a single [`Snapshot`].
/// If database-level snapshotting turns out to be necessary we may have to go back to RocksDB. See:
/// - [`rocksdb::SnapshotWithThreadMode`][docs].
/// - [RocksDB wiki page about snapshots][wiki].
///
/// [docs]: https://docs.rs/rocksdb/0.18.0/rocksdb/struct.SnapshotWithThreadMode.html
/// [wiki]: https://github.com/facebook/rocksdb/wiki/Snapshot/e09da0053d05583919354cfaf834b8e8edd97be8
#[expect(clippy::struct_field_names)]
pub struct Snapshot<'storage, P: Preset> {
    pubkey_cache: Arc<PubkeyCache>,
    // Use a `Guard` instead of an owned snapshot unlike in tasks based on the intuition that
    // `Snapshot`s will be less common than tasks.
    store_snapshot: Guard<Arc<Store<P, Storage<P>>>>,
    state_cache: Arc<StateCacheProcessor<P>>,
    storage: &'storage Storage<P>,
}

impl<P: Preset> Snapshot<'_, P> {
    // TODO(Grandine Team): `Snapshot::nonempty_slots` only uses data stored in memory.
    //                      It's enough for builder circuit breaking, but that may change if we
    //                      redesign the fork choice store to keep less data in memory.
    // `nonempty_slots` has to be defined on `Snapshot` because the returned iterator borrows from
    // `Store`. Trying to define it on `Controller` causes `E0515`.
    pub fn nonempty_slots(&self, block_root: H256) -> impl Iterator<Item = Slot> + '_ {
        self.store_snapshot
            .chain_ending_with(block_root)
            .map(ChainLink::slot)
    }

    #[must_use]
    pub fn should_build_on_full(&self, slot: Slot) -> bool {
        self.store_snapshot.should_build_on_full(slot)
    }

    #[must_use]
    pub fn should_build_on_full_for(&self, parent_root: H256, slot: Slot) -> bool {
        self.store_snapshot
            .should_build_on_full_for(parent_root, slot)
    }

    #[must_use]
    pub fn block_root_with_payload(
        &self,
        block_root: H256,
        block_hash: ExecutionBlockHash,
    ) -> Option<H256> {
        self.store_snapshot
            .block_root_with_payload(block_root, block_hash)
    }

    #[must_use]
    pub fn proposer_preferences(
        &self,
        parent_block_root: H256,
        slot: Slot,
        proposer_index: ValidatorIndex,
    ) -> Option<&Arc<SignedProposerPreferences>> {
        self.store_snapshot
            .proposer_preferences(parent_block_root, slot, proposer_index)
    }

    #[must_use]
    pub fn checkpoint_state_before_or_at(
        &self,
        checkpoint: Checkpoint,
    ) -> Option<Arc<BeaconState<P>>> {
        if let Some(state) = self.store_snapshot.checkpoint_state(checkpoint) {
            return Some(state.clone_arc());
        }

        let Checkpoint { epoch, root } = checkpoint;
        let slot = misc::compute_start_slot_at_epoch::<P>(epoch);

        self.state_cache
            .before_or_at_slot(&self.store_snapshot, root, slot)
    }

    pub fn checkpoint_state_blocking(
        &self,
        checkpoint: Checkpoint,
    ) -> Result<Option<Arc<BeaconState<P>>>> {
        if let Some(state) = self.store_snapshot.checkpoint_state(checkpoint) {
            return Ok(Some(state.clone_arc()));
        }

        let Checkpoint { epoch, root } = checkpoint;
        let slot = misc::compute_start_slot_at_epoch::<P>(epoch);

        self.state_cache.try_state_at_slot(
            &self.pubkey_cache,
            &self.store_snapshot,
            root,
            slot,
            self.is_forward_synced(),
        )
    }

    #[must_use]
    pub fn is_back_synced(&self) -> bool {
        self.store_snapshot.is_back_synced()
    }

    #[must_use]
    pub fn finalized_epoch(&self) -> Epoch {
        self.store_snapshot.finalized_epoch()
    }

    #[must_use]
    pub fn finalized_slot(&self) -> Slot {
        self.store_snapshot.finalized_slot()
    }

    #[must_use]
    pub fn finalized_root(&self) -> H256 {
        self.store_snapshot.finalized_root()
    }

    #[must_use]
    pub fn head_slot(&self) -> Slot {
        self.store_snapshot.head().slot()
    }

    #[must_use]
    pub fn earliest_data_unavailable_slot(&self) -> Option<Slot> {
        self.store_snapshot.earliest_data_unavailable_slot()
    }

    #[must_use]
    pub fn sampling_columns(&self) -> &HashSet<ColumnIndex> {
        self.store_snapshot.sampling_columns()
    }

    #[must_use]
    pub fn head_state(&self) -> Arc<BeaconState<P>> {
        self.store_snapshot.head().state(&self.store_snapshot)
    }

    /// Returns [`true`] if the fork choice store is optimistic as defined in the
    /// [Optimistic Sync specification].
    ///
    /// > Let a node be an *optimistic node* if its fork choice is in one of the following states:
    /// > 1. `is_optimistic(opt_store, head) is True`
    /// > 2. Blocks from every viable (with respect to FFG) branch have transitioned from
    /// >    `NOT_VALIDATED` to `INVALIDATED` leaving the block tree without viable branches
    ///
    /// Post-Gloas `head` is the node fork choice resolves the head to.
    ///
    /// [Optimistic Sync specification]: https://github.com/ethereum/consensus-specs/blob/9839ed49346a85f95af4f8b0cb9c4d98b2308af8/sync/optimistic.md#helpers
    #[must_use]
    pub fn is_optimistic(&self) -> bool {
        let store = &self.store_snapshot;
        store.head_node_payload_status().is_optimistic() || self.store_snapshot.is_poisoned()
    }

    #[must_use]
    pub fn is_forward_synced(&self) -> bool {
        self.store_snapshot.is_forward_synced()
    }

    #[must_use]
    pub fn safe_execution_payload_hash(&self) -> ExecutionBlockHash {
        self.store_snapshot.safe_execution_payload_hash()
    }

    #[must_use]
    pub fn finalized_execution_payload_hash(&self) -> ExecutionBlockHash {
        self.store_snapshot.finalized_execution_payload_hash()
    }

    #[must_use]
    pub fn prevalidate_verifier_aggregate_and_proof(
        &self,
        aggregate_and_proof: Arc<SignedAggregateAndProof<P>>,
        origin: AggregateAndProofOrigin<GossipId>,
    ) -> VerifyAggregateAndProofResult<P> {
        let result =
            self.store_snapshot
                .validate_aggregate_and_proof(aggregate_and_proof, &origin, true);

        VerifyAggregateAndProofResult { result, origin }
    }

    pub fn prevalidate_verifier_attestation(
        &self,
        attestation: AttestationItem<P, GossipId>,
    ) -> VerifyAttestationResult<P> {
        self.store_snapshot.validate_attestation(attestation, true)
    }

    // TODO(Grandine Team): If `slot` is empty, this advances the next most recent state to `slot`,
    //                      even if `slot` is later than the current fork choice slot. This was
    //                      originally done to match the behavior of Lighthouse API endpoints that the
    //                      Beacon Chain Explorer used at the time. Consider adding a check to prevent
    //                      this method for computing states for future slots. The Eth Beacon Node API
    //                      specification does not say if this is allowed.
    pub fn state_at_slot_blocking(
        &self,
        slot: Slot,
    ) -> Result<Option<WithStatus<Arc<BeaconState<P>>>>> {
        let store = &self.store_snapshot;

        if let Some(chain_link) = store.chain_link_before_or_at(slot) {
            let state = self.state_cache.state_at_slot(
                &self.pubkey_cache,
                store,
                chain_link.block_root,
                slot,
            )?;

            return Ok(Some(WithStatus {
                value: state,
                status: store.reported_payload_status(chain_link),
                finalized: store.is_slot_finalized(slot),
            }));
        }

        if !self.storage.is_state_missing(slot)
            && let Some(state) = self
                .storage
                .stored_state(slot, Some(&*store.finalized_validators()))?
        {
            let finalized = store.is_slot_finalized(state.slot());
            return Ok(Some(WithStatus::valid(state, finalized)));
        }

        Ok(None)
    }

    // This returns blocks ordered oldest to newest, as mandated for `BeaconBlocksByRange`.
    pub fn stored_blocks_by_range(
        &self,
        range: Range<Slot>,
    ) -> Result<Vec<BlockWithRoot<StoredBlock<P>>>> {
        let Range { start, end } = range;

        let mut blocks = self
            .store_snapshot
            .canonical_chain()
            .skip_while(|chain_link| end <= chain_link.slot())
            .take_while(|chain_link| start <= chain_link.slot())
            .map(BlockWithRoot::from)
            .collect_vec();

        // Load missing blocks from storage.
        let storage_end_slot = match blocks.last() {
            Some(block_with_root) => block_with_root.block.message().slot(),
            None => end,
        };

        itertools::process_results(
            (start..storage_end_slot)
                .rev()
                .map(|slot| self.storage.finalized_block_by_slot(slot))
                .filter_map(Result::transpose),
            |options| {
                blocks.extend(options.map(Into::into));
            },
        )?;

        blocks.reverse();

        Ok(blocks)
    }

    pub fn canonical_payload_block_roots(&self, range: Range<Slot>) -> Result<Vec<H256>> {
        let blocks = self.stored_blocks_by_range(range)?;

        let Some(last_block) = blocks.last() else {
            return Ok(vec![]);
        };

        // Get child block of the last block in range to check if child build on full or empty branch
        let successor = self.canonical_block_after_slot(last_block.block.message().slot())?;

        let mut block_roots = blocks
            .iter()
            .chain(successor.as_ref().map(|with_status| &with_status.value))
            .tuple_windows()
            .filter_map(|(current, child)| {
                PayloadPresence::of_parent(child.block.message(), current.block.message())
                    .is_full()
                    .then_some(current.root)
            })
            .collect_vec();

        // the head block has no child to compare the payload presence, so fork choice decides.
        if successor.is_none() {
            let (head_root, head_payload_status) =
                self.store_snapshot.head_root_with_payload_status();

            if last_block.root == head_root && head_payload_status == PAYLOAD_STATUS_FULL {
                block_roots.push(last_block.root);
            }
        }

        Ok(block_roots)
    }

    pub fn stored_block_by_root(
        &self,
        block_root: H256,
    ) -> Result<Option<WithStatus<StoredBlock<P>>>> {
        if let Some(with_status) = self.store_snapshot.block(block_root) {
            return Ok(Some(with_status.cloned().map(StoredBlock::Full)));
        }

        if let Some(block) = self.storage.finalized_block_by_root(block_root)? {
            return Ok(Some(WithStatus::valid_and_finalized(block)));
        }

        if let Some(block) = self.storage.unfinalized_block_by_root(block_root)? {
            return Ok(Some(WithStatus::valid_and_unfinalized(StoredBlock::Full(
                block,
            ))));
        }

        Ok(None)
    }

    pub fn canonical_block_after_slot(
        &self,
        slot: Slot,
    ) -> Result<Option<WithStatus<BlockWithRoot<StoredBlock<P>>>>> {
        let store = &self.store_snapshot;

        // The store only keeps the most recent finalized blocks. It has the successor as long
        // as it reaches back to `slot` itself.
        if store.chain_link_before_or_at(slot).is_some() {
            return Ok(store
                .canonical_chain()
                .take_while(|chain_link| chain_link.slot() > slot)
                .last()
                .map(|chain_link| WithStatus {
                    value: chain_link.into(),
                    status: store.reported_payload_status(chain_link),
                    finalized: store.is_slot_finalized(chain_link.slot()),
                }));
        }

        Ok(self
            .storage
            .finalized_block_after_slot(slot)?
            .map(|block_with_root| WithStatus::valid_and_finalized(block_with_root.into())))
    }

    #[must_use]
    pub(crate) fn cached_blob_sidecar_by_id(
        &self,
        blob_id: BlobIdentifier,
    ) -> Option<Arc<BlobSidecar<P>>> {
        self.store_snapshot.cached_blob_sidecar_by_id(blob_id)
    }

    #[must_use]
    pub(crate) fn cached_data_column_sidecar_by_id(
        &self,
        data_column_id: DataColumnIdentifier,
    ) -> Option<Arc<DataColumnSidecar<P>>> {
        self.store_snapshot
            .cached_data_column_sidecar_by_id(data_column_id)
    }

    pub fn stored_envelope_by_root(&self, block_root: H256) -> Result<Option<StoredEnvelope<P>>> {
        if let Some(envelope) = self
            .store_snapshot
            .cached_execution_payload_envelope_by_root(block_root)
        {
            return Ok(Some(StoredEnvelope::Full(envelope.clone_arc())));
        }

        // A rejected envelope stays in storage until the delete runs.
        if self.store_snapshot.is_payload_invalid(block_root) {
            return Ok(None);
        }

        self.storage.envelope_by_root(block_root)
    }

    #[must_use]
    pub fn accepted_payload_bids_at_slot(&self, slot: Slot) -> Vec<SignedExecutionPayloadBid<P>> {
        self.store_snapshot.accepted_payload_bids_at_slot(slot)
    }

    pub fn selectable_payload_bids<'a>(
        &'a self,
        state: &'a (impl PostGloasBeaconState<P> + ?Sized),
        slot: Slot,
        parent_block_hash: ExecutionBlockHash,
        parent_block_root: H256,
    ) -> impl Iterator<Item = &'a SignedExecutionPayloadBid<P>> {
        self.store_snapshot.selectable_payload_bids(
            state,
            slot,
            parent_block_hash,
            parent_block_root,
        )
    }

    #[must_use]
    pub fn builder_circuit_breaker_tripped(&self) -> bool {
        self.store_snapshot.builder_circuit_breaker_tripped()
    }
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct FinalityCheckpoints {
    previous_justified: Checkpoint,
    current_justified: Checkpoint,
    finalized: Checkpoint,
}

impl<P: Preset> From<Arc<BeaconState<P>>> for FinalityCheckpoints {
    fn from(state: Arc<BeaconState<P>>) -> Self {
        Self {
            previous_justified: state.previous_justified_checkpoint(),
            current_justified: state.current_justified_checkpoint(),
            finalized: state.finalized_checkpoint(),
        }
    }
}

// States in empty slots are not produced by any block, so their roots are only recorded in
// `state.state_roots` of later states.
// Each state holds the roots of the `SLOTS_PER_HISTORICAL_ROOT` slots before it, so this walks back
// from the tip of the canonical chain one window at a time until it reaches the anchor.
// Slots before the anchor are not searched. If they are not in storage, their blocks may not be
// either, and computing their states without the blocks would produce wrong ones.
fn slot_in_memory_state_roots<P: Preset>(
    snapshot: &Snapshot<P>,
    state_root: H256,
) -> Result<Option<Slot>> {
    let store = &snapshot.store_snapshot;
    let anchor_slot = store.anchor().slot();

    // Later states hold roots of slots further after the block before them than a state can be
    // advanced through. States in those slots cannot be computed, like by slot, so their roots
    // are treated as unknown.
    let allowed_empty_slots = StateCacheProcessor::allowed_empty_slots(store);

    let is_computable = |slot: Slot| {
        store
            .chain_link_before_or_at(slot)
            .is_some_and(|chain_link| slot <= chain_link.slot().saturating_add(allowed_empty_slots))
    };

    let mut chain = store.canonical_chain().peekable();

    // `Store::head` may fall back to a block outside the canonical chain when there are no
    // viable forks. Slots are resolved to states through the canonical chain, so the roots
    // must come from it too.
    let Some(tip) = chain.peek().copied() else {
        return Ok(None);
    };

    let mut state = tip.state(store);

    loop {
        let state_slot = state.slot();
        let window_start = state_slot.saturating_sub(SlotsPerHistoricalRoot::<P>::U64);

        if let Some(slot) = slot_in_state_roots(
            &state,
            window_start.max(anchor_slot)..state_slot,
            state_root,
        ) {
            return Ok(Some(slot).filter(|slot| is_computable(*slot)));
        }

        if window_start <= anchor_slot {
            break;
        }

        // The oldest block in the window holds the roots of the slots before the window.
        // If there is none, the gap before the window is longer than `SLOTS_PER_HISTORICAL_ROOT`.
        // Roots of the slots in the gap are lost, but the next older block holds the older ones.
        let Some(chain_link) =
            core::iter::from_fn(|| chain.next_if(|chain_link| chain_link.slot() >= window_start))
                .filter(|chain_link| chain_link.slot() < state_slot)
                .last()
                .or_else(|| chain.next())
        else {
            break;
        };

        state = chain_link.state(store);
    }

    // Slots after the tip of the chain are empty, and no state in the chain holds their roots.
    // The tip state has to be advanced through them, so this is left for last.
    // Advancing it further than `max_empty_slots` on every miss would cost too much,
    // so the slots after the tip are only searched when it is no further behind than that.
    let tip_slot = tip.slot();
    let latest_slot = store.slot();
    let max_empty_slots = store.store_config().max_empty_slots;

    if latest_slot <= tip_slot || tip_slot.saturating_add(max_empty_slots) < latest_slot {
        return Ok(None);
    }

    let Some(with_status) = snapshot.state_at_slot_blocking(latest_slot)? else {
        return Ok(None);
    };

    let state = with_status.value;
    let window_start = latest_slot.saturating_sub(SlotsPerHistoricalRoot::<P>::U64);

    if let Some(slot) =
        slot_in_state_roots(&state, window_start.max(tip_slot)..latest_slot, state_root)
    {
        return Ok(Some(slot));
    }

    // slot_in_state_roots doesn't cover latest_slot itself.
    Ok((state.hash_tree_root() == state_root).then_some(latest_slot))
}

fn slot_in_state_roots<P: Preset>(
    state: &BeaconState<P>,
    slots: Range<Slot>,
    state_root: H256,
) -> Option<Slot> {
    slots
        .rev()
        .find(|slot| *state.state_roots().mod_index(*slot) == state_root)
}

#[derive(Debug, Error)]
enum Error {
    #[error(
        "epoch is too far in the future \
         (requested_epoch: {requested_epoch}, store_epoch: {store_epoch})"
    )]
    EpochTooFarInTheFuture {
        requested_epoch: Epoch,
        store_epoch: Epoch,
    },
    #[error(
        "justified block is pruned \
         (justified_checkpoint: {justified_checkpoint:?}, \
          finalized_checkpoint: {finalized_checkpoint:?})"
    )]
    JustifiedBlockPruned {
        justified_checkpoint: Checkpoint,
        finalized_checkpoint: Checkpoint,
    },
    #[error("state not found in fork choice store: {block_root:?}")]
    StateNotFound { block_root: H256 },
    #[error("stored state row lacks a field its phase has")]
    FieldMissing,
}

#[derive(Debug, Error)]
pub enum BlockError {
    #[error("execution payload body not found: {block_hash:?}")]
    PayloadBodyNotFound { block_hash: ExecutionBlockHash },
    #[error(transparent)]
    Other(#[from] anyhow::Error),
}

#[cfg(test)]
mod tests {
    use types::{combined::SignedBlindedBeaconBlock, config::Config, preset::Minimal};

    use crate::specialized::TestController;

    use super::*;

    #[test]
    fn test_state_at_slot_checked_allowed_epoch_boundaries() {
        let config = Arc::new(Config::minimal());
        let genesis_state = factory::min_genesis_state::<Minimal>(&config, &PubkeyCache::default())
            .expect("should build beacon state")
            .0;
        let genesis_block = Arc::new(genesis::beacon_block(&genesis_state));
        let (controller, _mutator_handle) =
            TestController::quiet(config, genesis_block, genesis_state);

        controller
            .state_at_slot_checked_blocking(0)
            .expect("should get state at slot 0");

        controller.on_slot(6);
        controller.wait_for_tasks();

        controller
            .state_at_slot_checked_blocking(15)
            .expect("should get state at slot 15");
        assert!(controller.state_at_slot_checked_blocking(16).is_err());

        controller.on_slot(7);
        controller.wait_for_tasks();

        controller
            .state_at_slot_checked_blocking(16)
            .expect("should get state at slot 16");
        controller
            .state_at_slot_checked_blocking(23)
            .expect("should get state at slot 23");
        assert!(controller.state_at_slot_checked_blocking(24).is_err());

        controller.on_slot(8);
        controller.wait_for_tasks();

        controller
            .state_at_slot_checked_blocking(23)
            .expect("should get state at slot 23");
        assert!(controller.state_at_slot_checked_blocking(24).is_err());
    }

    #[test]
    fn status_and_slot_by_state_root_are_read_from_the_store() -> Result<()> {
        let config = Arc::new(Config::minimal());
        let genesis_state = factory::min_genesis_state::<Minimal>(&config, &PubkeyCache::default())
            .expect("should build beacon state")
            .0;
        let genesis_block = Arc::new(genesis::beacon_block(&genesis_state));
        let genesis_state_root = genesis_block.message().state_root();
        let (controller, _mutator_handle) =
            TestController::quiet(config, genesis_block, genesis_state);

        controller.on_slot(6);
        controller.wait_for_tasks();

        assert_eq!(
            controller
                .slot_by_state_root_blocking(genesis_state_root)?
                .map(|with_status| with_status.value),
            Some(GENESIS_SLOT),
        );
        assert!(
            controller
                .slot_by_state_root_blocking(H256::repeat_byte(1))?
                .is_none()
        );

        assert!(controller.status_at_slot(15)?.is_some());
        assert!(controller.status_at_slot(16).is_err());

        Ok(())
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn post_capella_genesis_block_can_be_unblinded() -> Result<()> {
        let config = Arc::new(Config::minimal().start_and_stay_in(Phase::Fulu));
        let genesis_state = factory::min_genesis_state::<Minimal>(&config, &PubkeyCache::default())
            .expect("should build beacon state")
            .0;
        let genesis_block = Arc::new(genesis::beacon_block(&genesis_state));
        let blinded_block = SignedBlindedBeaconBlock::try_from(genesis_block.as_ref().clone())?;
        let (controller, _mutator_handle) =
            TestController::quiet(config, genesis_block.clone_arc(), genesis_state);

        let [unblinded_block] = controller
            .unblind_blocks(vec![StoredBlock::Blinded(Arc::new(blinded_block))])
            .await
            .try_into()
            .expect("unblind_blocks returns one block per input block");

        assert_eq!(unblinded_block?, genesis_block);

        Ok(())
    }

    #[test]
    fn finality_checkpoints_at_slot_reads_the_store_and_rejects_unreachable_slots() -> Result<()> {
        let config = Arc::new(Config::minimal());
        let genesis_state = factory::min_genesis_state::<Minimal>(&config, &PubkeyCache::default())
            .expect("should build beacon state")
            .0;
        let genesis_block = Arc::new(genesis::beacon_block(&genesis_state));
        let genesis_checkpoints = FinalityCheckpoints {
            previous_justified: genesis_state.previous_justified_checkpoint(),
            current_justified: genesis_state.current_justified_checkpoint(),
            finalized: genesis_state.finalized_checkpoint(),
        };
        let (controller, _mutator_handle) =
            TestController::quiet(config, genesis_block, genesis_state);

        controller.on_slot(6);
        controller.wait_for_tasks();

        assert_eq!(
            controller
                .finality_checkpoints_at_slot(15)?
                .map(|with_status| with_status.value),
            Some(genesis_checkpoints),
        );
        assert!(controller.finality_checkpoints_at_slot(16).is_err());

        Ok(())
    }
}
