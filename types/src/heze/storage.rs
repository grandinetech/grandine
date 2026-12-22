use std::sync::Arc;

use diff::{Error, Patch, PatchConfig, PositionalPatch, QueuePatch, ReplacePatch, VectorPatch};
use ssz::{BitVector, Compressed, Hc, ReadError, Ssz};
use std_ext::ArcExt as _;

use crate::{
    altair::{containers::SyncCommittee, participation_patch::ParticipationPatch},
    cache::Cache,
    capella::{
        containers::{HistoricalSummary, Withdrawal},
        primitives::WithdrawalIndex,
    },
    collections::{
        BuilderPendingPayments, BuilderPendingWithdrawals, Builders, Eth1DataVotes,
        HistoricalRoots, HistoricalSummaries, PayloadExpectedWithdrawals, ProgressiveBalances,
        ProgressiveEpochParticipation, ProgressiveInactivityScores,
        ProgressivePendingConsolidations, ProgressivePendingDeposits,
        ProgressivePendingPartialWithdrawals, ProposerLookahead, PtcWindow, RandaoMixes,
        RecentRoots, Slashings,
    },
    electra::containers::{PendingConsolidation, PendingDeposit, PendingPartialWithdrawal},
    gloas::{
        builder_list_patch::BuilderListPatch,
        containers::{BuilderPendingPayment, BuilderPendingWithdrawal, ExecutionPayloadBid},
        primitives::BuilderIndex,
        ptc_patch::PtcPatch,
    },
    heze::{
        beacon_state::{BeaconState, BuilderPqRegistrations, ValidatorPqRegistrations},
        containers::{BuilderPqRegistration, ValidatorPqRegistration},
    },
    nonstandard::PubkeyList,
    phase0::stored_validators::StoredValidators,
    phase0::{
        balances_patch::BalancesPatch,
        consts::JustificationBitsLength,
        containers::{BeaconBlockHeader, Checkpoint, Eth1Data, Fork},
        primitives::{Epoch, ExecutionBlockHash, Gwei, H256, Slot, UnixSeconds, ValidatorIndex},
        validator_list_patch::ValidatorListPatch,
    },
    preset::{Preset, SlotsPerHistoricalRoot},
};

#[derive(Debug, Clone, Ssz)]
#[ssz(derive_hash = false, derive_cursor = true)]
pub struct BeaconStatePatch<P: Preset> {
    // > Versioning
    // TODO(new-db-layout): with new DB layout, this field probably can be
    // dropped, as it will be saved in key.
    slot: ReplacePatch<Slot>,

    // > History
    latest_block_header: ReplacePatch<BeaconBlockHeader>,
    block_roots: VectorPatch<H256>,
    state_roots: VectorPatch<H256>,
    historical_roots: PositionalPatch<H256>,

    // > Registry
    validators: Compressed<ValidatorListPatch>,
    balances: Compressed<BalancesPatch>,

    // > Randomness
    randao_mixes: VectorPatch<H256>,

    // > Slashings
    slashings: VectorPatch<Gwei>,

    // > Participation
    previous_epoch_participation: Compressed<ParticipationPatch>,
    current_epoch_participation: Compressed<ParticipationPatch>,

    // > Finality
    justification_bits: ReplacePatch<BitVector<JustificationBitsLength>>,
    previous_justified_checkpoint: ReplacePatch<Checkpoint>,
    current_justified_checkpoint: ReplacePatch<Checkpoint>,
    finalized_checkpoint: ReplacePatch<Checkpoint>,

    // > Inactivity
    inactivity_scores: Compressed<PositionalPatch<u64>>,

    // > Sync
    current_sync_committee: ReplacePatch<Arc<Hc<SyncCommittee<P>>>>,
    next_sync_committee: ReplacePatch<Arc<Hc<SyncCommittee<P>>>>,

    // > Execution
    latest_block_hash: ReplacePatch<ExecutionBlockHash>,

    // > Withdrawals
    next_withdrawal_index: ReplacePatch<WithdrawalIndex>,
    next_withdrawal_validator_index: ReplacePatch<ValidatorIndex>,

    // > Deep history valid from Capella onwards
    historical_summaries: PositionalPatch<HistoricalSummary>,
    deposit_balance_to_consume: ReplacePatch<Gwei>,
    exit_balance_to_consume: ReplacePatch<Gwei>,
    earliest_exit_epoch: ReplacePatch<Epoch>,
    consolidation_balance_to_consume: ReplacePatch<Gwei>,
    earliest_consolidation_epoch: ReplacePatch<Epoch>,
    pending_deposits: Compressed<QueuePatch<PendingDeposit>>,
    pending_partial_withdrawals: Compressed<QueuePatch<PendingPartialWithdrawal>>,
    pending_consolidations: Compressed<QueuePatch<PendingConsolidation>>,

    // > Next proposers
    proposer_lookahead: Compressed<VectorPatch<ValidatorIndex>>,

    // > Builders
    builders: Compressed<BuilderListPatch>,
    next_withdrawal_builder_index: ReplacePatch<BuilderIndex>,

    // > Payload availability
    execution_payload_availability: ReplacePatch<Compressed<BitVector<SlotsPerHistoricalRoot<P>>>>,

    // > Builder payments
    builder_pending_payments: Compressed<VectorPatch<BuilderPendingPayment>>,
    builder_pending_withdrawals: Compressed<QueuePatch<BuilderPendingWithdrawal>>,
    latest_execution_payload_bid: ReplacePatch<ExecutionPayloadBid<P>>,
    payload_expected_withdrawals: Compressed<PositionalPatch<Withdrawal>>,

    // > Payload timeliness
    ptc_window: Compressed<PtcPatch<P>>,

    // > PQ registrations
    validator_pq_registrations: Compressed<PositionalPatch<ValidatorPqRegistration>>,
    builder_pq_registrations: Compressed<PositionalPatch<BuilderPqRegistration>>,
}

impl<P: Preset> Patch<BeaconState<P>> for BeaconStatePatch<P> {
    #[expect(clippy::too_many_lines)]
    fn diff(
        config: PatchConfig,
        base: &BeaconState<P>,
        changed: &BeaconState<P>,
    ) -> Result<Self, Error> {
        if base.genesis_time != changed.genesis_time
            || base.genesis_validators_root != changed.genesis_validators_root
            || base.fork != changed.fork
        {
            return Err(Error::UnsupportedDiff);
        }

        Ok(Self {
            slot: Patch::diff(config, &base.slot, &changed.slot)?,
            latest_block_header: Patch::diff(
                config,
                &base.latest_block_header,
                &changed.latest_block_header,
            )?,
            block_roots: Patch::diff(config, &base.block_roots, &changed.block_roots)?,
            state_roots: Patch::diff(config, &base.state_roots, &changed.state_roots)?,
            historical_roots: Patch::diff(
                config,
                &base.historical_roots,
                &changed.historical_roots,
            )?,
            validators: Patch::diff(config, &base.validators, &changed.validators)?,
            balances: Patch::diff(config, &base.balances, &changed.balances)?,
            randao_mixes: Patch::diff(config, &base.randao_mixes, &changed.randao_mixes)?,
            slashings: Patch::diff(config, &base.slashings, &changed.slashings)?,
            previous_epoch_participation: Patch::diff(
                config,
                &base.previous_epoch_participation,
                &changed.previous_epoch_participation,
            )?,
            current_epoch_participation: Patch::diff(
                config,
                &base.current_epoch_participation,
                &changed.current_epoch_participation,
            )?,
            justification_bits: Patch::diff(
                config,
                &base.justification_bits,
                &changed.justification_bits,
            )?,
            previous_justified_checkpoint: Patch::diff(
                config,
                &base.previous_justified_checkpoint,
                &changed.previous_justified_checkpoint,
            )?,
            current_justified_checkpoint: Patch::diff(
                config,
                &base.current_justified_checkpoint,
                &changed.current_justified_checkpoint,
            )?,
            finalized_checkpoint: Patch::diff(
                config,
                &base.finalized_checkpoint,
                &changed.finalized_checkpoint,
            )?,
            inactivity_scores: Patch::diff(
                config,
                &base.inactivity_scores,
                &changed.inactivity_scores,
            )?,
            current_sync_committee: Patch::diff(
                config,
                &base.current_sync_committee,
                &changed.current_sync_committee,
            )?,
            next_sync_committee: Patch::diff(
                config,
                &base.next_sync_committee,
                &changed.next_sync_committee,
            )?,
            latest_block_hash: Patch::diff(
                config,
                &base.latest_block_hash,
                &changed.latest_block_hash,
            )?,
            next_withdrawal_index: Patch::diff(
                config,
                &base.next_withdrawal_index,
                &changed.next_withdrawal_index,
            )?,
            next_withdrawal_validator_index: Patch::diff(
                config,
                &base.next_withdrawal_validator_index,
                &changed.next_withdrawal_validator_index,
            )?,
            historical_summaries: Patch::diff(
                config,
                &base.historical_summaries,
                &changed.historical_summaries,
            )?,
            deposit_balance_to_consume: Patch::diff(
                config,
                &base.deposit_balance_to_consume,
                &changed.deposit_balance_to_consume,
            )?,
            exit_balance_to_consume: Patch::diff(
                config,
                &base.exit_balance_to_consume,
                &changed.exit_balance_to_consume,
            )?,
            earliest_exit_epoch: Patch::diff(
                config,
                &base.earliest_exit_epoch,
                &changed.earliest_exit_epoch,
            )?,
            consolidation_balance_to_consume: Patch::diff(
                config,
                &base.consolidation_balance_to_consume,
                &changed.consolidation_balance_to_consume,
            )?,
            earliest_consolidation_epoch: Patch::diff(
                config,
                &base.earliest_consolidation_epoch,
                &changed.earliest_consolidation_epoch,
            )?,
            pending_deposits: Patch::diff(
                config,
                &base.pending_deposits,
                &changed.pending_deposits,
            )?,
            pending_partial_withdrawals: Patch::diff(
                config,
                &base.pending_partial_withdrawals,
                &changed.pending_partial_withdrawals,
            )?,
            pending_consolidations: Patch::diff(
                config,
                &base.pending_consolidations,
                &changed.pending_consolidations,
            )?,
            proposer_lookahead: Patch::diff(
                config,
                &base.proposer_lookahead,
                &changed.proposer_lookahead,
            )?,
            builders: Patch::diff(config, &base.builders, &changed.builders)?,
            next_withdrawal_builder_index: Patch::diff(
                config,
                &base.next_withdrawal_builder_index,
                &changed.next_withdrawal_builder_index,
            )?,
            execution_payload_availability: Patch::diff(
                config,
                &base.execution_payload_availability,
                &changed.execution_payload_availability,
            )?,
            builder_pending_payments: Patch::diff(
                config,
                &base.builder_pending_payments,
                &changed.builder_pending_payments,
            )?,
            builder_pending_withdrawals: Patch::diff(
                config,
                &base.builder_pending_withdrawals,
                &changed.builder_pending_withdrawals,
            )?,
            latest_execution_payload_bid: Patch::diff(
                config,
                &base.latest_execution_payload_bid,
                &changed.latest_execution_payload_bid,
            )?,
            payload_expected_withdrawals: Patch::diff(
                config,
                &base.payload_expected_withdrawals,
                &changed.payload_expected_withdrawals,
            )?,
            ptc_window: Patch::diff(config, &base.ptc_window, &changed.ptc_window)?,
            validator_pq_registrations: Patch::diff(
                config,
                &base.validator_pq_registrations,
                &changed.validator_pq_registrations,
            )?,
            builder_pq_registrations: Patch::diff(
                config,
                &base.builder_pq_registrations,
                &changed.builder_pq_registrations,
            )?,
        })
    }

    fn apply(self, base: &mut BeaconState<P>) -> Result<(), Error> {
        self.slot.apply(&mut base.slot)?;
        self.latest_block_header
            .apply(&mut base.latest_block_header)?;
        self.block_roots.apply(&mut base.block_roots)?;
        self.state_roots.apply(&mut base.state_roots)?;
        self.historical_roots.apply(&mut base.historical_roots)?;
        self.validators.apply(&mut base.validators)?;
        self.balances.apply(&mut base.balances)?;
        self.randao_mixes.apply(&mut base.randao_mixes)?;
        self.slashings.apply(&mut base.slashings)?;
        self.previous_epoch_participation
            .apply(&mut base.previous_epoch_participation)?;
        self.current_epoch_participation
            .apply(&mut base.current_epoch_participation)?;
        self.justification_bits
            .apply(&mut base.justification_bits)?;
        self.previous_justified_checkpoint
            .apply(&mut base.previous_justified_checkpoint)?;
        self.current_justified_checkpoint
            .apply(&mut base.current_justified_checkpoint)?;
        self.finalized_checkpoint
            .apply(&mut base.finalized_checkpoint)?;
        self.inactivity_scores.apply(&mut base.inactivity_scores)?;
        self.current_sync_committee
            .apply(&mut base.current_sync_committee)?;
        self.next_sync_committee
            .apply(&mut base.next_sync_committee)?;
        self.latest_block_hash.apply(&mut base.latest_block_hash)?;
        self.next_withdrawal_index
            .apply(&mut base.next_withdrawal_index)?;
        self.next_withdrawal_validator_index
            .apply(&mut base.next_withdrawal_validator_index)?;
        self.historical_summaries
            .apply(&mut base.historical_summaries)?;
        self.deposit_balance_to_consume
            .apply(&mut base.deposit_balance_to_consume)?;
        self.exit_balance_to_consume
            .apply(&mut base.exit_balance_to_consume)?;
        self.earliest_exit_epoch
            .apply(&mut base.earliest_exit_epoch)?;
        self.consolidation_balance_to_consume
            .apply(&mut base.consolidation_balance_to_consume)?;
        self.earliest_consolidation_epoch
            .apply(&mut base.earliest_consolidation_epoch)?;
        self.pending_deposits.apply(&mut base.pending_deposits)?;
        self.pending_partial_withdrawals
            .apply(&mut base.pending_partial_withdrawals)?;
        self.pending_consolidations
            .apply(&mut base.pending_consolidations)?;
        self.proposer_lookahead
            .apply(&mut base.proposer_lookahead)?;
        self.builders.apply(&mut base.builders)?;
        self.next_withdrawal_builder_index
            .apply(&mut base.next_withdrawal_builder_index)?;
        self.execution_payload_availability
            .apply(&mut base.execution_payload_availability)?;
        self.builder_pending_payments
            .apply(&mut base.builder_pending_payments)?;
        self.builder_pending_withdrawals
            .apply(&mut base.builder_pending_withdrawals)?;
        self.latest_execution_payload_bid
            .apply(&mut base.latest_execution_payload_bid)?;
        self.payload_expected_withdrawals
            .apply(&mut base.payload_expected_withdrawals)?;
        self.ptc_window.apply(&mut base.ptc_window)?;
        self.validator_pq_registrations
            .apply(&mut base.validator_pq_registrations)?;
        self.builder_pq_registrations
            .apply(&mut base.builder_pq_registrations)
    }
}

#[derive(Ssz)]
#[ssz(derive_hash = false, derive_cursor = true)]
pub struct BeaconStateFrame<P: Preset> {
    // > Versioning
    pub genesis_time: UnixSeconds,
    pub genesis_validators_root: H256,
    pub slot: Slot,
    pub fork: Fork,

    // > History
    pub latest_block_header: BeaconBlockHeader,
    pub block_roots: RecentRoots<P>,
    pub state_roots: RecentRoots<P>,
    pub historical_roots: HistoricalRoots<P>,

    // > Registry
    pub validators: StoredValidators<P::ValidatorRegistryLimit>,
    pub balances: Compressed<ProgressiveBalances>,

    // > Randomness
    pub randao_mixes: RandaoMixes<P>,

    // > Slashings
    pub slashings: Compressed<Slashings<P>>,

    // > Participation
    pub previous_epoch_participation: Compressed<ProgressiveEpochParticipation>,
    pub current_epoch_participation: Compressed<ProgressiveEpochParticipation>,

    // > Finality
    pub justification_bits: BitVector<JustificationBitsLength>,
    pub previous_justified_checkpoint: Checkpoint,
    pub current_justified_checkpoint: Checkpoint,
    pub finalized_checkpoint: Checkpoint,

    // > Inactivity
    pub inactivity_scores: Compressed<ProgressiveInactivityScores>,

    // > Sync
    pub current_sync_committee: Arc<Hc<SyncCommittee<P>>>,
    pub next_sync_committee: Arc<Hc<SyncCommittee<P>>>,

    // > Execution
    pub latest_block_hash: ExecutionBlockHash,

    // > Withdrawals
    pub next_withdrawal_index: WithdrawalIndex,
    pub next_withdrawal_validator_index: ValidatorIndex,

    // > Deep history valid from Capella onwards
    pub historical_summaries: HistoricalSummaries<P>,
    pub deposit_balance_to_consume: Gwei,
    pub exit_balance_to_consume: Gwei,
    pub earliest_exit_epoch: Epoch,
    pub consolidation_balance_to_consume: Gwei,
    pub earliest_consolidation_epoch: Epoch,
    pub pending_deposits: Compressed<ProgressivePendingDeposits>,
    pub pending_partial_withdrawals: Compressed<ProgressivePendingPartialWithdrawals>,
    pub pending_consolidations: Compressed<ProgressivePendingConsolidations>,

    // > Next proposers
    pub proposer_lookahead: Compressed<ProposerLookahead<P>>,

    // > Builders
    pub builders: Compressed<Builders>,
    pub next_withdrawal_builder_index: BuilderIndex,

    // > Payload availability
    pub execution_payload_availability: BitVector<SlotsPerHistoricalRoot<P>>,

    // > Builder payments
    pub builder_pending_payments: Compressed<BuilderPendingPayments<P>>,
    pub builder_pending_withdrawals: Compressed<BuilderPendingWithdrawals>,
    pub latest_execution_payload_bid: ExecutionPayloadBid<P>,
    pub payload_expected_withdrawals: Compressed<PayloadExpectedWithdrawals<P>>,

    // > Payload timeliness
    pub ptc_window: Compressed<PtcWindow<P>>,

    // > PQ registrations
    pub validator_pq_registrations: Compressed<ValidatorPqRegistrations>,
    pub builder_pq_registrations: Compressed<BuilderPqRegistrations>,
}

impl<P: Preset> BeaconStateFrame<P> {
    #[must_use]
    pub fn new(state: &BeaconState<P>, finalized_validators: usize, level: i32) -> Self {
        Self {
            genesis_time: state.genesis_time,
            genesis_validators_root: state.genesis_validators_root,
            slot: state.slot,
            fork: state.fork,
            latest_block_header: state.latest_block_header,
            block_roots: state.block_roots.clone(),
            state_roots: state.state_roots.clone(),
            historical_roots: state.historical_roots.clone(),
            validators: StoredValidators::new(&state.validators.buf, finalized_validators, level),
            balances: Compressed::with_level(state.balances.clone(), level),
            randao_mixes: state.randao_mixes.clone(),
            slashings: Compressed::with_level(state.slashings.clone(), level),
            previous_epoch_participation: Compressed::with_level(
                state.previous_epoch_participation.clone(),
                level,
            ),
            current_epoch_participation: Compressed::with_level(
                state.current_epoch_participation.clone(),
                level,
            ),
            justification_bits: state.justification_bits,
            previous_justified_checkpoint: state.previous_justified_checkpoint,
            current_justified_checkpoint: state.current_justified_checkpoint,
            finalized_checkpoint: state.finalized_checkpoint,
            inactivity_scores: Compressed::with_level(state.inactivity_scores.clone(), level),
            current_sync_committee: state.current_sync_committee.clone_arc(),
            next_sync_committee: state.next_sync_committee.clone_arc(),
            latest_block_hash: state.latest_block_hash,
            next_withdrawal_index: state.next_withdrawal_index,
            next_withdrawal_validator_index: state.next_withdrawal_validator_index,
            historical_summaries: state.historical_summaries.clone(),
            deposit_balance_to_consume: state.deposit_balance_to_consume,
            exit_balance_to_consume: state.exit_balance_to_consume,
            earliest_exit_epoch: state.earliest_exit_epoch,
            consolidation_balance_to_consume: state.consolidation_balance_to_consume,
            earliest_consolidation_epoch: state.earliest_consolidation_epoch,
            pending_deposits: Compressed::with_level(state.pending_deposits.clone(), level),
            pending_partial_withdrawals: Compressed::with_level(
                state.pending_partial_withdrawals.clone(),
                level,
            ),
            pending_consolidations: Compressed::with_level(
                state.pending_consolidations.clone(),
                level,
            ),
            proposer_lookahead: Compressed::with_level(state.proposer_lookahead.clone(), level),
            builders: Compressed::with_level(state.builders.clone(), level),
            next_withdrawal_builder_index: state.next_withdrawal_builder_index,
            execution_payload_availability: state.execution_payload_availability,
            builder_pending_payments: Compressed::with_level(
                state.builder_pending_payments.clone(),
                level,
            ),
            builder_pending_withdrawals: Compressed::with_level(
                state.builder_pending_withdrawals.clone(),
                level,
            ),
            latest_execution_payload_bid: state.latest_execution_payload_bid.clone(),
            payload_expected_withdrawals: Compressed::with_level(
                state.payload_expected_withdrawals.clone(),
                level,
            ),
            ptc_window: Compressed::with_level(state.ptc_window.clone(), level),
            validator_pq_registrations: Compressed::with_level(
                state.validator_pq_registrations.clone(),
                level,
            ),
            builder_pq_registrations: Compressed::with_level(
                state.builder_pq_registrations.clone(),
                level,
            ),
        }
    }

    pub fn into_state(self, finalized_pubkeys: &PubkeyList) -> Result<BeaconState<P>, ReadError> {
        let Self {
            genesis_time,
            genesis_validators_root,
            slot,
            fork,
            latest_block_header,
            block_roots,
            state_roots,
            historical_roots,
            validators,
            balances,
            randao_mixes,
            slashings,
            previous_epoch_participation,
            current_epoch_participation,
            justification_bits,
            previous_justified_checkpoint,
            current_justified_checkpoint,
            finalized_checkpoint,
            inactivity_scores,
            current_sync_committee,
            next_sync_committee,
            latest_block_hash,
            next_withdrawal_index,
            next_withdrawal_validator_index,
            historical_summaries,
            deposit_balance_to_consume,
            exit_balance_to_consume,
            earliest_exit_epoch,
            consolidation_balance_to_consume,
            earliest_consolidation_epoch,
            pending_deposits,
            pending_partial_withdrawals,
            pending_consolidations,
            proposer_lookahead,
            builders,
            next_withdrawal_builder_index,
            execution_payload_availability,
            builder_pending_payments,
            builder_pending_withdrawals,
            latest_execution_payload_bid,
            payload_expected_withdrawals,
            ptc_window,
            validator_pq_registrations,
            builder_pq_registrations,
        } = self;

        Ok(BeaconState {
            genesis_time,
            genesis_validators_root,
            slot,
            fork,
            latest_block_header,
            block_roots,
            state_roots,
            historical_roots,
            validators: validators.into_progressive_list(finalized_pubkeys)?,
            balances: balances.into_inner(),
            randao_mixes,
            slashings: slashings.into_inner(),
            previous_epoch_participation: previous_epoch_participation.into_inner(),
            current_epoch_participation: current_epoch_participation.into_inner(),
            justification_bits,
            previous_justified_checkpoint,
            current_justified_checkpoint,
            finalized_checkpoint,
            inactivity_scores: inactivity_scores.into_inner(),
            current_sync_committee,
            next_sync_committee,
            latest_block_hash,
            next_withdrawal_index,
            next_withdrawal_validator_index,
            historical_summaries,
            deposit_balance_to_consume,
            exit_balance_to_consume,
            earliest_exit_epoch,
            consolidation_balance_to_consume,
            earliest_consolidation_epoch,
            pending_deposits: pending_deposits.into_inner(),
            pending_partial_withdrawals: pending_partial_withdrawals.into_inner(),
            pending_consolidations: pending_consolidations.into_inner(),
            proposer_lookahead: proposer_lookahead.into_inner(),
            builders: builders.into_inner(),
            next_withdrawal_builder_index,
            execution_payload_availability,
            builder_pending_payments: builder_pending_payments.into_inner(),
            builder_pending_withdrawals: builder_pending_withdrawals.into_inner(),
            latest_execution_payload_bid,
            payload_expected_withdrawals: payload_expected_withdrawals.into_inner(),
            ptc_window: ptc_window.into_inner(),
            validator_pq_registrations: validator_pq_registrations.into_inner(),
            builder_pq_registrations: builder_pq_registrations.into_inner(),
            eth1_data: Eth1Data::default(),
            eth1_data_votes: Eth1DataVotes::<P>::default(),
            eth1_deposit_index: 0,
            deposit_requests_start_index: 0,
            cache: Cache::default(),
        })
    }
}
