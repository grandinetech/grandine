use std::sync::Arc;

use derivative::Derivative;
use serde::{Deserialize, Serialize};
use ssz::{BitVector, Hc, PersistentProgressiveList, Ssz};

use crate::{
    altair::containers::SyncCommittee,
    cache::Cache,
    capella::primitives::WithdrawalIndex,
    collections::{
        BuilderPendingPayments, BuilderPendingWithdrawals, Builders, Eth1DataVotes,
        HistoricalRoots, HistoricalSummaries, PayloadExpectedWithdrawals, ProgressiveBalances,
        ProgressiveEpochParticipation, ProgressiveInactivityScores,
        ProgressivePendingConsolidations, ProgressivePendingDeposits,
        ProgressivePendingPartialWithdrawals, ProgressiveValidators, ProposerLookahead, PtcWindow,
        RandaoMixes, RecentRoots, Slashings,
    },
    gloas::{containers::ExecutionPayloadBid, primitives::BuilderIndex},
    heze::containers::{BuilderPqRegistration, ValidatorPqRegistration},
    phase0::{
        consts::JustificationBitsLength,
        containers::{BeaconBlockHeader, Checkpoint, Eth1Data, Fork},
        primitives::{
            DepositIndex, Epoch, ExecutionBlockHash, Gwei, H256, Slot, UnixSeconds, ValidatorIndex,
        },
    },
    preset::{Preset, SlotsPerHistoricalRoot},
};

pub type ValidatorPqRegistrations = PersistentProgressiveList<ValidatorPqRegistration>;
pub type BuilderPqRegistrations = PersistentProgressiveList<BuilderPqRegistration>;

#[derive(Clone, Debug, Default, Derivative, Deserialize, Serialize, Ssz)]
#[derivative(PartialEq, Eq)]
#[serde(bound = "", deny_unknown_fields)]
#[ssz(stable(active = [
    1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 1, 1, 1, 1,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
]))]
pub struct BeaconState<P: Preset> {
    // > Versioning
    #[serde(with = "serde_utils::string_or_native")]
    pub genesis_time: UnixSeconds,
    pub genesis_validators_root: H256,
    #[serde(with = "serde_utils::string_or_native")]
    pub slot: Slot,
    pub fork: Fork,

    // > History
    pub latest_block_header: BeaconBlockHeader,
    pub block_roots: RecentRoots<P>,
    pub state_roots: RecentRoots<P>,
    pub historical_roots: HistoricalRoots<P>,

    // > Registry
    pub validators: ProgressiveValidators,
    #[serde(with = "serde_utils::string_or_native_sequence")]
    pub balances: ProgressiveBalances,

    // > Randomness
    pub randao_mixes: RandaoMixes<P>,

    // > Slashings
    #[serde(with = "serde_utils::string_or_native_sequence")]
    pub slashings: Slashings<P>,

    // > Participation
    #[serde(with = "serde_utils::string_or_native_sequence")]
    pub previous_epoch_participation: ProgressiveEpochParticipation,
    #[serde(with = "serde_utils::string_or_native_sequence")]
    pub current_epoch_participation: ProgressiveEpochParticipation,

    // > Finality
    pub justification_bits: BitVector<JustificationBitsLength>,
    pub previous_justified_checkpoint: Checkpoint,
    pub current_justified_checkpoint: Checkpoint,
    pub finalized_checkpoint: Checkpoint,

    // > Inactivity
    #[serde(with = "serde_utils::string_or_native_sequence")]
    pub inactivity_scores: ProgressiveInactivityScores,

    // > Sync
    pub current_sync_committee: Arc<Hc<SyncCommittee<P>>>,
    pub next_sync_committee: Arc<Hc<SyncCommittee<P>>>,

    // > Execution
    pub latest_block_hash: ExecutionBlockHash,

    // > Withdrawals
    #[serde(with = "serde_utils::string_or_native")]
    pub next_withdrawal_index: WithdrawalIndex,
    #[serde(with = "serde_utils::string_or_native")]
    pub next_withdrawal_validator_index: ValidatorIndex,

    // > Deep history valid from Capella onwards
    pub historical_summaries: HistoricalSummaries<P>,
    #[serde(with = "serde_utils::string_or_native")]
    pub deposit_balance_to_consume: Gwei,
    #[serde(with = "serde_utils::string_or_native")]
    pub exit_balance_to_consume: Gwei,
    #[serde(with = "serde_utils::string_or_native")]
    pub earliest_exit_epoch: Epoch,
    #[serde(with = "serde_utils::string_or_native")]
    pub consolidation_balance_to_consume: Gwei,
    #[serde(with = "serde_utils::string_or_native")]
    pub earliest_consolidation_epoch: Epoch,
    pub pending_deposits: ProgressivePendingDeposits,
    pub pending_partial_withdrawals: ProgressivePendingPartialWithdrawals,
    pub pending_consolidations: ProgressivePendingConsolidations,

    // > Next proposers
    #[serde(with = "serde_utils::string_or_native_sequence")]
    pub proposer_lookahead: ProposerLookahead<P>,

    // > Builders
    pub builders: Builders,
    #[serde(with = "serde_utils::string_or_native")]
    pub next_withdrawal_builder_index: BuilderIndex,

    // > Payload availability
    pub execution_payload_availability: BitVector<SlotsPerHistoricalRoot<P>>,

    // > Builder payments
    pub builder_pending_payments: BuilderPendingPayments<P>,
    pub builder_pending_withdrawals: BuilderPendingWithdrawals,
    pub latest_execution_payload_bid: ExecutionPayloadBid<P>,
    pub payload_expected_withdrawals: PayloadExpectedWithdrawals<P>,

    // > Payload timeliness
    #[serde(with = "serde_utils::string_or_native_nested_sequence")]
    pub ptc_window: PtcWindow<P>,

    // > PQ registrations
    pub validator_pq_registrations: ValidatorPqRegistrations,
    pub builder_pq_registrations: BuilderPqRegistrations,

    // Not part of the Heze state. Kept so that traits shared with earlier phases are implemented.
    #[derivative(PartialEq = "ignore")]
    #[serde(skip)]
    #[ssz(skip)]
    pub eth1_data: Eth1Data,
    #[derivative(PartialEq = "ignore")]
    #[serde(skip)]
    #[ssz(skip)]
    pub eth1_data_votes: Eth1DataVotes<P>,
    #[derivative(PartialEq = "ignore")]
    #[serde(skip)]
    #[ssz(skip)]
    pub eth1_deposit_index: DepositIndex,
    #[derivative(PartialEq = "ignore")]
    #[serde(skip)]
    #[ssz(skip)]
    pub deposit_requests_start_index: DepositIndex,

    // Cache
    #[derivative(PartialEq = "ignore")]
    #[serde(skip)]
    #[ssz(skip)]
    pub cache: Cache,
}
