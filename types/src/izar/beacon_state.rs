use std::sync::Arc;

use derivative::Derivative;
use serde::{Deserialize, Serialize};
use ssz::{
    BitVector, ContiguousVector, Hc, IncompletePersistentVector, PersistentProgressiveList, Ssz,
    UnhashedBundleSize,
};
use typenum::U3;

use crate::{
    altair::containers::SyncCommittee,
    cache::Cache,
    capella::primitives::WithdrawalIndex,
    collections::{
        BuilderPendingPayments, BuilderPendingWithdrawals, Eth1DataVotes, HistoricalRoots,
        HistoricalSummaries, PayloadExpectedWithdrawals, ProgressiveBalances,
        ProgressiveEpochParticipation, ProgressiveInactivityScores,
        ProgressivePendingConsolidations, ProgressivePendingDeposits,
        ProgressivePendingPartialWithdrawals, ProposerLookahead, RandaoMixes, RecentRoots,
        Slashings,
    },
    gloas::{containers::ExecutionPayloadBid, primitives::BuilderIndex},
    izar::{
        builder_list::IzarBuilders,
        containers::AttestingSet,
        containers::{BuilderPreregistration, ValidatorPreregistration},
        validator_list::IzarValidatorList,
    },
    phase0::{
        consts::JustificationBitsLength,
        containers::{BeaconBlockHeader, Checkpoint, Eth1Data, Fork},
        primitives::{
            DepositIndex, Epoch, ExecutionBlockHash, Gwei, H256, Slot, UnixSeconds, ValidatorIndex,
        },
    },
    preset::{Preset, PtcWindowLength, SlotsPerHistoricalRoot},
};

pub type ValidatorPreregistrations = PersistentProgressiveList<ValidatorPreregistration>;
pub type BuilderPreregistrations = PersistentProgressiveList<BuilderPreregistration>;

/// The attesting sets of the previous, current and next epochs, at the position of the epoch
/// modulo `ATTESTING_SET_EPOCHS`.
pub type AttestingSets<P> = ContiguousVector<AttestingSet<P>, U3>;

pub type PtcIzar<P> = ContiguousVector<ValidatorIndex, <P as Preset>::PtcSizeIzar>;

pub type PtcWindowIzar<P> =
    IncompletePersistentVector<PtcIzar<P>, PtcWindowLength<P>, UnhashedBundleSize<PtcIzar<P>>>;

#[derive(Clone, Debug, Default, Derivative, Deserialize, Serialize, Ssz)]
#[derivative(PartialEq, Eq)]
#[serde(bound = "", deny_unknown_fields)]
#[ssz(stable(active = [
    1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 1, 1, 1, 1, 0, 1, 1, 1, 1,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 1, 1, 0, 1, 1,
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
    pub validators: IzarValidatorList,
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
    pub builders: IzarBuilders,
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
    pub ptc_window: PtcWindowIzar<P>,

    // > Preregistrations
    pub validator_preregistrations: ValidatorPreregistrations,
    pub builder_preregistrations: BuilderPreregistrations,

    // > Attesting sets
    pub attesting_sets: Arc<Hc<AttestingSets<P>>>,
    #[serde(with = "serde_utils::string_or_native")]
    pub core_entry_balance: Gwei,

    // Not part of the PQ state. Kept so that traits shared with earlier phases are implemented.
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
    #[derivative(PartialEq = "ignore")]
    #[serde(skip)]
    #[ssz(skip)]
    pub current_sync_committee: Arc<Hc<SyncCommittee<P>>>,
    #[derivative(PartialEq = "ignore")]
    #[serde(skip)]
    #[ssz(skip)]
    pub next_sync_committee: Arc<Hc<SyncCommittee<P>>>,

    // Cache
    #[derivative(PartialEq = "ignore")]
    #[serde(skip)]
    #[ssz(skip)]
    pub cache: Cache,
}
