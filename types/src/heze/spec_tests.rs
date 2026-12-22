use spec_test_utils::Case;
use test_generator::test_resources;

use crate::{
    preset::{Mainnet, Minimal},
    unphased::spec_tests,
};

mod tested_types {
    pub use crate::{
        altair::containers::{
            ContributionAndProof, SignedContributionAndProof, SyncAggregate,
            SyncAggregatorSelectionData, SyncCommittee, SyncCommitteeContribution,
            SyncCommitteeMessage,
        },
        bellatrix::containers::PowBlock,
        capella::containers::{
            BlsToExecutionChange, HistoricalSummary, SignedBlsToExecutionChange, Withdrawal,
        },
        electra::containers::{
            ConsolidationRequest, DepositRequest, PendingConsolidation, PendingDeposit,
            PendingPartialWithdrawal, SingleAttestation, WithdrawalRequest,
        },
        fulu::containers::{DataColumnsByRootIdentifier, MatrixEntry},
        gloas::{
            containers::{
                AggregateAndProof, Attestation, AttesterSlashing, Builder, BuilderDepositRequest,
                BuilderExitRequest, BuilderPendingPayment, BuilderPendingWithdrawal,
                DataColumnSidecar, ExecutionPayload, ExecutionPayloadBid, IndexedAttestation,
                IndexedPayloadAttestation, LightClientBootstrap, LightClientFinalityUpdate,
                LightClientHeader, LightClientOptimisticUpdate, LightClientUpdate,
                PayloadAttestation, PayloadAttestationData, PayloadAttestationMessage,
                ProposerPreferences, SignedAggregateAndProof, SignedExecutionPayloadBid,
                SignedProposerPreferences,
            },
            primitives::{
                AggregationBits, Attestations, AttesterSlashings, AttestingIndices,
                BlobKzgCommitments, BlsToExecutionChanges, BuilderDepositRequests,
                BuilderExitRequests, ConsolidationRequests, DataColumn, KzgProofs,
                PayloadAttestations, ProposerSlashings, Transactions, VoluntaryExits,
                WithdrawalRequests, Withdrawals,
            },
        },
        heze::{
            beacon_state::BeaconState,
            containers::*,
            primitives::{BuilderPqRegistrationRequests, ValidatorPqRegistrationRequests},
        },
        phase0::containers::{
            AttestationData, BeaconBlockHeader, Checkpoint, DepositData, DepositMessage, Fork,
            ForkData, ProposerSlashing, SignedBeaconBlockHeader, SignedVoluntaryExit, SigningData,
            Validator, VoluntaryExit,
        },
    };
}

macro_rules! tests_for_type {
    (
        $type: ident $(<_ $bracket: tt)?,
        $mainnet_glob: literal,
        $minimal_glob: literal,
    ) => {
        #[expect(non_snake_case)]
        mod $type {
            use super::*;

            #[test_resources($mainnet_glob)]
            fn mainnet(case: Case) {
                spec_tests::run_spec_test_case::<tested_types::$type$(<Mainnet $bracket)?>(case);
            }

            #[test_resources($minimal_glob)]
            fn minimal(case: Case) {
                spec_tests::run_spec_test_case::<tested_types::$type$(<Minimal $bracket)?>(case);
            }
        }
    };
}

tests_for_type! {
    AggregateAndProof<_>,
    "consensus-spec-tests/tests/mainnet/heze/ssz_static/AggregateAndProof/*/*",
    "consensus-spec-tests/tests/minimal/heze/ssz_static/AggregateAndProof/*/*",
}

tests_for_type! {
    AggregationBits<_>,
    "consensus-spec-tests/tests/mainnet/heze/ssz_static/AggregationBits/*/*",
    "consensus-spec-tests/tests/minimal/heze/ssz_static/AggregationBits/*/*",
}

tests_for_type! {
    Attestation<_>,
    "consensus-spec-tests/tests/mainnet/heze/ssz_static/Attestation/*/*",
    "consensus-spec-tests/tests/minimal/heze/ssz_static/Attestation/*/*",
}

tests_for_type! {
    AttestationData,
    "consensus-spec-tests/tests/mainnet/heze/ssz_static/AttestationData/*/*",
    "consensus-spec-tests/tests/minimal/heze/ssz_static/AttestationData/*/*",
}

tests_for_type! {
    Attestations<_>,
    "consensus-spec-tests/tests/mainnet/heze/ssz_static/Attestations/*/*",
    "consensus-spec-tests/tests/minimal/heze/ssz_static/Attestations/*/*",
}

tests_for_type! {
    AttesterSlashing<_>,
    "consensus-spec-tests/tests/mainnet/heze/ssz_static/AttesterSlashing/*/*",
    "consensus-spec-tests/tests/minimal/heze/ssz_static/AttesterSlashing/*/*",
}

tests_for_type! {
    AttesterSlashings<_>,
    "consensus-spec-tests/tests/mainnet/heze/ssz_static/AttesterSlashings/*/*",
    "consensus-spec-tests/tests/minimal/heze/ssz_static/AttesterSlashings/*/*",
}

tests_for_type! {
    AttestingIndices<_>,
    "consensus-spec-tests/tests/mainnet/heze/ssz_static/AttestingIndices/*/*",
    "consensus-spec-tests/tests/minimal/heze/ssz_static/AttestingIndices/*/*",
}

tests_for_type! {
    BeaconBlock<_>,
    "consensus-spec-tests/tests/mainnet/heze/ssz_static/BeaconBlock/*/*",
    "consensus-spec-tests/tests/minimal/heze/ssz_static/BeaconBlock/*/*",
}

tests_for_type! {
    BeaconBlockBody<_>,
    "consensus-spec-tests/tests/mainnet/heze/ssz_static/BeaconBlockBody/*/*",
    "consensus-spec-tests/tests/minimal/heze/ssz_static/BeaconBlockBody/*/*",
}

tests_for_type! {
    BeaconBlockHeader,
    "consensus-spec-tests/tests/mainnet/heze/ssz_static/BeaconBlockHeader/*/*",
    "consensus-spec-tests/tests/minimal/heze/ssz_static/BeaconBlockHeader/*/*",
}

tests_for_type! {
    BeaconState<_>,
    "consensus-spec-tests/tests/mainnet/heze/ssz_static/BeaconState/*/*",
    "consensus-spec-tests/tests/minimal/heze/ssz_static/BeaconState/*/*",
}

tests_for_type! {
    BlobKzgCommitments<_>,
    "consensus-spec-tests/tests/mainnet/heze/ssz_static/BlobKZGCommitments/*/*",
    "consensus-spec-tests/tests/minimal/heze/ssz_static/BlobKZGCommitments/*/*",
}

tests_for_type! {
    BlsToExecutionChange,
    "consensus-spec-tests/tests/mainnet/heze/ssz_static/BLSToExecutionChange/*/*",
    "consensus-spec-tests/tests/minimal/heze/ssz_static/BLSToExecutionChange/*/*",
}

tests_for_type! {
    BlsToExecutionChanges<_>,
    "consensus-spec-tests/tests/mainnet/heze/ssz_static/BLSToExecutionChanges/*/*",
    "consensus-spec-tests/tests/minimal/heze/ssz_static/BLSToExecutionChanges/*/*",
}

tests_for_type! {
    Builder,
    "consensus-spec-tests/tests/mainnet/heze/ssz_static/Builder/*/*",
    "consensus-spec-tests/tests/minimal/heze/ssz_static/Builder/*/*",
}

tests_for_type! {
    BuilderDepositRequest,
    "consensus-spec-tests/tests/mainnet/heze/ssz_static/BuilderDepositRequest/*/*",
    "consensus-spec-tests/tests/minimal/heze/ssz_static/BuilderDepositRequest/*/*",
}

tests_for_type! {
    BuilderDepositRequests<_>,
    "consensus-spec-tests/tests/mainnet/heze/ssz_static/BuilderDepositRequests/*/*",
    "consensus-spec-tests/tests/minimal/heze/ssz_static/BuilderDepositRequests/*/*",
}

tests_for_type! {
    BuilderExitRequest,
    "consensus-spec-tests/tests/mainnet/heze/ssz_static/BuilderExitRequest/*/*",
    "consensus-spec-tests/tests/minimal/heze/ssz_static/BuilderExitRequest/*/*",
}

tests_for_type! {
    BuilderExitRequests<_>,
    "consensus-spec-tests/tests/mainnet/heze/ssz_static/BuilderExitRequests/*/*",
    "consensus-spec-tests/tests/minimal/heze/ssz_static/BuilderExitRequests/*/*",
}

tests_for_type! {
    BuilderPendingPayment,
    "consensus-spec-tests/tests/mainnet/heze/ssz_static/BuilderPendingPayment/*/*",
    "consensus-spec-tests/tests/minimal/heze/ssz_static/BuilderPendingPayment/*/*",
}

tests_for_type! {
    BuilderPendingWithdrawal,
    "consensus-spec-tests/tests/mainnet/heze/ssz_static/BuilderPendingWithdrawal/*/*",
    "consensus-spec-tests/tests/minimal/heze/ssz_static/BuilderPendingWithdrawal/*/*",
}

tests_for_type! {
    Checkpoint,
    "consensus-spec-tests/tests/mainnet/heze/ssz_static/Checkpoint/*/*",
    "consensus-spec-tests/tests/minimal/heze/ssz_static/Checkpoint/*/*",
}

tests_for_type! {
    ConsolidationRequest,
    "consensus-spec-tests/tests/mainnet/heze/ssz_static/ConsolidationRequest/*/*",
    "consensus-spec-tests/tests/minimal/heze/ssz_static/ConsolidationRequest/*/*",
}

tests_for_type! {
    ConsolidationRequests<_>,
    "consensus-spec-tests/tests/mainnet/heze/ssz_static/ConsolidationRequests/*/*",
    "consensus-spec-tests/tests/minimal/heze/ssz_static/ConsolidationRequests/*/*",
}

tests_for_type! {
    ContributionAndProof<_>,
    "consensus-spec-tests/tests/mainnet/heze/ssz_static/ContributionAndProof/*/*",
    "consensus-spec-tests/tests/minimal/heze/ssz_static/ContributionAndProof/*/*",
}

tests_for_type! {
    DataColumn<_>,
    "consensus-spec-tests/tests/mainnet/heze/ssz_static/DataColumn/*/*",
    "consensus-spec-tests/tests/minimal/heze/ssz_static/DataColumn/*/*",
}

tests_for_type! {
    DataColumnsByRootIdentifier<_>,
    "consensus-spec-tests/tests/mainnet/heze/ssz_static/DataColumnsByRootIdentifier/*/*",
    "consensus-spec-tests/tests/minimal/heze/ssz_static/DataColumnsByRootIdentifier/*/*",
}

tests_for_type! {
    DataColumnSidecar<_>,
    "consensus-spec-tests/tests/mainnet/heze/ssz_static/DataColumnSidecar/*/*",
    "consensus-spec-tests/tests/minimal/heze/ssz_static/DataColumnSidecar/*/*",
}

tests_for_type! {
    DepositData,
    "consensus-spec-tests/tests/mainnet/heze/ssz_static/DepositData/*/*",
    "consensus-spec-tests/tests/minimal/heze/ssz_static/DepositData/*/*",
}

tests_for_type! {
    DepositMessage,
    "consensus-spec-tests/tests/mainnet/heze/ssz_static/DepositMessage/*/*",
    "consensus-spec-tests/tests/minimal/heze/ssz_static/DepositMessage/*/*",
}

tests_for_type! {
    DepositRequest,
    "consensus-spec-tests/tests/mainnet/heze/ssz_static/DepositRequest/*/*",
    "consensus-spec-tests/tests/minimal/heze/ssz_static/DepositRequest/*/*",
}

tests_for_type! {
    ExecutionPayload<_>,
    "consensus-spec-tests/tests/mainnet/heze/ssz_static/ExecutionPayload/*/*",
    "consensus-spec-tests/tests/minimal/heze/ssz_static/ExecutionPayload/*/*",
}

tests_for_type! {
    ExecutionPayloadBid<_>,
    "consensus-spec-tests/tests/mainnet/heze/ssz_static/ExecutionPayloadBid/*/*",
    "consensus-spec-tests/tests/minimal/heze/ssz_static/ExecutionPayloadBid/*/*",
}

tests_for_type! {
    ExecutionPayloadEnvelope<_>,
    "consensus-spec-tests/tests/mainnet/heze/ssz_static/ExecutionPayloadEnvelope/*/*",
    "consensus-spec-tests/tests/minimal/heze/ssz_static/ExecutionPayloadEnvelope/*/*",
}

tests_for_type! {
    ExecutionRequests<_>,
    "consensus-spec-tests/tests/mainnet/heze/ssz_static/ExecutionRequests/*/*",
    "consensus-spec-tests/tests/minimal/heze/ssz_static/ExecutionRequests/*/*",
}

tests_for_type! {
    Fork,
    "consensus-spec-tests/tests/mainnet/heze/ssz_static/Fork/*/*",
    "consensus-spec-tests/tests/minimal/heze/ssz_static/Fork/*/*",
}

tests_for_type! {
    ForkData,
    "consensus-spec-tests/tests/mainnet/heze/ssz_static/ForkData/*/*",
    "consensus-spec-tests/tests/minimal/heze/ssz_static/ForkData/*/*",
}

tests_for_type! {
    HistoricalSummary,
    "consensus-spec-tests/tests/mainnet/heze/ssz_static/HistoricalSummary/*/*",
    "consensus-spec-tests/tests/minimal/heze/ssz_static/HistoricalSummary/*/*",
}

tests_for_type! {
    IndexedAttestation<_>,
    "consensus-spec-tests/tests/mainnet/heze/ssz_static/IndexedAttestation/*/*",
    "consensus-spec-tests/tests/minimal/heze/ssz_static/IndexedAttestation/*/*",
}

tests_for_type! {
    IndexedPayloadAttestation<_>,
    "consensus-spec-tests/tests/mainnet/heze/ssz_static/IndexedPayloadAttestation/*/*",
    "consensus-spec-tests/tests/minimal/heze/ssz_static/IndexedPayloadAttestation/*/*",
}

tests_for_type! {
    KzgProofs<_>,
    "consensus-spec-tests/tests/mainnet/heze/ssz_static/KZGProofs/*/*",
    "consensus-spec-tests/tests/minimal/heze/ssz_static/KZGProofs/*/*",
}

tests_for_type! {
    LightClientBootstrap<_>,
    "consensus-spec-tests/tests/mainnet/heze/ssz_static/LightClientBootstrap/*/*",
    "consensus-spec-tests/tests/minimal/heze/ssz_static/LightClientBootstrap/*/*",
}

tests_for_type! {
    LightClientFinalityUpdate<_>,
    "consensus-spec-tests/tests/mainnet/heze/ssz_static/LightClientFinalityUpdate/*/*",
    "consensus-spec-tests/tests/minimal/heze/ssz_static/LightClientFinalityUpdate/*/*",
}

tests_for_type! {
    LightClientHeader,
    "consensus-spec-tests/tests/mainnet/heze/ssz_static/LightClientHeader/*/*",
    "consensus-spec-tests/tests/minimal/heze/ssz_static/LightClientHeader/*/*",
}

tests_for_type! {
    LightClientOptimisticUpdate<_>,
    "consensus-spec-tests/tests/mainnet/heze/ssz_static/LightClientOptimisticUpdate/*/*",
    "consensus-spec-tests/tests/minimal/heze/ssz_static/LightClientOptimisticUpdate/*/*",
}

tests_for_type! {
    LightClientUpdate<_>,
    "consensus-spec-tests/tests/mainnet/heze/ssz_static/LightClientUpdate/*/*",
    "consensus-spec-tests/tests/minimal/heze/ssz_static/LightClientUpdate/*/*",
}

tests_for_type! {
    MatrixEntry<_>,
    "consensus-spec-tests/tests/mainnet/heze/ssz_static/MatrixEntry/*/*",
    "consensus-spec-tests/tests/minimal/heze/ssz_static/MatrixEntry/*/*",
}

tests_for_type! {
    PayloadAttestation<_>,
    "consensus-spec-tests/tests/mainnet/heze/ssz_static/PayloadAttestation/*/*",
    "consensus-spec-tests/tests/minimal/heze/ssz_static/PayloadAttestation/*/*",
}

tests_for_type! {
    PayloadAttestationData,
    "consensus-spec-tests/tests/mainnet/heze/ssz_static/PayloadAttestationData/*/*",
    "consensus-spec-tests/tests/minimal/heze/ssz_static/PayloadAttestationData/*/*",
}

tests_for_type! {
    PayloadAttestationMessage,
    "consensus-spec-tests/tests/mainnet/heze/ssz_static/PayloadAttestationMessage/*/*",
    "consensus-spec-tests/tests/minimal/heze/ssz_static/PayloadAttestationMessage/*/*",
}

tests_for_type! {
    PayloadAttestations<_>,
    "consensus-spec-tests/tests/mainnet/heze/ssz_static/PayloadAttestations/*/*",
    "consensus-spec-tests/tests/minimal/heze/ssz_static/PayloadAttestations/*/*",
}

tests_for_type! {
    PendingConsolidation,
    "consensus-spec-tests/tests/mainnet/heze/ssz_static/PendingConsolidation/*/*",
    "consensus-spec-tests/tests/minimal/heze/ssz_static/PendingConsolidation/*/*",
}

tests_for_type! {
    PendingDeposit,
    "consensus-spec-tests/tests/mainnet/heze/ssz_static/PendingDeposit/*/*",
    "consensus-spec-tests/tests/minimal/heze/ssz_static/PendingDeposit/*/*",
}

tests_for_type! {
    PendingPartialWithdrawal,
    "consensus-spec-tests/tests/mainnet/heze/ssz_static/PendingPartialWithdrawal/*/*",
    "consensus-spec-tests/tests/minimal/heze/ssz_static/PendingPartialWithdrawal/*/*",
}

tests_for_type! {
    PowBlock,
    "consensus-spec-tests/tests/mainnet/heze/ssz_static/PowBlock/*/*",
    "consensus-spec-tests/tests/minimal/heze/ssz_static/PowBlock/*/*",
}

tests_for_type! {
    ProposerPreferences,
    "consensus-spec-tests/tests/mainnet/heze/ssz_static/ProposerPreferences/*/*",
    "consensus-spec-tests/tests/minimal/heze/ssz_static/ProposerPreferences/*/*",
}

tests_for_type! {
    ProposerSlashing,
    "consensus-spec-tests/tests/mainnet/heze/ssz_static/ProposerSlashing/*/*",
    "consensus-spec-tests/tests/minimal/heze/ssz_static/ProposerSlashing/*/*",
}

tests_for_type! {
    ProposerSlashings<_>,
    "consensus-spec-tests/tests/mainnet/heze/ssz_static/ProposerSlashings/*/*",
    "consensus-spec-tests/tests/minimal/heze/ssz_static/ProposerSlashings/*/*",
}

tests_for_type! {
    SignedAggregateAndProof<_>,
    "consensus-spec-tests/tests/mainnet/heze/ssz_static/SignedAggregateAndProof/*/*",
    "consensus-spec-tests/tests/minimal/heze/ssz_static/SignedAggregateAndProof/*/*",
}

tests_for_type! {
    SignedBeaconBlock<_>,
    "consensus-spec-tests/tests/mainnet/heze/ssz_static/SignedBeaconBlock/*/*",
    "consensus-spec-tests/tests/minimal/heze/ssz_static/SignedBeaconBlock/*/*",
}

tests_for_type! {
    SignedBeaconBlockHeader,
    "consensus-spec-tests/tests/mainnet/heze/ssz_static/SignedBeaconBlockHeader/*/*",
    "consensus-spec-tests/tests/minimal/heze/ssz_static/SignedBeaconBlockHeader/*/*",
}

tests_for_type! {
    SignedBlsToExecutionChange,
    "consensus-spec-tests/tests/mainnet/heze/ssz_static/SignedBLSToExecutionChange/*/*",
    "consensus-spec-tests/tests/minimal/heze/ssz_static/SignedBLSToExecutionChange/*/*",
}

tests_for_type! {
    SignedContributionAndProof<_>,
    "consensus-spec-tests/tests/mainnet/heze/ssz_static/SignedContributionAndProof/*/*",
    "consensus-spec-tests/tests/minimal/heze/ssz_static/SignedContributionAndProof/*/*",
}

tests_for_type! {
    SignedExecutionPayloadBid<_>,
    "consensus-spec-tests/tests/mainnet/heze/ssz_static/SignedExecutionPayloadBid/*/*",
    "consensus-spec-tests/tests/minimal/heze/ssz_static/SignedExecutionPayloadBid/*/*",
}

tests_for_type! {
    SignedExecutionPayloadEnvelope<_>,
    "consensus-spec-tests/tests/mainnet/heze/ssz_static/SignedExecutionPayloadEnvelope/*/*",
    "consensus-spec-tests/tests/minimal/heze/ssz_static/SignedExecutionPayloadEnvelope/*/*",
}

tests_for_type! {
    SignedProposerPreferences,
    "consensus-spec-tests/tests/mainnet/heze/ssz_static/SignedProposerPreferences/*/*",
    "consensus-spec-tests/tests/minimal/heze/ssz_static/SignedProposerPreferences/*/*",
}

tests_for_type! {
    SignedVoluntaryExit,
    "consensus-spec-tests/tests/mainnet/heze/ssz_static/SignedVoluntaryExit/*/*",
    "consensus-spec-tests/tests/minimal/heze/ssz_static/SignedVoluntaryExit/*/*",
}

tests_for_type! {
    SigningData,
    "consensus-spec-tests/tests/mainnet/heze/ssz_static/SigningData/*/*",
    "consensus-spec-tests/tests/minimal/heze/ssz_static/SigningData/*/*",
}

tests_for_type! {
    SingleAttestation,
    "consensus-spec-tests/tests/mainnet/heze/ssz_static/SingleAttestation/*/*",
    "consensus-spec-tests/tests/minimal/heze/ssz_static/SingleAttestation/*/*",
}

tests_for_type! {
    SyncAggregate<_>,
    "consensus-spec-tests/tests/mainnet/heze/ssz_static/SyncAggregate/*/*",
    "consensus-spec-tests/tests/minimal/heze/ssz_static/SyncAggregate/*/*",
}

tests_for_type! {
    SyncAggregatorSelectionData,
    "consensus-spec-tests/tests/mainnet/heze/ssz_static/SyncAggregatorSelectionData/*/*",
    "consensus-spec-tests/tests/minimal/heze/ssz_static/SyncAggregatorSelectionData/*/*",
}

tests_for_type! {
    SyncCommittee<_>,
    "consensus-spec-tests/tests/mainnet/heze/ssz_static/SyncCommittee/*/*",
    "consensus-spec-tests/tests/minimal/heze/ssz_static/SyncCommittee/*/*",
}

tests_for_type! {
    SyncCommitteeContribution<_>,
    "consensus-spec-tests/tests/mainnet/heze/ssz_static/SyncCommitteeContribution/*/*",
    "consensus-spec-tests/tests/minimal/heze/ssz_static/SyncCommitteeContribution/*/*",
}

tests_for_type! {
    SyncCommitteeMessage,
    "consensus-spec-tests/tests/mainnet/heze/ssz_static/SyncCommitteeMessage/*/*",
    "consensus-spec-tests/tests/minimal/heze/ssz_static/SyncCommitteeMessage/*/*",
}

tests_for_type! {
    Transactions<_>,
    "consensus-spec-tests/tests/mainnet/heze/ssz_static/Transactions/*/*",
    "consensus-spec-tests/tests/minimal/heze/ssz_static/Transactions/*/*",
}

tests_for_type! {
    Validator,
    "consensus-spec-tests/tests/mainnet/heze/ssz_static/Validator/*/*",
    "consensus-spec-tests/tests/minimal/heze/ssz_static/Validator/*/*",
}

tests_for_type! {
    VoluntaryExit,
    "consensus-spec-tests/tests/mainnet/heze/ssz_static/VoluntaryExit/*/*",
    "consensus-spec-tests/tests/minimal/heze/ssz_static/VoluntaryExit/*/*",
}

tests_for_type! {
    VoluntaryExits<_>,
    "consensus-spec-tests/tests/mainnet/heze/ssz_static/VoluntaryExits/*/*",
    "consensus-spec-tests/tests/minimal/heze/ssz_static/VoluntaryExits/*/*",
}

tests_for_type! {
    Withdrawal,
    "consensus-spec-tests/tests/mainnet/heze/ssz_static/Withdrawal/*/*",
    "consensus-spec-tests/tests/minimal/heze/ssz_static/Withdrawal/*/*",
}

tests_for_type! {
    WithdrawalRequest,
    "consensus-spec-tests/tests/mainnet/heze/ssz_static/WithdrawalRequest/*/*",
    "consensus-spec-tests/tests/minimal/heze/ssz_static/WithdrawalRequest/*/*",
}

tests_for_type! {
    WithdrawalRequests<_>,
    "consensus-spec-tests/tests/mainnet/heze/ssz_static/WithdrawalRequests/*/*",
    "consensus-spec-tests/tests/minimal/heze/ssz_static/WithdrawalRequests/*/*",
}

tests_for_type! {
    Withdrawals<_>,
    "consensus-spec-tests/tests/mainnet/heze/ssz_static/Withdrawals/*/*",
    "consensus-spec-tests/tests/minimal/heze/ssz_static/Withdrawals/*/*",
}

tests_for_type! {
    BuilderPqRegistration,
    "consensus-spec-tests/tests/mainnet/heze/ssz_static/BuilderPQRegistration/*/*",
    "consensus-spec-tests/tests/minimal/heze/ssz_static/BuilderPQRegistration/*/*",
}

tests_for_type! {
    BuilderPqRegistrationRequest,
    "consensus-spec-tests/tests/mainnet/heze/ssz_static/BuilderPQRegistrationRequest/*/*",
    "consensus-spec-tests/tests/minimal/heze/ssz_static/BuilderPQRegistrationRequest/*/*",
}

tests_for_type! {
    BuilderPqRegistrationRequests<_ >,
    "consensus-spec-tests/tests/mainnet/heze/ssz_static/BuilderPQRegistrationRequests/*/*",
    "consensus-spec-tests/tests/minimal/heze/ssz_static/BuilderPQRegistrationRequests/*/*",
}

tests_for_type! {
    ValidatorPqRegistration,
    "consensus-spec-tests/tests/mainnet/heze/ssz_static/ValidatorPQRegistration/*/*",
    "consensus-spec-tests/tests/minimal/heze/ssz_static/ValidatorPQRegistration/*/*",
}

tests_for_type! {
    ValidatorPqRegistrationRequest,
    "consensus-spec-tests/tests/mainnet/heze/ssz_static/ValidatorPQRegistrationRequest/*/*",
    "consensus-spec-tests/tests/minimal/heze/ssz_static/ValidatorPQRegistrationRequest/*/*",
}

tests_for_type! {
    ValidatorPqRegistrationRequests<_ >,
    "consensus-spec-tests/tests/mainnet/heze/ssz_static/ValidatorPQRegistrationRequests/*/*",
    "consensus-spec-tests/tests/minimal/heze/ssz_static/ValidatorPQRegistrationRequests/*/*",
}
