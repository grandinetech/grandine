use spec_test_utils::Case;
use test_generator::test_resources;

use crate::{
    preset::{Mainnet, Minimal},
    unphased::spec_tests,
};

mod tested_types {
    pub use crate::{
        bellatrix::containers::PowBlock,
        capella::containers::{HistoricalSummary, Withdrawal},
        electra::containers::{
            ConsolidationRequest, DepositRequest, PendingConsolidation, PendingDeposit,
            PendingPartialWithdrawal, WithdrawalRequest,
        },
        fulu::containers::{DataColumnsByRootIdentifier, MatrixEntry},
        gloas::containers::{
            BuilderDepositRequest, BuilderExitRequest, BuilderPendingPayment,
            BuilderPendingWithdrawal, DataColumnSidecar, ExecutionPayload, ExecutionPayloadBid,
            PayloadAttestationData, ProposerPreferences,
        },
        gloas::primitives::{
            AggregationBits, AttestingIndices, BlobKzgCommitments, BuilderDepositRequests,
            BuilderExitRequests, ConsolidationRequests, DataColumn, Deposits, KzgProofs,
            Transactions, WithdrawalRequests, Withdrawals,
        },
        phase0::containers::{
            AttestationData, BeaconBlockHeader, Checkpoint, Deposit, DepositData, DepositMessage,
            Eth1Data, Fork, ForkData, SigningData,
        },
        pq::{
            beacon_state::BeaconState,
            containers::*,
            primitives::{
                Attestations, AttesterSlashings, AttestingSetIndices,
                BuilderPqRegistrationRequests, BuilderPreregistrationRequests, ProposerSlashings,
                ValidatorPqRegistrationRequests, ValidatorPreregistrationRequests,
                VoluntaryExitRequests, XmssSignatures,
            },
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

// We do not run `consensus-spec-tests/tests/*/pq/ssz_static/Eth1Block/*/*`.
// `Eth1Block` as defined in `consensus-specs` is meant as an example (an "abstract object").

tests_for_type! {
    AggregationBits<_>,
    "consensus-spec-tests/tests/mainnet/pq/ssz_static/AggregationBits/*/*",
    "consensus-spec-tests/tests/minimal/pq/ssz_static/AggregationBits/*/*",
}

tests_for_type! {
    Attestation<_>,
    "consensus-spec-tests/tests/mainnet/pq/ssz_static/Attestation/*/*",
    "consensus-spec-tests/tests/minimal/pq/ssz_static/Attestation/*/*",
}

tests_for_type! {
    AttestationData,
    "consensus-spec-tests/tests/mainnet/pq/ssz_static/AttestationData/*/*",
    "consensus-spec-tests/tests/minimal/pq/ssz_static/AttestationData/*/*",
}

tests_for_type! {
    Attestations<_>,
    "consensus-spec-tests/tests/mainnet/pq/ssz_static/Attestations/*/*",
    "consensus-spec-tests/tests/minimal/pq/ssz_static/Attestations/*/*",
}

tests_for_type! {
    AttesterSlashing<_>,
    "consensus-spec-tests/tests/mainnet/pq/ssz_static/AttesterSlashing/*/*",
    "consensus-spec-tests/tests/minimal/pq/ssz_static/AttesterSlashing/*/*",
}

tests_for_type! {
    AttesterSlashings<_>,
    "consensus-spec-tests/tests/mainnet/pq/ssz_static/AttesterSlashings/*/*",
    "consensus-spec-tests/tests/minimal/pq/ssz_static/AttesterSlashings/*/*",
}

tests_for_type! {
    AttestingIndices<_>,
    "consensus-spec-tests/tests/mainnet/pq/ssz_static/AttestingIndices/*/*",
    "consensus-spec-tests/tests/minimal/pq/ssz_static/AttestingIndices/*/*",
}

tests_for_type! {
    AttestingSet<_>,
    "consensus-spec-tests/tests/mainnet/pq/ssz_static/AttestingSet/*/*",
    "consensus-spec-tests/tests/minimal/pq/ssz_static/AttestingSet/*/*",
}

tests_for_type! {
    AttestingSetIndices<_>,
    "consensus-spec-tests/tests/mainnet/pq/ssz_static/AttestingSetIndices/*/*",
    "consensus-spec-tests/tests/minimal/pq/ssz_static/AttestingSetIndices/*/*",
}

tests_for_type! {
    BeaconBlock<_>,
    "consensus-spec-tests/tests/mainnet/pq/ssz_static/BeaconBlock/*/*",
    "consensus-spec-tests/tests/minimal/pq/ssz_static/BeaconBlock/*/*",
}

tests_for_type! {
    BeaconBlockBody<_>,
    "consensus-spec-tests/tests/mainnet/pq/ssz_static/BeaconBlockBody/*/*",
    "consensus-spec-tests/tests/minimal/pq/ssz_static/BeaconBlockBody/*/*",
}

tests_for_type! {
    BeaconBlockHeader,
    "consensus-spec-tests/tests/mainnet/pq/ssz_static/BeaconBlockHeader/*/*",
    "consensus-spec-tests/tests/minimal/pq/ssz_static/BeaconBlockHeader/*/*",
}

tests_for_type! {
    BeaconState<_>,
    "consensus-spec-tests/tests/mainnet/pq/ssz_static/BeaconState/*/*",
    "consensus-spec-tests/tests/minimal/pq/ssz_static/BeaconState/*/*",
}

tests_for_type! {
    BlobKzgCommitments<_>,
    "consensus-spec-tests/tests/mainnet/pq/ssz_static/BlobKZGCommitments/*/*",
    "consensus-spec-tests/tests/minimal/pq/ssz_static/BlobKZGCommitments/*/*",
}

tests_for_type! {
    Builder,
    "consensus-spec-tests/tests/mainnet/pq/ssz_static/Builder/*/*",
    "consensus-spec-tests/tests/minimal/pq/ssz_static/Builder/*/*",
}

tests_for_type! {
    BuilderDepositRequest,
    "consensus-spec-tests/tests/mainnet/pq/ssz_static/BuilderDepositRequest/*/*",
    "consensus-spec-tests/tests/minimal/pq/ssz_static/BuilderDepositRequest/*/*",
}

tests_for_type! {
    BuilderDepositRequests<_>,
    "consensus-spec-tests/tests/mainnet/pq/ssz_static/BuilderDepositRequests/*/*",
    "consensus-spec-tests/tests/minimal/pq/ssz_static/BuilderDepositRequests/*/*",
}

tests_for_type! {
    BuilderExitRequest,
    "consensus-spec-tests/tests/mainnet/pq/ssz_static/BuilderExitRequest/*/*",
    "consensus-spec-tests/tests/minimal/pq/ssz_static/BuilderExitRequest/*/*",
}

tests_for_type! {
    BuilderExitRequests<_>,
    "consensus-spec-tests/tests/mainnet/pq/ssz_static/BuilderExitRequests/*/*",
    "consensus-spec-tests/tests/minimal/pq/ssz_static/BuilderExitRequests/*/*",
}

tests_for_type! {
    BuilderPqRegistrationRequest,
    "consensus-spec-tests/tests/mainnet/pq/ssz_static/BuilderPQRegistrationRequest/*/*",
    "consensus-spec-tests/tests/minimal/pq/ssz_static/BuilderPQRegistrationRequest/*/*",
}

tests_for_type! {
    BuilderPqRegistrationRequests<_>,
    "consensus-spec-tests/tests/mainnet/pq/ssz_static/BuilderPQRegistrationRequests/*/*",
    "consensus-spec-tests/tests/minimal/pq/ssz_static/BuilderPQRegistrationRequests/*/*",
}

tests_for_type! {
    BuilderPendingPayment,
    "consensus-spec-tests/tests/mainnet/pq/ssz_static/BuilderPendingPayment/*/*",
    "consensus-spec-tests/tests/minimal/pq/ssz_static/BuilderPendingPayment/*/*",
}

tests_for_type! {
    BuilderPendingWithdrawal,
    "consensus-spec-tests/tests/mainnet/pq/ssz_static/BuilderPendingWithdrawal/*/*",
    "consensus-spec-tests/tests/minimal/pq/ssz_static/BuilderPendingWithdrawal/*/*",
}

tests_for_type! {
    BuilderPreregistration,
    "consensus-spec-tests/tests/mainnet/pq/ssz_static/BuilderPreregistration/*/*",
    "consensus-spec-tests/tests/minimal/pq/ssz_static/BuilderPreregistration/*/*",
}

tests_for_type! {
    BuilderPreregistrationRequest,
    "consensus-spec-tests/tests/mainnet/pq/ssz_static/BuilderPreregistrationRequest/*/*",
    "consensus-spec-tests/tests/minimal/pq/ssz_static/BuilderPreregistrationRequest/*/*",
}

tests_for_type! {
    BuilderPreregistrationRequests<_>,
    "consensus-spec-tests/tests/mainnet/pq/ssz_static/BuilderPreregistrationRequests/*/*",
    "consensus-spec-tests/tests/minimal/pq/ssz_static/BuilderPreregistrationRequests/*/*",
}

tests_for_type! {
    Checkpoint,
    "consensus-spec-tests/tests/mainnet/pq/ssz_static/Checkpoint/*/*",
    "consensus-spec-tests/tests/minimal/pq/ssz_static/Checkpoint/*/*",
}

tests_for_type! {
    ConsolidationRequest,
    "consensus-spec-tests/tests/mainnet/pq/ssz_static/ConsolidationRequest/*/*",
    "consensus-spec-tests/tests/minimal/pq/ssz_static/ConsolidationRequest/*/*",
}

tests_for_type! {
    ConsolidationRequests<_>,
    "consensus-spec-tests/tests/mainnet/pq/ssz_static/ConsolidationRequests/*/*",
    "consensus-spec-tests/tests/minimal/pq/ssz_static/ConsolidationRequests/*/*",
}

tests_for_type! {
    DataColumn<_>,
    "consensus-spec-tests/tests/mainnet/pq/ssz_static/DataColumn/*/*",
    "consensus-spec-tests/tests/minimal/pq/ssz_static/DataColumn/*/*",
}

tests_for_type! {
    DataColumnSidecar<_>,
    "consensus-spec-tests/tests/mainnet/pq/ssz_static/DataColumnSidecar/*/*",
    "consensus-spec-tests/tests/minimal/pq/ssz_static/DataColumnSidecar/*/*",
}

tests_for_type! {
    DataColumnsByRootIdentifier<_>,
    "consensus-spec-tests/tests/mainnet/pq/ssz_static/DataColumnsByRootIdentifier/*/*",
    "consensus-spec-tests/tests/minimal/pq/ssz_static/DataColumnsByRootIdentifier/*/*",
}

tests_for_type! {
    Deposit,
    "consensus-spec-tests/tests/mainnet/pq/ssz_static/Deposit/*/*",
    "consensus-spec-tests/tests/minimal/pq/ssz_static/Deposit/*/*",
}

tests_for_type! {
    DepositData,
    "consensus-spec-tests/tests/mainnet/pq/ssz_static/DepositData/*/*",
    "consensus-spec-tests/tests/minimal/pq/ssz_static/DepositData/*/*",
}

tests_for_type! {
    DepositMessage,
    "consensus-spec-tests/tests/mainnet/pq/ssz_static/DepositMessage/*/*",
    "consensus-spec-tests/tests/minimal/pq/ssz_static/DepositMessage/*/*",
}

tests_for_type! {
    DepositRequest,
    "consensus-spec-tests/tests/mainnet/pq/ssz_static/DepositRequest/*/*",
    "consensus-spec-tests/tests/minimal/pq/ssz_static/DepositRequest/*/*",
}

tests_for_type! {
    Deposits,
    "consensus-spec-tests/tests/mainnet/pq/ssz_static/Deposits/*/*",
    "consensus-spec-tests/tests/minimal/pq/ssz_static/Deposits/*/*",
}

tests_for_type! {
    Eth1Data,
    "consensus-spec-tests/tests/mainnet/pq/ssz_static/Eth1Data/*/*",
    "consensus-spec-tests/tests/minimal/pq/ssz_static/Eth1Data/*/*",
}

tests_for_type! {
    ExecutionPayload<_>,
    "consensus-spec-tests/tests/mainnet/pq/ssz_static/ExecutionPayload/*/*",
    "consensus-spec-tests/tests/minimal/pq/ssz_static/ExecutionPayload/*/*",
}

tests_for_type! {
    ExecutionPayloadBid<_>,
    "consensus-spec-tests/tests/mainnet/pq/ssz_static/ExecutionPayloadBid/*/*",
    "consensus-spec-tests/tests/minimal/pq/ssz_static/ExecutionPayloadBid/*/*",
}

tests_for_type! {
    ExecutionPayloadEnvelope<_>,
    "consensus-spec-tests/tests/mainnet/pq/ssz_static/ExecutionPayloadEnvelope/*/*",
    "consensus-spec-tests/tests/minimal/pq/ssz_static/ExecutionPayloadEnvelope/*/*",
}

tests_for_type! {
    ExecutionRequests<_>,
    "consensus-spec-tests/tests/mainnet/pq/ssz_static/ExecutionRequests/*/*",
    "consensus-spec-tests/tests/minimal/pq/ssz_static/ExecutionRequests/*/*",
}

tests_for_type! {
    Fork,
    "consensus-spec-tests/tests/mainnet/pq/ssz_static/Fork/*/*",
    "consensus-spec-tests/tests/minimal/pq/ssz_static/Fork/*/*",
}

tests_for_type! {
    ForkData,
    "consensus-spec-tests/tests/mainnet/pq/ssz_static/ForkData/*/*",
    "consensus-spec-tests/tests/minimal/pq/ssz_static/ForkData/*/*",
}

tests_for_type! {
    HistoricalSummary,
    "consensus-spec-tests/tests/mainnet/pq/ssz_static/HistoricalSummary/*/*",
    "consensus-spec-tests/tests/minimal/pq/ssz_static/HistoricalSummary/*/*",
}

tests_for_type! {
    IndexedAttestation<_>,
    "consensus-spec-tests/tests/mainnet/pq/ssz_static/IndexedAttestation/*/*",
    "consensus-spec-tests/tests/minimal/pq/ssz_static/IndexedAttestation/*/*",
}

tests_for_type! {
    KzgProofs<_>,
    "consensus-spec-tests/tests/mainnet/pq/ssz_static/KZGProofs/*/*",
    "consensus-spec-tests/tests/minimal/pq/ssz_static/KZGProofs/*/*",
}

tests_for_type! {
    MatrixEntry<_>,
    "consensus-spec-tests/tests/mainnet/pq/ssz_static/MatrixEntry/*/*",
    "consensus-spec-tests/tests/minimal/pq/ssz_static/MatrixEntry/*/*",
}

tests_for_type! {
    PayloadAttestationData,
    "consensus-spec-tests/tests/mainnet/pq/ssz_static/PayloadAttestationData/*/*",
    "consensus-spec-tests/tests/minimal/pq/ssz_static/PayloadAttestationData/*/*",
}

tests_for_type! {
    PayloadAttestationMessage,
    "consensus-spec-tests/tests/mainnet/pq/ssz_static/PayloadAttestationMessage/*/*",
    "consensus-spec-tests/tests/minimal/pq/ssz_static/PayloadAttestationMessage/*/*",
}

tests_for_type! {
    PendingConsolidation,
    "consensus-spec-tests/tests/mainnet/pq/ssz_static/PendingConsolidation/*/*",
    "consensus-spec-tests/tests/minimal/pq/ssz_static/PendingConsolidation/*/*",
}

tests_for_type! {
    PendingDeposit,
    "consensus-spec-tests/tests/mainnet/pq/ssz_static/PendingDeposit/*/*",
    "consensus-spec-tests/tests/minimal/pq/ssz_static/PendingDeposit/*/*",
}

tests_for_type! {
    PendingPartialWithdrawal,
    "consensus-spec-tests/tests/mainnet/pq/ssz_static/PendingPartialWithdrawal/*/*",
    "consensus-spec-tests/tests/minimal/pq/ssz_static/PendingPartialWithdrawal/*/*",
}

tests_for_type! {
    PowBlock,
    "consensus-spec-tests/tests/mainnet/pq/ssz_static/PowBlock/*/*",
    "consensus-spec-tests/tests/minimal/pq/ssz_static/PowBlock/*/*",
}

tests_for_type! {
    ProposerPreferences,
    "consensus-spec-tests/tests/mainnet/pq/ssz_static/ProposerPreferences/*/*",
    "consensus-spec-tests/tests/minimal/pq/ssz_static/ProposerPreferences/*/*",
}

tests_for_type! {
    ProposerSlashing,
    "consensus-spec-tests/tests/mainnet/pq/ssz_static/ProposerSlashing/*/*",
    "consensus-spec-tests/tests/minimal/pq/ssz_static/ProposerSlashing/*/*",
}

tests_for_type! {
    ProposerSlashings<_>,
    "consensus-spec-tests/tests/mainnet/pq/ssz_static/ProposerSlashings/*/*",
    "consensus-spec-tests/tests/minimal/pq/ssz_static/ProposerSlashings/*/*",
}

tests_for_type! {
    SignedBeaconBlock<_>,
    "consensus-spec-tests/tests/mainnet/pq/ssz_static/SignedBeaconBlock/*/*",
    "consensus-spec-tests/tests/minimal/pq/ssz_static/SignedBeaconBlock/*/*",
}

tests_for_type! {
    SignedBeaconBlockHeader,
    "consensus-spec-tests/tests/mainnet/pq/ssz_static/SignedBeaconBlockHeader/*/*",
    "consensus-spec-tests/tests/minimal/pq/ssz_static/SignedBeaconBlockHeader/*/*",
}

tests_for_type! {
    SignedExecutionPayloadBid<_>,
    "consensus-spec-tests/tests/mainnet/pq/ssz_static/SignedExecutionPayloadBid/*/*",
    "consensus-spec-tests/tests/minimal/pq/ssz_static/SignedExecutionPayloadBid/*/*",
}

tests_for_type! {
    SignedExecutionPayloadEnvelope<_>,
    "consensus-spec-tests/tests/mainnet/pq/ssz_static/SignedExecutionPayloadEnvelope/*/*",
    "consensus-spec-tests/tests/minimal/pq/ssz_static/SignedExecutionPayloadEnvelope/*/*",
}

tests_for_type! {
    SignedProposerPreferences,
    "consensus-spec-tests/tests/mainnet/pq/ssz_static/SignedProposerPreferences/*/*",
    "consensus-spec-tests/tests/minimal/pq/ssz_static/SignedProposerPreferences/*/*",
}

tests_for_type! {
    SigningData,
    "consensus-spec-tests/tests/mainnet/pq/ssz_static/SigningData/*/*",
    "consensus-spec-tests/tests/minimal/pq/ssz_static/SigningData/*/*",
}

tests_for_type! {
    SingleAttestation,
    "consensus-spec-tests/tests/mainnet/pq/ssz_static/SingleAttestation/*/*",
    "consensus-spec-tests/tests/minimal/pq/ssz_static/SingleAttestation/*/*",
}

tests_for_type! {
    Transactions<_>,
    "consensus-spec-tests/tests/mainnet/pq/ssz_static/Transactions/*/*",
    "consensus-spec-tests/tests/minimal/pq/ssz_static/Transactions/*/*",
}

tests_for_type! {
    Validator,
    "consensus-spec-tests/tests/mainnet/pq/ssz_static/Validator/*/*",
    "consensus-spec-tests/tests/minimal/pq/ssz_static/Validator/*/*",
}

tests_for_type! {
    ValidatorPqRegistrationRequest,
    "consensus-spec-tests/tests/mainnet/pq/ssz_static/ValidatorPQRegistrationRequest/*/*",
    "consensus-spec-tests/tests/minimal/pq/ssz_static/ValidatorPQRegistrationRequest/*/*",
}

tests_for_type! {
    ValidatorPqRegistrationRequests<_>,
    "consensus-spec-tests/tests/mainnet/pq/ssz_static/ValidatorPQRegistrationRequests/*/*",
    "consensus-spec-tests/tests/minimal/pq/ssz_static/ValidatorPQRegistrationRequests/*/*",
}

tests_for_type! {
    ValidatorPreregistration,
    "consensus-spec-tests/tests/mainnet/pq/ssz_static/ValidatorPreregistration/*/*",
    "consensus-spec-tests/tests/minimal/pq/ssz_static/ValidatorPreregistration/*/*",
}

tests_for_type! {
    ValidatorPreregistrationRequest,
    "consensus-spec-tests/tests/mainnet/pq/ssz_static/ValidatorPreregistrationRequest/*/*",
    "consensus-spec-tests/tests/minimal/pq/ssz_static/ValidatorPreregistrationRequest/*/*",
}

tests_for_type! {
    ValidatorPreregistrationRequests<_>,
    "consensus-spec-tests/tests/mainnet/pq/ssz_static/ValidatorPreregistrationRequests/*/*",
    "consensus-spec-tests/tests/minimal/pq/ssz_static/ValidatorPreregistrationRequests/*/*",
}

tests_for_type! {
    VoluntaryExitRequest,
    "consensus-spec-tests/tests/mainnet/pq/ssz_static/VoluntaryExitRequest/*/*",
    "consensus-spec-tests/tests/minimal/pq/ssz_static/VoluntaryExitRequest/*/*",
}

tests_for_type! {
    VoluntaryExitRequests<_>,
    "consensus-spec-tests/tests/mainnet/pq/ssz_static/VoluntaryExitRequests/*/*",
    "consensus-spec-tests/tests/minimal/pq/ssz_static/VoluntaryExitRequests/*/*",
}

tests_for_type! {
    Withdrawal,
    "consensus-spec-tests/tests/mainnet/pq/ssz_static/Withdrawal/*/*",
    "consensus-spec-tests/tests/minimal/pq/ssz_static/Withdrawal/*/*",
}

tests_for_type! {
    WithdrawalRequest,
    "consensus-spec-tests/tests/mainnet/pq/ssz_static/WithdrawalRequest/*/*",
    "consensus-spec-tests/tests/minimal/pq/ssz_static/WithdrawalRequest/*/*",
}

tests_for_type! {
    WithdrawalRequests<_>,
    "consensus-spec-tests/tests/mainnet/pq/ssz_static/WithdrawalRequests/*/*",
    "consensus-spec-tests/tests/minimal/pq/ssz_static/WithdrawalRequests/*/*",
}

tests_for_type! {
    Withdrawals<_>,
    "consensus-spec-tests/tests/mainnet/pq/ssz_static/Withdrawals/*/*",
    "consensus-spec-tests/tests/minimal/pq/ssz_static/Withdrawals/*/*",
}

// There are no mainnet cases: they would be too large.
#[expect(non_snake_case)]
mod XmssSignatures {
    use super::*;

    #[test_resources("consensus-spec-tests/tests/minimal/pq/ssz_static/XMSSSignatures/*/*")]
    fn minimal(case: Case) {
        spec_tests::run_spec_test_case::<tested_types::XmssSignatures<Minimal>>(case);
    }
}
