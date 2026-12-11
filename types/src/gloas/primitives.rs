use ssz::{ProgressiveBitList, ProgressiveByteList, ProgressiveList};
use typenum::U0;

use crate::{
    capella::containers::{SignedBlsToExecutionChange, Withdrawal},
    deneb::primitives::{KzgCommitment, KzgProof},
    electra::containers::{ConsolidationRequest, DepositRequest, WithdrawalRequest},
    fulu::primitives::Cell,
    gloas::containers::{
        Attestation, AttesterSlashing, BuilderDepositRequest, BuilderExitRequest,
        PayloadAttestation,
    },
    phase0::{
        containers::{Deposit, ProposerSlashing, SignedVoluntaryExit},
        primitives::ValidatorIndex,
    },
    preset::Preset,
};

pub type BuilderIndex = u64;
pub type PayloadStatus = u8;
pub type BlockAccessList<P> = ProgressiveByteList<<P as Preset>::MaxBytesPerTransaction>;
pub type Transaction<P> = ProgressiveByteList<<P as Preset>::MaxBytesPerTransaction>;

// Progressive lists with the `LIMIT` they declare in `consensus-specs`.
// Lists declared with `LIMIT = None` use the default limit of `ProgressiveList`.
pub type AggregationBits<P> = ProgressiveBitList<<P as Preset>::MaxAttestersPerSlot>;
pub type Attestations<P> = ProgressiveList<Attestation<P>, <P as Preset>::MaxAttestationsElectra>;
pub type AttesterSlashings<P> =
    ProgressiveList<AttesterSlashing<P>, <P as Preset>::MaxAttesterSlashingsElectra>;
pub type AttestingIndices<P> = ProgressiveList<ValidatorIndex, <P as Preset>::MaxAttestersPerSlot>;
pub type BlobKzgCommitments<P> =
    ProgressiveList<KzgCommitment, <P as Preset>::MaxBlobCommitmentsPerBlock>;
pub type BlsToExecutionChanges<P> =
    ProgressiveList<SignedBlsToExecutionChange, <P as Preset>::MaxBlsToExecutionChanges>;
pub type BuilderDepositRequests<P> =
    ProgressiveList<BuilderDepositRequest, <P as Preset>::MaxBuilderDepositRequestsPerPayload>;
pub type BuilderExitRequests<P> =
    ProgressiveList<BuilderExitRequest, <P as Preset>::MaxBuilderExitRequestsPerPayload>;
pub type ConsolidationRequests<P> =
    ProgressiveList<ConsolidationRequest, <P as Preset>::MaxConsolidationRequestsPerPayload>;
pub type DataColumn<P> = ProgressiveList<Cell<P>, <P as Preset>::MaxBlobCommitmentsPerBlock>;
pub type DepositRequests = ProgressiveList<DepositRequest>;
pub type Deposits = ProgressiveList<Deposit, U0>;
pub type KzgProofs<P> = ProgressiveList<KzgProof, <P as Preset>::MaxBlobCommitmentsPerBlock>;
pub type PayloadAttestations<P> =
    ProgressiveList<PayloadAttestation<P>, <P as Preset>::MaxPayloadAttestation>;
pub type ProposerSlashings<P> =
    ProgressiveList<ProposerSlashing, <P as Preset>::MaxProposerSlashings>;
pub type Transactions<P> =
    ProgressiveList<Transaction<P>, <P as Preset>::MaxTransactionsPerPayload>;
pub type VoluntaryExits<P> = ProgressiveList<SignedVoluntaryExit, <P as Preset>::MaxVoluntaryExits>;
pub type WithdrawalRequests<P> =
    ProgressiveList<WithdrawalRequest, <P as Preset>::MaxWithdrawalRequestsPerPayload>;
pub type Withdrawals<P> = ProgressiveList<Withdrawal, <P as Preset>::MaxWithdrawalsPerPayload>;
