use anyhow::Error as AnyhowError;
use parse_display::Display;
use ssz::H256;
use thiserror::Error;
use types::{
    gloas::primitives::BuilderIndex,
    phase0::primitives::{CommitteeIndex, Epoch, Slot, ValidatorIndex},
};

#[derive(Debug, Error)]
pub enum Error {
    #[error("attestation has no attesting indices")]
    AttestationHasNoAttestingIndices,
    #[error("attestation source does not match justified checkpoint")]
    AttestationSourceMismatch,
    #[error("attesting index {index} is out of bounds (validator count: {validator_count})")]
    AttestingIndexOutOfBounds {
        index: ValidatorIndex,
        validator_count: u64,
    },
    #[error("attestation has {signatures} signatures for {attesting_indices} attesting indices")]
    AttestationSignatureCountMismatch {
        signatures: usize,
        attesting_indices: usize,
    },
    #[error("state has no attesting sets")]
    AttestingSetsMissing,
    #[error("attesting set of epoch {epoch} lists a validator more than once")]
    AttestingSetIndicesRepeated { epoch: Epoch },
    #[error("attesting set of epoch {epoch} refers to a validator out of bounds")]
    AttestingSetIndexOutOfBounds { epoch: Epoch },
    #[error("orbit of the attesting set of epoch {epoch} is not sorted")]
    AttestingSetOrbitUnsorted { epoch: Epoch },
    #[error("state does not hold the attesting set of epoch {epoch}")]
    AttestingSetUnavailable { epoch: Epoch },
    #[error("attesting indices are not sorted and unique")]
    AttestingIndicesNotSortedAndUnique,
    #[error(
        "attempted to construct a blob sidecar for pre-Deneb block: slot: {slot}, root: {root:?}"
    )]
    BlobsForPreDenebBlock { root: H256, slot: Slot },
    #[error(
        "attempted to construct a blob sidecar for post-Gloas block: slot: {slot}, root: {root:?}"
    )]
    BlobsForPostGloasBlock { root: H256, slot: Slot },
    #[error("builder {index} has a BLS public key, not an XMSS one")]
    BuilderPubkeyNotXmss { index: BuilderIndex },
    #[error("committee index is out of bounds")]
    CommitteeIndexOutOfBounds,
    #[error("committee index start is out of bounds")]
    CommitteeIndexStartInvalid,
    #[error("committee index end is out of bounds")]
    CommitteeIndexEndInvalid,
    #[error(
        "aggregation bitlist length {aggregation_bitlist_length} does not match committee length {committee_length}"
    )]
    CommitteeLengthMismatch {
        aggregation_bitlist_length: usize,
        committee_length: usize,
    },
    #[error("epoch is after next one relative to state")]
    EpochAfterNext,
    #[error("epoch is before previous one relative to state")]
    EpochBeforePrevious,
    #[error("epoch is in the future relative to state")]
    EpochInTheFuture,
    #[error("epoch number overflowed")]
    EpochOverflow,
    #[error("failed to select proposer")]
    FailedToSelectProposer,
    #[error("graffiti must be no longer than {} bytes", H256::len_bytes())]
    GraffitiTooLong,
    #[error("no validators are active")]
    NoActiveValidators,
    #[error("no committee attesters for {index} committee")]
    NoCommitteeAttesters { index: CommitteeIndex },
    #[error("attestation data index is invalid for current slot (got: {index}, expected: 0)")]
    InvalidAttestationIndexForCurrentSlot { index: u64 },
    #[error("invalid phase (error: {error:})")]
    InvalidPhase { error: AnyhowError },
    #[error("execution payload availability is out of range")]
    PayloadAvailabilityOutOfRange,
    #[error("parent slot is missing for a post-Gloas attestation")]
    ParentSlotMissing,
    #[error(
        "aggregation bitlist length {aggregation_bitlist_length} does not match participants count {participants_count}"
    )]
    ParticipantsCountMismatch {
        aggregation_bitlist_length: usize,
        participants_count: usize,
    },
    #[error("permutated prefix maximum overflowed")]
    PermutatedPrefixMaximumOverflow,
    #[error("slot {slot} is before the Gloas fork")]
    PreGloasSlot { slot: Slot },
    #[error("{0} is invalid")]
    SignatureInvalid(SignatureKind),
    #[error("slot is out of range")]
    SlotOutOfRange,
    #[error("subnet ID overflowed")]
    SubnetIdOverflow,
    #[error("validator {index} has a BLS public key, not an XMSS one")]
    ValidatorPubkeyNotXmss { index: ValidatorIndex },
}

#[derive(Debug, Display)]
pub enum SignatureKind {
    #[display("aggregate and proof signature")]
    AggregateAndProof,
    #[display("attestation signature")]
    Attestation,
    #[display("block signature in blob sidecar")]
    BlockInBlobSidecar,
    #[display("block signature")]
    Block,
    #[display("BLS to execution change signature")]
    BlsToExecutionChange,
    #[display("builder signature")]
    Builder,
    #[display("builder deposit signature")]
    BuilderDeposit,
    #[display("consolidation signature")]
    Consolidation,
    #[display("sync committee contribution and proof signature")]
    ContributionAndProof,
    #[display("deposit signature")]
    Deposit,
    #[display("execution payload bid signature")]
    ExecutionPayloadBid,
    #[display("execution payload envelope signature")]
    ExecutionPayloadEnvelope,
    #[display("collection of multiple signatures")]
    Multi,
    #[display("payload attestation signature")]
    PayloadAttestation,
    #[display("proposer preferences signature")]
    ProposerPreferences,
    #[display("RANDAO reveal")]
    Randao,
    #[display("selection proof")]
    SelectionProof,
    #[display("sync aggregate signature")]
    SyncAggregate,
    #[display("sync committee contribution signature")]
    SyncCommitteeContribution,
    #[display("sync committee message signature")]
    SyncCommitteeMessage,
    #[display("sync committee selection proof")]
    SyncCommitteeSelectionProof,
    #[display("voluntary exit signature")]
    VoluntaryExit,
}
