use core::{error::Error as StdError, ops::Range};
use std::sync::Arc;

use anyhow::Error as AnyhowError;
use axum::{
    Extension, Json,
    extract::rejection::{BytesRejection, JsonRejection},
    http::StatusCode,
    response::{IntoResponse, Response},
};
use axum_extra::{extract::QueryRejection, typed_header::TypedHeaderRejection};
use bls::{PublicKeyBytes, SignatureBytes, traits::SignatureBytes as _};
use fork_choice_control::BlockError;
use futures::channel::oneshot::Canceled;
use http_api_utils::{ApiError, PhaseHeaderError};
use serde::{Serialize, Serializer};
use ssz::{H256, ReadError};
use thiserror::Error;
use tokio::task::JoinError;
use tracing::instrument;
use types::{
    altair::primitives::SubcommitteeIndex,
    combined::TryBlindedFromBlockError,
    deneb::primitives::{BlobIndex, VersionedHash},
    fulu::primitives::ColumnIndex,
    nonstandard::Phase,
    phase0::primitives::{CommitteeIndex, Epoch, Slot, ValidatorIndex},
};

#[derive(Debug, Error)]
pub enum Error {
    #[error("attestation cannot be found")]
    AttestationNotFound,
    #[error("attester slashings are disabled (EIP-8560)")]
    AttesterSlashingsDisabled,
    #[error("block {block_root} not validated")]
    BlockNotValidatedForAggregation { block_root: H256 },
    #[error("block not found")]
    BlockNotFound,
    #[error("no block seen at slot")]
    BlockNotSeen,
    #[error("pre-fulu block has no data column sidecars")]
    BlockPreFulu,
    #[error("pre-gloas block has no execution payload envelope")]
    BlockPreGloas,
    #[error(transparent)]
    BlockNotBlindable(TryBlindedFromBlockError),
    #[error(transparent)]
    Canceled(#[from] Canceled),
    #[error("Content-Type header invalid")]
    ContentTypeHeaderInvalid(#[source] TypedHeaderRejection),
    #[error(transparent)]
    InvalidRequestConsensusHeader(#[from] PhaseHeaderError),
    #[error(
        "committees_at_slot ({requested}) does not match \
         the expected number of committees ({computed})"
    )]
    CommitteesAtSlotMismatch { requested: u64, computed: u64 },
    #[error("committee_index is required before Electra")]
    CommitteeIndexMissing,
    #[error("committee index {index} does not exist in epoch {epoch}")]
    CommitteeIndexOutOfRange { index: CommitteeIndex, epoch: Epoch },
    #[error("current slot has no sync committee")]
    CurrentSlotHasNoSyncCommittee,
    #[error("endpoint not implemented")]
    EndpointNotImplemented,
    #[error("epoch is before previous one relative to head")]
    EpochBeforePrevious,
    #[error("requested epoch is neither in current nor next sync committee period")]
    EpochNotInSyncCommitteePeriod,
    #[error("epoch is out of range for the randao_mixes of the state")]
    EpochOutOfRangeForStateRandao,
    #[error("rewards for epoch {epoch} are not final until the end of epoch {rewarding_epoch}")]
    EpochRewardsNotFinal {
        epoch: Epoch,
        rewarding_epoch: Epoch,
    },
    #[error("eth-blob-data-included header expected")]
    BlobDataIncludedHeaderMissing,
    #[error("execution payload envelope not found")]
    ExecutionPayloadEnvelopeNotFound,
    #[error(
        "execution payload envelope slot mismatch: \
         requested slot {requested_slot}, envelope slot {envelope_slot}"
    )]
    ExecutionPayloadEnvelopeSlotMismatch {
        requested_slot: Slot,
        envelope_slot: Slot,
    },
    #[error("execution payload not available")]
    ExecutionPayloadNotAvailable,
    #[error("no event topics specified")]
    EventTopicsEmpty,
    #[error("too many empty slots after head: {head_slot} + {max_empty_slots} < {slot}")]
    HeadFarBehind {
        head_slot: Slot,
        max_empty_slots: u64,
        slot: Slot,
    },
    #[error("head has not been fully verified by an execution engine")]
    HeadIsOptimistic,
    #[error("internal error")]
    Internal(#[from] AnyhowError),
    #[error("invalid aggregates and proofs")]
    InvalidAggregatesAndProofs(Vec<IndexedError>),
    #[error("invalid attestations")]
    InvalidAttestations(Vec<IndexedError>),
    #[error("invalid attester slashing, it will never pass validation so it's rejected")]
    InvalidAttesterSlashing(#[source] AnyhowError),
    #[error("invalid blob index {0}")]
    InvalidBlobIndex(BlobIndex),
    #[error("invalid blob sidecar")]
    InvalidBlobSidecar(#[source] AnyhowError),
    #[error("invalid block ID")]
    InvalidBlockId(#[source] AnyhowError),
    #[error("invalid block")]
    InvalidBlock(#[source] AnyhowError),
    #[error("invalid block root")]
    InvalidBlockRoot(#[source] AnyhowError),
    #[error("invalid builder preferences")]
    InvalidBuilderPreferences(Vec<IndexedError>),
    #[error("invalid bytes body")]
    InvalidBytesBody(#[source] BytesRejection),
    #[error("invalid data column sidecar")]
    InvalidDataColumnSidecar(#[source] AnyhowError),
    #[error("invalid ssz bytes")]
    InvalidSszBody(#[source] ReadError),
    #[error("invalid column index {0}")]
    InvalidColumnIndex(ColumnIndex),
    #[error("invalid contribution and proofs")]
    InvalidContributionAndProofs(Vec<IndexedError>),
    #[error("invalid epoch")]
    InvalidEpoch(#[source] AnyhowError),
    #[error("invalid JSON body")]
    InvalidJsonBody(#[source] JsonRejection),
    #[error("invalid JSON body")]
    InvalidJsonValue(#[source] serde_json::Error),
    #[error("invalid signed execution payload bid")]
    InvalidPayloadBid(#[source] AnyhowError),
    #[error("invalid signed execution payload envelope")]
    InvalidPayloadEnvelope(#[source] AnyhowError),
    #[error("invalid payload attestations")]
    InvalidPayloadAttestions(Vec<IndexedError>),
    #[error("invalid peer ID")]
    InvalidPeerId(#[source] AnyhowError),
    #[error("invalid phase (expected: {expected}, got: {got})")]
    InvalidPhase { expected: Phase, got: Phase },
    #[error(
        "randao_reveal must be {:?} when skip_randao_verification is set",
        SignatureBytes::empty()
    )]
    InvalidRandaoReveal,
    #[error("invalid state ID")]
    InvalidStateId(#[source] AnyhowError),
    #[error("invalid validator ID")]
    InvalidValidatorId(#[source] AnyhowError),
    #[error("invalid proposer preferences")]
    InvalidProposerPreferences(Vec<IndexedError>),
    #[error("invalid proposer slashing, it will never pass validation so it's rejected")]
    InvalidProposerSlashing(#[source] AnyhowError),
    #[error("invalid query string")]
    InvalidQuery(#[source] QueryRejection),
    #[error("invalid voluntary exit, it will never pass validation so it's rejected")]
    InvalidSignedVoluntaryExit(#[source] AnyhowError),
    #[error("invalid sync committee messages")]
    InvalidSyncCommitteeMessages(Vec<IndexedError>),
    #[error("invalid validator index {0}")]
    InvalidValidatorIndex(ValidatorIndex),
    #[error("invalid validator indices")]
    InvalidValidatorIndices(#[source] JsonRejection),
    #[error("invalid validator signatures")]
    InvalidValidatorSignatures(Vec<IndexedError>),
    #[error("invalid BLS to execution changes")]
    InvalidSignedBlsToExecutionChanges(Vec<IndexedError>),
    #[error("invalid slot")]
    InvalidSlot(#[source] AnyhowError),
    #[error("liveness tracking not enabled")]
    LivenessTrackingNotEnabled,
    #[error("matching head block for attestation is not found")]
    MatchingAttestationHeadBlockNotFound,
    #[error("matching head block for payload attestation is not found")]
    MatchingPayloadAttestationHeadBlockNotFound,
    #[error("beacon node is currently syncing and not serving requests on this endpoint")]
    NodeIsSyncing,
    #[error("payload attestation message is not for current slot")]
    PayloadAttestationNotForCurrentSlot,
    #[error("peer not found")]
    PeerNotFound,
    #[error("proposal slot is not later than parent state slot")]
    ProposalSlotNotLaterThanStateSlot,
    #[error("slot does not belong in epoch")]
    SlotNotInEpoch,
    #[error("state not found")]
    StateNotFound,
    #[error("head is not available")]
    SlotHeadNotAvailable,
    #[error("state is post-Gloas")]
    StatePostGloas,
    #[error("state is pre-Altair")]
    StatePreAltair,
    #[error("state is pre-Capella")]
    StatePreCapella,
    #[error("state is pre-Electra")]
    StatePreElectra,
    #[error("state is pre-Fulu")]
    StatePreFulu,
    #[error("state is pre-Gloas")]
    StatePreGloas,
    #[error("subcommittee index: {subcommittee_index} is not in allowed range: {range:?}")]
    SubcommitteeIndexNotInRange {
        subcommittee_index: SubcommitteeIndex,
        range: Range<SubcommitteeIndex>,
    },
    #[error("sync committee index: {sync_committee_index} is not in allowed range: {range:?}")]
    SyncCommitteeIndexNotInRange {
        sync_committee_index: usize,
        range: Range<usize>,
    },
    #[error("target state not found")]
    TargetStateNotFound,
    #[error(transparent)]
    TaskJoinFailed(#[from] JoinError),
    #[error("unable to publish block")]
    UnableToPublishBlock,
    #[error("unable to produce attestation")]
    UnableToProduceAttestation(#[source] AnyhowError),
    #[error("unable to produce beacon block")]
    UnableToProduceBeaconBlock,
    #[error("unable to produce blinded block")]
    UnableToProduceBlindedBlock,
    #[error("unknown validator public key {0:?}")]
    UnknownValidatorPublicKey(PublicKeyBytes),
    #[error("validator not found")]
    ValidatorNotFound,
    #[error("validator {validator_index} is not in payload timeliness committee")]
    ValidatorNotInPTC { validator_index: ValidatorIndex },
    #[error("versioned hash not in block: {versioned_hash:?}")]
    VersionedHashNotInBlock { versioned_hash: VersionedHash },
    // TODO(Grandine Team): Some API clients do not set `validator_index`.
    //                      See <https://github.com/attestantio/vouch/issues/75>.
    // #[error("validator not in committee: {validator_index}")]
    // ValidatorNotInCommittee { validator_index: ValidatorIndex },
}

impl From<BlockError> for Error {
    fn from(error: BlockError) -> Self {
        match error {
            error @ BlockError::PayloadBodyNotFound { .. } => AnyhowError::new(error).into(),
            BlockError::Other(error) => error.into(),
        }
    }
}

impl ApiError for Error {
    fn sources(&self) -> impl Iterator<Item = &dyn StdError> {
        let first: &dyn StdError = self;

        let skip_duplicates = || match self {
            Self::InvalidQuery(_) => first.source()?.source()?.source(),
            _ => first.source(),
        };

        let mut next = skip_duplicates();

        core::iter::once(first).chain(core::iter::from_fn(move || {
            let source = next?.source();
            core::mem::replace(&mut next, source)
        }))
    }
}

impl Serialize for Error {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(&self.format_sources())
    }
}

impl IntoResponse for Error {
    #[instrument(skip_all, level = "debug")]
    fn into_response(self) -> Response {
        let status_code = self.status_code();

        // A 204 response must not carry a body.
        if status_code == StatusCode::NO_CONTENT {
            let extension = Extension(Arc::new(self));
            return (status_code, extension).into_response();
        }

        let body = Json(self.body()).into_response();
        let extension = Extension(Arc::new(self));
        (status_code, extension, body).into_response()
    }
}

impl Error {
    fn status_code(&self) -> StatusCode {
        match self {
            // The Beacon API reports malformed bodies as 400 and never uses 422.
            Self::InvalidJsonBody(json_rejection)
            | Self::InvalidValidatorIndices(json_rejection) => match json_rejection {
                JsonRejection::JsonDataError(_) => StatusCode::BAD_REQUEST,
                _ => json_rejection.status(),
            },
            Self::InvalidBytesBody(rejection) => rejection.status(),
            Self::AttestationNotFound
            | Self::BlockNotFound
            | Self::EpochRewardsNotFinal { .. }
            | Self::ExecutionPayloadEnvelopeNotFound
            | Self::MatchingAttestationHeadBlockNotFound
            | Self::MatchingPayloadAttestationHeadBlockNotFound
            | Self::PeerNotFound
            | Self::StateNotFound
            | Self::TargetStateNotFound
            | Self::ValidatorNotFound => StatusCode::NOT_FOUND,
            Self::BlockNotSeen => StatusCode::NO_CONTENT,
            Self::AttesterSlashingsDisabled
            | Self::BlockNotBlindable(_)
            | Self::BlockPreFulu
            | Self::BlockPreGloas
            | Self::CommitteesAtSlotMismatch { .. }
            | Self::CommitteeIndexMissing
            | Self::CommitteeIndexOutOfRange { .. }
            | Self::ContentTypeHeaderInvalid(_)
            | Self::CurrentSlotHasNoSyncCommittee
            | Self::EpochBeforePrevious { .. }
            | Self::EpochNotInSyncCommitteePeriod
            | Self::EpochOutOfRangeForStateRandao
            | Self::BlobDataIncludedHeaderMissing
            | Self::EventTopicsEmpty
            | Self::InvalidAggregatesAndProofs(_)
            | Self::InvalidAttestations(_)
            | Self::InvalidAttesterSlashing(_)
            | Self::InvalidBlobSidecar(_)
            | Self::InvalidBlock(_)
            | Self::InvalidBlobIndex(_)
            | Self::InvalidBlockId(_)
            | Self::InvalidBlockRoot(_)
            | Self::InvalidBuilderPreferences(_)
            | Self::InvalidColumnIndex(_)
            | Self::InvalidDataColumnSidecar(_)
            | Self::InvalidRequestConsensusHeader(_)
            | Self::InvalidContributionAndProofs(_)
            | Self::InvalidEpoch(_)
            | Self::InvalidJsonValue(_)
            | Self::InvalidQuery(_)
            | Self::InvalidPayloadBid(_)
            | Self::InvalidPayloadEnvelope(_)
            | Self::InvalidPayloadAttestions(_)
            | Self::InvalidPeerId(_)
            | Self::InvalidPhase { .. }
            | Self::InvalidProposerPreferences(_)
            | Self::InvalidProposerSlashing(_)
            | Self::InvalidSignedVoluntaryExit(_)
            | Self::InvalidStateId(_)
            | Self::InvalidSignedBlsToExecutionChanges(_)
            | Self::InvalidSszBody(_)
            | Self::InvalidSyncCommitteeMessages(_)
            | Self::InvalidRandaoReveal
            | Self::InvalidValidatorId(_)
            | Self::InvalidValidatorIndex(_)
            | Self::UnknownValidatorPublicKey(_)
            | Self::InvalidValidatorSignatures(_)
            | Self::InvalidSlot(_)
            | Self::ExecutionPayloadEnvelopeSlotMismatch { .. }
            | Self::PayloadAttestationNotForCurrentSlot
            | Self::ProposalSlotNotLaterThanStateSlot
            | Self::SlotNotInEpoch
            | Self::StatePostGloas
            | Self::StatePreAltair
            | Self::StatePreCapella
            | Self::StatePreElectra
            | Self::StatePreFulu
            | Self::StatePreGloas
            | Self::SubcommitteeIndexNotInRange { .. }
            | Self::SyncCommitteeIndexNotInRange { .. }
            | Self::UnableToPublishBlock
            | Self::ValidatorNotInPTC { .. }
            | Self::VersionedHashNotInBlock { .. } => StatusCode::BAD_REQUEST,
            // | Self::ValidatorNotInCommittee { .. }
            Self::Internal(_)
            | Self::Canceled(_)
            | Self::ExecutionPayloadNotAvailable
            | Self::LivenessTrackingNotEnabled
            | Self::SlotHeadNotAvailable
            | Self::TaskJoinFailed(_)
            | Self::UnableToProduceAttestation { .. }
            | Self::UnableToProduceBeaconBlock
            | Self::UnableToProduceBlindedBlock => StatusCode::INTERNAL_SERVER_ERROR,
            Self::EndpointNotImplemented => StatusCode::NOT_IMPLEMENTED,
            Self::BlockNotValidatedForAggregation { .. }
            | Self::HeadFarBehind { .. }
            | Self::HeadIsOptimistic
            | Self::NodeIsSyncing => StatusCode::SERVICE_UNAVAILABLE,
        }
    }

    fn body(&self) -> EthErrorResponse<'_> {
        EthErrorResponse {
            code: self.status_code().as_u16(),
            message: self,
            failures: self.failures(),
        }
    }

    fn failures(&self) -> &[IndexedError] {
        match self {
            Self::InvalidAggregatesAndProofs(failures)
            | Self::InvalidAttestations(failures)
            | Self::InvalidBuilderPreferences(failures)
            | Self::InvalidContributionAndProofs(failures)
            | Self::InvalidProposerPreferences(failures)
            | Self::InvalidSyncCommitteeMessages(failures)
            | Self::InvalidValidatorSignatures(failures)
            | Self::InvalidSignedBlsToExecutionChanges(failures) => failures,
            _ => &[],
        }
    }
}

#[derive(Debug, Serialize)]
pub struct IndexedError {
    pub index: usize,
    #[serde(rename = "message", with = "serde_utils::alternate_display")]
    pub error: AnyhowError,
}

#[derive(Serialize)]
struct EthErrorResponse<'error> {
    // The absence of `#[serde(with = "serde_utils::string_or_native")]` is intentional.
    // The `code` field is supposed to contain a number.
    code: u16,
    message: &'error Error,
    #[serde(skip_serializing_if = "<[_]>::is_empty")]
    failures: &'error [IndexedError],
}

#[expect(
    clippy::needless_pass_by_value,
    reason = "Refactoring worsens readability, which is more important in tests."
)]
#[cfg(test)]
mod tests {
    use axum::extract::rejection::MissingJsonContentType;
    use itertools::Itertools as _;
    use serde_json::{Result, Value, json};
    use test_case::test_case;

    use super::*;

    #[test_case(
        Error::BlockNotFound,
        json!({
            "code": 404,
            "message": "block not found",
        })
    )]
    #[test_case(
        Error::AttesterSlashingsDisabled,
        json!({
            "code": 400,
            "message": "attester slashings are disabled (EIP-8560)",
        })
    )]
    #[test_case(
        Error::InvalidAttestations(vec![IndexedError {
            index: 0,
            error: Error::TargetStateNotFound.into(),
        }]),
        json!({
            "code": 400,
            "message": "invalid attestations",
            "failures": [
                {
                    "index": 0,
                    "message": "target state not found",
                },
            ],
        })
    )]
    fn error_is_serialized_correctly(error: Error, expected_json: Value) -> Result<()> {
        let actual_json = serde_json::to_value(error.body())?;
        assert_eq!(actual_json, expected_json);
        Ok(())
    }

    // Old versions of `axum::extract::rejection::JsonRejection` duplicate error sources.
    // The underlying bug in `axum-core` was fixed in <https://github.com/tokio-rs/axum/pull/2030>.
    // The fix was backported in <https://github.com/tokio-rs/axum/pull/2098> but not released.
    #[test]
    fn error_sources_does_not_yield_duplicates_from_json_rejection() {
        let error = Error::InvalidJsonBody(JsonRejection::from(MissingJsonContentType::default()));

        assert_eq!(
            error.sources().map(ToString::to_string).collect_vec(),
            [
                "invalid JSON body",
                "Expected request with `Content-Type: application/json`",
            ],
        );
    }
}
