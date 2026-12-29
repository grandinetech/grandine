//! Implementation of the [Eth Beacon Node API].
//!
//! [Eth Beacon Node API]: https://ethereum.github.io/beacon-APIs/

use core::{fmt::Display, str::FromStr, time::Duration};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    sync::Arc,
};

use anyhow::{Error as AnyhowError, Result, anyhow, ensure};
use axum::{
    Json,
    body::Bytes,
    extract::State,
    http::{HeaderMap, StatusCode, header::CONTENT_TYPE},
    response::{
        IntoResponse, Response, Sse,
        sse::{Event as ServerSentEvent, KeepAlive},
    },
};
use block_producer::{
    BlindedBlockPublication, BlockBuildOptions, BlockProducer, ProposerData, ValidatorBlindedBlock,
};
use bls::{PublicKeyBytes, SignatureBytes, traits::SignatureBytes as _};
use builder_api::{
    PayloadBuilderApi,
    consts::MaxBuilderPreferencesEntries,
    gloas::containers::{BuilderConfig as GloasBuilderConfig, BuilderPreferencesEntry, BuilderUrl},
    unphased::containers::SignedValidatorRegistrationV1,
};
use dedicated_executor::DedicatedExecutor;
use enum_iterator::Sequence as _;
use eth1_api::{ApiController, ClientVersionV1, Eth1Api};
use eth2_libp2p::{GossipId, PeerId};
use fork_choice_control::{
    Event, EventChannels, FinalityCheckpoints, ForkChoiceContext, ForkTip, StoredBlock, Topic,
    ValidatorRecords, Wait,
};
use fork_choice_store::{
    AttestationItem, AttestationOrigin, ExecutionPayloadEnvelopeVerificationStatus,
    PayloadAttestationItem, PayloadAttestationOrigin, StateCacheError,
};
use futures::{
    channel::{mpsc::UnboundedSender, oneshot::Receiver as OneshotReceiver},
    stream::{FuturesOrdered, Stream, StreamExt as _},
};
use genesis::AnchorCheckpointProvider;
use helper_functions::{
    accessors, misc, predicates,
    slot_report::{Delta, RealSlotReport, SlotReport as _},
};
use http_api_utils::{
    BlockHeadersResponse, BlockId, ETH_BLOB_DATA_INCLUDED, ETH_BUILDER_URL, EthResponse, JsonOrSsz,
    StateId, ValidatorAttesterDutyResponse, ValidatorLivenessResponse, ValidatorPTCDutyResponse,
    ValidatorProposerDutyResponse, ValidatorSyncDutyResponse,
};
use itertools::{Either, Itertools as _, izip};
use kzg_utils::eip_4844::compute_blob_kzg_proof;
use liveness_tracker::ApiToLiveness;
use logging::{debug_with_peers, info_with_peers, warn_with_peers};
use operation_pools::{
    AttestationAggPool, BlsToExecutionChangePool, Origin, PayloadAttestationAggPool,
    PoolAdditionOutcome, SyncCommitteeAggPool,
};
use p2p::{
    ApiToP2p, BeaconCommitteeSubscription, NetworkConfig, NodeIdentity, NodePeer, NodePeerCount,
    NodePeersQuery, SyncCommitteeSubscription, ToSubnetService,
};
use prometheus_metrics::Metrics;
use serde::{Deserialize, Deserializer, Serialize, de::DeserializeOwned, de::Error as _};
use serde_json::Value;
use serde_with::{As, DisplayFromStr};
use ssz::{
    ByteVector, ContiguousList, ContiguousVector, DynamicList, Hc, ProgressiveList, Ssz,
    SszHash as _, SszList, SszListMut, SszRead,
};
use std_ext::ArcExt as _;
use tap::Pipe as _;
use tokio::time::{interval, timeout};
use tokio_stream::wrappers::BroadcastStream;
use tracing::instrument;
use transition_functions::attestation_rewards::{
    AttestationReward, AttestationRewards, PostAltairValidatorInputs, ValidatorAttestationReward,
    post_altair_rewards_from_inputs,
};
use try_from_iterator::TryFromIterator as _;
use typenum::Unsigned as _;
use types::{
    ProposerLookahead, Ptc,
    altair::{
        consts::SyncCommitteeSubnetCount,
        containers::{
            SignedContributionAndProof, SyncCommittee, SyncCommitteeContribution,
            SyncCommitteeMessage,
        },
        primitives::{SubcommitteeIndex, SyncCommitteePeriod},
    },
    cache::PackedIndices,
    capella::containers::{SignedBlsToExecutionChange, Withdrawal},
    combined::{
        Attestation, AttesterSlashing, BeaconBlock, BeaconState, DataColumnSidecar,
        SignedBeaconBlock, SignedBlindedBeaconBlock,
    },
    config::Config as ChainConfig,
    deneb::{
        containers::{BlobIdentifier, BlobSidecar},
        primitives::{Blob, BlobIndex, KzgCommitment, KzgProof, VersionedHash},
    },
    fulu::{
        containers::{DataColumnIdentifier, MatrixEntry},
        primitives::ColumnIndex,
    },
    gloas::{
        consts::BUILDER_INDEX_SELF_BUILD,
        containers::{
            Builder, ExecutionPayloadEnvelope, PayloadAttestation, PayloadAttestationData,
            PayloadAttestationMessage, SignedExecutionPayloadBid, SignedExecutionPayloadEnvelope,
            SignedExecutionPayloadEnvelopeContents, SignedProposerPreferences,
        },
        primitives::BuilderIndex,
    },
    nonstandard::{
        BlockRewards, KzgProofs, PayloadStatus, Phase, PubkeyList, RawValidatorList, RelativeEpoch,
        SyncCommitteeEpoch, ValidationOutcome, ValidationOutcomeWithReason, WEI_IN_GWEI,
        WithBlobsAndMev, WithStatus,
    },
    phase0::{
        consts::{DOMAIN_BEACON_ATTESTER, GENESIS_SLOT},
        containers::{
            AttestationData, AttesterSlashing as Phase0AttesterSlashing, Checkpoint, Fork,
            ProposerSlashing, SignedVoluntaryExit, Validator,
        },
        primitives::{
            ChainId, CommitteeIndex, Epoch, ExecutionAddress, Gwei, H256, Slot, SubnetId, Uint256,
            UnixSeconds, ValidatorIndex, Version,
        },
    },
    preset::{Preset, ProposerLookaheadLength, SyncSubcommitteeSize},
    traits::{
        self, BeaconBlock as _, BeaconState as _, BlockBodyWithBlobKzgCommitments,
        BlockBodyWithPayloadBid, BlockBodyWithSyncAggregate, SignedBeaconBlock as _,
    },
};
use validator::{
    ApiToValidator, ValidatorConfig, attester_duties_from_shuffling, proposer_duties_at_epoch,
    proposer_lookahead_applies, ptc_dependent_epoch, ptc_duties_at_epoch,
};

use crate::{
    block_id,
    builder_status::{BuilderId, BuilderIdsAndStatusesBody, BuilderStatus},
    error::{Error, IndexedError},
    extractors::{EthJson, EthJsonOrSsz, EthJsonOrSszWithOptionalPhase, EthPath, EthQuery},
    full_config::FullConfig,
    misc::{
        APIBlock, BlockContents, BroadcastValidation, BuilderConfigPhaseDeserializer,
        BuilderPreferencesEntryListPhaseDeserializer,
        PayloadAttestationMessageListPhaseDeserializer, SignedAPIBlock,
        SignedAPIBlockPhaseDeserializer, SignedAggregateAndProofListFromPhaseDeserializer,
        SignedAggregateAndProofs, SignedBlindedBeaconPhaseDeserializer,
        SignedExecutionPayloadBidPhaseDeserializer,
        SignedProposerPreferencesListFromPhaseDeserializer, SingleApiAttestation,
        SingleApiAttestationListPhaseDeserializer, SyncedStatus,
    },
    state_id,
    validator_status::{
        ValidatorId, ValidatorIdQuery, ValidatorIdsAndStatuses, ValidatorIdsAndStatusesBody,
        ValidatorIdsAndStatusesQuery, ValidatorStatus,
    },
};

// Accepts both `?key=a,b` and `?key=a&key=b` (and mixtures of the two).
// `serde_aux::field_attributes::deserialize_vec_from_string_or_vec` cannot be used for numbers
// because repeated keys are buffered as strings that integers refuse to deserialize from.
fn deserialize_comma_separated_or_repeated<'de, D: Deserializer<'de>, T: FromStr>(
    deserializer: D,
) -> Result<Vec<T>, D::Error>
where
    T::Err: Display,
{
    Vec::<String>::deserialize(deserializer)?
        .iter()
        .flat_map(|values| values.split(','))
        .map(|value| value.parse().map_err(D::Error::custom))
        .collect()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlobSidecarsQuery {
    #[serde(default, deserialize_with = "deserialize_comma_separated_or_repeated")]
    indices: Vec<BlobIndex>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlobsQuery {
    #[serde(default, deserialize_with = "deserialize_comma_separated_or_repeated")]
    versioned_hashes: Vec<VersionedHash>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DataColumnSidecarsQuery {
    #[serde(default, deserialize_with = "deserialize_comma_separated_or_repeated")]
    indices: Vec<ColumnIndex>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StateCommitteesQuery {
    epoch: Option<Epoch>,
    index: Option<ValidatorIndex>,
    slot: Option<Slot>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StateSyncCommitteesQuery {
    epoch: Option<Epoch>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StatePtcQuery {
    slot: Option<Slot>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StateRandaoQuery {
    epoch: Option<Epoch>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlockHeadersQuery {
    slot: Option<Slot>,
    parent_root: Option<H256>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PoolAttestationQuery {
    slot: Option<Slot>,
    committee_index: Option<CommitteeIndex>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PoolPayloadAttestationsQuery {
    slot: Option<Slot>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProposerPreferencesQuery {
    slot: Option<Slot>,
    dependent_root: Option<H256>,
}

#[derive(Deserialize)]
// Allow custom fields in `ValidatorBlockQuery`.
// This is required for Lodestar interoperability.
// #[serde(deny_unknown_fields)]
pub struct ValidatorBlockQuery {
    randao_reveal: SignatureBytes,
    graffiti: Option<H256>,
    #[serde(default, with = "serde_utils::bool_as_empty_string")]
    skip_randao_verification: bool,
}

#[derive(Deserialize)]
// Allow custom fields in `ValidatorBlockQueryV3`.
// This is required for Lodestar interoperability.
// #[serde(deny_unknown_fields)]
pub struct ValidatorBlockQueryV3 {
    randao_reveal: SignatureBytes,
    graffiti: Option<H256>,
    #[serde(default, with = "serde_utils::bool_as_empty_string")]
    skip_randao_verification: bool,
    builder_boost_factor: Option<u64>,
}

#[derive(Deserialize)]
// Allow custom fields in `ValidatorBlockQueryV4`.
// This is required for Lodestar interoperability.
// #[serde(deny_unknown_fields)]
pub struct ValidatorBlockQueryV4 {
    randao_reveal: SignatureBytes,
    graffiti: Option<H256>,
    #[serde(default, with = "serde_utils::bool_as_empty_string")]
    skip_randao_verification: bool,
    #[serde(default = "serde_aux::field_attributes::bool_true")]
    include_payload: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyncCommitteeContributionQuery {
    slot: Slot,
    subcommittee_index: SubcommitteeIndex,
    beacon_block_root: H256,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AggregateAttestationQuery {
    attestation_data_root: H256,
    slot: Slot,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AggregateAttestationV2Query {
    attestation_data_root: H256,
    committee_index: CommitteeIndex,
    slot: Slot,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttestationDataQuery {
    committee_index: Option<CommitteeIndex>,
    slot: Slot,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PayloadAttestationDataQuery {
    slot: Slot,
}

#[derive(Deserialize)]
pub struct EventsQuery {
    #[serde(
        default,
        deserialize_with = "serde_aux::field_attributes::deserialize_vec_from_string_or_vec"
    )]
    topics: Vec<Topic>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExpectedWithdrawalsQuery {
    proposal_slot: Option<Slot>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublishBlockQuery {
    broadcast_validation: Option<BroadcastValidation>,
}

#[expect(clippy::struct_field_names)]
#[derive(Serialize)]
pub struct GetGenesisResponse {
    #[serde(with = "serde_utils::string_or_native")]
    genesis_time: UnixSeconds,
    genesis_validators_root: H256,
    genesis_fork_version: Version,
}

#[derive(Serialize)]
pub struct RootResponse {
    root: H256,
}

#[derive(Serialize)]
pub struct BlockRewardsResponse {
    #[serde(with = "serde_utils::string_or_native")]
    proposer_index: ValidatorIndex,
    #[serde(with = "serde_utils::string_or_native")]
    total: Gwei,
    #[serde(with = "serde_utils::string_or_native")]
    attestations: Gwei,
    #[serde(with = "serde_utils::string_or_native")]
    sync_aggregate: Gwei,
    #[serde(with = "serde_utils::string_or_native")]
    proposer_slashings: Gwei,
    #[serde(with = "serde_utils::string_or_native")]
    attester_slashings: Gwei,
}

#[derive(Serialize)]
pub struct SyncCommitteeRewardsResponse {
    #[serde(with = "serde_utils::string_or_native")]
    validator_index: ValidatorIndex,
    #[serde(with = "serde_utils::string_or_native")]
    reward: i64,
}

#[derive(Serialize)]
pub struct AttestationRewardsResponse {
    ideal_rewards: Vec<IdealAttestationRewardsResponse>,
    total_rewards: Vec<TotalAttestationRewardsResponse>,
}

// Fields are spelled out instead of using `#[serde(flatten)]`.
// Flattening serializes through a map instead of a struct, which is slower.
// Responses can contain every validator.
#[derive(Serialize)]
pub struct IdealAttestationRewardsResponse {
    #[serde(with = "serde_utils::string_or_native")]
    effective_balance: Gwei,
    #[serde(with = "serde_utils::string_or_native")]
    head: i64,
    #[serde(with = "serde_utils::string_or_native")]
    target: i64,
    #[serde(with = "serde_utils::string_or_native")]
    source: i64,
    #[serde(
        skip_serializing_if = "Option::is_none",
        with = "serde_utils::string_or_native_option"
    )]
    inclusion_delay: Option<Gwei>,
    #[serde(with = "serde_utils::string_or_native")]
    inactivity: i64,
}

#[derive(Serialize)]
pub struct TotalAttestationRewardsResponse {
    #[serde(with = "serde_utils::string_or_native")]
    validator_index: ValidatorIndex,
    #[serde(with = "serde_utils::string_or_native")]
    head: i64,
    #[serde(with = "serde_utils::string_or_native")]
    target: i64,
    #[serde(with = "serde_utils::string_or_native")]
    source: i64,
    #[serde(
        skip_serializing_if = "Option::is_none",
        with = "serde_utils::string_or_native_option"
    )]
    inclusion_delay: Option<Gwei>,
    #[serde(with = "serde_utils::string_or_native")]
    inactivity: i64,
}

#[derive(Serialize)]
pub struct StateRandaoResponse {
    randao: H256,
}

#[derive(Serialize, Ssz)]
pub struct StateValidatorIdentityResponse {
    #[serde(with = "serde_utils::string_or_native")]
    index: ValidatorIndex,
    pubkey: PublicKeyBytes,
    #[serde(with = "serde_utils::string_or_native")]
    activation_epoch: Epoch,
}

#[derive(Serialize)]
pub struct StateValidatorResponse {
    #[serde(with = "serde_utils::string_or_native")]
    balance: Gwei,
    #[serde(with = "serde_utils::string_or_native")]
    index: ValidatorIndex,
    status: ValidatorStatus,
    validator: Validator,
}

#[derive(Serialize)]
pub struct StateCommitteeResponse {
    #[serde(with = "serde_utils::string_or_native")]
    index: CommitteeIndex,
    #[serde(with = "serde_utils::string_or_native")]
    slot: Slot,
    #[serde(with = "As::<Vec<DisplayFromStr>>")]
    validators: Vec<ValidatorIndex>,
}

#[derive(Serialize)]
pub struct StateBuilderResponse {
    #[serde(with = "serde_utils::string_or_native")]
    index: BuilderIndex,
    status: BuilderStatus,
    builder: Builder,
}

#[derive(Serialize)]
struct StateSyncCommitteeResponse<'indices> {
    #[serde(with = "As::<Vec<DisplayFromStr>>")]
    validators: Vec<ValidatorIndex>,
    #[serde(with = "As::<Vec<&[DisplayFromStr]>>")]
    validator_aggregates: Vec<&'indices [ValidatorIndex]>,
}

#[derive(Serialize, Ssz)]
#[serde(transparent)]
#[ssz(derive_hash = false, derive_read = false, transparent)]
struct StateProposerLookaheadResponse<P: Preset>(
    #[serde(with = "serde_utils::string_or_native_sequence")] ProposerLookahead<P>,
);

#[derive(Serialize, Ssz)]
pub struct StatePtcResponse<P: Preset> {
    #[serde(with = "serde_utils::string_or_native")]
    slot: Slot,
    #[serde(with = "serde_utils::string_or_native_sequence")]
    validators: Ptc<P>,
}

#[derive(Serialize, Ssz)]
pub struct StateValidatorBalanceResponse {
    #[serde(with = "serde_utils::string_or_native")]
    index: ValidatorIndex,
    #[serde(with = "serde_utils::string_or_native")]
    balance: Gwei,
}

#[derive(Serialize)]
pub struct DepositContractResponse {
    address: ExecutionAddress,
    #[serde(with = "serde_utils::string_or_native")]
    chain_id: ChainId,
}

#[derive(Serialize)]
pub struct MetaPeersResponse {
    // The absence of `#[serde(with = "serde_utils::string_or_native")]` is intentional.
    // The `count` field is supposed to contain a number.
    count: usize,
}

#[derive(Serialize)]
pub struct NodePeerCountResponse {
    #[serde(with = "serde_utils::string_or_native")]
    connected: u64,
    #[serde(with = "serde_utils::string_or_native")]
    connecting: u64,
    #[serde(with = "serde_utils::string_or_native")]
    disconnected: u64,
    #[serde(with = "serde_utils::string_or_native")]
    disconnecting: u64,
}

impl From<NodePeerCount> for NodePeerCountResponse {
    fn from(node_peer_count: NodePeerCount) -> Self {
        let NodePeerCount {
            connected,
            connecting,
            disconnected,
            disconnecting,
        } = node_peer_count;

        Self {
            connected,
            connecting,
            disconnected,
            disconnecting,
        }
    }
}

#[derive(Serialize)]
struct NodeVersionResponse<'version> {
    version: Option<&'version str>,
}

#[derive(Serialize)]
struct NodeVersionV2Response {
    beacon_node: ClientVersionV1,
    #[serde(skip_serializing_if = "Option::is_none")]
    execution_client: Option<ClientVersionV1>,
}

#[derive(Serialize)]
pub struct NodeSyncingResponse {
    #[serde(with = "serde_utils::string_or_native")]
    head_slot: Slot,
    #[serde(with = "serde_utils::string_or_native")]
    sync_distance: Slot,
    is_syncing: bool,
    is_optimistic: bool,
    el_offline: bool,
}

/// `GET /eth/v1/beacon/genesis`
#[instrument(skip_all, level = "debug", name = "http_api::genesis")]
pub async fn genesis<P: Preset>(
    State(chain_config): State<Arc<ChainConfig>>,
    State(anchor_checkpoint_provider): State<AnchorCheckpointProvider<P>>,
) -> Result<EthResponse<GetGenesisResponse>, Error> {
    let anchor_state = anchor_checkpoint_provider.checkpoint().value.state;

    let response = GetGenesisResponse {
        genesis_time: anchor_state.genesis_time(),
        genesis_validators_root: anchor_state.genesis_validators_root(),
        genesis_fork_version: chain_config.genesis_fork_version,
    };

    Ok(EthResponse::json(response))
}

/// `GET /eth/v1/builder/states/{state_id}/expected_withdrawals`
#[expect(clippy::type_complexity)]
#[instrument(skip_all, level = "debug", name = "http_api::expected_withdrawals")]
pub async fn expected_withdrawals<P: Preset, W: Wait>(
    State(controller): State<ApiController<P, W>>,
    State(anchor_checkpoint_provider): State<AnchorCheckpointProvider<P>>,
    EthPath(state_id): EthPath<StateId>,
    EthQuery(query): EthQuery<ExpectedWithdrawalsQuery>,
    headers: HeaderMap,
) -> Result<
    EthResponse<ContiguousList<Withdrawal, P::MaxWithdrawalsPerPayload>, (), JsonOrSsz>,
    Error,
> {
    let WithStatus {
        value: state,
        status,
        finalized,
    } = state_id::state(&state_id, &controller, &anchor_checkpoint_provider)?;

    let proposal_slot = query
        .proposal_slot
        .unwrap_or_else(|| state.slot().saturating_add(1));

    // If `state` is a preprocessed state (i.e., `state.latest_block_header().slot < state.slot()`),
    // it is possible to compute withdrawals even when `proposal_slot` is equal to `state.slot()`.
    // We return an error instead to match the behavior of Lighthouse. Note that
    // `Snapshot::state_at_slot` returning preprocessed states was also based on Lighthouse.
    if proposal_slot <= state.slot() {
        return Err(Error::ProposalSlotNotLaterThanStateSlot);
    }

    let state = (state.slot() > GENESIS_SLOT)
        .then(|| {
            let block_root = accessors::latest_block_root(&state);
            tokio::task::block_in_place(|| {
                controller.preprocessed_state_post_block_blocking(block_root, proposal_slot)
            })
            .map_err(|error| match error.downcast_ref::<StateCacheError>() {
                // The requested `proposal_slot` is too far ahead of the state.
                // The default one is the next slot, so only a requested one is the client's fault.
                Some(StateCacheError::StateFarBehind { .. }) if query.proposal_slot.is_some() => {
                    Error::InvalidSlot(error)
                }
                _ => Error::Internal(error),
            })
        })
        .transpose()?
        .unwrap_or(state);

    let expected_withdrawals = if let Some(state) = state.post_gloas() {
        transition_functions::gloas::get_expected_withdrawals(state)?.0
    } else if let Some(state) = state.post_electra() {
        transition_functions::electra::get_expected_withdrawals(state)?.0
    } else if let Some(state) = state.post_capella() {
        transition_functions::capella::get_expected_withdrawals(state)?
    } else {
        return Err(Error::StatePreCapella);
    };

    let expected_withdrawals =
        ContiguousList::try_from_iter(expected_withdrawals).map_err(AnyhowError::new)?;

    Ok(EthResponse::json_or_ssz(expected_withdrawals, &headers)?
        .execution_optimistic(status.is_optimistic())
        .finalized(finalized))
}

/// `GET /eth/v1/beacon/states/{state_id}/root`
#[instrument(skip_all, level = "debug", name = "http_api::state_root")]
pub async fn state_root<P: Preset, W: Wait>(
    State(controller): State<ApiController<P, W>>,
    State(anchor_checkpoint_provider): State<AnchorCheckpointProvider<P>>,
    EthPath(state_id): EthPath<StateId>,
) -> Result<EthResponse<RootResponse>, Error> {
    let root_without_state = match state_id {
        StateId::Root(root) => Some(
            tokio::task::block_in_place(|| controller.slot_by_state_root_blocking(root))?
                .ok_or(Error::StateNotFound)?
                .map(|_| root),
        ),
        StateId::Slot(slot) => controller
            .stored_block_by_slot(slot)?
            .map(|status| status.map(|block| block.block.message().state_root())),
        StateId::Head | StateId::Genesis | StateId::Finalized | StateId::Justified => None,
    };

    let WithStatus {
        value: root,
        status,
        finalized,
    } = match root_without_state {
        Some(root) => root,
        None => state_id::state(&state_id, &controller, &anchor_checkpoint_provider)?
            .map(|state| state.hash_tree_root()),
    };

    Ok(EthResponse::json(RootResponse { root })
        .execution_optimistic(status.is_optimistic())
        .finalized(finalized))
}

/// `GET /eth/v1/beacon/states/{state_id}/fork`
#[instrument(skip_all, level = "debug", name = "http_api::state_fork")]
pub async fn state_fork<P: Preset, W: Wait>(
    State(controller): State<ApiController<P, W>>,
    State(anchor_checkpoint_provider): State<AnchorCheckpointProvider<P>>,
    State(chain_config): State<Arc<ChainConfig>>,
    EthPath(state_id): EthPath<StateId>,
) -> Result<EthResponse<Fork>, Error> {
    let fork_without_state = match state_id {
        StateId::Slot(slot) => controller.status_at_slot(slot)?.map(|status| {
            status.map(|()| chain_config.fork_at_epoch(misc::compute_epoch_at_slot::<P>(slot)))
        }),
        StateId::Root(root) => Some(
            tokio::task::block_in_place(|| controller.slot_by_state_root_blocking(root))?
                .ok_or(Error::StateNotFound)?
                .map(|slot| chain_config.fork_at_epoch(misc::compute_epoch_at_slot::<P>(slot))),
        ),
        StateId::Head | StateId::Genesis | StateId::Finalized | StateId::Justified => None,
    };

    let WithStatus {
        value: fork,
        status,
        finalized,
    } = match fork_without_state {
        Some(fork) => fork,
        None => state_id::state(&state_id, &controller, &anchor_checkpoint_provider)?
            .map(|state| state.fork()),
    };

    Ok(EthResponse::json(fork)
        .execution_optimistic(status.is_optimistic())
        .finalized(finalized))
}

/// `GET /eth/v1/beacon/states/{state_id}/finality_checkpoints`
#[instrument(
    skip_all,
    level = "debug",
    name = "http_api::state_finality_checkpoints"
)]
pub async fn state_finality_checkpoints<P: Preset, W: Wait>(
    State(controller): State<ApiController<P, W>>,
    State(anchor_checkpoint_provider): State<AnchorCheckpointProvider<P>>,
    EthPath(state_id): EthPath<StateId>,
) -> Result<EthResponse<FinalityCheckpoints>, Error> {
    let response = match state_id {
        StateId::Head | StateId::Genesis | StateId::Finalized | StateId::Justified => Some(
            state_id::state(&state_id, &controller, &anchor_checkpoint_provider)?
                .map(FinalityCheckpoints::from),
        ),

        StateId::Slot(slot) => {
            tokio::task::block_in_place(|| controller.finality_checkpoints_at_slot(slot))?
        }

        StateId::Root(state_root) => tokio::task::block_in_place(|| {
            let slot = controller.slot_by_state_root_blocking(state_root)?;

            slot.and_then(|slot| {
                controller
                    .finality_checkpoints_at_slot(slot.value)
                    .transpose()
            })
            .transpose()
        })?,
    }
    .ok_or(Error::StateNotFound)?;

    Ok(EthResponse::json(response.value)
        .execution_optimistic(response.status.is_optimistic())
        .finalized(response.finalized))
}

/// `GET /eth/v1/beacon/states/{state_id}/validators`
#[instrument(skip_all, level = "debug", name = "http_api::get_state_validators")]
pub async fn get_state_validators<P: Preset, W: Wait>(
    State(controller): State<ApiController<P, W>>,
    State(anchor_checkpoint_provider): State<AnchorCheckpointProvider<P>>,
    EthPath(state_id): EthPath<StateId>,
    EthQuery(ids_and_statuses): EthQuery<ValidatorIdsAndStatusesQuery>,
) -> Result<EthResponse<Vec<StateValidatorResponse>>, Error> {
    state_validators(
        &controller,
        &anchor_checkpoint_provider,
        state_id,
        &ids_and_statuses,
    )
}

/// `POST /eth/v1/beacon/states/{state_id}/validators`
#[instrument(skip_all, level = "debug", name = "http_api::post_state_validators")]
pub async fn post_state_validators<P: Preset, W: Wait>(
    State(controller): State<ApiController<P, W>>,
    State(anchor_checkpoint_provider): State<AnchorCheckpointProvider<P>>,
    EthPath(state_id): EthPath<StateId>,
    EthJson(ids_and_statuses): EthJson<ValidatorIdsAndStatusesBody>,
) -> Result<EthResponse<Vec<StateValidatorResponse>>, Error> {
    state_validators(
        &controller,
        &anchor_checkpoint_provider,
        state_id,
        &ids_and_statuses,
    )
}

/// `POST /eth/v1/beacon/states/{state_id}/builders`
#[instrument(skip_all, level = "debug", name = "http_api::post_state_builders")]
pub async fn post_state_builders<P: Preset, W: Wait>(
    State(controller): State<ApiController<P, W>>,
    State(anchor_checkpoint_provider): State<AnchorCheckpointProvider<P>>,
    EthPath(state_id): EthPath<StateId>,
    EthJson(ids_and_statuses): EthJson<BuilderIdsAndStatusesBody>,
) -> Result<EthResponse<Vec<StateBuilderResponse>>, Error> {
    state_builders(
        &controller,
        &anchor_checkpoint_provider,
        state_id,
        &ids_and_statuses,
    )
}

/// `POST /eth/v1/beacon/states/{state_id}/validator_identities`
#[expect(clippy::type_complexity)]
#[instrument(
    skip_all,
    level = "debug",
    name = "http_api::state_validator_identities"
)]
pub async fn state_validator_identities<P: Preset, W: Wait>(
    State(controller): State<ApiController<P, W>>,
    State(anchor_checkpoint_provider): State<AnchorCheckpointProvider<P>>,
    EthPath(state_id): EthPath<StateId>,
    headers: HeaderMap,
    EthJson(ids): EthJson<Vec<ValidatorId>>,
) -> Result<
    EthResponse<
        ContiguousList<StateValidatorIdentityResponse, P::ValidatorRegistryLimit>,
        (),
        JsonOrSsz,
    >,
    Error,
> {
    let WithStatus {
        value: (_, validators, _),
        status,
        finalized,
    } = validators_and_balances(&state_id, &controller, &anchor_checkpoint_provider)?;

    let ids = ids.into_iter().collect::<HashSet<_>>();

    let validators = (0..).zip(&validators).filter_map(|(index, validator)| {
        if !ids.is_empty() {
            let validator_index = ValidatorId::ValidatorIndex(index);
            let validator_pubkey = ValidatorId::PublicKey(validator.pubkey);

            let allowed_by_id = ids.contains(&validator_index) || ids.contains(&validator_pubkey);

            if !allowed_by_id {
                return None;
            }
        }

        Some(StateValidatorIdentityResponse {
            index,
            pubkey: validator.pubkey,
            activation_epoch: validator.activation_epoch,
        })
    });

    let validators = ContiguousList::try_from_iter(validators).map_err(AnyhowError::new)?;

    Ok(EthResponse::json_or_ssz(validators, &headers)?
        .execution_optimistic(status.is_optimistic())
        .finalized(finalized))
}

/// `GET /eth/v1/beacon/states/{state_id}/validators/{validator_id}`
#[instrument(skip_all, level = "debug", name = "http_api::state_validator")]
pub async fn state_validator<P: Preset, W: Wait>(
    State(controller): State<ApiController<P, W>>,
    State(anchor_checkpoint_provider): State<AnchorCheckpointProvider<P>>,
    EthPath((state_id, validator_id)): EthPath<(StateId, ValidatorId)>,
) -> Result<EthResponse<StateValidatorResponse>, Error> {
    let WithStatus {
        value: (slot, validators, balances),
        status,
        finalized,
    } = validators_and_balances(&state_id, &controller, &anchor_checkpoint_provider)?;

    let validator_index = validator_id
        .validator_index(validators.pubkeys())
        .ok_or(Error::ValidatorNotFound)?;

    let validator = validators
        .get(validator_index)
        .map_err(|_| Error::ValidatorNotFound)?;

    let balance = balances
        .get(validator_index)
        .copied()
        .expect("list of validators and list of balances should have the same length");

    let response = StateValidatorResponse {
        balance,
        index: validator_index,
        status: ValidatorStatus::new(&validator, misc::compute_epoch_at_slot::<P>(slot)),
        validator: validator.clone(),
    };

    Ok(EthResponse::json(response)
        .execution_optimistic(status.is_optimistic())
        .finalized(finalized))
}

/// `GET /eth/v1/beacon/states/{state_id}/validator_balances`
#[expect(clippy::type_complexity)]
#[instrument(
    skip_all,
    level = "debug",
    name = "http_api::get_state_validator_balances"
)]
pub async fn get_state_validator_balances<P: Preset, W: Wait>(
    State(controller): State<ApiController<P, W>>,
    State(anchor_checkpoint_provider): State<AnchorCheckpointProvider<P>>,
    EthPath(state_id): EthPath<StateId>,
    EthQuery(query): EthQuery<ValidatorIdQuery>,
    headers: HeaderMap,
) -> Result<
    EthResponse<
        ContiguousList<StateValidatorBalanceResponse, P::ValidatorRegistryLimit>,
        (),
        JsonOrSsz,
    >,
    Error,
> {
    state_validator_balances(
        &controller,
        &anchor_checkpoint_provider,
        state_id,
        &query.id,
        &headers,
    )
}

/// `POST /eth/v1/beacon/states/{state_id}/validator_balances`
#[expect(clippy::type_complexity)]
#[instrument(
    skip_all,
    level = "debug",
    name = "http_api::post_state_validator_balances"
)]
pub async fn post_state_validator_balances<P: Preset, W: Wait>(
    State(controller): State<ApiController<P, W>>,
    State(anchor_checkpoint_provider): State<AnchorCheckpointProvider<P>>,
    EthPath(state_id): EthPath<StateId>,
    headers: HeaderMap,
    EthJson(validator_ids): EthJson<Vec<ValidatorId>>,
) -> Result<
    EthResponse<
        ContiguousList<StateValidatorBalanceResponse, P::ValidatorRegistryLimit>,
        (),
        JsonOrSsz,
    >,
    Error,
> {
    state_validator_balances(
        &controller,
        &anchor_checkpoint_provider,
        state_id,
        &validator_ids,
        &headers,
    )
}

#[expect(clippy::type_complexity)]
#[instrument(skip_all, level = "debug")]
fn state_validator_balances<P: Preset, W: Wait>(
    controller: &ApiController<P, W>,
    anchor_checkpoint_provider: &AnchorCheckpointProvider<P>,
    state_id: StateId,
    validator_ids: &[ValidatorId],
    headers: &HeaderMap,
) -> Result<
    EthResponse<
        ContiguousList<StateValidatorBalanceResponse, P::ValidatorRegistryLimit>,
        (),
        JsonOrSsz,
    >,
    Error,
> {
    let response = match state_id {
        StateId::Head | StateId::Genesis | StateId::Finalized | StateId::Justified => Some(
            state_id::state(&state_id, controller, anchor_checkpoint_provider)?.map(|state| {
                (
                    state.validators().pubkeys().clone(),
                    state.balances().clone_boxed_mut(),
                )
            }),
        ),
        StateId::Slot(slot) => tokio::task::block_in_place(|| controller.balances_at_slot(slot))?,
        StateId::Root(state_root) => tokio::task::block_in_place(|| {
            let slot = controller.slot_by_state_root_blocking(state_root)?;

            slot.and_then(|slot| controller.balances_at_slot(slot.value).transpose())
                .transpose()
        })?,
    };

    let WithStatus {
        value: (pubkeys, balances),
        status,
        finalized,
    } = response.ok_or(Error::StateNotFound)?;

    let balances = if validator_ids.is_empty() {
        ContiguousList::try_from_iter(
            izip!(0.., balances.iter().copied())
                .map(|(index, balance)| StateValidatorBalanceResponse { index, balance }),
        )
    } else {
        ContiguousList::try_from_iter(
            validator_ids
                .iter()
                .filter_map(|validator_id| validator_id.validator_index(&pubkeys))
                .collect::<BTreeSet<_>>()
                .into_iter()
                .filter_map(|index| {
                    let balance = balances.get(index).copied().ok()?;
                    Some(StateValidatorBalanceResponse { index, balance })
                }),
        )
    }
    .map_err(AnyhowError::new)?;

    Ok(EthResponse::json_or_ssz(balances, headers)?
        .execution_optimistic(status.is_optimistic())
        .finalized(finalized))
}

/// `GET /eth/v1/beacon/states/{state_id}/committees`
#[expect(clippy::too_many_lines)]
#[instrument(skip_all, level = "debug", name = "http_api::state_committees")]
pub async fn state_committees<P: Preset, W: Wait>(
    State(controller): State<ApiController<P, W>>,
    State(anchor_checkpoint_provider): State<AnchorCheckpointProvider<P>>,
    EthPath(state_id): EthPath<StateId>,
    EthQuery(query): EthQuery<StateCommitteesQuery>,
) -> Result<EthResponse<Vec<StateCommitteeResponse>>, Error> {
    let stored_slot = match state_id {
        StateId::Slot(slot) => Some(slot),
        StateId::Root(state_root) => Some(
            tokio::task::block_in_place(|| controller.slot_by_state_root_blocking(state_root))?
                .ok_or(Error::StateNotFound)?
                .value,
        ),
        StateId::Head | StateId::Genesis | StateId::Finalized | StateId::Justified => None,
    };

    if let Some(state_slot) = stored_slot {
        let state_epoch = misc::compute_epoch_at_slot::<P>(state_slot);
        let epoch = query.epoch.unwrap_or(state_epoch);

        if accessors::compute_relative_epoch(state_epoch, epoch).is_ok() {
            let WithStatus {
                value: (),
                status,
                finalized,
            } = controller
                .status_at_slot(state_slot)?
                .ok_or(Error::StateNotFound)?;

            if let Some(slot) = query.slot
                && misc::compute_epoch_at_slot::<P>(slot) != epoch
            {
                return Err(Error::SlotNotInEpoch);
            }

            let registry = tokio::task::block_in_place(|| {
                controller.active_validators_and_seed_mix_at_epoch(epoch)
            })?;

            if let Some((active, seed_mix)) = registry {
                let seed =
                    accessors::compute_seed_from_mix(seed_mix, epoch, DOMAIN_BEACON_ATTESTER);

                let ordered = accessors::pack_indices(
                    active.iter_ones().map(|index| {
                        ValidatorIndex::try_from(index).expect("validator indices fit in u64")
                    }),
                    active.len(),
                );

                let indices = accessors::shuffle_indices::<P>(&ordered, seed);

                return Ok(
                    EthResponse::json(committees_in_epoch::<P>(&indices, epoch, &query)?)
                        .execution_optimistic(status.is_optimistic())
                        .finalized(finalized),
                );
            }
        }
    }

    let (state_slot, response) = match stored_slot {
        Some(slot) => (
            slot,
            tokio::task::block_in_place(|| controller.validators_and_randao_mixes_at_slot(slot))?,
        ),
        None => {
            let state = state_id::state(&state_id, &controller, &anchor_checkpoint_provider)?;
            let slot = state.value.slot();

            let response = state.map(|state| {
                let (_, effective_balances, partial_validators) = state.validators().columns();

                (
                    (partial_validators.clone(), effective_balances.clone()),
                    state.randao_mixes().clone(),
                )
            });

            (slot, Some(response))
        }
    };

    let WithStatus {
        value: mut fields,
        status,
        finalized,
    } = response.ok_or(Error::StateNotFound)?;

    let mut state_epoch = misc::compute_epoch_at_slot::<P>(state_slot);
    let epoch = query.epoch.unwrap_or(state_epoch);
    let current_epoch = misc::compute_epoch_at_slot::<P>(controller.slot());

    // The head state is not advanced to the current slot, so until the first
    // block of an epoch is imported it is an epoch behind and cannot compute
    // committees for the next epoch.
    if matches!(state_id, StateId::Head)
        && state_epoch < current_epoch
        && epoch == current_epoch.saturating_add(1)
    {
        let start_slot = misc::compute_start_slot_at_epoch::<P>(current_epoch);

        fields = tokio::task::block_in_place(|| {
            controller.validators_and_randao_mixes_at_slot(start_slot)
        })?
        .ok_or(Error::StateNotFound)?
        .value;

        state_epoch = current_epoch;
    }

    if let Some(slot) = query.slot
        && misc::compute_epoch_at_slot::<P>(slot) != epoch
    {
        return Err(Error::SlotNotInEpoch);
    }

    // Committees are only available for the previous, current and next epoch of the state.
    accessors::compute_relative_epoch(state_epoch, epoch).map_err(Error::InvalidEpoch)?;

    let ((partial_validators, _), randao_mixes) = fields;

    let indices = accessors::compute_shuffled_active_validator_indices::<P>(
        &partial_validators,
        &randao_mixes,
        epoch,
    )?;

    Ok(
        EthResponse::json(committees_in_epoch::<P>(&indices, epoch, &query)?)
            .execution_optimistic(status.is_optimistic())
            .finalized(finalized),
    )
}

fn committees_in_epoch<P: Preset>(
    indices: &PackedIndices,
    epoch: Epoch,
    query: &StateCommitteesQuery,
) -> Result<Vec<StateCommitteeResponse>, Error> {
    let slots = match query.slot {
        Some(slot) => Either::Left(core::iter::once(slot)),
        None => Either::Right(misc::slots_in_epoch::<P>(epoch).map_err(Error::InvalidEpoch)?),
    };

    let committee_count_per_slot = misc::committee_count_from_active_validator_count::<P>(
        u64::try_from(indices.len()).map_err(AnyhowError::new)?,
    );

    if let Some(index) = query.index
        && index >= committee_count_per_slot
    {
        return Err(Error::CommitteeIndexOutOfRange { index, epoch });
    }

    let committee_indices = query
        .index
        .map(core::iter::once)
        .map(Either::Left)
        .unwrap_or_else(|| Either::Right(0..committee_count_per_slot));

    let responses = slots
        .cartesian_product(committee_indices)
        .map(|(slot, index)| {
            let committee = accessors::compute_beacon_committee::<P>(
                indices,
                committee_count_per_slot,
                slot,
                index,
            )?;

            Ok(StateCommitteeResponse {
                index,
                slot,
                validators: committee.into_iter().collect(),
            })
        })
        .collect::<Result<_>>()?;

    Ok(responses)
}

/// `GET /eth/v1/beacon/states/{state_id}/sync_committees`
#[instrument(skip_all, level = "debug", name = "http_api::state_sync_committees")]
pub async fn state_sync_committees<P: Preset, W: Wait>(
    State(chain_config): State<Arc<ChainConfig>>,
    State(controller): State<ApiController<P, W>>,
    State(anchor_checkpoint_provider): State<AnchorCheckpointProvider<P>>,
    EthPath(state_id): EthPath<StateId>,
    EthQuery(query): EthQuery<StateSyncCommitteesQuery>,
) -> Result<Response, Error> {
    let (slot, response) = match state_id {
        StateId::Head | StateId::Genesis | StateId::Finalized | StateId::Justified => {
            let state = state_id::state(&state_id, &controller, &anchor_checkpoint_provider)?;

            let altair = state.value.post_altair().ok_or(Error::StatePreAltair)?;

            let response = WithStatus {
                value: (
                    altair.current_sync_committee().clone_arc(),
                    altair.next_sync_committee().clone_arc(),
                ),
                status: state.status,
                finalized: state.finalized,
            };

            (state.value.slot(), Some(response))
        }
        StateId::Slot(slot) => {
            if chain_config.phase_at_slot::<P>(slot) < Phase::Altair {
                return Err(Error::StatePreAltair);
            }

            (
                slot,
                tokio::task::block_in_place(|| controller.sync_committees_at_slot(slot))?,
            )
        }
        StateId::Root(state_root) => {
            let slot =
                tokio::task::block_in_place(|| controller.slot_by_state_root_blocking(state_root))?
                    .ok_or(Error::StateNotFound)?
                    .value;

            if chain_config.phase_at_slot::<P>(slot) < Phase::Altair {
                return Err(Error::StatePreAltair);
            }

            (
                slot,
                tokio::task::block_in_place(|| controller.sync_committees_at_slot(slot))?,
            )
        }
    };

    let WithStatus {
        value: (current, next),
        status,
        finalized,
    } = response.ok_or(Error::StateNotFound)?;

    let state_epoch = misc::compute_epoch_at_slot::<P>(slot);
    let state_period = misc::sync_committee_period::<P>(state_epoch);
    let requested_epoch = query.epoch.unwrap_or(state_epoch);
    let requested_period = misc::sync_committee_period::<P>(requested_epoch);

    let committee = if requested_period == state_period {
        current
    } else if requested_period == state_period.saturating_add(1) {
        next
    } else {
        return Err(Error::EpochNotInSyncCommitteePeriod);
    };

    let head_state = controller.head_state().value;

    let validator_indices = committee
        .pubkeys
        .iter()
        .filter_map(|pubkey| accessors::index_of_public_key(&*head_state, pubkey))
        .collect_vec();

    let validators = validator_indices.clone();

    let validator_aggregates = validator_indices
        .chunks_exact(SyncSubcommitteeSize::<P>::USIZE)
        .collect();

    let response = StateSyncCommitteeResponse {
        validators,
        validator_aggregates,
    };

    Ok(EthResponse::json(response)
        .execution_optimistic(status.is_optimistic())
        .finalized(finalized)
        .into_response())
}

/// `GET /eth/v1/beacon/states/{state_id}/proposer_lookahead`
#[instrument(skip_all, level = "debug", name = "http_api::state_proposer_lookahead")]
pub async fn state_proposer_lookahead<P: Preset, W: Wait>(
    State(controller): State<ApiController<P, W>>,
    State(anchor_checkpoint_provider): State<AnchorCheckpointProvider<P>>,
    State(chain_config): State<Arc<ChainConfig>>,
    EthPath(state_id): EthPath<StateId>,
    headers: HeaderMap,
) -> Result<Response, Error> {
    let (slot, response) = match state_id {
        StateId::Head | StateId::Genesis | StateId::Finalized | StateId::Justified => {
            let state = state_id::state(&state_id, &controller, &anchor_checkpoint_provider)?;

            let fulu = state.value.post_fulu().ok_or(Error::StatePreFulu)?;

            let response = WithStatus {
                value: fulu.proposer_lookahead().clone(),
                status: state.status,
                finalized: state.finalized,
            };

            (state.value.slot(), Some(response))
        }
        StateId::Slot(slot) => {
            if chain_config.phase_at_slot::<P>(slot) < Phase::Fulu {
                return Err(Error::StatePreFulu);
            }

            (
                slot,
                tokio::task::block_in_place(|| controller.proposer_lookahead_at_slot(slot))?,
            )
        }
        StateId::Root(state_root) => {
            let slot =
                tokio::task::block_in_place(|| controller.slot_by_state_root_blocking(state_root))?
                    .ok_or(Error::StateNotFound)?
                    .value;

            if chain_config.phase_at_slot::<P>(slot) < Phase::Fulu {
                return Err(Error::StatePreFulu);
            }

            (
                slot,
                tokio::task::block_in_place(|| controller.proposer_lookahead_at_slot(slot))?,
            )
        }
    };

    let WithStatus {
        value: proposer_lookahead,
        status,
        finalized,
    } = response.ok_or(Error::StateNotFound)?;

    let proposer_lookahead = StateProposerLookaheadResponse::<P>(proposer_lookahead);

    Ok(EthResponse::json_or_ssz(proposer_lookahead, &headers)?
        .execution_optimistic(status.is_optimistic())
        .finalized(finalized)
        .version(chain_config.phase_at_slot::<P>(slot))
        .into_response())
}

/// `GET /eth/v1/beacon/states/{state_id}/builder_pending_withdrawals`
#[instrument(
    skip_all,
    level = "debug",
    name = "http_api::state_builder_pending_withdrawals"
)]
pub async fn state_builder_pending_withdrawals<P: Preset, W: Wait>(
    State(controller): State<ApiController<P, W>>,
    State(anchor_checkpoint_provider): State<AnchorCheckpointProvider<P>>,
    State(chain_config): State<Arc<ChainConfig>>,
    EthPath(state_id): EthPath<StateId>,
    headers: HeaderMap,
) -> Result<Response, Error> {
    let (slot, response) = match state_id {
        StateId::Head | StateId::Genesis | StateId::Finalized | StateId::Justified => {
            let state = state_id::state(&state_id, &controller, &anchor_checkpoint_provider)?;

            let gloas = state.value.post_gloas().ok_or(Error::StatePreGloas)?;

            let response = WithStatus {
                value: gloas.builder_pending_withdrawals().clone(),
                status: state.status,
                finalized: state.finalized,
            };

            (state.value.slot(), Some(response))
        }
        StateId::Slot(slot) => {
            if chain_config.phase_at_slot::<P>(slot) < Phase::Gloas {
                return Err(Error::StatePreGloas);
            }

            (
                slot,
                tokio::task::block_in_place(|| {
                    controller.builder_pending_withdrawals_at_slot(slot)
                })?,
            )
        }
        StateId::Root(state_root) => {
            let slot =
                tokio::task::block_in_place(|| controller.slot_by_state_root_blocking(state_root))?
                    .ok_or(Error::StateNotFound)?
                    .value;

            if chain_config.phase_at_slot::<P>(slot) < Phase::Gloas {
                return Err(Error::StatePreGloas);
            }

            (
                slot,
                tokio::task::block_in_place(|| {
                    controller.builder_pending_withdrawals_at_slot(slot)
                })?,
            )
        }
    };

    let WithStatus {
        value: builder_pending_withdrawals,
        status,
        finalized,
    } = response.ok_or(Error::StateNotFound)?;

    Ok(
        EthResponse::json_or_ssz(&builder_pending_withdrawals, &headers)?
            .execution_optimistic(status.is_optimistic())
            .finalized(finalized)
            .version(chain_config.phase_at_slot::<P>(slot))
            .into_response(),
    )
}

/// `GET /eth/v1/beacon/states/{state_id}/builder_pending_payments`
#[instrument(
    skip_all,
    level = "debug",
    name = "http_api::state_builder_pending_payments"
)]
pub async fn state_builder_pending_payments<P: Preset, W: Wait>(
    State(controller): State<ApiController<P, W>>,
    State(anchor_checkpoint_provider): State<AnchorCheckpointProvider<P>>,
    State(chain_config): State<Arc<ChainConfig>>,
    EthPath(state_id): EthPath<StateId>,
    headers: HeaderMap,
) -> Result<Response, Error> {
    let (slot, response) = match state_id {
        StateId::Head | StateId::Genesis | StateId::Finalized | StateId::Justified => {
            let state = state_id::state(&state_id, &controller, &anchor_checkpoint_provider)?;

            let gloas = state.value.post_gloas().ok_or(Error::StatePreGloas)?;

            let response = WithStatus {
                value: gloas.builder_pending_payments().clone(),
                status: state.status,
                finalized: state.finalized,
            };

            (state.value.slot(), Some(response))
        }
        StateId::Slot(slot) => {
            if chain_config.phase_at_slot::<P>(slot) < Phase::Gloas {
                return Err(Error::StatePreGloas);
            }

            (
                slot,
                tokio::task::block_in_place(|| controller.builder_pending_payments_at_slot(slot))?,
            )
        }
        StateId::Root(state_root) => {
            let slot =
                tokio::task::block_in_place(|| controller.slot_by_state_root_blocking(state_root))?
                    .ok_or(Error::StateNotFound)?
                    .value;

            if chain_config.phase_at_slot::<P>(slot) < Phase::Gloas {
                return Err(Error::StatePreGloas);
            }

            (
                slot,
                tokio::task::block_in_place(|| controller.builder_pending_payments_at_slot(slot))?,
            )
        }
    };

    let WithStatus {
        value: builder_pending_payments,
        status,
        finalized,
    } = response.ok_or(Error::StateNotFound)?;

    Ok(
        EthResponse::json_or_ssz(&builder_pending_payments, &headers)?
            .execution_optimistic(status.is_optimistic())
            .finalized(finalized)
            .version(chain_config.phase_at_slot::<P>(slot))
            .into_response(),
    )
}

/// `GET /eth/v1/beacon/states/{state_id}/pending_consolidations`
#[instrument(
    skip_all,
    level = "debug",
    name = "http_api::state_pending_consolidations"
)]
pub async fn state_pending_consolidations<P: Preset, W: Wait>(
    State(controller): State<ApiController<P, W>>,
    State(anchor_checkpoint_provider): State<AnchorCheckpointProvider<P>>,
    State(chain_config): State<Arc<ChainConfig>>,
    EthPath(state_id): EthPath<StateId>,
    headers: HeaderMap,
) -> Result<Response, Error> {
    let (slot, response) = match state_id {
        StateId::Head | StateId::Genesis | StateId::Finalized | StateId::Justified => {
            let state = state_id::state(&state_id, &controller, &anchor_checkpoint_provider)?;

            let electra = state.value.post_electra().ok_or(Error::StatePreElectra)?;

            let response = WithStatus {
                value: electra.pending_consolidations().clone_boxed_mut(),
                status: state.status,
                finalized: state.finalized,
            };

            (state.value.slot(), Some(response))
        }
        StateId::Slot(slot) => {
            if chain_config.phase_at_slot::<P>(slot) < Phase::Electra {
                return Err(Error::StatePreElectra);
            }

            (
                slot,
                tokio::task::block_in_place(|| controller.pending_consolidations_at_slot(slot))?,
            )
        }
        StateId::Root(state_root) => {
            let slot =
                tokio::task::block_in_place(|| controller.slot_by_state_root_blocking(state_root))?
                    .ok_or(Error::StateNotFound)?
                    .value;

            if chain_config.phase_at_slot::<P>(slot) < Phase::Electra {
                return Err(Error::StatePreElectra);
            }

            (
                slot,
                tokio::task::block_in_place(|| controller.pending_consolidations_at_slot(slot))?,
            )
        }
    };

    let WithStatus {
        value: pending_consolidations,
        status,
        finalized,
    } = response.ok_or(Error::StateNotFound)?;

    let pending_consolidations: &dyn SszList<_> = &*pending_consolidations;

    Ok(EthResponse::json_or_ssz(pending_consolidations, &headers)?
        .execution_optimistic(status.is_optimistic())
        .finalized(finalized)
        .version(chain_config.phase_at_slot::<P>(slot))
        .into_response())
}

/// `GET /eth/v1/beacon/states/{state_id}/pending_deposits`
#[instrument(skip_all, level = "debug", name = "http_api::state_pending_deposits")]
pub async fn state_pending_deposits<P: Preset, W: Wait>(
    State(controller): State<ApiController<P, W>>,
    State(anchor_checkpoint_provider): State<AnchorCheckpointProvider<P>>,
    State(chain_config): State<Arc<ChainConfig>>,
    EthPath(state_id): EthPath<StateId>,
    headers: HeaderMap,
) -> Result<Response, Error> {
    let (slot, response) = match state_id {
        StateId::Head | StateId::Genesis | StateId::Finalized | StateId::Justified => {
            let state = state_id::state(&state_id, &controller, &anchor_checkpoint_provider)?;

            let electra = state.value.post_electra().ok_or(Error::StatePreElectra)?;

            let response = WithStatus {
                value: electra.pending_deposits().clone_boxed_mut(),
                status: state.status,
                finalized: state.finalized,
            };

            (state.value.slot(), Some(response))
        }
        StateId::Slot(slot) => {
            if chain_config.phase_at_slot::<P>(slot) < Phase::Electra {
                return Err(Error::StatePreElectra);
            }

            (
                slot,
                tokio::task::block_in_place(|| controller.pending_deposits_at_slot(slot))?,
            )
        }
        StateId::Root(state_root) => {
            let slot =
                tokio::task::block_in_place(|| controller.slot_by_state_root_blocking(state_root))?
                    .ok_or(Error::StateNotFound)?
                    .value;

            if chain_config.phase_at_slot::<P>(slot) < Phase::Electra {
                return Err(Error::StatePreElectra);
            }

            (
                slot,
                tokio::task::block_in_place(|| controller.pending_deposits_at_slot(slot))?,
            )
        }
    };

    let WithStatus {
        value: pending_deposits,
        status,
        finalized,
    } = response.ok_or(Error::StateNotFound)?;

    let pending_deposits: &dyn SszList<_> = &*pending_deposits;

    Ok(EthResponse::json_or_ssz(pending_deposits, &headers)?
        .execution_optimistic(status.is_optimistic())
        .finalized(finalized)
        .version(chain_config.phase_at_slot::<P>(slot))
        .into_response())
}

/// `GET /eth/v1/beacon/states/{state_id}/pending_partial_withdrawals`
#[instrument(
    skip_all,
    level = "debug",
    name = "http_api::state_pending_partial_withdrawals"
)]
pub async fn state_pending_partial_withdrawals<P: Preset, W: Wait>(
    State(controller): State<ApiController<P, W>>,
    State(anchor_checkpoint_provider): State<AnchorCheckpointProvider<P>>,
    State(chain_config): State<Arc<ChainConfig>>,
    EthPath(state_id): EthPath<StateId>,
    headers: HeaderMap,
) -> Result<Response, Error> {
    let (slot, response) = match state_id {
        StateId::Head | StateId::Genesis | StateId::Finalized | StateId::Justified => {
            let state = state_id::state(&state_id, &controller, &anchor_checkpoint_provider)?;

            let electra = state.value.post_electra().ok_or(Error::StatePreElectra)?;

            let response = WithStatus {
                value: electra.pending_partial_withdrawals().clone_boxed_mut(),
                status: state.status,
                finalized: state.finalized,
            };

            (state.value.slot(), Some(response))
        }
        StateId::Slot(slot) => {
            if chain_config.phase_at_slot::<P>(slot) < Phase::Electra {
                return Err(Error::StatePreElectra);
            }

            (
                slot,
                tokio::task::block_in_place(|| {
                    controller.pending_partial_withdrawals_at_slot(slot)
                })?,
            )
        }
        StateId::Root(state_root) => {
            let slot =
                tokio::task::block_in_place(|| controller.slot_by_state_root_blocking(state_root))?
                    .ok_or(Error::StateNotFound)?
                    .value;

            if chain_config.phase_at_slot::<P>(slot) < Phase::Electra {
                return Err(Error::StatePreElectra);
            }

            (
                slot,
                tokio::task::block_in_place(|| {
                    controller.pending_partial_withdrawals_at_slot(slot)
                })?,
            )
        }
    };

    let WithStatus {
        value: pending_partial_withdrawals,
        status,
        finalized,
    } = response.ok_or(Error::StateNotFound)?;

    let pending_partial_withdrawals: &dyn SszList<_> = &*pending_partial_withdrawals;

    Ok(
        EthResponse::json_or_ssz(pending_partial_withdrawals, &headers)?
            .execution_optimistic(status.is_optimistic())
            .finalized(finalized)
            .version(chain_config.phase_at_slot::<P>(slot))
            .into_response(),
    )
}

/// `GET /eth/v1/beacon/states/{state_id}/ptc`
#[instrument(skip_all, level = "debug", name = "http_api::state_ptc")]
pub async fn state_ptc<P: Preset, W: Wait>(
    State(controller): State<ApiController<P, W>>,
    State(anchor_checkpoint_provider): State<AnchorCheckpointProvider<P>>,
    EthPath(state_id): EthPath<StateId>,
    EthQuery(query): EthQuery<StatePtcQuery>,
    headers: HeaderMap,
) -> Result<EthResponse<StatePtcResponse<P>, (), JsonOrSsz>, Error> {
    let chain_config = controller.chain_config();

    let (state_slot, state) = match state_id {
        StateId::Head | StateId::Genesis | StateId::Finalized | StateId::Justified => {
            let state = state_id::state(&state_id, &controller, &anchor_checkpoint_provider)?;

            (state.value.slot(), Some(state))
        }
        StateId::Slot(slot) => (slot, None),
        StateId::Root(state_root) => {
            let slot =
                tokio::task::block_in_place(|| controller.slot_by_state_root_blocking(state_root))?
                    .ok_or(Error::StateNotFound)?
                    .value;

            (slot, None)
        }
    };

    if chain_config.phase_at_slot::<P>(state_slot) < Phase::Gloas {
        return Err(Error::StatePreGloas);
    }

    let slot = query.slot.unwrap_or(state_slot);

    accessors::ptc_window_index::<P>(
        chain_config,
        misc::compute_epoch_at_slot::<P>(state_slot),
        slot,
    )
    .map_err(Error::InvalidSlot)?;

    let WithStatus {
        value: validators,
        status,
        finalized,
    } = match state {
        Some(state) => {
            let validators = accessors::get_ptc(chain_config, &state.value, slot)?;

            state.map(|_| validators)
        }
        None => tokio::task::block_in_place(|| controller.ptc_at_slot(state_slot, slot))?
            .ok_or(Error::StateNotFound)?,
    };

    Ok(
        EthResponse::json_or_ssz(StatePtcResponse::<P> { slot, validators }, &headers)?
            .execution_optimistic(status.is_optimistic())
            .finalized(finalized),
    )
}

/// `GET /eth/v1/beacon/states/{state_id}/randao`
#[instrument(skip_all, level = "debug", name = "http_api::state_randao")]
pub async fn state_randao<P: Preset, W: Wait>(
    State(controller): State<ApiController<P, W>>,
    State(anchor_checkpoint_provider): State<AnchorCheckpointProvider<P>>,
    EthPath(state_id): EthPath<StateId>,
    EthQuery(query): EthQuery<StateRandaoQuery>,
) -> Result<EthResponse<StateRandaoResponse>, Error> {
    let (slot, state) = match state_id {
        StateId::Head | StateId::Genesis | StateId::Finalized | StateId::Justified => {
            let state = state_id::state(&state_id, &controller, &anchor_checkpoint_provider)?;

            (state.value.slot(), Some(state))
        }
        StateId::Slot(slot) => (slot, None),
        StateId::Root(state_root) => {
            let slot =
                tokio::task::block_in_place(|| controller.slot_by_state_root_blocking(state_root))?
                    .ok_or(Error::StateNotFound)?
                    .value;

            (slot, None)
        }
    };

    // `state.randao_mixes` only holds mixes for epochs in
    // `(state_epoch - EPOCHS_PER_HISTORICAL_VECTOR, state_epoch]`.
    // Mixes for future epochs are not known yet.
    let state_epoch = misc::compute_epoch_at_slot::<P>(slot);
    let epoch = query.epoch.unwrap_or(state_epoch);

    if epoch > state_epoch || state_epoch.saturating_sub(epoch) >= P::EpochsPerHistoricalVector::U64
    {
        return Err(Error::EpochOutOfRangeForStateRandao);
    }

    let WithStatus {
        value: randao,
        status,
        finalized,
    } = match state {
        Some(state) => state.map(|state| accessors::get_randao_mix(&*state, epoch)),
        None => tokio::task::block_in_place(|| controller.randao_mix_at_slot(slot, epoch))?
            .ok_or(Error::StateNotFound)?,
    };

    let response = StateRandaoResponse { randao };

    Ok(EthResponse::json(response)
        .execution_optimistic(status.is_optimistic())
        .finalized(finalized))
}

// TODO(Grandine Team): Always returning the header of a single block appears to be incorrect.
//                      The shape of the response (an array) and the wording of [the specification]
//                      imply the endpoint should return headers for all matching blocks, not just the
//                      canonical one. [Lighthouse] and [Nimbus] also return only canonical headers,
//                      but the other 3 clients can return multiple.
//
//                      [the specification]: https://ethereum.github.io/beacon-APIs/#/Beacon/getBlockHeaders
//                      [Lighthouse]:        https://github.com/sigp/lighthouse/blob/441fc1691b69f9edc4bbdc6665f3efab16265c9b/beacon_node/http_api/src/lib.rs#L1129-L1136
//                      [Nimbus]:            https://github.com/status-im/nimbus-eth2/blob/d19ffcaa0d9505d81a83d7be0049154cae871c7b/beacon_chain/rpc/rest_beacon_api.nim#L781-L822
/// `GET /eth/v1/beacon/headers`
#[instrument(skip_all, level = "debug", name = "http_api::block_headers")]
pub async fn block_headers<P: Preset, W: Wait>(
    State(controller): State<ApiController<P, W>>,
    EthQuery(query): EthQuery<BlockHeadersQuery>,
) -> Result<EthResponse<[BlockHeadersResponse; 1]>, Error> {
    let opt_block_by_slot = |slot| -> Result<_> {
        if let Some(root) = controller.block_root_by_slot(slot)?
            && let Some(with_status) = controller.stored_block_by_root(root)?
        {
            return Ok(Some((root, with_status)));
        }

        Ok(None)
    };

    let block_result = match query {
        // Default to blocks at the same slot as the head rather than the head directly.
        // [The specification] refers to the "head slot" and "blocks" (plural).
        // Lighthouse looks up the head directly, but the other 4 implementations use its slot.
        // This currently makes no difference because we never return multiple headers.
        //
        // [The specification]: https://ethereum.github.io/beacon-APIs/#/Beacon/getBlockHeaders
        BlockHeadersQuery {
            slot: None,
            parent_root: None,
        } => opt_block_by_slot(controller.head_slot())?,
        BlockHeadersQuery {
            slot: Some(slot),
            parent_root: None,
        } => opt_block_by_slot(slot)?,
        BlockHeadersQuery {
            slot: None,
            parent_root: Some(parent_root),
        } => {
            // The child may be separated from its parent by empty slots,
            // so look for the first canonical block after the parent.
            // Use one snapshot so both lookups see the same store.
            let snapshot = controller.snapshot();

            let child = snapshot
                .stored_block_by_root(parent_root)?
                .map(|parent_block| {
                    snapshot.canonical_block_after_slot(parent_block.value.message().slot())
                })
                .transpose()?
                .flatten()
                .map(|with_status| {
                    let root = with_status.value.root;
                    (
                        root,
                        with_status.map(|block_with_root| block_with_root.block),
                    )
                });

            child
                .filter(|(_, with_status)| with_status.value.message().parent_root() == parent_root)
        }
        BlockHeadersQuery {
            slot: Some(slot),
            parent_root: Some(parent_root),
        } => opt_block_by_slot(slot)?
            .filter(|(_, with_status)| with_status.value.message().parent_root() == parent_root),
    };

    let (root, with_status) = block_result.ok_or(Error::BlockNotFound)?;

    let WithStatus {
        value: block,
        status,
        finalized,
    } = with_status;

    let response = BlockHeadersResponse {
        root,
        canonical: true,
        header: block.to_header(),
    };

    Ok(EthResponse::json([response])
        .execution_optimistic(status.is_optimistic())
        .finalized(finalized))
}

/// `GET /eth/v1/beacon/headers/{block_id}`
#[instrument(skip_all, level = "debug", name = "http_api::block_id_headers")]
pub async fn block_id_headers<P: Preset, W: Wait>(
    State(controller): State<ApiController<P, W>>,
    State(anchor_checkpoint_provider): State<AnchorCheckpointProvider<P>>,
    EthPath(block_id): EthPath<BlockId>,
) -> Result<EthResponse<BlockHeadersResponse>, Error> {
    let root = block_id::block_root(block_id, &controller, &anchor_checkpoint_provider)?.value;

    let WithStatus {
        value: block,
        status,
        finalized,
    } = controller
        .stored_block_by_root(root)?
        .ok_or(Error::BlockNotFound)?;

    let response = BlockHeadersResponse {
        root,
        // TODO(Grandine Team): The block may be non-canonical if `block_id` is `BlockId::Root(_)`.
        canonical: true,
        header: block.to_header(),
    };

    Ok(EthResponse::json(response)
        .execution_optimistic(status.is_optimistic())
        .finalized(finalized))
}

/// `GET /eth/v2/beacon/blocks/{block_id}`
#[instrument(skip_all, level = "debug", name = "http_api::block")]
pub async fn block<P: Preset, W: Wait>(
    State(controller): State<ApiController<P, W>>,
    State(anchor_checkpoint_provider): State<AnchorCheckpointProvider<P>>,
    EthPath(block_id): EthPath<BlockId>,
    headers: HeaderMap,
) -> Result<EthResponse<Arc<SignedBeaconBlock<P>>, (), JsonOrSsz>, Error> {
    let WithStatus {
        value: block,
        status,
        finalized,
    } = block_id::block(block_id, &controller, &anchor_checkpoint_provider).await?;

    let version = block.phase();

    Ok(EthResponse::json_or_ssz(block, &headers)?
        .execution_optimistic(status.is_optimistic())
        .finalized(finalized)
        .version(version))
}

/// `GET /eth/v1/beacon/blocks/{block_id}/root`
#[instrument(skip_all, level = "debug", name = "http_api::block_root")]
pub async fn block_root<P: Preset, W: Wait>(
    State(controller): State<ApiController<P, W>>,
    State(anchor_checkpoint_provider): State<AnchorCheckpointProvider<P>>,
    EthPath(block_id): EthPath<BlockId>,
) -> Result<EthResponse<RootResponse>, Error> {
    let WithStatus {
        value: root,
        status,
        finalized,
    } = block_id::block_root(block_id, &controller, &anchor_checkpoint_provider)?;

    Ok(EthResponse::json(RootResponse { root })
        .execution_optimistic(status.is_optimistic())
        .finalized(finalized))
}

/// `GET /eth/v1/beacon/blocks/{block_id}/attestations`
#[instrument(skip_all, level = "debug", name = "http_api::block_attestations")]
pub async fn block_attestations<P: Preset, W: Wait>(
    State(controller): State<ApiController<P, W>>,
    State(anchor_checkpoint_provider): State<AnchorCheckpointProvider<P>>,
    EthPath(block_id): EthPath<BlockId>,
) -> Result<Response, Error> {
    let WithStatus {
        value: block,
        status,
        finalized,
    } = block_id::stored_block(block_id, &controller, &anchor_checkpoint_provider)?;

    let attestations = block.message().body().combined_attestations().collect_vec();

    attestations
        .pipe(EthResponse::json)
        .execution_optimistic(status.is_optimistic())
        .finalized(finalized)
        .into_response()
        .pipe(Ok)
}

/// `GET /eth/v2/beacon/blocks/{block_id}/attestations`
#[instrument(skip_all, level = "debug", name = "http_api::block_attestations_v2")]
pub async fn block_attestations_v2<P: Preset, W: Wait>(
    State(controller): State<ApiController<P, W>>,
    State(anchor_checkpoint_provider): State<AnchorCheckpointProvider<P>>,
    EthPath(block_id): EthPath<BlockId>,
) -> Result<Response, Error> {
    let WithStatus {
        value: block,
        status,
        finalized,
    } = block_id::stored_block(block_id, &controller, &anchor_checkpoint_provider)?;

    let attestations = block.message().body().combined_attestations().collect_vec();

    attestations
        .pipe(EthResponse::json)
        .execution_optimistic(status.is_optimistic())
        .finalized(finalized)
        .version(block.phase())
        .into_response()
        .pipe(Ok)
}

/// `GET /eth/v1/beacon/blinded_blocks/{block_id}`
#[instrument(skip_all, level = "debug", name = "http_api::blinded_block")]
pub async fn blinded_block<P: Preset, W: Wait>(
    State(controller): State<ApiController<P, W>>,
    State(anchor_checkpoint_provider): State<AnchorCheckpointProvider<P>>,
    EthPath(block_id): EthPath<BlockId>,
    headers: HeaderMap,
) -> Result<Response, Error> {
    let WithStatus {
        value: block,
        status,
        finalized,
    } = block_id::stored_block(block_id, &controller, &anchor_checkpoint_provider)?;

    let signed_blinded_block = match block {
        // Blocks before Bellatrix have no execution payload, so their blinded form is the same.
        StoredBlock::Full(block) if block.phase() < Phase::Bellatrix => {
            let version = block.phase();

            return Ok(EthResponse::json_or_ssz(block, &headers)?
                .execution_optimistic(status.is_optimistic())
                .finalized(finalized)
                .version(version)
                .into_response());
        }
        StoredBlock::Full(block) => Arc::unwrap_or_clone(block)
            .try_into()
            .map_err(Error::BlockNotBlindable)?,
        StoredBlock::Blinded(block) => Arc::unwrap_or_clone(block),
    };

    let version = signed_blinded_block.phase();

    Ok(EthResponse::json_or_ssz(signed_blinded_block, &headers)?
        .execution_optimistic(status.is_optimistic())
        .finalized(finalized)
        .version(version)
        .into_response())
}

/// `GET /eth/v1/beacon/blob_sidecars/{block_id}`
#[expect(clippy::type_complexity)]
#[instrument(skip_all, level = "debug", name = "http_api::blob_sidecars")]
pub async fn blob_sidecars<P: Preset, W: Wait>(
    State(controller): State<ApiController<P, W>>,
    State(metrics): State<Option<Arc<Metrics>>>,
    State(anchor_checkpoint_provider): State<AnchorCheckpointProvider<P>>,
    State(dedicated_executor): State<Arc<DedicatedExecutor>>,
    EthPath(block_id): EthPath<BlockId>,
    EthQuery(query): EthQuery<BlobSidecarsQuery>,
    headers: HeaderMap,
) -> Result<EthResponse<DynamicList<Arc<BlobSidecar<P>>>, (), JsonOrSsz>, Error> {
    let WithStatus {
        value: block,
        status,
        finalized,
    } = block_id::block(block_id, &controller, &anchor_checkpoint_provider).await?;

    let version = block.phase();
    let block_root = block.message().hash_tree_root();
    let epoch = misc::compute_epoch_at_slot::<P>(block.message().slot());
    let max_blobs_per_block = controller.chain_config().max_blobs_per_block(epoch);

    let indices = if query.indices.is_empty() {
        (0..max_blobs_per_block).collect()
    } else {
        query.indices
    };

    let blob_identifiers = indices
        .into_iter()
        .map(|index| {
            ensure!(index < max_blobs_per_block, Error::InvalidBlobIndex(index));
            Ok(BlobIdentifier { block_root, index })
        })
        .collect::<Result<Vec<_>>>()?;

    let blob_sidecars = if version.is_peerdas_activated() {
        let Some(kzg_commitments) = block
            .message()
            .body()
            .with_blob_kzg_commitments()
            .map(BlockBodyWithBlobKzgCommitments::blob_kzg_commitments)
        else {
            return Ok(EthResponse::json_or_ssz(DynamicList::empty(), &headers)?
                .execution_optimistic(status.is_optimistic())
                .finalized(finalized));
        };

        let blobs = construct_blobs_from_data_column_sidecars(
            controller.clone_arc(),
            block.clone_arc(),
            block_root,
            metrics.as_ref(),
            dedicated_executor,
        )
        .await?;

        let (blobs, kzg_commitments): (Vec<Blob<P>>, Vec<KzgCommitment>) =
            izip!(0.., blobs, kzg_commitments)
                .filter_map(|(index, blob, kzg_commitment)| {
                    blob_identifiers
                        .contains(&BlobIdentifier { block_root, index })
                        .then_some((blob, kzg_commitment))
                })
                .unzip();

        construct_blob_sidecars_from_blobs_and_commitments(
            controller.clone_arc(),
            &block,
            blobs,
            kzg_commitments,
        )?
    } else {
        controller.blob_sidecars_by_ids(blob_identifiers)?
    };

    let blob_sidecars = DynamicList::from_vec(
        blob_sidecars,
        usize::try_from(max_blobs_per_block).map_err(AnyhowError::new)?,
    )
    .map_err(AnyhowError::new)?;

    Ok(EthResponse::json_or_ssz(blob_sidecars, &headers)?
        .execution_optimistic(status.is_optimistic())
        .finalized(finalized)
        .version(version))
}

/// `GET /eth/v1/beacon/execution_payload_envelopes/{block_id}`
#[instrument(
    skip_all,
    level = "debug",
    name = "http_api::execution_payload_envelope"
)]
pub async fn execution_payload_envelope<P: Preset, W: Wait>(
    State(controller): State<ApiController<P, W>>,
    State(anchor_checkpoint_provider): State<AnchorCheckpointProvider<P>>,
    EthPath(block_id): EthPath<BlockId>,
    headers: HeaderMap,
) -> Result<EthResponse<Arc<SignedExecutionPayloadEnvelope<P>>, (), JsonOrSsz>, Error> {
    let WithStatus {
        value: block,
        status,
        finalized,
    } = block_id::stored_block(block_id, &controller, &anchor_checkpoint_provider)?;

    let version = block.phase();

    if version < Phase::Gloas {
        return Err(Error::BlockPreGloas);
    }

    let root = block.message().hash_tree_root();

    let envelope = controller
        .envelope_by_root(root)
        .await?
        .ok_or(Error::ExecutionPayloadEnvelopeNotFound)?;

    Ok(EthResponse::json_or_ssz(envelope, &headers)?
        .execution_optimistic(status.is_optimistic())
        .finalized(finalized)
        .version(version))
}

/// `GET /eth/v1/beacon/blobs/{block_id}`
#[instrument(skip_all, level = "debug", name = "http_api::blobs")]
pub async fn blobs<P: Preset, W: Wait>(
    State(controller): State<ApiController<P, W>>,
    State(metrics): State<Option<Arc<Metrics>>>,
    State(anchor_checkpoint_provider): State<AnchorCheckpointProvider<P>>,
    State(dedicated_executor): State<Arc<DedicatedExecutor>>,
    EthPath(block_id): EthPath<BlockId>,
    EthQuery(query): EthQuery<BlobsQuery>,
    headers: HeaderMap,
) -> Result<EthResponse<DynamicList<Blob<P>>, (), JsonOrSsz>, Error> {
    let WithStatus {
        value: block,
        status,
        finalized,
    } = block_id::block(block_id, &controller, &anchor_checkpoint_provider).await?;

    let version = block.phase();
    let block_root = block.message().hash_tree_root();
    let epoch = misc::compute_epoch_at_slot::<P>(block.message().slot());
    let max_blobs_per_block = controller.chain_config().max_blobs_per_block(epoch);

    let requested_indices = if query.versioned_hashes.is_empty() {
        None
    } else {
        let Some(kzg_commitments) = block
            .message()
            .body()
            .with_blob_kzg_commitments()
            .map(BlockBodyWithBlobKzgCommitments::blob_kzg_commitments)
        else {
            return Ok(EthResponse::json_or_ssz(DynamicList::empty(), &headers)?
                .execution_optimistic(status.is_optimistic())
                .finalized(finalized));
        };

        let block_versioned_hashes = kzg_commitments
            .iter()
            .copied()
            .map(misc::kzg_commitment_to_versioned_hash)
            .collect::<Vec<_>>();

        let mut indices = BTreeSet::new();

        for versioned_hash in query.versioned_hashes {
            let index = block_versioned_hashes
                .iter()
                .position(|block_versioned_hash| *block_versioned_hash == versioned_hash)
                .ok_or(Error::VersionedHashNotInBlock { versioned_hash })?;

            indices.insert(u64::try_from(index).expect("position should fit in u64"));
        }

        Some(indices)
    };

    let blobs = if version.is_peerdas_activated() {
        let blobs = construct_blobs_from_data_column_sidecars(
            controller.clone_arc(),
            block,
            block_root,
            metrics.as_ref(),
            dedicated_executor,
        )
        .await?;

        if let Some(indices) = requested_indices {
            blobs
                .into_iter()
                .zip(0..)
                .filter_map(|(blob, index)| indices.contains(&index).then_some(blob))
                .collect::<Vec<_>>()
        } else {
            blobs
        }
    } else {
        let blob_identifiers = requested_indices
            .unwrap_or_else(|| (0..max_blobs_per_block).collect())
            .into_iter()
            .map(|index| BlobIdentifier { block_root, index })
            .collect::<Vec<_>>();

        controller
            .blob_sidecars_by_ids(blob_identifiers)?
            .into_iter()
            .map(|blob_sidecar| blob_sidecar.blob.clone())
            .collect()
    };

    let blobs = DynamicList::from_vec(
        blobs,
        usize::try_from(max_blobs_per_block).map_err(AnyhowError::new)?,
    )
    .map_err(AnyhowError::new)?;

    Ok(EthResponse::json_or_ssz(blobs, &headers)?
        .execution_optimistic(status.is_optimistic())
        .finalized(finalized))
}

/// `POST /eth/v1/beacon/blocks`
#[instrument(
    skip_all,
    level = "debug",
    name = "http_api::publish_block",
    fields(slot = %signed_api_block.slot())
)]
pub async fn publish_block<P: Preset, W: Wait>(
    State(controller): State<ApiController<P, W>>,
    State(event_channels): State<Arc<EventChannels<P>>>,
    State(metrics): State<Option<Arc<Metrics>>>,
    State(api_to_p2p_tx): State<UnboundedSender<ApiToP2p<P>>>,
    State(dedicated_executor): State<Arc<DedicatedExecutor>>,
    EthJsonOrSszWithOptionalPhase(signed_api_block, _): EthJsonOrSszWithOptionalPhase<
        Box<SignedAPIBlock<P>>,
        SignedAPIBlockPhaseDeserializer<P>,
    >,
) -> Result<StatusCode, Error> {
    let (signed_beacon_block, proofs, blobs) = signed_api_block.split();

    if signed_beacon_block.phase() == Phase::Fulu {
        let signed_beacon_block = Arc::new(signed_beacon_block);

        let data_column_sidecars = construct_data_column_sidecars_from_blobs(
            controller.clone_arc(),
            signed_beacon_block.clone_arc(),
            blobs,
            proofs,
            metrics,
            dedicated_executor,
        )
        .await?;

        // this is a temporary measure until `/eth/v1/beacon/blocks` is removed as it is no longer
        // possible to deserialize `SignedApiBlock` without phase header correctly as the contents
        // are identical between Electra and Fulu
        let signed_beacon_block = Arc::unwrap_or_clone(signed_beacon_block).upgrade();

        publish_signed_block_with_data_column_sidecar(
            Arc::new(signed_beacon_block),
            data_column_sidecars,
            controller,
            event_channels,
            api_to_p2p_tx,
        )
        .await
    } else {
        let blob_sidecars = misc::construct_blob_sidecars(
            &signed_beacon_block,
            blobs.unwrap_or_default().into_iter(),
            proofs.unwrap_or_else(KzgProofs::empty_deneb).into_iter(),
        )?;

        publish_signed_block(
            Arc::new(signed_beacon_block),
            blob_sidecars,
            controller,
            event_channels,
            api_to_p2p_tx,
        )
        .await
    }
}

/// `POST /eth/v1/beacon/blinded_blocks`
#[instrument(
    skip_all,
    level = "debug",
    name = "http_api::publish_blinded_block",
    fields(slot = %signed_blinded_block.message().slot())
)]
pub async fn publish_blinded_block<P: Preset, W: Wait>(
    State(block_producer): State<Arc<BlockProducer<P, W>>>,
    State(controller): State<ApiController<P, W>>,
    State(event_channels): State<Arc<EventChannels<P>>>,
    State(metrics): State<Option<Arc<Metrics>>>,
    State(api_to_p2p_tx): State<UnboundedSender<ApiToP2p<P>>>,
    State(dedicated_executor): State<Arc<DedicatedExecutor>>,
    EthJsonOrSszWithOptionalPhase(signed_blinded_block, _): EthJsonOrSszWithOptionalPhase<
        Box<SignedBlindedBeaconBlock<P>>,
        SignedBlindedBeaconPhaseDeserializer<P>,
    >,
) -> Result<StatusCode, Error> {
    let publication = block_producer
        .publish_signed_blinded_block(&signed_blinded_block)
        .await
        .ok_or(Error::ExecutionPayloadNotAvailable)?;

    let execution_payload = match publication {
        BlindedBlockPublication::Payload(execution_payload) => *execution_payload,
        BlindedBlockPublication::PublishedByBuilder => return Ok(StatusCode::OK),
    };

    let WithBlobsAndMev {
        value: execution_payload,
        proofs,
        blobs,
        ..
    } = execution_payload.result;

    let (message, signature) = signed_blinded_block.split();
    let signed_beacon_block = message
        .with_execution_payload(execution_payload)
        .map_err(AnyhowError::new)?
        .with_signature(signature)
        .pipe(Arc::new);

    if signed_beacon_block.phase() == Phase::Fulu {
        let data_column_sidecars = construct_data_column_sidecars_from_blobs(
            controller.clone_arc(),
            signed_beacon_block.clone_arc(),
            blobs,
            proofs,
            metrics,
            dedicated_executor,
        )
        .await?;

        publish_signed_block_with_data_column_sidecar(
            signed_beacon_block,
            data_column_sidecars,
            controller,
            event_channels,
            api_to_p2p_tx,
        )
        .await
    } else {
        let blob_sidecars = misc::construct_blob_sidecars(
            &signed_beacon_block,
            blobs.unwrap_or_default().into_iter(),
            proofs.unwrap_or_else(KzgProofs::empty_deneb).into_iter(),
        )?;

        publish_signed_block(
            signed_beacon_block,
            blob_sidecars,
            controller,
            event_channels,
            api_to_p2p_tx,
        )
        .await
    }
}

// SSZ bodies decode regardless of phase.
fn ensure_post_gloas_request(headers: &HeaderMap) -> Result<(), Error> {
    let phase = http_api_utils::extract_phase_from_headers(headers)?;

    if phase < Phase::Gloas {
        return Err(Error::InvalidPhase {
            expected: Phase::Gloas,
            got: phase,
        });
    }

    Ok(())
}

fn builder_url_from_headers(headers: &HeaderMap) -> Option<BuilderUrl> {
    let header_value = headers.get(ETH_BUILDER_URL)?;

    let builder_url = header_value
        .to_str()
        .ok()
        .and_then(|url| BuilderUrl::try_from(url).ok());

    if builder_url.is_none() {
        warn_with_peers!("ignoring malformed {ETH_BUILDER_URL} header");
    }

    builder_url
}

/// `POST /eth/v2/beacon/blinded_blocks`
#[expect(clippy::too_many_arguments)]
#[instrument(
    skip_all,
    level = "debug",
    name = "http_api::publish_blinded_block_v2",
    fields(slot = %signed_blinded_block.message().slot())
)]
pub async fn publish_blinded_block_v2<P: Preset, W: Wait>(
    State(block_producer): State<Arc<BlockProducer<P, W>>>,
    State(controller): State<ApiController<P, W>>,
    State(event_channels): State<Arc<EventChannels<P>>>,
    State(metrics): State<Option<Arc<Metrics>>>,
    State(api_to_p2p_tx): State<UnboundedSender<ApiToP2p<P>>>,
    State(dedicated_executor): State<Arc<DedicatedExecutor>>,
    EthQuery(query): EthQuery<PublishBlockQuery>,
    EthJsonOrSsz(signed_blinded_block, _): EthJsonOrSsz<
        Box<SignedBlindedBeaconBlock<P>>,
        SignedBlindedBeaconPhaseDeserializer<P>,
    >,
) -> Result<StatusCode, Error> {
    let publication = block_producer
        .publish_signed_blinded_block(&signed_blinded_block)
        .await
        .ok_or(Error::ExecutionPayloadNotAvailable)?;

    let execution_payload = match publication {
        BlindedBlockPublication::Payload(execution_payload) => *execution_payload,
        BlindedBlockPublication::PublishedByBuilder => return Ok(StatusCode::OK),
    };

    let WithBlobsAndMev {
        value: execution_payload,
        proofs,
        blobs,
        ..
    } = execution_payload.result;

    let (message, signature) = signed_blinded_block.split();

    let signed_beacon_block = message
        .with_execution_payload(execution_payload)
        .map_err(AnyhowError::new)?
        .with_signature(signature)
        .pipe(Arc::new);

    let broadcast_validation = query.broadcast_validation.unwrap_or_default();

    if signed_beacon_block.phase() == Phase::Fulu {
        let data_column_sidecars = construct_data_column_sidecars_from_blobs(
            controller.clone_arc(),
            signed_beacon_block.clone_arc(),
            blobs,
            proofs,
            metrics,
            dedicated_executor,
        )
        .await?;

        publish_signed_block_v2_with_data_column_sidecar(
            signed_beacon_block,
            data_column_sidecars,
            broadcast_validation,
            controller,
            event_channels,
            api_to_p2p_tx,
        )
        .await
    } else {
        let blob_sidecars = misc::construct_blob_sidecars(
            &signed_beacon_block,
            blobs.unwrap_or_default().into_iter(),
            proofs.unwrap_or_else(KzgProofs::empty_deneb).into_iter(),
        )?;

        publish_signed_block_v2(
            signed_beacon_block,
            blob_sidecars,
            broadcast_validation,
            controller,
            event_channels,
            api_to_p2p_tx,
        )
        .await
    }
}

/// `POST /eth/v2/beacon/blocks`
#[expect(clippy::too_many_arguments)]
#[instrument(
    skip_all,
    level = "debug",
    name = "http_api::publish_block_v2",
    fields(slot = %signed_api_block.slot())
)]
pub async fn publish_block_v2<P: Preset, W: Wait>(
    State(controller): State<ApiController<P, W>>,
    State(event_channels): State<Arc<EventChannels<P>>>,
    State(metrics): State<Option<Arc<Metrics>>>,
    State(api_to_p2p_tx): State<UnboundedSender<ApiToP2p<P>>>,
    State(dedicated_executor): State<Arc<DedicatedExecutor>>,
    State(payload_builder_api): State<Arc<PayloadBuilderApi>>,
    EthQuery(query): EthQuery<PublishBlockQuery>,
    headers: HeaderMap,
    EthJsonOrSsz(signed_api_block, _): EthJsonOrSsz<
        Box<SignedAPIBlock<P>>,
        SignedAPIBlockPhaseDeserializer<P>,
    >,
) -> Result<StatusCode, Error> {
    let (signed_beacon_block, proofs, blobs) = signed_api_block.split();
    let slot = signed_beacon_block.to_header().message.slot;
    let phase = controller.chain_config().phase_at_slot::<P>(slot);
    let signed_beacon_block = Arc::new(signed_beacon_block);

    if let Some(signed_payload_bid) = signed_beacon_block
        .message()
        .body()
        .with_payload_bid()
        .map(BlockBodyWithPayloadBid::signed_execution_payload_bid)
    {
        // Only publish signed beacon block for post-Gloas
        let status_code = publish_signed_block_v2(
            signed_beacon_block.clone_arc(),
            vec![],
            query.broadcast_validation.unwrap_or_default(),
            controller,
            event_channels,
            api_to_p2p_tx,
        )
        .await?;

        if let Some(builder_url) = builder_url_from_headers(&headers)
            && signed_payload_bid.message.builder_index != BUILDER_INDEX_SELF_BUILD
        {
            tokio::spawn(async move {
                if let Err(error) = payload_builder_api
                    .submit_signed_beacon_block(&builder_url, &signed_beacon_block)
                    .await
                {
                    warn_with_peers!("failed to forward block to builder {builder_url}: {error:?}");
                }
            });
        }

        Ok(status_code)
    } else if phase.is_peerdas_activated() {
        let data_column_sidecars = construct_data_column_sidecars_from_blobs(
            controller.clone_arc(),
            signed_beacon_block.clone_arc(),
            blobs,
            proofs,
            metrics,
            dedicated_executor,
        )
        .await?;

        publish_signed_block_v2_with_data_column_sidecar(
            signed_beacon_block,
            data_column_sidecars,
            query.broadcast_validation.unwrap_or_default(),
            controller,
            event_channels,
            api_to_p2p_tx,
        )
        .await
    } else {
        let blob_sidecars = misc::construct_blob_sidecars(
            &signed_beacon_block,
            blobs.unwrap_or_default().into_iter(),
            proofs.unwrap_or_else(KzgProofs::empty_deneb).into_iter(),
        )?;

        publish_signed_block_v2(
            signed_beacon_block,
            blob_sidecars,
            query.broadcast_validation.unwrap_or_default(),
            controller,
            event_channels,
            api_to_p2p_tx,
        )
        .await
    }
}

/// `POST /eth/v1/beacon/execution_payload_bids`
pub async fn publish_execution_payload_bid<P: Preset, W: Wait>(
    State(controller): State<ApiController<P, W>>,
    State(api_to_p2p_tx): State<UnboundedSender<ApiToP2p<P>>>,
    EthJsonOrSsz(signed_payload_bid, _): EthJsonOrSsz<
        Arc<SignedExecutionPayloadBid<P>>,
        SignedExecutionPayloadBidPhaseDeserializer<P>,
    >,
) -> Result<StatusCode, Error> {
    let (sender, receiver) = futures::channel::oneshot::channel();

    controller.on_api_execution_payload_bid(signed_payload_bid.clone_arc(), sender);

    let result = receiver.await?;

    match result {
        Ok(ValidationOutcomeWithReason::Accept) => {
            ApiToP2p::PublishPayloadBid(signed_payload_bid).send(&api_to_p2p_tx);
            Ok(StatusCode::OK)
        }
        Ok(ValidationOutcomeWithReason::Ignore(_)) => Ok(StatusCode::OK),
        Ok(ValidationOutcomeWithReason::Unusable(reason)) => {
            Err(Error::InvalidPayloadBid(anyhow!(reason)))
        }
        Err(error) => Err(Error::InvalidPayloadBid(error)),
    }
}

/// `POST /eth/v1/beacon/execution_payload_envelopes`
#[expect(clippy::too_many_arguments)]
#[instrument(
    skip_all,
    level = "debug",
    name = "http_api::publish_execution_payload_envelope"
)]
pub async fn publish_execution_payload_envelope<P: Preset, W: Wait>(
    State(controller): State<ApiController<P, W>>,
    State(block_producer): State<Arc<BlockProducer<P, W>>>,
    State(api_to_p2p_tx): State<UnboundedSender<ApiToP2p<P>>>,
    State(metrics): State<Option<Arc<Metrics>>>,
    State(dedicated_executor): State<Arc<DedicatedExecutor>>,
    EthQuery(query): EthQuery<PublishBlockQuery>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<StatusCode, Error> {
    let SignedExecutionPayloadEnvelopeContents {
        signed_execution_payload_envelope,
        kzg_proofs,
        blobs,
    } = resolve_execution_payload_envelope_contents(&block_producer, &headers, body).await?;

    let signed_envelope = Arc::new(signed_execution_payload_envelope);

    if !blobs.is_empty() {
        let beacon_block_root = signed_envelope.message.beacon_block_root;
        let slot = signed_envelope.message.payload.slot_number;

        publish_gloas_data_column_sidecars(
            &controller,
            &api_to_p2p_tx,
            metrics,
            dedicated_executor,
            beacon_block_root,
            slot,
            blobs,
            kzg_proofs.into_iter().collect_vec(),
        )
        .await?;
    }

    let broadcast_validation = query.broadcast_validation.unwrap_or_default();

    publish_signed_execution_payload_envelope(
        &controller,
        &api_to_p2p_tx,
        signed_envelope,
        broadcast_validation,
    )
    .await
}

/// `GET /eth/v1/beacon/rewards/blocks/{block_id}`
#[instrument(skip_all, level = "debug", name = "http_api::block_rewards")]
pub async fn block_rewards<P: Preset, W: Wait>(
    State(controller): State<ApiController<P, W>>,
    State(anchor_checkpoint_provider): State<AnchorCheckpointProvider<P>>,
    EthPath(block_id): EthPath<BlockId>,
) -> Result<EthResponse<BlockRewardsResponse>, Error> {
    let block = block_id::stored_block(block_id, &controller, &anchor_checkpoint_provider)?;

    let proposer_index = block.value.message().proposer_index();

    let WithStatus {
        value:
            BlockRewards {
                total,
                attestations,
                sync_aggregate,
                proposer_slashings,
                attester_slashings,
            },
        status,
        finalized,
    } = tokio::task::block_in_place(|| controller.block_rewards(block))?;

    let rewards_response = BlockRewardsResponse {
        proposer_index,
        total,
        attestations,
        sync_aggregate,
        proposer_slashings,
        attester_slashings,
    };

    Ok(EthResponse::json(rewards_response)
        .execution_optimistic(status.is_optimistic())
        .finalized(finalized))
}

/// `POST /eth/v1/beacon/rewards/attestations/{epoch}`
#[instrument(skip_all, level = "debug", name = "http_api::attestation_rewards")]
pub async fn attestation_rewards<P: Preset, W: Wait>(
    State(chain_config): State<Arc<ChainConfig>>,
    State(controller): State<ApiController<P, W>>,
    EthPath(epoch): EthPath<Epoch>,
    EthJson(validator_ids): EthJson<Vec<ValidatorId>>,
) -> Result<EthResponse<AttestationRewardsResponse>, Error> {
    // Rewards for `epoch` are applied at the end of the next epoch.
    // Until that epoch is over, blocks can still include attestations from `epoch`.
    let rewarding_epoch = epoch.saturating_add(1);

    if rewarding_epoch >= misc::compute_epoch_at_slot::<P>(controller.slot()) {
        return Err(Error::EpochRewardsNotFinal {
            epoch,
            rewarding_epoch,
        });
    }

    let last_slot = misc::compute_start_slot_at_epoch::<P>(rewarding_epoch)
        .saturating_add(P::SlotsPerEpoch::U64)
        .saturating_sub(1);

    // The clock alone is not enough. A head behind `last_slot` is missing blocks.
    // `state_at_slot_checked_blocking` would fill the gap with empty slots,
    // dropping the attestations those blocks include.
    if controller.head_slot() < last_slot {
        return Err(Error::NodeIsSyncing);
    }

    tokio::task::spawn_blocking(move || {
        if let Some(response) = stored_attestation_rewards(
            &chain_config,
            &controller,
            epoch,
            last_slot,
            &validator_ids,
        )? && let Some(WithStatus {
            status, finalized, ..
        }) = controller.status_at_slot(last_slot)?
        {
            return Ok::<_, Error>(
                EthResponse::json(response)
                    .execution_optimistic(status.is_optimistic())
                    .finalized(finalized),
            );
        }

        let WithStatus {
            value: state,
            status,
            finalized,
        } = controller
            .state_at_slot_checked_blocking(last_slot)?
            .ok_or(Error::StateNotFound)?;

        // Reject unknown validators before computing rewards for the whole epoch.
        let validator_indices = requested_validator_indices(
            &validator_ids,
            state.validators().pubkeys(),
            state.validators().len_usize(),
        )?;

        // The cached state is left intact. Its persistent parts are shared with the copy.
        let mut post_state = state.clone_arc();

        let rewards = transition_functions::attestation_rewards::attestation_rewards(
            &chain_config,
            controller.pubkey_cache(),
            post_state.make_mut(),
            epoch,
        )?;

        let validators = rewards.validators();

        // With no validators requested, respond with all that could have been rewarded or penalized.
        let selected = if validator_indices.is_empty() {
            izip!(0.., validators.iter().copied())
                .filter(|(_, validator)| validator.eligible)
                .collect_vec()
        } else {
            validator_indices
                .into_iter()
                .map(|validator_index| {
                    Ok((
                        validator_index,
                        validators[usize::try_from(validator_index)?],
                    ))
                })
                .collect::<Result<Vec<_>>>()?
        };

        let response = attestation_rewards_response(&rewards, selected)?;

        Ok::<_, Error>(
            EthResponse::json(response)
                .execution_optimistic(status.is_optimistic())
                .finalized(finalized),
        )
    })
    .await?
}

fn stored_attestation_rewards<P: Preset, W: Wait>(
    chain_config: &ChainConfig,
    controller: &ApiController<P, W>,
    epoch: Epoch,
    last_slot: Slot,
    validator_ids: &[ValidatorId],
) -> Result<Option<AttestationRewardsResponse>, Error> {
    let Some(columns) = controller.attestation_reward_columns(epoch)? else {
        return Ok(None);
    };

    let Some(ValidatorRecords {
        effective_balances,
        active: mut eligible_for_penalties,
        slashed,
    }) = controller.validator_records_at_slot(last_slot)?
    else {
        return Ok(None);
    };

    for validator_index in &columns.eligibility_edits {
        let index = usize::try_from(*validator_index).map_err(AnyhowError::new)?;
        let flipped = !eligible_for_penalties[index];

        eligible_for_penalties.set(index, flipped);
    }

    let validator_indices = if validator_ids.is_empty() {
        izip!(0.., &eligible_for_penalties)
            .filter(|(_, eligible)| **eligible)
            .map(|(validator_index, _)| validator_index)
            .collect_vec()
    } else {
        requested_validator_indices(
            validator_ids,
            &controller.finalized_pubkeys(),
            effective_balances.len(),
        )?
    };

    let inputs = validator_indices
        .iter()
        .map(|validator_index| {
            let index = usize::try_from(*validator_index)?;

            Ok(PostAltairValidatorInputs {
                effective_balance: effective_balances[index],
                slashed: slashed[index],
                eligible_for_penalties: eligible_for_penalties[index],
                previous_epoch_participation: columns.participation[index],
                inactivity_score: columns.inactivity_scores[index],
            })
        })
        .collect::<Result<Vec<_>>>()?;

    let rewards = post_altair_rewards_from_inputs::<P>(
        chain_config,
        chain_config.phase_at_epoch(epoch.saturating_add(1)),
        columns.scalars,
        &inputs,
    )?;

    let selected = izip!(validator_indices, rewards.validators().iter().copied()).collect_vec();

    Ok(Some(attestation_rewards_response(&rewards, selected)?))
}

// Unknown validators are rejected rather than skipped.
fn requested_validator_indices(
    validator_ids: &[ValidatorId],
    pubkeys: &PubkeyList,
    validator_count: usize,
) -> Result<Vec<ValidatorIndex>, Error> {
    let in_registry = |validator_index: &ValidatorIndex| {
        usize::try_from(*validator_index).is_ok_and(|index| index < validator_count)
    };

    validator_ids
        .iter()
        .map(|validator_id| match *validator_id {
            ValidatorId::ValidatorIndex(validator_index) => Some(validator_index)
                .filter(in_registry)
                .ok_or(Error::InvalidValidatorIndex(validator_index)),
            ValidatorId::PublicKey(pubkey) => pubkeys
                .index_of(&pubkey)
                .filter(in_registry)
                .ok_or(Error::UnknownValidatorPublicKey(pubkey)),
        })
        .collect()
}

fn attestation_rewards_response<P: Preset>(
    rewards: &AttestationRewards<P>,
    selected: Vec<(ValidatorIndex, ValidatorAttestationReward)>,
) -> Result<AttestationRewardsResponse> {
    // Effective balances are multiples of `EFFECTIVE_BALANCE_INCREMENT`,
    // so a flag per increment count is enough to find the distinct ones.
    // That is far cheaper than a set when every validator is requested.
    let mut seen_increments = vec![];

    let total_rewards = selected
        .into_iter()
        .map(|(validator_index, validator)| {
            let ValidatorAttestationReward {
                effective_balance,
                eligible,
                reward,
            } = validator;

            if eligible {
                let increments =
                    usize::try_from(effective_balance / P::EFFECTIVE_BALANCE_INCREMENT)?;

                if seen_increments.len() <= increments {
                    seen_increments.resize(increments.saturating_add(1), false);
                }

                seen_increments[increments] = true;
            }

            let AttestationReward {
                head,
                target,
                source,
                inclusion_delay,
                inactivity,
            } = reward;

            Ok(TotalAttestationRewardsResponse {
                validator_index,
                head,
                target,
                source,
                inclusion_delay,
                inactivity,
            })
        })
        .collect::<Result<_>>()?;

    let ideal_rewards = izip!(0.., seen_increments)
        .filter(|(_, seen)| *seen)
        .map(|(increments, _): (u64, _)| {
            let effective_balance = P::EFFECTIVE_BALANCE_INCREMENT
                .get()
                .saturating_mul(increments);

            let AttestationReward {
                head,
                target,
                source,
                inclusion_delay,
                inactivity,
            } = rewards.ideal_reward(effective_balance)?;

            Ok(IdealAttestationRewardsResponse {
                effective_balance,
                head,
                target,
                source,
                inclusion_delay,
                inactivity,
            })
        })
        .collect::<Result<_>>()?;

    Ok(AttestationRewardsResponse {
        ideal_rewards,
        total_rewards,
    })
}

/// `POST /eth/v1/beacon/rewards/sync_committee/{block_id}`
#[expect(clippy::too_many_lines)]
#[instrument(skip_all, level = "debug", name = "http_api::sync_committee_rewards")]
pub async fn sync_committee_rewards<P: Preset, W: Wait>(
    State(controller): State<ApiController<P, W>>,
    State(anchor_checkpoint_provider): State<AnchorCheckpointProvider<P>>,
    EthPath(block_id): EthPath<BlockId>,
    EthJson(validator_ids): EthJson<Vec<ValidatorId>>,
) -> Result<EthResponse<Vec<SyncCommitteeRewardsResponse>>, Error> {
    let WithStatus {
        value: block,
        status,
        finalized,
    } = block_id::stored_block(block_id, &controller, &anchor_checkpoint_provider)?;

    let block_slot = block.message().slot();

    if block_slot == GENESIS_SLOT || block.phase() < Phase::Altair {
        return Ok(EthResponse::json(vec![])
            .execution_optimistic(status.is_optimistic())
            .finalized(finalized));
    }

    let sync_aggregate = block
        .message()
        .body()
        .with_sync_aggregate()
        .map(BlockBodyWithSyncAggregate::sync_aggregate)
        .expect("post-Altair blocks have a sync aggregate");

    let total_active_balance =
        tokio::task::block_in_place(|| controller.total_active_balance_at_slot(block_slot))?
            .ok_or(Error::StateNotFound)?
            .value;

    let (committee, _) =
        tokio::task::block_in_place(|| controller.sync_committees_at_slot(block_slot))?
            .ok_or(Error::StateNotFound)?
            .value;

    let (participant_reward, proposer_reward) =
        transition_functions::altair::sync_committee_rewards::<P>(total_active_balance)?;

    let state = controller.head_state().value;
    let block_epoch = misc::compute_epoch_at_slot::<P>(block_slot);
    let proposer_index = block.message().proposer_index();

    let seats = committee
        .pubkeys
        .iter()
        .zip(sync_aggregate.sync_committee_bits)
        .map(|(pubkey, participated)| {
            let validator_index = accessors::index_of_public_key(&*state, pubkey)
                .ok_or_else(|| anyhow!("sync committee member {pubkey:?} is not a validator"))?;

            Ok((validator_index, participated))
        })
        .collect::<Result<Vec<_>>>()?;

    let mut balances = HashMap::new();

    for (validator_index, participated) in &seats {
        if *participated {
            continue;
        }

        let validator = state
            .validators()
            .get(*validator_index)
            .map_err(AnyhowError::new)?;

        if validator.slashed || validator.withdrawable_epoch <= block_epoch {
            let pre_state = tokio::task::block_in_place(|| {
                controller.preprocessed_state_post_block_blocking(
                    block.message().parent_root(),
                    block_slot,
                )
            })?;

            for index in seats
                .iter()
                .map(|(index, _)| *index)
                .chain([proposer_index])
            {
                balances.insert(
                    index,
                    *pre_state.balances().get(index).map_err(AnyhowError::new)?,
                );
            }

            break;
        }
    }

    let mut slot_report = RealSlotReport::default();

    for (validator_index, participated) in seats {
        let delta = if participated {
            if let Some(balance) = balances.get_mut(&validator_index) {
                *balance = balance.saturating_add(participant_reward);
            }

            if let Some(balance) = balances.get_mut(&proposer_index) {
                *balance = balance.saturating_add(proposer_reward);
            }

            Delta::Reward(participant_reward)
        } else {
            let penalty =
                balances
                    .get_mut(&validator_index)
                    .map_or(participant_reward, |balance| {
                        let penalty = participant_reward.min(*balance);
                        *balance = balance.saturating_sub(penalty);
                        penalty
                    });

            Delta::Penalty(penalty)
        };

        slot_report.set_sync_committee_delta(validator_index, delta)?;
    }

    let sync_committee_deltas = slot_report.sync_committee_deltas;

    let response = if validator_ids.is_empty() {
        sync_committee_deltas.into_iter().pipe(Either::Left)
    } else {
        validator_ids
            .into_iter()
            .filter_map(|validator_id| {
                let validator_index = validator_id.validator_index(state.validators().pubkeys())?;
                let delta = *sync_committee_deltas.get(&validator_index)?;
                Some((validator_index, delta))
            })
            .pipe(Either::Right)
    }
    .map(|(validator_index, delta)| {
        Ok(SyncCommitteeRewardsResponse {
            validator_index,
            reward: delta.try_into()?,
        })
    })
    .collect::<Result<_>>()?;

    Ok(EthResponse::json(response)
        .execution_optimistic(status.is_optimistic())
        .finalized(finalized))
}

/// `GET /eth/v1/beacon/pool/attestations`
#[instrument(skip_all, level = "debug", name = "http_api::pool_attestations")]
pub async fn pool_attestations<P: Preset, W: Wait>(
    State(controller): State<ApiController<P, W>>,
    State(attestation_agg_pool): State<Arc<AttestationAggPool<P, W>>>,
    EthQuery(query): EthQuery<PoolAttestationQuery>,
) -> Result<EthResponse<Vec<Attestation<P>>>, Error> {
    let PoolAttestationQuery {
        slot,
        committee_index,
    } = query;

    let current_slot = controller.slot();
    let phase = controller
        .chain_config()
        .phase_at_slot::<P>(slot.unwrap_or(current_slot));
    let attestations = get_pool_attestations(
        attestation_agg_pool,
        slot,
        committee_index,
        current_slot,
        phase,
    )
    .await;

    Ok(EthResponse::json(attestations))
}

/// `GET /eth/v2/beacon/pool/attestations`
#[instrument(skip_all, level = "debug", name = "http_api::pool_attestations_v2")]
pub async fn pool_attestations_v2<P: Preset, W: Wait>(
    State(controller): State<ApiController<P, W>>,
    State(attestation_agg_pool): State<Arc<AttestationAggPool<P, W>>>,
    EthQuery(query): EthQuery<PoolAttestationQuery>,
) -> Result<EthResponse<Vec<Attestation<P>>>, Error> {
    let PoolAttestationQuery {
        slot,
        committee_index,
    } = query;

    let current_slot = controller.slot();
    let phase = controller
        .chain_config()
        .phase_at_slot::<P>(slot.unwrap_or(current_slot));
    let attestations = get_pool_attestations(
        attestation_agg_pool,
        slot,
        committee_index,
        current_slot,
        phase,
    )
    .await;

    Ok(EthResponse::json(attestations).version(phase))
}

/// `POST /eth/v1/beacon/pool/proposer_slashings`
#[instrument(
    skip_all,
    level = "debug",
    name = "http_api::submit_pool_proposer_slashing"
)]
pub async fn submit_pool_proposer_slashing<P: Preset, W: Wait>(
    State(block_producer): State<Arc<BlockProducer<P, W>>>,
    State(event_channels): State<Arc<EventChannels<P>>>,
    State(api_to_p2p_tx): State<UnboundedSender<ApiToP2p<P>>>,
    EthJson(proposer_slashing): EthJson<Box<ProposerSlashing>>,
) -> Result<(), Error> {
    let outcome = block_producer
        .handle_external_proposer_slashing(*proposer_slashing)
        .await?;

    if outcome.is_publishable() {
        event_channels.send_proposer_slashing_event(*proposer_slashing);
        ApiToP2p::PublishProposerSlashing(proposer_slashing).send(&api_to_p2p_tx);
    }

    if let PoolAdditionOutcome::Reject(_, error) = outcome {
        return Err(Error::InvalidProposerSlashing(error));
    }

    Ok(())
}

/// `GET /eth/v1/beacon/pool/proposer_slashings`
#[instrument(skip_all, level = "debug", name = "http_api::pool_proposer_slashings")]
pub async fn pool_proposer_slashings<P: Preset, W: Wait>(
    State(block_producer): State<Arc<BlockProducer<P, W>>>,
) -> Result<EthResponse<Vec<ProposerSlashing>>, Error> {
    let data = block_producer.get_proposer_slashings().await;

    Ok(EthResponse::json(data))
}

/// `POST /eth/v1/beacon/pool/voluntary_exits`
#[instrument(
    skip_all,
    level = "debug",
    name = "http_api::submit_pool_voluntary_exit"
)]
pub async fn submit_pool_voluntary_exit<P: Preset, W: Wait>(
    State(block_producer): State<Arc<BlockProducer<P, W>>>,
    State(event_channels): State<Arc<EventChannels<P>>>,
    State(api_to_p2p_tx): State<UnboundedSender<ApiToP2p<P>>>,
    EthJson(signed_voluntary_exit): EthJson<Box<SignedVoluntaryExit>>,
) -> Result<(), Error> {
    let outcome = block_producer
        .handle_external_voluntary_exit(*signed_voluntary_exit)
        .await?;

    if outcome.is_publishable() {
        event_channels.send_voluntary_exit_event(*signed_voluntary_exit);
        ApiToP2p::PublishVoluntaryExit(signed_voluntary_exit).send(&api_to_p2p_tx);
    }

    if let PoolAdditionOutcome::Reject(_, error) = outcome {
        return Err(Error::InvalidSignedVoluntaryExit(error));
    }

    Ok(())
}

/// `GET /eth/v1/beacon/pool/voluntary_exits`
#[instrument(skip_all, level = "debug", name = "http_api::pool_voluntary_exits")]
pub async fn pool_voluntary_exits<P: Preset, W: Wait>(
    State(block_producer): State<Arc<BlockProducer<P, W>>>,
) -> Result<EthResponse<Vec<SignedVoluntaryExit>>, Error> {
    let data = block_producer.get_voluntary_exits().await;

    Ok(EthResponse::json(data))
}

/// `POST /eth/v1/beacon/pool/attester_slashings`
#[instrument(
    skip_all,
    level = "debug",
    name = "http_api::submit_pool_attester_slashing"
)]
pub async fn submit_pool_attester_slashing<P: Preset, W: Wait>(
    State(block_producer): State<Arc<BlockProducer<P, W>>>,
    State(event_channels): State<Arc<EventChannels<P>>>,
    State(api_to_p2p_tx): State<UnboundedSender<ApiToP2p<P>>>,
    EthJson(attester_slashing): EthJson<Box<Phase0AttesterSlashing<P>>>,
) -> Result<(), Error> {
    let attester_slashing = Box::new(AttesterSlashing::Phase0(*attester_slashing));

    // The slashing would be dropped, so tell the caller instead of answering 200.
    if block_producer.attester_slashings_disabled() {
        return Err(Error::AttesterSlashingsDisabled);
    }

    let outcome = block_producer
        .handle_external_attester_slashing(*attester_slashing.clone())
        .await?;

    if outcome.is_publishable() {
        event_channels.send_attester_slashing_event(attester_slashing.clone());
        ApiToP2p::PublishAttesterSlashing(attester_slashing).send(&api_to_p2p_tx);
    }

    if let PoolAdditionOutcome::Reject(_, error) = outcome {
        return Err(Error::InvalidAttesterSlashing(error));
    }

    Ok(())
}

/// `POST /eth/v2/beacon/pool/attester_slashings`
#[instrument(
    skip_all,
    level = "debug",
    name = "http_api::submit_pool_attester_slashing_v2"
)]
pub async fn submit_pool_attester_slashing_v2<P: Preset, W: Wait>(
    State(block_producer): State<Arc<BlockProducer<P, W>>>,
    State(event_channels): State<Arc<EventChannels<P>>>,
    State(api_to_p2p_tx): State<UnboundedSender<ApiToP2p<P>>>,
    EthJson(attester_slashing): EthJson<Box<AttesterSlashing<P>>>,
) -> Result<(), Error> {
    // The slashing would be dropped, so tell the caller instead of answering 200.
    if block_producer.attester_slashings_disabled() {
        return Err(Error::AttesterSlashingsDisabled);
    }

    let outcome = block_producer
        .handle_external_attester_slashing(*attester_slashing.clone())
        .await?;

    if outcome.is_publishable() {
        event_channels.send_attester_slashing_event(attester_slashing.clone());
        ApiToP2p::PublishAttesterSlashing(attester_slashing).send(&api_to_p2p_tx);
    }

    if let PoolAdditionOutcome::Reject(_, error) = outcome {
        return Err(Error::InvalidAttesterSlashing(error));
    }

    Ok(())
}

/// `GET /eth/v1/beacon/pool/attester_slashings`
#[instrument(skip_all, level = "debug", name = "http_api::pool_attester_slashings")]
pub async fn pool_attester_slashings<P: Preset, W: Wait>(
    State(block_producer): State<Arc<BlockProducer<P, W>>>,
) -> Result<EthResponse<Vec<AttesterSlashing<P>>>, Error> {
    let data = block_producer.get_attester_slashings().await;

    Ok(EthResponse::json(data))
}

/// `GET /eth/v2/beacon/pool/attester_slashings`
#[instrument(
    skip_all,
    level = "debug",
    name = "http_api::pool_attester_slashings_v2"
)]
pub async fn pool_attester_slashings_v2<P: Preset, W: Wait>(
    State(chain_config): State<Arc<ChainConfig>>,
    State(controller): State<ApiController<P, W>>,
    State(block_producer): State<Arc<BlockProducer<P, W>>>,
) -> Result<EthResponse<Vec<AttesterSlashing<P>>>, Error> {
    let snapshot = controller.snapshot();
    let head_slot = snapshot.head_slot();
    let phase = chain_config.phase_at_slot::<P>(head_slot);
    let slashings = block_producer.get_attester_slashings().await;

    let data = match phase {
        Phase::Phase0 | Phase::Altair | Phase::Bellatrix | Phase::Capella | Phase::Deneb => {
            slashings
                .into_iter()
                .filter_map(AttesterSlashing::pre_electra)
                .map(|slashing| AttesterSlashing::Phase0(slashing))
                .collect()
        }
        Phase::Electra | Phase::Fulu => slashings
            .into_iter()
            .filter_map(AttesterSlashing::post_electra)
            .map(|slashing| AttesterSlashing::Electra(slashing))
            .collect(),
        Phase::Gloas => slashings
            .into_iter()
            .filter_map(AttesterSlashing::post_gloas)
            .map(|slashing| AttesterSlashing::Gloas(slashing))
            .collect(),
    };

    Ok(EthResponse::json(data).version(phase))
}

/// `POST /eth/v1/beacon/pool/attestations`
#[instrument(skip_all, level = "debug", name = "http_api::submit_pool_attestations")]
pub async fn submit_pool_attestations<P: Preset, W: Wait>(
    State(controller): State<ApiController<P, W>>,
    State(event_channels): State<Arc<EventChannels<P>>>,
    State(api_to_p2p_tx): State<UnboundedSender<ApiToP2p<P>>>,
    EthJson(attestations): EthJson<Vec<Arc<Attestation<P>>>>,
) -> Result<(), Error> {
    submit_attestations_to_pool(
        controller,
        event_channels,
        api_to_p2p_tx,
        attestations.into_iter(),
    )
    .await
}

/// `POST /eth/v2/beacon/pool/attestations`
#[instrument(
    skip_all,
    level = "debug",
    name = "http_api::submit_pool_attestations_v2"
)]
pub async fn submit_pool_attestations_v2<P: Preset, W: Wait>(
    State(controller): State<ApiController<P, W>>,
    State(event_channels): State<Arc<EventChannels<P>>>,
    State(api_to_p2p_tx): State<UnboundedSender<ApiToP2p<P>>>,
    EthJsonOrSsz(attestations, _): EthJsonOrSsz<
        ContiguousList<SingleApiAttestation<P>, P::MaxAttestersPerSlot>,
        SingleApiAttestationListPhaseDeserializer<P>,
    >,
) -> Result<(), Error> {
    submit_attestations_to_pool(
        controller,
        event_channels,
        api_to_p2p_tx,
        attestations
            .into_iter()
            .map(|attestation| Arc::new(attestation.into())),
    )
    .await
}

/// `POST /eth/v1/beacon/pool/sync_committees`
#[instrument(
    skip_all,
    level = "debug",
    name = "http_api::submit_pool_sync_committees"
)]
pub async fn submit_pool_sync_committees<P: Preset, W: Wait>(
    State(controller): State<ApiController<P, W>>,
    State(sync_committee_agg_pool): State<Arc<SyncCommitteeAggPool<P, W>>>,
    State(api_to_p2p_tx): State<UnboundedSender<ApiToP2p<P>>>,
    EthJson(json_vec): EthJson<Vec<Value>>,
) -> Result<(), Error> {
    let state = controller.preprocessed_state_at_current_slot().await?;

    let Some(state) = state.post_altair() else {
        return Ok(());
    };

    let (messages_with_subnets, failures): (Vec<_>, Vec<_>) = json_vec
        .into_iter()
        .enumerate()
        .map(|(index, json)| {
            let run = || {
                let message = serde_json::from_value::<SyncCommitteeMessage>(json)?;
                let validator_index = message.validator_index;
                let subnets =
                    misc::compute_subnets_for_sync_committee(state, message.slot, validator_index)?;
                Ok((index, message, subnets))
            };

            run().map_err(|error| IndexedError { index, error })
        })
        .partition_result();

    if !failures.is_empty() {
        return Err(Error::InvalidSyncCommitteeMessages(failures));
    }

    let messages = messages_with_subnets
        .into_iter()
        .flat_map(|(index, message, subnets)| {
            core::iter::zip(subnets, 0..)
                .filter(|(in_subnet, _)| *in_subnet)
                .map(move |(_, subnet_id)| (index, message, subnet_id))
        });

    let mut failures = vec![];

    for (index, message, subnet_id) in messages {
        match sync_committee_agg_pool
            .handle_external_message(message, subnet_id, Origin::Api)
            .await
        {
            Ok(ValidationOutcome::Accept) => {
                ApiToP2p::PublishSyncCommitteeMessage(Box::new((subnet_id, message)))
                    .send(&api_to_p2p_tx);
            }
            Ok(ValidationOutcome::Ignore(_)) => {}
            Err(error) => {
                debug_with_peers!(
                    "external sync committee message rejected \
                     (error: {error}, message: {message:?}, subnet_id: {subnet_id})",
                );
                failures.push(IndexedError { index, error });
            }
        }
    }

    if !failures.is_empty() {
        return Err(Error::InvalidSyncCommitteeMessages(failures));
    }

    Ok(())
}

/// `GET /eth/v1/beacon/pool/bls_to_execution_changes`
#[instrument(
    skip_all,
    level = "debug",
    name = "http_api::pool_bls_to_execution_changes"
)]
pub async fn pool_bls_to_execution_changes(
    State(bls_to_execution_change_pool): State<Arc<BlsToExecutionChangePool>>,
) -> Result<EthResponse<Vec<SignedBlsToExecutionChange>>, Error> {
    let data = bls_to_execution_change_pool
        .signed_bls_to_execution_changes()
        .await?;

    Ok(EthResponse::json(data))
}

/// `POST /eth/v1/beacon/pool/bls_to_execution_change`
#[instrument(
    skip_all,
    level = "debug",
    name = "http_api::submit_pool_bls_to_execution_change"
)]
pub async fn submit_pool_bls_to_execution_change(
    State(bls_to_execution_change_pool): State<Arc<BlsToExecutionChangePool>>,
    EthJson(json_vec): EthJson<Vec<Value>>,
) -> Result<(), Error> {
    let (signed_bls_to_execution_changes, failures): (Vec<_>, Vec<_>) = json_vec
        .into_iter()
        .enumerate()
        .map(|(index, json)| {
            serde_json::from_value(json)
                .map(|address_change| (index, address_change))
                .map_err(AnyhowError::new)
                .map_err(|error| IndexedError { index, error })
        })
        .partition_result();

    if !failures.is_empty() {
        return Err(Error::InvalidSignedBlsToExecutionChanges(failures));
    }

    let mut failures = vec![];

    for (index, signed_bls_to_execution_change) in signed_bls_to_execution_changes {
        let outcome = bls_to_execution_change_pool
            .handle_external_signed_bls_to_execution_change(
                signed_bls_to_execution_change,
                Origin::Api,
            )
            .await?;

        if let PoolAdditionOutcome::Reject(_, error) = outcome {
            failures.push(IndexedError { index, error });
        }
    }

    if !failures.is_empty() {
        return Err(Error::InvalidSignedBlsToExecutionChanges(failures));
    }

    Ok(())
}

/// `GET /eth/v1/beacon/pool/payload_attestations`
pub async fn pool_payload_attestations<P: Preset, W: Wait>(
    State(controller): State<ApiController<P, W>>,
    State(payload_attestation_agg_pool): State<Arc<PayloadAttestationAggPool<P, W>>>,
    EthQuery(query): EthQuery<PoolPayloadAttestationsQuery>,
    headers: HeaderMap,
) -> Result<EthResponse<ProgressiveList<PayloadAttestation<P>>, (), JsonOrSsz>, Error> {
    let PoolPayloadAttestationsQuery { slot } = query;
    let phase = controller
        .chain_config()
        .phase_at_slot::<P>(slot.unwrap_or_else(|| controller.slot()));

    let data = payload_attestation_agg_pool
        .payload_attestations(slot)
        .await?;

    Ok(EthResponse::json_or_ssz(data, &headers)?.version(phase))
}

/// `GET /eth/v1/beacon/proposer_preferences`
#[instrument(skip_all, level = "debug", name = "http_api::proposer_preferences")]
pub async fn proposer_preferences<P: Preset, W: Wait>(
    State(controller): State<ApiController<P, W>>,
    EthQuery(query): EthQuery<ProposerPreferencesQuery>,
    headers: HeaderMap,
) -> Result<Response, Error> {
    let ProposerPreferencesQuery {
        slot,
        dependent_root,
    } = query;

    let chain_config = controller.chain_config();
    let gloas_fork_slot = misc::compute_start_slot_at_epoch::<P>(chain_config.gloas_fork_epoch);
    let min_slot = controller.slot().max(gloas_fork_slot);
    let phase = chain_config.phase_at_slot::<P>(min_slot);

    let proposer_preferences = ProgressiveList::<_>::try_from(
        controller.accepted_proposer_preferences(min_slot, slot, dependent_root),
    )
    .map_err(AnyhowError::new)?;

    Ok(EthResponse::json_or_ssz(proposer_preferences, &headers)?
        .version(phase)
        .into_response())
}

/// `POST /eth/v1/beacon/pool/payload_attestations`
pub async fn submit_payload_attestation_messages<P: Preset, W: Wait>(
    State(controller): State<ApiController<P, W>>,
    State(event_channels): State<Arc<EventChannels<P>>>,
    State(api_to_p2p_tx): State<UnboundedSender<ApiToP2p<P>>>,
    EthJsonOrSsz(payload_attestations, _): EthJsonOrSsz<
        ContiguousList<Arc<PayloadAttestationMessage>, P::PtcSize>,
        PayloadAttestationMessageListPhaseDeserializer<P>,
    >,
) -> Result<(), Error> {
    submit_payload_attestation_messages_to_pool(
        controller,
        event_channels,
        api_to_p2p_tx,
        payload_attestations.into_iter(),
    )
    .await
}

/// `GET /eth/v1/config/fork_schedule`
#[instrument(skip_all, level = "debug", name = "http_api::fork_schedule")]
pub async fn fork_schedule<P: Preset>(
    State(chain_config): State<Arc<ChainConfig>>,
) -> EthResponse<Vec<Fork>> {
    Phase::first()
        .into_iter()
        .chain(enum_iterator::all())
        .filter(|phase| chain_config.is_phase_enabled::<P>(*phase))
        .tuple_windows()
        .map(|(previous_phase, current_phase)| Fork {
            previous_version: chain_config.version(previous_phase),
            current_version: chain_config.version(current_phase),
            epoch: chain_config.fork_epoch(current_phase),
        })
        .collect_vec()
        .pipe(EthResponse::json)
}

/// `GET /eth/v1/config/spec`
#[instrument(skip_all, level = "debug", name = "http_api::config_spec")]
pub async fn config_spec<P: Preset>(
    State(chain_config): State<Arc<ChainConfig>>,
) -> EthResponse<FullConfig> {
    EthResponse::json(FullConfig::new::<P>(chain_config))
}

/// `GET /eth/v1/config/deposit_contract`
#[instrument(skip_all, level = "debug", name = "http_api::deposit_contract")]
pub async fn deposit_contract(
    State(chain_config): State<Arc<ChainConfig>>,
) -> EthResponse<DepositContractResponse> {
    EthResponse::json(DepositContractResponse {
        address: chain_config.deposit_contract_address,
        chain_id: chain_config.deposit_chain_id,
    })
}

/// `GET /eth/v1/debug/fork_choice`
#[instrument(skip_all, level = "debug", name = "http_api::debug_fork_choice")]
pub async fn debug_fork_choice<P: Preset, W: Wait>(
    State(controller): State<ApiController<P, W>>,
) -> Json<ForkChoiceContext> {
    // The use of `Json` instead of `EthResponse` is intentional.
    // This endpoint is supposed to return a bare object.
    Json(controller.fork_choice_context())
}

/// `GET /eth/v1/debug/beacon/data_column_sidecars/{block_id}`
#[expect(clippy::type_complexity)]
#[instrument(
    skip_all,
    level = "debug",
    name = "http_api::debug_beacon_data_column_sidecars"
)]
pub async fn debug_beacon_data_column_sidecars<P: Preset, W: Wait>(
    State(controller): State<ApiController<P, W>>,
    State(anchor_checkpoint_provider): State<AnchorCheckpointProvider<P>>,
    EthPath(block_id): EthPath<BlockId>,
    EthQuery(query): EthQuery<DataColumnSidecarsQuery>,
    headers: HeaderMap,
) -> Result<EthResponse<DynamicList<Arc<DataColumnSidecar<P>>>, (), JsonOrSsz>, Error> {
    let block_with_status =
        match block_id::stored_block(block_id, &controller, &anchor_checkpoint_provider) {
            Ok(block) => block,
            Err(error) => {
                if matches!(error, Error::BlockNotFound)
                    && let BlockId::Root(block_root) = block_id
                {
                    // For debug purposes return any data column sidecars by block root
                    // even if block does not exist in fork choice
                    let data_column_sidecars =
                        controller.data_column_sidecars_by_root(block_root)?;

                    if data_column_sidecars.is_empty() {
                        return Err(Error::BlockNotFound);
                    }

                    let data_column_sidecars =
                        DynamicList::from_vec(data_column_sidecars, P::NumberOfColumns::USIZE)
                            .map_err(AnyhowError::new)?;

                    return Ok(EthResponse::json_or_ssz(data_column_sidecars, &headers)?
                        .execution_optimistic(true)
                        .finalized(false));
                }

                return Err(error);
            }
        };

    let WithStatus {
        value: block,
        status,
        finalized,
    } = block_with_status;

    let version = block.phase();
    let block_root = block.message().hash_tree_root();

    if !version.is_peerdas_activated() {
        return Err(Error::BlockPreFulu);
    }

    let indices = if query.indices.is_empty() {
        (0..P::NumberOfColumns::U64).collect()
    } else {
        query.indices
    };

    let data_column_identifiers = indices
        .into_iter()
        .map(|index| {
            ensure!(
                index < P::NumberOfColumns::U64,
                Error::InvalidColumnIndex(index)
            );
            Ok(DataColumnIdentifier { block_root, index })
        })
        .collect::<Result<Vec<_>>>()?;

    let data_column_sidecars =
        controller.accepted_data_column_sidecars_by_ids(data_column_identifiers)?;

    let data_column_sidecars =
        DynamicList::from_vec(data_column_sidecars, P::NumberOfColumns::USIZE)
            .map_err(AnyhowError::new)?;

    Ok(EthResponse::json_or_ssz(data_column_sidecars, &headers)?
        .execution_optimistic(status.is_optimistic())
        .finalized(finalized)
        .version(version))
}

/// `GET /eth/v2/debug/beacon/states/{state_id}`
#[instrument(skip_all, level = "debug", name = "http_api::beacon_state")]
pub async fn beacon_state<P: Preset, W: Wait>(
    State(controller): State<ApiController<P, W>>,
    State(anchor_checkpoint_provider): State<AnchorCheckpointProvider<P>>,
    EthPath(state_id): EthPath<StateId>,
    headers: HeaderMap,
) -> Result<Response, Error> {
    let WithStatus {
        value: state,
        status,
        finalized,
    } = state_id::state(&state_id, &controller, &anchor_checkpoint_provider)?;

    let version = state.phase();

    let response = EthResponse::json_or_ssz(state, &headers)?
        .execution_optimistic(status.is_optimistic())
        .finalized(finalized)
        .version(version);

    Ok(tokio::task::block_in_place(|| response.into_response()))
}

/// `GET /eth/v2/debug/beacon/heads`
#[instrument(skip_all, level = "debug", name = "http_api::beacon_heads")]
pub async fn beacon_heads<P: Preset, W: Wait>(
    State(controller): State<ApiController<P, W>>,
) -> EthResponse<Vec<ForkTip>> {
    EthResponse::json(controller.fork_tips())
}

/// `GET /eth/v1/events`
pub async fn beacon_events<P: Preset>(
    State(event_channels): State<Arc<EventChannels<P>>>,
    EthQuery(events): EthQuery<EventsQuery>,
) -> Result<Sse<impl Stream<Item = Result<ServerSentEvent>>>, Error> {
    let EventsQuery { topics } = events;

    if topics.is_empty() {
        return Err(Error::EventTopicsEmpty);
    }

    topics
        .into_iter()
        .map(|topic| event_channels.receiver_for(topic))
        .map(BroadcastStream::new)
        .pipe(futures::stream::select_all)
        .map(|event| {
            let event = event?;
            let topic = event.topic();
            let ssevent = ServerSentEvent::default().event(topic);

            match event {
                Event::Attestation(data) => ssevent.json_data(data),
                Event::AttesterSlashing(data) => ssevent.json_data(data),
                Event::BlobSidecar(data) => ssevent.json_data(data),
                Event::Block(data) => ssevent.json_data(data),
                Event::BlockGossip(data) => ssevent.json_data(data),
                Event::BlsToExecutionChange(data) => ssevent.json_data(data),
                Event::ChainReorg(data) => ssevent.json_data(data),
                Event::ContributionAndProof(data) => ssevent.json_data(data),
                Event::DataColumnSidecar(data) => ssevent.json_data(data),
                Event::ExecutionPayload(data) => ssevent.json_data(data),
                Event::ExecutionPayloadAvailable(data) => ssevent.json_data(data),
                Event::ExecutionPayloadBid(data) => ssevent.json_data(data),
                Event::ExecutionPayloadGossip(data) => ssevent.json_data(data),
                Event::FinalizedCheckpoint(data) => ssevent.json_data(data),
                Event::Head(data) => ssevent.json_data(data),
                Event::HeadV2(data) => ssevent.json_data(data),
                Event::PayloadAttestation(data) => ssevent.json_data(data),
                Event::PayloadAttributes(data) => ssevent.json_data(data),
                Event::ProposerPreferences(data) => ssevent.json_data(data),
                Event::ProposerSlashing(data) => ssevent.json_data(data),
                Event::SingleAttestation(data) => ssevent.json_data(data),
                Event::VoluntaryExit(data) => ssevent.json_data(data),
            }
            .map_err(Into::into)
        })
        .pipe(Sse::new)
        .keep_alive(KeepAlive::default())
        .pipe(Ok)
}

/// `GET /eth/v1/node/identity`
#[instrument(skip_all, level = "debug", name = "http_api::node_identity")]
pub async fn node_identity<P: Preset>(
    State(api_to_p2p_tx): State<UnboundedSender<ApiToP2p<P>>>,
) -> Result<EthResponse<NodeIdentity>, Error> {
    let (sender, receiver) = futures::channel::oneshot::channel();

    ApiToP2p::RequestIdentity(sender).send(&api_to_p2p_tx);

    let identity = receiver.await?;

    Ok(EthResponse::json(identity))
}

/// `GET /eth/v1/node/peers`
#[instrument(skip_all, level = "debug", name = "http_api::node_peers")]
pub async fn node_peers<P: Preset>(
    State(api_to_p2p_tx): State<UnboundedSender<ApiToP2p<P>>>,
    EthQuery(query): EthQuery<NodePeersQuery>,
) -> Result<EthResponse<Vec<NodePeer>, MetaPeersResponse>, Error> {
    let (sender, receiver) = futures::channel::oneshot::channel();

    ApiToP2p::RequestPeers(query, sender).send(&api_to_p2p_tx);

    let peers = receiver.await?;
    let meta = MetaPeersResponse { count: peers.len() };

    Ok(EthResponse::json(peers).meta(meta))
}

/// `GET /eth/v1/node/peers/{peer_id}`
#[instrument(skip_all, level = "debug", name = "http_api::node_peer")]
pub async fn node_peer<P: Preset>(
    State(api_to_p2p_tx): State<UnboundedSender<ApiToP2p<P>>>,
    EthPath(peer_id): EthPath<PeerId>,
) -> Result<EthResponse<NodePeer>, Error> {
    let (sender, receiver) = futures::channel::oneshot::channel();

    ApiToP2p::RequestPeer(peer_id, sender).send(&api_to_p2p_tx);

    let data = receiver.await?.ok_or(Error::PeerNotFound)?;

    Ok(EthResponse::json(data))
}

/// `GET /eth/v1/node/peer_count`
#[instrument(skip_all, level = "debug", name = "http_api::node_peer_count")]
pub async fn node_peer_count<P: Preset>(
    State(api_to_p2p_tx): State<UnboundedSender<ApiToP2p<P>>>,
) -> Result<EthResponse<NodePeerCountResponse>, Error> {
    let (sender, receiver) = futures::channel::oneshot::channel();

    ApiToP2p::RequestPeerCount(sender).send(&api_to_p2p_tx);

    let data = receiver.await?;

    Ok(EthResponse::json(data.into()))
}

/// `GET /eth/v1/node/version`
#[instrument(skip_all, level = "debug", name = "http_api::node_version")]
pub async fn node_version(State(network_config): State<Arc<NetworkConfig>>) -> Response {
    let data = NodeVersionResponse {
        version: network_config.identify_agent_version.as_deref(),
    };

    EthResponse::json(data).into_response()
}

/// `GET /eth/v2/node/version`
pub async fn node_version_v2(State(eth1_api): State<Arc<Eth1Api>>) -> Response {
    let data = NodeVersionV2Response {
        beacon_node: ClientVersionV1::own(),
        execution_client: eth1_api
            .client_versions()
            .and_then(|versions| versions.first().cloned()),
    };

    EthResponse::json(data).into_response()
}

/// `GET /eth/v1/node/syncing`
#[instrument(skip_all, level = "debug", name = "http_api::node_syncing_status")]
pub async fn node_syncing_status<P: Preset, W: Wait>(
    State(controller): State<ApiController<P, W>>,
    State(eth1_api): State<Arc<Eth1Api>>,
    State(is_synced): State<Arc<SyncedStatus>>,
) -> EthResponse<NodeSyncingResponse> {
    let snapshot = controller.snapshot();
    let head_slot = snapshot.head_slot();
    let is_synced = is_synced.get();
    let el_offline = eth1_api.el_offline();

    EthResponse::json(NodeSyncingResponse {
        head_slot,
        sync_distance: if is_synced {
            0
        } else {
            controller.slot().saturating_sub(head_slot)
        },
        is_syncing: !is_synced,
        is_optimistic: snapshot.is_optimistic(),
        el_offline,
    })
}

/// `GET /eth/v1/node/health`
#[instrument(skip_all, level = "debug", name = "http_api::node_health")]
pub async fn node_health(State(is_synced): State<Arc<SyncedStatus>>) -> StatusCode {
    if is_synced.get() {
        StatusCode::OK
    } else {
        StatusCode::PARTIAL_CONTENT
    }
}

/// `POST /eth/v1/validator/duties/attester/{epoch}`
#[instrument(
    skip_all,
    level = "debug",
    name = "http_api::validator_attester_duties"
)]
pub async fn validator_attester_duties<P: Preset, W: Wait>(
    State(controller): State<ApiController<P, W>>,
    EthPath(epoch): EthPath<Epoch>,
    EthJson(validator_indices): EthJson<Vec<ValidatorIndex>>,
) -> Result<EthResponse<Vec<ValidatorAttesterDutyResponse>>, Error> {
    let current_epoch = current_epoch_with_clock_disparity(&controller)?;

    if epoch > current_epoch.saturating_add(1) {
        return Err(Error::InvalidEpoch(anyhow!(
            "epoch {epoch} is after the next epoch"
        )));
    }

    let head_state = controller.head_state();
    let relative_epoch = accessors::relative_epoch(&head_state.value, epoch).ok();

    // Unlike `GET /eth/v1/validator/duties/proposer/{epoch}`,
    // this endpoint is supposed to return the dependent root for the previous epoch.
    let previous_epoch = misc::previous_epoch(epoch);

    // Committees are known an epoch ahead, so the state at the start of the previous
    // epoch serves them without advancing through that whole epoch.
    let start_slot = misc::compute_start_slot_at_epoch::<P>(previous_epoch);

    let (dependent_root, status) = if relative_epoch.is_some() {
        (
            controller.dependent_root(&head_state.value, previous_epoch)?,
            head_state.status,
        )
    } else {
        let status = controller
            .status_at_slot(start_slot)?
            .ok_or(Error::StateNotFound)?
            .status;

        let dependent_root =
            match controller.block_root_before_or_at_slot(start_slot.saturating_sub(1))? {
                Some(dependent_root) => dependent_root,
                None => {
                    let state = state_id::state_at_slot(start_slot, &controller)?.value;

                    controller.dependent_root(&state, previous_epoch)?
                }
            };

        (dependent_root, status)
    };

    let indices = validator_indices
        .iter()
        .copied()
        .collect::<HashSet<ValidatorIndex>>();

    let response = if indices.is_empty() {
        vec![]
    } else {
        let shuffled = if let Some(relative_epoch) = relative_epoch {
            accessors::active_validator_indices_shuffled(&head_state.value, relative_epoch)?.clone()
        } else if let Some((active, seed_mix)) = tokio::task::block_in_place(|| {
            controller.active_validators_and_seed_mix_at_epoch(epoch)
        })? {
            let seed = accessors::compute_seed_from_mix(seed_mix, epoch, DOMAIN_BEACON_ATTESTER);

            let ordered = accessors::pack_indices(
                active.iter_ones().map(|index| {
                    ValidatorIndex::try_from(index).expect("validator indices fit in u64")
                }),
                active.len(),
            );

            accessors::shuffle_indices::<P>(&ordered, seed)
        } else {
            let ((partial_validators, _), randao_mixes) = tokio::task::block_in_place(|| {
                controller.validators_and_randao_mixes_at_slot(start_slot)
            })?
            .ok_or(Error::StateNotFound)?
            .value;

            accessors::compute_shuffled_active_validator_indices::<P>(
                &partial_validators,
                &randao_mixes,
                epoch,
            )?
        };

        let duties = misc::slots_in_epoch::<P>(epoch)?
            .map(|slot| {
                attester_duties_from_shuffling::<P>(
                    head_state.value.validators(),
                    &shuffled,
                    slot,
                    &indices,
                )
            })
            .flatten_ok()
            .map_ok(|duty| (duty.validator_index, duty))
            .collect::<Result<HashMap<_, _>>>()
            .map_err(Error::Internal)?;

        validator_indices
            .iter()
            .filter_map(|validator_index| duties.get(validator_index).copied())
            .collect()
    };

    Ok(EthResponse::json(response)
        .dependent_root(dependent_root)
        .execution_optimistic(status.is_optimistic()))
}

fn current_epoch_with_clock_disparity<P: Preset, W: Wait>(
    controller: &ApiController<P, W>,
) -> Result<Epoch> {
    let tick = state_id::tick_with_clock_disparity(controller)?;

    Ok(tick
        .epoch::<P>()
        .max(misc::compute_epoch_at_slot::<P>(controller.slot())))
}

/// `POST /eth/v1/validator/duties/ptc/{epoch}`
pub async fn validator_ptc_duties<P: Preset, W: Wait>(
    State(controller): State<ApiController<P, W>>,
    EthPath(epoch): EthPath<Epoch>,
    EthJson(validator_indices): EthJson<Vec<ValidatorIndex>>,
) -> Result<EthResponse<Vec<ValidatorPTCDutyResponse>>, Error> {
    let current_epoch = current_epoch_with_clock_disparity(&controller)?;

    if epoch > current_epoch.saturating_add(1) {
        return Err(Error::InvalidEpoch(anyhow!(
            "epoch {epoch} is after the next epoch"
        )));
    }

    if epoch < controller.chain_config().gloas_fork_epoch {
        return Err(Error::InvalidEpoch(anyhow!(
            "epoch {epoch} is before the Gloas fork"
        )));
    }

    if epoch == controller.chain_config().gloas_fork_epoch && current_epoch < epoch {
        return Err(Error::InvalidEpoch(anyhow!(
            "PTC duties for the Gloas fork epoch {epoch} are not available until the fork"
        )));
    }

    let head_state = controller.head_state();
    let head_epoch = accessors::get_current_epoch(&head_state.value);

    // The head state lags the clock at epoch boundaries, and before the Gloas upgrade
    // it has no PTC window.
    let start_slot = misc::compute_start_slot_at_epoch::<P>(epoch);

    let (state, status) = if head_state.value.is_post_gloas()
        && (misc::previous_epoch(head_epoch)..=head_epoch.saturating_add(P::MinSeedLookahead::U64))
            .contains(&epoch)
    {
        (head_state.value, head_state.status)
    } else if epoch >= head_epoch {
        let head = controller.head();

        let state = controller
            .preprocessed_state_for_block_production(head.value.block_root, start_slot)
            .await?;

        (state, head.status)
    } else {
        let WithStatus {
            value: state,
            status,
            // `duties` responses are not supposed to contain a `finalized` field.
            finalized: _,
        } = state_id::state_at_slot(start_slot, &controller)?;

        (state, status)
    };

    let dependent_epoch = ptc_dependent_epoch(controller.chain_config(), epoch);
    let dependent_root = controller.dependent_root(&state, dependent_epoch)?;

    let indices = validator_indices
        .into_iter()
        .collect::<HashSet<ValidatorIndex>>();

    let response = ptc_duties_at_epoch(controller.chain_config(), &state, epoch, &indices)
        .map_err(Error::Internal)?;

    Ok(EthResponse::json(response)
        .dependent_root(dependent_root)
        .execution_optimistic(status.is_optimistic()))
}

/// `GET /eth/v1/validator/duties/proposer/{epoch}`
#[instrument(
    skip_all,
    level = "debug",
    name = "http_api::validator_proposer_duties"
)]
pub async fn validator_proposer_duties<P: Preset, W: Wait>(
    State(chain_config): State<Arc<ChainConfig>>,
    State(controller): State<ApiController<P, W>>,
    EthPath(epoch): EthPath<Epoch>,
) -> Result<EthResponse<Vec<ValidatorProposerDutyResponse>>, Error> {
    get_proposer_duties(chain_config, controller, epoch, false).await
}

// This endpoint is introduced to account for deterministic proposer lookahead
// and return a different `dependent_root` based on current fork.
/// `GET /eth/v2/validator/duties/proposer/{epoch}`
pub async fn validator_proposer_duties_v2<P: Preset, W: Wait>(
    State(chain_config): State<Arc<ChainConfig>>,
    State(controller): State<ApiController<P, W>>,
    EthPath(epoch): EthPath<Epoch>,
) -> Result<EthResponse<Vec<ValidatorProposerDutyResponse>>, Error> {
    get_proposer_duties(chain_config, controller, epoch, true).await
}

async fn get_proposer_duties<P: Preset, W: Wait>(
    chain_config: Arc<ChainConfig>,
    controller: ApiController<P, W>,
    epoch: Epoch,
    post_fulu_check: bool,
) -> Result<EthResponse<Vec<ValidatorProposerDutyResponse>>, Error> {
    let current_epoch = current_epoch_with_clock_disparity(&controller)?;

    if epoch > current_epoch.saturating_add(1) {
        return Err(Error::InvalidEpoch(anyhow!(
            "epoch {epoch} is after the next epoch"
        )));
    }

    let start_slot = misc::compute_start_slot_at_epoch::<P>(epoch);
    let head = controller.head();

    let dependent_epoch = if post_fulu_check && proposer_lookahead_applies(&chain_config, epoch) {
        // Post-Fulu get dependent root for the previous epoch because proposer suffling is done at
        // the last slot of epoch N - 2 with proposer lookahead. We should note that `dependent_root`
        // itself will return block root of the last slot in epoch `epoch` - 1.
        misc::previous_epoch(epoch)
    } else {
        // Pre-Fulu get dependent root for the epoch because proposer suffling is done at
        // the last slot of epoch N - 1
        epoch
    };

    if start_slot >= head.value.slot() {
        let block_root = controller.head().value.block_root;
        // `state_id::state_at_slot` allows only a limited range of empty slots to be processed
        let state = controller
            .preprocessed_state_for_block_production(block_root, start_slot)
            .await?;

        let dependent_root = controller.dependent_root(&state, dependent_epoch)?;
        let response =
            proposer_duties_at_epoch(&chain_config, &state, epoch).map_err(Error::Internal)?;

        return Ok(EthResponse::json(response)
            .dependent_root(dependent_root)
            .execution_optimistic(head.status.is_optimistic()));
    }

    let (proposers, status) = if chain_config.phase_at_epoch(epoch) >= Phase::Fulu {
        let WithStatus {
            value: proposer_lookahead,
            status,
            // `duties` responses are not supposed to contain a `finalized` field.
            finalized: _,
        } = tokio::task::block_in_place(|| controller.proposer_lookahead_at_slot(start_slot))?
            .ok_or(Error::StateNotFound)?;

        let proposers = (&proposer_lookahead)
            .into_iter()
            .take(P::SlotsPerEpoch::USIZE)
            .copied()
            .collect_vec();

        (proposers, status)
    } else if let Some(((_, seed_mix), records)) = tokio::task::block_in_place(|| {
        Ok::<_, AnyhowError>(
            controller
                .active_validators_and_seed_mix_at_epoch(epoch)?
                .zip(controller.validator_records_at_slot(start_slot)?),
        )
    })? {
        let WithStatus { status, .. } = controller
            .status_at_slot(start_slot)?
            .ok_or(Error::StateNotFound)?;

        let proposers = accessors::compute_beacon_proposer_indices::<P>(
            &chain_config,
            records.active.iter().by_vals(),
            &records.effective_balances,
            seed_mix,
            epoch,
        )?;

        (proposers, status)
    } else {
        let WithStatus {
            value: ((partial_validators, effective_balances), randao_mixes),
            status,
            finalized: _,
        } = tokio::task::block_in_place(|| {
            controller.validators_and_randao_mixes_at_slot(start_slot)
        })?
        .ok_or(Error::StateNotFound)?;

        let proposers = accessors::compute_beacon_proposer_indices::<P>(
            &chain_config,
            partial_validators
                .iter()
                .map(|validator| predicates::is_active_validator(validator, epoch)),
            &effective_balances.iter().copied().collect_vec(),
            accessors::compute_seed_mix::<P>(&randao_mixes, epoch)?,
            epoch,
        )?;

        (proposers, status)
    };

    let dependent_slot = misc::compute_start_slot_at_epoch::<P>(dependent_epoch).saturating_sub(1);

    let dependent_root = match controller.block_root_before_or_at_slot(dependent_slot)? {
        Some(dependent_root) => dependent_root,
        None => {
            let state = state_id::state_at_slot(start_slot, &controller)?.value;

            controller.dependent_root(&state, dependent_epoch)?
        }
    };

    let head_state = controller.head_state().value;

    let response = misc::slots_in_epoch::<P>(epoch)?
        .zip(proposers)
        .map(|(slot, validator_index)| {
            Ok(ValidatorProposerDutyResponse {
                pubkey: *accessors::public_key(&*head_state, validator_index)?,
                validator_index,
                slot,
            })
        })
        .collect::<Result<_>>()?;

    Ok(EthResponse::json(response)
        .dependent_root(dependent_root)
        .execution_optimistic(status.is_optimistic()))
}

// TODO(Grandine Team): This returns incorrect duties if called before Altair.
//                      From the [Altair Honest Validator specification]:
//                      > *Note*: The first sync committee from phase 0 to the Altair fork
//                      > will not be known until the fork happens
//
//                      [Altair Honest Validator specification]: https://github.com/ethereum/consensus-specs/blob/0b76c8367ed19014d104e3fbd4718e73f459a748/specs/altair/validator.md#sync-committee-subnet-stability
/// `POST /eth/v1/validator/duties/sync/{epoch}`
#[instrument(
    skip_all,
    level = "debug",
    name = "http_api::validator_sync_committee_duties"
)]
pub async fn validator_sync_committee_duties<P: Preset, W: Wait>(
    State(chain_config): State<Arc<ChainConfig>>,
    State(controller): State<ApiController<P, W>>,
    EthPath(epoch): EthPath<Epoch>,
    EthJson(validator_indices): EthJson<Vec<ValidatorIndex>>,
) -> Result<EthResponse<Vec<ValidatorSyncDutyResponse>>, Error> {
    if chain_config.phase_at_epoch(epoch) < Phase::Altair {
        return Ok(EthResponse::json(vec![]).execution_optimistic(false));
    }

    let requested_period = misc::sync_committee_period::<P>(epoch);
    let head_state = controller.head_state();

    let WithStatus {
        value: committee,
        status,
        // `duties` responses are not supposed to contain a `finalized` field.
        finalized: _,
    } = if let Some(committee) = state_sync_committee(&head_state.value, requested_period) {
        WithStatus {
            value: committee,
            status: head_state.status,
            finalized: head_state.finalized,
        }
    } else {
        let current_epoch = current_epoch_with_clock_disparity(&controller)?;
        let (state_epoch, committee_epoch) = sync_committee_source::<P>(epoch, current_epoch)?;
        let start_slot = misc::compute_start_slot_at_epoch::<P>(state_epoch);

        if chain_config.phase_at_slot::<P>(start_slot) < Phase::Altair {
            return Err(Error::EpochNotInSyncCommitteePeriod);
        }

        let WithStatus {
            value: (current, next),
            status,
            finalized,
        } = tokio::task::block_in_place(|| controller.sync_committees_at_slot(start_slot))?
            .ok_or(Error::StateNotFound)?;

        WithStatus {
            value: match committee_epoch {
                SyncCommitteeEpoch::Current => current,
                SyncCommitteeEpoch::Next => next,
            },
            status,
            finalized,
        }
    };

    let state = head_state.value;

    let duties = validator_indices
        .into_iter()
        .map(|validator_index| {
            let validator_pubkey = accessors::public_key(&state, validator_index)
                .map_err(|_| Error::InvalidValidatorIndex(validator_index))?;

            let validator_sync_committee_indices = committee
                .pubkeys
                .iter()
                .enumerate()
                .filter_map(|(index, pubkey)| (pubkey == validator_pubkey).then_some(index))
                .collect_vec();

            if validator_sync_committee_indices.is_empty() {
                return Ok(None);
            }

            Ok(Some(ValidatorSyncDutyResponse {
                pubkey: *validator_pubkey,
                validator_index,
                validator_sync_committee_indices,
            }))
        })
        .filter_map(Result::transpose)
        .collect::<Result<_, Error>>()?;

    Ok(EthResponse::json(duties).execution_optimistic(status.is_optimistic()))
}

fn state_sync_committee<P: Preset>(
    beacon_state: &BeaconState<P>,
    requested_period: SyncCommitteePeriod,
) -> Option<Arc<Hc<SyncCommittee<P>>>> {
    let state = beacon_state.post_altair()?;
    let state_epoch = misc::compute_epoch_at_slot::<P>(state.slot());
    let state_period = misc::sync_committee_period::<P>(state_epoch);

    match sync_committee_epoch(requested_period, state_period)? {
        SyncCommitteeEpoch::Current => Some(state.current_sync_committee().clone_arc()),
        SyncCommitteeEpoch::Next => Some(state.next_sync_committee().clone_arc()),
    }
}

// A state carries the committees of its own period and the next one.
const fn sync_committee_epoch(
    requested_period: SyncCommitteePeriod,
    state_period: SyncCommitteePeriod,
) -> Option<SyncCommitteeEpoch> {
    if requested_period == state_period {
        Some(SyncCommitteeEpoch::Current)
    } else if requested_period == state_period.saturating_add(1) {
        Some(SyncCommitteeEpoch::Next)
    } else {
        None
    }
}

// Used when the head state does not carry the requested period, e.g. while it still lags in the
// previous period. The state at the current epoch then carries the next period's committee.
fn sync_committee_source<P: Preset>(
    requested_epoch: Epoch,
    current_epoch: Epoch,
) -> Result<(Epoch, SyncCommitteeEpoch), Error> {
    let requested_period = misc::sync_committee_period::<P>(requested_epoch);
    let state_epoch = requested_epoch.min(current_epoch);
    let state_period = misc::sync_committee_period::<P>(state_epoch);

    sync_committee_epoch(requested_period, state_period)
        .map(|committee_epoch| (state_epoch, committee_epoch))
        .ok_or(Error::EpochNotInSyncCommitteePeriod)
}

/// `GET /eth/v1/validator/aggregate_attestation`
#[instrument(
    skip_all,
    level = "debug",
    name = "http_api::validator_aggregate_attestation"
)]
pub async fn validator_aggregate_attestation<P: Preset, W: Wait>(
    State(chain_config): State<Arc<ChainConfig>>,
    State(controller): State<ApiController<P, W>>,
    State(attestation_agg_pool): State<Arc<AttestationAggPool<P, W>>>,
    EthQuery(query): EthQuery<AggregateAttestationQuery>,
) -> Result<EthResponse<Attestation<P>>, Error> {
    let AggregateAttestationQuery {
        attestation_data_root,
        slot,
    } = query;

    let phase = chain_config.phase_at_slot::<P>(slot);
    let epoch = misc::compute_epoch_at_slot::<P>(slot);

    let attestation = attestation_agg_pool
        .best_aggregate_attestation_by_data_root(attestation_data_root, epoch)
        .await
        .ok_or(Error::AttestationNotFound)?;

    let block_root = attestation.data.beacon_block_root;
    let is_valid = is_attested_node_valid(&controller, phase, attestation.data)?;

    if !is_valid {
        return Err(Error::BlockNotValidatedForAggregation { block_root });
    }

    let attestation = if phase < Phase::Electra {
        Attestation::Phase0(attestation.into_phase0_attestation())
    } else if phase < Phase::Gloas {
        operation_pools::convert_to_electra_attestation(attestation).map(Attestation::Electra)?
    } else {
        operation_pools::convert_to_electra_attestation(attestation)
            .map(|electra| Attestation::Gloas(electra.into()))?
    };

    Ok(EthResponse::json(attestation))
}

/// `GET /eth/v2/validator/aggregate_attestation`
#[instrument(
    skip_all,
    level = "debug",
    name = "http_api::validator_aggregate_attestation_v2"
)]
pub async fn validator_aggregate_attestation_v2<P: Preset, W: Wait>(
    State(chain_config): State<Arc<ChainConfig>>,
    State(controller): State<ApiController<P, W>>,
    State(attestation_agg_pool): State<Arc<AttestationAggPool<P, W>>>,
    EthQuery(query): EthQuery<AggregateAttestationV2Query>,
    headers: HeaderMap,
) -> Result<EthResponse<Attestation<P>, (), JsonOrSsz>, Error> {
    let AggregateAttestationV2Query {
        attestation_data_root,
        committee_index,
        slot,
    } = query;

    let phase = chain_config.phase_at_slot::<P>(slot);
    let epoch = misc::compute_epoch_at_slot::<P>(slot);

    let attestation = attestation_agg_pool
        .best_aggregate_attestation_by_data_root_and_committee_index(
            attestation_data_root,
            epoch,
            committee_index,
        )
        .await
        .ok_or(Error::AttestationNotFound)?;

    let block_root = attestation.data.beacon_block_root;
    let is_valid = is_attested_node_valid(&controller, phase, attestation.data)?;

    if !is_valid {
        return Err(Error::BlockNotValidatedForAggregation { block_root });
    }

    let attestation = if phase < Phase::Electra {
        Attestation::Phase0(attestation.into_phase0_attestation())
    } else if phase < Phase::Gloas {
        operation_pools::convert_to_electra_attestation(attestation).map(Attestation::Electra)?
    } else {
        operation_pools::convert_to_electra_attestation(attestation)
            .map(|electra| Attestation::Gloas(electra.into()))?
    };

    Ok(EthResponse::json_or_ssz(attestation, &headers)?.version(phase))
}

/// `GET /eth/v1/validator/blinded_blocks/{slot}`
#[instrument(skip_all, level = "debug", name = "http_api::validator_blinded_block")]
pub async fn validator_blinded_block<P: Preset, W: Wait>(
    State(chain_config): State<Arc<ChainConfig>>,
    State(block_producer): State<Arc<BlockProducer<P, W>>>,
    State(controller): State<ApiController<P, W>>,
    State(validator_config): State<Arc<ValidatorConfig>>,
    EthPath(slot): EthPath<Slot>,
    EthQuery(query): EthQuery<ValidatorBlockQuery>,
) -> Result<EthResponse<ValidatorBlindedBlock<P>>, Error> {
    let ValidatorBlockQuery {
        randao_reveal,
        graffiti,
        skip_randao_verification,
    } = query;

    if skip_randao_verification && !randao_reveal.is_empty() {
        return Err(Error::InvalidRandaoReveal);
    }

    let (block_root, beacon_state) =
        proposal_parent(&chain_config, &block_producer, &controller, slot).await?;

    let Ok(proposer_index) = accessors::get_beacon_proposer_index(&chain_config, &beacon_state)
    else {
        // accessors::get_beacon_proposer_index can only fail if head state has no active validators.
        warn_with_peers!(
            "failed to produce blinded beacon block: head state has no active validators"
        );
        return Err(Error::UnableToProduceBlindedBlock);
    };

    let public_key = accessors::public_key(&beacon_state, proposer_index)?;

    let block_build_context = block_producer.new_build_context(
        beacon_state.clone_arc(),
        block_root,
        proposer_index,
        BlockBuildOptions {
            graffiti,
            disable_blockprint_graffiti: validator_config.disable_blockprint_graffiti,
            skip_randao_verification,
            ..BlockBuildOptions::default()
        },
    );

    let execution_payload_header_handle =
        block_build_context.get_execution_payload_header(*public_key);

    let local_execution_payload_handle = block_build_context.get_local_execution_payload();

    let blinded_block = block_build_context
        .build_blinded_beacon_block(
            randao_reveal,
            execution_payload_header_handle,
            local_execution_payload_handle,
            None,
        )
        .await?
        .ok_or(Error::UnableToProduceBlindedBlock)?
        .0
        .value
        .into_blinded();

    ensure_validator_block_extends_valid_payload(&controller, &blinded_block, slot).await?;

    let version = blinded_block.phase();

    Ok(EthResponse::json(blinded_block).version(version))
}

// The block a proposal for `slot` builds on, with its state at `slot`.
// That is the head, or its parent if the head is to be re-orged.
// `BlockProducer::reorg_parent_state` decides whether a re-org can build on the parent.
async fn proposal_parent<P: Preset, W: Wait>(
    chain_config: &ChainConfig,
    block_producer: &BlockProducer<P, W>,
    controller: &ApiController<P, W>,
    slot: Slot,
) -> Result<(H256, Arc<BeaconState<P>>), Error> {
    let head = controller.head().value;
    let head_root = head.block_root;
    let parent_root = head.parent_root();

    let head_state = controller
        .preprocessed_state_for_block_production(head_root, slot)
        .await?;

    // The head may have changed since it was read. Only its parent counts as a re-org.
    if controller.proposer_head(slot) != parent_root {
        return Ok((head_root, head_state));
    }

    // A failure here is left to the endpoint, which computes the proposer of the state it builds on.
    let Ok(proposer_index) = accessors::get_beacon_proposer_index(chain_config, &head_state) else {
        return Ok((head_root, head_state));
    };

    match block_producer
        .reorg_parent_state(parent_root, slot, proposer_index)
        .await
    {
        Ok(parent_state) => {
            info_with_peers!(
                "re-orging head {head_root:?} by building on {parent_root:?} at slot {slot}",
            );

            Ok((parent_root, parent_state))
        }
        Err(error) => {
            warn_with_peers!(
                "building on head {head_root:?} instead of re-orging it \
                 by building on {parent_root:?} at slot {slot}: {error:?}",
            );

            Ok((head_root, head_state))
        }
    }
}

// Refuses a block that extends a payload the execution engine has not validated.
// The validator client would sign it, which the optimistic sync rules forbid.
// Same rule and wait as `Validator::propose`, so both kinds of validators decide the same way.
async fn ensure_extends_valid_payload<P: Preset, W: Wait>(
    controller: &ApiController<P, W>,
    block: &(impl traits::BeaconBlock<P> + Sync),
    slot: Slot,
) -> Result<(), Error> {
    let status = controller.wait_for_valid_extended_payload(block).await;

    if status.is_some_and(PayloadStatus::is_valid) {
        return Ok(());
    }

    warn_with_peers!(
        "refusing to produce block for slot {slot} \
         because it extends a payload that is not fully validated (status: {status:?})",
    );

    Err(Error::HeadIsOptimistic)
}

async fn ensure_validator_block_extends_valid_payload<P: Preset, W: Wait>(
    controller: &ApiController<P, W>,
    block: &ValidatorBlindedBlock<P>,
    slot: Slot,
) -> Result<(), Error> {
    match block {
        ValidatorBlindedBlock::BlindedBeaconBlock(block) => {
            ensure_extends_valid_payload(controller, block, slot).await
        }
        ValidatorBlindedBlock::BeaconBlock(block) => {
            ensure_extends_valid_payload(controller, block, slot).await
        }
    }
}

/// `GET /eth/v2/validator/blocks/{slot}`
#[expect(clippy::type_complexity)]
#[instrument(skip_all, level = "debug", name = "http_api::validator_block")]
pub async fn validator_block<P: Preset, W: Wait>(
    State(chain_config): State<Arc<ChainConfig>>,
    State(block_producer): State<Arc<BlockProducer<P, W>>>,
    State(controller): State<ApiController<P, W>>,
    State(validator_config): State<Arc<ValidatorConfig>>,
    EthPath(slot): EthPath<Slot>,
    EthQuery(query): EthQuery<ValidatorBlockQuery>,
    headers: HeaderMap,
) -> Result<EthResponse<APIBlock<BeaconBlock<P>, P>, (), JsonOrSsz>, Error> {
    let ValidatorBlockQuery {
        randao_reveal,
        graffiti,
        skip_randao_verification,
    } = query;

    if skip_randao_verification && !randao_reveal.is_empty() {
        return Err(Error::InvalidRandaoReveal);
    }

    let (block_root, beacon_state) =
        proposal_parent(&chain_config, &block_producer, &controller, slot).await?;
    let proposer_index = accessors::get_beacon_proposer_index(&chain_config, &beacon_state)?;

    let block_build_context = block_producer.new_build_context(
        beacon_state.clone_arc(),
        block_root,
        proposer_index,
        BlockBuildOptions {
            graffiti,
            disable_blockprint_graffiti: validator_config.disable_blockprint_graffiti,
            skip_randao_verification,
            ..BlockBuildOptions::default()
        },
    );

    let local_execution_payload_handle = block_build_context.get_local_execution_payload();

    let (beacon_block, _, _) = block_build_context
        .build_beacon_block(randao_reveal, local_execution_payload_handle, None)
        .await?
        .ok_or(Error::UnableToProduceBeaconBlock)?;

    ensure_extends_valid_payload(&controller, &beacon_block.value, slot).await?;

    let version = beacon_block.value.phase();

    Ok(EthResponse::json_or_ssz(beacon_block.into(), &headers)?.version(version))
}

/// `GET /eth/v3/validator/blocks/{slot}`
#[expect(clippy::type_complexity)]
#[instrument(skip_all, level = "debug", name = "http_api::validator_block_v3")]
pub async fn validator_block_v3<P: Preset, W: Wait>(
    State(chain_config): State<Arc<ChainConfig>>,
    State(block_producer): State<Arc<BlockProducer<P, W>>>,
    State(controller): State<ApiController<P, W>>,
    State(validator_config): State<Arc<ValidatorConfig>>,
    EthPath(slot): EthPath<Slot>,
    EthQuery(query): EthQuery<ValidatorBlockQueryV3>,
    headers: HeaderMap,
) -> Result<EthResponse<APIBlock<ValidatorBlindedBlock<P>, P>, (), JsonOrSsz>, Error> {
    let ValidatorBlockQueryV3 {
        randao_reveal,
        graffiti,
        skip_randao_verification,
        builder_boost_factor,
    } = query;

    if skip_randao_verification && !randao_reveal.is_empty() {
        return Err(Error::InvalidRandaoReveal);
    }

    let (block_root, beacon_state) =
        proposal_parent(&chain_config, &block_producer, &controller, slot).await?;

    if beacon_state.is_post_gloas() {
        return Err(Error::StatePostGloas);
    }

    let Ok(proposer_index) = accessors::get_beacon_proposer_index(&chain_config, &beacon_state)
    else {
        // accessors::get_beacon_proposer_index can only fail if head state has no active validators.
        warn_with_peers!(
            "failed to produce blinded beacon block: head state has no active validators"
        );
        return Err(Error::UnableToProduceBeaconBlock);
    };

    let public_key = accessors::public_key(&beacon_state, proposer_index)?;

    let builder_boost_factor = builder_boost_factor
        .map(Uint256::from_u64)
        .unwrap_or_else(|| {
            block_producer
                .proposer_configs()
                .builder_boost_factor(*public_key)
        });

    let block_build_context = block_producer.new_build_context(
        beacon_state.clone_arc(),
        block_root,
        proposer_index,
        BlockBuildOptions {
            graffiti,
            disable_blockprint_graffiti: validator_config.disable_blockprint_graffiti,
            skip_randao_verification,
            builder_boost_factor,
            ..BlockBuildOptions::default()
        },
    );

    let execution_payload_header_handle =
        block_build_context.get_execution_payload_header(*public_key);

    let local_execution_payload_handle = block_build_context.get_local_execution_payload();

    let (validator_block, block_rewards, _) = block_build_context
        .build_blinded_beacon_block(
            randao_reveal,
            execution_payload_header_handle,
            local_execution_payload_handle,
            None,
        )
        .await?
        .ok_or(Error::UnableToProduceBeaconBlock)?;

    ensure_validator_block_extends_valid_payload(&controller, &validator_block.value, slot).await?;

    let mev = validator_block.mev;
    let version = validator_block.value.phase();
    let blinded = validator_block.value.is_blinded();

    let consensus_block_value = block_rewards
        .map(|rewards| Uint256::from_u64(rewards.total).saturating_mul(WEI_IN_GWEI))
        .or_else(|| {
            warn_with_peers!(
                "unable to calculate block rewards for validator block (blinded: {blinded}) \
                at slot {slot}",
            );

            None
        });

    Ok(EthResponse::json_or_ssz(validator_block.into(), &headers)?
        .version(version)
        .consensus_block_value(consensus_block_value)
        .execution_payload_blinded(blinded)
        .execution_payload_value(mev.unwrap_or_default()))
}

/// `POST /eth/v4/validator/blocks/{slot}`
#[expect(clippy::type_complexity)]
#[expect(clippy::too_many_arguments)]
#[instrument(skip_all, level = "debug", name = "http_api::validator_block_v4")]
pub async fn validator_block_v4<P: Preset, W: Wait>(
    State(chain_config): State<Arc<ChainConfig>>,
    State(block_producer): State<Arc<BlockProducer<P, W>>>,
    State(controller): State<ApiController<P, W>>,
    State(validator_config): State<Arc<ValidatorConfig>>,
    EthPath(slot): EthPath<Slot>,
    EthQuery(query): EthQuery<ValidatorBlockQueryV4>,
    headers: HeaderMap,
    EthJsonOrSsz(builder_config, _): EthJsonOrSsz<
        GloasBuilderConfig,
        BuilderConfigPhaseDeserializer,
    >,
) -> Result<EthResponse<APIBlock<BeaconBlock<P>, P>, (), JsonOrSsz>, Error> {
    let ValidatorBlockQueryV4 {
        randao_reveal,
        graffiti,
        skip_randao_verification,
        include_payload,
    } = query;

    ensure_post_gloas_request(&headers)?;

    let GloasBuilderConfig {
        min_bid,
        builder_boost_factor,
        builders,
    } = builder_config;

    if skip_randao_verification && !randao_reveal.is_empty() {
        return Err(Error::InvalidRandaoReveal);
    }

    let (head_block_root, beacon_state) =
        proposal_parent(&chain_config, &block_producer, &controller, slot).await?;

    if !beacon_state.is_post_gloas() {
        return Err(Error::StatePreGloas);
    }

    let proposer_index = accessors::get_beacon_proposer_index(&chain_config, &beacon_state)?;

    let block_build_context = block_producer.new_build_context(
        beacon_state.clone_arc(),
        head_block_root,
        proposer_index,
        BlockBuildOptions {
            graffiti,
            disable_blockprint_graffiti: validator_config.disable_blockprint_graffiti,
            skip_randao_verification,
            builder_boost_factor: Uint256::from_u64(builder_boost_factor),
            min_bid,
        },
    );

    let local_execution_payload_handle = block_build_context.get_local_execution_payload();

    let builder_api_bids_handle = block_build_context.get_builder_api_bids(builders);

    let (validator_block, block_rewards, builder_url) = block_build_context
        .build_beacon_block(
            randao_reveal,
            local_execution_payload_handle,
            builder_api_bids_handle,
        )
        .await?
        .ok_or(Error::UnableToProduceBeaconBlock)?;

    ensure_extends_valid_payload(&controller, &validator_block.value, slot).await?;

    let beacon_block_root = validator_block.value.hash_tree_root();
    let version = validator_block.value.phase();

    // Local payload value when self-building, bid value when committing to a builder bid.
    let mev = validator_block.mev;
    let consensus_block_value = block_rewards
        .map(|rewards| Uint256::from_u64(rewards.total).saturating_mul(WEI_IN_GWEI))
        .or_else(|| {
            warn_with_peers!(
                "unable to calculate block rewards for validator block at slot {slot}",
            );

            None
        });

    let self_built = validator_block
        .value
        .payload_bid()
        .is_some_and(|bid| bid.builder_index == BUILDER_INDEX_SELF_BUILD);

    let payload_included = include_payload && self_built;

    let api_block = if payload_included {
        let (execution_payload_envelope, blobs, kzg_proofs) = block_producer
            .build_local_execution_payload_envelope_contents(beacon_block_root, head_block_root)
            .await
            .ok_or(Error::ExecutionPayloadNotAvailable)?;

        APIBlock::WithContents(Box::new(BlockContents {
            block: validator_block.value,
            execution_payload_envelope,
            blobs,
            kzg_proofs,
        }))
    } else {
        // For an external-builder block the builder publishes its own envelope, so cache nothing.
        // For a self-built block, record where the envelope endpoints can rebuild its contents.
        if self_built {
            block_producer
                .cache_self_built_block_parent(beacon_block_root, head_block_root)
                .await;
        }

        validator_block.into()
    };

    Ok(EthResponse::json_or_ssz(api_block, &headers)?
        .version(version)
        .consensus_block_value(consensus_block_value)
        .execution_payload_value(mev.unwrap_or_default())
        .execution_payload_included(payload_included)
        .builder_url(builder_url))
}

/// `GET /eth/v1/validator/attestation_data`
#[expect(clippy::too_many_lines)]
#[instrument(
    skip_all,
    level = "debug",
    name = "http_api::validator_attestation_data"
)]
pub async fn validator_attestation_data<P: Preset, W: Wait>(
    State(controller): State<ApiController<P, W>>,
    State(event_channels): State<Arc<EventChannels<P>>>,
    State(metrics): State<Option<Arc<Metrics>>>,
    State(validator_config): State<Arc<ValidatorConfig>>,
    EthQuery(query): EthQuery<AttestationDataQuery>,
    headers: HeaderMap,
) -> Result<EthResponse<AttestationData, (), JsonOrSsz>, Error> {
    const BLOCK_EVENT_WAIT_TIMEOUT: Duration = Duration::from_secs(1);
    const PAYLOAD_STATUS_POLL_INTERVAL: Duration = Duration::from_millis(50);

    let _timer = metrics.map(|metrics| metrics.validator_api_attestation_data_times.start_timer());

    let AttestationDataQuery {
        committee_index,
        slot,
    } = query;

    let phase_at_slot = controller.chain_config().phase_at_slot::<P>(slot);

    let committee_index = match committee_index {
        Some(committee_index) => committee_index,
        None if phase_at_slot < Phase::Electra => return Err(Error::CommitteeIndexMissing),
        None => 0,
    };

    let WithStatus {
        value: head,
        status,
        ..
    } = controller.head();

    let head_slot = head.slot();
    let max_empty_slots = validator_config.max_empty_slots;

    if head_slot.saturating_add(max_empty_slots) < slot {
        return Err(Error::HeadFarBehind {
            head_slot,
            max_empty_slots,
            slot,
        });
    }

    let requested_epoch = misc::compute_epoch_at_slot::<P>(slot);
    let previous_epoch = misc::previous_epoch(misc::compute_epoch_at_slot::<P>(head_slot));

    // Prevent DoS attacks by limiting how far in the past the attested block can be searched.
    if requested_epoch < previous_epoch {
        return Err(Error::EpochBeforePrevious);
    }

    let mut block_root;
    let mut state;

    // Post-Gloas the payload an attestation relies on depends on which node of the block it votes for.
    let attests_full_node = |block_root, block_slot| -> Result<bool, Error> {
        Ok(phase_at_slot >= Phase::Gloas
            && attested_payload_present(&controller, block_root, block_slot, slot)?)
    };

    let own_status = if slot < head_slot {
        // Search for the latest canonical block before or at slot.
        let block = controller
            .stored_block_by_slot(slot)?
            .ok_or(Error::BlockNotFound)?;

        block_root = block.value.root;
        state = controller
            .state_before_or_at_slot(block_root, slot)
            .ok_or(Error::StateNotFound)?;
        block.status
    } else {
        block_root = head.block_root;
        state = controller.state_by_chain_link(&head);
        status
    };

    // The node the wait checks is the node the attestation votes for.
    // It also gives `index`.
    let mut full = attests_full_node(block_root, state.latest_block_header().slot)?;

    let is_optimistic = controller
        .node_payload_status(block_root, full)
        .unwrap_or(own_status)
        .is_optimistic();

    // A late block cannot change the attested block of a past slot.
    // Late blocks are only counted for the current slot.
    let should_wait_for_late_block = slot >= controller.slot()
        && validator_config.attesting_waits_for_late_blocks::<P>(slot)
        && controller.has_current_slot_blocks_in_processing();

    if is_optimistic || should_wait_for_late_block {
        let mut block_events = event_channels.receiver_for(Topic::Block);

        // Post-Gloas blocks do not get a block event when they become fully validated.
        // Polling catches that.
        let mut poll = interval(PAYLOAD_STATUS_POLL_INTERVAL);

        let result = timeout(BLOCK_EVENT_WAIT_TIMEOUT, async {
            loop {
                tokio::select! {
                    _ = block_events.recv() => {}
                    _ = poll.tick() => {}
                }

                let head = controller.head().value;

                if head.block_root != block_root && head.slot() <= slot {
                    let head_full = match attests_full_node(head.block_root, head.slot()) {
                        Ok(head_full) => head_full,
                        Err(error) => break Err(error),
                    };

                    if controller
                        .node_payload_status(head.block_root, head_full)
                        .is_some_and(PayloadStatus::is_valid)
                    {
                        debug_with_peers!(
                            "fork choice head changed (new head: {:?})",
                            head.block_root,
                        );

                        block_root = head.block_root;
                        state = controller.state_by_chain_link(&head);
                        full = head_full;

                        break Ok(());
                    }
                }

                if !is_optimistic {
                    continue;
                }

                // A rejected payload of its own only moves the vote to its empty node.
                // `Invalid` there means the block itself is dead.
                let status = match controller.node_payload_status(block_root, full) {
                    Some(status) if full && status.is_invalid() => {
                        full = false;
                        controller.node_payload_status(block_root, false)
                    }
                    status => status,
                };

                match status {
                    Some(status) if status.is_valid() => {
                        debug_with_peers!("fork choice head became fully validated");
                        break Ok(());
                    }
                    Some(status) if status.is_invalid() => {
                        debug_with_peers!("fork choice head was found to be invalid");
                        break Err(Error::HeadIsOptimistic);
                    }
                    _ => {}
                }
            }
        })
        .await;

        match result {
            Ok(outcome) => outcome?,
            Err(error) if is_optimistic => {
                debug_with_peers!(
                    "timed out while waiting for chain head to become fully validated: {error:?}",
                );

                return Err(Error::HeadIsOptimistic);
            }
            Err(error) => {
                debug_with_peers!(
                    "timed out while waiting for current slot block to be processed: {error:?}",
                );
            }
        }
    }

    // Post-Gloas `index` says whether the attestation votes for the block's full node.
    // Taken from the node the wait checked.
    // Working it out again could vote for a payload nobody checked.
    // `full` is always false before Gloas and for a block from `slot` itself.
    // See: https://github.com/ethereum/consensus-specs/blob/v1.7.0-alpha.5/specs/gloas/validator.md#attestation
    let index = if phase_at_slot < Phase::Electra {
        committee_index
    } else {
        u64::from(full)
    };

    if state.slot() < slot {
        state = tokio::task::spawn_blocking(move || {
            controller.preprocessed_state_post_block_blocking(block_root, slot)
        })
        .await?
        .map_err(Error::UnableToProduceAttestation)?;
    }

    let target = Checkpoint {
        epoch: requested_epoch,
        root: accessors::epoch_boundary_block_root(&state, block_root),
    };

    let attestation_data = AttestationData {
        slot,
        index,
        beacon_block_root: block_root,
        source: state.current_justified_checkpoint(),
        target,
    };

    EthResponse::json_or_ssz(attestation_data, &headers).map_err(Into::into)
}

/// `POST /eth/v1/validator/beacon_committee_subscriptions`
#[instrument(
    skip_all,
    level = "debug",
    name = "http_api::validator_subscribe_to_beacon_committee"
)]
pub async fn validator_subscribe_to_beacon_committee<P: Preset, W: Wait>(
    State(controller): State<ApiController<P, W>>,
    State(subnet_service_tx): State<UnboundedSender<ToSubnetService>>,
    EthJson(subscriptions): EthJson<Vec<BeaconCommitteeSubscription>>,
) -> Result<(), Error> {
    let current_state = controller.preprocessed_state_at_current_slot().await?;
    let (sender, receiver) = futures::channel::oneshot::channel();

    subscriptions.iter().try_for_each(|subscription| {
        let BeaconCommitteeSubscription {
            committees_at_slot,
            slot,
            ..
        } = *subscription;

        let epoch = misc::compute_epoch_at_slot::<P>(slot);

        let (state, relative_epoch) = match accessors::relative_epoch(&current_state, epoch) {
            Ok(relative_epoch) => (current_state.clone_arc(), relative_epoch),
            Err(_) => {
                let start_slot = misc::compute_start_slot_at_epoch::<P>(epoch);
                let state_with_status = state_id::state_at_slot(start_slot, &controller)?;

                (state_with_status.value, RelativeEpoch::Current)
            }
        };

        let computed = accessors::get_committee_count_per_slot(&state, relative_epoch)?;
        let requested = committees_at_slot;

        ensure!(
            requested == computed,
            Error::CommitteesAtSlotMismatch {
                requested,
                computed,
            },
        );

        // TODO(Grandine Team): Some API clients do not set `validator_index`.
        //                      See <https://github.com/attestantio/vouch/issues/75>.
        // let committee = accessors::beacon_committee(&state, slot, committee_index)?;
        // ensure!(
        //     committee.into_iter().contains(&validator_index),
        //     Error::ValidatorNotInCommittee { validator_index },
        // );

        Ok(())
    })?;

    ToSubnetService::UpdateBeaconCommitteeSubscriptions(controller.slot(), subscriptions, sender)
        .send(&subnet_service_tx);

    receiver.await??;

    Ok(())
}

/// `POST /eth/v1/validator/sync_committee_subscriptions`
#[instrument(
    skip_all,
    level = "debug",
    name = "http_api::validator_subscribe_to_sync_committees"
)]
pub async fn validator_subscribe_to_sync_committees<P: Preset, W: Wait>(
    State(controller): State<ApiController<P, W>>,
    State(subnet_service_tx): State<UnboundedSender<ToSubnetService>>,
    EthJson(subscriptions): EthJson<Vec<SyncCommitteeSubscription>>,
) -> Result<(), Error> {
    let current_epoch = misc::compute_epoch_at_slot::<P>(controller.slot());

    ToSubnetService::UpdateSyncCommitteeSubscriptions(current_epoch, subscriptions)
        .send(&subnet_service_tx);

    Ok(())
}

/// `GET /eth/v1/validator/sync_committee_contribution`
#[instrument(
    skip_all,
    level = "debug",
    name = "http_api::validator_sync_committee_contribution"
)]
pub async fn validator_sync_committee_contribution<P: Preset, W: Wait>(
    State(sync_committee_agg_pool): State<Arc<SyncCommitteeAggPool<P, W>>>,
    EthQuery(query): EthQuery<SyncCommitteeContributionQuery>,
) -> Result<EthResponse<SyncCommitteeContribution<P>>, Error> {
    let SyncCommitteeContributionQuery {
        slot,
        beacon_block_root,
        subcommittee_index,
    } = query;

    if subcommittee_index >= SyncCommitteeSubnetCount::U64 {
        return Err(Error::SubcommitteeIndexNotInRange {
            subcommittee_index,
            range: 0..SyncCommitteeSubnetCount::U64,
        });
    }

    let data = sync_committee_agg_pool
        .best_subcommittee_contribution(slot, beacon_block_root, subcommittee_index)
        .await;

    Ok(EthResponse::json(data))
}

/// `GET /eth/v1/validator/execution_payload_envelopes/{slot}/{beacon_block_root}`
#[instrument(
    skip_all,
    level = "debug",
    name = "http_api::validator_execution_payload_envelope"
)]
pub async fn validator_execution_payload_envelope<P: Preset, W: Wait>(
    State(chain_config): State<Arc<ChainConfig>>,
    State(block_producer): State<Arc<BlockProducer<P, W>>>,
    EthPath((slot, beacon_block_root)): EthPath<(Slot, H256)>,
    headers: HeaderMap,
) -> Result<EthResponse<ExecutionPayloadEnvelope<P>, (), JsonOrSsz>, Error> {
    let Some((envelope, ..)) = block_producer
        .cached_execution_payload_envelope_contents(beacon_block_root)
        .await
    else {
        return Err(Error::ExecutionPayloadEnvelopeNotFound);
    };

    let envelope_slot = envelope.payload.slot_number;
    if envelope_slot != slot {
        return Err(Error::ExecutionPayloadEnvelopeSlotMismatch {
            requested_slot: slot,
            envelope_slot,
        });
    }

    let phase = chain_config.phase_at_slot::<P>(slot);

    Ok(EthResponse::json_or_ssz(envelope, &headers)?.version(phase))
}

/// `GET /eth/v1/validator/payload_attestation_data/{slot}`
#[instrument(
    level = "debug",
    name = "http_api::validator_payload_attestation_data",
    skip_all
)]
pub async fn validator_payload_attestation_data<P: Preset, W: Wait>(
    State(controller): State<ApiController<P, W>>,
    State(metrics): State<Option<Arc<Metrics>>>,
    State(validator_config): State<Arc<ValidatorConfig>>,
    EthQuery(query): EthQuery<PayloadAttestationDataQuery>,
    headers: HeaderMap,
) -> Result<EthResponse<PayloadAttestationData, (), JsonOrSsz>, Error> {
    let _timer = metrics.map(|metrics| {
        metrics
            .validator_api_payload_attestation_data_times
            .start_timer()
    });

    let PayloadAttestationDataQuery { slot } = query;

    let head = controller.head().value;

    let head_slot = head.slot();
    let max_empty_slots = validator_config.max_empty_slots;

    if head_slot.saturating_add(max_empty_slots) < slot {
        return Err(Error::HeadFarBehind {
            head_slot,
            max_empty_slots,
            slot,
        });
    }

    // No block for the slot has been seen; the validator must not attest.
    if head_slot < slot {
        return Err(Error::BlockNotSeen);
    }

    let requested_epoch = misc::compute_epoch_at_slot::<P>(slot);
    let previous_epoch = misc::previous_epoch(misc::compute_epoch_at_slot::<P>(head_slot));

    // Prevent DoS attacks by limiting how far in the past the attested block can be searched.
    if requested_epoch < previous_epoch {
        return Err(Error::EpochBeforePrevious);
    }

    // Payload attestations report timeliness, not validity.
    // An optimistic block does not stop them.
    let (block_root, mut state, blob_data_available) = if slot < head_slot {
        // Search for the latest canonical block before or at slot.
        let block = controller
            .stored_block_by_slot(slot)?
            .ok_or(Error::BlockNotSeen)?;

        let block_root = block.value.root;
        let state = controller
            .state_before_or_at_slot(block_root, slot)
            .ok_or(Error::StateNotFound)?;
        let blob_data_available = controller
            .indices_of_missing_data_columns(&block.value.block)
            .is_empty();

        (block_root, state, blob_data_available)
    } else {
        let blob_data_available = controller
            .indices_of_missing_data_columns(&head.block)
            .is_empty();

        (
            head.block_root,
            controller.state_by_chain_link(&head),
            blob_data_available,
        )
    };

    // Only an envelope seen before `PAYLOAD_DUE_BPS` counts as present.
    let payload_present = controller.is_payload_present_timely(block_root);

    if state.slot() < slot {
        state = tokio::task::spawn_blocking(move || {
            controller.preprocessed_state_post_block_blocking(block_root, slot)
        })
        .await?
        .map_err(Error::UnableToProduceAttestation)?;
    }

    let version = state.phase();
    let payload_attestation_data = PayloadAttestationData {
        slot,
        beacon_block_root: block_root,
        payload_present,
        blob_data_available,
    };

    Ok(EthResponse::json_or_ssz(payload_attestation_data, &headers)?.version(version))
}

/// `POST /eth/v1/validator/aggregate_and_proofs`
///
/// This deviates from [the specification] by returning errors as [`IndexedError`].
/// Lighthouse does the same thing.
///
/// [the specification]: https://ethereum.github.io/beacon-APIs/
// We box aggregates to reduce the size of various enums.
// It's probably faster to deserialize them directly into `Vec<Box<_>>`.
#[instrument(
    skip_all,
    level = "debug",
    name = "http_api::validator_publish_aggregate_and_proofs_v1"
)]
pub async fn validator_publish_aggregate_and_proofs_v1<P: Preset, W: Wait>(
    State(controller): State<ApiController<P, W>>,
    State(api_to_p2p_tx): State<UnboundedSender<ApiToP2p<P>>>,
    EthJsonOrSszWithOptionalPhase(aggregate_and_proofs, _): EthJsonOrSszWithOptionalPhase<
        SignedAggregateAndProofs<P>,
        SignedAggregateAndProofListFromPhaseDeserializer<P>,
    >,
) -> Result<(), Error> {
    validator_publish_aggregate_and_proofs(&controller, &api_to_p2p_tx, aggregate_and_proofs).await
}

/// `POST /eth/v2/validator/aggregate_and_proofs`
///
/// This deviates from [the specification] by returning errors as [`IndexedError`].
/// Lighthouse does the same thing.
///
/// [the specification]: https://ethereum.github.io/beacon-APIs/
// We box aggregates to reduce the size of various enums.
// It's probably faster to deserialize them directly into `Vec<Box<_>>`.
#[instrument(
    skip_all,
    level = "debug",
    name = "http_api::validator_publish_aggregate_and_proofs_v2"
)]
pub async fn validator_publish_aggregate_and_proofs_v2<P: Preset, W: Wait>(
    State(controller): State<ApiController<P, W>>,
    State(api_to_p2p_tx): State<UnboundedSender<ApiToP2p<P>>>,
    EthJsonOrSsz(aggregate_and_proofs, _): EthJsonOrSsz<
        SignedAggregateAndProofs<P>,
        SignedAggregateAndProofListFromPhaseDeserializer<P>,
    >,
) -> Result<(), Error> {
    validator_publish_aggregate_and_proofs(&controller, &api_to_p2p_tx, aggregate_and_proofs).await
}

async fn validator_publish_aggregate_and_proofs<P: Preset, W: Wait>(
    controller: &ApiController<P, W>,
    api_to_p2p_tx: &UnboundedSender<ApiToP2p<P>>,
    aggregate_and_proofs: SignedAggregateAndProofs<P>,
) -> Result<(), Error> {
    let (successes, failures): (Vec<_>, Vec<_>) = aggregate_and_proofs
        .into_iter()
        .enumerate()
        .map(|(index, aggregate_and_proof)| {
            let (sender, receiver) = futures::channel::oneshot::channel();

            controller.on_api_aggregate_and_proof(aggregate_and_proof.clone_arc(), sender);

            async move {
                let run = async {
                    let validation_outcome = receiver.await??;
                    Ok((aggregate_and_proof, validation_outcome))
                };

                run.await.map_err(|error| IndexedError { index, error })
            }
        })
        .collect::<FuturesOrdered<_>>()
        .collect::<Vec<_>>()
        .await
        .into_iter()
        .partition_result();

    // Send messages after validating all aggregates to make their order deterministic.
    // Doing it above wouldn't work because `FuturesOrdered` polls futures concurrently.
    //
    // Send messages before reporting failures to be consistent with `submit_pool_sync_committees`.
    // By this point votes from accepted aggregates have already been included in fork choice.
    for (aggregate_and_proof, validation_outcome) in successes {
        if validation_outcome == ValidationOutcome::Accept {
            ApiToP2p::PublishAggregateAndProof(aggregate_and_proof).send(api_to_p2p_tx);
        }
    }

    if !failures.is_empty() {
        return Err(Error::InvalidAggregatesAndProofs(failures));
    }

    Ok(())
}

/// `POST /eth/v1/validator/contribution_and_proofs`
///
/// This deviates from [the specification] by returning errors as [`IndexedError`].
/// Lighthouse does the same thing.
///
/// [the specification]: https://ethereum.github.io/beacon-APIs/
pub async fn validator_publish_contributions_and_proofs<P: Preset, W: Wait>(
    State(controller): State<ApiController<P, W>>,
    State(api_to_validator_tx): State<UnboundedSender<ApiToValidator<P>>>,
    EthJson(contributions_and_proofs): EthJson<Vec<SignedContributionAndProof<P>>>,
) -> Result<(), Error> {
    if controller.phase() < Phase::Altair {
        return Err(Error::CurrentSlotHasNoSyncCommittee);
    }

    let (sender, receiver) = futures::channel::oneshot::channel();

    ApiToValidator::SignedContributionsAndProofs(sender, contributions_and_proofs)
        .send(&api_to_validator_tx);

    let failures = receiver.await?.ok_or(Error::SlotHeadNotAvailable)?;

    if !failures.is_empty() {
        return Err(Error::InvalidContributionAndProofs(
            failures
                .into_iter()
                .map(|(index, error)| IndexedError { index, error })
                .collect_vec(),
        ));
    }

    Ok(())
}

/// `POST /eth/v1/validator/prepare_beacon_proposer`
#[instrument(
    skip_all,
    level = "debug",
    name = "http_api::validator_prepare_beacon_proposer"
)]
pub async fn validator_prepare_beacon_proposer<P: Preset, W: Wait>(
    State(block_producer): State<Arc<BlockProducer<P, W>>>,
    EthJson(proposers): EthJson<Vec<ProposerData>>,
) -> Result<(), Error> {
    block_producer.add_new_prepared_proposers(proposers).await;

    Ok(())
}

/// `POST /eth/v1/validator/register_validator`
///
/// This deviates from [the specification] by returning errors as [`IndexedError`].
///
/// [the specification]: https://ethereum.github.io/beacon-APIs/
#[instrument(
    skip_all,
    level = "debug",
    name = "http_api::validator_register_validator"
)]
pub async fn validator_register_validator<P: Preset>(
    State(api_to_validator_tx): State<UnboundedSender<ApiToValidator<P>>>,
    EthJson(registrations): EthJson<Vec<SignedValidatorRegistrationV1>>,
) -> Result<(), Error> {
    // Decompress signatures in blocking task to avoid blocking tokio executor
    let (validator_registrations, errors): (Vec<_>, Vec<_>) =
        tokio::task::spawn_blocking(move || {
            registrations
                .into_iter()
                .enumerate()
                .map(|(index, registration)| {
                    let SignedValidatorRegistrationV1 { message, signature } = registration;

                    match signature.try_into() {
                        Ok(signature) => Ok((message, signature)),
                        Err(error) => Err((index, AnyhowError::new(error))),
                    }
                })
                .partition_result()
        })
        .await?;

    if errors.is_empty() {
        ApiToValidator::ValidatorRegistrations(validator_registrations).send(&api_to_validator_tx);
        Ok(())
    } else {
        Err(Error::InvalidValidatorSignatures(
            errors
                .into_iter()
                .map(|(index, error)| IndexedError { index, error })
                .collect_vec(),
        ))
    }
}

/// `POST /eth/v1/validator/proposer_preferences`
#[instrument(
    skip_all,
    level = "debug",
    name = "http_api::validator_proposer_preferences"
)]
pub async fn validator_proposer_preferences<P: Preset, W: Wait>(
    State(controller): State<ApiController<P, W>>,
    State(block_producer): State<Arc<BlockProducer<P, W>>>,
    State(api_to_p2p_tx): State<UnboundedSender<ApiToP2p<P>>>,
    EthJsonOrSsz(preferences, _): EthJsonOrSsz<
        ContiguousList<Arc<SignedProposerPreferences>, ProposerLookaheadLength<P>>,
        SignedProposerPreferencesListFromPhaseDeserializer<P>,
    >,
) -> Result<(), Error> {
    let (successes, failures): (Vec<_>, Vec<_>) = preferences
        .into_iter()
        .enumerate()
        .map(|(index, signed_preferences)| {
            let (sender, receiver) = futures::channel::oneshot::channel();

            controller.on_api_proposer_preferences(signed_preferences.clone_arc(), sender);

            async move {
                let run = async {
                    let validation_outcome = receiver.await??;
                    Ok((signed_preferences, validation_outcome))
                };

                run.await.map_err(|error| IndexedError { index, error })
            }
        })
        .collect::<FuturesOrdered<_>>()
        .collect::<Vec<_>>()
        .await
        .into_iter()
        .partition_result();

    let mut proposers = vec![];

    for (signed_preferences, validation_outcome) in successes {
        let validator_index = signed_preferences.message.validator_index;
        let fee_recipient = signed_preferences.message.fee_recipient;

        match validation_outcome {
            ValidationOutcome::Accept => {
                ApiToP2p::PublishProposerPreferences(signed_preferences).send(&api_to_p2p_tx);
            }
            ValidationOutcome::Ignore(true) => {}
            ValidationOutcome::Ignore(false) => continue,
        }

        proposers.push(ProposerData {
            validator_index,
            fee_recipient,
        });
    }

    block_producer.add_new_prepared_proposers(proposers).await;

    if !failures.is_empty() {
        return Err(Error::InvalidProposerPreferences(failures));
    }

    Ok(())
}

/// `POST /eth/v1/validator/builder_preferences`
#[instrument(
    skip_all,
    level = "debug",
    name = "http_api::validator_builder_preferences"
)]
pub async fn validator_builder_preferences<P: Preset>(
    State(payload_builder_api): State<Arc<PayloadBuilderApi>>,
    headers: HeaderMap,
    EthJsonOrSsz(entries, _): EthJsonOrSsz<
        ContiguousList<BuilderPreferencesEntry, MaxBuilderPreferencesEntries>,
        BuilderPreferencesEntryListPhaseDeserializer,
    >,
) -> Result<(), Error> {
    ensure_post_gloas_request(&headers)?;

    let payload_builder_api = &payload_builder_api;

    let failures = entries
        .into_iter()
        .enumerate()
        .map(|(index, entry)| async move {
            let BuilderPreferencesEntry {
                proposer_pubkey,
                url,
                auth,
                max_execution_payment,
            } = entry;

            payload_builder_api
                .submit_builder_preferences::<P>(&url, auth, proposer_pubkey, max_execution_payment)
                .await
                .map_err(|error| IndexedError { index, error })
                .err()
        })
        .collect::<FuturesOrdered<_>>()
        .filter_map(core::future::ready)
        .collect::<Vec<_>>()
        .await;

    if !failures.is_empty() {
        return Err(Error::InvalidBuilderPreferences(failures));
    }

    Ok(())
}

/// `POST /eth/v1/validator/liveness/{epoch}`
#[instrument(skip_all, level = "debug", name = "http_api::validator_liveness")]
pub async fn validator_liveness<P: Preset, W: Wait>(
    State(controller): State<ApiController<P, W>>,
    State(api_to_liveness_tx): State<Option<UnboundedSender<ApiToLiveness>>>,
    EthPath(epoch): EthPath<Epoch>,
    EthJson(validators): EthJson<Vec<ValidatorIndex>>,
) -> Result<EthResponse<Vec<ValidatorLivenessResponse>>, Error> {
    let api_to_liveness_tx = api_to_liveness_tx.ok_or(Error::LivenessTrackingNotEnabled)?;
    let state = controller.preprocessed_state_at_current_slot().await?;

    accessors::attestation_epoch(&state, epoch).map_err(Error::InvalidEpoch)?;

    let (sender, receiver) = futures::channel::oneshot::channel();

    ApiToLiveness::CheckLiveness(sender, epoch, validators).send(&api_to_liveness_tx);

    let liveness_data = receiver
        .await??
        .into_iter()
        .map(|(index, is_live)| ValidatorLivenessResponse { index, is_live })
        .collect();

    Ok(EthResponse::json(liveness_data))
}

/// `POST /eth/v1/validator/beacon_committee_selections`
pub async fn validator_beacon_committee_selections() -> Error {
    Error::EndpointNotImplemented
}

/// `POST /eth/v1/validator/sync_committee_selections`
pub async fn validator_sync_committee_selections() -> Error {
    Error::EndpointNotImplemented
}

#[expect(clippy::type_complexity)]
fn validators_and_balances<P: Preset, W: Wait>(
    state_id: &StateId,
    controller: &ApiController<P, W>,
    anchor_checkpoint_provider: &AnchorCheckpointProvider<P>,
) -> Result<WithStatus<(Slot, RawValidatorList, Box<dyn SszListMut<Gwei>>)>, Error> {
    let (slot, response) = match state_id {
        StateId::Head | StateId::Genesis | StateId::Finalized | StateId::Justified => {
            let state = state_id::state(state_id, controller, anchor_checkpoint_provider)?;

            let slot = state.value.slot();

            let response = state.map(|state| {
                let (pubkeys, effective_balances, partial_validators) =
                    state.validators().columns();

                let validators = RawValidatorList::from_columns(
                    pubkeys.clone(),
                    effective_balances.clone(),
                    partial_validators.clone(),
                );

                (validators, state.balances().clone_boxed_mut())
            });

            (slot, Some(response))
        }
        StateId::Slot(slot) => (
            *slot,
            tokio::task::block_in_place(|| controller.validators_and_balances_at_slot(*slot))?,
        ),
        StateId::Root(state_root) => {
            let slot = tokio::task::block_in_place(|| {
                controller.slot_by_state_root_blocking(*state_root)
            })?
            .ok_or(Error::StateNotFound)?
            .value;

            (
                slot,
                tokio::task::block_in_place(|| controller.validators_and_balances_at_slot(slot))?,
            )
        }
    };

    Ok(response
        .ok_or(Error::StateNotFound)?
        .map(|(validators, balances)| (slot, validators, balances)))
}

fn state_validators<P: Preset, W: Wait>(
    controller: &ApiController<P, W>,
    anchor_checkpoint_provider: &AnchorCheckpointProvider<P>,
    state_id: StateId,
    ids_and_statuses: &impl ValidatorIdsAndStatuses,
) -> Result<EthResponse<Vec<StateValidatorResponse>>, Error> {
    let WithStatus {
        value: (slot, validators, balances),
        status,
        finalized,
    } = validators_and_balances(&state_id, controller, anchor_checkpoint_provider)?;

    let epoch = misc::compute_epoch_at_slot::<P>(slot);
    let statuses = ids_and_statuses.statuses();

    let response = |index, validator: Validator, balance| {
        let validator_status = ValidatorStatus::new(&validator, epoch);

        let allowed_by_status = statuses.is_empty()
            || statuses
                .iter()
                .any(|status| status.matches(validator_status));

        allowed_by_status.then_some(StateValidatorResponse {
            index,
            balance,
            status: validator_status,
            validator,
        })
    };

    let validators = if ids_and_statuses.ids().is_empty() {
        izip!(0.., &validators, balances.iter().copied())
            .filter_map(|(index, validator, balance)| response(index, validator, balance))
            .collect()
    } else {
        ids_and_statuses
            .ids()
            .iter()
            .filter_map(|validator_id| validator_id.validator_index(validators.pubkeys()))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .filter_map(|index| {
                let validator = validators.get(index).ok()?;
                let balance = balances.get(index).copied().ok()?;
                response(index, validator, balance)
            })
            .collect()
    };

    Ok(EthResponse::json(validators)
        .execution_optimistic(status.is_optimistic())
        .finalized(finalized))
}

fn state_builders<P: Preset, W: Wait>(
    controller: &ApiController<P, W>,
    anchor_checkpoint_provider: &AnchorCheckpointProvider<P>,
    state_id: StateId,
    ids_and_statuses: &BuilderIdsAndStatusesBody,
) -> Result<EthResponse<Vec<StateBuilderResponse>>, Error> {
    let response = match state_id {
        StateId::Head | StateId::Genesis | StateId::Finalized | StateId::Justified => {
            let state = state_id::state(&state_id, controller, anchor_checkpoint_provider)?;

            let gloas = state.value.post_gloas().ok_or(Error::StatePreGloas)?;

            Some(WithStatus {
                value: (gloas.builders().clone(), gloas.finalized_checkpoint().epoch),
                status: state.status,
                finalized: state.finalized,
            })
        }
        StateId::Slot(slot) => {
            if controller.chain_config().phase_at_slot::<P>(slot) < Phase::Gloas {
                return Err(Error::StatePreGloas);
            }

            tokio::task::block_in_place(|| controller.builders_and_finalized_epoch_at_slot(slot))?
        }
        StateId::Root(state_root) => {
            let slot =
                tokio::task::block_in_place(|| controller.slot_by_state_root_blocking(state_root))?
                    .ok_or(Error::StateNotFound)?
                    .value;

            if controller.chain_config().phase_at_slot::<P>(slot) < Phase::Gloas {
                return Err(Error::StatePreGloas);
            }

            tokio::task::block_in_place(|| controller.builders_and_finalized_epoch_at_slot(slot))?
        }
    };

    let WithStatus {
        value: (builders, finalized_epoch),
        status,
        finalized,
    } = response.ok_or(Error::StateNotFound)?;

    let ids = ids_and_statuses
        .ids()
        .iter()
        .copied()
        .collect::<HashSet<_>>();

    let statuses = ids_and_statuses.statuses();

    let builders = izip!(0.., &builders)
        .filter(|(index, builder)| {
            if !ids.is_empty() {
                let builder_index = BuilderId::BuilderIndex(*index);
                let builder_pubkey = BuilderId::PublicKey(builder.pubkey);

                let allowed_by_id = ids.contains(&builder_index) || ids.contains(&builder_pubkey);

                if !allowed_by_id {
                    return false;
                }
            }

            if !statuses.is_empty() {
                let builder_status = BuilderStatus::new(builder, finalized_epoch);

                let allowed_by_status = statuses.iter().any(|status| status == &builder_status);

                if !allowed_by_status {
                    return false;
                }
            }

            true
        })
        .map(|(index, builder)| StateBuilderResponse {
            index,
            status: BuilderStatus::new(builder, finalized_epoch),
            builder: builder.clone(),
        })
        .collect();

    Ok(EthResponse::json(builders)
        .execution_optimistic(status.is_optimistic())
        .finalized(finalized))
}

#[instrument(skip_all, level = "debug")]
async fn publish_signed_block<P: Preset, W: Wait>(
    block: Arc<SignedBeaconBlock<P>>,
    blob_sidecars: Vec<BlobSidecar<P>>,
    controller: ApiController<P, W>,
    event_channels: Arc<EventChannels<P>>,
    api_to_p2p_tx: UnboundedSender<ApiToP2p<P>>,
) -> Result<StatusCode, Error> {
    let blob_sidecars = blob_sidecars.into_iter().map(Arc::new).collect_vec();
    let blob_sidecars = submit_blob_sidecars(controller.clone_arc(), blob_sidecars).await?;

    if let Some(status_code) = publish_beacon_block_with_gossip_checks(
        controller.clone_arc(),
        event_channels,
        block.clone_arc(),
        &blob_sidecars,
        &api_to_p2p_tx,
    )
    .await?
    {
        return Ok(status_code);
    }

    let (sender, mut receiver) = futures::channel::mpsc::channel(1);

    controller.on_api_block(block.clone_arc(), sender);

    let status_code = match receiver.next().await.transpose() {
        Ok(Some(ValidationOutcome::Accept)) => StatusCode::OK,
        Ok(Some(ValidationOutcome::Ignore(_))) => {
            // We log only the root with `info!` because this is not an exceptional case.
            // Vouch submits blocks it constructs to all beacon nodes it is connected to.
            // The blocks often reach our application through gossip faster than through the API.
            let block_root = block.message().hash_tree_root();
            info_with_peers!(
                "block received through HTTP API was ignored (block root: {block_root:?})"
            );
            StatusCode::ACCEPTED
        }
        Ok(None) => {
            warn_with_peers!(
                "received no block validation response for HTTP API (block: {block:?})"
            );
            StatusCode::ACCEPTED
        }
        Err(error) => {
            warn_with_peers!(
                "received invalid block through HTTP API (block: {block:?}, error: {error})"
            );
            StatusCode::ACCEPTED
        }
    };

    Ok(status_code)
}

#[instrument(skip_all, level = "debug")]
async fn publish_beacon_block_with_gossip_checks<P: Preset, W: Wait>(
    controller: ApiController<P, W>,
    event_channels: Arc<EventChannels<P>>,
    block: Arc<SignedBeaconBlock<P>>,
    blob_sidecars: &[Arc<BlobSidecar<P>>],
    api_to_p2p_tx: &UnboundedSender<ApiToP2p<P>>,
) -> Result<Option<StatusCode>, Error> {
    let (sender, mut receiver) = futures::channel::mpsc::channel(1);

    controller.on_api_block_for_gossip(block.clone_arc(), sender);

    match receiver.next().await.transpose() {
        Ok(Some(ValidationOutcome::Accept)) => {
            // `block` has been passed the gossip validation rules
            event_channels
                .send_block_gossip_event(block.message().slot(), block.message().hash_tree_root());

            publish_block_to_network(block, blob_sidecars, api_to_p2p_tx);
        }
        Ok(Some(ValidationOutcome::Ignore(publishable))) => {
            if publishable {
                publish_block_to_network(block, blob_sidecars, api_to_p2p_tx);
            }

            return Ok(Some(StatusCode::ACCEPTED));
        }
        Ok(None) => {
            warn_with_peers!(
                "received no block validation response for gossip validation via HTTP API \
                (block: {block:?})"
            );

            return Err(Error::UnableToPublishBlock);
        }
        Err(error) => return Err(Error::InvalidBlock(error)),
    }

    Ok(None)
}

#[instrument(skip_all, level = "debug")]
async fn publish_beacon_block_with_data_column_sidecars_and_gossip_checks<P: Preset, W: Wait>(
    controller: ApiController<P, W>,
    event_channels: Arc<EventChannels<P>>,
    block: Arc<SignedBeaconBlock<P>>,
    data_column_sidecars: &[Arc<DataColumnSidecar<P>>],
    api_to_p2p_tx: &UnboundedSender<ApiToP2p<P>>,
) -> Result<Option<StatusCode>, Error> {
    let (sender, mut receiver) = futures::channel::mpsc::channel(1);

    controller.on_api_block_for_gossip(block.clone_arc(), sender);

    match receiver.next().await.transpose() {
        Ok(Some(ValidationOutcome::Accept)) => {
            // `block` has been passed the gossip validation rules
            event_channels
                .send_block_gossip_event(block.message().slot(), block.message().hash_tree_root());

            publish_block_with_data_column_sidecars_to_network(
                block,
                data_column_sidecars,
                api_to_p2p_tx,
            );
        }
        Ok(Some(ValidationOutcome::Ignore(publishable))) => {
            if publishable {
                publish_block_with_data_column_sidecars_to_network(
                    block,
                    data_column_sidecars,
                    api_to_p2p_tx,
                );
            }

            return Ok(Some(StatusCode::ACCEPTED));
        }
        Ok(None) => {
            warn_with_peers!(
                "received no block validation response for gossip validation via HTTP API \
                (block: {block:?})"
            );

            return Err(Error::UnableToPublishBlock);
        }
        Err(error) => return Err(Error::InvalidBlock(error)),
    }

    Ok(None)
}

#[instrument(skip_all, level = "debug")]
fn publish_block_to_network<P: Preset>(
    block: Arc<SignedBeaconBlock<P>>,
    _blob_sidecars: &[Arc<BlobSidecar<P>>],
    api_to_p2p_tx: &UnboundedSender<ApiToP2p<P>>,
) {
    ApiToP2p::PublishBeaconBlock(block).send(api_to_p2p_tx);
}

#[instrument(skip_all, level = "debug")]
fn publish_block_with_data_column_sidecars_to_network<P: Preset>(
    block: Arc<SignedBeaconBlock<P>>,
    data_column_sidecars: &[Arc<DataColumnSidecar<P>>],
    api_to_p2p_tx: &UnboundedSender<ApiToP2p<P>>,
) {
    let publish_data_column_sidecars = || {
        for data_column_sidecar in data_column_sidecars {
            ApiToP2p::PublishDataColumnSidecar(data_column_sidecar.clone_arc()).send(api_to_p2p_tx);
        }
    };

    if block.phase() >= Phase::Gloas {
        ApiToP2p::PublishBeaconBlock(block).send(api_to_p2p_tx);
        publish_data_column_sidecars();
    } else {
        publish_data_column_sidecars();
        ApiToP2p::PublishBeaconBlock(block).send(api_to_p2p_tx);
    }
}

#[instrument(skip_all, level = "debug")]
async fn publish_signed_block_with_data_column_sidecar<P: Preset, W: Wait>(
    block: Arc<SignedBeaconBlock<P>>,
    data_column_sidecars: Vec<Arc<DataColumnSidecar<P>>>,
    controller: ApiController<P, W>,
    event_channels: Arc<EventChannels<P>>,
    api_to_p2p_tx: UnboundedSender<ApiToP2p<P>>,
) -> Result<StatusCode, Error> {
    let data_column_sidecars =
        submit_data_column_sidecars(controller.clone_arc(), data_column_sidecars).await?;

    if let Some(status_code) = publish_beacon_block_with_data_column_sidecars_and_gossip_checks(
        controller.clone_arc(),
        event_channels,
        block.clone_arc(),
        &data_column_sidecars,
        &api_to_p2p_tx,
    )
    .await?
    {
        return Ok(status_code);
    }

    let (sender, mut receiver) = futures::channel::mpsc::channel(1);

    controller.on_api_block(block.clone_arc(), sender);

    let status_code = match receiver.next().await.transpose() {
        Ok(Some(ValidationOutcome::Accept)) => StatusCode::OK,
        Ok(Some(ValidationOutcome::Ignore(_))) => {
            // We log only the root with `info!` because this is not an exceptional case.
            // Vouch submits blocks it constructs to all beacon nodes it is connected to.
            // The blocks often reach our application through gossip faster than through the API.
            let block_root = block.message().hash_tree_root();

            info_with_peers!(
                "block received through HTTP API was ignored (block root: {block_root:?})"
            );

            StatusCode::ACCEPTED
        }
        Ok(None) => {
            warn_with_peers!(
                "received no block validation response for HTTP API (block: {block:?})"
            );

            StatusCode::ACCEPTED
        }
        Err(error) => {
            warn_with_peers!(
                "received invalid block through HTTP API (block: {block:?}, error: {error})"
            );
            StatusCode::ACCEPTED
        }
    };

    Ok(status_code)
}

#[instrument(skip_all, level = "debug")]
async fn publish_signed_block_v2<P: Preset, W: Wait>(
    block: Arc<SignedBeaconBlock<P>>,
    blob_sidecars: Vec<BlobSidecar<P>>,
    broadcast_validation: BroadcastValidation,
    controller: ApiController<P, W>,
    event_channels: Arc<EventChannels<P>>,
    api_to_p2p_tx: UnboundedSender<ApiToP2p<P>>,
) -> Result<StatusCode, Error> {
    let blob_sidecars = blob_sidecars.into_iter().map(Arc::new).collect_vec();
    let blob_sidecars = submit_blob_sidecars(controller.clone_arc(), blob_sidecars).await?;

    if broadcast_validation == BroadcastValidation::Gossip
        && let Some(status_code) = publish_beacon_block_with_gossip_checks(
            controller.clone_arc(),
            event_channels,
            block.clone_arc(),
            &blob_sidecars,
            &api_to_p2p_tx,
        )
        .await?
    {
        return Ok(status_code);
    }

    let (sender, mut receiver) = futures::channel::mpsc::channel(1);

    controller.on_api_block(block.clone_arc(), sender);

    let status_code = match receiver.next().await.transpose() {
        Ok(Some(accept_or_ignore_status)) => {
            match accept_or_ignore_status {
                ValidationOutcome::Accept => match broadcast_validation {
                    BroadcastValidation::Gossip => StatusCode::OK,
                    BroadcastValidation::Consensus => {
                        publish_block_to_network(block, &blob_sidecars, &api_to_p2p_tx);
                        StatusCode::OK
                    }
                    BroadcastValidation::ConsensusAndEquivocation => {
                        if controller.exhibits_equivocation(&block) {
                            return Err(Error::InvalidBlock(anyhow!(
                                "block exhibits equivocation"
                            )));
                        }

                        publish_block_to_network(block, &blob_sidecars, &api_to_p2p_tx);
                        StatusCode::OK
                    }
                },
                ValidationOutcome::Ignore(publishable) => {
                    // We log only the root with `info!` because this is not an exceptional case.
                    // Vouch submits blocks it constructs to all beacon nodes it is connected to.
                    // The blocks often reach our application through gossip faster than through the API.
                    let block_root = block.message().hash_tree_root();

                    info_with_peers!(
                        "block received through HTTP API was ignored (block root: {block_root:?})"
                    );

                    if broadcast_validation != BroadcastValidation::Gossip && publishable {
                        publish_block_to_network(block, &blob_sidecars, &api_to_p2p_tx);
                    }

                    StatusCode::ACCEPTED
                }
            }
        }
        Ok(None) => {
            warn_with_peers!(
                "received no block validation response for HTTP API (block: {block:?})"
            );

            if broadcast_validation == BroadcastValidation::Gossip {
                StatusCode::ACCEPTED
            } else {
                return Err(Error::UnableToPublishBlock);
            }
        }
        Err(error) => {
            warn_with_peers!(
                "received invalid block through HTTP API (block: {block:?}, error: {error})"
            );

            if broadcast_validation == BroadcastValidation::Gossip {
                StatusCode::ACCEPTED
            } else {
                return Err(Error::InvalidBlock(error));
            }
        }
    };

    Ok(status_code)
}

#[instrument(skip_all, level = "debug")]
async fn publish_signed_block_v2_with_data_column_sidecar<P: Preset, W: Wait>(
    block: Arc<SignedBeaconBlock<P>>,
    data_column_sidecars: Vec<Arc<DataColumnSidecar<P>>>,
    broadcast_validation: BroadcastValidation,
    controller: ApiController<P, W>,
    event_channels: Arc<EventChannels<P>>,
    api_to_p2p_tx: UnboundedSender<ApiToP2p<P>>,
) -> Result<StatusCode, Error> {
    let data_column_sidecars =
        submit_data_column_sidecars(controller.clone_arc(), data_column_sidecars).await?;

    if broadcast_validation == BroadcastValidation::Gossip
        && let Some(status_code) = publish_beacon_block_with_data_column_sidecars_and_gossip_checks(
            controller.clone_arc(),
            event_channels,
            block.clone_arc(),
            &data_column_sidecars,
            &api_to_p2p_tx,
        )
        .await?
    {
        return Ok(status_code);
    }

    let (sender, mut receiver) = futures::channel::mpsc::channel(1);

    controller.on_api_block(block.clone_arc(), sender);

    let status_code = match receiver.next().await.transpose() {
        Ok(Some(accept_or_ignore_status)) => {
            match accept_or_ignore_status {
                ValidationOutcome::Accept => match broadcast_validation {
                    BroadcastValidation::Gossip => StatusCode::OK,
                    BroadcastValidation::Consensus => {
                        publish_block_with_data_column_sidecars_to_network(
                            block,
                            &data_column_sidecars,
                            &api_to_p2p_tx,
                        );
                        StatusCode::OK
                    }
                    BroadcastValidation::ConsensusAndEquivocation => {
                        if controller.exhibits_equivocation(&block) {
                            return Err(Error::InvalidBlock(anyhow!(
                                "block exhibits equivocation"
                            )));
                        }

                        publish_block_with_data_column_sidecars_to_network(
                            block,
                            &data_column_sidecars,
                            &api_to_p2p_tx,
                        );
                        StatusCode::OK
                    }
                },
                ValidationOutcome::Ignore(publishable) => {
                    // We log only the root with `info!` because this is not an exceptional case.
                    // Vouch submits blocks it constructs to all beacon nodes it is connected to.
                    // The blocks often reach our application through gossip faster than through the API.
                    let block_root = block.message().hash_tree_root();

                    info_with_peers!(
                        "block received through HTTP API was ignored (block root: {block_root:?})"
                    );

                    if broadcast_validation != BroadcastValidation::Gossip && publishable {
                        publish_block_with_data_column_sidecars_to_network(
                            block,
                            &data_column_sidecars,
                            &api_to_p2p_tx,
                        );
                    }

                    StatusCode::ACCEPTED
                }
            }
        }
        Ok(None) => {
            warn_with_peers!(
                "received no block validation response for HTTP API (block: {block:?})"
            );
            if broadcast_validation == BroadcastValidation::Gossip {
                StatusCode::ACCEPTED
            } else {
                return Err(Error::UnableToPublishBlock);
            }
        }
        Err(error) => {
            warn_with_peers!(
                "received invalid block through HTTP API (block: {block:?}, error: {error})"
            );
            if broadcast_validation == BroadcastValidation::Gossip {
                StatusCode::ACCEPTED
            } else {
                return Err(Error::InvalidBlock(error));
            }
        }
    };

    Ok(status_code)
}

#[instrument(skip_all, level = "debug")]
async fn get_pool_attestations<P: Preset, W: Wait>(
    attestation_agg_pool: Arc<AttestationAggPool<P, W>>,
    slot: Option<Slot>,
    committee_index: Option<CommitteeIndex>,
    current_slot: Slot,
    phase: Phase,
) -> Vec<Attestation<P>> {
    let epochs = match slot {
        Some(slot) => {
            let epoch = misc::compute_epoch_at_slot::<P>(slot);
            epoch..=epoch
        }
        // The pool keeps attestations from the previous epoch on.
        None => {
            let epoch = misc::compute_epoch_at_slot::<P>(current_slot);
            misc::previous_epoch(epoch)..=epoch
        }
    };

    let mut aggregates = vec![];
    let mut singular_attestations = vec![];

    for epoch in epochs {
        aggregates.extend(
            attestation_agg_pool
                .aggregate_attestations_by_epoch(epoch)
                .await,
        );

        singular_attestations.extend(
            attestation_agg_pool
                .singular_attestations_by_epoch(epoch)
                .await,
        );
    }

    aggregates
        .iter()
        .chain(singular_attestations.iter().map(Arc::as_ref))
        .filter(|attestation| {
            committee_index.is_none_or(|index| attestation.committee_index == index)
                && slot.is_none_or(|slot| attestation.data.slot == slot)
        })
        .cloned()
        .filter_map(|attestation| {
            if phase < Phase::Electra {
                Some(Attestation::Phase0(attestation.into_phase0_attestation()))
            } else if phase < Phase::Gloas {
                operation_pools::convert_to_electra_attestation(attestation)
                    .map(Attestation::Electra)
                    .ok()
            } else {
                operation_pools::convert_to_electra_attestation(attestation)
                    .map(|electra| Attestation::Gloas(electra.into()))
                    .ok()
            }
        })
        .collect()
}

#[instrument(skip_all, level = "debug")]
async fn wait_for_validation<P: Preset>(
    attestation: Arc<Attestation<P>>,
    index: usize,
    subnet_id: SubnetId,
    receiver: OneshotReceiver<Result<ValidationOutcome>>,
) -> Result<(Arc<Attestation<P>>, SubnetId, ValidationOutcome), IndexedError> {
    let run = async {
        let validation_outcome = receiver.await??;
        Ok((attestation, subnet_id, validation_outcome))
    };

    run.await.map_err(|error| IndexedError { index, error })
}

#[expect(clippy::type_complexity)]
#[instrument(skip_all, level = "debug")]
fn build_attestation_item<P: Preset, W: Wait>(
    controller: &ApiController<P, W>,
    index: usize,
    attestation: Arc<Attestation<P>>,
    target_state: Option<Arc<BeaconState<P>>>,
) -> Result<(
    AttestationItem<P, GossipId>,
    usize,
    SubnetId,
    OneshotReceiver<Result<ValidationOutcome>>,
)> {
    let AttestationData {
        slot,
        beacon_block_root,
        target,
        ..
    } = attestation.data();

    ensure!(
        controller
            .stored_block_by_root(beacon_block_root)?
            .is_some(),
        Error::MatchingAttestationHeadBlockNotFound,
    );

    let target_state = target_state.ok_or(Error::TargetStateNotFound)?;

    let relative_epoch = accessors::relative_epoch(&target_state, target.epoch)
        .map_err(|_| Error::TargetStateNotFound)?;

    let committees_per_slot =
        accessors::get_committee_count_per_slot(&target_state, relative_epoch)?;

    let committee_index = misc::committee_index(&attestation);

    let subnet_id =
        misc::compute_subnet_for_attestation::<P>(committees_per_slot, slot, committee_index)?;

    let (sender, receiver) = futures::channel::oneshot::channel();

    Ok((
        AttestationItem::unverified(attestation, AttestationOrigin::Api(subnet_id, sender)),
        index,
        subnet_id,
        receiver,
    ))
}

#[instrument(skip_all, level = "debug")]
async fn submit_attestations_to_pool<P: Preset, W: Wait>(
    controller: ApiController<P, W>,
    event_channels: Arc<EventChannels<P>>,
    api_to_p2p_tx: UnboundedSender<ApiToP2p<P>>,
    attestations: impl Iterator<Item = Arc<Attestation<P>>>,
) -> Result<(), Error> {
    const MISSING_BLOCKS_WAIT_TIMEOUT: Duration = Duration::from_secs(1);

    let grouped_by_target = attestations
        .enumerate()
        .chunk_by(|(_, attestation)| attestation.data().target);

    let (targets, target_attestations): (Vec<_>, Vec<_>) = grouped_by_target
        .into_iter()
        .map(|(target, attestations)| (target, attestations.collect_vec()))
        .unzip();

    wait_for_missing_blocks_with_timeout(
        &controller,
        &event_channels,
        target_attestations
            .iter()
            .flatten()
            .map(|(_, attestation)| attestation.data().beacon_block_root),
        MISSING_BLOCKS_WAIT_TIMEOUT,
    )
    .await?;

    let state = controller.preprocessed_state_at_current_slot().await?;

    let (prevalidated, mut failures): (Vec<_>, Vec<_>) = targets
        .into_iter()
        .map(|target| {
            if controller.head_block_root().value == target.root
                && accessors::get_current_epoch(&state) == target.epoch
            {
                return Ok(state.clone_arc());
            }

            tokio::task::block_in_place(|| {
                controller
                    .checkpoint_state_blocking(target)?
                    .ok_or(Error::TargetStateNotFound)
            })
        })
        .zip(target_attestations)
        .flat_map(|(target_state_result, attestations)| {
            let target_state = target_state_result
                .map_err(|error| {
                    warn_with_peers!(
                        "attestations submitted to beacon node were rejected: {error}"
                    );
                    error
                })
                .ok();

            let controller = controller.clone_arc();

            attestations.into_iter().map(move |(index, attestation)| {
                build_attestation_item(&controller, index, attestation, target_state.clone())
                    .map_err(|error| IndexedError { index, error })
            })
        })
        .collect::<Vec<_>>()
        .into_iter()
        .partition_result();

    let (attestation_items, receivers): (Vec<_>, Vec<_>) = prevalidated
        .into_iter()
        .map(|(attestation_item, index, subnet_id, receiver)| {
            let attestation = attestation_item.item.clone_arc();

            (
                attestation_item,
                wait_for_validation(attestation, index, subnet_id, receiver),
            )
        })
        .unzip();

    controller.on_api_singular_attestation_batch(attestation_items);

    let (successes, mut validation_failures): (Vec<_>, Vec<_>) = receivers
        .into_iter()
        .collect::<FuturesOrdered<_>>()
        .collect::<Vec<_>>()
        .await
        .into_iter()
        .partition_result();

    // Send messages after validating all attestations to make their order deterministic.
    // Doing it above wouldn't work because `FuturesOrdered` polls futures concurrently.
    //
    // Send messages before reporting failures to be consistent with `submit_pool_sync_committees`.
    // By this point votes from accepted attestations have already been included in fork choice.
    for (attestation, subnet_id, validation_outcome) in successes {
        if validation_outcome == ValidationOutcome::Accept {
            ApiToP2p::PublishSingularAttestation(attestation, subnet_id).send(&api_to_p2p_tx);
        }
    }

    // extend prevalidation failures with received failed validations
    failures.append(&mut validation_failures);

    if !failures.is_empty() {
        return Err(Error::InvalidAttestations(failures));
    }

    Ok(())
}

#[instrument(skip_all, level = "debug")]
fn build_payload_attestation_item<P: Preset, W: Wait>(
    controller: &ApiController<P, W>,
    index: usize,
    attestation: Arc<PayloadAttestationMessage>,
    state: &Arc<BeaconState<P>>,
) -> Result<(
    PayloadAttestationItem<P>,
    usize,
    OneshotReceiver<Result<ValidationOutcome>>,
)> {
    let PayloadAttestationData {
        slot,
        beacon_block_root,
        ..
    } = attestation.data;
    let validator_index = attestation.validator_index;

    ensure!(
        controller
            .stored_block_by_root(beacon_block_root)?
            .is_some(),
        Error::MatchingPayloadAttestationHeadBlockNotFound,
    );

    ensure!(
        slot == controller.slot(),
        Error::PayloadAttestationNotForCurrentSlot
    );

    let ptc = accessors::get_ptc(controller.chain_config(), state, slot)?;
    ensure!(
        ptc.contains(&validator_index),
        Error::ValidatorNotInPTC { validator_index }
    );

    let (sender, receiver) = futures::channel::oneshot::channel();

    Ok((
        PayloadAttestationItem::unverified(
            Arc::new(attestation.into()),
            PayloadAttestationOrigin::Api(sender),
        ),
        index,
        receiver,
    ))
}

async fn wait_for_payload_attestation_validation(
    payload_attestation: Arc<PayloadAttestationMessage>,
    index: usize,
    receiver: OneshotReceiver<Result<ValidationOutcome>>,
) -> Result<(Arc<PayloadAttestationMessage>, ValidationOutcome), IndexedError> {
    let run = async {
        let validation_outcome = receiver.await??;
        Ok((payload_attestation, validation_outcome))
    };

    run.await.map_err(|error| IndexedError { index, error })
}

async fn submit_payload_attestation_messages_to_pool<P: Preset, W: Wait>(
    controller: ApiController<P, W>,
    event_channels: Arc<EventChannels<P>>,
    api_to_p2p_tx: UnboundedSender<ApiToP2p<P>>,
    payload_attestations: impl Iterator<Item = Arc<PayloadAttestationMessage>>,
) -> Result<(), Error> {
    const MISSING_BLOCKS_WAIT_TIMEOUT: Duration = Duration::from_secs(1);

    let (data, payload_attestations): (Vec<_>, Vec<_>) = payload_attestations
        .chunk_by(|attestation| attestation.data)
        .into_iter()
        .map(|(data, attestations)| (data, attestations.collect_vec()))
        .unzip();

    wait_for_missing_blocks_with_timeout(
        &controller,
        &event_channels,
        data.iter().map(|data| data.beacon_block_root),
        MISSING_BLOCKS_WAIT_TIMEOUT,
    )
    .await?;

    let state = controller.preprocessed_state_at_current_slot().await?;

    let (prevalidated, mut failures): (Vec<_>, Vec<_>) = payload_attestations
        .into_iter()
        .flatten()
        .enumerate()
        .map(|(index, payload_attestation)| {
            build_payload_attestation_item(
                &controller,
                index,
                payload_attestation.clone_arc(),
                &state,
            )
            .map(|(payload_attestation_item, index, receiver)| {
                (
                    payload_attestation_item,
                    wait_for_payload_attestation_validation(payload_attestation, index, receiver),
                )
            })
            .map_err(|error| IndexedError { index, error })
        })
        .collect::<Vec<_>>()
        .into_iter()
        .partition_result();

    let (payload_attestation_items, receivers): (Vec<_>, Vec<_>) = prevalidated.into_iter().unzip();

    controller.on_payload_attestation_batch(payload_attestation_items);

    let (successes, mut validation_failures): (Vec<_>, Vec<_>) = receivers
        .into_iter()
        .collect::<FuturesOrdered<_>>()
        .collect::<Vec<_>>()
        .await
        .into_iter()
        .partition_result();

    // Send messages after validating all payload attestations to make their order deterministic.
    // Doing it above wouldn't work because `FuturesOrdered` polls futures concurrently.
    //
    // Send messages before reporting failures to be consistent with `submit_pool_sync_committees`.
    // By this point votes from accepted payload attestations have already been included in fork choice.
    for (payload_attestation, validation_outcome) in successes {
        if validation_outcome == ValidationOutcome::Accept {
            ApiToP2p::PublishPayloadAttestation(payload_attestation).send(&api_to_p2p_tx);
        }
    }

    // extend prevalidation failures with received failed validations
    failures.append(&mut validation_failures);

    if !failures.is_empty() {
        return Err(Error::InvalidPayloadAttestions(failures));
    }

    Ok(())
}

async fn submit_blob_sidecar<P: Preset, W: Wait>(
    controller: ApiController<P, W>,
    blob_sidecar: Arc<BlobSidecar<P>>,
) -> Result<ValidationOutcome> {
    let (sender, receiver) = futures::channel::oneshot::channel();

    controller.on_api_blob_sidecar(blob_sidecar.clone_arc(), Some(sender));

    receiver.await?
}

#[instrument(skip_all, level = "debug")]
async fn submit_blob_sidecars<P: Preset, W: Wait>(
    controller: ApiController<P, W>,
    blob_sidecars: Vec<Arc<BlobSidecar<P>>>,
) -> Result<Vec<Arc<BlobSidecar<P>>>, Error> {
    let blob_sidecar_results: Result<Vec<_>> = blob_sidecars
        .iter()
        .map(|blob_sidecar| submit_blob_sidecar(controller.clone_arc(), blob_sidecar.clone_arc()))
        .collect::<FuturesOrdered<_>>()
        .collect::<Vec<_>>()
        .await
        .into_iter()
        .collect();

    match blob_sidecar_results {
        Ok(results) => Ok(blob_sidecars
            .into_iter()
            .zip(results.into_iter())
            .filter_map(|(blob_sidecar, outcome)| {
                (outcome != ValidationOutcome::Ignore(false)).then_some(blob_sidecar)
            })
            .collect::<Vec<_>>()),
        Err(error) => Err(Error::InvalidBlobSidecar(error)),
    }
}

#[instrument(skip_all, level = "debug")]
async fn submit_data_column_sidecar<P: Preset, W: Wait>(
    controller: ApiController<P, W>,
    data_column_sidecar: Arc<DataColumnSidecar<P>>,
) -> Result<ValidationOutcome> {
    let (sender, receiver) = futures::channel::oneshot::channel();

    controller
        .on_api_data_column_sidecar(data_column_sidecar.clone_arc(), Some(sender))
        .await;

    receiver.await?
}

#[instrument(skip_all, level = "debug")]
async fn submit_data_column_sidecars<P: Preset, W: Wait>(
    controller: ApiController<P, W>,
    data_column_sidecars: Vec<Arc<DataColumnSidecar<P>>>,
) -> Result<Vec<Arc<DataColumnSidecar<P>>>, Error> {
    let results: Result<Vec<_>> = data_column_sidecars
        .iter()
        .map(|data_column_sidecar| {
            submit_data_column_sidecar(controller.clone_arc(), data_column_sidecar.clone_arc())
        })
        .collect::<FuturesOrdered<_>>()
        .collect::<Vec<_>>()
        .await
        .into_iter()
        .collect();

    match results {
        Ok(results) => Ok(data_column_sidecars
            .into_iter()
            .zip(results.into_iter())
            .filter_map(|(data_column_sidecar, outcome)| {
                (outcome != ValidationOutcome::Ignore(false)).then_some(data_column_sidecar)
            })
            .collect::<Vec<_>>()),
        Err(error) => Err(Error::InvalidDataColumnSidecar(error)),
    }
}

#[instrument(skip_all, level = "debug")]
async fn wait_for_missing_blocks_with_timeout<P: Preset, W: Wait>(
    controller: &ApiController<P, W>,
    event_channels: &EventChannels<P>,
    block_roots: impl IntoIterator<Item = H256>,
    wait_duration: Duration,
) -> Result<()> {
    let mut missing_blocks = block_roots
        .into_iter()
        .unique()
        .map(|root| Ok::<_, AnyhowError>((root, controller.stored_block_by_root(root)?.is_none())))
        .process_results(|iter| {
            iter.filter(|(_, is_missing)| *is_missing)
                .map(|(root, _)| root)
                .collect::<HashSet<_>>()
        })?;

    if !missing_blocks.is_empty()
        && let Err(error) = timeout(wait_duration, async {
            loop {
                if missing_blocks.is_empty() {
                    break;
                }

                let block_event = match event_channels.receiver_for(Topic::Block).recv().await {
                    Ok(Event::Block(block_event)) => block_event,
                    Ok(_) => continue,
                    Err(error) => {
                        debug_with_peers!("error receiving block event: {error:?}");
                        continue;
                    }
                };

                missing_blocks.remove(&block_event.block);
            }
        })
        .await
    {
        debug_with_peers!("timeout while waiting for block events: {error:?}");
    }

    Ok(())
}

#[instrument(skip_all, level = "debug")]
async fn construct_blobs_from_data_column_sidecars<P: Preset, W: Wait>(
    controller: ApiController<P, W>,
    block: Arc<SignedBeaconBlock<P>>,
    block_root: H256,
    metrics: Option<&Arc<Metrics>>,
    dedicated_executor: Arc<DedicatedExecutor>,
) -> Result<Vec<Blob<P>>> {
    let metrics = metrics.cloned();

    let mut data_column_sidecars = controller.data_column_sidecars_by_root(block_root)?;

    if data_column_sidecars.len().saturating_mul(2) < P::NumberOfColumns::USIZE {
        return Ok(vec![]);
    }

    let half_columns = P::NumberOfColumns::U64.saturating_div(2);

    if (0..half_columns).any(|index| {
        !data_column_sidecars
            .iter()
            .any(|sidecar| sidecar.index() == index)
    }) {
        let partial_matrix = data_column_sidecars
            .iter()
            .flat_map(|sidecar| misc::compute_matrix_for_data_column_sidecar(sidecar))
            .collect::<Vec<_>>();

        let reconstruction_timer = metrics
            .as_ref()
            .map(|metrics| metrics.columns_reconstruction_time.start_timer());

        let full_matrix = eip_7594::recover_matrix(
            partial_matrix,
            controller.store_config().kzg_backend,
            dedicated_executor,
        )
        .await?;

        prometheus_metrics::stop_and_record(reconstruction_timer);

        let _timer = metrics
            .as_ref()
            .map(|metrics| metrics.data_column_sidecar_computation.start_timer());

        let cells_and_kzg_proofs = eip_7594::construct_cells_and_kzg_proofs(full_matrix)?;

        data_column_sidecars =
            eip_7594::construct_data_column_sidecars(&block, &cells_and_kzg_proofs)?;
    }

    let mut blobs_matrix_map = BTreeMap::<BlobIndex, Vec<MatrixEntry<P>>>::new();
    for matrix in data_column_sidecars
        .into_iter()
        .take_while(|sidecar| (0..half_columns).contains(&sidecar.index()))
        .flat_map(|sidecar| misc::compute_matrix_for_data_column_sidecar(&sidecar).into_iter())
    {
        blobs_matrix_map
            .entry(matrix.row_index)
            .or_default()
            .push(matrix);
    }

    blobs_matrix_map
        .into_values()
        .map(|entries| {
            ContiguousVector::try_from_iter(
                entries
                    .into_iter()
                    .flat_map(|entry| entry.cell.as_bytes().to_vec().into_iter()),
            )
            .map(ByteVector::from)
            .map(Blob::<P>::from)
            .map_err(Into::into)
        })
        .collect::<Result<Vec<_>>>()
}

#[instrument(skip_all, level = "debug")]
fn construct_blob_sidecars_from_blobs_and_commitments<P: Preset, W: Wait>(
    controller: ApiController<P, W>,
    block: &SignedBeaconBlock<P>,
    blobs: Vec<Blob<P>>,
    kzg_commitments: Vec<KzgCommitment>,
) -> Result<Vec<Arc<BlobSidecar<P>>>> {
    tokio::task::block_in_place(move || {
        let blob_proofs = blobs
            .iter()
            .zip(kzg_commitments.into_iter())
            .map(|(blob, commitment)| {
                compute_blob_kzg_proof::<P>(blob, commitment, controller.store_config().kzg_backend)
            })
            .collect::<Result<Vec<_>>>()?;

        misc::construct_blob_sidecars(block, blobs, blob_proofs)
            .map(|blob_sidecars| blob_sidecars.into_iter().map(Arc::new).collect::<Vec<_>>())
    })
}

#[instrument(skip_all, level = "debug")]
async fn construct_data_column_sidecars_from_blobs<P: Preset, W: Wait>(
    controller: ApiController<P, W>,
    signed_beacon_block: Arc<SignedBeaconBlock<P>>,
    blobs: Option<ContiguousList<Blob<P>, <P as Preset>::MaxBlobCommitmentsPerBlock>>,
    proofs: Option<KzgProofs<P>>,
    metrics: Option<Arc<Metrics>>,
    dedicated_executor: Arc<DedicatedExecutor>,
) -> Result<Vec<Arc<DataColumnSidecar<P>>>> {
    ensure!(
        signed_beacon_block.phase() == Phase::Fulu,
        Error::InvalidPhase {
            expected: Phase::Fulu,
            got: signed_beacon_block.phase()
        }
    );

    eip_7594::construct_data_column_sidecars_from_blobs(
        signed_beacon_block.into(),
        blobs.unwrap_or_default().into_iter(),
        proofs
            .unwrap_or_else(KzgProofs::empty_fulu)
            .into_iter()
            .collect_vec(),
        controller.store_config().kzg_backend,
        metrics,
        dedicated_executor,
    )
    .await
}

async fn resolve_execution_payload_envelope_contents<P: Preset, W: Wait>(
    block_producer: &BlockProducer<P, W>,
    headers: &HeaderMap,
    body: Bytes,
) -> Result<SignedExecutionPayloadEnvelopeContents<P>, Error> {
    let blob_data_included = headers
        .get(ETH_BLOB_DATA_INCLUDED)
        .ok_or(Error::BlobDataIncludedHeaderMissing)?
        .to_str()
        .map(|value| value == "true")
        .map_err(Into::into)
        .map_err(Error::Internal)?;

    if blob_data_included {
        return deserialize_json_or_ssz::<SignedExecutionPayloadEnvelopeContents<P>>(headers, body);
    }

    let signed_execution_payload_envelope =
        deserialize_json_or_ssz::<SignedExecutionPayloadEnvelope<P>>(headers, body)?;

    let beacon_block_root = signed_execution_payload_envelope.message.beacon_block_root;
    let (cached_envelope, blobs, kzg_proofs) = block_producer
        .cached_execution_payload_envelope_contents(beacon_block_root)
        .await
        .ok_or_else(|| {
            Error::InvalidPayloadEnvelope(anyhow!(
                "no cached blobs and KZG proofs for block root {beacon_block_root:?}",
            ))
        })?;

    if signed_execution_payload_envelope.message.hash_tree_root()
        != cached_envelope.hash_tree_root()
    {
        return Err(Error::InvalidPayloadEnvelope(anyhow!(
            "submitted execution payload envelope does not match the cached envelope",
        )));
    }

    let KzgProofs::Fulu(kzg_proofs) = kzg_proofs else {
        return Err(Error::InvalidPayloadEnvelope(anyhow!(
            "cached KZG proofs are not in post-Fulu cell-proof form",
        )));
    };

    Ok(SignedExecutionPayloadEnvelopeContents {
        signed_execution_payload_envelope,
        kzg_proofs,
        blobs,
    })
}

#[expect(clippy::too_many_arguments)]
async fn publish_gloas_data_column_sidecars<P: Preset, W: Wait>(
    controller: &ApiController<P, W>,
    api_to_p2p_tx: &UnboundedSender<ApiToP2p<P>>,
    metrics: Option<Arc<Metrics>>,
    dedicated_executor: Arc<DedicatedExecutor>,
    beacon_block_root: H256,
    slot: Slot,
    blobs: ContiguousList<Blob<P>, P::MaxBlobCommitmentsPerBlock>,
    kzg_proofs: Vec<KzgProof>,
) -> Result<(), Error> {
    let data_column_sidecars = eip_7594::construct_data_column_sidecars_from_blobs(
        (beacon_block_root, slot).into(),
        blobs.into_iter(),
        kzg_proofs,
        controller.store_config().kzg_backend,
        metrics,
        dedicated_executor,
    )
    .await
    .map_err(Error::InvalidDataColumnSidecar)?;

    submit_data_column_sidecars(controller.clone_arc(), data_column_sidecars.clone()).await?;

    for data_column_sidecar in data_column_sidecars {
        ApiToP2p::PublishDataColumnSidecar(data_column_sidecar).send(api_to_p2p_tx);
    }

    Ok(())
}

#[instrument(skip_all, level = "debug")]
async fn publish_signed_execution_payload_envelope<P: Preset, W: Wait>(
    controller: &ApiController<P, W>,
    api_to_p2p_tx: &UnboundedSender<ApiToP2p<P>>,
    signed_envelope: Arc<SignedExecutionPayloadEnvelope<P>>,
    broadcast_validation: BroadcastValidation,
) -> Result<StatusCode, Error> {
    let (sender, mut receiver) = futures::channel::mpsc::channel(1);

    controller.on_api_execution_payload_envelope_for_gossip(signed_envelope.clone_arc(), sender);

    // Every validation level includes the gossip checks.
    match receiver.next().await.transpose() {
        Ok(Some(outcome @ (ValidationOutcome::Accept | ValidationOutcome::Ignore(true)))) => {
            if broadcast_validation == BroadcastValidation::ConsensusAndEquivocation
                && controller.exhibits_equivocation_on_execution_payload_envelope(&signed_envelope)
            {
                return Err(Error::InvalidPayloadEnvelope(anyhow!(
                    "execution payload envelope exhibits equivocation"
                )));
            }

            ApiToP2p::PublishExecutionPayloadEnvelope(signed_envelope.clone_arc())
                .send(api_to_p2p_tx);

            // An already accepted envelope is not imported again.
            if outcome != ValidationOutcome::Accept {
                return Ok(StatusCode::ACCEPTED);
            }
        }
        Ok(Some(ValidationOutcome::Ignore(false))) => {
            return Err(Error::InvalidPayloadEnvelope(anyhow!(
                "execution payload envelope ignored by gossip validation",
            )));
        }
        Ok(None) => {
            return Err(Error::Internal(anyhow!(
                "received no envelope validation response",
            )));
        }
        Err(error) => return Err(Error::InvalidPayloadEnvelope(error)),
    }

    let (sender, mut receiver) = futures::channel::mpsc::channel(1);

    // Only envelopes accepted by the gossip checks get here.
    controller.on_api_execution_payload_envelope(
        signed_envelope.clone_arc(),
        ExecutionPayloadEnvelopeVerificationStatus::Verified,
        sender,
    );

    // The envelope is already published, so anything but `Accept` is a failed integration.
    let status_code = match receiver.next().await.transpose() {
        Ok(Some(ValidationOutcome::Accept)) => StatusCode::OK,
        Ok(Some(ValidationOutcome::Ignore(_))) => StatusCode::ACCEPTED,
        Ok(None) => {
            warn_with_peers!(
                "received no envelope validation response for HTTP API \
                 (envelope: {signed_envelope:?})"
            );

            StatusCode::ACCEPTED
        }
        Err(error) => {
            warn_with_peers!(
                "received invalid envelope through HTTP API \
                 (envelope: {signed_envelope:?}, error: {error})"
            );

            StatusCode::ACCEPTED
        }
    };

    Ok(status_code)
}

// Whether the payload the votes rely on is valid.
// Post-Gloas that is the payload under the node they vote for: `index` 1 is full, 0 is empty.
// Blocks archived out of fork choice are finalized. Their payloads are valid.
fn is_attested_node_valid<P: Preset, W: Wait>(
    controller: &ApiController<P, W>,
    phase: Phase,
    data: AttestationData,
) -> Result<bool, Error> {
    let block_root = data.beacon_block_root;
    let full = phase >= Phase::Gloas && data.index == 1;

    if let Some(status) = controller.node_payload_status(block_root, full) {
        return Ok(status.is_valid());
    }

    Ok(controller
        .stored_block_by_root(block_root)?
        .is_some_and(|block| block.is_valid()))
}

// Whether an attestation at `slot` for this block votes for its payload.
// That is, whether the payload is in the canonical chain.
// A block from `slot` itself is always voted for without it.
fn attested_payload_present<P: Preset, W: Wait>(
    controller: &ApiController<P, W>,
    block_root: H256,
    block_slot: Slot,
    slot: Slot,
) -> Result<bool, Error> {
    if block_slot >= slot {
        return Ok(false);
    }

    let payload_present = controller
        .snapshot()
        .canonical_payload_block_roots(block_slot..block_slot.saturating_add(1))?
        .contains(&block_root);

    Ok(payload_present)
}

/// Deserialize a request body as SSZ (when `Content-Type: application/octet-stream`) or JSON.
/// Used where the body type is chosen at runtime (e.g. by a header) so a typed extractor cannot.
fn deserialize_json_or_ssz<T>(headers: &HeaderMap, body: Bytes) -> Result<T, Error>
where
    T: SszRead<Phase> + DeserializeOwned,
{
    let is_ssz = headers
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.starts_with("application/octet-stream"));

    if is_ssz {
        let phase = http_api_utils::extract_phase_from_headers(headers)
            .map_err(Error::InvalidRequestConsensusHeader)?;

        T::from_ssz(&phase, body).map_err(Error::InvalidSszBody)
    } else {
        serde_json::from_slice(&body).map_err(Error::InvalidJsonValue)
    }
}

#[cfg(test)]
mod tests {
    use core::fmt::Display;

    use axum::{
        Json, RequestExt as _, RequestPartsExt as _,
        extract::Query,
        http::{Request, header::CONTENT_TYPE},
    };
    use hex_literal::hex;
    use mime::APPLICATION_JSON;
    use serde::de::DeserializeOwned;
    use serde_json::json;
    use ssz::BitList;
    use types::{phase0::containers::Attestation as Phase0Attestation, preset::Mainnet};

    use super::*;

    // Mainnet: 256 epochs per period.
    #[test]
    fn sync_committee_duties_are_taken_from_the_committees_of_the_requested_period() {
        let source = |requested_epoch, current_epoch| {
            sync_committee_source::<Mainnet>(requested_epoch, current_epoch).ok()
        };

        assert_eq!(source(100, 300), Some((100, SyncCommitteeEpoch::Current)));
        assert_eq!(source(300, 300), Some((300, SyncCommitteeEpoch::Current)));
        assert_eq!(source(400, 300), Some((300, SyncCommitteeEpoch::Current)));

        // The head state lags in the previous period, so the next one is two periods ahead of it.
        assert_eq!(source(512, 256), Some((256, SyncCommitteeEpoch::Next)));
        assert_eq!(source(600, 300), Some((300, SyncCommitteeEpoch::Next)));

        // Committees further ahead are not known yet.
        assert_eq!(source(768, 256), None);
        assert_eq!(source(768, 511), None);
    }

    // `produceBlockV4` takes the boost factor in the body, not the query.
    #[tokio::test]
    async fn parses_produce_block_v4_query_without_a_boost_factor() -> Result<()> {
        let query = extract_query::<ValidatorBlockQueryV4>(format!(
            "randao_reveal={:?}&include_payload=true",
            SignatureBytes::default(),
        ))
        .await?;

        assert!(query.include_payload);
        assert!(query.graffiti.is_none());

        Ok(())
    }

    // Both filters of `getPoolAttestationsV2` are optional.
    #[tokio::test]
    async fn parses_pool_attestation_query_with_optional_filters() -> Result<()> {
        let query = extract_query::<PoolAttestationQuery>("").await?;

        assert_eq!(query.slot, None);
        assert_eq!(query.committee_index, None);

        let query = extract_query::<PoolAttestationQuery>("committee_index=1").await?;

        assert_eq!(query.slot, None);
        assert_eq!(query.committee_index, Some(1));

        let query = extract_query::<PoolAttestationQuery>("slot=31&committee_index=1").await?;

        assert_eq!(query.slot, Some(31));
        assert_eq!(query.committee_index, Some(1));

        Ok(())
    }

    #[tokio::test]
    async fn test_deserialize_for_attestation() -> Result<()> {
        let attestations = [Phase0Attestation {
            aggregation_bits: BitList::full(true),
            ..Phase0Attestation::default()
        }];

        assert_eq!(
            extract_body::<Vec<Phase0Attestation<Mainnet>>>(&attestations).await?,
            attestations,
        );

        let mut attestations = serde_json::to_value(attestations)?;
        attestations[0]["aggregation_bits"] = json!("0x0000000000000000000000040000000008");

        // Note that the number of set aggregation bits is 1, not 2.
        // The bit in the last byte marks the end of the list.
        // Without it there would be no way to determine the length of the `BitList` in bits.
        // See the section about serializing bit lists in the SSZ specification:
        // <https://github.com/ethereum/consensus-specs/blob/d8e74090cf33864f1956a1ee12ba5a94d21a6ac4/ssz/simple-serialize.md#bitlistn>
        // The same applies to JSON and YAML, though for a slightly different reason.
        assert_eq!(
            extract_body::<Vec<Phase0Attestation<Mainnet>>>(&attestations).await?[0]
                .aggregation_bits
                .count_ones(),
            1,
        );

        Ok(())
    }

    #[tokio::test]
    async fn test_deserialize_for_state_validators_query() -> Result<()> {
        let pubkey1 = PublicKeyBytes(hex!(
            "a6d2572f1f4b50f644cd2629e608edc049145df1e646dfb5f9c18b903efe4b5e78bb9c88ce53ff23819ce83a94735a7e"
        ));
        let pubkey2 = PublicKeyBytes(hex!(
            "a6d2572f1f4b50f644cd2629e608edc049145df1e646dfb5f9c18b903efe4b5e78bb9c88ce53ff23819ce83a94735a7a"
        ));

        let index1 = 123;
        let index2 = 456;

        let status1 = ValidatorStatus::PendingInitialized;
        let status2 = ValidatorStatus::ActiveOngoing;

        assert_eq!(
            extract_query::<ValidatorIdsAndStatusesQuery>("").await?,
            ValidatorIdsAndStatusesQuery {
                id: vec![],
                status: vec![],
            },
        );

        assert_eq!(
            extract_query::<ValidatorIdsAndStatusesQuery>(format!("id={pubkey1:?},{pubkey2:?}"))
                .await?,
            ValidatorIdsAndStatusesQuery {
                id: vec![
                    ValidatorId::PublicKey(pubkey1),
                    ValidatorId::PublicKey(pubkey2),
                ],
                status: vec![],
            },
        );

        assert_eq!(
            extract_query::<ValidatorIdsAndStatusesQuery>(format!(
                "id={pubkey1:?},{pubkey2:?},{index1},{index2}&status={status1},{status2}",
            ))
            .await?,
            ValidatorIdsAndStatusesQuery {
                id: vec![
                    ValidatorId::PublicKey(pubkey1),
                    ValidatorId::PublicKey(pubkey2),
                    ValidatorId::ValidatorIndex(index1),
                    ValidatorId::ValidatorIndex(index2),
                ],
                status: vec![
                    ValidatorStatus::PendingInitialized,
                    ValidatorStatus::ActiveOngoing,
                ],
            }
        );

        Ok(())
    }

    #[tokio::test]
    async fn test_deserialize_blobs_query() -> Result<()> {
        let hash1 = H256(hex!(
            "01a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f"
        ));
        let hash2 = H256(hex!(
            "01f1e2d3c4b5a69788796a5b4c3d2e1f0f1e2d3c4b5a69788796a5b4c3d2e1f0"
        ));

        let extract = async |query: String| {
            let (mut parts, ()) = Request::get(format!("/?{query}")).body(())?.into_parts();
            let EthQuery(query) = parts.extract::<EthQuery<BlobsQuery>>().await?;
            Ok::<_, AnyhowError>(query.versioned_hashes)
        };

        assert!(extract(String::new()).await?.is_empty());
        assert_eq!(
            extract(format!("versioned_hashes={hash1:?}")).await?,
            [hash1]
        );
        assert_eq!(
            extract(format!("versioned_hashes={hash1:?},{hash2:?}")).await?,
            [hash1, hash2],
        );
        assert_eq!(
            extract(format!(
                "versioned_hashes={hash1:?}&versioned_hashes={hash2:?}"
            ))
            .await?,
            [hash1, hash2],
        );

        Ok(())
    }

    #[tokio::test]
    async fn test_deserialize_indices_queries() -> Result<()> {
        async fn extract<T: DeserializeOwned + Send + 'static>(query: &str) -> Result<T> {
            let (mut parts, ()) = Request::get(format!("/?{query}")).body(())?.into_parts();
            let EthQuery(query) = parts.extract::<EthQuery<T>>().await?;
            Ok(query)
        }

        for (query, expected) in [
            ("indices=1,3", vec![1, 3]),
            ("indices=1&indices=3", vec![1, 3]),
            ("indices=1&indices=3,5", vec![1, 3, 5]),
        ] {
            assert_eq!(extract::<BlobSidecarsQuery>(query).await?.indices, expected);
            assert_eq!(
                extract::<DataColumnSidecarsQuery>(query).await?.indices,
                expected
            );
        }

        assert!(extract::<BlobSidecarsQuery>("").await?.indices.is_empty());
        assert!(
            extract::<DataColumnSidecarsQuery>("")
                .await?
                .indices
                .is_empty()
        );

        Ok(())
    }

    #[tokio::test]
    async fn test_deserialize_for_sync_committee_subscription() -> Result<()> {
        let subscriptions = [SyncCommitteeSubscription {
            validator_index: 1,
            sync_committee_indices: vec![2, 3, 4],
            until_epoch: 5,
        }];

        assert_eq!(
            extract_body::<Vec<SyncCommitteeSubscription>>(&subscriptions).await?,
            subscriptions,
        );

        let mut invalid_subscriptions = serde_json::to_value(subscriptions)?;
        invalid_subscriptions[0]["sync_committee_indices"] = json!([2, 3, 4]);

        extract_body::<Vec<SyncCommitteeSubscription>>(invalid_subscriptions)
            .await
            .expect_err("body should be invalid because sync_committee_indices are not strings");

        Ok(())
    }

    async fn extract_query<T: DeserializeOwned + 'static>(query: impl Display + Send) -> Result<T> {
        let (mut parts, ()) = Request::get(format!("/?{query}")).body(())?.into_parts();

        parts
            .extract()
            .await
            .map(|Query(query)| query)
            .map_err(Into::into)
    }

    async fn extract_body<T: DeserializeOwned + 'static>(body: impl Serialize + Send) -> Result<T> {
        let json = serde_json::to_string(&body)?;

        Request::get("/")
            .header(CONTENT_TYPE, APPLICATION_JSON.as_ref())
            .body(json.into())?
            .extract()
            .await
            .map(|Json(body)| body)
            .map_err(Into::into)
    }
}
