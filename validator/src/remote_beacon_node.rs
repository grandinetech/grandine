use core::{
    error::Error as StdError,
    fmt::Write as _,
    marker::PhantomData,
    str::FromStr,
    sync::atomic::{AtomicU8, Ordering},
    time::Duration,
};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    sync::{Arc, OnceLock},
    time::Instant,
};

use anyhow::{Error as AnyhowError, Result, anyhow, bail, ensure};
use block_producer::{ProposerData, ValidatorBlindedBlock};
use bls::{PublicKeyBytes, SignatureBytes};
use builder_api::{
    consts::{MaxBuilderEntries, MaxBuilderPreferencesEntries},
    gloas::containers::{BuilderConfig, BuilderEntry, BuilderPreferencesEntry, BuilderUrl},
    unphased::containers::SignedValidatorRegistrationV1,
};
use derive_more::Display;
use futures::{Stream, StreamExt as _, future, stream};
use helper_functions::{misc, predicates};
use http_api_utils::{
    BlockHeadersResponse, ETH_BLOB_DATA_INCLUDED, ETH_BUILDER_URL, ETH_CONSENSUS_VERSION,
    ETH_EXECUTION_PAYLOAD_BLINDED, ETH_EXECUTION_PAYLOAD_INCLUDED, EthResponse,
    ValidatorLivenessResponse, ValidatorSyncDutyResponse,
};
use http_body_util::BodyDataStream;
use itertools::Itertools as _;
use logging::{debug_with_peers, info_with_peers, warn_with_peers};
use mime::APPLICATION_OCTET_STREAM;
use p2p::{BeaconCommitteeSubscription, SyncCommitteeSubscription};
use reqwest::{
    Body, Client, Response, StatusCode,
    header::{ACCEPT, CONTENT_TYPE, HeaderMap},
};
use serde::{Deserialize, Serialize, Serializer, de::DeserializeOwned};
use sse_stream::SseStream;
use ssz::{
    ContiguousList, Hc, Ssz, SszHash as _, SszRead, SszReadDefault as _, SszSize, SszWrite as _,
};
use std_ext::ArcExt as _;
use thiserror::Error;
use tokio::{sync::Mutex, time::timeout};
use typenum::Unsigned;
use types::{
    altair::{
        containers::{SignedContributionAndProof, SyncCommitteeContribution, SyncCommitteeMessage},
        primitives::SubcommitteeIndex,
    },
    combined::{
        Attestation, BeaconBlock, BlindedBeaconBlock, PayloadAttestationMessage, RandaoReveal,
        SignedAggregateAndProof, SignedBeaconBlock, SignedBlindedBeaconBlock,
        SignedExecutionPayloadEnvelope, SignedProposerPreferences,
    },
    config::Config as ChainConfig,
    deneb::{
        containers::BeaconBlock as DenebBeaconBlock,
        primitives::{Blob, KzgProof},
    },
    electra::containers::{Attestation as ElectraAttestation, BeaconBlock as ElectraBeaconBlock},
    fulu::containers::BeaconBlock as FuluBeaconBlock,
    gloas::containers::{
        Attestation as GloasAttestation, BeaconBlock as GloasBeaconBlock,
        ExecutionPayloadEnvelope as GloasExecutionPayloadEnvelope, PayloadAttestationData,
    },
    heze::containers::{
        BeaconBlock as HezeBeaconBlock, ExecutionPayloadEnvelope as HezeExecutionPayloadEnvelope,
    },
    nonstandard::{ForkInfo, KzgProofs, OwnAttestation, Phase},
    phase0::containers::Attestation as Phase0Attestation,
    phase0::{
        consts::BASIS_POINTS,
        containers::AttestationData,
        primitives::{
            CommitteeIndex, Epoch, Gwei, H256, Slot, Uint256, UnixSeconds, ValidatorIndex, Version,
        },
    },
    preset::Preset,
    redacting_url::RedactingUrl,
    traits::SignedBeaconBlock as _,
};

use crate::{
    beacon_node_api::{
        AttesterDuties, BeaconNodeApi, Duties, EnvelopeContents, ProducedBlock, ProposerDuties,
        PtcDuties,
    },
    chain_events::{ChainHead, DependentRoots, HeadStatus, HeadUpdate, StreamEvent},
    health::Health,
    slot_head::SlotHead,
};

/// The end of the slot as a due point, at 100% of the slot's basis points.
const SLOT_END_BPS: u64 = BASIS_POINTS;
/// No timeout falls below this; short slots must not shrink requests below real network latency.
const MIN_TIMEOUT: Duration = Duration::from_secs(1);
/// Most beacon nodes send keep-alive comments at least every 30 seconds, so a stream this quiet
/// is a dead connection; one that sends none merely resubscribes after five empty slots.
const EVENT_STREAM_IDLE_TIMEOUT: Duration = Duration::from_mins(1);

const VALIDATOR_IDS_PER_REQUEST: usize = 1024;

#[derive(Debug, Error)]
enum EventStreamError {
    #[error("no bytes received in {EVENT_STREAM_IDLE_TIMEOUT:?}")]
    Idle,
    #[error(transparent)]
    Transport(reqwest::Error),
}

#[derive(Debug, Error)]
enum Error {
    #[error(
        "beacon node at {url} is on a different network \
         (expected genesis fork version {expected:?}, received {actual:?})"
    )]
    NetworkMismatch {
        url: String,
        expected: Version,
        actual: Version,
    },
    #[error(
        "beacon node at {url} is on a chain with genesis validators root {actual:?} \
         where {expected:?} was expected"
    )]
    GenesisValidatorsRootMismatch {
        url: String,
        expected: H256,
        actual: H256,
    },
    #[error("beacon node at {url} reported an optimistic head")]
    OptimisticHead { url: String },
    #[error("beacon node at {url} did not report whether its head is optimistic")]
    UnknownOptimisticStatus { url: String },
    #[error(
        "beacon node at {url} returned payload attestation data for slot {actual} \
         where slot {expected} was requested"
    )]
    UnexpectedPayloadAttestationSlot {
        url: String,
        expected: Slot,
        actual: Slot,
    },
    #[error("beacon node at {url} did not report whether the produced block is blinded")]
    UnknownBlindedStatus { url: String },
    #[error("beacon node at {url} did not report whether the produced block has its payload")]
    UnknownPayloadStatus { url: String },
    #[error(
        "beacon node at {url} answered with content type {content_type:?} where SSZ was requested"
    )]
    UnexpectedContentType { url: String, content_type: String },
    #[error(
        "beacon node produced attestation data with index {index} \
         for committee {committee_index} in {phase}"
    )]
    UnexpectedAttestationIndex {
        phase: Phase,
        committee_index: CommitteeIndex,
        index: u64,
    },
    #[error(
        "beacon node produced attestation data with target epoch {target_epoch} \
         for slot {slot} in epoch {epoch}"
    )]
    UnexpectedAttestationTarget {
        slot: Slot,
        epoch: Epoch,
        target_epoch: Epoch,
    },
    #[error(
        "beacon node produced attestation data with source epoch {source_epoch} \
         past target epoch {target_epoch}"
    )]
    UnexpectedAttestationSource {
        source_epoch: Epoch,
        target_epoch: Epoch,
    },
    #[error("request to beacon node at {url} failed with status {status}: {body}")]
    Response {
        url: String,
        status: StatusCode,
        body: String,
    },
}

/// The response of `getGenesis`.
#[derive(Deserialize)]
pub struct Genesis {
    #[serde(with = "serde_utils::string_or_native")]
    pub genesis_time: UnixSeconds,
    pub genesis_fork_version: Version,
    pub genesis_validators_root: H256,
}

/// The part of a `finalized_checkpoint` event the validator client uses.
#[derive(Deserialize)]
struct FinalizedCheckpointEvent {
    #[serde(with = "serde_utils::string_or_native")]
    epoch: Epoch,
}

/// The request body of `postStateValidators`.
#[derive(Serialize)]
struct ValidatorIds<'keys> {
    ids: &'keys [PublicKeyBytes],
}

/// An entry of the `postStateValidators` response, of which only the key and index are needed.
#[derive(Deserialize)]
struct StateValidator {
    #[serde(with = "serde_utils::string_or_native")]
    index: ValidatorIndex,
    validator: ValidatorPublicKey,
}

#[derive(Deserialize)]
struct ValidatorPublicKey {
    pubkey: PublicKeyBytes,
}

/// The deprecated `head` event, whose dependent roots are named by duty period.
#[derive(Deserialize)]
struct HeadEvent {
    #[serde(with = "serde_utils::string_or_native")]
    slot: Slot,
    block: H256,
    previous_duty_dependent_root: H256,
    current_duty_dependent_root: H256,
    execution_optimistic: bool,
}

/// The `head_v2` event, whose dependent roots are named by the epoch they determine.
#[derive(Deserialize)]
struct HeadV2Event {
    data: HeadV2EventData,
}

#[derive(Deserialize)]
struct HeadV2EventData {
    #[serde(with = "serde_utils::string_or_native")]
    slot: Slot,
    block: H256,
    current_epoch_dependent_root: H256,
    next_epoch_dependent_root: H256,
    execution_optimistic: bool,
}

/// The `produceBlockV3` response from Deneb on, in which the blobs travel with the block.
/// Fulu raises the proof bound from one per blob to one per cell.
#[derive(Ssz)]
#[ssz(
    derive_hash = false,
    derive_write = false,
    bound_for_read = "B: SszRead<C>"
)]
struct BlockContents<B: SszSize, N: Unsigned, P: Preset> {
    block: B,
    kzg_proofs: ContiguousList<KzgProof, N>,
    blobs: ContiguousList<Blob<P>, P::MaxBlobCommitmentsPerBlock>,
}

type DenebBlockContents<P> =
    BlockContents<DenebBeaconBlock<P>, <P as Preset>::MaxBlobCommitmentsPerBlock, P>;

type ElectraBlockContents<P> =
    BlockContents<ElectraBeaconBlock<P>, <P as Preset>::MaxBlobCommitmentsPerBlock, P>;

type FuluBlockContents<P> =
    BlockContents<FuluBeaconBlock<P>, <P as Preset>::MaxCellProofsPerBlock, P>;

/// The `produceBlockV4` response with the payload included, for a self-built block.
#[derive(Ssz)]
#[ssz(derive_hash = false)]
struct GloasBlockContents<P: Preset> {
    block: GloasBeaconBlock<P>,
    execution_payload_envelope: GloasExecutionPayloadEnvelope<P>,
    kzg_proofs: ContiguousList<KzgProof, P::MaxCellProofsPerBlock>,
    blobs: ContiguousList<Blob<P>, P::MaxBlobCommitmentsPerBlock>,
}

/// [`GloasBlockContents`] for a Heze block.
#[derive(Ssz)]
#[ssz(derive_hash = false)]
struct HezeBlockContents<P: Preset> {
    block: HezeBeaconBlock<P>,
    execution_payload_envelope: HezeExecutionPayloadEnvelope<P>,
    kzg_proofs: ContiguousList<KzgProof, P::MaxCellProofsPerBlock>,
    blobs: ContiguousList<Blob<P>, P::MaxBlobCommitmentsPerBlock>,
}

/// The request body of `publishBlockV2` from Deneb on.
#[derive(Ssz)]
#[ssz(derive_hash = false, derive_read = false)]
struct SignedBlockContents<'block, P: Preset> {
    signed_block: &'block SignedBeaconBlock<P>,
    kzg_proofs: &'block KzgProofs<P>,
    blobs: &'block ContiguousList<Blob<P>, P::MaxBlobCommitmentsPerBlock>,
}

/// The request body of `publishExecutionPayloadEnvelope` with the blob data included.
#[derive(Ssz)]
#[ssz(derive_hash = false, derive_read = false)]
struct SignedEnvelopeContents<'envelope, P: Preset> {
    signed_execution_payload_envelope: &'envelope SignedExecutionPayloadEnvelope<P>,
    kzg_proofs: &'envelope ContiguousList<KzgProof, P::MaxCellProofsPerBlock>,
    blobs: &'envelope ContiguousList<Blob<P>, P::MaxBlobCommitmentsPerBlock>,
}

const HEAD_EVENT: &str = "head";
const HEAD_V2_EVENT: &str = "head_v2";
const FINALIZED_CHECKPOINT_EVENT: &str = "finalized_checkpoint";

/// A `head` or `head_v2` event, told apart by shape: only `head_v2` nests under `data`.
#[derive(Deserialize)]
#[serde(untagged)]
enum AnyHeadEvent {
    V2(HeadV2Event),
    V1(HeadEvent),
}

impl AnyHeadEvent {
    fn parse<P: Preset>(data: &str) -> Result<HeadUpdate> {
        serde_json::from_str::<Self>(data)
            .map(Self::into_update::<P>)
            .map_err(Into::into)
    }

    fn into_update<P: Preset>(self) -> HeadUpdate {
        let (slot, block, current, next, execution_optimistic) = match self {
            Self::V2(HeadV2Event { data }) => (
                data.slot,
                data.block,
                data.current_epoch_dependent_root,
                data.next_epoch_dependent_root,
                data.execution_optimistic,
            ),
            // The old names label the duty period rather than the epoch; the values are the same.
            Self::V1(event) => (
                event.slot,
                event.block,
                event.previous_duty_dependent_root,
                event.current_duty_dependent_root,
                event.execution_optimistic,
            ),
        };

        HeadUpdate {
            slot,
            block,
            execution_optimistic,
            dependent_roots: DependentRoots {
                epoch: misc::compute_epoch_at_slot::<P>(slot),
                current,
                next,
            },
        }
    }
}

/// The request body of the duty and liveness endpoints, whose indices are quoted in JSON.
struct ValidatorIndices<'indices>(&'indices [ValidatorIndex]);

impl Serialize for ValidatorIndices<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serde_utils::string_or_native_sequence::serialize(self.0, serializer)
    }
}

// `head_slot` and `sync_distance` are ignored: neither separates a node that has fallen behind
// from a chain with missed slots.
#[derive(Deserialize)]
struct SyncingStatus {
    is_syncing: bool,
    #[serde(default)]
    is_optimistic: bool,
    #[serde(default)]
    el_offline: bool,
}

/// A beacon node reached over <https://ethereum.github.io/beacon-APIs/>.
#[derive(Display)]
#[display("{url}")]
pub struct RemoteBeaconNode {
    chain_config: Arc<ChainConfig>,
    client: Client,
    url: RedactingUrl,
    max_empty_slots: u64,
    /// A [`Health`] discriminant. Atomic because it is read on the duty path.
    health: AtomicU8,
    chain_head: ChainHead,
    /// Seeded at startup, before the node is polled.
    genesis_validators_root: OnceLock<H256>,
    /// The proposers last prepared on the node and the epoch they were sent in.
    prepared_proposers: Mutex<Option<(Epoch, Vec<ProposerData>)>>,
    /// Committee subscriptions already sent to the node for slots still ahead.
    sent_subscriptions: Mutex<HashSet<BeaconCommitteeSubscription>>,
}

impl RemoteBeaconNode {
    #[must_use]
    pub fn new(
        chain_config: Arc<ChainConfig>,
        client: Client,
        url: RedactingUrl,
        max_empty_slots: u64,
    ) -> Self {
        Self {
            chain_config,
            client,
            url,
            max_empty_slots,
            health: AtomicU8::new(Health::Unknown.as_u8()),
            chain_head: ChainHead::new(),
            genesis_validators_root: OnceLock::new(),
            prepared_proposers: Mutex::const_new(None),
            sent_subscriptions: Mutex::const_new(HashSet::new()),
        }
    }

    #[must_use]
    pub const fn chain_head(&self) -> &ChainHead {
        &self.chain_head
    }

    pub fn seed_genesis_validators_root(&self, genesis_validators_root: H256) {
        if self
            .genesis_validators_root
            .set(genesis_validators_root)
            .is_err()
        {
            debug_with_peers!(
                "{} keeps the genesis validators root it was seeded with",
                self.url
            );
        }
    }

    fn genesis_validators_root(&self) -> Result<H256> {
        self.genesis_validators_root
            .get()
            .copied()
            .ok_or_else(|| anyhow!("the genesis validators root has not been seeded"))
    }

    #[must_use]
    pub fn health(&self) -> Health {
        Health::from_u8(self.health.load(Ordering::Relaxed))
    }

    #[cfg(test)]
    pub(crate) fn set_health(&self, health: Health) {
        self.health.store(health.as_u8(), Ordering::Relaxed);
    }

    pub async fn events<P: Preset>(
        &self,
    ) -> Result<impl Stream<Item = Result<StreamEvent>> + Send + use<P>> {
        // Older nodes reject an unknown topic outright rather than streaming nothing; a node
        // that cannot be reached at all is no more reachable on the old topic.
        let response = match self
            .subscribe(&format!("{HEAD_V2_EVENT},{FINALIZED_CHECKPOINT_EVENT}"))
            .await
        {
            Ok(response) => response,
            Err(error) if error.downcast_ref::<Error>().is_some() => {
                debug_with_peers!(
                    "{} does not stream {HEAD_V2_EVENT} events, falling back to {HEAD_EVENT}: \
                     {error:?}",
                    self.url,
                );

                self.subscribe(&format!("{HEAD_EVENT},{FINALIZED_CHECKPOINT_EVENT}"))
                    .await?
            }
            Err(error) => return Err(error),
        };

        // Timed below the parser, where keep-alive comments still count as traffic, so that
        // only a dead connection goes quiet this long.
        let chunks = stream::unfold(
            BodyDataStream::new(Body::from(response)),
            |mut chunks| async move {
                match timeout(EVENT_STREAM_IDLE_TIMEOUT, chunks.next()).await {
                    Ok(chunk) => {
                        chunk.map(|chunk| (chunk.map_err(EventStreamError::Transport), chunks))
                    }
                    Err(_) => Some((Err(EventStreamError::Idle), chunks)),
                }
            },
        );

        // An event without data carries no head, as a keep-alive does, and is not a failure.
        let events = SseStream::from_bytes_stream(chunks).filter_map(|event| {
            let stream_event = match event {
                Ok(event) => match (event.event.as_deref(), event.data) {
                    (Some(HEAD_V2_EVENT | HEAD_EVENT), Some(data)) => {
                        Some(AnyHeadEvent::parse::<P>(&data).map(StreamEvent::Head))
                    }
                    (Some(FINALIZED_CHECKPOINT_EVENT), Some(data)) => Some(
                        serde_json::from_str::<FinalizedCheckpointEvent>(&data)
                            .map(|event| StreamEvent::Finalized(event.epoch))
                            .map_err(Into::into),
                    ),
                    _ => None,
                },
                Err(error) => Some(Err(error.into())),
            };

            future::ready(stream_event)
        });

        Ok(events)
    }

    async fn subscribe(&self, topic: &str) -> Result<Response> {
        let url = self.endpoint(&format!("/eth/v1/events?topics={topic}"))?;

        let request = self
            .client
            .get(url.into_url())
            .header(ACCEPT, "text/event-stream")
            .timeout(Duration::MAX)
            .send();

        // Only the headers are waited for; a node that accepts the connection and never answers
        // would otherwise hold the follower forever.
        let response = timeout(self.background_timeout(), request).await??;

        self.check_status(response).await
    }

    pub async fn refresh_head(&self, slot: Slot) {
        // A node on a different network would otherwise cache a head from another chain,
        // mirroring the filter on the event stream.
        if self.health() == Health::Incompatible {
            return;
        }

        // Polled when the head is not from this slot, as the stream may be silently dead; a healthy
        // stream makes this a no-op except in a slot whose block is late or missed.
        if matches!(self.chain_head.status(slot, 0), HeadStatus::Usable(_)) {
            return;
        }

        if let Err(error) = self.poll_head().await {
            debug_with_peers!("{} did not report its head: {error:?}", self.url);
        }
    }

    pub(crate) async fn fresh_head_block_root(&self, slot: Slot) -> Result<H256> {
        self.poll_head().await?;

        self.chain_head
            .get(slot, self.max_empty_slots)?
            .ok_or_else(|| {
                anyhow!(
                    "head of beacon node at {} is too old to sign for slot {slot}",
                    self.url,
                )
            })
    }

    async fn poll_head(&self) -> Result<()> {
        let asked_at = Instant::now();
        let (head_slot, block_root) = self.head_header().await?;

        // Recorded at the head's own slot, so that a stale head is cached as stale rather than
        // appearing fresh for another `max_empty_slots` slots.
        if !self
            .chain_head
            .update_seen_at(asked_at, head_slot, block_root)
        {
            debug_with_peers!(
                "{} answered with head {block_root:?} at slot {head_slot} after the stream \
                 delivered a newer one",
                self.url,
            );
        }

        Ok(())
    }

    async fn head_header(&self) -> Result<(Slot, H256)> {
        let url = self.endpoint("/eth/v1/beacon/headers/head")?;

        let response = self
            .client
            .get(url.into_url())
            .timeout(self.head_timeout())
            .send()
            .await?;

        let response = self.check_status(response).await?;

        let (block_header, execution_optimistic) = response
            .json::<EthResponse<BlockHeadersResponse>>()
            .await?
            .into_data_and_execution_optimistic();

        check_not_optimistic(&self.url, execution_optimistic)?;

        Ok((block_header.header.message().slot, block_header.root))
    }

    pub async fn refresh_health(&self, slot: Slot) {
        let previous = self.health();
        let health = self.poll_health(slot).await;

        if health != previous {
            // A head is optimistic for a moment after each block while its payload is validated.
            if health.is_synced() && previous.is_synced() {
                debug_with_peers!("beacon node at {} is now {health:?}", self.url);
            } else {
                info_with_peers!("beacon node at {} is now {health:?}", self.url);
            }

            // A node that just caught up may have restarted and forgotten what it was sent.
            if health.is_synced() && !previous.is_synced() {
                *self.prepared_proposers.lock().await = None;
                self.sent_subscriptions.lock().await.clear();
            }
        }

        self.health.store(health.as_u8(), Ordering::Relaxed);
    }

    async fn needs_proposer_preparation(&self, epoch: Epoch, proposers: &[ProposerData]) -> bool {
        match self.prepared_proposers.lock().await.as_ref() {
            Some((prepared_epoch, prepared)) => *prepared_epoch != epoch || prepared != proposers,
            None => true,
        }
    }

    async fn unsent_subscriptions(
        &self,
        subscriptions: &[BeaconCommitteeSubscription],
    ) -> Vec<BeaconCommitteeSubscription> {
        let sent = self.sent_subscriptions.lock().await;

        subscriptions
            .iter()
            .filter(|subscription| !sent.contains(subscription))
            .copied()
            .collect()
    }

    async fn record_sent_subscriptions(
        &self,
        current_slot: Slot,
        subscriptions: impl IntoIterator<Item = BeaconCommitteeSubscription>,
    ) {
        let mut sent = self.sent_subscriptions.lock().await;

        // Past slots leave the set, so it never holds more than the lookahead window.
        sent.retain(|subscription| subscription.slot >= current_slot);
        sent.extend(subscriptions);
    }

    async fn poll_health(&self, slot: Slot) -> Health {
        match self.ensure_same_network().await {
            Ok(()) => {}
            Err(error)
                if matches!(
                    error.downcast_ref(),
                    Some(
                        Error::NetworkMismatch { .. } | Error::GenesisValidatorsRootMismatch { .. }
                    )
                ) =>
            {
                warn_with_peers!(
                    "beacon node at {} is on a different network: {error:?}",
                    self.url,
                );

                return Health::Incompatible;
            }
            Err(error) => {
                debug_with_peers!(
                    "beacon node at {} could not be reached: {error:?}",
                    self.url
                );

                return Health::Unreachable;
            }
        }

        let health = match self.syncing_status().await {
            Ok(status) => Health::from_syncing_status(
                status.el_offline,
                status.is_syncing,
                status.is_optimistic,
            ),
            Err(error) => {
                debug_with_peers!(
                    "beacon node at {} did not report its sync status: {error:?}",
                    self.url,
                );

                Health::Unreachable
            }
        };

        // A node that has fallen behind keeps serving stale duty data while calling itself
        // synced; its own head, held to the wall clock, shows what its sync status cannot.
        if health.is_synced()
            && matches!(
                self.chain_head.status(slot, self.max_empty_slots),
                HeadStatus::Stale { .. }
            )
        {
            debug_with_peers!(
                "beacon node at {} reports itself synced but its head is stale",
                self.url,
            );

            return Health::Unusable;
        }

        health
    }

    async fn syncing_status(&self) -> Result<SyncingStatus> {
        let url = self.endpoint("/eth/v1/node/syncing")?;

        let response = self
            .client
            .get(url.into_url())
            .timeout(self.background_timeout())
            .send()
            .await?;

        self.parse_data(response).await
    }

    fn attestation_timeout(&self, phase: Phase) -> Duration {
        let config = &self.chain_config;

        self.window_timeout(
            config.attestation_due_bps_at(phase),
            config.aggregate_due_bps_at(phase),
        )
    }

    fn aggregate_timeout(&self, phase: Phase) -> Duration {
        self.window_timeout(self.chain_config.aggregate_due_bps_at(phase), SLOT_END_BPS)
    }

    fn publish_timeout(&self, phase: Phase) -> Duration {
        // The rest of the slot: what arrives late can still count, and a node busy verifying a
        // block may need longer than the aggregate window to accept it.
        self.window_timeout(
            self.chain_config.attestation_due_bps_at(phase),
            SLOT_END_BPS,
        )
    }

    fn sync_message_timeout(&self, phase: Phase) -> Duration {
        let config = &self.chain_config;

        self.window_timeout(
            config.sync_message_due_bps_at(phase),
            config.contribution_due_bps_at(phase),
        )
    }

    fn contribution_timeout(&self, phase: Phase) -> Duration {
        self.window_timeout(
            self.chain_config.contribution_due_bps_at(phase),
            SLOT_END_BPS,
        )
    }

    fn block_timeout(&self, phase: Phase) -> Duration {
        self.window_timeout(0, self.chain_config.attestation_due_bps_at(phase))
    }

    fn payload_attestation_timeout(&self) -> Duration {
        // Gossip only accepts the vote until the slot ends.
        self.window_timeout(self.chain_config.payload_attestation_due_bps, SLOT_END_BPS)
    }

    fn head_timeout(&self) -> Duration {
        // Polled without a preset in scope, so the tighter of the two schedules applies.
        self.sync_message_timeout(Phase::Phase0)
            .min(self.sync_message_timeout(Phase::Gloas))
    }

    fn background_timeout(&self) -> Duration {
        self.window_timeout(BASIS_POINTS / 2, SLOT_END_BPS)
    }

    fn window_timeout(&self, from_bps: u64, until_bps: u64) -> Duration {
        // A due point is the tick at which a duty runs, as the spec names it, not a deadline.
        // Due points are rounded to whole milliseconds, so the window is the gap between them.
        let from = self.chain_config.slot_component_duration(from_bps);
        let until = self.chain_config.slot_component_duration(until_bps);

        until.saturating_sub(from).max(MIN_TIMEOUT)
    }

    fn endpoint(&self, path: &str) -> Result<RedactingUrl> {
        // Appended rather than joined, so a node behind a proxy keeps its path prefix and query.
        let mut url = self.url.clone().into_url();
        let (path, query) = match path.split_once('?') {
            Some((path, query)) => (path, Some(query)),
            None => (path, None),
        };

        url.set_path(&format!("{}{path}", url.path().trim_end_matches('/')));

        let query = url.query().into_iter().chain(query).join("&");

        url.set_query((!query.is_empty()).then_some(query.as_str()));
        url.as_str().parse().map_err(Into::into)
    }

    pub async fn genesis(&self) -> Result<Genesis> {
        let url = self.endpoint("/eth/v1/beacon/genesis")?;

        let response = self
            .client
            .get(url.into_url())
            .timeout(self.background_timeout())
            .send()
            .await?;

        self.parse_data(response).await
    }

    async fn ensure_same_network(&self) -> Result<()> {
        let genesis = self.genesis().await?;
        let expected = self.chain_config.genesis_fork_version;

        // Prevents producing attestations signed under the wrong domain.
        ensure!(
            genesis.genesis_fork_version == expected,
            Error::NetworkMismatch {
                url: self.url.to_string(),
                expected,
                actual: genesis.genesis_fork_version,
            },
        );

        let expected = self.genesis_validators_root()?;

        ensure!(
            expected == genesis.genesis_validators_root,
            Error::GenesisValidatorsRootMismatch {
                url: self.url.to_string(),
                expected,
                actual: genesis.genesis_validators_root,
            },
        );

        Ok(())
    }

    async fn parse_data<T: DeserializeOwned>(&self, response: Response) -> Result<T> {
        let response = self.check_status(response).await?;
        Ok(response.json::<EthResponse<T>>().await?.into_data())
    }

    async fn parse_duties<T: DeserializeOwned>(
        &self,
        response: Response,
        epoch: Epoch,
        kind: &str,
    ) -> Result<Duties<T>> {
        let response = self.check_status(response).await?;

        let (duties, dependent_root) = response
            .json::<EthResponse<Vec<T>>>()
            .await?
            .into_data_and_dependent_root();

        let dependent_root = dependent_root.ok_or_else(|| {
            anyhow!(
                "beacon node at {} did not report a dependent root for {kind} duties",
                self.url,
            )
        })?;

        debug_with_peers!(
            "{} produced {} {kind} duties for epoch {epoch}",
            self.url,
            duties.len(),
        );

        Ok(Duties {
            dependent_root,
            duties,
        })
    }

    async fn check_status(&self, response: Response) -> Result<Response> {
        let status = response.status();

        if status.is_success() {
            return Ok(response);
        }

        let body = response.text().await.unwrap_or_default();

        bail!(Error::Response {
            url: self.url.to_string(),
            status,
            body,
        })
    }

    pub fn slot_head<P: Preset>(&self, slot: Slot) -> Result<Option<SlotHead<P>>> {
        let Some(beacon_block_root) = self.chain_head.get(slot, self.max_empty_slots)? else {
            return Ok(None);
        };

        let epoch = misc::compute_epoch_at_slot::<P>(slot);

        let slot_head = SlotHead {
            config: self.chain_config.clone_arc(),
            slot,
            beacon_block_root,
            fork_info: ForkInfo::at_epoch(
                &self.chain_config,
                epoch,
                self.genesis_validators_root()?,
            ),
            phantom: PhantomData,
        };

        Ok(Some(slot_head))
    }

    pub async fn validator_indices(
        &self,
        public_keys: &[PublicKeyBytes],
    ) -> Result<HashMap<PublicKeyBytes, ValidatorIndex>> {
        let mut indices = HashMap::new();

        // Split up because the whole key set of a large validator client does not belong in a
        // single request body.
        for keys in public_keys.chunks(VALIDATOR_IDS_PER_REQUEST) {
            // Activation needs a final deposit, so the finalized state holds every index that
            // matters, and a reorg cannot move one.
            let url = self.endpoint("/eth/v1/beacon/states/finalized/validators")?;

            let response = self
                .client
                .post(url.into_url())
                .json(&ValidatorIds { ids: keys })
                .timeout(self.background_timeout())
                .send()
                .await?;

            let validators = self.parse_data::<Vec<StateValidator>>(response).await?;

            indices.extend(
                validators
                    .into_iter()
                    .map(|validator| (validator.validator.pubkey, validator.index)),
            );
        }

        debug_with_peers!(
            "{} resolved {} of {} validator indices",
            self.url,
            indices.len(),
            public_keys.len(),
        );

        Ok(indices)
    }

    pub async fn attester_duties(
        &self,
        epoch: Epoch,
        validator_indices: &[ValidatorIndex],
    ) -> Result<AttesterDuties> {
        // Epoch-shaped because `getAttesterDuties` is; the built-in node answers per slot.
        let url = self.endpoint(format!("/eth/v1/validator/duties/attester/{epoch}").as_str())?;

        let response = self
            .client
            .post(url.into_url())
            .json(&ValidatorIndices(validator_indices))
            .timeout(self.background_timeout())
            .send()
            .await?;

        self.parse_duties(response, epoch, "attester").await
    }

    async fn produce_block_v3<P: Preset>(
        &self,
        phase: Phase,
        slot: Slot,
        randao_reveal: SignatureBytes,
        graffiti: Option<H256>,
        builder_boost_factor: Uint256,
    ) -> Result<ProducedBlock<P>> {
        let url = self.endpoint(&produce_block_path(
            slot,
            randao_reveal,
            graffiti,
            saturating_boost_factor(builder_boost_factor),
        ))?;

        let response = self
            .client
            .get(url.into_url())
            .header(ACCEPT, APPLICATION_OCTET_STREAM.as_ref())
            .timeout(self.block_timeout(phase))
            .send()
            .await?;

        let response = self.check_status(response).await?;
        let headers = response.headers();

        let blinded = parse_header(headers, ETH_EXECUTION_PAYLOAD_BLINDED)?.ok_or_else(|| {
            Error::UnknownBlindedStatus {
                url: self.url.to_string(),
            }
        })?;

        self.ensure_ssz(headers)?;

        let bytes = response.bytes().await?;

        // Before Bellatrix a blinded block is the block itself.
        let block = if blinded && phase >= Phase::Bellatrix {
            ProducedBlock::without_blobs(ValidatorBlindedBlock::BlindedBeaconBlock(
                BlindedBeaconBlock::from_ssz(&phase, bytes)?,
            ))
        } else {
            match phase {
                Phase::Deneb => {
                    let DenebBlockContents {
                        block,
                        kzg_proofs,
                        blobs,
                    } = DenebBlockContents::from_ssz_default(bytes)?;

                    ProducedBlock::with_blobs(
                        BeaconBlock::Deneb(Hc::from(block)),
                        KzgProofs::Deneb(kzg_proofs),
                        blobs,
                    )
                }
                Phase::Electra => {
                    let ElectraBlockContents {
                        block,
                        kzg_proofs,
                        blobs,
                    } = ElectraBlockContents::from_ssz_default(bytes)?;

                    ProducedBlock::with_blobs(
                        BeaconBlock::Electra(Hc::from(block)),
                        KzgProofs::Deneb(kzg_proofs),
                        blobs,
                    )
                }
                Phase::Fulu => {
                    let FuluBlockContents {
                        block,
                        kzg_proofs,
                        blobs,
                    } = FuluBlockContents::from_ssz_default(bytes)?;

                    ProducedBlock::with_blobs(
                        BeaconBlock::Fulu(Hc::from(block)),
                        KzgProofs::Fulu(kzg_proofs),
                        blobs,
                    )
                }
                _ => ProducedBlock::without_blobs(ValidatorBlindedBlock::BeaconBlock(
                    BeaconBlock::from_ssz(&self.chain_config, bytes)?,
                )),
            }
        };

        debug_with_peers!(
            "{} produced a {} block for slot {slot}",
            self.url,
            if blinded { "blinded" } else { "full" },
        );

        Ok(block)
    }

    #[expect(clippy::too_many_arguments)]
    async fn produce_block_v4<P: Preset>(
        &self,
        phase: Phase,
        slot: Slot,
        randao_reveal: SignatureBytes,
        graffiti: Option<H256>,
        builder_boost_factor: Uint256,
        min_bid: Gwei,
        builders: &ContiguousList<BuilderEntry, MaxBuilderEntries>,
    ) -> Result<ProducedBlock<P>> {
        let url = self.endpoint(&produce_block_v4_path(slot, randao_reveal, graffiti))?;

        let builder_config = BuilderConfig {
            min_bid,
            builder_boost_factor: saturating_boost_factor(builder_boost_factor),
            builders: builders.clone(),
        };

        let response = self
            .client
            .post(url.into_url())
            .header(ACCEPT, APPLICATION_OCTET_STREAM.as_ref())
            .header(ETH_CONSENSUS_VERSION, phase.as_ref())
            .json(&builder_config)
            .timeout(self.block_timeout(phase))
            .send()
            .await?;

        let response = self.check_status(response).await?;
        let headers = response.headers();

        let payload_included =
            parse_header(headers, ETH_EXECUTION_PAYLOAD_INCLUDED)?.ok_or_else(|| {
                Error::UnknownPayloadStatus {
                    url: self.url.to_string(),
                }
            })?;

        // The block is worth more than the builder learning of it early, so a bad header is
        // dropped rather than failing the proposal.
        let builder_url = parse_header::<BuilderUrl>(headers, ETH_BUILDER_URL)
            .inspect_err(|error| {
                warn_with_peers!(
                    "ignoring malformed {ETH_BUILDER_URL} header from {}: {error}",
                    self.url
                );
            })
            .ok()
            .flatten();

        self.ensure_ssz(headers)?;

        let bytes = response.bytes().await?;

        let block = if payload_included {
            let (block, envelope, kzg_proofs, blobs) = if phase >= Phase::Heze {
                let HezeBlockContents {
                    block,
                    execution_payload_envelope,
                    kzg_proofs,
                    blobs,
                } = HezeBlockContents::from_ssz_default(bytes)?;

                (
                    BeaconBlock::Heze(Hc::from(block)),
                    execution_payload_envelope.into(),
                    kzg_proofs,
                    blobs,
                )
            } else {
                let GloasBlockContents {
                    block,
                    execution_payload_envelope,
                    kzg_proofs,
                    blobs,
                } = GloasBlockContents::from_ssz_default(bytes)?;

                (
                    BeaconBlock::Gloas(Hc::from(block)),
                    execution_payload_envelope.into(),
                    kzg_proofs,
                    blobs,
                )
            };

            ProducedBlock {
                block: ValidatorBlindedBlock::BeaconBlock(block),
                kzg_proofs: None,
                blobs: None,
                envelope_contents: Some(EnvelopeContents {
                    envelope,
                    kzg_proofs,
                    blobs,
                }),
                builder_url,
            }
        } else {
            ProducedBlock {
                builder_url,
                ..ProducedBlock::without_blobs(ValidatorBlindedBlock::BeaconBlock(
                    BeaconBlock::from_ssz(&self.chain_config, bytes)?,
                ))
            }
        };

        debug_with_peers!(
            "{} produced a block for slot {slot} {} its payload",
            self.url,
            if payload_included { "with" } else { "without" },
        );

        Ok(block)
    }

    fn ensure_ssz(&self, headers: &HeaderMap) -> Result<()> {
        let content_type = headers
            .get(CONTENT_TYPE)
            .map(|value| value.to_str().map(str::to_owned))
            .transpose()?
            .unwrap_or_default();

        ensure!(
            content_type.starts_with(APPLICATION_OCTET_STREAM.as_ref()),
            Error::UnexpectedContentType {
                url: self.url.to_string(),
                content_type,
            },
        );

        Ok(())
    }

    async fn publish_ssz(
        &self,
        path: &str,
        phase: Phase,
        extra_headers: &[(&str, &str)],
        body: Vec<u8>,
    ) -> Result<()> {
        let url = self.endpoint(path)?;

        let mut request = self
            .client
            .post(url.into_url())
            .header(ETH_CONSENSUS_VERSION, phase.as_ref())
            .header(CONTENT_TYPE, APPLICATION_OCTET_STREAM.as_ref());

        for (name, value) in extra_headers {
            request = request.header(*name, *value);
        }

        let response = request
            .body(body)
            .timeout(self.publish_timeout(phase))
            .send()
            .await?;

        self.check_status(response).await?;

        Ok(())
    }
}

impl<P: Preset> BeaconNodeApi<P> for RemoteBeaconNode {
    async fn liveness(
        &self,
        epoch: Epoch,
        validator_indices: &[ValidatorIndex],
    ) -> Result<Vec<ValidatorLivenessResponse>> {
        let url = self.endpoint(format!("/eth/v1/validator/liveness/{epoch}").as_str())?;

        let response = self
            .client
            .post(url.into_url())
            .json(&ValidatorIndices(validator_indices))
            .timeout(self.background_timeout())
            .send()
            .await?;

        self.parse_data(response).await
    }

    async fn dependent_root(&self, epoch: Epoch, validator_index: ValidatorIndex) -> Result<H256> {
        self.attester_duties(epoch, &[validator_index])
            .await
            .map(|duties| duties.dependent_root)
    }

    async fn attestation_data(
        &self,
        slot: Slot,
        committee_index: CommitteeIndex,
    ) -> Result<AttestationData> {
        let phase = self.chain_config.phase_at_slot::<P>(slot);

        let url = self.endpoint(
            format!(
                "/eth/v1/validator/attestation_data?slot={slot}&committee_index={committee_index}"
            )
            .as_str(),
        )?;

        let response = self
            .client
            .get(url.into_url())
            .timeout(self.attestation_timeout(phase))
            .send()
            .await?;

        let data = self.parse_data::<AttestationData>(response).await?;

        check_attestation_index(phase, committee_index, data.index)?;
        check_attestation_target::<P>(slot, data.target.epoch)?;
        check_attestation_source(data.source.epoch, data.target.epoch)?;

        Ok(data)
    }

    async fn aggregate_attestation(
        &self,
        data: AttestationData,
        committee_index: CommitteeIndex,
    ) -> Result<Attestation<P>> {
        let phase = self.chain_config.phase_at_slot::<P>(data.slot);
        let url = self.endpoint(&aggregate_attestation_path(data, committee_index))?;

        let response = self
            .client
            .get(url.into_url())
            .timeout(self.aggregate_timeout(phase))
            .send()
            .await?;

        // Electra and Gloas attestations have the same fields, so untagged deserialization would
        // always read a Gloas one as Electra.
        let attestation = if phase < Phase::Electra {
            self.parse_data::<Phase0Attestation<P>>(response)
                .await
                .map(Attestation::Phase0)?
        } else if phase < Phase::Gloas {
            self.parse_data::<ElectraAttestation<P>>(response)
                .await
                .map(Attestation::Electra)?
        } else {
            self.parse_data::<GloasAttestation<P>>(response)
                .await
                .map(Attestation::Gloas)?
        };

        Ok(attestation)
    }

    async fn publish_singular_attestations(
        &self,
        attestations: &[OwnAttestation<P>],
    ) -> Result<()> {
        let Some(first) = attestations.first() else {
            return Ok(());
        };

        let phase = self
            .chain_config
            .phase_at_slot::<P>(first.attestation.data().slot);

        // `combined::Attestation` serializes untagged, so this is a `SingleAttestation` from
        // Electra on and a phase 0 `Attestation` before it, exactly as the endpoint expects.
        let bodies = attestations
            .iter()
            .map(|own_attestation| &own_attestation.attestation)
            .collect::<Vec<_>>();

        let url = self.endpoint("/eth/v2/beacon/pool/attestations")?;

        let response = self
            .client
            .post(url.into_url())
            .header(ETH_CONSENSUS_VERSION, phase.as_ref())
            .json(&bodies)
            .timeout(self.publish_timeout(phase))
            .send()
            .await?;

        self.check_status(response).await?;

        debug_with_peers!("published {} attestations to {}", bodies.len(), self.url);

        Ok(())
    }

    async fn publish_aggregates_and_proofs(
        &self,
        aggregates_and_proofs: &[Arc<SignedAggregateAndProof<P>>],
    ) -> Result<()> {
        let Some(first) = aggregates_and_proofs.first() else {
            return Ok(());
        };

        let phase = self.chain_config.phase_at_slot::<P>(first.slot());
        let url = self.endpoint("/eth/v2/validator/aggregate_and_proofs")?;

        let response = self
            .client
            .post(url.into_url())
            .header(ETH_CONSENSUS_VERSION, phase.as_ref())
            .json(&aggregates_and_proofs)
            .timeout(self.aggregate_timeout(phase))
            .send()
            .await?;

        self.check_status(response).await?;

        debug_with_peers!(
            "published {} aggregates and proofs to {}",
            aggregates_and_proofs.len(),
            self.url,
        );

        Ok(())
    }

    async fn subscribe_to_beacon_committees(
        &self,
        current_slot: Slot,
        subscriptions: &[BeaconCommitteeSubscription],
    ) -> Result<()> {
        // The caller offers the whole lookahead window every slot.
        let subscriptions = self.unsent_subscriptions(subscriptions).await;

        if subscriptions.is_empty() {
            return Ok(());
        }

        let url = self.endpoint("/eth/v1/validator/beacon_committee_subscriptions")?;

        let response = self
            .client
            .post(url.into_url())
            .json(&subscriptions)
            .timeout(self.background_timeout())
            .send()
            .await?;

        self.check_status(response).await?;

        self.record_sent_subscriptions(current_slot, subscriptions.iter().copied())
            .await;

        debug_with_peers!(
            "subscribed to {} beacon committees on {}",
            subscriptions.len(),
            self.url,
        );

        Ok(())
    }

    async fn sync_committee_duties(
        &self,
        epoch: Epoch,
        validator_indices: &[ValidatorIndex],
    ) -> Result<Vec<ValidatorSyncDutyResponse>> {
        let url = self.endpoint(format!("/eth/v1/validator/duties/sync/{epoch}").as_str())?;

        let response = self
            .client
            .post(url.into_url())
            .json(&ValidatorIndices(validator_indices))
            .timeout(self.background_timeout())
            .send()
            .await?;

        let duties = self
            .parse_data::<Vec<ValidatorSyncDutyResponse>>(response)
            .await?;

        debug_with_peers!(
            "{} produced {} sync committee duties for epoch {epoch}",
            self.url,
            duties.len(),
        );

        Ok(duties)
    }

    async fn publish_sync_committee_messages(
        &self,
        messages: &BTreeMap<SubcommitteeIndex, Vec<SyncCommitteeMessage>>,
    ) -> Result<()> {
        // The endpoint derives the subnets itself, so a validator in several subcommittees is
        // submitted only once.
        let bodies = messages
            .values()
            .flatten()
            .unique_by(|message| message.validator_index)
            .collect::<Vec<_>>();

        let Some(first) = bodies.first() else {
            return Ok(());
        };

        let phase = self.chain_config.phase_at_slot::<P>(first.slot);
        let url = self.endpoint("/eth/v1/beacon/pool/sync_committees")?;

        let response = self
            .client
            .post(url.into_url())
            .json(&bodies)
            .timeout(self.sync_message_timeout(phase))
            .send()
            .await?;

        self.check_status(response).await?;

        debug_with_peers!(
            "published {} sync committee messages to {}",
            bodies.len(),
            self.url,
        );

        Ok(())
    }

    async fn subscribe_to_sync_committees(
        &self,
        _current_epoch: Epoch,
        subscriptions: &[SyncCommitteeSubscription],
    ) -> Result<()> {
        let url = self.endpoint("/eth/v1/validator/sync_committee_subscriptions")?;

        let response = self
            .client
            .post(url.into_url())
            .json(&subscriptions)
            .timeout(self.background_timeout())
            .send()
            .await?;

        self.check_status(response).await?;

        debug_with_peers!(
            "subscribed to {} sync committees on {}",
            subscriptions.len(),
            self.url,
        );

        Ok(())
    }

    async fn sync_committee_contribution(
        &self,
        slot: Slot,
        subcommittee_index: SubcommitteeIndex,
        beacon_block_root: H256,
    ) -> Result<SyncCommitteeContribution<P>> {
        let phase = self.chain_config.phase_at_slot::<P>(slot);

        let url = self.endpoint(&sync_committee_contribution_path(
            slot,
            subcommittee_index,
            beacon_block_root,
        ))?;

        let response = self
            .client
            .get(url.into_url())
            .timeout(self.contribution_timeout(phase))
            .send()
            .await?;

        let contribution = self
            .parse_data::<SyncCommitteeContribution<P>>(response)
            .await?;

        Ok(contribution)
    }

    async fn publish_contributions_and_proofs(
        &self,
        contributions_and_proofs: &[SignedContributionAndProof<P>],
    ) -> Result<()> {
        let Some(first) = contributions_and_proofs.first() else {
            return Ok(());
        };

        let phase = self
            .chain_config
            .phase_at_slot::<P>(first.message.contribution.slot);

        let url = self.endpoint("/eth/v1/validator/contribution_and_proofs")?;

        let response = self
            .client
            .post(url.into_url())
            .json(&contributions_and_proofs)
            .timeout(self.contribution_timeout(phase))
            .send()
            .await?;

        self.check_status(response).await?;

        debug_with_peers!(
            "published {} contributions and proofs to {}",
            contributions_and_proofs.len(),
            self.url,
        );

        Ok(())
    }

    async fn ptc_duties(
        &self,
        epoch: Epoch,
        validator_indices: &[ValidatorIndex],
    ) -> Result<PtcDuties> {
        let url = self.endpoint(format!("/eth/v1/validator/duties/ptc/{epoch}").as_str())?;

        let response = self
            .client
            .post(url.into_url())
            .json(&ValidatorIndices(validator_indices))
            .timeout(self.background_timeout())
            .send()
            .await?;

        self.parse_duties(response, epoch, "PTC").await
    }

    async fn proposer_duties(&self, epoch: Epoch) -> Result<ProposerDuties> {
        // Only v2 reports the root the Fulu proposer lookahead makes duties depend on.
        let version = if self.chain_config.phase_at_epoch(epoch) >= Phase::Fulu {
            "v2"
        } else {
            "v1"
        };

        let url = self.endpoint(&format!("/eth/{version}/validator/duties/proposer/{epoch}"))?;

        let response = self
            .client
            .get(url.into_url())
            .timeout(self.background_timeout())
            .send()
            .await?;

        self.parse_duties(response, epoch, "proposer").await
    }

    async fn produce_block(
        &self,
        slot: Slot,
        randao_reveal: &RandaoReveal,
        graffiti: Option<H256>,
        builder_boost_factor: Uint256,
        min_bid: Gwei,
        builders: &ContiguousList<BuilderEntry, MaxBuilderEntries>,
    ) -> Result<ProducedBlock<P>> {
        let phase = self.chain_config.phase_at_slot::<P>(slot);

        // TODO(PQ): Propose PQ blocks through remote beacon nodes.
        let RandaoReveal::Bls(randao_reveal) = *randao_reveal else {
            bail!("PQ blocks can only be produced by the built-in beacon node");
        };

        if phase >= Phase::Gloas {
            self.produce_block_v4(
                phase,
                slot,
                randao_reveal,
                graffiti,
                builder_boost_factor,
                min_bid,
                builders,
            )
            .await
        } else {
            self.produce_block_v3(phase, slot, randao_reveal, graffiti, builder_boost_factor)
                .await
        }
    }

    async fn publish_block(
        &self,
        signed_block: &Arc<SignedBeaconBlock<P>>,
        kzg_proofs: Option<&KzgProofs<P>>,
        blobs: Option<&ContiguousList<Blob<P>, P::MaxBlobCommitmentsPerBlock>>,
        builder_url: Option<&BuilderUrl>,
    ) -> Result<()> {
        let phase = signed_block.phase();

        let body = if (Phase::Deneb..Phase::Gloas).contains(&phase) {
            let empty_proofs = if phase >= Phase::Fulu {
                KzgProofs::empty_fulu()
            } else {
                KzgProofs::empty_deneb()
            };

            let empty_blobs = ContiguousList::default();

            SignedBlockContents {
                signed_block: signed_block.as_ref(),
                kzg_proofs: kzg_proofs.unwrap_or(&empty_proofs),
                blobs: blobs.unwrap_or(&empty_blobs),
            }
            .to_ssz()?
        } else {
            signed_block.to_ssz()?
        };

        // Passed back so the node forwards the block to the builder whose bid it takes.
        let builder_url_header = builder_url.map(|url| (ETH_BUILDER_URL, url.as_str()));

        self.publish_ssz(
            "/eth/v2/beacon/blocks",
            phase,
            builder_url_header.as_slice(),
            body,
        )
        .await?;

        debug_with_peers!(
            "published block for slot {} to {}",
            signed_block.message().slot(),
            self.url,
        );

        Ok(())
    }

    async fn publish_blinded_block(
        &self,
        signed_block: &SignedBlindedBeaconBlock<P>,
    ) -> Result<()> {
        self.publish_ssz(
            "/eth/v2/beacon/blinded_blocks",
            signed_block.phase(),
            &[],
            signed_block.to_ssz()?,
        )
        .await?;

        debug_with_peers!(
            "published blinded block for slot {} to {}",
            signed_block.message().slot(),
            self.url,
        );

        Ok(())
    }

    async fn publish_execution_payload_envelope(
        &self,
        signed_envelope: &Arc<SignedExecutionPayloadEnvelope<P>>,
        kzg_proofs: &ContiguousList<KzgProof, P::MaxCellProofsPerBlock>,
        blobs: &ContiguousList<Blob<P>, P::MaxBlobCommitmentsPerBlock>,
    ) -> Result<()> {
        let phase = self.chain_config.phase_at_slot::<P>(signed_envelope.slot());

        let body = SignedEnvelopeContents {
            signed_execution_payload_envelope: signed_envelope.as_ref(),
            kzg_proofs,
            blobs,
        }
        .to_ssz()?;

        self.publish_ssz(
            "/eth/v1/beacon/execution_payload_envelopes",
            phase,
            &[(ETH_BLOB_DATA_INCLUDED, "true")],
            body,
        )
        .await?;

        debug_with_peers!(
            "published execution payload envelope for block {:?} to {}",
            signed_envelope.block_root(),
            self.url,
        );

        Ok(())
    }

    async fn payload_attestation_data(&self, slot: Slot) -> Result<Option<PayloadAttestationData>> {
        let url = self.endpoint(&format!(
            "/eth/v1/validator/payload_attestation_data?slot={slot}"
        ))?;

        let response = self
            .client
            .get(url.into_url())
            .timeout(self.payload_attestation_timeout())
            .send()
            .await?;

        // The endpoint answers with no content when it has seen no block for the slot.
        if response.status() == StatusCode::NO_CONTENT {
            return Ok(None);
        }

        let data = self.parse_data::<PayloadAttestationData>(response).await?;

        ensure!(
            data.slot == slot,
            Error::UnexpectedPayloadAttestationSlot {
                url: self.url.to_string(),
                expected: slot,
                actual: data.slot,
            },
        );

        Ok(Some(data))
    }

    async fn publish_payload_attestations(
        &self,
        messages: &[PayloadAttestationMessage],
    ) -> Result<()> {
        let Some(first) = messages.first() else {
            return Ok(());
        };

        let phase = self.chain_config.phase_at_slot::<P>(first.data().slot);
        let url = self.endpoint("/eth/v1/beacon/pool/payload_attestations")?;

        let response = self
            .client
            .post(url.into_url())
            .header(ETH_CONSENSUS_VERSION, phase.as_ref())
            .json(&messages)
            .timeout(self.payload_attestation_timeout())
            .send()
            .await?;

        self.check_status(response).await?;

        debug_with_peers!(
            "published {} payload attestations to {}",
            messages.len(),
            self.url,
        );

        Ok(())
    }

    async fn prepare_beacon_proposer(
        &self,
        current_slot: Slot,
        proposers: &[ProposerData],
    ) -> Result<()> {
        let epoch = misc::compute_epoch_at_slot::<P>(current_slot);

        // Resent each epoch because a beacon node forgets proposers it has not heard about.
        if !self.needs_proposer_preparation(epoch, proposers).await {
            return Ok(());
        }

        let url = self.endpoint("/eth/v1/validator/prepare_beacon_proposer")?;

        let response = self
            .client
            .post(url.into_url())
            .json(&proposers)
            .timeout(self.background_timeout())
            .send()
            .await?;

        self.check_status(response).await?;

        *self.prepared_proposers.lock().await = Some((epoch, proposers.to_vec()));

        debug_with_peers!(
            "prepared {} beacon proposers on {}",
            proposers.len(),
            self.url,
        );

        Ok(())
    }

    async fn register_validators(
        &self,
        registrations: &[SignedValidatorRegistrationV1],
    ) -> Result<()> {
        let url = self.endpoint("/eth/v1/validator/register_validator")?;

        let response = self
            .client
            .post(url.into_url())
            .json(&registrations)
            .timeout(self.background_timeout())
            .send()
            .await?;

        self.check_status(response).await?;

        debug_with_peers!(
            "registered {} validators on {}",
            registrations.len(),
            self.url,
        );

        Ok(())
    }

    async fn publish_proposer_preferences(
        &self,
        preferences: &[Arc<SignedProposerPreferences>],
    ) -> Result<()> {
        let Some(first) = preferences.first() else {
            return Ok(());
        };

        let phase = self
            .chain_config
            .phase_at_slot::<P>(first.message().proposal_slot);
        let url = self.endpoint("/eth/v1/validator/proposer_preferences")?;

        let response = self
            .client
            .post(url.into_url())
            .header(ETH_CONSENSUS_VERSION, phase.as_ref())
            .json(&preferences)
            .timeout(self.background_timeout())
            .send()
            .await?;

        self.check_status(response).await?;

        debug_with_peers!(
            "published {} proposer preferences to {}",
            preferences.len(),
            self.url,
        );

        Ok(())
    }

    async fn submit_builder_preferences(&self, entries: &[BuilderPreferencesEntry]) -> Result<()> {
        // A request names one fork and holds a limited number of entries.
        let by_phase = entries.iter().cloned().into_group_map_by(|entry| {
            self.chain_config
                .phase_at_slot::<P>(entry.auth.message.slot)
        });

        for (phase, entries) in by_phase {
            for chunk in entries.chunks(MaxBuilderPreferencesEntries::USIZE) {
                let url = self.endpoint("/eth/v1/validator/builder_preferences")?;

                let response = self
                    .client
                    .post(url.into_url())
                    .header(ETH_CONSENSUS_VERSION, phase.as_ref())
                    .json(chunk)
                    .timeout(self.background_timeout())
                    .send()
                    .await?;

                self.check_status(response).await?;
            }
        }

        debug_with_peers!(
            "submitted {} builder preferences to {}",
            entries.len(),
            self.url,
        );

        Ok(())
    }
}

fn check_attestation_index(
    phase: Phase,
    committee_index: CommitteeIndex,
    index: u64,
) -> Result<()> {
    let valid = if phase < Phase::Electra {
        // Before Electra `index` names the committee, so it must be the one requested.
        index == committee_index
    } else {
        predicates::is_valid_attestation_data_index(phase, index)
    };

    ensure!(
        valid,
        Error::UnexpectedAttestationIndex {
            phase,
            committee_index,
            index,
        },
    );

    Ok(())
}

fn check_attestation_target<P: Preset>(slot: Slot, target_epoch: Epoch) -> Result<()> {
    let epoch = misc::compute_epoch_at_slot::<P>(slot);

    // Once signed, a target from the future surrounds every honest vote until it is reached.
    ensure!(
        target_epoch <= epoch,
        Error::UnexpectedAttestationTarget {
            slot,
            epoch,
            target_epoch,
        },
    );

    Ok(())
}

fn check_attestation_source(source_epoch: Epoch, target_epoch: Epoch) -> Result<()> {
    // Once signed, every honest vote surrounds a source past the target until it is justified.
    ensure!(
        source_epoch <= target_epoch,
        Error::UnexpectedAttestationSource {
            source_epoch,
            target_epoch,
        },
    );

    Ok(())
}

fn check_not_optimistic(url: &RedactingUrl, execution_optimistic: Option<bool>) -> Result<()> {
    match execution_optimistic {
        Some(false) => Ok(()),
        Some(true) => bail!(Error::OptimisticHead {
            url: url.to_string(),
        }),
        // Not saying is not the same as saying no, and an optimistic validator must not sign
        // across the sync committee domains.
        None => bail!(Error::UnknownOptimisticStatus {
            url: url.to_string(),
        }),
    }
}

fn parse_header<T: FromStr>(headers: &HeaderMap, name: &str) -> Result<Option<T>>
where
    T::Err: StdError + Send + Sync + 'static,
{
    headers
        .get(name)
        .map(|value| value.to_str()?.parse().map_err(AnyhowError::from))
        .transpose()
}

fn saturating_boost_factor(builder_boost_factor: Uint256) -> u64 {
    // Saturates at the value the spec reserves for preferring builders outright.
    u64::try_from(builder_boost_factor.into_raw()).unwrap_or(u64::MAX)
}

fn produce_block_path(
    slot: Slot,
    randao_reveal: SignatureBytes,
    graffiti: Option<H256>,
    builder_boost_factor: u64,
) -> String {
    let mut path = format!("/eth/v3/validator/blocks/{slot}?randao_reveal={randao_reveal:?}");

    if let Some(graffiti) = graffiti {
        write!(path, "&graffiti={graffiti:?}").expect("writing to a string cannot fail");
    }

    write!(path, "&builder_boost_factor={builder_boost_factor}")
        .expect("writing to a string cannot fail");

    path
}

fn produce_block_v4_path(
    slot: Slot,
    randao_reveal: SignatureBytes,
    graffiti: Option<H256>,
) -> String {
    let mut path = format!("/eth/v4/validator/blocks/{slot}?randao_reveal={randao_reveal:?}");

    if let Some(graffiti) = graffiti {
        write!(path, "&graffiti={graffiti:?}").expect("writing to a string cannot fail");
    }

    // Always requested, so that a self-built block can be published through any node.
    path.push_str("&include_payload=true");

    path
}

fn aggregate_attestation_path(data: AttestationData, committee_index: CommitteeIndex) -> String {
    format!(
        "/eth/v2/validator/aggregate_attestation?attestation_data_root={:?}\
         &slot={}&committee_index={committee_index}",
        data.hash_tree_root(),
        data.slot,
    )
}

fn sync_committee_contribution_path(
    slot: Slot,
    subcommittee_index: SubcommitteeIndex,
    beacon_block_root: H256,
) -> String {
    format!(
        "/eth/v1/validator/sync_committee_contribution?slot={slot}\
         &subcommittee_index={subcommittee_index}&beacon_block_root={beacon_block_root:?}",
    )
}

#[cfg(test)]
mod tests {
    use bls::{
        AggregateSignatureBytes, PublicKeyBytes, SignatureBytes, traits::SignatureBytes as _,
    };
    use http_api_utils::{ValidatorAttesterDutyResponse, ValidatorPTCDutyResponse};
    use serde_json::json;
    use test_case::test_case;
    use types::{
        combined::Attestation,
        deneb::containers::SignedBeaconBlock as DenebSignedBeaconBlock,
        electra::containers::{
            AggregateAndProof as ElectraAggregateAndProof, Attestation as ElectraAttestation,
            SignedAggregateAndProof as ElectraSignedAggregateAndProof, SingleAttestation,
        },
        phase0::primitives::{ExecutionAddress, H256},
        preset::Mainnet,
    };

    use builder_api::gloas::containers::{BuilderRequestAuth, SignedBuilderRequestAuth};
    use httpmock::{Method, MockServer};
    use types::gloas::containers::{
        BeaconBlock as GloasBeaconBlock,
        PayloadAttestationMessage as GloasPayloadAttestationMessage,
        SignedBeaconBlock as GloasSignedBeaconBlock,
    };

    use super::*;

    // The duty and liveness endpoints take a bare array of quoted validator indices.
    #[test]
    fn serializes_validator_indices_request_body() -> Result<()> {
        let body = serde_json::to_value(ValidatorIndices(&[1, 2]))?;

        assert_eq!(body, json!(["1", "2"]));

        Ok(())
    }

    // The dependent root lives in the response envelope rather than the duties themselves.
    #[test]
    fn parses_attester_duties_response() -> Result<()> {
        let response = json!({
            "dependent_root":
                "0x0404040404040404040404040404040404040404040404040404040404040404",
            "execution_optimistic": false,
            "data": [{
                "pubkey": PublicKeyBytes::zero(),
                "validator_index": "1",
                "committee_index": "2",
                "committee_length": "3",
                "committees_at_slot": "4",
                "validator_committee_index": "5",
                "slot": "6",
            }],
        });

        let (duties, dependent_root) =
            serde_json::from_value::<EthResponse<Vec<ValidatorAttesterDutyResponse>>>(response)?
                .into_data_and_dependent_root();

        assert_eq!(dependent_root, Some(H256::repeat_byte(4)));

        assert_eq!(
            duties,
            [ValidatorAttesterDutyResponse {
                committee_index: 2,
                committee_length: 3,
                committees_at_slot: 4,
                pubkey: PublicKeyBytes::zero(),
                slot: 6,
                validator_committee_index: 5,
                validator_index: 1,
            }],
        );

        Ok(())
    }

    // PTC duties carry a dependent root in the envelope like attester duties do.
    #[test]
    fn parses_ptc_duties_response() -> Result<()> {
        let response = json!({
            "dependent_root":
                "0x0404040404040404040404040404040404040404040404040404040404040404",
            "execution_optimistic": false,
            "data": [{
                "pubkey": PublicKeyBytes::zero(),
                "validator_index": "1",
                "slot": "6",
            }],
        });

        let (duties, dependent_root) =
            serde_json::from_value::<EthResponse<Vec<ValidatorPTCDutyResponse>>>(response)?
                .into_data_and_dependent_root();

        assert_eq!(dependent_root, Some(H256::repeat_byte(4)));

        assert_eq!(
            duties,
            [ValidatorPTCDutyResponse {
                pubkey: PublicKeyBytes::zero(),
                validator_index: 1,
                slot: 6,
            }],
        );

        Ok(())
    }

    #[test]
    fn parses_payload_attestation_data_response() -> Result<()> {
        let response = json!({
            "version": "gloas",
            "data": {
                "beacon_block_root":
                    "0x0101010101010101010101010101010101010101010101010101010101010101",
                "slot": "6",
                "payload_present": true,
                "blob_data_available": false,
            },
        });

        let data =
            serde_json::from_value::<EthResponse<PayloadAttestationData>>(response)?.into_data();

        assert_eq!(
            data,
            PayloadAttestationData {
                beacon_block_root: H256::repeat_byte(1),
                slot: 6,
                payload_present: true,
                blob_data_available: false,
            },
        );

        Ok(())
    }

    // The publication body is a bare array of messages, not `Arc`-wrapped ones.
    #[test]
    fn serializes_payload_attestation_message_body() -> Result<()> {
        let message = PayloadAttestationMessage::from(Arc::new(GloasPayloadAttestationMessage {
            validator_index: 1,
            data: PayloadAttestationData {
                beacon_block_root: H256::repeat_byte(1),
                slot: 6,
                payload_present: true,
                blob_data_available: true,
            },
            signature: SignatureBytes::empty(),
        }));

        let body = serde_json::to_value([message])?;

        assert_eq!(
            body,
            json!([{
                "validator_index": "1",
                "data": {
                    "beacon_block_root":
                        "0x0101010101010101010101010101010101010101010101010101010101010101",
                    "slot": "6",
                    "payload_present": true,
                    "blob_data_available": true,
                },
                "signature": SignatureBytes::empty(),
            }]),
        );

        Ok(())
    }

    // A head_v2 event carries both dependent roots and the payload status.
    #[test]
    fn parses_head_v2_event() -> Result<()> {
        let data = json!({
            "version": "gloas",
            "data": {
                "slot": "70",
                "block": "0x0101010101010101010101010101010101010101010101010101010101010101",
                "state": "0x0202020202020202020202020202020202020202020202020202020202020202",
                "payload_status": "full",
                "epoch_transition": false,
                "current_epoch_dependent_root":
                    "0x0303030303030303030303030303030303030303030303030303030303030303",
                "next_epoch_dependent_root":
                    "0x0404040404040404040404040404040404040404040404040404040404040404",
                "execution_optimistic": false,
            },
        });

        let update = AnyHeadEvent::parse::<Mainnet>(&data.to_string())?;

        assert_eq!(update.slot, 70);
        assert_eq!(update.block, H256::repeat_byte(1));
        assert!(!update.execution_optimistic);
        assert_eq!(
            update.dependent_roots,
            DependentRoots {
                epoch: 2,
                current: H256::repeat_byte(3),
                next: H256::repeat_byte(4),
            },
        );

        Ok(())
    }

    // The epoch arrives as a string, and a number-only parse would drop every finalization.
    #[test]
    fn parses_finalized_checkpoint_event() -> Result<()> {
        let data = json!({
            "block": "0x0101010101010101010101010101010101010101010101010101010101010101",
            "state": "0x0202020202020202020202020202020202020202020202020202020202020202",
            "epoch": "2",
            "execution_optimistic": false,
        });

        let event = serde_json::from_str::<FinalizedCheckpointEvent>(&data.to_string())?;

        assert_eq!(event.epoch, 2);

        Ok(())
    }

    // The deprecated event names the roots by duty period, which reads backwards.
    #[test]
    fn parses_head_event_with_roots_renamed() -> Result<()> {
        let data = json!({
            "slot": "70",
            "block": "0x0101010101010101010101010101010101010101010101010101010101010101",
            "state": "0x0202020202020202020202020202020202020202020202020202020202020202",
            "epoch_transition": false,
            "previous_duty_dependent_root":
                "0x0303030303030303030303030303030303030303030303030303030303030303",
            "current_duty_dependent_root":
                "0x0404040404040404040404040404040404040404040404040404040404040404",
            "execution_optimistic": true,
        });

        let update = AnyHeadEvent::parse::<Mainnet>(&data.to_string())?;

        assert!(update.execution_optimistic);
        assert_eq!(
            update.dependent_roots,
            DependentRoots {
                epoch: 2,
                current: H256::repeat_byte(3),
                next: H256::repeat_byte(4),
            },
        );

        Ok(())
    }

    #[test]
    fn attestation_index_names_the_committee_before_electra() -> Result<()> {
        check_attestation_index(Phase::Deneb, 3, 3)?;
        check_attestation_index(Phase::Deneb, 3, 0).expect_err("index 0 is not committee 3");

        Ok(())
    }

    #[test]
    fn attestation_index_is_checked_against_the_phase_from_electra_on() -> Result<()> {
        check_attestation_index(Phase::Electra, 3, 0)?;
        check_attestation_index(Phase::Gloas, 3, 1)?;
        check_attestation_index(Phase::Fulu, 3, 3).expect_err("index is unused until Gloas");
        check_attestation_index(Phase::Gloas, 3, 2).expect_err("the payload vote is 0 or 1");

        Ok(())
    }

    // A target past the slot's epoch would lock the validator out through slashing protection.
    #[test]
    fn attestation_target_is_not_past_the_epoch_of_the_slot() -> Result<()> {
        check_attestation_target::<Mainnet>(65, 2)?;
        check_attestation_target::<Mainnet>(65, 1)?;
        check_attestation_target::<Mainnet>(65, 3).expect_err("epoch 3 has not begun in slot 65");

        Ok(())
    }

    // A source past the target would lock the validator out through slashing protection.
    #[test]
    fn attestation_source_is_not_past_the_target() -> Result<()> {
        check_attestation_source(1, 2)?;
        check_attestation_source(0, 0)?;
        check_attestation_source(3, 2).expect_err("epoch 3 is past target epoch 2");

        Ok(())
    }

    // The head's true slot lives in the header, so a stale head is cached as stale.
    #[test]
    fn parses_block_header_response() -> Result<()> {
        let response = json!({
            "execution_optimistic": false,
            "finalized": false,
            "data": {
                "root": H256::repeat_byte(1),
                "canonical": true,
                "header": {
                    "message": {
                        "slot": "6",
                        "proposer_index": "2",
                        "parent_root": H256::repeat_byte(3),
                        "state_root": H256::repeat_byte(4),
                        "body_root": H256::repeat_byte(5),
                    },
                    "signature": SignatureBytes::empty(),
                },
            },
        });

        let (block_header, execution_optimistic) =
            serde_json::from_value::<EthResponse<BlockHeadersResponse>>(response)?
                .into_data_and_execution_optimistic();

        assert_eq!(execution_optimistic, Some(false));
        assert_eq!(block_header.root, H256::repeat_byte(1));
        assert_eq!(block_header.header.message().slot, 6);

        Ok(())
    }

    fn test_node(chain_config: ChainConfig, url: &str) -> Result<RemoteBeaconNode> {
        Ok(RemoteBeaconNode::new(
            Arc::new(chain_config),
            Client::new(),
            url.parse()?,
            32,
        ))
    }

    // Proposers are resent on a new epoch and on a changed list, and otherwise not, so that a
    // 5000-entry body does not go out every slot.
    #[tokio::test]
    async fn proposers_are_prepared_once_per_epoch_unless_they_change() -> Result<()> {
        let node = test_node(ChainConfig::mainnet(), "http://localhost:5052")?;

        let proposers = vec![ProposerData {
            validator_index: 1,
            fee_recipient: ExecutionAddress::repeat_byte(1),
        }];

        assert!(node.needs_proposer_preparation(3, &proposers).await);

        *node.prepared_proposers.lock().await = Some((3, proposers.clone()));

        assert!(!node.needs_proposer_preparation(3, &proposers).await);
        assert!(node.needs_proposer_preparation(4, &proposers).await);

        let changed = vec![ProposerData {
            fee_recipient: ExecutionAddress::repeat_byte(2),
            ..proposers[0]
        }];

        assert!(node.needs_proposer_preparation(3, &changed).await);

        Ok(())
    }

    fn node_reporting_health(server: &MockServer, is_optimistic: bool) -> Result<RemoteBeaconNode> {
        let chain_config = ChainConfig::mainnet();
        let genesis_fork_version = chain_config.genesis_fork_version;

        server.mock(|when, then| {
            when.method(Method::GET).path("/eth/v1/beacon/genesis");

            then.status(200).json_body(json!({
                "data": {
                    "genesis_time": "0",
                    "genesis_validators_root": H256::zero(),
                    "genesis_fork_version": genesis_fork_version,
                },
            }));
        });

        server.mock(|when, then| {
            when.method(Method::GET).path("/eth/v1/node/syncing");

            then.status(200).json_body(json!({
                "data": {
                    "is_syncing": false,
                    "is_optimistic": is_optimistic,
                    "el_offline": false,
                },
            }));
        });

        let node = test_node(chain_config, &server.base_url())?;

        node.seed_genesis_validators_root(H256::zero());

        Ok(node)
    }

    // A node that catches up may have restarted; one moving between synced states has not.
    #[tokio::test]
    async fn only_a_node_catching_up_is_taken_to_have_forgotten_what_it_was_sent() -> Result<()> {
        let subscription = BeaconCommitteeSubscription {
            validator_index: 1,
            committee_index: 2,
            committees_at_slot: 3,
            slot: 200,
            is_aggregator: false,
        };

        for (previous, is_optimistic, expected, forgotten) in [
            (Health::Unreachable, true, Health::Optimistic, true),
            (Health::Unusable, false, Health::Ready, true),
            (Health::Ready, true, Health::Optimistic, false),
            (Health::Optimistic, false, Health::Ready, false),
        ] {
            let server = MockServer::start_async().await;
            let node = node_reporting_health(&server, is_optimistic)?;

            node.set_health(previous);
            *node.prepared_proposers.lock().await = Some((3, vec![]));
            node.record_sent_subscriptions(100, [subscription]).await;

            node.refresh_health(100).await;

            let proposers_forgotten = node.prepared_proposers.lock().await.is_none();
            let subscriptions_forgotten = node.sent_subscriptions.lock().await.is_empty();

            assert_eq!(node.health(), expected);
            assert_eq!(proposers_forgotten, forgotten);
            assert_eq!(subscriptions_forgotten, forgotten);
        }

        Ok(())
    }

    #[tokio::test]
    async fn a_synced_node_with_a_stale_head_is_unusable() -> Result<()> {
        for is_optimistic in [false, true] {
            let server = MockServer::start_async().await;
            let node = node_reporting_health(&server, is_optimistic)?;

            node.chain_head().update(50, H256::repeat_byte(1));

            node.refresh_health(100).await;

            assert_eq!(node.health(), Health::Unusable);
        }

        Ok(())
    }

    // A subscription goes to a node once; the sliding window offered every slot must not repeat
    // it, while a changed entry for the same duty is sent again.
    #[tokio::test]
    async fn subscriptions_are_sent_to_a_node_once() -> Result<()> {
        let node = test_node(ChainConfig::mainnet(), "http://localhost:5052")?;

        let subscription = BeaconCommitteeSubscription {
            validator_index: 1,
            committee_index: 2,
            committees_at_slot: 3,
            slot: 10,
            is_aggregator: false,
        };

        assert_eq!(
            node.unsent_subscriptions(&[subscription]).await,
            [subscription]
        );

        node.record_sent_subscriptions(9, [subscription]).await;

        assert!(node.unsent_subscriptions(&[subscription]).await.is_empty());

        let changed = BeaconCommitteeSubscription {
            is_aggregator: true,
            ..subscription
        };

        assert_eq!(node.unsent_subscriptions(&[changed]).await, [changed]);

        // Once the slot has passed, the entry is forgotten.
        node.record_sent_subscriptions(11, []).await;

        assert_eq!(
            node.unsent_subscriptions(&[subscription]).await,
            [subscription]
        );

        Ok(())
    }

    // A node behind a proxy is reached under its path prefix, with its own query kept.
    #[test_case(
        "http://localhost:5052",
        "/eth/v1/node/syncing",
        "http://localhost:5052/eth/v1/node/syncing";
        "bare host"
    )]
    #[test_case(
        "https://proxy/beacon",
        "/eth/v1/node/syncing",
        "https://proxy/beacon/eth/v1/node/syncing";
        "prefix"
    )]
    #[test_case(
        "https://proxy/beacon/",
        "/eth/v1/node/syncing",
        "https://proxy/beacon/eth/v1/node/syncing";
        "prefix with trailing slash"
    )]
    #[test_case(
        "https://proxy/beacon/?key=k",
        "/eth/v1/events?topics=head",
        "https://proxy/beacon/eth/v1/events?key=k&topics=head";
        "prefix with query"
    )]
    fn endpoint_keeps_the_prefix_and_query_of_the_node_url(
        url: &str,
        path: &str,
        expected: &str,
    ) -> Result<()> {
        let node = test_node(ChainConfig::mainnet(), url)?;

        assert_eq!(node.endpoint(path)?.into_url().as_str(), expected);

        Ok(())
    }

    // The node names itself by URL, so logging it must not leak credentials.
    #[test]
    fn display_is_the_redacted_url() -> Result<()> {
        let node = test_node(
            ChainConfig::mainnet(),
            "http://user:password@localhost:5052/",
        )?;

        assert_eq!(node.to_string(), "http://*:*@localhost:5052/");

        Ok(())
    }

    // A request may use the whole window between the duty's due points.
    #[test]
    fn timeouts_follow_the_due_points_of_the_phase() -> Result<()> {
        let node = test_node(ChainConfig::mainnet(), "http://localhost:5052/")?;

        // The pre-Gloas windows of the mainnet configuration are 3334 and 3333 basis points.
        // Durations round to the nearest millisecond, like the spec, so both are 4 seconds.
        assert_eq!(
            node.attestation_timeout(Phase::Electra),
            Duration::from_millis(4_000),
        );
        assert_eq!(
            node.aggregate_timeout(Phase::Electra),
            Duration::from_millis(4_000),
        );
        assert_eq!(
            node.attestation_timeout(Phase::Gloas),
            Duration::from_secs(3)
        );
        assert_eq!(node.aggregate_timeout(Phase::Gloas), Duration::from_secs(6));
        assert_eq!(node.head_timeout(), Duration::from_secs(3));

        // Publishing an attestation may take the rest of the slot, not just until aggregation.
        assert_eq!(
            node.publish_timeout(Phase::Electra),
            Duration::from_millis(8_000),
        );
        assert_eq!(node.publish_timeout(Phase::Gloas), Duration::from_secs(9));
        assert_eq!(node.background_timeout(), Duration::from_secs(6));

        Ok(())
    }

    // Short slots must not shrink timeouts below what real networks can answer within.
    #[test]
    fn timeouts_do_not_fall_below_the_minimum() -> Result<()> {
        let config = ChainConfig {
            slot_duration_ms: Duration::from_secs(2),
            ..ChainConfig::mainnet()
        };

        let node = test_node(config, "http://localhost:5052/")?;

        assert_eq!(node.attestation_timeout(Phase::Electra), MIN_TIMEOUT);
        assert_eq!(node.background_timeout(), MIN_TIMEOUT);

        Ok(())
    }

    // A block is produced until attesters vote and published until the slot ends.
    #[test]
    fn block_production_and_publishing_split_the_slot_at_the_attestation_deadline() -> Result<()> {
        let node = test_node(ChainConfig::mainnet(), "http://localhost:5052/")?;

        assert_eq!(
            node.block_timeout(Phase::Electra),
            Duration::from_millis(4_000),
        );
        assert_eq!(node.block_timeout(Phase::Gloas), Duration::from_secs(3));
        assert_eq!(
            node.publish_timeout(Phase::Electra),
            Duration::from_millis(8_000),
        );
        assert_eq!(node.publish_timeout(Phase::Gloas), Duration::from_secs(9));

        Ok(())
    }

    // The genesis fork version is decoded, as the health poll compares it.
    #[test]
    fn parses_genesis_response() -> Result<()> {
        let response = json!({
            "data": {
                "genesis_time": "1590832934",
                "genesis_validators_root":
                    "0x0000000000000000000000000000000000000000000000000000000000000000",
                "genesis_fork_version": "0x00000001",
            },
        });

        let data = serde_json::from_value::<EthResponse<Genesis>>(response)?.into_data();

        assert_eq!(data.genesis_fork_version, Version::from([0, 0, 0, 1]));

        Ok(())
    }

    // Slots, indices and epochs are quoted in JSON and decode to numbers.
    #[test]
    fn parses_attestation_data_response() -> Result<()> {
        let response = json!({
            "data": {
                "slot": "1",
                "index": "1",
                "beacon_block_root":
                    "0x0101010101010101010101010101010101010101010101010101010101010101",
                "source": {
                    "epoch": "2",
                    "root": "0x0202020202020202020202020202020202020202020202020202020202020202",
                },
                "target": {
                    "epoch": "3",
                    "root": "0x0303030303030303030303030303030303030303030303030303030303030303",
                },
            },
        });

        let data = serde_json::from_value::<EthResponse<AttestationData>>(response)?.into_data();

        assert_eq!(data.slot, 1);
        assert_eq!(data.index, 1);
        assert_eq!(data.beacon_block_root, H256::repeat_byte(1));
        assert_eq!(data.source.epoch, 2);
        assert_eq!(data.target.epoch, 3);

        Ok(())
    }

    // The publication body is the bare attestation, not an enveloped or tagged one.
    #[test]
    fn serializes_single_attestation_body() -> Result<()> {
        let attestation = Attestation::<Mainnet>::from(SingleAttestation {
            committee_index: 4,
            attester_index: 5,
            data: AttestationData::default(),
            signature: SignatureBytes::empty(),
        });

        let body = serde_json::to_value([&attestation])?;

        assert_eq!(body[0]["committee_index"], json!("4"));
        assert_eq!(body[0]["attester_index"], json!("5"));
        assert_eq!(body[0]["data"]["slot"], json!("0"));

        Ok(())
    }

    fn electra_aggregate_body() -> serde_json::Value {
        json!({
            "aggregation_bits": "0x07",
            "data": {
                "slot": "6",
                "index": "0",
                "beacon_block_root": H256::zero(),
                "source": { "epoch": "0", "root": H256::zero() },
                "target": { "epoch": "0", "root": H256::zero() },
            },
            "signature": AggregateSignatureBytes::empty(),
            "committee_bits": "0x0100000000000000",
        })
    }

    // Why `aggregate_attestation` parses by phase instead of letting serde choose: Electra and
    // Gloas attestations have the same fields, so an untagged read of either yields Electra.
    #[test]
    fn a_gloas_attestation_is_untagged_as_electra() -> Result<()> {
        let attestation = serde_json::from_value::<Attestation<Mainnet>>(electra_aggregate_body())?;

        assert!(matches!(attestation, Attestation::Electra(_)));

        Ok(())
    }

    // The phases that `deny_unknown_fields` does separate stay separated.
    #[test]
    fn an_electra_aggregate_is_not_a_phase0_one() -> Result<()> {
        let body = electra_aggregate_body();

        serde_json::from_value::<ElectraAttestation<Mainnet>>(body.clone())?;
        serde_json::from_value::<GloasAttestation<Mainnet>>(body.clone())?;

        serde_json::from_value::<Phase0Attestation<Mainnet>>(body)
            .expect_err("committee bits should not fit a phase 0 attestation");

        Ok(())
    }

    // Signing across the sync committee domains requires a head the node has verified.
    #[test]
    fn check_not_optimistic_accepts_only_a_verified_head() -> Result<()> {
        let url = "http://localhost:5052/".parse()?;

        check_not_optimistic(&url, Some(false))?;
        check_not_optimistic(&url, Some(true)).expect_err("an optimistic head is not verified");
        check_not_optimistic(&url, None).expect_err("an unreported head is not verified");

        Ok(())
    }

    // The node verifies the reveal, so it and the graffiti must go into the query in full.
    #[test]
    fn produce_block_path_spells_out_the_reveal_and_graffiti() {
        let path = produce_block_path(
            6,
            SignatureBytes::default(),
            Some(H256::repeat_byte(1)),
            100,
        );

        assert!(path.starts_with(&format!(
            "/eth/v3/validator/blocks/6?randao_reveal=0x{}",
            "00".repeat(96),
        )));
        assert!(path.contains(&format!("&graffiti=0x{}", "01".repeat(32))));
        assert!(path.ends_with("&builder_boost_factor=100"));
    }

    // Nodes take the factor as a `uint64`; `prefer_builder_proposals` configures `Uint256::MAX`.
    #[test]
    fn boost_factor_saturates_at_u64_max() {
        assert_eq!(saturating_boost_factor(Uint256::from_u64(100)), 100);
        assert_eq!(saturating_boost_factor(Uint256::MAX), u64::MAX);
    }

    // From Gloas on the boost factor travels in the body and the payload is always asked for.
    #[test]
    fn produce_block_v4_path_asks_for_the_payload() {
        let path = produce_block_v4_path(6, SignatureBytes::default(), Some(H256::repeat_byte(1)));

        assert!(path.starts_with(&format!(
            "/eth/v4/validator/blocks/6?randao_reveal=0x{}",
            "00".repeat(96),
        )));
        assert!(path.contains(&format!("&graffiti=0x{}", "01".repeat(32))));
        assert!(path.ends_with("&include_payload=true"));
    }

    // The node decodes the body as JSON with quoted integers, as elsewhere in the Beacon API.
    #[test]
    fn serializes_builder_config_request_body() -> Result<()> {
        let body = serde_json::to_value(BuilderConfig {
            min_bid: 0,
            builder_boost_factor: 100,
            builders: ContiguousList::default(),
        })?;

        assert_eq!(
            body,
            json!({ "min_bid": "0", "builder_boost_factor": "100", "builders": [] }),
        );

        Ok(())
    }

    // `produceBlockV4` with the payload puts the block first and the envelope right after it.
    #[test]
    fn gloas_block_contents_put_the_block_before_the_envelope() -> Result<()> {
        let contents = GloasBlockContents::<Mainnet> {
            block: GloasBeaconBlock::default(),
            execution_payload_envelope: GloasExecutionPayloadEnvelope::default(),
            kzg_proofs: ContiguousList::default(),
            blobs: ContiguousList::default(),
        };

        let block_bytes = contents.block.to_ssz()?;
        let envelope_bytes = contents.execution_payload_envelope.to_ssz()?;
        let bytes = contents.to_ssz()?;

        // Four offsets precede the block; the empty lists after the envelope add nothing.
        let block_offset = 16;
        let envelope_offset = block_offset + block_bytes.len();

        assert_eq!(&bytes[..4], 16_u32.to_le_bytes());
        assert_eq!(&bytes[block_offset..envelope_offset], block_bytes);
        assert_eq!(&bytes[envelope_offset..], envelope_bytes);

        let read_back = GloasBlockContents::<Mainnet>::from_ssz_default(bytes)?;

        assert_eq!(read_back.block, contents.block);
        assert_eq!(
            read_back.execution_payload_envelope,
            contents.execution_payload_envelope,
        );

        Ok(())
    }

    // `publishBlockV2` from Deneb on takes one container with the block ahead of the blob data.
    #[test]
    fn signed_block_contents_put_the_block_first() -> Result<()> {
        let signed_block = SignedBeaconBlock::<Mainnet>::Deneb(DenebSignedBeaconBlock {
            message: Hc::from(DenebBeaconBlock::default()),
            signature: SignatureBytes::default(),
        });

        let block_bytes = signed_block.to_ssz()?;

        let contents = SignedBlockContents {
            signed_block: &signed_block,
            kzg_proofs: &KzgProofs::empty_deneb(),
            blobs: &ContiguousList::default(),
        }
        .to_ssz()?;

        // Three offsets precede the block; the empty lists after it add nothing.
        let block_offset = 12;

        assert_eq!(&contents[..4], 12_u32.to_le_bytes());
        assert_eq!(&contents[block_offset..], block_bytes);

        Ok(())
    }

    // The root goes into the query in full; `Display` would abbreviate it.
    #[test]
    fn aggregate_attestation_path_spells_out_the_root() {
        let data = AttestationData {
            slot: 6,
            ..AttestationData::default()
        };

        let path = aggregate_attestation_path(data, 3);

        let root = path
            .split("attestation_data_root=")
            .nth(1)
            .and_then(|rest| rest.split('&').next())
            .expect("path contains the attestation data root");

        assert!(root.starts_with("0x"));
        assert_eq!(root.len(), 66);
        assert!(path.ends_with("&slot=6&committee_index=3"));
    }

    // The root goes into the query in full, for the same reason.
    #[test]
    fn sync_committee_contribution_path_spells_out_the_root() {
        let path = sync_committee_contribution_path(6, 3, H256::repeat_byte(1));

        assert_eq!(
            path,
            "/eth/v1/validator/sync_committee_contribution?slot=6&subcommittee_index=3\
             &beacon_block_root=0x0101010101010101010101010101010101010101010101010101010101010101",
        );
    }

    // The publication body is the bare aggregate and proof, not an `Arc`-wrapped one.
    #[test]
    fn serializes_aggregate_and_proof_body() -> Result<()> {
        let aggregate_and_proof = Arc::new(SignedAggregateAndProof::<Mainnet>::from(
            ElectraSignedAggregateAndProof {
                message: ElectraAggregateAndProof {
                    aggregator_index: 6,
                    aggregate: ElectraAttestation::default(),
                    selection_proof: SignatureBytes::empty(),
                },
                signature: SignatureBytes::empty(),
            },
        ));

        let body = serde_json::to_value([&aggregate_and_proof])?;

        assert_eq!(body[0]["message"]["aggregator_index"], json!("6"));
        assert_eq!(body[0]["message"]["aggregate"]["data"]["slot"], json!("0"));

        Ok(())
    }

    // The endpoint takes a bare array of subscriptions with quoted numbers.
    #[test]
    fn serializes_beacon_committee_subscription_body() -> Result<()> {
        let body = serde_json::to_value([BeaconCommitteeSubscription {
            validator_index: 1,
            committee_index: 2,
            committees_at_slot: 3,
            slot: 4,
            is_aggregator: true,
        }])?;

        assert_eq!(body[0]["validator_index"], json!("1"));
        assert_eq!(body[0]["committee_index"], json!("2"));
        assert_eq!(body[0]["committees_at_slot"], json!("3"));
        assert_eq!(body[0]["slot"], json!("4"));
        assert_eq!(body[0]["is_aggregator"], json!(true));

        Ok(())
    }

    const BUILDER_URL: &str = "https://builder.example.com";

    fn gloas_config() -> ChainConfig {
        ChainConfig::mainnet().rapid_upgrade()
    }

    fn gloas_slot(chain_config: &ChainConfig) -> Slot {
        misc::compute_start_slot_at_epoch::<Mainnet>(chain_config.gloas_fork_epoch)
    }

    fn builder_entry() -> Result<BuilderEntry> {
        Ok(BuilderEntry {
            url: BUILDER_URL.try_into()?,
            auth: SignedBuilderRequestAuth::default(),
            builder_pubkeys: ContiguousList::default(),
            max_execution_payment: 1,
            min_bid: 2,
            builder_boost_factor: 3,
        })
    }

    // The builders and the minimum bid go to the node in the body, and the builder whose bid the
    // node took comes back in a header.
    #[tokio::test]
    async fn produce_block_v4_sends_builders_and_reads_the_builder_url() -> Result<()> {
        let server = MockServer::start_async().await;
        let chain_config = gloas_config();
        let slot = gloas_slot(&chain_config);

        let block = GloasBeaconBlock::<Mainnet> {
            slot,
            ..GloasBeaconBlock::default()
        };

        let builders = ContiguousList::try_from(vec![builder_entry()?])?;

        let expected_body = serde_json::to_value(BuilderConfig {
            min_bid: 10,
            builder_boost_factor: 100,
            builders: builders.clone(),
        })?;

        let mock = server.mock(|when, then| {
            when.method(Method::POST)
                .path(format!("/eth/v4/validator/blocks/{slot}"))
                .header(ETH_CONSENSUS_VERSION, "gloas")
                .json_body(expected_body);

            then.status(200)
                .header(CONTENT_TYPE.as_str(), APPLICATION_OCTET_STREAM.as_ref())
                .header(ETH_EXECUTION_PAYLOAD_INCLUDED, "false")
                .header(ETH_BUILDER_URL, BUILDER_URL)
                .body(block.to_ssz().expect("a block can be serialized"));
        });

        let node = test_node(chain_config, &server.base_url())?;

        let produced = BeaconNodeApi::<Mainnet>::produce_block(
            &node,
            slot,
            &SignatureBytes::default().into(),
            None,
            Uint256::from_u64(100),
            10,
            &builders,
        )
        .await?;

        mock.assert_async().await;

        assert_eq!(produced.builder_url, Some(BUILDER_URL.try_into()?));

        Ok(())
    }

    // The node is only told which builder to forward the block to when one won the slot.
    #[tokio::test]
    async fn publish_block_passes_the_builder_url_back() -> Result<()> {
        let server = MockServer::start_async().await;
        let chain_config = gloas_config();

        let signed_block = Arc::new(SignedBeaconBlock::from(GloasSignedBeaconBlock::<Mainnet> {
            message: Hc::from(GloasBeaconBlock {
                slot: gloas_slot(&chain_config),
                ..GloasBeaconBlock::default()
            }),
            signature: SignatureBytes::default(),
        }));

        let with_builder = server.mock(|when, then| {
            when.method(Method::POST)
                .path("/eth/v2/beacon/blocks")
                .header(ETH_BUILDER_URL, BUILDER_URL);

            then.status(200);
        });

        let without_builder = server.mock(|when, then| {
            when.method(Method::POST)
                .path("/eth/v2/beacon/blocks")
                .header_missing(ETH_BUILDER_URL);

            then.status(200);
        });

        let node = test_node(chain_config, &server.base_url())?;
        let builder_url = BuilderUrl::try_from(BUILDER_URL)?;

        BeaconNodeApi::<Mainnet>::publish_block(
            &node,
            &signed_block,
            None,
            None,
            Some(&builder_url),
        )
        .await?;

        BeaconNodeApi::<Mainnet>::publish_block(&node, &signed_block, None, None, None).await?;

        with_builder.assert_async().await;
        without_builder.assert_async().await;

        Ok(())
    }

    // Builder preferences are submitted under the fork of the slots they are for.
    #[tokio::test]
    async fn submits_builder_preferences_under_their_fork() -> Result<()> {
        let server = MockServer::start_async().await;
        let chain_config = gloas_config();

        let entries = [BuilderPreferencesEntry {
            proposer_pubkey: PublicKeyBytes::zero(),
            url: BUILDER_URL.try_into()?,
            auth: SignedBuilderRequestAuth {
                message: BuilderRequestAuth {
                    slot: gloas_slot(&chain_config),
                    ..BuilderRequestAuth::default()
                },
                signature: SignatureBytes::default(),
            },
            max_execution_payment: 1,
        }];

        let mock = server.mock(|when, then| {
            when.method(Method::POST)
                .path("/eth/v1/validator/builder_preferences")
                .header(ETH_CONSENSUS_VERSION, "gloas")
                .json_body(serde_json::to_value(&entries).expect("entries can be serialized"));

            then.status(200);
        });

        let node = test_node(chain_config, &server.base_url())?;

        BeaconNodeApi::<Mainnet>::submit_builder_preferences(&node, &entries).await?;

        mock.assert_async().await;

        Ok(())
    }
}
