//! Dissemination of PQ aggregates over Waggle ([EIP-8529]).
//!
//! An aggregate travels as its signed header and the chunks of its proof. The header commits to
//! the chunks, so each chunk is verified and forwarded on its own, before the proof is complete.
//! Once every chunk is held, the aggregate is reassembled and handed to the processor.
//!
//! [EIP-8529]: https://github.com/ethereum/EIPs/blob/d8b7046df4a344907247bcc3c0c5fd82834cbf41/EIPS/eip-8529.md

use core::{cmp::Ordering, ops::RangeInclusive, time::Duration};
use std::{
    collections::{HashMap, hash_map::Entry},
    sync::Arc,
    time::SystemTime,
};

use anyhow::{Result, bail, ensure};
use bytes::Bytes;
use eth2_libp2p::{
    PeerAction, PeerId,
    libp2p::swarm::ConnectionId,
    types::{ForkContext, WaggleTopic},
    waggle::handler::{ObjectPieces, PieceSender, TopicEvent},
};
use futures::{
    FutureExt as _, StreamExt as _,
    channel::{mpsc::UnboundedReceiver, oneshot},
    future::BoxFuture,
    stream::FuturesUnordered,
};
use helper_functions::{misc, pq, proof_chunks};
use logging::{debug_with_peers, warn_with_peers};
use pq_telemetry::{PublishFailure, WaggleIncomplete, WaggleTracking};
use rand::{Rng as _, seq::SliceRandom as _};
use ssz::{BitVector, ContiguousList, SszHash as _, SszReadDefault as _, SszWrite as _};
use std_ext::ArcExt as _;
use tokio::time::{Instant, sleep_until};
use types::{
    config::Config,
    phase0::primitives::{ForkDigest, H256, Slot, ValidatorIndex},
    pq::{
        consts::{MAX_AGGREGATE_PIECE_SIZE, MAX_SIGNED_AGGREGATE_HEADER_SIZE, TOTAL_PROOF_CHUNKS},
        containers::{
            AggregateAndProof, AggregateHeader, AggregateId, AggregatePiece, Attestation,
            ProofChunk, ProofChunkMetadata, SignedAggregateAndProof, SignedAggregateHeader,
        },
    },
    preset::Preset,
};

/// Peers each valid chunk is pushed to. The others learn of it from our announcements.
const PUSH_PEERS: usize = 2;

/// How many times its even share of our pushes of an aggregate one peer may get.
const MAX_PUSH_SHARE: usize = 2;

const REQUEST_TIMEOUT: Duration = Duration::from_millis(500);
const REQUEST_TIMEOUT_PER_BYTE: Duration = Duration::from_micros(16);
const ANNOUNCE_INTERVAL: Duration = Duration::from_millis(50);
/// Peers told our `have` in each round of announcements of an aggregate.
const ANNOUNCE_PEERS: usize = 6;
const MAX_REQUESTS_PER_PEER: usize = 1;

/// How long to wait before requesting again from a peer whose send queue was full.
const REQUEST_RETRY_DELAY: Duration = Duration::from_millis(100);

/// Messages about an aggregate held back while its header is being verified.
const MAX_DEFERRED_MESSAGES: usize = 128;

/// One bit per chunk, chunk `i` at bit `i`.
type Bitmap = u64;

const _: () = assert!(TOTAL_PROOF_CHUNKS == Bitmap::BITS as usize);

/// The dissemination parameters that differ between the `pq-devnet-2` networks.
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct Timing {
    /// `PUSH_PHASE`: how long after the first chunk of an aggregate arrives its chunks are pushed.
    pub push_phase: Duration,
    /// `REQUEST_DELAY`: how long after an aggregate is first heard of its chunks are requested.
    pub request_delay: Duration,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeaderVerdict {
    Valid,
    Rejected,
    /// The header could not be verified, as when the processor is overloaded or syncing.
    Ignored,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AggregateOutcome {
    Valid,
    Invalid,
    Ignored,
}

/// What the service needs of the beacon chain.
///
/// Dropping a verdict or outcome sender counts as [`HeaderVerdict::Ignored`] or as no outcome.
pub trait AggregateProcessor<P: Preset>: Send + 'static {
    /// Whether `aggregator_index` is an aggregator of a committee of `slot`.
    /// `None` if the head state cannot tell.
    fn is_aggregator_at_slot(&self, slot: Slot, aggregator_index: ValidatorIndex) -> Option<bool>;

    /// Whether a valid aggregate with the data and committee of `attestation` is known whose
    /// attesters include all of its attesters.
    fn is_superset_known(&self, attestation: &Attestation<P>) -> bool;

    /// Checks `signed_header` as the aggregate gossip validation does, except for the proof.
    fn verify_header(
        &self,
        signed_header: Arc<SignedAggregateHeader<P>>,
        verdict_tx: oneshot::Sender<HeaderVerdict>,
    );

    /// Validates and imports an aggregate reassembled from its chunks. `peer_id` holds it.
    fn process_aggregate(
        &self,
        id: AggregateId,
        peer_id: PeerId,
        aggregate: Arc<SignedAggregateAndProof<P>>,
        outcome_tx: oneshot::Sender<AggregateOutcome>,
    );

    fn report_peer(&self, peer_id: PeerId, action: PeerAction, reason: &'static str);
}

/// The time since genesis.
pub trait Clock: Send + 'static {
    fn since_genesis(&self) -> Option<Duration>;
}

pub struct SystemClock {
    pub genesis_time: u64,
}

impl Clock for SystemClock {
    fn since_genesis(&self) -> Option<Duration> {
        SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .ok()?
            .checked_sub(Duration::from_secs(self.genesis_time))
    }
}

pub enum ServiceMessage<P: Preset> {
    /// A peer subscribed to the topic on a connection. Pieces queued on `sender` go to it.
    PeerSubscribed {
        peer_id: PeerId,
        connection_id: ConnectionId,
        sender: PieceSender,
    },
    Publish(NewAggregate<P>),
}

/// An aggregate to publish: its header and every chunk of its proof.
pub struct NewAggregate<P: Preset> {
    signed_header: Arc<SignedAggregateHeader<P>>,
    chunks: Vec<Arc<ProofChunk>>,
}

impl<P: Preset> NewAggregate<P> {
    /// Splits the proof of `aggregate`, whose signature must be over its header.
    pub fn new(aggregate: &SignedAggregateAndProof<P>) -> Result<Self> {
        let (chunks, proof_chunks_root) =
            proof_chunks::build_proof_chunks(aggregate.message.proof.as_bytes())?;

        let signed_header = SignedAggregateHeader {
            message: pq::aggregate_header(&aggregate.message, proof_chunks_root),
            signature: aggregate.signature.clone(),
        };

        Ok(Self {
            signed_header: Arc::new(signed_header),
            chunks: chunks.into_iter().map(Arc::new).collect(),
        })
    }
}

/// Disseminates the aggregates of the Waggle topic of one fork digest.
///
/// Runs until the sender of its messages is dropped. Dropping the topic receiver as it ends
/// unsubscribes from the topic.
pub struct AggregateDisseminationService<P: Preset, R: AggregateProcessor<P>, C: Clock> {
    fork_digest: ForkDigest,
    topic: String,
    fork_context: Arc<ForkContext>,
    config: Arc<Config>,
    timing: Timing,
    clock: C,
    processor: R,
    message_rx: UnboundedReceiver<ServiceMessage<P>>,
    topic_events: async_channel::Receiver<TopicEvent>,
    next_clean_up: Instant,
    /// Whether a peer may have made chunks of some aggregate requestable since the last requests.
    requests_pending: bool,
    peers: HashMap<PeerId, Peer>,
    aggregates: HashMap<AggregateId, Aggregate<P>>,
    aggregators: HashMap<(Slot, ValidatorIndex), Aggregator>,
    header_verdicts: FuturesUnordered<BoxFuture<'static, (AggregateId, HeaderVerdict)>>,
    aggregate_outcomes:
        FuturesUnordered<BoxFuture<'static, (AggregateId, Option<AggregateOutcome>)>>,
}

/// The aggregates of one aggregator at one slot.
///
/// An honest aggregator signs one header per slot. The first valid one is held, and no other
/// aggregate of the slot and aggregator is tracked from then on.
#[derive(Default)]
struct Aggregator {
    held: Option<H256>,
    /// The aggregates peers announced, by header root, while none is held. Bounded by the number
    /// of peers, as each may name one.
    announced: Vec<H256>,
    named_by: HashMap<PeerId, NamedAggregate>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum NamedAggregate {
    One(H256),
    /// The peer named more than one. It was penalized and is ignored for the slot and aggregator.
    Several,
}

/// A peer on the topic, as of its newest connection.
///
/// Events of our subscription and of the peer's arrive on different channels, so those of an
/// older connection can come late. Connection IDs increase, so newer ones win.
struct Peer {
    connection_id: ConnectionId,
    /// Set once the peer subscribed to us.
    sender: Option<PieceSender>,
    /// Whether our subscription stream to the peer is open.
    subscribed: bool,
    /// Requests the peer left unanswered, less the new chunks it sent since.
    unanswered_requests: usize,
}

impl Peer {
    const fn new(connection_id: ConnectionId) -> Self {
        Self {
            connection_id,
            sender: None,
            subscribed: false,
            unanswered_requests: 0,
        }
    }

    fn keep(&self) -> bool {
        self.subscribed
            || self
                .sender
                .as_ref()
                .is_some_and(|sender| !sender.is_closed())
    }

    /// The sender, if both subscriptions are open.
    fn sender(&self) -> Option<&PieceSender> {
        self.sender
            .as_ref()
            .filter(|sender| self.subscribed && !sender.is_closed())
    }
}

fn peer_on_connection(
    peers: &mut HashMap<PeerId, Peer>,
    peer_id: PeerId,
    connection_id: ConnectionId,
) -> Option<&mut Peer> {
    match peers.entry(peer_id) {
        Entry::Vacant(entry) => Some(entry.insert(Peer::new(connection_id))),
        Entry::Occupied(entry) => {
            let peer = entry.into_mut();

            match connection_id.cmp(&peer.connection_id) {
                Ordering::Greater => {
                    *peer = Peer::new(connection_id);
                    Some(peer)
                }
                Ordering::Equal => Some(peer),
                Ordering::Less => None,
            }
        }
    }
}

#[expect(clippy::struct_excessive_bools)]
struct Aggregate<P: Preset> {
    id: AggregateId,
    object_id: Bytes,
    tracking: Option<WaggleTracking>,
    header: Header<P>,
    chunks: Vec<Chunk>,
    tracked_since: Instant,
    peers: HashMap<PeerId, AggregatePeer>,
    /// Whether the application has the complete aggregate, published or reassembled.
    complete: bool,
    /// Whether the chunks do not form the proof or the processor rejected it. Its chunks are no
    /// longer served. No peer is penalized: each sent what the aggregator committed to.
    invalid: bool,
    /// Whether a known valid aggregate makes this one redundant. Its chunks are no longer
    /// requested but still served.
    superseded: bool,
    requests_pending: bool,
    announcement_pending: bool,
    last_announced: Option<Instant>,
    /// The last peer told in a round of announcements. The next round goes on after it.
    last_announced_to: Option<PeerId>,
    complete_announced: bool,
    /// When the first chunk a peer sent became valid. Starts `PUSH_PHASE`.
    first_chunk_at: Option<Instant>,
    request_retry_at: Option<Instant>,
}

/// The header we hold a chunk is verified against.
///
/// A header is kept only if a valid chunk came with it, so it is held if and only if a chunk is.
enum Header<P: Preset> {
    Unknown,
    /// The processor is verifying the header that came with `message`. Messages about the
    /// aggregate wait in `deferred` until the verdict is in.
    Verifying {
        peer_id: PeerId,
        signed_header: Arc<SignedAggregateHeader<P>>,
        message: Box<Message<P>>,
        deferred: Vec<(PeerId, Message<P>)>,
    },
    Held(Arc<SignedAggregateHeader<P>>),
}

#[derive(Clone)]
enum Chunk {
    Unknown {
        requested: Option<(PeerId, Instant)>,
    },
    Valid {
        chunk: Arc<ProofChunk>,
        /// Our own encoding, kept as the chunk goes to several peers. Never the bytes a peer
        /// sent, which could be compressed badly on purpose.
        encoded: Option<Bytes>,
        encoded_with_header: Option<Bytes>,
        pushes: usize,
    },
}

impl Chunk {
    const fn unknown() -> Self {
        Self::Unknown { requested: None }
    }

    const fn needs_push(&self) -> bool {
        matches!(self, Self::Valid { pushes, .. } if *pushes < PUSH_PEERS)
    }

    const fn valid(chunk: Arc<ProofChunk>) -> Self {
        Self::Valid {
            chunk,
            encoded: None,
            encoded_with_header: None,
            pushes: 0,
        }
    }

    const fn is_valid(&self) -> bool {
        matches!(self, Self::Valid { .. })
    }
}

/// What we know about a peer and one aggregate.
#[derive(Default)]
struct AggregatePeer {
    /// The chunks the peer last announced, if it announced anything.
    has: Option<Bitmap>,
    sent_to: Bitmap,
    received_from: Bitmap,
    announced: Option<Bitmap>,
    header_sent: bool,
    pushes: usize,
    /// Nothing the peer says about the aggregate is used and nothing is sent to it.
    banned: bool,
}

impl AggregatePeer {
    fn known_chunks(&self) -> Bitmap {
        self.sent_to | self.received_from | self.has.unwrap_or_default()
    }

    fn holds_header(&self) -> bool {
        self.header_sent || self.received_from != 0 || self.has.is_some_and(|has| has != 0)
    }
}

struct PushCandidate<'peers> {
    peer_id: PeerId,
    sender: &'peers PieceSender,
    queued: usize,
    remaining_pushes: usize,
    skip: Bitmap,
}

struct RequestCandidate<'peers> {
    peer_id: PeerId,
    sender: &'peers PieceSender,
    has: Bitmap,
    unanswered: usize,
    outstanding: usize,
    request: Bitmap,
}

enum PieceCheck {
    New,
    Duplicate,
    VerifyHeader,
    NoHeader,
    Reject(PeerAction, &'static str),
}

struct Message<P: Preset> {
    id: AggregateId,
    metadata: Option<Metadata>,
    piece: Option<Piece<P>>,
}

#[derive(Clone, Copy)]
struct Metadata {
    have: Bitmap,
    request: Bitmap,
}

struct Piece<P: Preset> {
    signed_header: Option<Arc<SignedAggregateHeader<P>>>,
    chunk: Arc<ProofChunk>,
}

impl<P: Preset, R: AggregateProcessor<P>, C: Clock> AggregateDisseminationService<P, R, C> {
    /// `topic_events` must come from subscribing to the topic of `fork_digest`.
    #[expect(clippy::too_many_arguments)]
    pub fn new(
        fork_digest: ForkDigest,
        fork_context: Arc<ForkContext>,
        config: Arc<Config>,
        timing: Timing,
        clock: C,
        processor: R,
        message_rx: UnboundedReceiver<ServiceMessage<P>>,
        topic_events: async_channel::Receiver<TopicEvent>,
    ) -> Self {
        Self {
            fork_digest,
            topic: WaggleTopic { fork_digest }.to_string(),
            fork_context,
            config,
            timing,
            clock,
            processor,
            message_rx,
            topic_events,
            next_clean_up: Instant::now(),
            requests_pending: false,
            peers: HashMap::new(),
            aggregates: HashMap::new(),
            aggregators: HashMap::new(),
            header_verdicts: FuturesUnordered::new(),
            aggregate_outcomes: FuturesUnordered::new(),
        }
    }

    pub async fn run(mut self) {
        loop {
            // `topic_events` is not a Tokio channel and consumes no budget.
            tokio::task::coop::consume_budget().await;

            let wake_at = self.next_wake(Instant::now());

            tokio::select! {
                biased;

                message = self.message_rx.next() => {
                    let Some(message) = message else {
                        break;
                    };

                    self.handle_service_message(message);
                }
                // Before topic events: messages about an aggregate wait for its header verdict.
                Some((id, verdict)) = self.header_verdicts.next() => {
                    self.on_header_verdict(id, verdict);
                }
                Some((id, outcome)) = self.aggregate_outcomes.next() => {
                    self.on_aggregate_outcome(id, outcome);
                }
                event = self.topic_events.recv() => {
                    let Ok(event) = event else {
                        break;
                    };

                    self.handle_topic_event(event);
                }
                () = sleep_until(wake_at) => {
                    self.on_wake();
                }
                () = core::future::ready(()), if self.requests_pending || self.announcements_pending() => {
                    // Requests first: they carry our metadata, which saves an announcement.
                    if core::mem::take(&mut self.requests_pending) {
                        self.request_missing_chunks(false);
                    }

                    self.flush_announcements();
                }
            }
        }
    }

    fn next_wake(&self, now: Instant) -> Instant {
        self.aggregates
            .values()
            .filter_map(|aggregate| aggregate.next_wake(now, self.timing))
            .fold(self.next_clean_up, Instant::min)
    }

    fn on_wake(&mut self) {
        let now = Instant::now();

        if now >= self.next_clean_up {
            self.clean_up();
            self.next_clean_up = now
                .checked_add(self.time_to_next_tracking_window())
                .unwrap_or(now);
        }

        self.request_missing_chunks(true);
    }

    fn handle_service_message(&mut self, message: ServiceMessage<P>) {
        match message {
            ServiceMessage::PeerSubscribed {
                peer_id,
                connection_id,
                sender,
            } => {
                // A sender of an older connection is dropped, which ends that subscription.
                if let Some(peer) = peer_on_connection(&mut self.peers, peer_id, connection_id) {
                    peer.sender = Some(sender);
                    self.try_inform_new_peer(peer_id);
                }
            }
            ServiceMessage::Publish(new_aggregate) => {
                let telemetry = pq_telemetry::enabled()
                    .then(pq_telemetry::now)
                    .flatten()
                    .map(|invoked| {
                        let proof_bytes = new_aggregate
                            .chunks
                            .iter()
                            .map(|chunk| chunk.chunk.as_bytes().len())
                            .sum::<usize>();

                        (
                            invoked,
                            new_aggregate.signed_header.clone_arc(),
                            proof_bytes,
                        )
                    });

                let result = self.publish(new_aggregate);

                if let Err(error) = &result {
                    warn_with_peers!("unable to publish aggregate over Waggle: {error:?}");
                }

                if let Some((invoked, signed_header, proof_bytes)) = telemetry {
                    pq_telemetry::waggle_aggregate_published(
                        &self.topic,
                        &aggregate_id(&signed_header.message),
                        &signed_header.message,
                        proof_bytes,
                        invoked,
                        result.map_err(|_| PublishFailure::Other),
                    );
                }
            }
        }
    }

    fn publish(&mut self, new_aggregate: NewAggregate<P>) -> Result<()> {
        let NewAggregate {
            signed_header,
            chunks,
        } = new_aggregate;

        let id = aggregate_id(&signed_header.message);

        ensure!(
            self.is_tracked_slot(id.slot) && self.is_topic_of(id.slot),
            "aggregate is outside its tracking window: {id:?}",
        );

        ensure!(
            chunks.len() == TOTAL_PROOF_CHUNKS
                && chunks
                    .iter()
                    .enumerate()
                    .all(|(index, chunk)| usize::from(chunk.index) == index),
            "aggregate must have every chunk in order",
        );

        if let Some(held) = self
            .aggregators
            .get(&(id.slot, id.aggregator_index))
            .and_then(|aggregator| aggregator.held)
            && held != id.header_root
        {
            bail!("the header of another aggregate of the slot and aggregator is held: {id:?}");
        }

        let aggregate = self
            .aggregates
            .entry(id)
            .or_insert_with(|| Aggregate::new(id));

        // A peer's copy of our header may still be verifying. Ours is valid.
        let deferred = match core::mem::replace(&mut aggregate.header, Header::Unknown) {
            Header::Verifying {
                peer_id,
                message,
                mut deferred,
                ..
            } => {
                deferred.insert(0, (peer_id, *message));
                deferred
            }
            Header::Held(_) | Header::Unknown => vec![],
        };

        self.hold_header(id, signed_header);

        let Some(aggregate) = self.aggregates.get_mut(&id) else {
            return Ok(());
        };

        let mut new_chunks = vec![];

        for (index, (chunk, new_chunk)) in aggregate.chunks.iter_mut().zip(chunks).enumerate() {
            if !chunk.is_valid() {
                *chunk = Chunk::valid(new_chunk);
                new_chunks.push(index);
            }
        }

        aggregate.complete = true;
        aggregate.push_chunks(new_chunks, &self.peers, self.timing);
        // Announced right away, so peers request what is not pushed to them.
        aggregate.announcement_pending = !aggregate.announce(&self.peers, Instant::now());

        for (peer_id, message) in deferred {
            self.handle_message(peer_id, message);
        }

        self.update_superseded(id.slot);

        Ok(())
    }

    fn handle_topic_event(&mut self, event: TopicEvent) {
        match event {
            TopicEvent::Opened {
                peer_id,
                connection_id,
            } => {
                if let Some(peer) = peer_on_connection(&mut self.peers, peer_id, connection_id) {
                    peer.subscribed = true;
                    self.try_inform_new_peer(peer_id);
                }
            }
            TopicEvent::Pieces {
                peer_id,
                connection_id,
                pieces,
            } => {
                if self
                    .peers
                    .get(&peer_id)
                    .is_some_and(|peer| peer.connection_id > connection_id)
                {
                    return;
                }

                match Message::decode(pieces) {
                    Ok(message) => self.handle_message(peer_id, message),
                    Err(error) => {
                        debug_with_peers!("malformed Waggle message from {peer_id}: {error:?}");

                        self.penalize_peer(
                            peer_id,
                            None,
                            PeerAction::LowToleranceError,
                            "waggle_malformed_message",
                        );
                    }
                }
            }
            TopicEvent::Closed {
                peer_id,
                connection_id,
            } => {
                // Waggle does not subscribe again on the same connection. Dropping the peer
                // drops its sender, which ends its subscription to us too.
                if self
                    .peers
                    .get(&peer_id)
                    .is_some_and(|peer| peer.connection_id == connection_id)
                {
                    self.peers.remove(&peer_id);
                }
            }
        }
    }

    /// Checks a well-formed message and uses what it carries.
    ///
    /// A valid chunk is kept even if the metadata with it is rejected: its inclusion proof makes
    /// it valid whoever sent it.
    fn handle_message(&mut self, peer_id: PeerId, message: Message<P>) {
        let id = message.id;

        if !self.track(peer_id, id) {
            return;
        }

        let Some(aggregate) = self.aggregates.get_mut(&id) else {
            return;
        };

        if aggregate.peers.entry(peer_id).or_default().banned {
            return;
        }

        aggregate.requests_pending = true;
        self.requests_pending = true;

        if let Header::Verifying { deferred, .. } = &mut aggregate.header {
            if deferred.len() < MAX_DEFERRED_MESSAGES {
                deferred.push((peer_id, message));
            }

            return;
        }

        let carried_chunk = message.piece.is_some();

        if let Some(piece) = &message.piece {
            let check = self.check_piece(peer_id, id, piece);
            let index = usize::from(piece.chunk.index);

            if matches!(check, PieceCheck::New | PieceCheck::Duplicate)
                && let Some(aggregate) = self.aggregates.get_mut(&id)
            {
                aggregate.peers.entry(peer_id).or_default().received_from |= bit(index);
            }

            match check {
                PieceCheck::New => self.accept_chunk(peer_id, id, piece.chunk.clone_arc()),
                PieceCheck::Duplicate => {}
                PieceCheck::VerifyHeader => {
                    self.verify_header(peer_id, message);
                    return;
                }
                PieceCheck::NoHeader => {
                    // The peer assumed we hold the header. Another peer brings it.
                    return;
                }
                PieceCheck::Reject(action, reason) => {
                    self.penalize_peer(peer_id, Some(id), action, reason);
                    return;
                }
            }
        }

        if let Some(metadata) = message.metadata {
            self.handle_metadata(peer_id, id, metadata, carried_chunk);
        }
    }

    /// Checks the ID of an aggregate a peer sent a message about, and starts tracking it.
    /// Returns whether it is tracked.
    fn track(&mut self, peer_id: PeerId, id: AggregateId) -> bool {
        // [IGNORE] Not from a future slot and within the tracking window.
        // [IGNORE] On the topic of the fork digest of the epoch of the slot.
        if !self.is_tracked_slot(id.slot) || !self.is_topic_of(id.slot) {
            return false;
        }

        let key = (id.slot, id.aggregator_index);

        if !self.aggregators.contains_key(&key) {
            // [REJECT] The aggregator is in an aggregation committee of the slot.
            match self
                .processor
                .is_aggregator_at_slot(id.slot, id.aggregator_index)
            {
                Some(true) => {}
                Some(false) => {
                    self.penalize_peer(
                        peer_id,
                        None,
                        PeerAction::LowToleranceError,
                        "waggle_ineligible_aggregator",
                    );
                    return false;
                }
                None => return false,
            }
        }

        let aggregator = self.aggregators.entry(key).or_default();

        // [REJECT] The peer named no other aggregate of the slot and aggregator.
        let named = aggregator
            .named_by
            .entry(peer_id)
            .or_insert(NamedAggregate::One(id.header_root));

        match *named {
            NamedAggregate::One(header_root) if header_root == id.header_root => {}
            NamedAggregate::One(header_root) => {
                *named = NamedAggregate::Several;

                self.penalize_peer(
                    peer_id,
                    Some(AggregateId { header_root, ..id }),
                    PeerAction::MidToleranceError,
                    "waggle_second_aggregate_id",
                );

                return false;
            }
            NamedAggregate::Several => return false,
        }

        // [IGNORE] We hold no header of another aggregate of the slot and aggregator.
        if let Some(held) = aggregator.held {
            if held == id.header_root {
                return true;
            }

            // The peer holds another header, so it has no use for ours.
            if let Some(held) = self.aggregates.get_mut(&AggregateId {
                header_root: held,
                ..id
            }) {
                held.peers.entry(peer_id).or_default().banned = true;
            }

            return false;
        }

        if !aggregator.announced.contains(&id.header_root) {
            aggregator.announced.push(id.header_root);
            self.aggregates.insert(id, Aggregate::new(id));
        }

        true
    }

    fn check_piece(&self, peer_id: PeerId, id: AggregateId, piece: &Piece<P>) -> PieceCheck {
        let Some(aggregate) = self.aggregates.get(&id) else {
            return PieceCheck::NoHeader;
        };

        let chunk = &piece.chunk;
        let index = usize::from(chunk.index);

        // A header we hold makes the one in the piece irrelevant.
        let (proof_chunks_root, verify_header) = match (&aggregate.header, &piece.signed_header) {
            (Header::Held(signed_header), _) => (signed_header.message.proof_chunks_root, false),
            (_, None) => return PieceCheck::NoHeader,
            (_, Some(signed_header)) => {
                let header = &signed_header.message;

                // [REJECT] The header is the one the ID names.
                if aggregate_id(header) != id {
                    return PieceCheck::Reject(
                        PeerAction::LowToleranceError,
                        "waggle_header_mismatch",
                    );
                }

                (header.proof_chunks_root, true)
            }
        };

        // [REJECT] The index is in bounds. The inclusion proof only binds its low bits.
        let Some(local_chunk) = aggregate.chunks.get(index) else {
            return PieceCheck::Reject(
                PeerAction::LowToleranceError,
                "waggle_chunk_index_out_of_bounds",
            );
        };

        // [REJECT] The sender has not sent this chunk before.
        if aggregate
            .peers
            .get(&peer_id)
            .is_some_and(|peer| peer.received_from & bit(index) != 0)
        {
            return PieceCheck::Reject(PeerAction::MidToleranceError, "waggle_duplicate_chunk");
        }

        // [REJECT] The inclusion proof is valid. A held chunk is compared instead.
        let (valid, held) = match local_chunk {
            Chunk::Valid {
                chunk: held_chunk, ..
            } => (held_chunk == chunk, true),
            Chunk::Unknown { .. } => (
                proof_chunks::verify_proof_chunk_inclusion_proof(chunk, proof_chunks_root),
                false,
            ),
        };

        if !valid {
            return PieceCheck::Reject(PeerAction::LowToleranceError, "waggle_invalid_chunk");
        }

        if verify_header {
            PieceCheck::VerifyHeader
        } else if held {
            PieceCheck::Duplicate
        } else {
            PieceCheck::New
        }
    }

    fn verify_header(&mut self, peer_id: PeerId, message: Message<P>) {
        let id = message.id;

        let Some(signed_header) = message
            .piece
            .as_ref()
            .and_then(|piece| piece.signed_header.clone())
        else {
            return;
        };

        let Some(aggregate) = self.aggregates.get_mut(&id) else {
            return;
        };

        let (verdict_tx, verdict_rx) = oneshot::channel();

        self.processor
            .verify_header(signed_header.clone_arc(), verdict_tx);

        self.header_verdicts.push(
            async move {
                let verdict = verdict_rx.await.unwrap_or(HeaderVerdict::Ignored);
                (id, verdict)
            }
            .boxed(),
        );

        aggregate.header = Header::Verifying {
            peer_id,
            signed_header,
            message: Box::new(message),
            deferred: vec![],
        };
    }

    fn on_header_verdict(&mut self, id: AggregateId, verdict: HeaderVerdict) {
        let Some(aggregate) = self.aggregates.get_mut(&id) else {
            return;
        };

        let (peer_id, signed_header, message, deferred) =
            match core::mem::replace(&mut aggregate.header, Header::Unknown) {
                Header::Verifying {
                    peer_id,
                    signed_header,
                    message,
                    deferred,
                } => (peer_id, signed_header, message, deferred),
                // We published the aggregate in the meantime.
                header => {
                    aggregate.header = header;
                    return;
                }
            };

        let sender_banned = aggregate
            .peers
            .get(&peer_id)
            .is_some_and(|peer| peer.banned);

        match verdict {
            // Nothing from a banned peer is used. Another peer brings the header.
            HeaderVerdict::Valid if sender_banned => {}
            HeaderVerdict::Valid => {
                self.hold_header(id, signed_header);
                self.handle_message(peer_id, *message);
            }
            HeaderVerdict::Rejected => {
                self.penalize_peer(
                    peer_id,
                    Some(id),
                    PeerAction::LowToleranceError,
                    "waggle_invalid_header",
                );
            }
            HeaderVerdict::Ignored => {}
        }

        for (peer_id, message) in deferred {
            self.handle_message(peer_id, message);
        }

        if let Some(aggregate) = self.aggregates.get_mut(&id) {
            aggregate.requests_pending = true;
            self.requests_pending = true;
        }
    }

    /// Holds the valid `signed_header` and stops tracking the other aggregates of its slot and
    /// aggregator. Peers that named one of those are told nothing about this one.
    fn hold_header(&mut self, id: AggregateId, signed_header: Arc<SignedAggregateHeader<P>>) {
        let Some(aggregate) = self.aggregates.get_mut(&id) else {
            return;
        };

        aggregate.superseded = self
            .processor
            .is_superset_known(&signed_header.message.aggregate);

        aggregate.header = Header::Held(signed_header);

        let aggregator = self
            .aggregators
            .entry((id.slot, id.aggregator_index))
            .or_default();

        for (peer_id, named) in &aggregator.named_by {
            if *named != NamedAggregate::One(id.header_root) {
                aggregate.peers.entry(*peer_id).or_default().banned = true;
            }
        }

        aggregator.held = Some(id.header_root);

        for header_root in core::mem::take(&mut aggregator.announced) {
            if header_root != id.header_root
                && let Some(aggregate) = self.aggregates.remove(&AggregateId { header_root, ..id })
            {
                aggregate.end_tracking(&self.topic, WaggleIncomplete::Cancelled);
            }
        }
    }

    fn accept_chunk(&mut self, peer_id: PeerId, id: AggregateId, chunk: Arc<ProofChunk>) {
        let Some(aggregate) = self.aggregates.get_mut(&id) else {
            return;
        };

        let index = usize::from(chunk.index);

        let Some(Chunk::Unknown { requested }) = aggregate.chunks.get(index) else {
            return;
        };

        // The peer we requested the chunk from left the request unanswered.
        let timeout = request_timeout(chunk.chunk.as_bytes().len());

        let unanswered_by = requested
            .filter(|(requested_from, requested_at)| {
                *requested_from != peer_id && requested_at.elapsed() >= timeout
            })
            .map(|(requested_from, _)| requested_from);

        if let Some(peer) = unanswered_by.and_then(|peer_id| self.peers.get_mut(&peer_id)) {
            peer.unanswered_requests = peer.unanswered_requests.saturating_add(1);
        }

        if let Some(peer) = self.peers.get_mut(&peer_id) {
            peer.unanswered_requests = peer.unanswered_requests.saturating_sub(1);
        }

        if let Some(local_chunk) = aggregate.chunks.get_mut(index) {
            *local_chunk = Chunk::valid(chunk);
        }

        if aggregate.on_chunk_valid(index, &self.peers, self.timing) {
            self.process_complete(id, peer_id);
        }
    }

    fn process_complete(&mut self, id: AggregateId, peer_id: PeerId) {
        let Some(aggregate) = self.aggregates.get_mut(&id) else {
            return;
        };

        let (Header::Held(signed_header), Some(chunks)) =
            (&aggregate.header, aggregate.valid_chunks())
        else {
            return;
        };

        // An aggregator can commit to chunks that are not the split of any proof.
        let proof =
            match proof_chunks::proof_from_chunks::<P>(chunks.iter().map(|chunk| &chunk.chunk)) {
                Ok(proof) => proof,
                Err(error) => {
                    debug_with_peers!(
                        "chunks of aggregate {id:?} do not form its proof: {error:?}"
                    );
                    aggregate.invalid = true;

                    if let Some(tracking) = &aggregate.tracking {
                        pq_telemetry::waggle_receive_incomplete(
                            &self.topic,
                            &id,
                            tracking,
                            WaggleIncomplete::AssemblyError,
                        );
                    }

                    return;
                }
            };

        let SignedAggregateHeader { message, signature } = signed_header.as_ref().clone();

        let signed_aggregate_and_proof = SignedAggregateAndProof {
            message: AggregateAndProof {
                aggregator_index: message.aggregator_index,
                aggregate: message.aggregate,
                proof,
            },
            signature,
        };

        if let Some(tracking) = &aggregate.tracking {
            pq_telemetry::waggle_aggregate_received(
                &self.topic,
                &id,
                tracking,
                &signed_aggregate_and_proof,
            );
        }

        let (outcome_tx, outcome_rx) = oneshot::channel();

        self.processor.process_aggregate(
            id,
            peer_id,
            Arc::new(signed_aggregate_and_proof),
            outcome_tx,
        );

        self.aggregate_outcomes
            .push(async move { (id, outcome_rx.await.ok()) }.boxed());
    }

    fn on_aggregate_outcome(&mut self, id: AggregateId, outcome: Option<AggregateOutcome>) {
        match outcome {
            Some(AggregateOutcome::Valid) => self.update_superseded(id.slot),
            // Stop serving the chunks so the aggregate spreads no further through us.
            Some(AggregateOutcome::Invalid) => {
                if let Some(aggregate) = self.aggregates.get_mut(&id) {
                    aggregate.invalid = true;
                }
            }
            Some(AggregateOutcome::Ignored) | None => {}
        }
    }

    fn update_superseded(&mut self, slot: Slot) {
        for aggregate in self.aggregates.values_mut() {
            if aggregate.id.slot == slot
                && !aggregate.complete
                && !aggregate.superseded
                && let Header::Held(signed_header) = &aggregate.header
                && self
                    .processor
                    .is_superset_known(&signed_header.message.aggregate)
            {
                aggregate.superseded = true;
            }
        }
    }

    fn handle_metadata(
        &mut self,
        peer_id: PeerId,
        id: AggregateId,
        metadata: Metadata,
        carried_chunk: bool,
    ) {
        let Some(aggregate) = self.aggregates.get_mut(&id) else {
            return;
        };

        let peer = aggregate.peers.entry(peer_id).or_default();

        // [REJECT] `have` includes every chunk announced before.
        if peer.has.is_some_and(|has| has & !metadata.have != 0) {
            self.penalize_peer(
                peer_id,
                Some(id),
                PeerAction::MidToleranceError,
                "waggle_lost_chunk",
            );
            return;
        }

        // [REJECT] `request` includes no chunk the sender announced or sent.
        if metadata.request & (metadata.have | peer.received_from) != 0 {
            self.penalize_peer(
                peer_id,
                Some(id),
                PeerAction::MidToleranceError,
                "waggle_request_for_held_chunk",
            );
            return;
        }

        peer.has = Some(metadata.have);

        // Serve requests right away, never sending a chunk twice.
        let to_send = metadata.request & !peer.sent_to & aggregate.have();
        let sender = self.peers.get(&peer_id).and_then(Peer::sender);

        if !aggregate.invalid
            && let Some(sender) = sender
        {
            let have = aggregate.have();

            for index in indices(to_send) {
                if !aggregate.send(peer_id, sender, have, None, Some(index)) {
                    break;
                }
            }
        }

        if carried_chunk {
            // Answering every chunk would defeat coalescing announcements.
            aggregate.announcement_pending = true;
        } else if let Some(sender) = sender {
            let have = aggregate.have();
            aggregate.announce_to(peer_id, sender, have);
        }
    }

    fn slot_at(&self, since_genesis: Duration) -> Option<Slot> {
        since_genesis
            .as_nanos()
            .checked_div(self.config.slot_duration_ms.as_nanos())?
            .try_into()
            .ok()
    }

    /// The current slot and `MIN_ATTESTATION_INCLUSION_DELAY_PQ` slots before it, allowing for
    /// `MAXIMUM_GOSSIP_CLOCK_DISPARITY`.
    fn tracked_slots(&self) -> Option<RangeInclusive<Slot>> {
        let now = self.clock.since_genesis()?;
        let disparity = self.config.maximum_gossip_clock_disparity;
        let earliest_current_slot = self.slot_at(now.saturating_sub(disparity))?;
        let latest_current_slot = self.slot_at(now.saturating_add(disparity))?;
        let tracked_after_own = P::MIN_ATTESTATION_INCLUSION_DELAY_PQ.get();

        Some(earliest_current_slot.saturating_sub(tracked_after_own)..=latest_current_slot)
    }

    fn is_tracked_slot(&self, slot: Slot) -> bool {
        self.tracked_slots()
            .is_some_and(|tracked_slots| tracked_slots.contains(&slot))
    }

    fn is_topic_of(&self, slot: Slot) -> bool {
        let epoch = misc::compute_epoch_at_slot::<P>(slot);
        self.fork_context.context_bytes(epoch) == self.fork_digest
    }

    fn time_to_next_tracking_window(&self) -> Duration {
        let slot_duration = self.config.slot_duration_ms;
        let disparity = self.config.maximum_gossip_clock_disparity;

        let time_to_next_window = || {
            let now = self.clock.since_genesis()?;
            let next_slot = self
                .slot_at(now.saturating_sub(disparity))?
                .checked_add(1)?;

            slot_duration
                .checked_mul(next_slot.try_into().ok()?)?
                .checked_add(disparity)?
                .checked_sub(now)
        };

        time_to_next_window().unwrap_or(slot_duration)
    }

    fn clean_up(&mut self) {
        let tracked_slots = self.tracked_slots();

        let is_tracked = |slot: &Slot| {
            tracked_slots
                .as_ref()
                .is_some_and(|tracked_slots| tracked_slots.contains(slot))
        };

        let topic = &self.topic;

        self.aggregates.retain(|id, aggregate| {
            let keep = is_tracked(&id.slot);

            if !keep {
                aggregate.end_tracking(topic, WaggleIncomplete::Expired);
            }

            keep
        });
        self.aggregators.retain(|(slot, _), _| is_tracked(slot));

        self.peers.retain(|_, peer| peer.keep());
    }

    /// Tells a peer that may have just become mutually subscribed what we have.
    fn try_inform_new_peer(&mut self, peer_id: PeerId) {
        if self.peers.get(&peer_id).and_then(Peer::sender).is_none() {
            return;
        }

        for aggregate in self.aggregates.values_mut() {
            // The peer may have reconnected and lost what we sent before.
            if let Some(aggregate_peer) = aggregate.peers.get_mut(&peer_id) {
                aggregate_peer.announced = None;
                aggregate_peer.header_sent = false;
            }

            // Left to the next flush: the peer's queue may not hold every announcement at once.
            aggregate.announcement_pending = true;
            aggregate.push_pending_chunks(&self.peers, self.timing);
            aggregate.requests_pending = true;
        }

        self.requests_pending = true;
    }

    fn announcements_pending(&self) -> bool {
        let now = Instant::now();

        self.aggregates
            .values()
            .any(|aggregate| aggregate.announcement_pending && aggregate.announcement_due(now))
    }

    fn flush_announcements(&mut self) {
        let now = Instant::now();

        for aggregate in self.aggregates.values_mut() {
            if aggregate.announcement_pending && aggregate.announcement_due(now) {
                aggregate.announcement_pending = !aggregate.announce(&self.peers, now);
            }
        }
    }

    fn request_missing_chunks(&mut self, all: bool) {
        let now = Instant::now();

        for aggregate in self.aggregates.values_mut() {
            if core::mem::take(&mut aggregate.requests_pending) || all {
                aggregate.request_missing_chunks(&mut self.peers, now, self.timing);
            }
        }
    }

    /// Reports a peer, and ignores it for the rest of aggregate `id`, if any.
    fn penalize_peer(
        &mut self,
        peer_id: PeerId,
        id: Option<AggregateId>,
        action: PeerAction,
        reason: &'static str,
    ) {
        if let Some(aggregate) = id.and_then(|id| self.aggregates.get_mut(&id)) {
            aggregate.peers.entry(peer_id).or_default().banned = true;

            for chunk in &mut aggregate.chunks {
                if let Chunk::Unknown { requested } = chunk
                    && requested.is_some_and(|(requested_from, _)| requested_from == peer_id)
                {
                    *requested = None;
                }
            }

            aggregate.requests_pending = true;
            self.requests_pending = true;
        }

        self.processor.report_peer(peer_id, action, reason);
    }
}

impl<P: Preset> Aggregate<P> {
    /// Records that tracking ended before the aggregate was complete.
    fn end_tracking(&self, topic: &str, incomplete: WaggleIncomplete) {
        if !self.complete
            && let Some(tracking) = &self.tracking
        {
            pq_telemetry::waggle_receive_incomplete(topic, &self.id, tracking, incomplete);
        }
    }

    fn new(id: AggregateId) -> Self {
        Self {
            id,
            object_id: Bytes::from(id.to_ssz().unwrap_or_default()),
            tracking: WaggleTracking::new(),
            header: Header::Unknown,
            chunks: vec![Chunk::unknown(); TOTAL_PROOF_CHUNKS],
            tracked_since: Instant::now(),
            peers: HashMap::new(),
            complete: false,
            invalid: false,
            superseded: false,
            requests_pending: false,
            announcement_pending: false,
            last_announced: None,
            last_announced_to: None,
            complete_announced: false,
            first_chunk_at: None,
            request_retry_at: None,
        }
    }

    /// Rounds of announcements are spaced `ANNOUNCE_INTERVAL` apart, except that the first round
    /// announcing completion goes out right away so peers stop sending chunks.
    fn announcement_due(&self, now: Instant) -> bool {
        (self.complete && !self.complete_announced)
            || self
                .last_announced
                .is_none_or(|last| now.saturating_duration_since(last) >= ANNOUNCE_INTERVAL)
    }

    fn next_wake(&self, now: Instant, timing: Timing) -> Option<Instant> {
        let announce_at = self
            .last_announced
            .filter(|_| self.announcement_pending && !self.announcement_due(now))
            .and_then(|last| last.checked_add(ANNOUNCE_INTERVAL));

        [announce_at, self.next_request_at(now, timing)]
            .into_iter()
            .flatten()
            .min()
    }

    const fn requestable(&self) -> bool {
        !self.complete
            && !self.invalid
            && !self.superseded
            && !matches!(self.header, Header::Verifying { .. })
    }

    fn next_request_at(&self, now: Instant, timing: Timing) -> Option<Instant> {
        if !self.requestable() {
            return None;
        }

        let request_at = self.tracked_since.checked_add(timing.request_delay)?;

        if now < request_at {
            return Some(request_at);
        }

        let timeout = self.request_timeout();

        self.chunks
            .iter()
            .filter_map(|chunk| match chunk {
                Chunk::Unknown {
                    requested: Some((_, requested_at)),
                } => requested_at.checked_add(timeout),
                _ => None,
            })
            .chain(self.request_retry_at)
            .filter(|at| *at > now)
            .min()
    }

    fn have(&self) -> Bitmap {
        self.chunks
            .iter()
            .enumerate()
            .filter(|(_, chunk)| chunk.is_valid())
            .fold(0, |have, (index, _)| have | bit(index))
    }

    fn valid_chunks(&self) -> Option<Vec<Arc<ProofChunk>>> {
        self.chunks
            .iter()
            .map(|chunk| match chunk {
                Chunk::Valid { chunk, .. } => Some(chunk.clone_arc()),
                Chunk::Unknown { .. } => None,
            })
            .collect()
    }

    /// Disseminates a chunk a peer sent that just became valid.
    /// Returns whether it completes the aggregate.
    fn on_chunk_valid(
        &mut self,
        index: usize,
        peers: &HashMap<PeerId, Peer>,
        timing: Timing,
    ) -> bool {
        self.first_chunk_at.get_or_insert_with(Instant::now);

        let completes = !self.complete && self.chunks.iter().all(Chunk::is_valid);

        if completes && let Some(tracking) = &mut self.tracking {
            tracking.reconstruction_ready();
        }

        self.push_chunks(vec![index], peers, timing);
        self.announcement_pending = true;
        self.complete |= completes;

        completes
    }

    fn encoded_piece(&mut self, index: usize, with_header: bool) -> Option<Bytes> {
        let Header::Held(signed_header) = &self.header else {
            return None;
        };

        let Some(Chunk::Valid {
            chunk,
            encoded,
            encoded_with_header,
            ..
        }) = self.chunks.get_mut(index)
        else {
            return None;
        };

        let encoded = if with_header {
            encoded_with_header
        } else {
            encoded
        };

        if encoded.is_none() {
            match encode_piece(with_header.then_some(signed_header.as_ref()), chunk) {
                Ok(bytes) => *encoded = Some(bytes.into()),
                Err(error) => {
                    warn_with_peers!("unable to encode chunk {index} of {:?}: {error:?}", self.id);
                    return None;
                }
            }
        }

        encoded.clone()
    }

    /// Queues a message about the aggregate for a peer: our metadata and optionally a chunk.
    /// Returns whether it was queued or there was nothing to say.
    ///
    /// The chunk carries the header unless the peer is known to hold it. The metadata is left
    /// out if the peer knows what we have and we request nothing.
    fn send(
        &mut self,
        peer_id: PeerId,
        sender: &PieceSender,
        have: Bitmap,
        request: Option<Bitmap>,
        chunk: Option<usize>,
    ) -> bool {
        let with_header = chunk.is_some()
            && !self
                .peers
                .get(&peer_id)
                .is_some_and(AggregatePeer::holds_header);

        let pieces = match chunk {
            Some(index) => match self.encoded_piece(index, with_header) {
                Some(bytes) => Some(bytes),
                None => return false,
            },
            None => None,
        };

        let aggregate_peer = self.peers.entry(peer_id).or_default();

        // While we hold nothing, our metadata only requests.
        let announce = request.is_some() || (have != 0 && aggregate_peer.announced != Some(have));

        let metadata = announce.then(|| {
            Bytes::from(encode_metadata(Metadata {
                have,
                request: request.unwrap_or_default(),
            }))
        });

        if metadata.is_none() && pieces.is_none() {
            return true;
        }

        let message = ObjectPieces {
            object_id: self.object_id.clone(),
            metadata,
            pieces,
        };

        if sender.try_send(message).is_err() {
            return false;
        }

        if let Some(index) = chunk {
            aggregate_peer.sent_to |= bit(index);
            aggregate_peer.header_sent |= with_header;
        }

        if announce {
            aggregate_peer.announced = Some(have);
        }

        true
    }

    /// Pushes valid chunks to peers not known to have them, `PUSH_PEERS` per chunk, preferring
    /// short send queues and capping each peer at `max_pushes_per_peer`.
    ///
    /// Every chunk goes to a first peer before any goes to a second, least-pushed chunks first.
    /// Queues are sent in order, so pushing one chunk to all peers before the next would make
    /// the last chunk, and so the whole aggregate, reach the network as late as possible.
    fn push_chunks(
        &mut self,
        mut chunk_indices: Vec<usize>,
        peers: &HashMap<PeerId, Peer>,
        timing: Timing,
    ) {
        if self.invalid {
            return;
        }

        // `PUSH_PHASE` does not apply to the aggregator, which has no first received chunk.
        if self
            .first_chunk_at
            .is_some_and(|first_chunk_at| first_chunk_at.elapsed() >= timing.push_phase)
        {
            return;
        }

        chunk_indices.retain(|index| self.chunks.get(*index).is_some_and(Chunk::needs_push));

        if chunk_indices.is_empty() {
            return;
        }

        let peer_count = peers
            .values()
            .filter(|peer| peer.sender().is_some())
            .count();
        let max_pushes = max_pushes_per_peer(peer_count);

        let mut candidates = peers
            .iter()
            .filter_map(|(peer_id, peer)| {
                let sender = peer.sender()?;

                let (pushes, skip) = match self.peers.get(peer_id) {
                    Some(aggregate_peer) if aggregate_peer.banned => return None,
                    Some(aggregate_peer) => (aggregate_peer.pushes, aggregate_peer.known_chunks()),
                    None => (0, 0),
                };

                let remaining_pushes = max_pushes.saturating_sub(pushes);

                (remaining_pushes > 0).then(|| PushCandidate {
                    peer_id: *peer_id,
                    sender,
                    queued: sender.len(),
                    remaining_pushes,
                    skip,
                })
            })
            .collect::<Vec<_>>();

        if candidates.is_empty() {
            return;
        }

        let mut rng = rand::thread_rng();

        candidates.shuffle(&mut rng);

        let have = self.have();

        for _ in 0..PUSH_PEERS {
            chunk_indices.shuffle(&mut rng);

            let chunks = &self.chunks;

            chunk_indices.sort_by_key(|index| match chunks.get(*index) {
                Some(Chunk::Valid { pushes, .. }) => *pushes,
                _ => usize::MAX,
            });

            chunk_indices.retain(|index| self.push_chunk_to_one(*index, &mut candidates, have));

            if chunk_indices.is_empty() {
                break;
            }
        }
    }

    fn push_chunk_to_one(
        &mut self,
        index: usize,
        candidates: &mut [PushCandidate<'_>],
        have: Bitmap,
    ) -> bool {
        if !self.chunks.get(index).is_some_and(Chunk::needs_push) {
            return false;
        }

        loop {
            let Some(candidate) = candidates
                .iter_mut()
                .filter(|candidate| {
                    candidate.remaining_pushes > 0 && candidate.skip & bit(index) == 0
                })
                .min_by_key(|candidate| candidate.queued)
            else {
                return false;
            };

            candidate.skip |= bit(index);

            if self.send(candidate.peer_id, candidate.sender, have, None, Some(index)) {
                candidate.queued = candidate.queued.saturating_add(1);
                candidate.remaining_pushes = candidate.remaining_pushes.saturating_sub(1);

                if let Some(aggregate_peer) = self.peers.get_mut(&candidate.peer_id) {
                    aggregate_peer.pushes = aggregate_peer.pushes.saturating_add(1);
                }

                if let Some(Chunk::Valid { pushes, .. }) = self.chunks.get_mut(index) {
                    *pushes = pushes.saturating_add(1);
                }

                return true;
            }
        }
    }

    fn push_pending_chunks(&mut self, peers: &HashMap<PeerId, Peer>, timing: Timing) {
        self.push_chunks((0..TOTAL_PROOF_CHUNKS).collect(), peers, timing);
    }

    /// Tells what we have to `ANNOUNCE_PEERS` mutually subscribed peers that do not know it,
    /// taking them in turn from a random one, but once complete those that sent us chunks first.
    /// Returns whether all of them know it by now.
    fn announce(&mut self, peers: &HashMap<PeerId, Peer>, now: Instant) -> bool {
        self.last_announced = Some(now);
        self.complete_announced |= self.complete;

        let have = self.have();

        if have == 0 || self.invalid {
            return true;
        }

        let mut senders = peers
            .iter()
            .filter_map(|(peer_id, peer)| Some((*peer_id, peer.sender()?)))
            .collect::<Vec<_>>();

        if senders.is_empty() {
            return true;
        }

        senders.sort_unstable_by_key(|(peer_id, _)| *peer_id);

        let start = match self.last_announced_to {
            Some(last) => senders.partition_point(|(peer_id, _)| *peer_id <= last),
            None => rand::thread_rng().gen_range(0..senders.len()),
        };

        senders.rotate_left(start);

        // Peers that sent us chunks may still be pushing them. Telling them first saves both sides.
        if self.complete {
            senders.sort_by_key(|(peer_id, _)| {
                self.peers
                    .get(peer_id)
                    .is_none_or(|peer| peer.received_from == 0)
            });
        }

        let mut told = 0;
        let mut announced = true;

        for (peer_id, sender) in senders {
            if !self.needs_announcement(peer_id, have) {
                continue;
            }

            if told == ANNOUNCE_PEERS {
                return false;
            }

            if self.send(peer_id, sender, have, None, None) {
                told = told.saturating_add(1);
                self.last_announced_to = Some(peer_id);
            } else {
                // A closed sender is cleaned up. A full one is retried with the next round.
                announced &= sender.is_closed();
            }
        }

        announced
    }

    fn announce_to(&mut self, peer_id: PeerId, sender: &PieceSender, have: Bitmap) {
        if self.needs_announcement(peer_id, have) {
            self.send(peer_id, sender, have, None, None);
        }
    }

    fn needs_announcement(&self, peer_id: PeerId, have: Bitmap) -> bool {
        // A peer that announced every chunk has nothing left to request or push.
        have != 0
            && !self.invalid
            && !self.peers.get(&peer_id).is_some_and(|peer| {
                peer.banned || peer.announced == Some(have) || peer.has == Some(Bitmap::MAX)
            })
    }

    /// The chunks of a proof are equally long except for the last ones. Until one is held,
    /// chunks count as empty.
    fn request_timeout(&self) -> Duration {
        let chunk_length = self
            .chunks
            .iter()
            .filter_map(|chunk| match chunk {
                Chunk::Valid { chunk, .. } => Some(chunk.chunk.as_bytes().len()),
                Chunk::Unknown { .. } => None,
            })
            .max()
            .unwrap_or_default();

        request_timeout(chunk_length)
    }

    /// Requests missing chunks from peers that announced them, `MAX_REQUESTS_PER_PEER` at a time.
    ///
    /// Chunks that the fewest peers have go first. Among peers that have a chunk, the one that
    /// left the fewest requests unanswered is asked, then the one with the fewest outstanding.
    /// A timed-out chunk is asked of another peer if one has it.
    fn request_missing_chunks(
        &mut self,
        peers: &mut HashMap<PeerId, Peer>,
        now: Instant,
        timing: Timing,
    ) {
        if !self.requestable()
            || now.saturating_duration_since(self.tracked_since) < timing.request_delay
        {
            return;
        }

        self.request_retry_at = None;

        let timeout = self.request_timeout();
        let mut missing = vec![];
        let mut outstanding = HashMap::<PeerId, usize>::new();

        for (index, chunk) in self.chunks.iter().enumerate() {
            let Chunk::Unknown { requested } = chunk else {
                continue;
            };

            match requested {
                Some((peer_id, requested_at))
                    if now.saturating_duration_since(*requested_at) < timeout =>
                {
                    let count = outstanding.entry(*peer_id).or_default();
                    *count = count.saturating_add(1);
                }
                _ => missing.push(index),
            }
        }

        if missing.is_empty() {
            return;
        }

        let missing_chunks = missing.iter().fold(0, |bitmap, index| bitmap | bit(*index));

        let mut candidates = peers
            .iter()
            .filter_map(|(peer_id, peer)| {
                let sender = peer.sender()?;
                let aggregate_peer = self.peers.get(peer_id)?;

                if aggregate_peer.banned {
                    return None;
                }

                let has = aggregate_peer.has?;

                (has & missing_chunks != 0).then(|| RequestCandidate {
                    peer_id: *peer_id,
                    sender,
                    has,
                    unanswered: peer.unanswered_requests,
                    outstanding: outstanding.get(peer_id).copied().unwrap_or_default(),
                    request: 0,
                })
            })
            .collect::<Vec<_>>();

        if candidates
            .iter()
            .all(|candidate| candidate.outstanding >= MAX_REQUESTS_PER_PEER)
        {
            return;
        }

        let mut rng = rand::thread_rng();

        candidates.shuffle(&mut rng);
        missing.shuffle(&mut rng);

        missing.sort_by_cached_key(|index| {
            candidates
                .iter()
                .filter(|candidate| candidate.has & bit(*index) != 0)
                .count()
        });

        for index in missing {
            let timed_out = match self.chunks.get(index) {
                Some(Chunk::Unknown {
                    requested: Some((peer_id, _)),
                }) => Some(*peer_id),
                _ => None,
            };

            let Some(candidate) = candidates
                .iter_mut()
                .filter(|candidate| {
                    candidate.outstanding < MAX_REQUESTS_PER_PEER && candidate.has & bit(index) != 0
                })
                .min_by_key(|candidate| {
                    (
                        Some(candidate.peer_id) == timed_out,
                        candidate.unanswered,
                        candidate.outstanding,
                    )
                })
            else {
                continue;
            };

            candidate.outstanding = candidate.outstanding.saturating_add(1);
            candidate.request |= bit(index);
        }

        let unanswered_by = self.send_requests(&candidates, now);

        for peer_id in unanswered_by {
            if let Some(peer) = peers.get_mut(&peer_id) {
                peer.unanswered_requests = peer.unanswered_requests.saturating_add(1);
            }
        }
    }

    /// Sends each candidate its chosen requests.
    /// Returns the peers that left a chunk requested again unanswered.
    fn send_requests(&mut self, candidates: &[RequestCandidate<'_>], now: Instant) -> Vec<PeerId> {
        let have = self.have();
        let mut unanswered_by = vec![];

        for candidate in candidates {
            if candidate.request == 0 {
                continue;
            }

            if !self.send(
                candidate.peer_id,
                candidate.sender,
                have,
                Some(candidate.request),
                None,
            ) {
                // Nothing tells us when the queue has room again.
                self.request_retry_at = now.checked_add(REQUEST_RETRY_DELAY);
                continue;
            }

            for index in indices(candidate.request) {
                if let Some(Chunk::Unknown { requested }) = self.chunks.get_mut(index) {
                    if let Some((previous_peer, _)) = requested {
                        unanswered_by.push(*previous_peer);
                    }

                    *requested = Some((candidate.peer_id, now));
                }
            }
        }

        unanswered_by
    }
}

impl<P: Preset> Message<P> {
    fn decode(pieces: ObjectPieces) -> Result<Self> {
        let ObjectPieces {
            object_id,
            metadata,
            pieces,
        } = pieces;

        Ok(Self {
            id: AggregateId::from_ssz_default(object_id)?,
            metadata: metadata.map(decode_metadata).transpose()?,
            piece: pieces.map(|bytes| decode_piece(&bytes)).transpose()?,
        })
    }
}

fn aggregate_id<P: Preset>(header: &AggregateHeader<P>) -> AggregateId {
    AggregateId {
        slot: header.aggregate.data.slot,
        aggregator_index: header.aggregator_index,
        header_root: header.hash_tree_root(),
    }
}

fn bit(index: usize) -> Bitmap {
    u32::try_from(index)
        .ok()
        .and_then(|index| Bitmap::checked_shl(1, index))
        .unwrap_or_default()
}

fn indices(bitmap: Bitmap) -> impl Iterator<Item = usize> {
    (0..TOTAL_PROOF_CHUNKS).filter(move |index| bitmap & bit(*index) != 0)
}

fn to_bit_vector(bitmap: Bitmap) -> BitVector<types::pq::primitives::TotalProofChunks> {
    let mut bit_vector = BitVector::default();

    for index in indices(bitmap) {
        bit_vector.set(index, true);
    }

    bit_vector
}

fn from_bit_vector(bit_vector: BitVector<types::pq::primitives::TotalProofChunks>) -> Bitmap {
    (0..TOTAL_PROOF_CHUNKS)
        .filter(|index| bit_vector.get(*index).unwrap_or_default())
        .fold(0, |bitmap, index| bitmap | bit(index))
}

fn encode_metadata(metadata: Metadata) -> Vec<u8> {
    ProofChunkMetadata {
        have: to_bit_vector(metadata.have),
        request: to_bit_vector(metadata.request),
    }
    .to_ssz()
    .unwrap_or_default()
}

fn decode_metadata(bytes: Bytes) -> Result<Metadata> {
    let ProofChunkMetadata { have, request } = ProofChunkMetadata::from_ssz_default(bytes)?;

    Ok(Metadata {
        have: from_bit_vector(have),
        request: from_bit_vector(request),
    })
}

/// Snappy-compressed SSZ, like gossipsub message data. Metadata is left uncompressed.
fn encode_piece<P: Preset>(
    signed_header: Option<&SignedAggregateHeader<P>>,
    chunk: &ProofChunk,
) -> Result<Vec<u8>> {
    let piece = AggregatePiece {
        signed_header: ContiguousList::try_from(
            signed_header.into_iter().cloned().collect::<Vec<_>>(),
        )?,
        chunk: chunk.clone(),
    };

    Ok(snap::raw::Encoder::new().compress_vec(&piece.to_ssz()?)?)
}

/// Checks the lengths before decompressing so peers cannot make us allocate more than the
/// largest valid piece needs.
fn decode_piece<P: Preset>(bytes: &[u8]) -> Result<Piece<P>> {
    let length = snap::raw::decompress_len(bytes)?;

    ensure!(
        length <= MAX_AGGREGATE_PIECE_SIZE,
        "piece decompresses to {length} bytes",
    );

    ensure!(
        bytes.len() <= snap::raw::max_compress_len(length),
        "piece is compressed worse than Snappy can",
    );

    let AggregatePiece {
        signed_header,
        chunk,
    } = AggregatePiece::<P>::from_ssz_default(snap::raw::Decoder::new().decompress_vec(bytes)?)?;

    let signed_header = signed_header.into_iter().next();

    if let Some(signed_header) = &signed_header {
        let length = signed_header.to_ssz()?.len();

        ensure!(
            length <= MAX_SIGNED_AGGREGATE_HEADER_SIZE,
            "header of {length} bytes is larger than the largest valid header",
        );
    }

    Ok(Piece {
        signed_header: signed_header.map(Arc::new),
        chunk: Arc::new(chunk),
    })
}

fn request_timeout(chunk_length: usize) -> Duration {
    let chunk_length = u32::try_from(chunk_length).unwrap_or(u32::MAX);

    REQUEST_TIMEOUT.saturating_add(REQUEST_TIMEOUT_PER_BYTE.saturating_mul(chunk_length))
}

/// `MAX_PUSH_SHARE` times each peer's share if pushes were spread evenly over `peer_count` peers.
fn max_pushes_per_peer(peer_count: usize) -> usize {
    TOTAL_PROOF_CHUNKS
        .saturating_mul(PUSH_PEERS)
        .saturating_mul(MAX_PUSH_SHARE)
        .div_ceil(peer_count.max(1))
}

#[cfg(test)]
mod tests {
    use std::{collections::HashSet, sync::Mutex};

    use eth2_libp2p::types::ForkContext;
    use futures::channel::mpsc::{UnboundedSender, unbounded};
    use ssz::BitList;
    use types::{nonstandard::Phase, preset::Minimal};
    use xmss::XmssSignature;

    use super::*;

    type P = Minimal;

    const SLOT: Slot = 100;
    const AGGREGATOR: ValidatorIndex = 7;

    #[derive(Default)]
    struct MockState {
        ineligible: bool,
        header_verdict: Option<HeaderVerdict>,
        headers_verified: usize,
        processed: Vec<Arc<SignedAggregateAndProof<P>>>,
        reports: Vec<(PeerId, &'static str)>,
    }

    #[derive(Clone, Default)]
    struct MockProcessor(Arc<Mutex<MockState>>);

    impl AggregateProcessor<P> for MockProcessor {
        fn is_aggregator_at_slot(&self, _: Slot, _: ValidatorIndex) -> Option<bool> {
            Some(!self.0.lock().expect("lock is not poisoned").ineligible)
        }

        fn is_superset_known(&self, _: &Attestation<P>) -> bool {
            false
        }

        fn verify_header(
            &self,
            _: Arc<SignedAggregateHeader<P>>,
            verdict_tx: oneshot::Sender<HeaderVerdict>,
        ) {
            let mut state = self.0.lock().expect("lock is not poisoned");
            state.headers_verified = state.headers_verified.saturating_add(1);
            let _ = verdict_tx.send(state.header_verdict.unwrap_or(HeaderVerdict::Valid));
        }

        fn process_aggregate(
            &self,
            _: AggregateId,
            _: PeerId,
            aggregate: Arc<SignedAggregateAndProof<P>>,
            outcome_tx: oneshot::Sender<AggregateOutcome>,
        ) {
            self.0
                .lock()
                .expect("lock is not poisoned")
                .processed
                .push(aggregate);

            let _ = outcome_tx.send(AggregateOutcome::Valid);
        }

        fn report_peer(&self, peer_id: PeerId, _: PeerAction, reason: &'static str) {
            self.0
                .lock()
                .expect("lock is not poisoned")
                .reports
                .push((peer_id, reason));
        }
    }

    struct ManualClock(Duration);

    impl Clock for ManualClock {
        fn since_genesis(&self) -> Option<Duration> {
            Some(self.0)
        }
    }

    type Service = AggregateDisseminationService<P, MockProcessor, ManualClock>;

    struct Harness {
        service: Service,
        processor: MockProcessor,
        // Kept so the service's channels stay open.
        _message_tx: UnboundedSender<ServiceMessage<P>>,
        _topic_tx: async_channel::Sender<TopicEvent>,
        next_connection: usize,
    }

    struct TestPeer {
        peer_id: PeerId,
        connection_id: ConnectionId,
        inbox: async_channel::Receiver<ObjectPieces>,
    }

    impl Harness {
        fn new(timing: Timing) -> Self {
            let config = Arc::new(Config::minimal().start_and_stay_in(Phase::Pq));
            let fork_context = Arc::new(ForkContext::dummy::<P>(&config, Phase::Pq));
            let epoch = misc::compute_epoch_at_slot::<P>(SLOT);
            let fork_digest = fork_context.context_bytes(epoch);

            let slot_duration = config.slot_duration_ms;
            let now = slot_duration
                .checked_mul(u32::try_from(SLOT).expect("SLOT fits in u32"))
                .and_then(|start| start.checked_add(slot_duration.checked_div(2)?))
                .expect("SLOT is a short time after genesis");

            let processor = MockProcessor::default();
            let (message_tx, message_rx) = unbounded();
            let (topic_tx, topic_rx) = async_channel::unbounded();

            let service = Service::new(
                fork_digest,
                fork_context,
                config,
                timing,
                ManualClock(now),
                processor.clone(),
                message_rx,
                topic_rx,
            );

            Self {
                service,
                processor,
                _message_tx: message_tx,
                _topic_tx: topic_tx,
                next_connection: 0,
            }
        }

        fn state(&self) -> std::sync::MutexGuard<'_, MockState> {
            self.processor.0.lock().expect("lock is not poisoned")
        }

        fn add_peer(&mut self) -> TestPeer {
            let peer_id = PeerId::random();
            let connection_id = ConnectionId::new_unchecked(self.next_connection);
            let (sender, inbox) = async_channel::unbounded();

            self.next_connection = self.next_connection.saturating_add(1);

            self.service
                .handle_service_message(ServiceMessage::PeerSubscribed {
                    peer_id,
                    connection_id,
                    sender,
                });

            self.service.handle_topic_event(TopicEvent::Opened {
                peer_id,
                connection_id,
            });

            TestPeer {
                peer_id,
                connection_id,
                inbox,
            }
        }

        fn receive(
            &mut self,
            peer: &TestPeer,
            id: AggregateId,
            metadata: Option<Metadata>,
            piece: Option<Vec<u8>>,
        ) {
            self.service.handle_topic_event(TopicEvent::Pieces {
                peer_id: peer.peer_id,
                connection_id: peer.connection_id,
                pieces: ObjectPieces {
                    object_id: Bytes::from(id.to_ssz().expect("AggregateId has a fixed size")),
                    metadata: metadata.map(|metadata| Bytes::from(encode_metadata(metadata))),
                    pieces: piece.map(Bytes::from),
                },
            });

            self.settle();
        }

        /// Does what the run loop does between events.
        fn settle(&mut self) {
            loop {
                if let Some(Some((id, verdict))) =
                    self.service.header_verdicts.next().now_or_never()
                {
                    self.service.on_header_verdict(id, verdict);
                    continue;
                }

                if let Some(Some((id, outcome))) =
                    self.service.aggregate_outcomes.next().now_or_never()
                {
                    self.service.on_aggregate_outcome(id, outcome);
                    continue;
                }

                break;
            }

            if core::mem::take(&mut self.service.requests_pending) {
                self.service.request_missing_chunks(false);
            }

            self.service.flush_announcements();
        }
    }

    fn received(peer: &TestPeer) -> Vec<Message<P>> {
        core::iter::from_fn(|| peer.inbox.try_recv().ok())
            .map(|pieces| Message::decode(pieces).expect("we send well-formed messages"))
            .collect()
    }

    fn signed_aggregate(
        aggregator_index: ValidatorIndex,
        proof_length: usize,
    ) -> SignedAggregateAndProof<P> {
        let mut aggregate = Attestation::<P> {
            aggregation_bits: BitList::with_length(16).into(),
            ..Attestation::default()
        };

        aggregate.data.slot = SLOT;

        SignedAggregateAndProof {
            message: AggregateAndProof {
                aggregator_index,
                aggregate,
                proof: (0..=250_u8)
                    .cycle()
                    .take(proof_length)
                    .collect::<Vec<_>>()
                    .try_into()
                    .expect("length is within MAX_STARK_PROOF_SIZE"),
            },
            signature: XmssSignature::default(),
        }
    }

    fn new_aggregate(aggregator_index: ValidatorIndex) -> (NewAggregate<P>, AggregateId) {
        let new_aggregate = NewAggregate::new(&signed_aggregate(aggregator_index, 10_000))
            .expect("proof splits into chunks");
        let id = aggregate_id(&new_aggregate.signed_header.message);
        (new_aggregate, id)
    }

    fn piece(new_aggregate: &NewAggregate<P>, index: usize, with_header: bool) -> Vec<u8> {
        encode_piece(
            with_header.then_some(new_aggregate.signed_header.as_ref()),
            &new_aggregate.chunks[index],
        )
        .expect("piece encodes")
    }

    #[tokio::test(start_paused = true)]
    async fn publish_pushes_each_chunk_to_two_peers_with_the_header_first() {
        let mut harness = Harness::new(Timing::default());
        let peers = [harness.add_peer(), harness.add_peer(), harness.add_peer()];
        let (new_aggregate, id) = new_aggregate(AGGREGATOR);

        harness
            .service
            .handle_service_message(ServiceMessage::Publish(new_aggregate));

        let mut pushes = [0; TOTAL_PROOF_CHUNKS];

        for peer in &peers {
            let messages = received(peer);
            let pieces = messages
                .iter()
                .filter_map(|message| message.piece.as_ref())
                .collect::<Vec<_>>();

            assert!(messages.iter().all(|message| message.id == id));
            assert!(
                messages.iter().any(|message| message
                    .metadata
                    .is_some_and(|metadata| metadata.have == Bitmap::MAX)),
                "every peer learns that we have every chunk",
            );

            if let Some((first, rest)) = pieces.split_first() {
                assert!(first.signed_header.is_some());
                assert!(rest.iter().all(|piece| piece.signed_header.is_none()));
            }

            for piece in pieces {
                pushes[usize::from(piece.chunk.index)] += 1;
            }
        }

        assert_eq!(pushes, [PUSH_PEERS; TOTAL_PROOF_CHUNKS]);
    }

    #[tokio::test(start_paused = true)]
    async fn reassembles_and_processes_an_aggregate_from_its_chunks() {
        let mut harness = Harness::new(Timing::default());
        let sender = harness.add_peer();
        let original = signed_aggregate(AGGREGATOR, 10_000);
        let new_aggregate = NewAggregate::new(&original).expect("proof splits into chunks");
        let id = aggregate_id(&new_aggregate.signed_header.message);

        for index in 0..TOTAL_PROOF_CHUNKS {
            harness.receive(
                &sender,
                id,
                None,
                Some(piece(&new_aggregate, index, index == 0)),
            );
        }

        let state = harness.state();

        assert_eq!(state.headers_verified, 1);
        assert_eq!(state.processed.len(), 1);
        assert_eq!(*state.processed[0], original);
        assert!(state.reports.is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn rejects_a_chunk_that_does_not_match_the_header() {
        let mut harness = Harness::new(Timing::default());
        let sender = harness.add_peer();
        let (new_aggregate, id) = new_aggregate(AGGREGATOR);

        let mut chunk = new_aggregate.chunks[3].as_ref().clone();
        chunk.index = 4;

        let piece = encode_piece(Some(new_aggregate.signed_header.as_ref()), &chunk)
            .expect("piece encodes");

        harness.receive(&sender, id, None, Some(piece));

        let state = harness.state();

        assert_eq!(state.headers_verified, 0);
        assert_eq!(state.reports, [(sender.peer_id, "waggle_invalid_chunk")]);
    }

    #[tokio::test(start_paused = true)]
    async fn rejected_header_penalizes_its_sender() {
        let mut harness = Harness::new(Timing::default());
        let sender = harness.add_peer();
        let (new_aggregate, id) = new_aggregate(AGGREGATOR);

        harness.state().header_verdict = Some(HeaderVerdict::Rejected);
        harness.receive(&sender, id, None, Some(piece(&new_aggregate, 0, true)));

        assert_eq!(
            harness.state().reports,
            [(sender.peer_id, "waggle_invalid_header")]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn requests_one_announced_chunk_per_peer_with_an_empty_have() {
        let mut harness = Harness::new(Timing::default());
        let announcer = harness.add_peer();
        let (_, id) = new_aggregate(AGGREGATOR);

        harness.receive(
            &announcer,
            id,
            Some(Metadata {
                have: Bitmap::MAX,
                request: 0,
            }),
            None,
        );

        let messages = received(&announcer);

        assert_eq!(messages.len(), 1);

        let metadata = messages[0].metadata.expect("request carries metadata");

        assert_eq!(metadata.have, 0);
        assert_eq!(metadata.request.count_ones(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn request_delay_holds_back_requests() {
        let request_delay = Duration::from_millis(100);

        let mut harness = Harness::new(Timing {
            request_delay,
            ..Timing::default()
        });

        let announcer = harness.add_peer();
        let (_, id) = new_aggregate(AGGREGATOR);
        let have_all = Some(Metadata {
            have: Bitmap::MAX,
            request: 0,
        });

        harness.receive(&announcer, id, have_all, None);

        assert!(received(&announcer).is_empty());

        tokio::time::advance(request_delay).await;
        harness.service.on_wake();

        assert_eq!(received(&announcer).len(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn re_requests_a_timed_out_chunk_from_another_peer() {
        let mut harness = Harness::new(Timing::default());
        let first = harness.add_peer();
        let second = harness.add_peer();
        let (_, id) = new_aggregate(AGGREGATOR);
        let have_one = Some(Metadata {
            have: bit(5),
            request: 0,
        });

        harness.receive(&first, id, have_one, None);

        assert_eq!(
            received(&first)[0]
                .metadata
                .expect("request carries metadata")
                .request,
            bit(5)
        );

        // Still outstanding with the first peer.
        harness.receive(&second, id, have_one, None);

        assert!(received(&second).is_empty());

        tokio::time::advance(REQUEST_TIMEOUT).await;
        harness.service.on_wake();

        assert_eq!(
            received(&second)[0]
                .metadata
                .expect("request carries metadata")
                .request,
            bit(5)
        );
        assert!(received(&first).is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn serves_each_requested_chunk_once() {
        let mut harness = Harness::new(Timing::default());
        let requester = harness.add_peer();
        let (new_aggregate, id) = new_aggregate(AGGREGATOR);

        harness
            .service
            .handle_service_message(ServiceMessage::Publish(new_aggregate));

        let pushed = received(&requester)
            .iter()
            .filter_map(|message| message.piece.as_ref())
            .fold(0, |pushed, piece| {
                pushed | bit(usize::from(piece.chunk.index))
            });

        harness.receive(
            &requester,
            id,
            Some(Metadata {
                have: 0,
                request: Bitmap::MAX,
            }),
            None,
        );

        let served = received(&requester)
            .iter()
            .filter_map(|message| message.piece.as_ref())
            .map(|piece| bit(usize::from(piece.chunk.index)))
            .collect::<Vec<_>>();

        assert_eq!(
            served.iter().fold(pushed, |all, chunk| all | chunk),
            Bitmap::MAX
        );
        assert!(served.iter().all(|chunk| pushed & chunk == 0));
    }

    #[tokio::test(start_paused = true)]
    async fn does_not_announce_to_a_peer_that_holds_every_chunk() {
        let mut harness = Harness::new(Timing::default());
        let source = harness.add_peer();
        let full = harness.add_peer();
        let bystander = harness.add_peer();
        let (new_aggregate, id) = new_aggregate(AGGREGATOR);

        harness.receive(&source, id, None, Some(piece(&new_aggregate, 0, true)));
        harness.receive(
            &full,
            id,
            Some(Metadata {
                have: Bitmap::MAX,
                request: 0,
            }),
            None,
        );

        received(&full);
        received(&bystander);

        harness.receive(&source, id, None, Some(piece(&new_aggregate, 1, false)));
        tokio::time::advance(ANNOUNCE_INTERVAL).await;
        harness.settle();

        assert!(received(&bystander).iter().any(|message| {
            message
                .metadata
                .is_some_and(|metadata| metadata.have == 0b11)
        }),);
        assert!(
            received(&full)
                .iter()
                .filter_map(|message| message.metadata)
                .all(|metadata| metadata.request != 0),
            "only requests go to a peer that holds every chunk",
        );
    }

    #[tokio::test(start_paused = true)]
    async fn announces_to_six_peers_per_round_in_turn() {
        let mut harness = Harness::new(Timing::default());
        let peers = (0..13).map(|_| harness.add_peer()).collect::<Vec<_>>();
        let (new_aggregate, id) = new_aggregate(AGGREGATOR);

        harness.receive(&peers[0], id, None, Some(piece(&new_aggregate, 0, true)));

        let mut told = HashSet::new();

        for expected in [6, 12, 13, 13] {
            for peer in &peers {
                let announcements = received(peer)
                    .iter()
                    .filter_map(|message| message.metadata)
                    .filter(|metadata| metadata.have == 0b1)
                    .count();

                assert!(announcements <= 1, "each peer is told once");

                if announcements == 1 {
                    assert!(told.insert(peer.peer_id), "each peer is told once");
                }
            }

            assert_eq!(told.len(), expected);

            tokio::time::advance(ANNOUNCE_INTERVAL).await;
            harness.settle();
        }
    }

    #[tokio::test(start_paused = true)]
    async fn announces_completion_to_peers_that_sent_chunks_first() {
        let mut harness = Harness::new(Timing::default());
        let peers = (0..13).map(|_| harness.add_peer()).collect::<Vec<_>>();
        let (sources, others) = peers.split_at(7);
        let (new_aggregate, id) = new_aggregate(AGGREGATOR);

        for index in 0..TOTAL_PROOF_CHUNKS {
            let source = &sources[index % sources.len()];
            harness.receive(
                source,
                id,
                None,
                Some(piece(&new_aggregate, index, index == 0)),
            );
        }

        let told_complete = |peers: &[TestPeer]| {
            peers
                .iter()
                .filter(|peer| {
                    received(peer)
                        .iter()
                        .filter_map(|message| message.metadata)
                        .any(|metadata| metadata.have == Bitmap::MAX)
                })
                .count()
        };

        // The round announcing completion goes out right away, to sources only.
        assert_eq!(told_complete(sources), ANNOUNCE_PEERS);
        assert_eq!(told_complete(others), 0);

        tokio::time::advance(ANNOUNCE_INTERVAL).await;
        harness.settle();

        assert_eq!(told_complete(sources), 1);
        assert_eq!(told_complete(others), ANNOUNCE_PEERS - 1);

        tokio::time::advance(ANNOUNCE_INTERVAL).await;
        harness.settle();

        assert_eq!(told_complete(others), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn only_the_aggregator_pushes_without_a_push_phase() {
        for (push_phase, pushes_on) in [(Duration::ZERO, false), (Duration::from_millis(250), true)]
        {
            let mut harness = Harness::new(Timing {
                push_phase,
                ..Timing::default()
            });

            let sender = harness.add_peer();
            let bystander = harness.add_peer();
            let (new_aggregate, id) = new_aggregate(AGGREGATOR);

            harness.receive(&sender, id, None, Some(piece(&new_aggregate, 0, true)));

            let pushed = received(&bystander)
                .iter()
                .any(|message| message.piece.is_some());

            assert_eq!(pushed, pushes_on, "push phase {push_phase:?}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn penalizes_a_peer_that_names_two_aggregates_of_an_aggregator() {
        let mut harness = Harness::new(Timing::default());
        let peer = harness.add_peer();
        let (_, first) = new_aggregate(AGGREGATOR);
        let second = AggregateId {
            header_root: H256::repeat_byte(1),
            ..first
        };

        harness.receive(&peer, first, None, None);
        harness.receive(&peer, second, None, None);

        assert_eq!(
            harness.state().reports,
            [(peer.peer_id, "waggle_second_aggregate_id")]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn penalizes_messages_about_ineligible_aggregators() {
        let mut harness = Harness::new(Timing::default());
        let peer = harness.add_peer();
        let (_, id) = new_aggregate(AGGREGATOR);

        harness.state().ineligible = true;
        harness.receive(&peer, id, None, None);

        assert_eq!(
            harness.state().reports,
            [(peer.peer_id, "waggle_ineligible_aggregator")]
        );
        assert!(harness.service.aggregates.is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn ignores_aggregates_outside_the_tracking_window() {
        let mut harness = Harness::new(Timing::default());
        let peer = harness.add_peer();
        let (_, id) = new_aggregate(AGGREGATOR);

        for slot in [
            SLOT - P::MIN_ATTESTATION_INCLUSION_DELAY_PQ.get() - 1,
            SLOT + 1,
        ] {
            harness.receive(&peer, AggregateId { slot, ..id }, None, None);
        }

        assert!(harness.service.aggregates.is_empty());
        assert!(harness.state().reports.is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn run_publishes_and_stops_when_its_sender_is_dropped() {
        let mut harness = Harness::new(Timing::default());
        let peer = harness.add_peer();
        let (new_aggregate, _) = new_aggregate(AGGREGATOR);

        let Harness {
            service,
            _message_tx: message_tx,
            _topic_tx: topic_tx,
            ..
        } = harness;

        let task = tokio::spawn(service.run());

        message_tx
            .unbounded_send(ServiceMessage::Publish(new_aggregate))
            .expect("service is running");

        drop(message_tx);
        task.await.expect("service does not panic");

        assert!(
            received(&peer)
                .iter()
                .any(|message| message.piece.is_some())
        );
        assert!(
            topic_tx.is_closed(),
            "the topic receiver is dropped, which unsubscribes"
        );
    }

    #[test]
    fn decoding_rejects_pieces_larger_than_the_largest_valid_one() {
        let oversized = snap::raw::Encoder::new()
            .compress_vec(&vec![0; MAX_AGGREGATE_PIECE_SIZE + 1])
            .expect("piece compresses");

        assert!(decode_piece::<P>(&oversized).is_err());
    }

    #[test]
    fn bitmaps_round_trip_through_bit_vectors() {
        for bitmap in [
            0,
            1,
            Bitmap::MAX,
            0x8000_0000_0000_0001,
            0x0123_4567_89ab_cdef,
        ] {
            assert_eq!(from_bit_vector(to_bit_vector(bitmap)), bitmap);
        }
    }
}
