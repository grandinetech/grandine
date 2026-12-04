//! `eth.cl.*` lifecycle events for beacon blocks and execution payload envelopes.
//!
//! A publication's handoff is captured where the network service takes the request and is joined
//! to the gossipsub call by the address of the shared object. Gossip receipts and validation
//! attempts are keyed by gossip message ID; an attempt runs from task spawn to the mutator's
//! handling of its result.

use core::time::Duration;
use std::collections::{HashMap, VecDeque};

use ssz::H256;
use types::{
    combined::{SignedBeaconBlock, SignedExecutionPayloadEnvelope},
    preset::Preset,
    traits::{BeaconBlock as _, ExecutionPayloadEnvelope, SignedBeaconBlock as _},
};

use crate::{
    GOSSIP_ID_RULE, INSTRUMENTATION_REVISION, Point, Telemetry,
    value::{Value, hex, message},
};

const RECEIVED: &str = "eth.cl.object_received";
const PUBLICATION: &str = "eth.cl.object_publication";
const PROCESSED: &str = "eth.cl.object_processed";
const STAGE: &str = "eth.cl.object_stage";

const DEDUP_SLOTS: u64 = 64;
const MAX_TRACKED_RECEIPTS: usize = 4096;
const SUMMARY_TIMEOUT_SLOTS: u64 = 2;
const MAX_PENDING_HANDOFFS: usize = 64;

#[derive(Clone, Copy)]
pub enum ObjectKind {
    Block,
    Envelope,
}

impl ObjectKind {
    const fn name(self) -> &'static str {
        match self {
            Self::Block => "beacon_block",
            Self::Envelope => "execution_payload_envelope",
        }
    }
}

/// Identity of a decoded object. Roots the publication path does not hold are not computed.
pub enum ClObject {
    Block {
        slot: u64,
        proposer_index: u64,
    },
    Envelope {
        slot: u64,
        beacon_block_root: H256,
        builder_index: u64,
        execution_block_hash: H256,
    },
}

impl ClObject {
    const fn kind(&self) -> ObjectKind {
        match self {
            Self::Block { .. } => ObjectKind::Block,
            Self::Envelope { .. } => ObjectKind::Envelope,
        }
    }

    const fn slot(&self) -> u64 {
        match self {
            Self::Block { slot, .. } | Self::Envelope { slot, .. } => *slot,
        }
    }

    fn value(&self) -> Value {
        self.value_with_root(None)
    }

    fn value_with_root(&self, block_root: Option<H256>) -> Value {
        match self {
            Self::Block {
                slot,
                proposer_index,
            } => Value::Map(vec![
                ("kind", "beacon_block".into()),
                ("slot", (*slot).into()),
                (
                    "beacon_block_root",
                    block_root
                        .map_or_else(|| Value::missing("not_exposed"), |root| hex(root).into()),
                ),
                ("proposer_index", (*proposer_index).into()),
            ]),
            Self::Envelope {
                slot,
                beacon_block_root,
                builder_index,
                execution_block_hash,
            } => Value::Map(vec![
                ("kind", "execution_payload_envelope".into()),
                ("slot", (*slot).into()),
                ("beacon_block_root", hex(beacon_block_root).into()),
                ("builder_index", builder_index.to_string().into()),
                ("execution_block_hash", hex(execution_block_hash).into()),
                ("signed_envelope_root", Value::missing("not_exposed")),
            ]),
        }
    }
}

impl<P: Preset> From<&SignedBeaconBlock<P>> for ClObject {
    fn from(block: &SignedBeaconBlock<P>) -> Self {
        Self::Block {
            slot: block.message().slot(),
            proposer_index: block.message().proposer_index(),
        }
    }
}

impl<P: Preset> From<&SignedExecutionPayloadEnvelope<P>> for ClObject {
    fn from(envelope: &SignedExecutionPayloadEnvelope<P>) -> Self {
        Self::from(envelope.message())
    }
}

impl<P: Preset> From<&dyn ExecutionPayloadEnvelope<P>> for ClObject {
    fn from(envelope: &dyn ExecutionPayloadEnvelope<P>) -> Self {
        Self::Envelope {
            slot: envelope.slot(),
            beacon_block_root: envelope.block_root(),
            builder_index: envelope.builder_index(),
            execution_block_hash: envelope.block_hash(),
        }
    }
}

/// The work that owns a native stage result.
pub enum StageSource {
    /// A gossip delivery, by message ID.
    Gossip(Vec<u8>),
    /// A network or API path without receipts.
    Remote,
    /// Produced by this node.
    Local,
    /// Loaded from storage. Its original timing is unknown, so no result is emitted.
    Replay,
}

/// The logical `engine_newPayload` result, before it is mapped to a fork-choice status.
#[derive(Clone, Copy)]
pub enum ExecutionResult {
    Valid,
    Invalid,
    InvalidBlockHash,
    Syncing,
    Accepted,
    RpcError,
    Timeout,
}

/// How the mutator disposed of a validation attempt's result.
#[derive(Clone, Copy)]
pub enum Disposition {
    Accepted,
    Ignored {
        duplicate: bool,
    },
    Deferred {
        unknown_parent: bool,
    },
    /// Not deferred because the delay queue was full.
    Dropped,
    Rejected,
}

#[derive(Clone, Copy)]
pub enum PublicationRole {
    /// Produced by this node's validators.
    LocalDuty,
    /// Submitted through the HTTP API by a caller of unknown provenance.
    ApiSubmission,
}

pub enum PublishResult<'id> {
    Accepted(&'id [u8]),
    Duplicate,
    NoPeers,
    QueueFull,
    EncodeError,
    Other,
}

struct Receipt {
    id: String,
    kind: ObjectKind,
    topic: String,
    attempt: Option<String>,
}

// References of a stage result to the gossip message, receipt and attempt that own it.
struct Refs {
    message: Result<(String, Vec<u8>), &'static str>,
    receipt: Result<String, &'static str>,
    attempt: Result<String, &'static str>,
}

struct PendingExecution {
    object: ClObject,
    refs: Refs,
    // Slot of the request.
    slot: u64,
}

struct Attempt {
    id: String,
    receipt: String,
    kind: ObjectKind,
    topic: String,
    object: ClObject,
    block_root: Option<H256>,
    admitted: Point,
    started: Option<Point>,
    finished: Option<Point>,
}

#[derive(Default)]
pub struct State {
    receipts: HashMap<Vec<u8>, Receipt>,
    receipt_order: VecDeque<(Vec<u8>, u64)>,
    attempts: HashMap<Vec<u8>, Attempt>,
    handoffs: VecDeque<(usize, Point, PublicationRole)>,
    executions: HashMap<(H256, H256), PendingExecution>,
    available: VecDeque<(H256, H256, u64)>,
}

impl State {
    // Retires receipts older than the deduplication window or beyond the cap.
    fn retire_receipts(&mut self, slot: u64) -> u64 {
        let mut evicted = 0;

        while let Some((message_id, received_slot)) = self.receipt_order.front() {
            let expired = slot.saturating_sub(*received_slot) >= DEDUP_SLOTS;

            if !expired && self.receipt_order.len() < MAX_TRACKED_RECEIPTS {
                break;
            }

            if !expired {
                evicted += 1;
            }

            self.receipts.remove(message_id);
            self.receipt_order.pop_front();
        }

        evicted
    }

    fn refs(&self, source: &StageSource) -> Option<Refs> {
        let refs = match source {
            StageSource::Gossip(message_id) => match self.receipts.get(message_id) {
                Some(receipt) => Refs {
                    message: Ok((receipt.topic.clone(), message_id.clone())),
                    receipt: Ok(receipt.id.clone()),
                    attempt: receipt.attempt.clone().ok_or("not_exposed"),
                },
                None => Refs {
                    message: Err("not_exposed"),
                    receipt: Err("not_exposed"),
                    attempt: Err("not_exposed"),
                },
            },
            StageSource::Remote => Refs {
                message: Err("not_applicable"),
                receipt: Err("not_exposed"),
                attempt: Err("not_exposed"),
            },
            StageSource::Local => Refs {
                message: Err("not_applicable"),
                receipt: Err("not_applicable"),
                attempt: Err("not_applicable"),
            },
            StageSource::Replay => return None,
        };

        Some(refs)
    }

    // Retires pending newPayload correlations older than the deduplication window or beyond the
    // cap shared with receipts.
    fn retire_executions(&mut self, slot: u64) -> u64 {
        self.executions
            .retain(|_, pending| slot.saturating_sub(pending.slot) < DEDUP_SLOTS);

        let mut evicted = 0;

        while self.executions.len() >= MAX_TRACKED_RECEIPTS {
            let oldest = self
                .executions
                .iter()
                .min_by_key(|(_, pending)| pending.slot)
                .map(|(key, _)| *key);

            let Some(oldest) = oldest else {
                break;
            };

            self.executions.remove(&oldest);
            evicted += 1;
        }

        evicted
    }

    // Returns whether availability of this envelope was already reported.
    fn note_available(&mut self, root: H256, hash: H256, now: u64) -> bool {
        while let Some((_, _, available_slot)) = self.available.front() {
            if now.saturating_sub(*available_slot) < DEDUP_SLOTS
                && self.available.len() < MAX_TRACKED_RECEIPTS
            {
                break;
            }

            self.available.pop_front();
        }

        if self
            .available
            .iter()
            .any(|(known_root, known_hash, _)| *known_root == root && *known_hash == hash)
        {
            return true;
        }

        self.available.push_back((root, hash, now));

        false
    }

    // Removes attempts submitted at least `timeout_ns` before `now_mono_ns`.
    fn take_expired(&mut self, now_mono_ns: u128, timeout_ns: u128) -> Vec<(Vec<u8>, Attempt)> {
        let expired = self
            .attempts
            .iter()
            .filter(|(_, attempt)| {
                now_mono_ns.saturating_sub(attempt.admitted.mono_ns) >= timeout_ns
            })
            .map(|(message_id, _)| message_id.clone())
            .collect::<Vec<_>>();

        expired
            .into_iter()
            .filter_map(|message_id| {
                let attempt = self.attempts.remove(&message_id)?;
                Some((message_id, attempt))
            })
            .collect()
    }
}

pub fn emit_context(
    telemetry: &Telemetry,
    genesis_validators_root: H256,
    genesis_time: u64,
    slot_duration: Duration,
    client_commit: &str,
) {
    let commit = if client_commit.is_empty() {
        "unknown"
    } else {
        client_commit
    };

    let data = vec![
        (
            "chain",
            Value::Map(vec![
                (
                    "genesis_validators_root",
                    hex(genesis_validators_root).into(),
                ),
                ("genesis_time_unix_seconds", genesis_time.into()),
                (
                    "slot_duration_ns",
                    slot_duration.as_nanos().to_string().into(),
                ),
            ]),
        ),
        ("client_revision", format!("grandine@{commit}").into()),
        ("instrumentation_revision", INSTRUMENTATION_REVISION.into()),
        ("protocol", "gossipsub".into()),
        ("protocol_variant", "control".into()),
        ("gossip_id_rule", GOSSIP_ID_RULE.into()),
        (
            "deployment_ref",
            format!("deployment/{}", telemetry.node_id).into(),
        ),
        (
            "clock",
            Value::Map(vec![
                ("source_process_id", telemetry.process_id.as_str().into()),
                ("wall_resolution_ns", "1".into()),
                ("monotonic_resolution_ns", "1".into()),
                (
                    "monotonic_origin",
                    "std::time::Instant captured by pq_telemetry::init".into(),
                ),
            ]),
        ),
        (
            "coverage",
            Value::Array(vec![
                coverage(ObjectKind::Block),
                coverage(ObjectKind::Envelope),
            ]),
        ),
        (
            "limits",
            Value::Map(vec![
                ("dedup_slots", DEDUP_SLOTS.into()),
                ("max_tracked_receipts", MAX_TRACKED_RECEIPTS.into()),
                ("summary_timeout_slots", SUMMARY_TIMEOUT_SLOTS.into()),
            ]),
        ),
    ];

    let timestamp = telemetry.now();

    telemetry.emit("eth.cl.context", timestamp, data, None);
}

fn coverage(kind: ObjectKind) -> Value {
    let hook = |status: &'static str, description: &'static str| {
        Value::Map(vec![
            ("status", status.into()),
            ("description", description.into()),
        ])
    };

    let envelope_stage = |description| match kind {
        ObjectKind::Block => hook(
            "not_applicable",
            "Envelope-only stage: blocks carry no execution payload after Gloas.",
        ),
        ObjectKind::Envelope => hook("available", description),
    };

    let import = match kind {
        ObjectKind::Block => {
            "fork_choice_control::Mutator::accept_block, after Store::apply_block and the store \
             snapshot update that makes the block visible to other components, before events and \
             retries of delayed objects; an apply_block error is reported as error. All sources \
             except blocks loaded from storage at startup and back-synced blocks, which are \
             stored without a fork choice import."
        }
        ObjectKind::Envelope => {
            "fork_choice_control::Mutator::accept_execution_payload_envelope, after \
             Store::apply_execution_payload_envelope and the store snapshot update, before \
             forkchoiceUpdated and retries of delayed objects. All sources."
        }
    };

    Value::Map(vec![
        ("object_kind", kind.name().into()),
        (
            "hooks",
            Value::Map(vec![
                (
                    "handoff",
                    hook(
                        "available",
                        "p2p::network::Network::publish_beacon_block and \
                         publish_execution_payload_envelope, when a request from this node's \
                         validators or the HTTP API reaches the network service, before the \
                         channel to the libp2p service and SSZ/snappy encoding.",
                    ),
                ),
                (
                    "network_result",
                    hook(
                        "available",
                        "eth2_libp2p::Network::publish_with_digest: invoked immediately before \
                         Gossipsub::publish and returned when that synchronous call returns; \
                         its Ok value is the message ID.",
                    ),
                ),
                (
                    "receipt",
                    hook(
                        "available",
                        "p2p::network::Network::handle_pubsub_message, after gossipsub snappy \
                         decompression and deduplication and SSZ decoding in eth2_libp2p, \
                         before the object is queued for validation.",
                    ),
                ),
                (
                    "decode",
                    hook(
                        "not_exposed",
                        "SSZ decoding runs in eth2_libp2p before the receipt hook and is not \
                         timed.",
                    ),
                ),
                (
                    "validation",
                    hook(
                        "available",
                        "fork_choice_control: submitted when the controller spawns BlockTask or \
                         ExecutionPayloadEnvelopeTask for a gossip object, or the mutator \
                         retries a deferred one; spawning always enqueues, so admission is \
                         accepted at the same point. Validation around \
                         BlockProcessor::validate_block (state transition and data \
                         availability policy) or Store::validate_execution_payload_envelope in \
                         that task; closed when the mutator handles the result. An attempt open \
                         after two slots closes at the next hook call as pending, or unknown \
                         with its finish hidden if validation had finished. Only gossip \
                         deliveries are tracked.",
                    ),
                ),
                ("import", hook("available", import)),
                (
                    "payload_available",
                    envelope_stage(
                        "fork_choice_store::Store::validate_execution_payload_envelope_with_state, \
                         after the custody data column check and every CL check of the envelope \
                         (state, signature, block hash) pass, just before engine_newPayload is \
                         requested; the interval includes signature verification. Runs on every \
                         validation attempt, including the retry after the last column arrives; \
                         the first success per envelope is reported. Not gated by the execution \
                         layer. Missing data never fails: the envelope waits, and one pruned while \
                         waiting has no result. No result outside the data availability window or \
                         for envelopes loaded from storage.",
                    ),
                ),
                (
                    "execution_validation",
                    envelope_stage(
                        "eth1_api::ExecutionService, when engine_newPayload returns, before the \
                         status is passed to fork choice. Requests are issued during envelope \
                         validation and joined to the envelope by beacon block root; transport \
                         errors are rpc_error. Every request yields a result.",
                    ),
                ),
            ]),
        ),
        ("receipt_after_decompression", "yes".into()),
        ("receipt_after_deduplication", "yes".into()),
        ("receipt_after_validation_queue", "no".into()),
        ("receive_sources", Value::Array(vec!["gossip".into()])),
        (
            "publication_roles",
            Value::Array(vec![
                "originator".into(),
                "api_submission".into(),
                "unknown".into(),
            ]),
        ),
    ])
}

/// Records the first delivery of a gossip message carrying a block or envelope.
pub fn object_received(kind: ObjectKind, topic: &str, message_id: &[u8]) {
    let Some(telemetry) = crate::cl() else {
        return;
    };

    let received = telemetry.now();
    let slot = current_slot(telemetry, received);

    let (id, evicted) = {
        let mut state = telemetry.cl_state();

        if state.receipts.contains_key(message_id) {
            return;
        }

        let evicted = state.retire_receipts(slot);
        let id = telemetry.new_id("receipt");

        state.receipts.insert(
            message_id.to_vec(),
            Receipt {
                id: id.clone(),
                kind,
                topic: topic.to_owned(),
                attempt: None,
            },
        );
        state.receipt_order.push_back((message_id.to_vec(), slot));

        (id, evicted)
    };

    if evicted > 0 {
        telemetry
            .exporter
            .health
            .summary_evictions
            .with_label_values(&[RECEIVED])
            .inc_by(evicted);
    }

    let data = vec![
        ("receipt", telemetry.reference(&id)),
        ("object_kind", kind.name().into()),
        ("message", message(topic, message_id)),
        ("source", "gossip".into()),
        ("received", telemetry.point(received)),
    ];

    telemetry.emit(RECEIVED, received, data, None);
}

/// Captures the handoff of `object` to the network service. `key` identifies the shared object
/// until [`object_published`] sees it.
pub fn object_handoff(key: usize, role: PublicationRole) {
    let Some(telemetry) = crate::cl() else {
        return;
    };

    let handoff = telemetry.now();
    let mut state = telemetry.cl_state();

    if state.handoffs.len() >= MAX_PENDING_HANDOFFS {
        state.handoffs.pop_front();
    }

    state.handoffs.push_back((key, handoff, role));
}

/// Records one gossipsub publication of a block or envelope. `invoked` is `None` when encoding
/// failed before the call. The call is synchronous, so the record closes when it returns.
pub fn object_published(
    key: usize,
    topic: &str,
    object: &ClObject,
    invoked: Option<Point>,
    result: &PublishResult,
) {
    let Some(telemetry) = crate::cl() else {
        return;
    };

    let returned = telemetry.now();

    let handoff = {
        let mut state = telemetry.cl_state();

        state
            .handoffs
            .iter()
            .position(|(pending, _, _)| *pending == key)
            .and_then(|index| state.handoffs.remove(index))
    };

    // A publication that did not pass through the network service handlers has no earlier
    // handoff than the call itself.
    let (handoff, role) = match handoff {
        Some((_, handoff, role)) => (handoff, Some(role)),
        None => (invoked.unwrap_or(returned), None),
    };

    let (role, origin) = match role {
        Some(PublicationRole::LocalDuty) => (
            "originator",
            Value::Map(vec![
                ("basis", "local_duty".into()),
                ("reference", format!("proposal-{}", object.slot()).into()),
            ]),
        ),
        Some(PublicationRole::ApiSubmission) => (
            "api_submission",
            Value::Map(vec![("basis", "unknown".into())]),
        ),
        None => ("unknown", Value::Map(vec![("basis", "unknown".into())])),
    };

    let (outcome, reason) = match result {
        PublishResult::Accepted(_) => ("accepted", "none"),
        PublishResult::Duplicate => ("duplicate_suppressed", "duplicate"),
        PublishResult::NoPeers => ("failed", "no_peers"),
        PublishResult::QueueFull => ("failed", "queue_full"),
        PublishResult::EncodeError => ("failed", "encode_error"),
        PublishResult::Other => ("failed", "other"),
    };

    let message = match result {
        PublishResult::Accepted(message_id) => message(topic, message_id),
        _ => Value::missing("not_exposed"),
    };

    // Encoding runs before the call, so its failure is local.
    let (invoked, stage) = match invoked {
        Some(invoked) => (telemetry.point(invoked), "network"),
        None => (Value::missing("not_reached"), "local"),
    };

    let result = Value::Map(vec![
        ("outcome", outcome.into()),
        ("stage", stage.into()),
        ("at", telemetry.point(returned)),
        ("reason", reason.into()),
    ]);

    let id = telemetry.new_id("publication");

    let data = vec![
        ("publication", telemetry.reference(&id)),
        ("object_kind", object.kind().name().into()),
        ("object", object.value()),
        ("message", message),
        ("role", role.into()),
        ("origin", origin),
        ("handoff", telemetry.point(handoff)),
        ("invoked", invoked),
        ("result", result),
        ("closed", closed(telemetry, returned, "resolved")),
    ];

    let error_type = (outcome == "failed").then_some(reason);

    telemetry.emit(PUBLICATION, returned, data, error_type);
}

/// Opens a validation attempt when a gossip block or envelope is submitted to its task, including
/// retries of a deferred object.
pub fn object_admitted(message_id: &[u8], object: ClObject) {
    let Some(telemetry) = crate::cl() else {
        return;
    };

    let admitted = telemetry.now();
    let mut expired = expire_attempts(telemetry, admitted);

    {
        let mut state = telemetry.cl_state();

        // Attempts without a tracked receipt cannot be joined to one.
        let Some(receipt) = state.receipts.get_mut(message_id) else {
            drop(state);
            emit_expired(telemetry, expired);
            return;
        };

        let id = telemetry.new_id("attempt");

        receipt.attempt = Some(id.clone());

        let attempt = Attempt {
            id,
            receipt: receipt.id.clone(),
            kind: receipt.kind,
            topic: receipt.topic.clone(),
            object,
            block_root: None,
            admitted,
            started: None,
            finished: None,
        };

        let full = state.attempts.len() >= MAX_TRACKED_RECEIPTS;

        // A retry replacing an attempt that is still open interrupts its observation.
        if let Some(previous) = state.attempts.insert(message_id.to_vec(), attempt) {
            expired.push((message_id.to_vec(), previous, "interrupted"));
        } else if full {
            let oldest = state
                .attempts
                .iter()
                .min_by_key(|(_, attempt)| attempt.admitted.mono_ns)
                .map(|(message_id, _)| message_id.clone());

            if let Some(oldest) = oldest {
                state.attempts.remove(&oldest);

                telemetry
                    .exporter
                    .health
                    .summary_evictions
                    .with_label_values(&[PROCESSED])
                    .inc();
            }
        }
    }

    emit_expired(telemetry, expired);
}

/// Records the validation call of an open attempt. `started` is taken just before it.
pub fn object_validated(message_id: &[u8], started: Option<Point>, block_root: Option<H256>) {
    let Some(telemetry) = crate::cl() else {
        return;
    };

    let finished = telemetry.now();

    if let Some(attempt) = telemetry.cl_state().attempts.get_mut(message_id) {
        attempt.started = started;
        attempt.finished = Some(finished);
        attempt.block_root = block_root;
    }
}

/// Closes an open attempt when the mutator handles its result.
pub fn object_processed(message_id: &[u8], disposition: Disposition) {
    let Some(telemetry) = crate::cl() else {
        return;
    };

    let terminal = telemetry.now();
    let expired = expire_attempts(telemetry, terminal);
    let attempt = telemetry.cl_state().attempts.remove(message_id);

    emit_expired(telemetry, expired);

    let Some(attempt) = attempt else {
        return;
    };

    let (outcome, reason) = match disposition {
        Disposition::Accepted => ("accepted", "none"),
        Disposition::Ignored { duplicate: true } => ("ignored", "duplicate"),
        Disposition::Ignored { duplicate: false } => ("ignored", "other"),
        Disposition::Deferred {
            unknown_parent: true,
        } => ("deferred", "unknown_parent"),
        Disposition::Deferred {
            unknown_parent: false,
        } => ("deferred", "other"),
        Disposition::Dropped => ("dropped", "queue_full"),
        Disposition::Rejected => ("rejected", "invalid"),
    };

    emit_processed(
        telemetry,
        message_id,
        attempt,
        (terminal, "resolved"),
        outcome,
        reason,
    );
}

fn closed(telemetry: &Telemetry, at: Point, cause: &'static str) -> Value {
    Value::Map(vec![("at", telemetry.point(at)), ("cause", cause.into())])
}

fn summary_timeout_ns(telemetry: &Telemetry) -> Option<u128> {
    let (_, slot_ns) = telemetry.schedule.get()?;
    Some(slot_ns.saturating_mul(u128::from(SUMMARY_TIMEOUT_SLOTS)))
}

fn expire_attempts(telemetry: &Telemetry, now: Point) -> Vec<(Vec<u8>, Attempt, &'static str)> {
    let Some(timeout_ns) = summary_timeout_ns(telemetry) else {
        return vec![];
    };

    telemetry
        .cl_state()
        .take_expired(now.mono_ns, timeout_ns)
        .into_iter()
        .map(|(message_id, attempt)| (message_id, attempt, "expired"))
        .collect()
}

// Closes attempts whose result was not handled in time, at the sweep that notices them. An
// attempt that finished validation has a fixed but unobserved disposition.
fn emit_expired(telemetry: &Telemetry, expired: Vec<(Vec<u8>, Attempt, &'static str)>) {
    let now = telemetry.now();

    for (message_id, mut attempt, cause) in expired {
        let outcome = if attempt.finished.take().is_some() {
            "unknown"
        } else {
            "pending"
        };

        emit_processed(
            telemetry,
            &message_id,
            attempt,
            (now, cause),
            outcome,
            "none",
        );
    }
}

fn emit_processed(
    telemetry: &Telemetry,
    message_id: &[u8],
    attempt: Attempt,
    (closed_at, cause): (Point, &'static str),
    outcome: &'static str,
    reason: &'static str,
) {
    // An open attempt whose validation finished has its finish hidden by `emit_expired`.
    let finished_missing = if outcome == "unknown" {
        "not_exposed"
    } else {
        "not_reached"
    };

    // Spawning the task always enqueues it.
    let submitted = telemetry.point(attempt.admitted);
    let admission = Value::Map(vec![
        ("outcome", "accepted".into()),
        ("at", telemetry.point(attempt.admitted)),
    ]);

    let data = vec![
        ("attempt", telemetry.reference(&attempt.id)),
        ("receipt", telemetry.reference(&attempt.receipt)),
        ("object_kind", attempt.kind.name().into()),
        ("object", attempt.object.value_with_root(attempt.block_root)),
        ("message", message(&attempt.topic, message_id)),
        ("submitted", submitted),
        ("admission", admission),
        ("decode_started", Value::missing("not_exposed")),
        ("decode_finished", Value::missing("not_exposed")),
        (
            "validation_started",
            telemetry.point_or(attempt.started, "not_reached"),
        ),
        (
            "validation_finished",
            telemetry.point_or(attempt.finished, finished_missing),
        ),
        ("outcome", outcome.into()),
        ("reason", reason.into()),
        ("closed", closed(telemetry, closed_at, cause)),
    ];

    let error_type = matches!(outcome, "rejected" | "dropped").then_some(reason);

    telemetry.emit(PROCESSED, closed_at, data, error_type);
}

/// Records the result of importing a block or envelope into the fork choice store.
pub fn object_imported(
    object: ClObject,
    block_root: Option<H256>,
    source: &StageSource,
    imported: bool,
) {
    let Some(telemetry) = crate::cl() else {
        return;
    };

    let observed = telemetry.now();

    let Some(refs) = telemetry.cl_state().refs(source) else {
        return;
    };

    let (outcome, reason) = if imported {
        ("success", "none")
    } else {
        ("error", "other")
    };

    emit_stage(
        telemetry,
        (&object, block_root),
        refs,
        "import",
        observed,
        (outcome, reason),
    );
}

/// Records that an envelope's required data columns are available.
pub fn object_data_available(object: ClObject, source: &StageSource) {
    let Some(telemetry) = crate::cl() else {
        return;
    };

    let ClObject::Envelope {
        beacon_block_root,
        execution_block_hash,
        ..
    } = object
    else {
        return;
    };

    let observed = telemetry.now();
    let now = current_slot(telemetry, observed);

    let refs = {
        let mut state = telemetry.cl_state();

        if state.note_available(beacon_block_root, execution_block_hash, now) {
            return;
        }

        state.refs(source)
    };

    let Some(refs) = refs else {
        return;
    };

    emit_stage(
        telemetry,
        (&object, None),
        refs,
        "data_availability",
        observed,
        ("success", "none"),
    );
}

/// Remembers an envelope whose payload is being sent to the execution layer, so that
/// [`object_execution_result`] can identify it.
pub fn object_execution_requested(object: ClObject, source: &StageSource) {
    let Some(telemetry) = crate::cl() else {
        return;
    };

    let ClObject::Envelope {
        beacon_block_root,
        execution_block_hash,
        ..
    } = object
    else {
        return;
    };

    let slot = current_slot(telemetry, telemetry.now());

    let evicted = {
        let mut state = telemetry.cl_state();

        let Some(refs) = state.refs(source) else {
            return;
        };

        let evicted = state.retire_executions(slot);

        state.executions.insert(
            (beacon_block_root, execution_block_hash),
            PendingExecution { object, refs, slot },
        );

        evicted
    };

    if evicted > 0 {
        telemetry
            .exporter
            .health
            .summary_evictions
            .with_label_values(&[STAGE])
            .inc_by(evicted);
    }
}

/// Records the `engine_newPayload` result for a payload sent by [`object_execution_requested`].
/// Payloads of blocks and of untracked envelopes are ignored.
pub fn object_execution_result(
    beacon_block_root: H256,
    execution_block_hash: H256,
    result: ExecutionResult,
) {
    let Some(telemetry) = crate::cl() else {
        return;
    };

    let observed = telemetry.now();

    let Some(PendingExecution { object, refs, .. }) = telemetry
        .cl_state()
        .executions
        .remove(&(beacon_block_root, execution_block_hash))
    else {
        return;
    };

    let outcome = match result {
        ExecutionResult::Valid => ("valid", "none"),
        ExecutionResult::Invalid => ("invalid", "invalid_object"),
        ExecutionResult::InvalidBlockHash => ("invalid", "invalid_block_hash"),
        ExecutionResult::Syncing => ("syncing", "none"),
        ExecutionResult::Accepted => ("accepted", "none"),
        ExecutionResult::RpcError => ("error", "rpc_error"),
        ExecutionResult::Timeout => ("error", "timeout"),
    };

    emit_stage(
        telemetry,
        (&object, None),
        refs,
        "execution",
        observed,
        outcome,
    );
}

fn emit_stage(
    telemetry: &Telemetry,
    (object, block_root): (&ClObject, Option<H256>),
    refs: Refs,
    stage: &'static str,
    observed: Point,
    (outcome, reason): (&'static str, &'static str),
) {
    let Refs {
        message: message_ref,
        receipt,
        attempt,
    } = refs;

    let reference = |link: Result<String, &'static str>| match link {
        Ok(id) => telemetry.reference(&id),
        Err(missing) => Value::missing(missing),
    };

    let data = vec![
        ("stage_id", telemetry.reference(&telemetry.new_id("stage"))),
        ("object_kind", object.kind().name().into()),
        ("object", object.value_with_root(block_root)),
        (
            "message",
            match message_ref {
                Ok((topic, message_id)) => message(&topic, &message_id),
                Err(missing) => Value::missing(missing),
            },
        ),
        ("related_receipt", reference(receipt)),
        ("related_attempt", reference(attempt)),
        ("stage", stage.into()),
        ("observed", telemetry.point(observed)),
        ("outcome", outcome.into()),
        ("reason", reason.into()),
    ];

    let error_type = matches!(outcome, "invalid" | "error").then_some(reason);

    telemetry.emit(STAGE, observed, data, error_type);
}

fn current_slot(telemetry: &Telemetry, point: Point) -> u64 {
    telemetry
        .schedule
        .get()
        .and_then(|(genesis_ns, slot_ns)| {
            let slot = point.unix_ns.saturating_sub(*genesis_ns) / (*slot_ns).max(1);
            u64::try_from(slot).ok()
        })
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn receipt() -> Receipt {
        Receipt {
            id: String::new(),
            kind: ObjectKind::Block,
            topic: String::new(),
            attempt: None,
        }
    }

    #[test]
    fn receipts_retire_after_the_window_and_count_early_evictions() {
        let mut state = State::default();

        for (index, slot) in [(0_u8, 1), (1, 2)] {
            state.receipts.insert(vec![index], receipt());
            state.receipt_order.push_back((vec![index], slot));
        }

        assert_eq!(state.retire_receipts(64), 0);
        assert_eq!(state.receipts.len(), 2);

        assert_eq!(state.retire_receipts(65), 0);
        assert!(!state.receipts.contains_key(&[0][..]));
        assert!(state.receipts.contains_key(&[1][..]));

        for index in 0..MAX_TRACKED_RECEIPTS {
            let key = index.to_le_bytes().to_vec();
            state.receipts.insert(key.clone(), receipt());
            state.receipt_order.push_back((key, 65));
        }

        assert_eq!(state.retire_receipts(65), 2);
        assert_eq!(state.receipt_order.len(), MAX_TRACKED_RECEIPTS - 1);
    }
}
