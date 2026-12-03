//! `eth.cl.context`, `eth.cl.object_received` and `eth.cl.object_published` for beacon blocks and
//! execution payload envelopes.
//!
//! A publication's handoff is captured where the network service takes the request and is joined
//! to the gossipsub call by the address of the shared object.

use core::time::Duration;
use std::collections::{HashMap, VecDeque};

use ssz::H256;

use crate::{
    GOSSIP_ID_RULE, INSTRUMENTATION_REVISION, Point, Telemetry,
    value::{Value, hex, message},
};

const RECEIVED: &str = "eth.cl.object_received";
const PUBLISHED: &str = "eth.cl.object_published";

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
        match self {
            Self::Block {
                slot,
                proposer_index,
            } => Value::Map(vec![
                ("kind", "beacon_block".into()),
                ("slot", (*slot).into()),
                ("beacon_block_root", Value::missing("not_exposed")),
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

#[derive(Default)]
pub struct State {
    receipts: HashMap<Vec<u8>, String>,
    receipt_order: VecDeque<(Vec<u8>, u64)>,
    handoffs: VecDeque<(usize, Point, PublicationRole)>,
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
        ObjectKind::Envelope => hook("not_exposed", description),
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
                        "not_exposed",
                        "Validation attempts are not instrumented yet.",
                    ),
                ),
                (
                    "import",
                    hook("not_exposed", "Import is not instrumented yet."),
                ),
                (
                    "payload_available",
                    envelope_stage("Data availability is not instrumented yet."),
                ),
                (
                    "execution_validation",
                    envelope_stage("Execution layer results are not instrumented yet."),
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

        state.receipts.insert(message_id.to_vec(), id.clone());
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
/// failed before the call.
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

    let (invoked, returned_value) = match invoked {
        Some(invoked) => (telemetry.point(invoked), telemetry.point(returned)),
        None => (Value::missing("not_reached"), Value::missing("not_reached")),
    };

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
        ("returned", returned_value),
        ("terminal", telemetry.point(returned)),
        ("outcome", outcome.into()),
        ("reason", reason.into()),
    ];

    let error_type = (outcome == "failed").then_some(reason);

    telemetry.emit(PUBLISHED, returned, data, error_type);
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

    #[test]
    fn receipts_retire_after_the_window_and_count_early_evictions() {
        let mut state = State::default();

        for (index, slot) in [(0_u8, 1), (1, 2)] {
            state.receipts.insert(vec![index], String::new());
            state.receipt_order.push_back((vec![index], slot));
        }

        assert_eq!(state.retire_receipts(64), 0);
        assert_eq!(state.receipts.len(), 2);

        assert_eq!(state.retire_receipts(65), 0);
        assert!(!state.receipts.contains_key(&[0][..]));
        assert!(state.receipts.contains_key(&[1][..]));

        for index in 0..MAX_TRACKED_RECEIPTS {
            let key = index.to_le_bytes().to_vec();
            state.receipts.insert(key.clone(), String::new());
            state.receipt_order.push_back((key, 65));
        }

        assert_eq!(state.retire_receipts(65), 2);
        assert_eq!(state.receipt_order.len(), MAX_TRACKED_RECEIPTS - 1);
    }
}
