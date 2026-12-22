//! `cl-attestation`: publication and receipt of individual PQ attestations, and the effective
//! attestation subnet subscriptions.
//!
//! Records carry the gossip message ID as the receipt identity. The signed root is not computed.

use std::collections::{HashMap, HashSet, VecDeque};

use anyhow::{Result, ensure};
use types::{izar::containers::SingleAttestation, phase0::primitives::ForkDigest};

use crate::{
    GOSSIP_ID_RULE, INSTRUMENTATION_REVISION, Point, Telemetry,
    cl::{PublicationRole, PublishResult},
    value::{Value, hex, message},
};

const RECEIVED: &str = "eth.cl.object_received";
const PUBLICATION: &str = "eth.cl.object_publication";
const SUBSCRIPTION: &str = "eth.cl.attestation_subscription";

const DEDUP_SLOTS: u64 = 4;
const MAX_TRACKED_RECEIPTS: usize = 1 << 14;
const SUMMARY_TIMEOUT_SLOTS: u64 = 2;
const MAX_PENDING_HANDOFFS: usize = 1 << 12;

// (slot, attester index)
type HandoffKey = (u64, u64);

#[derive(Default)]
pub struct State {
    receipts: HashSet<(Vec<u8>, u64)>,
    receipt_order: VecDeque<((Vec<u8>, u64), u64)>,
    handoffs: VecDeque<(HandoffKey, Point, PublicationRole)>,
    // Next `subscription_seq` of each tracked fork digest.
    streams: HashMap<ForkDigest, u64>,
    snapshot_epoch: Option<u64>,
}

/// Parses `--telemetry-attestation-slots`. The result is sorted.
pub fn parse_slots(slots: &str, slots_per_epoch: u64) -> Result<Vec<u64>> {
    let mut positions = slots
        .split(',')
        .map(|item| {
            ensure!(
                !item.is_empty() && item.bytes().all(|byte| byte.is_ascii_digit()),
                "invalid slot position in --telemetry-attestation-slots: {item:?}",
            );

            let position = item.parse::<u64>()?;

            ensure!(
                position < slots_per_epoch,
                "slot position {position} in --telemetry-attestation-slots is outside the \
                 epoch of {slots_per_epoch} slots",
            );

            Ok(position)
        })
        .collect::<Result<Vec<_>>>()?;

    let count = positions.len();

    positions.sort_unstable();
    positions.dedup();

    ensure!(
        positions.len() == count,
        "--telemetry-attestation-slots repeats a slot position",
    );

    Ok(positions)
}

#[expect(
    clippy::too_many_lines,
    reason = "one declaration per hook, mostly descriptions"
)]
pub fn emit_context(telemetry: &Telemetry, chain: Value, client_revision: String) {
    let hook = |status: &'static str, description: &'static str| {
        Value::Map(vec![
            ("status", status.into()),
            ("description", description.into()),
        ])
    };

    let no_operation = || {
        hook(
            "not_applicable",
            "An individual attestation has no import, payload or execution stage.",
        )
    };

    let coverage = Value::Map(vec![
        ("object_kind", "single_attestation".into()),
        (
            "hooks",
            Value::Map(vec![
                (
                    "handoff",
                    hook(
                        "available",
                        "p2p::network::Network::publish_singular_attestation, when a PQ single \
                         attestation from this node's validators or the HTTP API reaches the \
                         network service, before the channel to the libp2p service and SSZ/snappy \
                         encoding. Joined to the publication by slot and attester index.",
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
                         before any validation or aggregator filter. PQ single attestations \
                         only.",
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
                        "Attestation validation follows receipt and is not recorded by this \
                         profile.",
                    ),
                ),
                ("import", no_operation()),
                ("payload_available", no_operation()),
                ("execution_validation", no_operation()),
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
        ("receipt_identity", "gossip_id".into()),
    ]);

    let positions = telemetry
        .attestation_slots
        .iter()
        .copied()
        .map(Value::from)
        .collect();

    let data = vec![
        ("chain", chain),
        ("client_revision", client_revision.into()),
        ("instrumentation_revision", INSTRUMENTATION_REVISION.into()),
        ("protocol", "gossipsub".into()),
        ("protocol_variant", "control".into()),
        ("gossip_id_rule", GOSSIP_ID_RULE.into()),
        (
            "deployment_ref",
            format!("deployment/{}", telemetry.node_id).into(),
        ),
        ("clock", telemetry.clock()),
        ("coverage", Value::Array(vec![coverage])),
        (
            "limits",
            Value::Map(vec![
                ("dedup_slots", DEDUP_SLOTS.into()),
                ("max_tracked_receipts", MAX_TRACKED_RECEIPTS.into()),
                ("summary_timeout_slots", SUMMARY_TIMEOUT_SLOTS.into()),
            ]),
        ),
        (
            "attestation_sampling",
            Value::Map(vec![
                ("slots_per_epoch", telemetry.slots_per_epoch.into()),
                ("slot_positions", Value::Array(positions)),
            ]),
        ),
        (
            "attestation_subscriptions",
            hook(
                "available",
                "eth2_libp2p::Network::subscribe and unsubscribe, after Gossipsub::subscribe or \
                 Gossipsub::unsubscribe reports a change of a beacon_attestation topic. \
                 Snapshots read Gossipsub::topics on the libp2p service task, at the first \
                 change of each fork digest and once per epoch from a one-second timer.",
            ),
        ),
    ];

    let timestamp = telemetry.now();

    telemetry.emit_attestation("eth.cl.context", timestamp, data, None);
}

fn sampled(telemetry: &Telemetry, slot: u64) -> bool {
    let position = slot.checked_rem(telemetry.slots_per_epoch).unwrap_or(slot);
    telemetry.attestation_slots.binary_search(&position).is_ok()
}

// `/eth2/{fork_digest}/{name}/{encoding}`
fn topic_fork_digest(topic: &str) -> Value {
    topic
        .split('/')
        .nth(2)
        .filter(|digest| digest.len() == 8 && hex::decode(digest).is_ok())
        .map_or_else(
            || Value::missing("not_exposed"),
            |digest| format!("0x{digest}").into(),
        )
}

fn object(attestation: &SingleAttestation, topic: &str) -> Value {
    Value::Map(vec![
        ("kind", "single_attestation".into()),
        ("fork_digest", topic_fork_digest(topic)),
        ("slot", attestation.data.slot.into()),
        (
            "committee_index",
            attestation.committee_index.to_string().into(),
        ),
        (
            "attester_index",
            attestation.attester_index.to_string().into(),
        ),
        (
            "beacon_block_root",
            hex(attestation.data.beacon_block_root).into(),
        ),
        ("signed_vote_root", Value::missing("not_exposed")),
    ])
}

/// Records the first delivery of a PQ single attestation on an attestation subnet.
pub fn attestation_received(
    topic: &str,
    message_id: &[u8],
    attestation: &SingleAttestation,
    subnet: u64,
) {
    let Some(telemetry) = crate::cl_attestation() else {
        return;
    };

    if !sampled(telemetry, attestation.data.slot) {
        return;
    }

    let received = telemetry.now();
    let slot = crate::cl::current_slot(telemetry, received);

    let (id, evicted) = {
        let mut state = telemetry.attestation_state();
        let key = (message_id.to_vec(), subnet);

        if state.receipts.contains(&key) {
            return;
        }

        let mut evicted = 0_u64;

        while let Some((oldest, received_slot)) = state.receipt_order.front() {
            let expired = slot.saturating_sub(*received_slot) >= DEDUP_SLOTS;

            if !expired && state.receipt_order.len() < MAX_TRACKED_RECEIPTS {
                break;
            }

            if !expired {
                evicted = evicted.saturating_add(1);
            }

            let oldest = oldest.clone();
            state.receipts.remove(&oldest);
            state.receipt_order.pop_front();
        }

        state.receipts.insert(key.clone());
        state.receipt_order.push_back((key, slot));

        (telemetry.new_id("attestation-receipt"), evicted)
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
        ("object_kind", "single_attestation".into()),
        ("message", message(topic, message_id)),
        ("source", "gossip".into()),
        ("received", telemetry.point(received)),
        ("object", object(attestation, topic)),
        ("attestation_subnet", subnet.into()),
    ];

    telemetry.emit_attestation(RECEIVED, received, data, None);
}

/// Captures the handoff of a PQ single attestation to the network service.
pub fn attestation_handoff(attestation: &SingleAttestation, role: PublicationRole) {
    let Some(telemetry) = crate::cl_attestation() else {
        return;
    };

    if !sampled(telemetry, attestation.data.slot) {
        return;
    }

    let handoff = telemetry.now();
    let mut state = telemetry.attestation_state();

    if state.handoffs.len() >= MAX_PENDING_HANDOFFS {
        state.handoffs.pop_front();
    }

    let key = (attestation.data.slot, attestation.attester_index);
    state.handoffs.push_back((key, handoff, role));
}

/// Records one gossipsub publication of a PQ single attestation. `invoked` is `None` when
/// encoding failed before the call.
pub fn attestation_published(
    topic: &str,
    attestation: &SingleAttestation,
    subnet: u64,
    invoked: Option<Point>,
    result: &PublishResult,
) {
    let Some(telemetry) = crate::cl_attestation() else {
        return;
    };

    if !sampled(telemetry, attestation.data.slot) {
        return;
    }

    let returned = telemetry.now();
    let key = (attestation.data.slot, attestation.attester_index);

    let handoff = {
        let mut state = telemetry.attestation_state();

        state
            .handoffs
            .iter()
            .position(|(pending, _, _)| *pending == key)
            .and_then(|index| state.handoffs.remove(index))
    };

    let (handoff, role) = match handoff {
        Some((_, handoff, role)) => (handoff, Some(role)),
        None => (invoked.unwrap_or(returned), None),
    };

    let (role, origin) = match role {
        Some(PublicationRole::LocalDuty) => (
            "originator",
            Value::Map(vec![
                ("basis", "local_duty".into()),
                (
                    "reference",
                    format!(
                        "attestation-{}-{}",
                        attestation.data.slot, attestation.attester_index,
                    )
                    .into(),
                ),
            ]),
        ),
        Some(PublicationRole::ApiSubmission) => (
            "api_submission",
            Value::Map(vec![("basis", "unknown".into())]),
        ),
        None => ("unknown", Value::Map(vec![("basis", "unknown".into())])),
    };

    let (stage, outcome, reason) = result.classify(invoked.is_some());

    let message = match result {
        PublishResult::Accepted(message_id) => message(topic, message_id),
        _ => Value::missing("not_exposed"),
    };

    let invoked = telemetry.point_or(invoked, "not_reached");

    let result = Value::Map(vec![
        ("outcome", outcome.into()),
        ("stage", stage.into()),
        ("at", telemetry.point(returned)),
        ("reason", reason.into()),
    ]);

    let id = telemetry.new_id("attestation-publication");

    let data = vec![
        ("publication", telemetry.reference(&id)),
        ("object_kind", "single_attestation".into()),
        ("object", object(attestation, topic)),
        ("message", message),
        ("role", role.into()),
        ("origin", origin),
        ("handoff", telemetry.point(handoff)),
        ("invoked", invoked),
        ("result", result),
        ("closed", crate::cl::closed(telemetry, returned, "resolved")),
        ("attestation_subnet", subnet.into()),
    ];

    let error_type = (outcome == "failed").then_some(reason);

    telemetry.emit_attestation(PUBLICATION, returned, data, error_type);
}

/// Records an effective subscription change of one attestation subnet. `current` reads the
/// effective set of the fork digest after the change, for the snapshot that starts a stream.
pub fn attestation_subscription_changed(
    fork_digest: ForkDigest,
    subnet: u64,
    subscribed: bool,
    current: impl FnOnce() -> Vec<u64>,
) {
    let Some(telemetry) = crate::cl_attestation() else {
        return;
    };

    let observed = telemetry.now();
    let mut state = telemetry.attestation_state();

    let Some(seq) = state.streams.get_mut(&fork_digest) else {
        let seq = state.streams.entry(fork_digest).or_default();
        emit_subscription(telemetry, fork_digest, seq, "snapshot", current(), observed);
        return;
    };

    let operation = if subscribed {
        "subscribe"
    } else {
        "unsubscribe"
    };

    emit_subscription(
        telemetry,
        fork_digest,
        seq,
        operation,
        vec![subnet],
        observed,
    );
}

/// Snapshots the effective subscriptions at the first call of each epoch. `current` reads the
/// effective set of every tracked fork digest.
pub fn attestation_subscription_tick(current: impl FnOnce() -> Vec<(ForkDigest, Vec<u64>)>) {
    let Some(telemetry) = crate::cl_attestation() else {
        return;
    };

    let observed = telemetry.now();

    let Some(epoch) = telemetry.schedule.get().and_then(|_| {
        crate::cl::current_slot(telemetry, observed).checked_div(telemetry.slots_per_epoch)
    }) else {
        return;
    };

    let mut state = telemetry.attestation_state();

    if state.snapshot_epoch == Some(epoch) {
        return;
    }

    state.snapshot_epoch = Some(epoch);

    let mut current = current();

    // A fork digest whose topics are gone keeps its stream, with an empty set.
    for digest in state.streams.keys() {
        if current.iter().all(|(tracked, _)| tracked != digest) {
            current.push((*digest, vec![]));
        }
    }

    for (fork_digest, subnets) in current {
        let seq = state.streams.entry(fork_digest).or_default();
        emit_subscription(telemetry, fork_digest, seq, "snapshot", subnets, observed);
    }
}

fn emit_subscription(
    telemetry: &Telemetry,
    fork_digest: ForkDigest,
    seq: &mut u64,
    operation: &'static str,
    mut subnets: Vec<u64>,
    observed: Point,
) {
    subnets.sort_unstable();
    subnets.dedup();

    let data = vec![
        ("fork_digest", hex(fork_digest).into()),
        ("subscription_seq", (*seq).into()),
        ("operation", operation.into()),
        (
            "subnets",
            Value::Array(subnets.into_iter().map(Value::from).collect()),
        ),
        ("observed", telemetry.point(observed)),
    ];

    *seq = seq.saturating_add(1);

    telemetry.emit_attestation(SUBSCRIPTION, observed, data, None);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slot_positions() -> Result<()> {
        assert_eq!(parse_slots("24,4,016,8", 32)?, [4, 8, 16, 24]);
        assert_eq!(parse_slots("0", 8)?, [0]);

        parse_slots("", 32).expect_err("empty");
        parse_slots("4,", 32).expect_err("empty item");
        parse_slots("4,04", 32).expect_err("duplicate");
        parse_slots("32", 32).expect_err("outside the epoch");
        parse_slots("+4", 32).expect_err("sign");
        parse_slots("4, 8", 32).expect_err("whitespace");

        Ok(())
    }
}
