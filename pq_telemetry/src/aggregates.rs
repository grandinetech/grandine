//! `pq.aggregate_received`, `pq.aggregate_receive_incomplete`, `pq.aggregate_processed` and
//! `pq.aggregate_publication`.
//!
//! An attempt is keyed by gossip message ID, or by SSZ `AggregateId` over Waggle, from receipt to
//! verdict. The pool sees only the
//! attestation, so its result is joined back by data root and aggregation bits. Aggregators can
//! publish identical aggregates, so attempts with the same content take pool results in order.

use core::time::Duration;
use std::collections::{HashMap, VecDeque};

use ssz::{BYTES_PER_LENGTH_OFFSET, H256, SszHash as _, SszWrite as _};
use types::{
    pq::containers::{AggregateHeader, AggregateId, Attestation, SignedAggregateAndProof},
    preset::Preset,
};
use xmss::SIGNATURE_SIZE;

use crate::{
    Point, Telemetry, duties,
    value::{Value, aggregate_message, hex, waggle_message},
};

const OFFSET: usize = BYTES_PER_LENGTH_OFFSET.get();
const MAX_ATTEMPTS: usize = 8192;
const MAX_ATTEMPT_AGE: Duration = Duration::from_secs(120);
const MAX_EXPORTED_BITS: usize = 2048;
const PROCESSED: &str = "pq.aggregate_processed";
const PUBLICATION: &str = "pq.aggregate_publication";
const RECEIVED: &str = "pq.aggregate_received";

#[derive(Clone, Copy)]
pub enum Verdict {
    Accept,
    Ignore,
    Reject,
}

#[derive(Clone, Copy)]
pub enum PoolOutcome {
    Inserted,
    AlreadyAvailable,
    Error,
}

#[derive(Clone, Copy)]
pub enum PublishFailure {
    Duplicate,
    NoPeers,
    QueueFull,
    Other,
}

type ContentKey = (H256, Vec<u8>);

#[derive(Default)]
pub struct State {
    attempts: HashMap<Vec<u8>, Attempt>,
    order: VecDeque<(Vec<u8>, u128)>,
    by_content: HashMap<ContentKey, VecDeque<Vec<u8>>>,
}

struct Attempt {
    id: String,
    message: Value,
    received_mono_ns: u128,
    metadata: Metadata,
    queued: Option<Point>,
    started: Option<Point>,
    verdict: Option<(Verdict, Point)>,
    proof_verify_ns: Option<u64>,
    pool_pending: bool,
    pool: Option<(PoolOutcome, Point)>,
}

impl Attempt {
    const fn is_complete(&self) -> bool {
        self.verdict.is_some() && (!self.pool_pending || self.pool.is_some())
    }
}

struct Metadata {
    slot: u64,
    committee_index: Option<u64>,
    data_root: H256,
    signers: usize,
    bit_length: usize,
    bits_ssz: Vec<u8>,
    ssz_bytes: Option<usize>,
    proof_bytes: usize,
}

impl Metadata {
    fn new<P: Preset>(aggregate_and_proof: &SignedAggregateAndProof<P>) -> Self {
        let aggregate = &aggregate_and_proof.message.aggregate;
        let proof_bytes = aggregate_and_proof.message.proof.as_bytes().len();

        // Computed without serializing the proof.
        let ssz_bytes = aggregate.to_ssz().ok().map(|aggregate| {
            OFFSET + SIGNATURE_SIZE + size_of::<u64>() + 2 * OFFSET + aggregate.len() + proof_bytes
        });

        Self {
            ssz_bytes,
            proof_bytes,
            ..Self::from_attestation(aggregate)
        }
    }

    fn from_attestation<P: Preset>(attestation: &Attestation<P>) -> Self {
        let committee_bits = &attestation.committee_bits;

        let committee_index = (committee_bits.count_ones() == 1)
            .then(|| committee_bits.last_one())
            .flatten()
            .and_then(|index| index.try_into().ok());

        Self {
            slot: attestation.data.slot,
            committee_index,
            data_root: attestation.data.hash_tree_root(),
            signers: attestation.aggregation_bits.count_ones(),
            bit_length: attestation.aggregation_bits.len(),
            bits_ssz: attestation.aggregation_bits.to_ssz().unwrap_or_default(),
            ssz_bytes: None,
            proof_bytes: 0,
        }
    }

    fn key(&self) -> ContentKey {
        (self.data_root, self.bits_ssz.clone())
    }

    fn vote(&self) -> Value {
        let aggregation_bits = if self.bit_length > MAX_EXPORTED_BITS {
            Value::Map(vec![
                ("bit_length", self.bit_length.into()),
                ("missing", "limit_exceeded".into()),
            ])
        } else if self.bits_ssz.is_empty() {
            Value::missing("not_exposed")
        } else {
            Value::Map(vec![
                ("bit_length", self.bit_length.into()),
                ("ssz", hex(&self.bits_ssz).into()),
            ])
        };

        Value::Map(vec![
            ("slot", self.slot.into()),
            (
                "committee_index",
                self.committee_index
                    .map_or_else(|| Value::missing("invalid_committee_bits"), Value::from),
            ),
            ("attestation_data_root", hex(self.data_root).into()),
            ("signers", self.signers.into()),
            ("aggregation_bits", aggregation_bits),
            ("committee", Value::missing("not_exposed")),
        ])
    }

    fn sizes(&self) -> Value {
        Value::Map(vec![
            (
                "ssz_bytes",
                self.ssz_bytes
                    .map_or_else(|| Value::missing("not_exposed"), Value::from),
            ),
            ("compressed_payload_bytes", Value::missing("not_exposed")),
            ("proof_bytes", self.proof_bytes.into()),
        ])
    }
}

pub fn aggregate_received<P: Preset>(
    message_id: &[u8],
    topic: &str,
    aggregate_and_proof: &SignedAggregateAndProof<P>,
) {
    let Some(telemetry) = crate::pq() else {
        return;
    };

    receive(
        telemetry,
        message_id,
        aggregate_message(topic, message_id),
        Metadata::new(aggregate_and_proof),
        vec![],
    );
}

/// An aggregate reassembled from its Waggle pieces, before validation.
pub fn waggle_aggregate_received<P: Preset>(
    topic: &str,
    aggregate_id: &AggregateId,
    tracking: &WaggleTracking,
    aggregate_and_proof: &SignedAggregateAndProof<P>,
) {
    let Some(telemetry) = crate::pq() else {
        return;
    };

    let metadata = Metadata {
        proof_bytes: aggregate_and_proof.message.proof.as_bytes().len(),
        ..Metadata::from_attestation(&aggregate_and_proof.message.aggregate)
    };

    receive(
        telemetry,
        &waggle_key(aggregate_id),
        waggle_message(topic, aggregate_id),
        metadata,
        vec![
            ("tracking", telemetry.reference(&tracking.id)),
            (
                "reconstruction_ready",
                telemetry.point_or(tracking.ready, "not_exposed"),
            ),
        ],
    );
}

fn receive(
    telemetry: &Telemetry,
    message_id: &[u8],
    message: Value,
    metadata: Metadata,
    extra: Vec<(&'static str, Value)>,
) {
    let received = telemetry.now();
    let id = telemetry.new_id("aggregate");

    let mut data = vec![
        ("message", message.clone()),
        ("attempt", telemetry.reference(&id)),
        ("received", telemetry.point(received)),
    ];

    data.extend(extra);

    let evicted = {
        let mut state = telemetry.aggregates();

        if state.attempts.contains_key(message_id) {
            return;
        }

        let evicted = state.evict(received.mono_ns);

        state
            .order
            .push_back((message_id.to_vec(), received.mono_ns));
        state.attempts.insert(
            message_id.to_vec(),
            Attempt {
                id,
                message,
                received_mono_ns: received.mono_ns,
                metadata,
                queued: None,
                started: None,
                verdict: None,
                proof_verify_ns: None,
                pool_pending: false,
                pool: None,
            },
        );

        evicted
    };

    if evicted > 0 {
        telemetry
            .exporter
            .health
            .summary_evictions
            .with_label_values(&[PROCESSED])
            .inc_by(evicted);
    }

    telemetry.emit(RECEIVED, received, data, None);
}

/// The key of a Waggle aggregate's processing attempt.
#[must_use]
pub fn waggle_key(aggregate_id: &AggregateId) -> Vec<u8> {
    aggregate_id.to_ssz().unwrap_or_default()
}

/// One native Waggle tracker lifetime of an aggregate.
pub struct WaggleTracking {
    id: String,
    ready: Option<Point>,
}

impl WaggleTracking {
    /// `None` when PQ events are disabled.
    #[must_use]
    pub fn new() -> Option<Self> {
        let telemetry = crate::pq()?;

        Some(Self {
            id: telemetry.new_id("waggle-tracking"),
            ready: None,
        })
    }

    /// The validated header and every validated chunk are first held.
    pub fn reconstruction_ready(&mut self) {
        if self.ready.is_none() {
            self.ready = crate::now();
        }
    }
}

#[derive(Clone, Copy)]
pub enum WaggleIncomplete {
    /// The chunks do not form the proof.
    AssemblyError,
    /// The tracking window ended.
    Expired,
    /// Another aggregate of the same slot and aggregator was held.
    Cancelled,
}

pub fn waggle_receive_incomplete(
    topic: &str,
    aggregate_id: &AggregateId,
    tracking: &WaggleTracking,
    incomplete: WaggleIncomplete,
) {
    let Some(telemetry) = crate::pq() else {
        return;
    };

    let terminal = telemetry.now();

    let (outcome, reason) = match incomplete {
        WaggleIncomplete::AssemblyError => ("failed", "assembly_error"),
        WaggleIncomplete::Expired => ("expired", "timeout"),
        WaggleIncomplete::Cancelled => ("cancelled", "cancelled"),
    };

    // Assembly is only attempted once ready. Other endings before readiness are known.
    let reconstruction_ready = match (tracking.ready, incomplete) {
        (Some(ready), _) => telemetry.point(ready),
        (None, WaggleIncomplete::AssemblyError) => Value::missing("not_exposed"),
        (None, _) => Value::missing("not_reached"),
    };

    let data = vec![
        ("message", waggle_message(topic, aggregate_id)),
        ("tracking", telemetry.reference(&tracking.id)),
        ("terminal", telemetry.point(terminal)),
        ("outcome", outcome.into()),
        ("reason", reason.into()),
        ("reconstruction_ready", reconstruction_ready),
    ];

    let error_type = (outcome == "failed").then_some(reason);

    telemetry.emit(
        "pq.aggregate_receive_incomplete",
        terminal,
        data,
        error_type,
    );
}

pub fn aggregate_queued(message_id: &[u8]) {
    update(message_id, |attempt, now| {
        attempt.queued.get_or_insert(now);
    });
}

pub fn aggregate_validation_started(message_id: &[u8]) {
    update(message_id, |attempt, now| {
        attempt.started.get_or_insert(now);
    });
}

/// Elapsed time of the aggregate proof verification, measured around the backend call.
pub fn aggregate_proof_verified(message_id: &[u8], verify_ns: u64) {
    update(message_id, |attempt, _| {
        attempt.proof_verify_ns.get_or_insert(verify_ns);
    });
}

/// Called before the verdict, so the summary waits for the pool.
pub fn aggregate_sent_to_pool(message_id: &[u8]) {
    let Some(telemetry) = crate::pq() else {
        return;
    };

    let mut state = telemetry.aggregates();

    let Some(attempt) = state.attempts.get_mut(message_id) else {
        return;
    };

    if core::mem::replace(&mut attempt.pool_pending, true) {
        return;
    }

    let key = attempt.metadata.key();

    state
        .by_content
        .entry(key)
        .or_default()
        .push_back(message_id.to_vec());
}

pub fn aggregate_verdict(message_id: &[u8], verdict: Verdict) {
    update(message_id, |attempt, now| {
        attempt.verdict.get_or_insert((verdict, now));
    });
}

/// Identifies a pooled attestation with its gossip attempt. `None` when events are disabled.
pub struct AggregateKey(ContentKey);

pub fn aggregate_key<P: Preset>(attestation: &Attestation<P>) -> Option<AggregateKey> {
    crate::pq()?;
    Some(AggregateKey(Metadata::from_attestation(attestation).key()))
}

pub fn aggregate_pool_result(key: Option<AggregateKey>, outcome: PoolOutcome) {
    let (Some(telemetry), Some(AggregateKey(key))) = (crate::pq(), key) else {
        return;
    };

    let now = telemetry.now();

    let Some(message_id) = telemetry.aggregates().take_pool_waiter(&key) else {
        return;
    };

    update_with(telemetry, &message_id, now, |attempt, now| {
        attempt.pool.get_or_insert((outcome, now));
    });
}

fn update(message_id: &[u8], change: impl FnOnce(&mut Attempt, Point)) {
    if let Some(telemetry) = crate::pq() {
        update_with(telemetry, message_id, telemetry.now(), change);
    }
}

fn update_with(
    telemetry: &Telemetry,
    message_id: &[u8],
    now: Point,
    change: impl FnOnce(&mut Attempt, Point),
) {
    let complete = {
        let mut state = telemetry.aggregates();

        let Some(attempt) = state.attempts.get_mut(message_id) else {
            return;
        };

        change(attempt, now);

        if !attempt.is_complete() {
            return;
        }

        state.remove(message_id)
    };

    if let Some(attempt) = complete {
        emit_processed(telemetry, attempt);
    }
}

impl State {
    fn take_pool_waiter(&mut self, key: &ContentKey) -> Option<Vec<u8>> {
        let waiters = self.by_content.get_mut(key)?;
        let message_id = waiters.pop_front();

        if waiters.is_empty() {
            self.by_content.remove(key);
        }

        message_id
    }

    fn remove(&mut self, message_id: &[u8]) -> Option<Attempt> {
        let attempt = self.attempts.remove(message_id)?;
        let key = attempt.metadata.key();

        if let Some(waiters) = self.by_content.get_mut(&key) {
            waiters.retain(|waiter| waiter != message_id);

            if waiters.is_empty() {
                self.by_content.remove(&key);
            }
        }

        Some(attempt)
    }

    // Attempts that never reach a verdict are lost observations, not failed validations.
    fn evict(&mut self, now_mono_ns: u128) -> u64 {
        let mut evicted = 0;

        while let Some((_, received_mono_ns)) = self.order.front() {
            let too_old =
                now_mono_ns.saturating_sub(*received_mono_ns) > MAX_ATTEMPT_AGE.as_nanos();

            if !too_old && self.order.len() < MAX_ATTEMPTS {
                break;
            }

            let Some((message_id, received_mono_ns)) = self.order.pop_front() else {
                break;
            };

            let is_same = self
                .attempts
                .get(&message_id)
                .is_some_and(|attempt| attempt.received_mono_ns == received_mono_ns);

            if is_same {
                self.remove(&message_id);
                evicted += 1;
            }
        }

        evicted
    }
}

fn emit_processed(telemetry: &Telemetry, attempt: Attempt) {
    let Attempt {
        id,
        message,
        metadata,
        queued,
        started,
        verdict,
        proof_verify_ns,
        pool,
        ..
    } = attempt;

    let Some((verdict, finished)) = verdict else {
        return;
    };

    let (outcome, reason) = match verdict {
        Verdict::Accept => ("accepted", "none"),
        Verdict::Ignore => ("ignored", "other"),
        Verdict::Reject => ("rejected", "invalid"),
    };

    // Only accepted aggregates are sent to the pool.
    let (pool_outcome, usable, pool_reason) = match (verdict, pool) {
        (Verdict::Ignore | Verdict::Reject, _) => {
            ("not_applicable", Value::missing("not_applicable"), None)
        }
        (Verdict::Accept, Some((PoolOutcome::Inserted, usable))) => {
            ("inserted", telemetry.point(usable), None)
        }
        (Verdict::Accept, Some((PoolOutcome::AlreadyAvailable, _))) => {
            ("already_available", Value::missing("not_applicable"), None)
        }
        (Verdict::Accept, Some((PoolOutcome::Error, _))) => {
            ("error", Value::missing("not_reached"), Some("pool_error"))
        }
        (Verdict::Accept, None) => ("not_inserted", Value::missing("not_reached"), None),
    };

    // The verifier queue is unbounded, so pushing onto it is admission.
    let (submitted, admission) = match queued {
        Some(queued) => (
            telemetry.point(queued),
            Value::Map(vec![
                ("outcome", "accepted".into()),
                ("at", telemetry.point(queued)),
            ]),
        ),
        None => (
            Value::missing("not_exposed"),
            Value::Map(vec![("outcome", "unknown".into())]),
        ),
    };

    let closed_at = telemetry.now();

    let mut data = vec![
        ("message", message),
        ("attempt", telemetry.reference(&id)),
        ("receipt_attempt", telemetry.reference(&id)),
        ("vote", metadata.vote()),
        ("sizes", metadata.sizes()),
        ("submitted", submitted),
        ("admission", admission),
        ("started", telemetry.point_or(started, "not_exposed")),
        ("finished", telemetry.point(finished)),
        ("usable", usable),
        ("outcome", outcome.into()),
        ("decision_stage", "validation".into()),
        ("pool_outcome", pool_outcome.into()),
        ("reason", reason.into()),
        ("metadata_status", "decoded".into()),
        ("closed", closed(telemetry, closed_at)),
    ];

    if let Some(pool_reason) = pool_reason {
        data.push(("pool_reason", pool_reason.into()));
    }

    if let Some(verify_ns) = proof_verify_ns {
        data.push(("proof_verify_ns", verify_ns.to_string().into()));
        data.push(("proof_verify_scope", "backend".into()));
    }

    let error_type = pool_reason.or_else(|| (outcome == "rejected").then_some(reason));

    telemetry.emit(PROCESSED, closed_at, data, error_type);
}

/// Records one gossipsub publication. A duplicate is reported without the message ID it was
/// suppressed under, so it gets no record.
pub fn aggregate_published<P: Preset>(
    topic: &str,
    aggregate_and_proof: &SignedAggregateAndProof<P>,
    invoked: Point,
    result: Result<&[u8], PublishFailure>,
) {
    let Some(telemetry) = crate::pq() else {
        return;
    };

    let message = match result {
        Ok(message_id) => aggregate_message(topic, message_id),
        Err(_) => Value::Map(vec![
            ("topic", topic.into()),
            ("transport", "gossipsub".into()),
            ("missing", "not_created".into()),
        ]),
    };

    publication(
        telemetry,
        message,
        Metadata::new(aggregate_and_proof),
        aggregate_and_proof.message.aggregator_index,
        invoked,
        result.map(|_| ()),
    );
}

/// Records one Waggle publication, from handoff to the dissemination service to origin admission.
pub fn waggle_aggregate_published<P: Preset>(
    topic: &str,
    aggregate_id: &AggregateId,
    header: &AggregateHeader<P>,
    proof_bytes: usize,
    invoked: Point,
    result: Result<(), PublishFailure>,
) {
    let Some(telemetry) = crate::pq() else {
        return;
    };

    let metadata = Metadata {
        proof_bytes,
        ..Metadata::from_attestation(&header.aggregate)
    };

    publication(
        telemetry,
        waggle_message(topic, aggregate_id),
        metadata,
        header.aggregator_index,
        invoked,
        result,
    );
}

fn publication(
    telemetry: &Telemetry,
    message: Value,
    metadata: Metadata,
    aggregator_index: u64,
    invoked: Point,
    result: Result<(), PublishFailure>,
) {
    let returned = telemetry.now();

    let (outcome, reason) = match result {
        Ok(()) => ("accepted", "none"),
        Err(PublishFailure::Duplicate) => ("failed", "duplicate_suppressed"),
        Err(PublishFailure::NoPeers) => ("failed", "no_peers"),
        Err(PublishFailure::QueueFull) => ("failed", "queue_full"),
        Err(PublishFailure::Other) => ("failed", "other"),
    };

    let publication = telemetry.new_id("publication");

    let duty = metadata.committee_index.and_then(|committee_index| {
        duties::committee_duty_published(
            telemetry,
            (metadata.slot, committee_index, aggregator_index),
            &publication,
            invoked,
            if outcome == "accepted" {
                Ok(())
            } else {
                Err(reason)
            },
            metadata.signers,
        )
    });

    if matches!(result, Err(PublishFailure::Duplicate)) {
        return;
    }

    let mut data = vec![
        ("message", message),
        ("publication", telemetry.reference(&publication)),
        ("invoked", telemetry.point(invoked)),
        ("origin_dispatch", Value::missing("not_exposed")),
        (
            "result",
            Value::Map(vec![
                ("outcome", outcome.into()),
                ("stage", "network".into()),
                ("at", telemetry.point(returned)),
                ("reason", reason.into()),
            ]),
        ),
        ("closed", closed(telemetry, returned)),
        ("vote", metadata.vote()),
        ("sizes", metadata.sizes()),
        ("metadata_status", "decoded".into()),
    ];

    if let Some(duty) = duty {
        data.push(("duty", telemetry.reference(&duty.id)));
        data.push(("duty_revision", 0_u64.into()));
    }

    let error_type = (outcome == "failed").then_some(reason);

    telemetry.emit(PUBLICATION, returned, data, error_type);
}

fn closed(telemetry: &Telemetry, at: Point) -> Value {
    Value::Map(vec![
        ("at", telemetry.point(at)),
        ("cause", "resolved".into()),
    ])
}

#[cfg(test)]
mod tests {
    use ssz::ByteList;
    use types::preset::Minimal;

    use super::*;

    #[test]
    fn ssz_size_matches_serialization() -> anyhow::Result<()> {
        let mut aggregate_and_proof = SignedAggregateAndProof::<Minimal> {
            message: types::pq::containers::AggregateAndProof {
                aggregator_index: 7,
                aggregate: Attestation::default(),
                proof: ByteList::try_from(vec![0xab; 1000])?,
            },
            signature: xmss::XmssSignature::default(),
        };

        aggregate_and_proof
            .message
            .aggregate
            .committee_bits
            .set(1, true);

        let metadata = Metadata::new(&aggregate_and_proof);

        assert_eq!(
            metadata.ssz_bytes,
            Some(aggregate_and_proof.to_ssz()?.len())
        );
        assert_eq!(metadata.proof_bytes, 1000);
        assert_eq!(metadata.committee_index, Some(1));

        Ok(())
    }

    #[test]
    fn identical_aggregates_take_pool_results_in_order() {
        let attempt = || Attempt {
            id: String::new(),
            message: Value::Array(vec![]),
            received_mono_ns: 0,
            metadata: Metadata::from_attestation(&Attestation::<Minimal>::default()),
            queued: None,
            started: None,
            verdict: None,
            proof_verify_ns: None,
            pool_pending: true,
            pool: None,
        };

        let mut state = State::default();
        let key = attempt().metadata.key();

        for message_id in [b"a", b"b", b"c"] {
            state.attempts.insert(message_id.to_vec(), attempt());
            state
                .by_content
                .entry(key.clone())
                .or_default()
                .push_back(message_id.to_vec());
        }

        assert!(state.remove(b"b").is_some());
        assert_eq!(state.take_pool_waiter(&key), Some(b"a".to_vec()));
        assert_eq!(state.take_pool_waiter(&key), Some(b"c".to_vec()));
        assert_eq!(state.take_pool_waiter(&key), None);
        assert!(state.by_content.is_empty());
    }
}
