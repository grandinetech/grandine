//! PQ measurement events (<https://github.com/ethDreamer/pq-measurement-spec>), exported as OTLP
//! logs in the `eth.telemetry/0.4` envelope. `--telemetry-events=pq` turns them on; until
//! [`init`] runs, every hook returns at once.
//!
//! Measurement-only, for PQ devnets.

use core::{
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};
use std::{
    sync::{Mutex, MutexGuard, OnceLock, PoisonError},
    time::{Instant, SystemTime, UNIX_EPOCH},
};

use anyhow::{Result, anyhow, bail, ensure};
use logging::info_with_peers;
use opentelemetry_proto::tonic::logs::v1::LogRecord;
use ssz::H256;
use uuid::Uuid;

use crate::{
    exporter::{Config, Exporter},
    value::{Value, hex, key_value},
};

pub use crate::aggregates::{
    AggregateKey, PoolOutcome, PublishFailure, Verdict, aggregate_key, aggregate_pool_result,
    aggregate_proof_verified, aggregate_published, aggregate_queued, aggregate_received,
    aggregate_sent_to_pool, aggregate_validation_started, aggregate_verdict,
};
pub use crate::{
    duties::{
        CommitteeDutyInfo, CommitteeDutyOutcome, block_published, committee_collection_closed,
        committee_duty_ended, committee_duty_scheduled, proposal_duty_scheduled, proposal_selected,
    },
    operations::{
        Operation, OperationOutcome, ReadyKind, TimedVerifier, backend_call, committee_operation,
        merge_operation,
    },
    traffic::{
        TrafficDirection, aggregate_traffic_observed, aggregate_traffic_start,
        aggregate_traffic_tick,
    },
};

mod aggregates;
mod duties;
mod exporter;
mod operations;
mod traffic;
mod value;

const SCHEMA_VERSION: &str = "eth.telemetry/0.4";

/// The measurement spec revision these events follow.
const INSTRUMENTATION_REVISION: &str = "grandine pq_telemetry, pq-measurement-spec@3b9eb6b";

const SEVERITY_INFO: i32 = 9;

static TELEMETRY: OnceLock<Telemetry> = OnceLock::new();

struct Telemetry {
    process_id: String,
    context_id: String,
    origin: Instant,
    node_id: String,
    next_seq: AtomicU64,
    next_id: AtomicU64,
    exporter: Exporter,
    aggregates: Mutex<aggregates::State>,
    duties: Mutex<duties::State>,
    traffic: OnceLock<Mutex<traffic::State>>,
    // Genesis and slot duration in nanoseconds, known once the context is emitted.
    schedule: OnceLock<(u128, u128)>,
}

/// A captured timing point: UTC for matching across nodes, monotonic for durations.
#[derive(Clone, Copy, Debug)]
pub struct Point {
    unix_ns: u128,
    mono_ns: u128,
}

/// Parses `--telemetry-events`, returning whether it selects `pq`.
pub fn parse_selectors(selectors: &str) -> Result<bool> {
    let mut pq = false;

    for selector in selectors.split(',') {
        match selector {
            "pq" => pq = true,
            "cl" | "bandwidth" => {
                bail!("telemetry event family {selector:?} is not supported by Grandine")
            }
            "" => bail!("--telemetry-events has an empty selector"),
            _ => bail!("unknown telemetry event family: {selector:?}"),
        }
    }

    ensure!(pq, "--telemetry-events selects no event family");

    Ok(pq)
}

/// Starts exporting PQ measurement events with the standard `OTEL_*` configuration.
pub fn init() -> Result<()> {
    let config = Config::from_env()?;
    let process_id = Uuid::new_v4().to_string();
    let node_id = config.node_id.clone();

    info_with_peers!(
        "exporting PQ telemetry events as {} (eth.node.id: {node_id}, service.instance.id: \
         {process_id})",
        config.service_name,
    );

    let exporter = Exporter::start(config, &process_id, INSTRUMENTATION_REVISION)?;

    let telemetry = Telemetry {
        context_id: format!("pq-{process_id}"),
        process_id,
        origin: Instant::now(),
        node_id,
        next_seq: AtomicU64::new(0),
        next_id: AtomicU64::new(0),
        exporter,
        aggregates: Mutex::default(),
        duties: Mutex::default(),
        traffic: OnceLock::new(),
        schedule: OnceLock::new(),
    };

    TELEMETRY
        .set(telemetry)
        .map_err(|_| anyhow!("PQ telemetry is already running"))
}

#[must_use]
pub fn enabled() -> bool {
    TELEMETRY.get().is_some()
}

/// The current time, if events are enabled.
#[must_use]
pub fn now() -> Option<Point> {
    TELEMETRY.get().map(Telemetry::now)
}

/// The immutable context every other record refers to.
pub struct Context {
    pub network: String,
    pub genesis_validators_root: H256,
    pub genesis_time: u64,
    pub slot_duration: Duration,
    pub client_commit: &'static str,
}

pub fn emit_context(context: Context) {
    let Some(telemetry) = TELEMETRY.get() else {
        return;
    };

    let Context {
        network,
        genesis_validators_root,
        genesis_time,
        slot_duration,
        client_commit,
    } = context;

    let genesis_ns = u128::from(genesis_time).saturating_mul(1_000_000_000);
    let _ = telemetry
        .schedule
        .set((genesis_ns, slot_duration.as_nanos()));

    let node_id = telemetry.node_id.as_str();

    let data = vec![
        ("network", network.into()),
        ("genesis_root", hex(genesis_validators_root).into()),
        ("genesis_unix_ns", genesis_ns.to_string().into()),
        ("slot_ns", slot_duration.as_nanos().to_string().into()),
        ("client_commit", client_commit.into()),
        ("hardware_ref", format!("deployment/{node_id}").into()),
        ("metrics_node_ref", node_id.into()),
        ("schedule_ref", "grandine/pq-duty-schedule".into()),
        (
            "gossip_id_algorithm",
            "eth2 altair: sha256(MESSAGE_DOMAIN_VALID_SNAPPY || uint64_le(len(topic)) || topic \
             || snappy-decompressed data)[:20]"
                .into(),
        ),
        ("instrumentation_revision", INSTRUMENTATION_REVISION.into()),
        ("hooks", hooks()),
        (
            "unavailable",
            Value::Array(vec![
                "effective_prover_threads".into(),
                "prover_revision".into(),
                "proof_parameters".into(),
            ]),
        ),
    ];

    let timestamp = telemetry.now();

    telemetry.emit("pq.context", timestamp, data, None);
}

fn hooks() -> Value {
    Value::Map(vec![
        (
            "receipt",
            Value::Map(vec![
                (
                    "code_location",
                    "p2p::network::Network::handle_pubsub_message, after gossipsub decompression, \
                     deduplication and SSZ decoding in eth2_libp2p"
                        .into(),
                ),
                ("decompression", "before".into()),
                ("deduplication", "before".into()),
            ]),
        ),
        (
            "validation_start",
            "attestation_verifier VerifyAggregateBatchTask, before prevalidating the aggregate \
             (state checks, then proof verification); the interval includes waiting for the other \
             aggregates of the same verifier task"
                .into(),
        ),
        (
            "validation_finish",
            "p2p::network::Network::report_outcome, when the fork choice verdict reaches the \
             network service"
                .into(),
        ),
        (
            "usable",
            "operation_pools::AttestationAggPool InsertPqAggregateTask, after \
             Pool::insert_pq_aggregate stores the aggregate"
                .into(),
        ),
        (
            "publish",
            "eth2_libp2p::Network::publish_with_digest, around Gossipsub::publish".into(),
        ),
        (
            "backend_start",
            "pq_telemetry::backend_call, immediately before ProverBackend::prove (committee \
             proofs) or ProverBackend::merge (block proofs), on the blocking worker thread"
                .into(),
        ),
        (
            "backend_finish",
            "pq_telemetry::backend_call, immediately after ProverBackend::prove or \
             ProverBackend::merge returns, including failures"
                .into(),
        ),
        (
            "backend_scope",
            "One in-process pq_prover::InProcessBackend call into leanVM (lean_vm::aggregate), \
             including its conversion of statements and signatures; the queued point is taken \
             before the blocking task is spawned, and committee proofs then look up the state and \
             build statements before the backend starts"
                .into(),
        ),
        (
            "caller_scope",
            "Not used: every operation has backend timing.".into(),
        ),
        (
            "proof_verify_scope",
            "pq_telemetry::TimedVerifier around ProverBackend::verify (leanVM proof verification) \
             within helper_functions::pq::verify_aggregate_and_proof, in the attestation \
             verifier's batch task; aggregates verified singly after a failed batch are not timed"
                .into(),
        ),
        ("validation_batching", "individual".into()),
        (
            "validation_batch",
            "Not applicable: PQ aggregate proofs are verified one call per aggregate \
             (pq::verify_aggregate_and_proof), not in an inseparable batch."
                .into(),
        ),
    ])
}

impl Telemetry {
    fn now(&self) -> Point {
        let unix_ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();

        Point {
            unix_ns,
            mono_ns: self.origin.elapsed().as_nanos(),
        }
    }

    fn point(&self, point: Point) -> Value {
        Value::Map(vec![
            ("process_id", self.process_id.as_str().into()),
            ("unix_ns", point.unix_ns.to_string().into()),
            ("mono_ns", point.mono_ns.to_string().into()),
        ])
    }

    fn point_or(&self, point: Option<Point>, missing: &'static str) -> Value {
        point.map_or_else(|| Value::missing(missing), |point| self.point(point))
    }

    fn reference(&self, id: &str) -> Value {
        Value::Map(vec![
            ("process_id", self.process_id.as_str().into()),
            ("id", id.into()),
        ])
    }

    fn new_id(&self, prefix: &str) -> String {
        format!("{prefix}-{}", self.next_id.fetch_add(1, Ordering::Relaxed))
    }

    fn aggregates(&self) -> MutexGuard<'_, aggregates::State> {
        self.aggregates
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn duties(&self) -> MutexGuard<'_, duties::State> {
        self.duties.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn emit(
        &self,
        event: &'static str,
        timestamp: Point,
        data: Vec<(&'static str, Value)>,
        error_type: Option<&str>,
    ) {
        let seq = self.next_seq.fetch_add(1, Ordering::Relaxed);

        let mut attributes = vec![
            key_value(
                "eth.telemetry.schema_version".to_owned(),
                SCHEMA_VERSION.into(),
            ),
            key_value("eth.telemetry.event_seq".to_owned(), seq.into()),
            key_value(
                "eth.telemetry.context_id".to_owned(),
                self.context_id.as_str().into(),
            ),
            key_value("eth.telemetry.mode".to_owned(), "production".into()),
        ];

        attributes.extend(
            data.into_iter()
                .map(|(field, value)| key_value(format!("pq.{field}"), value)),
        );

        if let Some(error_type) = error_type {
            attributes.push(key_value("error.type".to_owned(), error_type.into()));
        }

        let log = LogRecord {
            time_unix_nano: u64::try_from(timestamp.unix_ns).unwrap_or(u64::MAX),
            severity_number: SEVERITY_INFO,
            attributes,
            event_name: event.to_owned(),
            ..LogRecord::default()
        };

        self.exporter.submit(event, log);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selectors() -> Result<()> {
        assert!(parse_selectors("pq")?);
        assert!(parse_selectors("pq,pq")?);

        parse_selectors("").expect_err("empty");
        parse_selectors("pq,").expect_err("empty item");
        parse_selectors("PQ").expect_err("case-sensitive");
        parse_selectors("pq,cl").expect_err("unsupported family");
        parse_selectors("*").expect_err("wildcard");

        Ok(())
    }
}
