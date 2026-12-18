//! Measurement events (<https://github.com/ethDreamer/pq-measurement-spec>), exported as OTLP logs
//! in the `eth.telemetry/0.6` envelope. `--telemetry-events=cl,cl-attestation,orbit` turns them on;
//! hooks of an unselected family return at once.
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
use types::{phase0::primitives::ForkDigest, preset::PresetName};
use uuid::Uuid;

use crate::{
    exporter::{Config, Exporter},
    value::{Value, hex, key_value},
};

pub use crate::{
    attestation::{
        attestation_handoff, attestation_published, attestation_received,
        attestation_subscription_changed, attestation_subscription_tick,
    },
    cl::{
        ClObject, Disposition, ExecutionResult, ObjectKind, PublicationRole, PublishResult,
        StageSource, object_admitted, object_data_available, object_execution_requested,
        object_execution_result, object_handoff, object_imported, object_processed,
        object_published, object_received, object_validated,
    },
    orbit::{
        DutyFailure, Packing, PackingCounts, block_published, block_verification, packing,
        proposal_attempt, proposal_duty_failed, proposal_duty_known,
        proposal_duty_publish_returned, proposal_duty_signed, verification_started,
    },
};

mod attestation;
mod cl;
mod exporter;
mod orbit;
mod value;

const SCHEMA_VERSION: &str = "eth.telemetry/0.6";

/// The measurement spec revision these events follow.
const INSTRUMENTATION_REVISION: &str = "grandine pq_telemetry, pq-measurement-spec@fbd01887";

const GOSSIP_ID_RULE: &str = "eth2 altair: sha256(MESSAGE_DOMAIN_VALID_SNAPPY || \
                              uint64_le(len(topic)) || topic || snappy-decompressed data)[:20]";

const SEVERITY_INFO: i32 = 9;

static TELEMETRY: OnceLock<Telemetry> = OnceLock::new();

struct Telemetry {
    cl: bool,
    cl_attestation: bool,
    orbit: bool,
    process_id: String,
    cl_context_id: String,
    attestation_context_id: String,
    orbit_context_id: String,
    preset: PresetName,
    slots_per_epoch: u64,
    // Sorted slot positions sampled by `cl-attestation`.
    attestation_slots: Vec<u64>,
    origin: Instant,
    node_id: String,
    next_seq: AtomicU64,
    next_id: AtomicU64,
    exporter: Exporter,
    cl_state: Mutex<cl::State>,
    attestation_state: Mutex<attestation::State>,
    orbit_state: Mutex<orbit::State>,
    // Genesis and slot duration in nanoseconds, known once the context is emitted.
    schedule: OnceLock<(u128, u128)>,
}

/// A captured timing point: UTC for matching across nodes, monotonic for durations.
#[derive(Clone, Copy, Debug)]
pub struct Point {
    unix_ns: u128,
    mono_ns: u128,
}

/// Event families selected with `--telemetry-events`.
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct Families {
    pub cl: bool,
    pub cl_attestation: bool,
    pub orbit: bool,
}

/// Parses `--telemetry-events`.
pub fn parse_selectors(selectors: &str) -> Result<Families> {
    let mut families = Families::default();

    for selector in selectors.split(',') {
        match selector {
            "cl" => families.cl = true,
            "cl-attestation" => families.cl_attestation = true,
            "orbit" => families.orbit = true,
            "pq" | "wap" | "cl-ptc" | "bandwidth" => {
                bail!("telemetry event family {selector:?} is not supported by Grandine")
            }
            "" => bail!("--telemetry-events has an empty selector"),
            _ => bail!("unknown telemetry event family: {selector:?}"),
        }
    }

    ensure!(
        families != Families::default(),
        "--telemetry-events selects no event family",
    );

    Ok(families)
}

/// Starts exporting the selected events with the standard `OTEL_*` configuration.
/// `attestation_slots` is the value of `--telemetry-attestation-slots`.
pub fn init(families: Families, attestation_slots: Option<&str>, preset: PresetName) -> Result<()> {
    let slots_per_epoch = preset.phase0_preset().slots_per_epoch().get();

    let attestation_slots = match attestation_slots {
        Some(slots) => {
            ensure!(
                families.cl_attestation,
                "--telemetry-attestation-slots needs --telemetry-events=cl-attestation",
            );

            attestation::parse_slots(slots, slots_per_epoch)?
        }
        None => (0..slots_per_epoch).collect(),
    };

    let config = Config::from_env()?;
    let process_id = Uuid::new_v4().to_string();
    let node_id = config.node_id.clone();

    info_with_peers!(
        "exporting telemetry events {families:?} as {} (eth.node.id: {node_id}, \
         service.instance.id: {process_id})",
        config.service_name,
    );

    let exporter = Exporter::start(config, &process_id, INSTRUMENTATION_REVISION)?;

    let telemetry = Telemetry {
        cl: families.cl,
        cl_attestation: families.cl_attestation,
        orbit: families.orbit,
        cl_context_id: format!("cl-{process_id}"),
        attestation_context_id: format!("cl-attestation-{process_id}"),
        orbit_context_id: format!("orbit-{process_id}"),
        preset,
        slots_per_epoch,
        attestation_slots,
        process_id,
        origin: Instant::now(),
        node_id,
        next_seq: AtomicU64::new(0),
        next_id: AtomicU64::new(0),
        exporter,
        cl_state: Mutex::default(),
        attestation_state: Mutex::default(),
        orbit_state: Mutex::default(),
        schedule: OnceLock::new(),
    };

    TELEMETRY
        .set(telemetry)
        .map_err(|_| anyhow!("telemetry is already running"))
}

fn cl() -> Option<&'static Telemetry> {
    TELEMETRY.get().filter(|telemetry| telemetry.cl)
}

fn cl_attestation() -> Option<&'static Telemetry> {
    TELEMETRY.get().filter(|telemetry| telemetry.cl_attestation)
}

fn orbit() -> Option<&'static Telemetry> {
    TELEMETRY.get().filter(|telemetry| telemetry.orbit)
}

/// Whether any event family is selected.
#[must_use]
pub fn enabled() -> bool {
    TELEMETRY.get().is_some()
}

/// Periodic work that does not wait for an event: closes expired Orbit duties.
pub fn tick() {
    orbit::tick();
}

/// The current time, if any family is selected.
#[must_use]
pub fn now() -> Option<Point> {
    TELEMETRY.get().map(Telemetry::now)
}

/// The immutable context every other record refers to.
pub struct Context {
    pub genesis_validators_root: H256,
    pub genesis_time: u64,
    pub slot_duration: Duration,
    pub client_commit: &'static str,
    /// The fork digest at the time the context is emitted.
    pub fork_digest: ForkDigest,
}

pub fn emit_context(context: &Context) {
    let Some(telemetry) = TELEMETRY.get() else {
        return;
    };

    let Context {
        genesis_validators_root,
        genesis_time,
        slot_duration,
        client_commit,
        fork_digest,
    } = *context;

    let genesis_ns = u128::from(genesis_time).saturating_mul(1_000_000_000);
    let _ = telemetry
        .schedule
        .set((genesis_ns, slot_duration.as_nanos()));

    let chain = || {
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
        ])
    };

    let commit = if client_commit.is_empty() {
        "unknown"
    } else {
        client_commit
    };

    let client_revision = format!("grandine@{commit}");

    if telemetry.cl {
        cl::emit_context(telemetry, chain(), client_revision.clone());
    }

    if telemetry.cl_attestation {
        attestation::emit_context(telemetry, chain(), client_revision.clone());
    }

    if telemetry.orbit {
        orbit::emit_context(telemetry, chain(), client_revision, fork_digest);
    }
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

    fn cl_state(&self) -> MutexGuard<'_, cl::State> {
        self.cl_state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn attestation_state(&self) -> MutexGuard<'_, attestation::State> {
        self.attestation_state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn clock(&self) -> Value {
        Value::Map(vec![
            ("source_process_id", self.process_id.as_str().into()),
            ("wall_resolution_ns", "1".into()),
            ("monotonic_resolution_ns", "1".into()),
            (
                "monotonic_origin",
                "std::time::Instant captured by pq_telemetry::init".into(),
            ),
        ])
    }

    fn emit(
        &self,
        event: &'static str,
        timestamp: Point,
        data: Vec<(&'static str, Value)>,
        error_type: Option<&str>,
    ) {
        self.emit_in(&self.cl_context_id, event, timestamp, data, error_type);
    }

    fn emit_attestation(
        &self,
        event: &'static str,
        timestamp: Point,
        data: Vec<(&'static str, Value)>,
        error_type: Option<&str>,
    ) {
        self.emit_in(
            &self.attestation_context_id,
            event,
            timestamp,
            data,
            error_type,
        );
    }

    fn orbit_state(&self) -> MutexGuard<'_, orbit::State> {
        self.orbit_state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn emit_orbit(
        &self,
        event: &'static str,
        timestamp: Point,
        data: Vec<(&'static str, Value)>,
        error_type: Option<&str>,
    ) {
        self.emit_in(&self.orbit_context_id, event, timestamp, data, error_type);
    }

    fn emit_in(
        &self,
        context_id: &str,
        event: &'static str,
        timestamp: Point,
        data: Vec<(&'static str, Value)>,
        error_type: Option<&str>,
    ) {
        let seq = self.next_seq.fetch_add(1, Ordering::Relaxed);

        let prefix = if event.starts_with("eth.orbit.") {
            "eth.orbit."
        } else {
            "eth.cl."
        };

        let mut attributes = vec![
            key_value(
                "eth.telemetry.schema_version".to_owned(),
                SCHEMA_VERSION.into(),
            ),
            key_value("eth.telemetry.event_seq".to_owned(), seq.into()),
            key_value("eth.telemetry.context_id".to_owned(), context_id.into()),
            key_value("eth.telemetry.mode".to_owned(), "production".into()),
        ];

        attributes.extend(
            data.into_iter()
                .map(|(field, value)| key_value(format!("{prefix}{field}"), value)),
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
        let cl = Families {
            cl: true,
            ..Families::default()
        };

        let both = Families {
            cl: true,
            cl_attestation: true,
            ..Families::default()
        };

        assert_eq!(parse_selectors("cl")?, cl);
        assert_eq!(parse_selectors("cl,cl")?, cl);
        assert_eq!(parse_selectors("cl-attestation,cl")?, both);
        assert_eq!(
            parse_selectors("cl,orbit")?,
            Families {
                cl: true,
                orbit: true,
                ..Families::default()
            },
        );

        parse_selectors("").expect_err("empty");
        parse_selectors("cl,").expect_err("empty item");
        parse_selectors("CL").expect_err("case-sensitive");
        parse_selectors("cl,pq").expect_err("unsupported family");
        parse_selectors("*").expect_err("wildcard");

        Ok(())
    }
}
