//! A bounded queue and an OTLP/gRPC logs client that reads partial-success responses, which the
//! OpenTelemetry SDK exporter discards.

use core::time::Duration;
use std::{collections::HashMap, env, thread};

use anyhow::{Context as _, Result, bail, ensure};
use logging::warn_with_peers;
use opentelemetry_proto::tonic::{
    collector::logs::v1::{ExportLogsServiceRequest, logs_service_client::LogsServiceClient},
    common::v1::InstrumentationScope,
    logs::v1::{LogRecord, ResourceLogs, ScopeLogs},
    resource::v1::Resource,
};
use prometheus::{IntCounter, IntCounterVec, Opts};
use tokio::{
    sync::mpsc::{self, Receiver, Sender, error::TrySendError},
    time::Instant,
};
use tonic::{
    Code,
    codec::CompressionEncoding,
    metadata::{AsciiMetadataKey, AsciiMetadataValue, MetadataMap},
    transport::{Channel, Endpoint},
};

use crate::value::{Value, key_value};

const QUEUE_CAPACITY: usize = 16_384;
const MAX_BATCH_SIZE: usize = 512;
const BATCH_DELAY: Duration = Duration::from_millis(200);
const MAX_EXPORT_ATTEMPTS: u32 = 3;
const DEFAULT_ENDPOINT: &str = "http://localhost:4317";
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_SERVICE_NAME: &str = "grandine-bn";

pub const EVENTS: [&str; 14] = [
    "pq.context",
    "pq.aggregate_received",
    "pq.aggregate_processed",
    "pq.aggregate_publication",
    "pq.operation_admitted",
    "pq.operation_completed",
    "pq.duty_scheduled",
    "pq.duty_completed",
    "pq.aggregate_traffic",
    "eth.cl.context",
    "eth.cl.object_received",
    "eth.cl.object_publication",
    "eth.cl.object_processed",
    "eth.cl.object_stage",
];

const DROP_REASONS: [&str; 4] = [
    "queue_full",
    "export_rejected",
    "export_failed",
    "retry_exhausted",
];

const UNKNOWN_EVENT: &str = "unknown";

/// What the standard `OTEL_*` variables configure.
pub struct Config {
    endpoint: String,
    headers: MetadataMap,
    gzip: bool,
    timeout: Duration,
    pub node_id: String,
    pub service_name: String,
    resource_attributes: Vec<(String, String)>,
}

impl Config {
    pub fn from_env() -> Result<Self> {
        let variable = |name: &str| {
            [
                format!("OTEL_EXPORTER_OTLP_LOGS_{name}"),
                format!("OTEL_EXPORTER_OTLP_{name}"),
            ]
            .into_iter()
            .find_map(|key| env::var(key).ok().filter(|value| !value.is_empty()))
        };

        let protocol = variable("PROTOCOL").unwrap_or_else(|| "grpc".to_owned());

        ensure!(
            protocol == "grpc",
            "OTLP protocol {protocol:?} is not supported for PQ telemetry events; use grpc",
        );

        let endpoint = variable("ENDPOINT").unwrap_or_else(|| DEFAULT_ENDPOINT.to_owned());

        ensure!(
            endpoint.starts_with("http://"),
            "OTLP endpoint {endpoint:?} is not supported for PQ telemetry events: \
             only plaintext http:// gRPC endpoints are",
        );

        let gzip = match variable("COMPRESSION").as_deref() {
            None | Some("none") => false,
            Some("gzip") => true,
            Some(compression) => bail!("OTLP compression {compression:?} is not supported"),
        };

        let timeout = variable("TIMEOUT")
            .map(|timeout| {
                timeout
                    .parse()
                    .map(Duration::from_millis)
                    .with_context(|| format!("OTLP timeout is not milliseconds: {timeout:?}"))
            })
            .transpose()?
            .unwrap_or(DEFAULT_TIMEOUT);

        let mut headers = MetadataMap::new();

        for (key, value) in variable("HEADERS")
            .as_deref()
            .map(parse_pairs)
            .transpose()?
            .unwrap_or_default()
        {
            let key = AsciiMetadataKey::from_bytes(key.to_ascii_lowercase().as_bytes())
                .context("OTLP header name is invalid")?;
            let value = AsciiMetadataValue::try_from(value.as_str())
                .context("OTLP header value is invalid")?;
            headers.insert(key, value);
        }

        let mut resource_attributes = env::var("OTEL_RESOURCE_ATTRIBUTES")
            .ok()
            .map(|attributes| parse_pairs(&attributes))
            .transpose()
            .context("OTEL_RESOURCE_ATTRIBUTES is invalid")?
            .unwrap_or_default();

        // The process UUID is generated at startup and cannot be configured.
        if resource_attributes
            .iter()
            .any(|(key, _)| key == "service.instance.id")
        {
            warn_with_peers!("ignoring service.instance.id in OTEL_RESOURCE_ATTRIBUTES");
            resource_attributes.retain(|(key, _)| key != "service.instance.id");
        }

        let node_id = resource_attributes
            .iter()
            .find(|(key, value)| key == "eth.node.id" && !value.is_empty())
            .map(|(_, value)| value.clone())
            .context("PQ telemetry events need eth.node.id in OTEL_RESOURCE_ATTRIBUTES")?;

        let service_name = env::var("OTEL_SERVICE_NAME")
            .ok()
            .filter(|name| !name.is_empty())
            .or_else(|| {
                resource_attributes
                    .iter()
                    .find(|(key, value)| key == "service.name" && !value.is_empty())
                    .map(|(_, value)| value.clone())
            })
            .unwrap_or_else(|| DEFAULT_SERVICE_NAME.to_owned());

        resource_attributes.retain(|(key, _)| key != "service.name" && key != "eth.node.id");

        Ok(Self {
            endpoint,
            headers,
            gzip,
            timeout,
            node_id,
            service_name,
            resource_attributes,
        })
    }
}

// `key=value` pairs separated by commas, with percent-encoded values.
fn parse_pairs(pairs: &str) -> Result<Vec<(String, String)>> {
    pairs
        .split(',')
        .filter(|pair| !pair.trim().is_empty())
        .map(|pair| {
            let (key, value) = pair
                .split_once('=')
                .with_context(|| format!("{pair:?} is not a key=value pair"))?;

            Ok((key.trim().to_owned(), percent_decode(value.trim())?))
        })
        .collect()
}

fn percent_decode(encoded: &str) -> Result<String> {
    let mut bytes = Vec::with_capacity(encoded.len());
    let mut rest = encoded.as_bytes();

    while let Some((&byte, tail)) = rest.split_first() {
        if byte == b'%' {
            let digits = tail.get(..2).context("truncated percent escape")?;
            let digits = core::str::from_utf8(digits)?;
            bytes.push(u8::from_str_radix(digits, 16)?);
            rest = tail.get(2..).unwrap_or_default();
        } else {
            bytes.push(byte);
            rest = tail;
        }
    }

    Ok(String::from_utf8(bytes)?)
}

/// The exporter-health counters every emitting process exposes.
#[derive(Clone)]
pub struct Health {
    generated: IntCounterVec,
    dropped: IntCounterVec,
    export_errors: IntCounter,
    pub summary_evictions: IntCounterVec,
}

impl Health {
    fn register() -> Result<Self> {
        let health = Self {
            generated: IntCounterVec::new(
                Opts::new(
                    "pq_measurement_generated_total",
                    "PQ measurement records constructed for export",
                ),
                &["event"],
            )?,
            dropped: IntCounterVec::new(
                Opts::new(
                    "pq_measurement_dropped_total",
                    "PQ measurement records terminally discarded by this sender",
                ),
                &["event", "reason"],
            )?,
            export_errors: IntCounter::new(
                "pq_measurement_export_errors_total",
                "Failed OTLP export calls, one per call",
            )?,
            summary_evictions: IntCounterVec::new(
                Opts::new(
                    "pq_measurement_summary_evictions_total",
                    "Retained PQ measurement summary state evicted before its record was built",
                ),
                &["event"],
            )?,
        };

        for event in EVENTS {
            health.generated.with_label_values(&[event]);

            for reason in DROP_REASONS {
                health.dropped.with_label_values(&[event, reason]);
            }
        }

        for reason in DROP_REASONS {
            health.dropped.with_label_values(&[UNKNOWN_EVENT, reason]);
        }

        for event in [
            "pq.aggregate_processed",
            "pq.duty_completed",
            "pq.aggregate_traffic",
            "eth.cl.object_received",
            "eth.cl.object_processed",
            "eth.cl.object_stage",
        ] {
            health.summary_evictions.with_label_values(&[event]);
        }

        let registry = prometheus::default_registry();
        registry.register(Box::new(health.generated.clone()))?;
        registry.register(Box::new(health.dropped.clone()))?;
        registry.register(Box::new(health.export_errors.clone()))?;
        registry.register(Box::new(health.summary_evictions.clone()))?;

        Ok(health)
    }

    fn drop_records(&self, event: &str, reason: &str, count: u64) {
        self.dropped
            .with_label_values(&[event, reason])
            .inc_by(count);
    }
}

struct Record {
    event: &'static str,
    log: LogRecord,
}

pub struct Exporter {
    sender: Sender<Record>,
    pub health: Health,
}

impl Exporter {
    pub fn start(config: Config, process_id: &str, instrumentation_revision: &str) -> Result<Self> {
        let health = Health::register()?;

        let Config {
            endpoint,
            headers,
            gzip,
            timeout,
            node_id,
            service_name,
            resource_attributes,
        } = config;

        let mut attributes = vec![
            key_value("service.name".to_owned(), service_name.into()),
            key_value("service.instance.id".to_owned(), process_id.into()),
            key_value("eth.node.id".to_owned(), node_id.into()),
        ];

        attributes.extend(
            resource_attributes
                .into_iter()
                .map(|(key, value)| key_value(key, Value::from(value))),
        );

        let resource = Resource {
            attributes,
            ..Resource::default()
        };

        let scope = InstrumentationScope {
            name: "grandine.pq_telemetry".to_owned(),
            version: instrumentation_revision.to_owned(),
            ..InstrumentationScope::default()
        };

        let endpoint = Endpoint::from_shared(endpoint)?.timeout(timeout);
        let (sender, receiver) = mpsc::channel(QUEUE_CAPACITY);

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;

        let batches = Batches {
            receiver,
            headers,
            resource,
            scope,
            health: health.clone(),
        };

        thread::Builder::new()
            .name("pq-telemetry".to_owned())
            .spawn(move || {
                runtime.block_on(async {
                    // The lazy channel spawns its connection task on the current runtime.
                    let client = LogsServiceClient::new(endpoint.connect_lazy());

                    let client = if gzip {
                        client.send_compressed(CompressionEncoding::Gzip)
                    } else {
                        client
                    };

                    batches.run(client).await;
                });
            })?;

        Ok(Self { sender, health })
    }

    /// Never waits: a full queue drops the record.
    pub fn submit(&self, event: &'static str, log: LogRecord) {
        self.health.generated.with_label_values(&[event]).inc();

        match self.sender.try_send(Record { event, log }) {
            Ok(()) => {}
            Err(TrySendError::Full(_)) => self.health.drop_records(event, "queue_full", 1),
            Err(TrySendError::Closed(_)) => self.health.drop_records(event, "export_failed", 1),
        }
    }
}

struct Batches {
    receiver: Receiver<Record>,
    headers: MetadataMap,
    resource: Resource,
    scope: InstrumentationScope,
    health: Health,
}

impl Batches {
    async fn run(mut self, mut client: LogsServiceClient<Channel>) {
        while let Some(first) = self.receiver.recv().await {
            let mut batch = vec![first];
            let deadline = Instant::now() + BATCH_DELAY;

            while batch.len() < MAX_BATCH_SIZE {
                match tokio::time::timeout_at(deadline, self.receiver.recv()).await {
                    Ok(Some(record)) => batch.push(record),
                    Ok(None) | Err(_) => break,
                }
            }

            self.export(&mut client, batch).await;
        }
    }

    async fn export(&self, client: &mut LogsServiceClient<Channel>, batch: Vec<Record>) {
        let mut events = HashMap::<&'static str, u64>::new();
        let mut log_records = Vec::with_capacity(batch.len());

        for Record { event, log } in batch {
            *events.entry(event).or_default() += 1;
            log_records.push(log);
        }

        let submitted = log_records.len();

        let request = ExportLogsServiceRequest {
            resource_logs: vec![ResourceLogs {
                resource: Some(self.resource.clone()),
                scope_logs: vec![ScopeLogs {
                    scope: Some(self.scope.clone()),
                    log_records,
                    ..ScopeLogs::default()
                }],
                ..ResourceLogs::default()
            }],
        };

        for attempt in 1..=MAX_EXPORT_ATTEMPTS {
            let mut tonic_request = tonic::Request::new(request.clone());
            *tonic_request.metadata_mut() = self.headers.clone();

            match client.export(tonic_request).await {
                Ok(response) => {
                    let rejected = response
                        .into_inner()
                        .partial_success
                        .map_or(0, |partial_success| partial_success.rejected_log_records);

                    match u64::try_from(rejected) {
                        Ok(0) => {}
                        Ok(rejected) if rejected <= submitted as u64 => {
                            // A count without identities can only be attributed to a lone family.
                            let event = match events.keys().collect::<Vec<_>>().as_slice() {
                                [event] => event,
                                _ => UNKNOWN_EVENT,
                            };

                            self.health.drop_records(event, "export_rejected", rejected);
                        }
                        _ => {
                            warn_with_peers!(
                                "OTLP collector rejected {rejected} of {submitted} PQ telemetry \
                                 records, which is not a valid count",
                            );

                            self.health.export_errors.inc();
                            self.drop_batch(&events, "export_failed");
                        }
                    }

                    return;
                }
                Err(status) => {
                    self.health.export_errors.inc();

                    let retryable = matches!(
                        status.code(),
                        Code::Unavailable
                            | Code::ResourceExhausted
                            | Code::Aborted
                            | Code::Cancelled
                            | Code::DeadlineExceeded
                            | Code::OutOfRange
                            | Code::DataLoss,
                    );

                    if !retryable {
                        warn_with_peers!("failed to export PQ telemetry records: {status}");
                        self.drop_batch(&events, "export_failed");
                        return;
                    }

                    if attempt < MAX_EXPORT_ATTEMPTS {
                        tokio::time::sleep(Duration::from_secs(attempt.into())).await;
                    } else {
                        warn_with_peers!("failed to export PQ telemetry records: {status}");
                        self.drop_batch(&events, "retry_exhausted");
                    }
                }
            }
        }
    }

    fn drop_batch(&self, events: &HashMap<&'static str, u64>, reason: &str) {
        for (event, count) in events {
            self.health.drop_records(event, reason, *count);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_percent_encoded_pairs() -> Result<()> {
        assert_eq!(
            parse_pairs("eth.node.id=grandine-1, deployment=pq%2Cdevnet-1")?,
            [
                ("eth.node.id".to_owned(), "grandine-1".to_owned()),
                ("deployment".to_owned(), "pq,devnet-1".to_owned()),
            ],
        );

        parse_pairs("no-equals-sign").expect_err("not a pair");
        percent_decode("%2").expect_err("truncated escape");

        Ok(())
    }
}
