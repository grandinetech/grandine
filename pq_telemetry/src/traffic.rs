//! `pq.aggregate_traffic`: aggregate-topic payload copies in one-second windows of ten buckets.
//!
//! Gossipsub reports every decoded copy and every peer-queue handoff from its polling path, and
//! the network task drains closed windows once a second. Window boundaries are nominal: their UTC
//! is mapped from one UTC/monotonic pair captured when observation starts.

use core::mem;
use std::sync::{Mutex, PoisonError};

use crate::{Point, TELEMETRY, Telemetry, value::Value};

const EVENT: &str = "pq.aggregate_traffic";
const BUCKETS: usize = 10;
const BUCKET_NS: u128 = 100_000_000;
const WINDOW_NS: u128 = 1_000_000_000;
const MAX_CLOSED_WINDOWS: u128 = 8;
const MAX_COUNT: u64 = (1 << 53) - 1;

#[derive(Clone, Copy)]
pub enum TrafficDirection {
    Received,
    Sent,
}

#[derive(Clone, Copy, Default)]
struct Counts {
    payload_bytes: u64,
    message_copies: u64,
    lost: bool,
}

impl Counts {
    fn add(&mut self, bytes: u64) {
        match (
            self.payload_bytes.checked_add(bytes),
            self.message_copies.checked_add(1),
        ) {
            (Some(bytes), Some(copies)) if bytes <= MAX_COUNT && copies <= MAX_COUNT => {
                self.payload_bytes = bytes;
                self.message_copies = copies;
            }
            _ => self.lost = true,
        }
    }

    fn value(self) -> Value {
        if self.lost {
            return Value::missing("not_observed");
        }

        Value::Map(vec![
            ("payload_bytes", self.payload_bytes.into()),
            ("message_copies", self.message_copies.into()),
        ])
    }
}

// Received and sent counts of one topic in one window.
type Window = [[Counts; 2]; BUCKETS];

struct Closed {
    topic: String,
    start: Point,
    close: Point,
    window: Window,
}

pub struct State {
    anchor: Point,
    topics: Vec<String>,
    window: u128,
    counts: Vec<Window>,
}

impl State {
    /// Moves to the window containing `mono_ns`, returning the closed windows to emit and the
    /// number of topic windows dropped because catching up was bounded.
    fn advance(&mut self, mono_ns: u128) -> (Vec<Closed>, u64) {
        let (windows, skipped) = self.advance_windows(mono_ns);

        let closed = windows
            .into_iter()
            .flat_map(|(index, counts)| {
                let start = self.boundary(index);
                let close = self.boundary(index.saturating_add(1));

                self.topics
                    .iter()
                    .zip(counts)
                    .map(move |(topic, window)| Closed {
                        topic: topic.clone(),
                        start,
                        close,
                        window,
                    })
            })
            .collect();

        (closed, skipped)
    }

    fn advance_windows(&mut self, mono_ns: u128) -> (Vec<(u128, Vec<Window>)>, u64) {
        let target = mono_ns.saturating_sub(self.anchor.mono_ns) / WINDOW_NS;

        if target <= self.window {
            return (vec![], 0);
        }

        let empty = vec![Window::default(); self.topics.len()];
        let first = target.saturating_sub(MAX_CLOSED_WINDOWS).max(self.window);
        let skipped = u64::try_from(first - self.window).unwrap_or(u64::MAX);

        let mut closed = Vec::new();

        if skipped == 0 {
            closed.push((self.window, mem::replace(&mut self.counts, empty.clone())));
        } else {
            self.counts.clone_from(&empty);
        }

        // No copy was reported in the windows in between: they are observed zeros.
        let next = self.window.saturating_add(1).max(first);
        closed.extend((next..target).map(|window| (window, empty.clone())));

        self.window = target;

        let topics = u64::try_from(self.topics.len()).unwrap_or(u64::MAX);

        (closed, skipped.saturating_mul(topics))
    }

    fn observe(&mut self, topic: usize, direction: TrafficDirection, mono_ns: u128, bytes: u64) {
        let offset = mono_ns.saturating_sub(self.anchor.mono_ns) % WINDOW_NS;
        let bucket = usize::try_from(offset / BUCKET_NS).unwrap_or(BUCKETS - 1);

        let direction = match direction {
            TrafficDirection::Received => 0,
            TrafficDirection::Sent => 1,
        };

        if let Some(counts) = self
            .counts
            .get_mut(topic)
            .and_then(|window| window.get_mut(bucket))
            .and_then(|bucket| bucket.get_mut(direction))
        {
            counts.add(bytes);
        }
    }

    fn boundary(&self, window: u128) -> Point {
        let offset = window.saturating_mul(WINDOW_NS);

        Point {
            unix_ns: self.anchor.unix_ns.saturating_add(offset),
            mono_ns: self.anchor.mono_ns.saturating_add(offset),
        }
    }
}

/// Starts counting copies on `topics`, the aggregate topics of every PQ fork digest. Copies on
/// other topics are ignored.
pub fn aggregate_traffic_start(topics: Vec<String>) {
    let Some(telemetry) = TELEMETRY.get() else {
        return;
    };

    let state = State {
        anchor: telemetry.now(),
        counts: vec![Window::default(); topics.len()],
        topics,
        window: 0,
    };

    drop(telemetry.traffic.set(Mutex::new(state)));
}

/// Counts one complete compressed payload copy, as reported by the gossipsub payload observer.
pub fn aggregate_traffic_observed(direction: TrafficDirection, topic: &str, bytes: usize) {
    let Some(telemetry) = TELEMETRY.get() else {
        return;
    };

    let Some(traffic) = telemetry.traffic.get() else {
        return;
    };

    let now = telemetry.now();

    let (closed, skipped) = {
        let mut state = traffic.lock().unwrap_or_else(PoisonError::into_inner);

        let Some(index) = state.topics.iter().position(|known| known == topic) else {
            return;
        };

        let closed = state.advance(now.mono_ns);
        let bytes = u64::try_from(bytes).unwrap_or(u64::MAX);

        state.observe(index, direction, now.mono_ns, bytes);

        closed
    };

    emit(telemetry, closed, skipped);
}

/// Emits the windows that have closed. The network task calls this once a second.
pub fn aggregate_traffic_tick() {
    let Some(telemetry) = TELEMETRY.get() else {
        return;
    };

    let Some(traffic) = telemetry.traffic.get() else {
        return;
    };

    let now = telemetry.now();

    let (closed, skipped) = traffic
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .advance(now.mono_ns);

    emit(telemetry, closed, skipped);
}

fn emit(telemetry: &Telemetry, closed: Vec<Closed>, skipped: u64) {
    if skipped > 0 {
        telemetry
            .exporter
            .health
            .summary_evictions
            .with_label_values(&[EVENT])
            .inc_by(skipped);
    }

    for Closed {
        topic,
        start,
        close,
        window,
    } in closed
    {
        let buckets = window
            .into_iter()
            .map(|[received, sent]| {
                Value::Map(vec![("rx", received.value()), ("tx", sent.value())])
            })
            .collect();

        let data = vec![
            ("topic", topic.into()),
            ("window_start", telemetry.point(start)),
            ("bucket_ns", BUCKET_NS.to_string().into()),
            ("rx_scope", scope(RECEIVED_HOOK, "all_received_copies")),
            ("tx_scope", scope(SENT_HOOK, "per_recipient")),
            ("buckets", Value::Array(buckets)),
        ];

        telemetry.emit(EVENT, close, data, None);
    }
}

const RECEIVED_HOOK: &str = "gossipsub::Behaviour payload observer (Inbound) in \
                             on_connection_handler_event: every decoded publish entry, valid or \
                             invalid, before filtering, the snappy transform and deduplication";

const SENT_HOOK: &str = "gossipsub::Behaviour payload observer (Outbound) in send_message: each \
                         copy accepted by a peer's outbound queue, after the snappy transform";

fn scope(code_location: &'static str, copy_basis: &'static str) -> Value {
    Value::Map(vec![
        ("code_location", code_location.into()),
        ("payload_encoding", "compressed".into()),
        ("copy_basis", copy_basis.into()),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state() -> State {
        State {
            anchor: Point {
                unix_ns: 5_000_000_000,
                mono_ns: 300,
            },
            topics: vec!["a".to_owned()],
            window: 0,
            counts: vec![Window::default()],
        }
    }

    fn copies(window: &Window, bucket: usize) -> (u64, u64) {
        let [received, sent] = window[bucket];
        (received.message_copies, sent.message_copies)
    }

    #[test]
    fn copies_land_in_the_bucket_of_their_callback() {
        let mut state = state();

        state.observe(0, TrafficDirection::Received, 300, 10);
        state.observe(0, TrafficDirection::Sent, 300 + 999_999_999, 20);

        let (closed, skipped) = state.advance(300 + 1_000_000_000);

        assert_eq!(skipped, 0);
        assert_eq!(closed.len(), 1);
        assert_eq!(closed[0].start.mono_ns, 300);
        assert_eq!(closed[0].close.unix_ns, 6_000_000_000);
        assert_eq!(copies(&closed[0].window, 0), (1, 0));
        assert_eq!(copies(&closed[0].window, 9), (0, 1));
    }

    #[test]
    fn quiet_windows_are_zeros_and_catch_up_is_bounded() {
        let mut state = state();

        let (closed, skipped) = state.advance_windows(300 + 3 * WINDOW_NS);
        assert_eq!(
            closed.iter().map(|(w, _)| *w).collect::<Vec<_>>(),
            [0, 1, 2]
        );
        assert_eq!(skipped, 0);

        let (closed, skipped) = state.advance_windows(300 + 23 * WINDOW_NS);
        assert_eq!(
            closed.iter().map(|(w, _)| *w).collect::<Vec<_>>(),
            (15..23).collect::<Vec<_>>(),
        );
        assert_eq!(skipped, 12);
        assert_eq!(state.window, 23);
    }

    #[test]
    fn overflow_marks_the_bucket_unobserved() {
        let mut counts = Counts::default();
        counts.add(MAX_COUNT);
        counts.add(1);

        assert!(counts.lost);
    }
}
