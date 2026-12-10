//! `pq.duty_scheduled` and `pq.duty_completed` for own aggregators and proposers.
//!
//! Every duty has a single revision: a duty seen again is not rescheduled.

use core::time::Duration;
use std::collections::{BTreeMap, HashMap};

use ssz::H256;

use crate::{
    Point, Telemetry,
    value::{Value, hex},
};

// Duties of older slots are dropped; unfinished ones are counted as evicted.
const RETAIN_SLOTS: u64 = 64;
const COMPLETED: &str = "pq.duty_completed";

#[derive(Clone)]
pub struct DutyRef {
    pub id: String,
}

#[derive(Default)]
pub struct State {
    committees: BTreeMap<(u64, u64, u64), CommitteeDuty>,
    proposals: BTreeMap<u64, ProposalDuty>,
    collections: HashMap<(u64, u64, u32), Point>,
    merge_attempts: BTreeMap<u64, u64>,
}

struct CommitteeDuty {
    id: String,
    position: u32,
    available_signers: Option<usize>,
}

struct ProposalDuty {
    id: String,
    proposer_index: u64,
    selection: Option<Selection>,
}

struct Selection {
    time: Point,
    parent_root: H256,
    operation: Option<String>,
    attestation_records: usize,
    claims_by_slot: Vec<(u64, u64)>,
}

impl State {
    pub fn committee_owner(
        &self,
        slot: u64,
        committee_index: u64,
        position: u32,
    ) -> Option<DutyRef> {
        let duties = self
            .committees
            .range((slot, committee_index, 0)..=(slot, committee_index, u64::MAX))
            .map(|(_, duty)| duty);

        duties
            .clone()
            .find(|duty| duty.position == position)
            .or_else(|| duties.min_by_key(|duty| duty.position))
            .map(|duty| DutyRef {
                id: duty.id.clone(),
            })
    }

    pub fn proposal_owner(&self, slot: u64) -> Option<DutyRef> {
        self.proposals.get(&slot).map(|duty| DutyRef {
            id: duty.id.clone(),
        })
    }

    pub fn next_merge_attempt(&mut self, slot: u64) -> u64 {
        let attempt = self.merge_attempts.entry(slot).or_default();
        *attempt += 1;
        *attempt
    }

    fn prune(&mut self, slot: u64) -> u64 {
        let earliest = slot.saturating_sub(RETAIN_SLOTS);

        let committees = self.committees.split_off(&(earliest, 0, 0));
        let proposals = self.proposals.split_off(&earliest);
        let evicted = self.committees.len() + self.proposals.len();

        self.committees = committees;
        self.proposals = proposals;
        self.merge_attempts = self.merge_attempts.split_off(&earliest);
        self.collections
            .retain(|(collection_slot, _, _), _| earliest <= *collection_slot);

        evicted as u64
    }
}

fn slot_start_ns(telemetry: &Telemetry, slot: u64) -> Option<u128> {
    let (genesis_ns, slot_ns) = *telemetry.schedule.get()?;
    Some(genesis_ns + slot_ns * u128::from(slot))
}

fn record_evictions(telemetry: &Telemetry, evicted: u64) {
    if evicted > 0 {
        telemetry
            .exporter
            .health
            .summary_evictions
            .with_label_values(&[COMPLETED])
            .inc_by(evicted);
    }
}

/// An own aggregator's duty. `collection` and `publish` are offsets from the start of `slot`.
pub struct CommitteeDutyInfo {
    pub slot: u64,
    pub committee_index: u64,
    pub aggregator_index: u64,
    pub position: u32,
    pub committee_members: usize,
    pub committees_per_slot: u64,
    pub collection: Duration,
    pub publish: Duration,
}

pub fn committee_duty_scheduled(info: CommitteeDutyInfo) {
    let Some(telemetry) = crate::pq() else {
        return;
    };

    let CommitteeDutyInfo {
        slot,
        committee_index,
        aggregator_index,
        position,
        committee_members,
        committees_per_slot,
        collection,
        publish,
    } = info;

    let Some(slot_start) = slot_start_ns(telemetry, slot) else {
        return;
    };

    let known = telemetry.now();
    let id = format!("committee-{slot}-{committee_index}-{aggregator_index}");

    let evicted = {
        let mut duties = telemetry.duties();
        let key = (slot, committee_index, aggregator_index);

        if duties.committees.contains_key(&key) {
            return;
        }

        let evicted = duties.prune(slot);

        duties.committees.insert(
            key,
            CommitteeDuty {
                id: id.clone(),
                position,
                available_signers: None,
            },
        );

        evicted
    };

    record_evictions(telemetry, evicted);

    let data = vec![
        ("duty", telemetry.reference(&id)),
        ("revision", 0_u64.into()),
        ("kind", "committee".into()),
        ("slot", slot.into()),
        ("known", telemetry.point(known)),
        (
            "collection_unix_ns",
            (slot_start + collection.as_nanos()).to_string().into(),
        ),
        ("aggregator_position", u64::from(position).into()),
        ("committee_index", committee_index.into()),
        ("committee_members", committee_members.into()),
        ("committees_per_slot", committees_per_slot.into()),
        (
            "scheduled_publish_unix_ns",
            (slot_start + publish.as_nanos()).to_string().into(),
        ),
    ];

    telemetry.emit("pq.duty_scheduled", known, data, None);
}

/// Signatures for the aggregator at `position` stopped being collected.
pub fn committee_collection_closed(slot: u64, committee_index: u64, position: u32) {
    if let Some(telemetry) = crate::pq() {
        let now = telemetry.now();

        telemetry
            .duties()
            .collections
            .entry((slot, committee_index, position))
            .or_insert(now);
    }
}

/// The unique signers of the aggregator's vote data available when it selects an aggregate.
pub fn committee_signers_available(
    slot: u64,
    committee_index: u64,
    aggregator_index: u64,
    available_signers: usize,
) {
    if let Some(telemetry) = crate::pq()
        && let Some(duty) =
            telemetry
                .duties()
                .committees
                .get_mut(&(slot, committee_index, aggregator_index))
    {
        duty.available_signers = Some(available_signers);
    }
}

#[derive(Clone, Copy)]
pub enum CommitteeDutyOutcome {
    /// No aggregate was proven in time.
    NoInputs,
    /// An aggregate received or published already has its attesters.
    Suppressed,
    Failed,
}

/// Ends an aggregator duty that publishes nothing.
pub fn committee_duty_ended(
    slot: u64,
    committee_index: u64,
    aggregator_index: u64,
    outcome: CommitteeDutyOutcome,
) {
    let Some(telemetry) = crate::pq() else {
        return;
    };

    let (outcome, reason) = match outcome {
        CommitteeDutyOutcome::NoInputs => ("no_inputs", "no_inputs"),
        CommitteeDutyOutcome::Suppressed => ("suppressed", "already_covered"),
        CommitteeDutyOutcome::Failed => ("failed", "other"),
    };

    complete_committee_duty(
        telemetry,
        (slot, committee_index, aggregator_index),
        outcome,
        reason,
        vec![],
    );
}

/// Ends an aggregator duty at its libp2p publication. Returns the duty for the publication record.
pub(crate) fn committee_duty_published(
    telemetry: &Telemetry,
    key: (u64, u64, u64),
    publication: &str,
    requested: Point,
    result: Result<(), &'static str>,
    signers: usize,
) -> Option<DutyRef> {
    let mut data = vec![("publication", telemetry.reference(publication))];

    let (outcome, reason) = match result {
        Ok(()) => {
            data.push(("published_at", telemetry.point(requested)));
            data.push(("selected_signers", signers.into()));
            ("published", "none")
        }
        Err(reason @ "duplicate_suppressed") => ("suppressed", reason),
        Err(reason) => ("failed", reason),
    };

    complete_committee_duty(telemetry, key, outcome, reason, data)
}

fn complete_committee_duty(
    telemetry: &Telemetry,
    key: (u64, u64, u64),
    outcome: &'static str,
    reason: &'static str,
    details: Vec<(&'static str, Value)>,
) -> Option<DutyRef> {
    let terminal = telemetry.now();
    let (slot, committee_index, _) = key;

    let (duty, collection_closed) = {
        let mut duties = telemetry.duties();
        let duty = duties.committees.remove(&key)?;

        let collection_closed = duties
            .collections
            .get(&(slot, committee_index, duty.position))
            .or_else(|| duties.collections.get(&(slot, committee_index, 0)))
            .copied();

        (duty, collection_closed)
    };

    let mut data = vec![
        ("duty", telemetry.reference(&duty.id)),
        ("revision", 0_u64.into()),
        ("kind", "committee".into()),
        ("slot", slot.into()),
        ("terminal", telemetry.point(terminal)),
        ("outcome", outcome.into()),
        ("reason", reason.into()),
        (
            "collection_closed",
            telemetry.point_or(collection_closed, "not_reached"),
        ),
    ];

    if let Some(available_signers) = duty.available_signers {
        data.push(("available_signers", available_signers.into()));
    }

    data.extend(details);

    let error_type = (outcome == "failed").then_some(reason);

    telemetry.emit(COMPLETED, terminal, data, error_type);

    Some(DutyRef { id: duty.id })
}

pub fn proposal_duty_scheduled(slot: u64, proposer_index: u64) {
    let Some(telemetry) = crate::pq() else {
        return;
    };

    let Some(slot_start) = slot_start_ns(telemetry, slot) else {
        return;
    };

    let known = telemetry.now();
    let id = format!("proposal-{slot}");

    let evicted = {
        let mut duties = telemetry.duties();

        if duties.proposals.contains_key(&slot) {
            return;
        }

        let evicted = duties.prune(slot);

        duties.proposals.insert(
            slot,
            ProposalDuty {
                id: id.clone(),
                proposer_index,
                selection: None,
            },
        );

        evicted
    };

    record_evictions(telemetry, evicted);

    let data = vec![
        ("duty", telemetry.reference(&id)),
        ("revision", 0_u64.into()),
        ("kind", "proposal".into()),
        ("slot", slot.into()),
        ("known", telemetry.point(known)),
        ("scheduled_publish_unix_ns", slot_start.to_string().into()),
    ];

    telemetry.emit("pq.duty_scheduled", known, data, None);
}

/// The attestations of the proposal in `slot` were selected, with the proof of `operation`.
pub fn proposal_selected(
    slot: u64,
    parent_root: H256,
    selection_time: Option<Point>,
    operation: Option<&str>,
    attestation_records: usize,
    claims_by_slot: Vec<(u64, u64)>,
) {
    let (Some(telemetry), Some(time)) = (crate::pq(), selection_time) else {
        return;
    };

    if let Some(duty) = telemetry.duties().proposals.get_mut(&slot) {
        duty.selection = Some(Selection {
            time,
            parent_root,
            operation: operation.map(ToOwned::to_owned),
            attestation_records,
            claims_by_slot,
        });
    }
}

/// Ends a proposal duty at the libp2p publication of its block.
pub fn block_published(slot: u64, proposer_index: u64, requested: Point, accepted: bool) {
    let Some(telemetry) = crate::pq() else {
        return;
    };

    let terminal = telemetry.now();

    let duty = {
        let mut duties = telemetry.duties();

        match duties.proposals.get(&slot) {
            Some(duty) if duty.proposer_index == proposer_index => duties.proposals.remove(&slot),
            _ => None,
        }
    };

    let Some(duty) = duty else {
        return;
    };

    let (outcome, reason) = if accepted {
        ("published", "none")
    } else {
        ("failed", "other")
    };

    let mut data = vec![
        ("duty", telemetry.reference(&duty.id)),
        ("revision", 0_u64.into()),
        ("kind", "proposal".into()),
        ("slot", slot.into()),
        ("terminal", telemetry.point(terminal)),
        ("outcome", outcome.into()),
        ("reason", reason.into()),
    ];

    match duty.selection {
        Some(Selection {
            time,
            parent_root,
            operation,
            attestation_records,
            claims_by_slot,
        }) => data.extend([
            ("selection_time", telemetry.point(time)),
            (
                "selected_operations",
                Value::Array(
                    operation
                        .iter()
                        .map(|operation| telemetry.reference(operation))
                        .collect(),
                ),
            ),
            ("reused_messages", Value::Array(vec![])),
            ("parent_root", hex(parent_root).into()),
            ("attestation_records", attestation_records.into()),
            (
                "claims_by_slot",
                Value::Array(
                    claims_by_slot
                        .into_iter()
                        .map(|(slot, claims)| {
                            Value::Map(vec![("slot", slot.into()), ("claims", claims.into())])
                        })
                        .collect(),
                ),
            ),
        ]),
        None => data.extend([
            ("selection_time", Value::missing("not_exposed")),
            ("selected_operations", Value::Array(vec![])),
            ("reused_messages", Value::Array(vec![])),
        ]),
    }

    if accepted {
        data.push(("published_at", telemetry.point(requested)));
    }

    let error_type = (!accepted).then_some(reason);

    telemetry.emit(COMPLETED, terminal, data, error_type);
}
