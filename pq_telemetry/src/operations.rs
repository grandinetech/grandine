//! `pq.operation_admitted` and `pq.operation_completed`: one record pair per prover backend call.

use core::{
    cell::Cell,
    sync::atomic::{AtomicU64, Ordering},
};
use std::time::Instant;

use pq_prover::{Error as ProverError, ProverBackend, Statement};
use xmss::XmssSignature;

use crate::{Point, Telemetry, duties::DutyRef, value::Value};

thread_local! {
    static BACKEND_CALL: Cell<Option<(Point, Point)>> = const { Cell::new(None) };
}

/// Runs a prover backend call, recording its boundaries for [`Operation::take_backend_call`] on
/// the same thread.
pub fn backend_call<T>(call: impl FnOnce() -> T) -> T {
    let Some(telemetry) = crate::pq() else {
        return call();
    };

    let started = telemetry.now();
    let output = call();
    let finished = telemetry.now();

    BACKEND_CALL.set(Some((started, finished)));

    output
}

enum Workload {
    Committee {
        vote_slot: u64,
        committee_index: u64,
        committees_per_slot: u64,
        committee_members: usize,
        signatures: usize,
    },
    Merge {
        proposal_slot: u64,
        vote_slots: Vec<u64>,
        input_proofs: usize,
        input_messages: usize,
        attempt_index: u64,
        claims: u64,
    },
}

#[derive(Clone, Copy)]
pub enum ReadyKind {
    Committee,
    Proposal,
    Reusable,
}

pub enum OperationOutcome {
    Success {
        proof_bytes: usize,
        ready_kind: ReadyKind,
    },
    Failed,
    DiscardedLate,
}

pub struct Operation {
    id: String,
    duty: Option<DutyRef>,
    workload: Workload,
    queued: Point,
    backend_call: Option<(Point, Point)>,
}

/// Admits a committee proof. `position` is the aggregator position whose cutoff sealed the inputs.
#[must_use]
pub fn committee_operation(
    queued: Point,
    vote_slot: u64,
    committee_index: u64,
    committees_per_slot: u64,
    committee_members: usize,
    signatures: usize,
    position: u32,
) -> Option<Operation> {
    let telemetry = crate::pq()?;

    let duty = telemetry
        .duties()
        .committee_owner(vote_slot, committee_index, position);

    admit(
        telemetry,
        queued,
        duty,
        Workload::Committee {
            vote_slot,
            committee_index,
            committees_per_slot,
            committee_members,
            signatures,
        },
    )
}

/// Admits a merge of `input_proofs` aggregate proofs for the proposal in `proposal_slot`.
/// `claims` is the number of attesters, which the inputs never share.
#[must_use]
pub fn merge_operation(
    queued: Point,
    proposal_slot: u64,
    mut vote_slots: Vec<u64>,
    input_proofs: usize,
    input_messages: usize,
    claims: u64,
) -> Option<Operation> {
    let telemetry = crate::pq()?;

    vote_slots.sort_unstable();
    vote_slots.dedup();

    let (duty, attempt_index) = {
        let mut duties = telemetry.duties();
        (
            duties.proposal_owner(proposal_slot),
            duties.next_merge_attempt(proposal_slot),
        )
    };

    admit(
        telemetry,
        queued,
        duty,
        Workload::Merge {
            proposal_slot,
            vote_slots,
            input_proofs,
            input_messages,
            attempt_index,
            claims,
        },
    )
}

fn admit(
    telemetry: &Telemetry,
    queued: Point,
    duty: Option<DutyRef>,
    workload: Workload,
) -> Option<Operation> {
    // A backend call before this one, which belongs to no operation, must not be taken as its own.
    BACKEND_CALL.set(None);

    let operation = Operation {
        id: telemetry.new_id("operation"),
        duty,
        workload,
        queued,
        backend_call: None,
    };

    let mut data = operation.identity(telemetry);
    data.push(("queued", telemetry.point(queued)));

    telemetry.emit("pq.operation_admitted", queued, data, None);

    Some(operation)
}

impl Operation {
    /// Takes the boundaries of the last [`backend_call`] on this thread.
    pub fn take_backend_call(&mut self) {
        self.backend_call = BACKEND_CALL.take();
    }

    #[must_use]
    pub fn id(&self) -> &str {
        &self.id
    }

    /// Ends the operation. A success is ready now: call this right after installing the result.
    pub fn complete(self, result: &OperationOutcome) {
        let Some(telemetry) = crate::pq() else {
            return;
        };

        let terminal = telemetry.now();

        let (started, backend_finished) = match self.backend_call {
            Some((started, finished)) => (telemetry.point(started), telemetry.point(finished)),
            None => (Value::missing("not_reached"), Value::missing("not_reached")),
        };

        let (outcome, reason) = match result {
            OperationOutcome::Success { .. } => ("success", "none"),
            OperationOutcome::Failed if self.backend_call.is_some() => ("failed", "backend_error"),
            OperationOutcome::Failed => ("failed", "other"),
            OperationOutcome::DiscardedLate => ("discarded_late", "deadline"),
        };

        let mut data = self.identity(telemetry);

        data.extend([
            ("queued", telemetry.point(self.queued)),
            ("started", started),
            ("backend_finished", backend_finished),
        ]);

        if let OperationOutcome::Success {
            proof_bytes,
            ready_kind,
        } = *result
        {
            data.push(("ready", telemetry.point(terminal)));
            data.push(("output_proof_bytes", proof_bytes.into()));
            data.push((
                "ready_kind",
                match ready_kind {
                    ReadyKind::Committee => "committee",
                    ReadyKind::Proposal => "proposal",
                    ReadyKind::Reusable => "reusable",
                }
                .into(),
            ));

            // Every merge is a plan of one call without a baseline.
            if let Workload::Merge { claims, .. } = self.workload {
                data.push(("plan_ready", telemetry.point(terminal)));
                data.push((
                    "claims",
                    Value::Map(vec![
                        ("input_sum", claims.into()),
                        ("input_unique", claims.into()),
                        ("baseline_unique", 0_u64.into()),
                        ("output_unique", claims.into()),
                        ("added_unique", claims.into()),
                    ]),
                ));
            }
        } else {
            data.push(("ready", Value::missing("not_reached")));
        }

        data.extend([
            ("terminal", telemetry.point(terminal)),
            ("timing_scope", "backend".into()),
            ("outcome", outcome.into()),
            ("reason", reason.into()),
        ]);

        let error_type = (outcome != "success").then_some(reason);

        telemetry.emit("pq.operation_completed", terminal, data, error_type);
    }

    fn identity(&self, telemetry: &Telemetry) -> Vec<(&'static str, Value)> {
        let mut data = vec![("operation", telemetry.reference(&self.id))];

        if let Some(duty) = &self.duty {
            data.push(("duty", telemetry.reference(&duty.id)));
            data.push(("duty_revision", 0_u64.into()));
        }

        let purpose = match (&self.workload, &self.duty) {
            (_, None) => "reusable_preparation",
            (Workload::Committee { .. }, Some(_)) => "committee_duty",
            (Workload::Merge { .. }, Some(_)) => "proposal_preparation",
        };

        let workload = match &self.workload {
            Workload::Committee {
                vote_slot,
                committee_index,
                committees_per_slot,
                committee_members,
                signatures,
            } => vec![
                ("kind", "committee".into()),
                ("purpose", purpose.into()),
                ("vote_slot", (*vote_slot).into()),
                ("committee_index", (*committee_index).into()),
                ("committees_per_slot", (*committees_per_slot).into()),
                ("committee_members", (*committee_members).into()),
                ("signatures", (*signatures).into()),
            ],
            Workload::Merge {
                proposal_slot,
                vote_slots,
                input_proofs,
                input_messages,
                attempt_index,
                ..
            } => {
                let sequence = format!("merge-sequence-{proposal_slot}");

                vec![
                    ("kind", "merge".into()),
                    ("purpose", purpose.into()),
                    ("proposal_slot", (*proposal_slot).into()),
                    (
                        "vote_slots",
                        Value::Array(vote_slots.iter().copied().map(Value::from).collect()),
                    ),
                    ("input_proofs", (*input_proofs).into()),
                    ("raw_signatures", 0_u64.into()),
                    ("input_messages", (*input_messages).into()),
                    ("sequence", telemetry.reference(&sequence)),
                    ("attempt_index", (*attempt_index).into()),
                    ("plan", telemetry.reference(&format!("{}-plan", self.id))),
                    ("plan_call_index", 1_u64.into()),
                ]
            }
        };

        data.push(("workload", Value::Map(workload)));
        data
    }
}

/// A [`ProverBackend`] that times its `verify` calls, for `proof_verify_ns`.
pub struct TimedVerifier<'backend> {
    inner: &'backend dyn ProverBackend,
    verify_ns: AtomicU64,
}

impl<'backend> TimedVerifier<'backend> {
    #[must_use]
    pub const fn new(inner: &'backend dyn ProverBackend) -> Self {
        Self {
            inner,
            verify_ns: AtomicU64::new(0),
        }
    }

    /// Time spent in `verify` since the last call.
    pub fn take_verify_ns(&self) -> u64 {
        self.verify_ns.swap(0, Ordering::Relaxed)
    }
}

impl ProverBackend for TimedVerifier<'_> {
    fn name(&self) -> &'static str {
        self.inner.name()
    }

    fn prove(
        &self,
        statements: &[Statement],
        signatures: &[Vec<XmssSignature>],
    ) -> Result<Vec<u8>, ProverError> {
        self.inner.prove(statements, signatures)
    }

    fn merge(&self, children: &[(&[Statement], &[u8])]) -> Result<Vec<u8>, ProverError> {
        self.inner.merge(children)
    }

    fn verify(&self, statements: &[Statement], proof: &[u8]) -> Result<bool, ProverError> {
        let started = Instant::now();
        let result = self.inner.verify(statements, proof);
        let elapsed = u64::try_from(started.elapsed().as_nanos()).unwrap_or(u64::MAX);

        self.verify_ns.fetch_add(elapsed, Ordering::Relaxed);

        result
    }
}
