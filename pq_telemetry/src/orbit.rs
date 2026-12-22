//! `orbit`: local proposal duties, PQ attestation packing and the verification of the ordinary
//! attestation signatures in blocks.

use std::collections::HashMap;

use ssz::H256;
use types::{
    phase0::primitives::{ForkDigest, Slot, ValidatorIndex},
    preset::{Mainnet, Medalla, Minimal, Preset, PresetName},
};

use crate::{
    INSTRUMENTATION_REVISION, Point, Telemetry,
    cl::{PublishResult, closed},
    value::{Value, hex},
};

const CONTEXT: &str = "eth.orbit.context";
const DUTY_SCHEDULED: &str = "eth.orbit.duty_scheduled";
const DUTY_COMPLETED: &str = "eth.orbit.duty_completed";
const PROPOSAL_ATTEMPT: &str = "eth.orbit.proposal_attempt";
const BLOCK_VERIFICATION: &str = "eth.orbit.block_verification";

// A duty without a known outcome this many slots after its slot closes as unknown.
const DUTY_TIMEOUT_SLOTS: u64 = 2;
const MAX_PENDING_PACKINGS: usize = 16;

/// Why a proposal duty ended without a publication.
#[derive(Clone, Copy)]
pub enum DutyFailure {
    Construction,
    Signing,
    Publication,
    /// The beacon node built a block for another slot or proposer, as the head changed.
    Reorg,
}

/// Counts of one call to the PQ attestation packer.
#[derive(Clone, Copy, Default)]
pub struct PackingCounts {
    pub eligible_core: u64,
    pub eligible_orbit: u64,
    /// Whether every candidate was assessed, rather than stopping at the signature limit.
    pub eligible_complete: bool,
    pub selected_core: u64,
    pub selected_orbit: u64,
}

pub struct Packing {
    pub started: Point,
    pub selection_cut: Point,
    pub finished: Point,
    /// `None` if the packer failed.
    pub counts: Option<PackingCounts>,
    pub reserved_signatures: u64,
    pub ordinary_limit: u64,
}

struct Duty {
    id: String,
    // Slot start, in nanoseconds since the Unix epoch.
    scheduled_ns: u128,
    attempt: Option<String>,
    block_root: Option<H256>,
    publication: Option<(Option<String>, Option<Point>, bool)>,
    publish_returned: bool,
}

#[derive(Default)]
pub struct State {
    duties: HashMap<(Slot, ValidatorIndex), Duty>,
    packings: Vec<(Slot, Packing)>,
}

fn signature_limits<P: Preset>() -> Value {
    Value::Map(vec![
        ("total", P::MAX_ATTESTATION_SIGNATURES_PER_BLOCK.into()),
        (
            "orbit",
            P::MAX_ORBIT_ATTESTATION_SIGNATURES_PER_BLOCK.into(),
        ),
        (
            "attester_slashing",
            P::MAX_ATTESTER_SLASHING_SIGNATURES_PER_BLOCK.into(),
        ),
        ("xmss_signature_bytes", xmss::SIGNATURE_SIZE.into()),
    ])
}

pub fn emit_context(
    telemetry: &Telemetry,
    chain: Value,
    client_revision: String,
    fork_digest: ForkDigest,
) {
    let hook = |description: &'static str| {
        Value::Map(vec![
            ("status", "available".into()),
            ("description", description.into()),
        ])
    };

    let signature_limits = match telemetry.preset {
        PresetName::Mainnet => signature_limits::<Mainnet>(),
        PresetName::Minimal => signature_limits::<Minimal>(),
        PresetName::Medalla => signature_limits::<Medalla>(),
    };

    let data = vec![
        ("chain", chain),
        ("fork_digest", hex(fork_digest).into()),
        ("client_revision", client_revision.into()),
        ("instrumentation_revision", INSTRUMENTATION_REVISION.into()),
        (
            "deployment_ref",
            format!("deployment/{}", telemetry.node_id).into(),
        ),
        ("clock", telemetry.clock()),
        (
            "hooks",
            Value::Map(vec![
                (
                    "duty",
                    hook(
                        "validator::Validator::propose of the validator in this process, on the \
                         beacon node's head at slot start: a duty is known once a local key is \
                         the slot's proposer, so discovery is at the slot. Failures close it at \
                         RANDAO signing, block production, block signing or publication. A \
                         returned publication closes it when eth2_libp2p reports the gossipsub \
                         publication of a block with that slot and proposer. Otherwise it closes \
                         as unknown two slots after its slot. No client deadline abandons a \
                         duty. Validators of a separate validator client are not covered.",
                    ),
                ),
                (
                    "packing",
                    hook(
                        "operation_pools::Pool::pack_pq_attestations: started before taking the \
                         read lock of the PQ attestation pool, selection cut once it is held, \
                         finished when IzarAttestations::pack returns. Eligible counts are \
                         attester and data pairs that would set a new participation flag, \
                         examined until the total signature limit stops the packer. The proposal \
                         attempt spans BlockBuildContext::produce_beacon_block on a PQ state and \
                         takes the packing of its slot. The attester slashing reservation is the \
                         signature count of the slashings already chosen for the block.",
                    ),
                ),
                (
                    "verification",
                    hook(
                        "transition_functions::izar::block_processing::verify_body_signatures: \
                         from before the first attestation to after the last, inline on the \
                         calling thread; each attestation's XMSS signatures are verified in \
                         parallel and verification stops at the first invalid one. There is no \
                         signature cache, so every position is a fresh verification. Covers \
                         every caller that verifies signatures: gossip, requested and API \
                         blocks and sync. Blocks built locally are not verified here.",
                    ),
                ),
            ]),
        ),
        ("signature_limits", signature_limits),
    ];

    let timestamp = telemetry.now();

    telemetry.emit_orbit(CONTEXT, timestamp, data, None);
}

fn duty_ref(telemetry: &Telemetry, id: &str) -> Value {
    telemetry.reference(id)
}

fn slot_start_ns(telemetry: &Telemetry, slot: Slot) -> Option<u128> {
    let (genesis_ns, slot_ns) = telemetry.schedule.get()?;
    genesis_ns.checked_add(slot_ns.checked_mul(u128::from(slot))?)
}

/// Records a local proposal duty, known at the slot.
pub fn proposal_duty_known(slot: Slot, proposer_index: ValidatorIndex) {
    let Some(telemetry) = crate::orbit() else {
        return;
    };

    let known = telemetry.now();
    expire_duties(telemetry, known);

    let Some(scheduled_ns) = slot_start_ns(telemetry, slot) else {
        return;
    };

    let id = telemetry.new_id("duty");

    let duty = Duty {
        id: id.clone(),
        scheduled_ns,
        attempt: None,
        block_root: None,
        publication: None,
        publish_returned: false,
    };

    if telemetry
        .orbit_state()
        .duties
        .insert((slot, proposer_index), duty)
        .is_some()
    {
        return;
    }

    let data = vec![
        ("duty", duty_ref(telemetry, &id)),
        ("revision", 0_u64.into()),
        ("slot", slot.into()),
        ("proposer_index", proposer_index.into()),
        ("known", telemetry.point(known)),
        ("scheduled_publish_unix_ns", scheduled_ns.to_string().into()),
    ];

    telemetry.emit_orbit(DUTY_SCHEDULED, known, data, None);
}

/// Closes a local proposal duty that ended without a publication.
pub fn proposal_duty_failed(slot: Slot, proposer_index: ValidatorIndex, failure: DutyFailure) {
    let Some(telemetry) = crate::orbit() else {
        return;
    };

    let Some(duty) = telemetry
        .orbit_state()
        .duties
        .remove(&(slot, proposer_index))
    else {
        return;
    };

    let (outcome, reason) = match failure {
        DutyFailure::Construction => ("failed", "construction"),
        DutyFailure::Signing => ("failed", "signing"),
        DutyFailure::Publication => ("failed", "publication"),
        DutyFailure::Reorg => ("cancelled", "reorg"),
    };

    emit_duty_completed(
        telemetry,
        (slot, proposer_index),
        &duty,
        (telemetry.now(), "resolved"),
        (outcome, reason),
    );
}

/// Records the root of the signed block of a local proposal duty.
pub fn proposal_duty_signed(slot: Slot, proposer_index: ValidatorIndex, block_root: H256) {
    let Some(telemetry) = crate::orbit() else {
        return;
    };

    if let Some(duty) = telemetry
        .orbit_state()
        .duties
        .get_mut(&(slot, proposer_index))
    {
        duty.block_root = Some(block_root);
    }
}

/// Records that the validator's publication request returned successfully.
pub fn proposal_duty_publish_returned(slot: Slot, proposer_index: ValidatorIndex) {
    let Some(telemetry) = crate::orbit() else {
        return;
    };

    let key = (slot, proposer_index);

    let duty = {
        let mut state = telemetry.orbit_state();

        let Some(duty) = state.duties.get_mut(&key) else {
            return;
        };

        duty.publish_returned = true;

        if duty.publication.is_none() {
            return;
        }

        state.duties.remove(&key)
    };

    if let Some(duty) = duty {
        close_published(telemetry, key, &duty);
    }
}

/// Records a gossipsub publication of a block. `cl_publication` is the ID of its CL publication
/// record, if `cl` is selected.
pub fn block_published(
    slot: Slot,
    proposer_index: ValidatorIndex,
    cl_publication: Option<String>,
    invoked: Option<Point>,
    result: &PublishResult,
) {
    let Some(telemetry) = crate::orbit() else {
        return;
    };

    let key = (slot, proposer_index);
    let accepted = matches!(result, PublishResult::Accepted(_));

    let duty = {
        let mut state = telemetry.orbit_state();

        let Some(duty) = state.duties.get_mut(&key) else {
            return;
        };

        // The first publication decides the duty.
        if duty.publication.is_some() {
            return;
        }

        duty.publication = Some((cl_publication, invoked, accepted));

        if !duty.publish_returned {
            return;
        }

        state.duties.remove(&key)
    };

    if let Some(duty) = duty {
        close_published(telemetry, key, &duty);
    }
}

fn close_published(telemetry: &Telemetry, key: (Slot, ValidatorIndex), duty: &Duty) {
    let accepted = duty
        .publication
        .as_ref()
        .is_some_and(|(_, _, accepted)| *accepted);

    let outcome = if accepted {
        ("published", "none")
    } else {
        ("failed", "publication")
    };

    emit_duty_completed(telemetry, key, duty, (telemetry.now(), "resolved"), outcome);
}

fn expire_duties(telemetry: &Telemetry, now: Point) {
    let Some((_, slot_ns)) = telemetry.schedule.get() else {
        return;
    };

    let timeout_ns = slot_ns.saturating_mul(u128::from(DUTY_TIMEOUT_SLOTS));

    let expired = telemetry
        .orbit_state()
        .duties
        .extract_if(|_, duty| now.unix_ns.saturating_sub(duty.scheduled_ns) >= timeout_ns)
        .collect::<Vec<_>>();

    for (key, duty) in expired {
        emit_duty_completed(
            telemetry,
            key,
            &duty,
            (now, "expired"),
            ("unknown", "other"),
        );
    }
}

/// Closes duties that have had no outcome for too long.
pub fn tick() {
    if let Some(telemetry) = crate::orbit() {
        expire_duties(telemetry, telemetry.now());
    }
}

fn emit_duty_completed(
    telemetry: &Telemetry,
    (slot, proposer_index): (Slot, ValidatorIndex),
    duty: &Duty,
    (closed_at, cause): (Point, &'static str),
    (outcome, reason): (&'static str, &'static str),
) {
    let published = outcome == "published";

    // Missing values of a duty that never got this far.
    let unreached = if outcome == "unknown" {
        "not_exposed"
    } else {
        "not_reached"
    };

    let (cl_publication, published_at) = match &duty.publication {
        Some((cl_publication, invoked, _)) => (
            cl_publication.as_deref().map_or_else(
                || Value::missing("not_applicable"),
                |id| telemetry.reference(id),
            ),
            match invoked {
                Some(invoked) if published => telemetry.point(*invoked),
                Some(_) => Value::missing("not_reached"),
                None => Value::missing("not_exposed"),
            },
        ),
        None => (Value::missing(unreached), Value::missing(unreached)),
    };

    let data = vec![
        ("duty", duty_ref(telemetry, &duty.id)),
        ("revision", 0_u64.into()),
        ("slot", slot.into()),
        ("proposer_index", proposer_index.into()),
        ("closed", closed(telemetry, closed_at, cause)),
        ("outcome", outcome.into()),
        ("reason", reason.into()),
        (
            "proposal_attempt",
            duty.attempt
                .as_deref()
                .map_or_else(|| Value::missing(unreached), |id| telemetry.reference(id)),
        ),
        (
            "block_root",
            duty.block_root
                .map_or_else(|| Value::missing(unreached), |root| hex(root).into()),
        ),
        ("cl_publication", cl_publication),
        ("published_at", published_at),
    ];

    let error_type = (outcome == "failed").then_some(reason);

    telemetry.emit_orbit(DUTY_COMPLETED, closed_at, data, error_type);
}

/// Records one call to the PQ attestation packer for a block at `slot`.
pub fn packing(slot: Slot, packing: Packing) {
    let Some(telemetry) = crate::orbit() else {
        return;
    };

    let mut state = telemetry.orbit_state();

    if state.packings.len() >= MAX_PENDING_PACKINGS {
        state.packings.remove(0);
    }

    state.packings.push((slot, packing));
}

/// Records one block construction attempt on a PQ state.
pub fn proposal_attempt(
    slot: Slot,
    proposer_index: ValidatorIndex,
    parent_root: H256,
    built: bool,
) {
    let Some(telemetry) = crate::orbit() else {
        return;
    };

    let closed_at = telemetry.now();
    let id = telemetry.new_id("proposal-attempt");

    let (duty, packing) = {
        let mut state = telemetry.orbit_state();

        let duty = state.duties.get_mut(&(slot, proposer_index)).map(|duty| {
            duty.attempt = Some(id.clone());
            duty.id.clone()
        });

        let packing = state
            .packings
            .iter()
            .rposition(|(packed_slot, _)| *packed_slot == slot)
            .map(|index| state.packings.remove(index).1);

        state
            .packings
            .retain(|(packed_slot, _)| *packed_slot > slot);

        (duty, packing)
    };

    let duty = duty.map_or_else(
        || Value::missing("not_exposed"),
        |duty| {
            Value::Map(vec![
                ("duty", duty_ref(telemetry, &duty)),
                ("revision", 0_u64.into()),
            ])
        },
    );

    let (outcome, reason) = if built {
        ("built", "none")
    } else {
        ("failed", "construction")
    };

    let data = vec![
        ("attempt", telemetry.reference(&id)),
        ("duty", duty),
        ("slot", slot.into()),
        ("proposer_index", proposer_index.into()),
        ("closed", closed(telemetry, closed_at, "resolved")),
        ("outcome", outcome.into()),
        ("reason", reason.into()),
        ("candidate_root", Value::missing("not_exposed")),
        ("packing", packing_value(telemetry, packing.as_ref())),
        ("parent_root", hex(parent_root).into()),
    ];

    let error_type = (outcome == "failed").then_some(reason);

    telemetry.emit_orbit(PROPOSAL_ATTEMPT, closed_at, data, error_type);
}

fn packing_value(telemetry: &Telemetry, packing: Option<&Packing>) -> Value {
    let Some(packing) = packing else {
        let missing = || Value::missing("not_reached");

        return Value::Map(vec![
            ("selection_cut", missing()),
            ("started", missing()),
            ("finished", missing()),
            ("outcome", "not_reached".into()),
            ("eligible", missing()),
            ("selected", missing()),
            ("attester_slashing", missing()),
            ("ordinary_limit", missing()),
        ]);
    };

    let Packing {
        started,
        selection_cut,
        finished,
        counts,
        reserved_signatures,
        ordinary_limit,
    } = *packing;

    let (outcome, eligible, selected) = match counts {
        Some(counts) => (
            "completed",
            Value::Map(vec![
                (
                    "scope",
                    if counts.eligible_complete {
                        "snapshot"
                    } else {
                        "examined"
                    }
                    .into(),
                ),
                ("core", counts.eligible_core.into()),
                ("orbit", counts.eligible_orbit.into()),
            ]),
            Value::Map(vec![
                ("core", counts.selected_core.into()),
                ("orbit", counts.selected_orbit.into()),
            ]),
        ),
        None => (
            "failed",
            Value::missing("not_exposed"),
            Value::missing("not_reached"),
        ),
    };

    Value::Map(vec![
        ("selection_cut", telemetry.point(selection_cut)),
        ("started", telemetry.point(started)),
        ("finished", telemetry.point(finished)),
        ("outcome", outcome.into()),
        ("eligible", eligible),
        ("selected", selected),
        (
            "attester_slashing",
            Value::Map(vec![
                ("selected", reserved_signatures.into()),
                ("reserved", reserved_signatures.into()),
            ]),
        ),
        ("ordinary_limit", ordinary_limit.into()),
    ])
}

/// The current time, if `orbit` is selected.
#[must_use]
pub fn verification_started() -> Option<Point> {
    crate::orbit().map(Telemetry::now)
}

/// Records the verification of the ordinary attestation signatures of a block.
///
/// `verified` is the number of signatures in the attestations that passed. `invalid` tells an
/// invalid signature from another error, for a failed verification.
pub fn block_verification(
    slot: Slot,
    block_root: impl FnOnce() -> H256,
    started: Point,
    input_signatures: u64,
    result: Result<u64, bool>,
) {
    let Some(telemetry) = crate::orbit() else {
        return;
    };

    let finished = telemetry.now();
    let id = telemetry.new_id("block-verification");

    let (outcome, reason, coverage, fresh, cache_hits) = match result {
        Ok(verified) => (
            "valid",
            "none",
            "complete",
            Value::from(verified),
            Value::from(0_u64),
        ),
        // Verification stops at the first invalid signature, on parallel workers.
        Err(true) => (
            "invalid",
            "invalid_signature",
            "not_exposed",
            Value::missing("not_exposed"),
            Value::missing("not_exposed"),
        ),
        Err(false) => (
            "failed",
            "other",
            "not_exposed",
            Value::missing("not_exposed"),
            Value::missing("not_exposed"),
        ),
    };

    // An empty block calls no verification.
    let (started, finished) = if input_signatures == 0 {
        (
            Value::missing("not_applicable"),
            Value::missing("not_applicable"),
        )
    } else {
        (telemetry.point(started), telemetry.point(finished))
    };

    let closed_at = telemetry.now();

    let data = vec![
        ("attempt", telemetry.reference(&id)),
        ("slot", slot.into()),
        ("block_root", hex(block_root()).into()),
        ("cl_processing", Value::missing("not_exposed")),
        ("closed", closed(telemetry, closed_at, "resolved")),
        ("outcome", outcome.into()),
        ("reason", reason.into()),
        ("started", started),
        ("finished", finished),
        ("counts_coverage", coverage.into()),
        ("input_signatures", input_signatures.into()),
        ("fresh_verifications", fresh),
        ("cache_hits", cache_hits),
    ];

    let error_type = matches!(outcome, "invalid" | "failed").then_some(reason);

    telemetry.emit_orbit(BLOCK_VERIFICATION, closed_at, data, error_type);
}
