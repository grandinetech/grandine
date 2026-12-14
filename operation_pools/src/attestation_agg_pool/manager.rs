use core::{
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};
use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    sync::Arc,
    time::{Instant, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Error, Result};
use bls::PublicKeyBytes;
use clock::{Tick, TickKind};
use dedicated_executor::DedicatedExecutor;
use eth1_api::ApiController;
use features::Feature;
use fork_choice_control::Wait;
use helper_functions::accessors;
use logging::{debug_with_peers, warn_with_peers};
use prometheus_metrics::Metrics;
use std_ext::ArcExt as _;
use tokio::sync::Semaphore;
use tracing::instrument;
use types::{
    combined::{Attestation as CombinedAttestation, BeaconState},
    config::Config,
    gloas::containers::Attestation as GloasAttestation,
    nonstandard::{Phase, RelativeEpoch},
    phase0::primitives::{CommitteeIndex, Epoch, H256, Slot, ValidatorIndex},
    pq::{containers::Attestation as PqAttestation, primitives::AttestationProof},
    preset::Preset,
};
use validator_statistics::ValidatorStatistics;

use crate::{
    attestation_agg_pool::{
        conversion::{compute_pq_on_chain_aggregate, current_state},
        pool::Pool,
        pq_signature_pool::CommitteeSignatures,
        tasks::{
            BestProposableAttestationsTask, ComputeProposerIndicesTask,
            GloasProposableAttestationsTask, InsertAttestationTask, InsertPqAggregateTask,
            PackProposableAttestationsTask, PqProposableAttestationsTask,
            SetCommitteesWithAggregatorsTask, SetRegisteredValidatorsTask,
        },
        types::{AttestationKey, PoolAttestation},
    },
    misc::PoolTask,
};

pub enum PqAggregateToBroadcast<P: Preset> {
    Aggregate(PqAttestation<P>, AttestationProof<P>),
    /// No aggregate of the committee was proven or received.
    NotProven,
    /// An aggregate received or published has all the attesters of each pooled one.
    Redundant,
}

pub struct Manager<P: Preset, W: Wait> {
    controller: ApiController<P, W>,
    dedicated_executor: Arc<DedicatedExecutor>,
    metrics: Option<Arc<Metrics>>,
    pool: Arc<Pool<P>>,
    // One proof at a time. A slot whose first proofs would wait for the previous slot's is skipped.
    pq_proving: Arc<Semaphore>,
    pq_proving_rate: Arc<ProvingRate>,
    validator_statistics: Option<Arc<ValidatorStatistics>>,
}

impl<P: Preset, W: Wait> Manager<P, W> {
    #[must_use]
    pub fn new(
        controller: ApiController<P, W>,
        dedicated_executor: Arc<DedicatedExecutor>,
        metrics: Option<Arc<Metrics>>,
        validator_statistics: Option<Arc<ValidatorStatistics>>,
    ) -> Arc<Self> {
        let chain_config = controller.chain_config().clone_arc();

        Arc::new(Self {
            controller,
            dedicated_executor,
            metrics,
            pool: Arc::new(Pool::new(chain_config)),
            pq_proving: Arc::new(Semaphore::new(1)),
            pq_proving_rate: Arc::default(),
            validator_statistics,
        })
    }

    #[must_use]
    pub fn config(&self) -> &Arc<Config> {
        self.controller.chain_config()
    }

    pub async fn on_tick(&self, tick: Tick) {
        let Tick { slot, kind } = tick;

        match kind {
            TickKind::Propose => {
                self.pool.on_slot(slot).await;
            }
            TickKind::Attest => {
                self.pool.clear_best_proposable_attestations().await;

                if self.config().phase_at_slot::<P>(slot) == Phase::Pq {
                    self.prove_pq_aggregates(slot);
                }
            }
            TickKind::AggregateFourth => {
                let next_slot = slot.saturating_add(1);

                if Feature::AlwaysPrepackAttestations.is_enabled()
                    || self
                        .pool
                        .has_registered_validators_proposing_in_slots(next_slot..=next_slot)
                        .await
                {
                    self.pack_proposable_attestations();
                }
            }
            _ => {}
        }
    }

    pub async fn aggregate_attestations_by_epoch(&self, epoch: Epoch) -> Vec<PoolAttestation<P>> {
        self.pool.aggregate_attestations_by_epoch(epoch).await
    }

    pub async fn best_aggregate_attestation(
        &self,
        key: AttestationKey,
    ) -> Option<PoolAttestation<P>> {
        self.pool.best_aggregate_attestation(key).await
    }

    pub async fn best_aggregate_attestation_by_data_root(
        &self,
        attestation_data_root: H256,
        epoch: Epoch,
    ) -> Option<PoolAttestation<P>> {
        self.pool
            .best_aggregate_attestation_by_data_root(attestation_data_root, epoch)
            .await
    }

    pub async fn best_aggregate_attestation_by_data_root_and_committee_index(
        &self,
        attestation_data_root: H256,
        epoch: Epoch,
        committee_index: CommitteeIndex,
    ) -> Option<PoolAttestation<P>> {
        self.pool
            .best_aggregate_attestation_by_data_root_and_committee_index(
                attestation_data_root,
                epoch,
                committee_index,
            )
            .await
    }

    pub async fn best_proposable_attestations(
        &self,
        beacon_state: Arc<BeaconState<P>>,
    ) -> Result<Vec<PoolAttestation<P>>> {
        self.spawn_task(BestProposableAttestationsTask {
            controller: self.controller.clone_arc(),
            pool: self.pool.clone_arc(),
            beacon_state,
            metrics: self.metrics.clone(),
        })
        .await
    }

    pub fn compute_proposer_indices(&self, beacon_state: Arc<BeaconState<P>>) {
        self.spawn_detached(ComputeProposerIndicesTask {
            pool: self.pool.clone_arc(),
            beacon_state,
        });
    }

    /// The state must reflect parent processing for the final proposal bid.
    pub async fn gloas_proposable_attestations(
        &self,
        scoring_state: Arc<BeaconState<P>>,
    ) -> Result<Vec<GloasAttestation<P>>> {
        self.spawn_task(GloasProposableAttestationsTask {
            controller: self.controller.clone_arc(),
            pool: self.pool.clone_arc(),
            scoring_state,
            metrics: self.metrics.clone(),
        })
        .await
    }

    /// The attestations of a PQ block with the proofs of their committees, in committee order, at
    /// most `max_proofs` of them.
    ///
    /// The state must reflect parent processing for the final proposal bid.
    pub async fn pq_proposable_attestations(
        &self,
        scoring_state: Arc<BeaconState<P>>,
        max_proofs: usize,
    ) -> Result<Vec<(PqAttestation<P>, Vec<AttestationProof<P>>)>> {
        self.spawn_task(PqProposableAttestationsTask {
            controller: self.controller.clone_arc(),
            pool: self.pool.clone_arc(),
            scoring_state,
            max_proofs,
        })
        .await
    }

    /// The pooled PQ aggregate of `key` with the most attesters that no aggregate received or
    /// published has all of ([`should_broadcast_aggregate`]).
    ///
    /// [`should_broadcast_aggregate`]: https://github.com/ethereum/consensus-specs/blob/pq/specs/_features/pq/validator.md#broadcast-aggregate
    pub async fn pq_aggregate_to_broadcast(
        &self,
        key: AttestationKey,
    ) -> Result<PqAggregateToBroadcast<P>> {
        let aggregates = self.pool.pq_aggregates(key).await;

        if aggregates.is_empty() {
            return Ok(PqAggregateToBroadcast::NotProven);
        }

        for aggregate in aggregates {
            let (attestation, mut proofs) = compute_pq_on_chain_aggregate([aggregate.as_ref()])?;

            if self
                .controller
                .is_aggregate_subset_known(&CombinedAttestation::Pq(attestation.clone()))
            {
                continue;
            }

            if let Some(proof) = proofs.pop() {
                return Ok(PqAggregateToBroadcast::Aggregate(attestation, proof));
            }
        }

        Ok(PqAggregateToBroadcast::Redundant)
    }

    pub async fn pq_available_signers(&self, key: AttestationKey) -> usize {
        self.pool.pq_available_signers(key).await
    }

    /// Proves the signatures of `key` collected until the aggregation cutoff of the own aggregator
    /// at `position` in its aggregation committee, unless a pooled aggregate already has all of
    /// their attesters. Waits for earlier proofs until the aggregator's aggregate is due.
    pub fn prove_pq_aggregate_at(&self, key: AttestationKey, position: u32) {
        let controller = self.controller.clone_arc();
        let pool = self.pool.clone_arc();
        let pq_proving = self.pq_proving.clone_arc();
        let pq_proving_rate = self.pq_proving_rate.clone_arc();

        tokio::spawn(async move {
            let config = controller.chain_config().clone_arc();
            let genesis_time = controller.genesis_time();
            let slot = key.data.slot;
            let delay_bps = config
                .aggregator_delay_bps
                .saturating_mul(u64::from(position));

            let until = |due_bps: u64| {
                let now = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default();

                clock::duration_until_due_bps(
                    &config,
                    genesis_time,
                    slot,
                    due_bps.saturating_add(delay_bps),
                    now,
                )
            };

            tokio::time::sleep(until(config.aggregation_cutoff_bps)).await;

            pq_telemetry::committee_collection_closed(slot, key.committee_index, position);

            let now = Instant::now();
            let deadline = now
                .checked_add(until(config.aggregate_due_bps_pq))
                .unwrap_or(now);

            let Some(mut input) = pool.pq_committee_signatures(key).await else {
                return;
            };

            let positions = input.positions().collect::<Vec<_>>();

            if pool.is_covered_by_pq_aggregate(key, &positions).await {
                return;
            }

            let Ok(Ok(_permit)) =
                tokio::time::timeout_at(deadline.into(), pq_proving.acquire_owned()).await
            else {
                warn_with_peers!(
                    "no time to prove the PQ aggregate of committee {} in slot {slot} \
                     for aggregator position {position}",
                    key.committee_index,
                );
                return;
            };

            // Earlier aggregators may have proven more of the signatures while this one waited.
            if let Some(latest) = pool.pq_committee_signatures(key).await {
                input.take_newer_base(latest);
            }

            if pool.is_covered_by_pq_aggregate(key, &positions).await {
                return;
            }

            prove_and_pool(
                &controller,
                &pool,
                &pq_proving_rate,
                input,
                slot,
                deadline,
                deadline.saturating_duration_since(Instant::now()),
                position,
            )
            .await;
        });
    }

    /// Pools a validated PQ aggregate with its proof.
    pub fn insert_pq_aggregate(&self, attestation: PqAttestation<P>, proof: AttestationProof<P>) {
        self.spawn_detached(InsertPqAggregateTask {
            pool: self.pool.clone_arc(),
            attestation,
            proof,
        });
    }

    pub fn insert_attestation(
        &self,
        wait_group: W,
        attestation: Arc<CombinedAttestation<P>>,
        attester_index: Option<ValidatorIndex>,
    ) {
        self.spawn_detached(InsertAttestationTask {
            wait_group,
            pool: self.pool.clone_arc(),
            controller: self.controller.clone_arc(),
            attestation,
            attester_index,
            metrics: self.metrics.clone(),
            validator_statistics: self.validator_statistics.clone(),
        });
    }

    #[instrument(level = "debug", skip_all)]
    pub async fn is_registered_validator(&self, validator_index: ValidatorIndex) -> bool {
        self.pool.is_registered_validator(validator_index).await
    }

    pub fn pack_proposable_attestations(&self) {
        self.spawn_detached(PackProposableAttestationsTask {
            pool: self.pool.clone_arc(),
            controller: self.controller.clone_arc(),
            metrics: self.metrics.clone(),
        });
    }

    pub async fn registered_validator_indices(&self) -> HashSet<ValidatorIndex> {
        self.pool.registered_validator_indices().await
    }

    pub fn set_committees_with_aggregators(
        &self,
        committees_with_aggregators: BTreeMap<Slot, BTreeSet<CommitteeIndex>>,
    ) {
        self.spawn_detached(SetCommitteesWithAggregatorsTask {
            pool: self.pool.clone_arc(),
            committees_with_aggregators,
        });
    }

    pub fn set_registered_validators(
        &self,
        pubkeys: Vec<PublicKeyBytes>,
        prepared_proposer_indices: Vec<ValidatorIndex>,
    ) {
        self.spawn_detached(SetRegisteredValidatorsTask {
            pool: self.pool.clone_arc(),
            controller: self.controller.clone_arc(),
            pubkeys,
            prepared_proposer_indices,
            validator_statistics: self.validator_statistics.clone(),
        });
    }

    pub async fn singular_attestations_by_epoch(
        &self,
        epoch: Epoch,
    ) -> Vec<Arc<PoolAttestation<P>>> {
        self.pool.singular_attestations_by_epoch(epoch).await
    }

    /// Proves aggregates of the PQ signatures of `slot` collected until the aggregation cutoff of
    /// the first aggregator, committee by committee, largest first, until the aggregate is due.
    ///
    /// Committees with many signatures soon after attestations are due are proven then too, so
    /// that at the cutoff only the signatures that arrived since need proving.
    fn prove_pq_aggregates(&self, slot: Slot) {
        let controller = self.controller.clone_arc();
        let pool = self.pool.clone_arc();
        let pq_proving = self.pq_proving.clone_arc();
        let pq_proving_rate = self.pq_proving_rate.clone_arc();

        tokio::spawn(async move {
            let config = controller.chain_config().clone_arc();
            let genesis_time = controller.genesis_time();

            let until = |due_bps| {
                let now = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default();

                clock::duration_until_due_bps(&config, genesis_time, slot, due_bps, now)
            };

            // A quarter of the way to the cutoff: most signatures have arrived, and every moment
            // before the cutoff that a base proof starts is a moment saved at the cutoff.
            let attestation_due_bps =
                config.attestation_due_bps_at(config.phase_at_slot::<P>(slot));
            let early_bps = attestation_due_bps.saturating_add(
                config
                    .aggregation_cutoff_bps
                    .saturating_sub(attestation_due_bps)
                    / 4,
            );

            tokio::time::sleep(until(early_bps)).await;

            let now = Instant::now();
            let cutoff = now
                .checked_add(until(config.aggregation_cutoff_bps))
                .unwrap_or(now);
            let deadline = now
                .checked_add(until(config.aggregate_due_bps_pq))
                .unwrap_or(now);

            prove_pq_bases(
                &controller,
                &pool,
                &pq_proving,
                &pq_proving_rate,
                slot,
                cutoff,
                deadline,
            )
            .await;

            tokio::time::sleep(until(config.aggregation_cutoff_bps)).await;

            let now = Instant::now();
            let deadline = now
                .checked_add(until(config.aggregate_due_bps_pq))
                .unwrap_or(now);
            let mut inputs = pool.seal_pq_signatures(slot).await;

            for input in &inputs {
                pq_telemetry::committee_collection_closed(slot, input.committee_index(), 0);
            }

            if inputs.is_empty() {
                return;
            }

            let Ok(_permit) = pq_proving.try_acquire_owned() else {
                warn_with_peers!(
                    "skipping PQ aggregates of slot {slot}: still proving earlier ones"
                );
                return;
            };

            inputs.sort_by_key(|input| core::cmp::Reverse(input.signature_count()));

            let mut committees_left = inputs.len();

            for input in inputs {
                let left = deadline.saturating_duration_since(Instant::now());

                if left.is_zero() {
                    warn_with_peers!("ran out of time proving PQ aggregates of slot {slot}");
                    break;
                }

                // An even share of the time left, so that every committee gets an aggregate.
                let share = u32::try_from(committees_left)
                    .ok()
                    .and_then(|committees| left.checked_div(committees))
                    .unwrap_or(left);

                committees_left = committees_left.saturating_sub(1);

                if !prove_and_pool(
                    &controller,
                    &pool,
                    &pq_proving_rate,
                    input,
                    slot,
                    deadline,
                    share,
                    0,
                )
                .await
                {
                    break;
                }
            }
        });
    }

    async fn spawn_task<T: PoolTask>(&self, task: T) -> Result<T::Output> {
        self.dedicated_executor
            .spawn(task.run())
            .await
            .map_err(Error::msg)
            .context("attestation aggregation pool task failed")?
    }

    fn spawn_detached(&self, task: impl PoolTask) {
        self.dedicated_executor.spawn(task.run()).detach()
    }
}

// A proof of fewer signatures takes about as long as one of this many, about half a second, as the
// fixed cost of a proof outweighs the cost per signature. Proving them before the cutoff gains
// little, and their time says little about the time per signature.
const MIN_SIGNATURES_PER_PROOF: usize = 256;

// The time per signature of the last proof of at least `MIN_SIGNATURES_PER_PROOF` signatures, kept
// apart for proofs that extend a base, which take longer per signature.
#[derive(Default)]
struct ProvingRate {
    // Zero until a proof is timed.
    prove_nanos_per_signature: AtomicU64,
    extend_nanos_per_signature: AtomicU64,
}

impl ProvingRate {
    const fn nanos_per_signature(&self, extends: bool) -> &AtomicU64 {
        if extends {
            &self.extend_nanos_per_signature
        } else {
            &self.prove_nanos_per_signature
        }
    }

    fn record(&self, elapsed: Duration, signatures: usize, extends: bool) {
        if signatures < MIN_SIGNATURES_PER_PROOF {
            return;
        }

        let nanos = u128::try_from(signatures)
            .ok()
            .and_then(|signatures| elapsed.as_nanos().checked_div(signatures))
            .and_then(|nanos| u64::try_from(nanos).ok())
            .unwrap_or(u64::MAX)
            .max(1);

        self.nanos_per_signature(extends)
            .store(nanos, Ordering::Relaxed);
    }

    // How many signatures prove in a fifth less than `time`, as proofs sometimes take longer than
    // the last one says. Until a proof of the kind is timed, the other kind's rate stands in.
    fn signatures_within(&self, time: Duration, extends: bool) -> Option<usize> {
        let nanos = [extends, !extends]
            .into_iter()
            .map(|extends| self.nanos_per_signature(extends).load(Ordering::Relaxed))
            .find(|nanos| *nanos != 0)?;

        let signatures = time
            .as_nanos()
            .saturating_mul(4)
            .checked_div(5)
            .and_then(|usable| usable.checked_div(u128::from(nanos)))
            .and_then(|signatures| usize::try_from(signatures).ok())
            .unwrap_or(usize::MAX);

        if signatures < MIN_SIGNATURES_PER_PROOF {
            return Some(0);
        }

        Some(signatures)
    }

    // How many signatures an aggregate proves in `budget`, or in `time_left` if no proof fits in
    // `budget`. Without a base it proves at least `MIN_SIGNATURES_PER_PROOF`: only a proof times
    // the rate again, so a slow one must not stop proving for good.
    fn aggregate_limit(
        &self,
        budget: Duration,
        time_left: Duration,
        extends: bool,
    ) -> Option<usize> {
        let limit = match self.signatures_within(budget, extends) {
            Some(0) => self.signatures_within(time_left, extends),
            limit => limit,
        };

        if extends {
            limit
        } else {
            limit.map(|limit| limit.max(MIN_SIGNATURES_PER_PROOF))
        }
    }
}

// Proves bases for the aggregates of `slot` until `cutoff`, one committee at a time: whichever has
// the most signatures that its base lacks, if it has a base or enough signatures for one. Only the
// first proof may end past the cutoff, because the aggregates are proven after it, and if it would
// end past `deadline`, when the first aggregates are due, it proves only what ends by the cutoff.
async fn prove_pq_bases<P: Preset, W: Wait>(
    controller: &ApiController<P, W>,
    pool: &Arc<Pool<P>>,
    pq_proving: &Arc<Semaphore>,
    rate: &ProvingRate,
    slot: Slot,
    cutoff: Instant,
    deadline: Instant,
) {
    if !pq_prover::aggregate_backend().ignores_statement_order() {
        return;
    }

    let Ok(_permit) = pq_proving.clone_arc().try_acquire_owned() else {
        return;
    };

    let mut previous = None;

    loop {
        let Some(mut input) = pool.pq_base_candidate(slot, MIN_SIGNATURES_PER_PROOF).await else {
            return;
        };

        // Signatures of attesters outside the committee are never proven.
        let current = (input.committee_index(), input.unproven_signature_count());
        let first = previous.is_none();

        if previous.replace(current) == Some(current) {
            return;
        }

        let started = Instant::now();
        let extends = input.has_base();
        let within =
            |end: Instant| rate.signatures_within(end.saturating_duration_since(started), extends);
        let mut signatures = current.1;

        // The signatures of the whole committee, not only those collected so far, need time.
        let unproven_in_committee = input
            .committee_length()
            .saturating_sub(input.signature_count())
            .saturating_add(signatures);

        if within(deadline).is_some_and(|limit| unproven_in_committee > limit) {
            let limit = within(cutoff).unwrap_or_default();

            if limit == 0 {
                return;
            }

            debug_with_peers!(
                "proving {limit} of the {signatures} unproven PQ signatures of committee {} \
                 in slot {slot} as a base, to leave time for the aggregate",
                current.0,
            );

            input.keep_unproven(limit);
            signatures = limit;
        } else if !first && within(cutoff).is_some_and(|limit| signatures > limit) {
            return;
        }

        let controller = controller.clone_arc();

        let result = tokio::task::spawn_blocking(move || {
            let state = current_state(&controller, input.target());

            prometheus_metrics::building_pq_base_proof(|| {
                input.prove(
                    controller.chain_config(),
                    state.as_ref(),
                    pq_prover::aggregate_backend(),
                )
            })
        })
        .await;

        match result {
            Ok(Ok(aggregate)) => {
                rate.record(started.elapsed(), signatures, extends);
                pool.set_pq_base_proof(&aggregate).await;
            }
            Ok(Err(error)) => {
                debug_with_peers!("failed to prove a PQ base proof of slot {slot}: {error:?}");
                return;
            }
            Err(error) => {
                warn_with_peers!("PQ base proving task of slot {slot} failed: {error:?}");
                return;
            }
        }
    }
}

// Proves `input` and pools the aggregate if it is proven before `deadline`. Returns whether there
// may be time to prove more. If fewer signatures prove in `budget` than lack a base proof, or in
// the time left if no proof fits in `budget`, the aggregate has only the first that do, but at
// least `MIN_SIGNATURES_PER_PROOF` without a base.
#[expect(clippy::too_many_arguments)]
async fn prove_and_pool<P: Preset, W: Wait>(
    controller: &ApiController<P, W>,
    pool: &Pool<P>,
    rate: &ProvingRate,
    mut input: CommitteeSignatures,
    slot: Slot,
    deadline: Instant,
    budget: Duration,
    position: u32,
) -> bool {
    let unproven = input.unproven_signature_count();
    let extends = input.has_base();
    let limit = rate.aggregate_limit(
        budget,
        deadline.saturating_duration_since(Instant::now()),
        extends,
    );

    if let Some(limit) = limit.filter(|limit| *limit < unproven) {
        debug_with_peers!(
            "proving {limit} of the {unproven} unproven PQ signatures of committee {} \
             in slot {slot} for aggregator position {position}, to prove the aggregate in time",
            input.committee_index(),
        );

        input.keep_unproven(limit);
    }

    let signatures = limit.map_or(unproven, |limit| limit.min(unproven));
    let reuses_base = extends && unproven == 0;
    let controller = controller.clone_arc();
    let queued = pq_telemetry::now();
    let started = Instant::now();

    let result = tokio::task::spawn_blocking(move || {
        let state = current_state(&controller, input.target());

        let mut operation = queued.filter(|_| !reuses_base).and_then(|queued| {
            let committees_per_slot =
                accessors::get_committee_count_per_slot(state.as_ref(), RelativeEpoch::Current)
                    .unwrap_or_default()
                    .max(1);

            pq_telemetry::committee_operation(
                queued,
                input.slot(),
                input.committee_index(),
                committees_per_slot,
                input.committee_length(),
                input.signature_count(),
                position,
            )
        });

        let result = input.prove(
            controller.chain_config(),
            state.as_ref(),
            pq_prover::aggregate_backend(),
        );

        if let Some(operation) = &mut operation {
            operation.take_backend_call();
        }

        (result, operation)
    })
    .await;

    if let Ok((Ok(_), _)) = &result {
        rate.record(started.elapsed(), signatures, extends);
    }

    match result {
        Ok((Ok(aggregate), operation)) if Instant::now() < deadline => {
            let proof_bytes = aggregate.proof.as_bytes().len();

            pool.insert_pq_aggregate(Arc::new(aggregate)).await;

            if let Some(operation) = operation {
                operation.complete(&pq_telemetry::OperationOutcome::Success {
                    proof_bytes,
                    ready_kind: pq_telemetry::ReadyKind::Committee,
                });
            }

            true
        }
        Ok((Ok(_), operation)) => {
            warn_with_peers!("PQ aggregate of slot {slot} was proven too late");

            if let Some(operation) = operation {
                operation.complete(&pq_telemetry::OperationOutcome::DiscardedLate);
            }

            false
        }
        Ok((Err(error), operation)) => {
            debug_with_peers!("failed to prove PQ aggregate of slot {slot}: {error:?}");

            if let Some(operation) = operation {
                operation.complete(&pq_telemetry::OperationOutcome::Failed);
            }

            true
        }
        Err(error) => {
            warn_with_peers!("PQ proving task of slot {slot} failed: {error:?}");
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_proving_rate_fits_signatures_in_four_fifths_of_the_time() {
        let rate = ProvingRate::default();

        assert_eq!(rate.signatures_within(Duration::from_secs(10), false), None);

        // Too few signatures to time the rate by.
        rate.record(Duration::from_secs(1), 100, false);
        assert_eq!(rate.signatures_within(Duration::from_secs(10), false), None);

        // 2 ms per signature, which extensions also take until one is timed.
        rate.record(Duration::from_millis(1024), 512, false);

        for extends in [false, true] {
            assert_eq!(
                rate.signatures_within(Duration::from_millis(2500), extends),
                Some(1000),
            );
        }

        // 2.5 ms per signature for extensions only.
        rate.record(Duration::from_millis(1280), 512, true);

        assert_eq!(
            rate.signatures_within(Duration::from_millis(2500), true),
            Some(800),
        );
        assert_eq!(
            rate.signatures_within(Duration::from_millis(2500), false),
            Some(1000),
        );

        // Too little time for any proof.
        assert_eq!(
            rate.signatures_within(Duration::from_millis(600), false),
            Some(0),
        );
        assert_eq!(
            rate.signatures_within(Duration::from_millis(640), false),
            Some(256),
        );
    }

    #[test]
    fn an_aggregate_without_a_base_proves_despite_a_slow_rate() {
        let rate = ProvingRate::default();
        let budget = Duration::from_millis(2400);

        assert_eq!(rate.aggregate_limit(budget, budget, false), None);

        // 16 ms per signature: not even `MIN_SIGNATURES_PER_PROOF` fit in the time left.
        rate.record(Duration::from_millis(4096), 256, false);
        rate.record(Duration::from_millis(4096), 256, true);

        assert_eq!(rate.signatures_within(budget, false), Some(0));
        assert_eq!(
            rate.aggregate_limit(budget, budget, false),
            Some(MIN_SIGNATURES_PER_PROOF),
        );
        assert_eq!(rate.aggregate_limit(budget, budget, true), Some(0));

        // The time left is used only if nothing fits in the budget.
        rate.record(Duration::from_millis(1024), 512, false);

        assert_eq!(
            rate.aggregate_limit(Duration::from_millis(600), budget, false),
            Some(960),
        );
        assert_eq!(rate.aggregate_limit(budget, budget, false), Some(960));
        assert_eq!(
            rate.aggregate_limit(Duration::from_millis(1600), budget, false),
            Some(640),
        );
    }
}
