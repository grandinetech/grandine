use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    sync::Arc,
};

use anyhow::{Context, Error, Result};
use bls::PublicKeyBytes;
use clock::{Tick, TickKind};
use dedicated_executor::DedicatedExecutor;
use eth1_api::ApiController;
use features::Feature;
use fork_choice_control::Wait;
use prometheus_metrics::Metrics;
use ssz::Hc;
use std_ext::ArcExt as _;
use tracing::instrument;
use types::{
    combined::{Attestation as CombinedAttestation, BeaconState},
    config::Config,
    gloas::containers::Attestation as GloasAttestation,
    izar::{
        beacon_state::BeaconState as IzarBeaconState, containers::Attestation as IzarAttestation,
    },
    phase0::primitives::{CommitteeIndex, Epoch, H256, Slot, ValidatorIndex},
    preset::Preset,
};
use validator_statistics::ValidatorStatistics;

use crate::{
    attestation_agg_pool::{
        pool::Pool,
        tasks::{
            BestProposableAttestationsTask, ComputeProposerIndicesTask,
            GloasProposableAttestationsTask, InsertAttestationTask, PackProposableAttestationsTask,
            PqProposableAttestationsTask, SetCommitteesWithAggregatorsTask,
            SetRegisteredValidatorsTask,
        },
        types::{AttestationKey, PoolAttestation},
    },
    misc::PoolTask,
};

pub struct Manager<P: Preset, W: Wait> {
    controller: ApiController<P, W>,
    dedicated_executor: Arc<DedicatedExecutor>,
    metrics: Option<Arc<Metrics>>,
    pool: Arc<Pool<P>>,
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

    /// The state must reflect parent processing for the final proposal bid.
    ///
    /// `reserved_signatures` is the number of signatures in the attester slashings of the block.
    pub async fn pq_proposable_attestations(
        &self,
        scoring_state: Hc<IzarBeaconState<P>>,
        reserved_signatures: u64,
    ) -> Result<Vec<IzarAttestation<P>>> {
        self.spawn_task(PqProposableAttestationsTask {
            pool: self.pool.clone_arc(),
            scoring_state,
            reserved_signatures,
            metrics: self.metrics.clone(),
        })
        .await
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
