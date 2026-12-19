use std::{collections::HashSet, sync::Arc};

use anyhow::{Result, anyhow};
use bls::{AggregateSignature, traits::Signature as _};
use helper_functions::{accessors, misc};
use itertools::Itertools as _;
use logging::debug_with_peers;
use prometheus_metrics::Metrics;
use std_ext::ArcExt;
use tokio::sync::RwLock;
use types::{
    altair::{
        containers::{ContributionAndProof, SyncCommitteeContribution, SyncCommitteeMessage},
        primitives::SubcommitteeIndex,
    },
    combined::BeaconState,
    phase0::primitives::{H256, Slot, ValidatorIndex},
    preset::Preset,
    traits::BeaconState as _,
};
use validator_statistics::ValidatorStatistics;

use crate::sync_committee_agg_pool::types::{
    Aggregate, AggregateMap, ContributionData, SyncCommitteeMessageMap, SyncCommitteeMessageSet,
};

pub struct Pool<P: Preset> {
    aggregates: RwLock<AggregateMap<P>>,
    aggregator_contributions: RwLock<HashSet<(ValidatorIndex, Slot, SubcommitteeIndex)>>,
    sync_committee_messages: RwLock<SyncCommitteeMessageMap>,
    sync_committee_message_validators: RwLock<HashSet<(ValidatorIndex, Slot, SubcommitteeIndex)>>,
    validator_statistics: Option<Arc<ValidatorStatistics>>,
}

impl<P: Preset> Pool<P> {
    #[must_use]
    pub fn new(validator_statistics: Option<Arc<ValidatorStatistics>>) -> Self {
        Self {
            aggregates: RwLock::new(AggregateMap::new()),
            aggregator_contributions: RwLock::new(HashSet::new()),
            sync_committee_messages: RwLock::new(SyncCommitteeMessageMap::new()),
            sync_committee_message_validators: RwLock::new(HashSet::new()),
            validator_statistics,
        }
    }

    // Messages and contributions should be discarded together.
    // Discarding them separately has led to a bug.
    pub async fn on_slot(&self, slot: Slot, metrics: Option<Arc<Metrics>>) {
        if let Some(metrics) = metrics.as_ref() {
            let type_name = tynm::type_name::<Self>();

            metrics.set_collection_length(
                module_path!(),
                &type_name,
                "aggregates",
                self.aggregates.read().await.len(),
            );

            metrics.set_collection_length(
                module_path!(),
                &type_name,
                "aggregator_contributions",
                self.aggregator_contributions.read().await.len(),
            );

            metrics.set_collection_length(
                module_path!(),
                &type_name,
                "sync_committee_messages",
                self.sync_committee_messages.read().await.len(),
            );

            metrics.set_collection_length(
                module_path!(),
                &type_name,
                "sync_committee_message_validators",
                self.sync_committee_message_validators.read().await.len(),
            );
        }

        if let Some(previous_slot) = slot.checked_sub(1) {
            self.aggregates
                .write()
                .await
                .retain(|data, _| data.slot >= previous_slot);

            self.aggregator_contributions
                .write()
                .await
                .retain(|(_, slot, _)| *slot >= previous_slot);

            self.sync_committee_messages
                .write()
                .await
                .retain(|data, _| data.slot >= previous_slot);

            self.sync_committee_message_validators
                .write()
                .await
                .retain(|(_, slot, _)| *slot >= previous_slot);
        }
    }

    /// Returns `false` without adding the contribution if another one from the same aggregator,
    /// slot and subcommittee was added first.
    ///
    /// [`Self::contribution_and_proof_exists`] runs before the signature checks, so two
    /// contributions checked at the same time may both pass it. Only one of them is added.
    pub async fn add_sync_committee_contribution(
        &self,
        aggregator_index: ValidatorIndex,
        contribution: SyncCommitteeContribution<P>,
        beacon_state: &BeaconState<P>,
    ) -> Result<bool> {
        let contribution_data = ContributionData::from(contribution);

        let SyncCommitteeContribution {
            subcommittee_index,
            aggregation_bits,
            signature,
            ..
        } = contribution;

        let claimed = self.aggregator_contributions.write().await.insert((
            aggregator_index,
            contribution.slot,
            contribution.subcommittee_index,
        ));

        if !claimed {
            return Ok(false);
        }

        let state = beacon_state
            .post_altair()
            .ok_or_else(|| anyhow!("Pool::aggregate_messages called with a Phase 0 BeaconState"))?;

        let subcommittee_pubkeys =
            accessors::get_sync_subcommittee_pubkeys(state, contribution.slot, subcommittee_index)?;

        let mut aggregate = Aggregate {
            aggregation_bits,
            signature: signature.try_into()?,
        };

        let messages = self.sync_committee_messages(contribution_data).await;

        for message in messages.read().await.iter() {
            let validator_pubkey = beacon_state.validators().pubkey(message.validator_index)?;

            let positions_in_subcommittee = subcommittee_pubkeys
                .iter()
                .enumerate()
                .filter(|(_, pubkey)| *pubkey == validator_pubkey)
                .map(|(index, _)| index)
                .collect_vec();

            for position_in_subcommittee in positions_in_subcommittee {
                if aggregate.aggregation_bits[position_in_subcommittee] {
                    continue;
                }

                let signature = aggregate.signature.aggregate(message.signature.try_into()?);

                if signature == AggregateSignature::default() {
                    continue;
                }

                aggregate
                    .aggregation_bits
                    .set(position_in_subcommittee, true);

                aggregate.signature = signature;
            }
        }

        self.aggregates(contribution_data)
            .await
            .write()
            .await
            .push(aggregate);

        Ok(true)
    }

    pub async fn add_sync_committee_messages(
        &self,
        contribution_data: ContributionData,
        messages: impl IntoIterator<Item = SyncCommitteeMessage> + Send,
    ) {
        let epoch = misc::compute_epoch_at_slot::<P>(contribution_data.slot);
        let pool_messages = self.sync_committee_messages(contribution_data).await;
        let mut pool_messages = pool_messages.write().await;

        for message in messages {
            pool_messages.insert(message);

            if let Some(validator_statistics) = self.validator_statistics.as_ref() {
                validator_statistics
                    .track_sync_committee_vote(epoch, message.into())
                    .await;
            }
        }
    }

    pub async fn aggregate_messages(
        &self,
        contribution_data: ContributionData,
        messages: impl IntoIterator<Item = SyncCommitteeMessage> + Send,
        beacon_state: &BeaconState<P>,
    ) -> Result<()> {
        let state = beacon_state
            .post_altair()
            .ok_or_else(|| anyhow!("Pool::aggregate_messages called with a Phase 0 BeaconState"))?;

        let subcommittee_pubkeys = accessors::get_sync_subcommittee_pubkeys(
            state,
            contribution_data.slot,
            contribution_data.subcommittee_index,
        )?;

        let pool_aggregates = self.aggregates(contribution_data).await;
        let mut pool_aggregates = pool_aggregates.write().await;

        if pool_aggregates.is_empty() {
            pool_aggregates.push(Aggregate::default());
        }

        for message in messages {
            let validator_pubkey = beacon_state.validators().pubkey(message.validator_index)?;

            let positions_in_subcommittee = subcommittee_pubkeys
                .iter()
                .enumerate()
                .filter(|(_, pubkey)| *pubkey == validator_pubkey)
                .map(|(index, _)| index)
                .collect_vec();

            for position_in_subcommittee in positions_in_subcommittee {
                for aggregate in pool_aggregates.iter_mut() {
                    if aggregate.aggregation_bits[position_in_subcommittee] {
                        debug_with_peers!(
                            "duplicate sync committee message from the same validator \
                            (message: {message:?}, position_in_subcommittee: {position_in_subcommittee})",
                        );

                        continue;
                    }

                    let signature = aggregate.signature.aggregate(message.signature.try_into()?);

                    if signature == AggregateSignature::default() {
                        continue;
                    }

                    aggregate
                        .aggregation_bits
                        .set(position_in_subcommittee, true);

                    aggregate.signature = signature;
                }
            }
        }

        Ok(())
    }

    pub async fn best_subcommittee_contribution(
        &self,
        slot: Slot,
        beacon_block_root: H256,
        subcommittee_index: SubcommitteeIndex,
    ) -> SyncCommitteeContribution<P> {
        let data = ContributionData {
            slot,
            beacon_block_root,
            subcommittee_index,
        };

        let aggregates = self
            .aggregates
            .read()
            .await
            .get(&data)
            .map(ArcExt::clone_arc);

        let aggregate = match aggregates {
            Some(aggregates) => aggregates
                .read()
                .await
                .iter()
                .max_by_key(|aggregate| aggregate.aggregation_bits.count_ones())
                .copied()
                .unwrap_or_default(),
            None => Aggregate::default(),
        };

        SyncCommitteeContribution {
            slot,
            beacon_block_root,
            subcommittee_index,
            aggregation_bits: aggregate.aggregation_bits,
            signature: aggregate.signature.into(),
        }
    }

    pub async fn contribution_and_proof_exists(
        &self,
        contribution_and_proof: ContributionAndProof<P>,
    ) -> bool {
        let ContributionAndProof {
            aggregator_index,
            contribution,
            ..
        } = contribution_and_proof;

        self.aggregator_contributions.read().await.contains(&(
            aggregator_index,
            contribution.slot,
            contribution.subcommittee_index,
        ))
    }

    pub async fn is_subset(&self, contribution: SyncCommitteeContribution<P>) -> bool {
        let contribution_data = ContributionData::from(contribution);

        let aggregates = self
            .aggregates
            .read()
            .await
            .get(&contribution_data)
            .map(ArcExt::clone_arc);

        if let Some(aggregates) = aggregates {
            return aggregates.read().await.iter().any(|aggregate| {
                contribution
                    .aggregation_bits
                    .is_subset_of(&aggregate.aggregation_bits)
            });
        }

        false
    }

    // <https://github.com/ethereum/consensus-specs/blob/v1.6.1/specs/altair/p2p-interface.md#sync_committee_subnet_id>
    //
    // > [IGNORE] There has been no other valid sync committee message for the declared `slot` for
    // > the validator referenced by `sync_committee_message.validator_index` [...].
    // > Note this validation is _per topic_ so that for a given `slot`, multiple messages could be
    // > forwarded with the same `validator_index` as long as the `subnet_id`s are distinct.
    //
    // The block root is not part of the key, so a message with another root is a duplicate too.
    pub async fn sync_committee_message_exists(
        &self,
        message: SyncCommitteeMessage,
        subcommittee_index: SubcommitteeIndex,
    ) -> bool {
        self.sync_committee_message_validators
            .read()
            .await
            .contains(&(message.validator_index, message.slot, subcommittee_index))
    }

    /// Records the validator, slot and subcommittee of a valid message, before it is added with
    /// [`Self::add_sync_committee_messages`]. Returns `false` if another message already took them.
    ///
    /// [`Self::sync_committee_message_exists`] runs before the signature check, so two messages
    /// checked at the same time may both pass it. Only one of them can claim the key.
    pub async fn claim_sync_committee_message(
        &self,
        message: SyncCommitteeMessage,
        subcommittee_index: SubcommitteeIndex,
    ) -> bool {
        self.sync_committee_message_validators
            .write()
            .await
            .insert((message.validator_index, message.slot, subcommittee_index))
    }

    async fn aggregates(&self, data: ContributionData) -> Arc<RwLock<Vec<Aggregate<P>>>> {
        self.aggregates
            .write()
            .await
            .entry(data)
            .or_default()
            .clone_arc()
    }

    async fn sync_committee_messages(
        &self,
        data: ContributionData,
    ) -> Arc<RwLock<SyncCommitteeMessageSet>> {
        self.sync_committee_messages
            .write()
            .await
            .entry(data)
            .or_default()
            .clone_arc()
    }
}

#[cfg(test)]
mod tests {
    use bls::SignatureBytes;
    use types::preset::Minimal;

    use super::*;

    #[tokio::test]
    async fn lookups_do_not_create_aggregate_entries() {
        let pool = Pool::<Minimal>::new(None);

        let contribution = SyncCommitteeContribution {
            slot: Slot::MAX,
            beacon_block_root: H256::repeat_byte(1),
            ..SyncCommitteeContribution::default()
        };

        assert!(!pool.is_subset(contribution).await);

        pool.best_subcommittee_contribution(
            contribution.slot,
            contribution.beacon_block_root,
            contribution.subcommittee_index,
        )
        .await;

        assert!(pool.aggregates.read().await.is_empty());
    }

    #[tokio::test]
    async fn only_one_message_claims_a_validator_slot_and_subcommittee() {
        let pool = Pool::<Minimal>::new(None);

        let message = |beacon_block_root| SyncCommitteeMessage {
            slot: 3,
            beacon_block_root,
            validator_index: 7,
            signature: SignatureBytes::default(),
        };

        assert!(
            pool.claim_sync_committee_message(message(H256::repeat_byte(1)), 1)
                .await
        );
        assert!(
            !pool
                .claim_sync_committee_message(message(H256::repeat_byte(2)), 1)
                .await
        );
        assert!(
            pool.claim_sync_committee_message(message(H256::repeat_byte(2)), 2)
                .await
        );
    }

    #[tokio::test]
    async fn sync_committee_message_exists_is_keyed_by_validator_slot_and_subcommittee() {
        let pool = Pool::<Minimal>::new(None);
        let slot = 3;
        let subcommittee_index = 1;

        let message = |beacon_block_root| SyncCommitteeMessage {
            slot,
            beacon_block_root,
            validator_index: 7,
            signature: SignatureBytes::default(),
        };

        let first = message(H256::repeat_byte(1));
        let other_root = message(H256::repeat_byte(2));

        assert!(
            pool.claim_sync_committee_message(first, subcommittee_index)
                .await
        );

        assert!(
            pool.sync_committee_message_exists(first, subcommittee_index)
                .await
        );

        // A second message from the same validator for the same slot and subnet is ignored,
        // whatever block root it signs.
        assert!(
            pool.sync_committee_message_exists(other_root, subcommittee_index)
                .await
        );

        // The same validator may hold seats on several subnets.
        assert!(
            !pool
                .sync_committee_message_exists(first, subcommittee_index + 1)
                .await
        );

        assert!(
            !pool
                .sync_committee_message_exists(
                    SyncCommitteeMessage {
                        slot: slot + 1,
                        ..first
                    },
                    subcommittee_index,
                )
                .await
        );

        // Messages are kept for the previous slot and discarded after that.
        pool.on_slot(slot + 1, None).await;

        assert!(
            pool.sync_committee_message_exists(first, subcommittee_index)
                .await
        );

        pool.on_slot(slot + 2, None).await;

        assert!(
            !pool
                .sync_committee_message_exists(first, subcommittee_index)
                .await
        );
    }
}
