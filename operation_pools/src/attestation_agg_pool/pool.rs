use core::ops::RangeBounds;
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    sync::Arc,
};

use anyhow::Result;
use features::Feature;
use futures::stream::{FuturesOrdered, StreamExt as _};
use helper_functions::{accessors, misc};
use itertools::Itertools as _;
use ssz::SszHash;
use std_ext::ArcExt as _;
use tokio::sync::{Mutex, RwLock};
use types::{
    config::Config as ChainConfig,
    phase0::primitives::{CommitteeIndex, Epoch, H256, Slot, ValidatorIndex},
    preset::Preset,
    traits::BeaconState,
};

use crate::attestation_agg_pool::types::{
    Aggregate, AggregateMap, AttestationKey, AttestationMap, AttestationSet, PoolAttestation,
};

// Attestations packed for proposals in one slot, keyed by the parent of the block.
// A proposal that may re-org the head has them packed for both the head and its parent.
#[expect(type_alias_bounds)]
type PreparedAttestations<P: Preset> = (Slot, HashMap<H256, Vec<PoolAttestation<P>>>);

pub struct Pool<P: Preset> {
    chain_config: Arc<ChainConfig>,
    aggregates: RwLock<BTreeMap<Epoch, AggregateMap<P>>>,
    data_root_to_key_map: RwLock<BTreeMap<Epoch, HashMap<H256, BTreeSet<AttestationKey>>>>,
    // The type of the inner map does not affect the result of attestation packing,
    // though that may change if the packers are redesigned again.
    singular_attestations: RwLock<BTreeMap<Epoch, AttestationMap<P>>>,
    best_proposable_attestations: Mutex<PreparedAttestations<P>>,
    committees_with_aggregators: RwLock<BTreeMap<Slot, BTreeSet<CommitteeIndex>>>,
    proposer_indices: RwLock<BTreeMap<Slot, ValidatorIndex>>,
    registered_validator_indices: RwLock<HashSet<ValidatorIndex>>,
}

impl<P: Preset> Pool<P> {
    pub fn new(chain_config: Arc<ChainConfig>) -> Self {
        Self {
            chain_config,
            aggregates: RwLock::default(),
            data_root_to_key_map: RwLock::default(),
            singular_attestations: RwLock::default(),
            best_proposable_attestations: Mutex::default(),
            committees_with_aggregators: RwLock::default(),
            proposer_indices: RwLock::default(),
            registered_validator_indices: RwLock::default(),
        }
    }

    pub async fn on_slot(&self, slot: Slot) {
        if misc::is_epoch_start::<P>(slot) {
            let current_epoch = misc::compute_epoch_at_slot::<P>(slot);
            let previous_epoch = misc::previous_epoch(current_epoch);

            let mut aggregates = self.aggregates.write().await;
            *aggregates = aggregates.split_off(&previous_epoch);

            let mut data_root_to_key_map = self.data_root_to_key_map.write().await;
            *data_root_to_key_map = data_root_to_key_map.split_off(&previous_epoch);

            let mut singular_attestations = self.singular_attestations.write().await;
            *singular_attestations = singular_attestations.split_off(&previous_epoch);
        }

        let mut proposer_indices = self.proposer_indices.write().await;
        *proposer_indices = proposer_indices.split_off(&slot);
    }

    pub async fn add_data_root_to_key_entry(&self, key: AttestationKey) {
        let root = key.data.hash_tree_root();

        self.data_root_to_key_map
            .write()
            .await
            .entry(key.data.target.epoch)
            .or_default()
            .entry(root)
            .or_default()
            .insert(key);
    }

    pub async fn aggregates(&self, key: AttestationKey) -> Arc<Mutex<Vec<Aggregate<P>>>> {
        let epoch = key.data.target.epoch;

        if let Some(aggregates) = self
            .aggregates
            .read()
            .await
            .get(&epoch)
            .and_then(|epoch_aggregates| epoch_aggregates.get(&key))
        {
            return aggregates.clone_arc();
        }

        self.aggregates
            .write()
            .await
            .entry(epoch)
            .or_default()
            .entry(key)
            .or_default()
            .clone_arc()
    }

    pub async fn aggregate_attestations_by_epoch(&self, epoch: Epoch) -> Vec<PoolAttestation<P>> {
        self.export_aggregates_by_epoch::<false>(epoch).await
    }

    pub(super) async fn aggregates_for_gloas_proposal(
        &self,
        epoch: Epoch,
    ) -> Vec<PoolAttestation<P>> {
        self.export_aggregates_by_epoch::<true>(epoch).await
    }

    async fn export_aggregates_by_epoch<const DEDUP: bool>(
        &self,
        epoch: Epoch,
    ) -> Vec<PoolAttestation<P>> {
        self.aggregates
            .read()
            .await
            .get(&epoch)
            .into_iter()
            .flatten()
            .map(|(key, aggregates)| async {
                let aggregates = aggregates.lock().await;
                let export = |aggregate: Aggregate<P>| {
                    let AttestationKey {
                        data,
                        committee_index,
                    } = *key;
                    let Aggregate {
                        aggregation_bits,
                        signature,
                    } = aggregate;

                    PoolAttestation {
                        aggregation_bits,
                        data,
                        committee_index,
                        signature: signature.into(),
                    }
                };
                if !DEDUP || aggregates.len() < 2 {
                    return aggregates.iter().cloned().map(export).collect_vec();
                }

                let mut previous: Option<&Aggregate<P>> = None;
                let mut output = Vec::with_capacity(aggregates.len());
                output.extend(
                    aggregates
                        .iter()
                        .filter(|&aggregate| {
                            // Compare within the locked group, before cloning or compressing.
                            !previous.replace(aggregate).is_some_and(|last| {
                                last.aggregation_bits == aggregate.aggregation_bits
                                    && last.signature == aggregate.signature
                            })
                        })
                        .cloned()
                        .map(export),
                );
                output
            })
            .collect::<FuturesOrdered<_>>()
            .collect::<Vec<_>>()
            .await
            .into_iter()
            .flatten()
            .collect_vec()
    }

    pub async fn aggregate_in_committee(
        &self,
        committee_index: CommitteeIndex,
        attestation_slot: Slot,
    ) -> bool {
        let proposing_from_slot = attestation_slot.saturating_add(1);
        let proposing_to_slot = attestation_slot.saturating_add(2);

        if Feature::AggregateAllAttestations.is_enabled()
            || self
                .has_registered_validators_proposing_in_slots(
                    proposing_from_slot..=proposing_to_slot,
                )
                .await
        {
            return true;
        }

        self.committees_with_aggregators
            .read()
            .await
            .get(&attestation_slot)
            .is_some_and(|indices| indices.contains(&committee_index))
    }

    pub async fn best_aggregate_attestation(
        &self,
        key: AttestationKey,
    ) -> Option<PoolAttestation<P>> {
        let epoch = key.data.target.epoch;

        if let Some(aggregates) = self
            .aggregates
            .read()
            .await
            .get(&epoch)
            .and_then(|epoch_aggregates| epoch_aggregates.get(&key))
        {
            return aggregates
                .lock()
                .await
                .iter()
                .max_by_key(|aggregate| aggregate.aggregation_bits.count_ones())
                .cloned()
                .map(|aggregate| {
                    let AttestationKey {
                        data,
                        committee_index,
                    } = key;
                    let Aggregate {
                        aggregation_bits,
                        signature,
                    } = aggregate;

                    PoolAttestation {
                        aggregation_bits,
                        data,
                        committee_index,
                        signature: signature.into(),
                    }
                });
        }

        None
    }

    // Handler for the `/eth/v2/validator/aggregate_attestation` API call.
    // Expects `attestation_data_root` computed from the signed `AttestationData`,
    // with `committee_index` provided separately.
    pub async fn best_aggregate_attestation_by_data_root_and_committee_index(
        &self,
        attestation_data_root: H256,
        epoch: Epoch,
        committee_index: CommitteeIndex,
    ) -> Option<PoolAttestation<P>> {
        let key = self
            .data_root_to_key_map
            .read()
            .await
            .get(&epoch)?
            .get(&attestation_data_root)?
            .iter()
            .find(|key| key.committee_index == committee_index)
            .copied()?;

        self.best_aggregate_attestation(key).await
    }

    pub async fn best_aggregate_attestation_by_data_root(
        &self,
        attestation_data_root: H256,
        epoch: Epoch,
    ) -> Option<PoolAttestation<P>> {
        let keys = self
            .data_root_to_key_map
            .read()
            .await
            .get(&epoch)?
            .get(&attestation_data_root)?
            .clone();

        let mut best_attestation = None;

        for key in keys {
            if let Some(attestation) = self.best_aggregate_attestation(key).await
                && best_attestation
                    .as_ref()
                    .is_none_or(|best: &PoolAttestation<P>| {
                        attestation.aggregation_bits.count_ones()
                            > best.aggregation_bits.count_ones()
                    })
            {
                best_attestation = Some(attestation);
            }
        }

        best_attestation
    }

    // Packing depends on the parent, as attestations it includes are worth less.
    // A proposal that re-orgs the head has a different parent than the one prepared for.
    pub async fn best_proposable_attestations(
        &self,
        slot: Slot,
        parent_root: H256,
    ) -> Vec<PoolAttestation<P>> {
        let prepared_attestations = self.best_proposable_attestations.lock().await;
        let (prepared_for_slot, attestations_by_parent_root) = &*prepared_attestations;

        if slot == *prepared_for_slot {
            attestations_by_parent_root
                .get(&parent_root)
                .cloned()
                .unwrap_or_default()
        } else {
            Vec::new()
        }
    }

    pub async fn clear_best_proposable_attestations(&self) {
        core::mem::take(&mut *self.best_proposable_attestations.lock().await);
    }

    pub async fn compute_proposer_indices_for_epoch(
        &self,
        state: &impl BeaconState<P>,
        epoch: Epoch,
    ) -> Result<()> {
        let start_slot = misc::compute_start_slot_at_epoch::<P>(epoch);
        let end_slot = misc::compute_start_slot_at_epoch::<P>(epoch.saturating_add(1));

        if self
            .has_precomputed_proposer_indices_in_slots(start_slot..end_slot)
            .await
        {
            return Ok(());
        }

        let slot_proposers = (start_slot..end_slot)
            .map(|slot| {
                Ok((
                    slot,
                    accessors::get_beacon_proposer_index_at_slot(&self.chain_config, state, slot)?,
                ))
            })
            .collect::<Result<Vec<_>>>()?;

        let mut proposer_indices = self.proposer_indices.write().await;

        for (slot, proposer_index) in slot_proposers {
            proposer_indices.entry(slot).or_insert(proposer_index);
        }

        Ok(())
    }

    pub async fn has_registered_validators_proposing_in_slots(
        &self,
        range: impl RangeBounds<Slot> + Send,
    ) -> bool {
        let registered_indices = self.registered_validator_indices.read().await;

        self.proposer_indices
            .read()
            .await
            .range(range)
            .any(|(_, validator_index)| registered_indices.contains(validator_index))
    }

    pub async fn is_registered_validator(&self, validator_index: ValidatorIndex) -> bool {
        self.registered_validator_indices
            .read()
            .await
            .contains(&validator_index)
    }

    pub async fn registered_validator_indices(&self) -> HashSet<ValidatorIndex> {
        self.registered_validator_indices.read().await.clone()
    }

    pub async fn set_best_proposable_attestations(
        &self,
        attestations: Vec<PoolAttestation<P>>,
        prepared_for_slot: Slot,
        prepared_for_parent_root: H256,
    ) {
        let mut prepared_attestations = self.best_proposable_attestations.lock().await;
        let (slot, attestations_by_parent_root) = &mut *prepared_attestations;

        if *slot != prepared_for_slot {
            *slot = prepared_for_slot;
            attestations_by_parent_root.clear();
        }

        attestations_by_parent_root.insert(prepared_for_parent_root, attestations);
    }

    pub async fn set_committees_with_aggregators(
        &self,
        committees_with_aggregators: BTreeMap<Slot, BTreeSet<CommitteeIndex>>,
    ) {
        *self.committees_with_aggregators.write().await = committees_with_aggregators;
    }

    pub async fn set_registered_validator_indices(
        &self,
        validator_indices: HashSet<ValidatorIndex>,
    ) {
        *self.registered_validator_indices.write().await = validator_indices;
    }

    pub async fn singular_attestations(
        &self,
        key: AttestationKey,
    ) -> Arc<RwLock<AttestationSet<P>>> {
        let epoch = key.data.target.epoch;

        if let Some(attestations) = self
            .singular_attestations
            .read()
            .await
            .get(&epoch)
            .and_then(|epoch_attestations| epoch_attestations.get(&key))
        {
            return attestations.clone_arc();
        }

        self.singular_attestations
            .write()
            .await
            .entry(epoch)
            .or_default()
            .entry(key)
            .or_default()
            .clone_arc()
    }

    pub async fn singular_attestations_by_epoch(
        &self,
        epoch: Epoch,
    ) -> Vec<Arc<PoolAttestation<P>>> {
        self.singular_attestations
            .read()
            .await
            .get(&epoch)
            .into_iter()
            .flatten()
            .map(|(_, attestations)| async { attestations.read().await.clone() })
            .collect::<FuturesOrdered<_>>()
            .collect::<Vec<_>>()
            .await
            .into_iter()
            .flatten()
            .collect_vec()
    }

    async fn has_precomputed_proposer_indices_in_slots(
        &self,
        range: impl RangeBounds<Slot> + Send,
    ) -> bool {
        self.proposer_indices
            .read()
            .await
            .range(range)
            .next()
            .is_some()
    }
}

#[cfg(test)]
mod tests {
    use core::pin::pin;

    use bls::traits::{SecretKey as _, Signature as _};
    use bls::{AggregateSignature, AggregateSignatureBytes, SecretKey, SecretKeyBytes};
    use ssz::BitList;
    use types::{phase0::containers::AttestationData, preset::Minimal};

    use super::*;

    #[tokio::test]
    async fn gloas_proposal_export_skips_only_identical_adjacent_rows() -> Result<()> {
        let pool = Pool::<Minimal>::new(Arc::new(ChainConfig::minimal()));
        let first = pool.aggregates(AttestationKey::default()).await;
        let later = pool
            .aggregates(AttestationKey {
                committee_index: 1,
                ..AttestationKey::default()
            })
            .await;
        let mut key_bytes = SecretKeyBytes::default();
        key_bytes.as_mut()[31] = 1;
        let secret: SecretKey = key_bytes.try_into()?;
        let signed_row = |bit, message| {
            let mut aggregation_bits = BitList::new(false, 4);
            aggregation_bits.set(bit, true);
            let mut signature = AggregateSignature::default();
            signature.aggregate_in_place(secret.sign(message));
            Aggregate {
                aggregation_bits,
                signature,
            }
        };
        let row = signed_row(0, H256::repeat_byte(1));
        *first.lock().await = vec![
            row.clone(),
            row.clone(),
            signed_row(1, H256::repeat_byte(1)),
            signed_row(0, H256::repeat_byte(2)),
            row.clone(),
        ];
        later.lock().await.push(row);
        let all = pool.aggregate_attestations_by_epoch(0).await;
        assert_eq!(all.len(), 6);
        let expected = [0, 2, 3, 4, 5].map(|index| all[index].clone());
        assert_eq!(pool.aggregates_for_gloas_proposal(0).await, expected);

        // Export must still read a ready group while the first group is locked.
        let guard = first.lock().await;
        let mut export = pin!(pool.aggregates_for_gloas_proposal(0));
        assert!(futures::poll!(&mut export).is_pending());
        later.lock().await.clear();
        drop(guard);
        assert_eq!(export.await, expected);
        Ok(())
    }

    #[tokio::test]
    async fn best_proposable_attestations_are_only_reused_for_the_parent_they_were_packed_for() {
        let pool = Pool::<Minimal>::new(Arc::new(ChainConfig::minimal()));
        let parent_root = H256::repeat_byte(1);
        let other_root = H256::repeat_byte(2);

        let attestation = PoolAttestation {
            aggregation_bits: BitList::with_length(1),
            data: AttestationData::default(),
            committee_index: 0,
            signature: AggregateSignatureBytes::default(),
        };

        pool.set_best_proposable_attestations(vec![attestation], 3, parent_root)
            .await;

        assert_eq!(
            pool.best_proposable_attestations(3, parent_root)
                .await
                .len(),
            1
        );
        assert!(
            pool.best_proposable_attestations(3, other_root)
                .await
                .is_empty()
        );
        assert!(
            pool.best_proposable_attestations(4, parent_root)
                .await
                .is_empty()
        );
    }

    // A proposal that may re-org the head has attestations packed for the head and its parent.
    #[tokio::test]
    async fn best_proposable_attestations_are_kept_for_each_parent_in_a_slot() {
        let pool = Pool::<Minimal>::new(Arc::new(ChainConfig::minimal()));
        let head_root = H256::repeat_byte(1);
        let parent_root = H256::repeat_byte(2);

        let attestation = |committee_index| PoolAttestation {
            aggregation_bits: BitList::with_length(1),
            data: AttestationData::default(),
            committee_index,
            signature: AggregateSignatureBytes::default(),
        };

        pool.set_best_proposable_attestations(vec![attestation(0)], 3, head_root)
            .await;
        pool.set_best_proposable_attestations(vec![attestation(1), attestation(2)], 3, parent_root)
            .await;

        assert_eq!(
            pool.best_proposable_attestations(3, head_root).await.len(),
            1
        );
        assert_eq!(
            pool.best_proposable_attestations(3, parent_root)
                .await
                .len(),
            2
        );

        // Attestations packed for an earlier slot are dropped.
        pool.set_best_proposable_attestations(vec![attestation(0)], 4, head_root)
            .await;

        assert!(
            pool.best_proposable_attestations(4, parent_root)
                .await
                .is_empty()
        );
        assert_eq!(
            pool.best_proposable_attestations(4, head_root).await.len(),
            1
        );
    }
}
