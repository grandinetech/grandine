use core::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use anyhow::Result;
use fork_choice_control::Wait;
use helper_functions::misc;
use http_api_utils::ValidatorSyncDutyResponse;
use itertools::Itertools as _;
use p2p::SyncCommitteeSubscription;
use scc::HashMap as SccHashMap;
use std_ext::ArcExt as _;
use tokio::sync::{Mutex, MutexGuard};
use typenum::Unsigned as _;
use types::{
    altair::consts::SyncCommitteeSubnetCount,
    config::Config as ChainConfig,
    phase0::primitives::{Epoch, Slot, ValidatorIndex},
    preset::Preset,
};

use crate::{
    beacon_node_api::BeaconNodeApi as _,
    beacon_nodes::BeaconNodes,
    misc::{
        SyncCommitteeMember, subnets_from_sync_committee_indices, sync_subnet_subscription_epoch,
    },
};

/// Spare epochs to retry a failed next period fetch before its subscriptions may be due.
const NEXT_PERIOD_FETCH_MARGIN: u64 = 2;

/// Sync committee members of the periods in flight.
pub struct OwnSyncCommitteeMembers {
    periods: SccHashMap<u64, PeriodDuties>,
    /// The first epoch subscriptions are still due in. Only moves forward, so late tasks don't
    /// resend them.
    subscriptions_due_from: AtomicU64,
    /// Held while a prefetch task runs, so slow ones started every slot don't overlap.
    prefetching: Mutex<()>,
}

/// One period's answer from one duties fetch.
struct PeriodDuties {
    /// The indices the duties were requested for; a key imported at runtime changes the set.
    requested: Arc<[ValidatorIndex]>,
    members: Arc<[SyncCommitteeMember]>,
    /// Each with the epoch it is due at, drawn when the period was cached.
    subscriptions: Arc<[(Epoch, SyncCommitteeSubscription)]>,
}

impl OwnSyncCommitteeMembers {
    #[must_use]
    pub fn new() -> Self {
        Self {
            periods: SccHashMap::new(),
            subscriptions_due_from: AtomicU64::new(0),
            prefetching: Mutex::new(()),
        }
    }

    pub async fn get_at_slot<P: Preset>(&self, slot: Slot) -> Option<Arc<[SyncCommitteeMember]>> {
        let period = period_at_slot::<P>(slot);

        self.periods
            .get_async(&period)
            .await
            .map(|entry| entry.get().members.clone_arc())
    }

    pub async fn get_or_init_at_slot<P: Preset, W: Wait + Sync>(
        &self,
        chain_config: &ChainConfig,
        beacon_nodes: &BeaconNodes<P, W>,
        slot: Slot,
        validator_indices: &[ValidatorIndex],
    ) -> Result<Option<Arc<[SyncCommitteeMember]>>> {
        self.init_at_period(
            chain_config,
            beacon_nodes,
            period_at_slot::<P>(slot),
            validator_indices,
        )
        .await?;

        Ok(self.get_at_slot::<P>(slot).await)
    }

    pub async fn init_at_period<P: Preset, W: Wait + Sync>(
        &self,
        chain_config: &ChainConfig,
        beacon_nodes: &BeaconNodes<P, W>,
        period: u64,
        validator_indices: &[ValidatorIndex],
    ) -> Result<()> {
        let cached = self
            .periods
            .get_async(&period)
            .await
            .is_some_and(|entry| *entry.get().requested == *validator_indices);

        if cached {
            return Ok(());
        }

        // A period reaching back before Altair only has committees from the fork on.
        let epoch =
            misc::start_of_sync_committee_period::<P>(period)?.max(chain_config.altair_fork_epoch);

        let duties = beacon_nodes
            .sync_committee_duties(epoch, validator_indices)
            .await?;

        self.record::<P>(period, validator_indices, duties).await
    }

    async fn record<P: Preset>(
        &self,
        period: u64,
        validator_indices: &[ValidatorIndex],
        duties: Vec<ValidatorSyncDutyResponse>,
    ) -> Result<()> {
        // A validator has one duty per period, so a repeated one would be signed twice.
        let duties = duties
            .into_iter()
            .unique_by(|duty| duty.validator_index)
            .collect_vec();

        let period_start = misc::start_of_sync_committee_period::<P>(period)?;
        let until_epoch = misc::start_of_sync_committee_period::<P>(period.saturating_add(1))?;

        // Scoped because the generator is not `Send`, and the cache update below awaits.
        let subscriptions = {
            let mut rng = rand::thread_rng();

            duties
                .iter()
                .map(|duty| {
                    let subscription = SyncCommitteeSubscription {
                        validator_index: duty.validator_index,
                        sync_committee_indices: duty.validator_sync_committee_indices.clone(),
                        until_epoch,
                    };

                    (
                        sync_subnet_subscription_epoch(period_start, &mut rng),
                        subscription,
                    )
                })
                .collect::<Arc<[_]>>()
        };

        let members = duties
            .into_iter()
            .map(|duty| {
                Ok(SyncCommitteeMember {
                    validator_index: duty.validator_index,
                    public_key: duty.pubkey,
                    subnets: subnets_from_sync_committee_indices::<P>(
                        duty.validator_sync_committee_indices,
                    )?,
                })
            })
            .collect::<Result<Vec<_>>>()?
            .into_iter()
            .sorted_by_key(|member| member.validator_index)
            .collect::<Arc<[_]>>();

        // Cached even when empty, so the same question is not asked every slot of the period.
        self.periods
            .upsert_async(
                period,
                PeriodDuties {
                    requested: validator_indices.into(),
                    members,
                    subscriptions,
                },
            )
            .await;

        Ok(())
    }

    pub async fn subscriptions_to_send<P: Preset>(
        &self,
        current_epoch: Epoch,
    ) -> Option<Vec<SyncCommitteeSubscription>> {
        // Sent every epoch, so that a restarted or newly reachable node still learns them.
        if current_epoch < self.subscriptions_due_from.load(Ordering::Relaxed) {
            return None;
        }

        let current_period = misc::sync_committee_period::<P>(current_epoch);
        let next_period = current_period.saturating_add(1);
        // The earliest draw is `SYNC_COMMITTEE_SUBNET_COUNT` epochs before the period.
        let next_period_may_be_due = misc::sync_committee_period::<P>(
            current_epoch.saturating_add(SyncCommitteeSubnetCount::U64),
        ) == next_period;

        let mut subscriptions = vec![];
        let mut found_current = false;
        let mut found_next = false;

        self.periods
            .iter_async(|period, entry| {
                found_current |= *period == current_period;
                found_next |= *period == next_period;

                subscriptions.extend(
                    entry
                        .subscriptions
                        .iter()
                        .filter(|(due_epoch, _)| *due_epoch <= current_epoch)
                        .map(|(_, subscription)| subscription.clone()),
                );

                true
            })
            .await;

        // A period whose fetch failed is not marked sent, so the next slot retries it.
        let complete = found_current && (found_next || !next_period_may_be_due);

        (complete && !subscriptions.is_empty()).then_some(subscriptions)
    }

    pub fn mark_subscriptions_sent(&self, current_epoch: Epoch) {
        self.subscriptions_due_from
            .fetch_max(current_epoch.saturating_add(1), Ordering::Relaxed);
    }

    #[must_use]
    pub fn start_prefetch(&self) -> Option<MutexGuard<'_, ()>> {
        self.prefetching.try_lock().ok()
    }

    // A node's head may still lag in the previous period at the start of a period and answer for
    // the next one wrongly, so the next period is fetched from halfway through, or earlier when
    // that leaves less than `NEXT_PERIOD_FETCH_MARGIN` epochs before its subscriptions may be due.
    pub fn periods_to_prefetch<P: Preset>(current_epoch: Epoch) -> impl Iterator<Item = u64> {
        let current_period = misc::sync_committee_period::<P>(current_epoch);
        let epochs_per_period = P::EPOCHS_PER_SYNC_COMMITTEE_PERIOD;
        let halfway = epochs_per_period.get() / 2;
        let before_subscriptions = epochs_per_period
            .get()
            .saturating_sub(SyncCommitteeSubnetCount::U64)
            .saturating_sub(NEXT_PERIOD_FETCH_MARGIN);
        let next_period_due =
            current_epoch % epochs_per_period >= halfway.min(before_subscriptions);

        core::iter::once(current_period)
            .chain(next_period_due.then(|| current_period.saturating_add(1)))
    }

    pub async fn prune<P: Preset>(&self, current_epoch: Epoch) {
        let current_period = misc::sync_committee_period::<P>(current_epoch);

        self.periods
            .retain_async(|period, _| *period >= current_period)
            .await;
    }
}

impl Default for OwnSyncCommitteeMembers {
    fn default() -> Self {
        Self::new()
    }
}

fn period_at_slot<P: Preset>(slot: Slot) -> u64 {
    // A message signed in `slot` is verified against the committee of the block at `slot + 1`.
    misc::sync_committee_period::<P>(misc::compute_epoch_at_slot::<P>(slot.saturating_add(1)))
}

#[cfg(test)]
mod tests {
    use bls::PublicKeyBytes;
    use types::preset::{Mainnet, Minimal};

    use super::*;

    // `EPOCHS_PER_SYNC_COMMITTEE_PERIOD` is 8 under the minimal preset, with 8 slots per epoch.
    #[test]
    fn a_slot_maps_to_the_period_of_the_next_slots_epoch() {
        assert_eq!(period_at_slot::<Minimal>(0), 0);
        assert_eq!(period_at_slot::<Minimal>(62), 0);
        assert_eq!(period_at_slot::<Minimal>(63), 1);
        assert_eq!(period_at_slot::<Minimal>(64), 1);
    }

    #[test]
    fn prefetching_covers_the_next_period_before_its_subscriptions_may_be_due() {
        // Minimal: 8 epochs per period and 4 subnets, so subscriptions may be due from epoch 4.
        let periods =
            |epoch| OwnSyncCommitteeMembers::periods_to_prefetch::<Minimal>(epoch).collect_vec();

        assert_eq!(periods(0), [0]);
        assert_eq!(periods(1), [0]);
        assert_eq!(periods(2), [0, 1]);
        assert_eq!(periods(7), [0, 1]);
        assert_eq!(periods(8), [1]);
        assert_eq!(periods(9), [1]);
        assert_eq!(periods(10), [1, 2]);
    }

    #[test]
    fn prefetching_covers_the_next_period_from_halfway_through_a_long_one() {
        // Mainnet: 256 epochs per period.
        let periods =
            |epoch| OwnSyncCommitteeMembers::periods_to_prefetch::<Mainnet>(epoch).collect_vec();

        assert_eq!(periods(127), [0]);
        assert_eq!(periods(128), [0, 1]);
        assert_eq!(periods(255), [0, 1]);
        assert_eq!(periods(256), [1]);
    }

    #[test]
    fn one_prefetch_runs_at_a_time() {
        let members = OwnSyncCommitteeMembers::new();

        let guard = members.start_prefetch();

        assert!(guard.is_some());
        assert!(members.start_prefetch().is_none());
        assert!(members.start_prefetch().is_none());

        drop(guard);

        assert!(members.start_prefetch().is_some());
    }

    fn subscription(
        validator_index: ValidatorIndex,
        until_epoch: Epoch,
    ) -> SyncCommitteeSubscription {
        SyncCommitteeSubscription {
            validator_index,
            sync_committee_indices: vec![0],
            until_epoch,
        }
    }

    async fn cache_period(
        members: &OwnSyncCommitteeMembers,
        period: u64,
        subscriptions: impl IntoIterator<Item = (Epoch, SyncCommitteeSubscription)>,
    ) {
        let inserted = members
            .periods
            .insert_async(
                period,
                PeriodDuties {
                    requested: Arc::from([0]),
                    members: Arc::from([]),
                    subscriptions: subscriptions.into_iter().collect(),
                },
            )
            .await;

        assert!(inserted.is_ok());
    }

    // Within `SYNC_COMMITTEE_SUBNET_COUNT` epochs of the next period some of its subscriptions may
    // be due, so an answer without that period cached is not marked as sent.
    #[tokio::test]
    async fn subscriptions_are_not_sent_while_the_next_period_is_missing() {
        let members = OwnSyncCommitteeMembers::new();

        cache_period(&members, 0, [(0, subscription(0, 8))]).await;

        // A period is 8 epochs and the subnet count 4 under the minimal preset.
        assert!(members.subscriptions_to_send::<Minimal>(3).await.is_some());
        assert!(members.subscriptions_to_send::<Minimal>(4).await.is_none());
        assert!(members.subscriptions_to_send::<Minimal>(7).await.is_none());
    }

    #[tokio::test]
    async fn subscriptions_are_not_resent_for_an_epoch_before_the_last_sent_one() {
        let members = OwnSyncCommitteeMembers::new();

        cache_period(&members, 0, [(0, subscription(0, 8))]).await;

        assert!(members.subscriptions_to_send::<Minimal>(0).await.is_some());

        members.mark_subscriptions_sent(2);
        members.mark_subscriptions_sent(1);

        assert!(members.subscriptions_to_send::<Minimal>(1).await.is_none());
        assert!(members.subscriptions_to_send::<Minimal>(2).await.is_none());
        assert!(members.subscriptions_to_send::<Minimal>(3).await.is_some());
    }

    // A subscription is held back until the epoch drawn for it.
    #[tokio::test]
    async fn a_subscription_is_sent_from_its_drawn_epoch() {
        let members = OwnSyncCommitteeMembers::new();

        cache_period(&members, 0, [(0, subscription(0, 8))]).await;
        cache_period(&members, 1, [(6, subscription(1, 16))]).await;

        let members = &members;

        let indices = |epoch| async move {
            members
                .subscriptions_to_send::<Minimal>(epoch)
                .await
                .into_iter()
                .flatten()
                .map(|subscription| subscription.validator_index)
                .sorted()
                .collect::<Vec<_>>()
        };

        assert_eq!(indices(5).await, [0]);
        assert_eq!(indices(6).await, [0, 1]);
    }

    // A node repeating a duty must not get it signed twice.
    #[tokio::test]
    async fn a_repeated_duty_is_kept_once() -> Result<()> {
        let members = OwnSyncCommitteeMembers::new();

        let duty = ValidatorSyncDutyResponse {
            pubkey: PublicKeyBytes::default(),
            validator_index: 41,
            validator_sync_committee_indices: vec![0],
        };

        members
            .record::<Minimal>(0, &[41], vec![duty.clone(), duty])
            .await?;

        let members_at_slot_0 = members
            .get_at_slot::<Minimal>(0)
            .await
            .expect("the duty should be kept");

        assert_eq!(members_at_slot_0.len(), 1);

        Ok(())
    }
}
