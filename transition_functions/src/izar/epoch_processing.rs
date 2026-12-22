use std::sync::Arc;

use anyhow::Result;
use arithmetic::{NonZeroExt as _, NonZeroU64Ext as _, U64Ext as _};
use bit_field::BitField as _;
use helper_functions::{
    accessors::{
        combined_participation, compute_base_reward, compute_base_reward_per_increment,
        get_activation_churn_limit, get_current_epoch, get_next_epoch, get_previous_epoch,
        index_of_public_key, ptc_for_epoch_processing, total_active_stake,
    },
    izar::{
        attesting_set_position, compute_attesting_set, compute_core_indices_and_update_churn,
        compute_validator_deposit_pubkey, get_attesting_set,
    },
    misc::{self, vec_of_default},
    predicates::is_in_inactivity_leak,
};
use itertools::izip;
use ssz::{Hc, SszHash as _, SszList as _, SszListMut as _};
use try_from_iterator::TryFromIterator as _;
use typenum::Unsigned as _;
use types::{
    altair::{
        consts::{
            TIMELY_HEAD_FLAG_INDEX, TIMELY_SOURCE_FLAG_INDEX, TIMELY_TARGET_FLAG_INDEX,
            TIMELY_TARGET_WEIGHT, WEIGHT_DENOMINATOR,
        },
        primitives::ParticipationFlags,
    },
    cache::PackedIndices,
    capella::containers::HistoricalSummary,
    config::Config,
    izar::{
        beacon_state::{BeaconState, PtcWindowIzar},
        consts::{TIMELY_HEAD_WEIGHT_IZAR, TIMELY_SOURCE_WEIGHT_IZAR},
        containers::AttestingSet,
        validator_list::padded_pubkey,
    },
    nonstandard::{Participation, RelativeEpoch},
    phase0::{consts::FAR_FUTURE_EPOCH, primitives::Gwei},
    preset::Preset,
    traits::SszValidatorList as _,
};

use crate::{
    altair::{self, AltairEpochDeltas, EpochDeltasForTransition, EpochReport, ValidatorSummary},
    electra, fulu, gloas,
    izar::execution_requests::{apply_pending_deposit, process_preregistration_expiry},
    unphased,
};

#[cfg(feature = "metrics")]
use prometheus_metrics::METRICS;

/// [`process_epoch`](https://github.com/ethereum/consensus-specs/blob/eda0e51e7f/specs/_features/pq/beacon-chain.md#modified-process_epoch)
pub fn process_epoch<P: Preset>(config: &Config, state: &mut BeaconState<P>) -> Result<()> {
    #[cfg(feature = "metrics")]
    let _timer = METRICS
        .get()
        .map(|metrics| metrics.epoch_processing_times.start_timer());

    let (statistics, summaries, participation) = statistics_and_summaries(state)?;

    process_justification_and_finalization(state, statistics)?;

    altair::process_inactivity_updates(
        config,
        state,
        summaries.iter().map(|summary| summary.altair),
        participation.iter().copied(),
    )?;

    // Deltas depend on the finalized checkpoint and inactivity scores updated above.
    let epoch_deltas: Vec<EpochDeltasForTransition> = epoch_deltas(
        config,
        state,
        statistics,
        &summaries,
        participation
            .iter()
            .map(|participation| participation.previous),
    )?;

    unphased::process_rewards_and_penalties(state, epoch_deltas)?;

    let mut altair_summaries = summaries
        .into_iter()
        .map(|summary| summary.altair)
        .collect::<Vec<_>>();

    electra::process_registry_updates(config, state, altair_summaries.as_mut_slice())?;
    electra::process_slashings::<_, ()>(state, altair_summaries)?;
    process_pending_deposits(config, state)?;
    electra::process_pending_consolidations(state)?;
    gloas::process_builder_pending_payments(state)?;
    electra::process_effective_balance_updates(state)?;
    unphased::process_slashings_reset(state)?;
    unphased::process_randao_mixes_reset(state)?;
    process_historical_summaries_update(state)?;
    altair::process_participation_flag_updates(state);

    // > [Modified in PQ:EIP8530] Removed `process_sync_committee_updates`

    fulu::process_proposer_lookahead(config, state)?;

    // > [New in PQ:EIP8558]
    process_attesting_set_update(config, state)?;

    let (ordered, shuffled) = process_ptc_window(state)?;

    // > [New in PQ:EIP8205]
    process_preregistration_expiry(state)?;

    state.cache.advance_epoch();

    if P::MinSeedLookahead::U64 == 1 {
        state.cache.active_validator_indices_ordered[RelativeEpoch::Next] = ordered.into();
        state.cache.active_validator_indices_shuffled[RelativeEpoch::Next] = shuffled.into();
    }

    Ok(())
}

/// Epoch processing up to `process_slashings` with the deltas it applies, like
/// [`electra::epoch_report`]. The rest of epoch processing is done to leave the state valid.
pub fn epoch_report<P: Preset>(config: &Config, state: &mut BeaconState<P>) -> Result<EpochReport> {
    let (statistics, summaries, participation) = statistics_and_summaries(state)?;

    process_justification_and_finalization(state, statistics)?;

    altair::process_inactivity_updates(
        config,
        state,
        summaries.iter().map(|summary| summary.altair),
        participation.iter().copied(),
    )?;

    let epoch_deltas = if unphased::should_process_rewards_and_penalties(state) {
        epoch_deltas(
            config,
            state,
            statistics,
            &summaries,
            participation
                .iter()
                .map(|participation| participation.previous),
        )?
    } else {
        vec_of_default(state)
    };

    unphased::process_rewards_and_penalties(state, epoch_deltas.iter().copied())?;

    let mut summaries = summaries
        .into_iter()
        .map(|summary| summary.altair)
        .collect::<Vec<_>>();

    electra::process_registry_updates(config, state, summaries.as_mut_slice())?;

    let slashing_penalties = electra::process_slashings(state, summaries.iter().copied())?;
    let post_balances = state.balances.into_iter().copied().collect();

    process_pending_deposits(config, state)?;
    electra::process_pending_consolidations(state)?;
    gloas::process_builder_pending_payments(state)?;
    electra::process_effective_balance_updates(state)?;
    unphased::process_slashings_reset(state)?;
    unphased::process_randao_mixes_reset(state)?;
    process_historical_summaries_update(state)?;
    altair::process_participation_flag_updates(state);
    fulu::process_proposer_lookahead(config, state)?;
    process_attesting_set_update(config, state)?;
    process_ptc_window(state)?;
    process_preregistration_expiry(state)?;

    state.cache.advance_epoch();

    Ok(EpochReport {
        statistics: statistics.altair,
        summaries,
        epoch_deltas,
        slashing_penalties,
        post_balances,
    })
}

/// The balances that PQ justification and rewards weigh.
///
/// Participation counts only validators in the attesting set of its epoch. Justification counts
/// only the core.
#[derive(Clone, Copy, Default, Debug)]
pub struct Statistics {
    /// Participating balances in the previous epoch's attesting set.
    pub altair: altair::Statistics,
    pub previous_attesting_balance: Gwei,
    pub total_core_balance: Gwei,
    pub previous_core_target_balance: Gwei,
    pub current_core_target_balance: Gwei,
}

#[derive(Clone, Copy, Debug)]
pub struct Summary {
    /// `active_in_previous_epoch` holds membership in the previous epoch's attesting set,
    /// and `eligible_for_penalties` holds the PQ `get_eligible_validator_indices`.
    pub altair: ValidatorSummary,
    pub in_previous_orbit: bool,
}

#[derive(Clone, Copy, Default)]
struct Membership {
    in_set: bool,
    in_core: bool,
    in_orbit: bool,
}

fn memberships<P: Preset>(
    attesting_set: &AttestingSet<P>,
    validator_count: usize,
) -> Result<Vec<Membership>> {
    let mut memberships = vec![Membership::default(); validator_count];

    for index in &attesting_set.core {
        let membership = memberships
            .get_mut(usize::try_from(*index)?)
            .ok_or_else(|| anyhow::anyhow!("core index {index} out of range"))?;

        membership.in_set = true;
        membership.in_core = true;
    }

    for index in &attesting_set.orbit {
        let membership = memberships
            .get_mut(usize::try_from(*index)?)
            .ok_or_else(|| anyhow::anyhow!("orbit index {index} out of range"))?;

        membership.in_set = true;
        membership.in_orbit = true;
    }

    Ok(memberships)
}

#[expect(clippy::too_many_lines)]
pub fn statistics_and_summaries<P: Preset>(
    state: &BeaconState<P>,
) -> Result<(Statistics, Vec<Summary>, Vec<Participation>)> {
    let current_epoch = get_current_epoch(state);
    let previous_epoch = get_previous_epoch(state);
    let validator_count = state.validators.len_usize();
    let participation = combined_participation(state);

    let previous = memberships(get_attesting_set(state, previous_epoch)?, validator_count)?;
    let current = memberships(get_attesting_set(state, current_epoch)?, validator_count)?;

    let mut statistics = Statistics::default();

    let add = |total: &mut Gwei, balance: Gwei| -> Result<()> {
        *total = total.try_add(balance)?;
        Ok(())
    };

    let summaries = izip!(
        state.validators.partial_validators(),
        state.validators.effective_balances().copied(),
        participation.iter().copied(),
        previous,
        current,
    )
    .map(
        |(validator, effective_balance, participation, previous, current)| -> Result<Summary> {
            let slashed = validator.slashed;
            let withdrawable_epoch = validator.withdrawable_epoch;

            if previous.in_set {
                add(
                    &mut statistics.previous_attesting_balance,
                    effective_balance,
                )?;
            }

            if current.in_core {
                add(&mut statistics.total_core_balance, effective_balance)?;
            }

            if !slashed {
                if previous.in_set {
                    let altair = &mut statistics.altair;

                    if participation.previous_epoch_matching_source() {
                        add(
                            &mut altair.previous_epoch_source_participating_balance,
                            effective_balance,
                        )?;
                    }

                    if participation.previous_epoch_matching_target() {
                        add(
                            &mut altair.previous_epoch_target_participating_balance,
                            effective_balance,
                        )?;

                        if previous.in_core {
                            add(
                                &mut statistics.previous_core_target_balance,
                                effective_balance,
                            )?;
                        }
                    }

                    if participation.previous_epoch_matching_head() {
                        add(
                            &mut altair.previous_epoch_head_participating_balance,
                            effective_balance,
                        )?;
                    }
                }

                if current.in_set && participation.current_epoch_matching_target() {
                    add(
                        &mut statistics.altair.current_epoch_target_participating_balance,
                        effective_balance,
                    )?;

                    if current.in_core {
                        add(
                            &mut statistics.current_core_target_balance,
                            effective_balance,
                        )?;
                    }
                }
            }

            // > [Modified in PQ:EIP8558] `get_eligible_validator_indices`
            let eligible_for_penalties =
                previous.in_set || (slashed && previous_epoch.try_add(1)? < withdrawable_epoch);

            Ok(Summary {
                altair: ValidatorSummary {
                    effective_balance,
                    slashed,
                    withdrawable_epoch,
                    active_in_previous_epoch: previous.in_set,
                    eligible_for_penalties,
                },
                in_previous_orbit: previous.in_orbit,
            })
        },
    )
    .collect::<Result<Vec<_>>>()?;

    // > `get_total_balance` returns at least `EFFECTIVE_BALANCE_INCREMENT`
    let increment = P::EFFECTIVE_BALANCE_INCREMENT.get();

    for balance in [
        &mut statistics
            .altair
            .previous_epoch_source_participating_balance,
        &mut statistics
            .altair
            .previous_epoch_target_participating_balance,
        &mut statistics.altair.previous_epoch_head_participating_balance,
        &mut statistics.altair.current_epoch_target_participating_balance,
        &mut statistics.previous_attesting_balance,
        &mut statistics.total_core_balance,
        &mut statistics.previous_core_target_balance,
        &mut statistics.current_core_target_balance,
    ] {
        *balance = (*balance).max(increment);
    }

    Ok((statistics, summaries, participation))
}

/// [`process_justification_and_finalization`](https://github.com/ethereum/consensus-specs/blob/eda0e51e7f/specs/_features/pq/beacon-chain.md#modified-process_justification_and_finalization)
pub fn process_justification_and_finalization<P: Preset>(
    state: &mut BeaconState<P>,
    statistics: Statistics,
) -> Result<()> {
    if !unphased::should_process_justification_and_finalization(state) {
        return Ok(());
    }

    unphased::weigh_justification_and_finalization(
        state,
        statistics.total_core_balance,
        statistics.previous_core_target_balance,
        statistics.current_core_target_balance,
    )
}

/// [`get_flag_index_deltas`](https://github.com/ethereum/consensus-specs/blob/eda0e51e7f/specs/_features/pq/beacon-chain.md#modified-get_flag_index_deltas)
/// for all flags, with `get_inactivity_penalty_deltas`.
///
/// Orbit flag deltas are scaled per flag, as the spec scales each flag's deltas before they are
/// added up. Inactivity penalties are not scaled.
pub fn epoch_deltas<P: Preset, D: AltairEpochDeltas>(
    config: &Config,
    state: &BeaconState<P>,
    statistics: Statistics,
    summaries: &[Summary],
    participation: impl IntoIterator<Item = ParticipationFlags>,
) -> Result<Vec<D>> {
    let in_inactivity_leak = is_in_inactivity_leak(state)?;
    let attesting_set = get_attesting_set(state, get_previous_epoch(state))?;
    let orbit_candidate_count = attesting_set.orbit_candidate_count;
    let orbit_size = attesting_set.orbit.len_u64();

    // > [Modified in PQ:EIP8558] The base reward is computed from all active stake
    let base_reward_per_increment =
        compute_base_reward_per_increment::<P>(total_active_stake(state))?;

    let increment = P::EFFECTIVE_BALANCE_INCREMENT;
    let source_increments = statistics
        .altair
        .previous_epoch_source_participating_balance
        / increment;
    let target_increments = statistics
        .altair
        .previous_epoch_target_participating_balance
        / increment;
    let head_increments = statistics.altair.previous_epoch_head_participating_balance / increment;

    // > [Modified in PQ:EIP8558] Weighed against the previous epoch's attesting set
    let active_increments = statistics.previous_attesting_balance / increment;
    let reward_denominator = active_increments.try_mul(WEIGHT_DENOMINATOR.get())?;

    let inactivity_penalty_denominator = config
        .inactivity_score_bias
        .try_mul(P::INACTIVITY_PENALTY_QUOTIENT_BELLATRIX)?;

    izip!(summaries, participation, &state.inactivity_scores)
        .map(|(summary, participation, inactivity_score)| -> Result<D> {
            let mut deltas = D::default();

            let ValidatorSummary {
                effective_balance,
                slashed,
                eligible_for_penalties,
                ..
            } = summary.altair;

            if !eligible_for_penalties {
                return Ok(deltas);
            }

            let base_reward =
                compute_base_reward::<P>(effective_balance, base_reward_per_increment)?;

            let scale = |delta: Gwei| -> Result<Gwei> {
                if summary.in_previous_orbit {
                    Ok(delta.try_mul(orbit_candidate_count)?.try_div(orbit_size)?)
                } else {
                    Ok(delta)
                }
            };

            let reward = |weight, participating_increments| -> Result<Gwei> {
                scale(
                    base_reward
                        .try_mul(weight)?
                        .try_mul(participating_increments)?
                        .try_div(reward_denominator)?,
                )
            };

            let penalty = |weight| -> Result<Gwei> {
                scale(base_reward.try_mul(weight)? / WEIGHT_DENOMINATOR)
            };

            if !slashed && participation.get_bit(TIMELY_SOURCE_FLAG_INDEX) {
                if !in_inactivity_leak {
                    deltas
                        .add_source_reward(reward(TIMELY_SOURCE_WEIGHT_IZAR, source_increments)?)?;
                }
            } else {
                deltas.add_source_penalty(penalty(TIMELY_SOURCE_WEIGHT_IZAR)?)?;
            }

            if !slashed && participation.get_bit(TIMELY_TARGET_FLAG_INDEX) {
                if !in_inactivity_leak {
                    deltas.add_target_reward(reward(TIMELY_TARGET_WEIGHT, target_increments)?)?;
                }
            } else {
                deltas.add_target_penalty(penalty(TIMELY_TARGET_WEIGHT)?)?;

                let penalty_numerator = effective_balance.try_mul(*inactivity_score)?;
                deltas
                    .add_inactivity_penalty(penalty_numerator / inactivity_penalty_denominator)?;
            }

            if !slashed && participation.get_bit(TIMELY_HEAD_FLAG_INDEX) && !in_inactivity_leak {
                deltas.add_head_reward(reward(TIMELY_HEAD_WEIGHT_IZAR, head_increments)?)?;
            }

            Ok(deltas)
        })
        .collect()
}

/// [`process_attesting_set_update`](https://github.com/ethereum/consensus-specs/blob/eda0e51e7f/specs/_features/pq/beacon-chain.md#new-process_attesting_set_update)
pub fn process_attesting_set_update<P: Preset>(
    config: &Config,
    state: &mut BeaconState<P>,
) -> Result<()> {
    let epoch = get_current_epoch(state).try_add(P::MinSeedLookahead::U64.try_add(1)?)?;
    let core = compute_core_indices_and_update_churn(config, state, epoch)?;
    let attesting_set = compute_attesting_set(config, state, epoch, core)?;

    let mut attesting_sets = state.attesting_sets.as_ref().as_ref().clone();

    *attesting_sets
        .get_mut(attesting_set_position(epoch)?)
        .ok_or_else(|| anyhow::anyhow!("attesting set position is below ATTESTING_SET_EPOCHS"))? =
        attesting_set;

    state.attesting_sets = Arc::new(Hc::from(attesting_sets));

    Ok(())
}

/// [`process_ptc_window`](https://github.com/ethereum/consensus-specs/blob/eda0e51e7f/specs/gloas/beacon-chain.md#new-process_ptc_window)
/// with the PQ `compute_ptc`. Returns the indices of the epoch it fills in for the cache.
pub fn process_ptc_window<P: Preset>(
    state: &mut BeaconState<P>,
) -> Result<(PackedIndices, PackedIndices)> {
    let target_epoch = get_current_epoch(state).try_add(P::MinSeedLookahead::U64.try_add(1)?)?;

    let (ptcs, ordered, shuffled) =
        ptc_for_epoch_processing::<P, P::PtcSizeIzar>(state, target_epoch)?;

    // > Shift all epochs forward by one and fill in the last epoch
    let window = state
        .ptc_window
        .into_iter()
        .skip(P::SlotsPerEpoch::USIZE)
        .cloned()
        .chain(ptcs);

    state.ptc_window = PtcWindowIzar::<P>::try_from_iter(window)?;

    Ok((ordered, shuffled))
}

/// [`process_pending_deposits`](https://github.com/ethereum/consensus-specs/blob/eda0e51e7f/specs/_features/pq/beacon-chain.md#modified-process_pending_deposits)
pub(super) fn process_pending_deposits<P: Preset>(
    config: &Config,
    state: &mut BeaconState<P>,
) -> Result<()> {
    let next_epoch = get_current_epoch(state).try_add(1)?;
    let available_for_processing = state
        .deposit_balance_to_consume
        .try_add(get_activation_churn_limit(config, state))?;

    let mut processed_amount: u64 = 0;
    let mut next_deposit_index: u64 = 0;
    let mut deposits_to_postpone = vec![];
    let mut is_churn_limit_reached = false;
    let finalized_slot = misc::compute_start_slot_at_epoch::<P>(state.finalized_checkpoint.epoch);

    for deposit in &state.pending_deposits.clone() {
        // > Check if deposit has been finalized, otherwise, stop processing.
        if deposit.slot > finalized_slot {
            break;
        }

        // > Check if number of processed deposits has not reached the limit, otherwise, stop processing.
        if next_deposit_index >= P::MAX_PENDING_DEPOSITS_PER_EPOCH {
            break;
        }

        let mut is_validator_exited = false;
        let mut is_validator_withdrawn = false;

        // > [Modified in PQ:EIP8530]
        let pubkey = padded_pubkey(compute_validator_deposit_pubkey(deposit));

        if let Some(validator_index) = index_of_public_key(state, &pubkey) {
            let validator = state.validators.partial_validator(validator_index)?;

            is_validator_exited = validator.exit_epoch < FAR_FUTURE_EPOCH;
            is_validator_withdrawn = validator.withdrawable_epoch < next_epoch;
        }

        if is_validator_withdrawn {
            // > Deposited balance will never become active. Increase balance but do not consume churn
            apply_pending_deposit(config, state, deposit)?;
        } else if is_validator_exited {
            // > Validator is exiting, postpone the deposit until after withdrawable epoch
            deposits_to_postpone.push(*deposit);
        } else {
            // > Check if deposit fits in the churn, otherwise, do no more deposit processing in this epoch.
            is_churn_limit_reached =
                processed_amount.try_add(deposit.amount)? > available_for_processing;

            if is_churn_limit_reached {
                break;
            }

            processed_amount = processed_amount.try_add(deposit.amount)?;
            apply_pending_deposit(config, state, deposit)?;
        }

        next_deposit_index = next_deposit_index.try_add(1)?;
    }

    let pending_deposits = state.pending_deposits.clone();

    state.pending_deposits.try_assign_from_iter(
        &mut pending_deposits
            .into_iter()
            .copied()
            .skip(next_deposit_index.try_into()?)
            .chain(deposits_to_postpone),
    )?;

    if is_churn_limit_reached {
        state.deposit_balance_to_consume = available_for_processing.try_sub(processed_amount)?;
    } else {
        state.deposit_balance_to_consume = 0;
    }

    Ok(())
}

pub(super) fn process_historical_summaries_update<P: Preset>(
    state: &mut BeaconState<P>,
) -> Result<()> {
    let next_epoch = get_next_epoch(state)?;

    // > Set historical block root accumulator.
    if next_epoch.is_multiple_of(P::EpochsPerHistoricalRoot::non_zero().into()) {
        let historical_summary = HistoricalSummary {
            block_summary_root: state.block_roots.hash_tree_root(),
            state_summary_root: state.state_roots.hash_tree_root(),
        };

        state.historical_summaries.push(historical_summary)?;
    }

    Ok(())
}
