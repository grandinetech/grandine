use core::cell::LazyCell;

use anyhow::Result;
use arithmetic::{ArithmeticError, NonZeroExt as _, U64Ext as _, UsizeExt as _};
use helper_functions::{
    accessors::{
        self, get_activation_exit_churn_limit, get_current_epoch, get_next_epoch,
        total_active_balance,
    },
    electra::{initiate_validator_exit, is_eligible_for_activation_queue},
    misc::{
        compute_activation_exit_epoch, compute_start_slot_at_epoch, get_max_effective_balance,
        vec_of_default,
    },
    mutators::{balance, decrease_balance, increase_balance},
    predicates::{is_active_validator, is_eligible_for_activation, is_valid_deposit_signature},
};
use pubkey_cache::PubkeyCache;
use ssz::{SszHash as _, SszListMut as _};
use typenum::Unsigned as _;
use types::{
    capella::containers::HistoricalSummary,
    config::Config,
    electra::{beacon_state::BeaconState as ElectraBeaconState, containers::PendingDeposit},
    phase0::{
        consts::{BLS_WITHDRAWAL_PREFIX, FAR_FUTURE_EPOCH, GENESIS_SLOT},
        primitives::Gwei,
    },
    preset::Preset,
    traits::{BeaconState, PostElectraBeaconState},
};

use super::block_processing;
use crate::{
    altair::{
        self, EpochDeltasForTransition, EpochReport, ValidatorSummary as AltairValidatorSummary,
    },
    unphased,
    unphased::{SlashingPenalties, ValidatorSummary},
};

#[cfg(feature = "metrics")]
use prometheus_metrics::METRICS;

#[cfg_attr(feature = "tracing", tracing::instrument(level = "debug", skip_all))]
pub fn process_epoch<P: Preset>(
    config: &Config,
    pubkey_cache: &PubkeyCache,
    state: &mut ElectraBeaconState<P>,
) -> Result<()> {
    #[cfg(feature = "metrics")]
    let _timer = METRICS
        .get()
        .map(|metrics| metrics.epoch_processing_times.start_timer());

    // TODO(Grandine Team): Some parts of epoch processing could be done in parallel.

    let (statistics, mut summaries, participation) = altair::statistics_and_summaries(state)?;

    altair::process_justification_and_finalization(state, statistics)?;

    altair::process_inactivity_updates(
        config,
        state,
        summaries.iter().copied(),
        participation.iter().copied(),
    )?;

    // Epoch deltas must be computed after `process_justification_and_finalization` and
    // `process_inactivity_updates` because they depend on updated values of
    // `BeaconState.finalized_checkpoint` and `BeaconState.inactivity_scores`.
    //
    // Using `vec_of_default` in the genesis epoch does not improve performance.
    let epoch_deltas: Vec<EpochDeltasForTransition> = altair::epoch_deltas::<P, _>(
        config,
        P::INACTIVITY_PENALTY_QUOTIENT_BELLATRIX,
        altair::EpochRewardScalars::new(state, statistics)?,
        summaries.iter().copied(),
        participation
            .iter()
            .map(|participation| participation.previous),
        state.inactivity_scores.into_iter().copied(),
    )?;

    unphased::process_rewards_and_penalties(state, epoch_deltas)?;
    process_registry_updates(config, state, summaries.as_mut_slice())?;
    process_slashings::<_, ()>(state, summaries)?;
    unphased::process_eth1_data_reset(state)?;
    process_pending_deposits(config, pubkey_cache, state)?;
    process_pending_consolidations(state)?;
    process_effective_balance_updates(state)?;
    unphased::process_slashings_reset(state)?;
    unphased::process_randao_mixes_reset(state)?;

    // > [Modified in Capella]
    process_historical_summaries_update(state)?;

    altair::process_participation_flag_updates(state);
    altair::process_sync_committee_updates(pubkey_cache, state)?;

    state.cache.advance_epoch();

    Ok(())
}

pub fn epoch_report<P: Preset>(
    config: &Config,
    pubkey_cache: &PubkeyCache,
    state: &mut impl PostElectraBeaconState<P>,
) -> Result<EpochReport> {
    let (statistics, mut summaries, participation) = altair::statistics_and_summaries(state)?;

    altair::process_justification_and_finalization(state, statistics)?;

    altair::process_inactivity_updates(
        config,
        state,
        summaries.iter().copied(),
        participation.iter().copied(),
    )?;

    // Rewards and penalties are not applied in the genesis epoch. Return zero deltas for states in
    // the genesis epoch to avoid making misleading reports. The check cannot be done inside
    // `epoch_deltas` because some `rewards` test cases compute deltas in the genesis epoch.
    let epoch_deltas = if unphased::should_process_rewards_and_penalties(state) {
        altair::epoch_deltas::<P, _>(
            config,
            P::INACTIVITY_PENALTY_QUOTIENT_BELLATRIX,
            altair::EpochRewardScalars::new(state, statistics)?,
            summaries.iter().copied(),
            participation
                .iter()
                .map(|participation| participation.previous),
            state.inactivity_scores().into_iter().copied(),
        )?
    } else {
        vec_of_default(state)
    };

    unphased::process_rewards_and_penalties(state, epoch_deltas.iter().copied())?;
    process_registry_updates(config, state, summaries.as_mut_slice())?;

    let slashing_penalties = process_slashings(state, summaries.iter().copied())?;
    let post_balances = state.balances().into_iter().copied().collect();

    // Do the rest of epoch processing to leave the state valid for further transitions.
    // This way it can be used to calculate statistics for multiple epochs in a row.
    unphased::process_eth1_data_reset(state)?;
    process_effective_balance_updates(state)?;
    unphased::process_slashings_reset(state)?;
    unphased::process_randao_mixes_reset(state)?;
    unphased::process_historical_roots_update(state)?;
    altair::process_participation_flag_updates(state);
    altair::process_sync_committee_updates(pubkey_cache, state)?;

    state.cache_mut().advance_epoch();

    Ok(EpochReport {
        statistics,
        summaries,
        epoch_deltas,
        slashing_penalties,
        post_balances,
    })
}

pub fn process_registry_updates<P: Preset>(
    config: &Config,
    state: &mut impl PostElectraBeaconState<P>,
    summaries: &mut [impl ValidatorSummary],
) -> Result<()> {
    let current_epoch = get_current_epoch(state);
    let next_epoch = get_next_epoch(state)?;

    // The indices collected in these do not overlap.
    // See <https://github.com/protolambda/eth2-docs/tree/de65f38857f1e27ffb6f25107d61e795cf1a5ad7#registry-updates>
    //
    // These could be computed in `epoch_intermediates::statistics_and_summaries`, but doing so causes a slowdown.
    let mut eligible_for_activation_queue = vec![];
    let mut ejections = vec![];
    let mut activation_queue = vec![];

    for ((validator, &effective_balance), validator_index) in state
        .validators()
        .partial_validators()
        .zip(state.validators().effective_balances())
        .zip(0..)
    {
        if is_eligible_for_activation_queue::<P>(validator, effective_balance) {
            eligible_for_activation_queue.push(validator_index);
        }

        if is_active_validator(validator, current_epoch)
            && effective_balance <= config.ejection_balance
        {
            ejections.push(validator_index);
        }

        if is_eligible_for_activation(state, validator) {
            activation_queue.push((validator_index, validator.activation_eligibility_epoch));
        }
    }

    // > Process activation eligibility and ejections
    for validator_index in eligible_for_activation_queue {
        state
            .validators_mut()
            .partial_validator_mut(validator_index)?
            .activation_eligibility_epoch = next_epoch;
    }

    for validator_index in ejections {
        let index = usize::try_from(validator_index)?;

        initiate_validator_exit(config, state, validator_index)?;

        // `process_slashings` depends on `Validator.withdrawable_epoch`,
        // which may have been modified by `initiate_validator_exit`.
        // However, no test cases in `consensus-spec-tests` fail if this is absent.
        summaries[index].update_from(&state.validators().get(validator_index)?);
    }

    // > Activate all eligible validators
    let activation_exit_epoch = compute_activation_exit_epoch::<P>(current_epoch)?;

    for validator_index in activation_queue
        .into_iter()
        .map(|(validator_index, _)| validator_index)
    {
        state
            .validators_mut()
            .partial_validator_mut(validator_index)?
            .activation_epoch = activation_exit_epoch;
    }

    Ok(())
}

#[expect(
    clippy::useless_let_if_seq,
    reason = "assignments with multiple variables are more readable with conditional affectation"
)]
pub fn process_pending_deposits<P: Preset>(
    config: &Config,
    pubkey_cache: &PubkeyCache,
    state: &mut impl PostElectraBeaconState<P>,
) -> Result<()> {
    let next_epoch = get_current_epoch(state).try_add(1)?;
    let available_for_processing = state
        .deposit_balance_to_consume()
        .try_add(get_activation_exit_churn_limit(config, state))?;

    let mut processed_amount: Gwei = 0;
    let mut next_deposit_index: u64 = 0;
    let mut deposits_to_postpone = vec![];
    let mut is_churn_limit_reached = false;
    let finalized_slot = compute_start_slot_at_epoch::<P>(state.finalized_checkpoint().epoch);

    for deposit in &*state.pending_deposits().clone_boxed() {
        // > Do not process deposit requests if Eth1 bridge deposits are not yet applied.
        if deposit.slot > GENESIS_SLOT
            && state.eth1_deposit_index() < state.deposit_requests_start_index()
        {
            break;
        }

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

        if let Some(validator_index) = accessors::index_of_public_key(state, &deposit.pubkey) {
            let validator = state.validators().partial_validator(validator_index)?;

            is_validator_exited = validator.exit_epoch < FAR_FUTURE_EPOCH;
            is_validator_withdrawn = validator.withdrawable_epoch < next_epoch;
        }

        if is_validator_withdrawn {
            // > Deposited balance will never become active. Increase balance but do not consume churn
            apply_pending_deposit(config, pubkey_cache, state, deposit)?;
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

            // > Consume churn and apply deposit.
            processed_amount = processed_amount.try_add(deposit.amount)?;
            apply_pending_deposit(config, pubkey_cache, state, deposit)?;
        }

        // > Regardless of how the deposit was handled, we move on in the queue.
        next_deposit_index = next_deposit_index.try_add(1)?;
    }

    let pending_deposits = state.pending_deposits().clone_boxed();

    state.pending_deposits_mut().try_assign_from_iter(
        &mut pending_deposits
            .iter()
            .copied()
            .skip(next_deposit_index.try_into()?)
            .chain(deposits_to_postpone),
    )?;

    if is_churn_limit_reached {
        *state.deposit_balance_to_consume_mut() =
            available_for_processing.try_sub(processed_amount)?;
    } else {
        *state.deposit_balance_to_consume_mut() = 0;
    }

    Ok(())
}

pub fn apply_pending_deposit<P: Preset>(
    config: &Config,
    pubkey_cache: &PubkeyCache,
    state: &mut impl PostElectraBeaconState<P>,
    deposit: &PendingDeposit,
) -> Result<()> {
    let PendingDeposit {
        pubkey,
        withdrawal_credentials,
        amount,
        ..
    } = deposit;

    if let Some(validator_index) = accessors::index_of_public_key(state, &deposit.pubkey) {
        increase_balance(balance(state, validator_index)?, *amount)?;
    } else if state.is_post_heze()
        && withdrawal_credentials
            .as_bytes()
            .starts_with(BLS_WITHDRAWAL_PREFIX)
    {
        // > [New in Heze:EIP8365]
    } else if is_valid_deposit_signature(config, pubkey_cache, deposit) {
        block_processing::add_validator_to_registry::<P>(
            state,
            *pubkey,
            *withdrawal_credentials,
            *amount,
        )?;
    }

    Ok(())
}

pub fn process_pending_consolidations<P: Preset>(
    state: &mut impl PostElectraBeaconState<P>,
) -> Result<()> {
    let next_epoch = get_current_epoch(state).try_add(1)?;
    let mut next_pending_consolidation: usize = 0;

    for pending_consolidation in &*state.pending_consolidations().clone_boxed() {
        let source_validator = state.validators().get(pending_consolidation.source_index)?;

        if source_validator.slashed {
            next_pending_consolidation = next_pending_consolidation.try_add(1)?;
            continue;
        }

        if source_validator.withdrawable_epoch > next_epoch {
            break;
        }

        // > Calculate the consolidated balance
        let source_effective_balance = core::cmp::min(
            state
                .balances()
                .get(pending_consolidation.source_index)
                .copied()?,
            source_validator.effective_balance,
        );

        decrease_balance(
            balance(state, pending_consolidation.source_index)?,
            source_effective_balance,
        );

        increase_balance(
            balance(state, pending_consolidation.target_index)?,
            source_effective_balance,
        )?;

        next_pending_consolidation = next_pending_consolidation.try_add(1)?;
    }

    let pending_consolidations = state.pending_consolidations().clone_boxed();

    state.pending_consolidations_mut().try_assign_from_iter(
        &mut pending_consolidations
            .iter()
            .copied()
            .skip(next_pending_consolidation),
    )?;

    Ok(())
}

pub fn process_effective_balance_updates<P: Preset>(
    state: &mut impl PostElectraBeaconState<P>,
) -> Result<()> {
    let is_post_pq = state.is_post_pq();
    let hysteresis_increment = P::EFFECTIVE_BALANCE_INCREMENT.get() / P::HYSTERESIS_QUOTIENT;
    let downward_threshold = hysteresis_increment.try_mul(P::HYSTERESIS_DOWNWARD_MULTIPLIER)?;
    let upward_threshold = hysteresis_increment.try_mul(P::HYSTERESIS_UPWARD_MULTIPLIER)?;

    let (validators, balances) = state.validators_mut_with_balances();

    // These could be collected into a vector in `process_slashings`. Doing so speeds up this
    // function by around ~160 μs in Goerli, but may result in a slowdown in `process_slashings`.
    // The reason why the speedup is so small is likely because values in the balance tree are
    // packed into bundles of 8.
    let mut balances = balances.into_iter().copied();

    validators.update_effective_balances(&mut |validator, effective_balance| -> Result<Gwei> {
        let max_effective_balance = get_max_effective_balance::<P>(validator, is_post_pq);

        let balance = balances
            .next()
            .expect("list of validators and list of balances should have the same length");

        let below = balance.try_add(downward_threshold)? < effective_balance;
        let above = effective_balance.try_add(upward_threshold)? < balance;

        if below || above {
            return Ok(balance
                .prev_multiple_of(P::EFFECTIVE_BALANCE_INCREMENT)
                .min(max_effective_balance));
        }

        Ok(effective_balance)
    })
}

fn process_historical_summaries_update<P: Preset>(state: &mut ElectraBeaconState<P>) -> Result<()> {
    let next_epoch = get_next_epoch(state)?;

    // > Set historical block root accumulator.
    if next_epoch.is_multiple_of(P::EpochsPerHistoricalRoot::non_zero().into()) {
        let historical_summary = HistoricalSummary {
            block_summary_root: state.block_roots().hash_tree_root(),
            state_summary_root: state.state_roots().hash_tree_root(),
        };

        state.historical_summaries.push(historical_summary)?;
    }

    Ok(())
}

pub fn process_slashings<P: Preset, S: SlashingPenalties>(
    state: &mut impl BeaconState<P>,
    summaries: impl IntoIterator<Item = AltairValidatorSummary>,
) -> Result<S> {
    let current_epoch = get_current_epoch(state);
    let total_active_balance = total_active_balance(state);

    let (balances, slashings) = state.balances_mut_with_slashings();

    // Calculating this lazily saves 30-40 μs in typical networks.
    let adjusted_total_slashing_balance = LazyCell::new(|| -> Result<Gwei, ArithmeticError> {
        slashings
            .into_iter()
            .sum::<Gwei>()
            .try_mul(P::PROPORTIONAL_SLASHING_MULTIPLIER_BELLATRIX)
            .map(|balance| balance.min(total_active_balance))
    });

    let mut summaries = (0..).zip(summaries);
    let mut slashing_penalties = S::default();
    let mut update_result: Result<()> = Ok(());

    // > Factored out from penalty numerator to avoid uint64 overflow
    let increment = P::EFFECTIVE_BALANCE_INCREMENT;

    let mut apply_slashing = |balance: &mut Gwei| -> Result<()> {
        let (validator_index, summary) = summaries
            .next()
            .expect("list of validators and list of balances should have the same length");

        let AltairValidatorSummary {
            effective_balance,
            slashed,
            withdrawable_epoch,
            ..
        } = summary;

        if !slashed {
            return Ok(());
        }

        if current_epoch.try_add(P::EpochsPerSlashingsVector::U64 / 2)? != withdrawable_epoch {
            return Ok(());
        }

        let effective_balance_increments = effective_balance / increment;
        let adjusted = (*adjusted_total_slashing_balance)?;

        let penalty_per_effective_balance_increment =
            adjusted.try_div(total_active_balance / increment)?;

        // > [Modified in Electra:EIP7251]
        let penalty =
            penalty_per_effective_balance_increment.try_mul(effective_balance_increments)?;

        decrease_balance(balance, penalty);
        slashing_penalties.add(validator_index, penalty);

        Ok(())
    };

    balances.update(&mut |balance| {
        if update_result.is_err() {
            return;
        }

        update_result = apply_slashing(balance);
    });

    update_result?;

    Ok(slashing_penalties)
}

#[cfg(test)]
mod spec_tests {
    use spec_test_utils::Case;
    use test_generator::test_resources;
    use types::preset::{Mainnet, Minimal};

    use crate::altair::ValidatorSummary;

    use super::*;

    // We do not honor `bls_setting` in epoch processing tests because none of them customize it.

    #[test_resources(
        "consensus-spec-tests/tests/mainnet/electra/epoch_processing/justification_and_finalization/*/*"
    )]
    fn mainnet_justification_and_finalization(case: Case) {
        run_justification_and_finalization_case::<Mainnet>(case);
    }

    #[test_resources(
        "consensus-spec-tests/tests/minimal/electra/epoch_processing/justification_and_finalization/*/*"
    )]
    fn minimal_justification_and_finalization(case: Case) {
        run_justification_and_finalization_case::<Minimal>(case);
    }

    #[test_resources(
        "consensus-spec-tests/tests/mainnet/electra/epoch_processing/inactivity_updates/*/*"
    )]
    fn mainnet_inactivity_updates_updates(case: Case) {
        run_inactivity_updates_case::<Mainnet>(case);
    }

    #[test_resources(
        "consensus-spec-tests/tests/minimal/electra/epoch_processing/inactivity_updates/*/*"
    )]
    fn minimal_inactivity_updates_updates(case: Case) {
        run_inactivity_updates_case::<Minimal>(case);
    }

    #[test_resources(
        "consensus-spec-tests/tests/mainnet/electra/epoch_processing/rewards_and_penalties/*/*"
    )]
    fn mainnet_rewards_and_penalties(case: Case) {
        run_rewards_and_penalties_case::<Mainnet>(case);
    }

    #[test_resources(
        "consensus-spec-tests/tests/minimal/electra/epoch_processing/rewards_and_penalties/*/*"
    )]
    fn minimal_rewards_and_penalties(case: Case) {
        run_rewards_and_penalties_case::<Minimal>(case);
    }

    #[test_resources(
        "consensus-spec-tests/tests/mainnet/electra/epoch_processing/registry_updates/*/*"
    )]
    fn mainnet_registry_updates(case: Case) {
        run_registry_updates_case::<Mainnet>(case);
    }

    #[test_resources(
        "consensus-spec-tests/tests/minimal/electra/epoch_processing/registry_updates/*/*"
    )]
    fn minimal_registry_updates(case: Case) {
        run_registry_updates_case::<Minimal>(case);
    }

    #[test_resources("consensus-spec-tests/tests/mainnet/electra/epoch_processing/slashings/*/*")]
    fn mainnet_slashings(case: Case) {
        run_slashings_case::<Mainnet>(case);
    }

    #[test_resources("consensus-spec-tests/tests/minimal/electra/epoch_processing/slashings/*/*")]
    fn minimal_slashings(case: Case) {
        run_slashings_case::<Minimal>(case);
    }

    #[test_resources(
        "consensus-spec-tests/tests/mainnet/electra/epoch_processing/eth1_data_reset/*/*"
    )]
    fn mainnet_eth1_data_reset(case: Case) {
        run_eth1_data_reset_case::<Mainnet>(case);
    }

    #[test_resources(
        "consensus-spec-tests/tests/minimal/electra/epoch_processing/eth1_data_reset/*/*"
    )]
    fn minimal_eth1_data_reset(case: Case) {
        run_eth1_data_reset_case::<Minimal>(case);
    }

    #[test_resources(
        "consensus-spec-tests/tests/mainnet/electra/epoch_processing/effective_balance_updates/*/*"
    )]
    fn mainnet_effective_balance_updates(case: Case) {
        run_effective_balance_updates_case::<Mainnet>(case);
    }

    #[test_resources(
        "consensus-spec-tests/tests/minimal/electra/epoch_processing/effective_balance_updates/*/*"
    )]
    fn minimal_effective_balance_updates(case: Case) {
        run_effective_balance_updates_case::<Minimal>(case);
    }

    #[test_resources(
        "consensus-spec-tests/tests/mainnet/electra/epoch_processing/slashings_reset/*/*"
    )]
    fn mainnet_slashings_reset(case: Case) {
        run_slashings_reset_case::<Mainnet>(case);
    }

    #[test_resources(
        "consensus-spec-tests/tests/minimal/electra/epoch_processing/slashings_reset/*/*"
    )]
    fn minimal_slashings_reset(case: Case) {
        run_slashings_reset_case::<Minimal>(case);
    }

    #[test_resources(
        "consensus-spec-tests/tests/mainnet/electra/epoch_processing/randao_mixes_reset/*/*"
    )]
    fn mainnet_randao_mixes_reset(case: Case) {
        run_randao_mixes_reset_case::<Mainnet>(case);
    }

    #[test_resources(
        "consensus-spec-tests/tests/minimal/electra/epoch_processing/randao_mixes_reset/*/*"
    )]
    fn minimal_randao_mixes_reset(case: Case) {
        run_randao_mixes_reset_case::<Minimal>(case);
    }

    #[test_resources(
        "consensus-spec-tests/tests/mainnet/electra/epoch_processing/historical_summaries_update/*/*"
    )]
    fn mainnet_historical_summaries_update(case: Case) {
        run_historical_summaries_update_case::<Mainnet>(case);
    }

    #[test_resources(
        "consensus-spec-tests/tests/minimal/electra/epoch_processing/historical_summaries_update/*/*"
    )]
    fn minimal_historical_summaries_update(case: Case) {
        run_historical_summaries_update_case::<Minimal>(case);
    }

    #[test_resources(
        "consensus-spec-tests/tests/mainnet/electra/epoch_processing/participation_flag_updates/*/*"
    )]
    fn mainnet_participation_flag_updates(case: Case) {
        run_participation_flag_updates_case::<Mainnet>(case);
    }

    #[test_resources(
        "consensus-spec-tests/tests/minimal/electra/epoch_processing/participation_flag_updates/*/*"
    )]
    fn minimal_participation_flag_updates(case: Case) {
        run_participation_flag_updates_case::<Minimal>(case);
    }

    // There are no mainnet test cases for the `sync_committee_updates` sub-transition.
    #[test_resources(
        "consensus-spec-tests/tests/minimal/electra/epoch_processing/sync_committee_updates/*/*"
    )]
    fn minimal_sync_committee_updates(case: Case) {
        run_sync_committee_updates_case::<Minimal>(case);
    }

    #[test_resources(
        "consensus-spec-tests/tests/mainnet/electra/epoch_processing/pending_deposits/*/*"
    )]
    fn mainnet_pending_deposits(case: Case) {
        run_pending_deposits_case::<Mainnet>(case);
    }

    #[test_resources(
        "consensus-spec-tests/tests/minimal/electra/epoch_processing/pending_deposits/*/*"
    )]
    fn minimal_pending_deposits(case: Case) {
        run_pending_deposits_case::<Minimal>(case);
    }

    #[test_resources(
        "consensus-spec-tests/tests/mainnet/electra/epoch_processing/pending_consolidations/*/*"
    )]
    fn mainnet_pending_consolidations(case: Case) {
        run_pending_consolidations_case::<Mainnet>(case);
    }

    #[test_resources(
        "consensus-spec-tests/tests/minimal/electra/epoch_processing/pending_consolidations/*/*"
    )]
    fn minimal_pending_consolidations(case: Case) {
        run_pending_consolidations_case::<Minimal>(case);
    }

    #[test_resources("consensus-spec-tests/tests/mainnet/electra/epoch_processing/*/*/*")]
    fn mainnet_epoch_processing(case: Case) {
        run_epoch_case::<Mainnet>(case);
    }

    #[test_resources("consensus-spec-tests/tests/minimal/electra/epoch_processing/*/*/*")]
    fn minimal_epoch_processing(case: Case) {
        run_epoch_case::<Minimal>(case);
    }

    fn run_justification_and_finalization_case<P: Preset>(case: Case) {
        run_case::<P>(case, |_, state| {
            let (statistics, _, _) = altair::statistics_and_summaries(state)?;

            altair::process_justification_and_finalization(state, statistics)
        });

        run_case::<P>(case, |_, state| {
            let statistics = altair::statistics(state)?;

            altair::process_justification_and_finalization(state, statistics)
        });
    }

    fn run_inactivity_updates_case<P: Preset>(case: Case) {
        run_case::<P>(case, |_, state| {
            let (_, summaries, participation) = altair::statistics_and_summaries(state)?;

            altair::process_inactivity_updates(
                &P::default_config(),
                state,
                summaries,
                participation,
            )
        });
    }

    fn run_rewards_and_penalties_case<P: Preset>(case: Case) {
        run_case::<P>(case, |_, state| {
            let (statistics, summaries, participation) = altair::statistics_and_summaries(state)?;

            let deltas: Vec<EpochDeltasForTransition> = altair::epoch_deltas::<P, _>(
                &P::default_config(),
                P::INACTIVITY_PENALTY_QUOTIENT_BELLATRIX,
                altair::EpochRewardScalars::new(state, statistics)?,
                summaries,
                participation
                    .iter()
                    .map(|participation| participation.previous),
                state.inactivity_scores.into_iter().copied(),
            )?;

            unphased::process_rewards_and_penalties(state, deltas)
        });
    }

    fn run_registry_updates_case<P: Preset>(case: Case) {
        run_case::<P>(case, |_, state| {
            let mut summaries: Vec<ValidatorSummary> = vec_of_default(state);

            process_registry_updates(&P::default_config(), state, summaries.as_mut_slice())
        });
    }

    fn run_slashings_case<P: Preset>(case: Case) {
        run_case::<P>(case, |_, state| {
            let (_, summaries, _) = altair::statistics_and_summaries(state)?;

            process_slashings::<_, ()>(state, summaries)
        });
    }

    fn run_eth1_data_reset_case<P: Preset>(case: Case) {
        run_case::<P>(case, |_, state| unphased::process_eth1_data_reset(state));
    }

    fn run_effective_balance_updates_case<P: Preset>(case: Case) {
        run_case::<P>(case, |_, state| process_effective_balance_updates(state));
    }

    fn run_slashings_reset_case<P: Preset>(case: Case) {
        run_case::<P>(case, |_, state| unphased::process_slashings_reset(state));
    }

    fn run_randao_mixes_reset_case<P: Preset>(case: Case) {
        run_case::<P>(case, |_, state| unphased::process_randao_mixes_reset(state));
    }

    fn run_historical_summaries_update_case<P: Preset>(case: Case) {
        run_case::<P>(case, |_, state| process_historical_summaries_update(state));
    }

    fn run_participation_flag_updates_case<P: Preset>(case: Case) {
        run_case::<P>(case, |_, state| {
            altair::process_participation_flag_updates(state);

            Ok(())
        });
    }

    fn run_sync_committee_updates_case<P: Preset>(case: Case) {
        run_case::<P>(case, altair::process_sync_committee_updates);
    }

    fn run_pending_deposits_case<P: Preset>(case: Case) {
        run_case::<P>(case, |pubkey_cache, state| {
            process_pending_deposits(&P::default_config(), pubkey_cache, state)
        });
    }

    fn run_pending_consolidations_case<P: Preset>(case: Case) {
        run_case::<P>(case, |_, state| process_pending_consolidations(state))
    }

    fn run_case<P: Preset>(
        case: Case,
        sub_transition: impl FnOnce(&PubkeyCache, &mut ElectraBeaconState<P>) -> Result<()>,
    ) {
        let pubkey_cache = PubkeyCache::default();
        let mut state = case.ssz_default("pre");
        let post_option = case.try_ssz_default("post");

        let result = sub_transition(&pubkey_cache, &mut state).map(|()| state);

        if let Some(expected_post) = post_option {
            let actual_post = result.expect("epoch processing should succeed");
            assert_eq!(actual_post, expected_post);
        } else {
            result.expect_err("epoch processing should fail");
        }
    }

    fn run_epoch_case<P: Preset>(case: Case) {
        let pubkey_cache = PubkeyCache::default();
        // Some sub-transition test cases (e.g. `effective_balance_updates/effective_balance_hysteresis*`,
        // `slashings/{minimal_penalty,scaled_penalties}`, `pending_deposits/process_pending_deposits_withdrawable_validator_not_churned`)
        // don't ship `pre_epoch`/`post_epoch` SSZ files because they aren't valid full-epoch transitions. Skip them.
        let Some(mut state) = case.try_ssz_default::<ElectraBeaconState<P>>("pre_epoch") else {
            return;
        };
        let post_option: Option<ElectraBeaconState<P>> = case.try_ssz_default("post_epoch");

        let result = process_epoch(&P::default_config(), &pubkey_cache, &mut state).map(|()| state);

        if let Some(expected_post) = post_option {
            let actual_post = result.expect("epoch processing should succeed");
            assert_eq!(actual_post, expected_post);
        } else {
            result.expect_err("epoch processing should fail");
        }
    }
}
