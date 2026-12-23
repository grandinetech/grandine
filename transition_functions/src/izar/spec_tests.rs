// Only minimal vectors exist for PQ transitions. Mainnet has only `ssz_static`.

use anyhow::Result;
use helper_functions::{
    slot_report::NullSlotReport,
    verifier::{NullVerifier, SingleVerifier},
};
use pubkey_cache::PubkeyCache;
use spec_test_utils::{BlsSetting, Case, Meta};
use ssz::{Hc, SszReadDefault};
use test_generator::test_resources;
use types::{
    config::Config,
    heze::beacon_state::BeaconState as HezeBeaconState,
    izar::{
        beacon_state::BeaconState,
        containers::{
            Attestation, AttesterSlashing, BeaconBlock, BeaconBlockBody, ProposerSlashing,
            SignedExecutionPayloadBid,
        },
    },
    nonstandard::Phase,
    phase0::consts::FAR_FUTURE_EPOCH,
    preset::{Mainnet, Minimal, Preset},
};

use super::{
    block_processing, epoch_processing, execution_requests, process_epoch, upgrade_to_izar,
};
use crate::{
    altair::{self, EpochDeltasForReport, EpochDeltasForTransition, ValidatorSummary},
    electra, fulu, gloas,
    unphased::{self, TestDeltas},
};

// Some cases override `CORE_SIZE`, `ORBIT_SIZE` and other configuration values.
// Cases with a full parent from before the upgrade set `IZAR_FORK_EPOCH` to 1.
pub fn config<P: Preset>(case: Case) -> Config {
    let config = case
        .try_yaml::<Config>("config")
        .unwrap_or_else(P::default_config);

    let izar_fork_epoch = config.izar_fork_epoch;
    let mut config = config.start_and_stay_in(Phase::Izar);

    if izar_fork_epoch != FAR_FUTURE_EPOCH {
        config.izar_fork_epoch = izar_fork_epoch;
    }

    config
}

macro_rules! operation_tests {
    (
        $module_name: ident,
        $function: expr,
        $operand: literal,
        $mainnet_glob: literal,
        $minimal_glob: literal,
    ) => {
        mod $module_name {
            use super::*;

            #[test_resources($mainnet_glob)]
            fn mainnet(case: Case) {
                run::<Mainnet>(case);
            }

            #[test_resources($minimal_glob)]
            fn minimal(case: Case) {
                run::<Minimal>(case);
            }

            fn run<P: Preset>(case: Case) {
                run_operation_case::<P, _>(case, $operand, $function);
            }
        }
    };
}

macro_rules! epoch_tests {
    ($module_name: ident, $function: expr, $mainnet_glob: literal, $minimal_glob: literal,) => {
        mod $module_name {
            use super::*;

            #[test_resources($mainnet_glob)]
            fn mainnet(case: Case) {
                run::<Mainnet>(case);
            }

            #[test_resources($minimal_glob)]
            fn minimal(case: Case) {
                run::<Minimal>(case);
            }

            fn run<P: Preset>(case: Case) {
                run_epoch_step_case::<P>(case, $function);
            }
        }
    };
}

operation_tests! {
    block_header,
    |config, state, block: Hc<BeaconBlock<P>>, _| unphased::process_block_header(config, state, &block),
    "block",
    "consensus-spec-tests/tests/mainnet/izar/operations/block_header/*/*",
    "consensus-spec-tests/tests/minimal/izar/operations/block_header/*/*",
}

operation_tests! {
    proposer_slashing,
    |config, state, slashing: ProposerSlashing, _| {
        block_processing::process_proposer_slashing(config, state, &slashing, SingleVerifier, NullSlotReport)
    },
    "proposer_slashing",
    "consensus-spec-tests/tests/mainnet/izar/operations/proposer_slashing/*/*",
    "consensus-spec-tests/tests/minimal/izar/operations/proposer_slashing/*/*",
}

operation_tests! {
    attester_slashing,
    |config, state, slashing: AttesterSlashing<P>, _| {
        block_processing::process_attester_slashing(config, state, &slashing, SingleVerifier, NullSlotReport)
    },
    "attester_slashing",
    "consensus-spec-tests/tests/mainnet/izar/operations/attester_slashing/*/*",
    "consensus-spec-tests/tests/minimal/izar/operations/attester_slashing/*/*",
}

operation_tests! {
    attestation,
    |config, state, attestation: Attestation<P>, meta: &Meta| {
        let parent_slot = meta.parent_slot.expect("PQ attestation cases should have parent_slot");

        match meta.bls_setting {
            BlsSetting::Optional | BlsSetting::Required => block_processing::process_attestation(
                config,
                state,
                &attestation,
                parent_slot,
                SingleVerifier,
                NullSlotReport,
            ),
            BlsSetting::Ignored => block_processing::process_attestation(
                config,
                state,
                &attestation,
                parent_slot,
                NullVerifier,
                NullSlotReport,
            ),
        }
    },
    "attestation",
    "consensus-spec-tests/tests/mainnet/izar/operations/attestation/*/*",
    "consensus-spec-tests/tests/minimal/izar/operations/attestation/*/*",
}

operation_tests! {
    execution_payload_bid,
    |config, state, bid: SignedExecutionPayloadBid<P>, _| {
        block_processing::process_execution_payload_bid(config, state, &bid, SingleVerifier)
    },
    "execution_payload_bid",
    "consensus-spec-tests/tests/mainnet/izar/operations/execution_payload_bid/*/*",
    "consensus-spec-tests/tests/minimal/izar/operations/execution_payload_bid/*/*",
}

operation_tests! {
    parent_execution_payload,
    |config, state, block: BeaconBlock<P>, _| block_processing::process_parent_execution_payload(
        config,
        state,
        block.body.signed_execution_payload_bid.message.parent_block_hash,
        &block.body.parent_execution_requests,
    ),
    "block",
    "consensus-spec-tests/tests/mainnet/izar/operations/parent_execution_payload/*/*",
    "consensus-spec-tests/tests/minimal/izar/operations/parent_execution_payload/*/*",
}

operation_tests! {
    randao,
    |config, state, body: BeaconBlockBody<P>, _| block_processing::process_randao(config, state, &body, &NullVerifier),
    "body",
    "consensus-spec-tests/tests/mainnet/izar/operations/randao/*/*",
    "consensus-spec-tests/tests/minimal/izar/operations/randao/*/*",
}

operation_tests! {
    deposit_request,
    |_, state, request, _| execution_requests::process_deposit_request(state, request),
    "deposit_request",
    "consensus-spec-tests/tests/mainnet/izar/operations/deposit_request/*/*",
    "consensus-spec-tests/tests/minimal/izar/operations/deposit_request/*/*",
}

operation_tests! {
    withdrawal_request,
    |config, state, request, _| execution_requests::process_withdrawal_request(config, state, request),
    "withdrawal_request",
    "consensus-spec-tests/tests/mainnet/izar/operations/withdrawal_request/*/*",
    "consensus-spec-tests/tests/minimal/izar/operations/withdrawal_request/*/*",
}

operation_tests! {
    consolidation_request,
    |config, state, request, _| execution_requests::process_consolidation_request(config, state, request),
    "consolidation_request",
    "consensus-spec-tests/tests/mainnet/izar/operations/consolidation_request/*/*",
    "consensus-spec-tests/tests/minimal/izar/operations/consolidation_request/*/*",
}

operation_tests! {
    builder_deposit_request,
    |config, state, request, _| execution_requests::process_builder_deposit_request(config, state, request),
    "builder_deposit_request",
    "consensus-spec-tests/tests/mainnet/izar/operations/builder_deposit_request/*/*",
    "consensus-spec-tests/tests/minimal/izar/operations/builder_deposit_request/*/*",
}

operation_tests! {
    builder_exit_request,
    |config, state, request, _| execution_requests::process_builder_exit_request(config, state, request),
    "builder_exit_request",
    "consensus-spec-tests/tests/mainnet/izar/operations/builder_exit_request/*/*",
    "consensus-spec-tests/tests/minimal/izar/operations/builder_exit_request/*/*",
}

operation_tests! {
    voluntary_exit_request,
    |config, state, request, _| execution_requests::process_voluntary_exit_request(config, state, request),
    "voluntary_exit_request",
    "consensus-spec-tests/tests/mainnet/izar/operations/voluntary_exit_request/*/*",
    "consensus-spec-tests/tests/minimal/izar/operations/voluntary_exit_request/*/*",
}

#[test_resources("consensus-spec-tests/tests/mainnet/izar/operations/withdrawals/*/*")]
fn mainnet_withdrawals(case: Case) {
    run_epoch_step_case::<Mainnet>(case, |_, state| gloas::process_withdrawals(state));
}

#[test_resources("consensus-spec-tests/tests/minimal/izar/operations/withdrawals/*/*")]
fn minimal_withdrawals(case: Case) {
    run_epoch_step_case::<Minimal>(case, |_, state| gloas::process_withdrawals(state));
}

epoch_tests! {
    justification_and_finalization,
    |_, state| {
        let (statistics, _, _) = epoch_processing::statistics_and_summaries(state)?;
        epoch_processing::process_justification_and_finalization(state, statistics)
    },
    "consensus-spec-tests/tests/mainnet/izar/epoch_processing/justification_and_finalization/*/*",
    "consensus-spec-tests/tests/minimal/izar/epoch_processing/justification_and_finalization/*/*",
}

epoch_tests! {
    inactivity_updates,
    |config, state| {
        let (_, summaries, participation) = epoch_processing::statistics_and_summaries(state)?;
        let summaries = summaries.into_iter().map(|summary| summary.altair);
        altair::process_inactivity_updates(config, state, summaries, participation)
    },
    "consensus-spec-tests/tests/mainnet/izar/epoch_processing/inactivity_updates/*/*",
    "consensus-spec-tests/tests/minimal/izar/epoch_processing/inactivity_updates/*/*",
}

epoch_tests! {
    rewards_and_penalties,
    |config, state| {
        let (statistics, summaries, participation) = epoch_processing::statistics_and_summaries(state)?;
        let deltas: Vec<EpochDeltasForTransition> = epoch_processing::epoch_deltas(
            config,
            state,
            statistics,
            &summaries,
            participation.iter().map(|participation| participation.previous),
        )?;
        unphased::process_rewards_and_penalties(state, deltas)
    },
    "consensus-spec-tests/tests/mainnet/izar/epoch_processing/rewards_and_penalties/*/*",
    "consensus-spec-tests/tests/minimal/izar/epoch_processing/rewards_and_penalties/*/*",
}

epoch_tests! {
    registry_updates,
    |config, state| {
        let mut summaries: Vec<ValidatorSummary> = helper_functions::misc::vec_of_default(state);
        electra::process_registry_updates(config, state, summaries.as_mut_slice())
    },
    "consensus-spec-tests/tests/mainnet/izar/epoch_processing/registry_updates/*/*",
    "consensus-spec-tests/tests/minimal/izar/epoch_processing/registry_updates/*/*",
}

epoch_tests! {
    slashings,
    |_, state| {
        let (_, summaries, _) = epoch_processing::statistics_and_summaries(state)?;
        let summaries = summaries.into_iter().map(|summary| summary.altair);
        electra::process_slashings::<_, ()>(state, summaries)
    },
    "consensus-spec-tests/tests/mainnet/izar/epoch_processing/slashings/*/*",
    "consensus-spec-tests/tests/minimal/izar/epoch_processing/slashings/*/*",
}

epoch_tests! {
    pending_deposits,
    |config, state| epoch_processing::process_pending_deposits(config, state),
    "consensus-spec-tests/tests/mainnet/izar/epoch_processing/pending_deposits/*/*",
    "consensus-spec-tests/tests/minimal/izar/epoch_processing/pending_deposits/*/*",
}

epoch_tests! {
    pending_deposits_churn,
    |config, state| epoch_processing::process_pending_deposits(config, state),
    "consensus-spec-tests/tests/mainnet/izar/epoch_processing/pending_deposits_churn/*/*",
    "consensus-spec-tests/tests/minimal/izar/epoch_processing/pending_deposits_churn/*/*",
}

epoch_tests! {
    builder_pending_payments,
    |_, state| gloas::process_builder_pending_payments(state),
    "consensus-spec-tests/tests/mainnet/izar/epoch_processing/builder_pending_payments/*/*",
    "consensus-spec-tests/tests/minimal/izar/epoch_processing/builder_pending_payments/*/*",
}

epoch_tests! {
    effective_balance_updates,
    |_, state| electra::process_effective_balance_updates(state),
    "consensus-spec-tests/tests/mainnet/izar/epoch_processing/effective_balance_updates/*/*",
    "consensus-spec-tests/tests/minimal/izar/epoch_processing/effective_balance_updates/*/*",
}

epoch_tests! {
    slashings_reset,
    |_, state| unphased::process_slashings_reset(state),
    "consensus-spec-tests/tests/mainnet/izar/epoch_processing/slashings_reset/*/*",
    "consensus-spec-tests/tests/minimal/izar/epoch_processing/slashings_reset/*/*",
}

epoch_tests! {
    randao_mixes_reset,
    |_, state| unphased::process_randao_mixes_reset(state),
    "consensus-spec-tests/tests/mainnet/izar/epoch_processing/randao_mixes_reset/*/*",
    "consensus-spec-tests/tests/minimal/izar/epoch_processing/randao_mixes_reset/*/*",
}

epoch_tests! {
    historical_summaries_update,
    |_, state| epoch_processing::process_historical_summaries_update(state),
    "consensus-spec-tests/tests/mainnet/izar/epoch_processing/historical_summaries_update/*/*",
    "consensus-spec-tests/tests/minimal/izar/epoch_processing/historical_summaries_update/*/*",
}

epoch_tests! {
    participation_flag_updates,
    |_, state| {
        altair::process_participation_flag_updates(state);
        Ok(())
    },
    "consensus-spec-tests/tests/mainnet/izar/epoch_processing/participation_flag_updates/*/*",
    "consensus-spec-tests/tests/minimal/izar/epoch_processing/participation_flag_updates/*/*",
}

epoch_tests! {
    proposer_lookahead,
    |config, state| fulu::process_proposer_lookahead(config, state),
    "consensus-spec-tests/tests/mainnet/izar/epoch_processing/proposer_lookahead/*/*",
    "consensus-spec-tests/tests/minimal/izar/epoch_processing/proposer_lookahead/*/*",
}

epoch_tests! {
    attesting_set_update,
    |config, state| epoch_processing::process_attesting_set_update(config, state),
    "consensus-spec-tests/tests/mainnet/izar/epoch_processing/attesting_set_update/*/*",
    "consensus-spec-tests/tests/minimal/izar/epoch_processing/attesting_set_update/*/*",
}

epoch_tests! {
    ptc_window,
    |_, state| epoch_processing::process_ptc_window(state).map(|_| ()),
    "consensus-spec-tests/tests/mainnet/izar/epoch_processing/ptc_window/*/*",
    "consensus-spec-tests/tests/minimal/izar/epoch_processing/ptc_window/*/*",
}

#[test_resources("consensus-spec-tests/tests/mainnet/izar/epoch_processing/*/*/*")]
fn mainnet_full_epoch(case: Case) {
    run_full_epoch_case::<Mainnet>(case);
}

#[test_resources("consensus-spec-tests/tests/minimal/izar/epoch_processing/*/*/*")]
fn minimal_full_epoch(case: Case) {
    run_full_epoch_case::<Minimal>(case);
}

#[test_resources("consensus-spec-tests/tests/mainnet/izar/rewards/*/*/*")]
fn mainnet_rewards(case: Case) {
    run_rewards_case::<Mainnet>(case).expect("rewards test should not return an error");
}

#[test_resources("consensus-spec-tests/tests/minimal/izar/rewards/*/*/*")]
fn minimal_rewards(case: Case) {
    run_rewards_case::<Minimal>(case).expect("rewards test should not return an error");
}

#[test_resources("consensus-spec-tests/tests/mainnet/izar/fork/*/*/*")]
fn mainnet_fork(case: Case) {
    run_fork_case::<Mainnet>(case);
}

#[test_resources("consensus-spec-tests/tests/minimal/izar/fork/*/*/*")]
fn minimal_fork(case: Case) {
    run_fork_case::<Minimal>(case);
}

fn run_fork_case<P: Preset>(case: Case) {
    let pre = case.ssz_default::<HezeBeaconState<P>>("pre");
    let expected_post = case.ssz_default::<BeaconState<P>>("post");

    let actual_post = upgrade_to_izar(&P::default_config(), &pre)
        .expect("upgrade from Heze to Izar should succeed");

    assert_eq!(actual_post, expected_post);
}

fn run_operation_case<P: Preset, O: SszReadDefault>(
    case: Case,
    operand: &str,
    function: impl FnOnce(&Config, &mut BeaconState<P>, O, &Meta) -> Result<()>,
) {
    let mut state = case.ssz_default::<BeaconState<P>>("pre");
    let operation = case.ssz_default(operand);
    let post_option = case.try_ssz_default("post");
    let meta = case.meta();

    let result = function(&config::<P>(case), &mut state, operation, &meta).map(|()| state);

    if let Some(expected_post) = post_option {
        assert_eq!(
            result.expect("operation processing should succeed"),
            expected_post,
        );
    } else {
        result.expect_err("operation processing should fail");
    }
}

fn run_epoch_step_case<P: Preset>(
    case: Case,
    function: impl FnOnce(&Config, &mut BeaconState<P>) -> Result<()>,
) {
    // Cases that only test helpers have no states.
    let Some(mut state) = case.try_ssz_default::<BeaconState<P>>("pre") else {
        return;
    };

    let post_option = case.try_ssz_default::<BeaconState<P>>("post");

    let result = function(&config::<P>(case), &mut state).map(|()| state);

    if let Some(expected_post) = post_option {
        assert_eq!(result.expect("processing should succeed"), expected_post);
    } else {
        result.expect_err("processing should fail");
    }
}

fn run_full_epoch_case<P: Preset>(case: Case) {
    let Some(mut state) = case.try_ssz_default::<BeaconState<P>>("pre_epoch") else {
        return;
    };

    let post_option = case.try_ssz_default::<BeaconState<P>>("post_epoch");
    let result =
        process_epoch(&config::<P>(case), &PubkeyCache::default(), &mut state).map(|()| state);

    if let Some(expected_post) = post_option {
        assert_eq!(
            result.expect("epoch processing should succeed"),
            expected_post,
        );
    } else {
        result.expect_err("epoch processing should fail");
    }
}

fn run_rewards_case<P: Preset>(case: Case) -> Result<()> {
    let config = config::<P>(case);
    let state = case.ssz_default::<BeaconState<P>>("pre");
    let (statistics, summaries, participation) =
        epoch_processing::statistics_and_summaries(&state)?;

    let deltas: Vec<EpochDeltasForReport> = epoch_processing::epoch_deltas(
        &config,
        &state,
        statistics,
        &summaries,
        participation
            .iter()
            .map(|participation| participation.previous),
    )?;

    TestDeltas::assert_equal(
        deltas.iter().map(|deltas| deltas.source_reward),
        deltas.iter().map(|deltas| deltas.source_penalty),
        case.ssz_default("source_deltas"),
    );

    TestDeltas::assert_equal(
        deltas.iter().map(|deltas| deltas.target_reward),
        deltas.iter().map(|deltas| deltas.target_penalty),
        case.ssz_default("target_deltas"),
    );

    TestDeltas::assert_equal(
        deltas.iter().map(|deltas| deltas.head_reward),
        core::iter::repeat_n(0, deltas.len()),
        case.ssz_default("head_deltas"),
    );

    TestDeltas::assert_equal(
        core::iter::repeat_n(0, deltas.len()),
        deltas.iter().map(|deltas| deltas.inactivity_penalty),
        case.ssz_default("inactivity_penalty_deltas"),
    );

    Ok(())
}
