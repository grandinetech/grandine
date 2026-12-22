use anyhow::{Result, ensure};
use arithmetic::UsizeExt as _;
use helper_functions::{
    accessors,
    error::SignatureKind,
    misc::compute_epoch_at_slot,
    signing::SignForSingleFork as _,
    slot_report::SlotReport,
    verifier::{SingleVerifier, Verifier},
};
use pubkey_cache::PubkeyCache;
use ssz::{Hc, SszHash as _};
use types::{
    config::Config,
    heze::{
        beacon_state::BeaconState,
        containers::{BeaconBlock, ExecutionRequests, SignedBeaconBlock},
    },
    phase0::primitives::ExecutionBlockHash,
    preset::Preset,
    traits::PostHezeBeaconState,
};

use super::execution_requests::process_pq_registration_requests;
use crate::{
    altair, electra, fulu, gloas,
    unphased::{self, Error},
};

#[cfg(feature = "metrics")]
use prometheus_metrics::METRICS;

pub fn process_block<P: Preset>(
    config: &Config,
    pubkey_cache: &PubkeyCache,
    state: &mut BeaconState<P>,
    block: &Hc<BeaconBlock<P>>,
    mut verifier: impl Verifier,
    slot_report: impl SlotReport,
) -> Result<()> {
    verifier.reserve(count_required_signatures(block)?);

    custom_process_block(
        config,
        pubkey_cache,
        state,
        block,
        &mut verifier,
        slot_report,
    )?;

    verifier.finish()
}

pub fn process_block_for_gossip<P: Preset>(
    config: &Config,
    pubkey_cache: &PubkeyCache,
    state: &BeaconState<P>,
    block: &SignedBeaconBlock<P>,
) -> Result<()> {
    debug_assert_eq!(state.slot, block.message.slot);

    unphased::process_block_header_for_gossip(config, state, &block.message)?;

    let public_key = accessors::public_key(state, block.message.proposer_index)?;

    SingleVerifier.verify_singular(
        block.message.signing_root(config, state),
        block.signature,
        pubkey_cache.get_or_insert(*public_key)?,
        SignatureKind::Block,
    )?;

    Ok(())
}

pub fn count_required_signatures<P: Preset>(block: &Hc<BeaconBlock<P>>) -> Result<usize> {
    altair::count_required_signatures(block)?
        .try_add(block.body.bls_to_execution_changes.len())?
        .try_add(block.body.payload_attestations.len())
        .map_err(Into::into)
}

/// [`process_block`](https://github.com/ethereum/consensus-specs/blob/v1.7.0/specs/heze/beacon-chain.md#modified-process_block)
pub fn custom_process_block<P: Preset>(
    config: &Config,
    pubkey_cache: &PubkeyCache,
    state: &mut BeaconState<P>,
    block: &Hc<BeaconBlock<P>>,
    mut verifier: impl Verifier,
    mut slot_report: impl SlotReport,
) -> Result<()> {
    #[cfg(feature = "metrics")]
    let _timer = METRICS
        .get()
        .map(|metrics| metrics.block_transition_times.start_timer());

    debug_assert_eq!(state.slot, block.slot);

    let parent_slot = state.latest_block_header.slot;

    process_parent_execution_payload(
        config,
        pubkey_cache,
        state,
        block
            .body
            .signed_execution_payload_bid
            .message
            .parent_block_hash,
        &block.body.parent_execution_requests,
    )?;

    unphased::process_block_header(config, state, block)?;

    gloas::process_withdrawals(state)?;

    gloas::process_execution_payload_bid(
        config,
        pubkey_cache,
        state,
        &block.body.signed_execution_payload_bid,
    )?;

    unphased::process_randao(config, pubkey_cache, state, &block.body, &mut verifier)?;

    // > [Modified in Heze:EIP8015]
    // > Removed `process_eth1_data`
    gloas::process_operations(
        config,
        pubkey_cache,
        state,
        &block.body,
        parent_slot,
        &mut verifier,
        &mut slot_report,
    )?;

    altair::process_sync_aggregate(
        config,
        pubkey_cache,
        state,
        block.body.sync_aggregate,
        verifier,
        slot_report,
    )
}

/// [`process_parent_execution_payload`](https://github.com/ethereum/consensus-specs/blob/v1.7.2/specs/heze/beacon-chain.md#modified-process_parent_execution_payload)
pub fn process_parent_execution_payload<P: Preset>(
    config: &Config,
    pubkey_cache: &PubkeyCache,
    state: &mut impl PostHezeBeaconState<P>,
    parent_block_hash: ExecutionBlockHash,
    parent_execution_requests: &ExecutionRequests<P>,
) -> Result<()> {
    let parent_bid = state.latest_execution_payload_bid();

    if parent_block_hash != parent_bid.block_hash {
        // Parent was EMPTY -- no execution requests expected
        ensure!(
            *parent_execution_requests == ExecutionRequests::<P>::default(),
            Error::<P>::ExecutionRequestsNotEmpty
        );
        return Ok(());
    }

    // > [New in Heze:EIP8483]
    // > Parent was FULL before the fork -- its bid commits to the Gloas type
    let computed = if compute_epoch_at_slot::<P>(parent_bid.slot) < config.heze_fork_epoch {
        parent_execution_requests
            .to_gloas()
            .ok_or(Error::<P>::PqRegistrationsBeforeHeze)?
            .hash_tree_root()
    } else {
        parent_execution_requests.hash_tree_root()
    };

    ensure!(
        computed == parent_bid.execution_requests_root,
        Error::<P>::ExecutionRequestsRootMismatch {
            computed,
            expected: parent_bid.execution_requests_root,
        }
    );

    apply_parent_execution_payload(config, pubkey_cache, state, parent_execution_requests)
}

/// [`apply_parent_execution_payload`](https://github.com/ethereum/consensus-specs/blob/v1.7.2/specs/heze/beacon-chain.md#modified-apply_parent_execution_payload)
pub fn apply_parent_execution_payload<P: Preset>(
    config: &Config,
    pubkey_cache: &PubkeyCache,
    state: &mut impl PostHezeBeaconState<P>,
    execution_requests: &ExecutionRequests<P>,
) -> Result<()> {
    gloas::settle_parent_builder_payment(state)?;

    for deposit_request in &execution_requests.deposits {
        fulu::process_deposit_request(state, *deposit_request)?;
    }

    for withdrawal_request in &execution_requests.withdrawals {
        electra::process_withdrawal_request(config, state, *withdrawal_request)?;
    }

    for consolidation_request in &execution_requests.consolidations {
        electra::process_consolidation_request(config, state, *consolidation_request)?;
    }

    for deposit_request in &execution_requests.builder_deposits {
        gloas::process_builder_deposit_request(config, pubkey_cache, state, *deposit_request)?;
    }

    for exit_request in &execution_requests.builder_exits {
        gloas::process_builder_exit_request(config, state, *exit_request)?;
    }

    // > [New in Heze:EIP8483]
    process_pq_registration_requests(state, execution_requests)?;

    gloas::mark_parent_payload_available(state)
}

#[cfg(test)]
mod spec_tests {
    use core::fmt::Debug;

    use helper_functions::verifier::SingleVerifier;
    use helper_functions::{slot_report::NullSlotReport, verifier::NullVerifier};
    use spec_test_utils::{BlsSetting, Case, Meta};
    use ssz::SszReadDefault;
    use test_generator::test_resources;
    use types::{
        gloas::containers::{Attestation, AttesterSlashing},
        nonstandard::Phase,
        preset::{Mainnet, Minimal},
    };

    use super::*;
    use crate::{
        capella,
        gloas::{
            apply_attestation, process_attester_slashing, process_execution_payload_bid,
            process_payload_attestation, process_proposer_slashing, process_withdrawals,
            validate_attestation_with_verifier,
        },
    };

    macro_rules! processing_tests {
        (
            $module_name: ident,
            $processing_function: expr,
            $operation_name: literal,
            $mainnet_glob: literal,
            $minimal_glob: literal,
        ) => {
            mod $module_name {
                use super::*;

                #[test_resources($mainnet_glob)]
                fn mainnet(case: Case) {
                    run_processing_case_specialized::<Mainnet>(case);
                }

                #[test_resources($minimal_glob)]
                fn minimal(case: Case) {
                    run_processing_case_specialized::<Minimal>(case);
                }

                fn run_processing_case_specialized<P: Preset>(case: Case) {
                    run_processing_case::<P, _>(case, $operation_name, $processing_function);
                }
            }
        };
    }

    macro_rules! validation_tests {
        (
            $module_name: ident,
            $validation_function: expr,
            $operation_name: literal,
            $mainnet_glob: literal,
            $minimal_glob: literal,
        ) => {
            mod $module_name {
                use super::*;

                #[test_resources($mainnet_glob)]
                fn mainnet(case: Case) {
                    run_validation_case_specialized::<Mainnet>(case);
                }

                #[test_resources($minimal_glob)]
                fn minimal(case: Case) {
                    run_validation_case_specialized::<Minimal>(case);
                }

                fn run_validation_case_specialized<P: Preset>(case: Case) {
                    run_validation_case::<P, _, _>(case, $operation_name, $validation_function);
                }
            }
        };
    }

    // Test files for `process_block_header` are named `block.*` and contain `BeaconBlock`s.
    processing_tests! {
        process_block_header,
        |config, _, state, block: Hc<BeaconBlock<_>>, _| unphased::process_block_header(config, state, &block),
        "block",
        "consensus-spec-tests/tests/mainnet/heze/operations/block_header/*/*",
        "consensus-spec-tests/tests/minimal/heze/operations/block_header/*/*",
    }

    processing_tests! {
        process_proposer_slashing,
        |config, pubkey_cache, state, proposer_slashing, _| {
            process_proposer_slashing(
                config,
                pubkey_cache,
                state,
                proposer_slashing,
                SingleVerifier,
                NullSlotReport,
            )
        },
        "proposer_slashing",
        "consensus-spec-tests/tests/mainnet/heze/operations/proposer_slashing/*/*",
        "consensus-spec-tests/tests/minimal/heze/operations/proposer_slashing/*/*",
    }

    processing_tests! {
        process_attester_slashing,
        |config, pubkey_cache, state, attester_slashing: AttesterSlashing<P>, _| {
            process_attester_slashing(
                config,
                pubkey_cache,
                state,
                &attester_slashing,
                SingleVerifier,
                NullSlotReport,
            )
        },
        "attester_slashing",
        "consensus-spec-tests/tests/mainnet/heze/operations/attester_slashing/*/*",
        "consensus-spec-tests/tests/minimal/heze/operations/attester_slashing/*/*",
    }

    processing_tests! {
        process_attestation,
        |config, pubkey_cache, state, attestation, meta| {
            process_attestation(
                config,
                pubkey_cache,
                state,
                &attestation,
                meta,
            )
        },
        "attestation",
        "consensus-spec-tests/tests/mainnet/heze/operations/attestation/*/*",
        "consensus-spec-tests/tests/minimal/heze/operations/attestation/*/*",
    }

    processing_tests! {
        process_bls_to_execution_change,
        |config, pubkey_cache, state, bls_to_execution_change, _| {
            capella::process_bls_to_execution_change(
                config,
                pubkey_cache,
                state,
                bls_to_execution_change,
                SingleVerifier,
            )
        },
        "address_change",
        "consensus-spec-tests/tests/mainnet/heze/operations/bls_to_execution_change/*/*",
        "consensus-spec-tests/tests/minimal/heze/operations/bls_to_execution_change/*/*",
    }

    processing_tests! {
        process_voluntary_exit,
        |config, pubkey_cache, state, voluntary_exit, _| {
            electra::process_voluntary_exit(
                config,
                pubkey_cache,
                state,
                voluntary_exit,
                SingleVerifier,
            )
        },
        "voluntary_exit",
        "consensus-spec-tests/tests/mainnet/heze/operations/voluntary_exit/*/*",
        "consensus-spec-tests/tests/minimal/heze/operations/voluntary_exit/*/*",
    }

    processing_tests! {
        process_voluntary_exit_churn,
        |config, pubkey_cache, state, voluntary_exit, _| {
            electra::process_voluntary_exit(
                config,
                pubkey_cache,
                state,
                voluntary_exit,
                SingleVerifier,
            )
        },
        "voluntary_exit",
        "consensus-spec-tests/tests/mainnet/heze/operations/voluntary_exit_churn/*/*",
        "consensus-spec-tests/tests/minimal/heze/operations/voluntary_exit_churn/*/*",
    }

    processing_tests! {
        process_sync_aggregate,
        |config, pubkey_cache, state, sync_aggregate, _| {
            altair::process_sync_aggregate(
                config,
                pubkey_cache,
                state,
                sync_aggregate,
                SingleVerifier,
                NullSlotReport,
            )
        },
        "sync_aggregate",
        "consensus-spec-tests/tests/mainnet/heze/operations/sync_aggregate/*/*",
        "consensus-spec-tests/tests/minimal/heze/operations/sync_aggregate/*/*",
    }

    processing_tests! {
        process_execution_payload_bid,
        |config, pubkey_cache, state, execution_payload_bid, _| {
            process_execution_payload_bid(
                config,
                pubkey_cache,
                state,
                &execution_payload_bid,
            )
        },
        "execution_payload_bid",
        "consensus-spec-tests/tests/mainnet/heze/operations/execution_payload_bid/*/*",
        "consensus-spec-tests/tests/minimal/heze/operations/execution_payload_bid/*/*",
    }

    processing_tests! {
        process_payload_attestation,
        |config, pubkey_cache, state, payload_attestation, _| {
            process_payload_attestation(
                config,
                pubkey_cache,
                state,
                &payload_attestation,
                SingleVerifier,
            )
        },
        "payload_attestation",
        "consensus-spec-tests/tests/mainnet/heze/operations/payload_attestation/*/*",
        "consensus-spec-tests/tests/minimal/heze/operations/payload_attestation/*/*",
    }

    processing_tests! {
        process_parent_execution_payload,
        |config, pubkey_cache, state, block: BeaconBlock<P>, _| process_parent_execution_payload(
            config,
            pubkey_cache,
            state,
            block.body.signed_execution_payload_bid.message.parent_block_hash,
            &block.body.parent_execution_requests,
        ),
        "block",
        "consensus-spec-tests/tests/mainnet/heze/operations/parent_execution_payload/*/*",
        "consensus-spec-tests/tests/minimal/heze/operations/parent_execution_payload/*/*",
    }

    validation_tests! {
        validate_proposer_slashing,
        |config, pubkey_cache, state, proposer_slashing| {
            unphased::validate_proposer_slashing(config, pubkey_cache, state, proposer_slashing)
        },
        "proposer_slashing",
        "consensus-spec-tests/tests/mainnet/heze/operations/proposer_slashing/*/*",
        "consensus-spec-tests/tests/minimal/heze/operations/proposer_slashing/*/*",
    }

    validation_tests! {
        validate_attester_slashing,
        |config, pubkey_cache, state, attester_slashing: AttesterSlashing<P>| {
            unphased::validate_attester_slashing(config, pubkey_cache, state, &attester_slashing)
        },
        "attester_slashing",
        "consensus-spec-tests/tests/mainnet/heze/operations/attester_slashing/*/*",
        "consensus-spec-tests/tests/minimal/heze/operations/attester_slashing/*/*",
    }

    validation_tests! {
        validate_voluntary_exit,
        |config, pubkey_cache, state, voluntary_exit| {
            electra::validate_voluntary_exit_with_verifier(config, pubkey_cache, state, voluntary_exit, SingleVerifier)
        },
        "voluntary_exit",
        "consensus-spec-tests/tests/mainnet/heze/operations/voluntary_exit/*/*",
        "consensus-spec-tests/tests/minimal/heze/operations/voluntary_exit/*/*",
    }

    // TODO(feature/electra): comment this & run missing test script
    validation_tests! {
        validate_bls_to_execution_change,
        |config, pubkey_cache, state, bls_to_execution_change| {
            capella::validate_bls_to_execution_change(config, pubkey_cache, state, bls_to_execution_change)
        },
        "address_change",
        "consensus-spec-tests/tests/mainnet/heze/operations/bls_to_execution_change/*/*",
        "consensus-spec-tests/tests/minimal/heze/operations/bls_to_execution_change/*/*",
    }

    #[test_resources("consensus-spec-tests/tests/mainnet/heze/operations/withdrawals/*/*")]
    fn mainnet_withdrawals(case: Case) {
        run_withdrawals_case::<Mainnet>(case);
    }

    #[test_resources("consensus-spec-tests/tests/minimal/heze/operations/withdrawals/*/*")]
    fn minimal_withdrawals(case: Case) {
        run_withdrawals_case::<Minimal>(case);
    }

    fn config<P: Preset>(state: &BeaconState<P>) -> Config {
        P::default_config().upgrade_once(Phase::Heze, state.fork.epoch)
    }

    fn run_processing_case<P: Preset, O: SszReadDefault>(
        case: Case,
        operation_name: &str,
        processing_function: impl FnOnce(
            &Config,
            &PubkeyCache,
            &mut BeaconState<P>,
            O,
            &Meta,
        ) -> Result<()>,
    ) {
        let pubkey_cache = PubkeyCache::default();
        let mut state = case.ssz_default("pre");
        let operation = case.ssz_default(operation_name);
        let post_option = case.try_ssz_default("post");
        let meta = case.meta();
        let config = config(&state);

        let result = processing_function(&config, &pubkey_cache, &mut state, operation, &meta)
            .map(|()| state);

        if let Some(expected_post) = post_option {
            let actual_post = result.expect("operation processing should succeed");
            assert_eq!(actual_post, expected_post);
        } else {
            result.expect_err("operation processing should fail");
        }
    }

    fn run_validation_case<P: Preset, O: SszReadDefault, R: Debug>(
        case: Case,
        operation_name: &str,
        validation_function: impl FnOnce(&Config, &PubkeyCache, &mut BeaconState<P>, O) -> Result<R>,
    ) {
        let pubkey_cache = PubkeyCache::default();
        let mut state = case.ssz_default("pre");
        let operation = case.ssz_default(operation_name);
        let post_exists = case.exists("post");
        let config = config(&state);

        let result = validation_function(&config, &pubkey_cache, &mut state, operation);

        if post_exists {
            result.expect("validation should succeed");
        } else {
            result.expect_err("validation should fail");
        }
    }

    fn run_withdrawals_case<P: Preset>(case: Case) {
        let mut state = case.ssz_default::<BeaconState<P>>("pre");
        let post_option = case.try_ssz_default("post");

        let result = process_withdrawals(&mut state).map(|()| state);

        if let Some(expected_post) = post_option {
            let actual_post = result.expect("withdrawals processing should succeed");
            assert_eq!(actual_post, expected_post);
        } else {
            result.expect_err("withdrawals processing should fail");
        }
    }

    fn process_attestation<P: Preset>(
        config: &Config,
        pubkey_cache: &PubkeyCache,
        state: &mut BeaconState<P>,
        attestation: &Attestation<P>,
        meta: &Meta,
    ) -> Result<()> {
        match meta.bls_setting {
            BlsSetting::Optional | BlsSetting::Required => validate_attestation_with_verifier(
                config,
                pubkey_cache,
                state,
                attestation,
                SingleVerifier,
            )?,
            BlsSetting::Ignored => validate_attestation_with_verifier(
                config,
                pubkey_cache,
                state,
                attestation,
                NullVerifier,
            )?,
        }

        // The bid is not processed here, so the bid in the state
        // is still the parent block's bid and its slot is the parent block's slot.
        let parent_slot = meta
            .parent_slot
            .unwrap_or(state.latest_execution_payload_bid.slot);

        apply_attestation(config, state, attestation, parent_slot, NullSlotReport)
    }
}
