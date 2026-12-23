use core::ops::Index as _;

use anyhow::Result;
use bls::PublicKeyBytes;
use helper_functions::{
    accessors::{get_current_epoch, index_of_public_key},
    predicates::{has_execution_withdrawal_credential, is_active_validator},
};
use ssz::SszListMut as _;
use tap::Pipe as _;
use types::{
    heze::{
        containers::{
            BuilderPqRegistration, BuilderPqRegistrationRequest, ExecutionRequests,
            ValidatorPqRegistration, ValidatorPqRegistrationRequest,
        },
        primitives::Bytes80,
    },
    phase0::{consts::FAR_FUTURE_EPOCH, primitives::ExecutionAddress},
    preset::Preset,
    traits::{PostGloasBeaconState, PostHezeBeaconState},
};

use crate::{capella::PREFIX_LEN, unphased::Error};

const PQ_PUBLIC_KEY_LEN: usize = 40;
const CONSOLIDATION_MARKER_LEN: usize = 32;

pub fn process_pq_registration_requests<P: Preset>(
    state: &mut impl PostGloasBeaconState<P>,
    execution_requests: &ExecutionRequests<P>,
) -> Result<()> {
    let ExecutionRequests {
        validator_pq_registrations,
        builder_pq_registrations,
        ..
    } = execution_requests;

    if validator_pq_registrations.is_empty() && builder_pq_registrations.is_empty() {
        return Ok(());
    }

    let state = state
        .post_heze_mut()
        .ok_or(Error::<P>::ExecutionRequestsTooNew)?;

    for request in validator_pq_registrations {
        process_validator_pq_registration_request(state, request)?;
    }

    for request in builder_pq_registrations {
        process_builder_pq_registration_request(state, request)?;
    }

    Ok(())
}

/// [`process_validator_pq_registration_request`](https://github.com/ethereum/consensus-specs/blob/v1.7.2/specs/heze/beacon-chain.md#new-process_validator_pq_registration_request)
pub fn process_validator_pq_registration_request<P: Preset>(
    state: &mut (impl PostHezeBeaconState<P> + ?Sized),
    request: &ValidatorPqRegistrationRequest,
) -> Result<()> {
    let Some(validator_index) = index_of_public_key(state, &request.validator_pubkey) else {
        return Ok(());
    };

    let validator = state.validators().partial_validator(validator_index)?;

    // > Verify the validator has not initiated an exit
    if validator.exit_epoch != FAR_FUTURE_EPOCH {
        return Ok(());
    }

    // > Verify the validator has execution withdrawal credentials
    if !has_execution_withdrawal_credential(validator, state.is_post_izar()) {
        return Ok(());
    }

    // > Verify the request comes from the validator's withdrawal address
    let source_address = validator
        .withdrawal_credentials
        .as_bytes()
        .index(PREFIX_LEN..)
        .pipe(ExecutionAddress::from_slice);

    if source_address != request.source_address {
        return Ok(());
    }

    let pq_data = request.pq_data.as_bytes();

    // > A request is a consolidation if the first 32 bytes of its PQ data are zero
    let (target_index, pq_data) = if pq_data
        .index(..CONSOLIDATION_MARKER_LEN)
        .iter()
        .any(|byte| *byte != 0)
    {
        // > Verify the first 40 bytes of the PQ data are not already registered
        let is_taken = state
            .validator_pq_registrations()
            .into_iter()
            .filter(|registration| registration.validator_index != validator_index)
            .any(|registration| {
                registration.pq_data.as_bytes().index(..PQ_PUBLIC_KEY_LEN)
                    == pq_data.index(..PQ_PUBLIC_KEY_LEN)
            });

        if is_taken {
            return Ok(());
        }

        (validator_index, request.pq_data)
    } else {
        // > The last 48 bytes of the PQ data are the public key of the target
        let target_pubkey = PublicKeyBytes::from_slice(pq_data.index(CONSOLIDATION_MARKER_LEN..));

        let Some(target_index) = index_of_public_key(state, &target_pubkey) else {
            return Ok(());
        };

        // > Verify the target is another validator
        if target_index == validator_index {
            return Ok(());
        }

        // > Verify the sweep threshold is zero
        if request.sweep_threshold != 0 {
            return Ok(());
        }

        // > Verify the target is active and has not initiated an exit
        let target_validator = state.validators().partial_validator(target_index)?;

        if !is_active_validator(target_validator, get_current_epoch(state))
            || target_validator.exit_epoch != FAR_FUTURE_EPOCH
        {
            return Ok(());
        }

        // > Verify the target has registered for itself
        let is_target_registered =
            state
                .validator_pq_registrations()
                .into_iter()
                .any(|registration| {
                    registration.validator_index == target_index
                        && registration.target_index == target_index
                });

        if !is_target_registered {
            return Ok(());
        }

        (target_index, Bytes80::default())
    };

    let slot = state.slot();
    let sweep_threshold = request.sweep_threshold;

    // > Overwrite an existing registration for the validator
    let position =
        (0..)
            .zip(state.validator_pq_registrations())
            .find_map(|(position, registration)| {
                (registration.validator_index == validator_index).then_some(position)
            });

    if let Some(position) = position {
        let registration = state.validator_pq_registrations_mut().get_mut(position)?;
        registration.pq_data = pq_data;
        registration.target_index = target_index;
        registration.sweep_threshold = sweep_threshold;
        registration.slot = slot;
        return Ok(());
    }

    state
        .validator_pq_registrations_mut()
        .push(ValidatorPqRegistration {
            validator_index,
            pq_data,
            target_index,
            sweep_threshold,
            slot,
        })?;

    Ok(())
}

/// [`process_builder_pq_registration_request`](https://github.com/ethereum/consensus-specs/blob/v1.7.0/specs/heze/beacon-chain.md#new-process_builder_pq_registration_request)
pub fn process_builder_pq_registration_request<P: Preset>(
    state: &mut (impl PostHezeBeaconState<P> + ?Sized),
    request: &BuilderPqRegistrationRequest,
) -> Result<()> {
    let Some(builder) = state
        .builders()
        .into_iter()
        .find(|builder| builder.pubkey == request.builder_pubkey)
    else {
        return Ok(());
    };

    // > Verify the builder has not initiated an exit
    if builder.withdrawable_epoch != FAR_FUTURE_EPOCH {
        return Ok(());
    }

    // > Verify the request comes from the builder's execution address
    if builder.execution_address != request.source_address {
        return Ok(());
    }

    // > Verify the PQ data is not already registered
    if state
        .builder_pq_registrations()
        .into_iter()
        .any(|registration| registration.pq_data == request.pq_data)
    {
        return Ok(());
    }

    let slot = state.slot();

    // > Overwrite an existing registration for this builder
    let position =
        (0..)
            .zip(state.builder_pq_registrations())
            .find_map(|(position, registration)| {
                (registration.builder_pubkey == request.builder_pubkey).then_some(position)
            });

    if let Some(position) = position {
        let registration = state.builder_pq_registrations_mut().get_mut(position)?;
        registration.pq_data = request.pq_data;
        registration.slot = slot;
        return Ok(());
    }

    state
        .builder_pq_registrations_mut()
        .push(BuilderPqRegistration {
            builder_pubkey: request.builder_pubkey,
            pq_data: request.pq_data,
            slot,
        })?;

    Ok(())
}

#[cfg(test)]
mod spec_tests {
    use spec_test_utils::{BlsSetting, Case};
    use ssz::SszReadDefault;
    use test_generator::test_resources;
    use types::{
        heze::beacon_state::BeaconState,
        preset::{Mainnet, Minimal},
    };

    use pubkey_cache::PubkeyCache;
    use types::config::Config;

    use super::*;
    use crate::{
        electra, fulu,
        gloas::{process_builder_deposit_request, process_builder_exit_request},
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

    processing_tests! {
        process_deposit_request,
        |_, _, state, deposit_request, _| fulu::process_deposit_request(state, deposit_request),
        "deposit_request",
        "consensus-spec-tests/tests/mainnet/heze/operations/deposit_request/*/*",
        "consensus-spec-tests/tests/minimal/heze/operations/deposit_request/*/*",
    }

    processing_tests! {
        process_withdrawal_request,
        |config, _, state, withdrawal_request, _| electra::process_withdrawal_request(config, state, withdrawal_request),
        "withdrawal_request",
        "consensus-spec-tests/tests/mainnet/heze/operations/withdrawal_request/*/*",
        "consensus-spec-tests/tests/minimal/heze/operations/withdrawal_request/*/*",
    }

    processing_tests! {
        process_consolidation_request,
        |config, _, state, consolidation_request, _| electra::process_consolidation_request(config, state, consolidation_request),
        "consolidation_request",
        "consensus-spec-tests/tests/mainnet/heze/operations/consolidation_request/*/*",
        "consensus-spec-tests/tests/minimal/heze/operations/consolidation_request/*/*",
    }

    processing_tests! {
        process_builder_deposit_request,
        |config, pubkey_cache, state, builder_deposit_request, _| process_builder_deposit_request(config, pubkey_cache, state, builder_deposit_request),
        "builder_deposit_request",
        "consensus-spec-tests/tests/mainnet/heze/operations/builder_deposit_request/*/*",
        "consensus-spec-tests/tests/minimal/heze/operations/builder_deposit_request/*/*",
    }

    processing_tests! {
        process_builder_exit_request,
        |config, _, state, builder_exit_request, _| process_builder_exit_request(config, state, builder_exit_request),
        "builder_exit_request",
        "consensus-spec-tests/tests/mainnet/heze/operations/builder_exit_request/*/*",
        "consensus-spec-tests/tests/minimal/heze/operations/builder_exit_request/*/*",
    }

    processing_tests! {
        process_validator_pq_registration_request,
        |_, _, state, request, _| process_validator_pq_registration_request(state, &request),
        "validator_pq_registration_request",
        "consensus-spec-tests/tests/mainnet/heze/operations/validator_pq_registration_request/*/*",
        "consensus-spec-tests/tests/minimal/heze/operations/validator_pq_registration_request/*/*",
    }

    processing_tests! {
        process_builder_pq_registration_request,
        |_, _, state, request, _| process_builder_pq_registration_request(state, &request),
        "builder_pq_registration_request",
        "consensus-spec-tests/tests/mainnet/heze/operations/builder_pq_registration_request/*/*",
        "consensus-spec-tests/tests/minimal/heze/operations/builder_pq_registration_request/*/*",
    }

    fn run_processing_case<P: Preset, O: SszReadDefault>(
        case: Case,
        operation_name: &str,
        processing_function: impl FnOnce(
            &Config,
            &PubkeyCache,
            &mut BeaconState<P>,
            O,
            BlsSetting,
        ) -> Result<()>,
    ) {
        let pubkey_cache = PubkeyCache::default();
        let mut state = case.ssz_default("pre");
        let operation = case.ssz_default(operation_name);
        let post_option = case.try_ssz_default("post");
        let bls_setting = case.meta().bls_setting;

        let result = processing_function(
            &P::default_config(),
            &pubkey_cache,
            &mut state,
            operation,
            bls_setting,
        )
        .map(|()| state);

        if let Some(expected_post) = post_option {
            let actual_post = result.expect("operation processing should succeed");
            assert_eq!(actual_post, expected_post);
        } else {
            result.expect_err("operation processing should fail");
        }
    }
}
