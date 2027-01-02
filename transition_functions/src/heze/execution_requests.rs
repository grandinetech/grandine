use core::ops::Index as _;
use std::collections::HashMap;

use anyhow::Result;
use bls::PublicKeyBytes;
use helper_functions::{
    accessors::{get_current_epoch, index_of_public_key},
    predicates::{has_execution_withdrawal_credential, is_active_validator},
};
use ssz::{SszList as _, SszListMut as _};
use tap::Pipe as _;
use types::{
    heze::{
        containers::{
            BuilderPqRegistration, BuilderPqRegistrationRequest, ExecutionRequests,
            ValidatorPqRegistration, ValidatorPqRegistrationRequest,
        },
        primitives::Bytes80,
    },
    phase0::{
        consts::FAR_FUTURE_EPOCH,
        primitives::{ExecutionAddress, ValidatorIndex},
    },
    preset::Preset,
    traits::{PostGloasBeaconState, PostHezeBeaconState},
};

use crate::{capella::PREFIX_LEN, unphased::Error};

const PQ_PUBLIC_KEY_LEN: usize = 40;
const CONSOLIDATION_MARKER_LEN: usize = 32;

type PqPublicKey = [u8; PQ_PUBLIC_KEY_LEN];

/// A request that passed the checks of [`process_validator_pq_registration_request`] that read
/// only validators.
#[derive(Clone, Copy)]
struct CheckedRequest<'request> {
    request: &'request ValidatorPqRegistrationRequest,
    validator_index: ValidatorIndex,
    kind: RequestKind,
}

#[derive(Clone, Copy)]
enum RequestKind {
    PublicKey(PqPublicKey),
    Consolidation { target_index: ValidatorIndex },
}

/// Lookups into `state.validator_pq_registrations` for the validators and PQ public keys that a
/// payload's requests name, built with one pass over the registrations.
struct ValidatorPqRegistrationIndex {
    /// Positions of the registrations of each named validator, in list order.
    positions: HashMap<ValidatorIndex, Vec<u64>>,
    /// Validators whose registrations hold each named PQ public key.
    holders: HashMap<PqPublicKey, Vec<ValidatorIndex>>,
}

impl ValidatorPqRegistrationIndex {
    fn new<P: Preset>(
        state: &(impl PostHezeBeaconState<P> + ?Sized),
        requests: &[CheckedRequest],
    ) -> Self {
        let mut positions = HashMap::<_, Vec<_>>::new();
        let mut holders = HashMap::<_, Vec<_>>::new();

        for request in requests {
            positions.entry(request.validator_index).or_default();

            match request.kind {
                RequestKind::PublicKey(public_key) => {
                    holders.entry(public_key).or_default();
                }
                RequestKind::Consolidation { target_index } => {
                    positions.entry(target_index).or_default();
                }
            }
        }

        for (position, registration) in (0..).zip(state.validator_pq_registrations()) {
            if let Some(validator_positions) = positions.get_mut(&registration.validator_index) {
                validator_positions.push(position);
            }

            if let Some(public_key) = pq_public_key(&registration.pq_data)
                && let Some(key_holders) = holders.get_mut(&public_key)
            {
                key_holders.push(registration.validator_index);
            }
        }

        Self { positions, holders }
    }

    fn insert(&mut self, position: u64, registration: &ValidatorPqRegistration) {
        self.positions
            .entry(registration.validator_index)
            .or_default()
            .push(position);

        if let Some(public_key) = pq_public_key(&registration.pq_data) {
            self.holders
                .entry(public_key)
                .or_default()
                .push(registration.validator_index);
        }
    }

    fn replace_pq_data(&mut self, validator_index: ValidatorIndex, old: &Bytes80, new: &Bytes80) {
        if let Some(public_key) = pq_public_key(old)
            && let Some(holders) = self.holders.get_mut(&public_key)
            && let Some(position) = holders.iter().position(|holder| *holder == validator_index)
        {
            holders.swap_remove(position);
        }

        if let Some(public_key) = pq_public_key(new) {
            self.holders
                .entry(public_key)
                .or_default()
                .push(validator_index);
        }
    }

    fn is_taken(&self, public_key: &PqPublicKey, validator_index: ValidatorIndex) -> bool {
        self.holders
            .get(public_key)
            .is_some_and(|holders| holders.iter().any(|holder| *holder != validator_index))
    }

    fn positions(&self, validator_index: ValidatorIndex) -> &[u64] {
        self.positions
            .get(&validator_index)
            .map_or(&[], Vec::as_slice)
    }
}

/// The PQ public key in `pq_data`, or `None` if `pq_data` is a consolidation.
fn pq_public_key(pq_data: &Bytes80) -> Option<PqPublicKey> {
    let bytes = pq_data.as_bytes();

    bytes
        .index(..CONSOLIDATION_MARKER_LEN)
        .iter()
        .any(|byte| *byte != 0)
        .then(|| bytes.index(..PQ_PUBLIC_KEY_LEN).try_into().ok())
        .flatten()
}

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

    process_validator_pq_registration_requests(state, validator_pq_registrations)?;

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
    process_validator_pq_registration_requests(state, [request])
}

fn process_validator_pq_registration_requests<'request, P: Preset>(
    state: &mut (impl PostHezeBeaconState<P> + ?Sized),
    requests: impl IntoIterator<Item = &'request ValidatorPqRegistrationRequest>,
) -> Result<()> {
    // Registrations do not change validators, so the checks that read only validators can run for
    // every request before any of them is applied. A payload whose requests all fail them never
    // reads the registrations.
    let checked_requests = requests
        .into_iter()
        .filter_map(|request| check_validator_pq_registration_request(&*state, request).transpose())
        .collect::<Result<Vec<_>>>()?;

    if checked_requests.is_empty() {
        return Ok(());
    }

    let mut index = ValidatorPqRegistrationIndex::new(state, &checked_requests);

    for checked_request in checked_requests {
        apply_validator_pq_registration_request(state, &mut index, checked_request)?;
    }

    Ok(())
}

fn check_validator_pq_registration_request<'request, P: Preset>(
    state: &(impl PostHezeBeaconState<P> + ?Sized),
    request: &'request ValidatorPqRegistrationRequest,
) -> Result<Option<CheckedRequest<'request>>> {
    let Some(validator_index) = index_of_public_key(state, &request.validator_pubkey) else {
        return Ok(None);
    };

    let validator = state.validators().partial_validator(validator_index)?;

    // > Verify the validator has not initiated an exit
    if validator.exit_epoch != FAR_FUTURE_EPOCH {
        return Ok(None);
    }

    // > Verify the validator has execution withdrawal credentials
    if !has_execution_withdrawal_credential(validator) {
        return Ok(None);
    }

    // > Verify the request comes from the validator's withdrawal address
    let source_address = validator
        .withdrawal_credentials
        .as_bytes()
        .index(PREFIX_LEN..)
        .pipe(ExecutionAddress::from_slice);

    if source_address != request.source_address {
        return Ok(None);
    }

    // > A request is a consolidation if the first 32 bytes of its PQ data are zero
    let kind = if let Some(public_key) = pq_public_key(&request.pq_data) {
        RequestKind::PublicKey(public_key)
    } else {
        // > The last 48 bytes of the PQ data are the public key of the target
        let target_pubkey = PublicKeyBytes::from_slice(
            request.pq_data.as_bytes().index(CONSOLIDATION_MARKER_LEN..),
        );

        let Some(target_index) = index_of_public_key(state, &target_pubkey) else {
            return Ok(None);
        };

        // > Verify the target is another validator
        if target_index == validator_index {
            return Ok(None);
        }

        // > Verify the sweep threshold is zero
        if request.sweep_threshold != 0 {
            return Ok(None);
        }

        // > Verify the target is active and has not initiated an exit
        let target_validator = state.validators().partial_validator(target_index)?;

        if !is_active_validator(target_validator, get_current_epoch(state))
            || target_validator.exit_epoch != FAR_FUTURE_EPOCH
        {
            return Ok(None);
        }

        RequestKind::Consolidation { target_index }
    };

    Ok(Some(CheckedRequest {
        request,
        validator_index,
        kind,
    }))
}

fn apply_validator_pq_registration_request<P: Preset>(
    state: &mut (impl PostHezeBeaconState<P> + ?Sized),
    index: &mut ValidatorPqRegistrationIndex,
    checked_request: CheckedRequest,
) -> Result<()> {
    let CheckedRequest {
        request,
        validator_index,
        kind,
    } = checked_request;

    let (target_index, pq_data) = match kind {
        RequestKind::PublicKey(public_key) => {
            // > Verify the first 40 bytes of the PQ data are not already registered
            if index.is_taken(&public_key, validator_index) {
                return Ok(());
            }

            (validator_index, request.pq_data)
        }
        RequestKind::Consolidation { target_index } => {
            // > Verify the target has registered for itself
            let registrations = state.validator_pq_registrations();
            let mut is_target_registered = false;

            for position in index.positions(target_index) {
                if registrations.get(*position)?.target_index == target_index {
                    is_target_registered = true;
                    break;
                }
            }

            if !is_target_registered {
                return Ok(());
            }

            (target_index, Bytes80::default())
        }
    };

    let slot = state.slot();
    let sweep_threshold = request.sweep_threshold;

    // > Overwrite an existing registration for the validator
    if let Some(position) = index.positions(validator_index).first().copied() {
        let registration = state.validator_pq_registrations_mut().get_mut(position)?;
        index.replace_pq_data(validator_index, &registration.pq_data, &pq_data);
        registration.pq_data = pq_data;
        registration.target_index = target_index;
        registration.sweep_threshold = sweep_threshold;
        registration.slot = slot;
        return Ok(());
    }

    let registration = ValidatorPqRegistration {
        validator_index,
        pq_data,
        target_index,
        sweep_threshold,
        slot,
    };

    index.insert(state.validator_pq_registrations().len_u64(), &registration);
    state.validator_pq_registrations_mut().push(registration)?;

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

#[cfg(test)]
mod tests {
    use try_from_iterator::TryFromIterator;
    use types::{
        heze::beacon_state::BeaconState as HezeBeaconState,
        phase0::{containers::Validator, primitives::H256},
        preset::Minimal,
    };

    use super::*;

    fn pubkey(index: u64) -> PublicKeyBytes {
        let mut bytes = [0; 48];
        bytes[..8].copy_from_slice(&index.to_le_bytes());
        bytes[47] = 1;
        PublicKeyBytes::from(bytes)
    }

    fn address(index: u64) -> ExecutionAddress {
        let mut bytes = [0; 20];
        bytes[..8].copy_from_slice(&index.to_le_bytes());
        bytes[19] = 1;
        ExecutionAddress::from(bytes)
    }

    fn pq_key(key: u8) -> Bytes80 {
        Bytes80::try_from([key; 80].as_slice()).expect("PQ data is 80 bytes")
    }

    fn consolidation_into(target: u64) -> Bytes80 {
        let mut bytes = [0; 80];
        bytes[CONSOLIDATION_MARKER_LEN..].copy_from_slice(pubkey(target).as_bytes());
        Bytes80::try_from(bytes.as_slice()).expect("PQ data is 80 bytes")
    }

    fn request(validator: u64, pq_data: Bytes80) -> ValidatorPqRegistrationRequest {
        ValidatorPqRegistrationRequest {
            source_address: address(validator),
            validator_pubkey: pubkey(validator),
            pq_data,
            sweep_threshold: 0,
        }
    }

    fn state(validator_count: u64) -> Result<HezeBeaconState<Minimal>> {
        let validators = (0..validator_count).map(|index| {
            let mut credentials = [0; 32];
            credentials[0] = 0x01;
            credentials[12..].copy_from_slice(address(index).as_bytes());

            Validator {
                pubkey: pubkey(index),
                withdrawal_credentials: H256::from(credentials),
                effective_balance: 32_000_000_000,
                exit_epoch: FAR_FUTURE_EPOCH,
                withdrawable_epoch: FAR_FUTURE_EPOCH,
                ..Validator::default()
            }
        });

        Ok(HezeBeaconState {
            validators: TryFromIterator::try_from_iter(validators)?,
            balances: TryFromIterator::try_from_iter(core::iter::repeat_n(
                32_000_000_000,
                validator_count.try_into()?,
            ))?,
            ..HezeBeaconState::default()
        })
    }

    fn registrations(state: &HezeBeaconState<Minimal>) -> Vec<(ValidatorIndex, Bytes80, u64)> {
        state
            .validator_pq_registrations
            .into_iter()
            .map(|registration| {
                (
                    registration.validator_index,
                    registration.pq_data,
                    registration.target_index,
                )
            })
            .collect()
    }

    #[test]
    fn requests_in_one_payload_see_earlier_requests() -> Result<()> {
        let mut state = state(4)?;

        let requests = [
            request(0, pq_key(1)),
            // Rejected: validator 0 holds key 1.
            request(1, pq_key(1)),
            // Validator 0 moves to key 2, which frees key 1.
            request(0, pq_key(2)),
            request(1, pq_key(1)),
            // Rejected: validator 3 has not registered for itself.
            request(2, consolidation_into(3)),
            request(2, consolidation_into(0)),
            // Rejected: validator 2 targets validator 0, so it has not registered for itself.
            request(3, consolidation_into(2)),
        ];

        let execution_requests = ExecutionRequests::<Minimal> {
            validator_pq_registrations: TryFromIterator::try_from_iter(requests)?,
            ..ExecutionRequests::default()
        };

        process_pq_registration_requests(&mut state, &execution_requests)?;

        assert_eq!(
            registrations(&state),
            [
                (0, pq_key(2), 0),
                (1, pq_key(1), 1),
                (2, Bytes80::default(), 0),
            ],
        );

        Ok(())
    }
}
