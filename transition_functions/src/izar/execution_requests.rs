use anyhow::Result;
use arithmetic::U64Ext as _;
use helper_functions::{
    accessors::{
        get_consolidation_churn_limit, get_current_epoch, get_pending_balance_to_withdraw,
        index_of_public_key,
    },
    electra::initiate_validator_exit,
    gloas::{add_builder_to_registry, initiate_builder_exit},
    izar::{compute_deposit_pubkey, compute_deposit_vrf_root, is_legacy_pubkey},
    mutators::{
        balance, compute_exit_epoch_and_update_churn, increase_balance,
        initiate_validator_consolidation,
    },
    predicates::{is_active_validator, is_builder_withdrawal_credential},
};
use ssz::{SszList as _, SszListMut as _};
use typenum::Unsigned as _;
use types::{
    config::Config,
    electra::{
        consts::FULL_EXIT_REQUEST_AMOUNT,
        containers::{
            ConsolidationRequest, DepositRequest, PendingDeposit, PendingPartialWithdrawal,
            WithdrawalRequest,
        },
    },
    gloas::{
        consts::PAYLOAD_BUILDER_VERSION,
        containers::{BuilderDepositRequest, BuilderExitRequest},
    },
    izar::{
        beacon_state::BeaconState,
        containers::{
            ExecutionRequests, SetSweepThresholdRequest, Validator, VoluntaryExitRequest,
        },
        primitives::VrfRoot,
        validator_list::{
            izar_execution_address, izar_max_effective_balance, izar_withdrawal_credentials,
            padded_pubkey,
        },
    },
    phase0::{
        consts::{BLS_WITHDRAWAL_PREFIX, FAR_FUTURE_EPOCH},
        primitives::{ExecutionAddress, Gwei, H256},
    },
    preset::Preset,
    traits::{PostGloasBeaconState as _, SszValidatorList as _},
};
use xmss::XmssPublicKey;

use crate::gloas;

/// The requests that `apply_parent_execution_payload` processes. PQ registration requests are
/// ignored.
pub fn process_execution_requests<P: Preset>(
    config: &Config,
    state: &mut BeaconState<P>,
    execution_requests: &ExecutionRequests<P>,
) -> Result<()> {
    for deposit_request in &execution_requests.deposits {
        process_deposit_request(state, *deposit_request)?;
    }

    for withdrawal_request in &execution_requests.withdrawals {
        process_withdrawal_request(config, state, *withdrawal_request)?;
    }

    for consolidation_request in &execution_requests.consolidations {
        process_consolidation_request(config, state, *consolidation_request)?;
    }

    for deposit_request in &execution_requests.builder_deposits {
        process_builder_deposit_request(config, state, *deposit_request)?;
    }

    for exit_request in &execution_requests.builder_exits {
        process_builder_exit_request(config, state, *exit_request)?;
    }

    for request in &execution_requests.voluntary_exits {
        process_voluntary_exit_request(config, state, *request)?;
    }

    for request in &execution_requests.sweep_thresholds {
        process_set_sweep_threshold_request(state, *request)?;
    }

    Ok(())
}

/// [`process_deposit_request`](https://github.com/ethereum/consensus-specs/blob/v1.7.2/specs/izar/beacon-chain.md#modified-process_deposit_request)
pub(super) fn process_deposit_request<P: Preset>(
    state: &mut BeaconState<P>,
    deposit_request: DepositRequest,
) -> Result<()> {
    let DepositRequest {
        pubkey,
        withdrawal_credentials,
        amount,
        signature,
        ..
    } = deposit_request;

    // > [New in Izar:EIP8530]
    if is_legacy_pubkey(&pubkey) {
        return Ok(());
    }

    let slot = state.slot;

    state.pending_deposits.push(PendingDeposit {
        pubkey,
        withdrawal_credentials,
        amount,
        signature,
        slot,
    })?;

    Ok(())
}

/// [`process_withdrawal_request`](https://github.com/ethereum/consensus-specs/blob/v1.7.2/specs/izar/beacon-chain.md#modified-process_withdrawal_request)
///
/// Validators are keyed by `XMSS_DEPOSIT_PREFIX + pubkey`, which a request with a non-legacy key
/// names exactly.
pub(super) fn process_withdrawal_request<P: Preset>(
    config: &Config,
    state: &mut BeaconState<P>,
    withdrawal_request: WithdrawalRequest,
) -> Result<()> {
    let WithdrawalRequest {
        source_address,
        validator_pubkey,
        amount,
    } = withdrawal_request;

    if is_legacy_pubkey(&validator_pubkey) {
        return Ok(());
    }

    let is_full_exit_request = amount == FULL_EXIT_REQUEST_AMOUNT;

    // > If partial withdrawal queue is full, only full exits are processed
    if state.pending_partial_withdrawals.len_usize() == P::PendingPartialWithdrawalsLimit::USIZE
        && !is_full_exit_request
    {
        return Ok(());
    }

    // > Verify pubkey exists
    let Some(index) = index_of_public_key(state, &validator_pubkey) else {
        return Ok(());
    };

    let validator = state.validators.partial_validator(index)?;
    let current_epoch = get_current_epoch(state);

    // > Verify the execution address
    if izar_execution_address(validator.withdrawal_credentials) != Some(source_address) {
        return Ok(());
    }

    // > Verify the validator is active
    if !is_active_validator(validator, current_epoch) {
        return Ok(());
    }

    // > Verify exit has not been initiated
    if validator.exit_epoch != FAR_FUTURE_EPOCH {
        return Ok(());
    }

    // > Verify the validator has been active long enough
    if current_epoch
        < validator
            .activation_epoch
            .try_add(config.shard_committee_period)?
    {
        return Ok(());
    }

    let pending_balance_to_withdraw = get_pending_balance_to_withdraw(state, index);

    if is_full_exit_request {
        // > Only exit validator if it has no pending withdrawals in the queue
        if pending_balance_to_withdraw == 0 {
            initiate_validator_exit(config, state, index)?;
        }

        return Ok(());
    }

    let validator_balance = *balance(state, index)?;
    let has_sufficient_effective_balance =
        state.validators.effective_balance(index)? >= P::MIN_ACTIVATION_BALANCE;
    let has_excess_balance =
        validator_balance > P::MIN_ACTIVATION_BALANCE.try_add(pending_balance_to_withdraw)?;

    if has_sufficient_effective_balance && has_excess_balance {
        let to_withdraw = amount.min(
            validator_balance
                .try_sub(P::MIN_ACTIVATION_BALANCE)?
                .try_sub(pending_balance_to_withdraw)?,
        );

        let exit_queue_epoch = compute_exit_epoch_and_update_churn(config, state, to_withdraw)?;
        let withdrawable_epoch =
            exit_queue_epoch.try_add(config.min_validator_withdrawability_delay)?;

        state
            .pending_partial_withdrawals
            .push(PendingPartialWithdrawal {
                validator_index: index,
                amount: to_withdraw,
                withdrawable_epoch,
            })?;
    }

    Ok(())
}

/// [`process_consolidation_request`](https://github.com/ethereum/consensus-specs/blob/v1.7.2/specs/izar/beacon-chain.md#modified-process_consolidation_request)
pub(super) fn process_consolidation_request<P: Preset>(
    config: &Config,
    state: &mut BeaconState<P>,
    consolidation_request: ConsolidationRequest,
) -> Result<()> {
    let ConsolidationRequest {
        source_address,
        source_pubkey,
        target_pubkey,
    } = consolidation_request;

    if is_legacy_pubkey(&source_pubkey) || is_legacy_pubkey(&target_pubkey) {
        return Ok(());
    }

    // > Verify that source != target, so a consolidation cannot be used as an exit
    if source_pubkey == target_pubkey {
        return Ok(());
    }

    // > If the pending consolidations queue is full, consolidation requests are ignored
    if state.pending_consolidations.len_usize() == P::PendingConsolidationsLimit::USIZE {
        return Ok(());
    }

    // > If there is too little available consolidation churn limit, consolidation requests are ignored
    if get_consolidation_churn_limit(config, state)? <= P::MIN_ACTIVATION_BALANCE {
        return Ok(());
    }

    // > Verify pubkeys exists
    let Some(source_index) = index_of_public_key(state, &source_pubkey) else {
        return Ok(());
    };
    let Some(target_index) = index_of_public_key(state, &target_pubkey) else {
        return Ok(());
    };

    let source_validator = state.validators.partial_validator(source_index)?;
    let target_validator = state.validators.partial_validator(target_index)?;

    // > Verify the source execution address
    if izar_execution_address(source_validator.withdrawal_credentials) != Some(source_address) {
        return Ok(());
    }

    let consolidated_balance = state
        .balances
        .get(source_index)?
        .try_add(*state.balances.get(target_index)?)?;
    let target_max_effective_balance =
        izar_max_effective_balance(target_validator.withdrawal_credentials).unwrap_or_default();

    if consolidated_balance
        > target_max_effective_balance.try_add(P::EFFECTIVE_BALANCE_INCREMENT.get())?
    {
        return Ok(());
    }

    // > Verify the source and the target are active
    let current_epoch = get_current_epoch(state);

    if !is_active_validator(source_validator, current_epoch)
        || !is_active_validator(target_validator, current_epoch)
    {
        return Ok(());
    }

    // > Verify exits for source and target have not been initiated
    if source_validator.exit_epoch != FAR_FUTURE_EPOCH
        || target_validator.exit_epoch != FAR_FUTURE_EPOCH
    {
        return Ok(());
    }

    // > Verify the source has been active long enough
    if current_epoch
        < source_validator
            .activation_epoch
            .try_add(config.shard_committee_period)?
    {
        return Ok(());
    }

    // > Verify the source has no pending withdrawals in the queue
    if get_pending_balance_to_withdraw(state, source_index) > 0 {
        return Ok(());
    }

    initiate_validator_consolidation(config, state, source_index, target_index)
}

/// [`process_set_sweep_threshold_request`](https://github.com/ethereum/consensus-specs/blob/v1.7.2/specs/izar/beacon-chain.md#new-process_set_sweep_threshold_request)
pub(super) fn process_set_sweep_threshold_request<P: Preset>(
    state: &mut BeaconState<P>,
    request: SetSweepThresholdRequest,
) -> Result<()> {
    let SetSweepThresholdRequest {
        source_address,
        validator_pubkey,
        threshold,
    } = request;

    let Some(index) = index_of_public_key(state, &padded_pubkey(validator_pubkey)) else {
        return Ok(());
    };

    let validator_balance = *state.balances.get(index)?;
    let validator = state.validators.partial_validator(index)?;
    let credentials = validator.withdrawal_credentials;

    if izar_execution_address(credentials) != Some(source_address) {
        return Ok(());
    }

    if validator.exit_epoch != FAR_FUTURE_EPOCH {
        return Ok(());
    }

    if izar_max_effective_balance(credentials) == Some(threshold) {
        return Ok(());
    }

    if threshold < validator_balance
        || threshold % P::EFFECTIVE_BALANCE_INCREMENT != 0
        || threshold < P::MIN_ACTIVATION_BALANCE
        || threshold > P::MAX_EFFECTIVE_BALANCE_IZAR
    {
        return Ok(());
    }

    state
        .validators
        .partial_validator_mut(index)?
        .withdrawal_credentials = izar_withdrawal_credentials(
        credentials[1],
        threshold,
        izar_execution_address(credentials).unwrap_or_default(),
    );

    Ok(())
}

/// [`process_builder_deposit_request`](https://github.com/ethereum/consensus-specs/blob/v1.7.2/specs/izar/beacon-chain.md#modified-process_builder_deposit_request)
pub(super) fn process_builder_deposit_request<P: Preset>(
    config: &Config,
    state: &mut BeaconState<P>,
    request: BuilderDepositRequest,
) -> Result<()> {
    let BuilderDepositRequest {
        pubkey: request_pubkey,
        withdrawal_credentials,
        amount,
        ..
    } = request;

    if !is_builder_withdrawal_credential(withdrawal_credentials) {
        return Ok(());
    }

    let pubkey = padded_pubkey(compute_deposit_pubkey(
        &request_pubkey,
        withdrawal_credentials,
    ));
    let address = ExecutionAddress::from_slice(&withdrawal_credentials[12..]);

    if let Some(builder_index) = state
        .builders()
        .into_iter()
        .position(|builder| builder.pubkey == pubkey)
    {
        let current_epoch = get_current_epoch(state);
        let builder = state.builders_mut().get_mut(builder_index.try_into()?)?;

        // > A legacy deposit tops up only a builder with its own address
        if is_legacy_pubkey(&request_pubkey) && builder.execution_address != address {
            return Ok(());
        }

        if builder.withdrawable_epoch != FAR_FUTURE_EPOCH && builder.balance == 0 {
            builder.withdrawable_epoch =
                current_epoch.try_add(config.min_builder_withdrawability_delay)?;
        }

        builder.balance = builder.balance.try_add(amount)?;
    } else {
        let slot = state.slot;

        let builder_index = add_builder_to_registry(
            state,
            pubkey,
            PAYLOAD_BUILDER_VERSION,
            address,
            amount,
            slot,
        )?;

        // > [New in PQ:EIP8530]
        if is_legacy_pubkey(&request_pubkey) {
            initiate_builder_exit(config, state, builder_index)?;
        }
    }

    Ok(())
}

/// [`process_builder_exit_request`](https://github.com/ethereum/consensus-specs/blob/v1.7.2/specs/izar/beacon-chain.md#modified-process_builder_exit_request)
pub(super) fn process_builder_exit_request<P: Preset>(
    config: &Config,
    state: &mut BeaconState<P>,
    exit_request: BuilderExitRequest,
) -> Result<()> {
    // Builders are keyed by `XMSS_DEPOSIT_PREFIX + pubkey`, which a non-legacy key names exactly.
    if is_legacy_pubkey(&exit_request.pubkey) {
        return Ok(());
    }

    gloas::process_builder_exit_request(config, state, exit_request)
}

/// [`process_voluntary_exit_request`](https://github.com/ethereum/consensus-specs/blob/v1.7.2/specs/izar/beacon-chain.md#new-process_voluntary_exit_request)
pub(super) fn process_voluntary_exit_request<P: Preset>(
    config: &Config,
    state: &mut BeaconState<P>,
    request: VoluntaryExitRequest,
) -> Result<()> {
    let Some(index) = index_of_public_key(state, &padded_pubkey(request.pubkey)) else {
        return Ok(());
    };

    let validator = state.validators.partial_validator(index)?;
    let current_epoch = get_current_epoch(state);

    if !is_active_validator(validator, current_epoch) {
        return Ok(());
    }

    if validator.exit_epoch != FAR_FUTURE_EPOCH {
        return Ok(());
    }

    if current_epoch
        < validator
            .activation_epoch
            .try_add(config.shard_committee_period)?
    {
        return Ok(());
    }

    if get_pending_balance_to_withdraw(state, index) != 0 {
        return Ok(());
    }

    initiate_validator_exit(config, state, index)
}

/// [`apply_pending_deposit`](https://github.com/ethereum/consensus-specs/blob/v1.7.2/specs/izar/beacon-chain.md#modified-apply_pending_deposit)
pub fn apply_pending_deposit<P: Preset>(
    config: &Config,
    state: &mut BeaconState<P>,
    deposit: &PendingDeposit,
) -> Result<()> {
    let pubkey = compute_deposit_pubkey(&deposit.pubkey, deposit.withdrawal_credentials);

    if let Some(validator_index) = index_of_public_key(state, &padded_pubkey(pubkey)) {
        return increase_balance(balance(state, validator_index)?, deposit.amount);
    }

    // > Do not create validators with BLS withdrawal credentials
    if deposit
        .withdrawal_credentials
        .as_bytes()
        .starts_with(BLS_WITHDRAWAL_PREFIX)
    {
        return Ok(());
    }

    add_validator_to_registry(
        state,
        pubkey,
        compute_deposit_vrf_root(deposit),
        deposit.withdrawal_credentials,
        deposit.amount,
    )?;

    // > [New in PQ:EIP8530] The validator of a legacy deposit is exited at once
    if is_legacy_pubkey(&deposit.pubkey) {
        let epoch = get_current_epoch(state);
        let index = state.validators.len_u64().try_sub(1)?;
        let validator = state.validators.partial_validator_mut(index)?;

        validator.exit_epoch = epoch;
        validator.withdrawable_epoch = epoch.try_add(config.min_validator_withdrawability_delay)?;
    }

    Ok(())
}

/// [`add_validator_to_registry`](https://github.com/ethereum/consensus-specs/blob/v1.7.2/specs/izar/beacon-chain.md#modified-add_validator_to_registry)
pub fn add_validator_to_registry<P: Preset>(
    state: &mut BeaconState<P>,
    pubkey: XmssPublicKey,
    vrf_root: VrfRoot,
    withdrawal_credentials: H256,
    amount: Gwei,
) -> Result<()> {
    state.validators.push_izar(get_validator_from_deposit::<P>(
        pubkey,
        vrf_root,
        withdrawal_credentials,
        amount,
    ))?;

    state.balances.push(amount)?;
    state.previous_epoch_participation.push(0)?;
    state.current_epoch_participation.push(0)?;
    state.inactivity_scores.push(0)?;

    Ok(())
}

/// [`get_validator_from_deposit`](https://github.com/ethereum/consensus-specs/blob/v1.7.2/specs/izar/beacon-chain.md#modified-get_validator_from_deposit)
#[must_use]
pub fn get_validator_from_deposit<P: Preset>(
    pubkey: XmssPublicKey,
    vrf_root: VrfRoot,
    withdrawal_credentials: H256,
    amount: Gwei,
) -> Validator {
    let increments = u16::from_le_bytes([withdrawal_credentials[1], withdrawal_credentials[2]]);
    let requested_threshold =
        Gwei::from(increments).saturating_mul(P::EFFECTIVE_BALANCE_INCREMENT.get());

    let max_effective_balance = if (P::MIN_ACTIVATION_BALANCE..=P::MAX_EFFECTIVE_BALANCE_IZAR)
        .contains(&requested_threshold)
    {
        requested_threshold
    } else {
        P::MAX_EFFECTIVE_BALANCE_IZAR
    };

    let effective_balance = amount
        .prev_multiple_of(P::EFFECTIVE_BALANCE_INCREMENT)
        .min(max_effective_balance);

    Validator {
        version: 0,
        pubkey,
        vrf_root,
        execution_address: ExecutionAddress::from_slice(&withdrawal_credentials[12..]),
        max_effective_balance,
        effective_balance,
        slashed: false,
        activation_eligibility_epoch: FAR_FUTURE_EPOCH,
        activation_epoch: FAR_FUTURE_EPOCH,
        exit_epoch: FAR_FUTURE_EPOCH,
        withdrawable_epoch: FAR_FUTURE_EPOCH,
    }
}
