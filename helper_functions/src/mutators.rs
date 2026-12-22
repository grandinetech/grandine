use core::cmp::Ordering;

use anyhow::Result;
use arithmetic::U64Ext;
use bls::{SignatureBytes, traits::SignatureBytes as _};
use ssz::SszListMut as _;
use types::{
    config::Config,
    electra::{
        consts::COMPOUNDING_WITHDRAWAL_PREFIX,
        containers::{PendingConsolidation, PendingDeposit},
    },
    gloas::primitives::BuilderIndex,
    phase0::{
        consts::{FAR_FUTURE_EPOCH, GENESIS_SLOT},
        primitives::{Epoch, Gwei, ValidatorIndex},
    },
    preset::Preset,
    traits::{BeaconState, PostElectraBeaconState, PostGloasBeaconState},
};

use crate::{
    accessors::{
        get_activation_exit_churn_limit, get_consolidation_churn_limit, get_current_epoch,
        get_exit_churn_limit, get_validator_churn_limit,
    },
    error::Error,
    heze,
    misc::compute_activation_exit_epoch,
};

pub fn balance<P: Preset>(
    state: &mut impl BeaconState<P>,
    validator_index: ValidatorIndex,
) -> Result<&mut Gwei> {
    state
        .balances_mut()
        .get_mut(validator_index)
        .map_err(Into::into)
}

pub fn builder_balance<P: Preset>(
    state: &mut impl PostGloasBeaconState<P>,
    builder_index: BuilderIndex,
) -> Result<&mut Gwei> {
    state
        .builders_mut()
        .get_mut(builder_index)
        .map(|builder| &mut builder.balance)
        .map_err(Into::into)
}

#[inline]
pub fn increase_balance(balance: &mut Gwei, delta: Gwei) -> Result<()> {
    *balance = balance.try_add(delta)?;
    Ok(())
}

#[inline]
pub const fn decrease_balance(balance: &mut Gwei, delta: Gwei) {
    // Saturating behaviour is expected per spec
    *balance = balance.saturating_sub(delta);
}

pub fn clamp_balance<P: Preset>(balance: &mut Gwei) {
    *balance = P::EFFECTIVE_BALANCE_INCREMENT.get().max(*balance);
}

pub fn initiate_validator_exit<P: Preset>(
    config: &Config,
    state: &mut impl BeaconState<P>,
    validator_index: ValidatorIndex,
) -> Result<()> {
    // > Return if validator already initiated exit
    if state
        .validators()
        .partial_validator(validator_index)?
        .exit_epoch
        != FAR_FUTURE_EPOCH
    {
        return Ok(());
    }

    // > Compute exit queue epoch
    //
    // Possible optimization: cache `exit_queue_epoch` and `exit_queue_churn`.
    // `exit_queue_epoch` must not fall behind `compute_activation_exit_epoch`.
    // We had implemented this, but the implementation did not update `exit_queue_epoch` correctly,
    // which led to state transitions failing when syncing Goerli. We were able to find the bug, but
    // the optimization didn't have much of an effect anyway, so we reverted it as a precaution.
    let mut exit_queue_epoch = compute_activation_exit_epoch::<P>(get_current_epoch(state))?;
    let mut exit_queue_churn: u64 = 0;

    for validator in state.validators().partial_validators() {
        let exit_epoch = validator.exit_epoch;

        if exit_epoch == FAR_FUTURE_EPOCH {
            continue;
        }

        match exit_epoch.cmp(&exit_queue_epoch) {
            Ordering::Less => {}
            Ordering::Equal => exit_queue_churn = exit_queue_churn.try_add(1)?,
            Ordering::Greater => {
                exit_queue_epoch = exit_epoch;
                exit_queue_churn = 1;
            }
        }
    }

    if exit_queue_churn >= get_validator_churn_limit(config, state)? {
        exit_queue_epoch = exit_queue_epoch.try_add(1)?;
    }

    // > Set validator exit epoch and withdrawable epoch
    let validator = state
        .validators_mut()
        .partial_validator_mut(validator_index)?;

    validator.exit_epoch = exit_queue_epoch;

    validator.withdrawable_epoch = exit_queue_epoch
        .checked_add(config.min_validator_withdrawability_delay)
        .ok_or(Error::EpochOverflow)?;

    Ok(())
}

pub fn switch_to_compounding_validator<P: Preset>(
    state: &mut impl PostElectraBeaconState<P>,
    index: ValidatorIndex,
) -> Result<()> {
    let validator = state.validators_mut().partial_validator_mut(index)?;

    validator.withdrawal_credentials[..COMPOUNDING_WITHDRAWAL_PREFIX.len()]
        .copy_from_slice(COMPOUNDING_WITHDRAWAL_PREFIX);

    queue_excess_active_balance(state, index)?;

    Ok(())
}

pub fn queue_excess_active_balance<P: Preset>(
    state: &mut impl PostElectraBeaconState<P>,
    index: ValidatorIndex,
) -> Result<()> {
    let balance = *state.balances().get(index)?;

    if balance > P::MIN_ACTIVATION_BALANCE {
        let excess_balance = balance.try_sub(P::MIN_ACTIVATION_BALANCE)?;

        *state.balances_mut().get_mut(index)? = P::MIN_ACTIVATION_BALANCE;

        let pubkey = state.validators().pubkey(index)?.to_owned();
        let withdrawal_credentials = state
            .validators()
            .partial_validator(index)?
            .withdrawal_credentials;

        // > [Modified in PQ:EIP8530]
        let signature = if state.is_post_izar() {
            SignatureBytes::zero()
        } else {
            SignatureBytes::empty()
        };

        state.pending_deposits_mut().push(PendingDeposit {
            pubkey,
            withdrawal_credentials,
            amount: excess_balance,
            signature,
            slot: GENESIS_SLOT,
        })?;
    }

    Ok(())
}

pub fn compute_exit_epoch_and_update_churn<P: Preset>(
    config: &Config,
    state: &mut impl PostElectraBeaconState<P>,
    exit_balance: Gwei,
) -> Result<Epoch> {
    let mut earliest_exit_epoch = state
        .earliest_exit_epoch()
        .max(compute_activation_exit_epoch::<P>(get_current_epoch(
            state,
        ))?);

    let per_epoch_churn = if state.is_post_gloas() {
        get_exit_churn_limit(config, state)
    } else {
        get_activation_exit_churn_limit(config, state)
    };

    // > New epoch for exits.
    let mut exit_balance_to_consume = if state.earliest_exit_epoch() < earliest_exit_epoch {
        per_epoch_churn
    } else {
        state.exit_balance_to_consume()
    };

    // > Exit doesn't fit in the current earliest epoch.
    if exit_balance > exit_balance_to_consume {
        let balance_to_process = exit_balance.try_sub(exit_balance_to_consume)?;
        let additional_epochs = balance_to_process
            .try_sub(1)?
            .try_div(per_epoch_churn)?
            .try_add(1)?;

        earliest_exit_epoch = earliest_exit_epoch.try_add(additional_epochs)?;
        exit_balance_to_consume =
            exit_balance_to_consume.try_add(additional_epochs.try_mul(per_epoch_churn)?)?;
    }

    // > Consume the balance and update state variables.
    *state.exit_balance_to_consume_mut() = exit_balance_to_consume.try_sub(exit_balance)?;
    *state.earliest_exit_epoch_mut() = earliest_exit_epoch;

    Ok(state.earliest_exit_epoch())
}

pub fn compute_consolidation_epoch_and_update_churn<P: Preset>(
    config: &Config,
    state: &mut impl PostElectraBeaconState<P>,
    consolidation_balance: Gwei,
) -> Result<Epoch> {
    let mut earliest_consolidation_epoch = core::cmp::max(
        state.earliest_consolidation_epoch(),
        compute_activation_exit_epoch::<P>(get_current_epoch(state))?,
    );

    let per_epoch_consolidation_churn = get_consolidation_churn_limit(config, state)?;

    // > New epoch for consolidations.

    let mut consolidation_balance_to_consume =
        if state.earliest_consolidation_epoch() < earliest_consolidation_epoch {
            per_epoch_consolidation_churn
        } else {
            state.consolidation_balance_to_consume()
        };

    // > Consolidation doesn't fit in the current earliest epoch.

    if consolidation_balance > consolidation_balance_to_consume {
        let balance_to_process = consolidation_balance.try_sub(consolidation_balance_to_consume)?;
        let additional_epochs = balance_to_process
            .try_sub(1)?
            .try_div(per_epoch_consolidation_churn)?
            .try_add(1)?;

        earliest_consolidation_epoch = earliest_consolidation_epoch.try_add(additional_epochs)?;

        consolidation_balance_to_consume = consolidation_balance_to_consume
            .try_add(additional_epochs.try_mul(per_epoch_consolidation_churn)?)?;
    }

    // > Consume the balance and update state variables.

    *state.consolidation_balance_to_consume_mut() =
        consolidation_balance_to_consume.try_sub(consolidation_balance)?;
    *state.earliest_consolidation_epoch_mut() = earliest_consolidation_epoch;

    Ok(state.earliest_consolidation_epoch())
}

/// [`initiate_validator_consolidation`](https://github.com/ethereum/consensus-specs/blob/v1.7.0-beta.5/specs/electra/beacon-chain.md#new-initiate_validator_consolidation)
///
/// > Initiate the consolidation of the validator with index ``source_index`` into
/// > the validator with index ``target_index``.
pub fn initiate_validator_consolidation<P: Preset>(
    config: &Config,
    state: &mut impl PostElectraBeaconState<P>,
    source_index: ValidatorIndex,
    target_index: ValidatorIndex,
) -> Result<()> {
    let source_effective_balance = state.validators().effective_balance(source_index)?;
    let exit_epoch =
        compute_consolidation_epoch_and_update_churn(config, state, source_effective_balance)?;

    let source_validator = state.validators_mut().partial_validator_mut(source_index)?;

    source_validator.exit_epoch = exit_epoch;
    source_validator.withdrawable_epoch =
        exit_epoch.try_add(config.min_validator_withdrawability_delay)?;

    state
        .pending_consolidations_mut()
        .push(PendingConsolidation {
            source_index,
            target_index,
        })?;

    // > [New in Heze:EIP8483]
    heze::remove_validator_pq_registration_if_post_heze(state, source_index)
}

#[cfg(test)]
mod tests {
    use types::{
        phase0::{beacon_state::BeaconState as Phase0BeaconState, containers::Validator},
        preset::Minimal,
        traits::SszValidatorList as _,
    };

    use super::*;

    #[test]
    fn test_validator_exit_init() -> Result<()> {
        let config = Config::minimal();

        let validator_1 = Validator {
            effective_balance: 24,
            activation_eligibility_epoch: 2,
            activation_epoch: 3,
            exit_epoch: 4,
            withdrawable_epoch: FAR_FUTURE_EPOCH,
            ..Validator::default()
        };

        let validator_2 = Validator {
            effective_balance: 24,
            activation_eligibility_epoch: 2,
            activation_epoch: 3,
            exit_epoch: FAR_FUTURE_EPOCH,
            withdrawable_epoch: FAR_FUTURE_EPOCH,
            ..Validator::default()
        };

        let mut state = Phase0BeaconState::<Minimal> {
            validators: [validator_1, validator_2].try_into()?,
            ..Phase0BeaconState::default()
        };

        // `exit_epoch` is already set and should remain the same.
        initiate_validator_exit(&config, &mut state, 0)?;

        // `exit_epoch` is `FAR_FUTURE_EPOCH` and should be set to the lowest possible value.
        initiate_validator_exit(&config, &mut state, 1)?;

        assert_eq!(state.validators.partial_validator(0)?.exit_epoch, 4);
        assert_eq!(state.validators.partial_validator(1)?.exit_epoch, 5);

        Ok(())
    }

    #[test]
    fn test_increase_balance() -> Result<()> {
        let mut balance = 5;

        increase_balance(&mut balance, 10)?;

        assert_eq!(balance, 15);

        Ok(())
    }

    #[test]
    fn test_decrease_balance() {
        let mut low_balance = 5;
        let mut high_balance = 10;

        decrease_balance(&mut low_balance, 10);
        decrease_balance(&mut high_balance, 5);

        assert_eq!(low_balance, 0);
        assert_eq!(high_balance, 5);
    }
}
