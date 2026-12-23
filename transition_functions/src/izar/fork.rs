//! The upgrade from Heze to Izar (`specs/izar/fork.md`).

use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
};

use anyhow::Result;
use arithmetic::U64Ext as _;
use bls::PublicKeyBytes;
use helper_functions::{
    accessors::{
        get_builder_payment_quorum_threshold, get_current_epoch, get_pending_balance_to_withdraw,
    },
    fork::initialize_proposer_lookahead,
    izar::{
        compute_legacy_vrf_root, compute_legacy_xmss_pubkey, initialize_attesting_sets,
        initialize_ptc_window, is_legacy_pubkey,
    },
    misc::{compute_start_slot_at_epoch, get_max_effective_balance},
    mutators::{decrease_balance, increase_balance},
    predicates::has_execution_withdrawal_credential,
};
use ssz::{
    PersistentList, PersistentProgressiveList, PersistentVector, SszList as _, SszListMut as _,
};
use try_from_iterator::TryFromIterator as _;
use typenum::Unsigned as _;
use types::{
    Builders,
    cache::Cache,
    config::Config,
    electra::containers::PendingDeposit,
    gloas::containers::{Builder, BuilderPendingPayment},
    heze::{beacon_state::BeaconState as HezeBeaconState, containers::ValidatorPqRegistration},
    izar::{
        beacon_state::{BeaconState, PtcIzar, PtcWindowIzar},
        builder_list::IzarBuilders,
        containers::Validator,
        primitives::VrfRoot,
        validator_list::{IzarValidatorList, padded_pubkey},
    },
    nonstandard::PartialValidator,
    phase0::{
        consts::FAR_FUTURE_EPOCH,
        containers::{Eth1Data, Fork},
        primitives::{ExecutionAddress, Gwei, ValidatorIndex},
    },
    preset::Preset,
    traits::SszValidatorList as _,
};
use xmss::XmssPublicKey;

use crate::electra;

/// [`upgrade_to_izar`](https://github.com/ethereum/consensus-specs/blob/v1.7.2/specs/izar/fork.md#upgrading-the-state)
pub fn upgrade_to_izar<P: Preset>(
    config: &Config,
    pre: &HezeBeaconState<P>,
) -> Result<BeaconState<P>> {
    let epoch = get_current_epoch(pre);
    let validators = upgrade_validators_to_izar(pre)?;
    let builders = upgrade_builders_to_izar(pre)?;

    let mut post = BeaconState {
        genesis_time: pre.genesis_time,
        genesis_validators_root: pre.genesis_validators_root,
        slot: pre.slot,
        fork: Fork {
            previous_version: pre.fork.current_version,
            current_version: config.izar_fork_version,
            epoch,
        },
        latest_block_header: pre.latest_block_header,
        block_roots: pre.block_roots.clone(),
        state_roots: pre.state_roots.clone(),
        historical_roots: pre.historical_roots.clone(),
        validators,
        balances: pre.balances.clone(),
        randao_mixes: pre.randao_mixes.clone(),
        slashings: pre.slashings.clone(),
        previous_epoch_participation: pre.previous_epoch_participation.clone(),
        current_epoch_participation: pre.current_epoch_participation.clone(),
        justification_bits: pre.justification_bits,
        previous_justified_checkpoint: pre.previous_justified_checkpoint,
        current_justified_checkpoint: pre.current_justified_checkpoint,
        finalized_checkpoint: pre.finalized_checkpoint,
        inactivity_scores: pre.inactivity_scores.clone(),
        latest_block_hash: pre.latest_block_hash,
        next_withdrawal_index: pre.next_withdrawal_index,
        next_withdrawal_validator_index: pre.next_withdrawal_validator_index,
        historical_summaries: pre.historical_summaries.clone(),
        deposit_balance_to_consume: pre.deposit_balance_to_consume,
        exit_balance_to_consume: pre.exit_balance_to_consume,
        earliest_exit_epoch: pre.earliest_exit_epoch,
        consolidation_balance_to_consume: pre.consolidation_balance_to_consume,
        earliest_consolidation_epoch: pre.earliest_consolidation_epoch,
        pending_deposits: PersistentProgressiveList::default(),
        pending_partial_withdrawals: PersistentProgressiveList::default(),
        pending_consolidations: PersistentProgressiveList::default(),
        proposer_lookahead: PersistentVector::default(),
        builders,
        next_withdrawal_builder_index: pre.next_withdrawal_builder_index,
        execution_payload_availability: pre.execution_payload_availability,
        builder_pending_payments: PersistentVector::default(),
        builder_pending_withdrawals: PersistentProgressiveList::default(),
        latest_execution_payload_bid: pre.latest_execution_payload_bid.clone(),
        payload_expected_withdrawals: pre.payload_expected_withdrawals.clone(),
        ptc_window: PtcWindowIzar::<P>::default(),
        attesting_sets: Arc::default(),
        core_entry_balance: 0,
        eth1_data: Eth1Data::default(),
        eth1_data_votes: PersistentList::default(),
        eth1_deposit_index: 0,
        deposit_requests_start_index: 0,
        current_sync_committee: Arc::default(),
        next_sync_committee: Arc::default(),
        cache: Cache::default(),
    };

    // `is_legacy_validator` for every index. Validators keep their legacy keys only if they did
    // not register.
    let legacy = (0..pre.validators.len_u64())
        .map(|index| {
            let legacy_pubkey = compute_legacy_xmss_pubkey(pre.validators.pubkey(index)?);
            Ok(post.validators.get_izar(index)?.pubkey == legacy_pubkey)
        })
        .collect::<Result<Vec<_>>>()?;

    process_consolidations(pre, &mut post, &legacy)?;
    process_legacy_deposits(pre, &mut post)?;
    process_legacy_partial_withdrawals(pre, &mut post, &legacy)?;
    initiate_legacy_validator_exits(config, pre, &mut post, &legacy)?;
    electra::process_effective_balance_updates(&mut post)?;
    process_builder_payments(pre, &mut post)?;
    initialize_attesting_sets(config, &mut post)?;

    // > Recompute the proposer lookahead
    post.proposer_lookahead = initialize_proposer_lookahead(config, &post)?;

    // > Truncate the PTCs of the previous epoch
    // > Recompute the PTCs of the current and lookahead epochs
    let previous_epoch_ptcs = (&pre.ptc_window)
        .into_iter()
        .take(P::SlotsPerEpoch::USIZE)
        .map(|ptc| PtcIzar::<P>::try_from_iter(ptc.iter().copied().take(P::PtcSizeIzar::USIZE)))
        .collect::<Result<Vec<_>, _>>()?;

    let window = initialize_ptc_window(&post)?;
    let ptcs = window.into_iter().skip(P::SlotsPerEpoch::USIZE).cloned();

    post.ptc_window =
        PtcWindowIzar::<P>::try_from_iter(previous_epoch_ptcs.into_iter().chain(ptcs))?;

    Ok(post)
}

/// [`upgrade_validators_to_izar`](https://github.com/ethereum/consensus-specs/blob/v1.7.2/specs/izar/fork.md#new-upgrade_validators_to_izar)
fn upgrade_validators_to_izar<P: Preset>(pre: &HezeBeaconState<P>) -> Result<IzarValidatorList> {
    let mut validators = pre
        .validators
        .into_iter()
        .map(|validator| {
            let partial = PartialValidator::from(&validator);

            let execution_address = if has_execution_withdrawal_credential(&partial, false) {
                ExecutionAddress::from_slice(&validator.withdrawal_credentials[12..])
            } else {
                ExecutionAddress::zero()
            };

            Validator {
                version: 0,
                pubkey: compute_legacy_xmss_pubkey(&validator.pubkey),
                vrf_root: compute_legacy_vrf_root(&validator.pubkey),
                execution_address,
                max_effective_balance: get_max_effective_balance::<P>(&partial, false),
                effective_balance: validator.effective_balance,
                slashed: validator.slashed,
                activation_eligibility_epoch: validator.activation_eligibility_epoch,
                activation_epoch: validator.activation_epoch,
                exit_epoch: validator.exit_epoch,
                withdrawable_epoch: validator.withdrawable_epoch,
            }
        })
        .collect::<Vec<_>>();

    let finalized_slot = compute_start_slot_at_epoch::<P>(pre.finalized_checkpoint.epoch);

    for registration in &pre.validator_pq_registrations {
        if registration.slot > finalized_slot
            || registration.validator_index != registration.target_index
        {
            continue;
        }

        let sweep_threshold = get_upgrade_sweep_threshold(pre, registration)?;
        let (pubkey, vrf_root) = registration.pq_data.as_bytes().split_at(40);
        let validator = validators
            .get_mut(usize::try_from(registration.validator_index)?)
            .ok_or_else(|| anyhow::anyhow!("PQ registration of an unknown validator"))?;

        validator.pubkey = XmssPublicKey::from_array(pubkey.try_into()?);
        validator.vrf_root = VrfRoot::from_array(vrf_root.try_into()?);
        validator.max_effective_balance = sweep_threshold;
    }

    Ok(validators.into_iter().collect())
}

/// [`get_upgrade_sweep_threshold`](https://github.com/ethereum/consensus-specs/blob/v1.7.2/specs/izar/fork.md#new-get_upgrade_sweep_threshold)
fn get_upgrade_sweep_threshold<P: Preset>(
    pre: &HezeBeaconState<P>,
    registration: &ValidatorPqRegistration,
) -> Result<Gwei> {
    let validator = pre
        .validators
        .partial_validator(registration.validator_index)?;
    let effective_balance = pre
        .validators
        .effective_balance(registration.validator_index)?;

    let mut sweep_threshold =
        Gwei::from(registration.sweep_threshold).try_mul(P::EFFECTIVE_BALANCE_INCREMENT.get())?;

    if !(P::MIN_ACTIVATION_BALANCE..=P::MAX_EFFECTIVE_BALANCE_IZAR).contains(&sweep_threshold) {
        sweep_threshold = get_max_effective_balance::<P>(validator, false);
    }

    Ok(sweep_threshold.max(effective_balance))
}

/// [`upgrade_builders_to_izar`](https://github.com/ethereum/consensus-specs/blob/v1.7.2/specs/izar/fork.md#new-upgrade_builders_to_izar)
///
/// Builders are kept with padded public keys, as everywhere in Izar states.
fn upgrade_builders_to_izar<P: Preset>(pre: &HezeBeaconState<P>) -> Result<IzarBuilders> {
    let epoch = get_current_epoch(pre);
    let registered = get_eligible_builder_pq_registrations(pre);

    let builders = Builders::try_from_iter(pre.builders.into_iter().map(|builder| {
        let (pubkey, withdrawable_epoch) = match registered.get(&builder.pubkey) {
            Some(pq_pubkey) => (*pq_pubkey, builder.withdrawable_epoch),
            None => (
                compute_legacy_xmss_pubkey(&builder.pubkey),
                builder.withdrawable_epoch.min(epoch),
            ),
        };

        Builder {
            pubkey: padded_pubkey(pubkey),
            withdrawable_epoch,
            ..*builder
        }
    }))?;

    Ok(IzarBuilders::from(builders))
}

/// [`get_eligible_builder_pq_registrations`](https://github.com/ethereum/consensus-specs/blob/v1.7.2/specs/izar/fork.md#new-get_eligible_builder_pq_registrations)
/// as a map from the BLS public key of each builder to its XMSS public key.
fn get_eligible_builder_pq_registrations<P: Preset>(
    pre: &HezeBeaconState<P>,
) -> HashMap<PublicKeyBytes, XmssPublicKey> {
    let not_exiting_builder_pubkeys = pre
        .builders
        .into_iter()
        .filter(|builder| builder.withdrawable_epoch == FAR_FUTURE_EPOCH)
        .map(|builder| builder.pubkey)
        .collect::<HashSet<_>>();

    pre.builder_pq_registrations
        .into_iter()
        .filter(|registration| not_exiting_builder_pubkeys.contains(&registration.builder_pubkey))
        .map(|registration| {
            let pq_pubkey = XmssPublicKey::from_array(
                registration
                    .pq_data
                    .as_bytes()
                    .try_into()
                    .expect("PQ data of a builder registration is an XMSS public key"),
            );
            (registration.builder_pubkey, pq_pubkey)
        })
        .collect()
}

/// [`initiate_legacy_validator_exits`](https://github.com/ethereum/consensus-specs/blob/v1.7.2/specs/izar/fork.md#new-initiate_legacy_validator_exits)
fn initiate_legacy_validator_exits<P: Preset>(
    config: &Config,
    pre: &HezeBeaconState<P>,
    post: &mut BeaconState<P>,
    legacy: &[bool],
) -> Result<()> {
    let current_epoch = get_current_epoch(post);
    let withdrawable_epoch =
        current_epoch.try_add(config.unregistered_validator_withdrawability_delay)?;

    for (validator_index, is_legacy) in (0..).zip(legacy) {
        let pre_validator = pre.validators.partial_validator(validator_index)?;

        if !is_legacy || pre_validator.slashed || pre_validator.withdrawable_epoch < current_epoch {
            continue;
        }

        let post_validator = post.validators.partial_validator_mut(validator_index)?;

        if pre_validator.exit_epoch == FAR_FUTURE_EPOCH {
            post_validator.exit_epoch = current_epoch;
            post_validator.withdrawable_epoch = withdrawable_epoch;
        } else {
            if pre_validator.exit_epoch > current_epoch {
                post_validator.exit_epoch = current_epoch;
            }

            if pre_validator.withdrawable_epoch < withdrawable_epoch {
                post_validator.withdrawable_epoch = withdrawable_epoch;
            }
        }
    }

    Ok(())
}

/// [`process_legacy_deposits`](https://github.com/ethereum/consensus-specs/blob/v1.7.2/specs/izar/fork.md#new-process_legacy_deposits)
fn process_legacy_deposits<P: Preset>(
    pre: &HezeBeaconState<P>,
    post: &mut BeaconState<P>,
) -> Result<()> {
    let mut validator_indices = HashMap::new();

    for (validator_index, pubkey) in (0..).zip(pre.validators.pubkeys()) {
        validator_indices.entry(*pubkey).or_insert(validator_index);
    }

    let mut pending_deposits = vec![];

    for deposit in &pre.pending_deposits {
        let pubkey = if let Some(validator_index) = validator_indices.get(&deposit.pubkey) {
            padded_pubkey(post.validators.get_izar(*validator_index)?.pubkey)
        } else if is_legacy_pubkey(&deposit.pubkey) {
            deposit.pubkey
        } else {
            continue;
        };

        pending_deposits.push(PendingDeposit { pubkey, ..*deposit });
    }

    post.pending_deposits = PersistentProgressiveList::try_from_iter(pending_deposits)?;

    Ok(())
}

/// [`process_legacy_partial_withdrawals`](https://github.com/ethereum/consensus-specs/blob/v1.7.2/specs/izar/fork.md#new-process_legacy_partial_withdrawals)
fn process_legacy_partial_withdrawals<P: Preset>(
    pre: &HezeBeaconState<P>,
    post: &mut BeaconState<P>,
    legacy: &[bool],
) -> Result<()> {
    let mut pending_partial_withdrawals = vec![];

    for withdrawal in &pre.pending_partial_withdrawals {
        let is_legacy = legacy
            .get(usize::try_from(withdrawal.validator_index)?)
            .copied()
            .unwrap_or_default();

        if !is_legacy {
            pending_partial_withdrawals.push(*withdrawal);
        }
    }

    post.pending_partial_withdrawals =
        PersistentProgressiveList::try_from_iter(pending_partial_withdrawals)?;

    Ok(())
}

/// [`process_consolidations`](https://github.com/ethereum/consensus-specs/blob/v1.7.2/specs/izar/fork.md#new-process_consolidations)
fn process_consolidations<P: Preset>(
    pre: &HezeBeaconState<P>,
    post: &mut BeaconState<P>,
    legacy: &[bool],
) -> Result<()> {
    let mut consolidations = pre
        .pending_consolidations
        .into_iter()
        .map(|consolidation| (consolidation.source_index, consolidation.target_index))
        .collect::<Vec<_>>();

    let finalized_slot = compute_start_slot_at_epoch::<P>(pre.finalized_checkpoint.epoch);

    for registration in &pre.validator_pq_registrations {
        if registration.slot > finalized_slot
            || registration.validator_index == registration.target_index
            || pre
                .validators
                .partial_validator(registration.validator_index)?
                .exit_epoch
                != FAR_FUTURE_EPOCH
        {
            continue;
        }

        consolidations.push((registration.validator_index, registration.target_index));
    }

    for (source_index, target_index) in consolidations {
        if is_valid_consolidation(post, legacy, source_index, target_index)? {
            apply_consolidation(pre, post, source_index, target_index)?;
        }
    }

    Ok(())
}

/// [`is_valid_consolidation`](https://github.com/ethereum/consensus-specs/blob/v1.7.2/specs/izar/fork.md#new-is_valid_consolidation)
fn is_valid_consolidation<P: Preset>(
    post: &BeaconState<P>,
    legacy: &[bool],
    source_index: ValidatorIndex,
    target_index: ValidatorIndex,
) -> Result<bool> {
    let source_validator = post.validators.partial_validator(source_index)?;
    let target_validator = post.validators.partial_validator(target_index)?;

    Ok(source_validator.activation_epoch <= get_current_epoch(post)
        && !source_validator.slashed
        && target_validator.exit_epoch == FAR_FUTURE_EPOCH
        && !legacy
            .get(usize::try_from(target_index)?)
            .copied()
            .unwrap_or_default())
}

/// [`apply_consolidation`](https://github.com/ethereum/consensus-specs/blob/v1.7.2/specs/izar/fork.md#new-apply_consolidation)
fn apply_consolidation<P: Preset>(
    pre: &HezeBeaconState<P>,
    post: &mut BeaconState<P>,
    source_index: ValidatorIndex,
    target_index: ValidatorIndex,
) -> Result<()> {
    let target_max_effective_balance = post
        .validators
        .get_izar(target_index)?
        .max_effective_balance;
    let target_balance = *post.balances.get(target_index)?;
    let target_capacity = target_max_effective_balance.saturating_sub(target_balance);
    let locked_balance = get_pending_balance_to_withdraw(pre, source_index);
    let unlocked_balance = post
        .balances
        .get(source_index)?
        .saturating_sub(locked_balance);
    let amount = target_capacity.min(unlocked_balance);

    decrease_balance(post.balances.get_mut(source_index)?, amount);
    increase_balance(post.balances.get_mut(target_index)?, amount)
}

/// [`process_builder_payments`](https://github.com/ethereum/consensus-specs/blob/v1.7.2/specs/izar/fork.md#new-process_builder_payments)
///
/// Also [`compute_builder_pending_payments`] and [`compute_builder_pending_withdrawals`].
///
/// [`compute_builder_pending_payments`]: https://github.com/ethereum/consensus-specs/blob/v1.7.2/specs/izar/fork.md#new-compute_builder_pending_payments
/// [`compute_builder_pending_withdrawals`]: https://github.com/ethereum/consensus-specs/blob/v1.7.2/specs/izar/fork.md#new-compute_builder_pending_withdrawals
fn process_builder_payments<P: Preset>(
    pre: &HezeBeaconState<P>,
    post: &mut BeaconState<P>,
) -> Result<()> {
    let registered = get_eligible_builder_pq_registrations(pre);
    let quorum = get_builder_payment_quorum_threshold(pre)?;
    let mut payments = vec![];
    let mut withdrawals = pre
        .builder_pending_withdrawals
        .into_iter()
        .copied()
        .collect::<Vec<_>>();

    for payment in &pre.builder_pending_payments {
        if payment.withdrawal.amount == 0 {
            payments.push(*payment);
            continue;
        }

        let builder = pre.builders.get(payment.withdrawal.builder_index)?;

        if registered.contains_key(&builder.pubkey) {
            payments.push(*payment);
        } else {
            payments.push(BuilderPendingPayment::default());

            if payment.weight >= quorum {
                withdrawals.push(payment.withdrawal);
            }
        }
    }

    post.builder_pending_payments = PersistentVector::try_from_iter(payments)?;
    post.builder_pending_withdrawals = PersistentProgressiveList::try_from_iter(withdrawals)?;

    Ok(())
}
