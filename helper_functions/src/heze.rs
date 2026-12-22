use anyhow::Result;
use bls::PublicKeyBytes;
use ssz::SszListMut;
use types::{
    phase0::primitives::ValidatorIndex,
    preset::Preset,
    traits::{BeaconState, PostHezeBeaconState},
};

fn swap_remove<T: Clone>(list: &mut dyn SszListMut<T>, index: u64) -> Result<()> {
    let last_index = list.len_u64().saturating_sub(1);

    if index != last_index {
        *list.get_mut(index)? = list.get(last_index)?.clone();
    }

    list.retain_range(0, last_index)?;

    Ok(())
}

/// [`remove_validator_pq_registration`](https://github.com/ethereum/consensus-specs/blob/v1.7.0/specs/heze/beacon-chain.md#new-remove_validator_pq_registration)
pub fn remove_validator_pq_registration<P: Preset>(
    state: &mut dyn PostHezeBeaconState<P>,
    validator_index: ValidatorIndex,
) -> Result<()> {
    let registrations = state.validator_pq_registrations_mut();

    let position = (0..)
        .zip(&*registrations)
        .find_map(|(position, registration)| {
            (registration.validator_index == validator_index).then_some(position)
        });

    if let Some(position) = position {
        swap_remove(registrations, position)?;
    }

    Ok(())
}

/// [`remove_builder_pq_registration`](https://github.com/ethereum/consensus-specs/blob/v1.7.0/specs/heze/beacon-chain.md#new-remove_builder_pq_registration)
pub fn remove_builder_pq_registration<P: Preset>(
    state: &mut dyn PostHezeBeaconState<P>,
    builder_pubkey: PublicKeyBytes,
) -> Result<()> {
    let registrations = state.builder_pq_registrations_mut();

    let position = (0..)
        .zip(&*registrations)
        .find_map(|(position, registration)| {
            (registration.builder_pubkey == builder_pubkey).then_some(position)
        });

    if let Some(position) = position {
        swap_remove(registrations, position)?;
    }

    Ok(())
}

/// The exit and consolidation mutators call this. It does nothing before Heze.
pub fn remove_validator_pq_registration_if_post_heze<P: Preset>(
    state: &mut impl BeaconState<P>,
    validator_index: ValidatorIndex,
) -> Result<()> {
    if let Some(state) = state.post_heze_mut() {
        remove_validator_pq_registration(state, validator_index)?;
    }

    Ok(())
}
