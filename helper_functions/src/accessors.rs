use core::{fmt::Debug, num::NonZeroU64, ops::Div as _};
use std::{collections::HashSet, sync::Arc};

use anyhow::{Result, anyhow, bail, ensure};
use arithmetic::{NonZeroExt as _, U64Ext as _, UsizeExt as _};
use bit_field::BitField as _;
use bls::{AggregatePublicKey, PublicKeyBytes, traits::AggregatePublicKey as _};
use generic_array::ArrayLength;
use itertools::{Either, EitherOrBoth, Itertools as _};
use nonzero_ext::nonzero;
use num_integer::Roots as _;
use pubkey_cache::PubkeyCache;
use rc_box::ArcBox;
use ssz::{ContiguousList, ContiguousVector, FitsInU64, Hc, SszHash as _, SszList as _};
use std_ext::CopyExt as _;
use tap::{Pipe as _, TryConv as _};
use try_from_iterator::TryFromIterator as _;
use typenum::{IsGreaterOrEqual, Sub1, True, Unsigned as _};
use types::{
    Ptc, RandaoMixes,
    altair::{
        consts::{
            DOMAIN_SYNC_COMMITTEE, TIMELY_HEAD_FLAG_INDEX, TIMELY_SOURCE_FLAG_INDEX,
            TIMELY_TARGET_FLAG_INDEX,
        },
        containers::SyncCommittee,
        primitives::{ParticipationFlags, SubcommitteeIndex},
    },
    cache::{IndexSlice, PackedIndices},
    config::Config,
    gloas::{
        consts::{
            BUILDER_PAYMENT_THRESHOLD_DENOMINATOR, BUILDER_PAYMENT_THRESHOLD_NUMERATOR,
            DOMAIN_PTC_ATTESTER,
        },
        containers::{IndexedPayloadAttestation, PayloadAttestation, ProposerPreferences},
        primitives::BuilderIndex,
    },
    nonstandard::{
        AttestationEpoch, ForkInfo, PartialValidator, PartialValidatorList, Participation, Phase,
        RelativeEpoch,
    },
    phase0::{
        consts::{DOMAIN_BEACON_ATTESTER, DOMAIN_BEACON_PROPOSER, ETH_TO_GWEI},
        containers::AttestationData,
        primitives::{
            CommitteeIndex, DomainType, Epoch, Gwei, H128, H256, Slot, SubnetId, ValidatorIndex,
        },
    },
    preset::{Preset, SlotsPerHistoricalRoot, SyncSubcommitteeSize},
    traits::{
        Attestation, AttesterSlashing, BeaconState, IndexedAttestation as _, PostAltairBeaconState,
        PostElectraBeaconState, PostFuluBeaconState, PostGloasBeaconState,
    },
};

use crate::{error::Error, izar, misc, par_utils, predicates};

#[cfg(feature = "metrics")]
use prometheus_metrics::METRICS;

#[must_use]
pub fn get_previous_epoch<P: Preset>(state: &impl BeaconState<P>) -> Epoch {
    misc::previous_epoch(get_current_epoch(state))
}

#[must_use]
pub fn get_current_epoch<P: Preset>(state: &(impl BeaconState<P> + ?Sized)) -> Epoch {
    misc::compute_epoch_at_slot::<P>(state.slot())
}

pub fn get_next_epoch<P: Preset>(state: &(impl BeaconState<P> + ?Sized)) -> Result<Epoch> {
    get_current_epoch(state).try_add(1).map_err(Into::into)
}

pub fn absolute_epoch<P: Preset>(
    state: &impl BeaconState<P>,
    relative_epoch: RelativeEpoch,
) -> Result<Epoch> {
    match relative_epoch {
        RelativeEpoch::Previous => Ok(get_previous_epoch(state)),
        RelativeEpoch::Current => Ok(get_current_epoch(state)),
        RelativeEpoch::Next => get_next_epoch(state),
    }
}

pub fn attestation_epoch<P: Preset>(
    state: &impl BeaconState<P>,
    epoch: Epoch,
) -> Result<AttestationEpoch> {
    match get_current_epoch(state).checked_sub(epoch) {
        None => bail!(Error::EpochInTheFuture),
        Some(0) => Ok(AttestationEpoch::Current),
        Some(1) => Ok(AttestationEpoch::Previous),
        Some(_) => bail!(Error::EpochBeforePrevious),
    }
}

pub fn relative_epoch<P: Preset>(
    state: &impl BeaconState<P>,
    epoch: Epoch,
) -> Result<RelativeEpoch> {
    compute_relative_epoch(get_current_epoch(state), epoch)
}

pub fn compute_relative_epoch(current_epoch: Epoch, epoch: Epoch) -> Result<RelativeEpoch> {
    match current_epoch.try_add(1)?.checked_sub(epoch) {
        None => bail!(Error::EpochAfterNext),
        Some(0) => Ok(RelativeEpoch::Next),
        Some(1) => Ok(RelativeEpoch::Current),
        Some(2) => Ok(RelativeEpoch::Previous),
        Some(_) => bail!(Error::EpochBeforePrevious),
    }
}

/// <https://github.com/ethereum/consensus-specs/blob/f7da1a38347155589f5e0403ad3290ffb77f4da6/specs/phase0/beacon-chain.md#helpers>
pub fn get_finality_delay<P: Preset>(state: &impl BeaconState<P>) -> Result<u64> {
    get_previous_epoch(state)
        .try_sub(state.finalized_checkpoint().epoch)
        .map_err(Into::into)
}

pub fn get_block_root<P: Preset>(
    state: &impl BeaconState<P>,
    attestation_epoch: AttestationEpoch,
) -> Result<H256> {
    // Cause a compilation error if a new variant is added to `AttestationEpoch`.
    // Block roots are not available for epochs in the future or distant past.
    match attestation_epoch {
        AttestationEpoch::Previous | AttestationEpoch::Current => {}
    }

    let epoch = absolute_epoch(state, attestation_epoch.into())?;
    let slot = misc::compute_start_slot_at_epoch::<P>(epoch);
    get_block_root_at_slot(state, slot)
}

pub fn get_block_root_at_slot<P: Preset>(state: &impl BeaconState<P>, slot: Slot) -> Result<H256> {
    ensure!(slot < state.slot(), Error::SlotOutOfRange);

    ensure!(
        state.slot() <= slot.try_add(SlotsPerHistoricalRoot::<P>::U64)?,
        Error::SlotOutOfRange,
    );

    Ok(state.block_roots().mod_index(slot).copy())
}

pub fn get_state_root_at_slot<P: Preset>(state: &impl BeaconState<P>, slot: Slot) -> Result<H256> {
    ensure!(slot < state.slot(), Error::SlotOutOfRange);

    ensure!(
        state.slot() <= slot.try_add(SlotsPerHistoricalRoot::<P>::U64)?,
        Error::SlotOutOfRange,
    );

    Ok(state.state_roots().mod_index(slot).copy())
}

/// <https://github.com/ethereum/consensus-specs/blob/2ef55744df782eb153fc0a3b1c7875b8c2e11730/specs/phase0/validator.md#ffg-vote>
///
/// This returns the root of the block that started the epoch (i.e., the block satisfying `slot` =
/// `epoch` × `SlotsPerEpoch`), or, if there was no block in that slot, the root of the last block
/// preceding it.
#[must_use]
pub fn epoch_boundary_block_root<P: Preset>(
    head_state: &impl BeaconState<P>,
    head_block_root: H256,
) -> H256
where
    SlotsPerHistoricalRoot<P>: IsGreaterOrEqual<Sub1<P::SlotsPerEpoch>, Output = True>,
{
    let epoch = get_current_epoch(head_state);
    let start_slot = misc::compute_start_slot_at_epoch::<P>(epoch);

    if start_slot == head_state.slot() {
        head_block_root
    } else {
        get_block_root_at_slot(head_state, start_slot).expect(
            "the check above combined with the bound on \
             P::SlotsPerHistoricalRoot ensures that the slot is in range",
        )
    }
}

#[must_use]
pub fn latest_block_root<P: Preset>(state: &(impl BeaconState<P> + ?Sized)) -> H256 {
    let mut header = state.latest_block_header();

    if header.state_root.is_zero() {
        header.state_root = state.hash_tree_root();
    }

    header.hash_tree_root()
}

#[must_use]
pub fn get_randao_mix<P: Preset>(state: &(impl BeaconState<P> + ?Sized), epoch: Epoch) -> H256 {
    *state.randao_mixes().mod_index(epoch)
}

pub fn public_key<P: Preset>(
    state: &(impl BeaconState<P> + ?Sized),
    validator_index: ValidatorIndex,
) -> Result<&PublicKeyBytes> {
    Ok(state.validators().pubkey(validator_index)?)
}

#[must_use]
pub fn index_of_public_key<P: Preset>(
    state: &(impl BeaconState<P> + ?Sized),
    public_key: &PublicKeyBytes,
) -> Option<ValidatorIndex> {
    state.validators().pubkeys().index_of(public_key)
}

pub fn get_active_validator_indices<P: Preset>(
    state: &impl BeaconState<P>,
    relative_epoch: RelativeEpoch,
) -> Result<impl Iterator<Item = ValidatorIndex> + '_> {
    let epoch = absolute_epoch(state, relative_epoch)?;
    get_active_validator_indices_by_epoch(state, epoch)
}

fn get_active_validator_indices_by_epoch<P: Preset>(
    state: &(impl BeaconState<P> + ?Sized),
    epoch: Epoch,
) -> Result<impl Iterator<Item = ValidatorIndex> + '_> {
    // > [Modified in PQ:EIP8558] Return the attesting set (core and orbit) of ``epoch``
    if state.is_post_izar() {
        let attesting_set = izar::get_attesting_set(state, epoch)?;

        let mut indices = izar::attesting_set_indices(attesting_set).collect_vec();

        indices.sort_unstable();

        return Ok(Either::Right(indices.into_iter()));
    }

    Ok(Either::Left(
        get_filtered_active_validator_indices_by_epoch(
            state.validators().partial_validators(),
            epoch,
            |_| true,
        ),
    ))
}

fn get_filtered_active_validator_indices_by_epoch<'a>(
    partial_validators: impl Iterator<Item = &'a PartialValidator> + 'a,
    epoch: Epoch,
    filter: impl Fn(&PartialValidator) -> bool + 'a,
) -> impl Iterator<Item = ValidatorIndex> + 'a {
    (0..)
        .zip(partial_validators)
        .filter(move |&(_, validator)| predicates::is_active_validator(validator, epoch))
        .filter(move |(_, validator)| filter(validator))
        .map(|(index, _)| index)
}

// Only proposer selection needs the list of validators to be in order. Removing this function in
// favor of `get_active_validator_indices` would save some memory at the cost of having to traverse
// `BeaconState.validators` every time the proposer is computed.
pub fn active_validator_indices_ordered<P: Preset>(
    state: &impl BeaconState<P>,
    relative_epoch: RelativeEpoch,
) -> Result<&PackedIndices> {
    get_or_init_active_validator_indices_ordered(state, relative_epoch, true)
}

pub fn get_or_init_active_validator_indices_ordered<P: Preset>(
    state: &impl BeaconState<P>,
    relative_epoch: RelativeEpoch,
    report_cache_miss: bool,
) -> Result<&PackedIndices> {
    state.cache().active_validator_indices_ordered[relative_epoch].get_or_try_init(|| {
        if report_cache_miss {
            #[cfg(feature = "metrics")]
            if let Some(metrics) = METRICS.get() {
                metrics.active_validator_indices_ordered_init_count.inc();
            }
        }

        // Possible optimization: cache the number of active validators and index of the last one.
        // That would make it possible to avoid temporary allocations.
        // The cached values would have to be kept up to date as the validator registry changes.
        let mut indices = Vec::with_capacity(state.validators().len_usize());

        indices.extend(get_active_validator_indices(state, relative_epoch)?);

        Ok(pack_indices(indices, state.validators().len_usize()))
    })
}

#[must_use]
pub fn pack_indices(
    indices: impl IntoIterator<Item = ValidatorIndex>,
    validator_count: usize,
) -> PackedIndices {
    fn pack<T>(indices: impl IntoIterator<Item = ValidatorIndex>) -> Arc<[T]>
    where
        ValidatorIndex: TryInto<T, Error: Debug>,
    {
        // This relies on `std::vec::IntoIter` implementing `TrustedLen`.
        // See the documentation for the `FromIterator` impl for `Arc`.
        //
        // `try_into` combined with `expect` appears to be just as fast as casting.
        indices
            .into_iter()
            .map(|validator_index| {
                validator_index
                    .try_into()
                    .expect("the match below ensures that validator_index fits in T")
            })
            .collect()
    }

    let last_index = ValidatorIndex::try_from(validator_count.saturating_sub(1))
        .expect("the validator count fits in ValidatorIndex");

    match last_index {
        0..0x100 => PackedIndices::U8(pack(indices)),
        0x100..0x1_0000 => PackedIndices::U16(pack(indices)),
        0x1_0000..0x1_0000_0000 => PackedIndices::U32(pack(indices)),
        0x1_0000_0000..=u64::MAX => PackedIndices::U64(pack(indices)),
    }
}

pub fn active_validator_indices_shuffled<P: Preset>(
    state: &impl BeaconState<P>,
    relative_epoch: RelativeEpoch,
) -> Result<&PackedIndices>
where
    P::ValidatorRegistryLimit: FitsInU64,
{
    get_or_init_active_validator_indices_shuffled(state, relative_epoch, true)
}

pub fn get_or_init_active_validator_indices_shuffled<P: Preset>(
    state: &impl BeaconState<P>,
    relative_epoch: RelativeEpoch,
    report_cache_miss: bool,
) -> Result<&PackedIndices>
where
    P::ValidatorRegistryLimit: FitsInU64,
{
    state.cache().active_validator_indices_shuffled[relative_epoch].get_or_try_init(|| {
        if report_cache_miss {
            #[cfg(feature = "metrics")]
            if let Some(metrics) = METRICS.get() {
                metrics.active_validator_indices_shuffled_init_count.inc();
            }
        }

        let seed = get_seed(state, relative_epoch, DOMAIN_BEACON_ATTESTER)?;

        let ordered =
            get_or_init_active_validator_indices_ordered(state, relative_epoch, report_cache_miss)?;

        Ok(shuffle_indices::<P>(ordered, seed))
    })
}

#[must_use]
pub fn shuffle_indices<P: Preset>(ordered: &PackedIndices, seed: H256) -> PackedIndices
where
    P::ValidatorRegistryLimit: FitsInU64,
{
    fn shuffle<P: Preset, T: Copy + Send>(ordered: &[T], seed: H256) -> Arc<[T]> {
        let mut shuffled = ArcBox::from(ordered);

        shuffling::shuffle_slice::<P, _>(&mut shuffled, seed).expect(
            "the bound on P::ValidatorRegistryLimit ensures \
             that the number of active validators fits in u64",
        );

        shuffled.into()
    }

    match ordered {
        PackedIndices::U8(ordered) => PackedIndices::U8(shuffle::<P, _>(ordered, seed)),
        PackedIndices::U16(ordered) => PackedIndices::U16(shuffle::<P, _>(ordered, seed)),
        PackedIndices::U32(ordered) => PackedIndices::U32(shuffle::<P, _>(ordered, seed)),
        PackedIndices::U64(ordered) => PackedIndices::U64(shuffle::<P, _>(ordered, seed)),
    }
}

pub fn active_validator_count_usize<P: Preset>(
    state: &impl BeaconState<P>,
    relative_epoch: RelativeEpoch,
) -> Result<usize> {
    active_validator_indices_ordered(state, relative_epoch).map(PackedIndices::len)
}

pub fn active_validator_count_u64<P: Preset>(
    state: &impl BeaconState<P>,
    relative_epoch: RelativeEpoch,
) -> Result<u64>
where
    P::ValidatorRegistryLimit: FitsInU64,
{
    active_validator_count_usize(state, relative_epoch)?
        .try_into()
        .map_err(Into::into)
}

pub fn get_validator_churn_limit<P: Preset>(
    config: &Config,
    state: &impl BeaconState<P>,
) -> Result<u64> {
    Ok(active_validator_count_u64(state, RelativeEpoch::Current)?
        .div(config.churn_limit_quotient)
        .max(config.min_per_epoch_churn_limit))
}

pub fn get_validator_activation_churn_limit<P: Preset>(
    config: &Config,
    state: &impl BeaconState<P>,
) -> Result<u64> {
    get_validator_churn_limit(config, state)
        .map(|churn_limit| churn_limit.min(config.max_per_epoch_activation_churn_limit))
}

fn get_seed<P: Preset>(
    state: &impl BeaconState<P>,
    relative_epoch: RelativeEpoch,
    domain_type: DomainType,
) -> Result<H256> {
    let epoch = absolute_epoch(state, relative_epoch)?;
    get_seed_by_epoch(state, epoch, domain_type)
}

pub fn get_seed_by_epoch<P: Preset>(
    state: &(impl BeaconState<P> + ?Sized),
    epoch: Epoch,
    domain_type: DomainType,
) -> Result<H256> {
    compute_seed::<P>(state.randao_mixes(), epoch, domain_type)
}

fn compute_seed<P: Preset>(
    randao_mixes: &RandaoMixes<P>,
    epoch: Epoch,
    domain_type: DomainType,
) -> Result<H256> {
    let mix = compute_seed_mix::<P>(randao_mixes, epoch)?;

    Ok(compute_seed_from_mix(mix, epoch, domain_type))
}

pub fn compute_seed_mix<P: Preset>(randao_mixes: &RandaoMixes<P>, epoch: Epoch) -> Result<H256> {
    Ok(*randao_mixes.mod_index(
        epoch
            .try_add(P::EpochsPerHistoricalVector::U64)?
            .try_sub(P::MinSeedLookahead::U64)?
            .try_sub(1)?,
    ))
}

#[must_use]
pub fn compute_seed_from_mix(mix: H256, epoch: Epoch, domain_type: DomainType) -> H256 {
    hashing::hash_32_64_256(domain_type.to_fixed_bytes(), epoch, mix)
}

pub fn get_subnet_for_attestation<P: Preset>(
    config: &Config,
    state: &impl BeaconState<P>,
    slot: Slot,
    committee_index: CommitteeIndex,
) -> Result<SubnetId> {
    let committees_per_slot = get_committee_count_per_slot(state, RelativeEpoch::Current)?;

    misc::compute_subnet_for_attestation::<P>(config, committees_per_slot, slot, committee_index)
}

pub fn get_committee_count_per_slot<P: Preset>(
    state: &impl BeaconState<P>,
    relative_epoch: RelativeEpoch,
) -> Result<u64> {
    let active_validator_count = active_validator_count_u64(state, relative_epoch)?;

    Ok(misc::committee_count_from_active_validator_count::<P>(
        active_validator_count,
    ))
}

pub fn beacon_committee<P: Preset>(
    state: &impl BeaconState<P>,
    slot: Slot,
    committee_index: CommitteeIndex,
) -> Result<IndexSlice<'_>> {
    let epoch = misc::compute_epoch_at_slot::<P>(slot);
    let relative_epoch = relative_epoch(state, epoch)?;
    let committees_per_slot = get_committee_count_per_slot(state, relative_epoch)?;
    let indices = active_validator_indices_shuffled(state, relative_epoch)?;

    compute_beacon_committee::<P>(indices, committees_per_slot, slot, committee_index)
}

pub fn compute_shuffled_active_validator_indices<P: Preset>(
    partial_validators: &PartialValidatorList,
    randao_mixes: &RandaoMixes<P>,
    epoch: Epoch,
) -> Result<PackedIndices>
where
    P::ValidatorRegistryLimit: FitsInU64,
{
    let ordered = pack_indices(
        get_filtered_active_validator_indices_by_epoch(partial_validators.iter(), epoch, |_| true),
        partial_validators.len(),
    );
    let seed = compute_seed::<P>(randao_mixes, epoch, DOMAIN_BEACON_ATTESTER)?;

    Ok(shuffle_indices::<P>(&ordered, seed))
}

pub fn compute_beacon_proposer_indices<P: Preset>(
    config: &Config,
    active: impl Iterator<Item = bool>,
    effective_balances: &[Gwei],
    seed_mix: H256,
    epoch: Epoch,
) -> Result<Vec<ValidatorIndex>> {
    let indices = pack_indices(
        (0..)
            .zip(active)
            .filter(|(_, active)| *active)
            .map(|(index, _)| index),
        effective_balances.len(),
    );
    let seed = compute_seed_from_mix(seed_mix, epoch, DOMAIN_BEACON_PROPOSER);

    misc::slots_in_epoch::<P>(epoch)?
        .map(|slot| {
            misc::compute_proposer_index_from_balances::<P>(
                config,
                effective_balances,
                &indices,
                hashing::hash_256_64(seed, slot),
                epoch,
            )
        })
        .collect()
}

pub fn compute_beacon_committee<P: Preset>(
    indices: &PackedIndices,
    committees_per_slot: u64,
    slot: Slot,
    committee_index: CommitteeIndex,
) -> Result<IndexSlice<'_>> {
    ensure!(
        committee_index < committees_per_slot,
        Error::CommitteeIndexOutOfBounds,
    );

    let validator_count = ValidatorIndex::try_from(indices.len())?;
    let committees_in_epoch = committees_per_slot.try_mul(P::SlotsPerEpoch::U64)?;
    let slots_since_epoch_start = misc::slots_since_epoch_start::<P>(slot);
    let index_in_epoch = slots_since_epoch_start
        .try_mul(committees_per_slot)?
        .try_add(committee_index)?;

    let start = validator_count
        .try_mul(index_in_epoch)?
        .checked_div(committees_in_epoch)
        .ok_or(Error::CommitteeIndexStartInvalid)?
        .try_into()?;

    let end = validator_count
        .try_mul(index_in_epoch.try_add(1)?)?
        .checked_div(committees_in_epoch)
        .ok_or(Error::CommitteeIndexEndInvalid)?
        .try_into()?;

    Ok(indices.slice(start..end))
}

pub fn beacon_committees<P: Preset>(
    state: &impl BeaconState<P>,
    slot: Slot,
) -> Result<impl Iterator<Item = IndexSlice<'_>>> {
    let epoch = misc::compute_epoch_at_slot::<P>(slot);
    let relative_epoch = relative_epoch(state, epoch)?;
    let committees_per_slot = get_committee_count_per_slot(state, relative_epoch)?;

    Ok((0..committees_per_slot).map(move |committee_index| {
        beacon_committee(state, slot, committee_index)
            .expect("committee index was obtained from get_committee_count_per_slot")
    }))
}

pub fn get_beacon_proposer_index<P: Preset>(
    config: &Config,
    state: &impl BeaconState<P>,
) -> Result<ValidatorIndex> {
    if let Some(proposer_lookahead) = state
        .post_fulu()
        .map(PostFuluBeaconState::proposer_lookahead)
    {
        proposer_lookahead
            .get(state.slot() % P::SlotsPerEpoch::non_zero())
            .copied()
            .map_err(Into::into)
    } else {
        get_or_try_init_beacon_proposer_index(config, state, true)
    }
}

pub fn get_or_try_init_beacon_proposer_index<P: Preset>(
    config: &Config,
    state: &impl BeaconState<P>,
    report_cache_miss: bool,
) -> Result<ValidatorIndex> {
    // `accessors::relative_epoch` never fails when called with the current epoch,
    // but `misc::compute_proposer_index` fails when the state has no active validators.
    state
        .cache()
        .proposer_index
        .get_or_try_init(|| {
            if report_cache_miss {
                #[cfg(feature = "metrics")]
                if let Some(metrics) = METRICS.get() {
                    metrics.beacon_proposer_index_init_count.inc();
                }
            }

            get_beacon_proposer_index_at_slot(config, state, state.slot())
        })
        .copied()
}

pub fn get_beacon_proposer_index_at_slot<P: Preset>(
    config: &Config,
    state: &impl BeaconState<P>,
    slot: Slot,
) -> Result<ValidatorIndex> {
    let epoch = misc::compute_epoch_at_slot::<P>(slot);
    let relative_epoch = relative_epoch(state, epoch)?;

    if let Some(proposer_lookahead) = state
        .post_fulu()
        .map(PostFuluBeaconState::proposer_lookahead)
    {
        match relative_epoch {
            RelativeEpoch::Current => {
                return proposer_lookahead
                    .get(slot % P::SlotsPerEpoch::non_zero())
                    .copied()
                    .map_err(Into::into);
            }
            RelativeEpoch::Next => {
                return proposer_lookahead
                    .get(P::SlotsPerEpoch::U64.try_add(slot % P::SlotsPerEpoch::non_zero())?)
                    .copied()
                    .map_err(Into::into);
            }
            RelativeEpoch::Previous => {
                // The attesting set is not the set of proposer candidates.
                if state.is_post_izar() {
                    return get_beacon_proposer_indices(config, state, epoch)?
                        .get(usize::try_from(slot % P::SlotsPerEpoch::non_zero())?)
                        .copied()
                        .ok_or_else(|| anyhow!("proposer indices cover every slot of the epoch"));
                }
            }
        }
    }

    let indices = active_validator_indices_ordered(state, relative_epoch)?;
    let seed = get_seed(state, relative_epoch, DOMAIN_BEACON_PROPOSER)?;
    let seed = hashing::hash_256_64(seed, slot);

    misc::compute_proposer_index(config, state, indices, seed, epoch)
}

pub fn get_domain<P: Preset>(
    config: &Config,
    state: &(impl BeaconState<P> + ?Sized),
    domain_type: DomainType,
    epoch: Option<Epoch>,
) -> H256 {
    let epoch = epoch.unwrap_or_else(|| get_current_epoch(state));

    get_domain_from_fork_info(config, ForkInfo::from_state(state), domain_type, epoch)
}

/// [`get_domain`] for a fork that is already known, as it is to a validator without a state.
#[must_use]
pub fn get_domain_from_fork_info(
    config: &Config,
    fork_info: ForkInfo,
    domain_type: DomainType,
    epoch: Epoch,
) -> H256 {
    let ForkInfo {
        fork,
        genesis_validators_root,
    } = fork_info;

    let fork_version = if epoch < fork.epoch {
        fork.previous_version
    } else {
        fork.current_version
    };

    misc::compute_domain(
        config,
        domain_type,
        Some(fork_version),
        Some(genesis_validators_root),
    )
}

pub fn total_active_balance<P: Preset>(state: &impl BeaconState<P>) -> Gwei {
    get_or_init_total_active_balance(state, true)
}

pub fn get_or_init_total_active_balance<P: Preset>(
    state: &impl BeaconState<P>,
    report_cache_miss: bool,
) -> Gwei {
    state.cache().total_active_balance[RelativeEpoch::Current]
        .get_or_init(|| {
            if report_cache_miss {
                #[cfg(feature = "metrics")]
                if let Some(metrics) = METRICS.get() {
                    metrics.total_active_balance_init_count.inc();
                }
            }

            let balance = if state.is_post_izar() {
                // > [Modified in PQ:EIP8558] The attesting set of the current epoch
                izar::get_attesting_set(state, get_current_epoch(state))
                    .and_then(|attesting_set| izar::attesting_set_balance(state, attesting_set))
                    .expect("PQ states hold the attesting set of the current epoch")
            } else {
                compute_total_active_balance::<P>(
                    state.validators().partial_validators(),
                    state.validators().effective_balances(),
                    get_current_epoch(state),
                )
            };

            balance
                .try_into()
                .expect("the value is at least P::EFFECTIVE_BALANCE_INCREMENT, which is nonzero")
        })
        .get()
}

/// [`get_total_active_stake`](https://github.com/ethereum/consensus-specs/blob/eda0e51e7f/specs/_features/pq/beacon-chain.md#new-get_total_active_stake)
///
/// The stake of all active validators, including those outside the attesting set.
/// Equal to [`total_active_balance`] before PQ.
pub fn total_active_stake<P: Preset>(state: &impl BeaconState<P>) -> Gwei {
    if !state.is_post_izar() {
        return total_active_balance(state);
    }

    state
        .cache()
        .total_active_stake
        .get_or_init(|| {
            compute_total_active_balance::<P>(
                state.validators().partial_validators(),
                state.validators().effective_balances(),
                get_current_epoch(state),
            )
            .try_into()
            .expect("the value is at least P::EFFECTIVE_BALANCE_INCREMENT, which is nonzero")
        })
        .get()
}

pub fn compute_total_active_balance<'a, P: Preset>(
    partial_validators: impl Iterator<Item = &'a PartialValidator>,
    effective_balances: impl Iterator<Item = &'a Gwei>,
    epoch: Epoch,
) -> Gwei {
    partial_validators
        .zip(effective_balances)
        .filter(|&(validator, _)| predicates::is_active_validator(validator, epoch))
        .map(|(_, effective_balance)| *effective_balance)
        .sum::<Gwei>()
        .max(P::EFFECTIVE_BALANCE_INCREMENT.get())
}

fn get_next_sync_committee_indices<P: Preset>(
    state: &(impl BeaconState<P> + ?Sized),
) -> Result<ContiguousVector<ValidatorIndex, P::SyncCommitteeSize>> {
    if state.is_post_gloas() {
        get_next_sync_committee_indices_post_gloas(state)
    } else if state.is_post_electra() {
        get_next_sync_committee_indices_post_electra(state)
    } else {
        get_next_sync_committee_indices_pre_electra(state)
    }
}

fn get_next_sync_committee_indices_pre_electra<P: Preset>(
    state: &(impl BeaconState<P> + ?Sized),
) -> Result<ContiguousVector<ValidatorIndex, P::SyncCommitteeSize>> {
    let next_epoch = get_next_epoch(state)?;
    let indices = get_active_validator_indices_by_epoch(state, next_epoch)?.collect_vec();

    let total = indices
        .len()
        .try_conv::<u64>()?
        .pipe(NonZeroU64::new)
        .ok_or(Error::NoActiveValidators)?;

    let seed = get_seed_by_epoch(state, next_epoch, DOMAIN_SYNC_COMMITTEE)?;
    let max_random_byte = u64::from(u8::MAX);

    let mut result = Vec::with_capacity(P::SyncCommitteeSize::USIZE);

    for (random_byte, attempt) in (0..u64::MAX / nonzero!(H256::len_bytes() as u64))
        .flat_map(move |quotient| {
            hashing::hash_256_64(seed, quotient)
                .to_fixed_bytes()
                .into_iter()
                .map(u64::from)
        })
        .zip(0..)
    {
        let shuffled_index_of_index =
            misc::compute_shuffled_index::<P>(attempt % total, total, seed)
                .try_conv::<usize>()
                .expect(
                    "shuffled_index_of_index fits in usize because it is less than indices.len()",
                );

        let candidate_index = indices[shuffled_index_of_index];

        let effective_balance = state
            .validators()
            .effective_balance(candidate_index)
            .expect("candidate_index was produced by enumerating active validators");

        if effective_balance.try_mul(max_random_byte)?
            >= P::MAX_EFFECTIVE_BALANCE.try_mul(random_byte)?
        {
            result.push(candidate_index);

            if result.len() >= P::SyncCommitteeSize::USIZE {
                break;
            }
        }
    }

    ContiguousVector::try_from_iter(result).map_err(Into::into)
}

fn get_next_sync_committee_indices_post_electra<P: Preset>(
    state: &(impl BeaconState<P> + ?Sized),
) -> Result<ContiguousVector<ValidatorIndex, P::SyncCommitteeSize>> {
    let next_epoch = get_next_epoch(state)?;
    let indices = get_active_validator_indices_by_epoch(state, next_epoch)?.collect_vec();

    let total = indices
        .len()
        .try_conv::<u64>()?
        .pipe(NonZeroU64::new)
        .ok_or(Error::NoActiveValidators)?;

    let seed = get_seed_by_epoch(state, next_epoch, DOMAIN_SYNC_COMMITTEE)?;
    let max_random_value = u64::from(u16::MAX);

    let mut result = Vec::with_capacity(P::SyncCommitteeSize::USIZE);

    for (random_value, attempt) in (0..u64::MAX / nonzero!(H128::len_bytes() as u64))
        .flat_map(|quotient| {
            hashing::hash_256_64(seed, quotient)
                .to_fixed_bytes()
                .into_iter()
                .tuples()
                .map(|bytes: (u8, u8)| u64::from(u16::from_le_bytes(bytes.into())))
        })
        .zip(0..)
    {
        let shuffled_index_of_index =
            misc::compute_shuffled_index::<P>(attempt % total, total, seed)
                .try_conv::<usize>()
                .expect(
                    "shuffled_index_of_index fits in usize because it is less than indices.len()",
                );

        let candidate_index = indices[shuffled_index_of_index];

        let effective_balance = state
            .validators()
            .effective_balance(candidate_index)
            .expect("candidate_index was produced by enumerating active validators");

        if effective_balance.try_mul(max_random_value)?
            >= P::MAX_EFFECTIVE_BALANCE_ELECTRA.try_mul(random_value)?
        {
            result.push(candidate_index);

            if result.len() >= P::SyncCommitteeSize::USIZE {
                break;
            }
        }
    }

    ContiguousVector::try_from_iter(result).map_err(Into::into)
}

fn get_next_sync_committee_indices_post_gloas<P: Preset>(
    state: &(impl BeaconState<P> + ?Sized),
) -> Result<ContiguousVector<ValidatorIndex, P::SyncCommitteeSize>> {
    let next_epoch = get_next_epoch(state)?;
    let seed = get_seed_by_epoch(state, next_epoch, DOMAIN_SYNC_COMMITTEE)?;
    let indices = PackedIndices::U64(
        get_active_validator_indices_by_epoch(state, next_epoch)?
            .collect_vec()
            .into(),
    );

    misc::compute_balance_weighted_selection::<P>(
        state,
        &indices,
        seed,
        P::SyncCommitteeSize::USIZE,
        true,
    )?
    .into_iter()
    .take(P::SyncCommitteeSize::USIZE)
    .pipe(ContiguousVector::try_from_iter)
    .map_err(Into::into)
}

pub fn get_next_sync_committee<P: Preset>(
    pubkey_cache: &PubkeyCache,
    state: &(impl BeaconState<P> + ?Sized),
) -> Result<Arc<Hc<SyncCommittee<P>>>> {
    let indices = get_next_sync_committee_indices(state)?;

    let mut pubkeys = Box::<ContiguousVector<PublicKeyBytes, _>>::default();

    for (pubkey, validator_index) in pubkeys.iter_mut().zip(indices) {
        pubkey.clone_from(state.validators().pubkey(validator_index)?);
    }

    let aggregate_pubkey = itertools::process_results(
        pubkeys
            .iter()
            .map(|bytes| pubkey_cache.get_or_insert(*bytes)),
        |public_keys| AggregatePublicKey::aggregate_nonempty(public_keys),
    )??
    .into();

    Ok(Arc::new(Hc::from(SyncCommittee {
        pubkeys,
        aggregate_pubkey,
    })))
}

pub fn get_base_reward<P: Preset>(
    state: &impl BeaconState<P>,
    validator_index: ValidatorIndex,
    base_reward_per_increment: Gwei,
) -> Result<Gwei> {
    let effective_balance = state.validators().effective_balance(validator_index)?;
    compute_base_reward::<P>(effective_balance, base_reward_per_increment)
}

pub fn compute_base_reward<P: Preset>(
    effective_balance: Gwei,
    base_reward_per_increment: Gwei,
) -> Result<Gwei> {
    let increments = effective_balance / P::EFFECTIVE_BALANCE_INCREMENT;

    increments
        .try_mul(base_reward_per_increment)
        .map_err(Into::into)
}

pub fn get_base_reward_per_increment<P: Preset>(state: &impl BeaconState<P>) -> Result<Gwei> {
    // > [Modified in PQ:EIP8558] The base reward is computed from all active stake
    compute_base_reward_per_increment::<P>(total_active_stake(state))
}

pub fn compute_base_reward_per_increment<P: Preset>(total_active_balance: Gwei) -> Result<Gwei> {
    P::EFFECTIVE_BALANCE_INCREMENT
        .get()
        .try_mul(P::BASE_REWARD_FACTOR)?
        .try_div(total_active_balance.sqrt())
        .map_err(Into::into)
}

pub fn get_attestation_participation_flags<P: Preset>(
    state: &impl BeaconState<P>,
    data: AttestationData,
    inclusion_delay: u64,
    parent_slot: Option<Slot>,
) -> Result<ParticipationFlags> {
    let attestation_epoch = attestation_epoch(state, data.target.epoch)?;

    let justified_checkpoint = match attestation_epoch {
        AttestationEpoch::Previous => state.previous_justified_checkpoint(),
        AttestationEpoch::Current => state.current_justified_checkpoint(),
    };

    let expected_target = get_block_root(state, attestation_epoch)?;
    let expected_head = get_block_root_at_slot(state, data.slot)?;

    // > Matching roots
    let is_matching_source = data.source == justified_checkpoint;
    let is_matching_target = is_matching_source && data.target.root == expected_target;
    let mut is_matching_head = is_matching_target && data.beacon_block_root == expected_head;

    ensure!(is_matching_source, Error::AttestationSourceMismatch);

    // > [New in Gloas:EIP7732]
    if let Some(post_gloas) = state.post_gloas() {
        let is_matching_payload = if predicates::is_attestation_same_slot::<P>(state, &data)? {
            ensure!(
                data.index == 0,
                Error::InvalidAttestationIndexForCurrentSlot { index: data.index }
            );

            true
        } else {
            // > The availability bit of the attested block lives at the parent block's slot.
            let parent_slot = parent_slot.ok_or(Error::ParentSlotMissing)?;

            let payload_status = u64::from(
                post_gloas
                    .execution_payload_availability()
                    .get((parent_slot % SlotsPerHistoricalRoot::<P>::non_zero()).try_into()?)
                    .ok_or(Error::PayloadAvailabilityOutOfRange)?,
            );

            data.index == payload_status
        };

        is_matching_head &= is_matching_payload
    }

    let mut participation_flags = 0;

    if is_matching_source && inclusion_delay <= P::SlotsPerEpoch::U64.sqrt() {
        participation_flags.set_bit(TIMELY_SOURCE_FLAG_INDEX, true);
    }

    // TODO(feature/deneb): Consider duplicating `get_attestation_participation_flags` for Deneb
    //                      instead of checking the the phase of the state.
    if is_matching_target && (state.is_post_deneb() || inclusion_delay <= P::SlotsPerEpoch::U64) {
        participation_flags.set_bit(TIMELY_TARGET_FLAG_INDEX, true);
    }

    if is_matching_head && inclusion_delay <= P::MIN_ATTESTATION_INCLUSION_DELAY.get() {
        participation_flags.set_bit(TIMELY_HEAD_FLAG_INDEX, true);
    }

    Ok(participation_flags)
}

/// [`get_sync_subcommittee_pubkeys`](https://github.com/ethereum/consensus-specs/blob/v1.7.0-beta.5/specs/altair/p2p-interface.md#new-get_sync_subcommittee_pubkeys)
///
/// > The committee assigned to `slot + 1` signs for `slot`
pub fn get_sync_subcommittee_pubkeys<P: Preset>(
    state: &(impl PostAltairBeaconState<P> + ?Sized),
    slot: Slot,
    subcommittee_index: SubcommitteeIndex,
) -> Result<&[PublicKeyBytes]> {
    let current_epoch = get_current_epoch(state);
    let next_slot_epoch = misc::compute_epoch_at_slot::<P>(slot.try_add(1)?);

    let sync_committee = if misc::sync_committee_period::<P>(current_epoch)
        == misc::sync_committee_period::<P>(next_slot_epoch)
    {
        state.current_sync_committee()
    } else {
        state.next_sync_committee()
    };

    let index = usize::try_from(subcommittee_index)?;
    let size = SyncSubcommitteeSize::<P>::USIZE;
    let offset = index.try_mul(size)?;

    Ok(&sync_committee.pubkeys[offset..offset.try_add(size)?])
}

pub fn slashable_indices<P: Preset>(
    attester_slashing: &impl AttesterSlashing<P>,
) -> impl Iterator<Item = ValidatorIndex> + '_ {
    let attesting_indices_1 = attester_slashing.attestation_1().attesting_indices();
    let attesting_indices_2 = attester_slashing.attestation_2().attesting_indices();

    attesting_indices_1
        .merge_join_by(attesting_indices_2, Ord::cmp)
        .filter_map(|either_or_both| match either_or_both {
            EitherOrBoth::Both(validator_index, _) => Some(validator_index),
            _ => None,
        })
}

#[must_use]
pub fn combined_participation<P: Preset>(
    state: &(impl PostAltairBeaconState<P> + ?Sized),
) -> Vec<Participation> {
    itertools::zip_eq(
        state.previous_epoch_participation().into_iter().copied(),
        state.current_epoch_participation().into_iter().copied(),
    )
    .map(|(previous, current)| Participation { previous, current })
    .collect()
}

/// Initialize shufflings required to compute attestation committees.
///
/// This should be called before validating attestations in parallel.
///
/// Shuffled validator indices are stored in a `once_cell::sync::OnceCell`. If multiple attestations
/// require a shuffling that has not yet been computed, all threads processing them will attempt to
/// initialize the `OnceCell` with the shuffling. `OnceCell` works roughly the same way as a mutex,
/// which means that all but one of the threads will block until the shuffling is computed, leaving
/// them unable to do any other work.
pub fn initialize_shuffled_indices<'attestations, P: Preset>(
    state: &impl BeaconState<P>,
    attestations: impl IntoIterator<Item = &'attestations (impl Attestation<P> + 'attestations)>,
) -> Result<()> {
    let shuffled = &state.cache().active_validator_indices_shuffled;
    let have_previous = shuffled[RelativeEpoch::Previous].get().is_some();
    let have_current = shuffled[RelativeEpoch::Current].get().is_some();

    if have_previous && have_current {
        return Ok(());
    }

    let mut need_previous = false;
    let mut need_current = false;

    for attestation in attestations {
        match attestation_epoch(state, attestation.data().target.epoch)? {
            AttestationEpoch::Previous => need_previous = true,
            AttestationEpoch::Current => need_current = true,
        }
    }

    let initialize_previous = || active_validator_indices_shuffled(state, RelativeEpoch::Previous);
    let initialize_current = || active_validator_indices_shuffled(state, RelativeEpoch::Current);

    match (
        need_previous && !have_previous,
        need_current && !have_current,
    ) {
        (true, true) => {
            let (r1, r2) = par_utils::join(initialize_previous, initialize_current);
            r1?;
            r2?;
        }
        (true, false) => {
            initialize_previous()?;
        }
        (false, true) => {
            initialize_current()?;
        }
        (false, false) => {}
    }

    Ok(())
}

/// [`get_balance_churn_limit`](https://github.com/ethereum/consensus-specs/blob/v1.5.0-alpha.0/specs/electra/beacon-chain.md#new-get_balance_churn_limit)
///
/// > Return the churn limit for the current epoch.
#[must_use]
pub fn get_balance_churn_limit<P: Preset>(config: &Config, state: &impl BeaconState<P>) -> Gwei {
    let churn = total_active_balance(state)
        .div(config.churn_limit_quotient)
        .max(config.min_per_epoch_churn_limit_electra);

    churn.prev_multiple_of(P::EFFECTIVE_BALANCE_INCREMENT)
}

/// [`get_activation_exit_churn_limit`](https://github.com/ethereum/consensus-specs/blob/v1.5.0-alpha.0/specs/electra/beacon-chain.md#new-get_activation_exit_churn_limit)
///
/// > Return the churn limit for the current epoch dedicated to activations and exits.
#[must_use]
pub fn get_activation_exit_churn_limit<P: Preset>(
    config: &Config,
    state: &impl BeaconState<P>,
) -> Gwei {
    get_balance_churn_limit(config, state).min(config.max_per_epoch_activation_exit_churn_limit)
}

pub fn get_consolidation_churn_limit<P: Preset>(
    config: &Config,
    state: &impl BeaconState<P>,
) -> Result<Gwei> {
    if state.is_post_gloas() {
        total_active_balance(state)
            .div(config.consolidation_churn_limit_quotient)
            .prev_multiple_of(P::EFFECTIVE_BALANCE_INCREMENT)
            .pipe(Ok)
    } else {
        get_balance_churn_limit(config, state)
            .try_sub(get_activation_exit_churn_limit(config, state))
            .map_err(Into::into)
    }
}

#[must_use]
pub fn get_activation_churn_limit<P: Preset>(config: &Config, state: &impl BeaconState<P>) -> Gwei {
    let churn = total_active_balance(state)
        .div(config.churn_limit_quotient_gloas)
        .max(config.min_per_epoch_churn_limit_electra)
        .prev_multiple_of(P::EFFECTIVE_BALANCE_INCREMENT);

    churn.min(config.max_per_epoch_activation_churn_limit_gloas)
}

#[must_use]
pub fn get_exit_churn_limit<P: Preset>(config: &Config, state: &impl BeaconState<P>) -> Gwei {
    compute_exit_churn_limit::<P>(config, total_active_balance(state))
}

#[must_use]
pub fn compute_exit_churn_limit<P: Preset>(config: &Config, total_active_balance: Gwei) -> Gwei {
    total_active_balance
        .div(config.churn_limit_quotient_gloas)
        .max(config.min_per_epoch_churn_limit_electra)
        .prev_multiple_of(P::EFFECTIVE_BALANCE_INCREMENT)
}

#[must_use]
pub fn get_pending_balance_to_withdraw<P: Preset>(
    state: &impl PostElectraBeaconState<P>,
    validator_index: ValidatorIndex,
) -> Gwei {
    state
        .pending_partial_withdrawals()
        .into_iter()
        .filter(|withdrawal| withdrawal.validator_index == validator_index)
        .map(|withdrawal| withdrawal.amount)
        .sum()
}

pub fn get_pending_balance_to_withdraw_for_builder<P: Preset>(
    state: &(impl PostGloasBeaconState<P> + ?Sized),
    builder_index: BuilderIndex,
) -> Result<Gwei> {
    let builder_pending_withdrawals: Gwei = state
        .builder_pending_withdrawals()
        .into_iter()
        .filter_map(|withdrawal| {
            (withdrawal.builder_index == builder_index).then_some(withdrawal.amount)
        })
        .sum();

    let builder_pending_payments: Gwei = state
        .builder_pending_payments()
        .into_iter()
        .filter(|payment| payment.withdrawal.builder_index == builder_index)
        .map(|payment| payment.withdrawal.amount)
        .sum();

    builder_pending_withdrawals
        .try_add(builder_pending_payments)
        .map_err(Into::into)
}

/// [`get_builder_bid_limit`](https://github.com/ethereum/consensus-specs/blob/v1.7.0-beta.5/specs/gloas/p2p-interface.md#new-get_builder_bid_limit)
///
/// > Return the number of bids the builder may submit for each slot and parent.
pub fn get_builder_bid_limit<P: Preset>(
    state: &(impl PostGloasBeaconState<P> + ?Sized),
    builder_index: BuilderIndex,
) -> Result<u64> {
    let balance = state.builders().get(builder_index)?.balance;
    let pending_withdrawals_amount =
        get_pending_balance_to_withdraw_for_builder(state, builder_index)?;

    Ok(balance.saturating_sub(pending_withdrawals_amount) / ETH_TO_GWEI)
}

pub fn get_beacon_proposer_indices<P: Preset>(
    config: &Config,
    state: &impl BeaconState<P>,
    epoch: Epoch,
) -> Result<Vec<ValidatorIndex>> {
    let exclude_slashed = state.is_post_gloas();

    let indices = get_filtered_active_validator_indices_by_epoch(
        state.validators().partial_validators(),
        epoch,
        |validator| !(exclude_slashed && validator.slashed),
    );
    let seed = get_seed_by_epoch(state, epoch, DOMAIN_BEACON_PROPOSER)?;

    misc::compute_proposer_indices(
        config,
        state,
        epoch,
        seed,
        &PackedIndices::U64(indices.into_iter().collect()),
    )
}

pub fn ptc_for_slot<P: Preset>(state: &impl BeaconState<P>, slot: Slot) -> Result<Ptc<P>> {
    let members = beacon_committees(state, slot)?.flatten();
    ptc_from_committee_members::<P, P::PtcSize>(state, slot, members)
}

type PtcOfSize<N> = ContiguousVector<ValidatorIndex, N>;

// Compute PTCs for every slot of any epoch, along with the ordered and shuffled active validator
// indices of that epoch. Used in epoch processing where the target epoch
// (current + `MinSeedLookahead` + 1) exceeds the range covered by the shuffling cache
// (prev/current/next only). The indices are returned so that the caller can store them in the cache
// once the epoch is in range, rather than have them computed a second time.
pub fn ptc_for_epoch_processing<P: Preset, N: ArrayLength<ValidatorIndex>>(
    state: &impl BeaconState<P>,
    epoch: Epoch,
) -> Result<(Vec<PtcOfSize<N>>, PackedIndices, PackedIndices)> {
    let ordered = pack_indices(
        get_active_validator_indices_by_epoch(state, epoch)?,
        state.validators().len_usize(),
    );
    let attester_seed = get_seed_by_epoch(state, epoch, DOMAIN_BEACON_ATTESTER)?;
    let shuffled = shuffle_indices::<P>(&ordered, attester_seed);

    let validator_count = ValidatorIndex::try_from(shuffled.len())?;
    let committees_per_slot =
        misc::committee_count_from_active_validator_count::<P>(validator_count);

    let committees_in_epoch = NonZeroU64::new(committees_per_slot.try_mul(P::SlotsPerEpoch::U64)?)
        .ok_or_else(|| anyhow!("there should be some committees per epoch"))?;

    let ptcs = misc::slots_in_epoch::<P>(epoch)?
        .map(|slot| {
            let slots_since_epoch_start = misc::slots_since_epoch_start::<P>(slot);

            let ranges = (0..committees_per_slot)
                .map(|committee_index| -> Result<(usize, usize)> {
                    let index_in_epoch = slots_since_epoch_start
                        .try_mul(committees_per_slot)?
                        .try_add(committee_index)?;

                    let start = usize::try_from(
                        validator_count.try_mul(index_in_epoch)? / committees_in_epoch,
                    )?;

                    let end = usize::try_from(
                        validator_count.try_mul(index_in_epoch.try_add(1)?)? / committees_in_epoch,
                    )?;

                    Ok((start, end))
                })
                .collect::<Result<Vec<_>>>()?;

            let members = ranges
                .into_iter()
                .flat_map(|(start, end)| shuffled.slice(start..end));

            ptc_from_committee_members(state, slot, members)
        })
        .collect::<Result<_>>()?;

    Ok((ptcs, ordered, shuffled))
}

fn ptc_from_committee_members<P: Preset, N: ArrayLength<ValidatorIndex>>(
    state: &impl BeaconState<P>,
    slot: Slot,
    members: impl Iterator<Item = ValidatorIndex>,
) -> Result<ContiguousVector<ValidatorIndex, N>> {
    let epoch = misc::compute_epoch_at_slot::<P>(slot);
    let seed = get_seed_by_epoch(state, epoch, DOMAIN_PTC_ATTESTER)?;
    let seed = hashing::hash_256_64(seed, slot);

    let selection = misc::compute_balance_weighted_selection::<P>(
        state,
        &PackedIndices::U64(members.collect()),
        seed,
        N::USIZE,
        false,
    )?;

    ContiguousVector::try_from_iter(selection).map_err(Into::into)
}

pub fn ptc_window_index<P: Preset>(config: &Config, state_epoch: Epoch, slot: Slot) -> Result<u64> {
    let epoch = misc::compute_epoch_at_slot::<P>(slot);

    ensure!(
        epoch >= config.gloas_fork_epoch,
        Error::PreGloasSlot { slot }
    );
    ensure!(
        (state_epoch.saturating_sub(1)..=state_epoch.try_add(P::MinSeedLookahead::U64)?)
            .contains(&epoch),
        Error::SlotOutOfRange,
    );

    // Yields 0 for the previous epoch and (1 + lookahead) * SLOTS_PER_EPOCH at most for future epochs.
    // saturating_sub is used to avoid underflow, but cannot saturate given the range check above.
    let offset = epoch
        .try_add(1)?
        .saturating_sub(state_epoch)
        .try_mul(P::SlotsPerEpoch::U64)?;

    offset
        .try_add(slot % P::SlotsPerEpoch::non_zero())
        .map_err(Into::into)
}

/// The PTC of `slot`, with `PTC_SIZE` members before PQ and `PTC_SIZE_IZAR` from PQ on.
pub fn get_ptc<'state, P: Preset>(
    config: &Config,
    state: &'state (impl BeaconState<P> + ?Sized),
    slot: Slot,
) -> Result<&'state [ValidatorIndex]> {
    let index = ptc_window_index::<P>(config, get_current_epoch(state), slot)?;

    let state = state.post_gloas().ok_or(Error::InvalidPhase {
        error: anyhow!("get_ptc with pre-Gloas beacon state"),
    })?;

    if let Some(ptc_window) = state.ptc_window_izar() {
        return Ok(ptc_window.get(index)?);
    }

    let ptc_window = state.ptc_window().ok_or(Error::InvalidPhase {
        error: anyhow!("get_ptc with beacon state without a PTC window"),
    })?;

    Ok(ptc_window.get(index)?)
}

pub fn get_indexed_payload_attestation<P: Preset>(
    config: &Config,
    state: &impl BeaconState<P>,
    payload_attestation: &PayloadAttestation<P>,
) -> Result<IndexedPayloadAttestation<P>> {
    // PQ blocks have no payload attestations, and the PQ PTC has a different size.
    ensure!(
        !state.is_post_izar(),
        Error::InvalidPhase {
            error: anyhow!("get_indexed_payload_attestation with PQ beacon state"),
        },
    );

    let ptc = get_ptc(config, state, payload_attestation.data.slot)?;
    let mut attesting_indices =
        ContiguousList::try_from_iter(ptc.iter().copied().zip(0..).filter_map(|(index, i)| {
            payload_attestation
                .aggregation_bits
                .get(i)
                .and_then(|is_true| is_true.then_some(index))
        }))?;

    // Sorting a slice is faster than building a `BTreeMap`.
    attesting_indices.sort_unstable();

    Ok(IndexedPayloadAttestation {
        attesting_indices,
        data: payload_attestation.data,
        signature: payload_attestation.signature,
    })
}

pub fn get_builder_payment_quorum_threshold<P: Preset>(state: &impl BeaconState<P>) -> Result<u64> {
    let active_balances = total_active_balance(state);

    // > get_total_active_balance(state) // SLOTS_PER_EPOCH * BUILDER_PAYMENT_THRESHOLD_NUMERATOR
    let quorum = (active_balances / P::SlotsPerEpoch::non_zero())
        .try_mul(BUILDER_PAYMENT_THRESHOLD_NUMERATOR)?;

    quorum
        .try_div(BUILDER_PAYMENT_THRESHOLD_DENOMINATOR)
        .map_err(Into::into)
}

pub fn get_active_builder_indices<P: Preset>(
    state: &(impl PostGloasBeaconState<P> + ?Sized),
) -> impl Iterator<Item = ValidatorIndex> + '_ {
    (0..)
        .zip(state.builders())
        .filter(move |(_, builder)| {
            predicates::is_active_builder(builder, state.finalized_checkpoint().epoch)
        })
        .map(|(index, _)| index)
}

/// Check if validator is proposer for given slot in `proposer_lookahead`.
///
/// Uses `post_fulu()` not `post_gloas()`.
/// This allows pre-fork validation of preferences published one epoch before Gloas
/// (as mentioned in the spec).
#[must_use]
pub fn is_valid_proposal_slot<P: Preset>(
    state: &impl BeaconState<P>,
    preferences: &ProposerPreferences,
) -> bool {
    let Some(post_fulu) = state.post_fulu() else {
        return false;
    };

    let current_epoch = get_current_epoch(state);
    let proposal_epoch = misc::compute_epoch_at_slot::<P>(preferences.proposal_slot);

    if proposal_epoch < current_epoch
        || proposal_epoch > current_epoch.saturating_add(P::MinSeedLookahead::U64)
    {
        return false;
    }

    let index = (proposal_epoch.saturating_sub(current_epoch))
        .saturating_mul(P::SlotsPerEpoch::U64)
        .saturating_add(preferences.proposal_slot % P::SlotsPerEpoch::non_zero());

    post_fulu
        .proposer_lookahead()
        .get(index)
        .map(|&proposer| proposer == preferences.validator_index)
        .unwrap_or(false)
}

pub fn get_upcoming_proposal_slots<'a, P: Preset>(
    chain_config: &'a Config,
    state: &'a impl BeaconState<P>,
    validator_indices: &'a HashSet<ValidatorIndex>,
) -> impl Iterator<Item = (Slot, ValidatorIndex)> + 'a {
    let start_slot = misc::compute_start_slot_at_epoch::<P>(get_current_epoch(state));
    let state_slot = state.slot();

    state
        .post_fulu()
        .map(PostFuluBeaconState::proposer_lookahead)
        .into_iter()
        .flatten()
        .enumerate()
        .filter_map(move |(offset, proposer)| {
            let slot = start_slot.saturating_add(offset as u64);

            if slot <= state_slot || chain_config.phase_at_slot::<P>(slot) < Phase::Gloas {
                return None;
            }

            validator_indices
                .contains(proposer)
                .then_some((slot, *proposer))
        })
}

#[cfg(test)]
mod tests {
    use ssz::SszListMut as _;
    use test_case::test_case;
    use types::{
        ProposerLookahead,
        fulu::beacon_state::BeaconState as FuluBeaconState,
        gloas::{
            beacon_state::BeaconState as GloasBeaconState,
            containers::{Builder, BuilderPendingPayment, BuilderPendingWithdrawal},
        },
        phase0::{
            beacon_state::BeaconState as Phase0BeaconState,
            consts::GENESIS_EPOCH,
            containers::{Fork, Validator},
            primitives::Version,
        },
        preset::Minimal,
    };

    use super::*;

    #[test]
    fn test_get_current_epoch_genesis() {
        let state = Phase0BeaconState::<Minimal>::default();

        assert_eq!(get_current_epoch(&state), GENESIS_EPOCH);
    }

    #[test]
    fn test_get_current_epoch() {
        let state = Phase0BeaconState::<Minimal> {
            slot: 35,
            ..Phase0BeaconState::default()
        };

        assert_eq!(get_current_epoch(&state), 4);
    }

    // `SLOTS_PER_HISTORICAL_ROOT` is 64 in the minimal preset.
    #[test]
    fn test_get_state_root_at_slot() {
        let mut state = Phase0BeaconState::<Minimal> {
            slot: 100,
            ..Phase0BeaconState::default()
        };

        *state.state_roots.mod_index_mut(36) = H256::repeat_byte(36);
        *state.state_roots.mod_index_mut(99) = H256::repeat_byte(99);

        assert_eq!(
            get_state_root_at_slot(&state, 36).ok(),
            Some(H256::repeat_byte(36)),
        );
        assert_eq!(
            get_state_root_at_slot(&state, 99).ok(),
            Some(H256::repeat_byte(99)),
        );

        // Slots older than `SLOTS_PER_HISTORICAL_ROOT` have been overwritten.
        assert_eq!(get_state_root_at_slot(&state, 35).ok(), None);

        // The root of the state itself is not in `state.state_roots` yet.
        assert_eq!(get_state_root_at_slot(&state, 100).ok(), None);
        assert_eq!(get_state_root_at_slot(&state, 101).ok(), None);
    }

    // The version switches at the fork epoch, and a state and its fork info give the same domain.
    #[test]
    fn test_get_domain_from_fork_info_at_the_fork_boundary() {
        let config = Config::minimal();

        let fork = Fork {
            previous_version: Version::from([0, 0, 0, 1]),
            current_version: Version::from([0, 0, 0, 2]),
            epoch: 5,
        };

        let genesis_validators_root = H256::repeat_byte(3);

        let fork_info = ForkInfo {
            fork,
            genesis_validators_root,
        };

        let domain_at =
            |epoch| get_domain_from_fork_info(&config, fork_info, DOMAIN_BEACON_ATTESTER, epoch);

        let expected = |version| {
            misc::compute_domain(
                &config,
                DOMAIN_BEACON_ATTESTER,
                Some(version),
                Some(genesis_validators_root),
            )
        };

        assert_eq!(domain_at(4), expected(fork.previous_version));
        assert_eq!(domain_at(5), expected(fork.current_version));
        assert_ne!(domain_at(4), domain_at(5));

        let state = Phase0BeaconState::<Minimal> {
            fork,
            genesis_validators_root,
            ..Phase0BeaconState::default()
        };

        assert_eq!(
            get_domain(&config, &state, DOMAIN_BEACON_ATTESTER, Some(4)),
            domain_at(4),
        );
        assert_eq!(
            get_domain(&config, &state, DOMAIN_BEACON_ATTESTER, Some(5)),
            domain_at(5),
        );
    }

    #[test]
    fn test_get_previous_epoch_genesis() {
        let state = Phase0BeaconState::<Minimal>::default();

        assert_eq!(get_previous_epoch(&state), GENESIS_EPOCH);
    }

    #[test]
    fn test_get_previous_epoch() {
        let state = Phase0BeaconState::<Minimal> {
            slot: 35,
            ..Phase0BeaconState::default()
        };

        assert_eq!(get_previous_epoch(&state), 3);
    }

    #[test]
    fn test_get_block_root() {
        let mut state = Phase0BeaconState::<Minimal> {
            slot: 20,
            ..Phase0BeaconState::default()
        };

        for byte in 0..19 {
            *state.block_roots.mod_index_mut(byte.into()) = H256::repeat_byte(byte);
        }

        assert_eq!(
            get_block_root(&state, AttestationEpoch::Previous)
                .expect("slot is within allowed range"),
            H256::repeat_byte(<Minimal as Preset>::SlotsPerEpoch::U8),
        );
    }

    #[test]
    fn test_get_block_root_at_slot() {
        let mut state = Phase0BeaconState::<Minimal> {
            slot: 2,
            ..Phase0BeaconState::default()
        };

        *state.block_roots.mod_index_mut(1) = H256::repeat_byte(1);

        assert_eq!(
            get_block_root_at_slot(&state, 1).expect("slot is within allowed range"),
            H256::repeat_byte(1),
        );
    }

    #[test]
    fn test_get_randao_mix() {
        let mut state = Phase0BeaconState::<Minimal>::default();

        *state.randao_mixes.mod_index_mut(0) = H256::repeat_byte(1);

        assert_eq!(get_randao_mix(&state, 0), H256::repeat_byte(1));
    }

    #[test]
    fn test_get_validator_churn_limit() -> Result<()> {
        let config = Config::minimal();
        let state = Phase0BeaconState::<Minimal>::default();

        assert_eq!(
            get_validator_churn_limit(&config, &state)?,
            config.min_per_epoch_churn_limit,
        );

        Ok(())
    }

    #[test]
    fn test_get_active_validator_indices() -> Result<()> {
        let state = Phase0BeaconState::<Minimal> {
            slot: 28,
            validators: [
                Validator {
                    exit_epoch: 10,
                    ..Validator::default()
                },
                Validator {
                    exit_epoch: 1,
                    ..Validator::default()
                },
                Validator {
                    exit_epoch: 10,
                    ..Validator::default()
                },
            ]
            .try_into()
            .expect("length is under maximum"),
            ..Phase0BeaconState::default()
        };

        let indices = get_active_validator_indices(&state, RelativeEpoch::Current)?;

        itertools::assert_equal(indices, [0, 2]);

        Ok(())
    }

    #[test]
    fn test_get_upcoming_proposal_slots_skips_past_and_pre_gloas_slots() -> Result<()> {
        // `Minimal` has 8 slots per epoch and a 16 slot proposer lookahead.
        // The state is in the epoch before Gloas, so the lookahead covers slots 8 to 23 and
        // Gloas starts at slot 16.
        let config = Config::minimal().upgrade_once(Phase::Gloas, 2);

        let mut lookahead = [0; 16];
        lookahead[0] = 1; // slot 8, already passed
        lookahead[4] = 1; // slot 12, the current slot
        lookahead[6] = 1; // slot 14, still pre-Gloas
        lookahead[8] = 1; // slot 16
        lookahead[9] = 2; // slot 17
        lookahead[10] = 3; // slot 18, not ours
        lookahead[15] = 1; // slot 23

        let state = FuluBeaconState::<Minimal> {
            slot: 12,
            proposer_lookahead: ProposerLookahead::<Minimal>::try_from_iter(lookahead)?,
            ..FuluBeaconState::default()
        };

        let validator_indices = HashSet::from([1, 2]);

        itertools::assert_equal(
            get_upcoming_proposal_slots(&config, &state, &validator_indices),
            [(16, 1), (17, 2), (23, 1)],
        );

        Ok(())
    }

    #[test]
    fn test_get_upcoming_proposal_slots_is_empty_pre_fulu() {
        let config = Config::minimal().upgrade_once(Phase::Gloas, 2);

        let state = Phase0BeaconState::<Minimal> {
            slot: 12,
            ..Phase0BeaconState::default()
        };

        let validator_indices = HashSet::from([1, 2]);

        assert_eq!(
            get_upcoming_proposal_slots(&config, &state, &validator_indices).next(),
            None,
        );
    }

    // Each whole ETH the builder can withdraw allows one bid. Pending withdrawals and payments do
    // not count, and the limit does not underflow once they exceed the balance.
    #[test_case(5_500_000_000, 0, 0 => 5)]
    #[test_case(5_500_000_000, 1_000_000_000, 500_000_000 => 4)]
    #[test_case(1_000_000_000, 2_000_000_000, 0 => 0)]
    #[test_case(999_999_999, 0, 0 => 0)]
    fn test_get_builder_bid_limit(
        balance: Gwei,
        pending_withdrawal: Gwei,
        pending_payment: Gwei,
    ) -> u64 {
        let mut state = GloasBeaconState::<Minimal>::default();

        state
            .builders
            .push(Builder {
                balance,
                ..Builder::default()
            })
            .expect("builder registry has room");

        let withdrawal = |amount| BuilderPendingWithdrawal {
            amount,
            builder_index: 0,
            ..BuilderPendingWithdrawal::default()
        };

        state
            .builder_pending_withdrawals
            .push(withdrawal(pending_withdrawal))
            .expect("pending withdrawal list has room");

        *state
            .builder_pending_payments
            .get_mut(0)
            .expect("pending payments vector is not empty") = BuilderPendingPayment {
            withdrawal: withdrawal(pending_payment),
            ..BuilderPendingPayment::default()
        };

        get_builder_bid_limit(&state, 0).expect("builder exists")
    }
}
