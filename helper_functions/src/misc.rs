use core::{
    num::{NonZeroU64, NonZeroUsize},
    ops::{Div as _, Range, Shr as _},
};
use std::sync::{Arc, PoisonError, RwLock};

use anyhow::{Result, ensure};
use arithmetic::{NonZeroExt as _, U16Ext as _, U64Ext as _, UsizeExt as _};
use bls::PublicKeyBytes;
use hashing::ZERO_HASHES;
use itertools::{Itertools as _, izip};
use nonzero_ext::nonzero;
use sha2::{Digest as _, Sha256};
use ssz::{BitVector, ContiguousVector, MerkleTree, SszHash};
use tap::{Pipe as _, TryConv as _};
use typenum::Unsigned as _;
use types::{
    altair::{consts::SyncCommitteeSubnetCount, primitives::SyncCommitteePeriod},
    cache::PackedIndices,
    combined::{Attestation, DataColumnSidecar, SignedBeaconBlock},
    config::Config,
    deneb::{
        consts::{BlobCommitmentTreeDepth, VERSIONED_HASH_VERSION_KZG},
        containers::BlobSidecar,
        primitives::{
            Blob, BlobCommitmentInclusionProof, BlobIndex, KzgCommitment, KzgProof, VersionedHash,
        },
    },
    fulu::{
        containers::MatrixEntry,
        primitives::{BlobCommitmentsInclusionProof, ColumnIndex},
    },
    gloas::{consts::BUILDER_INDEX_FLAG, primitives::BuilderIndex},
    nonstandard::{PartialValidator, Phase, StorageMode},
    phase0::{
        consts::{
            BLS_WITHDRAWAL_PREFIX, ETH1_ADDRESS_WITHDRAWAL_PREFIX, FAR_FUTURE_EPOCH, GENESIS_EPOCH,
            GENESIS_SLOT,
        },
        containers::{ForkData, SignedBeaconBlockHeader, SigningData},
        primitives::{
            CommitteeIndex, Domain, DomainType, Epoch, ExecutionAddress, ForkDigest, Gwei, H128,
            H256, NodeId, Slot, SubnetId, Uint256, UnixSeconds, ValidatorIndex, Version,
        },
    },
    preset::{Preset, SyncSubcommitteeSize},
    traits::{
        BeaconState, BlockBodyWithBlobKzgCommitments, BlockBodyWithBlsToExecutionChanges,
        BlockBodyWithExecutionPayload, BlockBodyWithExecutionRequests, BlockBodyWithSyncAggregate,
        PostAltairBeaconState, SignedBeaconBlock as _,
    },
};

use crate::{accessors, error::Error, pq, predicates};

pub const PREFIX_LEN: usize = H256::len_bytes() - ExecutionAddress::len_bytes();

#[must_use]
pub fn compute_epoch_at_slot<P: Preset>(slot: Slot) -> Epoch {
    slot.div_typenum::<P::SlotsPerEpoch>()
}

#[must_use]
pub const fn compute_start_slot_at_epoch<P: Preset>(epoch: Epoch) -> Slot {
    epoch.saturating_mul(P::SlotsPerEpoch::U64)
}

#[must_use]
pub const fn compute_shuffling_dependent_slot<P: Preset>(epoch: Epoch) -> Slot {
    if epoch <= P::MinSeedLookahead::U64 {
        return GENESIS_SLOT;
    }

    compute_start_slot_at_epoch::<P>(epoch.saturating_sub(P::MinSeedLookahead::U64))
        .saturating_sub(1)
}

#[must_use]
pub fn is_epoch_start<P: Preset>(slot: Slot) -> bool {
    slots_since_epoch_start::<P>(slot) == 0
}

pub fn builder_payment_index_for_current_epoch<P: Preset>(slot: Slot) -> Result<u64> {
    P::SlotsPerEpoch::U64
        .try_add(slot % P::SlotsPerEpoch::non_zero())
        .map_err(Into::into)
}

#[must_use]
pub fn builder_payment_index_for_previous_epoch<P: Preset>(slot: Slot) -> u64 {
    slot % P::SlotsPerEpoch::non_zero()
}

#[expect(
    clippy::unnecessary_min_or_max,
    reason = "GENESIS_EPOCH const might be adjusted independently."
)]
#[must_use]
pub fn previous_epoch(epoch: Epoch) -> Epoch {
    epoch.try_sub(1).unwrap_or(GENESIS_EPOCH).max(GENESIS_EPOCH)
}

#[expect(
    clippy::unnecessary_min_or_max,
    reason = "GENESIS_SLOT const might be adjusted independently."
)]
#[must_use]
pub fn previous_slot(slot: Slot) -> Slot {
    slot.try_sub(1).unwrap_or(GENESIS_SLOT).max(GENESIS_SLOT)
}

// `consensus-specs` uses this in at least 2 places:
// - <https://github.com/ethereum/consensus-specs/blob/v1.3.0/specs/phase0/fork-choice.md#compute_slots_since_epoch_start>
// - <https://github.com/ethereum/consensus-specs/blob/v1.3.0/specs/phase0/validator.md#broadcast-attestation>
#[must_use]
pub fn slots_since_epoch_start<P: Preset>(slot: Slot) -> u64 {
    slot.try_sub(compute_start_slot_at_epoch::<P>(
        compute_epoch_at_slot::<P>(slot),
    ))
    .expect("start slot of epoch containing slot is never greater than slot")
}

pub fn slots_in_epoch<P: Preset>(epoch: Epoch) -> Result<Range<Slot>> {
    let next_epoch = epoch.try_add(1)?;
    Ok(compute_start_slot_at_epoch::<P>(epoch)..compute_start_slot_at_epoch::<P>(next_epoch))
}

/// <https://github.com/ethereum/consensus-specs/blob/5a4e568d2dc4cae6c470e0acbe4e48b01351500f/specs/altair/validator.md#sync-committee>
#[must_use]
pub fn sync_committee_period<P: Preset>(epoch: Epoch) -> SyncCommitteePeriod {
    epoch / P::EPOCHS_PER_SYNC_COMMITTEE_PERIOD
}

pub fn start_of_sync_committee_period<P: Preset>(period: SyncCommitteePeriod) -> Result<Epoch> {
    period
        .try_mul(P::EPOCHS_PER_SYNC_COMMITTEE_PERIOD.get())
        .map_err(Into::into)
}

pub fn compute_activation_exit_epoch<P: Preset>(epoch: Epoch) -> Result<Epoch> {
    epoch
        .try_add(P::MAX_SEED_LOOKAHEAD.try_add(1)?)
        .map_err(Into::into)
}

// > Return the 32-byte fork data root for the ``current_version`` and ``genesis_validators_root``.
// > This is used primarily in signature domains to avoid collisions across forks/chains.
fn compute_fork_data_root(current_version: Version, genesis_validators_root: H256) -> H256 {
    ForkData {
        current_version,
        genesis_validators_root,
    }
    .hash_tree_root()
}

// > Return the 4-byte fork digest for the ``current_version`` and ``genesis_validators_root``.
// > This is a digest primarily used for domain separation on the p2p layer.
// > 4-bytes suffices for practical separation of forks/chains.
fn compute_fork_digest_pre_fulu(
    current_version: Version,
    genesis_validators_root: H256,
) -> ForkDigest {
    let root = compute_fork_data_root(current_version, genesis_validators_root);
    ForkDigest::from_slice(&root[..ForkDigest::len_bytes()])
}

// > Return the 4-byte fork digest for the ``version`` and ``genesis_validators_root``
// > XOR'd with the hash of the blob parameters for ``epoch``.
//
// > This is a digest primarily used for domain separation on the p2p layer.
// > 4-bytes suffices for practical separation of forks/chains.
fn compute_fork_digest_post_fulu(
    config: &Config,
    genesis_validators_root: H256,
    epoch: Epoch,
) -> ForkDigest {
    let fork_version = config.version_at_epoch(epoch);
    let blob_entry = config.get_blob_schedule_entry(epoch);
    let mut bytes = [0u8; 16];
    bytes[..8].copy_from_slice(&blob_entry.epoch.to_le_bytes());
    bytes[8..].copy_from_slice(
        &u64::try_from(blob_entry.max_blobs_per_block)
            .expect("number of max blobs should fit in u64")
            .to_le_bytes(),
    );
    let hash = H256::from_slice(&Sha256::digest(bytes));
    let root = compute_fork_data_root(fork_version, genesis_validators_root);
    let bitmask_digest = root ^ hash;
    ForkDigest::from_slice(&bitmask_digest[..ForkDigest::len_bytes()])
}

#[must_use]
pub fn compute_fork_digest(
    config: &Config,
    genesis_validators_root: H256,
    epoch: Epoch,
) -> ForkDigest {
    if config.phase_at_epoch(epoch).is_peerdas_activated() {
        compute_fork_digest_post_fulu(config, genesis_validators_root, epoch)
    } else {
        let fork_version = config.version_at_epoch(epoch);
        compute_fork_digest_pre_fulu(fork_version, genesis_validators_root)
    }
}

#[must_use]
pub fn compute_domain(
    config: &Config,
    domain_type: DomainType,
    fork_version: Option<Version>,
    genesis_validators_root: Option<H256>,
) -> Domain {
    let fork_version = fork_version.unwrap_or(config.genesis_fork_version);
    let genesis_validators_root = genesis_validators_root.unwrap_or_else(H256::zero);
    let fork_data_root = compute_fork_data_root(fork_version, genesis_validators_root);

    let mut domain = Domain::zero();
    domain[..DomainType::len_bytes()].copy_from_slice(domain_type.as_bytes());
    domain[DomainType::len_bytes()..].copy_from_slice(&fork_data_root[..28]);
    domain
}

pub fn compute_signing_root(object: &(impl SszHash + ?Sized), domain: Domain) -> H256 {
    SigningData {
        object_root: object.hash_tree_root(),
        domain,
    }
    .hash_tree_root()
}

pub(crate) fn compute_shuffled_index<P: Preset>(
    index: ValidatorIndex,
    index_count: NonZeroU64,
    seed: H256,
) -> ValidatorIndex {
    shuffling::shuffle_single::<P>(index, index_count, seed)
}

fn compute_proposer_index_pre_electra<P: Preset>(
    effective_balance: impl Fn(ValidatorIndex) -> Gwei,
    indices: &PackedIndices,
    seed: H256,
) -> Result<ValidatorIndex> {
    let total = indices
        .len()
        .try_conv::<u64>()?
        .pipe(NonZeroU64::new)
        .ok_or(Error::NoActiveValidators)?;

    let max_random_byte = u64::from(u8::MAX);

    for (random_byte, attempt) in (0..u64::MAX / nonzero!(H256::len_bytes() as u64))
        .flat_map(|quotient| {
            hashing::hash_256_64(seed, quotient)
                .to_fixed_bytes()
                .into_iter()
                .map(u64::from)
        })
        .zip(0..)
    {
        let shuffled_index_of_index = compute_shuffled_index::<P>(attempt % total, total, seed)
            .try_conv::<usize>()
            .expect("shuffled_index_of_index fits in usize because it is less than indices.len()");

        let candidate_index = indices
            .get(shuffled_index_of_index)
            .expect("compute_shuffled_index returns a value less than indices.len()");

        if effective_balance(candidate_index).try_mul(max_random_byte)?
            >= P::MAX_EFFECTIVE_BALANCE.try_mul(random_byte)?
        {
            return Ok(candidate_index);
        }
    }

    Err(Error::FailedToSelectProposer.into())
}

fn compute_proposer_index_post_electra<P: Preset>(
    effective_balance: impl Fn(ValidatorIndex) -> Gwei,
    indices: &PackedIndices,
    seed: H256,
) -> Result<ValidatorIndex> {
    let total = indices
        .len()
        .try_conv::<u64>()?
        .pipe(NonZeroU64::new)
        .ok_or(Error::NoActiveValidators)?;

    let max_random_value = u64::from(u16::MAX);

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
        let shuffled_index_of_index = compute_shuffled_index::<P>(attempt % total, total, seed)
            .try_conv::<usize>()
            .expect("shuffled_index_of_index fits in usize because it is less than indices.len()");

        let candidate_index = indices
            .get(shuffled_index_of_index)
            .expect("compute_shuffled_index returns a value less than indices.len()");

        if effective_balance(candidate_index).try_mul(max_random_value)?
            >= P::MAX_EFFECTIVE_BALANCE_ELECTRA.try_mul(random_value)?
        {
            return Ok(candidate_index);
        }
    }

    Err(Error::FailedToSelectProposer.into())
}

pub(crate) fn compute_proposer_index<P: Preset>(
    config: &Config,
    state: &impl BeaconState<P>,
    indices: &PackedIndices,
    seed: H256,
    epoch: Epoch,
) -> Result<ValidatorIndex> {
    let effective_balance = |candidate_index| {
        state
            .validators()
            .effective_balance(candidate_index)
            .expect("candidate_index was produced by enumerating active validators")
    };

    if state.is_post_electra() || epoch >= config.electra_fork_epoch {
        compute_proposer_index_post_electra::<P>(effective_balance, indices, seed)
    } else {
        compute_proposer_index_pre_electra::<P>(effective_balance, indices, seed)
    }
}

pub(crate) fn compute_proposer_index_from_balances<P: Preset>(
    config: &Config,
    effective_balances: &[Gwei],
    indices: &PackedIndices,
    seed: H256,
    epoch: Epoch,
) -> Result<ValidatorIndex> {
    let effective_balance = |candidate_index: ValidatorIndex| {
        candidate_index
            .try_conv::<usize>()
            .ok()
            .and_then(|candidate_index| effective_balances.get(candidate_index))
            .copied()
            .expect("candidate_index was produced by enumerating active validators")
    };

    if epoch >= config.electra_fork_epoch {
        compute_proposer_index_post_electra::<P>(effective_balance, indices, seed)
    } else {
        compute_proposer_index_pre_electra::<P>(effective_balance, indices, seed)
    }
}

/// [`compute_subnet_for_attestation`](https://github.com/ethereum/consensus-specs/blob/v1.3.0/specs/phase0/validator.md#broadcast-attestation)
///
/// [Modified in PQ] to use `ATTESTATION_SUBNET_COUNT_PQ`.
pub fn compute_subnet_for_attestation<P: Preset>(
    config: &Config,
    committees_per_slot: u64,
    slot: Slot,
    committee_index: CommitteeIndex,
) -> Result<SubnetId> {
    ensure!(
        committee_index < committees_per_slot,
        Error::CommitteeIndexOutOfBounds,
    );

    let slots_since_epoch_start = slots_since_epoch_start::<P>(slot);
    let committees_since_epoch_start = committees_per_slot.try_mul(slots_since_epoch_start)?;

    let subnet_count = config.attestation_subnet_count_at(config.phase_at_slot::<P>(slot));

    Ok(committees_since_epoch_start.try_add(committee_index)? % subnet_count)
}

/// [`compute_subnet_for_blob_sidecar`](https://github.com/ethereum/consensus-specs/blob/v1.4.0-beta.1/specs/deneb/validator.md#sidecar)
pub fn compute_subnet_for_blob_sidecar<P: Preset>(
    config: &Config,
    blob_sidecar: &BlobSidecar<P>,
) -> SubnetId {
    let phase = config.phase_at_slot::<P>(blob_sidecar.signed_block_header.message.slot);

    blob_sidecar.index % config.blob_sidecar_subnet_count(phase)
}

// source: https://github.com/ethereum/consensus-specs/pull/3574/files/cebf78a83e6fc8fa237daf4264b9ca0fe61473f4#diff-96cf4db15bede3d60f04584fb25339507c35755959159cdbe19d760ca92de109R106
#[must_use]
pub const fn compute_subnet_for_data_column_sidecar(
    config: &Config,
    column_index: ColumnIndex,
) -> SubnetId {
    match column_index.checked_rem(config.data_column_sidecar_subnet_count) {
        Some(v) => v,
        None => 0,
    }
}

/// [`compute_subnets_for_sync_committee`](https://github.com/ethereum/consensus-specs/blob/v1.7.0-beta.5/specs/altair/validator.md#broadcast-sync-committee-message)
///
/// `slot` is the message slot.
/// `state` must contain the current or next sync committee for `slot + 1`.
pub fn compute_subnets_for_sync_committee<P: Preset>(
    state: &(impl PostAltairBeaconState<P> + ?Sized),
    slot: Slot,
    validator_index: ValidatorIndex,
) -> Result<BitVector<SyncCommitteeSubnetCount>> {
    let next_slot_epoch = compute_epoch_at_slot::<P>(slot.try_add(1)?);

    let sync_committee = if sync_committee_period::<P>(accessors::get_current_epoch(state))
        == sync_committee_period::<P>(next_slot_epoch)
    {
        state.current_sync_committee()
    } else {
        state.next_sync_committee()
    };

    let target_pubkey = state.validators().pubkey(validator_index)?;

    let mut subnets = BitVector::default();

    sync_committee
        .pubkeys
        .iter()
        .enumerate()
        .filter(|(_, pubkey)| *pubkey == target_pubkey)
        .map(|(position, _)| position.div_typenum::<SyncSubcommitteeSize<P>>())
        .for_each(|position| subnets.set(position, true));

    Ok(subnets)
}

/// [`compute_subscribed_subnets`](https://github.com/ethereum/consensus-specs/blob/v1.4.0-beta.2/specs/phase0/p2p-interface.md#attestation-subnet-subscription)
pub fn compute_subscribed_subnets<P: Preset>(
    node_id: NodeId,
    config: &Config,
    epoch: Epoch,
) -> Result<impl Iterator<Item = SubnetId>> {
    let phase = config.phase_at_epoch(epoch);
    let prefix_bits = config.attestation_subnet_prefix_bits_at(phase);
    let subnet_count = config.attestation_subnet_count_at(phase);

    let node_id_prefix = node_id
        .shr(NodeId::BITS.try_sub(u16::from(prefix_bits))?)
        .try_into()?;

    let node_offset = node_id % config.epochs_per_subnet_subscription;

    let permutation_seed = node_offset
        .try_add(Uint256::from_u64(epoch))?
        .div(config.epochs_per_subnet_subscription)
        .try_into()
        .map(hashing::hash_64)?;

    let permutated_prefix_maximum = 1_u64
        .checked_shl(prefix_bits.into())
        .ok_or(Error::PermutatedPrefixMaximumOverflow)?
        .try_into()?;

    let permutated_prefix =
        compute_shuffled_index::<P>(node_id_prefix, permutated_prefix_maximum, permutation_seed);

    let cutoff = permutated_prefix
        .checked_add(config.subnets_per_node)
        .ok_or(Error::SubnetIdOverflow)?;

    Ok((permutated_prefix..cutoff).map(move |index| index % subnet_count))
}

pub fn next_subnet_subscription_epoch<P: Preset>(
    node_id: NodeId,
    config: &Config,
    current_epoch: Epoch,
) -> Result<Epoch> {
    let current_subscribed_subnets =
        compute_subscribed_subnets::<P>(node_id, config, current_epoch)?.collect_vec();

    let mut epoch = current_epoch.try_add(1)?;

    while compute_subscribed_subnets::<P>(node_id, config, epoch)?.collect_vec()
        == current_subscribed_subnets
    {
        epoch = epoch.try_add(1)?;
    }

    Ok(epoch)
}

/// [`compute_time_at_slot`] and [`compute_timestamp_at_slot`].
///
/// The two functions do the same thing as long as [`GENESIS_SLOT`] is 0.
/// [`compute_timestamp_at_slot`] was originally an exact duplicate of [`compute_time_at_slot`].
/// See:
/// - <https://github.com/ethereum/consensus-specs/commit/0dec828d89c522aa2048e47f681eccb41b5fa282#diff-1ca740c05fe970719353cb1588c2158b04257ed260017d6464c315eeba35e099R162-R167>
/// - <https://github.com/ethereum/consensus-specs/commit/f6f36872d82d15e6b3ee2a9afc0fd949f4e9ad13>
/// - <https://github.com/ethereum/consensus-specs/commit/878b15df6ab8d56dd4499c45e2ddec4faa570910>
/// - <https://github.com/ethereum/consensus-specs/commit/65649c0383c886b11beac6f0fb58bad19ffc2f7e>
///
/// [`compute_time_at_slot`]:      https://github.com/ethereum/consensus-specs/blob/9839ed49346a85f95af4f8b0cb9c4d98b2308af8/specs/phase0/validator.md#get_eth1_data
/// [`compute_timestamp_at_slot`]: https://github.com/ethereum/consensus-specs/blob/9839ed49346a85f95af4f8b0cb9c4d98b2308af8/specs/bellatrix/beacon-chain.md#compute_timestamp_at_slot
pub fn compute_timestamp_at_slot<P: Preset>(
    config: &Config,
    state: &(impl BeaconState<P> + ?Sized),
    slot: Slot,
) -> Result<UnixSeconds> {
    let slots_since_genesis = slot.try_sub(GENESIS_SLOT)?;

    state
        .genesis_time()
        .try_add(slots_since_genesis.try_mul(config.slot_duration_ms.as_secs())?)
        .map_err(Into::into)
}

const COMMITTEE_COUNT_STAGE_EPOCHS: u64 = 8;

// Experimental committee rotation, for PQ devnet measurements only.
// Set once at startup. Unset, PQ uses `MAX_COMMITTEES_PER_SLOT_PQ` and no rotation.
static COMMITTEE_ROTATION: RwLock<Option<(u64, Vec<u64>)>> = RwLock::new(None);

/// Sets `X_MAX_COMMITTEE_COUNT_PER_SLOT` and `X_COMMITTEE_COUNTS`, rejecting values the spec
/// forbids instead of repairing them.
pub fn set_committee_rotation<P: Preset>(config: &Config) -> Result<()> {
    let cap = validate_committee_rotation::<P>(config)?;

    *COMMITTEE_ROTATION
        .write()
        .unwrap_or_else(PoisonError::into_inner) = Some((cap, config.x_committee_counts.clone()));

    Ok(())
}

fn validate_committee_rotation<P: Preset>(config: &Config) -> Result<u64> {
    let max_count = config.x_max_committee_count_per_slot.get();
    let counts = &config.x_committee_counts;

    // Only PQ reads the cap, so configs that never reach PQ may keep the mainnet default.
    ensure!(
        config.pq_fork_epoch == FAR_FUTURE_EPOCH || max_count <= P::MaxCommitteesPerSlotPq::U64,
        "X_MAX_COMMITTEE_COUNT_PER_SLOT {max_count} exceeds MAX_COMMITTEES_PER_SLOT_PQ {}",
        P::MaxCommitteesPerSlotPq::U64,
    );

    let cap = max_count.min(P::MaxCommitteesPerSlotPq::U64);

    ensure!(
        counts
            .iter()
            .all(|count| count.is_power_of_two() && *count <= cap),
        "X_COMMITTEE_COUNTS {counts:?} must hold powers of two no greater than {cap}",
    );

    ensure!(
        counts.iter().all_unique(),
        "X_COMMITTEE_COUNTS {counts:?} has duplicate entries",
    );

    Ok(cap)
}

/// [Modified in PQ] `get_committee_count_per_slot` with experimental committee rotation.
#[must_use]
pub fn committee_count_from_active_validator_count<P: Preset>(
    phase: Phase,
    epoch: Epoch,
    active_validator_count: u64,
) -> u64 {
    if phase < Phase::Pq {
        return static_committee_count::<P>(P::MaxCommitteesPerSlot::U64, active_validator_count);
    }

    match COMMITTEE_ROTATION
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .as_ref()
    {
        Some((cap, counts)) => pq_committee_count::<P>(*cap, counts, epoch, active_validator_count),
        None => static_committee_count::<P>(P::MaxCommitteesPerSlotPq::U64, active_validator_count),
    }
}

fn pq_committee_count<P: Preset>(
    cap: u64,
    counts: &[u64],
    epoch: Epoch,
    active_validator_count: u64,
) -> u64 {
    if let Some(stage_count) = NonZeroUsize::new(counts.len())
        && let Ok(stage) = usize::try_from(epoch / COMMITTEE_COUNT_STAGE_EPOCHS)
    {
        return counts[stage % stage_count];
    }

    static_committee_count::<P>(cap, active_validator_count)
}

fn static_committee_count<P: Preset>(cap: u64, active_validator_count: u64) -> u64 {
    (active_validator_count.div_typenum::<P::SlotsPerEpoch>() / P::TARGET_COMMITTEE_SIZE)
        .clamp(1, cap)
}

// <https://github.com/ethereum/consensus-specs/blob/dc17b1e2b6a4ec3a2104c277a33abae75a43b0fa/specs/phase0/validator.md#bls_withdrawal_prefix>
#[must_use]
pub fn bls_withdrawal_credentials(public_key: PublicKeyBytes) -> H256 {
    let mut withdrawal_credentials = hashing::hash_384(public_key);
    withdrawal_credentials[..BLS_WITHDRAWAL_PREFIX.len()].copy_from_slice(BLS_WITHDRAWAL_PREFIX);
    withdrawal_credentials
}

// <https://github.com/ethereum/consensus-specs/blob/dc17b1e2b6a4ec3a2104c277a33abae75a43b0fa/specs/phase0/validator.md#eth1_address_withdrawal_prefix>
#[must_use]
pub fn eth1_address_withdrawal_credentials(address: ExecutionAddress) -> H256 {
    let mut withdrawal_credentials = H256::zero();

    withdrawal_credentials[..ETH1_ADDRESS_WITHDRAWAL_PREFIX.len()]
        .copy_from_slice(ETH1_ADDRESS_WITHDRAWAL_PREFIX);

    withdrawal_credentials[PREFIX_LEN..].copy_from_slice(address.as_bytes());

    withdrawal_credentials
}

#[must_use]
pub fn vec_of_default<P: Preset, T: Clone + Default>(state: &impl BeaconState<P>) -> Vec<T> {
    vec![T::default(); state.validators().len_usize()]
}

/// [`kzg_commitment_to_versioned_hash`](https://github.com/ethereum/consensus-specs/blob/v1.4.0-beta.1/specs/deneb/beacon-chain.md#kzg_commitment_to_versioned_hash)
#[must_use]
pub fn kzg_commitment_to_versioned_hash(kzg_commitment: KzgCommitment) -> VersionedHash {
    // TODO(feature/deneb): Implement `AsRef` directly on `KzgCommitment` like with `PublicKeyBytes`.
    //                      See the TODO in `types::deneb::primitives`.
    struct Wrapper(KzgCommitment);

    impl AsRef<[u8; 48]> for Wrapper {
        fn as_ref(&self) -> &[u8; 48] {
            self.0.as_fixed_bytes()
        }
    }

    let mut versioned_hash = hashing::hash_384(Wrapper(kzg_commitment));
    versioned_hash[..VERSIONED_HASH_VERSION_KZG.len()].copy_from_slice(VERSIONED_HASH_VERSION_KZG);
    versioned_hash
}

pub fn deneb_kzg_commitment_inclusion_proof<P: Preset, B>(
    body: &B,
    commitment_index: BlobIndex,
) -> Result<BlobCommitmentInclusionProof<P>>
where
    B: BlockBodyWithBlobKzgCommitments<P>
        + BlockBodyWithBlsToExecutionChanges<P>
        + BlockBodyWithSyncAggregate<P>
        + BlockBodyWithExecutionPayload<P>
        + ?Sized,
{
    let depth = P::KzgCommitmentInclusionProofDepth::USIZE;

    let mut proof = ContiguousVector::default();
    let mut merkle_tree = MerkleTree::<BlobCommitmentTreeDepth<P>>::default();

    let chunks = body
        .blob_kzg_commitments()
        .iter()
        .map(SszHash::hash_tree_root);

    let commitment_indices = 0..body.blob_kzg_commitments().len_usize();
    let proof_indices = commitment_index.try_into()?..commitment_index.try_add(1)?.try_into()?;

    let subproof = merkle_tree
        .extend_and_construct_proofs(chunks, commitment_indices, proof_indices)
        .exactly_one()
        .ok()
        .expect("exactly one proof is requested");

    // The first 13 or 5 nodes are computed from other elements of `body.blob_kzg_commitments`.
    proof[..depth.try_sub(4)?].copy_from_slice(subproof.as_slice());

    // The last 4 nodes are computed from other fields of `body`.
    proof[depth.try_sub(4)?] = body.bls_to_execution_changes().hash_tree_root();

    proof[depth.try_sub(3)?] = hashing::hash_256_256(
        body.sync_aggregate().hash_tree_root(),
        body.execution_payload().hash_tree_root(),
    );

    proof[depth.try_sub(2)?] = ZERO_HASHES[2];

    proof[depth.try_sub(1)?] = hashing::hash_256_256(
        hashing::hash_256_256(
            hashing::hash_256_256(
                body.randao_reveal().hash_tree_root(),
                body.eth1_data().hash_tree_root(),
            ),
            hashing::hash_256_256(body.graffiti(), body.proposer_slashings().hash_tree_root()),
        ),
        hashing::hash_256_256(
            hashing::hash_256_256(body.attester_slashings_root(), body.attestations_root()),
            hashing::hash_256_256(
                body.deposits().hash_tree_root(),
                body.voluntary_exits().hash_tree_root(),
            ),
        ),
    );

    Ok(proof)
}

pub fn electra_kzg_commitment_inclusion_proof<P: Preset, B>(
    body: &B,
    commitment_index: BlobIndex,
) -> Result<BlobCommitmentInclusionProof<P>>
where
    B: BlockBodyWithBlobKzgCommitments<P>
        + BlockBodyWithBlsToExecutionChanges<P>
        + BlockBodyWithSyncAggregate<P>
        + BlockBodyWithExecutionPayload<P>
        + BlockBodyWithExecutionRequests<P>
        + ?Sized,
{
    let depth = P::KzgCommitmentInclusionProofDepth::USIZE;

    let mut proof = ContiguousVector::default();
    let mut merkle_tree = MerkleTree::<BlobCommitmentTreeDepth<P>>::default();

    let chunks = body
        .blob_kzg_commitments()
        .iter()
        .map(SszHash::hash_tree_root);

    let commitment_indices = 0..body.blob_kzg_commitments().len_usize();
    let proof_indices = commitment_index.try_into()?..commitment_index.try_add(1)?.try_into()?;

    let subproof = merkle_tree
        .extend_and_construct_proofs(chunks, commitment_indices, proof_indices)
        .exactly_one()
        .ok()
        .expect("exactly one proof is requested");

    // The first 13 or 5 nodes are computed from other elements of `body.blob_kzg_commitments`.
    proof[..depth.try_sub(4)?].copy_from_slice(subproof.as_slice());

    // The last 4 nodes are computed from other fields of `body`.
    proof[depth.try_sub(4)?] = body.bls_to_execution_changes().hash_tree_root();

    proof[depth.try_sub(3)?] = hashing::hash_256_256(
        body.sync_aggregate().hash_tree_root(),
        body.execution_payload().hash_tree_root(),
    );

    proof[depth.try_sub(2)?] = hashing::hash_256_256(
        hashing::hash_256_256(body.execution_requests().hash_tree_root(), ZERO_HASHES[0]),
        ZERO_HASHES[1],
    );

    proof[depth.try_sub(1)?] = hashing::hash_256_256(
        hashing::hash_256_256(
            hashing::hash_256_256(
                body.randao_reveal().hash_tree_root(),
                body.eth1_data().hash_tree_root(),
            ),
            hashing::hash_256_256(body.graffiti(), body.proposer_slashings().hash_tree_root()),
        ),
        hashing::hash_256_256(
            hashing::hash_256_256(body.attester_slashings_root(), body.attestations_root()),
            hashing::hash_256_256(
                body.deposits().hash_tree_root(),
                body.voluntary_exits().hash_tree_root(),
            ),
        ),
    );

    Ok(proof)
}

pub fn kzg_commitments_inclusion_proof<P: Preset, B>(
    body: &B,
) -> Result<BlobCommitmentsInclusionProof<P>>
where
    B: BlockBodyWithSyncAggregate<P>
        + BlockBodyWithBlsToExecutionChanges<P>
        + BlockBodyWithExecutionPayload<P>
        + BlockBodyWithExecutionRequests<P>
        + ?Sized,
{
    let depth = P::KzgCommitmentsInclusionProofDepth::USIZE;
    let mut proof = BlobCommitmentsInclusionProof::<P>::default();

    proof[depth.try_sub(4)?] = body.bls_to_execution_changes().hash_tree_root();

    proof[depth.try_sub(3)?] = hashing::hash_256_256(
        body.sync_aggregate().hash_tree_root(),
        body.execution_payload().hash_tree_root(),
    );

    proof[depth.try_sub(2)?] = hashing::hash_256_256(
        hashing::hash_256_256(body.execution_requests().hash_tree_root(), ZERO_HASHES[0]),
        ZERO_HASHES[1],
    );

    proof[depth.try_sub(1)?] = hashing::hash_256_256(
        hashing::hash_256_256(
            hashing::hash_256_256(
                body.randao_reveal().hash_tree_root(),
                body.eth1_data().hash_tree_root(),
            ),
            hashing::hash_256_256(body.graffiti(), body.proposer_slashings().hash_tree_root()),
        ),
        hashing::hash_256_256(
            hashing::hash_256_256(body.attester_slashings_root(), body.attestations_root()),
            hashing::hash_256_256(
                body.deposits().hash_tree_root(),
                body.voluntary_exits().hash_tree_root(),
            ),
        ),
    );

    Ok(proof)
}

pub fn blob_serve_range_slot<P: Preset>(
    config: &Config,
    current_slot: Slot,
    storage_mode: StorageMode,
) -> Slot {
    let current_epoch = compute_epoch_at_slot::<P>(current_slot);

    let epoch = config.deneb_fork_epoch.max(
        current_epoch
            .checked_sub(storage_mode.min_epochs_for_blob_sidecars_requests(config))
            .unwrap_or(GENESIS_EPOCH),
    );

    compute_start_slot_at_epoch::<P>(epoch)
}

#[must_use]
pub fn block_serve_range_slot<P: Preset>(config: &Config, current_slot: Slot) -> Slot {
    let current_epoch = compute_epoch_at_slot::<P>(current_slot);
    let phase = config.phase_at_epoch(current_epoch);

    let epoch = current_epoch
        .checked_sub(config.min_epochs_for_block_requests(phase))
        .unwrap_or(GENESIS_EPOCH);

    compute_start_slot_at_epoch::<P>(epoch)
}

pub fn construct_blob_sidecar<P: Preset>(
    block: &SignedBeaconBlock<P>,
    signed_block_header: SignedBeaconBlockHeader,
    index: BlobIndex,
    blob: Blob<P>,
    kzg_commitment: KzgCommitment,
    kzg_proof: KzgProof,
) -> Result<BlobSidecar<P>> {
    let kzg_commitment_inclusion_proof = match block {
        SignedBeaconBlock::Deneb(block) => {
            deneb_kzg_commitment_inclusion_proof(&block.message.body, index)?
        }
        SignedBeaconBlock::Electra(block) => {
            electra_kzg_commitment_inclusion_proof(&block.message.body, index)?
        }
        SignedBeaconBlock::Fulu(block) => {
            electra_kzg_commitment_inclusion_proof(&block.message.body, index)?
        }
        SignedBeaconBlock::Gloas(_) | SignedBeaconBlock::Pq(_) => {
            let message = block.message();

            return Err(Error::BlobsForPostGloasBlock {
                root: message.hash_tree_root(),
                slot: message.slot(),
            }
            .into());
        }
        SignedBeaconBlock::Phase0(_)
        | SignedBeaconBlock::Altair(_)
        | SignedBeaconBlock::Bellatrix(_)
        | SignedBeaconBlock::Capella(_) => {
            let message = block.message();

            return Err(Error::BlobsForPreDenebBlock {
                root: message.hash_tree_root(),
                slot: message.slot(),
            }
            .into());
        }
    };

    Ok(BlobSidecar {
        index,
        blob,
        kzg_commitment,
        kzg_proof,
        signed_block_header,
        kzg_commitment_inclusion_proof,
    })
}

pub fn construct_blob_sidecars<P: Preset>(
    block: &SignedBeaconBlock<P>,
    blobs: impl IntoIterator<Item = Blob<P>>,
    proofs: impl IntoIterator<Item = KzgProof>,
) -> Result<Vec<BlobSidecar<P>>> {
    // it is being used in `blob_sidecars` beacon API, which deprecated in Fulu, and no longer
    // supported start from Gloas
    let Some(body) = block.message().body().with_blob_kzg_commitments() else {
        return Ok(vec![]);
    };

    let Some(signed_block_header) = block.to_header().pre_pq() else {
        return Ok(vec![]);
    };

    let commitments = body.blob_kzg_commitments().into_iter().copied();

    izip!(0.., blobs, proofs, commitments)
        .map(|(index, blob, kzg_proof, kzg_commitment)| {
            construct_blob_sidecar(
                block,
                signed_block_header,
                index,
                blob,
                kzg_commitment,
                kzg_proof,
            )
        })
        .collect()
}

#[must_use]
pub fn committee_index<P: Preset>(attestation: &Attestation<P>) -> CommitteeIndex {
    match attestation {
        Attestation::Phase0(attestation) => attestation.data.index,
        Attestation::Electra(attestation) => get_committee_indices::<P>(attestation.committee_bits)
            .next()
            .unwrap_or_default(),
        Attestation::Gloas(attestation) => get_committee_indices::<P>(attestation.committee_bits)
            .next()
            .unwrap_or_default(),
        Attestation::Single(attestation) => attestation.committee_index,
        Attestation::Pq(attestation) => pq::get_committee_indices(attestation)
            .next()
            .unwrap_or_default(),
        Attestation::PqSingle(attestation) => attestation.committee_index,
    }
}

pub fn get_committee_indices<P: Preset>(
    committee_bits: BitVector<P::MaxCommitteesPerSlot>,
) -> impl Iterator<Item = CommitteeIndex> {
    committee_bits
        .into_iter()
        .zip(0..)
        .filter_map(|(present, committee_index)| present.then_some(committee_index))
}

// > Get max effective balance for ``validator``.
#[must_use]
pub fn get_max_effective_balance<P: Preset>(validator: &PartialValidator) -> Gwei {
    if predicates::has_compounding_withdrawal_credential(validator) {
        P::MAX_EFFECTIVE_BALANCE_ELECTRA
    } else {
        P::MIN_ACTIVATION_BALANCE
    }
}

pub fn parse_graffiti(string: &str) -> Result<H256> {
    ensure!(string.len() <= H256::len_bytes(), Error::GraffitiTooLong);

    let mut graffiti = H256::zero();
    graffiti[..string.len()].copy_from_slice(string.as_bytes());

    Ok(graffiti)
}

pub fn data_column_serve_range_slot<P: Preset>(
    config: &Config,
    current_slot: Slot,
    storage_mode: StorageMode,
) -> Slot {
    let current_epoch = compute_epoch_at_slot::<P>(current_slot);
    let epoch = config.fulu_fork_epoch.max(
        current_epoch
            .checked_sub(storage_mode.min_epochs_for_data_column_sidecars_requests(config))
            .unwrap_or(GENESIS_EPOCH),
    );

    compute_start_slot_at_epoch::<P>(epoch)
}

#[must_use]
pub fn data_availability_serve_range_slot<P: Preset>(
    config: &Config,
    slot: Slot,
    current_slot: Slot,
    storage_mode: StorageMode,
) -> Slot {
    if config.phase_at_slot::<P>(slot).is_peerdas_activated() {
        data_column_serve_range_slot::<P>(config, current_slot, storage_mode)
    } else {
        blob_serve_range_slot::<P>(config, current_slot, storage_mode)
    }
}

pub fn compute_matrix_for_data_column_sidecar<P: Preset>(
    data_column_sidecar: &Arc<DataColumnSidecar<P>>,
) -> Vec<MatrixEntry<P>> {
    let column = data_column_sidecar.column();
    let column_index = data_column_sidecar.index();
    let blob_count = column.len_u64();

    izip!(0..blob_count, column, data_column_sidecar.kzg_proofs())
        .map(|(row_index, cell, kzg_proof)| MatrixEntry {
            row_index,
            column_index,
            cell: cell.clone(),
            kzg_proof: *kzg_proof,
        })
        .collect()
}

pub fn compute_proposer_indices<P: Preset>(
    config: &Config,
    state: &impl BeaconState<P>,
    epoch: Epoch,
    seed: H256,
    indices: &PackedIndices,
) -> Result<Vec<ValidatorIndex>> {
    let start_slot = compute_start_slot_at_epoch::<P>(epoch);

    (0..P::SlotsPerEpoch::U64)
        .map(|i| {
            let seed = hashing::hash_256_64(seed, start_slot.try_add(i)?);

            if state.is_post_gloas() {
                compute_balance_weighted_selection(state, indices, seed, 1, true)
                    .map(|validators| validators[0])
            } else {
                compute_proposer_index(config, state, indices, seed, epoch)
            }
        })
        .collect::<Result<_>>()
}

pub fn compute_balance_weighted_selection<P: Preset>(
    state: &(impl BeaconState<P> + ?Sized),
    indices: &PackedIndices,
    seed: H256,
    size: usize,
    shuffle_indices: bool,
) -> Result<Vec<ValidatorIndex>> {
    let total = indices
        .len()
        .try_conv::<u64>()?
        .pipe(NonZeroU64::new)
        .ok_or(Error::NoActiveValidators)?;

    let max_random_value = u64::from(u16::MAX);
    let mut random_bytes = [0u8; 32];
    let mut selected = vec![];
    let mut i = 0u64;

    while selected.len() < size {
        let offset = usize::try_from((i % 16).try_mul(2)?)?;

        if offset == 0 {
            random_bytes = *hashing::hash_256_64(seed, i / 16).as_fixed_bytes();
        }

        let mut next_index = (i % total)
            .try_conv::<usize>()
            .expect("next_index fits in usize because it is less than indices.len()");

        if shuffle_indices {
            next_index = compute_shuffled_index::<P>(next_index as u64, total, seed)
                .try_conv::<usize>()
                .expect("next_index fits in usize because it is less than indices.len()");
        }

        let candidate_index = indices
            .get(next_index)
            .expect("compute_balance_weighted_selection returns a value less than indices.len()");

        let random_value = u64::from(u16::from_le_bytes([
            random_bytes[offset],
            random_bytes[offset.try_add(1)?],
        ]));

        let effective_balance = state.validators().effective_balance(candidate_index)?;

        if effective_balance.try_mul(max_random_value)?
            >= P::MAX_EFFECTIVE_BALANCE_ELECTRA.try_mul(random_value)?
        {
            selected.push(candidate_index);
        }

        i = i.try_add(1)?;
    }

    Ok(selected)
}

#[must_use]
pub const fn convert_builder_index_to_validator_index(
    builder_index: BuilderIndex,
) -> ValidatorIndex {
    builder_index | BUILDER_INDEX_FLAG
}

#[must_use]
pub const fn convert_validator_index_to_builder_index(
    validator_index: ValidatorIndex,
) -> BuilderIndex {
    validator_index & !BUILDER_INDEX_FLAG
}

#[must_use]
pub fn maybe_builder_index(validator_index: ValidatorIndex) -> Option<BuilderIndex> {
    let is_builder_index = (validator_index & BUILDER_INDEX_FLAG) != 0;

    is_builder_index.then_some(convert_validator_index_to_builder_index(validator_index))
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use hex_literal::hex;
    use itertools::iproduct;
    use nonzero_ext::nonzero;
    use types::{
        nonstandard::{Phase, RelativeEpoch},
        phase0::{
            beacon_state::BeaconState as Phase0BeaconState,
            consts::{
                AttestationSubnetCount, DOMAIN_BEACON_ATTESTER, FAR_FUTURE_EPOCH, GENESIS_EPOCH,
            },
            containers::Validator,
        },
        preset::{Mainnet, Minimal},
    };

    use super::*;

    #[test_case::test_case(1 << 16, 16; "65,536 validators")]
    #[test_case::test_case(1 << 15, 8;  "32,768 validators")]
    #[test_case::test_case(8192, 2;     "8,192 validators")]
    #[test_case::test_case(64, 1;       "64 validators")]
    fn static_pq_committee_count(active_validator_count: u64, expected: u64) {
        assert_eq!(
            pq_committee_count::<Mainnet>(16, &[], 0, active_validator_count),
            expected,
        );
    }

    #[test]
    fn static_pq_committee_count_is_capped() {
        assert_eq!(pq_committee_count::<Mainnet>(4, &[], 0, 1 << 20), 4);
    }

    #[test_case::test_case(0, 16;  "first stage")]
    #[test_case::test_case(7, 16;  "end of first stage")]
    #[test_case::test_case(8, 8;   "second stage")]
    #[test_case::test_case(39, 1;  "last stage")]
    #[test_case::test_case(40, 16; "wraps around")]
    fn pq_committee_count_rotates_every_8_epochs(epoch: Epoch, expected: u64) {
        assert_eq!(
            pq_committee_count::<Mainnet>(16, &[16, 8, 4, 2, 1], epoch, 64),
            expected,
        );
    }

    #[test_case::test_case(16, &[16, 8, 4, 2, 1] => Some(16); "devnet schedule")]
    #[test_case::test_case(16, &[] => Some(16);              "rotation disabled")]
    #[test_case::test_case(4, &[2, 4] => Some(4);            "custom order")]
    #[test_case::test_case(4, &[8] => None;                  "count above cap")]
    #[test_case::test_case(16, &[3, 1] => None;              "not a power of two")]
    #[test_case::test_case(16, &[0] => None;                 "zero")]
    #[test_case::test_case(16, &[2, 2] => None;              "duplicate")]
    fn committee_rotation_validation(max_count: u64, counts: &[u64]) -> Option<u64> {
        let config = Config {
            pq_fork_epoch: GENESIS_EPOCH,
            x_max_committee_count_per_slot: NonZeroU64::new(max_count)
                .expect("test cap is nonzero"),
            x_committee_counts: counts.to_vec(),
            ..Config::mainnet()
        };

        validate_committee_rotation::<Mainnet>(&config).ok()
    }

    #[test]
    fn committee_rotation_rejects_cap_above_preset() {
        let config = Config {
            pq_fork_epoch: GENESIS_EPOCH,
            x_committee_counts: vec![4, 2, 1],
            ..Config::mainnet()
        };

        validate_committee_rotation::<Minimal>(&config).expect_err("cap 16 exceeds minimal");

        assert_eq!(
            validate_committee_rotation::<Minimal>(&Config::minimal()).ok(),
            Some(4),
        );
    }

    #[test]
    fn test_epoch_at_slot() {
        assert_eq!(compute_epoch_at_slot::<Minimal>(9), 1);
        assert_eq!(compute_epoch_at_slot::<Minimal>(8), 1);
        assert_eq!(compute_epoch_at_slot::<Minimal>(7), 0);
    }

    #[test]
    fn test_start_slot_at_epoch() {
        assert_eq!(compute_start_slot_at_epoch::<Minimal>(1), 8);
    }

    #[test]
    fn test_activation_exit_epoch() -> Result<()> {
        assert_eq!(compute_activation_exit_epoch::<Minimal>(1)?, 6);
        Ok(())
    }

    #[test]
    fn test_compute_domain() {
        assert_eq!(
            compute_domain(
                &Config::minimal(),
                DOMAIN_BEACON_ATTESTER,
                Some(hex!("00000001").into()),
                None,
            ),
            hex!("0100000018ae4ccbda9538839d79bb18ca09e23e24ae8c1550f56cbb3d84b053").into()
        );
    }

    #[test]
    fn test_compute_shuffled_index_in_range() {
        let index_count = nonzero!(25_u64);

        let shuffled_index = compute_shuffled_index::<Minimal>(2, index_count, H256::random());

        assert!(shuffled_index < index_count.get());
    }

    #[test]
    fn test_compute_proposer_index_in_range() -> Result<()> {
        let validator = Validator {
            effective_balance: Minimal::MAX_EFFECTIVE_BALANCE,
            exit_epoch: FAR_FUTURE_EPOCH,
            withdrawable_epoch: FAR_FUTURE_EPOCH,
            ..Validator::default()
        };

        let state = Phase0BeaconState::<Minimal> {
            validators: [validator.clone(), validator].try_into()?,
            ..Phase0BeaconState::default()
        };

        let proposer_index = compute_proposer_index(
            &Config::minimal(),
            &state,
            accessors::active_validator_indices_ordered(&state, RelativeEpoch::Current)?,
            H256::random(),
            compute_epoch_at_slot::<Minimal>(state.slot()),
        )?;

        assert!(proposer_index < 2);

        Ok(())
    }

    #[test]
    fn pq_attestation_subnets_are_below_the_pq_subnet_count() -> Result<()> {
        let config = Config::minimal().start_and_stay_in(Phase::Pq);
        let subnet_count = config.attestation_subnet_count_pq.get();

        assert_eq!(config.attestation_subnet_prefix_bits_at(Phase::Pq), 4);

        for slot in 0..<Minimal as Preset>::SlotsPerEpoch::U64 {
            for committee_index in 0..4 {
                let subnet =
                    compute_subnet_for_attestation::<Minimal>(&config, 4, slot, committee_index)?;
                assert!(subnet < subnet_count);
            }
        }

        for node_id in [Uint256::ZERO, Uint256::MAX] {
            for subnet in compute_subscribed_subnets::<Minimal>(node_id, &config, 0)? {
                assert!(subnet < subnet_count);
            }
        }

        Ok(())
    }

    #[test]
    fn test_compute_subscribed_subnets_does_not_panic() {
        let node_ids = [NodeId::ZERO, NodeId::MAX];

        let configs = [
            Arc::new(Config::minimal()),
            {
                let mut config = Config::minimal();
                config.attestation_subnet_extra_bits = u8::MAX - AttestationSubnetCount::U8;
                Arc::new(config)
            },
            {
                let mut config = Config::minimal();
                config.attestation_subnet_extra_bits = u8::MAX;
                Arc::new(config)
            },
            {
                let mut config = Config::minimal();
                config.epochs_per_subnet_subscription = NonZeroU64::MIN;
                Arc::new(config)
            },
            {
                let mut config = Config::minimal();
                config.epochs_per_subnet_subscription = NonZeroU64::MAX;
                Arc::new(config)
            },
            {
                let mut config = Config::minimal();
                config.subnets_per_node = u64::MIN;
                Arc::new(config)
            },
            {
                let mut config = Config::minimal();
                config.subnets_per_node = u64::MAX;
                Arc::new(config)
            },
        ];

        let epochs = [GENESIS_EPOCH, FAR_FUTURE_EPOCH];

        for (node_id, config, epoch) in iproduct!(node_ids, configs, epochs) {
            compute_subscribed_subnets::<Minimal>(node_id, &config, epoch).ok();
        }
    }

    #[test]
    fn test_next_subnet_subscription_epoch() -> Result<()> {
        let node_id = NodeId::from_u64(123_456);
        let config = Config::mainnet();

        for epoch in [100_000, 200_000, 300_000] {
            let current_subscribed_subnets =
                compute_subscribed_subnets::<Mainnet>(node_id, &config, epoch)?.collect_vec();

            let next_subscription_epoch =
                next_subnet_subscription_epoch::<Mainnet>(node_id, &config, epoch)?;

            assert_eq!(
                current_subscribed_subnets,
                compute_subscribed_subnets::<Mainnet>(
                    node_id,
                    &config,
                    next_subscription_epoch - 1
                )?
                .collect_vec(),
            );

            assert_ne!(
                current_subscribed_subnets,
                compute_subscribed_subnets::<Mainnet>(node_id, &config, next_subscription_epoch)?
                    .collect_vec(),
            );
        }

        Ok(())
    }
}
