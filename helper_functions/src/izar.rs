//! Helpers added or modified by PQ (`specs/_features/pq/beacon-chain.md`).

use core::num::NonZeroU64;
use std::{collections::HashSet, sync::Arc};

use anyhow::{Result, anyhow, ensure};
use arithmetic::{U64Ext as _, UsizeExt as _};
use bls::PublicKeyBytes;
use itertools::Itertools as _;
#[cfg(feature = "metrics")]
use prometheus_metrics::METRICS;
#[cfg(not(target_os = "zkvm"))]
use rayon::iter::ParallelIterator as _;
use ssz::{H256, Hc, ProgressiveList, SszHash, SszList as _};
use tap::TryConv as _;
use tiny_keccak::{Hasher as _, Keccak, Shake};
use try_from_iterator::TryFromIterator as _;
use typenum::Unsigned as _;
use types::{
    config::Config,
    electra::containers::PendingDeposit,
    gloas::primitives::BuilderIndex,
    izar::{
        beacon_state::{BeaconState as IzarBeaconState, PtcIzar, PtcWindowIzar},
        consts::{
            ATTESTING_SET_EPOCHS, DOMAIN_ORBIT, LEGACY_DEPOSIT_PUBKEY_DOMAIN,
            LEGACY_VRF_ROOT_DOMAIN, LEGACY_XMSS_PUBKEY_DOMAIN, VRF_LEAF_DOMAIN,
        },
        containers::{
            Attestation, AttesterSlashing, AttestingSet, BeaconBlockBody, IndexedAttestation,
            SingleAttestation,
        },
        primitives::{AttestingSetIndices, VrfProof, VrfRoot, XmssSignatures},
        validator_list::unpadded_pubkey,
    },
    phase0::{
        consts::{DOMAIN_BEACON_ATTESTER, FAR_FUTURE_EPOCH, GENESIS_EPOCH},
        containers::AttestationData,
        primitives::{Domain, Epoch, Gwei, Slot, ValidatorIndex},
    },
    preset::Preset,
    traits::{BeaconState, PostGloasBeaconState, SszValidatorList as _},
};
use xmss::{Bytes40, MESSAGE_SIZE, Message, XmssPublicKey, XmssSignature};

use crate::{
    accessors, electra,
    error::{Error, SignatureKind},
    misc, par_iter, predicates,
};

/// [`shake256`](https://github.com/ethereum/consensus-specs/blob/v1.7.2/specs/izar/beacon-chain.md#new-shake256)
#[must_use]
pub fn shake256(parts: &[&[u8]]) -> Bytes40 {
    let mut hasher = Shake::v256();

    for part in parts {
        hasher.update(part);
    }

    let mut output = [0; MESSAGE_SIZE];
    hasher.finalize(&mut output);
    Bytes40::from_array(output)
}

/// `keccak256(data) + Bytes8()`, the form every Izar use of `keccak256` takes.
fn padded_keccak256(parts: &[&[u8]]) -> Bytes40 {
    let mut hasher = Keccak::v256();

    for part in parts {
        hasher.update(part);
    }

    let mut output = [0; MESSAGE_SIZE];
    hasher.finalize(&mut output[..H256::len_bytes()]);
    Bytes40::from_array(output)
}

/// [`compute_signing_root`](https://github.com/ethereum/consensus-specs/blob/v1.7.2/specs/izar/beacon-chain.md#modified-compute_signing_root)
#[must_use]
pub fn compute_signing_root(object: &(impl SszHash + ?Sized), domain: Domain) -> Message {
    signing_root_message(misc::compute_signing_root(object, domain))
}

/// The 40 bytes leanXMSS signs for a 32-byte signing root.
#[must_use]
pub fn signing_root_message(signing_root: H256) -> Message {
    let mut message = [0; MESSAGE_SIZE];
    message[..H256::len_bytes()].copy_from_slice(signing_root.as_bytes());
    message
}

/// [`is_legacy_pubkey`](https://github.com/ethereum/consensus-specs/blob/v1.7.2/specs/izar/beacon-chain.md#new-is_legacy_pubkey)
#[must_use]
pub fn is_legacy_pubkey(pubkey: &PublicKeyBytes) -> bool {
    unpadded_pubkey(pubkey).is_none()
}

/// [`compute_legacy_xmss_pubkey`](https://github.com/ethereum/consensus-specs/blob/v1.7.2/specs/izar/beacon-chain.md#new-compute_legacy_xmss_pubkey)
#[must_use]
pub fn compute_legacy_xmss_pubkey(pubkey: &PublicKeyBytes) -> XmssPublicKey {
    XmssPublicKey::from_array(
        *padded_keccak256(&[pubkey.as_bytes(), &[LEGACY_XMSS_PUBKEY_DOMAIN]]).as_array(),
    )
}

/// [`compute_legacy_vrf_root`](https://github.com/ethereum/consensus-specs/blob/v1.7.2/specs/izar/beacon-chain.md#new-compute_legacy_vrf_root)
#[must_use]
pub fn compute_legacy_vrf_root(pubkey: &PublicKeyBytes) -> VrfRoot {
    padded_keccak256(&[pubkey.as_bytes(), &[LEGACY_VRF_ROOT_DOMAIN]])
}

/// [`compute_deposit_pubkey`](https://github.com/ethereum/consensus-specs/blob/v1.7.2/specs/izar/beacon-chain.md#new-compute_deposit_pubkey)
#[must_use]
pub fn compute_deposit_pubkey(
    pubkey: &PublicKeyBytes,
    withdrawal_credentials: H256,
) -> XmssPublicKey {
    unpadded_pubkey(pubkey).unwrap_or_else(|| {
        let digest = padded_keccak256(&[
            pubkey.as_bytes(),
            withdrawal_credentials.as_bytes(),
            &[LEGACY_DEPOSIT_PUBKEY_DOMAIN],
        ]);

        XmssPublicKey::from_array(*digest.as_array())
    })
}

/// [`compute_deposit_vrf_root`](https://github.com/ethereum/consensus-specs/blob/v1.7.2/specs/izar/beacon-chain.md#new-compute_deposit_vrf_root)
#[must_use]
pub fn compute_deposit_vrf_root(deposit: &PendingDeposit) -> VrfRoot {
    if is_legacy_pubkey(&deposit.pubkey) {
        return compute_legacy_vrf_root(&deposit.pubkey);
    }

    vrf_root_from_signature_field(deposit.signature.as_bytes())
}

/// The first 40 bytes of a deposit's 96-byte signature field, which hold the VRF root in PQ.
#[must_use]
pub fn vrf_root_from_signature_field(signature: &[u8]) -> VrfRoot {
    let mut bytes = [0; MESSAGE_SIZE];
    bytes.copy_from_slice(&signature[..MESSAGE_SIZE]);
    VrfRoot::from_array(bytes)
}

/// [`compute_vrf_leaf`](https://github.com/ethereum/consensus-specs/blob/v1.7.2/specs/izar/beacon-chain.md#new-compute_vrf_leaf)
#[must_use]
pub fn compute_vrf_leaf(secret: Bytes40, index: u64) -> Bytes40 {
    shake256(&[VRF_LEAF_DOMAIN, secret.as_array(), &index.to_le_bytes()])
}

/// [`is_valid_vrf_proof`](https://github.com/ethereum/consensus-specs/blob/v1.7.2/specs/izar/beacon-chain.md#new-is_valid_vrf_proof)
/// with the VRF root of the validator.
#[must_use]
pub fn is_valid_vrf_proof(vrf_root: VrfRoot, slot: Slot, proof: &VrfProof) -> bool {
    let (secret, branch) = proof
        .split_first()
        .expect("a VRF proof always has VRF_TREE_DEPTH + 1 entries");

    vrf_root_from_branch(*secret, slot, branch) == vrf_root
}

/// The root of a VRF tree whose leaf at `index` commits to `secret`, given the leaf's branch.
pub(crate) fn vrf_root_from_branch(secret: Bytes40, index: u64, branch: &[Bytes40]) -> Bytes40 {
    branch.iter().zip(0..).fold(
        compute_vrf_leaf(secret, index),
        |value, (sibling, height)| {
            if index >> height & 1 == 1 {
                shake256(&[sibling.as_array(), value.as_array()])
            } else {
                shake256(&[value.as_array(), sibling.as_array()])
            }
        },
    )
}

/// The XMSS public key of the validator at `index`. PQ states keep keys padded to 48 bytes.
/// Fails for a BLS key, as held by a state from before PQ.
pub fn validator_pubkey<P: Preset>(
    state: &(impl BeaconState<P> + ?Sized),
    index: ValidatorIndex,
) -> Result<XmssPublicKey> {
    unpadded_pubkey(state.validators().pubkey(index)?)
        .ok_or_else(|| Error::ValidatorPubkeyNotXmss { index }.into())
}

/// The XMSS public key of the builder at `index`. PQ states keep keys padded to 48 bytes.
pub fn builder_pubkey<P: Preset>(
    state: &(impl PostGloasBeaconState<P> + ?Sized),
    index: BuilderIndex,
) -> Result<XmssPublicKey> {
    unpadded_pubkey(&state.builders().get(index)?.pubkey)
        .ok_or_else(|| Error::BuilderPubkeyNotXmss { index }.into())
}

/// `xmss_verify` that fails with the kind of signature.
pub fn verify_signature(
    public_key: &XmssPublicKey,
    message: &Message,
    signature: &XmssSignature,
    kind: SignatureKind,
) -> Result<()> {
    ensure!(
        xmss::verify(public_key, message, signature),
        Error::SignatureInvalid(kind),
    );

    Ok(())
}

/// [`get_attesting_indices`](https://github.com/ethereum/consensus-specs/blob/eda0e51e7f/specs/electra/beacon-chain.md#modified-get_attesting_indices)
/// for a PQ attestation. The indices are unordered.
pub fn get_attesting_indices<P: Preset>(
    state: &impl BeaconState<P>,
    attestation: &Attestation<P>,
) -> Result<Vec<ValidatorIndex>> {
    electra::get_attesting_indices_from_bits(
        state,
        attestation.data.slot,
        attestation.committee_bits,
        &attestation.aggregation_bits,
    )
}

/// [`get_indexed_attestation`](https://github.com/ethereum/consensus-specs/blob/eda0e51e7f/specs/electra/beacon-chain.md#modified-get_indexed_attestation)
/// for a PQ attestation.
pub fn get_indexed_attestation<P: Preset>(
    state: &impl BeaconState<P>,
    attestation: &Attestation<P>,
) -> Result<IndexedAttestation<P>> {
    let mut attesting_indices = get_attesting_indices(state, attestation)?;

    attesting_indices.sort_unstable();

    Ok(IndexedAttestation {
        attesting_indices: ProgressiveList::try_from_iter(attesting_indices)?,
        data: attestation.data,
        signature: attestation.signature.clone(),
    })
}

/// The checks of [`is_valid_indexed_attestation`] other than signatures.
///
/// [`is_valid_indexed_attestation`]: https://github.com/ethereum/consensus-specs/blob/v1.7.2/specs/izar/beacon-chain.md#modified-is_valid_indexed_attestation
pub fn validate_indexed_attestation_structure<P: Preset>(
    attesting_indices: &[ValidatorIndex],
    signatures: &XmssSignatures<P>,
) -> Result<()> {
    // > Verify indices are sorted and unique
    ensure!(
        !attesting_indices.is_empty()
            && attesting_indices
                .iter()
                .tuple_windows()
                .all(|(previous, next)| previous < next),
        Error::AttestingIndicesNotSortedAndUnique,
    );

    // > Verify one signature for each index
    ensure!(
        signatures.len_usize() == attesting_indices.len(),
        Error::AttestationSignatureCountMismatch {
            signatures: signatures.len_usize(),
            attesting_indices: attesting_indices.len(),
        },
    );

    Ok(())
}

/// [`is_valid_indexed_attestation`](https://github.com/ethereum/consensus-specs/blob/v1.7.2/specs/izar/beacon-chain.md#modified-is_valid_indexed_attestation)
/// for the parts of an indexed attestation. Signatures are verified in parallel.
pub fn validate_indexed_attestation<P: Preset>(
    config: &Config,
    state: &(impl BeaconState<P> + ?Sized),
    attesting_indices: &[ValidatorIndex],
    data: AttestationData,
    signatures: &XmssSignatures<P>,
) -> Result<()> {
    validate_indexed_attestation_structure::<P>(attesting_indices, signatures)?;

    let domain = accessors::get_domain(
        config,
        state,
        DOMAIN_BEACON_ATTESTER,
        Some(data.target.epoch),
    );
    let message = compute_signing_root(&data, domain);

    let pairs = attesting_indices
        .iter()
        .zip(signatures)
        .map(|(index, signature)| Ok((validator_pubkey(state, *index)?, signature)))
        .collect::<Result<Vec<_>>>()?;

    let valid = par_iter!(pairs)
        .all(|(public_key, signature)| xmss::verify(public_key, &message, signature));

    ensure!(valid, Error::SignatureInvalid(SignatureKind::Attestation));

    Ok(())
}

/// [`is_valid_indexed_attestation`] of `get_indexed_attestation(state, attestation)` without
/// copying its signatures. Returns the sorted attesting indices.
///
/// Signatures are only checked if `verify_signatures` is set.
///
/// [`is_valid_indexed_attestation`]: https://github.com/ethereum/consensus-specs/blob/v1.7.2/specs/izar/beacon-chain.md#modified-is_valid_indexed_attestation
pub fn validate_attestation<P: Preset>(
    config: &Config,
    state: &impl BeaconState<P>,
    attestation: &Attestation<P>,
    verify_signatures: bool,
) -> Result<Vec<ValidatorIndex>> {
    let mut indices = get_attesting_indices(state, attestation)?;

    indices.sort_unstable();

    if verify_signatures {
        validate_indexed_attestation(
            config,
            state,
            &indices,
            attestation.data,
            &attestation.signature,
        )?;
    } else {
        validate_indexed_attestation_structure::<P>(&indices, &attestation.signature)?;
    }

    Ok(indices)
}

/// The indices in both attestations of a PQ attester slashing, in order.
pub fn slashable_indices<P: Preset>(
    attester_slashing: &AttesterSlashing<P>,
) -> impl Iterator<Item = ValidatorIndex> + '_ {
    attester_slashing
        .attestation_1
        .attesting_indices
        .iter()
        .merge_join_by(&attester_slashing.attestation_2.attesting_indices, Ord::cmp)
        .filter_map(itertools::EitherOrBoth::both)
        .map(|(index, _)| *index)
}

/// `attester_slashing` with only the attesters in `indices`.
#[must_use]
pub fn restrict_attester_slashing<P: Preset>(
    attester_slashing: &AttesterSlashing<P>,
    indices: &HashSet<ValidatorIndex>,
) -> AttesterSlashing<P> {
    let restrict = |attestation: &IndexedAttestation<P>| {
        let (attesting_indices, signatures): (Vec<_>, Vec<_>) = attestation
            .attesting_indices
            .iter()
            .copied()
            .zip(&attestation.signature)
            .filter(|(index, _)| indices.contains(index))
            .map(|(index, signature)| (index, signature.clone()))
            .unzip();

        IndexedAttestation {
            attesting_indices: ProgressiveList::try_from_iter(attesting_indices)
                .expect("a subset of the attesters fits"),
            data: attestation.data,
            signature: ProgressiveList::try_from_iter(signatures)
                .expect("a subset of the signatures fits"),
        }
    };

    AttesterSlashing {
        attestation_1: restrict(&attester_slashing.attestation_1),
        attestation_2: restrict(&attester_slashing.attestation_2),
    }
}

/// The signature check of a single PQ attestation.
pub fn verify_single_attestation<P: Preset>(
    config: &Config,
    state: &(impl BeaconState<P> + ?Sized),
    attestation: &SingleAttestation,
) -> Result<()> {
    let domain = accessors::get_domain(
        config,
        state,
        DOMAIN_BEACON_ATTESTER,
        Some(attestation.data.target.epoch),
    );

    let public_key = validator_pubkey(state, attestation.attester_index)?;
    let message = compute_signing_root(&attestation.data, domain);

    #[cfg(feature = "metrics")]
    let started_at = std::time::Instant::now();

    let result = verify_signature(
        &public_key,
        &message,
        &attestation.signature,
        SignatureKind::Attestation,
    );

    #[cfg(feature = "metrics")]
    if let Some(metrics) = METRICS.get() {
        metrics
            .pq_attestation_verification_time
            .observe(started_at.elapsed().as_secs_f64());

        if result.is_ok() {
            metrics.pq_attestation_signatures_valid.inc();
        } else {
            metrics.pq_attestation_signatures_invalid.inc();
        }
    }

    result
}

/// [`get_attesting_set`](https://github.com/ethereum/consensus-specs/blob/v1.7.2/specs/izar/beacon-chain.md#new-get_attesting_set)
pub fn get_attesting_set<P: Preset>(
    state: &(impl BeaconState<P> + ?Sized),
    epoch: Epoch,
) -> Result<&AttestingSet<P>> {
    let attesting_sets = state
        .post_gloas()
        .and_then(PostGloasBeaconState::attesting_sets)
        .ok_or(Error::AttestingSetsMissing)?;

    let attesting_set = attesting_sets
        .get(attesting_set_position(epoch)?)
        .ok_or(Error::AttestingSetUnavailable { epoch })?;

    ensure!(
        attesting_set.epoch == epoch,
        Error::AttestingSetUnavailable { epoch },
    );

    Ok(attesting_set)
}

/// The position of the attesting set of `epoch` in `BeaconState.attesting_sets`.
pub fn attesting_set_position(epoch: Epoch) -> Result<usize> {
    Ok(usize::try_from(epoch % ATTESTING_SET_EPOCHS)?)
}

/// `get_total_balance` of the core and orbit of `attesting_set`.
pub fn attesting_set_balance<P: Preset>(
    state: &(impl BeaconState<P> + ?Sized),
    attesting_set: &AttestingSet<P>,
) -> Result<Gwei> {
    total_balance(state, attesting_set_indices(attesting_set))
}

/// The core and orbit of `attesting_set`, in that order.
pub fn attesting_set_indices<P: Preset>(
    attesting_set: &AttestingSet<P>,
) -> impl Iterator<Item = ValidatorIndex> + '_ {
    IntoIterator::into_iter(&attesting_set.core)
        .chain(&attesting_set.orbit)
        .copied()
}

/// [`get_total_core_balance`](https://github.com/ethereum/consensus-specs/blob/v1.7.2/specs/izar/beacon-chain.md#new-get_total_core_balance)
pub fn get_total_core_balance<P: Preset>(state: &(impl BeaconState<P> + ?Sized)) -> Result<Gwei> {
    let attesting_set = get_attesting_set(state, accessors::get_current_epoch(state))?;
    total_balance(state, IntoIterator::into_iter(&attesting_set.core).copied())
}

/// [`get_fork_choice_indices`](https://github.com/ethereum/consensus-specs/blob/v1.7.2/specs/izar/fork-choice.md#new-get_fork_choice_indices)
pub fn get_fork_choice_indices<P: Preset>(
    state: &(impl BeaconState<P> + ?Sized),
) -> Result<HashSet<ValidatorIndex>> {
    let core = &get_attesting_set(state, accessors::get_current_epoch(state))?.core;
    Ok(core.into_iter().copied().collect())
}

// `get_total_balance` for indices that are known to be unique.
fn total_balance<P: Preset>(
    state: &(impl BeaconState<P> + ?Sized),
    indices: impl IntoIterator<Item = ValidatorIndex>,
) -> Result<Gwei> {
    let mut balance: Gwei = 0;

    for index in indices {
        balance = balance.try_add(state.validators().effective_balance(index)?)?;
    }

    Ok(balance.max(P::EFFECTIVE_BALANCE_INCREMENT.get()))
}

/// [`get_attesting_candidates`](https://github.com/ethereum/consensus-specs/blob/v1.7.2/specs/izar/beacon-chain.md#new-get_attesting_candidates)
#[must_use]
pub fn get_attesting_candidates<P: Preset>(
    state: &(impl BeaconState<P> + ?Sized),
    epoch: Epoch,
) -> Vec<ValidatorIndex> {
    (0..)
        .zip(state.validators().partial_validators())
        .filter(|(_, validator)| predicates::is_active_validator(validator, epoch))
        .filter(|(_, validator)| !validator.slashed)
        .map(|(index, _)| index)
        .collect()
}

/// [`get_core_entry_churn_limit`](https://github.com/ethereum/consensus-specs/blob/v1.7.2/specs/izar/beacon-chain.md#new-get_core_entry_churn_limit)
/// with the total active balance passed in.
///
/// Callers in epoch processing must pass a fresh balance, since effective balances change before
/// `process_attesting_set_update` and the cached one would be stale.
#[must_use]
pub fn get_core_entry_churn_limit<P: Preset>(config: &Config, total_active_balance: Gwei) -> Gwei {
    accessors::compute_exit_churn_limit::<P>(config, total_active_balance)
}

/// [`get_core_rank`](https://github.com/ethereum/consensus-specs/blob/v1.7.2/specs/izar/beacon-chain.md#new-get_core_rank)
/// with the `DOMAIN_ORBIT` seed of the epoch passed in. Lower ranks come first.
fn core_rank<P: Preset>(
    state: &(impl BeaconState<P> + ?Sized),
    seed: H256,
    index: ValidatorIndex,
) -> Result<(Gwei, u64, ValidatorIndex)> {
    let effective_balance = state.validators().effective_balance(index)?;
    let hash = hashing::hash_256_64(seed, index);
    let tiebreaker = u64::from_le_bytes(hash[..8].try_into()?);

    Ok((
        P::MAX_EFFECTIVE_BALANCE_IZAR.saturating_sub(effective_balance),
        tiebreaker,
        index,
    ))
}

// The lowest-ranked `limit` of `indices`, in rank order.
fn top_ranked<P: Preset>(
    state: &(impl BeaconState<P> + ?Sized),
    epoch: Epoch,
    indices: impl IntoIterator<Item = ValidatorIndex>,
    limit: usize,
) -> Result<Vec<ValidatorIndex>> {
    let seed = accessors::get_seed_by_epoch(state, epoch, DOMAIN_ORBIT)?;

    let mut ranked = indices
        .into_iter()
        .map(|index| core_rank(state, seed, index))
        .collect::<Result<Vec<_>>>()?;

    if ranked.len() > limit {
        ranked.select_nth_unstable(limit);
        ranked.truncate(limit);
    }

    ranked.sort_unstable();

    Ok(ranked.into_iter().map(|(_, _, index)| index).collect())
}

fn is_exiting<P: Preset>(
    state: &(impl BeaconState<P> + ?Sized),
    index: ValidatorIndex,
) -> Result<bool> {
    Ok(state.validators().partial_validator(index)?.exit_epoch != FAR_FUTURE_EPOCH)
}

/// [`compute_core_indices_and_update_churn`](https://github.com/ethereum/consensus-specs/blob/v1.7.2/specs/izar/beacon-chain.md#new-compute_core_indices_and_update_churn)
pub fn compute_core_indices_and_update_churn<P: Preset>(
    config: &Config,
    state: &mut IzarBeaconState<P>,
    epoch: Epoch,
) -> Result<Vec<ValidatorIndex>> {
    let core_size = usize::try_from(config.core_size)?;

    // > Core validators stay while active, slashed ones until their exit epoch
    let mut core = vec![];

    for index in &get_attesting_set(state, epoch.try_sub(1)?)?.core {
        let validator = state.validators().partial_validator(*index)?;

        if predicates::is_active_validator(validator, epoch) {
            core.push(*index);
        }
    }

    // > During an inactivity leak no validator enters a non-empty core
    if predicates::is_in_inactivity_leak(state)? && !core.is_empty() {
        return Ok(core);
    }

    let current_attesting_set = get_attesting_set(state, accessors::get_current_epoch(state))?;
    let total_active_balance = attesting_set_balance(state, current_attesting_set)?;

    let mut budget = state
        .core_entry_balance
        .try_add(get_core_entry_churn_limit::<P>(
            config,
            total_active_balance,
        ))?;

    // > The target core is the top of the core and the non-exiting candidates
    let core_indices = core.iter().copied().collect::<HashSet<_>>();
    let mut eligible = core.clone();

    for index in get_attesting_candidates(state, epoch) {
        if !core_indices.contains(&index) && !is_exiting(state, index)? {
            eligible.push(index);
        }
    }

    // > Target validators outside the core enter in rank order while the budget lasts
    let entrants = top_ranked(state, epoch, eligible, core_size)?
        .into_iter()
        .filter(|index| !core_indices.contains(index))
        .collect_vec();

    let mut staying = top_ranked(state, epoch, core, usize::MAX)?;
    let mut admitted = vec![];

    for index in entrants.iter().copied() {
        // > Each entrant takes a free seat or displaces the lowest-ranked core validator,
        // > which counts twice
        let is_core_full = staying.len().try_add(admitted.len())? >= core_size;

        let displaced_balance = match staying.last() {
            Some(displaced) if is_core_full => state.validators().effective_balance(*displaced)?,
            _ => 0,
        };

        let cost = state
            .validators()
            .effective_balance(index)?
            .try_add(displaced_balance.try_mul(2)?)?;

        if cost > budget {
            break;
        }

        if is_core_full {
            staying.pop();
        }

        admitted.push(index);
        budget = budget.try_sub(cost)?;
    }

    // > The leftover budget is kept only while an entrant waits
    state.core_entry_balance = if admitted.len() < entrants.len() {
        budget
    } else {
        0
    };

    top_ranked(state, epoch, staying.into_iter().chain(admitted), core_size)
}

/// [`compute_orbit_indices`](https://github.com/ethereum/consensus-specs/blob/v1.7.2/specs/izar/beacon-chain.md#new-compute_orbit_indices)
pub fn compute_orbit_indices<P: Preset>(
    config: &Config,
    state: &(impl BeaconState<P> + ?Sized),
    epoch: Epoch,
    orbit_candidates: &[ValidatorIndex],
) -> Result<Vec<ValidatorIndex>> {
    let Some(total) = NonZeroU64::new(orbit_candidates.len().try_into()?) else {
        return Ok(vec![]);
    };

    let seed = accessors::get_seed_by_epoch(state, epoch, DOMAIN_ORBIT)?;

    let mut orbit = (0..config.orbit_size.min(total.get()))
        .map(|i| {
            let position = misc::compute_shuffled_index::<P>(i, total, seed);

            orbit_candidates
                .get(usize::try_from(position)?)
                .copied()
                .ok_or_else(|| anyhow!("compute_shuffled_index returns an index below total"))
        })
        .collect::<Result<Vec<_>>>()?;

    orbit.sort_unstable();

    Ok(orbit)
}

/// The attesting set of `epoch` for a `core`, with the orbit drawn from the remaining candidates.
pub fn compute_attesting_set<P: Preset>(
    config: &Config,
    state: &(impl BeaconState<P> + ?Sized),
    epoch: Epoch,
    core: Vec<ValidatorIndex>,
) -> Result<AttestingSet<P>> {
    let core_indices = core.iter().copied().collect::<HashSet<_>>();

    let orbit_candidates = get_attesting_candidates(state, epoch)
        .into_iter()
        .filter(|index| !core_indices.contains(index))
        .collect_vec();

    let orbit = compute_orbit_indices(config, state, epoch, &orbit_candidates)?;

    Ok(AttestingSet {
        epoch,
        core: AttestingSetIndices::<P>::try_from_iter(core)?,
        orbit: AttestingSetIndices::<P>::try_from_iter(orbit)?,
        orbit_candidate_count: orbit_candidates.len().try_into()?,
    })
}

/// [`initialize_attesting_sets`](https://github.com/ethereum/consensus-specs/blob/v1.7.2/specs/izar/fork.md#new-initialize_attesting_sets)
pub fn initialize_attesting_sets<P: Preset>(
    config: &Config,
    state: &mut IzarBeaconState<P>,
) -> Result<()> {
    let epoch = accessors::get_current_epoch(state);
    let mut attesting_sets = state.attesting_sets.as_ref().as_ref().clone();

    if epoch > GENESIS_EPOCH {
        let previous_epoch = epoch.try_sub(1)?;

        attesting_sets[attesting_set_position(previous_epoch)?] = AttestingSet {
            epoch: previous_epoch,
            ..AttestingSet::default()
        };
    }

    let mut eligible = vec![];

    for index in get_attesting_candidates(state, epoch) {
        if !is_exiting(state, index)? {
            eligible.push(index);
        }
    }

    let upgrade_core = top_ranked(state, epoch, eligible, usize::try_from(config.core_size)?)?;

    for next_epoch in [epoch, epoch.try_add(1)?] {
        attesting_sets[attesting_set_position(next_epoch)?] =
            compute_attesting_set(config, state, next_epoch, upgrade_core.clone())?;
    }

    state.attesting_sets = Arc::new(Hc::from(attesting_sets));

    Ok(())
}

/// [`initialize_ptc_window`](https://github.com/ethereum/consensus-specs/blob/eda0e51e7f/specs/gloas/fork.md#new-initialize_ptc_window)
/// with the PQ `compute_ptc`.
pub fn initialize_ptc_window<P: Preset>(state: &IzarBeaconState<P>) -> Result<PtcWindowIzar<P>> {
    let current_epoch = accessors::get_current_epoch(state);
    let mut window = vec![PtcIzar::<P>::default(); P::SlotsPerEpoch::USIZE];

    for epoch in current_epoch..=current_epoch.try_add(P::MinSeedLookahead::U64)? {
        let (ptcs, _, _) = accessors::ptc_for_epoch_processing::<P, P::PtcSizeIzar>(state, epoch)?;
        window.extend(ptcs);
    }

    PtcWindowIzar::<P>::try_from_iter(window).map_err(Into::into)
}

/// Checks what the accessors assume of a PQ state that did not come from a state transition.
///
/// The state must hold the attesting sets of the previous, current and next epochs, their
/// indices must be in range and unique, and their orbits must be sorted.
pub fn validate_attesting_sets<P: Preset>(state: &IzarBeaconState<P>) -> Result<()> {
    let current_epoch = accessors::get_current_epoch(state);
    let previous_epoch = accessors::get_previous_epoch(state);
    let validator_count = state.validators.len_u64();

    for epoch in [previous_epoch, current_epoch, current_epoch.try_add(1)?] {
        let attesting_set = get_attesting_set(state, epoch)?;

        ensure!(
            attesting_set_indices(attesting_set).all(|index| index < validator_count),
            Error::AttestingSetIndexOutOfBounds { epoch },
        );

        ensure!(
            attesting_set
                .orbit
                .iter()
                .tuple_windows()
                .all(|(previous, next)| previous < next),
            Error::AttestingSetOrbitUnsorted { epoch },
        );

        // Core indices are unique and none of them is in the orbit.
        ensure!(
            attesting_set_indices(attesting_set).all_unique(),
            Error::AttestingSetIndicesRepeated { epoch },
        );
    }

    Ok(())
}

/// [`get_attester_base_reward`](https://github.com/ethereum/consensus-specs/blob/v1.7.2/specs/izar/beacon-chain.md#new-get_attester_base_reward)
pub fn get_attester_base_reward<P: Preset>(
    state: &impl BeaconState<P>,
    index: ValidatorIndex,
    epoch: Epoch,
    base_reward_per_increment: Gwei,
) -> Result<Gwei> {
    let base_reward = accessors::get_base_reward(state, index, base_reward_per_increment)?;
    let attesting_set = get_attesting_set(state, epoch)?;

    if attesting_set.orbit.binary_search(&index).is_err() {
        return Ok(base_reward);
    }

    scale_orbit_delta(base_reward, attesting_set)
}

/// A reward or penalty of an orbit validator, multiplied as in `get_flag_index_deltas`.
pub fn scale_orbit_delta<P: Preset>(delta: Gwei, attesting_set: &AttestingSet<P>) -> Result<Gwei> {
    let orbit_size = attesting_set.orbit.len_u64();

    delta
        .try_mul(attesting_set.orbit_candidate_count)?
        .checked_div(orbit_size)
        .ok_or_else(|| anyhow!("the orbit of a validator in it is not empty"))
}

/// The number of signatures one attester slashing carries.
#[must_use]
pub fn attester_slashing_signature_count<P: Preset>(
    attester_slashing: &AttesterSlashing<P>,
) -> u64 {
    attester_slashing
        .attestation_1
        .attesting_indices
        .len_u64()
        .saturating_add(attester_slashing.attestation_2.attesting_indices.len_u64())
}

/// [`get_attester_slashing_signature_count`](https://github.com/ethereum/consensus-specs/blob/v1.7.2/specs/izar/beacon-chain.md#new-get_attester_slashing_signature_count)
#[must_use]
pub fn get_attester_slashing_signature_count<P: Preset>(body: &BeaconBlockBody<P>) -> u64 {
    IntoIterator::into_iter(&body.attester_slashings)
        .map(attester_slashing_signature_count)
        .fold(0, u64::saturating_add)
}

/// [`get_attestation_signature_count`](https://github.com/ethereum/consensus-specs/blob/v1.7.2/specs/izar/beacon-chain.md#new-get_attestation_signature_count)
#[must_use]
pub fn get_attestation_signature_count<P: Preset>(body: &BeaconBlockBody<P>) -> u64 {
    IntoIterator::into_iter(&body.attestations)
        .map(|attestation| attestation.aggregation_bits.count_ones().try_conv::<u64>())
        .map(|count| count.unwrap_or(u64::MAX))
        .fold(
            get_attester_slashing_signature_count(body),
            u64::saturating_add,
        )
}

/// [`has_valid_signature_counts`](https://github.com/ethereum/consensus-specs/blob/v1.7.2/specs/izar/beacon-chain.md#new-has_valid_signature_counts)
#[must_use]
pub fn has_valid_signature_counts<P: Preset>(body: &BeaconBlockBody<P>) -> bool {
    get_attestation_signature_count(body) <= P::MAX_ATTESTATION_SIGNATURES_PER_BLOCK
        && get_attester_slashing_signature_count(body)
            <= P::MAX_ATTESTER_SLASHING_SIGNATURES_PER_BLOCK
}

/// [`get_orbit_attestation_signature_count`](https://github.com/ethereum/consensus-specs/blob/v1.7.2/specs/izar/beacon-chain.md#new-get_orbit_attestation_signature_count)
pub fn get_orbit_attestation_signature_count<P: Preset>(
    state: &impl BeaconState<P>,
    body: &BeaconBlockBody<P>,
) -> Result<u64> {
    let mut count: u64 = 0;

    for attestation in &body.attestations {
        let orbit = &get_attesting_set(state, attestation.data.target.epoch)?.orbit;

        let orbit_count = get_attesting_indices(state, attestation)?
            .iter()
            .filter(|index| orbit.binary_search(index).is_ok())
            .count();

        count = count.try_add(orbit_count.try_into()?)?;
    }

    Ok(count)
}

#[cfg(test)]
mod tests {
    use hex_literal::hex;
    use ssz::SszListMut as _;
    use types::{
        gloas::{
            beacon_state::BeaconState as GloasBeaconState, containers::Builder as GloasBuilder,
        },
        izar::validator_list::padded_pubkey,
        phase0::containers::Validator as Phase0Validator,
        preset::Minimal,
    };

    use super::*;

    // `shake_256(b"").hexdigest(40)` in Python.
    #[test]
    fn shake256_of_nothing() {
        assert_eq!(
            shake256(&[]),
            Bytes40::from_array(hex!(
                "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762fd75dc4ddd8c0f200"
            )),
        );
    }

    #[test]
    fn pubkeys_must_be_xmss() -> Result<()> {
        let xmss_pubkey = XmssPublicKey::from_array([3; xmss::PUBLIC_KEY_SIZE]);
        let bls_pubkey = PublicKeyBytes::repeat_byte(0x80);
        let mut state = GloasBeaconState::<Minimal>::default();

        for pubkey in [padded_pubkey(xmss_pubkey), bls_pubkey] {
            state.validators.push(Phase0Validator {
                pubkey,
                ..Phase0Validator::default()
            })?;

            state.builders.push(GloasBuilder {
                pubkey,
                ..GloasBuilder::default()
            })?;
        }

        assert_eq!(validator_pubkey(&state, 0)?, xmss_pubkey);
        assert_eq!(builder_pubkey(&state, 0)?, xmss_pubkey);
        assert!(matches!(
            validator_pubkey(&state, 1)
                .expect_err("a BLS key is not an XMSS key")
                .downcast_ref(),
            Some(Error::ValidatorPubkeyNotXmss { index: 1 }),
        ));

        assert!(matches!(
            builder_pubkey(&state, 1)
                .expect_err("a BLS key is not an XMSS key")
                .downcast_ref(),
            Some(Error::BuilderPubkeyNotXmss { index: 1 }),
        ));

        Ok(())
    }

    #[test]
    fn signing_root_message_pads_with_zeros() {
        let message = signing_root_message(H256::repeat_byte(0xab));

        assert_eq!(message[..32], [0xab; 32]);
        assert_eq!(message[32..], [0; 8]);
    }
}
