use core::{
    num::NonZeroU64,
    ops::{Div as _, Index as _},
};

use anyhow::{Result, bail, ensure};
use arithmetic::U64Ext as _;
use bit_field::BitField as _;
use bls::SignatureBytes;
use itertools::Itertools as _;
use pubkey_cache::PubkeyCache;
use ssz::{SszHash as _, SszList as _};
use tap::TryConv as _;
use typenum::Unsigned as _;
use types::{
    altair::consts::{SyncCommitteeSubnetCount, TARGET_AGGREGATORS_PER_SYNC_SUBCOMMITTEE},
    bellatrix::primitives::Gas,
    combined::BeaconState as CombinedBeaconState,
    config::Config,
    deneb::{containers::BlobSidecar, primitives::BlobIndex},
    electra::{consts::COMPOUNDING_WITHDRAWAL_PREFIX, containers::PendingDeposit},
    fulu::containers::DataColumnSidecar,
    gloas::{
        consts::BUILDER_WITHDRAWAL_PREFIX,
        containers::{
            Builder, BuilderDepositMessage, BuilderDepositRequest, IndexedPayloadAttestation,
        },
        primitives::BuilderIndex,
    },
    izar::validator_list::izar_execution_address,
    nonstandard::{PartialValidator, Phase},
    phase0::{
        consts::{ETH1_ADDRESS_WITHDRAWAL_PREFIX, FAR_FUTURE_EPOCH, TargetAggregatorsPerCommittee},
        containers::AttestationData,
        primitives::{CommitteeIndex, Epoch, Gwei, H256, Slot},
    },
    preset::Preset,
    traits::{
        BeaconState, BlockBodyWithExecutionPayload, IndexedAttestation, PostBellatrixBeaconState,
        PostGloasBeaconState,
    },
};

use crate::{
    accessors, deposit_signatures,
    error::{Error, SignatureKind},
    signing::{SignForAllForks as _, SignForSingleFork as _},
    verifier::Verifier,
};

// > Check if ``validator`` is active.
#[inline]
#[must_use]
pub const fn is_active_validator(validator: &PartialValidator, epoch: Epoch) -> bool {
    validator.activation_epoch <= epoch && epoch < validator.exit_epoch
}

// > Check if ``validator`` is eligible for activation.
#[must_use]
pub fn is_eligible_for_activation<P: Preset>(
    state: &impl BeaconState<P>,
    validator: &PartialValidator,
) -> bool {
    // > Placement in queue is finalized
    validator.activation_eligibility_epoch <= state.finalized_checkpoint().epoch
        // > Has not yet been activated
        && validator.activation_epoch == FAR_FUTURE_EPOCH
}

#[inline]
pub fn is_eligible_for_penalties(
    validator: &PartialValidator,
    previous_epoch: Epoch,
) -> Result<bool> {
    Ok(is_active_validator(validator, previous_epoch)
        || (validator.slashed && previous_epoch.try_add(1)? < validator.withdrawable_epoch))
}

// > Check if ``validator`` is slashable.
#[inline]
#[must_use]
pub const fn is_slashable_validator(validator: &PartialValidator, epoch: Epoch) -> bool {
    !validator.slashed
        && epoch < validator.withdrawable_epoch
        && validator.activation_epoch <= epoch
}

// > Check if ``data_1`` and ``data_2`` are slashable according to Casper FFG rules.
#[inline]
#[must_use]
pub fn is_slashable_attestation_data(data_1: AttestationData, data_2: AttestationData) -> bool {
    (data_1 != data_2 && data_1.target.epoch == data_2.target.epoch)
        || (data_1.source.epoch < data_2.source.epoch && data_2.target.epoch < data_1.target.epoch)
}

// This doesn't verify the signature when called directly with `MultiVerifier`.
// When calling directly, use `SingleVerifier` or call `finalize` manually.
pub fn validate_constructed_indexed_attestation<P: Preset>(
    config: &Config,
    pubkey_cache: &PubkeyCache,
    state: &impl BeaconState<P>,
    indexed_attestation: &impl IndexedAttestation<P>,
    verifier: impl Verifier,
) -> Result<()> {
    validate_indexed_attestation(
        config,
        pubkey_cache,
        state,
        indexed_attestation,
        verifier,
        false,
    )
}

pub fn validate_received_indexed_attestation<P: Preset>(
    config: &Config,
    pubkey_cache: &PubkeyCache,
    state: &impl BeaconState<P>,
    indexed_attestation: &impl IndexedAttestation<P>,
    verifier: impl Verifier,
) -> Result<()> {
    validate_indexed_attestation(
        config,
        pubkey_cache,
        state,
        indexed_attestation,
        verifier,
        true,
    )
}

fn validate_indexed_attestation<P: Preset>(
    config: &Config,
    pubkey_cache: &PubkeyCache,
    state: &impl BeaconState<P>,
    indexed_attestation: &impl IndexedAttestation<P>,
    mut verifier: impl Verifier,
    validate_indices_sorted_and_unique: bool,
) -> Result<()> {
    ensure!(
        indexed_attestation.attesting_indices().next().is_some(),
        Error::AttestationHasNoAttestingIndices
    );

    if validate_indices_sorted_and_unique {
        // > Verify indices are sorted and unique
        ensure!(
            indexed_attestation
                .attesting_indices()
                .tuple_windows()
                .all(|(a, b)| a < b),
            Error::AttestingIndicesNotSortedAndUnique,
        );
    }

    let validator_count = state.validators().len_u64();

    if let Some(index) = indexed_attestation
        .attesting_indices()
        .find(|index| *index >= validator_count)
    {
        bail!(Error::AttestingIndexOutOfBounds {
            index,
            validator_count,
        });
    }

    // > Verify aggregate signature
    itertools::process_results(
        indexed_attestation
            .attesting_indices()
            .map(|validator_index| {
                pubkey_cache.get_or_insert(*accessors::public_key(state, validator_index)?)
            }),
        |public_keys| {
            verifier.verify_aggregate(
                indexed_attestation.data().signing_root(config, state),
                indexed_attestation.signature(),
                public_keys,
                SignatureKind::Attestation,
            )
        },
    )?
}

/// <https://github.com/ethereum/consensus-specs/blob/5e83e60a594c1d855d1396b8e25fbf43af913577/specs/phase0/validator.md#aggregation-selection>
pub fn is_aggregator<P: Preset>(
    state: &impl BeaconState<P>,
    slot: Slot,
    committee_index: CommitteeIndex,
    slot_signature: SignatureBytes,
) -> Result<bool> {
    let committee = accessors::beacon_committee(state, slot, committee_index)?;

    is_aggregator_from_committee_length(committee.len(), slot_signature)
}

#[must_use]
pub fn is_valid_attestation_data_index(phase: Phase, index: u64) -> bool {
    if phase < Phase::Electra {
        true
    } else if phase < Phase::Gloas {
        index == 0
    } else {
        // Gloas repurposes the index as the payload vote.
        index < 2
    }
}

/// [`is_aggregator`] for a committee whose length is already known, as it is in attester duties.
pub fn is_aggregator_from_committee_length(
    committee_length: usize,
    slot_signature: SignatureBytes,
) -> Result<bool> {
    let dividend = hashing::hash_768(slot_signature)
        .index(..size_of::<u64>())
        .try_into()
        .map(u64::from_le_bytes)
        .expect("slice has the same length as u64");

    let modulo = committee_length
        .try_conv::<u64>()?
        .div(TargetAggregatorsPerCommittee::U64)
        .try_into()
        .unwrap_or(NonZeroU64::MIN);

    Ok(dividend.is_multiple_of(modulo.into()))
}

/// <https://github.com/ethereum/consensus-specs/blob/v1.1.0/specs/altair/validator.md#aggregation-selection>
#[must_use]
pub fn is_sync_committee_aggregator<P: Preset>(signature: SignatureBytes) -> bool {
    let dividend = hashing::hash_768(signature)
        .index(..size_of::<u64>())
        .try_into()
        .map(u64::from_le_bytes)
        .expect("slice has the same length as u64");

    let modulo = P::SyncCommitteeSize::U64
        .div_typenum::<SyncCommitteeSubnetCount>()
        .div(TARGET_AGGREGATORS_PER_SYNC_SUBCOMMITTEE)
        .try_into()
        .unwrap_or(NonZeroU64::MIN);

    dividend.is_multiple_of(modulo.into())
}

/// [`is_valid_merkle_branch`](https://github.com/ethereum/consensus-specs/blob/v1.4.0-beta.5/specs/phase0/beacon-chain.md#is_valid_merkle_branch)
#[must_use]
pub fn is_valid_merkle_branch(
    leaf: H256,
    branch: impl IntoIterator<Item = H256>,
    index: u64,
    root: H256,
) -> bool {
    let mut hash = leaf;

    for (height, node) in branch.into_iter().enumerate() {
        if index.get_bit(height) {
            hash = hashing::hash_256_256(node, hash);
        } else {
            hash = hashing::hash_256_256(hash, node);
        }
    }

    hash == root
}

/// [`verify_blob_sidecar_inclusion_proof`](https://github.com/ethereum/consensus-specs/blob/v1.4.0-beta.5/specs/deneb/p2p-interface.md#verify_blob_sidecar_inclusion_proof)
///
/// Renamed to match [`is_valid_merkle_branch`].
pub fn is_valid_blob_sidecar_inclusion_proof<P: Preset>(
    blob_sidecar: &BlobSidecar<P>,
) -> Result<bool> {
    // `consensus-specs` calls this `gindex`, but that is another misleading name.
    // This is NOT a generalized index.
    let index_at_commitment_depth = index_at_commitment_depth::<P>(blob_sidecar.index)?;

    Ok(is_valid_merkle_branch(
        blob_sidecar.kzg_commitment.hash_tree_root(),
        blob_sidecar.kzg_commitment_inclusion_proof,
        index_at_commitment_depth,
        blob_sidecar.signed_block_header.message.body_root,
    ))
}

#[must_use]
pub fn is_valid_data_column_sidecar_inclusion_proof<P: Preset>(
    data_column_sidecar: &DataColumnSidecar<P>,
) -> bool {
    // Fields in BeaconBlockBody before blob KZG commitments
    let index_at_commitment_depth = 11;

    is_valid_merkle_branch(
        data_column_sidecar.kzg_commitments.hash_tree_root(),
        data_column_sidecar.kzg_commitments_inclusion_proof,
        index_at_commitment_depth,
        data_column_sidecar.signed_block_header.message.body_root,
    )
}

/// <https://github.com/ethereum/consensus-specs/blob/f7da1a38347155589f5e0403ad3290ffb77f4da6/specs/phase0/beacon-chain.md#helpers>
pub fn is_in_inactivity_leak<P: Preset>(state: &impl BeaconState<P>) -> Result<bool> {
    accessors::get_finality_delay(state).map(|delay| delay > P::MIN_EPOCHS_TO_INACTIVITY_PENALTY)
}

/// <https://github.com/ethereum/consensus-specs/blob/8ae93b8265c66851e6140733a074916453dd2660/specs/bellatrix/beacon-chain.md#is_merge_transition_complete>
#[must_use]
pub fn is_merge_transition_complete<P: Preset>(
    state: &(impl PostBellatrixBeaconState<P> + ?Sized),
) -> bool {
    !state.latest_execution_payload_header().is_default_payload()
}

/// <https://github.com/ethereum/consensus-specs/blob/8ae93b8265c66851e6140733a074916453dd2660/specs/bellatrix/beacon-chain.md#is_merge_transition_block>
#[must_use]
pub fn is_merge_transition_block<P: Preset>(
    state: &CombinedBeaconState<P>,
    body: &(impl BlockBodyWithExecutionPayload<P> + ?Sized),
) -> bool {
    state.post_bellatrix().is_some_and(|state| {
        !is_merge_transition_complete(state) && !body.execution_payload().is_default_payload()
    })
}

// TODO(feature/disco-states-alternative-develop): The `state` parameter appears to be unused.
//                                                 Payloads cannot be empty after the Merge.
//                                                 Wait for a response from other developers.
/// <https://github.com/ethereum/consensus-specs/blob/8ae93b8265c66851e6140733a074916453dd2660/specs/bellatrix/beacon-chain.md#is_execution_enabled>
///
/// The [`is_merge_transition_complete`] call is needed to reject default payloads after the Merge,
/// but all test cases in `consensus-spec-tests` pass if it is removed.
#[must_use]
pub fn is_execution_enabled<P: Preset>(
    state: &(impl PostBellatrixBeaconState<P> + ?Sized),
    body: &(impl BlockBodyWithExecutionPayload<P> + ?Sized),
) -> bool {
    is_merge_transition_complete(state) || !body.execution_payload().is_default_payload()
}

/// [`has_eth1_withdrawal_credential`](https://github.com/ethereum/consensus-specs/blob/dc17b1e2b6a4ec3a2104c277a33abae75a43b0fa/specs/capella/beacon-chain.md#has_eth1_withdrawal_credential)
///
/// > Check if ``validator`` has an 0x01 prefixed "eth1" withdrawal credential.
#[must_use]
pub fn has_eth1_withdrawal_credential(validator: &PartialValidator) -> bool {
    validator
        .withdrawal_credentials
        .as_bytes()
        .starts_with(ETH1_ADDRESS_WITHDRAWAL_PREFIX)
}

pub fn index_at_commitment_depth<P: Preset>(commitment_index: BlobIndex) -> Result<u64> {
    // When using the minimal preset, `commitment_index` should be in the range `0..16`.
    // 16 is the value of `MAX_BLOB_COMMITMENTS_PER_BLOCK`.
    //
    // The Merkle tree that makes up Deneb `BeaconBlockBody` looks like this:
    // ```text
    // 1┬─2┬─4┬─8┬16 body.randao_reveal
    //  │  │  │  └17 body.eth1_data
    //  │  │  └─9┬18 body.graffiti
    //  │  │     └19 body.proposer_slashings
    //  │  └─5┬10┬20 body.attester_slashings
    //  │     │  └21 body.attestations
    //  │     └11┬22 body.deposits
    //  │        └23 body.voluntary_exits
    //  └─3──6┬12┬24 body.sync_aggregate
    //        │  └25 body.execution_payload
    //        └13┬26 body.bls_to_execution_changes
    //           └27 body.blob_kzg_commitments
    //
    // 27┬─54┬108┬216┬432┬864 body.blob_kzg_commitments[0]
    //   │   │   │   │   └865 body.blob_kzg_commitments[1]
    //   │   │   │   └433┬866 body.blob_kzg_commitments[2]
    //   │   │   │       └867 body.blob_kzg_commitments[3]
    //   │   │   └217┬434┬868 body.blob_kzg_commitments[4]
    //   │   │       │   └869 body.blob_kzg_commitments[5]
    //   │   │       └435┬870 body.blob_kzg_commitments[6]
    //   │   │           └871 body.blob_kzg_commitments[7]
    //   │   └109┬218┬436┬872 body.blob_kzg_commitments[8]
    //   │       │   │   └873 body.blob_kzg_commitments[9]
    //   │       │   └437┬874 body.blob_kzg_commitments[10]
    //   │       │       └875 body.blob_kzg_commitments[11]
    //   │       └219┬438┬876 body.blob_kzg_commitments[12]
    //   │           │   └877 body.blob_kzg_commitments[13]
    //   │           └439┬878 body.blob_kzg_commitments[14]
    //   │               └879 body.blob_kzg_commitments[15]
    //   └─55                 body.blob_kzg_commitments.len()
    // ```
    //
    // Indices in the diagram above are generalized indices.
    // `consensus-specs` uses them to define Merkle proofs.
    // They have some useful properties, but they cannot be used to verify proofs directly.
    // `is_valid_merkle_branch` requires indices like these:
    // ```text
    // ┄┬───┬───┬───┬352 body.blob_kzg_commitments[0]
    //  │   │   │   └353 body.blob_kzg_commitments[1]
    //  │   │   └───┬354 body.blob_kzg_commitments[2]
    //  │   │       └355 body.blob_kzg_commitments[3]
    //  │   └───┬───┬356 body.blob_kzg_commitments[4]
    //  │       │   └357 body.blob_kzg_commitments[5]
    //  │       └───┬358 body.blob_kzg_commitments[6]
    //  │           └359 body.blob_kzg_commitments[7]
    //  └───┬───┬───┬360 body.blob_kzg_commitments[8]
    //      │   │   └361 body.blob_kzg_commitments[9]
    //      │   └───┬362 body.blob_kzg_commitments[10]
    //      │       └363 body.blob_kzg_commitments[11]
    //      └───┬───┬364 body.blob_kzg_commitments[12]
    //          │   └365 body.blob_kzg_commitments[13]
    //          └───┬366 body.blob_kzg_commitments[14]
    //              └367 body.blob_kzg_commitments[15]
    // ```
    // The index of commitment 0 is offset by 352 because of preceding fields in `BeaconBlockBody`.
    let fields_before_blob_kzg_commitments: u64 = 11;
    let indices_per_field_without_length = P::MaxBlobCommitmentsPerBlock::U64;
    let indices_per_field_with_length = 2_u64.try_mul(indices_per_field_without_length)?;
    let index_of_commitment_0 =
        fields_before_blob_kzg_commitments.try_mul(indices_per_field_with_length)?;

    Ok(index_of_commitment_0.try_add(commitment_index)?)
}

#[must_use]
pub fn is_compounding_withdrawal_credential(withdrawal_credentials: H256) -> bool {
    withdrawal_credentials
        .as_bytes()
        .starts_with(COMPOUNDING_WITHDRAWAL_PREFIX)
}

// > Check if ``validator`` has an 0x02 prefixed "compounding" withdrawal credential.
#[must_use]
pub fn has_compounding_withdrawal_credential(validator: &PartialValidator) -> bool {
    is_compounding_withdrawal_credential(validator.withdrawal_credentials)
}

// > Check if ``validator`` has a 0x01 or 0x02 prefixed withdrawal credential.
//
// An Izar validator qualifies if it has an execution address. Before Izar, withdrawal credentials
// are the depositor's and may carry the prefix of Izar ones.
#[must_use]
pub fn has_execution_withdrawal_credential(validator: &PartialValidator, post_izar: bool) -> bool {
    if post_izar && let Some(address) = izar_execution_address(validator.withdrawal_credentials) {
        return !address.is_zero();
    }

    has_compounding_withdrawal_credential(validator) || has_eth1_withdrawal_credential(validator)
}

#[must_use]
pub fn is_builder_withdrawal_credential(withdrawal_credentials: H256) -> bool {
    withdrawal_credentials
        .as_bytes()
        .starts_with(BUILDER_WITHDRAWAL_PREFIX)
}

// >  Check if the builder is active.
#[inline]
#[must_use]
pub const fn is_active_builder(builder: &Builder, finalized_epoch: Epoch) -> bool {
    // Builder deposit has been finalized and has not initiated exit
    builder.deposit_epoch < finalized_epoch && builder.withdrawable_epoch == FAR_FUTURE_EPOCH
}

pub fn can_builder_cover_bid<P: Preset>(
    state: &(impl PostGloasBeaconState<P> + ?Sized),
    builder_index: BuilderIndex,
    bid_amount: Gwei,
) -> Result<bool> {
    let balance = state.builders().get(builder_index)?.balance;
    let pending_withdrawals_amount =
        accessors::get_pending_balance_to_withdraw_for_builder(state, builder_index)?;
    let min_balance = P::MIN_DEPOSIT_AMOUNT.try_add(pending_withdrawals_amount)?;

    // Prevent edge case when `bid_amount` = 0
    if balance < min_balance {
        return Ok(false);
    }

    Ok(balance.try_sub(min_balance)?.ge(&bid_amount))
}

// > Checks if the attestation was for the block proposed at the attestation slot
pub fn is_attestation_same_slot<P: Preset>(
    state: &impl BeaconState<P>,
    data: &AttestationData,
) -> Result<bool> {
    if data.slot == 0 {
        return Ok(true);
    }

    let is_matching_blockroot =
        data.beacon_block_root == accessors::get_block_root_at_slot(state, data.slot)?;

    let is_current_blockroot =
        data.beacon_block_root != accessors::get_block_root_at_slot(state, data.slot.try_sub(1)?)?;

    Ok(is_matching_blockroot && is_current_blockroot)
}

// This doesn't verify the signature when called directly with `MultiVerifier`.
// When calling directly, use `SingleVerifier` or call `finalize` manually.
pub fn validate_constructed_indexed_payload_attestation<P: Preset>(
    config: &Config,
    pubkey_cache: &PubkeyCache,
    state: &impl BeaconState<P>,
    attestation: &IndexedPayloadAttestation<P>,
    verifier: impl Verifier,
) -> Result<()> {
    validate_indexed_payload_attestation(config, pubkey_cache, state, attestation, verifier, false)
}

pub fn validate_received_indexed_payload_attestation<P: Preset>(
    config: &Config,
    pubkey_cache: &PubkeyCache,
    state: &impl BeaconState<P>,
    attestation: &IndexedPayloadAttestation<P>,
    verifier: impl Verifier,
) -> Result<()> {
    validate_indexed_payload_attestation(config, pubkey_cache, state, attestation, verifier, true)
}

// > Check if ``indexed_payload_attestation`` is non-empty,
// has sorted indices and has a valid aggregate signature.
fn validate_indexed_payload_attestation<P: Preset>(
    config: &Config,
    pubkey_cache: &PubkeyCache,
    state: &impl BeaconState<P>,
    attestation: &IndexedPayloadAttestation<P>,
    mut verifier: impl Verifier,
    validate_indices_sorted: bool,
) -> Result<()> {
    ensure!(
        !attestation.attesting_indices.is_empty(),
        Error::AttestationHasNoAttestingIndices
    );

    if validate_indices_sorted {
        // > Verify indices are sorted
        ensure!(
            attestation.attesting_indices.is_sorted(),
            Error::AttestingIndicesNotSortedAndUnique,
        );
    }

    // > Verify aggregate signature
    itertools::process_results(
        attestation
            .attesting_indices
            .as_ref()
            .iter()
            .copied()
            .map(|validator_index| {
                pubkey_cache.get_or_insert(*accessors::public_key(state, validator_index)?)
            }),
        |public_keys| {
            verifier.verify_aggregate(
                attestation.data.signing_root(config, state),
                attestation.signature,
                public_keys,
                SignatureKind::PayloadAttestation,
            )
        },
    )?
}

// > Check if ``gas_limit`` is compatible with ``target_gas_limit`` under the
//   EIP-1559 transition rule from ``parent_gas_limit``.
#[must_use]
pub fn is_gas_limit_target_compatible(
    parent_gas_limit: Gas,
    gas_limit: Gas,
    target_gas_limit: Gas,
) -> bool {
    let max_gas_limit_difference = (parent_gas_limit / 1024).max(1).saturating_sub(1);
    let min_gas_limit = parent_gas_limit.saturating_sub(max_gas_limit_difference);
    let max_gas_limit = parent_gas_limit.saturating_add(max_gas_limit_difference);

    gas_limit == target_gas_limit.clamp(min_gas_limit, max_gas_limit)
}

/// [`is_valid_deposit_signature`](https://github.com/ethereum/consensus-specs/blob/v1.7.0-beta.4/specs/electra/beacon-chain.md#new-is_valid_deposit_signature)
///
/// Uses the result in `PubkeyCache::deposit_signatures` if there is one.
/// Results are cached ahead of the Gloas fork transition, which saves verifying
/// the same signatures again when the deposits are applied.
#[must_use]
pub fn is_valid_deposit_signature(
    config: &Config,
    pubkey_cache: &PubkeyCache,
    deposit: &PendingDeposit,
) -> bool {
    let key @ (signing_root, signature) =
        deposit_signatures::deposit_signature_key(config, deposit);

    if let Some(is_valid) = pubkey_cache.deposit_signatures().get(&key) {
        return is_valid;
    }

    pubkey_cache
        .get_or_insert(deposit.pubkey)
        .is_ok_and(|decompressed| {
            deposit_signatures::verify_decompressed(signing_root, signature, decompressed)
        })
}

#[must_use]
pub fn is_valid_builder_deposit_signature(
    config: &Config,
    pubkey_cache: &PubkeyCache,
    request: &BuilderDepositRequest,
) -> bool {
    let BuilderDepositRequest {
        pubkey,
        withdrawal_credentials,
        amount,
        signature,
    } = *request;

    let deposit_message = BuilderDepositMessage {
        pubkey,
        withdrawal_credentials,
        amount,
    };

    pubkey_cache
        .get_or_insert(pubkey)
        .and_then(|decompressed| deposit_message.verify(config, signature, decompressed))
        .is_ok()
}

#[cfg(test)]
mod spec_tests {
    use duplicate::duplicate_item;
    use serde::Deserialize;
    use spec_test_utils::Case;
    use ssz::{ContiguousVector, SszHash, SszRead};
    use test_generator::test_resources;
    use try_from_iterator::TryFromIterator as _;
    use types::{
        capella::containers::BeaconBlockBody as CapellaBeaconBlockBody,
        deneb::containers::BeaconBlockBody as DenebBeaconBlockBody,
        electra::containers::BeaconBlockBody as ElectraBeaconBlockBody,
        fulu::{
            containers::{BeaconBlockBody as FuluBeaconBlockBody, DataColumnSidecar},
            primitives::ColumnIndex,
        },
        nonstandard::Phase,
        phase0::containers::SignedBeaconBlockHeader,
        preset::{Mainnet, Minimal},
    };

    use crate::misc;

    use super::*;

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Proof {
        leaf: H256,
        leaf_index: u64,
        branch: Vec<H256>,
    }

    #[duplicate_item(
        glob                                                                                           function_name                    preset    phase;
        ["consensus-spec-tests/tests/mainnet/altair/light_client/single_merkle_proof/*/*"]             [altair_mainnet_beacon_state]    [Mainnet] [Altair];
        ["consensus-spec-tests/tests/minimal/altair/light_client/single_merkle_proof/*/*"]             [altair_minimal_beacon_state]    [Minimal] [Altair];
        ["consensus-spec-tests/tests/mainnet/bellatrix/light_client/single_merkle_proof/*/*/"]         [bellatrix_mainnet_beacon_state] [Mainnet] [Bellatrix];
        ["consensus-spec-tests/tests/minimal/bellatrix/light_client/single_merkle_proof/*/*/"]         [bellatrix_minimal_beacon_state] [Minimal] [Bellatrix];
        ["consensus-spec-tests/tests/mainnet/capella/light_client/single_merkle_proof/BeaconState/*/"] [capella_mainnet_beacon_state]   [Mainnet] [Capella];
        ["consensus-spec-tests/tests/minimal/capella/light_client/single_merkle_proof/BeaconState/*/"] [capella_minimal_beacon_state]   [Minimal] [Capella];
        ["consensus-spec-tests/tests/mainnet/deneb/light_client/single_merkle_proof/BeaconState/*/"]   [deneb_mainnet_beacon_state]     [Mainnet] [Deneb];
        ["consensus-spec-tests/tests/minimal/deneb/light_client/single_merkle_proof/BeaconState/*/"]   [deneb_minimal_beacon_state]     [Minimal] [Deneb];
        ["consensus-spec-tests/tests/mainnet/electra/light_client/single_merkle_proof/BeaconState/*/"] [electra_mainnet_beacon_state]   [Mainnet] [Electra];
        ["consensus-spec-tests/tests/minimal/electra/light_client/single_merkle_proof/BeaconState/*/"] [electra_minimal_beacon_state]   [Minimal] [Electra];
    )]
    #[test_resources(glob)]
    fn function_name(case: Case) {
        let config = preset::default_config().start_and_stay_in(Phase::phase);
        run_light_client_case::<_, CombinedBeaconState<preset>>(&config, case);
    }

    #[duplicate_item(
        glob                                                                                               function_name                       object_type;
        ["consensus-spec-tests/tests/mainnet/capella/light_client/single_merkle_proof/BeaconBlockBody/*/"] [capella_mainnet_beacon_block_body] [CapellaBeaconBlockBody<Mainnet>];
        ["consensus-spec-tests/tests/minimal/capella/light_client/single_merkle_proof/BeaconBlockBody/*/"] [capella_minimal_beacon_block_body] [CapellaBeaconBlockBody<Minimal>];
        ["consensus-spec-tests/tests/mainnet/deneb/light_client/single_merkle_proof/BeaconBlockBody/*/"]   [deneb_mainnet_beacon_block_body]   [DenebBeaconBlockBody<Mainnet>];
        ["consensus-spec-tests/tests/minimal/deneb/light_client/single_merkle_proof/BeaconBlockBody/*/"]   [deneb_minimal_beacon_block_body]   [DenebBeaconBlockBody<Minimal>];
        ["consensus-spec-tests/tests/mainnet/electra/light_client/single_merkle_proof/BeaconBlockBody/*/"] [electra_mainnet_beacon_block_body] [ElectraBeaconBlockBody<Mainnet>];
        ["consensus-spec-tests/tests/minimal/electra/light_client/single_merkle_proof/BeaconBlockBody/*/"] [electra_minimal_beacon_block_body] [ElectraBeaconBlockBody<Minimal>];
        ["consensus-spec-tests/tests/mainnet/fulu/light_client/single_merkle_proof/BeaconBlockBody/*/"]    [fulu_mainnet_beacon_block_body]    [FuluBeaconBlockBody<Mainnet>];
        ["consensus-spec-tests/tests/minimal/fulu/light_client/single_merkle_proof/BeaconBlockBody/*/"]    [fulu_minimal_beacon_block_body]    [FuluBeaconBlockBody<Minimal>];
    )]
    #[test_resources(glob)]
    fn function_name(case: Case) {
        run_light_client_case::<(), object_type>(&(), case);
    }

    #[duplicate_item(
        glob                                                                                                                  function_name                            preset;
        ["consensus-spec-tests/tests/mainnet/deneb/merkle_proof/single_merkle_proof/BeaconBlockBody/*"]                       [deneb_mainnet_beacon_block_body_proofs] [Mainnet];
        ["consensus-spec-tests/tests/minimal/deneb/merkle_proof/single_merkle_proof/BeaconBlockBody/*"]                       [deneb_minimal_beacon_block_body_proofs] [Minimal];
    )]
    #[test_resources(glob)]
    fn function_name(case: Case) {
        let Proof {
            leaf,
            leaf_index,
            branch,
        } = case.yaml("proof");

        // TODO(feature/deneb): Review how `commitment_index` is calculated.
        //                      See if `consensus-specs` has anything similar.
        //                      Consider rewriting to match `consensus-specs`.
        // Unlike the name suggests, `leaf_index` is actually a generalized index.
        // `is_valid_merkle_branch` expects an index that includes only leaves.
        let commitment_index = leaf_index % <preset as Preset>::MaxBlobCommitmentsPerBlock::U64;
        let index_at_commitment_depth = index_at_commitment_depth::<preset>(commitment_index)
            .expect("calculating index at commitment depth should not return an error");

        let block_body = case.ssz_default::<DenebBeaconBlockBody<preset>>("object");

        // > Check that `is_valid_merkle_branch` confirms `leaf` at `leaf_index` to verify
        // > against `has_tree_root(state)` and `proof`.
        assert!(is_valid_merkle_branch(
            leaf,
            branch.iter().copied(),
            index_at_commitment_depth,
            block_body.hash_tree_root(),
        ));

        // Reuse `merkle_proof` test cases to test `is_valid_blob_sidecar_inclusion_proof`.
        assert!(
            is_valid_blob_sidecar_inclusion_proof(
                &incomplete_deneb_blob_sidecar(
                    commitment_index,
                    &block_body,
                    branch.iter().copied()
                )
                .expect("blob sidecar should be constructed successfully")
            )
            .expect("blob sidecar inclusion proof validation should not return an error")
        );

        let proof = misc::deneb_kzg_commitment_inclusion_proof(&block_body, commitment_index)
            .expect("inclusion proof should be constructed successfully");

        // > If the implementation supports generating merkle proofs, check that the
        // > self-generated proof matches the `proof` provided with the test.
        assert_eq!(proof.as_slice(), branch);
    }

    #[duplicate_item(
        glob                                                                                              function_name                              preset;
        ["consensus-spec-tests/tests/mainnet/electra/merkle_proof/single_merkle_proof/BeaconBlockBody/*"] [electra_mainnet_beacon_block_body_proofs] [Mainnet];
        ["consensus-spec-tests/tests/minimal/electra/merkle_proof/single_merkle_proof/BeaconBlockBody/*"] [electra_minimal_beacon_block_body_proofs] [Minimal];
    )]
    #[test_resources(glob)]
    fn function_name(case: Case) {
        let Proof {
            leaf,
            leaf_index,
            branch,
        } = case.yaml("proof");

        // TODO(feature/electra): Review how `commitment_index` is calculated.
        //                      See if `consensus-specs` has anything similar.
        //                      Consider rewriting to match `consensus-specs`.
        // Unlike the name suggests, `leaf_index` is actually a generalized index.
        // `is_valid_merkle_branch` expects an index that includes only leaves.
        let commitment_index = leaf_index % <preset as Preset>::MaxBlobCommitmentsPerBlock::U64;
        let index_at_commitment_depth = index_at_commitment_depth::<preset>(commitment_index)
            .expect("calculating index at commitment depth should not return an error");

        let block_body = case.ssz_default::<ElectraBeaconBlockBody<preset>>("object");

        // > Check that `is_valid_merkle_branch` confirms `leaf` at `leaf_index` to verify
        // > against `has_tree_root(state)` and `proof`.
        assert!(is_valid_merkle_branch(
            leaf,
            branch.iter().copied(),
            index_at_commitment_depth,
            block_body.hash_tree_root(),
        ));

        // Reuse `merkle_proof` test cases to test `is_valid_blob_sidecar_inclusion_proof`.
        assert!(
            is_valid_blob_sidecar_inclusion_proof(
                &incomplete_electra_blob_sidecar(
                    commitment_index,
                    &block_body,
                    branch.iter().copied()
                )
                .expect("blob sidecar should be constructed successfully")
            )
            .expect("inclusion proof validation should not return an error")
        );

        let proof = misc::electra_kzg_commitment_inclusion_proof(&block_body, commitment_index)
            .expect("inclusion proof should be constructed successfully");

        // > If the implementation supports generating merkle proofs, check that the
        // > self-generated proof matches the `proof` provided with the test.
        assert_eq!(proof.as_slice(), branch);
    }

    #[duplicate_item(
        glob                                                                                                                function_name                                  preset;
        ["consensus-spec-tests/tests/mainnet/fulu/merkle_proof/single_merkle_proof/BeaconBlockBody/blob_kzg_commitments_*"] [fulu_kzg_commitments_inclusion_proof_mainnet] [Mainnet];
        ["consensus-spec-tests/tests/minimal/fulu/merkle_proof/single_merkle_proof/BeaconBlockBody/blob_kzg_commitments_*"] [fulu_kzg_commitments_inclusion_proof_minimal] [Minimal];
    )]
    #[test_resources(glob)]
    fn function_name(case: Case) {
        let Proof {
            leaf,
            leaf_index,
            branch,
        } = case.yaml("proof");

        // Unlike the name suggests, `leaf_index` is actually a generalized index.
        // `is_valid_merkle_branch` expects an index that includes only leaves.
        let commitment_index = leaf_index % <preset as Preset>::MaxBlobCommitmentsPerBlock::U64;
        let index_at_commitment_depth = index_at_commitment_depth::<preset>(commitment_index)
            .expect("calculating index at commitment depth should not return an error");
        // vs
        // let index_at_leaf_depth = leaf_index - leaf_index.prev_power_of_two();

        let block_body = case.ssz_default::<FuluBeaconBlockBody<preset>>("object");

        // > Check that `is_valid_merkle_branch` confirms `leaf` at `leaf_index` to verify
        // > against `has_tree_root(state)` and `proof`.
        assert!(is_valid_merkle_branch(
            leaf,
            branch.iter().copied(),
            index_at_commitment_depth,
            block_body.hash_tree_root(),
        ));

        // Reuse `merkle_proof` test cases to test `is_valid_data_column_sidecar_inclusion_proof`.
        assert!(is_valid_data_column_sidecar_inclusion_proof(
            &incomplete_data_column_sidecar(commitment_index, &block_body, branch.iter().copied())
                .expect("data column sidecar should be constructed successfully")
        ));

        // > If the implementation supports generating merkle proofs, check that the
        // > self-generated proof matches the `proof` provided with the test.
        let proof = misc::kzg_commitments_inclusion_proof(&block_body)
            .expect("kzg_commitments_inclusion_proof should be constructed successfully");

        assert_eq!(proof.as_slice(), branch);
    }

    fn run_light_client_case<C, T: SszRead<C> + SszHash>(context: &C, case: Case) {
        let Proof {
            leaf,
            leaf_index,
            branch,
        } = case.yaml("proof");

        // Unlike the name suggests, `leaf_index` is actually a generalized index.
        // `is_valid_merkle_branch` expects an index that includes only leaves.
        let index_at_leaf_depth = leaf_index
            .try_sub(leaf_index.prev_power_of_two())
            .expect("leaf_index subtraction should not overflow");

        let root = case.ssz::<_, T>(context, "object").hash_tree_root();

        // > Check that `is_valid_merkle_branch` confirms `leaf` at `leaf_index` to verify
        // > against `has_tree_root(state)` and `proof`.
        assert!(is_valid_merkle_branch(
            leaf,
            branch,
            index_at_leaf_depth,
            root,
        ));

        // We do not implement the following assertion:
        // > If the implementation supports generating merkle proofs, check that the
        // > self-generated proof matches the `proof` provided with the test.
        //
        // We do not have code that can construct a proof for an arbitrary index.
        // We can construct proofs for specific indices if needed.
        // We do that for blob KZG commitments in beacon block bodies.
    }

    // `merkle_proof` test cases do not contain enough information to construct a valid sidecar,
    // but this should be enough to test `is_valid_blob_sidecar_inclusion_proof`.
    fn incomplete_deneb_blob_sidecar<P: Preset>(
        commitment_index: BlobIndex,
        body: &DenebBeaconBlockBody<P>,
        inclusion_proof: impl IntoIterator<Item = H256>,
    ) -> Result<BlobSidecar<P>> {
        let mut signed_block_header = SignedBeaconBlockHeader::default();
        signed_block_header.message.body_root = body.hash_tree_root();

        Ok(BlobSidecar {
            index: commitment_index,
            kzg_commitment: body.blob_kzg_commitments[usize::try_from(commitment_index)?],
            signed_block_header,
            kzg_commitment_inclusion_proof: ContiguousVector::try_from_iter(inclusion_proof)?,
            ..BlobSidecar::default()
        })
    }

    fn incomplete_electra_blob_sidecar<P: Preset>(
        commitment_index: BlobIndex,
        body: &ElectraBeaconBlockBody<P>,
        inclusion_proof: impl IntoIterator<Item = H256>,
    ) -> Result<BlobSidecar<P>> {
        let mut signed_block_header = SignedBeaconBlockHeader::default();
        signed_block_header.message.body_root = body.hash_tree_root();

        Ok(BlobSidecar {
            index: commitment_index,
            kzg_commitment: body.blob_kzg_commitments[usize::try_from(commitment_index)?],
            signed_block_header,
            kzg_commitment_inclusion_proof: ContiguousVector::try_from_iter(inclusion_proof)?,
            ..BlobSidecar::default()
        })
    }

    fn incomplete_data_column_sidecar<P: Preset>(
        column_index: ColumnIndex,
        body: &FuluBeaconBlockBody<P>,
        inclusion_proof: impl IntoIterator<Item = H256>,
    ) -> Result<DataColumnSidecar<P>> {
        let mut signed_block_header = SignedBeaconBlockHeader::default();
        signed_block_header.message.body_root = body.hash_tree_root();

        Ok(DataColumnSidecar {
            index: column_index,
            kzg_commitments: body.blob_kzg_commitments.clone(),
            signed_block_header,
            kzg_commitments_inclusion_proof: ContiguousVector::try_from_iter(inclusion_proof)?,
            ..DataColumnSidecar::default()
        })
    }
}

#[cfg(test)]
mod extra_tests {
    use bls::{
        SecretKey, SecretKeyBytes,
        traits::{SecretKey as _, Signature as _},
    };
    use std_ext::CopyExt as _;
    use tap::Conv as _;
    use types::{
        phase0::{
            beacon_state::BeaconState as Phase0BeaconState,
            consts::FAR_FUTURE_EPOCH,
            containers::{Checkpoint, IndexedAttestation, Validator},
        },
        preset::Mainnet,
    };

    use crate::verifier::{NullVerifier, SingleVerifier};

    use super::*;

    #[test]
    fn test_not_activated() {
        let validator = inactive_validator();
        let epoch = 10;

        assert!(!is_active_validator(
            &PartialValidator::from(&validator),
            epoch
        ));
    }

    #[test]
    fn test_activated() {
        let validator = Validator {
            activation_epoch: 4,
            ..inactive_validator()
        };
        let epoch = 10;

        assert!(is_active_validator(
            &PartialValidator::from(&validator),
            epoch
        ));
    }

    #[test]
    fn test_exited() {
        let validator = Validator {
            exit_epoch: 10,
            ..inactive_validator()
        };
        let epoch = 10;

        assert!(!is_active_validator(
            &PartialValidator::from(&validator),
            epoch
        ));
    }

    #[test]
    fn test_already_slashed() {
        let validator = Validator {
            slashed: true,
            ..exiting_validator()
        };
        let epoch = 10;

        assert!(!is_slashable_validator(
            &PartialValidator::from(&validator),
            epoch
        ));
    }

    #[test]
    fn test_not_slashable_not_active() {
        let validator = inactive_validator();
        let epoch = 10;

        assert!(!is_slashable_validator(
            &PartialValidator::from(&validator),
            epoch
        ));
    }

    #[test]
    fn test_not_slashable_withdrawable() {
        let validator = exiting_validator();
        let epoch = 11;

        assert!(!is_slashable_validator(
            &PartialValidator::from(&validator),
            epoch
        ));
    }

    #[test]
    fn test_slashable() {
        let validator = exiting_validator();
        let epoch = 10;

        assert!(is_slashable_validator(
            &PartialValidator::from(&validator),
            epoch
        ));
    }

    #[test]
    fn test_double_vote_attestation_data() {
        let data_1 = AttestationData {
            target: Checkpoint {
                root: H256::repeat_byte(1),
                ..Checkpoint::default()
            },
            ..AttestationData::default()
        };
        let data_2 = AttestationData::default();

        assert!(is_slashable_attestation_data(data_1, data_2));
    }

    #[test]
    fn test_equal_attestation_data() {
        let data_1 = AttestationData::default();
        let data_2 = AttestationData::default();

        assert!(!is_slashable_attestation_data(data_1, data_2));
    }

    #[test]
    fn test_surround_vote_attestation_data() {
        let data_1 = AttestationData {
            source: Checkpoint {
                epoch: 0,
                ..Checkpoint::default()
            },
            target: Checkpoint {
                epoch: 4,
                ..Checkpoint::default()
            },
            ..AttestationData::default()
        };
        let data_2 = AttestationData {
            source: Checkpoint {
                epoch: 1,
                ..Checkpoint::default()
            },
            target: Checkpoint {
                epoch: 3,
                ..Checkpoint::default()
            },
            ..AttestationData::default()
        };

        assert!(is_slashable_attestation_data(data_1, data_2));
    }

    #[test]
    fn test_not_slashable_attestation_data() {
        let data_1 = AttestationData {
            source: Checkpoint {
                epoch: 0,
                ..Checkpoint::default()
            },
            target: Checkpoint {
                epoch: 4,
                ..Checkpoint::default()
            },
            ..AttestationData::default()
        };
        let data_2 = AttestationData {
            source: Checkpoint {
                epoch: 4,
                root: H256::repeat_byte(1),
            },
            target: Checkpoint {
                epoch: 5,
                root: H256::repeat_byte(1),
            },
            ..AttestationData::default()
        };

        assert!(!is_slashable_attestation_data(data_1, data_2));
    }

    #[test]
    fn test_valid_merkle_branch() {
        let leaf_00 = H256::repeat_byte(0xaa);
        let leaf_01 = H256::repeat_byte(0xbb);
        let leaf_10 = H256::repeat_byte(0xcc);
        let leaf_11 = H256::repeat_byte(0xdd);

        let internal_0x = hashing::hash_256_256(leaf_00, leaf_01);
        let internal_1x = hashing::hash_256_256(leaf_10, leaf_11);

        let root = hashing::hash_256_256(internal_0x, internal_1x);

        assert!(is_valid_merkle_branch(
            leaf_00,
            [leaf_01, internal_1x],
            0,
            root,
        ));

        assert!(is_valid_merkle_branch(
            leaf_01,
            [leaf_00, internal_1x],
            1,
            root,
        ));

        assert!(is_valid_merkle_branch(
            leaf_10,
            [leaf_11, internal_0x],
            2,
            root,
        ));

        assert!(is_valid_merkle_branch(
            leaf_11,
            [leaf_10, internal_0x],
            3,
            root,
        ));
    }

    #[test]
    fn test_invalid_merkle_branch() {
        let leaf_00 = H256::repeat_byte(0xaa);
        let leaf_01 = H256::repeat_byte(0xbb);
        let leaf_10 = H256::repeat_byte(0xcc);
        let leaf_11 = H256::repeat_byte(0xdd);

        let internal_0x = hashing::hash_256_256(leaf_00, leaf_01);
        let internal_1x = hashing::hash_256_256(leaf_10, leaf_11);

        let root = hashing::hash_256_256(internal_0x, internal_1x);

        assert!(!is_valid_merkle_branch(
            leaf_00,
            // This should be `[leaf_01, internal_1x]`.
            [leaf_01, internal_0x],
            0,
            root,
        ));

        assert!(!is_valid_merkle_branch(
            leaf_11,
            [leaf_10, internal_0x],
            3,
            // This should be `root`.
            H256::repeat_byte(0xff),
        ));

        assert!(!is_valid_merkle_branch(
            leaf_11,
            [leaf_10, internal_0x],
            // This should be `3`.
            0,
            root,
        ));
    }

    #[test]
    fn validate_received_indexed_attestation_index_set_not_sorted() {
        let pubkey_cache = PubkeyCache::default();
        let state = Phase0BeaconState::<Mainnet>::default();

        let attestation = IndexedAttestation {
            attesting_indices: [2, 1, 3].try_into().expect("length is under maximum"),
            ..IndexedAttestation::default()
        };

        validate_received_indexed_attestation(
            &Config::mainnet(),
            &pubkey_cache,
            &state,
            &attestation,
            SingleVerifier,
        )
        .expect_err("validation should fail");
    }

    #[test]
    fn validate_received_indexed_attestation_nonexistent_validators() {
        let pubkey_cache = PubkeyCache::default();
        let state = Phase0BeaconState::<Mainnet>::default();

        let attestation = IndexedAttestation {
            attesting_indices: [0].try_into().expect("length is under maximum"),
            ..IndexedAttestation::default()
        };

        validate_received_indexed_attestation(
            &Config::mainnet(),
            &pubkey_cache,
            &state,
            &attestation,
            SingleVerifier,
        )
        .expect_err("validation should fail");
    }

    #[test]
    fn validate_received_indexed_attestation_nonexistent_validators_without_signatures() {
        let pubkey_cache = PubkeyCache::default();
        let state = Phase0BeaconState::<Mainnet> {
            validators: [inactive_validator()]
                .try_into()
                .expect("length is under maximum"),
            ..Phase0BeaconState::default()
        };

        let attestation = IndexedAttestation {
            attesting_indices: [0, 1].try_into().expect("length is under maximum"),
            ..IndexedAttestation::default()
        };

        validate_received_indexed_attestation(
            &Config::mainnet(),
            &pubkey_cache,
            &state,
            &attestation,
            NullVerifier,
        )
        .expect_err("validation should fail");
    }

    #[test]
    fn validate_received_indexed_attestation_invalid_signature() {
        let pubkey_cache = PubkeyCache::default();
        let state = Phase0BeaconState::<Mainnet> {
            validators: [
                inactive_validator(),
                inactive_validator(),
                inactive_validator(),
            ]
            .try_into()
            .expect("length is under maximum"),
            ..Phase0BeaconState::default()
        };

        let attestation = IndexedAttestation {
            attesting_indices: [0, 1, 2].try_into().expect("length is under maximum"),
            ..IndexedAttestation::default()
        };

        validate_received_indexed_attestation(
            &Config::mainnet(),
            &pubkey_cache,
            &state,
            &attestation,
            SingleVerifier,
        )
        .expect_err("validation should fail");
    }

    #[test]
    fn validate_received_indexed_attestation_valid_signature() -> Result<()> {
        let pubkey_cache = PubkeyCache::default();
        let config = Config::mainnet();

        let secret_key_1 = b"????????????????????????????????"
            .copy()
            .conv::<SecretKeyBytes>()
            .try_conv::<SecretKey>()?;

        let secret_key_2 = b"!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!"
            .copy()
            .conv::<SecretKeyBytes>()
            .try_conv::<SecretKey>()?;

        let state = Phase0BeaconState::<Mainnet> {
            validators: [
                Validator {
                    pubkey: secret_key_1.to_public_key().into(),
                    ..inactive_validator()
                },
                Validator {
                    pubkey: secret_key_2.to_public_key().into(),
                    ..inactive_validator()
                },
            ]
            .try_into()?,
            ..Phase0BeaconState::default()
        };

        let data = AttestationData {
            beacon_block_root: H256::repeat_byte(0xff),
            ..AttestationData::default()
        };

        let signature_1 = data.sign(&config, &state, &secret_key_1);
        let signature_2 = data.sign(&config, &state, &secret_key_2);

        let aggregate_signature = signature_1.aggregate(signature_2);

        let attestation = IndexedAttestation {
            attesting_indices: [0, 1].try_into()?,
            data,
            signature: aggregate_signature.into(),
        };

        validate_received_indexed_attestation(
            &config,
            &pubkey_cache,
            &state,
            &attestation,
            SingleVerifier,
        )
    }

    fn inactive_validator() -> Validator {
        Validator {
            activation_eligibility_epoch: FAR_FUTURE_EPOCH,
            activation_epoch: FAR_FUTURE_EPOCH,
            exit_epoch: FAR_FUTURE_EPOCH,
            withdrawable_epoch: FAR_FUTURE_EPOCH,
            ..Validator::default()
        }
    }

    fn exiting_validator() -> Validator {
        Validator {
            exit_epoch: 10,
            withdrawable_epoch: 11,
            ..Validator::default()
        }
    }
}
