use anyhow::{Result, ensure};
use arithmetic::{NonZeroExt as _, U64Ext as _};
use bit_field::BitField as _;
use helper_functions::{
    accessors::{
        attestation_epoch, get_attestation_participation_flags, get_base_reward_per_increment,
        get_beacon_proposer_index, get_block_root_at_slot, get_current_epoch, get_domain,
        get_previous_epoch, get_randao_mix,
    },
    error::SignatureKind,
    gloas::slash_validator,
    izar::{
        attester_slashing_signature_count, builder_pubkey, compute_signing_root,
        get_attester_base_reward, get_orbit_attestation_signature_count,
        has_valid_signature_counts, is_valid_vrf_proof, slashable_indices, validate_attestation,
        validate_indexed_attestation, validate_indexed_attestation_structure, validator_pubkey,
        verify_signature,
    },
    misc::{
        builder_payment_index_for_current_epoch, builder_payment_index_for_previous_epoch,
        compute_epoch_at_slot,
    },
    mutators::{balance, increase_balance},
    predicates::{
        can_builder_cover_bid, is_active_builder, is_attestation_same_slot,
        is_slashable_attestation_data, is_slashable_validator,
    },
    slot_report::SlotReport,
    verifier::{NullVerifier, Verifier, VerifierOption},
};
use sha2::{Digest as _, Sha256};
use ssz::{Hc, SszHash as _, SszList as _, SszListMut as _};
use types::{
    altair::consts::{PROPOSER_WEIGHT, WEIGHT_DENOMINATOR},
    config::Config,
    gloas::{
        consts::{BUILDER_INDEX_SELF_BUILD, DOMAIN_BEACON_BUILDER, PAYLOAD_BUILDER_VERSION},
        containers::{BuilderPendingPayment, BuilderPendingWithdrawal, ExecutionPayloadBid},
    },
    izar::{
        beacon_state::BeaconState,
        consts::PARTICIPATION_FLAG_WEIGHTS_IZAR,
        containers::{
            Attestation, AttesterSlashing, BeaconBlock, BeaconBlockBody, ExecutionRequests,
            HezeExecutionRequests, IndexedAttestation, ProposerSlashing, SignedBeaconBlock,
            SignedExecutionPayloadBid,
        },
    },
    nonstandard::{AttestationEpoch, SlashingKind},
    phase0::{
        consts::{DOMAIN_BEACON_PROPOSER, DOMAIN_RANDAO, GENESIS_SLOT},
        containers::AttestationData,
        primitives::{ExecutionBlockHash, Gwei, H256, Slot, ValidatorIndex},
    },
    preset::{Preset, SlotsPerHistoricalRoot},
    traits::{BeaconState as BeaconStateTrait, SszValidatorList as _},
};

use crate::{
    gloas,
    izar::execution_requests,
    unphased::{self, Error},
};

#[cfg(feature = "metrics")]
use prometheus_metrics::METRICS;

pub fn process_block<P: Preset, V: Verifier>(
    config: &Config,
    state: &mut BeaconState<P>,
    block: &Hc<BeaconBlock<P>>,
    verifier: &V,
    slot_report: impl SlotReport,
) -> Result<()> {
    if !V::IS_NULL {
        verify_body_signatures(config, state, block)?;
    }

    custom_process_block(config, state, block, verifier, slot_report)
}

pub fn process_block_for_gossip<P: Preset>(
    config: &Config,
    state: &BeaconState<P>,
    block: &SignedBeaconBlock<P>,
) -> Result<()> {
    debug_assert_eq!(state.slot, block.message.slot);

    unphased::process_block_header_for_gossip(config, state, &block.message)?;

    verify_block_signature(config, state, block)
}

/// [`verify_block_signature`](https://github.com/ethereum/consensus-specs/blob/eda0e51e7f/specs/_features/pq/beacon-chain.md#modified-verify_block_signature)
pub fn verify_block_signature<P: Preset>(
    config: &Config,
    state: &BeaconState<P>,
    block: &SignedBeaconBlock<P>,
) -> Result<()> {
    let domain = get_domain(config, state, DOMAIN_BEACON_PROPOSER, None);

    verify_signature(
        &validator_pubkey(state, block.message.proposer_index)?,
        &compute_signing_root(&block.message, domain),
        &block.signature,
        SignatureKind::Block,
    )
}

/// The signature checks of `block` other than the block signature and the VRF proof: the bid,
/// proposer slashings, attester slashings and attestations.
///
/// Runs on the pre-block state. Committees and the keys of the validators that operations refer
/// to do not change during block processing. Neither does the key of an active builder:
/// a builder added by the parent payload cannot be active yet.
pub fn verify_body_signatures<P: Preset>(
    config: &Config,
    state: &BeaconState<P>,
    block: &Hc<BeaconBlock<P>>,
) -> Result<()> {
    // Checked again in `process_operations`. Here it stops a block from making nodes verify more
    // signatures than a block may carry.
    ensure!(
        has_valid_signature_counts(&block.body),
        Error::<P>::PqBlockSignatureCountsInvalid,
    );

    let signed_bid = &block.body.signed_execution_payload_bid;

    if signed_bid.message.builder_index != BUILDER_INDEX_SELF_BUILD {
        verify_execution_payload_bid_signature(config, state, signed_bid)?;
    }

    for proposer_slashing in &block.body.proposer_slashings {
        verify_proposer_slashing_signatures(config, state, proposer_slashing)?;
    }

    for attester_slashing in &block.body.attester_slashings {
        for attestation in [
            &attester_slashing.attestation_1,
            &attester_slashing.attestation_2,
        ] {
            verify_indexed_attestation(config, state, attestation)?;
        }
    }

    let Some(started) = pq_telemetry::verification_started() else {
        for attestation in &block.body.attestations {
            validate_attestation(config, state, attestation, true)?;
        }

        return Ok(());
    };

    let mut verified = 0_u64;

    let result = block.body.attestations.iter().try_for_each(|attestation| {
        validate_attestation(config, state, attestation, true)?;
        verified = attestation.signature.len_u64().saturating_add(verified);
        Ok(())
    });

    pq_telemetry::block_verification(
        block.slot,
        || block.hash_tree_root(),
        started,
        block
            .body
            .attestations
            .iter()
            .map(|attestation| attestation.signature.len_u64())
            .fold(0, u64::saturating_add),
        result
            .as_ref()
            .map(|()| verified)
            .map_err(|error: &anyhow::Error| {
                matches!(
                    error.downcast_ref(),
                    Some(helper_functions::error::Error::SignatureInvalid(_)),
                )
            }),
    );

    result
}

pub fn custom_process_block<P: Preset>(
    config: &Config,
    state: &mut BeaconState<P>,
    block: &Hc<BeaconBlock<P>>,
    verifier: &impl Verifier,
    mut slot_report: impl SlotReport,
) -> Result<()> {
    #[cfg(feature = "metrics")]
    let _timer = METRICS
        .get()
        .map(|metrics| metrics.block_transition_times.start_timer());

    debug_assert_eq!(state.slot, block.slot);

    let parent_slot = state.latest_block_header.slot;

    process_parent_execution_payload(
        config,
        state,
        block
            .body
            .signed_execution_payload_bid
            .message
            .parent_block_hash,
        &block.body.parent_execution_requests,
    )?;

    unphased::process_block_header(config, state, block)?;
    gloas::process_withdrawals(state)?;
    process_execution_payload_bid(
        config,
        state,
        &block.body.signed_execution_payload_bid,
        NullVerifier,
    )?;
    process_randao(config, state, &block.body, verifier)?;
    process_operations(config, state, &block.body, parent_slot, &mut slot_report)
}

/// [`process_randao`](https://github.com/ethereum/consensus-specs/blob/eda0e51e7f/specs/_features/pq/beacon-chain.md#modified-process_randao)
pub(super) fn process_randao<P: Preset>(
    config: &Config,
    state: &mut BeaconState<P>,
    body: &BeaconBlockBody<P>,
    verifier: &impl Verifier,
) -> Result<()> {
    let epoch = get_current_epoch(state);
    let reveal = &*body.randao_reveal;

    if !verifier.has_option(VerifierOption::SkipRandaoVerification) {
        let proposer_index = get_beacon_proposer_index(config, state)?;
        let vrf_root = state.validators.vrf_root(proposer_index)?;

        ensure!(
            is_valid_vrf_proof(vrf_root, state.slot, reveal),
            Error::<P>::RandaoRevealInvalid,
        );
    }

    // > Mix in the secret that the proof reveals
    let mix = Sha256::new()
        .chain_update(get_randao_mix(state, epoch))
        .chain_update(reveal[0].as_array())
        .chain_update(DOMAIN_RANDAO)
        .finalize();

    *state.randao_mixes.mod_index_mut(epoch) = H256(mix.into());

    Ok(())
}

/// [`process_parent_execution_payload`](https://github.com/ethereum/consensus-specs/blob/eda0e51e7f/specs/_features/pq/beacon-chain.md#modified-process_parent_execution_payload)
pub fn process_parent_execution_payload<P: Preset>(
    config: &Config,
    state: &mut BeaconState<P>,
    parent_block_hash: ExecutionBlockHash,
    parent_execution_requests: &ExecutionRequests<P>,
) -> Result<()> {
    if parent_block_hash != state.latest_execution_payload_bid.block_hash {
        // > Parent was EMPTY -- no execution requests expected
        ensure!(
            *parent_execution_requests == ExecutionRequests::default(),
            Error::<P>::ExecutionRequestsNotEmpty,
        );

        return Ok(());
    }

    let expected = state.latest_execution_payload_bid.execution_requests_root;
    let parent_epoch = compute_epoch_at_slot::<P>(state.latest_execution_payload_bid.slot);

    // > [Modified in PQ:EIP8530]
    let computed = if parent_epoch < config.izar_fork_epoch {
        // > Parent was FULL before the upgrade -- its bid commits to the Heze type
        ensure!(
            parent_execution_requests
                .validator_preregistrations
                .is_empty()
                && parent_execution_requests
                    .builder_preregistrations
                    .is_empty()
                && parent_execution_requests.voluntary_exits.is_empty(),
            Error::<P>::IzarPreForkParentRequestsInvalid,
        );

        compute_pre_fork_execution_requests_root(parent_execution_requests)
    } else {
        parent_execution_requests.hash_tree_root()
    };

    ensure!(
        computed == expected,
        Error::<P>::ExecutionRequestsRootMismatch { computed, expected },
    );

    apply_parent_execution_payload(config, state, parent_execution_requests)
}

/// [`compute_pre_fork_execution_requests_root`](https://github.com/ethereum/consensus-specs/blob/eda0e51e7f/specs/_features/pq/beacon-chain.md#new-compute_pre_fork_execution_requests_root)
fn compute_pre_fork_execution_requests_root<P: Preset>(requests: &ExecutionRequests<P>) -> H256 {
    HezeExecutionRequests::<P> {
        deposits: requests.deposits.clone(),
        withdrawals: requests.withdrawals.clone(),
        consolidations: requests.consolidations.clone(),
        builder_deposits: requests.builder_deposits.clone(),
        builder_exits: requests.builder_exits.clone(),
        validator_pq_registrations: requests.validator_pq_registrations.clone(),
        builder_pq_registrations: requests.builder_pq_registrations.clone(),
    }
    .hash_tree_root()
}

/// [`apply_parent_execution_payload`](https://github.com/ethereum/consensus-specs/blob/eda0e51e7f/specs/_features/pq/beacon-chain.md#modified-apply_parent_execution_payload)
pub fn apply_parent_execution_payload<P: Preset>(
    config: &Config,
    state: &mut BeaconState<P>,
    requests: &ExecutionRequests<P>,
) -> Result<()> {
    let parent_bid = state.latest_execution_payload_bid.clone();
    let parent_slot = state.latest_block_header.slot;
    let parent_epoch = compute_epoch_at_slot::<P>(parent_slot);

    // > Settle the builder payment before the requests so that a builder exit
    // > request is rejected while the payment is pending
    if parent_epoch == get_current_epoch(state) {
        let payment_index = builder_payment_index_for_current_epoch::<P>(parent_slot)?;
        gloas::settle_builder_payment(state, payment_index)?;
    } else if parent_epoch == get_previous_epoch(state) {
        let payment_index = builder_payment_index_for_previous_epoch::<P>(parent_slot);
        gloas::settle_builder_payment(state, payment_index)?;
    } else if parent_bid.value > 0 {
        state
            .builder_pending_withdrawals
            .push(BuilderPendingWithdrawal {
                fee_recipient: parent_bid.fee_recipient,
                amount: parent_bid.value,
                builder_index: parent_bid.builder_index,
            })?;
    }

    execution_requests::process_execution_requests(config, state, requests)?;

    // > Update parent payload availability and latest block hash
    let slot: usize = parent_slot.try_into()?;

    state
        .execution_payload_availability
        .set(slot % SlotsPerHistoricalRoot::<P>::non_zero_usize(), true);

    state.latest_block_hash = parent_bid.block_hash;

    Ok(())
}

/// [`process_execution_payload_bid`](https://github.com/ethereum/consensus-specs/blob/eda0e51e7f/specs/_features/pq/beacon-chain.md#modified-process_execution_payload_bid)
///
/// Blocks have the bid signature checked by [`verify_body_signatures`].
#[expect(clippy::too_many_lines)]
pub(super) fn process_execution_payload_bid<P: Preset, V: Verifier>(
    config: &Config,
    state: &mut BeaconState<P>,
    signed_bid: &SignedExecutionPayloadBid<P>,
    _verifier: V,
) -> Result<()> {
    let bid = &signed_bid.message;
    let ExecutionPayloadBid {
        builder_index,
        value: amount,
        slot,
        block_hash,
        parent_block_hash,
        parent_block_root,
        prev_randao,
        fee_recipient,
        ..
    } = *bid;

    // > For self-builds, amount must be zero regardless of withdrawal credential prefix
    if builder_index == BUILDER_INDEX_SELF_BUILD {
        ensure!(amount == 0, Error::<P>::NoneZeroBidValue);
        ensure!(
            signed_bid.signature.is_empty(),
            Error::<P>::ExecutionPayloadBidSignatureInvalid,
        );
    } else {
        let builder = state.builders.get(builder_index)?;

        ensure!(
            is_active_builder(builder, state.finalized_checkpoint.epoch),
            Error::<P>::BuilderNotActive {
                index: builder_index,
                current_epoch: get_current_epoch(state),
            },
        );

        ensure!(
            builder.version == PAYLOAD_BUILDER_VERSION,
            Error::<P>::BuilderVersionMismatch {
                index: builder_index,
                builder_version: builder.version,
                expected: PAYLOAD_BUILDER_VERSION,
            },
        );

        ensure!(
            can_builder_cover_bid(state, builder_index, amount)?,
            Error::<P>::BuilderBalanceNotSufficient {
                index: builder_index,
                amount,
            },
        );

        if !V::IS_NULL {
            verify_execution_payload_bid_signature(config, state, signed_bid)?;
        }
    }

    // > Verify commitments are under limit
    let maximum = config
        .get_blob_schedule_entry(get_current_epoch(state))
        .max_blobs_per_block;
    let in_block = bid.blob_kzg_commitments.len();

    ensure!(
        in_block <= maximum,
        Error::<P>::TooManyBlockKzgCommitments { in_block, maximum },
    );

    // > Verify that the bid is for the current slot
    ensure!(
        slot == state.slot,
        Error::<P>::BidSlotMismatch {
            in_bid: slot,
            in_state: state.slot,
        },
    );

    ensure!(state.slot > GENESIS_SLOT, Error::<P>::BidSlotAtGenesis);

    // > Verify that the bid is for the right parent block
    ensure!(
        parent_block_hash == state.latest_block_hash,
        Error::<P>::BidParentBlockHashMismatch {
            in_bid: parent_block_hash,
            in_state: state.latest_block_hash,
        },
    );

    // > Verify that the bid's block hash differs from its parent block hash
    ensure!(
        block_hash != parent_block_hash,
        Error::<P>::BidBlockHashEqualsParentBlockHash { block_hash },
    );

    let in_state = get_block_root_at_slot(state, state.slot.try_sub(1)?)?;

    ensure!(
        parent_block_root == in_state,
        Error::<P>::BidParentBlockRootMismatch {
            in_bid: parent_block_root,
            in_state,
        },
    );

    let in_state = get_randao_mix(state, get_current_epoch(state));

    ensure!(
        prev_randao == in_state,
        Error::<P>::BidPrevRandaoMismatch {
            in_bid: prev_randao,
            in_state,
        },
    );

    // > Record the pending payment if there is some payment
    if amount > 0 {
        let pending_payment = BuilderPendingPayment {
            weight: 0,
            withdrawal: BuilderPendingWithdrawal {
                fee_recipient,
                amount,
                builder_index,
            },
            proposer_index: get_beacon_proposer_index(config, state)?,
        };

        *state
            .builder_pending_payments
            .mod_index_mut(builder_payment_index_for_current_epoch::<P>(slot)?) = pending_payment;
    }

    // > Cache the signed execution payload bid
    state.latest_execution_payload_bid = bid.clone();

    Ok(())
}

/// [`verify_execution_payload_bid_signature`](https://github.com/ethereum/consensus-specs/blob/eda0e51e7f/specs/_features/pq/beacon-chain.md#modified-verify_execution_payload_bid_signature)
pub fn verify_execution_payload_bid_signature<P: Preset>(
    config: &Config,
    state: &impl BeaconStateTrait<P>,
    signed_bid: &SignedExecutionPayloadBid<P>,
) -> Result<()> {
    let state = state
        .post_gloas()
        .ok_or(Error::<P>::ExecutionPayloadBidSignatureInvalid)?;

    let domain = get_domain(config, state, DOMAIN_BEACON_BUILDER, None);

    verify_signature(
        &builder_pubkey(state, signed_bid.message.builder_index)?,
        &compute_signing_root(&signed_bid.message, domain),
        &signed_bid.signature,
        SignatureKind::ExecutionPayloadBid,
    )
}

/// [`process_operations`](https://github.com/ethereum/consensus-specs/blob/eda0e51e7f/specs/_features/pq/beacon-chain.md#modified-process_operations)
///
/// Blocks have signatures checked by [`verify_body_signatures`].
fn process_operations<P: Preset>(
    config: &Config,
    state: &mut BeaconState<P>,
    body: &BeaconBlockBody<P>,
    parent_slot: Slot,
    mut slot_report: impl SlotReport,
) -> Result<()> {
    // > [New in PQ:EIP8558]
    ensure!(
        has_valid_signature_counts(body),
        Error::<P>::PqBlockSignatureCountsInvalid,
    );

    for proposer_slashing in &body.proposer_slashings {
        process_proposer_slashing(
            config,
            state,
            proposer_slashing,
            NullVerifier,
            &mut slot_report,
        )?;
    }

    for attester_slashing in &body.attester_slashings {
        process_attester_slashing(
            config,
            state,
            attester_slashing,
            NullVerifier,
            &mut slot_report,
        )?;
    }

    for attestation in &body.attestations {
        process_attestation(
            config,
            state,
            attestation,
            parent_slot,
            NullVerifier,
            &mut slot_report,
        )?;
    }

    // > [New in PQ:EIP8558]
    ensure!(
        get_orbit_attestation_signature_count(state, body)?
            <= P::MAX_ORBIT_ATTESTATION_SIGNATURES_PER_BLOCK,
        Error::<P>::PqBlockOrbitSignatureCountInvalid,
    );

    Ok(())
}

/// [`process_proposer_slashing`](https://github.com/ethereum/consensus-specs/blob/eda0e51e7f/specs/_features/pq/beacon-chain.md#modified-process_proposer_slashing)
pub(super) fn process_proposer_slashing<P: Preset, V: Verifier>(
    config: &Config,
    state: &mut BeaconState<P>,
    proposer_slashing: &ProposerSlashing,
    _verifier: V,
    slot_report: impl SlotReport,
) -> Result<()> {
    let index = validate_proposer_slashing_without_signatures(state, proposer_slashing)?;

    if !V::IS_NULL {
        verify_proposer_slashing_signatures(config, state, proposer_slashing)?;
    }

    slash_validator(
        config,
        state,
        index,
        None,
        SlashingKind::Proposer,
        slot_report,
    )
}

/// The checks of [`process_proposer_slashing`] and the header signatures, without slashing.
pub fn validate_proposer_slashing<P: Preset>(
    config: &Config,
    state: &impl BeaconStateTrait<P>,
    proposer_slashing: &ProposerSlashing,
) -> Result<()> {
    validate_proposer_slashing_without_signatures(state, proposer_slashing)?;
    verify_proposer_slashing_signatures(config, state, proposer_slashing)
}

fn validate_proposer_slashing_without_signatures<P: Preset>(
    state: &impl BeaconStateTrait<P>,
    proposer_slashing: &ProposerSlashing,
) -> Result<ValidatorIndex> {
    let header_1 = proposer_slashing.signed_header_1.message;
    let header_2 = proposer_slashing.signed_header_2.message;

    // > Verify header slots match
    ensure!(
        header_1.slot == header_2.slot,
        Error::<P>::ProposerSlashingSlotMismatch {
            slot_1: header_1.slot,
            slot_2: header_2.slot,
        },
    );

    // > Verify header proposer indices match
    ensure!(
        header_1.proposer_index == header_2.proposer_index,
        Error::<P>::ProposerSlashingProposerMismatch {
            proposer_index_1: header_1.proposer_index,
            proposer_index_2: header_2.proposer_index,
        },
    );

    // > Verify the headers are different
    ensure!(
        header_1 != header_2,
        Error::<P>::ProposerSlashingHeadersIdentical { header: header_1 },
    );

    // > Verify the proposer is slashable
    let index = header_1.proposer_index;

    ensure!(
        is_slashable_validator(
            state.validators().partial_validator(index)?,
            get_current_epoch(state),
        ),
        Error::<P>::ProposerNotSlashable {
            index,
            proposer: state.validators().get(index)?,
        },
    );

    Ok(index)
}

fn verify_proposer_slashing_signatures<P: Preset>(
    config: &Config,
    state: &impl BeaconStateTrait<P>,
    proposer_slashing: &ProposerSlashing,
) -> Result<()> {
    for signed_header in [
        &proposer_slashing.signed_header_1,
        &proposer_slashing.signed_header_2,
    ] {
        let header = signed_header.message;
        let epoch = compute_epoch_at_slot::<P>(header.slot);
        let domain = get_domain(config, state, DOMAIN_BEACON_PROPOSER, Some(epoch));

        verify_signature(
            &validator_pubkey(state, header.proposer_index)?,
            &compute_signing_root(&header, domain),
            &signed_header.signature,
            SignatureKind::Block,
        )?;
    }

    Ok(())
}

/// [`process_attester_slashing`](https://github.com/ethereum/consensus-specs/blob/v1.5.0/specs/phase0/beacon-chain.md#attester-slashings)
/// with the PQ `is_valid_indexed_attestation`.
pub(super) fn process_attester_slashing<P: Preset, V: Verifier>(
    config: &Config,
    state: &mut BeaconState<P>,
    attester_slashing: &AttesterSlashing<P>,
    _verifier: V,
    mut slot_report: impl SlotReport,
) -> Result<()> {
    for index in validate_attester_slashing(config, state, attester_slashing, !V::IS_NULL)? {
        slash_validator(
            config,
            state,
            index,
            None,
            SlashingKind::Attester,
            &mut slot_report,
        )?;
    }

    Ok(())
}

/// The validation in [`process_attester_slashing`]. Returns the indices it would slash.
///
/// Signatures are only checked if `verify_signatures` is set.
pub fn validate_attester_slashing<P: Preset>(
    config: &Config,
    state: &impl BeaconStateTrait<P>,
    attester_slashing: &AttesterSlashing<P>,
    verify_signatures: bool,
) -> Result<Vec<ValidatorIndex>> {
    let AttesterSlashing {
        attestation_1,
        attestation_2,
    } = attester_slashing;

    // > [REJECT] The attester slashing carries no more signatures than a block can
    ensure!(
        attester_slashing_signature_count(attester_slashing)
            <= P::MAX_ATTESTER_SLASHING_SIGNATURES_PER_BLOCK,
        Error::<P>::PqAttesterSlashingSignatureCountInvalid,
    );

    ensure!(
        is_slashable_attestation_data(attestation_1.data, attestation_2.data),
        Error::<P>::AttestationDataNotSlashable {
            data_1: attestation_1.data,
            data_2: attestation_2.data,
        },
    );

    for attestation in [attestation_1, attestation_2] {
        if verify_signatures {
            verify_indexed_attestation(config, state, attestation)?;
        } else {
            validate_indexed_attestation_without_signatures(state, attestation)?;
        }
    }

    let current_epoch = get_current_epoch(state);

    // Both lists are sorted, so the intersection comes out sorted as the spec's does.
    let slashable_indices = slashable_indices(attester_slashing)
        .filter_map(|index| {
            state
                .validators()
                .partial_validator(index)
                .map(|validator| is_slashable_validator(validator, current_epoch).then_some(index))
                .transpose()
        })
        .collect::<Result<Vec<_>, _>>()?;

    ensure!(
        !slashable_indices.is_empty(),
        Error::<P>::NoAttestersSlashed
    );

    Ok(slashable_indices)
}

fn validate_indexed_attestation_without_signatures<P: Preset>(
    state: &impl BeaconStateTrait<P>,
    indexed_attestation: &IndexedAttestation<P>,
) -> Result<()> {
    let indices = indexed_attestation
        .attesting_indices
        .iter()
        .copied()
        .collect::<Vec<_>>();

    validate_indexed_attestation_structure::<P>(&indices, &indexed_attestation.signature)?;

    // > `state.validators[index]` fails for indices out of range
    for index in indices {
        state.validators().partial_validator(index)?;
    }

    Ok(())
}

fn verify_indexed_attestation<P: Preset>(
    config: &Config,
    state: &impl BeaconStateTrait<P>,
    indexed_attestation: &IndexedAttestation<P>,
) -> Result<()> {
    let indices = indexed_attestation
        .attesting_indices
        .iter()
        .copied()
        .collect::<Vec<_>>();

    validate_indexed_attestation(
        config,
        state,
        &indices,
        indexed_attestation.data,
        &indexed_attestation.signature,
    )
}

/// [`process_attestation`](https://github.com/ethereum/consensus-specs/blob/eda0e51e7f/specs/_features/pq/beacon-chain.md#modified-process_attestation)
pub(super) fn process_attestation<P: Preset, V: Verifier>(
    config: &Config,
    state: &mut BeaconState<P>,
    attestation: &Attestation<P>,
    parent_slot: Slot,
    _verifier: V,
    mut slot_report: impl SlotReport,
) -> Result<()> {
    let AttestationData {
        slot: attestation_slot,
        index,
        target,
        ..
    } = attestation.data;

    // > The target epoch is the current or the previous one
    let attestation_epoch = attestation_epoch(state, target.epoch)?;

    ensure!(
        target.epoch == compute_epoch_at_slot::<P>(attestation_slot),
        Error::<P>::PqAttestationTargetsWrongEpoch {
            slot: attestation_slot,
            target_epoch: target.epoch,
        },
    );

    ensure!(
        attestation_slot.try_add(P::MIN_ATTESTATION_INCLUSION_DELAY.get())? <= state.slot,
        Error::<P>::AttestationOutsideInclusionRange {
            state_slot: state.slot,
            attestation_slot,
        },
    );

    // > [Modified in Gloas:EIP7732]
    ensure!(
        index < 2,
        Error::<P>::PqAttestationWithInvalidPayloadStatus { index },
    );

    // > Verify signature
    // Also checks committee bounds, empty committees and the length of the aggregation bits.
    let attesting_indices = validate_attestation(config, state, attestation, !V::IS_NULL)?;

    // > Participation flag indices
    let inclusion_delay = state.slot.try_sub(attestation_slot)?;
    let participation_flags = get_attestation_participation_flags(
        state,
        attestation.data,
        inclusion_delay,
        Some(parent_slot),
    )?;

    let base_reward_per_increment = get_base_reward_per_increment(state)?;

    let attesters = attesting_indices
        .iter()
        .copied()
        .map(|validator_index| {
            let base_reward = get_attester_base_reward(
                state,
                validator_index,
                target.epoch,
                base_reward_per_increment,
            )?;
            let effective_balance = state.validators.effective_balance(validator_index)?;
            Ok((validator_index, base_reward, effective_balance))
        })
        .collect::<Result<Vec<_>>>()?;

    let is_attestation_same_slot = is_attestation_same_slot(state, &attestation.data)?;

    let payment_index = match attestation_epoch {
        AttestationEpoch::Previous => {
            builder_payment_index_for_previous_epoch::<P>(attestation_slot)
        }
        AttestationEpoch::Current => {
            builder_payment_index_for_current_epoch::<P>(attestation_slot)?
        }
    };

    let mut payment = *state.builder_pending_payments.mod_index(payment_index);

    let epoch_participation = match attestation_epoch {
        AttestationEpoch::Previous => &mut state.previous_epoch_participation,
        AttestationEpoch::Current => &mut state.current_epoch_participation,
    };

    let mut proposer_reward_numerator: Gwei = 0;

    for (validator_index, base_reward, effective_balance) in attesters {
        let epoch_participation = epoch_participation.get_mut(validator_index)?;
        let had_no_participation = *epoch_participation == 0;
        let mut will_set_new_flag = false;

        for (flag_index, weight) in PARTICIPATION_FLAG_WEIGHTS_IZAR {
            if participation_flags.get_bit(flag_index) && !epoch_participation.get_bit(flag_index) {
                proposer_reward_numerator =
                    proposer_reward_numerator.try_add(base_reward.try_mul(weight)?)?;

                will_set_new_flag = true;
            }
        }

        *epoch_participation |= participation_flags;

        if will_set_new_flag
            && had_no_participation
            && is_attestation_same_slot
            && payment.withdrawal.amount > 0
        {
            payment.weight = payment.weight.try_add(effective_balance)?;
        }
    }

    // > Reward proposer
    let proposer_index = get_beacon_proposer_index(config, state)?;
    let proposer_reward_denominator = WEIGHT_DENOMINATOR
        .get()
        .try_sub(PROPOSER_WEIGHT.get())?
        .try_mul(WEIGHT_DENOMINATOR.get())?
        / PROPOSER_WEIGHT;

    let proposer_reward = proposer_reward_numerator.try_div(proposer_reward_denominator)?;

    increase_balance(balance(state, proposer_index)?, proposer_reward)?;

    // > Update builder payment weight
    *state.builder_pending_payments.mod_index_mut(payment_index) = payment;

    slot_report.add_attestation_reward(proposer_reward);
    slot_report.update_performance(state, attestation.data, attesting_indices)?;

    Ok(())
}
