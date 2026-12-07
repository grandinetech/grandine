use anyhow::{Result, ensure};
use arithmetic::{U64Ext as _, UsizeExt as _};
use bls::{PublicKeyBytes, SignatureBytes};
use helper_functions::{
    accessors::{
        attestation_epoch, get_beacon_proposer_index, get_current_epoch, get_randao_mix,
        index_of_public_key, slashable_indices,
    },
    error::SignatureKind,
    misc::compute_epoch_at_slot,
    mutators::initiate_validator_exit,
    phase0::get_indexed_attestation,
    predicates::{
        is_active_validator, is_slashable_attestation_data, is_slashable_validator,
        is_valid_merkle_branch, validate_constructed_indexed_attestation,
        validate_received_indexed_attestation,
    },
    signing::{RandaoEpoch, SignForAllForks, SignForSingleFork as _},
    verifier::{MultiVerifier, SingleVerifier, Triple, Verifier, VerifierOption},
};
use itertools::Itertools as _;
use pubkey_cache::PubkeyCache;
#[cfg(not(target_os = "zkvm"))]
use rayon::iter::ParallelIterator as _;
use ssz::{SszHash as _, SszListMut as _};
use typenum::Unsigned as _;
use types::{
    config::Config,
    nonstandard::{AttestationEpoch, GweiVec, U64Vec},
    phase0::{
        consts::FAR_FUTURE_EPOCH,
        containers::{
            Attestation, AttestationData, BeaconBlockHeader, Deposit, DepositData, DepositMessage,
            ProposerSlashing, SignedVoluntaryExit, VoluntaryExit,
        },
        primitives::{DepositIndex, H256, ValidatorIndex},
    },
    preset::{Preset, SlotsPerEth1VotingPeriod},
    traits::{
        AttesterSlashing, BeaconBlock, BeaconBlockBody, BeaconState, IndexedAttestation as _,
    },
};

use crate::unphased::Error;

pub enum CombinedDeposit {
    NewValidator {
        pubkey: PublicKeyBytes,
        withdrawal_credentials: Vec<H256>,
        amounts: GweiVec,
        signatures: Vec<SignatureBytes>,
        positions: U64Vec,
    },
    TopUp {
        validator_index: ValidatorIndex,
        withdrawal_credentials: Vec<H256>,
        amounts: GweiVec,
        signatures: Vec<SignatureBytes>,
        positions: U64Vec,
    },
}

impl CombinedDeposit {
    fn positions(&self) -> &[u64] {
        match self {
            Self::NewValidator { positions, .. } | Self::TopUp { positions, .. } => positions,
        }
    }

    fn first_position(&self) -> Option<u64> {
        self.positions().first().copied()
    }
}

pub fn process_block_header_for_gossip<P: Preset>(
    config: &Config,
    state: &impl BeaconState<P>,
    block: &impl BeaconBlock<P>,
) -> Result<()> {
    // > Verify that the slots match
    //
    // This could be an assertion if not for `consensus-spec-tests`.
    // All other callers of this function already ensure the slots match up.
    ensure!(
        block.slot() == state.slot(),
        Error::<P>::SlotMismatch {
            state_slot: state.slot(),
            block_slot: block.slot(),
        },
    );

    // > Verify that the block is newer than latest block header
    ensure!(
        block.slot() > state.latest_block_header().slot,
        Error::<P>::BlockNotNewerThanLatestBlockHeader {
            block_slot: block.slot(),
            block_header_slot: state.latest_block_header().slot,
        },
    );

    // > Verify that proposer index is the correct index
    let computed = get_beacon_proposer_index(config, state)?;
    let in_block = block.proposer_index();

    ensure!(
        computed == in_block,
        Error::<P>::ProposerIndexMismatch { computed, in_block },
    );

    // > Verify that the parent matches
    let computed = state.latest_block_header().hash_tree_root();
    let in_block = block.parent_root();

    ensure!(
        computed == in_block,
        Error::<P>::ParentRootMismatch { computed, in_block },
    );

    Ok(())
}

#[cfg_attr(feature = "tracing", tracing::instrument(level = "debug", skip_all))]
pub fn process_block_header<P: Preset>(
    config: &Config,
    state: &mut impl BeaconState<P>,
    block: &impl BeaconBlock<P>,
) -> Result<()> {
    process_block_header_for_gossip(config, state, block)?;

    // > Cache current block as the new latest block
    *state.latest_block_header_mut() = BeaconBlockHeader {
        slot: block.slot(),
        proposer_index: block.proposer_index(),
        parent_root: block.parent_root(),
        // > Overwritten in the next process_slot call
        state_root: H256::zero(),
        body_root: block.body().hash_tree_root(),
    };

    // > Verify proposer is not slashed
    let index = block.proposer_index();
    let proposer = state.validators().partial_validator(index)?;

    ensure!(!proposer.slashed, Error::<P>::ProposerSlashed { index });

    Ok(())
}

#[cfg_attr(feature = "tracing", tracing::instrument(level = "debug", skip_all))]
pub fn process_randao<P: Preset>(
    config: &Config,
    pubkey_cache: &PubkeyCache,
    state: &mut impl BeaconState<P>,
    body: &impl BeaconBlockBody<P>,
    mut verifier: impl Verifier,
) -> Result<()> {
    let epoch = get_current_epoch(state);
    let randao_reveal = body.randao_reveal();

    // > Verify RANDAO reveal
    let proposer_index = get_beacon_proposer_index(config, state)?;
    let public_key = state.validators().pubkey(proposer_index)?;

    if !verifier.has_option(VerifierOption::SkipRandaoVerification) {
        verifier.verify_singular(
            RandaoEpoch::from(epoch).signing_root(config, state),
            randao_reveal,
            pubkey_cache.get_or_insert(*public_key)?,
            SignatureKind::Randao,
        )?;
    }

    // > Mix in RANDAO reveal
    //
    // The [Eth Beacon Node API specification] does not say whether the RANDAO reveal should be
    // mixed in when `skip_randao_verification` is `true`. [Lighthouse mixes it in either way].
    //
    // [Eth Beacon Node API specification]: https://ethereum.github.io/beacon-APIs/
    // [Lighthouse mixes it in either way]: https://github.com/sigp/lighthouse/blob/v4.3.0/consensus/state_processing/src/per_block_processing.rs#L282-L309
    let mix = get_randao_mix(state, epoch) ^ hashing::hash_768(randao_reveal);
    *state.randao_mixes_mut().mod_index_mut(epoch) = mix;

    Ok(())
}

#[cfg_attr(feature = "tracing", tracing::instrument(level = "debug", skip_all))]
pub fn process_eth1_data<P: Preset>(
    state: &mut impl BeaconState<P>,
    body: &impl BeaconBlockBody<P>,
) -> Result<()> {
    // Possible optimization: add a `deduplicating_push` method to `PersistentList` and use it here.
    // Make it deduplicate consecutive list items and reuse cached values of `hash_tree_root`.
    state.eth1_data_votes_mut().push(body.eth1_data())?;

    // Possible optimization: skip vote counting if a previous vote in the voting period passed.
    // We had implemented this, but it didn't have much of an effect and was removed as a precaution
    // after another optimization (exit queue caching in `initiate_validator_exit`) was found to be
    // implemented incorrectly.
    let vote_count = state
        .eth1_data_votes()
        .into_iter()
        .filter(|vote| **vote == body.eth1_data())
        .count();

    if vote_count.try_mul(2)? > SlotsPerEth1VotingPeriod::<P>::USIZE {
        *state.eth1_data_mut() = body.eth1_data();
    }

    Ok(())
}

pub fn validate_proposer_slashing<P: Preset>(
    config: &Config,
    pubkey_cache: &PubkeyCache,
    state: &impl BeaconState<P>,
    proposer_slashing: ProposerSlashing,
) -> Result<()> {
    validate_proposer_slashing_with_verifier(
        config,
        pubkey_cache,
        state,
        proposer_slashing,
        SingleVerifier,
    )
}

pub fn validate_proposer_slashing_with_verifier<P: Preset>(
    config: &Config,
    pubkey_cache: &PubkeyCache,
    state: &impl BeaconState<P>,
    proposer_slashing: ProposerSlashing,
    mut verifier: impl Verifier,
) -> Result<()> {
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
    let proposer = state.validators().partial_validator(index)?;
    let proposer_pubkey = state.validators().pubkey(index)?;

    ensure!(
        is_slashable_validator(proposer, get_current_epoch(state)),
        Error::<P>::ProposerNotSlashable {
            index,
            proposer: state.validators().get(index)?,
        },
    );

    // > Verify signatures
    for signed_header in [
        proposer_slashing.signed_header_1,
        proposer_slashing.signed_header_2,
    ] {
        verifier.verify_singular(
            signed_header.message.signing_root(config, state),
            signed_header.signature,
            pubkey_cache.get_or_insert(*proposer_pubkey)?,
            SignatureKind::Block,
        )?;
    }

    Ok(())
}

pub fn validate_attester_slashing<P: Preset>(
    config: &Config,
    pubkey_cache: &PubkeyCache,
    state: &impl BeaconState<P>,
    attester_slashing: &impl AttesterSlashing<P>,
) -> Result<Vec<ValidatorIndex>> {
    validate_attester_slashing_with_verifier(
        config,
        pubkey_cache,
        state,
        attester_slashing,
        SingleVerifier,
    )
}

pub fn validate_attester_slashing_with_verifier<P: Preset>(
    config: &Config,
    pubkey_cache: &PubkeyCache,
    state: &impl BeaconState<P>,
    attester_slashing: &impl AttesterSlashing<P>,
    mut verifier: impl Verifier,
) -> Result<Vec<ValidatorIndex>> {
    let attestation_1 = attester_slashing.attestation_1();
    let attestation_2 = attester_slashing.attestation_2();

    let data_1 = attestation_1.data();
    let data_2 = attestation_2.data();

    ensure!(
        is_slashable_attestation_data(data_1, data_2),
        Error::<P>::AttestationDataNotSlashable { data_1, data_2 },
    );

    validate_received_indexed_attestation(
        config,
        pubkey_cache,
        state,
        attestation_1,
        &mut verifier,
    )?;

    validate_received_indexed_attestation(config, pubkey_cache, state, attestation_2, verifier)?;

    let current_epoch = get_current_epoch(state);

    let slashable_indices = slashable_indices(attester_slashing)
        .map(|attester_index| {
            let attester = state.validators().partial_validator(attester_index)?;
            Ok((attester_index, attester))
        })
        .filter_ok(|(_, attester)| is_slashable_validator(attester, current_epoch))
        .map_ok(|(attester_index, _)| attester_index)
        .collect::<Result<Vec<_>>>()?;

    ensure!(
        !slashable_indices.is_empty(),
        Error::<P>::NoAttestersSlashed,
    );

    Ok(slashable_indices)
}

pub fn validate_attestation<P: Preset>(
    config: &Config,
    pubkey_cache: &PubkeyCache,
    state: &impl BeaconState<P>,
    attestation: &Attestation<P>,
) -> Result<()> {
    validate_attestation_with_verifier(config, pubkey_cache, state, attestation, SingleVerifier)
}

pub fn validate_attestation_with_verifier<P: Preset>(
    config: &Config,
    pubkey_cache: &PubkeyCache,
    state: &impl BeaconState<P>,
    attestation: &Attestation<P>,
    verifier: impl Verifier,
) -> Result<()> {
    let AttestationData {
        slot: attestation_slot,
        source,
        target,
        ..
    } = attestation.data;

    let attestation_epoch = attestation_epoch(state, target.epoch)?;

    // Cause a compilation error if a new variant is added to `AttestationEpoch`.
    // Blocks cannot contain attestations from the future or epochs before the previous one.
    match attestation_epoch {
        AttestationEpoch::Previous | AttestationEpoch::Current => {}
    }

    ensure!(
        target.epoch == compute_epoch_at_slot::<P>(attestation_slot),
        Error::AttestationTargetsWrongEpoch {
            attestation: attestation.clone().into(),
        },
    );

    let low_slot = attestation
        .data
        .slot
        .try_add(P::MIN_ATTESTATION_INCLUSION_DELAY.get())?;

    let high_slot = attestation.data.slot.try_add(P::SlotsPerEpoch::U64)?;

    ensure!(
        (low_slot..=high_slot).contains(&state.slot()),
        Error::<P>::AttestationOutsideInclusionRange {
            state_slot: state.slot(),
            attestation_slot,
        },
    );

    // Don't check the length of `attestation.aggregation_bits`.
    // It's already done in `get_attesting_indices`, which is called by `get_indexed_attestation`.

    let in_state = match attestation_epoch {
        AttestationEpoch::Previous => state.previous_justified_checkpoint(),
        AttestationEpoch::Current => state.current_justified_checkpoint(),
    };
    let in_block = source;

    ensure!(
        in_state == in_block,
        Error::<P>::AttestationSourceMismatch { in_state, in_block },
    );

    let indexed_attestation = get_indexed_attestation(state, attestation)?;

    // > Verify signature
    validate_constructed_indexed_attestation(
        config,
        pubkey_cache,
        state,
        &indexed_attestation,
        verifier,
    )
}

#[expect(clippy::too_many_lines)]
#[cfg_attr(feature = "tracing", tracing::instrument(level = "debug", skip_all))]
pub fn validate_deposits<P: Preset>(
    config: &Config,
    pubkey_cache: &PubkeyCache,
    state: &impl BeaconState<P>,
    deposits: impl IntoIterator<Item = Deposit>,
) -> Result<Vec<CombinedDeposit>> {
    let deposits_by_pubkey = (0..)
        .zip(deposits)
        .into_group_map_by(|(_, deposit)| deposit.data.pubkey)
        .into_values()
        .map(|deposits| {
            let (_, first_deposit) = deposits[0];
            let pubkey = first_deposit.data.pubkey;
            let existing_validator_index = index_of_public_key(state, &pubkey);
            (existing_validator_index, pubkey, deposits)
        })
        .collect_vec();

    // Optimistically verify deposit signatures with `multi_verify` first.
    // If that fails, fall back to verifying them separately in parallel.
    //
    // On our development machines `multi_verify` is a little slower but uses less CPU.
    // It will likely be faster than parallel verification on CPUs with fewer cores.
    let required_signatures_valid = helper_functions::par_iter!(deposits_by_pubkey)
        .filter(|(existing_validator_index, _, _)| existing_validator_index.is_none())
        .map(|(_, pubkey, deposits)| {
            let (_, first_deposit) = deposits[0];

            let public_key = pubkey_cache.get_or_insert(*pubkey)?;

            // > Verify the deposit signature (proof of possession)
            // > which is not checked by the deposit contract
            let deposit_message = DepositMessage::from(first_deposit.data);

            // > Fork-agnostic domain since deposits are valid across forks
            let signing_root = deposit_message.signing_root(config);

            Ok(Triple::new(
                signing_root,
                first_deposit.data.signature,
                public_key,
            ))
        })
        .collect::<Result<Vec<_>>>()
        .and_then(|triples| MultiVerifier::from(triples).finish())
        .is_ok();

    let mut combined_deposits = helper_functions::into_par_iter!(deposits_by_pubkey)
        .map(|(existing_validator_index, pubkey, deposits)| {
            for (position, deposit) in deposits.iter().copied() {
                // > Verify the Merkle branch
                verify_deposit_merkle_branch(
                    state,
                    state.eth1_deposit_index().try_add(position)?,
                    deposit,
                )?;
            }

            if let Some(validator_index) = existing_validator_index {
                let (amounts, withdrawal_credentials, signatures, positions) = deposits
                    .into_iter()
                    .map(|(position, deposit)| {
                        (
                            deposit.data.amount,
                            deposit.data.withdrawal_credentials,
                            deposit.data.signature,
                            position,
                        )
                    })
                    .multiunzip();

                return Ok(Some(CombinedDeposit::TopUp {
                    validator_index,
                    withdrawal_credentials,
                    amounts,
                    signatures,
                    positions,
                }));
            }

            let mut deposits = deposits.into_iter();

            let first_valid = if required_signatures_valid {
                deposits.next()
            } else {
                deposits.find(|(_, deposit)| {
                    // > Verify the deposit signature (proof of possession)
                    // > which is not checked by the deposit contract
                    let deposit_message = DepositMessage::from(deposit.data);

                    // > Fork-agnostic domain since deposits are valid across forks
                    pubkey_cache
                        .get_or_insert(pubkey)
                        .and_then(|pubkey| {
                            deposit_message.verify(config, deposit.data.signature, pubkey)
                        })
                        .is_ok()
                })
            };

            Ok(first_valid.map(|(first_position, deposit)| {
                let DepositData {
                    pubkey,
                    withdrawal_credentials: first_withdrawal_credentials,
                    amount: first_amount,
                    signature: first_signature,
                } = deposit.data;

                let (withdrawal_credentials, amounts, signatures, positions) = core::iter::once((
                    first_withdrawal_credentials,
                    first_amount,
                    first_signature,
                    first_position,
                ))
                .chain(deposits.map(|(position, deposit)| {
                    let DepositData {
                        pubkey: _,
                        withdrawal_credentials,
                        amount,
                        signature,
                    } = deposit.data;

                    (withdrawal_credentials, amount, signature, position)
                }))
                .multiunzip();

                CombinedDeposit::NewValidator {
                    pubkey,
                    withdrawal_credentials,
                    amounts,
                    signatures,
                    positions,
                }
            }))
        })
        .filter_map(Result::transpose)
        .collect::<Result<Vec<_>>>()?;

    combined_deposits.sort_unstable_by_key(CombinedDeposit::first_position);

    Ok(combined_deposits)
}

pub fn verify_deposit_merkle_branch<P: Preset>(
    state: &impl BeaconState<P>,
    eth1_deposit_index: DepositIndex,
    deposit: Deposit,
) -> Result<()> {
    ensure!(
        is_valid_merkle_branch(
            deposit.data.hash_tree_root(),
            deposit.proof,
            eth1_deposit_index,
            state.eth1_data().deposit_root,
        ),
        Error::<P>::DepositProofInvalid {
            deposit: Box::new(deposit),
        },
    );

    Ok(())
}

pub fn process_voluntary_exit<P: Preset>(
    config: &Config,
    pubkey_cache: &PubkeyCache,
    state: &mut impl BeaconState<P>,
    signed_voluntary_exit: SignedVoluntaryExit,
    verifier: impl Verifier,
) -> Result<()> {
    validate_voluntary_exit_with_verifier(
        config,
        pubkey_cache,
        state,
        signed_voluntary_exit,
        verifier,
    )?;

    // > Initiate exit
    initiate_validator_exit(config, state, signed_voluntary_exit.message.validator_index)
}

pub fn validate_voluntary_exit<P: Preset>(
    config: &Config,
    pubkey_cache: &PubkeyCache,
    state: &impl BeaconState<P>,
    signed_voluntary_exit: SignedVoluntaryExit,
) -> Result<()> {
    validate_voluntary_exit_with_verifier(
        config,
        pubkey_cache,
        state,
        signed_voluntary_exit,
        SingleVerifier,
    )
}

pub fn validate_voluntary_exit_with_verifier<P: Preset>(
    config: &Config,
    pubkey_cache: &PubkeyCache,
    state: &impl BeaconState<P>,
    signed_voluntary_exit: SignedVoluntaryExit,
    verifier: impl Verifier,
) -> Result<()> {
    validate_voluntary_exit_without_signature(config, state, signed_voluntary_exit.message)?;
    verify_voluntary_exit_signature(config, pubkey_cache, state, signed_voluntary_exit, verifier)
}

/// Runs the checks in `process_voluntary_exit` that precede signature verification.
///
/// Electra adds a check between these and the signature.
/// Gossip validation relies on it coming first, because it ignores exits failing it.
pub fn validate_voluntary_exit_without_signature<P: Preset>(
    config: &Config,
    state: &impl BeaconState<P>,
    voluntary_exit: VoluntaryExit,
) -> Result<()> {
    let index = voluntary_exit.validator_index;
    let validator = state.validators().partial_validator(index)?;
    let current_epoch = get_current_epoch(state);

    // > Verify the validator is active
    ensure!(
        is_active_validator(validator, current_epoch),
        Error::<P>::ValidatorNotActive {
            index,
            validator: state.validators().get(index)?,
            current_epoch,
        },
    );

    // > Verify exit has not been initiated
    ensure!(
        validator.exit_epoch == FAR_FUTURE_EPOCH,
        Error::<P>::ValidatorAlreadyExited {
            index,
            exit_epoch: validator.exit_epoch,
        },
    );

    // > Exits must specify an epoch when they become valid; they are not valid before then
    ensure!(
        current_epoch >= voluntary_exit.epoch,
        Error::<P>::VoluntaryExitIsExpired {
            current_epoch,
            epoch: voluntary_exit.epoch,
        },
    );

    // > Verify the validator has been active long enough
    ensure!(
        current_epoch
            >= validator
                .activation_epoch
                .try_add(config.shard_committee_period)?,
        Error::<P>::ValidatorHasNotBeenActiveLongEnough {
            index,
            activation_epoch: validator.activation_epoch,
            current_epoch,
        },
    );

    Ok(())
}

pub fn verify_voluntary_exit_signature<P: Preset>(
    config: &Config,
    pubkey_cache: &PubkeyCache,
    state: &impl BeaconState<P>,
    signed_voluntary_exit: SignedVoluntaryExit,
    mut verifier: impl Verifier,
) -> Result<()> {
    let voluntary_exit = signed_voluntary_exit.message;
    let validator_pubkey = state.validators().pubkey(voluntary_exit.validator_index)?;

    // > Verify signature
    verifier.verify_singular(
        voluntary_exit.signing_root(config, state),
        signed_voluntary_exit.signature,
        pubkey_cache.get_or_insert(*validator_pubkey)?,
        SignatureKind::VoluntaryExit,
    )
}
