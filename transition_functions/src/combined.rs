use anyhow::{Result, bail, ensure};
use arithmetic::U64Ext as _;
use derive_more::From;
use enum_iterator::Sequence as _;
use execution_engine::{ExecutionEngine, NullExecutionEngine};
use helper_functions::{
    accessors,
    error::SignatureKind,
    fork, misc,
    signing::SignForSingleFork as _,
    slot_report::{NullSlotReport, RealSlotReport, SlotReport},
    verifier::{MultiVerifier, NullVerifier, SingleVerifier, Verifier, VerifierOption},
};
use pubkey_cache::PubkeyCache;
use ssz::{H256, SszHash as _};
use static_assertions::const_assert_eq;
use thiserror::Error;
use types::{
    combined::{
        BeaconBlock, BeaconState, BlindedBeaconBlock, SignedBeaconBlock, SignedBlindedBeaconBlock,
    },
    config::Config,
    nonstandard::{BlockRewards, Phase, Toption},
    phase0::{
        consts::DOMAIN_BEACON_PROPOSER,
        containers::DepositData,
        primitives::{Slot, ValidatorIndex},
    },
    preset::Preset,
    traits::{BeaconBlock as _, BeaconState as _, SignedBeaconBlock as _},
};

use crate::{
    altair::{self, EpochReport as AltairEpochReport, Statistics as AltairStatistics},
    bellatrix, capella, deneb, electra, fulu, gloas, heze, izar,
    phase0::{
        self, EpochReport as Phase0EpochReport, StatisticsForReport, StatisticsForTransition,
    },
    unphased::{self, Error, ProcessSlots, StateRootPolicy},
};

#[cfg(feature = "metrics")]
use prometheus_metrics::METRICS;

#[derive(From)]
pub enum EpochReport {
    Phase0(Phase0EpochReport),
    PostAltair(AltairEpochReport),
}

#[derive(From)]
pub enum Statistics {
    Phase0(StatisticsForReport),
    Altair(AltairStatistics),
}

pub fn untrusted_state_transition<P: Preset>(
    config: &Config,
    pubkey_cache: &PubkeyCache,
    state: &mut BeaconState<P>,
    signed_block: &SignedBeaconBlock<P>,
) -> Result<()> {
    custom_state_transition(
        config,
        pubkey_cache,
        state,
        signed_block,
        ProcessSlots::Always,
        StateRootPolicy::Verify,
        NullExecutionEngine,
        MultiVerifier::default(),
        NullSlotReport,
    )
}

pub fn trusted_state_transition<P: Preset>(
    config: &Config,
    pubkey_cache: &PubkeyCache,
    state: &mut BeaconState<P>,
    signed_block: &SignedBeaconBlock<P>,
) -> Result<()> {
    custom_state_transition(
        config,
        pubkey_cache,
        state,
        signed_block,
        ProcessSlots::Always,
        StateRootPolicy::Trust,
        NullExecutionEngine,
        NullVerifier,
        NullSlotReport,
    )
}

pub fn untrusted_blinded_state_transition<P: Preset>(
    config: &Config,
    pubkey_cache: &PubkeyCache,
    state: &mut BeaconState<P>,
    signed_block: &SignedBlindedBeaconBlock<P>,
) -> Result<()> {
    custom_blinded_state_transition(
        config,
        pubkey_cache,
        state,
        signed_block,
        ProcessSlots::Always,
        StateRootPolicy::Verify,
        MultiVerifier::default(),
        NullSlotReport,
    )
}

pub fn trusted_blinded_state_transition<P: Preset>(
    config: &Config,
    pubkey_cache: &PubkeyCache,
    state: &mut BeaconState<P>,
    signed_block: &SignedBlindedBeaconBlock<P>,
) -> Result<()> {
    custom_blinded_state_transition(
        config,
        pubkey_cache,
        state,
        signed_block,
        ProcessSlots::Always,
        StateRootPolicy::Trust,
        NullVerifier,
        NullSlotReport,
    )
}

#[expect(clippy::needless_borrows_for_generic_args)]
pub fn trusted_state_transition_for_rewards<P: Preset>(
    config: &Config,
    pubkey_cache: &PubkeyCache,
    state: &mut BeaconState<P>,
    signed_block: &SignedBeaconBlock<P>,
) -> Result<BlockRewards> {
    let mut rewards = BlockRewards::default();

    custom_state_transition(
        config,
        pubkey_cache,
        state,
        signed_block,
        ProcessSlots::Always,
        StateRootPolicy::Trust,
        NullExecutionEngine,
        NullVerifier,
        &mut rewards,
    )?;

    Ok(rewards)
}

pub fn trusted_blinded_state_transition_for_rewards<P: Preset>(
    config: &Config,
    pubkey_cache: &PubkeyCache,
    state: &mut BeaconState<P>,
    signed_block: &SignedBlindedBeaconBlock<P>,
) -> Result<BlockRewards> {
    let mut rewards = BlockRewards::default();

    custom_blinded_state_transition(
        config,
        pubkey_cache,
        state,
        signed_block,
        ProcessSlots::Always,
        StateRootPolicy::Trust,
        NullVerifier,
        &mut rewards,
    )?;

    Ok(rewards)
}

pub fn blinded_state_transition_for_report<P: Preset>(
    config: &Config,
    pubkey_cache: &PubkeyCache,
    state: &mut BeaconState<P>,
    signed_block: &SignedBlindedBeaconBlock<P>,
) -> Result<RealSlotReport> {
    let mut slot_report = RealSlotReport::default();

    custom_blinded_state_transition(
        config,
        pubkey_cache,
        state,
        signed_block,
        ProcessSlots::IfNeeded,
        StateRootPolicy::Trust,
        NullVerifier,
        &mut slot_report,
    )?;

    Ok(slot_report)
}

pub fn state_transition_for_report<P: Preset>(
    config: &Config,
    pubkey_cache: &PubkeyCache,
    state: &mut BeaconState<P>,
    signed_block: &SignedBeaconBlock<P>,
) -> Result<RealSlotReport> {
    let mut slot_report = RealSlotReport::default();

    custom_state_transition(
        config,
        pubkey_cache,
        state,
        signed_block,
        ProcessSlots::IfNeeded,
        StateRootPolicy::Trust,
        NullExecutionEngine,
        NullVerifier,
        &mut slot_report,
    )?;

    Ok(slot_report)
}

#[expect(clippy::too_many_arguments)]
#[expect(clippy::too_many_lines)]
#[cfg_attr(feature = "tracing", tracing::instrument(level = "debug", skip_all))]
pub fn custom_state_transition<P: Preset>(
    config: &Config,
    pubkey_cache: &PubkeyCache,
    state: &mut BeaconState<P>,
    block: &SignedBeaconBlock<P>,
    process_slots: ProcessSlots,
    state_root_policy: StateRootPolicy,
    execution_engine: impl ExecutionEngine<P> + Send,
    verifier: impl Verifier + Send,
    slot_report: impl SlotReport + Send,
) -> Result<()> {
    // > Process slots (including those with no blocks) since block
    if process_slots.should_process(state, block.message()) {
        self::process_slots(config, pubkey_cache, state, block.message().slot())?;
    }

    let process_slots = ProcessSlots::Never;

    match (state, block) {
        (BeaconState::Phase0(state), SignedBeaconBlock::Phase0(block)) => phase0::state_transition(
            config,
            pubkey_cache,
            state,
            block,
            process_slots,
            state_root_policy,
            verifier,
            slot_report,
        ),
        (BeaconState::Altair(state), SignedBeaconBlock::Altair(block)) => altair::state_transition(
            config,
            pubkey_cache,
            state,
            block,
            process_slots,
            state_root_policy,
            verifier,
            slot_report,
        ),
        (BeaconState::Bellatrix(state), SignedBeaconBlock::Bellatrix(block)) => {
            bellatrix::state_transition(
                config,
                pubkey_cache,
                state,
                block,
                process_slots,
                state_root_policy,
                execution_engine,
                verifier,
                slot_report,
            )
        }
        (BeaconState::Capella(state), SignedBeaconBlock::Capella(block)) => {
            capella::state_transition(
                config,
                pubkey_cache,
                state,
                block,
                process_slots,
                state_root_policy,
                execution_engine,
                verifier,
                slot_report,
            )
        }
        (BeaconState::Deneb(state), SignedBeaconBlock::Deneb(block)) => deneb::state_transition(
            config,
            pubkey_cache,
            state,
            block,
            process_slots,
            state_root_policy,
            execution_engine,
            verifier,
            slot_report,
        ),
        (BeaconState::Electra(state), SignedBeaconBlock::Electra(block)) => {
            electra::state_transition(
                config,
                pubkey_cache,
                state,
                block,
                process_slots,
                state_root_policy,
                execution_engine,
                verifier,
                slot_report,
            )
        }
        (BeaconState::Fulu(state), SignedBeaconBlock::Fulu(block)) => fulu::state_transition(
            config,
            pubkey_cache,
            state,
            block,
            process_slots,
            state_root_policy,
            execution_engine,
            verifier,
            slot_report,
        ),
        (BeaconState::Gloas(state), SignedBeaconBlock::Gloas(block)) => gloas::state_transition(
            config,
            pubkey_cache,
            state,
            block,
            process_slots,
            state_root_policy,
            verifier,
            slot_report,
        ),
        (BeaconState::Heze(state), SignedBeaconBlock::Heze(block)) => heze::state_transition(
            config,
            pubkey_cache,
            state,
            block,
            process_slots,
            state_root_policy,
            verifier,
            slot_report,
        ),
        (BeaconState::Izar(state), SignedBeaconBlock::Izar(block)) => izar::state_transition(
            config,
            pubkey_cache,
            state,
            block,
            process_slots,
            state_root_policy,
            verifier,
            slot_report,
        ),
        (state, block) => {
            // This match arm will silently match any new phases.
            // Cause a compilation error if a new phase is added.
            const_assert_eq!(Phase::CARDINALITY, 10);

            bail!(PhaseError {
                block_phase: block.phase(),
                block_root: block.message().hash_tree_root(),
                block_slot: block.message().slot(),
                state_phase: state.phase(),
                state_slot: state.slot(),
            });
        }
    }
}

#[expect(clippy::too_many_arguments)]
fn custom_blinded_state_transition<P: Preset, V: Verifier>(
    config: &Config,
    pubkey_cache: &PubkeyCache,
    state: &mut BeaconState<P>,
    signed_block: &SignedBlindedBeaconBlock<P>,
    process_slots: ProcessSlots,
    state_root_policy: StateRootPolicy,
    mut verifier: V,
    slot_report: impl SlotReport,
) -> Result<()> {
    let block = signed_block.message();

    // > Process slots (including those with no blocks) since block
    if process_slots.should_process(state, block) {
        self::process_slots(config, pubkey_cache, state, block.slot())?;
    }

    // > Verify signature
    if !V::IS_NULL {
        let public_key = accessors::public_key(state, block.proposer_index())?;

        verifier.verify_singular(
            block.signing_root(config, state),
            signed_block.signature(),
            pubkey_cache.get_or_insert(*public_key)?,
            SignatureKind::Block,
        )?;
    }

    // > Process block
    // > Verify state root
    match (state, signed_block) {
        (BeaconState::Bellatrix(state), SignedBlindedBeaconBlock::Bellatrix(block)) => {
            bellatrix::custom_process_blinded_block(
                config,
                pubkey_cache,
                state,
                &block.message,
                &mut verifier,
                slot_report,
            )?;

            state_root_policy.verify(state, &block.message)?;
        }
        (BeaconState::Capella(state), SignedBlindedBeaconBlock::Capella(block)) => {
            capella::custom_process_blinded_block(
                config,
                pubkey_cache,
                state,
                &block.message,
                &mut verifier,
                slot_report,
            )?;

            state_root_policy.verify(state, &block.message)?;
        }
        (BeaconState::Deneb(state), SignedBlindedBeaconBlock::Deneb(block)) => {
            deneb::custom_process_blinded_block(
                config,
                pubkey_cache,
                state,
                &block.message,
                &mut verifier,
                slot_report,
            )?;

            state_root_policy.verify(state, &block.message)?;
        }
        (BeaconState::Electra(state), SignedBlindedBeaconBlock::Electra(block)) => {
            electra::custom_process_blinded_block(
                config,
                pubkey_cache,
                state,
                &block.message,
                &mut verifier,
                slot_report,
            )?;

            state_root_policy.verify(state, &block.message)?;
        }
        (BeaconState::Fulu(state), SignedBlindedBeaconBlock::Fulu(block)) => {
            fulu::custom_process_blinded_block(
                config,
                pubkey_cache,
                state,
                &block.message,
                &mut verifier,
                slot_report,
            )?;

            state_root_policy.verify(state, &block.message)?;
        }
        (state, _) => {
            // This match arm will silently match any new phases.
            // Cause a compilation error if a new phase is added.
            const_assert_eq!(Phase::CARDINALITY, 10);

            bail!(PhaseError {
                block_phase: signed_block.phase(),
                block_root: block.hash_tree_root(),
                block_slot: block.slot(),
                state_phase: state.phase(),
                state_slot: state.slot(),
            });
        }
    }

    verifier.finish()
}

pub fn verify_base_signature_with_head_state<P: Preset>(
    config: &Config,
    pubkey_cache: &PubkeyCache,
    head_state: &BeaconState<P>,
    block: &SignedBeaconBlock<P>,
) -> Result<()> {
    if let (BeaconState::Izar(state), SignedBeaconBlock::Izar(block)) = (head_state, block) {
        return izar::verify_block_signature(config, state, block);
    }

    // PQ states no longer hold the BLS keys that signed earlier blocks.
    if head_state.is_post_izar() {
        return Ok(());
    }

    let phase = config.phase_at_slot::<P>(block.message().slot());
    let fork_version = config.version(phase);

    // Block signature
    let domain = misc::compute_domain(
        config,
        DOMAIN_BEACON_PROPOSER,
        Some(fork_version),
        Some(head_state.genesis_validators_root()),
    );

    let signing_root = misc::compute_signing_root(block.message(), domain);
    let pubkey_bytes = accessors::public_key(head_state, block.message().proposer_index())?;

    SingleVerifier.verify_singular(
        signing_root,
        block.signature(),
        pubkey_cache.get_or_insert(*pubkey_bytes)?,
        SignatureKind::Block,
    )
}

pub fn verify_signatures<P: Preset>(
    config: &Config,
    pubkey_cache: &PubkeyCache,
    state: &BeaconState<P>,
    block: &SignedBeaconBlock<P>,
    verifier: impl Verifier,
) -> Result<()> {
    match (state, block) {
        (BeaconState::Phase0(state), SignedBeaconBlock::Phase0(block)) => {
            phase0::verify_signatures(config, pubkey_cache, state, block, verifier)
        }
        (BeaconState::Altair(state), SignedBeaconBlock::Altair(block)) => {
            altair::verify_signatures(config, pubkey_cache, state, block, verifier)
        }
        (BeaconState::Bellatrix(state), SignedBeaconBlock::Bellatrix(block)) => {
            bellatrix::verify_signatures(config, pubkey_cache, state, block, verifier)
        }
        (BeaconState::Capella(state), SignedBeaconBlock::Capella(block)) => {
            capella::verify_signatures(config, pubkey_cache, state, block, verifier)
        }
        (BeaconState::Deneb(state), SignedBeaconBlock::Deneb(block)) => {
            deneb::verify_signatures(config, pubkey_cache, state, block, verifier)
        }
        (BeaconState::Electra(state), SignedBeaconBlock::Electra(block)) => {
            electra::verify_signatures(config, pubkey_cache, state, block, verifier)
        }
        (BeaconState::Fulu(state), SignedBeaconBlock::Fulu(block)) => {
            fulu::verify_signatures(config, pubkey_cache, state, block, verifier)
        }
        (BeaconState::Gloas(state), SignedBeaconBlock::Gloas(block)) => {
            gloas::verify_signatures(config, pubkey_cache, state, block, verifier)
        }
        (BeaconState::Heze(state), SignedBeaconBlock::Heze(block)) => {
            heze::verify_signatures(config, pubkey_cache, state, block, verifier)
        }
        (BeaconState::Izar(state), SignedBeaconBlock::Izar(block)) => {
            izar::verify_signatures(config, pubkey_cache, state, block, &verifier)
        }
        _ => {
            // This match arm will silently match any new phases.
            // Cause a compilation error if a new phase is added.
            const_assert_eq!(Phase::CARDINALITY, 10);

            bail!(PhaseError {
                block_phase: block.phase(),
                block_root: block.message().hash_tree_root(),
                block_slot: block.message().slot(),
                state_phase: state.phase(),
                state_slot: state.slot(),
            });
        }
    }
}

#[expect(clippy::too_many_lines)]
#[cfg_attr(feature = "tracing", tracing::instrument(level = "debug", skip_all))]
pub fn process_slots<P: Preset>(
    config: &Config,
    pubkey_cache: &PubkeyCache,
    state: &mut BeaconState<P>,
    slot: Slot,
) -> Result<()> {
    // This validation is not required to pass `consensus-spec-tests`.
    // `process_block_header` already prevents multiple blocks from being applied in the same slot
    // (see <https://github.com/ethereum/consensus-specs/releases/tag/v0.11.3>).
    // However, without this `process_slots` and `process_slots_internal` become idempotent.
    // As a result, transitions with preprocessed states succeed even with `ProcessSlots::Always`.
    ensure!(
        state.slot() < slot,
        Error::<P>::SlotNotLater {
            current: state.slot(),
            target: slot,
        },
    );

    #[cfg(feature = "metrics")]
    let _timer = METRICS
        .get()
        .map(|metrics| metrics.process_slot_times.start_timer());

    // If multiple phases have the same fork slots,
    // the state may need to be upgraded multiple times in the same slot.
    let final_phase = config.phase_at_slot::<P>(slot);

    while state.slot() < slot || state.phase() < final_phase {
        let mut made_progress = false;

        // The cloning below could be avoided using `replace_with`,
        // but the added complexity is probably not worth it.
        match state {
            BeaconState::Phase0(phase0_state) => {
                let altair_fork_slot = config.fork_slot::<P>(Phase::Altair);

                let last_slot_in_phase = Toption::Some(slot)
                    .min(altair_fork_slot)
                    .expect("result of min should always be Some because slot is always Some");

                if phase0_state.slot < last_slot_in_phase {
                    phase0::process_slots(config, phase0_state, last_slot_in_phase)?;

                    made_progress = true;
                }

                if Toption::Some(last_slot_in_phase) == altair_fork_slot {
                    *state = fork::upgrade_to_altair(
                        config,
                        pubkey_cache,
                        phase0_state.as_ref().clone(),
                    )?
                    .into();

                    made_progress = true;
                }
            }
            BeaconState::Altair(altair_state) => {
                let bellatrix_fork_slot = config.fork_slot::<P>(Phase::Bellatrix);

                let last_slot_in_phase = Toption::Some(slot)
                    .min(bellatrix_fork_slot)
                    .expect("result of min should always be Some because slot is always Some");

                if altair_state.slot < last_slot_in_phase {
                    altair::process_slots(config, pubkey_cache, altair_state, last_slot_in_phase)?;

                    made_progress = true;
                }

                if Toption::Some(last_slot_in_phase) == bellatrix_fork_slot {
                    *state =
                        fork::upgrade_to_bellatrix(config, altair_state.as_ref().clone()).into();

                    made_progress = true;
                }
            }
            BeaconState::Bellatrix(bellatrix_state) => {
                let capella_fork_slot = config.fork_slot::<P>(Phase::Capella);

                let last_slot_in_phase = Toption::Some(slot)
                    .min(capella_fork_slot)
                    .expect("result of min should always be Some because slot is always Some");

                if bellatrix_state.slot < last_slot_in_phase {
                    bellatrix::process_slots(
                        config,
                        pubkey_cache,
                        bellatrix_state,
                        last_slot_in_phase,
                    )?;

                    made_progress = true;
                }

                if Toption::Some(last_slot_in_phase) == capella_fork_slot {
                    *state =
                        fork::upgrade_to_capella(config, bellatrix_state.as_ref().clone()).into();

                    made_progress = true;
                }
            }
            BeaconState::Capella(capella_state) => {
                let deneb_fork_slot = config.fork_slot::<P>(Phase::Deneb);

                let last_slot_in_phase = Toption::Some(slot)
                    .min(deneb_fork_slot)
                    .expect("result of min should always be Some because slot is always Some");

                if capella_state.slot < last_slot_in_phase {
                    capella::process_slots(
                        config,
                        pubkey_cache,
                        capella_state,
                        last_slot_in_phase,
                    )?;

                    made_progress = true;
                }

                if Toption::Some(last_slot_in_phase) == deneb_fork_slot {
                    *state = fork::upgrade_to_deneb(config, capella_state.as_ref().clone()).into();

                    made_progress = true;
                }
            }
            BeaconState::Deneb(deneb_state) => {
                let electra_fork_slot = config.fork_slot::<P>(Phase::Electra);

                let last_slot_in_phase = Toption::Some(slot)
                    .min(electra_fork_slot)
                    .expect("result of min should always be Some because slot is always Some");

                if deneb_state.slot < last_slot_in_phase {
                    deneb::process_slots(config, pubkey_cache, deneb_state, last_slot_in_phase)?;

                    made_progress = true;
                }

                if Toption::Some(last_slot_in_phase) == electra_fork_slot {
                    *state = fork::upgrade_to_electra(config, deneb_state.as_ref().clone())?.into();

                    made_progress = true;
                }
            }
            BeaconState::Electra(electra_state) => {
                let fulu_fork_slot = config.fork_slot::<P>(Phase::Fulu);

                let last_slot_in_phase = Toption::Some(slot)
                    .min(fulu_fork_slot)
                    .expect("result of min should always be Some because slot is always Some");

                if electra_state.slot < last_slot_in_phase {
                    electra::process_slots(
                        config,
                        pubkey_cache,
                        electra_state,
                        last_slot_in_phase,
                    )?;

                    made_progress = true;
                }

                if Toption::Some(last_slot_in_phase) == fulu_fork_slot {
                    *state = fork::upgrade_to_fulu(config, electra_state.as_ref().clone())?.into();

                    made_progress = true;
                }
            }
            BeaconState::Fulu(fulu_state) => {
                let gloas_fork_slot = config.fork_slot::<P>(Phase::Gloas);

                let last_slot_in_phase = Toption::Some(slot)
                    .min(gloas_fork_slot)
                    .expect("result of min should always be Some because slot is always Some");

                if fulu_state.slot < last_slot_in_phase {
                    fulu::process_slots(config, pubkey_cache, fulu_state, last_slot_in_phase)?;

                    made_progress = true;
                }

                if Toption::Some(last_slot_in_phase) == gloas_fork_slot {
                    *state =
                        fork::upgrade_to_gloas(config, pubkey_cache, fulu_state.as_ref().clone())?
                            .into();

                    made_progress = true;
                }
            }
            BeaconState::Gloas(gloas_state) => {
                let heze_fork_slot = config.fork_slot::<P>(Phase::Heze);

                let last_slot_in_phase = Toption::Some(slot)
                    .min(heze_fork_slot)
                    .expect("result of min should always be Some because slot is always Some");

                if gloas_state.slot < last_slot_in_phase {
                    gloas::process_slots(config, pubkey_cache, gloas_state, last_slot_in_phase)?;

                    made_progress = true;
                }

                if Toption::Some(last_slot_in_phase) == heze_fork_slot {
                    *state = fork::upgrade_to_heze(config, gloas_state.as_ref().clone()).into();

                    made_progress = true;
                }
            }
            BeaconState::Heze(heze_state) => {
                let izar_fork_slot = config.fork_slot::<P>(Phase::Izar);

                let last_slot_in_phase = Toption::Some(slot)
                    .min(izar_fork_slot)
                    .expect("result of min should always be Some because slot is always Some");

                if heze_state.slot < last_slot_in_phase {
                    heze::process_slots(config, pubkey_cache, heze_state, last_slot_in_phase)?;

                    made_progress = true;
                }

                if Toption::Some(last_slot_in_phase) == izar_fork_slot {
                    *state = izar::upgrade_to_izar(config, heze_state)?.into();

                    made_progress = true;
                }
            }
            BeaconState::Izar(izar_state) => {
                // When adding a new phase, please make sure that last processed slot here
                // is not farther ahead than the last slot in the phase
                izar::process_slots(config, pubkey_cache, izar_state, slot)?;

                made_progress = true;
            }
        }

        assert!(made_progress);
    }

    Ok(())
}

// `process_justification_and_finalization` is used in the fork choice rule starting with
// `consensus-specs` version 1.3.0-rc.4.
pub fn process_justification_and_finalization(state: &mut BeaconState<impl Preset>) -> Result<()> {
    match state {
        BeaconState::Phase0(state) => {
            let (statistics, _, _) =
                phase0::statistics_and_summaries::<_, StatisticsForTransition>(state)?;
            phase0::process_justification_and_finalization(state, statistics)?;
        }
        BeaconState::Altair(state) => {
            let statistics = altair::statistics(state)?;
            altair::process_justification_and_finalization(state, statistics)?;
        }
        BeaconState::Bellatrix(state) => {
            let statistics = altair::statistics(state)?;
            altair::process_justification_and_finalization(state, statistics)?;
        }
        BeaconState::Capella(state) => {
            let statistics = altair::statistics(state)?;
            altair::process_justification_and_finalization(state, statistics)?;
        }
        BeaconState::Deneb(state) => {
            let statistics = altair::statistics(state)?;
            altair::process_justification_and_finalization(state, statistics)?;
        }
        BeaconState::Electra(state) => {
            let statistics = altair::statistics(state)?;
            altair::process_justification_and_finalization(state, statistics)?;
        }
        BeaconState::Fulu(state) => {
            let statistics = altair::statistics(state)?;
            altair::process_justification_and_finalization(state, statistics)?;
        }
        BeaconState::Gloas(state) => {
            let statistics = altair::statistics(state)?;
            altair::process_justification_and_finalization(state, statistics)?;
        }
        BeaconState::Heze(state) => {
            let statistics = altair::statistics(state)?;
            altair::process_justification_and_finalization(state, statistics)?;
        }
        BeaconState::Izar(state) => {
            let (statistics, _, _) = izar::statistics_and_summaries(state)?;
            izar::process_justification_and_finalization(state, statistics)?;
        }
    }

    Ok(())
}

pub fn process_epoch(
    config: &Config,
    pubkey_cache: &PubkeyCache,
    state: &mut BeaconState<impl Preset>,
) -> Result<()> {
    match state {
        BeaconState::Phase0(state) => phase0::process_epoch(config, state),
        BeaconState::Altair(state) => altair::process_epoch(config, pubkey_cache, state),
        BeaconState::Bellatrix(state) => bellatrix::process_epoch(config, pubkey_cache, state),
        BeaconState::Capella(state) => capella::process_epoch(config, pubkey_cache, state),
        BeaconState::Deneb(state) => deneb::process_epoch(config, pubkey_cache, state),
        BeaconState::Electra(state) => electra::process_epoch(config, pubkey_cache, state),
        BeaconState::Fulu(state) => fulu::process_epoch(config, pubkey_cache, state),
        BeaconState::Gloas(state) => gloas::process_epoch(config, pubkey_cache, state),
        BeaconState::Heze(state) => heze::process_epoch(config, pubkey_cache, state),
        BeaconState::Izar(state) => izar::process_epoch(config, pubkey_cache, state),
    }
}

pub fn epoch_report(
    config: &Config,
    pubkey_cache: &PubkeyCache,
    state: &mut BeaconState<impl Preset>,
) -> Result<EpochReport> {
    process_slots_for_epoch_report(config, pubkey_cache, state)?;

    let report = match state {
        BeaconState::Phase0(state) => phase0::epoch_report(config, state)?.into(),
        BeaconState::Altair(state) => altair::epoch_report(config, pubkey_cache, state)?.into(),
        BeaconState::Bellatrix(state) => {
            bellatrix::epoch_report(config, pubkey_cache, state)?.into()
        }
        BeaconState::Capella(state) => capella::epoch_report(config, pubkey_cache, state)?.into(),
        BeaconState::Deneb(state) => deneb::epoch_report(config, pubkey_cache, state)?.into(),
        BeaconState::Electra(state) => electra::epoch_report(config, pubkey_cache, state)?.into(),
        BeaconState::Fulu(state) => electra::epoch_report(config, pubkey_cache, state)?.into(),
        BeaconState::Gloas(state) => electra::epoch_report(config, pubkey_cache, state)?.into(),
        BeaconState::Heze(state) => electra::epoch_report(config, pubkey_cache, state)?.into(),
        BeaconState::Izar(state) => izar::epoch_report(config, state)?.into(),
    };

    post_process_slots_for_epoch_report(config, pubkey_cache, state)?;

    Ok(report)
}

fn process_slots_for_epoch_report<P: Preset>(
    config: &Config,
    pubkey_cache: &PubkeyCache,
    state: &mut BeaconState<P>,
) -> Result<()> {
    let next_epoch = accessors::get_next_epoch(state)?;
    let last_slot = misc::compute_start_slot_at_epoch::<P>(next_epoch).try_sub(1)?;

    if state.slot() < last_slot {
        process_slots(config, pubkey_cache, state, last_slot)?;
    }

    unphased::process_slot(state);

    assert!(misc::is_epoch_start::<P>(state.slot().try_add(1)?));

    Ok(())
}

fn post_process_slots_for_epoch_report<P: Preset>(
    config: &Config,
    pubkey_cache: &PubkeyCache,
    state: &mut BeaconState<P>,
) -> Result<()> {
    let post_slot = state.slot().try_add(1)?;

    // If multiple phases have the same fork slots,
    // the state may need to be upgraded multiple times in the same slot.
    let final_phase = config.phase_at_slot::<P>(post_slot);

    *state.slot_mut() = post_slot;

    while state.phase() < final_phase {
        // The cloning below could be avoided using `replace_with`,
        // but the added complexity is probably not worth it.
        match state {
            BeaconState::Phase0(phase0_state) => {
                let altair_fork_slot = config.fork_slot::<P>(Phase::Altair);

                if Toption::Some(post_slot) == altair_fork_slot {
                    *state = fork::upgrade_to_altair(
                        config,
                        pubkey_cache,
                        phase0_state.as_ref().clone(),
                    )?
                    .into();
                }
            }
            BeaconState::Altair(altair_state) => {
                let bellatrix_fork_slot = config.fork_slot::<P>(Phase::Bellatrix);

                if Toption::Some(post_slot) == bellatrix_fork_slot {
                    *state =
                        fork::upgrade_to_bellatrix(config, altair_state.as_ref().clone()).into();
                }
            }
            BeaconState::Bellatrix(bellatrix_state) => {
                let capella_fork_slot = config.fork_slot::<P>(Phase::Capella);

                if Toption::Some(post_slot) == capella_fork_slot {
                    *state =
                        fork::upgrade_to_capella(config, bellatrix_state.as_ref().clone()).into();
                }
            }
            BeaconState::Capella(capella_state) => {
                let deneb_fork_slot = config.fork_slot::<P>(Phase::Deneb);

                if Toption::Some(post_slot) == deneb_fork_slot {
                    *state = fork::upgrade_to_deneb(config, capella_state.as_ref().clone()).into();
                }
            }
            BeaconState::Deneb(deneb_state) => {
                let electra_fork_slot = config.fork_slot::<P>(Phase::Electra);

                if Toption::Some(post_slot) == electra_fork_slot {
                    *state = fork::upgrade_to_electra(config, deneb_state.as_ref().clone())?.into();
                }
            }
            BeaconState::Electra(electra_state) => {
                let fulu_fork_slot = config.fork_slot::<P>(Phase::Fulu);

                if Toption::Some(post_slot) == fulu_fork_slot {
                    *state = fork::upgrade_to_fulu(config, electra_state.as_ref().clone())?.into();
                }
            }
            BeaconState::Fulu(fulu_state) => {
                let gloas_fork_slot = config.fork_slot::<P>(Phase::Gloas);

                if Toption::Some(post_slot) == gloas_fork_slot {
                    *state =
                        fork::upgrade_to_gloas(config, pubkey_cache, fulu_state.as_ref().clone())?
                            .into();
                }
            }
            BeaconState::Gloas(gloas_state) => {
                let heze_fork_slot = config.fork_slot::<P>(Phase::Heze);

                if Toption::Some(post_slot) == heze_fork_slot {
                    *state = fork::upgrade_to_heze(config, gloas_state.as_ref().clone()).into();
                }
            }
            BeaconState::Heze(heze_state) => {
                let izar_fork_slot = config.fork_slot::<P>(Phase::Izar);

                if Toption::Some(post_slot) == izar_fork_slot {
                    *state = izar::upgrade_to_izar(config, heze_state)?.into();
                }
            }
            BeaconState::Izar(_) => {}
        }
    }

    Ok(())
}

pub fn process_untrusted_block<P: Preset>(
    config: &Config,
    pubkey_cache: &PubkeyCache,
    state: &mut BeaconState<P>,
    block: &BeaconBlock<P>,
    slot_report: impl SlotReport,
    skip_randao_verification: bool,
) -> Result<()> {
    let verifier = if skip_randao_verification {
        MultiVerifier::new([VerifierOption::SkipRandaoVerification])
    } else {
        MultiVerifier::default()
    };

    process_block(config, pubkey_cache, state, block, verifier, slot_report)
}

pub fn process_trusted_block<P: Preset>(
    config: &Config,
    pubkey_cache: &PubkeyCache,
    state: &mut BeaconState<P>,
    block: &BeaconBlock<P>,
    slot_report: impl SlotReport,
) -> Result<()> {
    process_block(
        config,
        pubkey_cache,
        state,
        block,
        NullVerifier,
        slot_report,
    )
}

#[expect(
    clippy::needless_pass_by_ref_mut,
    reason = "False positive: beacon state is used mutably"
)]
fn process_block<P: Preset>(
    config: &Config,
    pubkey_cache: &PubkeyCache,
    state: &mut BeaconState<P>,
    block: &BeaconBlock<P>,
    verifier: impl Verifier,
    slot_report: impl SlotReport,
) -> Result<()> {
    match (state, block) {
        (BeaconState::Phase0(state), BeaconBlock::Phase0(block)) => {
            phase0::process_block(config, pubkey_cache, state, block, verifier, slot_report)
        }
        (BeaconState::Altair(state), BeaconBlock::Altair(block)) => {
            altair::process_block(config, pubkey_cache, state, block, verifier, slot_report)
        }
        (BeaconState::Bellatrix(state), BeaconBlock::Bellatrix(block)) => {
            bellatrix::process_block(config, pubkey_cache, state, block, verifier, slot_report)
        }
        (BeaconState::Capella(state), BeaconBlock::Capella(block)) => {
            capella::process_block(config, pubkey_cache, state, block, verifier, slot_report)
        }
        (BeaconState::Deneb(state), BeaconBlock::Deneb(block)) => {
            deneb::process_block(config, pubkey_cache, state, block, verifier, slot_report)
        }
        (BeaconState::Electra(state), BeaconBlock::Electra(block)) => {
            electra::process_block(config, pubkey_cache, state, block, verifier, slot_report)
        }
        (BeaconState::Fulu(state), BeaconBlock::Fulu(block)) => {
            fulu::process_block(config, pubkey_cache, state, block, verifier, slot_report)
        }
        (BeaconState::Gloas(state), BeaconBlock::Gloas(block)) => {
            gloas::process_block(config, pubkey_cache, state, block, verifier, slot_report)
        }
        (BeaconState::Heze(state), BeaconBlock::Heze(block)) => {
            heze::process_block(config, pubkey_cache, state, block, verifier, slot_report)
        }
        (BeaconState::Izar(state), BeaconBlock::Izar(block)) => {
            izar::process_block(config, pubkey_cache, state, block, &verifier, slot_report)
        }
        (state, _) => {
            // This match arm will silently match any new phases.
            // Cause a compilation error if a new phase is added.
            const_assert_eq!(Phase::CARDINALITY, 10);

            bail!(PhaseError {
                block_phase: block.phase(),
                block_root: block.hash_tree_root(),
                block_slot: block.slot(),
                state_phase: state.phase(),
                state_slot: state.slot(),
            });
        }
    }
}

pub fn process_block_for_gossip<P: Preset>(
    config: &Config,
    pubkey_cache: &PubkeyCache,
    state: &BeaconState<P>,
    block: &SignedBeaconBlock<P>,
) -> Result<()> {
    match (state, block) {
        (BeaconState::Phase0(state), SignedBeaconBlock::Phase0(block)) => {
            phase0::process_block_for_gossip(config, pubkey_cache, state, block)
        }
        (BeaconState::Altair(state), SignedBeaconBlock::Altair(block)) => {
            altair::process_block_for_gossip(config, pubkey_cache, state, block)
        }
        (BeaconState::Bellatrix(state), SignedBeaconBlock::Bellatrix(block)) => {
            bellatrix::process_block_for_gossip(config, pubkey_cache, state, block)
        }
        (BeaconState::Capella(state), SignedBeaconBlock::Capella(block)) => {
            capella::process_block_for_gossip(config, pubkey_cache, state, block)
        }
        (BeaconState::Deneb(state), SignedBeaconBlock::Deneb(block)) => {
            deneb::process_block_for_gossip(config, pubkey_cache, state, block)
        }
        (BeaconState::Electra(state), SignedBeaconBlock::Electra(block)) => {
            electra::process_block_for_gossip(config, pubkey_cache, state, block)
        }
        (BeaconState::Fulu(state), SignedBeaconBlock::Fulu(block)) => {
            fulu::process_block_for_gossip(config, pubkey_cache, state, block)
        }
        (BeaconState::Gloas(state), SignedBeaconBlock::Gloas(block)) => {
            gloas::process_block_for_gossip(config, pubkey_cache, state, block)
        }
        (BeaconState::Heze(state), SignedBeaconBlock::Heze(block)) => {
            heze::process_block_for_gossip(config, pubkey_cache, state, block)
        }
        (BeaconState::Izar(state), SignedBeaconBlock::Izar(block)) => {
            izar::process_block_for_gossip(config, pubkey_cache, state, block)
        }
        (state, _) => {
            // This match arm will silently match any new phases.
            // Cause a compilation error if a new phase is added.
            const_assert_eq!(Phase::CARDINALITY, 10);

            bail!(PhaseError {
                block_phase: block.phase(),
                block_root: block.message().hash_tree_root(),
                block_slot: block.message().slot(),
                state_phase: state.phase(),
                state_slot: state.slot(),
            });
        }
    }
}

pub fn process_untrusted_blinded_block<P: Preset>(
    config: &Config,
    pubkey_cache: &PubkeyCache,
    state: &mut BeaconState<P>,
    block: &BlindedBeaconBlock<P>,
    slot_report: impl SlotReport,
    skip_randao_verification: bool,
) -> Result<()> {
    let verifier = if skip_randao_verification {
        MultiVerifier::new([VerifierOption::SkipRandaoVerification])
    } else {
        MultiVerifier::default()
    };

    process_blinded_block(config, pubkey_cache, state, block, verifier, slot_report)
}

pub fn process_trusted_blinded_block<P: Preset>(
    config: &Config,
    pubkey_cache: &PubkeyCache,
    state: &mut BeaconState<P>,
    block: &BlindedBeaconBlock<P>,
    slot_report: impl SlotReport,
) -> Result<()> {
    process_blinded_block(
        config,
        pubkey_cache,
        state,
        block,
        NullVerifier,
        slot_report,
    )
}

#[expect(
    clippy::needless_pass_by_ref_mut,
    reason = "False positive: beacon state is used mutably"
)]
fn process_blinded_block<P: Preset>(
    config: &Config,
    pubkey_cache: &PubkeyCache,
    state: &mut BeaconState<P>,
    block: &BlindedBeaconBlock<P>,
    verifier: impl Verifier,
    slot_report: impl SlotReport,
) -> Result<()> {
    match (state, block) {
        (BeaconState::Bellatrix(state), BlindedBeaconBlock::Bellatrix(block)) => {
            bellatrix::custom_process_blinded_block(
                config,
                pubkey_cache,
                state,
                block,
                verifier,
                slot_report,
            )
        }
        (BeaconState::Capella(state), BlindedBeaconBlock::Capella(block)) => {
            capella::custom_process_blinded_block(
                config,
                pubkey_cache,
                state,
                block,
                verifier,
                slot_report,
            )
        }
        (BeaconState::Deneb(state), BlindedBeaconBlock::Deneb(block)) => {
            deneb::custom_process_blinded_block(
                config,
                pubkey_cache,
                state,
                block,
                verifier,
                slot_report,
            )
        }
        (BeaconState::Electra(state), BlindedBeaconBlock::Electra(block)) => {
            electra::custom_process_blinded_block(
                config,
                pubkey_cache,
                state,
                block,
                verifier,
                slot_report,
            )
        }
        (BeaconState::Fulu(state), BlindedBeaconBlock::Fulu(block)) => {
            fulu::custom_process_blinded_block(
                config,
                pubkey_cache,
                state,
                block,
                verifier,
                slot_report,
            )
        }
        (state, _) => {
            // This match arm will silently match any new phases.
            // Cause a compilation error if a new phase is added.
            const_assert_eq!(Phase::CARDINALITY, 10);

            bail!(PhaseError {
                block_phase: block.phase(),
                block_root: block.hash_tree_root(),
                block_slot: block.slot(),
                state_phase: state.phase(),
                state_slot: state.slot(),
            });
        }
    }
}

pub fn process_deposit_data<P: Preset>(
    config: &Config,
    pubkey_cache: &PubkeyCache,
    state: &mut BeaconState<P>,
    deposit_data: DepositData,
) -> Result<Option<ValidatorIndex>> {
    match state {
        BeaconState::Phase0(state) => {
            phase0::process_deposit_data(config, pubkey_cache, state, deposit_data)
        }
        BeaconState::Altair(state) => {
            altair::process_deposit_data(config, pubkey_cache, state, deposit_data)
        }
        BeaconState::Bellatrix(state) => {
            // The use of `altair::process_deposit_data` is intentional.
            // Bellatrix does not modify `process_deposit_data`.
            altair::process_deposit_data(config, pubkey_cache, state, deposit_data)
        }
        BeaconState::Capella(state) => {
            // The use of `altair::process_deposit_data` is intentional.
            // Capella does not modify `process_deposit_data`.
            altair::process_deposit_data(config, pubkey_cache, state, deposit_data)
        }
        BeaconState::Deneb(state) => {
            // The use of `altair::process_deposit_data` is intentional.
            // Deneb does not modify `process_deposit_data`.
            altair::process_deposit_data(config, pubkey_cache, state, deposit_data)
        }
        BeaconState::Electra(state) => {
            electra::process_deposit_data(config, pubkey_cache, state, deposit_data)
        }
        BeaconState::Fulu(state) => {
            electra::process_deposit_data(config, pubkey_cache, state, deposit_data)
        }
        BeaconState::Gloas(state) => {
            electra::process_deposit_data(config, pubkey_cache, state, deposit_data)
        }
        BeaconState::Heze(state) => {
            electra::process_deposit_data(config, pubkey_cache, state, deposit_data)
        }
        // PQ deposits carry no BLS signature and arrive as execution requests.
        BeaconState::Izar(_) => bail!(Error::<P>::IzarDepositDataUnsupported),
    }
}

pub fn statistics<P: Preset>(state: &BeaconState<P>) -> Result<Statistics> {
    let statistics = match state {
        BeaconState::Phase0(state) => {
            let (statistics, _, _) =
                phase0::statistics_and_summaries::<P, StatisticsForReport>(state)?;
            statistics.into()
        }
        BeaconState::Altair(state) => altair::statistics(state)?.into(),
        BeaconState::Bellatrix(state) => altair::statistics(state)?.into(),
        BeaconState::Capella(state) => altair::statistics(state)?.into(),
        BeaconState::Deneb(state) => altair::statistics(state)?.into(),
        BeaconState::Electra(state) => altair::statistics(state)?.into(),
        BeaconState::Fulu(state) => altair::statistics(state)?.into(),
        BeaconState::Gloas(state) => altair::statistics(state)?.into(),
        BeaconState::Heze(state) => altair::statistics(state)?.into(),
        BeaconState::Izar(state) => izar::statistics_and_summaries(state)?.0.altair.into(),
    };

    Ok(statistics)
}

// Slots would provide more information, but they're not the direct cause of this error.
// The purpose of this error is to reveal bugs, so phases are more appropriate.
#[derive(Debug, Error)]
#[error(
    "state and block phases do not match (state: {state_phase} at slot: {state_slot}, \
    block: {block_root:?}, {block_phase} at slot: {block_slot})"
)]
pub struct PhaseError {
    block_phase: Phase,
    block_root: H256,
    block_slot: Slot,
    state_phase: Phase,
    state_slot: Slot,
}

#[derive(Debug, Error)]
#[error(
    "state and payload envelope phases do not match (state: {state_phase} at slot: {state_slot}, \
    payload envelope for block: {block_root:?}, {envelope_phase} at slot: {envelope_slot})"
)]
pub struct PayloadEnvelopePhaseError {
    block_root: H256,
    envelope_phase: Phase,
    envelope_slot: Slot,
    state_phase: Phase,
    state_slot: Slot,
}

#[cfg(test)]
mod spec_tests {
    use arithmetic::UsizeExt as _;
    use duplicate::duplicate_item;
    use spec_test_utils::{BlsSetting, Case};
    use ssz::Hc;
    use test_generator::test_resources;
    use types::{
        izar::{
            beacon_state::BeaconState as IzarBeaconState,
            containers::SignedBeaconBlock as IzarSignedBeaconBlock,
        },
        preset::{Mainnet, Minimal},
    };

    use super::*;

    // Only the transition tests honor `bls_setting`. No other test here customizes it.
    #[duplicate_item(
        glob                                                              function_name             preset    phase;
        ["consensus-spec-tests/tests/mainnet/phase0/sanity/slots/*/*"]    [phase0_mainnet_slots]    [Mainnet] [Phase0];
        ["consensus-spec-tests/tests/minimal/phase0/sanity/slots/*/*"]    [phase0_minimal_slots]    [Minimal] [Phase0];
        ["consensus-spec-tests/tests/mainnet/altair/sanity/slots/*/*"]    [altair_mainnet_slots]    [Mainnet] [Altair];
        ["consensus-spec-tests/tests/minimal/altair/sanity/slots/*/*"]    [altair_minimal_slots]    [Minimal] [Altair];
        ["consensus-spec-tests/tests/mainnet/bellatrix/sanity/slots/*/*"] [bellatrix_mainnet_slots] [Mainnet] [Bellatrix];
        ["consensus-spec-tests/tests/minimal/bellatrix/sanity/slots/*/*"] [bellatrix_minimal_slots] [Minimal] [Bellatrix];
        ["consensus-spec-tests/tests/mainnet/capella/sanity/slots/*/*"]   [capella_mainnet_slots]   [Mainnet] [Capella];
        ["consensus-spec-tests/tests/minimal/capella/sanity/slots/*/*"]   [capella_minimal_slots]   [Minimal] [Capella];
        ["consensus-spec-tests/tests/mainnet/deneb/sanity/slots/*/*"]     [deneb_mainnet_slots]     [Mainnet] [Deneb];
        ["consensus-spec-tests/tests/minimal/deneb/sanity/slots/*/*"]     [deneb_minimal_slots]     [Minimal] [Deneb];
        ["consensus-spec-tests/tests/mainnet/electra/sanity/slots/*/*"]   [electra_mainnet_slots]   [Mainnet] [Electra];
        ["consensus-spec-tests/tests/minimal/electra/sanity/slots/*/*"]   [electra_minimal_slots]   [Minimal] [Electra];
        ["consensus-spec-tests/tests/mainnet/fulu/sanity/slots/*/*"]      [fulu_mainnet_slots]      [Mainnet] [Fulu];
        ["consensus-spec-tests/tests/minimal/fulu/sanity/slots/*/*"]      [fulu_minimal_slots]      [Minimal] [Fulu];
        ["consensus-spec-tests/tests/mainnet/gloas/sanity/slots/*/*"]     [gloas_mainnet_slots]     [Mainnet] [Gloas];
        ["consensus-spec-tests/tests/mainnet/heze/sanity/slots/*/*"]     [heze_mainnet_slots]     [Mainnet] [Heze];
        ["consensus-spec-tests/tests/minimal/gloas/sanity/slots/*/*"]     [gloas_minimal_slots]     [Minimal] [Gloas];
        ["consensus-spec-tests/tests/minimal/heze/sanity/slots/*/*"]     [heze_minimal_slots]     [Minimal] [Heze];
    )]
    #[test_resources(glob)]
    fn function_name(case: Case) {
        let config = preset::default_config().start_and_stay_in(Phase::phase);
        run_slots_case::<preset>(&config, case).expect("slot processing should succeed")
    }

    #[duplicate_item(
        glob                                                          function_name       preset;
        ["consensus-spec-tests/tests/mainnet/izar/sanity/slots/*/*"]  [pq_mainnet_slots]  [Mainnet];
        ["consensus-spec-tests/tests/minimal/izar/sanity/slots/*/*"]  [pq_minimal_slots]  [Minimal];
    )]
    #[test_resources(glob)]
    fn function_name(case: Case) {
        let config = izar::spec_tests::config::<preset>(case);
        run_slots_case::<preset>(&config, case).expect("slot processing should succeed")
    }

    #[duplicate_item(
        glob                                                               function_name                preset    phase;
        ["consensus-spec-tests/tests/mainnet/phase0/finality/*/*/*"]       [phase0_mainnet_finality]    [Mainnet] [Phase0];
        ["consensus-spec-tests/tests/mainnet/phase0/random/*/*/*"]         [phase0_mainnet_random]      [Mainnet] [Phase0];
        ["consensus-spec-tests/tests/mainnet/phase0/sanity/blocks/*/*"]    [phase0_mainnet_sanity]      [Mainnet] [Phase0];
        ["consensus-spec-tests/tests/minimal/phase0/finality/*/*/*"]       [phase0_minimal_finality]    [Minimal] [Phase0];
        ["consensus-spec-tests/tests/minimal/phase0/random/*/*/*"]         [phase0_minimal_random]      [Minimal] [Phase0];
        ["consensus-spec-tests/tests/minimal/phase0/sanity/blocks/*/*"]    [phase0_minimal_sanity]      [Minimal] [Phase0];
        ["consensus-spec-tests/tests/mainnet/altair/finality/*/*/*"]       [altair_mainnet_finality]    [Mainnet] [Altair];
        ["consensus-spec-tests/tests/mainnet/altair/random/*/*/*"]         [altair_mainnet_random]      [Mainnet] [Altair];
        ["consensus-spec-tests/tests/mainnet/altair/sanity/blocks/*/*"]    [altair_mainnet_sanity]      [Mainnet] [Altair];
        ["consensus-spec-tests/tests/minimal/altair/finality/*/*/*"]       [altair_minimal_finality]    [Minimal] [Altair];
        ["consensus-spec-tests/tests/minimal/altair/random/*/*/*"]         [altair_minimal_random]      [Minimal] [Altair];
        ["consensus-spec-tests/tests/minimal/altair/sanity/blocks/*/*"]    [altair_minimal_sanity]      [Minimal] [Altair];
        ["consensus-spec-tests/tests/mainnet/bellatrix/finality/*/*/*"]    [bellatrix_mainnet_finality] [Mainnet] [Bellatrix];
        ["consensus-spec-tests/tests/mainnet/bellatrix/random/*/*/*"]      [bellatrix_mainnet_random]   [Mainnet] [Bellatrix];
        ["consensus-spec-tests/tests/mainnet/bellatrix/sanity/blocks/*/*"] [bellatrix_mainnet_sanity]   [Mainnet] [Bellatrix];
        ["consensus-spec-tests/tests/minimal/bellatrix/finality/*/*/*"]    [bellatrix_minimal_finality] [Minimal] [Bellatrix];
        ["consensus-spec-tests/tests/minimal/bellatrix/random/*/*/*"]      [bellatrix_minimal_random]   [Minimal] [Bellatrix];
        ["consensus-spec-tests/tests/minimal/bellatrix/sanity/blocks/*/*"] [bellatrix_minimal_sanity]   [Minimal] [Bellatrix];
        ["consensus-spec-tests/tests/mainnet/capella/finality/*/*/*"]      [capella_mainnet_finality]   [Mainnet] [Capella];
        ["consensus-spec-tests/tests/mainnet/capella/random/*/*/*"]        [capella_mainnet_random]     [Mainnet] [Capella];
        ["consensus-spec-tests/tests/mainnet/capella/sanity/blocks/*/*"]   [capella_mainnet_sanity]     [Mainnet] [Capella];
        ["consensus-spec-tests/tests/minimal/capella/finality/*/*/*"]      [capella_minimal_finality]   [Minimal] [Capella];
        ["consensus-spec-tests/tests/minimal/capella/random/*/*/*"]        [capella_minimal_random]     [Minimal] [Capella];
        ["consensus-spec-tests/tests/minimal/capella/sanity/blocks/*/*"]   [capella_minimal_sanity]     [Minimal] [Capella];
        ["consensus-spec-tests/tests/mainnet/deneb/finality/*/*/*"]        [deneb_mainnet_finality]     [Mainnet] [Deneb];
        ["consensus-spec-tests/tests/mainnet/deneb/random/*/*/*"]          [deneb_mainnet_random]       [Mainnet] [Deneb];
        ["consensus-spec-tests/tests/mainnet/deneb/sanity/blocks/*/*"]     [deneb_mainnet_sanity]       [Mainnet] [Deneb];
        ["consensus-spec-tests/tests/minimal/deneb/finality/*/*/*"]        [deneb_minimal_finality]     [Minimal] [Deneb];
        ["consensus-spec-tests/tests/minimal/deneb/random/*/*/*"]          [deneb_minimal_random]       [Minimal] [Deneb];
        ["consensus-spec-tests/tests/minimal/deneb/sanity/blocks/*/*"]     [deneb_minimal_sanity]       [Minimal] [Deneb];
        ["consensus-spec-tests/tests/mainnet/electra/finality/*/*/*"]      [electra_mainnet_finality]   [Mainnet] [Electra];
        ["consensus-spec-tests/tests/mainnet/electra/random/*/*/*"]        [electra_mainnet_random]     [Mainnet] [Electra];
        ["consensus-spec-tests/tests/mainnet/electra/sanity/blocks/*/*"]   [electra_mainnet_sanity]     [Mainnet] [Electra];
        ["consensus-spec-tests/tests/minimal/electra/finality/*/*/*"]      [electra_minimal_finality]   [Minimal] [Electra];
        ["consensus-spec-tests/tests/minimal/electra/random/*/*/*"]        [electra_minimal_random]     [Minimal] [Electra];
        ["consensus-spec-tests/tests/minimal/electra/sanity/blocks/*/*"]   [electra_minimal_sanity]     [Minimal] [Electra];
        ["consensus-spec-tests/tests/mainnet/fulu/finality/*/*/*"]         [fulu_mainnet_finality]      [Mainnet] [Fulu];
        ["consensus-spec-tests/tests/mainnet/fulu/random/*/*/*"]           [fulu_mainnet_random]        [Mainnet] [Fulu];
        ["consensus-spec-tests/tests/mainnet/fulu/sanity/blocks/*/*"]      [fulu_mainnet_sanity]        [Mainnet] [Fulu];
        ["consensus-spec-tests/tests/minimal/fulu/finality/*/*/*"]         [fulu_minimal_finality]      [Minimal] [Fulu];
        ["consensus-spec-tests/tests/minimal/fulu/random/*/*/*"]           [fulu_minimal_random]        [Minimal] [Fulu];
        ["consensus-spec-tests/tests/minimal/fulu/sanity/blocks/*/*"]      [fulu_minimal_sanity]        [Minimal] [Fulu];
        ["consensus-spec-tests/tests/mainnet/gloas/finality/*/*/*"]        [gloas_mainnet_finality]     [Mainnet] [Gloas];
        ["consensus-spec-tests/tests/mainnet/heze/finality/*/*/*"]        [heze_mainnet_finality]     [Mainnet] [Heze];
        ["consensus-spec-tests/tests/mainnet/gloas/random/*/*/*"]          [gloas_mainnet_random]       [Mainnet] [Gloas];
        ["consensus-spec-tests/tests/mainnet/heze/random/*/*/*"]          [heze_mainnet_random]       [Mainnet] [Heze];
        ["consensus-spec-tests/tests/mainnet/gloas/sanity/blocks/*/*"]     [gloas_mainnet_sanity]       [Mainnet] [Gloas];
        ["consensus-spec-tests/tests/mainnet/heze/sanity/blocks/*/*"]     [heze_mainnet_sanity]       [Mainnet] [Heze];
        ["consensus-spec-tests/tests/minimal/gloas/finality/*/*/*"]        [gloas_minimal_finality]     [Minimal] [Gloas];
        ["consensus-spec-tests/tests/minimal/heze/finality/*/*/*"]        [heze_minimal_finality]     [Minimal] [Heze];
        ["consensus-spec-tests/tests/minimal/gloas/random/*/*/*"]          [gloas_minimal_random]       [Minimal] [Gloas];
        ["consensus-spec-tests/tests/minimal/heze/random/*/*/*"]          [heze_minimal_random]       [Minimal] [Heze];
        ["consensus-spec-tests/tests/minimal/gloas/sanity/blocks/*/*"]     [gloas_minimal_sanity]       [Minimal] [Gloas];
        ["consensus-spec-tests/tests/minimal/heze/sanity/blocks/*/*"]     [heze_minimal_sanity]       [Minimal] [Heze];
    )]
    #[test_resources(glob)]
    fn function_name(case: Case) {
        let config = preset::default_config().start_and_stay_in(Phase::phase);
        run_blocks_case::<preset>(&config, case);
    }

    #[duplicate_item(
        glob                                                              function_name                  preset;
        ["consensus-spec-tests/tests/mainnet/altair/transition/*/*/*"]    [altair_mainnet_transition]    [Mainnet];
        ["consensus-spec-tests/tests/minimal/altair/transition/*/*/*"]    [altair_minimal_transition]    [Minimal];
        ["consensus-spec-tests/tests/mainnet/bellatrix/transition/*/*/*"] [bellatrix_mainnet_transition] [Mainnet];
        ["consensus-spec-tests/tests/minimal/bellatrix/transition/*/*/*"] [bellatrix_minimal_transition] [Minimal];
        ["consensus-spec-tests/tests/mainnet/capella/transition/*/*/*"]   [capella_mainnet_transition]   [Mainnet];
        ["consensus-spec-tests/tests/minimal/capella/transition/*/*/*"]   [capella_minimal_transition]   [Minimal];
        ["consensus-spec-tests/tests/mainnet/deneb/transition/*/*/*"]     [deneb_mainnet_transition]     [Mainnet];
        ["consensus-spec-tests/tests/minimal/deneb/transition/*/*/*"]     [deneb_minimal_transition]     [Minimal];
        ["consensus-spec-tests/tests/mainnet/electra/transition/*/*/*"]   [electra_mainnet_transition]   [Mainnet];
        ["consensus-spec-tests/tests/minimal/electra/transition/*/*/*"]   [electra_minimal_transition]   [Minimal];
        ["consensus-spec-tests/tests/mainnet/fulu/transition/*/*/*"]      [fulu_mainnet_transition]      [Mainnet];
        ["consensus-spec-tests/tests/minimal/fulu/transition/*/*/*"]      [fulu_minimal_transition]      [Minimal];
        ["consensus-spec-tests/tests/mainnet/gloas/transition/*/*/*"]     [gloas_mainnet_transition]      [Mainnet];
        ["consensus-spec-tests/tests/mainnet/heze/transition/*/*/*"]     [heze_mainnet_transition]      [Mainnet];
        ["consensus-spec-tests/tests/minimal/gloas/transition/*/*/*"]     [gloas_minimal_transition]      [Minimal];
        ["consensus-spec-tests/tests/minimal/heze/transition/*/*/*"]     [heze_minimal_transition]      [Minimal];
        ["consensus-spec-tests/tests/mainnet/izar/transition/*/*/*"]     [izar_mainnet_transition]      [Mainnet];
        ["consensus-spec-tests/tests/minimal/izar/transition/*/*/*"]     [izar_minimal_transition]      [Minimal];
    )]
    #[test_resources(glob)]
    fn function_name(case: Case) {
        run_transition_case::<preset>(case)
    }

    // Block signatures in the PQ vectors are not real, so only VRF proofs are verified.
    #[duplicate_item(
        glob                                                          function_name         preset;
        ["consensus-spec-tests/tests/mainnet/izar/finality/*/*/*"]      [pq_mainnet_finality] [Mainnet];
        ["consensus-spec-tests/tests/mainnet/izar/random/*/*/*"]        [pq_mainnet_random]   [Mainnet];
        ["consensus-spec-tests/tests/mainnet/izar/sanity/blocks/*/*"]   [pq_mainnet_sanity]   [Mainnet];
        ["consensus-spec-tests/tests/minimal/izar/finality/*/*/*"]      [pq_minimal_finality] [Minimal];
        ["consensus-spec-tests/tests/minimal/izar/random/*/*/*"]        [pq_minimal_random]   [Minimal];
        ["consensus-spec-tests/tests/minimal/izar/sanity/blocks/*/*"]   [pq_minimal_sanity]   [Minimal];
    )]
    #[test_resources(glob)]
    fn function_name(case: Case) {
        run_pq_blocks_case::<preset>(case);
    }

    fn run_pq_blocks_case<P: Preset>(case: Case) {
        let config = izar::spec_tests::config::<P>(case);
        let pubkey_cache = PubkeyCache::default();
        // Some cases put the fork after genesis but start from a PQ state.
        let pre = BeaconState::from(case.ssz_default::<Hc<IzarBeaconState<P>>>("pre"));
        let blocks_count = case.meta().blocks_count;
        let blocks = case
            .numbered_default::<IzarSignedBeaconBlock<P>>("blocks", 0..blocks_count)
            .map(SignedBeaconBlock::Izar);
        let post = case
            .try_ssz_default::<Hc<IzarBeaconState<P>>>("post")
            .map(BeaconState::from);

        let run = || -> Result<_> {
            let mut state = pre.clone();

            for block in blocks {
                custom_state_transition(
                    &config,
                    &pubkey_cache,
                    &mut state,
                    &block,
                    ProcessSlots::Always,
                    StateRootPolicy::Verify,
                    NullExecutionEngine,
                    NullVerifier,
                    NullSlotReport,
                )?;
            }

            Ok(state)
        };

        if let Some(expected_post) = post {
            assert_eq!(
                run().expect("state transition should succeed"),
                expected_post,
            );
        } else {
            run().expect_err("state transition should fail");
        }
    }

    fn run_slots_case<P: Preset>(config: &Config, case: Case) -> Result<()> {
        let pubkey_cache = PubkeyCache::default();
        let mut state = case.ssz::<_, BeaconState<P>>(config, "pre");
        let expected_post = case.ssz(config, "post");
        let slots = case.yaml::<u64>("slots");
        let last_slot = state.slot().try_add(slots)?;

        process_slots(config, &pubkey_cache, &mut state, last_slot)
            .expect("every slot processing test should perform processing successfully");

        assert_eq!(state, expected_post);

        Ok(())
    }

    fn run_blocks_case<P: Preset>(config: &Config, case: Case) {
        let pubkey_cache = PubkeyCache::default();
        let pre = case.ssz::<_, BeaconState<P>>(config, "pre");
        let blocks_count = case.meta().blocks_count;
        let blocks = case.numbered(config, "blocks", 0..blocks_count);
        let post = case.try_ssz(config, "post");

        let run = || -> Result<_> {
            let mut state = pre.clone();

            for block in blocks.clone() {
                untrusted_state_transition(config, &pubkey_cache, &mut state, &block)?;
            }

            Ok(state)
        };

        if let Some(expected_post_state) = post {
            let actual_post_state = run().expect("state transition should succeed");

            assert_eq!(actual_post_state, expected_post_state);

            if should_run_blinded_block_processing(&pre) {
                let mut state = pre;

                assert_still_succeeds_with_blinded_blocks(
                    config,
                    &pubkey_cache,
                    &mut state,
                    blocks,
                    &expected_post_state,
                );
            }
        } else {
            run().expect_err("state transition should fail");
        }
    }

    fn run_transition_case<P: Preset>(case: Case) {
        let pubkey_cache = PubkeyCache::default();
        let meta = case.meta();
        let blocks_count = meta.blocks_count;
        let fork_epoch = meta.fork_epoch;
        let pre_block_count = meta
            .fork_block
            .map(|index| {
                index
                    .try_add(1)
                    .expect("adding one to fork_block should not overflow")
            })
            .unwrap_or_default();

        let post_phase = meta
            .post_fork
            .parse()
            .expect("every transition test should specify post_fork in metadata");

        let config = P::default_config().upgrade_once(post_phase, fork_epoch);

        let mut state = case.ssz(&config, "pre");

        let expected_post = case.try_ssz::<_, BeaconState<P>>(&config, "post");

        if let Some(expected_post) = &expected_post {
            assert_eq!(expected_post.phase(), post_phase);
        }

        let transition = |state: &mut _, block: &_| match meta.bls_setting {
            BlsSetting::Optional | BlsSetting::Required => {
                untrusted_state_transition(&config, &pubkey_cache, state, block)
            }
            BlsSetting::Ignored => custom_state_transition(
                &config,
                &pubkey_cache,
                state,
                block,
                ProcessSlots::Always,
                StateRootPolicy::Verify,
                NullExecutionEngine,
                NullVerifier,
                NullSlotReport,
            ),
        };

        for pre_block in case.numbered(&config, "blocks", 0..pre_block_count) {
            transition(&mut state, &pre_block)
                .expect("every transition test should process pre-phase blocks successfully");
        }

        assert!(accessors::get_current_epoch(&state) < fork_epoch);

        let post_blocks = case.numbered(&config, "blocks", pre_block_count..blocks_count);

        let Some(expected_post) = expected_post else {
            // No `post` state means the last block is invalid.
            // Every block before it must still be valid.
            let post_blocks = post_blocks.collect::<Vec<_>>();

            let (last_block, valid_blocks) = post_blocks
                .split_last()
                .expect("transition test without post state should have a post-phase block");

            for valid_block in valid_blocks {
                transition(&mut state, valid_block).expect(
                    "transition test without post state should only fail on the last block",
                );
            }

            transition(&mut state, last_block)
                .expect_err("transition test without post state should fail on the last block");

            return;
        };

        for post_block in post_blocks {
            transition(&mut state, &post_block)
                .expect("every transition test should process post-phase blocks successfully");
        }

        assert_eq!(state, expected_post);
    }

    fn should_run_blinded_block_processing<P: Preset>(state: &BeaconState<P>) -> bool {
        // Since Gloas, there is no blinded block processing
        state.phase() >= Phase::Bellatrix && state.phase() < Phase::Gloas
    }

    // We can only test blinded block processing with valid blocks.
    // Processing would falsely succeed with incorrect values in `SignedBeaconBlock.signature`.
    // Having official test cases for blinded block processing would be nice.
    fn assert_still_succeeds_with_blinded_blocks<P: Preset>(
        config: &Config,
        pubkey_cache: &PubkeyCache,
        state: &mut BeaconState<P>,
        blocks: impl IntoIterator<Item = SignedBeaconBlock<P>>,
        expected_post_state: &BeaconState<P>,
    ) {
        blocks
            .into_iter()
            .try_for_each(|block| {
                process_slots(config, pubkey_cache, state, block.message().slot())?;

                let (message, _) = block.split();

                let header = message
                    .body()
                    .with_execution_payload()
                    .expect("blocks should be post-Bellatrix")
                    .execution_payload()
                    .to_header();

                let blinded_block = message.into_blinded(header, None, None)?;

                process_untrusted_blinded_block(
                    config,
                    pubkey_cache,
                    state,
                    &blinded_block,
                    NullSlotReport,
                    false,
                )
            })
            .expect("blinded block processing should succeed");

        assert_eq!(state, expected_post_state);
    }
}

#[cfg(test)]
mod extra_tests {
    use bls::SignatureBytes;
    use helper_functions::izar::compute_signing_root;
    use ssz::Hc;
    use types::{
        gloas::containers::SignedBeaconBlock as GloasSignedBeaconBlock,
        izar::{
            beacon_state::BeaconState as IzarBeaconState,
            containers::{
                BeaconBlock as IzarBeaconBlock, SignedBeaconBlock as IzarSignedBeaconBlock,
                Validator,
            },
        },
        phase0::containers::Fork,
        preset::Minimal,
    };
    use xmss::{XmssSecretKey, XmssSignature};

    use super::*;

    #[test]
    fn verifies_base_signature_of_pq_block_with_head_state() -> Result<()> {
        let config = Config::minimal().start_and_stay_in(Phase::Izar);
        let version = config.version(Phase::Izar);
        let key = XmssSecretKey::pruned(&[1; xmss::SEED_SIZE], 0..=0)?;

        let mut state = IzarBeaconState::<Minimal> {
            fork: Fork {
                previous_version: version,
                current_version: version,
                ..Fork::default()
            },
            ..IzarBeaconState::default()
        };

        state.validators.push_izar(Validator {
            pubkey: key.public_key(),
            ..Validator::default()
        })?;

        let state = BeaconState::from(Hc::from(state));
        let message = Hc::from(IzarBeaconBlock::default());
        let domain = accessors::get_domain(&config, &state, DOMAIN_BEACON_PROPOSER, None);
        let signature = key.sign(&compute_signing_root(&message, domain), 0)?;

        let verify = |signature| {
            verify_base_signature_with_head_state(
                &config,
                &PubkeyCache::default(),
                &state,
                &SignedBeaconBlock::Izar(IzarSignedBeaconBlock {
                    message: message.clone(),
                    signature,
                }),
            )
        };

        verify(signature)?;
        verify(XmssSignature::empty()).expect_err("an empty signature is invalid");

        Ok(())
    }

    #[test]
    fn skips_base_signature_of_pre_pq_block_with_pq_head_state() -> Result<()> {
        let config = Config::minimal().start_and_stay_in(Phase::Izar);
        let state = BeaconState::from(Hc::from(IzarBeaconState::<Minimal>::default()));

        verify_base_signature_with_head_state(
            &config,
            &PubkeyCache::default(),
            &state,
            &SignedBeaconBlock::Gloas(GloasSignedBeaconBlock {
                message: Hc::default(),
                signature: SignatureBytes::default(),
            }),
        )
    }
}
