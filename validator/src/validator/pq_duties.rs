//! Duties signed with XMSS, performed through the built-in beacon node.
//!
//! TODO(PQ): Perform PQ duties through remote beacon nodes and Web3Signer.

use std::{collections::BTreeSet, sync::Arc};

use anyhow::{Result, bail, ensure};
use block_producer::ValidatorBlindedBlock;
use bls::{PublicKeyBytes, Signature};
use doppelganger_protection::DoppelgangerProtection;
use fork_choice_control::Wait;
use helper_functions::{accessors, misc, pq, signing::SignForSingleFork};
use itertools::Itertools as _;
use logging::{debug_with_peers, error_with_peers, info_with_peers, warn_with_peers};
use operation_pools::{AttestationKey, PqAggregateToBroadcast};
use slashing_protection::Attestation as SlashingProtectionAttestation;
use ssz::{ContiguousList, SszHash as _};
use std_ext::ArcExt as _;
use tap::Pipe as _;
use try_from_iterator::TryFromIterator as _;
use types::{
    combined::{
        Attestation, BeaconBlock, BeaconState, RandaoReveal, SignedAggregateAndProof,
        SignedBeaconBlock, SignedExecutionPayloadEnvelope, SignedProposerPreferences,
    },
    config::Config,
    gloas::containers::{PayloadAttestationData, ProposerPreferences},
    nonstandard::{OwnAttestation, RelativeEpoch},
    phase0::{
        containers::AttestationData,
        primitives::{H256, Uint256},
    },
    pq::{
        beacon_state::BeaconState as PqBeaconState,
        consts::{
            LEAF_OFFSET_AGGREGATE_AND_PROOF, LEAF_OFFSET_BEACON_PROPOSER,
            LEAF_OFFSET_EXECUTION_PAYLOAD_ENVELOPE, LEAF_OFFSET_PROPOSER_PREFERENCES,
            LEAF_OFFSET_PTC_ATTESTER,
        },
        containers::{
            AggregateAndProof as PqAggregateAndProof,
            PayloadAttestationMessage as PqPayloadAttestationMessage,
            SignedAggregateAndProof as PqSignedAggregateAndProof,
            SignedBeaconBlock as PqSignedBeaconBlock,
            SignedExecutionPayloadEnvelope as PqSignedExecutionPayloadEnvelope,
            SignedProposerPreferences as PqSignedProposerPreferences,
            SingleAttestation as PqSingleAttestation,
        },
    },
    preset::Preset,
    traits::ExecutionPayloadEnvelope as ExecutionPayloadEnvelopeTrait,
};

use crate::{
    beacon_node_api::BeaconNodeApi as _,
    beacon_nodes::BeaconNodes,
    misc::Aggregator,
    own_beacon_committee_members::BeaconCommitteeMember,
    own_ptc_members::PTCMember,
    validator::{Validator, doppelganger_protection_permits, group_into_btreemap},
};

impl<P: Preset, W: Wait + Sync> Validator<P, W> {
    /// [`get_attestation_signature`] at the attestation leaf of the target epoch, for each member.
    ///
    /// Signing runs in a spawned task and publishes each attestation as soon as it is signed, so
    /// the validator keeps serving ticks and heads meanwhile.
    ///
    /// [`get_attestation_signature`]: https://github.com/ethereum/consensus-specs/blob/pq/specs/_features/pq/validator.md#signature-1
    pub(super) async fn attest_pq_and_start_aggregating(
        &mut self,
        beacon_nodes: &BeaconNodes<P, W>,
        own_members: &[BeaconCommitteeMember],
    ) -> Result<()> {
        let slot_head = beacon_nodes.head();

        let attestation_data = self
            .own_attestation_data(slot_head, own_members, beacon_nodes)
            .await;

        // From Electra on a single request covers every member.
        let Some(data) = attestation_data.get(&0).copied() else {
            return Ok(());
        };

        let config = &self.chain_source.chain_config;
        let signing_root =
            SignForSingleFork::<P>::signing_root_from_fork_info(&data, config, slot_head.fork_info);
        let leaf_index = pq::compute_xmss_attestation_leaf_index(data.target.epoch)?;

        let doppelganger_protection = self
            .doppelganger_protection
            .as_deref()
            .map(DoppelgangerProtection::load);

        // As for BLS keys, a key under doppelganger detection neither signs nor records its vote.
        let members = own_members
            .iter()
            .filter(|member| self.signer.pq_key(member.public_key).is_some())
            .filter(|member| {
                doppelganger_protection
                    .as_ref()
                    .is_none_or(|doppelganger_protection| {
                        doppelganger_protection_permits::<P>(
                            doppelganger_protection,
                            "attesting",
                            slot_head.slot(),
                            member.public_key,
                        )
                    })
            })
            .collect::<Vec<_>>();

        // Surround and double votes are refused as for BLS keys.
        let permitted = self
            .slashing_protector
            .lock()
            .await
            .validate_and_store_own_attestations(
                slot_head.current_epoch(),
                members.iter().map(|member| {
                    let attestation = SlashingProtectionAttestation {
                        source_epoch: data.source.epoch,
                        target_epoch: data.target.epoch,
                        signing_root: Some(signing_root),
                    };

                    (attestation, member.public_key)
                }),
            )?;

        let members = members
            .into_iter()
            .zip(permitted)
            .filter_map(|(member, permitted)| permitted.map(|_| *member))
            .collect::<Vec<_>>();

        // PQ attestations are not kept: an empty list only marks the slot as attested.
        self.own_singular_attestations.get_or_init(Vec::new);

        if members.is_empty() {
            return Ok(());
        }

        info_with_peers!(
            "validators [{}] attesting in slot {}",
            members
                .iter()
                .map(|member| member.validator_index)
                .join(", "),
            slot_head.slot(),
        );

        self.own_aggregators = members
            .iter()
            .filter(|member| member.is_aggregator)
            .map(|member| {
                let key = AttestationKey {
                    data,
                    committee_index: member.committee_index,
                };

                (key, Aggregator::from(*member))
            })
            .pipe(group_into_btreemap);

        self.prove_pq_aggregates_at_own_cutoffs(beacon_nodes);

        self.spawn_pq_attestation_signing(beacon_nodes, members, data, leaf_index, signing_root);

        Ok(())
    }

    /// Publishes each attestation as soon as it is signed rather than after the slowest.
    fn spawn_pq_attestation_signing(
        &self,
        beacon_nodes: &BeaconNodes<P, W>,
        members: Vec<BeaconCommitteeMember>,
        data: AttestationData,
        leaf_index: u64,
        signing_root: H256,
    ) {
        let signer = self.signer.clone_arc();
        let slashing_protector = self.slashing_protector.clone_arc();
        let metrics = self.metrics.clone();
        let beacon_nodes = beacon_nodes.clone();

        tokio::spawn(async move {
            let (signed_tx, mut signed_rx) = tokio::sync::mpsc::unbounded_channel();

            let signing = signer.sign_pq_streaming(
                members
                    .iter()
                    .map(|member| (member.public_key, leaf_index, signing_root))
                    .collect(),
                &slashing_protector,
                move |index, signature, signing_time| {
                    if let Some(metrics) = &metrics {
                        metrics.pq_attestation_signatures.inc();
                        metrics
                            .pq_attestation_signing_time
                            .observe(signing_time.as_secs_f64());
                    }

                    signed_tx.send((index, signature.clone())).ok();
                },
            );

            let publishing = async {
                while let Some((index, signature)) = signed_rx.recv().await {
                    let member = members[index];

                    let own_attestation = OwnAttestation {
                        validator_index: member.validator_index,
                        attestation: Attestation::PqSingle(PqSingleAttestation {
                            committee_index: member.committee_index,
                            attester_index: member.validator_index,
                            data,
                            signature,
                        }),
                        // Only BLS attestations carry this signature.
                        signature: Signature::default(),
                    };

                    if let Err(error) = beacon_nodes
                        .publish_singular_attestations(core::slice::from_ref(&own_attestation))
                        .await
                    {
                        warn_with_peers!("failed to publish PQ attestation: {error:?}");
                    }
                }
            };

            let (result, ()) = tokio::join!(signing, publishing);

            if let Err(error) = result {
                warn_with_peers!("failed to sign PQ attestations: {error:?}");
            }
        });
    }

    /// Proposes with the VRF proof of the slot as the RANDAO reveal, signs the block at the
    /// proposer leaf of the slot and the self-built envelope at the envelope leaf.
    #[expect(clippy::too_many_lines)]
    pub(super) async fn propose_pq(&mut self, beacon_nodes: &BeaconNodes<P, W>) -> Result<()> {
        let BeaconNodes::Local(local) = beacon_nodes else {
            warn_with_peers!("PQ blocks are proposed only through the built-in beacon node");
            return Ok(());
        };

        let slot_head = beacon_nodes.head();
        let slot = slot_head.slot();
        let Some(beacon_state) = beacon_nodes.state() else {
            return Ok(());
        };
        let config = self.chain_source.chain_config.clone_arc();

        let proposer_index =
            tokio::task::block_in_place(|| slot_head.proposer_index(beacon_state))?;

        let state_public_key = *accessors::public_key(beacon_state.as_ref(), proposer_index)?;

        let Some(public_key) = self.signer.bls_public_key_of(state_public_key) else {
            return Ok(());
        };

        // The signer refuses an uncleared key anyway; checking here skips building the block.
        // The check takes the signer key, which differs from the state key for PQ.
        if let Some(doppelganger_protection) = self
            .doppelganger_protection
            .as_deref()
            .map(DoppelgangerProtection::load)
            && !doppelganger_protection_permits::<P>(
                &doppelganger_protection,
                "proposer",
                slot,
                public_key,
            )
        {
            return Ok(());
        }

        let Some(pq_key) = self.signer.pq_key(public_key) else {
            return Ok(());
        };

        if !pq_key.has_vrf_tree() {
            warn_with_peers!(
                "validator {proposer_index} cannot propose in slot {slot}: \
                 its VRF tree is still being built",
            );
            return Ok(());
        }

        info_with_peers!(
            "starting PQ block proposal for validator {proposer_index} at slot {slot}"
        );

        pq_telemetry::proposal_duty_scheduled(slot, proposer_index);

        let vrf_proof = tokio::task::spawn_blocking(move || pq_key.vrf_proof(slot)).await??;

        let graffiti = self
            .proposer_configs
            .graffiti_bytes(public_key)?
            .or_else(|| self.next_graffiti());

        // TODO(PQ): Ask builders for bids once PQ blocks select them.
        let produced = local
            .produce_block_with_reveal(
                slot,
                RandaoReveal::Vrf(Box::new(vrf_proof)),
                graffiti,
                Uint256::ZERO,
                0,
                &ContiguousList::default(),
            )
            .await?;

        let ValidatorBlindedBlock::BeaconBlock(BeaconBlock::Pq(block)) = produced.block else {
            bail!("the built-in beacon node produced a block that is not a PQ one for slot {slot}");
        };

        ensure!(
            (block.slot, block.proposer_index) == (slot, proposer_index),
            "the built-in beacon node produced a block for slot {} and proposer {} \
             where slot {slot} and proposer {proposer_index} were expected",
            block.slot,
            block.proposer_index,
        );

        let signing_root =
            SignForSingleFork::<P>::signing_root(block.as_ref(), &config, beacon_state.as_ref());
        let leaf_index = pq::compute_xmss_leaf_index(slot, LEAF_OFFSET_BEACON_PROPOSER)?;

        let Some(signature) = sign_one(self, public_key, leaf_index, signing_root).await? else {
            return Ok(());
        };

        let block_root = block.hash_tree_root();
        let parent_root = block.parent_root;

        let signed_block = Arc::new(SignedBeaconBlock::Pq(PqSignedBeaconBlock {
            message: block,
            signature,
        }));

        info_with_peers!(
            "validator {proposer_index} proposing PQ beacon block with root {block_root:?} \
             in slot {slot}",
        );

        local.publish_block(&signed_block, None, None, None).await?;

        let Some(block_producer) = self.chain_source.block_producer() else {
            return Ok(());
        };

        let Some((envelope, blobs, kzg_proofs)) = block_producer
            .build_local_pq_execution_payload_envelope_contents(block_root, parent_root)
            .await
        else {
            warn_with_peers!(
                "the payload of the self-built PQ block for slot {slot} is missing, \
                 so the block is published without it",
            );
            return Ok(());
        };

        let envelope_message: &dyn ExecutionPayloadEnvelopeTrait<P> = &envelope;
        let signing_root =
            SignForSingleFork::<P>::signing_root(envelope_message, &config, beacon_state.as_ref());
        let leaf_index = pq::compute_xmss_leaf_index(slot, LEAF_OFFSET_EXECUTION_PAYLOAD_ENVELOPE)?;

        let Some(signature) = sign_one(self, public_key, leaf_index, signing_root).await? else {
            return Ok(());
        };

        let signed_envelope = Arc::new(SignedExecutionPayloadEnvelope::from(
            PqSignedExecutionPayloadEnvelope {
                message: envelope,
                signature,
            },
        ));

        local
            .publish_combined_execution_payload_envelope(
                signed_envelope,
                &ContiguousList::try_from_iter(kzg_proofs)?,
                &blobs,
            )
            .await
    }

    /// [`get_payload_attestation_message_signature`] at the PTC leaf of the slot.
    ///
    /// Signing runs in a spawned task, so the validator keeps serving ticks and heads meanwhile.
    ///
    /// [`get_payload_attestation_message_signature`]: https://github.com/ethereum/consensus-specs/blob/pq/specs/_features/pq/validator.md#constructing-the-payloadattestationmessage
    pub(super) fn attest_payload_pq(
        &self,
        beacon_nodes: &BeaconNodes<P, W>,
        data: PayloadAttestationData,
        own_members: &[PTCMember],
    ) -> Result<()> {
        let BeaconNodes::Local(local) = beacon_nodes else {
            warn_with_peers!(
                "PQ payload attestations are made only through the built-in beacon node"
            );
            return Ok(());
        };

        let slot_head = beacon_nodes.head();

        // Marks the slot as attested, like the BLS messages.
        self.own_payload_attestations.get_or_init(Vec::new);

        let signing_root = SignForSingleFork::<P>::signing_root_from_fork_info(
            &data,
            &self.chain_source.chain_config,
            slot_head.fork_info,
        );
        let leaf_index = pq::compute_xmss_leaf_index(data.slot, LEAF_OFFSET_PTC_ATTESTER)?;

        let local = local.clone();
        let own_members = own_members.to_vec();
        let signer = self.signer.clone_arc();
        let slashing_protector = self.slashing_protector.clone_arc();

        tokio::spawn(async move {
            // Each vote is published as soon as it is signed rather than after the slowest.
            let (signed_tx, mut signed_rx) = tokio::sync::mpsc::unbounded_channel();

            let signing = signer.sign_pq_streaming(
                own_members
                    .iter()
                    .map(|member| (member.public_key, leaf_index, signing_root))
                    .collect(),
                &slashing_protector,
                move |index, signature, _| {
                    signed_tx.send((index, signature.clone())).ok();
                },
            );

            let publishing = async {
                while let Some((index, signature)) = signed_rx.recv().await {
                    let message = Arc::new(PqPayloadAttestationMessage {
                        validator_index: own_members[index].validator_index,
                        data,
                        signature,
                    });

                    local.publish_pq_payload_attestations(&[message]);
                }
            };

            let (result, ()) = tokio::join!(signing, publishing);

            if let Err(error) = result {
                error_with_peers!(
                    "failed to produce and publish own payload attestations: {error:?}"
                );
            }
        });

        Ok(())
    }

    /// [`get_signed_proposer_preferences`] at the preferences leaf of the proposal slot.
    ///
    /// The leaf is the same for every dependent root, so preferences that differ from ones
    /// already signed for the slot are refused.
    ///
    /// [`get_signed_proposer_preferences`]: https://github.com/ethereum/consensus-specs/blob/pq/specs/_features/pq/validator.md#broadcasting-signedproposerpreferences
    pub(super) fn publish_pq_proposer_preferences(
        &self,
        beacon_nodes: &BeaconNodes<P, W>,
        preferences: Vec<(PublicKeyBytes, ProposerPreferences)>,
    ) {
        let BeaconNodes::Local(local) = beacon_nodes else {
            warn_with_peers!(
                "PQ proposer preferences are published only through the built-in beacon node"
            );
            return;
        };

        let local = local.clone();
        let config = self.chain_source.chain_config.clone_arc();
        let fork_info = beacon_nodes.head().fork_info;
        let signer = self.signer.clone_arc();
        let slashing_protector = self.slashing_protector.clone_arc();
        let published = self.published_proposer_preferences.clone_arc();

        tokio::spawn(async move {
            let requests = preferences
                .iter()
                .map(|(public_key, preferences)| {
                    let signing_root = SignForSingleFork::<P>::signing_root_from_fork_info(
                        preferences,
                        &config,
                        fork_info,
                    );
                    let leaf_index = pq::compute_xmss_leaf_index(
                        preferences.proposal_slot,
                        LEAF_OFFSET_PROPOSER_PREFERENCES,
                    )?;

                    Ok((*public_key, leaf_index, signing_root))
                })
                .collect::<Result<Vec<_>>>();

            let signatures = match requests {
                Ok(requests) => signer.sign_pq(requests, &slashing_protector).await,
                Err(error) => Err(error),
            };

            let signatures = match signatures {
                Ok(signatures) => signatures,
                Err(error) => {
                    warn_with_peers!("failed to sign PQ proposer preferences: {error:?}");
                    return;
                }
            };

            let signed_preferences = preferences
                .into_iter()
                .zip(signatures)
                .filter_map(|((_, message), signature)| {
                    Some(Arc::new(SignedProposerPreferences::Pq(
                        PqSignedProposerPreferences {
                            message,
                            signature: signature?,
                        },
                    )))
                })
                .collect::<Vec<_>>();

            local.publish_combined_proposer_preferences(&signed_preferences);

            published
                .lock()
                .await
                .extend(signed_preferences.iter().map(|signed| {
                    let ProposerPreferences {
                        dependent_root,
                        proposal_slot,
                        validator_index,
                        ..
                    } = *signed.message();

                    (dependent_root, proposal_slot, validator_index)
                }));
        });
    }

    /// Has the pool prove the committee of each own aggregator after the first in its aggregation
    /// committee again at the aggregator's own `get_aggregation_cutoff_ms`, with the signatures
    /// that arrived since.
    pub(super) fn prove_pq_aggregates_at_own_cutoffs(&self, beacon_nodes: &BeaconNodes<P, W>) {
        let Some(BeaconState::Pq(state)) = beacon_nodes.state().map(AsRef::as_ref) else {
            return;
        };

        let Some(attestation_agg_pool) = self.chain_source.attestation_agg_pool() else {
            return;
        };

        for (key, aggregators) in &self.own_aggregators {
            let aggregator_positions = aggregator_positions(state, *key, aggregators);

            if pq_telemetry::enabled() {
                schedule_committee_duties(
                    &self.chain_source.chain_config,
                    state,
                    *key,
                    &aggregator_positions,
                );
            }

            let positions = aggregator_positions
                .into_iter()
                .map(|(_, position)| position)
                .filter(|position| *position > 0)
                .collect::<BTreeSet<_>>();

            for position in positions {
                attestation_agg_pool.prove_pq_aggregate_at(*key, position);
            }
        }
    }

    /// Signs and publishes an aggregate of each committee an own validator aggregates for, at the
    /// aggregator's staggered `get_aggregate_due_ms`, unless an aggregate received or published
    /// already has its attesters (`should_broadcast_aggregate`).
    #[expect(clippy::too_many_lines)]
    pub(super) fn publish_pq_aggregates_and_proofs(&self, beacon_nodes: &BeaconNodes<P, W>) {
        let BeaconNodes::Local(local) = beacon_nodes else {
            warn_with_peers!("PQ aggregates are published only through the built-in beacon node");
            return;
        };

        let Some(state) = beacon_nodes.state().cloned() else {
            return;
        };

        let BeaconState::Pq(pq_state) = state.as_ref() else {
            return;
        };

        let Some(attestation_agg_pool) = self.chain_source.attestation_agg_pool() else {
            return;
        };

        let config = self.chain_source.chain_config.clone_arc();

        for (key, aggregators) in &self.own_aggregators {
            let key = *key;

            for (aggregator, position) in aggregator_positions(pq_state, key, aggregators) {
                let Ok(leaf_index) =
                    pq::compute_xmss_leaf_index(key.data.slot, LEAF_OFFSET_AGGREGATE_AND_PROOF)
                else {
                    continue;
                };

                // The aggregate tick is the due time of the first aggregator.
                let delay = config
                    .aggregate_due_pq(position)
                    .saturating_sub(config.aggregate_due_pq(0));

                let attestation_agg_pool = attestation_agg_pool.clone_arc();
                let config = config.clone_arc();
                let local = local.clone();
                let signer = self.signer.clone_arc();
                let slashing_protector = self.slashing_protector.clone_arc();
                let state = state.clone_arc();
                let aggregator_index = aggregator.aggregator_index;
                let public_key = aggregator.public_key;

                tokio::spawn(async move {
                    let end_duty = |outcome| {
                        pq_telemetry::committee_duty_ended(
                            key.data.slot,
                            key.committee_index,
                            aggregator_index,
                            outcome,
                        );
                    };

                    tokio::time::sleep(delay).await;

                    let selected = attestation_agg_pool.pq_aggregate_to_broadcast(key).await;

                    if pq_telemetry::enabled() {
                        pq_telemetry::committee_signers_available(
                            key.data.slot,
                            key.committee_index,
                            aggregator_index,
                            attestation_agg_pool.pq_available_signers(key).await,
                        );
                    }

                    let (aggregate, proof) = match selected {
                        Ok(PqAggregateToBroadcast::Aggregate(aggregate, proof)) => {
                            (aggregate, proof)
                        }
                        Ok(PqAggregateToBroadcast::NotProven) => {
                            warn_with_peers!(
                                "no proven PQ aggregate for committee {} in slot {}",
                                key.committee_index,
                                key.data.slot,
                            );
                            end_duty(pq_telemetry::CommitteeDutyOutcome::NoInputs);
                            return;
                        }
                        Ok(PqAggregateToBroadcast::Redundant) => {
                            debug_with_peers!(
                                "not publishing PQ aggregate of aggregator {aggregator_index} \
                                     for committee {} in slot {}: an aggregate received or \
                                     published has all of its attesters",
                                key.committee_index,
                                key.data.slot,
                            );
                            end_duty(pq_telemetry::CommitteeDutyOutcome::Suppressed);
                            return;
                        }
                        Err(error) => {
                            warn_with_peers!("failed to obtain a PQ aggregate: {error:?}");
                            end_duty(pq_telemetry::CommitteeDutyOutcome::Failed);
                            return;
                        }
                    };

                    let message = PqAggregateAndProof {
                        aggregator_index,
                        aggregate,
                        proof,
                    };

                    let signing_root =
                        match pq::aggregate_and_proof_signing_root(&config, &state, &message) {
                            Ok(signing_root) => signing_root,
                            Err(error) => {
                                warn_with_peers!("failed to sign PQ aggregate: {error:?}");
                                end_duty(pq_telemetry::CommitteeDutyOutcome::Failed);
                                return;
                            }
                        };

                    let signature = match signer
                        .sign_pq(
                            vec![(public_key, leaf_index, signing_root)],
                            &slashing_protector,
                        )
                        .await
                    {
                        Ok(mut signatures) => signatures.pop().flatten(),
                        Err(error) => {
                            warn_with_peers!("failed to sign PQ aggregate: {error:?}");
                            end_duty(pq_telemetry::CommitteeDutyOutcome::Failed);
                            return;
                        }
                    };

                    let Some(signature) = signature else {
                        end_duty(pq_telemetry::CommitteeDutyOutcome::Failed);
                        return;
                    };

                    let signed_aggregate =
                        Arc::new(SignedAggregateAndProof::Pq(PqSignedAggregateAndProof {
                            message,
                            signature,
                        }));

                    if let Err(error) = local
                        .publish_aggregates_and_proofs(&[signed_aggregate])
                        .await
                    {
                        warn_with_peers!("failed to publish PQ aggregate: {error:?}");
                        end_duty(pq_telemetry::CommitteeDutyOutcome::Failed);
                    }
                });
            }
        }
    }
}

fn schedule_committee_duties<P: Preset>(
    config: &Config,
    state: &PqBeaconState<P>,
    key: AttestationKey,
    aggregator_positions: &[(&Aggregator, u32)],
) {
    let slot = key.data.slot;

    let Ok(committee) = accessors::beacon_committee(state, slot, key.committee_index) else {
        return;
    };

    let committees_per_slot = accessors::get_committee_count_per_slot(
        state,
        accessors::relative_epoch(state, misc::compute_epoch_at_slot::<P>(slot))
            .unwrap_or(RelativeEpoch::Current),
    )
    .unwrap_or_default()
    .max(1);

    let committee_members = committee.into_iter().count();

    for (aggregator, position) in aggregator_positions {
        pq_telemetry::committee_duty_scheduled(pq_telemetry::CommitteeDutyInfo {
            slot,
            committee_index: key.committee_index,
            aggregator_index: aggregator.aggregator_index,
            position: *position,
            committee_members,
            committees_per_slot,
            collection: config.aggregation_cutoff(*position),
            publish: config.aggregate_due_pq(*position),
        });
    }
}

/// The own aggregators of `key` with their positions in its aggregation committee.
fn aggregator_positions<'aggregators, P: Preset>(
    state: &PqBeaconState<P>,
    key: AttestationKey,
    aggregators: &'aggregators [Aggregator],
) -> Vec<(&'aggregators Aggregator, u32)> {
    let aggregation_committee =
        match pq::get_aggregation_committee(state, key.data.slot, key.committee_index) {
            Ok(aggregation_committee) => aggregation_committee,
            Err(error) => {
                warn_with_peers!("failed to compute an aggregation committee: {error:?}");
                return vec![];
            }
        };

    aggregators
        .iter()
        .filter_map(|aggregator| {
            let position = aggregation_committee
                .iter()
                .position(|index| *index == aggregator.aggregator_index)?;

            Some((aggregator, u32::try_from(position).ok()?))
        })
        .collect()
}

/// Signs `signing_root` at `leaf_index` with the XMSS key derived from `public_key`.
pub(super) async fn sign_one<P: Preset, W: Wait + Sync>(
    validator: &Validator<P, W>,
    public_key: PublicKeyBytes,
    leaf_index: u64,
    signing_root: H256,
) -> Result<Option<xmss::XmssSignature>> {
    let mut signatures = validator
        .signer
        .sign_pq(
            vec![(public_key, leaf_index, signing_root)],
            &validator.slashing_protector,
        )
        .await?;

    let signature = signatures.pop().flatten();

    if signature.is_none() {
        warn_with_peers!("not signing at XMSS leaf {leaf_index} of {public_key:?}");
    }

    Ok(signature)
}
