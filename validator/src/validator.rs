//! <https://github.com/ethereum/consensus-specs/blob/b2f42bf4d79432ee21e2f2b3912ff4bbf7898ada/specs/phase0/validator.md>

use core::time::Duration;
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    sync::Arc,
    time::SystemTime,
};

use anyhow::{Error as AnyhowError, Result, anyhow, bail, ensure};
use block_producer::{
    BlockBuildOptions, ValidatorBlindedBlock, is_voluntary_exit_ignored_by_gossip,
};
use bls::{PublicKeyBytes, Signature, SignatureBytes};
use builder_api::{
    consts::{EPOCHS_PER_VALIDATOR_REGISTRATION_SUBMISSION, MaxBuilderEntries},
    gloas::containers::{
        BuilderEntry, BuilderPreferencesEntry, BuilderRequestAuth, SignedBuilderRequestAuth,
    },
    unphased::containers::{SignedValidatorRegistrationV1, ValidatorRegistrationV1},
};
use clock::{Tick, TickKind};
use debug_info::HealthCheck;
use dedicated_executor::DedicatedExecutor;
use doppelganger_protection::{
    DoppelgangerProtection, Error as DoppelgangerProtectionError, Snapshot as DoppelgangerSnapshot,
};
use eth1_api::ApiController;
use eth2_libp2p::{GossipId, NetworkGlobals, SyncStatus};
use features::Feature;
use fork_choice_control::{Topic, ValidatorMessage, Wait};
use fork_choice_store::{ChainLink, StateCacheError};
use futures::{
    FutureExt as _,
    channel::{
        mpsc::{UnboundedReceiver, UnboundedSender},
        oneshot::Sender,
    },
    future::{Either as EitherFuture, OptionFuture, join_all},
    lock::Mutex,
    select,
    stream::{FuturesOrdered, StreamExt as _},
};
use helper_functions::{
    accessors, misc,
    signing::{RandaoEpoch, SignForAllForks, SignForSingleFork},
};
use itertools::Itertools as _;
use keymanager::ProposerConfigs;
use liveness_tracker::{ApiToLiveness, ValidatorToLiveness};
use logging::{debug_with_peers, error_with_peers, info_with_peers, warn_with_peers};
use once_cell::sync::OnceCell;
use operation_pools::{AttestationKey, Origin, PoolAdditionOutcome, SyncCommitteeAggPool};
use p2p::{P2pToValidator, ToSubnetService, ValidatorToP2p};
use pq_telemetry::DutyFailure;
use prometheus_metrics::Metrics;
use signer::{Signer, SigningMessage, SigningTriple, Snapshot};
use slasher::{SlasherToValidator, ValidatorToSlasher};
use slashing_protection::SlashingProtector;
use ssz::{BitList, ContiguousList, ReadError, SszHash as _};
use std_ext::ArcExt;
use tap::{Conv as _, Pipe as _};
use thiserror::Error;
use tokio::time::{interval, timeout};
use tracing::instrument;
use try_from_iterator::TryFromIterator as _;
use types::{
    altair::{
        containers::{ContributionAndProof, SignedContributionAndProof, SyncCommitteeMessage},
        primitives::SubcommitteeIndex,
    },
    combined::{
        AggregateAndProof, Attestation, AttesterSlashing, BeaconState, ExecutionPayloadEnvelope,
        OwnedSignature, ProposerSlashing, RandaoReveal, SignedAggregateAndProof,
        SignedExecutionPayloadEnvelope, SignedProposerPreferences,
    },
    config::Config,
    electra::containers::{
        AggregateAndProof as ElectraAggregateAndProof,
        SignedAggregateAndProof as ElectraSignedAggregateAndProof, SingleAttestation,
    },
    gloas::{
        consts::{BUILDER_INDEX_SELF_BUILD, PAYLOAD_STATUS_FULL},
        containers::{
            AggregateAndProof as GloasAggregateAndProof, PayloadAttestationData,
            PayloadAttestationMessage, ProposerPreferences,
            SignedAggregateAndProof as GloasSignedAggregateAndProof,
            SignedProposerPreferences as GloasSignedProposerPreferences,
        },
    },
    izar::containers::{
        PayloadAttestationMessage as IzarPayloadAttestationMessage,
        SignedProposerPreferences as IzarSignedProposerPreferences,
        SingleAttestation as IzarSingleAttestation,
    },
    nonstandard::{CustodyMode, ForkInfo, OwnAttestation, PayloadStatus, Phase},
    phase0::{
        consts::{GENESIS_EPOCH, GENESIS_SLOT},
        containers::{
            AggregateAndProof as Phase0AggregateAndProof, Attestation as Phase0Attestation,
            AttestationData, SignedAggregateAndProof as Phase0SignedAggregateAndProof,
            SignedVoluntaryExit,
        },
        primitives::{
            Epoch, ExecutionAddress, ExecutionBlockHash, H256, Slot, Uint256, ValidatorIndex,
        },
    },
    preset::Preset,
    traits::{BeaconBlock as _, BeaconState as _},
};
use validator_statistics::ValidatorStatistics;

use crate::{
    beacon_node_api::{BeaconNodeApi, EnvelopeContents, ProducedBlock},
    beacon_nodes::{BeaconNodes, RemoteNodes},
    local_beacon_node::{
        BlindedBlockNotPublished, LocalBeaconNode, LocalContext, proposer_dependent_epoch,
        ptc_dependent_epoch,
    },
    messages::{ApiToValidator, InternalMessage, SyncCommitteeDuty},
    misc::{Aggregator, Chain, ChainSource, LocalChain, OwnDuties, SyncCommitteeMember},
    own_beacon_committee_members::{BeaconCommitteeMember, OwnBeaconCommitteeMembers},
    own_proposer_duties::OwnProposerDuties,
    own_ptc_members::{OwnPTCMembers, PTCMember},
    own_sync_committee_members::OwnSyncCommitteeMembers,
    own_sync_committee_subscriptions::OwnSyncCommitteeSubscriptions,
    own_validator_indices::OwnValidatorIndices,
    remote_beacon_node::RemoteBeaconNode,
    remote_beacon_nodes::RemoteBeaconNodes,
    slot_head::SlotHead,
    tasks::{PrefetchSyncCommitteeDutiesTask, UpdateBeaconCommitteeSubscriptionsTask},
    validator_config::ValidatorConfig,
};

const EPOCHS_TO_KEEP_REGISTERED_VALIDATORS: u64 = 2;

// Some relays reject requests whose bodies are too long.
// We have 50000 validators in Holesky. Their registrations add up to over 20 MiB.
//
// We originally set `MAX_VALIDATORS_PER_REGISTRATION` to 1000.
// That didn't work because processing registrations for 1000 validators takes around 3 seconds,
// which happens to be the default timeout for validator registration requests in `mev-boost`.
const MAX_VALIDATORS_PER_REGISTRATION: usize = 500;

/// The head at a slot and the state the built-in beacon node holds for it.
type LocalHead<P> = (SlotHead<P>, Arc<BeaconState<P>>);

/// Proposer preferences for one proposal epoch and the fork info to sign them with.
type ProposerPreferencesBatch = (Epoch, ForkInfo, Vec<(PublicKeyBytes, ProposerPreferences)>);

#[derive(Debug, Error)]
enum HeadFarBehind {
    #[error(
        "validator client cannot perform duties: beacon node is syncing (head slot: {head_slot}, head epoch: {head_epoch}, current slot: {slot}, current epoch: {current_epoch})"
    )]
    Syncing {
        head_slot: Slot,
        head_epoch: Epoch,
        slot: Slot,
        current_epoch: Epoch,
    },
    #[error(
        "validator client cannot perform duties: beacon node is out of sync (head slot: {head_slot}, head epoch: {head_epoch}, current slot: {slot}, current epoch: {current_epoch})"
    )]
    OutOfSync {
        head_slot: Slot,
        head_epoch: Epoch,
        slot: Slot,
        current_epoch: Epoch,
    },
}

/// The validator's channels: what drives it, and with the built-in beacon node the node's own.
pub struct Channels<P: Preset, W> {
    /// Ticks from the clock, and the built-in node's fork choice messages when it runs.
    pub validator_rx: UnboundedReceiver<ValidatorMessage<P, W>>,
    pub local: Option<LocalChannels<P, W>>,
}

/// The built-in beacon node's channels; a validator without the node has none.
pub struct LocalChannels<P: Preset, W> {
    pub api_to_validator_rx: UnboundedReceiver<ApiToValidator<P>>,
    pub p2p_tx: UnboundedSender<ValidatorToP2p<P>>,
    pub p2p_to_validator_rx: UnboundedReceiver<P2pToValidator<P, W>>,
    pub slasher_to_validator_rx: Option<UnboundedReceiver<SlasherToValidator<P>>>,
    pub subnet_service_tx: UnboundedSender<ToSubnetService>,
    pub api_to_liveness_tx: Option<UnboundedSender<ApiToLiveness>>,
    pub validator_to_liveness_tx: Option<UnboundedSender<ValidatorToLiveness<P>>>,
    pub validator_to_slasher_tx: Option<UnboundedSender<ValidatorToSlasher>>,
}

impl<P: Preset, W> Channels<P, W> {
    fn p2p_tx(&self) -> Option<&UnboundedSender<ValidatorToP2p<P>>> {
        self.local.as_ref().map(|local| &local.p2p_tx)
    }

    fn subnet_service_tx(&self) -> Option<&UnboundedSender<ToSubnetService>> {
        self.local.as_ref().map(|local| &local.subnet_service_tx)
    }

    fn validator_to_liveness_tx(&self) -> Option<&UnboundedSender<ValidatorToLiveness<P>>> {
        self.local
            .as_ref()
            .and_then(|local| local.validator_to_liveness_tx.as_ref())
    }

    fn validator_to_slasher_tx(&self) -> Option<&UnboundedSender<ValidatorToSlasher>> {
        self.local
            .as_ref()
            .and_then(|local| local.validator_to_slasher_tx.as_ref())
    }
}

#[expect(clippy::struct_field_names)]
pub struct Validator<P: Preset, W: Wait> {
    validator_config: Arc<ValidatorConfig>,
    chain_source: Arc<ChainSource<P, W>>,
    channels: Channels<P, W>,
    local_context: Option<Arc<LocalContext<P, W>>>,
    last_tick: Option<Tick>,
    next_graffiti_index: usize,
    own_duties: Arc<OwnDuties>,
    own_singular_attestations: OnceCell<Vec<OwnAttestation<P>>>,
    own_sync_committee_subscriptions: OwnSyncCommitteeSubscriptions<P>,
    own_payload_attestations: OnceCell<Vec<PayloadAttestationMessage>>,
    published_own_sync_committee_messages_for: Option<SlotHead<P>>,
    // Contributions must aggregate the root the messages voted for, which is the head of the
    // beacon node the duty was performed against rather than the head this validator sees.
    own_sync_committee_message_root: Option<H256>,
    own_aggregators: BTreeMap<AttestationKey, Vec<Aggregator>>,
    doppelganger_protection: Option<Arc<DoppelgangerProtection>>,
    last_registration_epoch: Option<Epoch>,
    proposer_configs: Arc<ProposerConfigs>,
    signer: Arc<Signer>,
    slashing_protector: Arc<Mutex<SlashingProtector>>,
    registered_validators:
        BTreeMap<Epoch, BTreeMap<PublicKeyBytes, (ValidatorRegistrationV1, Signature)>>,
    metrics: Option<Arc<Metrics>>,
    validator_statistics: Option<Arc<ValidatorStatistics>>,
    internal_tx: UnboundedSender<InternalMessage>,
    internal_rx: UnboundedReceiver<InternalMessage>,
    last_cgc_update_epoch: Option<Epoch>,
    dedicated_executor_normal_priority: Arc<DedicatedExecutor>,
    dedicated_executor_low_priority: Arc<DedicatedExecutor>,
    /// Marked once a node accepts, so a failed publish is retried at the next check.
    published_proposer_preferences: Arc<Mutex<HashSet<(H256, Slot, ValidatorIndex)>>>,
    network_globals: Option<Arc<NetworkGlobals>>,
    submitted_builder_preferences: Arc<Mutex<HashSet<(Slot, ValidatorIndex)>>>,
    signed_builder_request_auths: Arc<Mutex<SignedBuilderRequestAuths>>,
}

/// Request auth signatures by signer, proposal slot and auth data, reused for the bid requests.
type SignedBuilderRequestAuths = HashMap<(PublicKeyBytes, Slot, Vec<u8>), SignatureBytes>;

impl<P: Preset, W: Wait + Sync> Validator<P, W> {
    #[expect(clippy::too_many_arguments)]
    #[must_use]
    pub fn new(
        validator_config: Arc<ValidatorConfig>,
        chain_source: Arc<ChainSource<P, W>>,
        doppelganger_protection: Option<Arc<DoppelgangerProtection>>,
        proposer_configs: Arc<ProposerConfigs>,
        signer: Arc<Signer>,
        slashing_protector: Arc<Mutex<SlashingProtector>>,
        metrics: Option<Arc<Metrics>>,
        validator_statistics: Option<Arc<ValidatorStatistics>>,
        channels: Channels<P, W>,
        dedicated_executor_normal_priority: Arc<DedicatedExecutor>,
        dedicated_executor_low_priority: Arc<DedicatedExecutor>,
        network_globals: Option<Arc<NetworkGlobals>>,
    ) -> Self {
        let (internal_tx, internal_rx) = futures::channel::mpsc::unbounded();

        let own_duties = Arc::new(OwnDuties {
            validator_indices: chain_source.own_validator_indices.clone_arc(),
            beacon_committee_members: OwnBeaconCommitteeMembers::new(
                chain_source.chain_config.clone_arc(),
                signer.clone_arc(),
            ),
            proposer_duties: OwnProposerDuties::new(signer.clone_arc()),
            ptc_members: OwnPTCMembers::new(signer.clone_arc()),
            sync_committee_members: OwnSyncCommitteeMembers::new(),
        });

        let local_context =
            chain_source
                .local()
                .zip(channels.local.as_ref())
                .map(|(chain, local)| {
                    Arc::new(LocalContext {
                        chain: chain.clone_arc(),
                        validator_config: validator_config.clone_arc(),
                        signer: signer.clone_arc(),
                        p2p_tx: local.p2p_tx.clone(),
                        subnet_service_tx: local.subnet_service_tx.clone(),
                        liveness_tx: local.api_to_liveness_tx.clone(),
                        metrics: metrics.clone(),
                        dedicated_executor: dedicated_executor_normal_priority.clone_arc(),
                    })
                });

        Self {
            validator_config,
            chain_source,
            channels,
            local_context,
            last_tick: None,
            next_graffiti_index: 0,
            own_duties,
            own_singular_attestations: OnceCell::new(),
            own_sync_committee_subscriptions: OwnSyncCommitteeSubscriptions::default(),
            own_payload_attestations: OnceCell::new(),
            published_own_sync_committee_messages_for: None,
            own_sync_committee_message_root: None,
            own_aggregators: BTreeMap::new(),
            doppelganger_protection,
            last_registration_epoch: None,
            proposer_configs,
            signer,
            slashing_protector,
            registered_validators: BTreeMap::new(),
            metrics,
            validator_statistics,
            internal_rx,
            internal_tx,
            last_cgc_update_epoch: None,
            dedicated_executor_normal_priority,
            dedicated_executor_low_priority,
            published_proposer_preferences: Arc::default(),
            network_globals,
            submitted_builder_preferences: Arc::default(),
            signed_builder_request_auths: Arc::default(),
        }
    }

    fn local_beacon_node(
        &self,
        slot_head: SlotHead<P>,
        beacon_state: Arc<BeaconState<P>>,
        wait_group: &W,
    ) -> Result<BeaconNodes<P, W>> {
        let context = self
            .local_context
            .as_ref()
            .map(ArcExt::clone_arc)
            .ok_or_else(|| anyhow!("the built-in node's duties need its handles and channels"))?;

        Ok(BeaconNodes::Local(LocalBeaconNode::new(
            context,
            slot_head,
            beacon_state,
            wait_group.clone(),
        )))
    }

    fn remote_nodes_at(&self, remote_beacon_nodes: &RemoteBeaconNodes, slot: Slot) -> RemoteNodes {
        RemoteNodes::new(
            remote_beacon_nodes,
            slot,
            self.validator_config.max_empty_slots,
        )
    }

    pub async fn run(self) -> Result<()> {
        if let Some(remote_beacon_nodes) = self.chain_source.remote_beacon_nodes() {
            remote_beacon_nodes
                .check_on_startup(self.chain_source.slot()?)
                .await?;

            remote_beacon_nodes.spawn_event_streams::<P>(self.internal_tx.clone());
        }

        // Awaited so that the first tick already has the indices of the keys loaded at startup.
        self.own_duties
            .validator_indices
            .sync_keys(&self.chain_source)
            .await;

        self.run_internal().await
    }

    fn spawn_own_validator_index_resolution<F, Fut>(&self, resolve: F)
    where
        F: FnOnce(Arc<OwnValidatorIndices>, Arc<ChainSource<P, W>>) -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let indices = self.own_duties.validator_indices.clone_arc();
        let chain_source = self.chain_source.clone_arc();

        tokio::spawn(resolve(indices, chain_source));
    }

    #[expect(clippy::too_many_lines)]
    async fn run_internal(mut self) -> Result<()> {
        let mut health_check = HealthCheck::new("validator");

        loop {
            let fork_choice_rx = &mut self.channels.validator_rx;

            let (mut slasher_to_validator_rx, mut api_to_validator_rx, mut p2p_to_validator_rx) =
                match &mut self.channels.local {
                    Some(local) => (
                        local
                            .slasher_to_validator_rx
                            .as_mut()
                            .map(EitherFuture::Left)
                            .unwrap_or_else(|| EitherFuture::Right(futures::stream::pending())),
                        EitherFuture::Left(&mut local.api_to_validator_rx),
                        EitherFuture::Left(&mut local.p2p_to_validator_rx),
                    ),
                    None => (
                        EitherFuture::Right(futures::stream::pending()),
                        EitherFuture::Right(futures::stream::pending()),
                        EitherFuture::Right(futures::stream::pending()),
                    ),
                };

            select! {
                _ = health_check.interval.select_next_some() => {
                    health_check.check();
                },

                () = self.signer.keys_changed().notified().fuse() => {
                    self.spawn_own_validator_index_resolution(|indices, chain_source| async move {
                        indices.sync_keys(&chain_source).await;
                    });
                }

                message = self.internal_rx.select_next_some() => match message {
                    InternalMessage::Head { node, slot, block_root } => {
                        self.attest_remote_head(node, slot, block_root).await;
                    }
                    InternalMessage::SyncCommitteeDue { slot, duty } => {
                        if let Err(error) = self.perform_sync_committee_duty(slot, duty).await {
                            error_with_peers!(
                                "failed to perform sync committee duty {duty:?} in slot {slot}: \
                                 {error:?}",
                            );
                        }
                    }
                    InternalMessage::FinalizedCheckpoint(finalized_epoch) => {
                        self.spawn_own_validator_index_resolution(
                            move |indices, chain_source| async move {
                                indices
                                    .resolve_at_finalized_epoch(&chain_source, finalized_epoch)
                                    .await;
                            },
                        );
                    }
                    InternalMessage::DoppelgangerProtectionResult(result) => {
                        if let Err(error) = result {
                            // The typed error must reach the application restart loop intact:
                            // it exits for good on `DoppelgangersDetected` instead of retrying.
                            if error.downcast_ref::<DoppelgangerProtectionError>().is_some() {
                                return Err(error);
                            }

                            // A failed liveness query postpones activation instead.
                            warn_with_peers!("doppelganger liveness check failed: {error:?}");
                        }
                    }
                },

                message = fork_choice_rx.select_next_some() => match message {
                    ValidatorMessage::Tick(wait_group, tick) => {
                        if let Err(error) = self.handle_tick(wait_group, tick).await {
                            panic!("error while handling tick: {error:?}");
                        }
                    }
                    ValidatorMessage::Head(wait_group, head) => {
                        self.handle_head_message(wait_group, head).await
                    }
                    ValidatorMessage::PayloadStatusUpdated(wait_group, head) => {
                        self.attest_payload_early(&wait_group, head).await
                    }
                    ValidatorMessage::FinalizedCheckpoint(finalized_checkpoint) => {
                        InternalMessage::FinalizedCheckpoint(finalized_checkpoint.epoch)
                            .send(&self.internal_tx);
                    }
                    ValidatorMessage::ValidAttestation(wait_group, attestation) => {
                        if let Some(attestation_agg_pool) = self.chain_source.attestation_agg_pool() {
                            attestation_agg_pool.insert_attestation(
                                wait_group,
                                attestation.clone_arc(),
                                None,
                            );
                        }

                        if let Some(validator_to_liveness_tx) = self.channels.validator_to_liveness_tx() {
                            ValidatorToLiveness::ValidAttestation(attestation)
                                .send(validator_to_liveness_tx);
                        }
                    }
                    ValidatorMessage::ValidPayloadAttestation(wait_group, payload_attestation) => {
                        let span = tracing::debug_span!(
                            "ValidatorMessage::ValidPayloadAttestation",
                            service = "validator"
                        );
                        let _enter = span.enter();

                        if let Some(pool) = self.chain_source.payload_attestation_agg_pool() {
                            pool.insert_payload_attestation(wait_group, payload_attestation);
                        }

                        // TODO(gloas): apply payload attestation to liveness_tracker
                        //
                        // if let Some(validator_to_liveness_tx) = self.channels.validator_to_liveness_tx() {
                        //     ValidatorToLiveness::ValidPayloadAttestation(payload_attestation)
                        //         .send(validator_to_liveness_tx);
                        // }
                    }
                    ValidatorMessage::PrepareExecutionPayload(
                        slot,
                        parent_root,
                        beacon_state,
                        safe_execution_payload_hash,
                        finalized_execution_payload_hash,
                    ) => {
                        self.prepare_execution_payload(
                            slot,
                            parent_root,
                            beacon_state,
                            safe_execution_payload_hash,
                            finalized_execution_payload_hash,
                        )
                        .await
                    }
                    ValidatorMessage::Stop => {
                        if let Some(validator_to_liveness_tx) = self.channels.validator_to_liveness_tx() {
                            ValidatorToLiveness::Stop.send(validator_to_liveness_tx);
                        }

                        break;
                    }
                },

                slashing = slasher_to_validator_rx.select_next_some() => match slashing {
                    SlasherToValidator::AttesterSlashing(attester_slashing) => {
                        if let Some(block_producer) = self.chain_source.block_producer() {
                            block_producer.add_new_attester_slashing(AttesterSlashing::Phase0(attester_slashing)).await;
                        }
                    }
                    SlasherToValidator::ProposerSlashing(proposer_slashing) => {
                        if let Some(block_producer) = self.chain_source.block_producer() {
                            block_producer.add_new_proposer_slashing(proposer_slashing.into()).await;
                        }
                    }
                },

                gossip_message = p2p_to_validator_rx.select_next_some() => match gossip_message {
                    P2pToValidator::AttesterSlashing(slashing, gossip_id, wait_group) => {
                        self.handle_attester_slashing(slashing, gossip_id, wait_group).await
                    }
                    P2pToValidator::ProposerSlashing(slashing, gossip_id, wait_group) => {
                        self.handle_proposer_slashing(*slashing, gossip_id, wait_group).await
                    }
                    P2pToValidator::VoluntaryExit(voluntary_exit, gossip_id, wait_group) => {
                        self.handle_voluntary_exit(*voluntary_exit, gossip_id, wait_group).await
                    }
                },

                api_message = api_to_validator_rx.select_next_some() => {
                    let success = match api_message {
                        ApiToValidator::RegisteredValidators(sender) => {
                            self.handle_registered_validators(sender)
                        },
                        ApiToValidator::SignedContributionsAndProofs(sender, contributions_and_proofs) => {
                            self.handle_signed_contributions_and_proofs(sender, contributions_and_proofs).await
                        },
                        ApiToValidator::ValidatorRegistrations(validator_registrations) => {
                            self.handle_validator_registrations(validator_registrations)
                        }
                    };

                    if !success {
                        debug_with_peers!("send to HTTP API failed because the receiver was dropped");
                    }
                }

                complete => break,
            }
        }

        Ok(())
    }

    #[instrument(parent = None, level = "debug", fields(service = "validator"), skip_all)]
    fn handle_registered_validators(&self, sender: Sender<HashSet<PublicKeyBytes>>) -> bool {
        let registered_pubkeys = self
            .registered_validators
            .values()
            .flat_map(BTreeMap::keys)
            .copied()
            .collect();

        sender.send(registered_pubkeys).is_ok()
    }

    #[instrument(parent = None, level = "debug", fields(service = "validator"), skip_all)]
    fn handle_validator_registrations(
        &mut self,
        validator_registrations: Vec<(ValidatorRegistrationV1, Signature)>,
    ) -> bool {
        let current_slot = match self.chain_source.slot() {
            Ok(current_slot) => current_slot,
            Err(error) => {
                warn_with_peers!("failed to handle validator registrations: {error}");
                return true;
            }
        };

        let current_epoch = misc::compute_epoch_at_slot::<P>(current_slot);

        let registrations = validator_registrations
            .into_iter()
            .map(|registration| (registration.0.pubkey, registration))
            .collect();

        self.registered_validators
            .entry(current_epoch)
            .and_modify(|map| map.extend(&registrations))
            .or_insert(registrations);

        true
    }

    #[instrument(parent = None, level = "debug", fields(service = "validator"), skip_all)]
    async fn handle_signed_contributions_and_proofs(
        &self,
        sender: Sender<Option<Vec<(usize, AnyhowError)>>>,
        contributions_and_proofs: Vec<SignedContributionAndProof<P>>,
    ) -> bool {
        // Contributions are validated against the built-in node's state, which a validator
        // performing duties elsewhere has no use for.
        let Some(local) = self.chain_source.local() else {
            return sender.send(None).is_ok();
        };

        let failures = self
            .safe_slot_head(local.controller.slot())
            .await
            .map(|(slot_head, _)| {
                self.handle_external_contributions_and_proofs(
                    &local.sync_committee_agg_pool,
                    slot_head,
                    contributions_and_proofs,
                )
            })
            .conv::<OptionFuture<_>>()
            .await;

        sender.send(failures).is_ok()
    }

    #[instrument(parent = None, level = "debug", fields(service = "validator"), skip_all)]
    async fn handle_proposer_slashing(
        &self,
        slashing: ProposerSlashing,
        gossip_id: GossipId,
        _wait_group: W,
    ) {
        let Some(block_producer) = self.chain_source.block_producer() else {
            return;
        };

        let outcome = match block_producer
            .handle_external_proposer_slashing(slashing.clone())
            .await
        {
            Ok(outcome) => outcome,
            Err(error) => {
                warn_with_peers!("failed to handle proposer slashing: {error}");
                return;
            }
        };

        if matches!(outcome, PoolAdditionOutcome::Accept)
            && let Some(event_channels) = self.chain_source.event_channels()
        {
            event_channels.send_proposer_slashing_event(slashing);
        }

        self.handle_pool_addition_outcome_for_p2p(outcome, gossip_id);
    }

    #[instrument(parent = None, level = "debug", fields(service = "validator"), skip_all)]
    async fn handle_attester_slashing(
        &self,
        slashing: Box<AttesterSlashing<P>>,
        gossip_id: GossipId,
        _wait_group: W,
    ) {
        let Some(block_producer) = self.chain_source.block_producer() else {
            return;
        };

        let outcome = match block_producer
            .handle_external_attester_slashing(*slashing.clone())
            .await
        {
            Ok(outcome) => outcome,
            Err(error) => {
                warn_with_peers!("failed to handle attester slashing: {error}");
                return;
            }
        };

        if matches!(outcome, PoolAdditionOutcome::Accept)
            && let Some(event_channels) = self.chain_source.event_channels()
        {
            event_channels.send_attester_slashing_event(slashing);
        }

        self.handle_pool_addition_outcome_for_p2p(outcome, gossip_id);
    }

    #[instrument(parent = None, level = "debug", fields(service = "validator"), skip_all)]
    async fn handle_voluntary_exit(
        &self,
        voluntary_exit: SignedVoluntaryExit,
        gossip_id: GossipId,
        _wait_group: W,
    ) {
        let Some(local) = self.chain_source.local() else {
            return;
        };

        let outcome = match local
            .block_producer
            .handle_external_voluntary_exit(voluntary_exit)
            .await
        {
            Ok(PoolAdditionOutcome::Reject(_, error))
                if is_voluntary_exit_ignored_by_gossip::<P>(
                    voluntary_exit.message,
                    misc::compute_epoch_at_slot::<P>(local.controller.slot()),
                    &error,
                ) =>
            {
                PoolAdditionOutcome::Ignore
            }
            Ok(outcome) => outcome,
            Err(error) => {
                warn_with_peers!("failed to handle voluntary exit: {error}");
                return;
            }
        };

        if matches!(outcome, PoolAdditionOutcome::Accept)
            && let Some(event_channels) = self.chain_source.event_channels()
        {
            event_channels.send_voluntary_exit_event(voluntary_exit);
        }

        self.handle_pool_addition_outcome_for_p2p(outcome, gossip_id);
    }

    #[instrument(parent = None, level = "debug", fields(service = "validator"), skip_all)]
    async fn handle_head_message(&mut self, wait_group: W, head: ChainLink<P>) {
        // Only the built-in node's fork choice sends heads.
        let Some(controller) = self.chain_source.controller() else {
            return;
        };

        if let Some(validator_to_liveness_tx) = self.channels.validator_to_liveness_tx() {
            let state = controller.state_by_chain_link(&head);
            ValidatorToLiveness::Head(head.block.clone_arc(), state).send(validator_to_liveness_tx);
        }

        self.attest_gossip_block(&wait_group, head).await;
    }

    #[instrument(
        parent = None,
        level = "debug",
        fields(
            service = "validator",
            slot = %slot,
        ),
        skip_all
    )]
    async fn prepare_execution_payload(
        &self,
        slot: Slot,
        parent_root: H256,
        beacon_state: Arc<BeaconState<P>>,
        safe_execution_payload_hash: ExecutionBlockHash,
        finalized_execution_payload_hash: ExecutionBlockHash,
    ) {
        let Some(local) = self.chain_source.local() else {
            return;
        };

        let LocalChain {
            block_producer,
            attestation_agg_pool,
            event_channels,
            ..
        } = local.as_ref();

        // Fork choice picks the block to build on, which is not the head if it is to be re-orged.
        let slot_head = SlotHead::from_state(
            self.chain_source.chain_config.clone_arc(),
            slot,
            parent_root,
            beacon_state.as_ref(),
        );

        let proposer_index = match slot_head.proposer_index(&beacon_state) {
            Ok(proposer_index) => proposer_index,
            Err(error) => {
                error_with_peers!(
                    "failed to compute proposer index while preparing execution payload: {error:?}"
                );
                return;
            }
        };

        let should_prepare_execution_payload = Feature::AlwaysPrepareExecutionPayload.is_enabled()
            || attestation_agg_pool
                .is_registered_validator(proposer_index)
                .await;

        if !should_prepare_execution_payload {
            return;
        }

        let block_build_context = block_producer.new_build_context(
            beacon_state.clone_arc(),
            slot_head.beacon_block_root,
            proposer_index,
            BlockBuildOptions::default(),
        );

        let payload_attributes = match block_build_context
            .prepare_execution_payload_attributes()
            .await
        {
            Ok(Some(attributes)) => attributes,
            Ok(None) => {
                debug_with_peers!("no payload attributes prepared");
                return;
            }
            Err(error) => {
                warn_with_peers!("failed to prepare execution payload attributes: {error:?}");
                return;
            }
        };

        if let Some((parent_block_number, parent_block_hash)) =
            block_build_context.execution_payload_parent()
        {
            event_channels.send_payload_attributes_event(
                slot_head.phase(),
                slot,
                proposer_index,
                slot_head.beacon_block_root,
                &payload_attributes,
                parent_block_number,
                parent_block_hash,
                safe_execution_payload_hash,
                finalized_execution_payload_hash,
            );
        }

        block_build_context
            .prepare_execution_payload_for_slot(
                slot,
                safe_execution_payload_hash,
                finalized_execution_payload_hash,
                payload_attributes,
            )
            .await;
    }

    fn handle_pool_addition_outcome_for_p2p(
        &self,
        outcome: PoolAdditionOutcome,
        gossip_id: GossipId,
    ) {
        let message = match outcome {
            PoolAdditionOutcome::Accept => ValidatorToP2p::Accept(gossip_id),
            PoolAdditionOutcome::Ignore => ValidatorToP2p::Ignore(gossip_id),
            PoolAdditionOutcome::Reject(rejection_error, _) => {
                ValidatorToP2p::Reject(gossip_id, rejection_error)
            }
        };

        self.publish(message);
    }

    fn publish(&self, message: ValidatorToP2p<P>) {
        if let Some(p2p_tx) = self.channels.p2p_tx() {
            message.send(p2p_tx);
        }
    }

    #[expect(clippy::too_many_lines)]
    #[instrument(
        parent = None,
        level = "debug",
        fields(
            service = "validator",
            tick = ?tick,
        ),
        skip_all
    )]
    async fn handle_tick(&mut self, wait_group: W, tick: Tick) -> Result<()> {
        if let Some(metrics) = self.metrics.as_ref()
            && tick.is_start_of_interval()
        {
            let tick_delay = tick.delay::<P>(
                &self.chain_source.chain_config,
                self.chain_source.genesis_time,
            )?;
            debug_with_peers!("tick_delay: {tick_delay:?} for {tick:?}");
            metrics.set_tick_delay(tick.kind.as_ref(), tick_delay);
        }

        if let Some(metrics) = self.metrics.as_ref()
            && tick.is_start_of_slot()
        {
            metrics.set_beacon_clock_slot(tick.slot);
        }

        let Tick { slot, kind } = tick;

        let current_epoch = misc::compute_epoch_at_slot::<P>(slot);

        if self.last_registration_epoch != Some(current_epoch) {
            self.register_validators(slot, current_epoch).await;
        }

        let no_validators = self.signer.load().no_keys()
            && self.registered_validators.is_empty()
            && match self.chain_source.block_producer() {
                Some(block_producer) => block_producer.no_prepared_proposers().await,
                None => true,
            };

        debug_with_peers!("{kind:?} tick in slot {slot}");

        if kind == TickKind::ProposeFourth
            && let Some(remote_beacon_nodes) = self.chain_source.remote_beacon_nodes()
        {
            let remote_beacon_nodes = remote_beacon_nodes.clone_arc();
            tokio::spawn(async move { remote_beacon_nodes.refresh(slot).await });
        }

        if tick.is_start_of_epoch::<P>() {
            let _timer = self
                .metrics
                .as_ref()
                .map(|metrics| metrics.validator_epoch_processing_times.start_timer());

            if let Some(validator_to_slasher_tx) = self.channels.validator_to_slasher_tx() {
                ValidatorToSlasher::Epoch(current_epoch).send(validator_to_slasher_tx);
            }

            if let Some(validator_to_liveness_tx) = self.channels.validator_to_liveness_tx() {
                ValidatorToLiveness::Epoch(current_epoch).send(validator_to_liveness_tx);
            }

            self.discard_old_proposer_preferences(current_epoch).await;
            self.discard_old_registered_validators(current_epoch);
            if let Some(block_producer) = self.chain_source.block_producer() {
                block_producer.discard_old_data(current_epoch).await;
            }
            self.own_sync_committee_subscriptions
                .discard_old_subscriptions(current_epoch);

            if let Some(validator_statistics) = self.validator_statistics.as_ref()
                && let Some(controller) = self.chain_source.controller()
            {
                let validator_statistics = validator_statistics.clone_arc();
                let controller = controller.clone_arc();

                tokio::spawn(async move {
                    if controller.is_forward_synced() {
                        validator_statistics
                            .report_validator_performance(&controller, current_epoch)
                            .await;
                    }

                    validator_statistics.prune(current_epoch).await;
                });
            }
        }

        // Custody is the built-in node's concern, and only while it serves duties.
        if let Some(attestation_agg_pool) = self.chain_source.attestation_agg_pool()
            && self.last_cgc_update_epoch != Some(current_epoch)
            && self.validator_config.custody_mode != CustodyMode::Super
            && self.chain_source.chain_config.is_peerdas_scheduled()
        {
            let own_validator_indices = attestation_agg_pool.registered_validator_indices().await;

            if !own_validator_indices.is_empty() {
                self.handle_custody_requirements_update(slot, &own_validator_indices);
            }
        }

        self.track_collection_metrics().await;

        let beacon_nodes = if no_validators {
            None
        } else {
            self.beacon_nodes_at(slot, &wait_group).await?
        };

        if let Err(error) = self
            .update_subnet_subscriptions(&wait_group, tick, beacon_nodes.as_ref())
            .await
        {
            warn_with_peers!("failed to update subnet subscriptions: {error:?}");
        }

        if misc::is_epoch_start::<P>(slot) && kind == TickKind::AggregateFourth {
            self.refresh_signer_keys(slot);
        }

        // The fallback for a stream that is not delivering finalizations; it costs nothing while
        // every key is known.
        if tick.is_start_of_slot()
            && (misc::is_epoch_start::<P>(slot)
                || self.own_duties.validator_indices.last_resolve_failed())
        {
            self.spawn_own_validator_index_resolution(|indices, chain_source| async move {
                indices.resolve(&chain_source).await;
            });
        }

        if tick.is_start_of_slot() {
            self.discard_previous_slot_attestations();
            self.discard_previous_slot_payload_attestations();
        }

        let Some(beacon_nodes) = beacon_nodes else {
            return Ok(());
        };

        self.schedule_sync_committee_duties(tick, &wait_group);

        // Late in the slot every node has ticked into the epoch and seen the slot's attestations.
        if tick.kind == TickKind::Aggregate
            && let Some(doppelganger_protection) = &self.doppelganger_protection
        {
            let doppelganger_protection = doppelganger_protection.clone_arc();
            let internal_tx = self.internal_tx.clone();
            let beacon_nodes = beacon_nodes.clone();
            let own_validator_indices = self.own_duties.validator_indices.clone_arc();
            let signer = self.signer.clone_arc();

            tokio::spawn(async move {
                let own_validator_indices = own_validator_indices.load().clone_arc();

                // The index map follows the signer asynchronously, so a key missing from it may
                // still be held and must not be dropped from tracking.
                let indices = signer
                    .load()
                    .keys()
                    .map(|public_key| {
                        (
                            *public_key,
                            own_validator_indices.get(public_key).copied().flatten(),
                        )
                    })
                    .collect::<HashMap<_, _>>();

                let result = doppelganger_protection
                    .detect_doppelgangers::<P, _, _>(slot, &indices, |epoch, validator_indices| {
                        let beacon_nodes = &beacon_nodes;

                        async move {
                            let liveness = beacon_nodes.liveness(epoch, &validator_indices).await?;

                            Ok(liveness
                                .into_iter()
                                .map(|response| (response.index, response.is_live))
                                .collect())
                        }
                    })
                    .await;

                InternalMessage::DoppelgangerProtectionResult(result).send(&internal_tx);
            });
        }

        // Only the built-in beacon node has a state to compute these from.
        if let Some(beacon_state) = beacon_nodes.state()
            && let Some(attestation_agg_pool) = self.chain_source.attestation_agg_pool()
        {
            attestation_agg_pool.compute_proposer_indices(beacon_state.clone_arc());
        }

        // The dependent root can change with a reorg and remote duties land in the cache
        // asynchronously, so the check runs every slot.
        if tick.is_start_of_slot()
            && (self.chain_source.chain_config.phase_at_epoch(current_epoch) >= Phase::Gloas
                || self.chain_source.chain_config.gloas_fork_epoch
                    == current_epoch.saturating_add(1))
        {
            self.publish_proposer_preferences(&beacon_nodes).await;
            self.submit_builder_preferences(&beacon_nodes).await;
        }

        match kind {
            TickKind::Propose => {
                let _timer = self
                    .metrics
                    .as_ref()
                    .map(|metrics| metrics.validator_propose_tick_times.start_timer());

                if let Some(beacon_nodes) = self
                    .wait_for_fully_validated_head(
                        beacon_nodes,
                        &wait_group,
                        tick,
                        HeadDuty::Propose,
                    )
                    .await
                    && let Err(error) = self.propose(&beacon_nodes).await
                {
                    error_with_peers!("failed to produce and publish own block: {error:?}");
                }

                self.published_own_sync_committee_messages_for = None;
                self.own_sync_committee_message_root = None;
            }
            TickKind::Attest => {
                let _timer = self
                    .metrics
                    .as_ref()
                    .map(|metrics| metrics.validator_attest_tick_times.start_timer());

                if let Some(beacon_nodes) = self
                    .wait_for_fully_validated_head(
                        beacon_nodes,
                        &wait_group,
                        tick,
                        HeadDuty::Attest,
                    )
                    .await
                {
                    if let Err(error) = self.attest_and_start_aggregating(&beacon_nodes).await {
                        error_with_peers!(
                            "failed to produce and publish own attestations: {error:?}"
                        );
                    }

                    if self.sync_committee_duty_starts_at(tick, SyncCommitteeDuty::Messages)
                        && let Err(error) =
                            self.publish_sync_committee_messages(&beacon_nodes).await
                    {
                        error_with_peers!(
                            "failed to produce and publish own sync_committee messages: {error:?}"
                        );
                    }
                }
            }
            TickKind::Aggregate => {
                let _timer = self
                    .metrics
                    .as_ref()
                    .map(|metrics| metrics.validator_aggregate_tick_times.start_timer());

                match self
                    .wait_for_fully_validated_head(
                        beacon_nodes.clone(),
                        &wait_group,
                        tick,
                        HeadDuty::Attest,
                    )
                    .await
                {
                    Some(beacon_nodes) => {
                        self.publish_aggregates_and_proofs(&beacon_nodes).await;

                        if self
                            .sync_committee_duty_starts_at(tick, SyncCommitteeDuty::Contributions)
                        {
                            self.publish_messages_then_contributions(&beacon_nodes)
                                .await;
                        }
                    }
                    // The messages were signed for a head that was validated, and contributions
                    // aggregate those rather than vote for the head of this tick.
                    None if self.published_own_sync_committee_messages_for.is_some()
                        && self.sync_committee_duty_starts_at(
                            tick,
                            SyncCommitteeDuty::Contributions,
                        ) =>
                    {
                        self.publish_contributions_and_proofs(&beacon_nodes).await;
                    }
                    None => {}
                }
            }
            TickKind::PayloadAttest => {
                // Payload attestations report timeliness, not validity.
                // An optimistic head does not stop them.
                if let Err(error) = self.attest_payload(&beacon_nodes).await {
                    error_with_peers!(
                        "failed to produce and publish own payload attestations: {error:?}"
                    );
                }
            }
            _ => {}
        }

        if misc::is_epoch_start::<P>(slot)
            && tick.is_end_of_slot::<P>(&self.chain_source.chain_config)
        {
            self.spawn_pruning(slot);
        }

        self.last_tick = Some(tick);

        Ok(())
    }

    #[instrument(level = "debug", skip_all)]
    async fn safe_slot_head(&self, slot: Slot) -> Option<LocalHead<P>> {
        self.slot_head(slot)
            .await
            .map(Result::ok)
            .map_err(|error| error_with_peers!("state transition to slot {slot} failed: {error:?}"))
            .unwrap_or_default()
    }

    // The nested `Result` is inspired by `sled`:
    // <https://sled.rs/errors.html#making-unhandled-errors-unrepresentable>
    #[instrument(level = "debug", skip_all, fields(slot = slot))]
    async fn slot_head(&self, slot: Slot) -> Result<Result<LocalHead<P>, HeadFarBehind>> {
        let Some(controller) = self.chain_source.controller() else {
            bail!("the built-in beacon node does not serve duties");
        };

        let Some(head) = controller.head_before_or_at(slot) else {
            bail!("fork choice has no block at or before slot {slot}");
        };

        let head_slot = head.slot();
        let head_epoch = misc::compute_epoch_at_slot::<P>(head_slot);
        let current_epoch = misc::compute_epoch_at_slot::<P>(slot);

        if head_epoch.saturating_add(1) < current_epoch
            && self.any_peer_ahead_of(head_slot).unwrap_or(true)
        {
            let error = if controller.finished_initial_forward_sync() {
                HeadFarBehind::OutOfSync {
                    head_slot,
                    head_epoch,
                    slot,
                    current_epoch,
                }
            } else {
                HeadFarBehind::Syncing {
                    head_slot,
                    head_epoch,
                    slot,
                    current_epoch,
                }
            };

            return Ok(Err(error));
        }

        self.slot_head_at(controller, &head, slot).await.map(Ok)
    }

    // `LocalHead` for `head` with its state advanced to `slot`.
    // The built-in beacon node computes duties from the state, so an older head must be advanced.
    async fn slot_head_at(
        &self,
        controller: &ApiController<P, W>,
        head: &ChainLink<P>,
        slot: Slot,
    ) -> Result<LocalHead<P>> {
        let beacon_state = if head.slot() < slot {
            let controller = controller.clone_arc();
            let block_root = head.block_root;

            tokio::task::spawn_blocking(move || {
                controller.preprocessed_state_post_block_blocking(block_root, slot)
            })
            .await??
        } else {
            controller.state_by_chain_link(head)
        };

        let slot_head = SlotHead::from_state(
            self.chain_source.chain_config.clone_arc(),
            slot,
            head.block_root,
            beacon_state.as_ref(),
        );

        Ok((slot_head, beacon_state))
    }

    fn any_peer_ahead_of(&self, head_slot: Slot) -> Option<bool> {
        const MIN_PEERS_TO_CHECK: usize = 3;

        let peer_head_slots = self
            .network_globals
            .as_ref()?
            .peers
            .read()
            .connected_peers()
            .filter_map(|(_, peer_info)| match peer_info.sync_status() {
                SyncStatus::Synced { info }
                | SyncStatus::Advanced { info }
                | SyncStatus::Behind { info } => Some(info.head_slot),
                SyncStatus::IrrelevantPeer | SyncStatus::Unknown => None,
            })
            .collect::<Vec<_>>();

        if peer_head_slots.len() < MIN_PEERS_TO_CHECK {
            return None;
        }

        peer_head_slots
            .into_iter()
            .max()
            .map(|max_peer_head_slot| max_peer_head_slot > head_slot)
    }

    /// <https://github.com/ethereum/consensus-specs/blob/b2f42bf4d79432ee21e2f2b3912ff4bbf7898ada/specs/phase0/validator.md#block-proposal>
    #[expect(clippy::too_many_lines)]
    #[instrument(level = "debug", skip_all)]
    async fn propose(&mut self, beacon_nodes: &BeaconNodes<P, W>) -> Result<()> {
        let slot_head = beacon_nodes.head();

        if slot_head.slot() == GENESIS_SLOT {
            // All peers should already have the genesis block.
            // It would fail multiple validations if it were published like non-genesis blocks.
            return Ok(());
        }

        let (proposer_index, public_key) = match beacon_nodes.state() {
            Some(beacon_state) => {
                let proposer_index =
                    tokio::task::block_in_place(|| slot_head.proposer_index(beacon_state))?;

                let public_key = accessors::public_key(beacon_state.as_ref(), proposer_index)?;

                (proposer_index, *public_key)
            }
            None => {
                let Some(proposer) = self
                    .own_proposer_from_duties(beacon_nodes, slot_head)
                    .await?
                else {
                    return Ok(());
                };

                proposer
            }
        };

        let signer_snapshot = self.signer.load();

        if !signer_snapshot.has_key(public_key) {
            return Ok(());
        }

        if let Some(doppelganger_protection) = self
            .doppelganger_protection
            .as_deref()
            .map(DoppelgangerProtection::load)
            && !doppelganger_protection_permits::<P>(
                &doppelganger_protection,
                "proposer",
                slot_head.slot(),
                public_key,
            )
        {
            return Ok(());
        }

        info_with_peers!(
            "starting block proposal task for validator {proposer_index} at slot {}",
            slot_head.slot()
        );

        let slot = slot_head.slot();

        pq_telemetry::proposal_duty_known(slot, proposer_index);

        let _propose_timer = self
            .metrics
            .as_ref()
            .map(|metrics| metrics.validator_propose_times.start_timer());

        let graffiti = self
            .proposer_configs
            .graffiti_bytes(public_key)?
            .or_else(|| self.next_graffiti());

        let Some(randao_reveal) = self
            .sign_randao_reveal(&signer_snapshot, beacon_nodes, proposer_index, public_key)
            .await
        else {
            pq_telemetry::proposal_duty_failed(slot, proposer_index, DutyFailure::Signing);
            return Ok(());
        };

        // Before Gloas a bid needs a registration, which is only sent with a builder, so only
        // local payloads are wanted from a remote node without one.
        let builder_boost_factor = if slot_head.phase() >= Phase::Gloas
            || beacon_nodes.has_local_node()
            || self.chain_source.registers_with_builder()
        {
            self.proposer_configs.builder_boost_factor(public_key)
        } else {
            Uint256::ZERO
        };

        let min_bid = self.proposer_configs.builder_min_bid(public_key);

        // Bids are requested from the configured builders, under request auths signed here.
        let builders = if slot_head.phase() >= Phase::Gloas {
            self.builder_entries(&signer_snapshot, public_key, slot_head.slot())
                .await
        } else {
            ContiguousList::default()
        };

        info_with_peers!(
            "block producer starting block production task at slot {}",
            slot_head.slot()
        );

        let ProducedBlock {
            block: validator_blinded_block,
            kzg_proofs: block_proofs,
            blobs: block_blobs,
            envelope_contents,
            builder_url,
        } = match beacon_nodes
            .produce_block(
                slot_head.slot(),
                &randao_reveal,
                graffiti,
                builder_boost_factor,
                min_bid,
                &builders,
            )
            .await
        {
            Ok(produced) => produced,
            Err(error) => {
                warn_with_peers!(
                    "validator {proposer_index} skipping beacon block proposal in slot {}: {error}",
                    slot_head.slot(),
                );
                pq_telemetry::proposal_duty_failed(slot, proposer_index, DutyFailure::Construction);
                return Ok(());
            }
        };

        info_with_peers!(
            "block producer finished block production task at slot {}",
            slot_head.slot()
        );

        let (block_slot, block_proposer_index) = match &validator_blinded_block {
            ValidatorBlindedBlock::BlindedBeaconBlock(block) => {
                (block.slot(), block.proposer_index())
            }
            ValidatorBlindedBlock::BeaconBlock(block) => (block.slot(), block.proposer_index()),
        };

        // The head may have changed since the duty was looked up.
        if (block_slot, block_proposer_index) != (slot_head.slot(), proposer_index) {
            warn_with_peers!(
                "beacon node produced a block for slot {block_slot} and proposer \
                 {block_proposer_index} where slot {} and proposer {proposer_index} were expected",
                slot_head.slot(),
            );

            pq_telemetry::proposal_duty_failed(slot, proposer_index, DutyFailure::Reorg);
            return Ok(());
        }

        let published = match validator_blinded_block {
            ValidatorBlindedBlock::BlindedBeaconBlock(blinded_block) => {
                let block_root = blinded_block.hash_tree_root();

                let Some(signed_block) = slot_head
                    .sign_blinded_beacon_block(
                        &self.signer,
                        blinded_block,
                        public_key,
                        self.slashing_protector.clone_arc(),
                    )
                    .await
                else {
                    pq_telemetry::proposal_duty_failed(slot, proposer_index, DutyFailure::Signing);
                    return Ok(());
                };

                pq_telemetry::proposal_duty_signed(slot, proposer_index, block_root);

                info_with_peers!(
                    "validator {proposer_index} proposing beacon block with root {block_root:?} \
                     in slot {} using the builder API",
                    slot_head.slot(),
                );

                beacon_nodes.publish_blinded_block(&signed_block).await
            }
            ValidatorBlindedBlock::BeaconBlock(block) => {
                let block_root = block.hash_tree_root();
                let builder_index = block.payload_bid().map(|bid| bid.builder_index);

                let Some(signed_block) = slot_head
                    .sign_beacon_block(
                        &self.signer,
                        block,
                        public_key,
                        self.slashing_protector.clone_arc(),
                    )
                    .await
                    .map(Arc::new)
                else {
                    pq_telemetry::proposal_duty_failed(slot, proposer_index, DutyFailure::Signing);
                    return Ok(());
                };

                pq_telemetry::proposal_duty_signed(slot, proposer_index, block_root);

                if let Some(builder_index) = builder_index
                    && builder_index != BUILDER_INDEX_SELF_BUILD
                {
                    info_with_peers!(
                        "validator {proposer_index} proposing beacon block with root {block_root:?} \
                         in slot {} using builder {builder_index}",
                        slot_head.slot(),
                    );
                } else {
                    info_with_peers!(
                        "validator {proposer_index} proposing beacon block with root {block_root:?} \
                         in slot {}",
                        slot_head.slot(),
                    );
                }

                debug_with_peers!("beacon block: {signed_block:?}");

                beacon_nodes
                    .publish_block(
                        &signed_block,
                        block_proofs.as_ref(),
                        block_blobs.as_ref(),
                        builder_url.as_ref(),
                    )
                    .await
            }
        };

        if let Err(error) = published {
            // The block producer has already logged why the builder did not publish the block.
            if error.downcast_ref::<BlindedBlockNotPublished>().is_none() {
                warn_with_peers!("failed to publish beacon block: {error:?}");
            }

            pq_telemetry::proposal_duty_failed(slot, proposer_index, DutyFailure::Publication);
            return Ok(());
        }

        pq_telemetry::proposal_duty_publish_returned(slot, proposer_index);

        // A self-built payload is revealed after the block, so the payload timeliness committee
        // has seen the bid before the payload arrives.
        if let Some(EnvelopeContents {
            envelope,
            kzg_proofs,
            blobs,
        }) = envelope_contents
        {
            let Some(signed_envelope) = self
                .sign_execution_payload_envelope(&signer_snapshot, slot_head, envelope, public_key)
                .await
            else {
                return Ok(());
            };

            debug_with_peers!(
                "validator {proposer_index} publishing execution payload envelope for block {:?} \
                 in slot {}",
                signed_envelope.block_root(),
                slot_head.slot(),
            );

            if let Err(error) = beacon_nodes
                .publish_execution_payload_envelope(&signed_envelope, &kzg_proofs, &blobs)
                .await
            {
                warn_with_peers!("failed to publish execution payload envelope: {error:?}");
                return Ok(());
            }
        }

        if let Some(metrics) = self.metrics.as_ref() {
            metrics.validator_propose_successes.inc();
        }

        Ok(())
    }

    async fn sign_randao_reveal(
        &self,
        signer_snapshot: &Snapshot,
        beacon_nodes: &BeaconNodes<P, W>,
        proposer_index: ValidatorIndex,
        public_key: PublicKeyBytes,
    ) -> Option<RandaoReveal> {
        let slot_head = beacon_nodes.head();

        if slot_head.phase() >= Phase::Izar {
            // <https://github.com/ethereum/consensus-specs/blob/v1.7.2/specs/izar/validator.md#randao-reveal>
            let slot = slot_head.slot();

            let Some(pq_key) = signer_snapshot.pq_key(public_key) else {
                warn_with_peers!("validator {proposer_index} cannot propose: it has no PQ keys");
                return None;
            };

            // The number of VRF slots is part of the root, so a wrong one shows up here.
            if let Some(BeaconState::Izar(state)) = beacon_nodes.state().map(Arc::as_ref)
                && state.validators.vrf_root(proposer_index).ok() != Some(pq_key.vrf_root())
            {
                error_with_peers!(
                    "validator {proposer_index} cannot propose in slot {slot}: \
                     its VRF root differs from the one in the state (check --vrf-slots, and if \
                     --vrf-state-url was wrong, delete the key's .vrf file in pq_keys)",
                );
                return None;
            }

            let Some(proof) = pq_key.vrf_proof(slot) else {
                error_with_peers!(
                    "validator {proposer_index} cannot propose: its VRF key does not cover slot {slot}",
                );
                return None;
            };

            return Some(Arc::new(proof).into());
        }

        let epoch = slot_head.current_epoch();

        let result = signer_snapshot
            .sign_without_slashing_protection::<P>(
                SigningMessage::RandaoReveal { epoch },
                SignForSingleFork::<P>::signing_root_from_fork_info(
                    &RandaoEpoch::from(epoch),
                    &self.chain_source.chain_config,
                    slot_head.fork_info,
                ),
                Some(slot_head.fork_info),
                public_key,
            )
            .await;

        match result {
            Ok(signature) => Some(SignatureBytes::from(signature).into()),
            Err(error) => {
                warn_with_peers!(
                    "failed to sign RANDAO reveal (epoch: {epoch}, public_key: {public_key}): \
                    {error:?}",
                );

                None
            }
        }
    }

    async fn own_proposer_from_duties(
        &self,
        beacon_nodes: &BeaconNodes<P, W>,
        slot_head: &SlotHead<P>,
    ) -> Result<Option<(ValidatorIndex, PublicKeyBytes)>> {
        let slot = slot_head.slot();
        let epoch = slot_head.current_epoch();

        let validator_indices = self.own_duties.validator_indices.sorted();

        let Some(first_index) = validator_indices.first().copied() else {
            return Ok(None);
        };

        let dependent_epoch = proposer_dependent_epoch(&self.chain_source.chain_config, epoch);

        // The attester cache shares the root, but nodes unreachable at the epoch's start leave it
        // empty; the head events or a request report it either way.
        let dependent_root = match self
            .own_duties
            .beacon_committee_members
            .cached_dependent_root(dependent_epoch)
            .await
        {
            Some(dependent_root) => dependent_root,
            None => {
                beacon_nodes
                    .dependent_root(dependent_epoch, first_index)
                    .await?
            }
        };

        if let Some(proposer) = self
            .own_duties
            .proposer_duties
            .get_at_slot::<P>(dependent_root, slot)
            .await
        {
            return Ok(Some(proposer));
        }

        // Fetches unless held under this root, as after a reorg or from a node reporting another.
        let mut fetched = self
            .own_duties
            .proposer_duties
            .init_at_epoch(beacon_nodes, epoch, dependent_root, &validator_indices)
            .await?;

        // Duties a node reports under another root still serve this slot while the nodes disagree.
        Ok(fetched.remove(&slot))
    }

    async fn sign_execution_payload_envelope(
        &self,
        signer_snapshot: &Snapshot,
        slot_head: &SlotHead<P>,
        envelope: ExecutionPayloadEnvelope<P>,
        public_key: PublicKeyBytes,
    ) -> Option<Arc<SignedExecutionPayloadEnvelope<P>>> {
        let signing_root = envelope
            .message()
            .signing_root_from_fork_info(&self.chain_source.chain_config, slot_head.fork_info);

        if slot_head.phase() >= Phase::Izar {
            let signature = slot_head
                .sign_pq_message(
                    signer_snapshot,
                    &SigningTriple {
                        message: SigningMessage::from(&envelope),
                        signing_root,
                        public_key,
                    },
                    &self.slashing_protector,
                )
                .await?;

            return envelope.with_signature(signature.into()).map(Arc::new);
        }
        let result = signer_snapshot
            .sign_without_slashing_protection(
                SigningMessage::from(&envelope),
                signing_root,
                Some(slot_head.fork_info),
                public_key,
            )
            .await;

        match result {
            Ok(signature) => envelope
                .with_signature(OwnedSignature::Bls(signature.into()))
                .map(Arc::new),
            Err(error) => {
                warn_with_peers!(
                    "failed to sign execution payload envelope (slot: {}, public_key: {public_key}): \
                    {error:?}",
                    slot_head.slot(),
                );

                None
            }
        }
    }

    /// See:
    /// - <https://github.com/ethereum/consensus-specs/blob/b2f42bf4d79432ee21e2f2b3912ff4bbf7898ada/specs/phase0/validator.md#attesting>
    /// - <https://github.com/ethereum/consensus-specs/blob/b2f42bf4d79432ee21e2f2b3912ff4bbf7898ada/specs/phase0/validator.md#attestation-aggregation>
    #[expect(clippy::too_many_lines)]
    #[instrument(level = "debug", skip_all)]
    async fn attest_and_start_aggregating(
        &mut self,
        beacon_nodes: &BeaconNodes<P, W>,
    ) -> Result<()> {
        let slot_head = beacon_nodes.head();

        // Skip attesting if validators already attested at slot
        if self.attested_in_current_slot() {
            return Ok(());
        }

        let timer = self
            .metrics
            .as_ref()
            .map(|metrics| metrics.validator_attest_times.start_timer());

        let Some((own_members, needs_to_update_subscriptions)) = self
            .own_duties
            .beacon_committee_members
            .get_or_init_at_slot(
                self.chain_source.controller(),
                beacon_nodes.state(),
                slot_head.slot(),
                &self.own_duties.validator_indices.sorted(),
            )
            .await?
        else {
            return Ok(());
        };

        if needs_to_update_subscriptions
            && let Err(error) = beacon_nodes
                .subscribe_to_beacon_committees(
                    slot_head.slot(),
                    &own_members
                        .iter()
                        .copied()
                        .map(Into::into)
                        .collect::<Vec<_>>(),
                )
                .await
        {
            warn_with_peers!("failed to update beacon committee subscriptions: {error:?}");
        }

        let own_singular_attestations = self
            .own_singular_attestations(slot_head, &own_members, beacon_nodes)
            .await;

        if own_singular_attestations.is_empty() {
            prometheus_metrics::stop_and_discard(timer);
            return Ok(());
        }

        info_with_peers!(
            "validators [{}] attesting in slot {}",
            own_singular_attestations
                .iter()
                .map(|a| a.validator_index)
                .join(", "),
            slot_head.slot(),
        );

        for own_attestation in own_singular_attestations {
            let OwnAttestation {
                validator_index,
                attestation,
                ..
            } = own_attestation;

            let committee_index = misc::committee_index(attestation);

            debug_with_peers!(
                "validator {} of committee {} attesting in slot {}: {:?}",
                validator_index,
                committee_index,
                slot_head.slot(),
                attestation,
            );
        }

        if let Err(error) = beacon_nodes
            .publish_singular_attestations(own_singular_attestations)
            .await
        {
            warn_with_peers!("failed to publish attestations: {error:?}");
        }

        prometheus_metrics::stop_and_record(timer);

        let own_members = own_members
            .iter()
            .map(|member| ((member.committee_index, member.validator_index), member))
            .collect::<HashMap<_, _>>();

        self.own_aggregators = own_singular_attestations
            .iter()
            .filter_map(|own_attestation| {
                let committee_index = misc::committee_index(&own_attestation.attestation);

                let member =
                    own_members.get(&(committee_index, own_attestation.validator_index))?;

                let BeaconCommitteeMember {
                    public_key,
                    validator_index,
                    position_in_committee,
                    is_aggregator,
                    selection_proof,
                    ..
                } = **member;

                if !is_aggregator {
                    return None;
                }

                let aggregator = Aggregator {
                    aggregator_index: validator_index,
                    position_in_committee,
                    public_key,
                    selection_proof,
                };

                let data = own_attestation.attestation.data();
                let key = AttestationKey {
                    data,
                    committee_index,
                };

                Some((key, aggregator))
            })
            .pipe(group_into_btreemap);

        Ok(())
    }

    #[expect(clippy::too_many_lines)]
    #[instrument(level = "debug", skip_all)]
    async fn publish_aggregates_and_proofs(&self, beacon_nodes: &BeaconNodes<P, W>) {
        let slot_head = beacon_nodes.head();
        let config = &self.chain_source.chain_config;
        let (triples, proofs): (Vec<_>, Vec<_>) = self
            .own_aggregators
            .iter()
            .map(|(key, aggregators)| {
                let beacon_nodes = &beacon_nodes;

                async move {
                    let aggregate = match beacon_nodes
                        .aggregate_attestation(key.data, key.committee_index)
                        .await
                    {
                        Ok(aggregate) => aggregate,
                        Err(error) => {
                            warn_with_peers!(
                                "failed to obtain an aggregate attestation for committee {} \
                                 in slot {}: {error:?}",
                                key.committee_index,
                                key.data.slot,
                            );
                            return vec![];
                        }
                    };

                    aggregators
                        .iter()
                        .filter_map(|aggregator| {
                            let Aggregator {
                                aggregator_index,
                                position_in_committee,
                                public_key,
                                selection_proof,
                            } = *aggregator;

                            if !aggregated_by(&aggregate, position_in_committee)? {
                                return None;
                            }

                            let aggregate_and_proof = match aggregate.clone() {
                                Attestation::Phase0(aggregate) => {
                                    AggregateAndProof::from(Phase0AggregateAndProof {
                                        aggregator_index,
                                        aggregate,
                                        selection_proof,
                                    })
                                }
                                Attestation::Electra(aggregate) => {
                                    AggregateAndProof::from(ElectraAggregateAndProof {
                                        aggregator_index,
                                        aggregate,
                                        selection_proof,
                                    })
                                }
                                Attestation::Gloas(aggregate) => {
                                    AggregateAndProof::from(GloasAggregateAndProof {
                                        aggregator_index,
                                        aggregate,
                                        selection_proof,
                                    })
                                }
                                Attestation::Single(_)
                                | Attestation::Izar(_)
                                | Attestation::IzarSingle(_) => return None,
                            };

                            let triple = SigningTriple {
                                message: SigningMessage::AggregateAndProof(Box::new(
                                    aggregate_and_proof.clone(),
                                )),
                                signing_root: aggregate_and_proof
                                    .signing_root_from_fork_info(config, slot_head.fork_info),
                                public_key,
                            };

                            Some((triple, aggregate_and_proof))
                        })
                        .collect_vec()
                }
            })
            .collect::<FuturesOrdered<_>>()
            .collect::<Vec<_>>()
            .await
            .into_iter()
            .flatten()
            .unzip();

        let signer_snapshot = self.signer.load();

        let sign_result = signer_snapshot
            .sign_triples_without_slashing_protection(triples, Some(slot_head.fork_info))
            .await;

        let signatures = match sign_result {
            Ok(signature) => signature,
            Err(error) => {
                warn_with_peers!("failed to sign aggregates and proofs: {error:?}");
                return;
            }
        };

        let aggregates_and_proofs = signatures
            .zip(proofs)
            .map(|(signature, message)| {
                let aggregate_and_proof = match message {
                    AggregateAndProof::Phase0(message) => {
                        SignedAggregateAndProof::from(Phase0SignedAggregateAndProof {
                            message,
                            signature: signature.into(),
                        })
                    }
                    AggregateAndProof::Electra(message) => {
                        SignedAggregateAndProof::from(ElectraSignedAggregateAndProof {
                            message,
                            signature: signature.into(),
                        })
                    }
                    AggregateAndProof::Gloas(message) => {
                        SignedAggregateAndProof::from(GloasSignedAggregateAndProof {
                            message,
                            signature: signature.into(),
                        })
                    }
                };

                debug_with_peers!("constructed aggregate and proof: {aggregate_and_proof:?}");

                aggregate_and_proof
            })
            .collect_vec();

        let Some(aggregate_and_proof) = aggregates_and_proofs.first() else {
            return;
        };

        info_with_peers!(
            "validators [{}] aggregating in slot {}",
            aggregates_and_proofs
                .iter()
                .map(SignedAggregateAndProof::aggregator_index)
                .join(", "),
            aggregate_and_proof.slot(),
        );

        let aggregates_and_proofs = aggregates_and_proofs
            .into_iter()
            .map(Arc::new)
            .collect_vec();

        if let Err(error) = beacon_nodes
            .publish_aggregates_and_proofs(&aggregates_and_proofs)
            .await
        {
            warn_with_peers!("failed to publish aggregates and proofs: {error:?}");
        }
    }

    async fn beacon_nodes_at(
        &self,
        slot: Slot,
        wait_group: &W,
    ) -> Result<Option<BeaconNodes<P, W>>> {
        let beacon_nodes = match &self.chain_source.chain {
            Chain::Local(_) => match self.slot_head(slot).await? {
                Ok((slot_head, beacon_state)) => {
                    Some(self.local_beacon_node(slot_head, beacon_state, wait_group)?)
                }
                Err(head_far_behind) => {
                    warn_with_peers!("{head_far_behind}");
                    None
                }
            },
            Chain::Remote(remote_beacon_nodes) => {
                let nodes = self.remote_nodes_at(remote_beacon_nodes, slot);
                let slot_head = nodes.slot_head::<P>(slot);

                if slot_head.is_none() {
                    warn_with_peers!(
                        "no beacon node given with --beacon-node-urls reported a head recent \
                         enough to perform duties for slot {slot}",
                    );
                }

                slot_head.map(|slot_head| BeaconNodes::Remote { nodes, slot_head })
            }
        };

        Ok(beacon_nodes)
    }

    fn sync_committee_due_bps(&self, slot: Slot, duty: SyncCommitteeDuty) -> u64 {
        let config = &self.chain_source.chain_config;
        let phase = config.phase_at_slot::<P>(slot);

        match duty {
            SyncCommitteeDuty::Messages => config.sync_message_due_bps_at(phase),
            SyncCommitteeDuty::Contributions => config.contribution_due_bps_at(phase),
        }
    }

    // Whether the duty runs on the `Attest` or `Aggregate` tick itself.
    // It does when its due point is that tick's start, as on every predefined network.
    fn sync_committee_duty_starts_at(&self, tick: Tick, duty: SyncCommitteeDuty) -> bool {
        let interval_kind = match duty {
            SyncCommitteeDuty::Messages => TickKind::Attest,
            SyncCommitteeDuty::Contributions => TickKind::Aggregate,
        };

        let interval_tick = Tick {
            slot: tick.slot,
            kind: interval_kind,
        };

        tick == interval_tick
            && interval_tick.starts_at_due_bps::<P>(
                &self.chain_source.chain_config,
                self.sync_committee_due_bps(tick.slot, duty),
            )
    }

    // Other due points fall inside some emitted tick.
    // That tick sets a timer, and the duty runs when it fires.
    fn schedule_sync_committee_duties(&self, tick: Tick, wait_group: &W) {
        let config = &self.chain_source.chain_config;

        for duty in [
            SyncCommitteeDuty::Messages,
            SyncCommitteeDuty::Contributions,
        ] {
            let due_bps = self.sync_committee_due_bps(tick.slot, duty);

            let runs_on_interval_tick =
                [TickKind::Attest, TickKind::Aggregate]
                    .into_iter()
                    .any(|kind| {
                        self.sync_committee_duty_starts_at(
                            Tick {
                                slot: tick.slot,
                                kind,
                            },
                            duty,
                        )
                    });

            if runs_on_interval_tick || !tick.spans_due_bps::<P>(config, due_bps) {
                continue;
            }

            let delay = SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .map(|now| {
                    clock::duration_until_due_bps(
                        config,
                        self.chain_source.genesis_time,
                        tick.slot,
                        due_bps,
                        now,
                    )
                })
                .unwrap_or_default();

            let internal_tx = self.internal_tx.clone();
            let wait_group = wait_group.clone();
            let slot = tick.slot;

            tokio::spawn(async move {
                tokio::time::sleep(delay).await;
                InternalMessage::SyncCommitteeDue { slot, duty }.send(&internal_tx);
                drop(wait_group);
            });
        }
    }

    async fn perform_sync_committee_duty(
        &mut self,
        slot: Slot,
        duty: SyncCommitteeDuty,
    ) -> Result<()> {
        // A timer from a slot that has already ended.
        let Some(tick) = self.last_tick.filter(|tick| tick.slot == slot) else {
            return Ok(());
        };

        let wait_group = W::default();

        let Some(beacon_nodes) = self.beacon_nodes_at(slot, &wait_group).await? else {
            return Ok(());
        };

        let validated_beacon_nodes = self
            .wait_for_fully_validated_head(
                beacon_nodes.clone(),
                &wait_group,
                tick,
                HeadDuty::Attest,
            )
            .await;

        match (duty, validated_beacon_nodes) {
            (SyncCommitteeDuty::Messages, Some(beacon_nodes)) => {
                self.publish_sync_committee_messages(&beacon_nodes).await?;
            }
            (SyncCommitteeDuty::Contributions, Some(beacon_nodes)) => {
                self.publish_messages_then_contributions(&beacon_nodes)
                    .await;
            }
            // As on the `Aggregate` tick, contributions aggregate messages already signed.
            (SyncCommitteeDuty::Contributions, None)
                if self.published_own_sync_committee_messages_for.is_some() =>
            {
                self.publish_contributions_and_proofs(&beacon_nodes).await;
            }
            (_, None) => {}
        }

        Ok(())
    }

    // Contributions aggregate this slot's own messages.
    // With equal due points the messages may not have run yet, so run them first.
    // They are published at most once per slot.
    async fn publish_messages_then_contributions(&mut self, beacon_nodes: &BeaconNodes<P, W>) {
        if let Err(error) = self.publish_sync_committee_messages(beacon_nodes).await {
            error_with_peers!(
                "failed to produce and publish own sync_committee messages: {error:?}"
            );
        }

        self.publish_contributions_and_proofs(beacon_nodes).await;
    }

    /// <https://github.com/ethereum/consensus-specs/blob/v1.1.1/specs/altair/validator.md#broadcast-sync-committee-message>
    #[instrument(level = "debug", skip_all)]
    async fn publish_sync_committee_messages(
        &mut self,
        beacon_nodes: &BeaconNodes<P, W>,
    ) -> Result<()> {
        let slot_head = beacon_nodes.head();

        // > To reduce complexity during the Altair fork, sync committees are not expected to
        // > produce signatures for `compute_epoch_at_slot(ALTAIR_FORK_EPOCH) - 1`.
        if !slot_head.has_sync_committee() {
            return Ok(());
        }

        if self
            .published_own_sync_committee_messages_for
            .as_ref()
            .is_some_and(|published| published.slot() == slot_head.slot())
        {
            return Ok(());
        }

        let Some(members) = self
            .sync_committee_members(beacon_nodes, slot_head.slot())
            .await
        else {
            // Without a validator index there are no duties to prefetch and nothing to sign.
            if !self.own_duties.validator_indices.sorted().is_empty() {
                warn_with_peers!(
                    "no sync committee duties were prefetched for slot {}, so no sync committee \
                     message will be produced",
                    slot_head.slot(),
                );
            }

            return Ok(());
        };

        if members.is_empty() {
            self.published_own_sync_committee_messages_for = Some(slot_head.clone());
            return Ok(());
        }

        let beacon_block_root = match beacon_nodes.head_block_root().await {
            Ok(beacon_block_root) => beacon_block_root,
            Err(error) => {
                warn_with_peers!(
                    "failed to obtain a head block root for sync committee messages in slot {}: \
                     {error:?}",
                    slot_head.slot(),
                );
                return Ok(());
            }
        };

        let own_messages = self
            .own_sync_committee_messages(slot_head, beacon_block_root, &members)
            .await;

        for (subcommittee_index, messages) in &own_messages {
            if !messages.is_empty() {
                info_with_peers!(
                    "validators [{}] participating in sync subcommittee {subcommittee_index} in slot {}",
                    messages.iter().map(|m| m.validator_index).join(", "),
                    slot_head.slot(),
                );
            }

            for sync_committee_message in messages {
                debug_with_peers!(
                    "validator {} publishing sync committee message (subnet_id: {}): {:?}",
                    sync_committee_message.validator_index,
                    subcommittee_index,
                    sync_committee_message,
                );
            }
        }

        if let Err(error) = beacon_nodes
            .publish_sync_committee_messages(&own_messages)
            .await
        {
            warn_with_peers!("failed to publish sync committee messages: {error:?}");
        }

        self.published_own_sync_committee_messages_for = Some(slot_head.clone());
        self.own_sync_committee_message_root = Some(beacon_block_root);

        Ok(())
    }

    async fn sync_committee_members(
        &self,
        beacon_nodes: &BeaconNodes<P, W>,
        slot: Slot,
    ) -> Option<Vec<SyncCommitteeMember>> {
        self.cached_sync_committee_members(beacon_nodes, slot)
            .await
            .map(|members| {
                // A key removed at runtime must not fail the whole signing batch.
                let signer_snapshot = self.signer.load();

                members
                    .iter()
                    .filter(|member| signer_snapshot.has_key(member.public_key))
                    .copied()
                    .collect()
            })
    }

    async fn cached_sync_committee_members(
        &self,
        beacon_nodes: &BeaconNodes<P, W>,
        slot: Slot,
    ) -> Option<Arc<[SyncCommitteeMember]>> {
        if let Some(members) = self
            .own_duties
            .sync_committee_members
            .get_at_slot::<P>(slot)
            .await
        {
            return Some(members);
        }

        // A restart may reach the deadline before the prefetch; only the built-in beacon node
        // answers from its state in time.
        if !beacon_nodes.has_local_node() {
            return None;
        }

        let validator_indices = self.own_duties.validator_indices.sorted();

        match self
            .own_duties
            .sync_committee_members
            .get_or_init_at_slot(
                &self.chain_source.chain_config,
                beacon_nodes,
                slot,
                &validator_indices,
            )
            .await
        {
            Ok(members) => members,
            Err(error) => {
                warn_with_peers!(
                    "failed to obtain sync committee duties for slot {slot}: {error:?}"
                );
                None
            }
        }
    }

    /// <https://github.com/ethereum/consensus-specs/blob/v1.1.1/specs/altair/validator.md#broadcast-sync-committee-contribution>
    #[instrument(level = "debug", skip_all)]
    async fn publish_contributions_and_proofs(&self, beacon_nodes: &BeaconNodes<P, W>) {
        if let Some(controller) = self.chain_source.controller()
            && !controller.is_forward_synced()
        {
            return;
        }

        // The messages voted for the head of the slot they were signed in, which the
        // contributions must aggregate.
        let slot_head = self
            .published_own_sync_committee_messages_for
            .as_ref()
            .unwrap_or_else(|| beacon_nodes.head());

        if !slot_head.has_sync_committee() {
            return;
        }

        let Some(members) = self
            .sync_committee_members(beacon_nodes, slot_head.slot())
            .await
        else {
            return;
        };

        if members.is_empty() {
            return;
        }

        let beacon_block_root = self
            .own_sync_committee_message_root
            .unwrap_or(slot_head.beacon_block_root);

        let contributions = self
            .own_contributions_and_proofs(beacon_nodes, slot_head, beacon_block_root, &members)
            .await;

        if contributions.is_empty() {
            return;
        }

        info_with_peers!(
            "validators [{}] aggregating in sync committee in slot {}",
            contributions
                .iter()
                .map(|c| c.message.aggregator_index)
                .join(", "),
            slot_head.slot(),
        );

        for contribution_and_proof in &contributions {
            debug_with_peers!(
                "validator {} publishing sync committee contribution and proof: {:?}",
                contribution_and_proof.message.aggregator_index,
                contribution_and_proof,
            );
        }

        if let Err(error) = beacon_nodes
            .publish_contributions_and_proofs(&contributions)
            .await
        {
            warn_with_peers!("failed to publish contributions and proofs: {error:?}");
        }
    }

    #[instrument(level = "debug", skip_all)]
    async fn attest_payload(&self, beacon_nodes: &BeaconNodes<P, W>) -> Result<()> {
        let slot_head = beacon_nodes.head();
        let slot = slot_head.slot();

        if slot_head.phase() < Phase::Gloas {
            return Ok(());
        }

        // Skip attesting if validators already attested at slot
        if self.payload_attested_in_current_slot() {
            return Ok(());
        }

        let _timer = self
            .metrics
            .as_ref()
            .map(|metrics| metrics.validator_attest_payload_times.start_timer());

        let own_members = match self.chain_source.controller().zip(beacon_nodes.state()) {
            Some((controller, beacon_state)) => {
                let dependent_epoch =
                    ptc_dependent_epoch(&self.chain_source.chain_config, slot_head.current_epoch());
                let dependent_root = controller.dependent_root(beacon_state, dependent_epoch)?;

                self.own_duties
                    .ptc_members
                    .get_or_init_at_slot(
                        &self.chain_source.chain_config,
                        beacon_state,
                        dependent_root,
                        slot,
                        &self.own_duties.validator_indices.sorted(),
                    )
                    .await
            }
            None => {
                self.own_ptc_members_from_duties(beacon_nodes, slot_head)
                    .await?
            }
        };

        let Some(own_members) = own_members else {
            return Ok(());
        };

        if own_members.is_empty() {
            return Ok(());
        }

        // Skip attesting if no beacon node has seen a beacon block for the assigned slot
        let Some(data) = beacon_nodes.payload_attestation_data(slot).await? else {
            debug_with_peers!("no beacon block seen for slot {slot}; skipping payload attestation");
            return Ok(());
        };

        let own_payload_attestations = self
            .own_payload_attestations(beacon_nodes, data, &own_members)
            .await;

        if own_payload_attestations.is_empty() {
            return Ok(());
        }

        debug_with_peers!(
            "validators [{}] attesting to payload in slot {slot}",
            own_payload_attestations
                .iter()
                .map(|a| a.validator_index)
                .join(", "),
        );

        let messages = own_payload_attestations
            .iter()
            .copied()
            .map(|message| Arc::new(message).into())
            .collect::<Vec<_>>();

        if let Err(error) = beacon_nodes.publish_payload_attestations(&messages).await {
            warn_with_peers!("failed to publish payload attestations: {error:?}");
        }

        Ok(())
    }

    async fn own_ptc_members_from_duties(
        &self,
        beacon_nodes: &BeaconNodes<P, W>,
        slot_head: &SlotHead<P>,
    ) -> Result<Option<Arc<[PTCMember]>>> {
        let slot = slot_head.slot();
        let epoch = slot_head.current_epoch();

        let validator_indices = self.own_duties.validator_indices.sorted();

        let Some(first_index) = validator_indices.first().copied() else {
            return Ok(None);
        };

        // Attester duties for the epoch after the PTC's dependent epoch have the same root.
        let attester_epoch =
            ptc_dependent_epoch(&self.chain_source.chain_config, epoch).saturating_add(1);

        let dependent_root = match self
            .own_duties
            .beacon_committee_members
            .cached_dependent_root(attester_epoch)
            .await
        {
            Some(dependent_root) => dependent_root,
            None => {
                beacon_nodes
                    .dependent_root(attester_epoch, first_index)
                    .await?
            }
        };

        if let Some(members) = self
            .own_duties
            .ptc_members
            .get_at_slot(dependent_root, slot)
            .await
        {
            return Ok(Some(members));
        }

        let mut fetched = self
            .own_duties
            .ptc_members
            .init_at_epoch(beacon_nodes, epoch, dependent_root, &validator_indices)
            .await?;

        // A node may report another root for the same shuffling, as some do for the fork epoch.
        if let Some(members) = fetched.remove(&slot) {
            return Ok(Some(members));
        }

        Ok(self
            .own_duties
            .ptc_members
            .get_at_slot(dependent_root, slot)
            .await)
    }

    #[instrument(level = "debug", skip_all)]
    async fn attest_payload_early(&self, wait_group: &W, head: ChainLink<P>) {
        let Some(last_tick) = self.last_tick else {
            return;
        };

        if !(last_tick.slot == head.slot() && last_tick.is_before_payload_attesting_interval()) {
            return;
        }

        if self.payload_attested_in_current_slot() {
            return;
        }

        let Some(controller) = self.chain_source.controller() else {
            return;
        };

        // Before the deadline the vote is only cast once both the envelope and the blob data have
        // been seen.
        if !(controller.is_payload_verified(head.block_root)
            && controller
                .indices_of_missing_data_columns(&head.block)
                .is_empty())
        {
            return;
        }

        let beacon_state = controller.state_by_chain_link(&head);

        let slot_head = SlotHead::from_state(
            self.chain_source.chain_config.clone_arc(),
            head.slot(),
            head.block_root,
            beacon_state.as_ref(),
        );

        let beacon_nodes = match self.local_beacon_node(slot_head, beacon_state, wait_group) {
            Ok(beacon_nodes) => beacon_nodes,
            Err(error) => {
                warn_with_peers!("failed to attest to a payload early: {error}");
                return;
            }
        };

        if let Err(error) = self.attest_payload(&beacon_nodes).await {
            error_with_peers!("failed to produce and publish own payload attestations: {error:?}");
        }
    }

    #[instrument(level = "debug", skip_all)]
    async fn attest_gossip_block(&mut self, wait_group: &W, head: ChainLink<P>) {
        let Some(last_tick) = self.last_tick else {
            return;
        };

        if !(last_tick.slot == head.slot() && last_tick.is_before_attesting_interval()) {
            return;
        }

        // The early-publish paths act on the head of the built-in beacon node.
        let Some(controller) = self.chain_source.controller() else {
            return;
        };

        // Pre-Gloas only fully validated heads are sent here. Post-Gloas every head is.
        // Leave an unsettled one to the attesting tick, which waits for it.
        let full = duty_uses_full_node(
            controller,
            head.block_root,
            head.slot(),
            head.slot(),
            HeadDuty::Attest,
        );

        if !controller
            .node_payload_status(head.block_root, full)
            .is_some_and(PayloadStatus::is_valid)
        {
            return;
        }

        let beacon_state = controller.state_by_chain_link(&head);

        let slot_head = SlotHead::from_state(
            self.chain_source.chain_config.clone_arc(),
            head.slot(),
            head.block_root,
            beacon_state.as_ref(),
        );

        let beacon_nodes = match self.local_beacon_node(slot_head, beacon_state, wait_group) {
            Ok(BeaconNodes::Local(node)) => BeaconNodes::Local(node.with_full(full)),
            Ok(beacon_nodes) => beacon_nodes,
            Err(error) => {
                warn_with_peers!("failed to attest to a gossip block: {error}");
                return;
            }
        };

        self.attest_before_tick(&beacon_nodes).await;
    }

    async fn attest_remote_head(
        &mut self,
        node: Arc<RemoteBeaconNode>,
        slot: Slot,
        block_root: H256,
    ) {
        let Some(last_tick) = self.last_tick else {
            return;
        };

        if !(last_tick.slot == slot && last_tick.is_before_attesting_interval()) {
            return;
        }

        let Some(remote_beacon_nodes) = self.chain_source.remote_beacon_nodes() else {
            return;
        };

        // The node that streamed the head is the one known to hold its block, so it is asked first.
        let Some(nodes) = self
            .remote_nodes_at(remote_beacon_nodes, slot)
            .led_by(&node)
        else {
            return;
        };

        let Some(slot_head) = nodes.slot_head::<P>(slot) else {
            return;
        };

        // The cache has moved past the event; the newer head arrives with an event of its own.
        if slot_head.beacon_block_root != block_root {
            return;
        }

        let beacon_nodes = BeaconNodes::Remote { nodes, slot_head };

        self.attest_before_tick(&beacon_nodes).await;
    }

    async fn attest_before_tick(&mut self, beacon_nodes: &BeaconNodes<P, W>) {
        if let Err(error) = self.attest_and_start_aggregating(beacon_nodes).await {
            error_with_peers!("failed to produce and publish own attestations: {error:?}");
        }

        // Publish sync committee messages late by default.
        // This noticeably improves rewards in Goerli.
        // This is a deviation from the Honest Validator specification.
        if Feature::PublishSyncCommitteeMessagesEarly.is_enabled()
            && let Err(error) = self.publish_sync_committee_messages(beacon_nodes).await
        {
            error_with_peers!(
                "failed to produce and publish own sync_committee messages: {error:?}"
            );
        }
    }

    fn next_graffiti(&mut self) -> Option<H256> {
        if self.validator_config.graffiti.is_empty() {
            return None;
        }

        let index = self.next_graffiti_index;

        self.next_graffiti_index = index
            .saturating_add(1)
            .checked_rem(self.validator_config.graffiti.len())?;

        Some(self.validator_config.graffiti[index])
    }

    fn own_public_keys(&self) -> HashSet<PublicKeyBytes> {
        self.signer.load().keys().copied().collect::<HashSet<_>>()
    }

    #[expect(clippy::too_many_lines)]
    #[instrument(level = "debug", skip_all)]
    async fn own_singular_attestations(
        &self,
        slot_head: &SlotHead<P>,
        own_members: &[BeaconCommitteeMember],
        beacon_nodes: &BeaconNodes<P, W>,
    ) -> &[OwnAttestation<P>] {
        if let Some(own_attestations) = self.own_singular_attestations.get() {
            return own_attestations;
        }

        if own_members.is_empty() {
            return &[];
        }

        let phase = slot_head.phase();
        let slot = slot_head.slot();

        // From Electra on the committee index is not part of the produced data,
        // so a single request covers every member.
        let committee_indices = if phase >= Phase::Electra {
            vec![0]
        } else {
            own_members
                .iter()
                .map(|member| member.committee_index)
                .unique()
                .collect()
        };

        // Fetched concurrently, and each committee stands on its own: one that cannot be served
        // only costs its own members their attestation, rather than the whole slot's.
        let attestation_data = committee_indices
            .into_iter()
            .map(|committee_index| async move {
                let data = beacon_nodes.attestation_data(slot, committee_index).await?;
                let produced_for = data.slot;

                ensure!(
                    produced_for == slot,
                    "beacon node produced attestation data for slot {produced_for}, \
                     expected {slot}",
                );

                Ok::<_, AnyhowError>((committee_index, data))
            })
            .pipe(join_all)
            .await
            .into_iter()
            .filter_map(|result| {
                result
                    .inspect_err(|error| {
                        warn_with_peers!(
                            "unable to produce attestation data in slot {slot}: {error:?}",
                        );
                    })
                    .ok()
            })
            .collect::<HashMap<_, _>>();

        // Nothing fetched must not count as having attested, or the attestation tick skips the
        // slot after an early attempt that found no data.
        if attestation_data.is_empty() {
            return &[];
        }

        let snapshot = self.signer.load();

        let (triples, other_data): (Vec<_>, Vec<_>) = tokio::task::block_in_place(|| {
            let doppelganger_protection = self
                .doppelganger_protection
                .as_deref()
                .map(DoppelgangerProtection::load);

            own_members
                .iter()
                // A key removed at runtime must not fail the whole signing batch.
                .filter(|member| snapshot.has_key(member.public_key))
                .filter_map(|member| {
                    if let Some(doppelganger_protection) = &doppelganger_protection
                        && !doppelganger_protection_permits::<P>(
                            doppelganger_protection,
                            "attesting",
                            slot_head.slot(),
                            member.public_key,
                        )
                    {
                        return None;
                    }

                    let committee_index = if phase >= Phase::Electra {
                        0
                    } else {
                        member.committee_index
                    };

                    let data = *attestation_data.get(&committee_index)?;

                    let triple = SigningTriple {
                        message: SigningMessage::<P>::Attestation(data),
                        signing_root: SignForSingleFork::<P>::signing_root_from_fork_info(
                            &data,
                            &self.chain_source.chain_config,
                            slot_head.fork_info,
                        ),
                        public_key: member.public_key,
                    };

                    Some((triple, (data, member)))
                })
                .unzip()
        });

        if phase >= Phase::Izar {
            let members = other_data
                .into_iter()
                .map(|(data, member)| (data, *member))
                .collect();

            self.sign_and_publish_pq_attestations(&snapshot, beacon_nodes, triples, members)
                .await;

            return &[];
        }

        let result = snapshot
            .sign_triples(
                triples,
                slot_head.fork_info,
                slot_head.current_epoch(),
                self.slashing_protector.clone_arc(),
            )
            .await;

        let signatures = match result {
            Ok(signatures) => signatures,
            Err(error) => {
                warn_with_peers!("failed to sign attestations: {error:?}");
                return &[];
            }
        };

        self.own_singular_attestations
            .get_or_init(|| {
                let _timer = self
                    .metrics
                    .as_ref()
                    .map(|metrics| metrics.validator_own_attestations_init_times.start_timer());

                signatures
                    .zip(other_data)
                    .filter_map(|(signature, (data, member))| {
                        signature.and_then(|signature| {
                            let attestation = if phase < Phase::Electra {
                                let mut aggregation_bits =
                                    BitList::with_length(member.committee_size);

                                aggregation_bits.set(member.position_in_committee, true);

                                Some(Attestation::from(Phase0Attestation {
                                    aggregation_bits,
                                    data,
                                    signature: signature.into(),
                                }))
                            } else {
                                Some(Attestation::from(SingleAttestation {
                                    committee_index: member.committee_index,
                                    attester_index: member.validator_index,
                                    data,
                                    signature: signature.into(),
                                }))
                            };

                            attestation.map(|attestation| OwnAttestation {
                                validator_index: member.validator_index,
                                attestation,
                                signature,
                            })
                        })
                    })
                    .collect()
            })
            .as_slice()
    }

    /// Publishes each attestation as soon as it is signed rather than after the slowest.
    async fn sign_and_publish_pq_attestations(
        &self,
        signer_snapshot: &Snapshot,
        beacon_nodes: &BeaconNodes<P, W>,
        triples: Vec<SigningTriple<'_, P>>,
        members: Vec<(AttestationData, BeaconCommitteeMember)>,
    ) {
        let slot_head = beacon_nodes.head();

        let mut signatures = match signer_snapshot
            .sign_pq_triples(
                &triples,
                slot_head.current_epoch(),
                &self.slashing_protector,
            )
            .await
        {
            Ok(signatures) => signatures,
            Err(error) => {
                warn_with_peers!("failed to sign attestations: {error:?}");
                return;
            }
        };

        // PQ attestations are not kept. The empty list only marks the slot as attested.
        self.own_singular_attestations.get_or_init(Vec::new);

        // Doppelganger protection may have refused every member.
        if members.is_empty() {
            return;
        }

        info_with_peers!(
            "validators [{}] attesting in slot {}",
            members
                .iter()
                .map(|(_, member)| member.validator_index)
                .join(", "),
            slot_head.slot(),
        );

        let beacon_nodes = beacon_nodes.clone();

        tokio::spawn(async move {
            while let Some((index, signature)) = signatures.next().await {
                let (data, member) = members[index];

                let own_attestation = OwnAttestation {
                    validator_index: member.validator_index,
                    attestation: Attestation::IzarSingle(IzarSingleAttestation {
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
                    warn_with_peers!("failed to publish attestation: {error:?}");
                }
            }
        });
    }

    #[instrument(level = "debug", skip_all)]
    async fn own_sync_committee_messages(
        &self,
        slot_head: &SlotHead<P>,
        beacon_block_root: H256,
        members: &[SyncCommitteeMember],
    ) -> BTreeMap<SubcommitteeIndex, Vec<SyncCommitteeMessage>> {
        let indices_with_pubkeys = members
            .iter()
            .map(|member| (member.validator_index, member.public_key));

        let messages = match slot_head
            .sync_committee_messages(
                slot_head.slot(),
                beacon_block_root,
                indices_with_pubkeys,
                &self.signer,
            )
            .await
        {
            Ok(messages) => messages,
            Err(error) => {
                warn_with_peers!(
                    "failed to sign sync committee messages (slot: {}): {:?}",
                    slot_head.slot(),
                    error,
                );
                return BTreeMap::new();
            }
        };

        messages
            .into_iter()
            .zip(members)
            .flat_map(|(message, member)| {
                core::iter::zip(member.subnets, 0..)
                    .filter(|(in_subnet, _)| *in_subnet)
                    .map(move |(_, subcommittee_index)| (subcommittee_index, message))
            })
            .pipe(group_into_btreemap)
    }

    async fn own_contributions_and_proofs(
        &self,
        beacon_nodes: &BeaconNodes<P, W>,
        slot_head: &SlotHead<P>,
        beacon_block_root: H256,
        members: &[SyncCommitteeMember],
    ) -> Vec<SignedContributionAndProof<P>> {
        let subcommittee_aggregators = self.own_subcommittee_aggregators(slot_head, members).await;

        let fetches = subcommittee_aggregators.into_iter().map(
            |(subcommittee_index, aggregators)| async move {
                let contribution = beacon_nodes
                    .sync_committee_contribution(
                        slot_head.slot(),
                        subcommittee_index,
                        beacon_block_root,
                    )
                    .await
                    .inspect_err(|error| {
                        warn_with_peers!(
                            "failed to obtain a contribution for sync subcommittee \
                             {subcommittee_index} in slot {}: {error:?}",
                            slot_head.slot(),
                        );
                    })
                    .ok();

                (contribution, aggregators)
            },
        );

        // Concurrent, so that one slow node does not spend the deadline of every subcommittee.
        let (triples, proofs): (Vec<_>, Vec<_>) = join_all(fetches)
            .await
            .into_iter()
            .flat_map(|(contribution, aggregators)| {
                aggregators
                    .into_iter()
                    .filter_map(move |(aggregator, selection_proof)| {
                        let contribution_and_proof = ContributionAndProof {
                            aggregator_index: aggregator.validator_index,
                            contribution: contribution?,
                            selection_proof,
                        };

                        let triple = SigningTriple {
                            message: SigningMessage::ContributionAndProof(contribution_and_proof),
                            signing_root: contribution_and_proof.signing_root_from_fork_info(
                                &self.chain_source.chain_config,
                                slot_head.fork_info,
                            ),
                            public_key: aggregator.public_key,
                        };

                        Some((triple, contribution_and_proof))
                    })
            })
            .unzip();

        let signer_snapshot = self.signer.load();

        let result = signer_snapshot
            .sign_triples_without_slashing_protection(triples, Some(slot_head.fork_info))
            .await;

        let signatures = match result {
            Ok(signatures) => signatures,
            Err(error) => {
                warn_with_peers!("failed to sign contributions and proofs: {error:?}");
                return vec![];
            }
        };

        signatures
            .zip(proofs)
            .map(|(signature, message)| SignedContributionAndProof {
                message,
                signature: signature.into(),
            })
            .collect()
    }

    async fn own_payload_attestations(
        &self,
        beacon_nodes: &BeaconNodes<P, W>,
        data: PayloadAttestationData,
        own_members: &[PTCMember],
    ) -> &[PayloadAttestationMessage] {
        if let Some(own_payload_attestations) = self.own_payload_attestations.get() {
            return own_payload_attestations;
        }

        let slot_head = beacon_nodes.head();
        let snapshot = self.signer.load();

        let (triples, other_data): (Vec<_>, Vec<_>) = tokio::task::block_in_place(|| {
            let doppelganger_protection = self
                .doppelganger_protection
                .as_deref()
                .map(DoppelgangerProtection::load);

            own_members
                .iter()
                // A key removed at runtime must not fail the whole signing batch.
                .filter(|member| snapshot.has_key(member.public_key))
                .filter_map(|member| {
                    if let Some(doppelganger_protection) = &doppelganger_protection
                        && !doppelganger_protection_permits::<P>(
                            doppelganger_protection,
                            "payload attesting",
                            slot_head.slot(),
                            member.public_key,
                        )
                    {
                        return None;
                    }

                    let triple = SigningTriple {
                        message: SigningMessage::<P>::from(data),
                        signing_root: SignForSingleFork::<P>::signing_root_from_fork_info(
                            &data,
                            &self.chain_source.chain_config,
                            slot_head.fork_info,
                        ),
                        public_key: member.public_key,
                    };

                    Some((triple, (data, member)))
                })
                .unzip()
        });

        if slot_head.phase() >= Phase::Izar {
            let validator_indices = other_data
                .into_iter()
                .map(|(_, member)| member.validator_index)
                .collect();

            self.sign_and_publish_pq_payload_attestations(
                &snapshot,
                beacon_nodes,
                data,
                triples,
                validator_indices,
            )
            .await;

            return &[];
        }

        let result = snapshot
            .sign_triples_without_slashing_protection(triples, Some(slot_head.fork_info))
            .await;

        let signatures = match result {
            Ok(signatures) => signatures,
            Err(error) => {
                warn_with_peers!("failed to sign payload attestations: {error:?}");
                return &[];
            }
        };

        self.own_payload_attestations
            .get_or_init(|| {
                let _timer = self.metrics.as_ref().map(|metrics| {
                    metrics
                        .validator_own_payload_attestations_init_times
                        .start_timer()
                });

                signatures
                    .zip(other_data)
                    .map(|(signature, (data, member))| PayloadAttestationMessage {
                        validator_index: member.validator_index,
                        data,
                        signature: signature.into(),
                    })
                    .collect()
            })
            .as_slice()
    }

    /// Publishes each message as soon as it is signed, like attestations.
    async fn sign_and_publish_pq_payload_attestations(
        &self,
        signer_snapshot: &Snapshot,
        beacon_nodes: &BeaconNodes<P, W>,
        data: PayloadAttestationData,
        triples: Vec<SigningTriple<'_, P>>,
        validator_indices: Vec<ValidatorIndex>,
    ) {
        let slot_head = beacon_nodes.head();

        let mut signatures = match signer_snapshot
            .sign_pq_triples(
                &triples,
                slot_head.current_epoch(),
                &self.slashing_protector,
            )
            .await
        {
            Ok(signatures) => signatures,
            Err(error) => {
                warn_with_peers!("failed to sign payload attestations: {error:?}");
                return;
            }
        };

        // As for attestations, the empty list only marks the slot as attested.
        self.own_payload_attestations.get_or_init(Vec::new);

        debug_with_peers!(
            "validators [{}] attesting to payload in slot {}",
            validator_indices.iter().join(", "),
            slot_head.slot(),
        );

        let beacon_nodes = beacon_nodes.clone();

        tokio::spawn(async move {
            while let Some((index, signature)) = signatures.next().await {
                let message = Arc::new(IzarPayloadAttestationMessage {
                    validator_index: validator_indices[index],
                    data,
                    signature,
                });

                if let Err(error) = beacon_nodes
                    .publish_payload_attestations(&[message.into()])
                    .await
                {
                    warn_with_peers!("failed to publish payload attestation: {error:?}");
                }
            }
        });
    }

    async fn own_subcommittee_aggregators<'members>(
        &self,
        slot_head: &SlotHead<P>,
        members: &'members [SyncCommitteeMember],
    ) -> BTreeMap<SubcommitteeIndex, Vec<(&'members SyncCommitteeMember, SignatureBytes)>> {
        let subcommittee_members = members
            .iter()
            .flat_map(|member| {
                core::iter::zip(member.subnets, 0..)
                    .filter(|(in_subnet, _)| *in_subnet)
                    .map(move |(_, subcommittee_index)| (subcommittee_index, member))
            })
            .collect_vec();

        let indices_with_pubkeys = subcommittee_members
            .iter()
            .copied()
            .map(|(subcommittee_index, member)| (subcommittee_index, member.public_key));

        let proofs = match slot_head
            .sync_committee_selection_proofs(indices_with_pubkeys, &self.signer)
            .await
        {
            Ok(proofs) => proofs,
            Err(error) => {
                warn_with_peers!(
                    "failed to sign sync aggregator selection data for sync committee selection proofs (slot: {}): {:?}",
                    slot_head.slot(),
                    error,
                );
                return BTreeMap::new();
            }
        };

        proofs
            .into_iter()
            .zip(subcommittee_members)
            .filter_map(|(selection_proof, (subcommittee_index, member))| {
                let selection_proof = selection_proof?;
                Some((subcommittee_index, (member, selection_proof)))
            })
            .pipe(group_into_btreemap)
    }

    fn attested_in_current_slot(&self) -> bool {
        self.own_singular_attestations.get().is_some()
    }

    fn discard_previous_slot_attestations(&mut self) {
        self.own_singular_attestations.take();
        // Aggregation duties are per-slot; a leftover entry would request a stale aggregate.
        self.own_aggregators.clear();
    }

    fn payload_attested_in_current_slot(&self) -> bool {
        self.own_payload_attestations.get().is_some()
    }

    fn discard_previous_slot_payload_attestations(&mut self) {
        self.own_payload_attestations.take();
    }

    async fn discard_old_proposer_preferences(&self, current_epoch: Epoch) {
        let current_epoch_start = misc::compute_start_slot_at_epoch::<P>(current_epoch);

        self.published_proposer_preferences
            .lock()
            .await
            .retain(|(_, proposal_slot, _)| *proposal_slot >= current_epoch_start);

        self.submitted_builder_preferences
            .lock()
            .await
            .retain(|(proposal_slot, _)| *proposal_slot >= current_epoch_start);
    }

    fn discard_old_registered_validators(&mut self, current_epoch: Epoch) {
        if let Some(epoch_boundary) =
            current_epoch.checked_sub(EPOCHS_TO_KEEP_REGISTERED_VALIDATORS)
        {
            self.registered_validators = self.registered_validators.split_off(&epoch_boundary);
        }
    }

    fn spawn_pruning(&self, current_slot: Slot) {
        let current_epoch = misc::compute_epoch_at_slot::<P>(current_slot);
        let own_duties = self.own_duties.clone_arc();
        let slashing_protector = self.slashing_protector.clone_arc();

        self.dedicated_executor_low_priority
            .spawn(async move {
                if let Err(error) = slashing_protector.lock().await.prune::<P>(current_epoch) {
                    warn_with_peers!("error while pruning slashing protection history: {error:?}");
                }

                let up_to_slot = misc::compute_start_slot_at_epoch::<P>(current_epoch);
                own_duties
                    .beacon_committee_members
                    .prune::<P>(up_to_slot)
                    .await;
                own_duties.proposer_duties.prune::<P>(up_to_slot).await;
                own_duties.ptc_members.prune(up_to_slot).await;
                Ok::<_, AnyhowError>(())
            })
            .detach()
    }

    fn spawn_update_beacon_committee_subscriptions(
        &self,
        wait_group: W,
        beacon_nodes: &BeaconNodes<P, W>,
    ) {
        let task = UpdateBeaconCommitteeSubscriptionsTask {
            chain_config: self.chain_source.chain_config.clone_arc(),
            own_duties: self.own_duties.clone_arc(),
            proposer_configs: self.proposer_configs.clone_arc(),
            beacon_nodes: beacon_nodes.clone(),
            wait_group,
        };

        self.dedicated_executor_normal_priority
            .spawn(task.run())
            .detach()
    }

    fn spawn_prefetch_sync_committee_duties(
        &self,
        wait_group: W,
        beacon_nodes: &BeaconNodes<P, W>,
    ) {
        let task = PrefetchSyncCommitteeDutiesTask {
            chain_config: self.chain_source.chain_config.clone_arc(),
            current_slot: beacon_nodes.head().slot(),
            own_duties: self.own_duties.clone_arc(),
            beacon_nodes: beacon_nodes.clone(),
            wait_group,
        };

        self.dedicated_executor_normal_priority
            .spawn(task.run())
            .detach()
    }

    async fn update_sync_committee_subscriptions(
        &mut self,
        beacon_nodes: &BeaconNodes<P, W>,
    ) -> Result<()> {
        if !beacon_nodes.head().has_sync_committee() {
            return Ok(());
        }

        // Subscriptions are built from the sync committees a state carries.
        let Some(beacon_state) = beacon_nodes.state() else {
            return Ok(());
        };

        let Some(post_altair_state) = beacon_state.post_altair() else {
            return Ok(());
        };

        let own_public_keys = self.own_public_keys();

        self.own_sync_committee_subscriptions
            .build(post_altair_state, &own_public_keys)?;

        let current_epoch = accessors::get_current_epoch(beacon_state);

        let Some(subscriptions) = self
            .own_sync_committee_subscriptions
            .take_epoch_subscriptions(current_epoch)
        else {
            return Ok(());
        };

        if let Err(error) = beacon_nodes
            .subscribe_to_sync_committees(current_epoch, &subscriptions)
            .await
        {
            warn_with_peers!("failed to update sync committee subscriptions: {error:?}");
        }

        Ok(())
    }

    async fn update_subnet_subscriptions(
        &mut self,
        wait_group: &W,
        tick: Tick,
        beacon_nodes: Option<&BeaconNodes<P, W>>,
    ) -> Result<()> {
        if let Some(controller) = self.chain_source.controller()
            && !controller.is_forward_synced()
        {
            return Ok(());
        }

        let beacon_nodes = match beacon_nodes {
            Some(beacon_nodes) => beacon_nodes.clone(),
            None => {
                // Duties must not fall back to the state of the disabled built-in node.
                let Some(controller) = self.chain_source.controller().map(ArcExt::clone_arc) else {
                    return Ok(());
                };

                let beacon_state = match controller.preprocessed_state_at_current_slot().await {
                    Ok(state) => state,
                    Err(error) => {
                        let is_too_many_empty_slots = matches!(
                            error.downcast_ref(),
                            Some(StateCacheError::StateFarBehind { .. })
                        );

                        if !is_too_many_empty_slots {
                            warn_with_peers!(
                                "failed to obtain beacon state for current slot: {error}"
                            );
                        }

                        return Ok(());
                    }
                };

                let head = controller.head_block_root();

                let slot_head = SlotHead::from_state(
                    self.chain_source.chain_config.clone_arc(),
                    beacon_state.slot(),
                    head.value,
                    beacon_state.as_ref(),
                );

                self.local_beacon_node(slot_head, beacon_state, wait_group)?
            }
        };

        if tick.is_start_of_slot() {
            self.spawn_update_beacon_committee_subscriptions(wait_group.clone(), &beacon_nodes);
            self.spawn_prefetch_sync_committee_duties(wait_group.clone(), &beacon_nodes);
        }

        self.update_sync_committee_subscriptions(&beacon_nodes)
            .await
    }

    #[instrument(level = "debug", skip_all)]
    fn handle_custody_requirements_update(
        &mut self,
        current_slot: Slot,
        own_validator_indices: &HashSet<ValidatorIndex>,
    ) {
        let Some(controller) = self.chain_source.controller() else {
            return;
        };

        let current_epoch = misc::compute_epoch_at_slot::<P>(current_slot);
        let last_finalized_state = controller.last_finalized_state().value;
        let validator_custody_requirement = eip_7594::get_validator_custody_requirement(
            &self.chain_source.chain_config,
            &last_finalized_state,
            own_validator_indices,
        );

        let current_sampling_size: u64 = controller
            .sampling_columns_count()
            .try_into()
            .expect("sampling size should be able to fit into u64");

        let Some(current_custody_requirements) = current_sampling_size
            .checked_div(self.chain_source.chain_config.columns_per_group::<P>())
        else {
            return;
        };

        if validator_custody_requirement > current_custody_requirements
            || self.last_cgc_update_epoch.is_none()
        {
            // Refresh data column subnets subscriptions in network globals and sampling columns fork choice store
            self.publish(ValidatorToP2p::UpdateDataColumnSubnets(
                validator_custody_requirement.max(current_custody_requirements),
            ));
        }

        self.last_cgc_update_epoch = Some(current_epoch);
    }

    async fn handle_external_contributions_and_proofs(
        &self,
        sync_committee_agg_pool: &SyncCommitteeAggPool<P, W>,
        slot_head: SlotHead<P>,
        contributions_and_proofs: Vec<SignedContributionAndProof<P>>,
    ) -> Vec<(usize, AnyhowError)> {
        contributions_and_proofs
            .into_iter()
            .enumerate()
            .filter(|(_, contribution_and_proof)| {
                contribution_and_proof.message.contribution.slot == slot_head.slot()
            })
            .map(|(index, contribution_and_proof)| async move {
                let result = sync_committee_agg_pool
                    .handle_external_contribution_and_proof(contribution_and_proof, Origin::Api)
                    .await;

                (index, contribution_and_proof, result)
            })
            .collect::<FuturesOrdered<_>>()
            .filter_map(|(index, contribution_and_proof, result)| async move {
                match result {
                    Ok(_) => {
                        if let Some(event_channels) = self.chain_source.event_channels() {
                            event_channels
                                .send_contribution_and_proof_event(contribution_and_proof);
                        }

                        self.publish(ValidatorToP2p::PublishContributionAndProof(Box::new(
                            contribution_and_proof,
                        )));

                        None
                    }
                    Err(error) => Some((index, error)),
                }
            })
            .collect()
            .await
    }

    #[instrument(level = "debug", skip_all)]
    fn refresh_signer_keys(&self, current_slot: Slot) {
        let signer = self.signer.clone_arc();

        tokio::spawn(async move {
            signer.load_keys_from_web3signer().await;
            signer.update_doppelganger_protection_pubkeys(current_slot);
        });
    }

    #[expect(clippy::too_many_lines)]
    #[instrument(level = "debug", skip_all)]
    async fn register_validators(&mut self, slot: Slot, current_epoch: Epoch) {
        if let Some(last_registration_epoch) = self.last_registration_epoch {
            let next_registration_epoch = last_registration_epoch
                .saturating_add(EPOCHS_PER_VALIDATOR_REGISTRATION_SUBMISSION);

            if next_registration_epoch < current_epoch {
                return;
            }
        }

        let builder_api = self.chain_source.builder_api().map(ArcExt::clone_arc);
        let chain_config = self.chain_source.chain_config.clone_arc();
        // Builders bid over gossip from Gloas on, so no registration is wanted.
        let use_builder = self.chain_source.registers_with_builder()
            && chain_config.phase_at_epoch(current_epoch) < Phase::Gloas;
        // Nodes without a builder reject relayed registrations, so registering is opted into.
        let remote_nodes = match &self.chain_source.chain {
            Chain::Remote(remote_beacon_nodes) if use_builder => {
                Some(self.remote_nodes_at(remote_beacon_nodes, slot))
            }
            _ => None,
        };
        let proposer_configs = self.proposer_configs.clone_arc();
        let integrated = self.chain_source.remote_beacon_nodes().is_none();
        let signer = self.signer.clone_arc();
        let prepared_proposer_indices = match self.chain_source.block_producer() {
            Some(block_producer) => block_producer.get_prepared_proposer_indices().await,
            None => Vec::new(),
        };
        let registered_validators = self.registered_validators.clone();
        let subnet_service_tx = self.channels.subnet_service_tx().cloned();

        tokio::spawn(async move {
            let signer_snapshot = signer.load();
            let pubkeys = signer_snapshot.keys().copied().collect_vec();

            if let Some(subnet_service_tx) = subnet_service_tx {
                ToSubnetService::SetRegisteredValidators(
                    registered_validators
                        .values()
                        .flat_map(BTreeMap::keys)
                        .copied()
                        .chain(pubkeys.iter().copied())
                        .collect(),
                    prepared_proposer_indices,
                )
                .send(&subnet_service_tx);
            }

            if !use_builder {
                return Ok(());
            }

            // `ValidatorRegistrationV1` is deprecated in Gloas in favor of `ProposerPreferences`.
            if chain_config.phase_at_epoch(current_epoch) >= Phase::Gloas {
                return Ok(());
            }

            let registrations = pubkeys
                .into_iter()
                .filter_map(|pubkey| {
                    let Some(fee_recipient) =
                        reported_fee_recipient(&proposer_configs, pubkey, integrated)
                    else {
                        debug_with_peers!(
                            "validator {pubkey:?} has no fee recipient configured; \
                             it will not be registered with the builder",
                        );
                        return None;
                    };

                    Some((pubkey, fee_recipient))
                })
                .map(|(pubkey, fee_recipient)| {
                    Ok(ValidatorRegistrationV1 {
                        fee_recipient,
                        gas_limit: chain_config
                            .gas_limit(proposer_configs.gas_limit(pubkey), current_epoch),
                        timestamp: SystemTime::now()
                            .duration_since(SystemTime::UNIX_EPOCH)?
                            .as_secs(),
                        pubkey,
                    })
                })
                .collect::<Result<Vec<_>>>()?;

            if let Some(scheduled) = chain_config.get_scheduled_gas_limit(current_epoch) {
                let over_limit = registrations
                    .iter()
                    .filter(|registration| registration.gas_limit > scheduled)
                    .count();

                if over_limit > 0 {
                    warn_with_peers!(
                        "{over_limit} validators configured gas limit exceeds the recommended gas limit of {scheduled}"
                    );
                }
            }

            let triples = registrations
                .iter()
                .map(|registration| SigningTriple {
                    message: SigningMessage::ValidatorRegistration::<P>(*registration),
                    signing_root: registration.signing_root(&chain_config),
                    public_key: registration.pubkey,
                })
                .collect_vec();

            // Every validator is registered at once.
            let signatures = signer_snapshot
                .sign_triples_throttled_without_slashing_protection(triples, None)
                .await?;

            let signed_registrations = registrations
                .into_iter()
                .zip(signatures)
                .chain(
                    registered_validators
                        .into_values()
                        .flat_map(BTreeMap::into_values),
                )
                .map(|(message, signature)| SignedValidatorRegistrationV1 {
                    message,
                    signature: signature.into(),
                })
                .chunks(MAX_VALIDATORS_PER_REGISTRATION)
                .into_iter()
                .map(ContiguousList::<_, P::ValidatorRegistryLimit>::try_from_iter)
                .collect::<Result<Vec<_>, ReadError>>()
                .inspect_err(|error| {
                    warn_with_peers!("failed to collect validator registrations: {error:?}")
                })?;

            // Do not submit requests in parallel. Doing so causes all of them to be timed out.
            for registrations in signed_registrations {
                if let Some(remote_nodes) = &remote_nodes
                    && let Err(error) = BeaconNodeApi::<P>::register_validators(
                        remote_nodes,
                        registrations.as_ref(),
                    )
                    .await
                {
                    warn_with_peers!("failed to relay validator batch: {error:?}");
                }

                if let Some(builder_api) = &builder_api
                    && let Err(error) = builder_api.register_validators::<P>(registrations).await
                {
                    warn_with_peers!("failed to register validator batch: {error}");
                }
            }

            Ok::<_, AnyhowError>(())
        });

        self.last_registration_epoch = Some(current_epoch);
    }

    async fn builder_entries(
        &self,
        signer: &Snapshot,
        public_key: PublicKeyBytes,
        slot: Slot,
    ) -> ContiguousList<BuilderEntry, MaxBuilderEntries> {
        let builders = match self.proposer_configs.resolved_builder_config(public_key) {
            Ok(builder_config) => builder_config.builders,
            Err(error) => {
                warn_with_peers!(
                    "unable to resolve builders for validator {public_key:?}: {error:?}"
                );
                return ContiguousList::default();
            }
        };

        if builders.is_empty() {
            return ContiguousList::default();
        }

        let auths = builders
            .iter()
            .map(|entry| BuilderRequestAuth {
                data: entry.auth_data.clone(),
                slot,
            })
            .collect_vec();

        let mut signatures = {
            let mut signed_auths = self.signed_builder_request_auths.lock().await;

            auths
                .iter()
                .map(|auth| signed_auths.remove(&(public_key, slot, auth.data.as_bytes().to_vec())))
                .collect_vec()
        };

        // Auths signed when submitting builder preferences are reused, the rest are signed now.
        let (unsigned_indices, triples): (Vec<_>, Vec<_>) = auths
            .iter()
            .enumerate()
            .filter(|(index, _)| signatures[*index].is_none())
            .map(|(index, auth)| {
                (
                    index,
                    builder_request_auth_triple::<P>(
                        &self.chain_source.chain_config,
                        public_key,
                        auth,
                    ),
                )
            })
            .unzip();

        match signer
            .sign_triples_without_slashing_protection(triples, None)
            .await
        {
            Ok(sigs) => {
                for (index, signature) in unsigned_indices.into_iter().zip(sigs) {
                    signatures[index] = Some(signature.into());
                }
            }
            Err(error) => {
                warn_with_peers!(
                    "failed to sign builder request auths for validator {public_key:?}: {error:?}"
                );
                return ContiguousList::default();
            }
        }

        builders
            .into_iter()
            .zip(auths)
            .zip(signatures)
            .filter_map(|((entry, message), signature)| {
                let auth = SignedBuilderRequestAuth {
                    message,
                    signature: signature?,
                };

                Some(entry.into_builder_entry(auth))
            })
            .pipe(ContiguousList::try_from_iter)
            .unwrap_or_default()
    }

    // Builders learn the proposer's preferences ahead of its proposals.
    // The request auths signed for them are reused when the block is produced.
    #[instrument(level = "debug", skip_all)]
    async fn submit_builder_preferences(&self, beacon_nodes: &BeaconNodes<P, W>) {
        let signer_snapshot = self.signer.load().clone_arc();

        if signer_snapshot.no_keys() {
            return;
        }

        let chain_config = self.chain_source.chain_config.clone_arc();
        let proposals = self.upcoming_proposals(beacon_nodes).await;
        let submitted = self.submitted_builder_preferences.lock().await;

        let preferences = proposals
            .into_iter()
            .filter(|(_, proposal_slot, _, _)| {
                // TODO(PQ): Include PQ proposals once request auths can be signed with XMSS.
                (Phase::Gloas..Phase::Izar)
                    .contains(&chain_config.phase_at_slot::<P>(*proposal_slot))
            })
            .filter(|(_, proposal_slot, validator_index, _)| {
                !submitted.contains(&(*proposal_slot, *validator_index))
            })
            .filter_map(|(_, proposal_slot, validator_index, pubkey)| {
                match self.proposer_configs.resolved_builder_config(pubkey) {
                    Ok(builder_config) => {
                        Some(builder_config.builders.into_iter().map(move |entry| {
                            let auth = BuilderRequestAuth {
                                data: entry.auth_data.clone(),
                                slot: proposal_slot,
                            };

                            (validator_index, pubkey, entry, auth)
                        }))
                    }
                    Err(error) => {
                        warn_with_peers!(
                            "unable to resolve builders for validator {pubkey:?}: {error:?}"
                        );
                        None
                    }
                }
            })
            .flatten()
            .collect_vec();

        drop(submitted);

        if preferences.is_empty() {
            return;
        }

        let current_slot = beacon_nodes.head().slot();
        let beacon_nodes = beacon_nodes.clone();
        let signed_auths = self.signed_builder_request_auths.clone_arc();
        let submitted = self.submitted_builder_preferences.clone_arc();

        tokio::spawn(async move {
            let triples = preferences
                .iter()
                .map(|(_, pubkey, _, auth)| {
                    builder_request_auth_triple::<P>(&chain_config, *pubkey, auth)
                })
                .collect_vec();

            let signatures = match signer_snapshot
                .sign_triples_without_slashing_protection(triples, None)
                .await
            {
                Ok(signatures) => signatures.map(SignatureBytes::from).collect_vec(),
                Err(error) => {
                    warn_with_peers!("failed to sign builder preferences: {error:?}");
                    return;
                }
            };

            {
                let mut signed_auths = signed_auths.lock().await;

                signed_auths.retain(|(_, proposal_slot, _), _| *proposal_slot > current_slot);

                for ((_, pubkey, _, auth), signature) in preferences.iter().zip(&signatures) {
                    signed_auths.insert(
                        (*pubkey, auth.slot, auth.data.as_bytes().to_vec()),
                        *signature,
                    );
                }
            }

            let entries = preferences
                .iter()
                .zip(signatures)
                .map(
                    |((_, pubkey, entry, message), signature)| BuilderPreferencesEntry {
                        proposer_pubkey: *pubkey,
                        url: entry.url.clone(),
                        auth: SignedBuilderRequestAuth {
                            message: message.clone(),
                            signature,
                        },
                        max_execution_payment: entry.max_execution_payment,
                    },
                )
                .collect_vec();

            // Only accepted preferences are left alone; the rest are tried again next slot.
            if let Err(error) = beacon_nodes.submit_builder_preferences(&entries).await {
                warn_with_peers!("failed to submit builder preferences: {error:?}");
                return;
            }

            submitted.lock().await.extend(
                preferences
                    .iter()
                    .map(|(validator_index, _, _, auth)| (auth.slot, *validator_index)),
            );
        });
    }

    #[expect(clippy::too_many_lines)]
    #[instrument(level = "debug", skip_all)]
    async fn publish_proposer_preferences(&self, beacon_nodes: &BeaconNodes<P, W>) {
        let signer_snapshot = self.signer.load().clone_arc();

        if signer_snapshot.no_keys() {
            return;
        }

        let chain_config = self.chain_source.chain_config.clone_arc();
        let integrated = self.chain_source.remote_beacon_nodes().is_none();

        let slot_head = beacon_nodes.head();

        let proposals = self.upcoming_proposals(beacon_nodes).await;

        let published = self.published_proposer_preferences.lock().await;

        let preferences = proposals
            .into_iter()
            .filter(|(_, proposal_slot, _, _)| {
                let proposal_epoch = misc::compute_epoch_at_slot::<P>(*proposal_slot);

                // no preferences are published for the Izar upgrade epoch since the upgrade
                // will rebuild the `proposer_lookahead`
                chain_config.phase_at_slot::<P>(*proposal_slot) >= Phase::Gloas
                    && (proposal_epoch != chain_config.izar_fork_epoch
                        || proposal_epoch == GENESIS_EPOCH)
            })
            .filter(|(dependent_root, proposal_slot, validator_index, _)| {
                !published.contains(&(*dependent_root, *proposal_slot, *validator_index))
            })
            .filter_map(|(dependent_root, proposal_slot, validator_index, pubkey)| {
                let proposal_epoch = misc::compute_epoch_at_slot::<P>(proposal_slot);

                let Some(fee_recipient) =
                    reported_fee_recipient(&self.proposer_configs, pubkey, integrated)
                else {
                    debug_with_peers!(
                        "validator {validator_index} has no fee recipient configured; \
                         no proposer preferences will be published for slot {proposal_slot}",
                    );
                    return None;
                };

                Some((
                    pubkey,
                    ProposerPreferences {
                        dependent_root,
                        proposal_slot,
                        validator_index,
                        fee_recipient,
                        target_gas_limit: chain_config
                            .gas_limit(self.proposer_configs.gas_limit(pubkey), proposal_epoch),
                    },
                ))
            })
            .collect_vec();

        drop(published);

        if preferences.is_empty() {
            return;
        }

        let genesis_validators_root = slot_head.fork_info.genesis_validators_root;
        let is_post_izar = slot_head.phase() >= Phase::Izar;
        let current_epoch = slot_head.current_epoch();
        let slashing_protector = self.slashing_protector.clone_arc();
        let beacon_nodes = beacon_nodes.clone();
        let published = self.published_proposer_preferences.clone_arc();

        tokio::spawn(async move {
            let mut signed_preferences = vec![];

            for (proposal_epoch, fork_info, preferences) in proposer_preferences_by_fork_info::<P>(
                &chain_config,
                genesis_validators_root,
                preferences,
            ) {
                let triples = preferences
                    .iter()
                    .map(|(pubkey, pref)| SigningTriple::<P> {
                        message: SigningMessage::from(*pref),
                        signing_root: SignForSingleFork::<P>::signing_root_from_fork_info(
                            pref,
                            &chain_config,
                            fork_info,
                        ),
                        public_key: *pubkey,
                    })
                    .collect_vec();

                let signed: Vec<SignedProposerPreferences> = if is_post_izar {
                    match signer_snapshot
                        .sign_pq_triples(&triples, current_epoch, &slashing_protector)
                        .await
                    {
                        Ok(signatures) => {
                            signatures
                                .map(|(index, signature)| {
                                    let (_, message) = preferences[index];
                                    IzarSignedProposerPreferences { message, signature }.into()
                                })
                                .collect()
                                .await
                        }
                        Err(error) => {
                            warn_with_peers!(
                                "failed to sign proposer preferences for epoch \
                                 {proposal_epoch}: {error}",
                            );
                            continue;
                        }
                    }
                } else {
                    match signer_snapshot
                        .sign_triples_without_slashing_protection(triples, Some(fork_info))
                        .await
                    {
                        Ok(signatures) => preferences
                            .into_iter()
                            .zip(signatures)
                            .map(|((_, message), signature)| {
                                GloasSignedProposerPreferences {
                                    message,
                                    signature: signature.into(),
                                }
                                .into()
                            })
                            .collect(),
                        Err(error) => {
                            warn_with_peers!(
                                "failed to sign proposer preferences for epoch \
                                 {proposal_epoch}: {error}",
                            );
                            continue;
                        }
                    }
                };

                signed_preferences.extend(signed.into_iter().map(Arc::new).inspect(|signed| {
                    let pref = signed.message();

                    debug_with_peers!(
                        "publishing proposer preferences for (validator: {}, slot: {})",
                        pref.validator_index,
                        pref.proposal_slot
                    );
                }));
            }

            if signed_preferences.is_empty() {
                return;
            }

            if let Err(error) = beacon_nodes
                .publish_proposer_preferences(&signed_preferences)
                .await
            {
                warn_with_peers!("failed to publish proposer preferences: {error:?}");
                return;
            }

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

    // Own proposals ahead, each with the dependent root of the shuffling that assigned it.
    async fn upcoming_proposals(
        &self,
        beacon_nodes: &BeaconNodes<P, W>,
    ) -> Vec<(H256, Slot, ValidatorIndex, PublicKeyBytes)> {
        let slot_head = beacon_nodes.head();

        match beacon_nodes.state() {
            Some(beacon_state) => self.upcoming_proposals_from_state(slot_head, beacon_state),
            None => {
                self.own_duties
                    .proposer_duties
                    .upcoming(slot_head.slot())
                    .await
            }
        }
    }

    fn upcoming_proposals_from_state(
        &self,
        slot_head: &SlotHead<P>,
        beacon_state: &Arc<BeaconState<P>>,
    ) -> Vec<(H256, Slot, ValidatorIndex, PublicKeyBytes)> {
        let Some(controller) = self.chain_source.controller() else {
            return vec![];
        };

        let beacon_block_root = slot_head.beacon_block_root;

        let pubkeys_by_index = self
            .signer
            .load()
            .keys()
            .filter_map(|pubkey| {
                let validator_index = accessors::index_of_public_key(beacon_state, pubkey)?;
                Some((validator_index, *pubkey))
            })
            .collect::<HashMap<_, _>>();

        let validator_indices = pubkeys_by_index.keys().copied().collect::<HashSet<_>>();
        let mut dependent_roots = HashMap::<Epoch, Option<H256>>::new();

        accessors::get_upcoming_proposal_slots(
            &self.chain_source.chain_config,
            beacon_state,
            &validator_indices,
        )
        .filter_map(|(proposal_slot, validator_index)| {
            let proposal_epoch = misc::compute_epoch_at_slot::<P>(proposal_slot);

            let dependent_root = dependent_roots
                .entry(proposal_epoch)
                .or_insert_with(|| {
                    let dependent_root =
                        controller.shuffling_dependent_root(beacon_block_root, proposal_epoch);

                    if dependent_root.is_none() {
                        warn_with_peers!(
                            "failed to compute shuffling dependent root for proposer \
                            preferences (epoch {proposal_epoch})"
                        );
                    }

                    dependent_root
                })
                .as_ref()
                .copied()?;

            let pubkey = pubkeys_by_index.get(&validator_index).copied()?;

            Some((dependent_root, proposal_slot, validator_index, pubkey))
        })
        .collect_vec()
    }

    async fn track_collection_metrics(&self) {
        if let Some(metrics) = self.metrics.as_ref() {
            let type_name = tynm::type_name::<Self>();

            metrics.set_collection_length(
                module_path!(),
                &type_name,
                "own_singular_attestations",
                self.own_singular_attestations
                    .get()
                    .map(Vec::len)
                    .unwrap_or(0),
            );

            metrics.set_collection_length(
                module_path!(),
                &type_name,
                "own_beacon_committee_members",
                self.own_duties.beacon_committee_members.len().await,
            );

            metrics.set_collection_length(
                module_path!(),
                &type_name,
                "own_payload_attestations",
                self.own_payload_attestations
                    .get()
                    .map(Vec::len)
                    .unwrap_or(0),
            );

            metrics.set_collection_length(
                module_path!(),
                &type_name,
                "own_proposer_duties",
                self.own_duties.proposer_duties.len().await,
            );

            metrics.set_collection_length(
                module_path!(),
                &type_name,
                "own_ptc_members",
                self.own_duties.ptc_members.len(),
            );

            if let Some(block_producer) = self.chain_source.block_producer() {
                block_producer.track_collection_metrics().await;
            }
        }

        if let Some(validator_statistics) = self.validator_statistics.as_ref() {
            validator_statistics.track_collection_metrics().await;
        }
    }

    // Waits for the block the duty relies on to become fully validated or for a late current slot
    // block. That is the head, or its parent for a proposal that re-orgs the head.
    // For the built-in beacon node it also settles whether the duty uses that block's full node.
    // That is the node whose payload status the wait checked.
    // Returns `None` if that block is still optimistic when the wait times out,
    // or if it turns out to be invalid.
    #[expect(clippy::too_many_lines)]
    #[instrument(level = "debug", skip_all)]
    async fn wait_for_fully_validated_head(
        &self,
        beacon_nodes: BeaconNodes<P, W>,
        wait_group: &W,
        tick: Tick,
        duty: HeadDuty,
    ) -> Option<BeaconNodes<P, W>> {
        const BLOCK_EVENT_WAIT_TIMEOUT: Duration = Duration::from_secs(1);
        const PAYLOAD_STATUS_POLL_INTERVAL: Duration = Duration::from_millis(50);

        // A remote node serves its head only once it reports it as not optimistic.
        let BeaconNodes::Local(node) = beacon_nodes else {
            return Some(beacon_nodes);
        };

        let controller = self.chain_source.controller()?;
        let event_channels = self.chain_source.event_channels()?;
        let context = self.local_context.as_ref().map(ArcExt::clone_arc)?;

        // The duty's own slot, not fork choice's.
        // Fork choice may already be a slot ahead if this tick ran late.
        let slot = node.head().slot();
        let head_root = node.head().beacon_block_root;
        let head_block_slot = node.state().latest_block_header().slot;

        // A proposal that re-orgs the head builds on the head's parent.
        // The head's own status does not matter to it, and late heads are often still optimistic.
        let reorg_parent_root = match duty {
            HeadDuty::Propose => Some(controller.proposer_head(slot))
                .filter(|root| *root == node.state().latest_block_header().parent_root),
            HeadDuty::Attest => None,
        };

        let checked_root = reorg_parent_root.unwrap_or(head_root);

        // Decided once: if a late block replaces the head as fork choice's head,
        // the old head must still be checked on the node the duty was going to use.
        let mut full = if reorg_parent_root.is_some() {
            controller
                .snapshot()
                .should_build_on_full_for(checked_root, slot)
        } else {
            duty_uses_full_node(controller, head_root, head_block_slot, slot, duty)
        };

        let is_optimistic = controller
            .node_payload_status(checked_root, full)
            .is_some_and(PayloadStatus::is_optimistic);

        if !is_optimistic && !self.should_wait_for_late_block(tick, duty) {
            return Some(BeaconNodes::Local(node.with_full(full)));
        }

        let mut block_events = event_channels.receiver_for(Topic::Block);

        // Post-Gloas blocks do not get a block event when they become fully validated.
        // Polling catches that.
        let mut poll = interval(PAYLOAD_STATUS_POLL_INTERVAL);

        let result = timeout(BLOCK_EVENT_WAIT_TIMEOUT, async {
            loop {
                tokio::select! {
                    _ = block_events.recv() => {}
                    _ = poll.tick() => {}
                }

                let head = controller.head().value;

                // An attestation may move to an older head, like the Beacon API does.
                // Fork choice falls back to one when the payload under the head is rejected.
                let head_usable = match duty {
                    HeadDuty::Propose => head.slot() == slot,
                    HeadDuty::Attest => head.slot() <= slot,
                };

                if head.block_root != head_root && head_usable {
                    let head_full =
                        duty_uses_full_node(controller, head.block_root, head.slot(), slot, duty);

                    if controller
                        .node_payload_status(head.block_root, head_full)
                        .is_some_and(PayloadStatus::is_valid)
                    {
                        match self.slot_head_at(controller, &head, slot).await {
                            Ok((slot_head, beacon_state)) => {
                                debug_with_peers!(
                                    "fork choice head changed (new head: {:?})",
                                    head.block_root,
                                );

                                let new_node = LocalBeaconNode::new(
                                    context.clone_arc(),
                                    slot_head,
                                    beacon_state,
                                    wait_group.clone(),
                                );

                                break HeadWait::Changed(new_node.with_full(head_full));
                            }
                            Err(error) => warn_with_peers!(
                                "failed to advance new head state to slot {slot}: {error:?}",
                            ),
                        }
                    }
                }

                if !is_optimistic {
                    continue;
                }

                // A rejected payload of its own only moves the duty to its empty node.
                // `Invalid` there means the block itself is dead.
                let status = match controller.node_payload_status(checked_root, full) {
                    Some(status) if full && status.is_invalid() => {
                        full = false;
                        controller.node_payload_status(checked_root, false)
                    }
                    status => status,
                };

                match status {
                    Some(status) if status.is_valid() => {
                        debug_with_peers!("block {checked_root:?} became fully validated");
                        break HeadWait::Validated;
                    }
                    Some(status) if status.is_invalid() => {
                        debug_with_peers!("block {checked_root:?} was found to be invalid");
                        break HeadWait::Invalidated;
                    }
                    _ => {}
                }
            }
        })
        .await;

        match result {
            Ok(HeadWait::Changed(new_node)) => Some(BeaconNodes::Local(new_node)),
            Ok(HeadWait::Validated) => Some(BeaconNodes::Local(node.with_full(full))),
            Ok(HeadWait::Invalidated) => None,
            Err(error) => {
                if is_optimistic {
                    warn_with_peers!(
                        "validator cannot perform its duties because \
                         chain head has not been fully verified by an execution engine",
                    );
                    None
                } else {
                    debug_with_peers!(
                        "timed out while waiting for current slot block to be processed: {error:?}",
                    );
                    Some(BeaconNodes::Local(node.with_full(full)))
                }
            }
        }
    }

    fn should_wait_for_late_block(&self, tick: Tick, duty: HeadDuty) -> bool {
        let duty_waits = match duty {
            HeadDuty::Propose => !self.validator_config.disable_wait_for_late_blocks,
            HeadDuty::Attest => self
                .validator_config
                .attesting_waits_for_late_blocks::<P>(tick.slot),
        };

        // From the aggregate on, the slot's attestations are already signed, which a late
        // block cannot change.
        tick.is_before_aggregating_interval()
            && duty_waits
            && self
                .chain_source
                .controller()
                .is_some_and(|controller| controller.has_current_slot_blocks_in_processing())
    }
}

// What the head is used for in `Validator::wait_for_fully_validated_head`.
#[derive(Clone, Copy)]
enum HeadDuty {
    Propose,
    Attest,
}

// Outcome of `Validator::wait_for_fully_validated_head`.
enum HeadWait<P: Preset, W: Wait> {
    // The new head, with whether the duty uses its full node.
    Changed(LocalBeaconNode<P, W>),
    Validated,
    Invalidated,
}

// Whether a duty at `slot` uses the full node of this block.
// That decides which payload the duty relies on.
// Proposals on the head use the node fork choice builds on, the same choice as the block producer.
// `Validator::wait_for_fully_validated_head` handles proposals that re-org the head separately.
// Attestations use the node fork choice resolves the head to.
// A block from `slot` itself is attested on its empty node.
fn duty_uses_full_node<P: Preset, W: Wait>(
    controller: &ApiController<P, W>,
    block_root: H256,
    block_slot: Slot,
    slot: Slot,
    duty: HeadDuty,
) -> bool {
    let (head_root, head_payload_status) = controller.head_root_with_payload_status();

    head_root == block_root
        && match duty {
            HeadDuty::Propose => controller.snapshot().should_build_on_full(slot),
            HeadDuty::Attest => block_slot < slot && head_payload_status == PAYLOAD_STATUS_FULL,
        }
}

// The integrated client falls back to the donation address, as it does for its own blocks.
// A remote node pays its own recipient for a local payload, so `vc` reports only a configured
// one; a made-up one would only ever be paid by a builder.
fn reported_fee_recipient(
    proposer_configs: &ProposerConfigs,
    pubkey: PublicKeyBytes,
    integrated: bool,
) -> Option<ExecutionAddress> {
    if integrated {
        Some(proposer_configs.fee_recipient(pubkey))
    } else {
        proposer_configs.configured_fee_recipient(pubkey)
    }
}

fn doppelganger_protection_permits<P: Preset>(
    doppelganger_protection: &DoppelgangerSnapshot,
    duty: &str,
    slot: Slot,
    public_key: PublicKeyBytes,
) -> bool {
    if doppelganger_protection.is_validator_active(public_key) {
        return true;
    }

    let Some(tracking_end_slot) = doppelganger_protection.tracking_end_slot::<P>(public_key) else {
        info_with_peers!(
            "Validator {public_key:?} skipping {duty} duty in slot {slot} \
             since doppelganger checks for it have not started yet.",
        );

        return false;
    };

    info_with_peers!(
        "Validator {public_key:?} skipping {duty} duty in slot {slot} \
         since not enough time has passed to ensure there are \
         no doppelganger validators participating on network. \
         Validator will start performing duties on slot {tracking_end_slot}.",
    );

    false
}

fn aggregated_by<P: Preset>(
    aggregate: &Attestation<P>,
    position_in_committee: usize,
) -> Option<bool> {
    match aggregate {
        Attestation::Phase0(aggregate) => aggregate.aggregation_bits.get(position_in_committee),
        Attestation::Electra(aggregate) => aggregate.aggregation_bits.get(position_in_committee),
        Attestation::Gloas(aggregate) => aggregate.aggregation_bits.get(position_in_committee),
        Attestation::Single(_) | Attestation::Izar(_) | Attestation::IzarSingle(_) => None,
    }
    .map(|bit| *bit)
}

// Use `BTreeMap` to make grouping deterministic for snapshot testing.
// There is no equivalent of `Itertools::into_group_map` that collects into a `BTreeMap`.
// See <https://github.com/rust-itertools/itertools/issues/520>.
fn group_into_btreemap<K: Ord, V>(pairs: impl IntoIterator<Item = (K, V)>) -> BTreeMap<K, Vec<V>> {
    let mut groups = BTreeMap::<_, Vec<_>>::new();

    for (key, value) in pairs {
        groups.entry(key).or_default().push(value);
    }

    groups
}

// Proposer preferences are signed with the fork of their proposal epoch.
// Web3Signer takes the domain from the fork info it gets,
// so each proposal epoch is sent with its own fork, even before that fork activates.
fn proposer_preferences_by_fork_info<P: Preset>(
    chain_config: &Config,
    genesis_validators_root: H256,
    preferences: Vec<(PublicKeyBytes, ProposerPreferences)>,
) -> Vec<ProposerPreferencesBatch> {
    let by_epoch = group_into_btreemap(preferences.into_iter().map(|(pubkey, pref)| {
        let proposal_epoch = misc::compute_epoch_at_slot::<P>(pref.proposal_slot);
        (proposal_epoch, (pubkey, pref))
    }));

    by_epoch
        .into_iter()
        .map(|(proposal_epoch, preferences)| {
            let fork_info =
                ForkInfo::at_epoch(chain_config, proposal_epoch, genesis_validators_root);

            (proposal_epoch, fork_info, preferences)
        })
        .collect()
}

fn builder_request_auth_triple<P: Preset>(
    chain_config: &Config,
    public_key: PublicKeyBytes,
    auth: &BuilderRequestAuth,
) -> SigningTriple<'static, P> {
    SigningTriple {
        message: SigningMessage::from(auth.clone()),
        signing_root: auth.signing_root(chain_config),
        public_key,
    }
}

#[cfg(test)]
mod tests {
    use types::{phase0::containers::Fork, preset::Minimal};

    use super::*;

    #[test]
    fn proposer_preferences_are_signed_with_the_fork_of_their_proposal_epoch() {
        // Gloas activates in epoch 1, so preferences for its first slots are signed in epoch 0,
        // while the head is still in Fulu.
        let config = Config::minimal().upgrade_once(Phase::Gloas, 1);
        let genesis_validators_root = H256::repeat_byte(1);

        let preferences = |proposal_slot| {
            let pref = ProposerPreferences {
                proposal_slot,
                ..ProposerPreferences::default()
            };

            (PublicKeyBytes::default(), pref)
        };

        let groups = proposer_preferences_by_fork_info::<Minimal>(
            &config,
            genesis_validators_root,
            vec![preferences(17), preferences(8), preferences(9)],
        );

        let gloas_fork = Fork {
            previous_version: config.fulu_fork_version,
            current_version: config.gloas_fork_version,
            epoch: 1,
        };

        let actual = groups
            .iter()
            .map(|(proposal_epoch, fork_info, preferences)| {
                let slots = preferences
                    .iter()
                    .map(|(_, pref)| pref.proposal_slot)
                    .collect_vec();

                (
                    *proposal_epoch,
                    fork_info.fork,
                    fork_info.genesis_validators_root,
                    slots,
                )
            })
            .collect_vec();

        assert_eq!(
            actual,
            [
                (1, gloas_fork, genesis_validators_root, vec![8, 9]),
                (2, gloas_fork, genesis_validators_root, vec![17]),
            ],
        );
    }
}
