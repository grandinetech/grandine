use core::{fmt::Display, future::Future, ops::Range};
use std::{
    collections::BTreeMap,
    sync::{Arc, OnceLock},
};

use anyhow::{Error, Result, anyhow, bail, ensure};
use block_producer::ProposerData;
use bls::SignatureBytes;
use builder_api::{
    consts::MaxBuilderEntries,
    gloas::containers::{BuilderEntry, BuilderPreferencesEntry, BuilderUrl},
    unphased::containers::SignedValidatorRegistrationV1,
};
use fork_choice_control::Wait;
use futures::{StreamExt as _, future::join_all, stream::FuturesUnordered};
use http_api_utils::{ValidatorLivenessResponse, ValidatorSyncDutyResponse};
use logging::{debug_with_peers, warn_with_peers};
use p2p::{BeaconCommitteeSubscription, SyncCommitteeSubscription};
use ssz::ContiguousList;
use std_ext::ArcExt;
use types::{
    altair::{
        containers::{SignedContributionAndProof, SyncCommitteeContribution, SyncCommitteeMessage},
        primitives::SubcommitteeIndex,
    },
    combined::{
        Attestation, BeaconState, SignedAggregateAndProof, SignedBeaconBlock,
        SignedBlindedBeaconBlock,
    },
    deneb::primitives::{Blob, KzgProof},
    gloas::containers::{
        PayloadAttestationData, PayloadAttestationMessage, SignedExecutionPayloadEnvelope,
        SignedProposerPreferences,
    },
    nonstandard::{KzgProofs, OwnAttestation, PublishedDuty},
    phase0::{
        containers::AttestationData,
        primitives::{CommitteeIndex, Epoch, Gwei, H256, Slot, Uint256, ValidatorIndex},
    },
    preset::Preset,
};

use crate::{
    beacon_node_api::{AttesterDuties, BeaconNodeApi, ProducedBlock, ProposerDuties, PtcDuties},
    chain_events::HeadStatus,
    local_beacon_node::LocalBeaconNode,
    misc,
    remote_beacon_node::RemoteBeaconNode,
    remote_beacon_nodes::RemoteBeaconNodes,
    slot_head::SlotHead,
};

/// The beacon nodes a slot's duties are performed against, at the head the slot's duties are
/// performed on: the built-in node with its state, or the serving remote ones when there is none.
#[derive(Clone)]
pub enum BeaconNodes<P: Preset, W: Wait> {
    Local(LocalBeaconNode<P, W>),
    Remote {
        nodes: RemoteNodes,
        slot_head: SlotHead<P>,
    },
}

/// The remote beacon nodes serving at a slot, in health order.
#[derive(Clone)]
pub struct RemoteNodes {
    nodes: Vec<Arc<RemoteBeaconNode>>,
    current_slot: Slot,
    max_empty_slots: u64,
    publish_to_every_node: Vec<PublishedDuty>,
    /// The node that produced the block of the slot, which alone holds its payload.
    producer: OnceLock<Arc<RemoteBeaconNode>>,
}

impl<P: Preset, W: Wait + Sync> BeaconNodes<P, W> {
    /// Whether `dependent_root` is a current dependent root of `epoch`.
    ///
    /// With remote nodes it is if any of them reports it: in a head event while synced with a
    /// current head, or when asked. One node cannot make duties another node served look stale.
    /// Nodes that are behind, syncing or down count only when no usable node reports a root.
    pub async fn is_current_dependent_root(
        &self,
        epoch: Epoch,
        validator_index: ValidatorIndex,
        dependent_root: H256,
    ) -> Result<bool> {
        match self {
            Self::Local(node) => {
                Ok(
                    BeaconNodeApi::<P>::dependent_root(node, epoch, validator_index).await?
                        == dependent_root,
                )
            }
            Self::Remote { nodes: remotes, .. } => {
                remotes
                    .is_current_dependent_root::<P>(epoch, validator_index, dependent_root)
                    .await
            }
        }
    }

    #[must_use]
    pub const fn has_local_node(&self) -> bool {
        matches!(self, Self::Local(_))
    }

    #[must_use]
    pub const fn head(&self) -> &SlotHead<P> {
        match self {
            Self::Local(node) => node.head(),
            Self::Remote { slot_head, .. } => slot_head,
        }
    }

    #[must_use]
    pub const fn state(&self) -> Option<&Arc<BeaconState<P>>> {
        match self {
            Self::Local(node) => Some(node.state()),
            Self::Remote { .. } => None,
        }
    }

    #[must_use]
    pub fn prefetch_slots(&self, current_slot: Slot) -> Range<Slot> {
        match self {
            Self::Local(_) => misc::slots_to_compute_in_advance(current_slot),
            // A remote node answers a whole epoch per request, so nothing is gained by asking
            // for less than the epochs in flight.
            Self::Remote { .. } => {
                let current_epoch =
                    helper_functions::misc::compute_epoch_at_slot::<P>(current_slot);

                helper_functions::misc::compute_start_slot_at_epoch::<P>(current_epoch)
                    ..helper_functions::misc::compute_start_slot_at_epoch::<P>(
                        current_epoch.saturating_add(2),
                    )
            }
        }
    }

    pub async fn attester_duties_at_slots(
        &self,
        slots: Range<Slot>,
        validator_indices: &[ValidatorIndex],
    ) -> Result<AttesterDuties> {
        match self {
            Self::Local(node) => node.attester_duties_at_slots(slots, validator_indices),
            Self::Remote { nodes: remotes, .. } => {
                remotes
                    .attester_duties_at_slots::<P>(slots, validator_indices)
                    .await
            }
        }
    }

    pub async fn head_block_root(&self) -> Result<H256> {
        match self {
            Self::Local(node) => Ok(node.head_block_root()),
            Self::Remote { nodes: remotes, .. } => remotes.head_block_root().await,
        }
    }
}

impl RemoteNodes {
    // Whether any node reports `dependent_root` as the dependent root of `epoch`.
    // Duties may come from a failover node, so another node's root must not make them look stale.
    //
    // Roots from head events go first, sparing requests. A node that is down keeps the roots of
    // its last head event, so they count only from synced nodes with a current head.
    //
    // Usable nodes without a head event are asked next. The others may be stuck on an old branch,
    // so they are asked only if no usable node reported a root.
    async fn is_current_dependent_root<P: Preset>(
        &self,
        epoch: Epoch,
        validator_index: ValidatorIndex,
        dependent_root: H256,
    ) -> Result<bool> {
        let (usable, unusable): (Vec<_>, Vec<_>) = self.nodes.iter().partition(|node| {
            node.health().is_synced()
                && matches!(
                    node.chain_head()
                        .status(self.current_slot, self.max_empty_slots),
                    HeadStatus::Usable(_) | HeadStatus::Future { .. },
                )
        });

        let mut any_reported = false;
        let mut to_ask = vec![];

        for node in usable {
            match node.chain_head().dependent_root_for(epoch) {
                Some(reported) if reported == dependent_root => return Ok(true),
                Some(_) => any_reported = true,
                None => to_ask.push(node),
            }
        }

        for node in to_ask {
            match Self::ask_dependent_root::<P>(node, epoch, validator_index).await {
                Some(reported) if reported == dependent_root => return Ok(true),
                Some(_) => any_reported = true,
                None => {}
            }
        }

        if any_reported {
            return Ok(false);
        }

        for node in unusable {
            match Self::ask_dependent_root::<P>(node, epoch, validator_index).await {
                Some(reported) if reported == dependent_root => return Ok(true),
                Some(_) => any_reported = true,
                None => {}
            }
        }

        ensure!(
            any_reported,
            "no beacon node was able to produce the dependent root of epoch {epoch}",
        );

        Ok(false)
    }

    async fn ask_dependent_root<P: Preset>(
        node: &Arc<RemoteBeaconNode>,
        epoch: Epoch,
        validator_index: ValidatorIndex,
    ) -> Option<H256> {
        BeaconNodeApi::<P>::dependent_root(node.as_ref(), epoch, validator_index)
            .await
            .inspect_err(|error| {
                debug_with_peers!(
                    "{node} beacon node failed to produce the dependent root of epoch \
                     {epoch}: {error:?}",
                );
            })
            .ok()
    }

    pub fn new(remotes: &RemoteBeaconNodes, current_slot: Slot, max_empty_slots: u64) -> Self {
        Self {
            nodes: remotes.serving().map(ArcExt::clone_arc).collect(),
            current_slot,
            max_empty_slots,
            publish_to_every_node: remotes.publish_to_every_node().to_vec(),
            producer: OnceLock::new(),
        }
    }

    pub fn led_by(mut self, node: &Arc<RemoteBeaconNode>) -> Option<Self> {
        let position = self
            .nodes
            .iter()
            .position(|serving| Arc::ptr_eq(serving, node))?;

        self.nodes[..=position].rotate_right(1);
        Some(self)
    }

    fn serving_nodes(&self) -> Vec<Arc<RemoteBeaconNode>> {
        self.nodes
            .iter()
            .filter(|node| node.health().can_serve())
            .map(ArcExt::clone_arc)
            .collect()
    }

    async fn attester_duties_at_slots<P: Preset>(
        &self,
        slots: Range<Slot>,
        validator_indices: &[ValidatorIndex],
    ) -> Result<AttesterDuties> {
        // `slots` must lie within one epoch, as the duties carry a single dependent root.
        let epoch = helper_functions::misc::compute_epoch_at_slot::<P>(slots.start);
        let operation = format!("produce attester duties for epoch {epoch}");

        let (node, duties) = self
            .first_success(&operation, |node| {
                node.attester_duties(epoch, validator_indices)
            })
            .await?;

        debug_with_peers!(
            "{node} beacon node produced {} attester duties for epoch {epoch} \
             under dependent root {:?}",
            duties.duties.len(),
            duties.dependent_root,
        );

        Ok(duties)
    }

    async fn first_success<'this, T, Fut>(
        &'this self,
        operation: &str,
        attempt: impl Fn(&'this RemoteBeaconNode) -> Fut,
    ) -> Result<(&'this Arc<RemoteBeaconNode>, T)>
    where
        Fut: Future<Output = Result<T>>,
    {
        let mut attempts = Vec::with_capacity(self.nodes.len());

        for node in &self.nodes {
            attempts.push((node, attempt(node.as_ref())));
        }

        first_success(operation, attempts).await
    }

    async fn head_block_root(&self) -> Result<H256> {
        let operation = "produce the head block root";

        // The head of the earliest node holding one, so that the root signed for is one it knows.
        for node in &self.nodes {
            if let Ok(Some(block_root)) = node
                .chain_head()
                .get(self.current_slot, self.max_empty_slots)
            {
                return Ok(block_root);
            }
        }

        let (node, root) = self
            .first_success(operation, |node| {
                node.fresh_head_block_root(self.current_slot)
            })
            .await?;

        debug_with_peers!("{node} beacon node reported head block root {root:?}");

        Ok(root)
    }

    pub fn slot_head<P: Preset>(&self, slot: Slot) -> Option<SlotHead<P>> {
        for node in &self.nodes {
            match node.slot_head::<P>(slot) {
                Ok(Some(slot_head)) => return Some(slot_head),
                Ok(None) => {}
                Err(error) => {
                    warn_with_peers!("{node} beacon node reported an unusable head: {error:?}");
                }
            }
        }

        None
    }

    fn producer_first(&self) -> Vec<Arc<RemoteBeaconNode>> {
        let producer = self.producer.get();

        // The producer goes first, as it is known to be able to import what it produced.
        producer
            .map(ArcExt::clone_arc)
            .into_iter()
            .chain(
                self.serving_nodes()
                    .into_iter()
                    .filter(|node| producer.is_none_or(|producer| !Arc::ptr_eq(node, producer))),
            )
            .collect()
    }

    fn should_publish_to_every_node(&self, duty: Option<PublishedDuty>) -> bool {
        duty.is_none_or(|duty| should_publish_to_every_node(&self.publish_to_every_node, duty))
    }

    fn spawn_publish<T, F, Fut>(
        &self,
        operation: &'static str,
        duty: Option<PublishedDuty>,
        items: &T,
        attempt: F,
    ) where
        T: ToOwned + ?Sized + 'static,
        T::Owned: Send + Sync + 'static,
        F: Fn(Arc<RemoteBeaconNode>, Arc<T::Owned>) -> Fut + Send + 'static,
        Fut: Future<Output = Result<()>> + Send + 'static,
    {
        let publishing = self.publish(operation, duty, items, attempt);

        tokio::spawn(async move {
            if let Err(error) = publishing.await {
                warn_with_peers!("{error:?}");
            }
        });
    }

    fn publish<T, F, Fut>(
        &self,
        operation: &'static str,
        duty: Option<PublishedDuty>,
        items: &T,
        attempt: F,
    ) -> impl Future<Output = Result<()>> + Send + use<T, F, Fut>
    where
        T: ToOwned + ?Sized + 'static,
        T::Owned: Send + Sync + 'static,
        F: Fn(Arc<RemoteBeaconNode>, Arc<T::Owned>) -> Fut + Send + 'static,
        Fut: Future<Output = Result<()>> + Send + 'static,
    {
        let publish_to = self.serving_nodes();
        let to_every_node = self.should_publish_to_every_node(duty);
        let items = Arc::new(items.to_owned());
        let attempt = move |node| attempt(node, items.clone_arc());

        publish(operation, publish_to, to_every_node, attempt)
    }
}

impl<P: Preset> BeaconNodeApi<P> for RemoteNodes {
    async fn liveness(
        &self,
        epoch: Epoch,
        validator_indices: &[ValidatorIndex],
    ) -> Result<Vec<ValidatorLivenessResponse>> {
        // A validator seen live by any node is live.
        let mut liveness = validator_indices
            .iter()
            .map(|validator_index| (*validator_index, false))
            .collect::<BTreeMap<_, _>>();

        let mut any_success = false;

        // A node that is behind has not seen the attestations and reports nobody live.
        let ready_nodes = self.nodes.iter().filter(|node| node.health().is_ready());

        let responses = join_all(ready_nodes.map(|node| async move {
            let result = BeaconNodeApi::<P>::liveness(node.as_ref(), epoch, validator_indices);
            (result.await, node)
        }))
        .await;

        for (result, node) in responses {
            match result {
                Ok(response) => {
                    any_success = true;

                    for entry in response {
                        if entry.is_live
                            && let Some(live) = liveness.get_mut(&entry.index)
                        {
                            *live = true;
                        }
                    }
                }
                Err(error) => warn_with_peers!(
                    "{node} beacon node failed to report liveness for epoch {epoch}: {error:?}",
                ),
            }
        }

        ensure!(
            any_success,
            "no ready beacon node could report validator liveness for epoch {epoch}",
        );

        Ok(liveness
            .into_iter()
            .map(|(index, is_live)| ValidatorLivenessResponse { index, is_live })
            .collect())
    }

    async fn dependent_root(&self, epoch: Epoch, validator_index: ValidatorIndex) -> Result<H256> {
        // A head event already reported the root, sparing the request it would take to ask.
        for node in &self.nodes {
            if let Some(dependent_root) = node.chain_head().dependent_root_for(epoch) {
                return Ok(dependent_root);
            }
        }

        let operation = format!("produce the dependent root of epoch {epoch}");

        self.first_success(&operation, |node| {
            BeaconNodeApi::<P>::dependent_root(node, epoch, validator_index)
        })
        .await
        .map(|(_, dependent_root)| dependent_root)
    }

    async fn attestation_data(
        &self,
        slot: Slot,
        committee_index: CommitteeIndex,
    ) -> Result<AttestationData> {
        let operation = format!("produce attestation data for slot {slot}");

        let (node, data) = self
            .first_success(&operation, |node| {
                BeaconNodeApi::<P>::attestation_data(node, slot, committee_index)
            })
            .await?;

        if !node.health().is_ready() {
            debug_with_peers!(
                "attestation data for slot {slot} came from {node}, which is not fully synced",
            );
        }

        debug_with_peers!("{node} beacon node produced attestation data for slot {slot}: {data:?}");

        Ok(data)
    }

    async fn aggregate_attestation(
        &self,
        data: AttestationData,
        committee_index: CommitteeIndex,
    ) -> Result<Attestation<P>> {
        let operation = format!(
            "produce an aggregate attestation for committee {committee_index} in slot {}",
            data.slot,
        );

        self.first_success(&operation, |node| {
            BeaconNodeApi::<P>::aggregate_attestation(node, data, committee_index)
        })
        .await
        .map(|(_, aggregate)| aggregate)
    }

    async fn publish_singular_attestations(
        &self,
        attestations: &[OwnAttestation<P>],
    ) -> Result<()> {
        self.spawn_publish(
            "publish attestations",
            Some(PublishedDuty::Attestations),
            attestations,
            move |node, attestations| async move {
                BeaconNodeApi::<P>::publish_singular_attestations(node.as_ref(), &attestations)
                    .await
            },
        );

        Ok(())
    }

    async fn publish_aggregates_and_proofs(
        &self,
        aggregates_and_proofs: &[Arc<SignedAggregateAndProof<P>>],
    ) -> Result<()> {
        self.spawn_publish(
            "publish aggregates and proofs",
            Some(PublishedDuty::Aggregates),
            aggregates_and_proofs,
            move |node, aggregates_and_proofs| async move {
                BeaconNodeApi::<P>::publish_aggregates_and_proofs(
                    node.as_ref(),
                    &aggregates_and_proofs,
                )
                .await
            },
        );

        Ok(())
    }

    async fn subscribe_to_beacon_committees(
        &self,
        current_slot: Slot,
        subscriptions: &[BeaconCommitteeSubscription],
    ) -> Result<()> {
        self.spawn_publish(
            "update beacon committee subscriptions",
            None,
            subscriptions,
            move |node, subscriptions| async move {
                BeaconNodeApi::<P>::subscribe_to_beacon_committees(
                    node.as_ref(),
                    current_slot,
                    &subscriptions,
                )
                .await
            },
        );

        Ok(())
    }

    async fn sync_committee_duties(
        &self,
        epoch: Epoch,
        validator_indices: &[ValidatorIndex],
    ) -> Result<Vec<ValidatorSyncDutyResponse>> {
        let operation = format!("produce sync committee duties for epoch {epoch}");

        let (node, duties) = self
            .first_success(&operation, |node| {
                BeaconNodeApi::<P>::sync_committee_duties(node, epoch, validator_indices)
            })
            .await?;

        debug_with_peers!(
            "{node} beacon node produced {} sync committee duties for epoch {epoch}",
            duties.len(),
        );

        Ok(duties)
    }

    async fn publish_sync_committee_messages(
        &self,
        messages: &BTreeMap<SubcommitteeIndex, Vec<SyncCommitteeMessage>>,
    ) -> Result<()> {
        self.spawn_publish(
            "publish sync committee messages",
            Some(PublishedDuty::SyncCommitteeMessages),
            messages,
            move |node, messages| async move {
                BeaconNodeApi::<P>::publish_sync_committee_messages(node.as_ref(), &messages).await
            },
        );

        Ok(())
    }

    async fn subscribe_to_sync_committees(
        &self,
        current_epoch: Epoch,
        subscriptions: &[SyncCommitteeSubscription],
    ) -> Result<()> {
        // Every node is told, as any of them may be asked to contribute later.
        self.publish(
            "update sync committee subscriptions",
            None,
            subscriptions,
            move |node, subscriptions| async move {
                BeaconNodeApi::<P>::subscribe_to_sync_committees(
                    node.as_ref(),
                    current_epoch,
                    &subscriptions,
                )
                .await
            },
        )
        .await
    }

    async fn sync_committee_contribution(
        &self,
        slot: Slot,
        subcommittee_index: SubcommitteeIndex,
        beacon_block_root: H256,
    ) -> Result<SyncCommitteeContribution<P>> {
        let operation = format!(
            "produce a sync committee contribution for subcommittee {subcommittee_index} \
             in slot {slot}",
        );

        self.first_success(&operation, |node| {
            BeaconNodeApi::<P>::sync_committee_contribution(
                node,
                slot,
                subcommittee_index,
                beacon_block_root,
            )
        })
        .await
        .map(|(_, contribution)| contribution)
    }

    async fn publish_contributions_and_proofs(
        &self,
        contributions_and_proofs: &[SignedContributionAndProof<P>],
    ) -> Result<()> {
        self.spawn_publish(
            "publish contributions and proofs",
            Some(PublishedDuty::SyncCommitteeContributions),
            contributions_and_proofs,
            move |node, contributions_and_proofs| async move {
                BeaconNodeApi::<P>::publish_contributions_and_proofs(
                    node.as_ref(),
                    &contributions_and_proofs,
                )
                .await
            },
        );

        Ok(())
    }

    async fn ptc_duties(
        &self,
        epoch: Epoch,
        validator_indices: &[ValidatorIndex],
    ) -> Result<PtcDuties> {
        let operation = format!("produce PTC duties for epoch {epoch}");

        let (node, duties) = self
            .first_success(&operation, |node| {
                BeaconNodeApi::<P>::ptc_duties(node, epoch, validator_indices)
            })
            .await?;

        debug_with_peers!(
            "{node} beacon node produced {} PTC duties for epoch {epoch} \
             under dependent root {:?}",
            duties.duties.len(),
            duties.dependent_root,
        );

        Ok(duties)
    }

    async fn proposer_duties(&self, epoch: Epoch) -> Result<ProposerDuties> {
        let operation = format!("produce proposer duties for epoch {epoch}");

        let (node, duties) = self
            .first_success(&operation, |node| {
                BeaconNodeApi::<P>::proposer_duties(node, epoch)
            })
            .await?;

        debug_with_peers!(
            "{node} beacon node produced {} proposer duties for epoch {epoch} \
             under dependent root {:?}",
            duties.duties.len(),
            duties.dependent_root,
        );

        Ok(duties)
    }

    // A block for another slot or proposer cannot be signed.
    // Treating it as a failure lets the next node produce one.
    async fn produce_block(
        &self,
        slot: Slot,
        proposer_index: ValidatorIndex,
        randao_reveal: SignatureBytes,
        graffiti: Option<H256>,
        builder_boost_factor: Uint256,
        min_bid: Gwei,
        builders: &ContiguousList<BuilderEntry, MaxBuilderEntries>,
    ) -> Result<ProducedBlock<P>> {
        let (producer, block) = self
            .first_success("produce a block", |node| async move {
                let produced = BeaconNodeApi::<P>::produce_block(
                    node,
                    slot,
                    proposer_index,
                    randao_reveal,
                    graffiti,
                    builder_boost_factor,
                    min_bid,
                    builders,
                )
                .await?;

                let (block_slot, block_proposer_index) = produced.block.slot_and_proposer();

                if (block_slot, block_proposer_index) != (slot, proposer_index) {
                    warn_with_peers!(
                        "{node} beacon node produced a block for slot {block_slot} and proposer \
                         {block_proposer_index} where slot {slot} and proposer {proposer_index} \
                         were requested",
                    );

                    bail!("block for another slot or proposer");
                }

                Ok(produced)
            })
            .await?;

        self.producer.get_or_init(|| producer.clone_arc());

        Ok(block)
    }

    async fn publish_block(
        &self,
        signed_block: &Arc<SignedBeaconBlock<P>>,
        kzg_proofs: Option<&KzgProofs<P>>,
        blobs: Option<&ContiguousList<Blob<P>, P::MaxBlobCommitmentsPerBlock>>,
        builder_url: Option<&BuilderUrl>,
    ) -> Result<()> {
        let signed_block = signed_block.clone_arc();
        let kzg_proofs = Arc::new(kzg_proofs.cloned());
        let blobs = Arc::new(blobs.cloned());
        let builder_url = Arc::new(builder_url.cloned());

        let operation = "publish a block";
        let to_every_node = self.should_publish_to_every_node(Some(PublishedDuty::Blocks));

        publish(
            operation,
            self.producer_first(),
            to_every_node,
            move |node| {
                let signed_block = signed_block.clone_arc();
                let kzg_proofs = kzg_proofs.clone_arc();
                let blobs = blobs.clone_arc();
                let builder_url = builder_url.clone_arc();

                async move {
                    BeaconNodeApi::<P>::publish_block(
                        node.as_ref(),
                        &signed_block,
                        kzg_proofs.as_ref().as_ref(),
                        blobs.as_ref().as_ref(),
                        builder_url.as_ref().as_ref(),
                    )
                    .await
                }
            },
        )
        .await
    }

    async fn publish_blinded_block(
        &self,
        signed_block: &SignedBlindedBeaconBlock<P>,
    ) -> Result<()> {
        let signed_block = Arc::new(signed_block.clone());

        // Only the producer holds the header to unblind it, so no other node is asked.
        let producer = self
            .producer
            .get()
            .map(ArcExt::clone_arc)
            .into_iter()
            .collect();

        publish("publish a blinded block", producer, false, move |node| {
            let signed_block = signed_block.clone_arc();

            async move {
                BeaconNodeApi::<P>::publish_blinded_block(node.as_ref(), &signed_block).await
            }
        })
        .await
    }

    async fn publish_execution_payload_envelope(
        &self,
        signed_envelope: &Arc<SignedExecutionPayloadEnvelope<P>>,
        kzg_proofs: &ContiguousList<KzgProof, P::MaxCellProofsPerBlock>,
        blobs: &ContiguousList<Blob<P>, P::MaxBlobCommitmentsPerBlock>,
    ) -> Result<()> {
        let signed_envelope = signed_envelope.clone_arc();
        let kzg_proofs = Arc::new(kzg_proofs.clone());
        let blobs = Arc::new(blobs.clone());

        let operation = "publish an execution payload envelope";

        // Only the producer is sure to hold the block by now; the others may still be importing
        // it and would refuse its envelope, so they are left to gossip unless the producer fails.
        publish(operation, self.producer_first(), false, move |node| {
            let signed_envelope = signed_envelope.clone_arc();
            let kzg_proofs = kzg_proofs.clone_arc();
            let blobs = blobs.clone_arc();

            async move {
                BeaconNodeApi::<P>::publish_execution_payload_envelope(
                    node.as_ref(),
                    &signed_envelope,
                    &kzg_proofs,
                    &blobs,
                )
                .await
            }
        })
        .await
    }

    async fn payload_attestation_data(&self, slot: Slot) -> Result<Option<PayloadAttestationData>> {
        let operation = format!("produce payload attestation data for slot {slot}");

        // A node that has seen no block only settles the slot once every node agrees; a node that
        // has fallen behind never answers with data.
        let mut none_seen = false;

        for node in &self.nodes {
            match BeaconNodeApi::<P>::payload_attestation_data(node.as_ref(), slot).await {
                Ok(Some(data)) => {
                    debug_with_peers!(
                        "{node} beacon node produced payload attestation data \
                         for slot {slot}: {data:?}",
                    );
                    return Ok(Some(data));
                }
                Ok(None) => none_seen = true,
                Err(error) => {
                    debug_with_peers!("{node} beacon node failed to {operation}: {error:?}");
                }
            }
        }

        if none_seen {
            return Ok(None);
        }

        bail!("no beacon node was able to {operation}")
    }

    async fn publish_payload_attestations(
        &self,
        messages: &[Arc<PayloadAttestationMessage>],
    ) -> Result<()> {
        self.spawn_publish(
            "publish payload attestations",
            Some(PublishedDuty::PayloadAttestations),
            messages,
            move |node, messages| async move {
                BeaconNodeApi::<P>::publish_payload_attestations(node.as_ref(), &messages).await
            },
        );

        Ok(())
    }

    async fn prepare_beacon_proposer(
        &self,
        current_slot: Slot,
        proposers: &[ProposerData],
    ) -> Result<()> {
        self.spawn_publish(
            "prepare beacon proposers",
            None,
            proposers,
            move |node, proposers| async move {
                BeaconNodeApi::<P>::prepare_beacon_proposer(node.as_ref(), current_slot, &proposers)
                    .await
            },
        );

        Ok(())
    }

    async fn register_validators(
        &self,
        registrations: &[SignedValidatorRegistrationV1],
    ) -> Result<()> {
        // Awaited so that the caller's chunks reach the relay one at a time.
        self.publish(
            "register validators",
            None,
            registrations,
            move |node, registrations| async move {
                BeaconNodeApi::<P>::register_validators(node.as_ref(), &registrations).await
            },
        )
        .await
    }

    async fn publish_proposer_preferences(
        &self,
        preferences: &[Arc<SignedProposerPreferences>],
    ) -> Result<()> {
        self.publish(
            "publish proposer preferences",
            Some(PublishedDuty::ProposerPreferences),
            preferences,
            move |node, preferences| async move {
                BeaconNodeApi::<P>::publish_proposer_preferences(node.as_ref(), &preferences).await
            },
        )
        .await
    }

    async fn submit_builder_preferences(&self, entries: &[BuilderPreferencesEntry]) -> Result<()> {
        // The node passes the preferences on to the builders, so one node taking them is enough.
        self.first_success("submit builder preferences", |node| async move {
            BeaconNodeApi::<P>::submit_builder_preferences(node, entries).await
        })
        .await
        .map(|_| ())
    }
}

impl<P: Preset, W: Wait + Sync> BeaconNodeApi<P> for BeaconNodes<P, W> {
    async fn liveness(
        &self,
        epoch: Epoch,
        validator_indices: &[ValidatorIndex],
    ) -> Result<Vec<ValidatorLivenessResponse>> {
        match self {
            Self::Local(node) => node.liveness(epoch, validator_indices).await,
            Self::Remote { nodes: remotes, .. } => {
                BeaconNodeApi::<P>::liveness(remotes, epoch, validator_indices).await
            }
        }
    }

    async fn dependent_root(&self, epoch: Epoch, validator_index: ValidatorIndex) -> Result<H256> {
        match self {
            Self::Local(node) => node.dependent_root(epoch, validator_index).await,
            Self::Remote { nodes: remotes, .. } => {
                BeaconNodeApi::<P>::dependent_root(remotes, epoch, validator_index).await
            }
        }
    }

    async fn attestation_data(
        &self,
        slot: Slot,
        committee_index: CommitteeIndex,
    ) -> Result<AttestationData> {
        match self {
            Self::Local(node) => node.attestation_data(slot, committee_index).await,
            Self::Remote { nodes: remotes, .. } => {
                BeaconNodeApi::<P>::attestation_data(remotes, slot, committee_index).await
            }
        }
    }

    async fn aggregate_attestation(
        &self,
        data: AttestationData,
        committee_index: CommitteeIndex,
    ) -> Result<Attestation<P>> {
        match self {
            Self::Local(node) => node.aggregate_attestation(data, committee_index).await,
            Self::Remote { nodes: remotes, .. } => {
                remotes.aggregate_attestation(data, committee_index).await
            }
        }
    }

    async fn publish_singular_attestations(
        &self,
        attestations: &[OwnAttestation<P>],
    ) -> Result<()> {
        match self {
            Self::Local(node) => node.publish_singular_attestations(attestations).await,
            Self::Remote { nodes: remotes, .. } => {
                remotes.publish_singular_attestations(attestations).await
            }
        }
    }

    async fn publish_aggregates_and_proofs(
        &self,
        aggregates_and_proofs: &[Arc<SignedAggregateAndProof<P>>],
    ) -> Result<()> {
        match self {
            Self::Local(node) => {
                node.publish_aggregates_and_proofs(aggregates_and_proofs)
                    .await
            }
            Self::Remote { nodes: remotes, .. } => {
                remotes
                    .publish_aggregates_and_proofs(aggregates_and_proofs)
                    .await
            }
        }
    }

    async fn subscribe_to_beacon_committees(
        &self,
        current_slot: Slot,
        subscriptions: &[BeaconCommitteeSubscription],
    ) -> Result<()> {
        if subscriptions.is_empty() {
            return Ok(());
        }

        match self {
            Self::Local(node) => {
                node.subscribe_to_beacon_committees(current_slot, subscriptions)
                    .await
            }
            Self::Remote { nodes: remotes, .. } => {
                BeaconNodeApi::<P>::subscribe_to_beacon_committees(
                    remotes,
                    current_slot,
                    subscriptions,
                )
                .await
            }
        }
    }

    async fn sync_committee_duties(
        &self,
        epoch: Epoch,
        validator_indices: &[ValidatorIndex],
    ) -> Result<Vec<ValidatorSyncDutyResponse>> {
        match self {
            Self::Local(node) => node.sync_committee_duties(epoch, validator_indices).await,
            Self::Remote { nodes: remotes, .. } => {
                BeaconNodeApi::<P>::sync_committee_duties(remotes, epoch, validator_indices).await
            }
        }
    }

    async fn publish_sync_committee_messages(
        &self,
        messages: &BTreeMap<SubcommitteeIndex, Vec<SyncCommitteeMessage>>,
    ) -> Result<()> {
        match self {
            Self::Local(node) => node.publish_sync_committee_messages(messages).await,
            Self::Remote { nodes: remotes, .. } => {
                BeaconNodeApi::<P>::publish_sync_committee_messages(remotes, messages).await
            }
        }
    }

    async fn subscribe_to_sync_committees(
        &self,
        current_epoch: Epoch,
        subscriptions: &[SyncCommitteeSubscription],
    ) -> Result<()> {
        if subscriptions.is_empty() {
            return Ok(());
        }

        match self {
            Self::Local(node) => {
                node.subscribe_to_sync_committees(current_epoch, subscriptions)
                    .await
            }
            Self::Remote { nodes: remotes, .. } => {
                BeaconNodeApi::<P>::subscribe_to_sync_committees(
                    remotes,
                    current_epoch,
                    subscriptions,
                )
                .await
            }
        }
    }

    async fn sync_committee_contribution(
        &self,
        slot: Slot,
        subcommittee_index: SubcommitteeIndex,
        beacon_block_root: H256,
    ) -> Result<SyncCommitteeContribution<P>> {
        match self {
            Self::Local(node) => {
                node.sync_committee_contribution(slot, subcommittee_index, beacon_block_root)
                    .await
            }
            Self::Remote { nodes: remotes, .. } => {
                remotes
                    .sync_committee_contribution(slot, subcommittee_index, beacon_block_root)
                    .await
            }
        }
    }

    async fn publish_contributions_and_proofs(
        &self,
        contributions_and_proofs: &[SignedContributionAndProof<P>],
    ) -> Result<()> {
        match self {
            Self::Local(node) => {
                node.publish_contributions_and_proofs(contributions_and_proofs)
                    .await
            }
            Self::Remote { nodes: remotes, .. } => {
                remotes
                    .publish_contributions_and_proofs(contributions_and_proofs)
                    .await
            }
        }
    }

    async fn ptc_duties(
        &self,
        epoch: Epoch,
        validator_indices: &[ValidatorIndex],
    ) -> Result<PtcDuties> {
        match self {
            Self::Local(node) => node.ptc_duties(epoch, validator_indices).await,
            Self::Remote { nodes: remotes, .. } => {
                BeaconNodeApi::<P>::ptc_duties(remotes, epoch, validator_indices).await
            }
        }
    }

    async fn proposer_duties(&self, epoch: Epoch) -> Result<ProposerDuties> {
        match self {
            Self::Local(node) => node.proposer_duties(epoch).await,
            Self::Remote { nodes: remotes, .. } => {
                BeaconNodeApi::<P>::proposer_duties(remotes, epoch).await
            }
        }
    }

    async fn produce_block(
        &self,
        slot: Slot,
        proposer_index: ValidatorIndex,
        randao_reveal: SignatureBytes,
        graffiti: Option<H256>,
        builder_boost_factor: Uint256,
        min_bid: Gwei,
        builders: &ContiguousList<BuilderEntry, MaxBuilderEntries>,
    ) -> Result<ProducedBlock<P>> {
        match self {
            Self::Local(node) => {
                node.produce_block(
                    slot,
                    proposer_index,
                    randao_reveal,
                    graffiti,
                    builder_boost_factor,
                    min_bid,
                    builders,
                )
                .await
            }
            Self::Remote { nodes: remotes, .. } => {
                remotes
                    .produce_block(
                        slot,
                        proposer_index,
                        randao_reveal,
                        graffiti,
                        builder_boost_factor,
                        min_bid,
                        builders,
                    )
                    .await
            }
        }
    }

    async fn publish_block(
        &self,
        signed_block: &Arc<SignedBeaconBlock<P>>,
        kzg_proofs: Option<&KzgProofs<P>>,
        blobs: Option<&ContiguousList<Blob<P>, P::MaxBlobCommitmentsPerBlock>>,
        builder_url: Option<&BuilderUrl>,
    ) -> Result<()> {
        match self {
            Self::Local(node) => {
                node.publish_block(signed_block, kzg_proofs, blobs, builder_url)
                    .await
            }
            Self::Remote { nodes: remotes, .. } => {
                remotes
                    .publish_block(signed_block, kzg_proofs, blobs, builder_url)
                    .await
            }
        }
    }

    async fn publish_blinded_block(
        &self,
        signed_block: &SignedBlindedBeaconBlock<P>,
    ) -> Result<()> {
        match self {
            Self::Local(node) => node.publish_blinded_block(signed_block).await,
            Self::Remote { nodes: remotes, .. } => {
                remotes.publish_blinded_block(signed_block).await
            }
        }
    }

    async fn publish_execution_payload_envelope(
        &self,
        signed_envelope: &Arc<SignedExecutionPayloadEnvelope<P>>,
        kzg_proofs: &ContiguousList<KzgProof, P::MaxCellProofsPerBlock>,
        blobs: &ContiguousList<Blob<P>, P::MaxBlobCommitmentsPerBlock>,
    ) -> Result<()> {
        match self {
            Self::Local(node) => {
                node.publish_execution_payload_envelope(signed_envelope, kzg_proofs, blobs)
                    .await
            }
            Self::Remote { nodes: remotes, .. } => {
                remotes
                    .publish_execution_payload_envelope(signed_envelope, kzg_proofs, blobs)
                    .await
            }
        }
    }

    async fn payload_attestation_data(&self, slot: Slot) -> Result<Option<PayloadAttestationData>> {
        match self {
            Self::Local(node) => node.payload_attestation_data(slot).await,
            Self::Remote { nodes: remotes, .. } => {
                BeaconNodeApi::<P>::payload_attestation_data(remotes, slot).await
            }
        }
    }

    async fn publish_payload_attestations(
        &self,
        messages: &[Arc<PayloadAttestationMessage>],
    ) -> Result<()> {
        match self {
            Self::Local(node) => node.publish_payload_attestations(messages).await,
            Self::Remote { nodes: remotes, .. } => {
                BeaconNodeApi::<P>::publish_payload_attestations(remotes, messages).await
            }
        }
    }

    async fn prepare_beacon_proposer(
        &self,
        current_slot: Slot,
        proposers: &[ProposerData],
    ) -> Result<()> {
        if proposers.is_empty() {
            return Ok(());
        }

        match self {
            Self::Local(node) => node.prepare_beacon_proposer(current_slot, proposers).await,
            Self::Remote { nodes: remotes, .. } => {
                BeaconNodeApi::<P>::prepare_beacon_proposer(remotes, current_slot, proposers).await
            }
        }
    }

    async fn register_validators(
        &self,
        registrations: &[SignedValidatorRegistrationV1],
    ) -> Result<()> {
        if registrations.is_empty() {
            return Ok(());
        }

        match self {
            Self::Local(node) => node.register_validators(registrations).await,
            Self::Remote { nodes: remotes, .. } => {
                BeaconNodeApi::<P>::register_validators(remotes, registrations).await
            }
        }
    }

    async fn publish_proposer_preferences(
        &self,
        preferences: &[Arc<SignedProposerPreferences>],
    ) -> Result<()> {
        match self {
            Self::Local(node) => node.publish_proposer_preferences(preferences).await,
            Self::Remote { nodes: remotes, .. } => {
                BeaconNodeApi::<P>::publish_proposer_preferences(remotes, preferences).await
            }
        }
    }

    async fn submit_builder_preferences(&self, entries: &[BuilderPreferencesEntry]) -> Result<()> {
        match self {
            Self::Local(node) => node.submit_builder_preferences(entries).await,
            Self::Remote { nodes: remotes, .. } => {
                BeaconNodeApi::<P>::submit_builder_preferences(remotes, entries).await
            }
        }
    }
}

async fn publish<F, Fut>(
    operation: &'static str,
    remotes: Vec<Arc<RemoteBeaconNode>>,
    to_every_node: bool,
    attempt: F,
) -> Result<()>
where
    F: Fn(Arc<RemoteBeaconNode>) -> Fut,
    Fut: Future<Output = Result<()>> + Send + 'static,
{
    if to_every_node {
        return broadcast(operation, remotes, attempt).await;
    }

    let mut failures = Vec::new();

    for node in remotes {
        match attempt(node.clone_arc()).await {
            Ok(()) => return Ok(()),
            Err(error) => {
                log_publish_failure(&node, operation, &error);
                failures.push((node, error));
            }
        }
    }

    Err(publish_error(operation, &failures))
}

async fn broadcast<F, Fut>(
    operation: &'static str,
    remotes: Vec<Arc<RemoteBeaconNode>>,
    attempt: F,
) -> Result<()>
where
    F: Fn(Arc<RemoteBeaconNode>) -> Fut,
    Fut: Future<Output = Result<()>> + Send + 'static,
{
    // Spawned so that a node slow to answer is still published to after another has accepted.
    let mut attempts = remotes
        .into_iter()
        .map(|node| {
            let attempt = attempt(node.clone_arc());

            tokio::spawn(async move {
                attempt.await.map_err(|error| {
                    log_publish_failure(&node, operation, &error);
                    (node, error)
                })
            })
        })
        .collect::<FuturesUnordered<_>>();

    let mut failures = Vec::new();

    while let Some(result) = attempts.next().await {
        match result {
            Ok(Ok(())) => return Ok(()),
            Ok(Err(failure)) => failures.push(failure),
            Err(error) => warn_with_peers!("task to {operation} failed: {error:?}"),
        }
    }

    Err(publish_error(operation, &failures))
}

fn log_publish_failure(node: &RemoteBeaconNode, operation: &str, error: &Error) {
    debug_with_peers!("{node} beacon node failed to {operation}: {error:?}");
}

fn publish_error(operation: &str, failures: &[(Arc<RemoteBeaconNode>, Error)]) -> Error {
    let reasons = failures
        .iter()
        .map(|(node, error)| format!("{node}: {error}"))
        .collect::<Vec<_>>()
        .join("; ");

    anyhow!("no remote beacon node was able to {operation} ({reasons})")
}

async fn first_success<N: Display, T, F: Future<Output = Result<T>>>(
    operation: &str,
    attempts: impl IntoIterator<Item = (N, F)>,
) -> Result<(N, T)> {
    for (name, attempt) in attempts {
        match attempt.await {
            Ok(value) => return Ok((name, value)),
            Err(error) => {
                debug_with_peers!("{name} beacon node failed to {operation}: {error:?}");
            }
        }
    }

    bail!("no beacon node was able to {operation}")
}

fn should_publish_to_every_node(configured: &[PublishedDuty], duty: PublishedDuty) -> bool {
    configured
        .iter()
        .any(|configured| matches!(configured, PublishedDuty::All) || *configured == duty)
}

#[cfg(test)]
mod tests {
    use core::{
        iter::once,
        sync::atomic::{AtomicUsize, Ordering},
        time::Duration,
    };

    use anyhow::ensure;
    use axum::{Json, Router};
    use reqwest::Client;
    use serde_json::json;
    use test_case::test_case;
    use tokio::{net::TcpListener, time::sleep};
    use types::{config::Config as ChainConfig, preset::Mainnet};

    use super::*;
    use crate::health::Health;

    // A block for another slot or proposer cannot be signed, so the next node is asked for one.
    #[test_case(1, 0; "another slot")]
    #[test_case(0, 1; "another proposer")]
    #[tokio::test]
    async fn a_mismatched_block_makes_the_next_node_produce(
        slot_offset: Slot,
        proposer_offset: ValidatorIndex,
    ) -> Result<()> {
        use http_api_utils::{ETH_CONSENSUS_VERSION, ETH_EXECUTION_PAYLOAD_INCLUDED};
        use httpmock::{Method, MockServer};
        use mime::APPLICATION_OCTET_STREAM;
        use reqwest::header::CONTENT_TYPE;
        use ssz::SszWrite as _;
        use types::gloas::containers::BeaconBlock as GloasBeaconBlock;

        let chain_config = Arc::new(ChainConfig::mainnet().rapid_upgrade());
        let slot = helper_functions::misc::compute_start_slot_at_epoch::<Mainnet>(
            chain_config.gloas_fork_epoch,
        );
        let proposer_index: ValidatorIndex = 5;

        let mock_block = |server: &MockServer, block_slot, block_proposer_index| {
            let block = GloasBeaconBlock::<Mainnet> {
                slot: block_slot,
                proposer_index: block_proposer_index,
                ..GloasBeaconBlock::default()
            };

            server.mock(|when, then| {
                when.method(Method::POST)
                    .path(format!("/eth/v4/validator/blocks/{slot}"));

                then.status(200)
                    .header(CONTENT_TYPE.as_str(), APPLICATION_OCTET_STREAM.as_ref())
                    .header(ETH_CONSENSUS_VERSION, "gloas")
                    .header(ETH_EXECUTION_PAYLOAD_INCLUDED, "false")
                    .body(block.to_ssz().expect("a block can be serialized"));
            });
        };

        let wrong = MockServer::start_async().await;
        let right = MockServer::start_async().await;

        mock_block(
            &wrong,
            slot.saturating_add(slot_offset),
            proposer_index.saturating_add(proposer_offset),
        );
        mock_block(&right, slot, proposer_index);

        let node = |url: String| -> Result<_> {
            Ok(Arc::new(RemoteBeaconNode::new(
                chain_config.clone_arc(),
                Client::new(),
                url.parse()?,
                32,
            )))
        };

        let remotes = RemoteBeaconNodes::new(
            vec![node(wrong.base_url())?, node(right.base_url())?],
            vec![],
            false,
        );

        let produced = BeaconNodeApi::<Mainnet>::produce_block(
            &RemoteNodes::new(&remotes, slot, 32),
            slot,
            proposer_index,
            SignatureBytes::default(),
            None,
            Uint256::from_u64(100),
            0,
            &ContiguousList::default(),
        )
        .await?;

        assert_eq!(produced.block.slot_and_proposer(), (slot, proposer_index));

        Ok(())
    }

    // Duties may come from a failover node. Another node's head event must not make them stale.
    #[tokio::test]
    async fn a_dependent_root_reported_by_any_node_is_current() -> Result<()> {
        use crate::chain_events::DependentRoots;

        let slot = 3 * 32;

        let node = |url: &str, root| -> Result<_> {
            let node = Arc::new(RemoteBeaconNode::new(
                Arc::new(ChainConfig::mainnet()),
                Client::new(),
                url.parse()?,
                32,
            ));

            node.set_health(Health::Ready);
            node.chain_head().update(slot, H256::repeat_byte(9));
            node.chain_head().record_dependent_roots(DependentRoots {
                epoch: 3,
                current: root,
                next: root,
            });

            Ok(node)
        };

        let remotes = RemoteBeaconNodes::new(
            vec![
                node("http://primary", H256::repeat_byte(1))?,
                node("http://failover", H256::repeat_byte(2))?,
            ],
            vec![],
            false,
        );

        let nodes = RemoteNodes::new(&remotes, slot, 32);

        for root in [H256::repeat_byte(1), H256::repeat_byte(2)] {
            assert!(
                nodes
                    .is_current_dependent_root::<Mainnet>(3, 0, root)
                    .await?
            );
        }

        assert!(
            !nodes
                .is_current_dependent_root::<Mainnet>(3, 0, H256::repeat_byte(3))
                .await?
        );

        Ok(())
    }

    // A node that went down keeps the roots of its last head event. They must not count.
    #[tokio::test]
    async fn a_dependent_root_reported_by_a_node_that_is_down_is_not_current() -> Result<()> {
        use crate::chain_events::DependentRoots;

        let slot = 3 * 32;

        let node = |url: &str, root, health| -> Result<_> {
            let node = Arc::new(RemoteBeaconNode::new(
                Arc::new(ChainConfig::mainnet()),
                Client::new(),
                url.parse()?,
                32,
            ));

            node.set_health(health);
            node.chain_head().update(slot, H256::repeat_byte(9));
            node.chain_head().record_dependent_roots(DependentRoots {
                epoch: 3,
                current: root,
                next: root,
            });

            Ok(node)
        };

        let remotes = RemoteBeaconNodes::new(
            vec![
                node("http://up", H256::repeat_byte(2), Health::Ready)?,
                node("http://down", H256::repeat_byte(1), Health::Unreachable)?,
            ],
            vec![],
            false,
        );

        let nodes = RemoteNodes::new(&remotes, slot, 32);

        assert!(
            !nodes
                .is_current_dependent_root::<Mainnet>(3, 0, H256::repeat_byte(1))
                .await?
        );

        Ok(())
    }

    // A node stuck on an old branch still answers with the old root.
    // It counts only when no usable node reports a root.
    #[tokio::test]
    async fn a_stale_node_is_asked_only_when_no_usable_node_reports_a_root() -> Result<()> {
        use httpmock::{Method, MockServer};

        use crate::chain_events::DependentRoots;

        let slot = 3 * 32;
        let old_root = H256::repeat_byte(1);

        let stale = MockServer::start_async().await;

        let duties = stale.mock(|when, then| {
            when.method(Method::POST)
                .path("/eth/v1/validator/duties/attester/3");

            then.status(200).json_body(serde_json::json!({
                "dependent_root": old_root,
                "execution_optimistic": false,
                "data": [],
            }));
        });

        let node = |url: String, head_slot| -> Result<_> {
            let node = Arc::new(RemoteBeaconNode::new(
                Arc::new(ChainConfig::mainnet()),
                Client::new(),
                url.parse()?,
                32,
            ));

            node.set_health(Health::Ready);
            node.chain_head().update(head_slot, H256::repeat_byte(9));

            Ok(node)
        };

        let stale_node = node(stale.base_url(), 0)?;
        let usable_node = node("http://usable".to_owned(), slot)?;

        usable_node
            .chain_head()
            .record_dependent_roots(DependentRoots {
                epoch: 3,
                current: H256::repeat_byte(2),
                next: H256::repeat_byte(2),
            });

        let remotes =
            RemoteBeaconNodes::new(vec![usable_node, stale_node.clone_arc()], vec![], false);

        assert!(
            !RemoteNodes::new(&remotes, slot, 32)
                .is_current_dependent_root::<Mainnet>(3, 0, old_root)
                .await?
        );

        duties.assert_calls(0);

        let remotes = RemoteBeaconNodes::new(vec![stale_node], vec![], false);

        assert!(
            RemoteNodes::new(&remotes, slot, 32)
                .is_current_dependent_root::<Mainnet>(3, 0, old_root)
                .await?
        );

        duties.assert_calls(1);

        Ok(())
    }

    // A head streamed by a node that cannot serve duties is not acted on.
    #[tokio::test]
    async fn a_head_from_a_node_that_is_not_serving_is_ignored() -> Result<()> {
        let node = Arc::new(RemoteBeaconNode::new(
            Arc::new(ChainConfig::mainnet()),
            Client::new(),
            "http://unusable".parse()?,
            32,
        ));

        node.set_health(Health::Incompatible);

        let remotes = RemoteBeaconNodes::new(vec![node.clone_arc()], vec![], false);

        assert!(RemoteNodes::new(&remotes, 0, 32).led_by(&node).is_none());

        Ok(())
    }

    // The streaming node leads, and the others keep their health order behind it.
    #[test]
    fn led_by_moves_only_the_leading_node() -> Result<()> {
        let node = |url: &str| -> Result<_> {
            Ok(Arc::new(RemoteBeaconNode::new(
                Arc::new(ChainConfig::mainnet()),
                Client::new(),
                url.parse()?,
                32,
            )))
        };

        let (first, second, third) = (node("http://a")?, node("http://b")?, node("http://c")?);
        let remotes = RemoteBeaconNodes::new(
            vec![first.clone_arc(), second.clone_arc(), third.clone_arc()],
            vec![],
            false,
        );

        let nodes = RemoteNodes::new(&remotes, 0, 32)
            .led_by(&third)
            .expect("a serving node can lead");

        let expected = [third, first, second];

        assert!(
            nodes
                .nodes
                .iter()
                .zip(&expected)
                .all(|(actual, expected)| Arc::ptr_eq(actual, expected))
        );

        Ok(())
    }

    // Only a synced node has seen the epoch's attestations, so a lagging one is never asked.
    #[tokio::test]
    async fn liveness_is_not_asked_of_a_node_that_is_not_ready() -> Result<()> {
        let requests = Arc::new(AtomicUsize::new(0));
        let counted_requests = requests.clone_arc();

        // A lagging node answers that nobody is live, which would pass for a completed check.
        let router = Router::new().fallback(move || async move {
            counted_requests.fetch_add(1, Ordering::Relaxed);
            Json(json!({ "data": [{ "index": "0", "is_live": false }] }))
        });

        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;

        tokio::spawn(async move { axum::serve(listener, router).await });

        let node = Arc::new(RemoteBeaconNode::new(
            Arc::new(ChainConfig::mainnet()),
            Client::new(),
            format!("http://{address}").parse()?,
            32,
        ));

        node.set_health(Health::Unusable);

        let remotes = RemoteBeaconNodes::new(vec![node], vec![], false);
        let nodes = RemoteNodes::new(&remotes, 0, 32);

        BeaconNodeApi::<Mainnet>::liveness(&nodes, 0, &[0])
            .await
            .expect_err("a node that is not ready cannot report liveness");

        assert_eq!(requests.load(Ordering::Relaxed), 0);

        Ok(())
    }

    const SLOW: Duration = Duration::from_millis(50);
    const FAST: Duration = Duration::ZERO;

    #[test]
    fn all_covers_every_published_duty() {
        for duty in [
            PublishedDuty::Aggregates,
            PublishedDuty::Attestations,
            PublishedDuty::Blocks,
            PublishedDuty::PayloadAttestations,
            PublishedDuty::ProposerPreferences,
            PublishedDuty::SyncCommitteeContributions,
            PublishedDuty::SyncCommitteeMessages,
        ] {
            assert!(should_publish_to_every_node(&[PublishedDuty::All], duty));
        }

        assert!(should_publish_to_every_node(
            &[PublishedDuty::Attestations],
            PublishedDuty::Attestations,
        ));

        assert!(!should_publish_to_every_node(
            &[PublishedDuty::Attestations],
            PublishedDuty::Aggregates,
        ));

        assert!(!should_publish_to_every_node(
            &[],
            PublishedDuty::Aggregates
        ));
    }

    // Attempts are ordered, not raced, so the earlier node wins even when a later one is faster.
    #[tokio::test]
    async fn first_success_prefers_the_earlier_node() -> Result<()> {
        let (name, value) = first_success(
            "answer",
            [
                ("slow", answer(1, SLOW, false)),
                ("fast", answer(2, FAST, false)),
            ],
        )
        .await?;

        assert_eq!(name, "slow");
        assert_eq!(value, 1);

        Ok(())
    }

    #[tokio::test]
    async fn first_success_ignores_a_failing_node() -> Result<()> {
        let (name, value) = first_success(
            "answer",
            [
                ("broken", answer(2, FAST, true)),
                ("slow", answer(3, SLOW, false)),
            ],
        )
        .await?;

        assert_eq!(name, "slow");
        assert_eq!(value, 3);

        Ok(())
    }

    #[tokio::test]
    async fn first_success_fails_without_any_node() {
        // `take(0)` only to give the empty iterator a concrete future type.
        let attempts = once(("unused", answer(1, FAST, false))).take(0);

        first_success("answer", attempts)
            .await
            .expect_err("there is no node that could produce an answer");
    }

    #[tokio::test]
    async fn first_success_fails_when_every_node_fails() {
        first_success(
            "answer",
            [
                ("broken", answer(1, FAST, true)),
                ("also broken", answer(2, SLOW, true)),
            ],
        )
        .await
        .expect_err("every attempt fails, so no answer can be produced");
    }

    // Each node's failure is logged as it happens; the error names no node, so that the last
    // one tried is not taken for the cause.
    #[tokio::test]
    async fn first_success_reports_the_operation_rather_than_a_node() {
        let error = first_success(
            "answer",
            [
                ("best", answer(1, FAST, true)),
                ("worst", answer(2, FAST, true)),
            ],
        )
        .await
        .expect_err("every attempt fails, so no answer can be produced");

        assert_eq!(error.to_string(), "no beacon node was able to answer");
    }

    async fn answer(value: u64, delay: Duration, fails: bool) -> Result<u64> {
        sleep(delay).await;
        ensure!(!fails, anyhow!("no"));
        Ok(value)
    }
}
