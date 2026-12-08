use std::sync::Arc;

use dedicated_executor::DedicatedExecutor;
use eth1_api::RealController;
use eth2_libp2p::{PeerAction, PeerId, ReportSource};
use futures::channel::{mpsc::UnboundedSender, oneshot};
use helper_functions::pq;
use logging::debug_with_peers;
use std_ext::ArcExt as _;
use types::{
    combined::{Attestation, BeaconState, SignedAggregateAndProof},
    nonstandard::ValidationOutcome,
    phase0::primitives::{Slot, ValidatorIndex},
    pq::containers::{
        AggregateId, Attestation as PqAttestation,
        SignedAggregateAndProof as PqSignedAggregateAndProof, SignedAggregateHeader,
    },
    preset::Preset,
};

use crate::{
    aggregate_dissemination::{AggregateOutcome, AggregateProcessor, HeaderVerdict},
    messages::ServiceInboundMessage,
};

/// Validates aggregates disseminated over Waggle with the same checks as gossip aggregates.
pub struct ControllerAggregateProcessor<P: Preset> {
    pub controller: RealController<P>,
    pub dedicated_executor: Arc<DedicatedExecutor>,
    pub network_to_service_tx: UnboundedSender<ServiceInboundMessage<P>>,
}

impl<P: Preset> AggregateProcessor<P> for ControllerAggregateProcessor<P> {
    fn is_aggregator_at_slot(&self, slot: Slot, aggregator_index: ValidatorIndex) -> Option<bool> {
        let head_state = self.controller.head_state().value;

        let BeaconState::Pq(state) = head_state.as_ref() else {
            return None;
        };

        pq::is_aggregator_at_slot(state, slot, aggregator_index).ok()
    }

    fn is_superset_known(&self, attestation: &PqAttestation<P>) -> bool {
        self.controller
            .is_aggregate_subset_known(&Attestation::Pq(attestation.clone()))
    }

    fn verify_header(
        &self,
        signed_header: Arc<SignedAggregateHeader<P>>,
        verdict_tx: oneshot::Sender<HeaderVerdict>,
    ) {
        let controller = self.controller.clone_arc();

        self.dedicated_executor
            .spawn(async move {
                let verdict = match controller.validate_aggregate_header(signed_header) {
                    Ok(ValidationOutcome::Accept) => HeaderVerdict::Valid,
                    Ok(ValidationOutcome::Ignore(_)) => HeaderVerdict::Ignored,
                    Err(error) => {
                        debug_with_peers!("aggregate header rejected: {error:?}");
                        HeaderVerdict::Rejected
                    }
                };

                verdict_tx.send(verdict).ok();
            })
            .detach();
    }

    fn process_aggregate(
        &self,
        id: AggregateId,
        peer_id: PeerId,
        aggregate: Arc<PqSignedAggregateAndProof<P>>,
        outcome_tx: oneshot::Sender<AggregateOutcome>,
    ) {
        let (sender, receiver) = oneshot::channel();
        let aggregate = SignedAggregateAndProof::Pq(Arc::unwrap_or_clone(aggregate));

        self.controller
            .on_waggle_aggregate_and_proof(Arc::new(aggregate), id, sender);

        tokio::spawn(async move {
            let (outcome, verdict) = match receiver.await {
                Ok(Ok(ValidationOutcome::Accept)) => {
                    (AggregateOutcome::Valid, pq_telemetry::Verdict::Accept)
                }
                Ok(Ok(ValidationOutcome::Ignore(_))) => {
                    (AggregateOutcome::Ignored, pq_telemetry::Verdict::Ignore)
                }
                Ok(Err(error)) => {
                    debug_with_peers!(
                        "aggregate {id:?} reassembled from chunks of {peer_id} rejected: {error:?}",
                    );
                    (AggregateOutcome::Invalid, pq_telemetry::Verdict::Reject)
                }
                Err(_) => return,
            };

            if pq_telemetry::enabled() {
                pq_telemetry::aggregate_verdict(&pq_telemetry::waggle_key(&id), verdict);
            }

            outcome_tx.send(outcome).ok();
        });
    }

    fn report_peer(&self, peer_id: PeerId, action: PeerAction, reason: &'static str) {
        ServiceInboundMessage::ReportPeer(peer_id, action, ReportSource::Processor, reason)
            .send(&self.network_to_service_tx);
    }
}
