use std::{sync::Arc, time::Instant};

use anyhow::Result;
use dedicated_executor::DedicatedExecutor;
use derive_more::Constructor;
use either::Either;
use execution_engine::{
    ExecutionServiceMessage, ForkChoiceUpdatedResponse, PayloadAttributes, PayloadStatusV1,
    PayloadValidationStatus,
};
use fork_choice_control::Wait;
use futures::{
    StreamExt as _,
    channel::mpsc::{UnboundedReceiver, UnboundedSender},
};
use logging::{debug_with_peers, warn_with_peers};
use std_ext::ArcExt as _;
use types::{
    combined::{ExecutionPayload, ExecutionPayloadParams},
    nonstandard::Phase,
    phase0::primitives::{ExecutionBlockHash, H256},
    preset::Preset,
};

use crate::{
    eth1_api::{ENGINE_NEW_PAYLOAD_TIMEOUT, Eth1Api},
    messages::Eth1ApiToBlobFetcher,
    misc::ApiController,
    spawn_exchange_capabilities_and_versions_task,
};

#[derive(Constructor)]
pub struct ExecutionService<P: Preset, W: Wait> {
    api: Arc<Eth1Api>,
    controller: ApiController<P, W>,
    dedicated_executor: Arc<DedicatedExecutor>,
    rx: UnboundedReceiver<ExecutionServiceMessage<P>>,
    blob_fetcher_tx: UnboundedSender<Eth1ApiToBlobFetcher<P>>,
}

impl<P: Preset, W: Wait> ExecutionService<P, W> {
    #[expect(clippy::too_many_lines)]
    pub async fn run(mut self) -> Result<()> {
        while let Some(message) = self.rx.next().await {
            match message {
                ExecutionServiceMessage::ExchangeCapabilities => {
                    spawn_exchange_capabilities_and_versions_task(
                        self.api.clone_arc(),
                        &self.dedicated_executor,
                    );
                }
                ExecutionServiceMessage::GetBlobs(params) => {
                    // Fetch blobs from the EL in a separate task concurrently.
                    // Blob fetching from the EL should not delay the 'engine_forkchoiceUpdated'
                    // call, if all required blobs are received via gossip in the meantime.
                    //
                    // The message to trigger blob fetching should not be sent directly from
                    // `Mutator` to `ExecutionBlobFetcher`, as fetching must occur only after
                    // the execution payload is validated with the `engine_newPayload` call.
                    Eth1ApiToBlobFetcher::GetBlobs(params).send(&self.blob_fetcher_tx);
                }
                ExecutionServiceMessage::GetPayloadBodiesByHash {
                    block_hashes,
                    sender,
                } => {
                    let api = self.api.clone_arc();

                    self.dedicated_executor
                        .spawn(async move {
                            let response = api.get_payload_bodies_by_hash(block_hashes).await;

                            if sender.send(response).is_err() {
                                debug_with_peers!(
                                    "sending engine_getPayloadBodiesByHash result \
                                        failed because the receiver was dropped"
                                );
                            }
                        })
                        .detach();
                }
                ExecutionServiceMessage::NotifyForkchoiceUpdated {
                    head_eth1_block_hash,
                    safe_eth1_block_hash,
                    finalized_eth1_block_hash,
                    payload_attributes,
                    sender,
                } => {
                    let Some(response) = self
                        .notify_forkchoice_updated(
                            head_eth1_block_hash,
                            safe_eth1_block_hash,
                            finalized_eth1_block_hash,
                            payload_attributes,
                        )
                        .await
                    else {
                        continue;
                    };

                    let ForkChoiceUpdatedResponse {
                        payload_status,
                        payload_id,
                    } = response;

                    self.controller
                        .on_notified_fork_choice_update(head_eth1_block_hash, payload_status);

                    if let Some(sender) = sender
                        && let Err(message) = sender.send(payload_id)
                    {
                        warn_with_peers!(
                            "sending engine_forkchoiceUpdated result \
                                failed because the receiver was dropped: {message:?}"
                        );
                    }
                }
                ExecutionServiceMessage::NotifyNewPayload {
                    beacon_block_root,
                    payload,
                    params,
                    sender,
                } => {
                    let requested_at = Instant::now();

                    let response = self
                        .notify_new_payload(beacon_block_root, *payload.clone(), params)
                        .await;

                    pq_telemetry::object_execution_result(
                        beacon_block_root,
                        payload.block_hash(),
                        match &response {
                            Ok(payload_status) => match payload_status.status {
                                PayloadValidationStatus::Valid => {
                                    pq_telemetry::ExecutionResult::Valid
                                }
                                PayloadValidationStatus::Invalid => {
                                    pq_telemetry::ExecutionResult::Invalid
                                }
                                PayloadValidationStatus::InvalidBlockHash => {
                                    pq_telemetry::ExecutionResult::InvalidBlockHash
                                }
                                PayloadValidationStatus::Syncing => {
                                    pq_telemetry::ExecutionResult::Syncing
                                }
                                PayloadValidationStatus::Accepted => {
                                    pq_telemetry::ExecutionResult::Accepted
                                }
                            },
                            // The transport error is not kept, so a timeout is told by duration.
                            Err(_) if requested_at.elapsed() >= ENGINE_NEW_PAYLOAD_TIMEOUT => {
                                pq_telemetry::ExecutionResult::Timeout
                            }
                            Err(_) => pq_telemetry::ExecutionResult::RpcError,
                        },
                    );

                    match &response {
                        Ok(payload_status) => {
                            self.controller.on_notified_new_payload(
                                beacon_block_root,
                                payload.block_hash(),
                                payload_status.clone(),
                            );
                        }
                        Err(error) => {
                            warn_with_peers!("engine_newPayload call failed: {error:#}");

                            features::log!(
                                DebugEth1,
                                "engine_newPayload call failed \
                                 (beacon block root: {beacon_block_root:?}, \
                                  payload: {payload:?}, error: {error:#})",
                            );
                        }
                    }

                    if let Some(sender) = sender
                        && let Err(message) = sender.send(response)
                    {
                        warn_with_peers!(
                            "sending engine_newPayload result \
                                failed because the receiver was dropped: {message:?}"
                        );
                    }
                }
                ExecutionServiceMessage::Stop => {
                    Eth1ApiToBlobFetcher::Stop.send(&self.blob_fetcher_tx);

                    break;
                }
            }
        }

        Ok(())
    }

    async fn notify_forkchoice_updated(
        &self,
        head_eth1_block_hash: ExecutionBlockHash,
        safe_eth1_block_hash: ExecutionBlockHash,
        finalized_eth1_block_hash: ExecutionBlockHash,
        payload_attributes: Either<Phase, PayloadAttributes<P>>,
    ) -> Option<ForkChoiceUpdatedResponse> {
        let payload_id_expected = payload_attributes.as_ref().right().is_some();

        let response = self
            .api
            .forkchoice_updated(
                head_eth1_block_hash,
                safe_eth1_block_hash,
                finalized_eth1_block_hash,
                payload_attributes,
            )
            .await;

        match response {
            Ok(response) => {
                if response.payload_id.is_none() && payload_id_expected {
                    warn_with_peers!("payload_id expected but was none: {response:?}");
                }

                if response.payload_status.status.is_invalid() {
                    warn_with_peers!(
                        "engine_forkchoiceUpdated returned INVALID status \
                         (head_eth1_block_hash: {head_eth1_block_hash:?}, \
                          safe_eth1_block_hash: {safe_eth1_block_hash:?}, \
                          finalized_eth1_block_hash: {finalized_eth1_block_hash:?}, \
                          response: {response:?})",
                    );
                }

                if response.payload_status.status.is_syncing() {
                    warn_with_peers!(
                        "engine_forkchoiceUpdated returned SYNCING status \
                         (head_eth1_block_hash: {head_eth1_block_hash:?}, \
                          safe_eth1_block_hash: {safe_eth1_block_hash:?}, \
                          finalized_eth1_block_hash: {finalized_eth1_block_hash:?}, \
                          response: {response:?})",
                    );
                }

                Some(response)
            }
            Err(error) => {
                warn_with_peers!("engine_forkchoiceUpdated call failed: {error}");
                None
            }
        }
    }

    async fn notify_new_payload(
        &self,
        beacon_block_root: H256,
        payload: ExecutionPayload<P>,
        params: Option<ExecutionPayloadParams<P>>,
    ) -> Result<PayloadStatusV1> {
        let block_number = payload.block_number();
        let block_hash = payload.block_hash();
        let response = self.api.new_payload(payload, params).await?;

        if response.status.is_invalid() {
            warn_with_peers!(
                "engine_newPayload returned INVALID status \
                 (beacon_block_root: {beacon_block_root:?}, \
                  block_number: {block_number}, \
                  block_hash: {block_hash:?}, \
                  response: {response:?})",
            );
        }

        if response.status.is_syncing() {
            warn_with_peers!(
                "engine_newPayload returned SYNCING status \
                 (beacon_block_root: {beacon_block_root:?}, \
                  block_number: {block_number}, \
                  block_hash: {block_hash:?}, \
                  response: {response:?})",
            );
        }

        Ok(response)
    }
}
