use core::{ops::RangeInclusive, time::Duration};
use std::{collections::BTreeMap, sync::Arc};

use anyhow::{Context as _, Result, bail, ensure};
use either::Either;
use enum_iterator::Sequence as _;
use ethereum_types::H64;
use execution_engine::{
    BlobAndProofV1, BlobAndProofV2, EngineGetPayloadV1Response, EngineGetPayloadV2Response,
    EngineGetPayloadV3Response, EngineGetPayloadV4Response, EngineGetPayloadV5Response,
    EngineGetPayloadV6Response, ExecutionPayloadBodyV1, ExecutionPayloadBodyV2, ExecutionPayloadV1,
    ExecutionPayloadV2, ExecutionPayloadV3, ExecutionPayloadV4, ForkChoiceStateV1,
    ForkChoiceUpdatedResponse, PayloadAttributes, PayloadId, PayloadStatusV1, RawExecutionRequests,
};
use futures::{Future, channel::mpsc::UnboundedSender};
use logging::warn_with_peers;
use prometheus_metrics::Metrics;
use reqwest::{Client, header::HeaderMap};
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::Value;
use static_assertions::const_assert_eq;
use std_ext::CopyExt;
use thiserror::Error;
use types::{
    combined::{ExecutionPayload, ExecutionPayloadParams},
    config::Config,
    deneb::primitives::VersionedHash,
    nonstandard::{ExecutionPayloadBody, Phase, WithBlobsAndMev},
    phase0::primitives::{ExecutionBlockHash, ExecutionBlockNumber},
    preset::Preset,
    redacting_url::RedactingUrl,
};
use web3::{
    Error as Web3Error, Transport as _, Web3,
    api::{Eth, Namespace as _},
    helpers::CallFuture,
    transports::Http,
    types::{BlockId, BlockNumber, FilterBuilder, U64},
};

use crate::{
    Eth1ApiToMetrics, Eth1ConnectionData, WithClientVersions,
    auth::Auth,
    deposit_event::DepositEvent,
    endpoints::{ClientVersions, Endpoint},
    eth1_api::{
        ENGINE_FORKCHOICE_UPDATED_V1, ENGINE_FORKCHOICE_UPDATED_V2, ENGINE_FORKCHOICE_UPDATED_V3,
        ENGINE_FORKCHOICE_UPDATED_V4, ENGINE_GET_EL_BLOBS_V1, ENGINE_GET_EL_BLOBS_V2,
        ENGINE_GET_PAYLOAD_BODIES_BY_HASH_V1, ENGINE_GET_PAYLOAD_BODIES_BY_HASH_V2,
        ENGINE_GET_PAYLOAD_V1, ENGINE_GET_PAYLOAD_V2, ENGINE_GET_PAYLOAD_V3, ENGINE_GET_PAYLOAD_V4,
        ENGINE_GET_PAYLOAD_V5, ENGINE_GET_PAYLOAD_V6, ENGINE_NEW_PAYLOAD_V1, ENGINE_NEW_PAYLOAD_V2,
        ENGINE_NEW_PAYLOAD_V3, ENGINE_NEW_PAYLOAD_V4, ENGINE_NEW_PAYLOAD_V5,
    },
    eth1_block::Eth1Block,
};

const ENGINE_FORKCHOICE_UPDATED_TIMEOUT: Duration = Duration::from_secs(8);
// In some of our setups 1 second is not enough to get blobs from the execution client
const ENGINE_GET_BLOBS_TIMEOUT: Duration = Duration::from_secs(2);
const ENGINE_GET_PAYLOAD_BODIES_TIMEOUT: Duration = Duration::from_secs(10);
const ENGINE_GET_PAYLOAD_TIMEOUT: Duration = Duration::from_secs(1);
const ENGINE_NEW_PAYLOAD_TIMEOUT: Duration = Duration::from_secs(8);

#[expect(clippy::struct_field_names)]
pub struct Eth1Api {
    config: Arc<Config>,
    client: Client,
    pub(crate) auth: Arc<Auth>,
    pub(crate) endpoint: Option<Endpoint>,
    eth1_api_to_metrics_tx: Option<UnboundedSender<Eth1ApiToMetrics>>,
    pub(crate) metrics: Option<Arc<Metrics>>,
}

impl Eth1Api {
    #[must_use]
    pub fn new(
        config: Arc<Config>,
        client: Client,
        auth: Arc<Auth>,
        execution_endpoint: Option<RedactingUrl>,
        eth1_api_to_metrics_tx: Option<UnboundedSender<Eth1ApiToMetrics>>,
        metrics: Option<Arc<Metrics>>,
    ) -> Self {
        Self {
            config,
            client,
            auth,
            endpoint: execution_endpoint.map(Endpoint::new),
            eth1_api_to_metrics_tx,
            metrics,
        }
    }

    #[must_use]
    pub fn client_versions(&self) -> Option<Arc<ClientVersions>> {
        self.endpoint.as_ref().map(Endpoint::get_client_versions)
    }

    pub async fn current_head_number(&self) -> Result<ExecutionBlockNumber> {
        Ok(self
            .request(|(api, headers)| Ok(api.block_number(headers)), None)
            .await?
            .result
            .as_u64())
    }

    pub async fn get_block(&self, block_id: BlockId) -> Result<Option<Eth1Block>> {
        self.request(|(api, headers)| Ok(api.block(block_id, headers)), None)
            .await?
            .result
            .map(Eth1Block::try_from)
            .transpose()
    }

    pub async fn get_block_by_number(
        &self,
        block_number: ExecutionBlockNumber,
    ) -> Result<Option<Eth1Block>> {
        self.get_block(U64::from(block_number).into()).await
    }

    pub async fn get_block_by_hash(
        &self,
        block_hash: ExecutionBlockHash,
    ) -> Result<Option<Eth1Block>> {
        self.get_block(block_hash.into()).await
    }

    pub async fn get_first_deposit_contract_block_number(
        &self,
    ) -> Result<Option<ExecutionBlockNumber>> {
        // `BlockNumber::Earliest` is necessary to get all logs.
        // `BlockNumber::Latest` is the default (in the JSON RPC, not in `web3`). See:
        // - <https://github.com/ethereum/wiki/wiki/JSON-RPC/b729c267fd71d9ba92ce6b90023caabc486ca5ae#eth_getlogs>
        // - <https://github.com/paritytech/wiki/blob/bc0952d26528de087993049fc72e4f6f003e688f/JSONRPC-eth-module.md#eth_newfilter>
        let filter = FilterBuilder::default()
            .from_block(BlockNumber::Earliest)
            .address(vec![self.config.deposit_contract_address])
            .limit(1)
            .build();

        let logs = self
            .request(|(api, headers)| Ok(api.logs(filter.clone(), headers)), None)
            .await?
            .result;

        if let Some(log) = logs.first()
            && let Some(block_number) = log.block_number
        {
            return Ok(Some(block_number.as_u64()));
        }

        Ok(None)
    }

    pub(crate) async fn get_blobs_v1<P: Preset>(
        &self,
        versioned_hashes: Vec<VersionedHash>,
    ) -> Result<Vec<Option<BlobAndProofV1<P>>>> {
        let params = vec![serde_json::to_value(versioned_hashes)?];

        self.execute(
            ENGINE_GET_EL_BLOBS_V1,
            params,
            Some(ENGINE_GET_BLOBS_TIMEOUT),
            Some(ENGINE_GET_EL_BLOBS_V1),
        )
        .await
        .map(WithClientVersions::result)
    }

    pub(crate) async fn get_blobs_v2<P: Preset>(
        &self,
        versioned_hashes: Vec<VersionedHash>,
    ) -> Result<Option<Vec<BlobAndProofV2<P>>>> {
        let params = vec![serde_json::to_value(versioned_hashes)?];

        self.execute(
            ENGINE_GET_EL_BLOBS_V2,
            params,
            Some(ENGINE_GET_BLOBS_TIMEOUT),
            Some(ENGINE_GET_EL_BLOBS_V2),
        )
        .await
        .map(WithClientVersions::result)
    }

    pub async fn get_blocks(
        &self,
        block_number_range: RangeInclusive<ExecutionBlockNumber>,
    ) -> Result<Vec<Eth1Block>> {
        let mut deposit_data = self.get_deposit_events(block_number_range.clone()).await?;
        let mut blocks = vec![];

        for block_number in block_number_range {
            if let Some(block) = self.get_block_by_number(block_number).await? {
                let deposit_events = deposit_data.remove(&block_number).unwrap_or_default();
                let eth1_block = Eth1Block {
                    deposit_events: deposit_events.try_into()?,
                    ..block
                };
                blocks.push(eth1_block);
            }
        }

        Ok(blocks)
    }

    pub async fn get_deposit_events(
        &self,
        block_number_range: RangeInclusive<ExecutionBlockNumber>,
    ) -> Result<BTreeMap<ExecutionBlockNumber, Vec<DepositEvent>>> {
        // Sepolia uses a custom contract that emits events other than `DepositEvent`. See:
        // - <https://github.com/ethereum/pm/issues/526>
        // - <https://github.com/protolambda/testnet-dep-contract/blob/8df70175dca186b74197ec830450c4b988861746/deposit_contract.sol>
        // - <https://notes.ethereum.org/zvkfSmYnT0-uxwwEegbCqg>
        // - <https://sepolia.etherscan.io/address/0x7f02C3E3c98b133055B8B348B2Ac625669Ed295D#events>
        // - <https://sepolia.etherscan.io/token/0x7f02C3E3c98b133055B8B348B2Ac625669Ed295D>
        let filter = FilterBuilder::default()
            .from_block(block_number_range.start().copy().into())
            .to_block(block_number_range.end().copy().into())
            .address(vec![self.config.deposit_contract_address])
            .topics(Some(vec![DepositEvent::TOPIC]), None, None, None)
            .build();

        let mut deposit_events = BTreeMap::<_, Vec<_>>::new();

        for log in self
            .request(|(api, headers)| Ok(api.logs(filter.clone(), headers)), None)
            .await?
            .result
        {
            let block_number = match log.block_number {
                Some(block_number) => block_number.as_u64(),
                None => continue,
            };

            let deposit_event = DepositEvent::try_from(log)?;

            deposit_events
                .entry(block_number)
                .or_default()
                .push(deposit_event);
        }

        Ok(deposit_events)
    }

    /// Calls [`engine_newPayloadV1`] or [`engine_newPayloadV2`] or [`engine_newPayloadV3`] or [`engine_newPayloadV4`] or [`engine_newPayloadV5`] depending on `payload`.
    ///
    /// Later versions of `engine_newPayload` accept parameters of all prior versions,
    /// but using the earlier versions allows the application to work with old execution clients.
    ///
    /// [`engine_newPayloadV1`]: https://github.com/ethereum/execution-apis/blob/b7c5d3420e00648f456744d121ffbd929862924d/src/engine/paris.md#engine_newpayloadv1
    /// [`engine_newPayloadV2`]: https://github.com/ethereum/execution-apis/blob/b7c5d3420e00648f456744d121ffbd929862924d/src/engine/shanghai.md#engine_newpayloadv2
    /// [`engine_newPayloadV3`]: https://github.com/ethereum/execution-apis/blob/a0d03086564ab1838b462befbc083f873dcf0c0f/src/engine/cancun.md#engine_newpayloadv3
    /// [`engine_newPayloadV4`]: https://github.com/ethereum/execution-apis/blob/4140e528360fea53c34a766d86a000c6c039100e/src/engine/prague.md#engine_newpayloadv4
    /// [`engine_newPayloadV5`]: https://github.com/ethereum/execution-apis/blob/4db2ff91a1811f40aa7c23547eef9d2bc789d27e/src/engine/amsterdam.md#engine_newpayloadv5
    #[expect(clippy::too_many_lines)]
    pub async fn new_payload<P: Preset>(
        &self,
        payload: ExecutionPayload<P>,
        params: Option<ExecutionPayloadParams<P>>,
    ) -> Result<PayloadStatusV1> {
        match (payload, params) {
            (ExecutionPayload::Bellatrix(payload), None) => {
                let payload_v1 = ExecutionPayloadV1::from(payload);
                let params = vec![serde_json::to_value(payload_v1)?];
                self.execute(
                    ENGINE_NEW_PAYLOAD_V1,
                    params,
                    Some(ENGINE_NEW_PAYLOAD_TIMEOUT),
                    None,
                )
                .await
                .map(WithClientVersions::result)
            }
            (ExecutionPayload::Capella(payload), None) => {
                let payload_v2 = ExecutionPayloadV2::from(payload);
                let params = vec![serde_json::to_value(payload_v2)?];
                self.execute(
                    ENGINE_NEW_PAYLOAD_V2,
                    params,
                    Some(ENGINE_NEW_PAYLOAD_TIMEOUT),
                    None,
                )
                .await
                .map(WithClientVersions::result)
            }
            (
                ExecutionPayload::Deneb(payload),
                Some(ExecutionPayloadParams::Deneb {
                    versioned_hashes,
                    parent_beacon_block_root,
                }),
            ) => {
                let payload_v3 = ExecutionPayloadV3::from(payload);
                let params = vec![
                    serde_json::to_value(payload_v3)?,
                    serde_json::to_value(versioned_hashes)?,
                    serde_json::to_value(parent_beacon_block_root)?,
                ];
                self.execute(
                    ENGINE_NEW_PAYLOAD_V3,
                    params,
                    Some(ENGINE_NEW_PAYLOAD_TIMEOUT),
                    None,
                )
                .await
                .map(WithClientVersions::result)
            }
            (
                ExecutionPayload::Deneb(payload),
                Some(ExecutionPayloadParams::Electra {
                    versioned_hashes,
                    parent_beacon_block_root,
                    execution_requests,
                }),
            ) => {
                let payload_v3 = ExecutionPayloadV3::from(payload);
                let raw_execution_requests = RawExecutionRequests::from(execution_requests);

                let params = vec![
                    serde_json::to_value(payload_v3)?,
                    serde_json::to_value(versioned_hashes)?,
                    serde_json::to_value(parent_beacon_block_root)?,
                    serde_json::to_value(raw_execution_requests)?,
                ];

                self.execute(
                    ENGINE_NEW_PAYLOAD_V4,
                    params,
                    Some(ENGINE_NEW_PAYLOAD_TIMEOUT),
                    None,
                )
                .await
                .map(WithClientVersions::result)
            }
            (
                ExecutionPayload::Gloas(payload),
                Some(ExecutionPayloadParams::Gloas {
                    versioned_hashes,
                    parent_beacon_block_root,
                    execution_requests,
                }),
            ) => {
                let payload_v4 = ExecutionPayloadV4::try_from(payload)
                    .context("Gloas execution payload exceeds engine API limits")?;
                let raw_execution_requests = RawExecutionRequests::try_from(execution_requests)
                    .context("Gloas execution requests exceed implementation limits")?;

                let params = vec![
                    serde_json::to_value(payload_v4)?,
                    serde_json::to_value(versioned_hashes)?,
                    serde_json::to_value(parent_beacon_block_root)?,
                    serde_json::to_value(raw_execution_requests)?,
                ];

                self.execute(
                    ENGINE_NEW_PAYLOAD_V5,
                    params,
                    Some(ENGINE_NEW_PAYLOAD_TIMEOUT),
                    None,
                )
                .await
                .map(WithClientVersions::result)
            }
            _ => bail!(Error::InvalidParameters),
        }
    }

    /// Calls [`engine_forkchoiceUpdatedV1`] or [`engine_forkchoiceUpdatedV2`] or [`engine_forkchoiceUpdatedV3`] or [`engine_forkchoiceUpdatedV4`] depending on `payload_attributes`.
    ///
    /// Later versions of `engine_forkchoiceUpdated` accept parameters of all prior versions,
    /// but using the earlier versions allows the application to work with old execution clients.
    ///
    /// [`engine_forkchoiceUpdatedV1`]: https://github.com/ethereum/execution-apis/blob/b7c5d3420e00648f456744d121ffbd929862924d/src/engine/paris.md#engine_forkchoiceupdatedv1
    /// [`engine_forkchoiceUpdatedV2`]: https://github.com/ethereum/execution-apis/blob/b7c5d3420e00648f456744d121ffbd929862924d/src/engine/shanghai.md#engine_forkchoiceupdatedv2
    /// [`engine_forkchoiceUpdatedV3`]: https://github.com/ethereum/execution-apis/blob/a0d03086564ab1838b462befbc083f873dcf0c0f/src/engine/cancun.md#engine_forkchoiceupdatedv3
    /// [`engine_forkchoiceUpdatedV4`]: https://github.com/ethereum/execution-apis/blob/ffe6c839567f931ece3276d8242963744f09bf67/src/engine/amsterdam.md#engine_forkchoiceupdatedv4
    pub async fn forkchoice_updated<P: Preset>(
        &self,
        head_block_hash: ExecutionBlockHash,
        safe_block_hash: ExecutionBlockHash,
        finalized_block_hash: ExecutionBlockHash,
        payload_attributes: Either<Phase, PayloadAttributes<P>>,
    ) -> Result<ForkChoiceUpdatedResponse> {
        let fork_choice_state = ForkChoiceStateV1 {
            head_block_hash,
            safe_block_hash,
            finalized_block_hash,
        };

        let phase = payload_attributes
            .as_ref()
            .either(CopyExt::copy, PayloadAttributes::phase);

        let payload_attributes = payload_attributes.right();

        let params = vec![
            serde_json::to_value(fork_choice_state)?,
            serde_json::to_value(payload_attributes)?,
        ];

        let RawForkChoiceUpdatedResponse {
            payload_id,
            payload_status,
        } = match phase {
            Phase::Bellatrix => {
                self.execute(
                    ENGINE_FORKCHOICE_UPDATED_V1,
                    params,
                    Some(ENGINE_FORKCHOICE_UPDATED_TIMEOUT),
                    None,
                )
                .await?
                .result
            }
            Phase::Capella => {
                self.execute(
                    ENGINE_FORKCHOICE_UPDATED_V2,
                    params,
                    Some(ENGINE_FORKCHOICE_UPDATED_TIMEOUT),
                    None,
                )
                .await?
                .result
            }
            Phase::Deneb | Phase::Electra | Phase::Fulu => {
                self.execute(
                    ENGINE_FORKCHOICE_UPDATED_V3,
                    params,
                    Some(ENGINE_FORKCHOICE_UPDATED_TIMEOUT),
                    None,
                )
                .await?
                .result
            }
            Phase::Gloas => {
                self.execute(
                    ENGINE_FORKCHOICE_UPDATED_V4,
                    params,
                    Some(ENGINE_FORKCHOICE_UPDATED_TIMEOUT),
                    None,
                )
                .await?
                .result
            }
            _ => {
                // This match arm will silently match any new phases.
                // Cause a compilation error if a new phase is added.
                const_assert_eq!(Phase::CARDINALITY, 8);

                bail!(Error::PhasePreBellatrix)
            }
        };

        let payload_id = match phase {
            Phase::Bellatrix => payload_id.map(PayloadId::Bellatrix),
            Phase::Capella => payload_id.map(PayloadId::Capella),
            Phase::Deneb => payload_id.map(PayloadId::Deneb),
            Phase::Electra => payload_id.map(PayloadId::Electra),
            Phase::Fulu => payload_id.map(PayloadId::Fulu),
            Phase::Gloas => payload_id.map(PayloadId::Gloas),
            _ => {
                // This match arm will silently match any new phases.
                // Cause a compilation error if a new phase is added.
                const_assert_eq!(Phase::CARDINALITY, 8);

                bail!(Error::PhasePreBellatrix)
            }
        };

        Ok(ForkChoiceUpdatedResponse {
            payload_status,
            payload_id,
        })
    }

    /// Calls [`engine_getPayloadV1`] or [`engine_getPayloadV2`] or [`engine_getPayloadV3`] or [`engine_getPayloadV4`] or [`engine_getPayloadV5`] or [`engine_getPayloadV6`] depending on `payload_id`.
    ///
    /// Newer versions of the method may be used to request payloads from all prior versions,
    /// but using the old methods allows the application to work with old execution clients.
    ///
    /// [`engine_getPayloadV1`]: https://github.com/ethereum/execution-apis/blob/b7c5d3420e00648f456744d121ffbd929862924d/src/engine/paris.md#engine_getpayloadv1
    /// [`engine_getPayloadV2`]: https://github.com/ethereum/execution-apis/blob/b7c5d3420e00648f456744d121ffbd929862924d/src/engine/shanghai.md#engine_getpayloadv2
    /// [`engine_getPayloadV3`]: https://github.com/ethereum/execution-apis/blob/a0d03086564ab1838b462befbc083f873dcf0c0f/src/engine/cancun.md#engine_getpayloadv3
    /// [`engine_getPayloadV4`]: https://github.com/ethereum/execution-apis/blob/4140e528360fea53c34a766d86a000c6c039100e/src/engine/prague.md#engine_getpayloadv4
    /// [`engine_getPayloadV5`]: https://github.com/ethereum/execution-apis/blob/5d634063ccfd897a6974ea589c00e2c1d889abc9/src/engine/osaka.md#engine_getpayloadv5
    /// [`engine_getPayloadV6`]: https://github.com/ethereum/execution-apis/blob/4db2ff91a1811f40aa7c23547eef9d2bc789d27e/src/engine/amsterdam.md#engine_getpayloadv6
    pub async fn get_payload<P: Preset>(
        &self,
        payload_id: PayloadId,
    ) -> Result<WithClientVersions<WithBlobsAndMev<ExecutionPayload<P>, P>>> {
        match payload_id {
            PayloadId::Bellatrix(payload_id) => {
                let params = vec![serde_json::to_value(payload_id)?];

                self.execute::<EngineGetPayloadV1Response<P>>(
                    ENGINE_GET_PAYLOAD_V1,
                    params,
                    Some(ENGINE_GET_PAYLOAD_TIMEOUT),
                    None,
                )
                .await
                .map(|with_client_info| with_client_info.map(Into::into))
            }
            PayloadId::Capella(payload_id) => {
                let params = vec![serde_json::to_value(payload_id)?];

                self.execute::<EngineGetPayloadV2Response<P>>(
                    ENGINE_GET_PAYLOAD_V2,
                    params,
                    Some(ENGINE_GET_PAYLOAD_TIMEOUT),
                    None,
                )
                .await
                .map(|with_client_info| with_client_info.map(Into::into))
            }
            PayloadId::Deneb(payload_id) => {
                let params = vec![serde_json::to_value(payload_id)?];

                self.execute::<EngineGetPayloadV3Response<P>>(
                    ENGINE_GET_PAYLOAD_V3,
                    params,
                    Some(ENGINE_GET_PAYLOAD_TIMEOUT),
                    None,
                )
                .await
                .map(|with_client_info| with_client_info.map(Into::into))
            }
            PayloadId::Electra(payload_id) => {
                let params = vec![serde_json::to_value(payload_id)?];

                self.execute::<EngineGetPayloadV4Response<P>>(
                    ENGINE_GET_PAYLOAD_V4,
                    params,
                    Some(ENGINE_GET_PAYLOAD_TIMEOUT),
                    None,
                )
                .await?
                .map(TryInto::try_into)
                .transpose()
                .map_err(Into::into)
            }
            PayloadId::Fulu(payload_id) => {
                let params = vec![serde_json::to_value(payload_id)?];

                self.execute::<EngineGetPayloadV5Response<P>>(
                    ENGINE_GET_PAYLOAD_V5,
                    params,
                    Some(ENGINE_GET_PAYLOAD_TIMEOUT),
                    None,
                )
                .await?
                .map(TryInto::try_into)
                .transpose()
                .map_err(Into::into)
            }
            PayloadId::Gloas(payload_id) => {
                let params = vec![serde_json::to_value(payload_id)?];

                self.execute::<EngineGetPayloadV6Response<P>>(
                    ENGINE_GET_PAYLOAD_V6,
                    params,
                    Some(ENGINE_GET_PAYLOAD_TIMEOUT),
                    None,
                )
                .await
                .map(|with_client_info| with_client_info.map(Into::into))
            }
        }
    }

    /// Calls [`engine_getPayloadBodiesByHashV2`] if the execution client supports it,
    /// [`engine_getPayloadBodiesByHashV1`] otherwise.
    ///
    /// The result has one entry per hash in `block_hashes`, in the same order.
    /// Entries are `None` for payloads the execution client does not have.
    ///
    /// [`engine_getPayloadBodiesByHashV1`]: https://github.com/ethereum/execution-apis/blob/00ca4be81bc58328d49b85e01108bddfff034faa/src/engine/shanghai.md#engine_getpayloadbodiesbyhashv1
    /// [`engine_getPayloadBodiesByHashV2`]: https://github.com/ethereum/execution-apis/blob/5aebdfdd45cadeb723be4bd45b4611b71c8b1c85/src/engine/amsterdam.md#engine_getpayloadbodiesbyhashv2
    pub async fn get_payload_bodies_by_hash<P: Preset>(
        &self,
        block_hashes: Vec<ExecutionBlockHash>,
    ) -> Result<Vec<Option<ExecutionPayloadBody<P>>>> {
        let params = vec![serde_json::to_value(&block_hashes)?];

        let supports_v2 = self
            .endpoint
            .as_ref()
            .is_some_and(|endpoint| endpoint.supports(ENGINE_GET_PAYLOAD_BODIES_BY_HASH_V2));

        let bodies: Vec<Option<ExecutionPayloadBody<P>>> = if supports_v2 {
            self.execute::<Vec<Option<ExecutionPayloadBodyV2<P>>>>(
                ENGINE_GET_PAYLOAD_BODIES_BY_HASH_V2,
                params,
                Some(ENGINE_GET_PAYLOAD_BODIES_TIMEOUT),
                Some(ENGINE_GET_PAYLOAD_BODIES_BY_HASH_V2),
            )
            .await?
            .result
            .into_iter()
            .map(|body| body.map(Into::into))
            .collect()
        } else {
            self.execute::<Vec<Option<ExecutionPayloadBodyV1<P>>>>(
                ENGINE_GET_PAYLOAD_BODIES_BY_HASH_V1,
                params,
                Some(ENGINE_GET_PAYLOAD_BODIES_TIMEOUT),
                Some(ENGINE_GET_PAYLOAD_BODIES_BY_HASH_V1),
            )
            .await?
            .result
            .into_iter()
            .map(|body| body.map(Into::into))
            .collect()
        };

        ensure!(
            bodies.len() == block_hashes.len(),
            Error::PayloadBodiesCountMismatch {
                requested: block_hashes.len(),
                received: bodies.len(),
            },
        );

        Ok(bodies)
    }

    async fn execute<T: DeserializeOwned + Send>(
        &self,
        method: &str,
        params: Vec<Value>,
        timeout: Option<Duration>,
        capability: Option<&str>,
    ) -> Result<WithClientVersions<T>> {
        let _timer = self.metrics.as_ref().map(|metrics| {
            prometheus_metrics::start_timer_vec(&metrics.eth1_api_request_times, method)
        });

        self.request(
            |(api, headers)| {
                Ok(CallFuture::new(api.transport().execute_with_headers(
                    method,
                    params.clone(),
                    headers,
                    timeout,
                )))
            },
            capability,
        )
        .await
    }

    #[must_use]
    pub fn el_offline(&self) -> bool {
        self.endpoint
            .as_ref()
            .is_none_or(|endpoint| !endpoint.is_online())
    }

    async fn request<R, O, F>(
        &self,
        request_from_api: R,
        capability: Option<&str>,
    ) -> Result<WithClientVersions<O>>
    where
        R: Fn((Eth<Http>, Option<HeaderMap>)) -> Result<CallFuture<O, F>> + Sync + Send,
        O: DeserializeOwned + Send,
        F: Future<Output = Result<Value, Web3Error>> + Send,
    {
        // Checking this in `Eth1Api::new` would be unnecessarily strict.
        // Syncing a predefined network without proposing blocks does not require an execution
        // endpoint (except during the Merge transition).
        let Some(endpoint) = self.endpoint.as_ref() else {
            self.on_request_failed();
            bail!(Error::NoEndpointProvided);
        };

        if let Some(capability) = capability
            && !endpoint.supports(capability)
        {
            self.on_request_failed();

            bail!(Error::CapabilityNotSupported {
                capability: capability.to_owned(),
            });
        }

        let api = self.build_api_for_request(endpoint);

        match request_from_api((api, self.auth.headers()?))?.await {
            Ok(result) => {
                self.on_ok_response(endpoint);

                Ok(WithClientVersions {
                    client_versions: Some(endpoint.get_client_versions()),
                    result,
                })
            }
            Err(error) => {
                self.on_error_response(endpoint);
                self.on_request_failed();

                warn_with_peers!(
                    "execution endpoint {} returned an error: {error}",
                    endpoint.url(),
                );

                bail!(Error::EndpointUnavailable)
            }
        }
    }

    fn on_request_failed(&self) {
        if let Some(metrics) = self.metrics.as_ref() {
            metrics.eth1_api_reset_count.inc();
        }
    }

    pub(crate) fn build_api_for_request(&self, endpoint: &Endpoint) -> Eth<Http> {
        let http = Http::with_client(self.client.clone(), endpoint.url().clone().into_url());
        Web3::new(http).eth()
    }

    pub(crate) fn on_ok_response(&self, endpoint: &Endpoint) {
        endpoint.set_online_status(true);

        if let Some(metrics_tx) = self.eth1_api_to_metrics_tx.as_ref() {
            Eth1ApiToMetrics::Eth1Connection(Eth1ConnectionData {
                sync_eth1_connected: true,
            })
            .send(metrics_tx);
        }
    }

    pub(crate) fn on_error_response(&self, endpoint: &Endpoint) {
        endpoint.set_online_status(false);

        if let Some(metrics) = self.metrics.as_ref() {
            metrics.eth1_api_errors_count.inc();
        }

        if let Some(metrics_tx) = self.eth1_api_to_metrics_tx.as_ref() {
            Eth1ApiToMetrics::Eth1Connection(Eth1ConnectionData::default()).send(metrics_tx);
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawForkChoiceUpdatedResponse {
    payload_status: PayloadStatusV1,
    payload_id: Option<H64>,
}

#[derive(Debug, Error)]
#[cfg_attr(test, derive(PartialEq, Eq))]
enum Error {
    #[error("execution endpoint does not support {capability}")]
    CapabilityNotSupported { capability: String },
    #[error("execution endpoint is unavailable")]
    EndpointUnavailable,
    #[error("attempted to call execution endpoint with misconfigured parameters")]
    InvalidParameters,
    #[error("attempted to call execution endpoint but none was provided")]
    NoEndpointProvided,
    #[error("execution client returned {received} payload bodies for {requested} block hashes")]
    PayloadBodiesCountMismatch { requested: usize, received: usize },
    #[error("pre-Bellatrix phase passed to Eth1Api::forkchoice_updated")]
    PhasePreBellatrix,
}

#[cfg(test)]
mod tests {
    use anyhow::Result;
    use execution_engine::PayloadValidationStatus;
    use hex_literal::hex;
    use httpmock::{Method, MockServer};
    use serde_json::json;
    use ssz::{ContiguousList, ProgressiveList};
    use typenum::Unsigned;
    use types::{
        bellatrix::containers::ExecutionPayload as BellatrixExecutionPayload,
        electra::containers::{DepositRequest, ExecutionRequests},
        gloas::containers::{
            ExecutionPayload as GloasExecutionPayload, ExecutionRequests as GloasExecutionRequests,
        },
        phase0::primitives::H256,
        preset::{Mainnet, Preset},
    };

    use super::*;

    #[tokio::test]
    async fn test_execution_endpoint_error_without_endpoint() -> Result<()> {
        let config = Arc::new(Config::mainnet());
        let auth = Arc::default();

        let eth1_api = Arc::new(Eth1Api::new(config, Client::new(), auth, None, None, None));

        assert!(eth1_api.el_offline());

        assert_eq!(
            eth1_api
                .current_head_number()
                .await
                .expect_err("Eth1Api without an endpoint should return an error")
                .downcast::<Error>()?,
            Error::NoEndpointProvided,
        );

        Ok(())
    }

    #[tokio::test]
    async fn test_execution_endpoint_error() -> Result<()> {
        let server = MockServer::start();

        server.mock(|when, then| {
            when.method(Method::POST).path("/");
            then.status(500).body("{}");
        });

        let config = Arc::new(Config::mainnet());
        let auth = Arc::default();
        let server_url = server.url("/").parse()?;

        let eth1_api = Arc::new(Eth1Api::new(
            config,
            Client::new(),
            auth,
            Some(server_url),
            None,
            None,
        ));

        assert!(!eth1_api.el_offline());
        assert_eq!(
            eth1_api
                .current_head_number()
                .await
                .expect_err("500 response should be a an error")
                .downcast::<Error>()?,
            Error::EndpointUnavailable,
        );

        // Despite the endpoint returning an error, it remains the only available option
        assert!(eth1_api.el_offline());
        assert_eq!(
            eth1_api
                .current_head_number()
                .await
                .expect_err("500 response should be a an error")
                .downcast::<Error>()?,
            Error::EndpointUnavailable,
        );

        Ok(())
    }

    #[tokio::test]
    async fn test_execution_endpoint_capability_not_supported() -> Result<()> {
        let server = MockServer::start();

        let mock = server.mock(|when, then| {
            when.method(Method::POST).path("/");
            then.status(200).body("{}");
        });

        let eth1_api = Eth1Api::new(
            Arc::new(Config::mainnet()),
            Client::new(),
            Arc::default(),
            Some(server.url("/").parse()?),
            None,
            None,
        );

        assert_eq!(
            eth1_api
                .get_blobs_v2::<Mainnet>(vec![])
                .await
                .err()
                .expect("an unadvertised method should not be called")
                .downcast::<Error>()?,
            Error::CapabilityNotSupported {
                capability: ENGINE_GET_EL_BLOBS_V2.to_owned(),
            },
        );

        mock.assert_calls(0);
        assert!(!eth1_api.el_offline());

        Ok(())
    }

    #[tokio::test]
    async fn test_bellatrix_payload_deserialization_with_real_response() -> Result<()> {
        let body = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": {
                "parentHash": "0x2c7776c6c6c4a3fa2fbfc4886930e681fe4658e23e988b7ce27d4f355269b4a4",
                "feeRecipient": "0x0000000000000000000000000000000000000000",
                "stateRoot": "0xdeb98cee0497b499dc1a6a2323f990d350e80301fbbb0e778b62b5037fce5bf6",
                "receiptsRoot": "0x06215fe5ec9a1b418434561323471cc1c8cfc6ae121aaf03825596268581e098",
                "logsBloom": "0x00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
                "prevRandao": "0x9ed233232634a35bbcb77b50cf357defc8f61ad5c74d5bba528e1a260f8d2f7f",
                "blockNumber": "0x7130a",
                "gasLimit": "0xf78798",
                "gasUsed": "0x14820",
                "timestamp": "0x621cc4f8",
                "extraData": "0xd883010a11846765746888676f312e31372e38856c696e7578",
                "baseFeePerGas": "0x7",
                "blockHash": "0xedd9cf26b9a0455a67e9abefe926796356ca6564d02463e229097c61ced696db",
                "transactions": [
                    "0xf86e078459682f0782520894419f2d6c3f5fe8bf43f91923ba21e996032897298894a1739b5e1d49c8808328d2f0a069dffffc6f9b20157bd17872d326de8ed088de3e24f2801dd9375ddbecd013f0a041aab6f5dff83fdd2595cc55725b28128b8902f12f3db598dce9f9183f989300",
                    "0x02f87883146966830516988459682f008459682f078252089432960b83199ae0f78756dbcf016a8e88e4dd7a748894a19041886f000080c001a0f916421115b1dc667b959fe32fa01cc9ba07942078b9e28435fd0a55c1cbf2dba076da1b6e79fa9a3b6b77e1601546fa194652a3f9a73919c470254833dfae68f8",
                    "0x02f87883146966830516998459682f008459682f0782520894b467d5ec9f6db8b1c156d40e65ebf88b2596ab198894a19041886f000080c001a0cc9ddcece6913c48e3aaaab25fb4f98da8540f1ffac58b010c9d3d0c60e01edba073cbf451658aa60dac89b62a463a2a95cdba3c73e5d258f80eedd6d465ab0772",
                    "0x02f878831469668305169a8459682f008459682f078252089477831a3a5552ad92848d7134a1e467c1089fb04a8894a19041886f000080c001a0f3687841790c73693a44710dfc83d02f7044ea821cca5a66b92b283c2c346d62a013695d07f9e62132a8c3c423dc4b74b914b5fa758f88fcf2ed10242aaa68ca6a",
                ],
            },
        });

        let server = MockServer::start();

        server.mock(|when, then| {
            when.method(Method::POST).path("/");
            then.status(200).body(body.to_string());
        });

        // The block seems to be from the Kintsugi testnet. There's no block explorer still serving
        // Kintsugi blocks to confirm it, but the block number and timestamp suggest that execution
        // layer genesis happened around 2021-12-15, just before the `MIN_GENESIS_TIME` of Kintsugi.
        let config = Arc::new(Config::mainnet());
        let auth = Arc::default();
        let server_url = server.url("/").parse()?;

        let eth1_api = Arc::new(Eth1Api::new(
            config,
            Client::new(),
            auth,
            Some(server_url),
            None,
            None,
        ));

        let payload_id = PayloadId::Bellatrix(H64(hex!("a5f7426cdca69a73")));

        eth1_api.get_payload::<Mainnet>(payload_id).await?;

        Ok(())
    }

    #[tokio::test]
    async fn test_capella_payload_deserialization_with_full_response() -> Result<()> {
        let body = json!({
            "jsonrpc": "2.0",
            "id": 0,
            "result": {
                "executionPayload": {
                    "parentHash": "0x98eff2712c5546167a22d9d3ab340005d8f736d49e8867ab2e67400526dc5d2c",
                    "feeRecipient": "0xe7cf7c3ba875dd3884ed6a9082d342cb4fbb1f1b",
                    "stateRoot": "0x54874eaadc381f61c2999a93c59c36e564a42062d64955e057991534fc166504",
                    "receiptsRoot": "0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421",
                    "logsBloom": "0x00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
                    "prevRandao": "0x883fbdbbc4a4c75747422bc271c43bf6370f570c43cccd81f80cae71f54ad3da",
                    "blockNumber": "0x21b0",
                    "gasLimit": "0x1c9c380",
                    "gasUsed": "0x0",
                    "timestamp": "0x63d2af38",
                    "extraData": "0xd883010b00846765746888676f312e31392e35856c696e7578",
                    "baseFeePerGas": "0x7",
                    "blockHash": "0x1587569314611d9f06aac37c64c87b180313056d1a968e6b8290ce64c519859f",
                    "transactions": [
                        "0xf86e078459682f0782520894419f2d6c3f5fe8bf43f91923ba21e996032897298894a1739b5e1d49c8808328d2f0a069dffffc6f9b20157bd17872d326de8ed088de3e24f2801dd9375ddbecd013f0a041aab6f5dff83fdd2595cc55725b28128b8902f12f3db598dce9f9183f989300",
                        "0x02f87883146966830516988459682f008459682f078252089432960b83199ae0f78756dbcf016a8e88e4dd7a748894a19041886f000080c001a0f916421115b1dc667b959fe32fa01cc9ba07942078b9e28435fd0a55c1cbf2dba076da1b6e79fa9a3b6b77e1601546fa194652a3f9a73919c470254833dfae68f8",
                        "0x02f87883146966830516998459682f008459682f0782520894b467d5ec9f6db8b1c156d40e65ebf88b2596ab198894a19041886f000080c001a0cc9ddcece6913c48e3aaaab25fb4f98da8540f1ffac58b010c9d3d0c60e01edba073cbf451658aa60dac89b62a463a2a95cdba3c73e5d258f80eedd6d465ab0772",
                        "0x02f878831469668305169a8459682f008459682f078252089477831a3a5552ad92848d7134a1e467c1089fb04a8894a19041886f000080c001a0f3687841790c73693a44710dfc83d02f7044ea821cca5a66b92b283c2c346d62a013695d07f9e62132a8c3c423dc4b74b914b5fa758f88fcf2ed10242aaa68ca6a",
                    ],
                    "withdrawals": [
                        {
                            "index": "0x18561",
                            "validatorIndex": "0x7c2e8",
                            "address": "0xf97e180c050e5ab072211ad2c213eb5aee4df134",
                            "amount": "0x18111",
                        },
                        {
                            "index": "0x18562",
                            "validatorIndex": "0x7c2e9",
                            "address": "0xf97e180c050e5ab072211ad2c213eb5aee4df134",
                            "amount": "0x583a6",
                        },
                    ],
                },
                "blockValue": "0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            },
        });

        let server = MockServer::start();

        server.mock(|when, then| {
            when.method(Method::POST).path("/");
            then.status(200).body(body.to_string());
        });

        let config = Arc::new(Config::withdrawal_devnet_4());
        let auth = Arc::default();
        let server_url = server.url("/").parse()?;

        let eth1_api = Arc::new(Eth1Api::new(
            config,
            Client::new(),
            auth,
            Some(server_url),
            None,
            None,
        ));

        let payload_id = PayloadId::Capella(H64(hex!("a5f7426cdca69a73")));
        let payload = eth1_api.get_payload::<Mainnet>(payload_id).await?.result;

        assert_eq!(payload.value.phase(), Phase::Capella);

        Ok(())
    }

    #[tokio::test]
    async fn test_electra_payload_deserialization_with_default_execution_requests() -> Result<()> {
        let body = json!({
          "jsonrpc": "2.0",
          "id": 0,
          "result": {
            "executionPayload": {
              "parentHash": "0x128133536f44733af5e59ba865744690498529592c1e85655348ec6bb559c658",
              "feeRecipient": "0x8943545177806ed17b9f23f0a21ee5948ecaa776",
              "stateRoot": "0xfb458127dfb40b16693e70886d0f503160be2ad409ab885fb4051d96b07bdef1",
              "receiptsRoot": "0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421",
              "logsBloom": "0x00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
              "prevRandao": "0x4c2db6d476f102aa7b68808f9262c70760e6cd5f23213c039cbe7309437a8d9d",
              "blockNumber": "0x29",
              "gasLimit": "0x1c9c380",
              "gasUsed": "0x0",
              "timestamp": "0x671214b3",
              "extraData": "0xd883010e0c846765746888676f312e32332e32856c696e7578",
              "baseFeePerGas": "0x403226",
              "blockHash": "0x49a38631ab242befe4d9fbb1a49c7059c21363a534542f8bcf419a82b92a229b",
              "transactions": [],
              "withdrawals": [
                {
                  "index": "0xbb",
                  "validatorIndex": "0xd1",
                  "address": "0x65d08a056c17ae13370565b04cf77d2afa1cb9fa",
                  "amount": "0x51f0"
                },
                {
                  "index": "0xbc",
                  "validatorIndex": "0xd2",
                  "address": "0x65d08a056c17ae13370565b04cf77d2afa1cb9fa",
                  "amount": "0x51f0"
                }
              ],
              "blobGasUsed": "0x0",
              "excessBlobGas": "0x0"
            },
            "blockValue": "0x0",
            "blobsBundle": {
              "commitments": [],
              "proofs": [],
              "blobs": []
            },
            "executionRequests": [],
            "shouldOverrideBuilder": false
          }
        });

        let server = MockServer::start();

        server.mock(|when, then| {
            when.method(Method::POST).path("/");
            then.status(200).body(body.to_string());
        });

        let config = Arc::new(Config::mainnet());
        let auth = Arc::default();
        let server_url = server.url("/").parse()?;

        let eth1_api = Arc::new(Eth1Api::new(
            config,
            Client::new(),
            auth,
            Some(server_url),
            None,
            None,
        ));

        let payload_id = PayloadId::Electra(H64(hex!("a5f7426cdca69a73")));
        let payload = eth1_api.get_payload::<Mainnet>(payload_id).await?.result;

        assert_eq!(payload.value.phase(), Phase::Deneb);
        assert_eq!(
            payload.execution_requests,
            Some(ExecutionRequests::default().into())
        );

        Ok(())
    }

    #[tokio::test]
    async fn test_electra_payload_deserialization_with_non_empty_execution_requests() -> Result<()>
    {
        let body = json!({
          "jsonrpc": "2.0",
          "id": 0,
          "result": {
            "executionPayload": {
              "parentHash": "0x128133536f44733af5e59ba865744690498529592c1e85655348ec6bb559c658",
              "feeRecipient": "0x8943545177806ed17b9f23f0a21ee5948ecaa776",
              "stateRoot": "0xfb458127dfb40b16693e70886d0f503160be2ad409ab885fb4051d96b07bdef1",
              "receiptsRoot": "0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421",
              "logsBloom": "0x00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
              "prevRandao": "0x4c2db6d476f102aa7b68808f9262c70760e6cd5f23213c039cbe7309437a8d9d",
              "blockNumber": "0x29",
              "gasLimit": "0x1c9c380",
              "gasUsed": "0x0",
              "timestamp": "0x671214b3",
              "extraData": "0xd883010e0c846765746888676f312e32332e32856c696e7578",
              "baseFeePerGas": "0x403226",
              "blockHash": "0x49a38631ab242befe4d9fbb1a49c7059c21363a534542f8bcf419a82b92a229b",
              "transactions": [],
              "withdrawals": [
                {
                  "index": "0xbb",
                  "validatorIndex": "0xd1",
                  "address": "0x65d08a056c17ae13370565b04cf77d2afa1cb9fa",
                  "amount": "0x51f0"
                },
                {
                  "index": "0xbc",
                  "validatorIndex": "0xd2",
                  "address": "0x65d08a056c17ae13370565b04cf77d2afa1cb9fa",
                  "amount": "0x51f0"
                }
              ],
              "blobGasUsed": "0x0",
              "excessBlobGas": "0x0"
            },
            "blockValue": "0x0",
            "blobsBundle": {
              "commitments": [],
              "proofs": [],
              "blobs": []
            },
            "executionRequests": [
              "0x0092f9fe7570a6650d030bb2227d699c744303d08a887cd2e1592e30906cd8cedf9646c1a1afd902235bb36620180eb68802000000000000000000000065d08a056c17ae13370565b04cf77d2afa1cb9fa0010a5d4e8000000a13741d65b47825c147201cfce3360438d4011fe81b455e86226c95a2669bfde14712ba36d1c2f44371a98bf28ff38370ce7d28c65872bf65ff88d6014468676029e298903c89c51c27ab5f07e178b8b14d3ca191e2ce3b24703629e3994e05b000000000000000090a58546229c585cef35f3afab904411530303d95c371e246a2e9a1ef6beb5db7a98c2fd79a388709a30ec782576a5d602000000000000000000000065d08a056c17ae13370565b04cf77d2afa1cb9fa0010a5d4e8000000b23e205d2fcfc3e9d3ae58c0f78b55b19f97f59eaf43d85113a1960ee2c38f6b4ef705302e46e0593fc41ba5632b047a14d76dc82bb2619d7c73e0d89da2eda2ea11fff9036c2d08f9d457c07f23b1411ecd13ff0e9c00eeb85d851bae2494e00100000000000000",
            ],
            "shouldOverrideBuilder": false
          }
        });

        let server = MockServer::start();

        server.mock(|when, then| {
            when.method(Method::POST).path("/");
            then.status(200).body(body.to_string());
        });

        let config = Arc::new(Config::mainnet());
        let auth = Arc::default();
        let server_url = server.url("/").parse()?;

        let eth1_api = Arc::new(Eth1Api::new(
            config,
            Client::new(),
            auth,
            Some(server_url),
            None,
            None,
        ));

        let payload_id = PayloadId::Electra(H64(hex!("a5f7426cdca69a73")));
        let payload = eth1_api.get_payload::<Mainnet>(payload_id).await?.result;

        assert_eq!(payload.value.phase(), Phase::Deneb);
        assert_eq!(
            payload.execution_requests,
            Some(ExecutionRequests {
                deposits: ContiguousList::try_from(vec![
                    DepositRequest {
                        pubkey: hex!("92f9fe7570a6650d030bb2227d699c744303d08a887cd2e1592e30906cd8cedf9646c1a1afd902235bb36620180eb688").into(),
                        withdrawal_credentials: hex!("02000000000000000000000065d08a056c17ae13370565b04cf77d2afa1cb9fa").into(),
                        amount: 1_000_000_000_000,
                        signature: hex!("a13741d65b47825c147201cfce3360438d4011fe81b455e86226c95a2669bfde14712ba36d1c2f44371a98bf28ff38370ce7d28c65872bf65ff88d6014468676029e298903c89c51c27ab5f07e178b8b14d3ca191e2ce3b24703629e3994e05b").into(),
                        index: 0,
                    },
                    DepositRequest {
                        pubkey: hex!("90a58546229c585cef35f3afab904411530303d95c371e246a2e9a1ef6beb5db7a98c2fd79a388709a30ec782576a5d6").into(),
                        withdrawal_credentials: hex!("02000000000000000000000065d08a056c17ae13370565b04cf77d2afa1cb9fa").into(),
                        amount: 1_000_000_000_000,
                        signature: hex!("b23e205d2fcfc3e9d3ae58c0f78b55b19f97f59eaf43d85113a1960ee2c38f6b4ef705302e46e0593fc41ba5632b047a14d76dc82bb2619d7c73e0d89da2eda2ea11fff9036c2d08f9d457c07f23b1411ecd13ff0e9c00eeb85d851bae2494e0").into(),
                        index: 1,
                    }
                ])?,
                ..Default::default()
            }.into())
        );

        Ok(())
    }

    #[tokio::test]
    async fn test_gloas_get_payload_with_more_than_electra_deposit_limit() -> Result<()> {
        let execution_requests = gloas_execution_requests_above_electra_limit()?;
        let raw_execution_requests = RawExecutionRequests::try_from(execution_requests.clone())?;
        let execution_payload =
            ExecutionPayloadV4::try_from(GloasExecutionPayload::<Mainnet>::default())?;
        let body = json!({
            "jsonrpc": "2.0",
            "id": 0,
            "result": {
                "executionPayload": serde_json::to_value(execution_payload)?,
                "blockValue": "0x0",
                "blobsBundle": {
                    "commitments": [],
                    "proofs": [],
                    "blobs": [],
                },
                "shouldOverrideBuilder": false,
                "executionRequests": serde_json::to_value(raw_execution_requests)?,
            },
        });

        let server = MockServer::start();

        server.mock(|when, then| {
            when.method(Method::POST).path("/");
            then.status(200).body(body.to_string());
        });

        let eth1_api = Eth1Api::new(
            Arc::new(Config::mainnet()),
            Client::new(),
            Arc::default(),
            Some(server.url("/").parse()?),
            None,
            None,
        );

        let payload = eth1_api
            .get_payload::<Mainnet>(PayloadId::Gloas(H64::zero()))
            .await?
            .result;

        assert_eq!(payload.value.phase(), Phase::Gloas);

        let Some(types::combined::ExecutionRequests::Gloas(actual_requests)) =
            payload.execution_requests
        else {
            anyhow::bail!("expected Gloas execution requests");
        };

        assert_eq!(actual_requests.deposits, execution_requests.deposits);

        Ok(())
    }

    #[tokio::test]
    async fn test_gloas_new_payload_with_more_than_electra_deposit_limit() -> Result<()> {
        let execution_requests = gloas_execution_requests_above_electra_limit()?;
        let raw_execution_requests = RawExecutionRequests::try_from(execution_requests.clone())?;
        let payload = GloasExecutionPayload::<Mainnet>::default();
        let expected_params = json!([
            serde_json::to_value(ExecutionPayloadV4::try_from(payload.clone())?)?,
            [],
            H256::zero(),
            serde_json::to_value(raw_execution_requests)?,
        ]);
        let expected_request = json!({
            "method": ENGINE_NEW_PAYLOAD_V5,
            "params": expected_params,
        });
        let response = json!({
            "jsonrpc": "2.0",
            "id": 0,
            "result": {
                "status": "VALID",
                "latestValidHash": null,
                "validationError": null,
            },
        });

        let server = MockServer::start();

        let mock = server.mock(|when, then| {
            when.method(Method::POST)
                .path("/")
                .json_body_includes(expected_request.to_string());
            then.status(200).body(response.to_string());
        });

        let eth1_api = Eth1Api::new(
            Arc::new(Config::mainnet()),
            Client::new(),
            Arc::default(),
            Some(server.url("/").parse()?),
            None,
            None,
        );

        let actual_status = eth1_api
            .new_payload::<Mainnet>(
                payload.into(),
                Some(ExecutionPayloadParams::Gloas {
                    versioned_hashes: Vec::new(),
                    parent_beacon_block_root: H256::zero(),
                    execution_requests,
                }),
            )
            .await?;

        assert_eq!(actual_status.status, PayloadValidationStatus::Valid);
        mock.assert();

        Ok(())
    }

    #[tokio::test]
    async fn test_valid_payload_status_deserialization() -> Result<()> {
        let body = json!({
            "jsonrpc": "2.0",
            "id": 0,
            "result": {
                "status": "VALID",
                "latestValidHash": "0x0da76c72389ffe8b8bef1266213dd0dc4bf7030293913bfd69869cb349b13d35",
                "validationError": null,
            },
        });

        let server = MockServer::start();

        server.mock(|when, then| {
            when.method(Method::POST).path("/");
            then.status(200).body(body.to_string());
        });

        let config = Arc::new(Config::mainnet());
        let auth = Arc::default();
        let server_url = server.url("/").parse()?;

        let eth1_api = Arc::new(Eth1Api::new(
            config,
            Client::new(),
            auth,
            Some(server_url),
            None,
            None,
        ));

        let actual_status = eth1_api
            .new_payload::<Mainnet>(default_payload(), None)
            .await?;

        let expected_status = PayloadStatusV1 {
            status: PayloadValidationStatus::Valid,
            latest_valid_hash: Some(H256(hex!(
                "0da76c72389ffe8b8bef1266213dd0dc4bf7030293913bfd69869cb349b13d35"
            ))),
            validation_error: None,
        };

        assert_eq!(actual_status, expected_status);

        Ok(())
    }

    // `geth` responds to invalid payloads with objects containing `method` and `params`.
    // We had to fork `jsonrpc` because it does not allow nonstandard members.
    #[tokio::test]
    async fn test_invalid_payload_status_deserialization() -> Result<()> {
        let body = json!({
            "jsonrpc": "2.0",
            "method": "",
            "params": null,
            "id": 0,
            "result": {
                "latestValidHash": "0x5669a0cec34c19c288b9db210ea180d11ad3d92975234bdc769610b5fa4d7f80",
                "status": "INVALID",
                "validationError": null,
            },
        });

        let server = MockServer::start();

        server.mock(|when, then| {
            when.method(Method::POST).path("/");
            then.status(200).body(body.to_string());
        });

        let config = Arc::new(Config::mainnet());
        let auth = Arc::default();
        let server_url = server.url("/").parse()?;

        let eth1_api = Arc::new(Eth1Api::new(
            config,
            Client::new(),
            auth,
            Some(server_url),
            None,
            None,
        ));

        let actual_status = eth1_api
            .new_payload::<Mainnet>(default_payload(), None)
            .await?;

        let expected_status = PayloadStatusV1 {
            status: PayloadValidationStatus::Invalid,
            latest_valid_hash: Some(H256(hex!(
                "5669a0cec34c19c288b9db210ea180d11ad3d92975234bdc769610b5fa4d7f80"
            ))),
            validation_error: None,
        };

        assert_eq!(actual_status, expected_status);

        Ok(())
    }

    #[tokio::test]
    async fn test_payload_bodies_by_hash_deserialization() -> Result<()> {
        let body = json!({
            "jsonrpc": "2.0",
            "id": 0,
            "result": [
                {
                    "transactions": [
                        "0xf86e078459682f0782520894419f2d6c3f5fe8bf43f91923ba21e996032897298894a1739b5e1d49c8808328d2f0a069dffffc6f9b20157bd17872d326de8ed088de3e24f2801dd9375ddbecd013f0a041aab6f5dff83fdd2595cc55725b28128b8902f12f3db598dce9f9183f989300",
                    ],
                    "withdrawals": null,
                },
                null,
                {
                    "transactions": [],
                    "withdrawals": [
                        {
                            "index": "0x18561",
                            "validatorIndex": "0x7c2e8",
                            "address": "0xf97e180c050e5ab072211ad2c213eb5aee4df134",
                            "amount": "0x18111",
                        },
                    ],
                },
            ],
        });

        let server = MockServer::start();

        server.mock(|when, then| {
            when.method(Method::POST).path("/");
            then.status(200).body(body.to_string());
        });

        let eth1_api = payload_bodies_eth1_api(&server, ENGINE_GET_PAYLOAD_BODIES_BY_HASH_V1)?;

        let bodies = eth1_api
            .get_payload_bodies_by_hash::<Mainnet>(vec![H256::zero(); 3])
            .await?;

        let [pre_capella, missing, capella] = bodies.as_slice() else {
            panic!("expected 3 payload bodies, got {}", bodies.len());
        };

        let pre_capella = pre_capella
            .as_ref()
            .expect("payload body should be present");
        let capella = capella.as_ref().expect("payload body should be present");

        assert_eq!(pre_capella.transactions.len(), 1);
        assert!(pre_capella.withdrawals.is_none());
        assert!(missing.is_none());
        assert!(capella.transactions.is_empty());
        assert_eq!(capella.withdrawals.as_ref().map(|w| w.len()), Some(1));

        Ok(())
    }

    #[tokio::test]
    async fn test_payload_bodies_by_hash_v2_deserialization() -> Result<()> {
        let body = json!({
            "jsonrpc": "2.0",
            "id": 0,
            "result": [
                {
                    "transactions": [],
                    "withdrawals": [],
                    "blockAccessList": "0xc0",
                },
                {
                    "transactions": [],
                    "withdrawals": [],
                    "blockAccessList": null,
                },
            ],
        });

        let server = MockServer::start();

        server.mock(|when, then| {
            when.method(Method::POST)
                .path("/")
                .body_includes(ENGINE_GET_PAYLOAD_BODIES_BY_HASH_V2);
            then.status(200).body(body.to_string());
        });

        let eth1_api = payload_bodies_eth1_api(&server, ENGINE_GET_PAYLOAD_BODIES_BY_HASH_V2)?;

        let bodies = eth1_api
            .get_payload_bodies_by_hash::<Mainnet>(vec![H256::zero(); 2])
            .await?;

        let [with_block_access_list, pruned_block_access_list] = bodies.as_slice() else {
            panic!("expected 2 payload bodies, got {}", bodies.len());
        };

        let with_block_access_list = with_block_access_list
            .as_ref()
            .expect("payload body should be present");
        let pruned_block_access_list = pruned_block_access_list
            .as_ref()
            .expect("payload body should be present");

        assert_eq!(
            with_block_access_list
                .block_access_list
                .as_ref()
                .map(|block_access_list| block_access_list.as_bytes()),
            Some([0xc0].as_slice()),
        );
        assert!(pruned_block_access_list.block_access_list.is_none());

        Ok(())
    }

    #[tokio::test]
    async fn test_payload_bodies_by_hash_count_mismatch() -> Result<()> {
        let body = json!({
            "jsonrpc": "2.0",
            "id": 0,
            "result": [null],
        });

        let server = MockServer::start();

        server.mock(|when, then| {
            when.method(Method::POST).path("/");
            then.status(200).body(body.to_string());
        });

        let eth1_api = payload_bodies_eth1_api(&server, ENGINE_GET_PAYLOAD_BODIES_BY_HASH_V1)?;

        assert_eq!(
            eth1_api
                .get_payload_bodies_by_hash::<Mainnet>(vec![H256::zero(); 2])
                .await
                .err()
                .expect("response with fewer bodies than hashes should be an error")
                .downcast::<Error>()?,
            Error::PayloadBodiesCountMismatch {
                requested: 2,
                received: 1,
            },
        );

        Ok(())
    }

    fn payload_bodies_eth1_api(server: &MockServer, capability: &str) -> Result<Eth1Api> {
        let eth1_api = Eth1Api::new(
            Arc::new(Config::mainnet()),
            Client::new(),
            Arc::default(),
            Some(server.url("/").parse()?),
            None,
            None,
        );

        if let Some(endpoint) = eth1_api.endpoint.as_ref() {
            endpoint.set_capabilities([capability.to_owned()].into());
        }

        Ok(eth1_api)
    }

    fn gloas_execution_requests_above_electra_limit() -> Result<GloasExecutionRequests<Mainnet>> {
        Ok(GloasExecutionRequests {
            deposits: ProgressiveList::try_from(vec![
                DepositRequest::default();
                <Mainnet as Preset>::MaxDepositRequestsPerPayload::USIZE
                    + 1
            ])?,
            ..GloasExecutionRequests::default()
        })
    }

    fn default_payload<P: Preset>() -> ExecutionPayload<P> {
        BellatrixExecutionPayload::default().into()
    }
}
