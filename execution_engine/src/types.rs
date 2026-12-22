use core::{
    fmt::{Formatter, Result as FmtResult},
    marker::PhantomData,
};
use std::sync::Arc;

use anyhow::{Result, ensure};
use ethereum_types::H64;
use libp2p_identity::PeerId;
use serde::{
    Deserialize, Deserializer, Serialize,
    de::Visitor,
    ser::{Error as _, SerializeSeq as _},
};
use ssz::{
    ByteList, ByteVector, ContiguousList, ContiguousVector, ProgressiveList, ReadError,
    SszReadDefault, SszWrite as _, WriteError,
};
use types::{
    bellatrix::{
        containers::ExecutionPayload as BellatrixExecutionPayload,
        primitives::{Gas, Transaction, Wei},
    },
    capella::{
        containers::{ExecutionPayload as CapellaExecutionPayload, Withdrawal},
        primitives::WithdrawalIndex,
    },
    combined::{ExecutionPayload, ExecutionRequests, SignedBeaconBlock},
    deneb::{
        containers::{BlobIdentifier, ExecutionPayload as DenebExecutionPayload},
        primitives::{Blob, KzgCommitment, KzgProof},
    },
    electra::containers::ExecutionRequests as ElectraExecutionRequests,
    fulu::containers::DataColumnIdentifier,
    gloas::{
        containers::{
            ExecutionPayload as GloasExecutionPayload, ExecutionRequests as GloasExecutionRequests,
        },
        primitives::{
            BlockAccessList, BuilderDepositRequests, BuilderExitRequests, ConsolidationRequests,
            DepositRequests, Transaction as GloasTransaction, WithdrawalRequests,
        },
    },
    heze::{
        containers::ExecutionRequests as HezeExecutionRequests,
        primitives::{
            BuilderPqRegistrationRequests as HezeBuilderPqRegistrationRequests,
            ValidatorPqRegistrationRequests as HezeValidatorPqRegistrationRequests,
        },
    },
    izar::{
        containers::ExecutionRequests as IzarExecutionRequests,
        primitives::{
            BuilderPreregistrationRequests, ValidatorPreregistrationRequests, VoluntaryExitRequests,
        },
    },
    nonstandard::{
        BlockOrDataColumnSidecar, ExecutionPayloadBody, KzgProofs, Phase, WithBlobsAndMev,
    },
    phase0::primitives::{
        ExecutionAddress, ExecutionBlockHash, ExecutionBlockNumber, Gwei, H256, Slot, UnixSeconds,
        ValidatorIndex,
    },
    preset::Preset,
};

pub const MAX_PAYLOAD_BODIES_PER_REQUEST: usize = 32;

const SUPPORTED_REQUEST_TYPES: &[&str; 10] = &[
    RequestType::Deposits.request_type(),
    RequestType::Withdrawals.request_type(),
    RequestType::Consolidations.request_type(),
    RequestType::BuilderDeposits.request_type(),
    RequestType::BuilderExits.request_type(),
    RequestType::ValidatorPqRegistrations.request_type(),
    RequestType::BuilderPqRegistrations.request_type(),
    RequestType::ValidatorPreregistrations.request_type(),
    RequestType::BuilderPreregistrations.request_type(),
    RequestType::VoluntaryExits.request_type(),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum RequestType {
    Deposits,
    Withdrawals,
    Consolidations,
    BuilderDeposits,
    BuilderExits,
    ValidatorPqRegistrations,
    BuilderPqRegistrations,
    ValidatorPreregistrations,
    BuilderPreregistrations,
    VoluntaryExits,
}

impl RequestType {
    #[must_use]
    pub const fn request_type(self) -> &'static str {
        match self {
            Self::Deposits => "0x00",
            Self::Withdrawals => "0x01",
            Self::Consolidations => "0x02",
            Self::BuilderDeposits => "0x03",
            Self::BuilderExits => "0x04",
            Self::ValidatorPqRegistrations => "0x05",
            Self::BuilderPqRegistrations => "0x06",
            Self::ValidatorPreregistrations => "0x07",
            Self::BuilderPreregistrations => "0x08",
            Self::VoluntaryExits => "0x09",
        }
    }

    #[must_use]
    pub const fn request_type_byte(self) -> u8 {
        match self {
            Self::Deposits => 0x00,
            Self::Withdrawals => 0x01,
            Self::Consolidations => 0x02,
            Self::BuilderDeposits => 0x03,
            Self::BuilderExits => 0x04,
            Self::ValidatorPqRegistrations => 0x05,
            Self::BuilderPqRegistrations => 0x06,
            Self::ValidatorPreregistrations => 0x07,
            Self::BuilderPreregistrations => 0x08,
            Self::VoluntaryExits => 0x09,
        }
    }

    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Deposits => "deposit",
            Self::Withdrawals => "withdrawal",
            Self::Consolidations => "consolidation",
            Self::BuilderDeposits => "builder_deposit",
            Self::BuilderExits => "builder_exit",
            Self::ValidatorPqRegistrations => "validator_pq_registration",
            Self::BuilderPqRegistrations => "builder_pq_registration",
            Self::ValidatorPreregistrations => "validator_preregistration",
            Self::BuilderPreregistrations => "builder_preregistration",
            Self::VoluntaryExits => "voluntary_exit",
        }
    }
}

impl TryFrom<u8> for RequestType {
    type Error = u8;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0x00 => Ok(Self::Deposits),
            0x01 => Ok(Self::Withdrawals),
            0x02 => Ok(Self::Consolidations),
            0x03 => Ok(Self::BuilderDeposits),
            0x04 => Ok(Self::BuilderExits),
            0x05 => Ok(Self::ValidatorPqRegistrations),
            0x06 => Ok(Self::BuilderPqRegistrations),
            0x07 => Ok(Self::ValidatorPreregistrations),
            0x08 => Ok(Self::BuilderPreregistrations),
            0x09 => Ok(Self::VoluntaryExits),
            v => Err(v),
        }
    }
}

/// [`ExecutionPayloadV1`](https://github.com/ethereum/execution-apis/blob/b7c5d3420e00648f456744d121ffbd929862924d/src/engine/paris.md#executionpayloadv1)
#[derive(Clone, Deserialize, Serialize)]
#[serde(bound = "", rename_all = "camelCase")]
pub struct ExecutionPayloadV1<P: Preset> {
    pub parent_hash: ExecutionBlockHash,
    pub fee_recipient: ExecutionAddress,
    pub state_root: H256,
    pub receipts_root: H256,
    pub logs_bloom: ByteVector<P::BytesPerLogsBloom>,
    pub prev_randao: H256,
    #[serde(with = "serde_utils::prefixed_hex_quantity")]
    pub block_number: ExecutionBlockNumber,
    #[serde(with = "serde_utils::prefixed_hex_quantity")]
    pub gas_limit: Gas,
    #[serde(with = "serde_utils::prefixed_hex_quantity")]
    pub gas_used: Gas,
    #[serde(with = "serde_utils::prefixed_hex_quantity")]
    pub timestamp: UnixSeconds,
    pub extra_data: Arc<ByteList<P::MaxExtraDataBytes>>,
    #[serde(with = "serde_utils::prefixed_hex_quantity")]
    pub base_fee_per_gas: Wei,
    pub block_hash: ExecutionBlockHash,
    pub transactions: Arc<ContiguousList<Transaction<P>, P::MaxTransactionsPerPayload>>,
}

impl<P: Preset> From<BellatrixExecutionPayload<P>> for ExecutionPayloadV1<P> {
    fn from(payload: BellatrixExecutionPayload<P>) -> Self {
        let BellatrixExecutionPayload {
            parent_hash,
            fee_recipient,
            state_root,
            receipts_root,
            logs_bloom,
            prev_randao,
            block_number,
            gas_limit,
            gas_used,
            timestamp,
            extra_data,
            base_fee_per_gas,
            block_hash,
            transactions,
        } = payload;

        Self {
            parent_hash,
            fee_recipient,
            state_root,
            receipts_root,
            logs_bloom,
            prev_randao,
            block_number,
            gas_limit,
            gas_used,
            timestamp,
            extra_data,
            base_fee_per_gas,
            block_hash,
            transactions,
        }
    }
}

impl<P: Preset> From<ExecutionPayloadV1<P>> for BellatrixExecutionPayload<P> {
    fn from(payload: ExecutionPayloadV1<P>) -> Self {
        let ExecutionPayloadV1 {
            parent_hash,
            fee_recipient,
            state_root,
            receipts_root,
            logs_bloom,
            prev_randao,
            block_number,
            gas_limit,
            gas_used,
            timestamp,
            extra_data,
            base_fee_per_gas,
            block_hash,
            transactions,
        } = payload;

        Self {
            parent_hash,
            fee_recipient,
            state_root,
            receipts_root,
            logs_bloom,
            prev_randao,
            block_number,
            gas_limit,
            gas_used,
            timestamp,
            extra_data,
            base_fee_per_gas,
            block_hash,
            transactions,
        }
    }
}

/// [`ExecutionPayloadV2`](https://github.com/ethereum/execution-apis/blob/b7c5d3420e00648f456744d121ffbd929862924d/src/engine/shanghai.md#executionpayloadv2)
#[derive(Clone, Deserialize, Serialize)]
#[serde(bound = "", rename_all = "camelCase")]
pub struct ExecutionPayloadV2<P: Preset> {
    pub parent_hash: ExecutionBlockHash,
    pub fee_recipient: ExecutionAddress,
    pub state_root: H256,
    pub receipts_root: H256,
    pub logs_bloom: ByteVector<P::BytesPerLogsBloom>,
    pub prev_randao: H256,
    #[serde(with = "serde_utils::prefixed_hex_quantity")]
    pub block_number: ExecutionBlockNumber,
    #[serde(with = "serde_utils::prefixed_hex_quantity")]
    pub gas_limit: Gas,
    #[serde(with = "serde_utils::prefixed_hex_quantity")]
    pub gas_used: Gas,
    #[serde(with = "serde_utils::prefixed_hex_quantity")]
    pub timestamp: UnixSeconds,
    pub extra_data: Arc<ByteList<P::MaxExtraDataBytes>>,
    #[serde(with = "serde_utils::prefixed_hex_quantity")]
    pub base_fee_per_gas: Wei,
    pub block_hash: ExecutionBlockHash,
    pub transactions: Arc<ContiguousList<Transaction<P>, P::MaxTransactionsPerPayload>>,
    pub withdrawals: ContiguousList<WithdrawalV1, P::MaxWithdrawalsPerPayload>,
}

impl<P: Preset> From<CapellaExecutionPayload<P>> for ExecutionPayloadV2<P> {
    fn from(payload: CapellaExecutionPayload<P>) -> Self {
        let CapellaExecutionPayload {
            parent_hash,
            fee_recipient,
            state_root,
            receipts_root,
            logs_bloom,
            prev_randao,
            block_number,
            gas_limit,
            gas_used,
            timestamp,
            extra_data,
            base_fee_per_gas,
            block_hash,
            transactions,
            withdrawals,
        } = payload;

        let withdrawals = withdrawals.map(Into::into);

        Self {
            parent_hash,
            fee_recipient,
            state_root,
            receipts_root,
            logs_bloom,
            prev_randao,
            block_number,
            gas_limit,
            gas_used,
            timestamp,
            extra_data,
            base_fee_per_gas,
            block_hash,
            transactions,
            withdrawals,
        }
    }
}

impl<P: Preset> From<ExecutionPayloadV2<P>> for CapellaExecutionPayload<P> {
    fn from(payload: ExecutionPayloadV2<P>) -> Self {
        let ExecutionPayloadV2 {
            parent_hash,
            fee_recipient,
            state_root,
            receipts_root,
            logs_bloom,
            prev_randao,
            block_number,
            gas_limit,
            gas_used,
            timestamp,
            extra_data,
            base_fee_per_gas,
            block_hash,
            transactions,
            withdrawals,
        } = payload;

        let withdrawals = withdrawals.map(Into::into);

        Self {
            parent_hash,
            fee_recipient,
            state_root,
            receipts_root,
            logs_bloom,
            prev_randao,
            block_number,
            gas_limit,
            gas_used,
            timestamp,
            extra_data,
            base_fee_per_gas,
            block_hash,
            transactions,
            withdrawals,
        }
    }
}

/// [`ExecutionPayloadV3`](https://github.com/ethereum/execution-apis/blob/v1.0.0-beta.3/src/engine/experimental/blob-extension.md#executionpayloadv3)
#[derive(Clone, Deserialize, Serialize)]
#[serde(bound = "", rename_all = "camelCase")]
pub struct ExecutionPayloadV3<P: Preset> {
    pub parent_hash: ExecutionBlockHash,
    pub fee_recipient: ExecutionAddress,
    pub state_root: H256,
    pub receipts_root: H256,
    pub logs_bloom: ByteVector<P::BytesPerLogsBloom>,
    pub prev_randao: H256,
    #[serde(with = "serde_utils::prefixed_hex_quantity")]
    pub block_number: ExecutionBlockNumber,
    #[serde(with = "serde_utils::prefixed_hex_quantity")]
    pub gas_limit: Gas,
    #[serde(with = "serde_utils::prefixed_hex_quantity")]
    pub gas_used: Gas,
    #[serde(with = "serde_utils::prefixed_hex_quantity")]
    pub timestamp: UnixSeconds,
    pub extra_data: Arc<ByteList<P::MaxExtraDataBytes>>,
    #[serde(with = "serde_utils::prefixed_hex_quantity")]
    pub base_fee_per_gas: Wei,
    pub block_hash: ExecutionBlockHash,
    pub transactions: Arc<ContiguousList<Transaction<P>, P::MaxTransactionsPerPayload>>,
    pub withdrawals: ContiguousList<WithdrawalV1, P::MaxWithdrawalsPerPayload>,
    #[serde(with = "serde_utils::prefixed_hex_quantity")]
    pub blob_gas_used: Gas,
    #[serde(with = "serde_utils::prefixed_hex_quantity")]
    pub excess_blob_gas: Gas,
}

impl<P: Preset> From<DenebExecutionPayload<P>> for ExecutionPayloadV3<P> {
    fn from(payload: DenebExecutionPayload<P>) -> Self {
        let DenebExecutionPayload {
            parent_hash,
            fee_recipient,
            state_root,
            receipts_root,
            logs_bloom,
            prev_randao,
            block_number,
            gas_limit,
            gas_used,
            timestamp,
            extra_data,
            base_fee_per_gas,
            block_hash,
            transactions,
            withdrawals,
            blob_gas_used,
            excess_blob_gas,
        } = payload;

        let withdrawals = withdrawals.map(Into::into);

        Self {
            parent_hash,
            fee_recipient,
            state_root,
            receipts_root,
            logs_bloom,
            prev_randao,
            block_number,
            gas_limit,
            gas_used,
            timestamp,
            extra_data,
            base_fee_per_gas,
            block_hash,
            transactions,
            withdrawals,
            blob_gas_used,
            excess_blob_gas,
        }
    }
}

impl<P: Preset> From<ExecutionPayloadV3<P>> for DenebExecutionPayload<P> {
    fn from(payload: ExecutionPayloadV3<P>) -> Self {
        let ExecutionPayloadV3 {
            parent_hash,
            fee_recipient,
            state_root,
            receipts_root,
            logs_bloom,
            prev_randao,
            block_number,
            gas_limit,
            gas_used,
            timestamp,
            extra_data,
            base_fee_per_gas,
            block_hash,
            transactions,
            withdrawals,
            blob_gas_used,
            excess_blob_gas,
        } = payload;

        let withdrawals = withdrawals.map(Into::into);

        Self {
            parent_hash,
            fee_recipient,
            state_root,
            receipts_root,
            logs_bloom,
            prev_randao,
            block_number,
            gas_limit,
            gas_used,
            timestamp,
            extra_data,
            base_fee_per_gas,
            block_hash,
            transactions,
            withdrawals,
            blob_gas_used,
            excess_blob_gas,
        }
    }
}

/// [`ExecutionPayloadV4`](https://github.com/ethereum/execution-apis/blob/main/src/engine/amsterdam.md#executionpayloadv4)
#[derive(Clone, Deserialize, Serialize)]
#[serde(bound = "", rename_all = "camelCase")]
pub struct ExecutionPayloadV4<P: Preset> {
    pub parent_hash: ExecutionBlockHash,
    pub fee_recipient: ExecutionAddress,
    pub state_root: H256,
    pub receipts_root: H256,
    pub logs_bloom: ByteVector<P::BytesPerLogsBloom>,
    pub prev_randao: H256,
    #[serde(with = "serde_utils::prefixed_hex_quantity")]
    pub block_number: ExecutionBlockNumber,
    #[serde(with = "serde_utils::prefixed_hex_quantity")]
    pub gas_limit: Gas,
    #[serde(with = "serde_utils::prefixed_hex_quantity")]
    pub gas_used: Gas,
    #[serde(with = "serde_utils::prefixed_hex_quantity")]
    pub timestamp: UnixSeconds,
    pub extra_data: Arc<ByteList<P::MaxExtraDataBytes>>,
    #[serde(with = "serde_utils::prefixed_hex_quantity")]
    pub base_fee_per_gas: Wei,
    pub block_hash: ExecutionBlockHash,
    pub transactions: Arc<ContiguousList<GloasTransaction<P>, P::MaxTransactionsPerPayload>>,
    pub withdrawals: ContiguousList<WithdrawalV1, P::MaxWithdrawalsPerPayload>,
    #[serde(with = "serde_utils::prefixed_hex_quantity")]
    pub blob_gas_used: Gas,
    #[serde(with = "serde_utils::prefixed_hex_quantity")]
    pub excess_blob_gas: Gas,
    pub block_access_list: Arc<BlockAccessList<P>>,
    #[serde(with = "serde_utils::prefixed_hex_quantity")]
    pub slot_number: Slot,
}

// Gloas payload lists are progressive but have the same limits as the engine API type, so the
// length checks in this conversion cannot fail.
impl<P: Preset> TryFrom<GloasExecutionPayload<P>> for ExecutionPayloadV4<P> {
    type Error = ReadError;

    fn try_from(payload: GloasExecutionPayload<P>) -> Result<Self, Self::Error> {
        let GloasExecutionPayload {
            parent_hash,
            fee_recipient,
            state_root,
            receipts_root,
            logs_bloom,
            prev_randao,
            block_number,
            gas_limit,
            gas_used,
            timestamp,
            extra_data,
            base_fee_per_gas,
            block_hash,
            transactions,
            withdrawals,
            blob_gas_used,
            excess_blob_gas,
            block_access_list,
            slot_number,
        } = payload;

        let transactions = Arc::try_unwrap(transactions)
            .unwrap_or_else(|arc| (*arc).clone())
            .try_into()?;
        let withdrawals = ContiguousList::try_from(withdrawals)?.map(Into::into);

        Ok(Self {
            parent_hash,
            fee_recipient,
            state_root,
            receipts_root,
            logs_bloom,
            prev_randao,
            block_number,
            gas_limit,
            gas_used,
            timestamp,
            extra_data,
            base_fee_per_gas,
            block_hash,
            transactions: Arc::new(transactions),
            withdrawals,
            blob_gas_used,
            excess_blob_gas,
            block_access_list,
            slot_number,
        })
    }
}

impl<P: Preset> From<ExecutionPayloadV4<P>> for GloasExecutionPayload<P> {
    fn from(payload: ExecutionPayloadV4<P>) -> Self {
        let ExecutionPayloadV4 {
            parent_hash,
            fee_recipient,
            state_root,
            receipts_root,
            logs_bloom,
            prev_randao,
            block_number,
            gas_limit,
            gas_used,
            timestamp,
            extra_data,
            base_fee_per_gas,
            block_hash,
            transactions,
            withdrawals,
            blob_gas_used,
            excess_blob_gas,
            block_access_list,
            slot_number,
        } = payload;

        let transactions = Arc::try_unwrap(transactions)
            .unwrap_or_else(|arc| (*arc).clone())
            .into();
        let withdrawals = ProgressiveList::from(withdrawals.map(Into::into));

        Self {
            parent_hash,
            fee_recipient,
            state_root,
            receipts_root,
            logs_bloom,
            prev_randao,
            block_number,
            gas_limit,
            gas_used,
            timestamp,
            extra_data,
            base_fee_per_gas,
            block_hash,
            transactions: Arc::new(transactions),
            withdrawals,
            blob_gas_used,
            excess_blob_gas,
            block_access_list,
            slot_number,
        }
    }
}

/// [`ExecutionPayloadBodyV1`](https://github.com/ethereum/execution-apis/blob/00ca4be81bc58328d49b85e01108bddfff034faa/src/engine/shanghai.md#executionpayloadbodyv1)
#[derive(Clone, Deserialize)]
#[serde(bound = "", rename_all = "camelCase")]
pub struct ExecutionPayloadBodyV1<P: Preset> {
    pub transactions: Arc<ContiguousList<Transaction<P>, P::MaxTransactionsPerPayload>>,
    pub withdrawals: Option<ContiguousList<WithdrawalV1, P::MaxWithdrawalsPerPayload>>,
}

/// [`ExecutionPayloadBodyV2`](https://github.com/ethereum/execution-apis/blob/5aebdfdd45cadeb723be4bd45b4611b71c8b1c85/src/engine/amsterdam.md#executionpayloadbodyv2)
#[derive(Clone, Deserialize)]
#[serde(bound = "", rename_all = "camelCase")]
pub struct ExecutionPayloadBodyV2<P: Preset> {
    pub transactions: Arc<ContiguousList<GloasTransaction<P>, P::MaxTransactionsPerPayload>>,
    pub withdrawals: Option<ContiguousList<WithdrawalV1, P::MaxWithdrawalsPerPayload>>,
    pub block_access_list: Option<Arc<BlockAccessList<P>>>,
}

impl<P: Preset> From<ExecutionPayloadBodyV1<P>> for ExecutionPayloadBody<P> {
    fn from(body: ExecutionPayloadBodyV1<P>) -> Self {
        let ExecutionPayloadBodyV1 {
            transactions,
            withdrawals,
        } = body;

        let transactions = Arc::unwrap_or_clone(transactions).map(Into::into).into();
        let withdrawals =
            withdrawals.map(|withdrawals| ProgressiveList::from(withdrawals.map(Into::into)));

        Self {
            transactions: Arc::new(transactions),
            withdrawals,
            block_access_list: None,
        }
    }
}

impl<P: Preset> From<ExecutionPayloadBodyV2<P>> for ExecutionPayloadBody<P> {
    fn from(body: ExecutionPayloadBodyV2<P>) -> Self {
        let ExecutionPayloadBodyV2 {
            transactions,
            withdrawals,
            block_access_list,
        } = body;

        let transactions = Arc::unwrap_or_clone(transactions).into();
        let withdrawals =
            withdrawals.map(|withdrawals| ProgressiveList::from(withdrawals.map(Into::into)));

        Self {
            transactions: Arc::new(transactions),
            withdrawals,
            block_access_list,
        }
    }
}

/// [`BlobsBundleV1`](https://github.com/ethereum/execution-apis/blob/v1.0.0-beta.3/src/engine/experimental/blob-extension.md#blobsbundlev1)
#[derive(Clone, Deserialize, Serialize)]
#[serde(bound = "", rename_all = "camelCase")]
pub struct BlobsBundleV1<P: Preset> {
    pub commitments: ContiguousList<KzgCommitment, P::MaxBlobCommitmentsPerBlock>,
    pub proofs: ContiguousList<KzgProof, P::MaxBlobCommitmentsPerBlock>,
    pub blobs: ContiguousList<Blob<P>, P::MaxBlobCommitmentsPerBlock>,
}

/// [`BlobsBundleV2`](https://github.com/ethereum/execution-apis/blob/5d634063ccfd897a6974ea589c00e2c1d889abc9/src/engine/osaka.md#blobsbundlev2)
#[derive(Clone, Deserialize, Serialize)]
#[serde(bound = "", rename_all = "camelCase")]
pub struct BlobsBundleV2<P: Preset> {
    pub commitments: ContiguousList<KzgCommitment, P::MaxBlobCommitmentsPerBlock>,
    pub proofs: ContiguousList<KzgProof, P::MaxCellProofsPerBlock>,
    pub blobs: ContiguousList<Blob<P>, P::MaxBlobCommitmentsPerBlock>,
}

/// [`ForkChoiceStateV1`](https://github.com/ethereum/execution-apis/blob/b7c5d3420e00648f456744d121ffbd929862924d/src/engine/paris.md#forkchoicestatev1)
#[expect(clippy::struct_field_names)]
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ForkChoiceStateV1 {
    pub head_block_hash: ExecutionBlockHash,
    pub safe_block_hash: ExecutionBlockHash,
    pub finalized_block_hash: ExecutionBlockHash,
}

/// [`PayloadAttributesV1`](https://github.com/ethereum/execution-apis/blob/b7c5d3420e00648f456744d121ffbd929862924d/src/engine/paris.md#payloadattributesv1)
#[derive(Copy, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PayloadAttributesV1 {
    #[serde(with = "serde_utils::prefixed_hex_quantity")]
    pub timestamp: UnixSeconds,
    pub prev_randao: H256,
    pub suggested_fee_recipient: ExecutionAddress,
}

/// [`PayloadAttributesV2`](https://github.com/ethereum/execution-apis/blob/b7c5d3420e00648f456744d121ffbd929862924d/src/engine/shanghai.md#payloadattributesv2)
#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PayloadAttributesV2<P: Preset> {
    #[serde(with = "serde_utils::prefixed_hex_quantity")]
    pub timestamp: UnixSeconds,
    pub prev_randao: H256,
    pub suggested_fee_recipient: ExecutionAddress,
    pub withdrawals: ContiguousList<WithdrawalV1, P::MaxWithdrawalsPerPayload>,
}

/// [`PayloadAttributesV3`](https://github.com/ethereum/execution-apis/blob/fe8e13c288c592ec154ce25c534e26cb7ce0530d/src/engine/cancun.md#payloadattributesv3)
#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PayloadAttributesV3<P: Preset> {
    #[serde(with = "serde_utils::prefixed_hex_quantity")]
    pub timestamp: UnixSeconds,
    pub prev_randao: H256,
    pub suggested_fee_recipient: ExecutionAddress,
    pub withdrawals: ContiguousList<WithdrawalV1, P::MaxWithdrawalsPerPayload>,
    pub parent_beacon_block_root: H256,
}

/// [`PayloadAttributesV4`](https://github.com/ethereum/execution-apis/blob/ffe6c839567f931ece3276d8242963744f09bf67/src/engine/amsterdam.md#payloadattributesv4)
#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PayloadAttributesV4<P: Preset> {
    #[serde(with = "serde_utils::prefixed_hex_quantity")]
    pub timestamp: UnixSeconds,
    pub prev_randao: H256,
    pub suggested_fee_recipient: ExecutionAddress,
    pub withdrawals: ContiguousList<WithdrawalV1, P::MaxWithdrawalsPerPayload>,
    pub parent_beacon_block_root: H256,
    #[serde(with = "serde_utils::prefixed_hex_quantity")]
    pub slot_number: Slot,
    #[serde(with = "serde_utils::prefixed_hex_quantity")]
    pub target_gas_limit: Gas,
}

/// [`engine_getPayloadV1` response](https://github.com/ethereum/execution-apis/blob/b7c5d3420e00648f456744d121ffbd929862924d/src/engine/paris.md#response-2).
pub type EngineGetPayloadV1Response<P> = ExecutionPayloadV1<P>;

impl<P: Preset> From<EngineGetPayloadV1Response<P>> for WithBlobsAndMev<ExecutionPayload<P>, P> {
    fn from(response: EngineGetPayloadV1Response<P>) -> Self {
        Self::with_default(ExecutionPayload::Bellatrix(response.into()))
    }
}

/// [`engine_getPayloadV2` response] specialized for Capella.
///
/// [`execution_payload`] could also contain an [`ExecutionPayloadV1`],
/// but we never call `engine_getPayloadV2` with Bellatrix payload IDs.
///
/// [`engine_getPayloadV2` response]: https://github.com/ethereum/execution-apis/blob/b7c5d3420e00648f456744d121ffbd929862924d/src/engine/shanghai.md#response-2
/// [`execution_payload`]:            #structfield.execution_payload
#[derive(Clone, Deserialize)]
#[serde(bound = "", rename_all = "camelCase")]
pub struct EngineGetPayloadV2Response<P: Preset> {
    pub execution_payload: ExecutionPayloadV2<P>,
    #[serde(with = "serde_utils::prefixed_hex_quantity")]
    pub block_value: Wei,
}

impl<P: Preset> From<EngineGetPayloadV2Response<P>> for WithBlobsAndMev<ExecutionPayload<P>, P> {
    fn from(response: EngineGetPayloadV2Response<P>) -> Self {
        let EngineGetPayloadV2Response {
            execution_payload,
            block_value,
        } = response;

        let execution_payload = ExecutionPayload::Capella(execution_payload.into());

        Self::with_default(execution_payload).with_mev(block_value)
    }
}

/// [`engine_getPayloadV3` response] specialized for Deneb.
///
/// [`engine_getPayloadV3` response]: https://github.com/ethereum/execution-apis/blob/fe8e13c288c592ec154ce25c534e26cb7ce0530d/src/engine/cancun.md#response-2
/// [`execution_payload`]:            #structfield.execution_payload
#[derive(Clone, Deserialize)]
#[serde(bound = "", rename_all = "camelCase")]
pub struct EngineGetPayloadV3Response<P: Preset> {
    pub execution_payload: ExecutionPayloadV3<P>,
    #[serde(with = "serde_utils::prefixed_hex_quantity")]
    pub block_value: Wei,
    pub blobs_bundle: BlobsBundleV1<P>,
    pub should_override_builder: bool,
}

impl<P: Preset> From<EngineGetPayloadV3Response<P>> for WithBlobsAndMev<ExecutionPayload<P>, P> {
    fn from(response: EngineGetPayloadV3Response<P>) -> Self {
        let EngineGetPayloadV3Response {
            execution_payload,
            block_value,
            blobs_bundle,
            ..
        } = response;

        let execution_payload = ExecutionPayload::Deneb(execution_payload.into());

        let BlobsBundleV1 {
            commitments,
            proofs,
            blobs,
        } = blobs_bundle;

        Self::new(
            execution_payload,
            Some(commitments),
            Some(KzgProofs::Deneb(proofs)),
            Some(blobs),
            Some(block_value),
            None,
        )
    }
}

#[derive(Clone, Deserialize)]
#[serde(bound = "", rename_all = "camelCase")]
pub struct EngineGetPayloadV4Response<P: Preset> {
    pub execution_payload: ExecutionPayloadV3<P>,
    #[serde(with = "serde_utils::prefixed_hex_quantity")]
    pub block_value: Wei,
    pub blobs_bundle: BlobsBundleV1<P>,
    pub should_override_builder: bool,
    pub execution_requests: RawExecutionRequests<P>,
}

impl<P: Preset> TryFrom<EngineGetPayloadV4Response<P>> for WithBlobsAndMev<ExecutionPayload<P>, P> {
    type Error = ReadError;

    fn try_from(response: EngineGetPayloadV4Response<P>) -> Result<Self, Self::Error> {
        let EngineGetPayloadV4Response {
            execution_payload,
            block_value,
            blobs_bundle,
            execution_requests,
            ..
        } = response;

        let execution_payload = ExecutionPayload::Deneb(execution_payload.into());

        let BlobsBundleV1 {
            commitments,
            proofs,
            blobs,
        } = blobs_bundle;

        Ok(Self::new(
            execution_payload,
            Some(commitments),
            Some(KzgProofs::Deneb(proofs)),
            Some(blobs),
            Some(block_value),
            Some(ExecutionRequests::Electra(execution_requests.try_into()?)),
        ))
    }
}

#[derive(Clone, Deserialize)]
#[serde(bound = "", rename_all = "camelCase")]
pub struct EngineGetPayloadV5Response<P: Preset> {
    pub execution_payload: ExecutionPayloadV3<P>,
    #[serde(with = "serde_utils::prefixed_hex_quantity")]
    pub block_value: Wei,
    pub blobs_bundle: BlobsBundleV2<P>,
    pub should_override_builder: bool,
    pub execution_requests: RawExecutionRequests<P>,
}

impl<P: Preset> TryFrom<EngineGetPayloadV5Response<P>> for WithBlobsAndMev<ExecutionPayload<P>, P> {
    type Error = ReadError;

    fn try_from(response: EngineGetPayloadV5Response<P>) -> Result<Self, Self::Error> {
        let EngineGetPayloadV5Response {
            execution_payload,
            block_value,
            blobs_bundle,
            execution_requests,
            ..
        } = response;

        let execution_payload = ExecutionPayload::Deneb(execution_payload.into());

        let BlobsBundleV2 {
            commitments,
            proofs,
            blobs,
        } = blobs_bundle;

        Ok(Self::new(
            execution_payload,
            Some(commitments),
            Some(KzgProofs::Fulu(proofs)),
            Some(blobs),
            Some(block_value),
            Some(ExecutionRequests::Electra(execution_requests.try_into()?)),
        ))
    }
}

/// [`engine_getPayloadV6` response](https://github.com/ethereum/execution-apis/blob/main/src/engine/amsterdam.md#response-2)
#[derive(Clone, Deserialize)]
#[serde(bound = "", rename_all = "camelCase")]
pub struct EngineGetPayloadV6Response<P: Preset> {
    pub execution_payload: ExecutionPayloadV4<P>,
    #[serde(with = "serde_utils::prefixed_hex_quantity")]
    pub block_value: Wei,
    pub blobs_bundle: BlobsBundleV2<P>,
    pub should_override_builder: bool,
    pub execution_requests: RawExecutionRequests<P>,
}

impl<P: Preset> EngineGetPayloadV6Response<P> {
    /// The phase of `payload_id` decides which execution requests the payload can have.
    pub fn try_into_payload(
        self,
        payload_id: PayloadId,
    ) -> Result<WithBlobsAndMev<ExecutionPayload<P>, P>, ReadError> {
        let Self {
            execution_payload,
            block_value,
            blobs_bundle,
            execution_requests,
            ..
        } = self;

        let execution_requests = match payload_id {
            PayloadId::Izar(_) => ExecutionRequests::Izar(execution_requests.try_into()?),
            // Heze keeps the Gloas Engine API methods.
            _ => execution_requests.try_into()?,
        };

        let execution_payload = ExecutionPayload::Gloas(execution_payload.into());

        let BlobsBundleV2 {
            commitments,
            proofs,
            blobs,
        } = blobs_bundle;

        Ok(WithBlobsAndMev::new(
            execution_payload,
            Some(commitments),
            Some(KzgProofs::Fulu(proofs)),
            Some(blobs),
            Some(block_value),
            Some(execution_requests),
        ))
    }
}

#[derive(Clone, Serialize)]
#[serde(untagged, bound = "")]
pub enum PayloadAttributes<P: Preset> {
    Bellatrix(PayloadAttributesV1),
    Capella(PayloadAttributesV2<P>),
    Deneb(PayloadAttributesV3<P>),
    Electra(PayloadAttributesV3<P>),
    Fulu(PayloadAttributesV3<P>),
    Gloas(PayloadAttributesV4<P>),
    // The same as Gloas. Its own variant so that the payload it starts is a PQ one.
    Izar(PayloadAttributesV4<P>),
}

impl<P: Preset> PayloadAttributes<P> {
    #[must_use]
    pub const fn phase(&self) -> Phase {
        match self {
            Self::Bellatrix(_) => Phase::Bellatrix,
            Self::Capella(_) => Phase::Capella,
            Self::Deneb(_) => Phase::Deneb,
            Self::Electra(_) => Phase::Electra,
            Self::Fulu(_) => Phase::Fulu,
            Self::Gloas(_) => Phase::Gloas,
            Self::Izar(_) => Phase::Izar,
        }
    }
}

/// [`PayloadStatusV1`](https://github.com/ethereum/execution-apis/blob/b7c5d3420e00648f456744d121ffbd929862924d/src/engine/paris.md#payloadstatusv1)
#[derive(Clone, PartialEq, Eq, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(test, derive(Serialize))]
pub struct PayloadStatusV1 {
    pub status: PayloadValidationStatus,
    pub latest_valid_hash: Option<ExecutionBlockHash>,
    pub validation_error: Option<String>,
}

/// [`WithdrawalV1`](https://github.com/ethereum/execution-apis/blob/b7c5d3420e00648f456744d121ffbd929862924d/src/engine/shanghai.md#withdrawalv1)
#[derive(Copy, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WithdrawalV1 {
    #[serde(with = "serde_utils::prefixed_hex_quantity")]
    pub index: WithdrawalIndex,
    #[serde(with = "serde_utils::prefixed_hex_quantity")]
    pub validator_index: ValidatorIndex,
    pub address: ExecutionAddress,
    #[serde(with = "serde_utils::prefixed_hex_quantity")]
    pub amount: Gwei,
}

impl From<Withdrawal> for WithdrawalV1 {
    fn from(withdrawal: Withdrawal) -> Self {
        let Withdrawal {
            index,
            validator_index,
            address,
            amount,
        } = withdrawal;

        Self {
            index,
            validator_index,
            address,
            amount,
        }
    }
}

impl From<WithdrawalV1> for Withdrawal {
    fn from(withdrawal: WithdrawalV1) -> Self {
        let WithdrawalV1 {
            index,
            validator_index,
            address,
            amount,
        } = withdrawal;

        Self {
            index,
            validator_index,
            address,
            amount,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
#[cfg_attr(test, derive(Serialize))]
pub enum PayloadValidationStatus {
    Valid,
    Invalid,
    Syncing,
    Accepted,
    InvalidBlockHash,
}

impl PayloadValidationStatus {
    #[must_use]
    pub const fn is_valid(self) -> bool {
        matches!(self, Self::Valid)
    }

    #[must_use]
    pub const fn is_invalid(self) -> bool {
        matches!(self, Self::Invalid | Self::InvalidBlockHash)
    }

    #[must_use]
    pub const fn is_syncing(self) -> bool {
        matches!(self, Self::Syncing)
    }
}

/// [`engine_forkchoiceUpdated` response](https://github.com/ethereum/execution-apis/blob/b7c5d3420e00648f456744d121ffbd929862924d/src/engine/paris.md#response-1)
#[derive(Debug)]
pub struct ForkChoiceUpdatedResponse {
    pub payload_status: PayloadStatusV1,
    pub payload_id: Option<PayloadId>,
}

#[derive(Clone, Copy, Debug)]
pub enum PayloadId {
    Bellatrix(H64),
    Capella(H64),
    Deneb(H64),
    Electra(H64),
    Fulu(H64),
    Gloas(H64),
    // PQ uses the Gloas engine methods. Only the execution requests differ.
    // TODO(PQ): Use `engine_newPayloadV6` and `engine_forkchoiceUpdatedV5` once execution clients
    //           have them. They need the inclusion lists of EIP-7805.
    Izar(H64),
}

#[derive(Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct PayloadStatusWithBlockHash {
    pub block_hash: ExecutionBlockHash,
    pub payload_status: PayloadStatus,
}

// `PayloadStatusV1` is deserialized from data containing keys in `camelCase`,
// whereas `consensus-spec-tests` and `grandine-snapshot-tests` use `snake_case`.
#[derive(Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct PayloadStatus {
    status: PayloadValidationStatus,
    latest_valid_hash: Option<ExecutionBlockHash>,
    validation_error: Option<String>,
}

impl From<PayloadStatus> for PayloadStatusV1 {
    fn from(payload_status: PayloadStatus) -> Self {
        let PayloadStatus {
            status,
            latest_valid_hash,
            validation_error,
        } = payload_status;

        Self {
            status,
            latest_valid_hash,
            validation_error,
        }
    }
}

#[cfg_attr(test, derive(Debug, Eq, PartialEq))]
#[derive(Clone, Default)]
pub struct RawExecutionRequests<P: Preset> {
    deposits: DepositRequests,
    withdrawals: WithdrawalRequests<P>,
    consolidations: ConsolidationRequests<P>,
    builder_deposits: BuilderDepositRequests<P>,
    builder_exits: BuilderExitRequests<P>,
    // TODO(pq): PQ orbit registrations have another layout and cannot be carried yet.
    validator_pq_registrations: HezeValidatorPqRegistrationRequests<P>,
    builder_pq_registrations: HezeBuilderPqRegistrationRequests<P>,
    validator_preregistrations: ValidatorPreregistrationRequests<P>,
    builder_preregistrations: BuilderPreregistrationRequests<P>,
    voluntary_exits: VoluntaryExitRequests<P>,
}

impl<P: Preset> RawExecutionRequests<P> {
    /// Requests without the Heze and PQ request types.
    #[must_use]
    pub fn new(
        deposits: DepositRequests,
        withdrawals: WithdrawalRequests<P>,
        consolidations: ConsolidationRequests<P>,
        builder_deposits: BuilderDepositRequests<P>,
        builder_exits: BuilderExitRequests<P>,
    ) -> Self {
        Self {
            deposits,
            withdrawals,
            consolidations,
            builder_deposits,
            builder_exits,
            ..Self::default()
        }
    }

    fn has_heze_requests(&self) -> bool {
        !self.validator_pq_registrations.is_empty() || !self.builder_pq_registrations.is_empty()
    }

    fn has_pq_requests(&self) -> bool {
        !self.validator_preregistrations.is_empty()
            || !self.builder_preregistrations.is_empty()
            || !self.voluntary_exits.is_empty()
    }

    /// [`get_execution_requests_list`](https://github.com/ethereum/consensus-specs/blob/eda0e51e7f/specs/heze/beacon-chain.md#modified-get_execution_requests_list)
    /// with the type of each request apart from its data.
    pub fn to_list(&self) -> Result<Vec<(RequestType, Vec<u8>)>, WriteError> {
        let Self {
            deposits,
            withdrawals,
            consolidations,
            builder_deposits,
            builder_exits,
            validator_pq_registrations,
            builder_pq_registrations,
            validator_preregistrations,
            builder_preregistrations,
            voluntary_exits,
        } = self;

        let mut list = vec![];

        for (request_type, bytes) in [
            (RequestType::Deposits, deposits.to_ssz()),
            (RequestType::Withdrawals, withdrawals.to_ssz()),
            (RequestType::Consolidations, consolidations.to_ssz()),
            (RequestType::BuilderDeposits, builder_deposits.to_ssz()),
            (RequestType::BuilderExits, builder_exits.to_ssz()),
            (
                RequestType::ValidatorPqRegistrations,
                validator_pq_registrations.to_ssz(),
            ),
            (
                RequestType::BuilderPqRegistrations,
                builder_pq_registrations.to_ssz(),
            ),
            (
                RequestType::ValidatorPreregistrations,
                validator_preregistrations.to_ssz(),
            ),
            (
                RequestType::BuilderPreregistrations,
                builder_preregistrations.to_ssz(),
            ),
            (RequestType::VoluntaryExits, voluntary_exits.to_ssz()),
        ] {
            // Request types have fixed-size SSZ encodings.
            // An empty list is exactly an empty encoding.
            let bytes = bytes?;

            if !bytes.is_empty() {
                list.push((request_type, bytes));
            }
        }

        Ok(list)
    }

    /// The inverse of [`Self::to_list`].
    pub fn from_list<B: AsRef<[u8]>>(
        list: impl IntoIterator<Item = (RequestType, B)>,
    ) -> Result<Self> {
        let mut requests = Self::default();
        let mut prev_request_type = None;

        for (request_type, bytes) in list {
            let label = request_type.label();

            ensure!(
                prev_request_type < Some(request_type),
                "{label} requests must be unique and in ascending order",
            );

            ensure!(
                !bytes.as_ref().is_empty(),
                "empty {label} requests must be excluded",
            );

            prev_request_type = Some(request_type);

            match request_type {
                RequestType::Deposits => {
                    requests.deposits = SszReadDefault::from_ssz_default(bytes)?
                }
                RequestType::Withdrawals => {
                    requests.withdrawals = SszReadDefault::from_ssz_default(bytes)?
                }
                RequestType::Consolidations => {
                    requests.consolidations = SszReadDefault::from_ssz_default(bytes)?;
                }
                RequestType::BuilderDeposits => {
                    requests.builder_deposits = SszReadDefault::from_ssz_default(bytes)?;
                }
                RequestType::BuilderExits => {
                    requests.builder_exits = SszReadDefault::from_ssz_default(bytes)?
                }
                RequestType::ValidatorPqRegistrations => {
                    requests.validator_pq_registrations = SszReadDefault::from_ssz_default(bytes)?;
                }
                RequestType::BuilderPqRegistrations => {
                    requests.builder_pq_registrations = SszReadDefault::from_ssz_default(bytes)?;
                }
                RequestType::ValidatorPreregistrations => {
                    requests.validator_preregistrations = SszReadDefault::from_ssz_default(bytes)?;
                }
                RequestType::BuilderPreregistrations => {
                    requests.builder_preregistrations = SszReadDefault::from_ssz_default(bytes)?;
                }
                RequestType::VoluntaryExits => {
                    requests.voluntary_exits = SszReadDefault::from_ssz_default(bytes)?;
                }
            }
        }

        Ok(requests)
    }
}

impl<P: Preset> Serialize for RawExecutionRequests<P> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        let mut seq = serializer.serialize_seq(None)?;

        for (request_type, bytes) in self.to_list().map_err(S::Error::custom)? {
            seq.serialize_element(&format_args!(
                "{}{}",
                request_type.request_type(),
                const_hex::encode(bytes).as_str(),
            ))?;
        }

        seq.end()
    }
}

impl<'de, P: Preset> Deserialize<'de> for RawExecutionRequests<P> {
    #[expect(clippy::too_many_lines)]
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct RawExecutionRequestsVisitor<P: Preset> {
            _phantom_data: PhantomData<P>,
        }

        fn decode_requests<B, E, L>(
            bytes: B,
            request_type: RequestType,
            prev_request_type: &mut Option<RequestType>,
        ) -> Result<L, E>
        where
            E: serde::de::Error,
            B: AsRef<[u8]>,
            L: SszReadDefault,
        {
            if let Some(prev_request_type) = prev_request_type
                && *prev_request_type >= request_type
            {
                return Err(serde::de::Error::invalid_value(
                    serde::de::Unexpected::Bytes(bytes.as_ref()),
                    &format!(
                        "{} requests to be unique and in ascending order",
                        request_type.label(),
                    )
                    .as_str(),
                ));
            }

            *prev_request_type = Some(request_type);

            let bytes = hex::decode(bytes).map_err(serde::de::Error::custom)?;

            if bytes.is_empty() {
                return Err(serde::de::Error::invalid_value(
                    serde::de::Unexpected::Bytes(&bytes),
                    &format!(
                        "empty {} requests to be excluded from the response",
                        request_type.label(),
                    )
                    .as_str(),
                ));
            }

            L::from_ssz_default(bytes).map_err(serde::de::Error::custom)
        }

        impl<'de, P: Preset> Visitor<'de> for RawExecutionRequestsVisitor<P> {
            type Value = RawExecutionRequests<P>;

            fn expecting(&self, formatter: &mut Formatter) -> FmtResult {
                formatter.write_str("a sequence of execution requests")
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::SeqAccess<'de>,
            {
                let mut prev_request_type = None;
                let mut deposits = ProgressiveList::default();
                let mut withdrawals = ProgressiveList::default();
                let mut consolidations = ProgressiveList::default();
                let mut builder_deposits = ProgressiveList::default();
                let mut builder_exits = ProgressiveList::default();
                let mut validator_pq_registrations = ProgressiveList::default();
                let mut builder_pq_registrations = ProgressiveList::default();
                let mut validator_preregistrations = ProgressiveList::default();
                let mut builder_preregistrations = ProgressiveList::default();
                let mut voluntary_exits = ProgressiveList::default();

                while let Some(next_element) = seq.next_element::<String>()? {
                    if let Some(digits) =
                        next_element.strip_prefix(RequestType::Deposits.request_type())
                    {
                        deposits =
                            decode_requests(digits, RequestType::Deposits, &mut prev_request_type)?;

                        continue;
                    }

                    if let Some(digits) =
                        next_element.strip_prefix(RequestType::Withdrawals.request_type())
                    {
                        withdrawals = decode_requests(
                            digits,
                            RequestType::Withdrawals,
                            &mut prev_request_type,
                        )?;

                        continue;
                    }

                    if let Some(digits) =
                        next_element.strip_prefix(RequestType::Consolidations.request_type())
                    {
                        consolidations = decode_requests(
                            digits,
                            RequestType::Consolidations,
                            &mut prev_request_type,
                        )?;

                        continue;
                    }

                    if let Some(digits) =
                        next_element.strip_prefix(RequestType::BuilderDeposits.request_type())
                    {
                        builder_deposits = decode_requests(
                            digits,
                            RequestType::BuilderDeposits,
                            &mut prev_request_type,
                        )?;

                        continue;
                    }

                    if let Some(digits) =
                        next_element.strip_prefix(RequestType::BuilderExits.request_type())
                    {
                        builder_exits = decode_requests(
                            digits,
                            RequestType::BuilderExits,
                            &mut prev_request_type,
                        )?;

                        continue;
                    }

                    if let Some(digits) = next_element
                        .strip_prefix(RequestType::ValidatorPqRegistrations.request_type())
                    {
                        validator_pq_registrations = decode_requests(
                            digits,
                            RequestType::ValidatorPqRegistrations,
                            &mut prev_request_type,
                        )?;

                        continue;
                    }

                    if let Some(digits) = next_element
                        .strip_prefix(RequestType::BuilderPqRegistrations.request_type())
                    {
                        builder_pq_registrations = decode_requests(
                            digits,
                            RequestType::BuilderPqRegistrations,
                            &mut prev_request_type,
                        )?;

                        continue;
                    }

                    if let Some(digits) = next_element
                        .strip_prefix(RequestType::ValidatorPreregistrations.request_type())
                    {
                        validator_preregistrations = decode_requests(
                            digits,
                            RequestType::ValidatorPreregistrations,
                            &mut prev_request_type,
                        )?;

                        continue;
                    }

                    if let Some(digits) = next_element
                        .strip_prefix(RequestType::BuilderPreregistrations.request_type())
                    {
                        builder_preregistrations = decode_requests(
                            digits,
                            RequestType::BuilderPreregistrations,
                            &mut prev_request_type,
                        )?;

                        continue;
                    }

                    if let Some(digits) =
                        next_element.strip_prefix(RequestType::VoluntaryExits.request_type())
                    {
                        voluntary_exits = decode_requests(
                            digits,
                            RequestType::VoluntaryExits,
                            &mut prev_request_type,
                        )?;

                        continue;
                    }

                    return Err(serde::de::Error::unknown_variant(
                        &next_element,
                        SUPPORTED_REQUEST_TYPES,
                    ));
                }

                Ok(RawExecutionRequests {
                    deposits,
                    withdrawals,
                    consolidations,
                    builder_deposits,
                    builder_exits,
                    validator_pq_registrations,
                    builder_pq_registrations,
                    validator_preregistrations,
                    builder_preregistrations,
                    voluntary_exits,
                })
            }
        }

        let visitor = RawExecutionRequestsVisitor {
            _phantom_data: PhantomData,
        };

        deserializer.deserialize_seq(visitor)
    }
}

impl<P: Preset> From<ElectraExecutionRequests<P>> for RawExecutionRequests<P> {
    fn from(execution_requests: ElectraExecutionRequests<P>) -> Self {
        let ElectraExecutionRequests {
            deposits,
            withdrawals,
            consolidations,
        } = execution_requests;

        Self {
            deposits: deposits.into(),
            withdrawals: withdrawals.into(),
            consolidations: consolidations.into(),
            ..Self::default()
        }
    }
}

// Deposit requests have a limit in Electra, but not since Gloas.
impl<P: Preset> TryFrom<RawExecutionRequests<P>> for ElectraExecutionRequests<P> {
    type Error = ReadError;

    fn try_from(raw_execution_requests: RawExecutionRequests<P>) -> Result<Self, Self::Error> {
        let RawExecutionRequests {
            deposits,
            withdrawals,
            consolidations,
            ..
        } = raw_execution_requests;

        Ok(Self {
            deposits: deposits.try_into()?,
            withdrawals: withdrawals.try_into()?,
            consolidations: consolidations.try_into()?,
        })
    }
}

impl<P: Preset> From<GloasExecutionRequests<P>> for RawExecutionRequests<P> {
    fn from(execution_requests: GloasExecutionRequests<P>) -> Self {
        let GloasExecutionRequests {
            deposits,
            withdrawals,
            consolidations,
            builder_deposits,
            builder_exits,
        } = execution_requests;

        Self::new(
            deposits,
            withdrawals,
            consolidations,
            builder_deposits,
            builder_exits,
        )
    }
}

impl<P: Preset> From<HezeExecutionRequests<P>> for RawExecutionRequests<P> {
    fn from(execution_requests: HezeExecutionRequests<P>) -> Self {
        let HezeExecutionRequests {
            deposits,
            withdrawals,
            consolidations,
            builder_deposits,
            builder_exits,
            validator_pq_registrations,
            builder_pq_registrations,
        } = execution_requests;

        Self {
            deposits,
            withdrawals,
            consolidations,
            builder_deposits,
            builder_exits,
            validator_pq_registrations,
            builder_pq_registrations,
            ..Self::default()
        }
    }
}

impl<P: Preset> TryFrom<IzarExecutionRequests<P>> for RawExecutionRequests<P> {
    type Error = ReadError;

    fn try_from(execution_requests: IzarExecutionRequests<P>) -> Result<Self, Self::Error> {
        let IzarExecutionRequests {
            deposits,
            withdrawals,
            consolidations,
            builder_deposits,
            builder_exits,
            validator_pq_registrations,
            builder_pq_registrations,
            validator_preregistrations,
            builder_preregistrations,
            voluntary_exits,
        } = execution_requests;

        // TODO(pq): carry them once the EL sends them. Dropping them would change the requests hash.
        if !validator_pq_registrations.is_empty() || !builder_pq_registrations.is_empty() {
            return Err(ReadError::Custom {
                message: "PQ registration requests cannot be sent to the execution layer yet",
            });
        }

        Ok(Self {
            deposits,
            withdrawals,
            consolidations,
            builder_deposits,
            builder_exits,
            validator_preregistrations,
            builder_preregistrations,
            voluntary_exits,
            ..Self::default()
        })
    }
}

impl<P: Preset> TryFrom<RawExecutionRequests<P>> for IzarExecutionRequests<P> {
    type Error = ReadError;

    fn try_from(raw_execution_requests: RawExecutionRequests<P>) -> Result<Self, Self::Error> {
        // Dropping them would change the requests hash.
        if raw_execution_requests.has_heze_requests() {
            return Err(ReadError::Custom {
                message: "PQ payloads cannot have Heze PQ registration requests",
            });
        }

        let RawExecutionRequests {
            deposits,
            withdrawals,
            consolidations,
            builder_deposits,
            builder_exits,
            validator_preregistrations,
            builder_preregistrations,
            voluntary_exits,
            ..
        } = raw_execution_requests;

        Ok(Self {
            deposits,
            withdrawals,
            consolidations,
            builder_deposits,
            builder_exits,
            validator_pq_registrations: ProgressiveList::default(),
            builder_pq_registrations: ProgressiveList::default(),
            validator_preregistrations,
            builder_preregistrations,
            voluntary_exits,
        })
    }
}

impl<P: Preset> TryFrom<RawExecutionRequests<P>> for HezeExecutionRequests<P> {
    type Error = ReadError;

    fn try_from(raw_execution_requests: RawExecutionRequests<P>) -> Result<Self, Self::Error> {
        // Dropping them would change the requests hash.
        if raw_execution_requests.has_pq_requests() {
            return Err(ReadError::Custom {
                message: "Heze payloads cannot have PQ orbit execution requests",
            });
        }

        let RawExecutionRequests {
            deposits,
            withdrawals,
            consolidations,
            builder_deposits,
            builder_exits,
            validator_pq_registrations,
            builder_pq_registrations,
            ..
        } = raw_execution_requests;

        Ok(Self {
            deposits,
            withdrawals,
            consolidations,
            builder_deposits,
            builder_exits,
            validator_pq_registrations,
            builder_pq_registrations,
        })
    }
}

impl<P: Preset> TryFrom<RawExecutionRequests<P>> for GloasExecutionRequests<P> {
    type Error = ReadError;

    fn try_from(raw_execution_requests: RawExecutionRequests<P>) -> Result<Self, Self::Error> {
        // Dropping them would change the requests hash.
        if raw_execution_requests.has_heze_requests() || raw_execution_requests.has_pq_requests() {
            return Err(ReadError::Custom {
                message: "Gloas payloads cannot have PQ execution requests",
            });
        }

        let RawExecutionRequests {
            deposits,
            withdrawals,
            consolidations,
            builder_deposits,
            builder_exits,
            ..
        } = raw_execution_requests;

        Ok(Self {
            deposits,
            withdrawals,
            consolidations,
            builder_deposits,
            builder_exits,
        })
    }
}

// Heze keeps the Gloas Engine API methods, so the phase of the requests is not known here.
// Requests with PQ registrations can only be Heze. Consumers convert the rest to their phase.
impl<P: Preset> TryFrom<RawExecutionRequests<P>> for ExecutionRequests<P> {
    type Error = ReadError;

    fn try_from(raw_execution_requests: RawExecutionRequests<P>) -> Result<Self, Self::Error> {
        if raw_execution_requests.has_heze_requests() {
            raw_execution_requests.try_into().map(Self::Heze)
        } else {
            raw_execution_requests.try_into().map(Self::Gloas)
        }
    }
}

impl<P: Preset> TryFrom<ExecutionRequests<P>> for RawExecutionRequests<P> {
    type Error = ReadError;

    fn try_from(execution_requests: ExecutionRequests<P>) -> Result<Self, Self::Error> {
        match execution_requests {
            ExecutionRequests::Electra(requests) => Ok(requests.into()),
            ExecutionRequests::Gloas(requests) => Ok(requests.into()),
            ExecutionRequests::Heze(requests) => Ok(requests.into()),
            ExecutionRequests::Izar(requests) => requests.try_into(),
        }
    }
}

#[derive(Clone, Deserialize)]
#[serde(bound = "")]
pub struct BlobAndProofV1<P: Preset> {
    pub blob: Blob<P>,
    pub proof: KzgProof,
}

#[derive(Clone, Deserialize)]
#[serde(bound = "", rename_all = "camelCase")]
pub struct BlobAndProofV2<P: Preset> {
    pub blob: Blob<P>,
    pub proofs: ContiguousVector<KzgProof, P::CellsPerExtBlob>,
}

pub enum EngineGetBlobsParams<P: Preset> {
    V1(EngineGetBlobsV1Params<P>),
    V2(EngineGetBlobsV2Params<P>),
}

pub struct EngineGetBlobsV1Params<P: Preset> {
    pub block: Arc<SignedBeaconBlock<P>>,
    pub blob_identifiers: Vec<BlobIdentifier>,
    pub peer_id: Option<PeerId>,
}

impl<P: Preset> From<EngineGetBlobsV1Params<P>> for EngineGetBlobsParams<P> {
    fn from(value: EngineGetBlobsV1Params<P>) -> Self {
        Self::V1(value)
    }
}

pub struct EngineGetBlobsV2Params<P: Preset> {
    pub block_or_sidecar: BlockOrDataColumnSidecar<P>,
    pub data_column_identifiers: Vec<DataColumnIdentifier>,
}

impl<P: Preset> From<EngineGetBlobsV2Params<P>> for EngineGetBlobsParams<P> {
    fn from(value: EngineGetBlobsV2Params<P>) -> Self {
        Self::V2(value)
    }
}

#[cfg(test)]
mod tests {
    use anyhow::Result;
    use hex_literal::hex;
    use serde_json::{Value, json};
    use typenum::Unsigned as _;
    use types::{
        electra::containers::{ConsolidationRequest, DepositRequest, WithdrawalRequest},
        gloas::containers::{BuilderDepositRequest, BuilderExitRequest},
        heze::containers::{BuilderPqRegistrationRequest, ValidatorPqRegistrationRequest},
        izar::containers::{
            BuilderPqRegistrationRequest as IzarBuilderPqRegistrationRequest,
            BuilderPreregistrationRequest, ValidatorPreregistrationRequest, VoluntaryExitRequest,
        },
        phase0::primitives::H160,
        preset::Mainnet,
    };

    use super::*;

    #[test]
    fn test_bellatrix_execution_payload_conversion_and_serialization() -> Result<()> {
        let payload_v1 = ExecutionPayloadV1::from(sample_bellatrix_payload().value);
        let actual_json = serde_json::to_value(&payload_v1)?;
        let expected_json = sample_bellatrix_payload_json();

        assert_eq!(actual_json, expected_json);

        Ok(())
    }

    #[test]
    fn test_capella_execution_payload_conversion_and_serialization() -> Result<()> {
        let payload_v2 = ExecutionPayloadV2::from(sample_capella_payload().value);
        let actual_json = serde_json::to_value(&payload_v2)?;
        let expected_json = sample_capella_payload_json();

        assert_eq!(actual_json, expected_json);

        Ok(())
    }

    #[test]
    fn test_engine_get_payload_v1_response_deserialization_and_conversion() -> Result<()> {
        let json = sample_bellatrix_payload_json();
        let response = serde_json::from_value::<EngineGetPayloadV1Response<Mainnet>>(json)?;
        let actual_payload = WithBlobsAndMev::from(response);
        let expected_payload = sample_bellatrix_payload().map(Into::into);

        assert_eq!(actual_payload, expected_payload);

        Ok(())
    }

    #[test]
    fn test_engine_get_payload_v1_response_with_extra_fields_deserialization_and_conversion()
    -> Result<()> {
        let json = sample_bellatrix_payload_with_extra_fields_json();
        let response = serde_json::from_value::<EngineGetPayloadV1Response<Mainnet>>(json)?;
        let actual_payload = WithBlobsAndMev::from(response);
        let expected_payload = sample_bellatrix_payload().map(Into::into);

        assert_eq!(actual_payload, expected_payload);

        Ok(())
    }

    #[test]
    fn test_engine_get_payload_v2_response_deserialization_and_conversion() -> Result<()> {
        let json = sample_capella_response_json();
        let response = serde_json::from_value::<EngineGetPayloadV2Response<Mainnet>>(json)?;
        let actual_payload = WithBlobsAndMev::from(response);
        let expected_payload = sample_capella_payload().map(Into::into);

        assert_eq!(actual_payload, expected_payload);

        Ok(())
    }

    #[test]
    fn test_engine_get_payload_v3_response_deserialization_and_conversion() -> Result<()> {
        let json = sample_deneb_response_json();
        let response = serde_json::from_value::<EngineGetPayloadV3Response<Mainnet>>(json)?;
        let actual_payload = WithBlobsAndMev::from(response);
        let expected_payload = sample_deneb_payload().map(Into::into);

        assert_eq!(actual_payload, expected_payload);

        Ok(())
    }

    #[test]
    fn test_default_raw_execution_requests_roundtrip() -> Result<()> {
        let serialized = serde_json::to_value(RawExecutionRequests::<Mainnet>::default())?;
        assert_eq!(serialized, json!([]));

        assert_eq!(
            serde_json::from_value::<RawExecutionRequests::<Mainnet>>(json!([]))?,
            RawExecutionRequests::<Mainnet>::default(),
        );

        Ok(())
    }

    #[test]
    fn test_non_default_raw_execution_requests_roundtrip() -> Result<()> {
        let execution_requests = ElectraExecutionRequests::<Mainnet> {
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
            withdrawals: ContiguousList::try_from(vec![
                WithdrawalRequest {
                    source_address: ExecutionAddress::repeat_byte(2),
                    validator_pubkey: hex!("aaf9fe7570a6650d030bb2227d699c744303d08a887cd2e1592e30906cd8cedf9646c1a1afd902235bb36620180eb688").into(),
                    amount: 4_000_000_000_000,
                },
            ])?,
            consolidations: ContiguousList::try_from(vec![
                ConsolidationRequest {
                    source_pubkey: hex!("aaf9fe7570a6650d030bb2227d699c744303d08a887cd2e1592e30906cd8cedf9646c1a1afd902235bb36620180eb688").into(),
                    source_address: ExecutionAddress::repeat_byte(3),
                    target_pubkey: hex!("abc9fe7570a6650d030bb2227d699c744303d08a887cd2e1592e30906cd8cedf9646c1a1afd902235bb36620180eb688").into(),
                },
            ])?,
        };

        let raw_execution_requests = RawExecutionRequests::from(execution_requests);
        let serialized = serde_json::to_value(raw_execution_requests.clone())?;

        let expected_serialized = json!([
            "0x0092f9fe7570a6650d030bb2227d699c744303d08a887cd2e1592e30906cd8cedf9646c1a1afd902235bb36620180eb68802000000000000000000000065d08a056c17ae13370565b04cf77d2afa1cb9fa0010a5d4e8000000a13741d65b47825c147201cfce3360438d4011fe81b455e86226c95a2669bfde14712ba36d1c2f44371a98bf28ff38370ce7d28c65872bf65ff88d6014468676029e298903c89c51c27ab5f07e178b8b14d3ca191e2ce3b24703629e3994e05b000000000000000090a58546229c585cef35f3afab904411530303d95c371e246a2e9a1ef6beb5db7a98c2fd79a388709a30ec782576a5d602000000000000000000000065d08a056c17ae13370565b04cf77d2afa1cb9fa0010a5d4e8000000b23e205d2fcfc3e9d3ae58c0f78b55b19f97f59eaf43d85113a1960ee2c38f6b4ef705302e46e0593fc41ba5632b047a14d76dc82bb2619d7c73e0d89da2eda2ea11fff9036c2d08f9d457c07f23b1411ecd13ff0e9c00eeb85d851bae2494e00100000000000000",
            "0x010202020202020202020202020202020202020202aaf9fe7570a6650d030bb2227d699c744303d08a887cd2e1592e30906cd8cedf9646c1a1afd902235bb36620180eb68800409452a3030000",
            "0x020303030303030303030303030303030303030303aaf9fe7570a6650d030bb2227d699c744303d08a887cd2e1592e30906cd8cedf9646c1a1afd902235bb36620180eb688abc9fe7570a6650d030bb2227d699c744303d08a887cd2e1592e30906cd8cedf9646c1a1afd902235bb36620180eb688",
        ]);

        assert_eq!(serialized, expected_serialized);
        assert_eq!(
            serde_json::from_value::<RawExecutionRequests::<Mainnet>>(expected_serialized)?,
            raw_execution_requests,
        );

        Ok(())
    }

    #[test]
    fn execution_requests_round_trip_in_order_of_type() -> Result<()> {
        let raw_execution_requests = RawExecutionRequests::<Mainnet> {
            deposits: [DepositRequest::default()].try_into()?,
            withdrawals: [WithdrawalRequest::default()].try_into()?,
            consolidations: [ConsolidationRequest::default()].try_into()?,
            builder_deposits: [BuilderDepositRequest::default()].try_into()?,
            builder_exits: [BuilderExitRequest::default()].try_into()?,
            validator_pq_registrations: [ValidatorPqRegistrationRequest::default()].try_into()?,
            builder_pq_registrations: [BuilderPqRegistrationRequest::default()].try_into()?,
            validator_preregistrations: [ValidatorPreregistrationRequest::default()].try_into()?,
            builder_preregistrations: [BuilderPreregistrationRequest::default()].try_into()?,
            voluntary_exits: [VoluntaryExitRequest::default()].try_into()?,
        };

        let list = raw_execution_requests.to_list()?;

        assert_eq!(
            RawExecutionRequests::from_list(list.clone())?,
            raw_execution_requests,
        );

        RawExecutionRequests::<Mainnet>::from_list(list.into_iter().rev())
            .expect_err("requests must be in ascending order of type");

        let serialized = serde_json::to_value(raw_execution_requests.clone())?;

        let prefixes = serialized
            .as_array()
            .expect("execution requests are a list")
            .iter()
            .filter_map(|request| request.as_str()?.get(..4))
            .collect::<Vec<_>>();

        assert_eq!(prefixes, SUPPORTED_REQUEST_TYPES);

        assert_eq!(
            serde_json::from_value::<RawExecutionRequests<Mainnet>>(serialized)?,
            raw_execution_requests,
        );

        Ok(())
    }

    #[test]
    fn pq_registration_requests_are_not_sent_to_the_execution_layer() -> Result<()> {
        let execution_requests = IzarExecutionRequests::<Mainnet> {
            builder_pq_registrations: [IzarBuilderPqRegistrationRequest::default()].try_into()?,
            ..IzarExecutionRequests::default()
        };

        RawExecutionRequests::try_from(execution_requests)
            .expect_err("dropping the registration would change the requests hash");

        Ok(())
    }

    #[test]
    fn gloas_execution_requests_reject_pq_requests() {
        let raw_execution_requests =
            RawExecutionRequests::try_from(IzarExecutionRequests::<Mainnet> {
                voluntary_exits: [VoluntaryExitRequest::default()]
                    .try_into()
                    .expect("one request fits in the list"),
                ..IzarExecutionRequests::default()
            })
            .expect("exits are sent to the execution layer");

        GloasExecutionRequests::try_from(raw_execution_requests)
            .expect_err("dropping the exit would change the requests hash");
    }

    #[test]
    fn pq_payload_keeps_pq_requests() -> Result<()> {
        let voluntary_exits = [VoluntaryExitRequest::default()].try_into()?;

        let response = EngineGetPayloadV6Response::<Mainnet> {
            execution_payload: GloasExecutionPayload::default().try_into()?,
            block_value: Wei::ZERO,
            blobs_bundle: BlobsBundleV2 {
                commitments: ContiguousList::default(),
                proofs: ContiguousList::default(),
                blobs: ContiguousList::default(),
            },
            should_override_builder: false,
            execution_requests: IzarExecutionRequests {
                voluntary_exits,
                ..IzarExecutionRequests::default()
            }
            .try_into()?,
        };

        let Some(ExecutionRequests::Izar(execution_requests)) = response
            .try_into_payload(PayloadId::Izar(H64::zero()))?
            .execution_requests
        else {
            panic!("the payload should have PQ execution requests");
        };

        assert_eq!(execution_requests.voluntary_exits.len(), 1);

        Ok(())
    }

    #[test]
    fn test_invalid_prefix_raw_execution_requests_deserialization() {
        let payload = json!([
            "0xff92f9fe7570a6650d030bb2227d699c744303d08a887cd2e1592e30906cd8cedf9646c1a1afd902235bb36620180eb68802000000000000000000000065d08a056c17ae13370565b04cf77d2afa1cb9fa0010a5d4e8000000a13741d65b47825c147201cfce3360438d4011fe81b455e86226c95a2669bfde14712ba36d1c2f44371a98bf28ff38370ce7d28c65872bf65ff88d6014468676029e298903c89c51c27ab5f07e178b8b14d3ca191e2ce3b24703629e3994e05b000000000000000090a58546229c585cef35f3afab904411530303d95c371e246a2e9a1ef6beb5db7a98c2fd79a388709a30ec782576a5d602000000000000000000000065d08a056c17ae13370565b04cf77d2afa1cb9fa0010a5d4e8000000b23e205d2fcfc3e9d3ae58c0f78b55b19f97f59eaf43d85113a1960ee2c38f6b4ef705302e46e0593fc41ba5632b047a14d76dc82bb2619d7c73e0d89da2eda2ea11fff9036c2d08f9d457c07f23b1411ecd13ff0e9c00eeb85d851bae2494e00100000000000000",
        ]);

        let error = serde_json::from_value::<RawExecutionRequests<Mainnet>>(payload)
            .expect_err("execution requests object with invalid prefix should be rejected");

        assert!(error.to_string().starts_with("unknown variant"));
    }

    #[test]
    fn test_payload_status_v1_round_trip() -> Result<()> {
        let json = json!({
            "status": "VALID",
            "latestValidHash": null,
            "validationError": null,
        });

        let payload_status = PayloadStatusV1 {
            status: PayloadValidationStatus::Valid,
            latest_valid_hash: None,
            validation_error: None,
        };

        assert_eq!(
            serde_json::from_value::<PayloadStatusV1>(json.clone())?,
            payload_status,
        );
        assert_eq!(serde_json::to_value(payload_status)?, json);

        Ok(())
    }

    // JSON response from `geth` with an Eth1 block from the Kiln testnet.
    // Also available at <https://explorer.kiln.themerge.dev/block/55000>.
    // ```json
    // {
    //     "baseFeePerGas": "0xbc431d",
    //     "difficulty": "0x5f93d0df",
    //     "extraData": "0xd883010a11846765746888676f312e31372e38856c696e7578",
    //     "gasLimit": "0x7a1200",
    //     "gasUsed": "0x0",
    //     "hash": "0x3367b402ece0f97395af9f78310c2b658c2acb2f2ad8ca2ff4fd378f8f09259d",
    //     "logsBloom": "\
    //         0x000000000000000000000000000000000000000000000000000000000000000000000000000000000000\
    //         00000000000000000000000000000000000000000000000000000000000000000000000000000000000000\
    //         00000000000000000000000000000000000000000000000000000000000000000000000000000000000000\
    //         00000000000000000000000000000000000000000000000000000000000000000000000000000000000000\
    //         0000000000000000000000000000000000000000000000000000000000000000000000000000000000000\
    //         0000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    //     "miner": "0x1cffe205e97976bb9d1ec006f5222360a89353e0",
    //     "mixHash": "0xd6b7cf258223c6b48b4e150ff853126a31e6684831f04e4eabed913677a31613",
    //     "nonce": "0x9e7860c5a4baa2b3",
    //     "number": "0xd6d8",
    //     "parentHash": "0x7a86795133291dabeee4280cd038d41734e351be69248d8d6b9be749ae080c71",
    //     "receiptsRoot": "0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421",
    //     "sha3Uncles": "0x1dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d49347",
    //     "size": "0x21f",
    //     "stateRoot": "0x3247d18f18382e0d4faefe63aad39062ec833738add1faeb0c4ae8e2c2b0843e",
    //     "timestamp": "0x6230ab63",
    //     "totalDifficulty": "0x11ffd0b47178",
    //     "transactions": [],
    //     "transactionsRoot": "0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421",
    //     "uncles": []
    // }
    // ```
    fn sample_bellatrix_payload_json() -> Value {
        json!({
            "parentHash": "0x7a86795133291dabeee4280cd038d41734e351be69248d8d6b9be749ae080c71",
            "feeRecipient": "0x1cffe205e97976bb9d1ec006f5222360a89353e0",
            "stateRoot": "0x3247d18f18382e0d4faefe63aad39062ec833738add1faeb0c4ae8e2c2b0843e",
            "receiptsRoot": "0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421",
            "logsBloom": "\
                0x000000000000000000000000000000000000000000000000000000000000000000000000000000000000\
                00000000000000000000000000000000000000000000000000000000000000000000000000000000000000\
                00000000000000000000000000000000000000000000000000000000000000000000000000000000000000\
                00000000000000000000000000000000000000000000000000000000000000000000000000000000000000\
                0000000000000000000000000000000000000000000000000000000000000000000000000000000000000\
                0000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
            "prevRandao": "0x0000000000000000000000000000000000000000000000000000000000000000",
            "blockNumber": "0xd6d8",
            "gasLimit": "0x7a1200",
            "gasUsed": "0x0",
            "timestamp": "0x6230ab63",
            "extraData": "0x",
            "baseFeePerGas": "0xbc431d",
            "blockHash": "0x3367b402ece0f97395af9f78310c2b658c2acb2f2ad8ca2ff4fd378f8f09259d",
            "transactions": [],
        })
    }

    // Some execution clients respond to `engine_newPayloadV1` with objects that
    // contain fields from later versions. We ran into this while testing in Zhejiang.
    fn sample_bellatrix_payload_with_extra_fields_json() -> Value {
        let mut json = sample_bellatrix_payload_json();

        json["withdrawals"] = Value::Null;

        json
    }

    fn sample_capella_payload_json() -> Value {
        let mut json = sample_bellatrix_payload_json();

        json["withdrawals"] = json!([
            {
                "index": "0x18553",
                "validatorIndex": "0x7c2d9",
                "address": "0xf97e180c050e5ab072211ad2c213eb5aee4df134",
                "amount": "0x58624",
            },
            {
                "index": "0x18554",
                "validatorIndex": "0x7c2da",
                "address": "0xf97e180c050e5ab072211ad2c213eb5aee4df134",
                "amount": "0x4aa63",
            },
        ]);

        json
    }

    fn sample_deneb_payload_json() -> Value {
        let mut json = sample_capella_payload_json();

        json["blobGasUsed"] = json!("0x20000");
        json["excessBlobGas"] = json!("0x5380000");

        json
    }

    fn sample_capella_response_json() -> Value {
        json!({
            "executionPayload": sample_capella_payload_json(),
            "blockValue": "0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        })
    }

    fn sample_deneb_response_json() -> Value {
        json!({
            "executionPayload": sample_deneb_payload_json(),
            "blockValue": "0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            "blobsBundle": json!({
                "commitments": [
                    "0xa0902ddda342e7a8026216c2bd322576bab9272a5b9e7234d2c41dbf61904ffe42845019ea4c80fb040252029fa44038"
                ],
                "proofs": [
                    "0xa9f7f1a31c8526ccc04e6a4658520923fc7415606e3581c8aa4fb07f5b1367f2d24d2014dc04570614dcb88ea7fdd409"
                ],
                "blobs": []
            }),
            "shouldOverrideBuilder": false,
        })
    }

    fn sample_bellatrix_payload() -> WithBlobsAndMev<BellatrixExecutionPayload<Mainnet>, Mainnet> {
        let payload = BellatrixExecutionPayload {
            parent_hash: H256(hex!(
                "7a86795133291dabeee4280cd038d41734e351be69248d8d6b9be749ae080c71"
            )),
            fee_recipient: H160(hex!("1CffE205e97976bb9D1Ec006f5222360a89353E0")),
            state_root: H256(hex!(
                "3247d18f18382e0d4faefe63aad39062ec833738add1faeb0c4ae8e2c2b0843e"
            )),
            receipts_root: H256(hex!(
                "56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421"
            )),
            logs_bloom: ByteVector::default(),
            prev_randao: H256::default(),
            block_number: 55000,
            gas_limit: 8_000_000,
            gas_used: 0,
            timestamp: 1_647_356_771,
            extra_data: Arc::default(),
            base_fee_per_gas: Wei::from_u64(12_337_949),
            block_hash: H256(hex!(
                "3367b402ece0f97395af9f78310c2b658c2acb2f2ad8ca2ff4fd378f8f09259d"
            )),
            transactions: Arc::default(),
        };

        WithBlobsAndMev::with_default(payload)
    }

    fn sample_capella_payload() -> WithBlobsAndMev<CapellaExecutionPayload<Mainnet>, Mainnet> {
        let payload = CapellaExecutionPayload {
            parent_hash: H256(hex!(
                "7a86795133291dabeee4280cd038d41734e351be69248d8d6b9be749ae080c71"
            )),
            fee_recipient: H160(hex!("1CffE205e97976bb9D1Ec006f5222360a89353E0")),
            state_root: H256(hex!(
                "3247d18f18382e0d4faefe63aad39062ec833738add1faeb0c4ae8e2c2b0843e"
            )),
            receipts_root: H256(hex!(
                "56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421"
            )),
            logs_bloom: ByteVector::default(),
            prev_randao: H256::default(),
            block_number: 55000,
            gas_limit: 8_000_000,
            gas_used: 0,
            timestamp: 1_647_356_771,
            extra_data: Arc::default(),
            base_fee_per_gas: Wei::from_u64(12_337_949),
            block_hash: H256(hex!(
                "3367b402ece0f97395af9f78310c2b658c2acb2f2ad8ca2ff4fd378f8f09259d"
            )),
            transactions: Arc::default(),
            withdrawals: [
                Withdrawal {
                    index: 99667,
                    validator_index: 508_633,
                    address: H160(hex!("f97e180c050e5ab072211ad2c213eb5aee4df134")),
                    amount: 362_020,
                },
                Withdrawal {
                    index: 99668,
                    validator_index: 508_634,
                    address: H160(hex!("f97e180c050e5ab072211ad2c213eb5aee4df134")),
                    amount: 305_763,
                },
            ]
            .try_into()
            .expect("length is under maximum"),
        };

        WithBlobsAndMev::with_default(payload).with_mev(Wei::MAX)
    }

    fn sample_deneb_payload() -> WithBlobsAndMev<DenebExecutionPayload<Mainnet>, Mainnet> {
        let payload = DenebExecutionPayload {
            parent_hash: H256(hex!(
                "7a86795133291dabeee4280cd038d41734e351be69248d8d6b9be749ae080c71"
            )),
            fee_recipient: H160(hex!("1CffE205e97976bb9D1Ec006f5222360a89353E0")),
            state_root: H256(hex!(
                "3247d18f18382e0d4faefe63aad39062ec833738add1faeb0c4ae8e2c2b0843e"
            )),
            receipts_root: H256(hex!(
                "56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421"
            )),
            logs_bloom: ByteVector::default(),
            prev_randao: H256::default(),
            block_number: 55000,
            gas_limit: 8_000_000,
            gas_used: 0,
            timestamp: 1_647_356_771,
            extra_data: Arc::default(),
            base_fee_per_gas: Wei::from_u64(12_337_949),
            block_hash: H256(hex!(
                "3367b402ece0f97395af9f78310c2b658c2acb2f2ad8ca2ff4fd378f8f09259d"
            )),
            transactions: Arc::default(),
            withdrawals: [
                Withdrawal {
                    index: 99667,
                    validator_index: 508_633,
                    address: H160(hex!("f97e180c050e5ab072211ad2c213eb5aee4df134")),
                    amount: 362_020,
                },
                Withdrawal {
                    index: 99668,
                    validator_index: 508_634,
                    address: H160(hex!("f97e180c050e5ab072211ad2c213eb5aee4df134")),
                    amount: 305_763,
                },
            ]
            .try_into()
            .expect("length is under maximum"),
            blob_gas_used: 0x0002_0000,
            excess_blob_gas: 87_556_096,
        };

        let kzg_commitments = [
            KzgCommitment::from_slice(&hex!("a0902ddda342e7a8026216c2bd322576bab9272a5b9e7234d2c41dbf61904ffe42845019ea4c80fb040252029fa44038"))
        ].try_into().expect("length is under maximum");

        let kzg_proofs = [
            KzgProof::from_slice(&hex!("a9f7f1a31c8526ccc04e6a4658520923fc7415606e3581c8aa4fb07f5b1367f2d24d2014dc04570614dcb88ea7fdd409"))
        ].try_into().expect("length is under maximum");

        WithBlobsAndMev::new(
            payload,
            Some(kzg_commitments),
            Some(KzgProofs::Deneb(kzg_proofs)),
            Some(ContiguousList::default()),
            Some(Wei::MAX),
            None,
        )
    }

    #[test]
    fn test_empty_deposit_requests() {
        let incorrect = json!(["0x00"]);
        let error = serde_json::from_value::<RawExecutionRequests<Mainnet>>(incorrect)
            .expect_err("deserializing empty deposit requests should return an error");

        assert_eq!(
            error.to_string(),
            "invalid value: byte array, expected empty deposit requests \
             to be excluded from the response",
        );
    }

    #[test]
    fn test_empty_withdrawal_requests() {
        let incorrect = json!(["0x01"]);
        let error = serde_json::from_value::<RawExecutionRequests<Mainnet>>(incorrect)
            .expect_err("deserializing empty withdrawal requests should return an error");

        assert_eq!(
            error.to_string(),
            "invalid value: byte array, expected empty withdrawal requests \
             to be excluded from the response",
        );
    }

    #[test]
    fn test_empty_consolidation_requests() {
        let incorrect = json!(["0x02"]);
        let error = serde_json::from_value::<RawExecutionRequests<Mainnet>>(incorrect)
            .expect_err("deserializing empty consolidation requests should return an error");

        assert_eq!(
            error.to_string(),
            "invalid value: byte array, expected empty consolidation requests \
             to be excluded from the response",
        );
    }

    #[test]
    fn test_duplicate_execution_requests() {
        let incorrect = json!([
            "0x010202020202020202020202020202020202020202aaf9fe7570a6650d030bb2227d699c744303d08a887cd2e1592e30906cd8cedf9646c1a1afd902235bb36620180eb68800409452a3030000",
            "0x010202020202020202020202020202020202020202aaf9fe7570a6650d030bb2227d699c744303d08a887cd2e1592e30906cd8cedf9646c1a1afd902235bb36620180eb68800409452a3030000",
        ]);

        let error = serde_json::from_value::<RawExecutionRequests<Mainnet>>(incorrect)
            .expect_err("deserializing duplicate execution requests should return an error");

        assert_eq!(
            error.to_string(),
            "invalid value: byte array, expected withdrawal requests to be unique \
             and in ascending order",
        );
    }

    #[test]
    fn test_execution_requests_incorrect_ordering() {
        let incorrect = json!([
            "0x020303030303030000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
            "0x0092f9fe7570a6650d030bb2227d699c744303d08a887cd2e1592e30906cd8cedf9646c1a1afd902235bb36620180eb68802000000000000000000000065d08a056c17ae13370565b04cf77d2afa1cb9fa0010a5d4e8000000a13741d65b47825c147201cfce3360438d4011fe81b455e86226c95a2669bfde14712ba36d1c2f44371a98bf28ff38370ce7d28c65872bf65ff88d6014468676029e298903c89c51c27ab5f07e178b8b14d3ca191e2ce3b24703629e3994e05b000000000000000090a58546229c585cef35f3afab904411530303d95c371e246a2e9a1ef6beb5db7a98c2fd79a388709a30ec782576a5d602000000000000000000000065d08a056c17ae13370565b04cf77d2afa1cb9fa0010a5d4e8000000b23e205d2fcfc3e9d3ae58c0f78b55b19f97f59eaf43d85113a1960ee2c38f6b4ef705302e46e0593fc41ba5632b047a14d76dc82bb2619d7c73e0d89da2eda2ea11fff9036c2d08f9d457c07f23b1411ecd13ff0e9c00eeb85d851bae2494e00100000000000000",
        ]);

        let error = serde_json::from_value::<RawExecutionRequests<Mainnet>>(incorrect)
            .expect_err("deserializing out of order execution requests should result in an error");

        assert_eq!(
            error.to_string(),
            "invalid value: byte array, expected deposit requests to be unique \
             and in ascending order",
        );
    }

    // Deposit requests have no limit since Gloas.
    #[test]
    fn deposit_requests_are_only_limited_in_electra() -> Result<()> {
        let execution_requests = GloasExecutionRequests::<Mainnet> {
            deposits: ProgressiveList::try_from(vec![
                DepositRequest::default();
                <Mainnet as Preset>::MaxDepositRequestsPerPayload::USIZE
                    + 1
            ])?,
            ..GloasExecutionRequests::default()
        };

        let serialized =
            serde_json::to_value(RawExecutionRequests::from(execution_requests.clone()))?;

        let raw_execution_requests =
            serde_json::from_value::<RawExecutionRequests<Mainnet>>(serialized)?;

        assert_eq!(
            RawExecutionRequests::from_list(raw_execution_requests.to_list()?)?,
            raw_execution_requests,
        );

        assert_eq!(
            GloasExecutionRequests::try_from(raw_execution_requests.clone())?,
            execution_requests,
        );

        ElectraExecutionRequests::try_from(raw_execution_requests)
            .expect_err("Electra limits deposit requests");

        Ok(())
    }
}
