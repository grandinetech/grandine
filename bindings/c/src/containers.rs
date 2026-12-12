use std::{ffi::CString, sync::Arc};

use anyhow::{Context, Error, anyhow};
use eth1_api::ClientVersionV1;
use execution_engine::{
    BlobAndProofV1, BlobAndProofV2, BlobsBundleV1, BlobsBundleV2, EngineGetPayloadV2Response,
    EngineGetPayloadV3Response, EngineGetPayloadV4Response, EngineGetPayloadV5Response,
    EngineGetPayloadV6Response, ExecutionPayloadBodyV1, ExecutionPayloadBodyV2, ExecutionPayloadV1,
    ExecutionPayloadV2, ExecutionPayloadV3, ExecutionPayloadV4, ForkChoiceStateV1,
    PayloadAttributesV1, PayloadAttributesV2, PayloadAttributesV3, PayloadAttributesV4,
    PayloadStatusV1, PayloadValidationStatus, RawExecutionRequests, RequestType, WithdrawalV1,
};
use generic_array::ArrayLength;
use ssz::{ByteVector, ContiguousList, ContiguousVector, SszReadDefault, SszWrite};
use try_from_iterator::TryFromIterator;
use types::{
    bellatrix::primitives::Transaction,
    deneb::primitives::Blob,
    electra::containers::ExecutionRequests as ElectraExecutionRequests,
    gloas::{
        containers::ExecutionRequests as GloasExecutionRequests,
        primitives::Transaction as GloasTransaction,
    },
    preset::Mainnet,
};

use crate::{
    arrays::{CH16, CH32, CH64, CH160, CH256, CH384},
    generic::{CGrandineString, COption, CVec},
};

#[derive(Debug)]
#[repr(C)]
pub struct CExecutionPayloadV1 {
    parent_hash: CH256,
    fee_recipient: CH160,
    state_root: CH256,
    receipts_root: CH256,
    logs_bloom: CVec<u8>,
    prev_randao: CH256,
    block_number: u64,
    gas_limit: u64,
    gas_used: u64,
    timestamp: u64,
    extra_data: CVec<u8>,
    base_fee_per_gas: CH256,
    block_hash: CH256,
    transactions: CVec<CTransaction>,
}

impl From<ExecutionPayloadV1<Mainnet>> for CExecutionPayloadV1 {
    fn from(value: ExecutionPayloadV1<Mainnet>) -> Self {
        Self {
            parent_hash: value.parent_hash.into(),
            fee_recipient: value.fee_recipient.into(),
            state_root: value.state_root.into(),
            receipts_root: value.receipts_root.into(),
            logs_bloom: value.logs_bloom.into(),
            prev_randao: value.prev_randao.into(),
            block_number: value.block_number,
            gas_limit: value.gas_limit,
            gas_used: value.gas_used,
            timestamp: value.timestamp,
            extra_data: value.extra_data.as_bytes().into(),
            base_fee_per_gas: value.base_fee_per_gas.into(),
            block_hash: value.block_hash.into(),
            transactions: value
                .transactions
                .iter()
                .map(|transaction| transaction.clone().into())
                .collect::<CVec<_>>(),
        }
    }
}

impl TryInto<ExecutionPayloadV1<Mainnet>> for CExecutionPayloadV1 {
    type Error = ssz::ReadError;

    fn try_into(self) -> Result<ExecutionPayloadV1<Mainnet>, Self::Error> {
        let transactions = self
            .transactions
            .into_iter()
            .map(TryInto::try_into)
            .collect::<Result<Vec<_>, _>>()?;

        Ok(ExecutionPayloadV1::<Mainnet> {
            parent_hash: self.parent_hash.into(),
            fee_recipient: self.fee_recipient.into(),
            state_root: self.state_root.into(),
            receipts_root: self.receipts_root.into(),
            logs_bloom: self.logs_bloom.try_into()?,
            prev_randao: self.prev_randao.into(),
            block_number: self.block_number,
            gas_limit: self.gas_limit,
            gas_used: self.gas_used,
            timestamp: self.timestamp,
            extra_data: Arc::new(self.extra_data.try_into()?),
            base_fee_per_gas: self.base_fee_per_gas.into(),
            block_hash: self.block_hash.into(),
            transactions: Arc::new(ContiguousList::try_from(transactions)?),
        })
    }
}

#[derive(Debug)]
#[repr(C)]
pub struct CExecutionPayloadV2 {
    parent_hash: CH256,
    fee_recipient: CH160,
    state_root: CH256,
    receipts_root: CH256,
    logs_bloom: CVec<u8>,
    prev_randao: CH256,
    block_number: u64,
    gas_limit: u64,
    gas_used: u64,
    timestamp: u64,
    extra_data: CVec<u8>,
    base_fee_per_gas: CH256,
    block_hash: CH256,
    transactions: CVec<CTransaction>,
    withdrawals: CVec<CWithdrawalV1>,
}

impl From<ExecutionPayloadV2<Mainnet>> for CExecutionPayloadV2 {
    fn from(value: ExecutionPayloadV2<Mainnet>) -> Self {
        CExecutionPayloadV2 {
            parent_hash: value.parent_hash.into(),
            fee_recipient: value.fee_recipient.into(),
            state_root: value.state_root.into(),
            receipts_root: value.receipts_root.into(),
            logs_bloom: value.logs_bloom.into(),
            prev_randao: value.prev_randao.into(),
            block_number: value.block_number,
            gas_limit: value.gas_limit,
            gas_used: value.gas_used,
            timestamp: value.timestamp,
            extra_data: value.extra_data.as_bytes().into(),
            base_fee_per_gas: value.base_fee_per_gas.into(),
            block_hash: value.block_hash.into(),
            transactions: value
                .transactions
                .iter()
                .map(|transaction| transaction.clone().into())
                .collect(),
            withdrawals: value.withdrawals.into_iter().map(Into::into).collect(),
        }
    }
}

impl TryInto<ExecutionPayloadV2<Mainnet>> for CExecutionPayloadV2 {
    type Error = ssz::ReadError;

    fn try_into(self) -> Result<ExecutionPayloadV2<Mainnet>, Self::Error> {
        let transactions = self
            .transactions
            .into_iter()
            .map(TryInto::try_into)
            .collect::<Result<Vec<_>, _>>()?;

        Ok(ExecutionPayloadV2 {
            parent_hash: self.parent_hash.into(),
            fee_recipient: self.fee_recipient.into(),
            state_root: self.state_root.into(),
            receipts_root: self.receipts_root.into(),
            logs_bloom: self.logs_bloom.try_into()?,
            prev_randao: self.prev_randao.into(),
            block_number: self.block_number,
            gas_limit: self.gas_limit,
            gas_used: self.gas_used,
            timestamp: self.timestamp,
            extra_data: Arc::new(self.extra_data.try_into()?),
            base_fee_per_gas: self.base_fee_per_gas.into(),
            block_hash: self.block_hash.into(),
            transactions: Arc::new(ContiguousList::try_from(transactions)?),
            withdrawals: ContiguousList::try_from_iter(
                self.withdrawals.into_iter().map(Into::into),
            )?,
        })
    }
}

#[derive(Debug)]
#[repr(C)]
pub struct CExecutionPayloadV3 {
    parent_hash: CH256,
    fee_recipient: CH160,
    state_root: CH256,
    receipts_root: CH256,
    logs_bloom: CVec<u8>,
    prev_randao: CH256,
    block_number: u64,
    gas_limit: u64,
    gas_used: u64,
    timestamp: u64,
    extra_data: CVec<u8>,
    base_fee_per_gas: CH256,
    block_hash: CH256,
    transactions: CVec<CTransaction>,
    withdrawals: CVec<CWithdrawalV1>,
    blob_gas_used: u64,
    excess_blob_gas: u64,
}

impl From<ExecutionPayloadV3<Mainnet>> for CExecutionPayloadV3 {
    fn from(value: ExecutionPayloadV3<Mainnet>) -> Self {
        CExecutionPayloadV3 {
            parent_hash: value.parent_hash.into(),
            fee_recipient: value.fee_recipient.into(),
            state_root: value.state_root.into(),
            receipts_root: value.receipts_root.into(),
            logs_bloom: value.logs_bloom.into(),
            prev_randao: value.prev_randao.into(),
            block_number: value.block_number,
            gas_limit: value.gas_limit,
            gas_used: value.gas_used,
            timestamp: value.timestamp,
            extra_data: value.extra_data.as_bytes().into(),
            base_fee_per_gas: value.base_fee_per_gas.into(),
            block_hash: value.block_hash.into(),
            withdrawals: value.withdrawals.into_iter().map(Into::into).collect(),
            blob_gas_used: value.blob_gas_used,
            excess_blob_gas: value.excess_blob_gas,
            transactions: value
                .transactions
                .iter()
                .map(|transaction| transaction.clone().into())
                .collect(),
        }
    }
}

impl TryInto<ExecutionPayloadV3<Mainnet>> for CExecutionPayloadV3 {
    type Error = ssz::ReadError;

    fn try_into(self) -> Result<ExecutionPayloadV3<Mainnet>, Self::Error> {
        let transactions = self
            .transactions
            .into_iter()
            .map(TryInto::try_into)
            .collect::<Result<Vec<_>, _>>()?;

        Ok(ExecutionPayloadV3 {
            parent_hash: self.parent_hash.into(),
            fee_recipient: self.fee_recipient.into(),
            state_root: self.state_root.into(),
            receipts_root: self.receipts_root.into(),
            logs_bloom: self.logs_bloom.try_into()?,
            prev_randao: self.prev_randao.into(),
            block_number: self.block_number.into(),
            gas_limit: self.gas_limit,
            gas_used: self.gas_used,
            timestamp: self.timestamp,
            extra_data: Arc::new(self.extra_data.try_into()?),
            base_fee_per_gas: self.base_fee_per_gas.into(),
            block_hash: self.block_hash.into(),
            transactions: Arc::new(ContiguousList::try_from(transactions)?),
            withdrawals: ContiguousList::try_from_iter(
                self.withdrawals.into_iter().map(Into::into),
            )?,
            blob_gas_used: self.blob_gas_used,
            excess_blob_gas: self.excess_blob_gas,
        })
    }
}

#[derive(Debug)]
#[repr(C)]
pub struct CExecutionPayloadV4 {
    parent_hash: CH256,
    fee_recipient: CH160,
    state_root: CH256,
    receipts_root: CH256,
    logs_bloom: CVec<u8>,
    prev_randao: CH256,
    block_number: u64,
    gas_limit: u64,
    gas_used: u64,
    timestamp: u64,
    extra_data: CVec<u8>,
    base_fee_per_gas: CH256,
    block_hash: CH256,
    transactions: CVec<CTransaction>,
    withdrawals: CVec<CWithdrawalV1>,
    blob_gas_used: u64,
    excess_blob_gas: u64,
    block_access_list: CVec<u8>,
    slot_number: u64,
}

impl TryInto<ExecutionPayloadV4<Mainnet>> for CExecutionPayloadV4 {
    type Error = ssz::ReadError;

    fn try_into(self) -> Result<ExecutionPayloadV4<Mainnet>, Self::Error> {
        let transactions = self
            .transactions
            .into_iter()
            .map(TryInto::try_into)
            .collect::<Result<Vec<_>, _>>()?;

        Ok(ExecutionPayloadV4 {
            parent_hash: self.parent_hash.into(),
            fee_recipient: self.fee_recipient.into(),
            state_root: self.state_root.into(),
            receipts_root: self.receipts_root.into(),
            logs_bloom: self.logs_bloom.try_into()?,
            prev_randao: self.prev_randao.into(),
            block_number: self.block_number.into(),
            gas_limit: self.gas_limit,
            gas_used: self.gas_used,
            timestamp: self.timestamp,
            extra_data: Arc::new(self.extra_data.try_into()?),
            base_fee_per_gas: self.base_fee_per_gas.into(),
            block_hash: self.block_hash.into(),
            transactions: Arc::new(ContiguousList::try_from(transactions)?),
            withdrawals: ContiguousList::try_from_iter(
                self.withdrawals.into_iter().map(Into::into),
            )?,
            blob_gas_used: self.blob_gas_used,
            excess_blob_gas: self.excess_blob_gas,
            block_access_list: Arc::new(self.block_access_list.try_into()?),
            slot_number: self.slot_number,
        })
    }
}

impl From<ExecutionPayloadV4<Mainnet>> for CExecutionPayloadV4 {
    fn from(value: ExecutionPayloadV4<Mainnet>) -> Self {
        CExecutionPayloadV4 {
            parent_hash: value.parent_hash.into(),
            fee_recipient: value.fee_recipient.into(),
            state_root: value.state_root.into(),
            receipts_root: value.receipts_root.into(),
            logs_bloom: value.logs_bloom.into(),
            prev_randao: value.prev_randao.into(),
            block_number: value.block_number,
            gas_limit: value.gas_limit,
            gas_used: value.gas_used,
            timestamp: value.timestamp,
            extra_data: value.extra_data.as_bytes().into(),
            base_fee_per_gas: value.base_fee_per_gas.into(),
            block_hash: value.block_hash.into(),
            withdrawals: value.withdrawals.into_iter().map(Into::into).collect(),
            blob_gas_used: value.blob_gas_used,
            excess_blob_gas: value.excess_blob_gas,
            transactions: value
                .transactions
                .iter()
                .map(|transaction| transaction.clone().into())
                .collect(),
            block_access_list: value.block_access_list.as_bytes().into(),
            slot_number: value.slot_number,
        }
    }
}

#[derive(Debug)]
#[repr(C)]
pub struct CEngineGetPayloadV2Response {
    execution_payload: CExecutionPayloadV2,
    block_value: CH256,
}

impl TryInto<EngineGetPayloadV2Response<Mainnet>> for CEngineGetPayloadV2Response {
    type Error = ssz::ReadError;

    fn try_into(self) -> Result<EngineGetPayloadV2Response<Mainnet>, Self::Error> {
        Ok(EngineGetPayloadV2Response {
            execution_payload: self.execution_payload.try_into()?,
            block_value: self.block_value.into(),
        })
    }
}

#[derive(Debug)]
#[repr(C)]
pub struct CEngineGetPayloadV3Response {
    execution_payload: CExecutionPayloadV3,
    block_value: CH256,
    blobs_bundle: CBlobsBundleV1,
    should_override_builder: bool,
}

impl TryInto<EngineGetPayloadV3Response<Mainnet>> for CEngineGetPayloadV3Response {
    type Error = anyhow::Error;

    fn try_into(self) -> Result<EngineGetPayloadV3Response<Mainnet>, Self::Error> {
        let blobs_bundle: BlobsBundleV1<Mainnet> = self.blobs_bundle.try_into()?;

        Ok(EngineGetPayloadV3Response {
            execution_payload: self.execution_payload.try_into()?,
            block_value: self.block_value.into(),
            blobs_bundle,
            should_override_builder: self.should_override_builder,
        })
    }
}

#[derive(Debug)]
#[repr(C)]
pub struct CEngineGetPayloadV4Response {
    execution_payload: CExecutionPayloadV3,
    block_value: CH256,
    blobs_bundle: CBlobsBundleV1,
    should_override_builder: bool,
    execution_requests: CExecutionRequests,
}

impl TryInto<EngineGetPayloadV4Response<Mainnet>> for CEngineGetPayloadV4Response {
    type Error = anyhow::Error;

    fn try_into(self) -> Result<EngineGetPayloadV4Response<Mainnet>, Self::Error> {
        Ok(EngineGetPayloadV4Response {
            execution_payload: self.execution_payload.try_into()?,
            block_value: self.block_value.into(),
            blobs_bundle: self.blobs_bundle.try_into()?,
            should_override_builder: self.should_override_builder,
            execution_requests: self.execution_requests.try_into()?,
        })
    }
}

#[derive(Debug)]
#[repr(C)]
pub struct CEngineGetPayloadV5Response {
    execution_payload: CExecutionPayloadV3,
    block_value: CH256,
    blobs_bundle: CBlobsBundleV1,
    should_override_builder: bool,
    execution_requests: CExecutionRequests,
}

impl TryInto<EngineGetPayloadV5Response<Mainnet>> for CEngineGetPayloadV5Response {
    type Error = anyhow::Error;

    fn try_into(self) -> Result<EngineGetPayloadV5Response<Mainnet>, Self::Error> {
        Ok(EngineGetPayloadV5Response {
            execution_payload: self.execution_payload.try_into()?,
            block_value: self.block_value.into(),
            blobs_bundle: self.blobs_bundle.try_into()?,
            should_override_builder: self.should_override_builder,
            execution_requests: self.execution_requests.try_into()?,
        })
    }
}

#[derive(Debug)]
#[repr(C)]
pub struct CEngineGetPayloadV6Response {
    pub execution_payload: CExecutionPayloadV4,
    block_value: CH256,
    blobs_bundle: CBlobsBundleV1,
    should_override_builder: bool,
    execution_requests: CExecutionRequests,
}

impl TryInto<EngineGetPayloadV6Response<Mainnet>> for CEngineGetPayloadV6Response {
    type Error = anyhow::Error;

    fn try_into(self) -> Result<EngineGetPayloadV6Response<Mainnet>, Self::Error> {
        Ok(EngineGetPayloadV6Response {
            execution_payload: self.execution_payload.try_into()?,
            block_value: self.block_value.into(),
            blobs_bundle: self.blobs_bundle.try_into()?,
            should_override_builder: self.should_override_builder,
            execution_requests: self.execution_requests.try_into()?,
        })
    }
}

#[derive(Debug, Default)]
#[repr(C)]
pub struct CPayloadAttributesV1 {
    timestamp: u64,
    prev_randao: CH256,
    suggested_fee_recipient: CH160,
}

impl From<PayloadAttributesV1> for CPayloadAttributesV1 {
    fn from(value: PayloadAttributesV1) -> Self {
        Self {
            timestamp: value.timestamp,
            prev_randao: value.prev_randao.into(),
            suggested_fee_recipient: value.suggested_fee_recipient.into(),
        }
    }
}

#[derive(Debug, Default)]
#[repr(C)]
pub struct CPayloadAttributesV2 {
    timestamp: u64,
    prev_randao: CH256,
    suggested_fee_recipient: CH160,
    withdrawals: CVec<CWithdrawalV1>,
}

impl From<PayloadAttributesV2<Mainnet>> for CPayloadAttributesV2 {
    fn from(value: PayloadAttributesV2<Mainnet>) -> Self {
        Self {
            timestamp: value.timestamp,
            prev_randao: value.prev_randao.into(),
            suggested_fee_recipient: value.suggested_fee_recipient.into(),
            withdrawals: value.withdrawals.into_iter().map(Into::into).collect(),
        }
    }
}

#[derive(Debug, Default)]
#[repr(C)]
pub struct CPayloadAttributesV3 {
    timestamp: u64,
    prev_randao: CH256,
    suggested_fee_recipient: CH160,
    withdrawals: CVec<CWithdrawalV1>,
    parent_beacon_block_root: CH256,
}

impl From<PayloadAttributesV3<Mainnet>> for CPayloadAttributesV3 {
    fn from(value: PayloadAttributesV3<Mainnet>) -> Self {
        Self {
            timestamp: value.timestamp,
            prev_randao: value.prev_randao.into(),
            suggested_fee_recipient: value.suggested_fee_recipient.into(),
            withdrawals: value.withdrawals.into_iter().map(Into::into).collect(),
            parent_beacon_block_root: value.parent_beacon_block_root.into(),
        }
    }
}

#[derive(Debug, Default)]
#[repr(C)]
pub struct CPayloadAttributesV4 {
    timestamp: u64,
    prev_randao: CH256,
    suggested_fee_recipient: CH160,
    withdrawals: CVec<CWithdrawalV1>,
    parent_beacon_block_root: CH256,
    slot_number: u64,
    target_gas_limit: u64,
}

impl From<PayloadAttributesV4<Mainnet>> for CPayloadAttributesV4 {
    fn from(value: PayloadAttributesV4<Mainnet>) -> Self {
        Self {
            timestamp: value.timestamp,
            prev_randao: value.prev_randao.into(),
            suggested_fee_recipient: value.suggested_fee_recipient.into(),
            withdrawals: value.withdrawals.into_iter().map(Into::into).collect(),
            parent_beacon_block_root: value.parent_beacon_block_root.into(),
            slot_number: value.slot_number,
            target_gas_limit: value.target_gas_limit,
        }
    }
}

#[derive(Debug)]
#[repr(C)]
#[allow(unused, reason = "constructed from the C side of bindings")]
pub enum CPayloadValidationStatus {
    Valid = 0,
    Invalid,
    Syncing,
    Accepted,
    InvalidBlockHash,
}

impl Into<PayloadValidationStatus> for CPayloadValidationStatus {
    fn into(self) -> PayloadValidationStatus {
        match self {
            CPayloadValidationStatus::Valid => PayloadValidationStatus::Valid,
            CPayloadValidationStatus::Invalid => PayloadValidationStatus::Invalid,
            CPayloadValidationStatus::Syncing => PayloadValidationStatus::Syncing,
            CPayloadValidationStatus::Accepted => PayloadValidationStatus::Accepted,
            CPayloadValidationStatus::InvalidBlockHash => PayloadValidationStatus::InvalidBlockHash,
        }
    }
}

#[derive(Debug)]
#[repr(C)]
pub struct CPayloadStatusV1 {
    status: CPayloadValidationStatus,
    latest_valid_hash: COption<CH256>,
    validation_error: CGrandineString,
}

impl Into<PayloadStatusV1> for CPayloadStatusV1 {
    fn into(self) -> PayloadStatusV1 {
        let latest_valid_hash: Option<CH256> = self.latest_valid_hash.into();
        let validation_error: Option<CString> = self.validation_error.into();

        PayloadStatusV1 {
            status: self.status.into(),
            latest_valid_hash: latest_valid_hash.map(Into::into),
            validation_error: validation_error.map(|err| err.to_string_lossy().to_string()),
        }
    }
}

#[repr(C)]
pub struct CForkChoiceStateV1 {
    head_block_hash: CH256,
    safe_block_hash: CH256,
    finalized_block_hash: CH256,
}

impl From<ForkChoiceStateV1> for CForkChoiceStateV1 {
    fn from(value: ForkChoiceStateV1) -> Self {
        Self {
            finalized_block_hash: value.finalized_block_hash.into(),
            head_block_hash: value.head_block_hash.into(),
            safe_block_hash: value.safe_block_hash.into(),
        }
    }
}

#[derive(Debug)]
#[repr(C)]
pub struct CForkChoiceUpdatedResponse {
    payload_status: CPayloadStatusV1,
    payload_id: COption<CH64>,
}

impl Into<eth1_api::RawForkChoiceUpdatedResponse> for CForkChoiceUpdatedResponse {
    fn into(self) -> eth1_api::RawForkChoiceUpdatedResponse {
        let payload_id: Option<CH64> = self.payload_id.into();

        eth1_api::RawForkChoiceUpdatedResponse {
            payload_id: payload_id.map(|v| v.into()),
            payload_status: self.payload_status.into(),
        }
    }
}

#[derive(Debug)]
#[repr(C)]
pub struct CExecutionRequests(CVec<CVec<u8>>);

impl TryFrom<ElectraExecutionRequests<Mainnet>> for CExecutionRequests {
    type Error = ssz::WriteError;

    fn try_from(value: ElectraExecutionRequests<Mainnet>) -> Result<Self, Self::Error> {
        let mut execution_requests: Vec<CVec<u8>> = Vec::new();

        let mut deposits = value.deposits.to_ssz()?;
        deposits.insert(0, RequestType::Deposits.request_type_byte());

        let mut withdrawals = value.withdrawals.to_ssz()?;
        withdrawals.insert(0, RequestType::Withdrawals.request_type_byte());

        let mut consolidations = value.consolidations.to_ssz()?;
        consolidations.insert(0, RequestType::Consolidations.request_type_byte());

        if !value.deposits.is_empty() {
            execution_requests.push(deposits.into());
        }

        if !value.withdrawals.is_empty() {
            execution_requests.push(withdrawals.into());
        }

        if !value.consolidations.is_empty() {
            execution_requests.push(consolidations.into());
        }

        Ok(Self(execution_requests.into()))
    }
}

impl TryFrom<GloasExecutionRequests<Mainnet>> for CExecutionRequests {
    type Error = ssz::WriteError;

    fn try_from(value: GloasExecutionRequests<Mainnet>) -> Result<Self, Self::Error> {
        let mut execution_requests: Vec<CVec<u8>> = Vec::new();

        let mut deposits = value.deposits.to_ssz()?;
        deposits.insert(0, RequestType::Deposits.request_type_byte());

        let mut withdrawals = value.withdrawals.to_ssz()?;
        withdrawals.insert(0, RequestType::Withdrawals.request_type_byte());

        let mut consolidations = value.consolidations.to_ssz()?;
        consolidations.insert(0, RequestType::Consolidations.request_type_byte());

        let mut builder_deposits = value.builder_deposits.to_ssz()?;
        builder_deposits.insert(0, RequestType::BuilderDeposits.request_type_byte());

        let mut builder_exits = value.builder_exits.to_ssz()?;
        builder_exits.insert(0, RequestType::BuilderExits.request_type_byte());

        if !value.deposits.is_empty() {
            execution_requests.push(deposits.into());
        }

        if !value.withdrawals.is_empty() {
            execution_requests.push(withdrawals.into());
        }

        if !value.consolidations.is_empty() {
            execution_requests.push(consolidations.into());
        }

        if !value.builder_deposits.is_empty() {
            execution_requests.push(builder_deposits.into());
        }

        if !value.builder_exits.is_empty() {
            execution_requests.push(builder_exits.into());
        }

        Ok(Self(execution_requests.into()))
    }
}

impl TryInto<RawExecutionRequests<Mainnet>> for CExecutionRequests {
    type Error = anyhow::Error;

    fn try_into(self) -> Result<RawExecutionRequests<Mainnet>, Self::Error> {
        let mut prev_request_type = None;
        let mut deposit_requests = ContiguousList::default();
        let mut withdrawal_requests = ContiguousList::default();
        let mut consolidation_requests = ContiguousList::default();
        let mut builder_deposit_requests = ContiguousList::default();
        let mut builder_exit_requests = ContiguousList::default();
        let mut validator_pq_registration_requests = ContiguousList::default();
        let mut builder_pq_registration_requests = ContiguousList::default();
        for i in self.0 {
            let Some((ty, bytes)) = i.split_first() else {
                anyhow::bail!("Invalid execution requests - request must have type byte");
            };

            if bytes.len() == 0 {
                anyhow::bail!("Invalid execution requests - empty requests must be excluded");
            }

            let Ok(ty) = (*ty).try_into() else {
                anyhow::bail!(
                    "Invalid execution requests - unknown request type received 0x{ty:#02x}"
                );
            };

            if let Some(prev_request_type) = prev_request_type {
                if prev_request_type >= ty {
                    anyhow::bail!(
                        "Invalid execution request - requests need to have unique types and be in ascending order"
                    );
                }
            }
            prev_request_type = Some(ty);

            match ty {
                RequestType::Deposits => {
                    deposit_requests = ContiguousList::from_ssz_default(bytes)?;
                }
                RequestType::Withdrawals => {
                    withdrawal_requests = ContiguousList::from_ssz_default(bytes)?;
                }
                RequestType::Consolidations => {
                    consolidation_requests = ContiguousList::from_ssz_default(bytes)?;
                }
                RequestType::BuilderDeposits => {
                    builder_deposit_requests = ContiguousList::from_ssz_default(bytes)?;
                }
                RequestType::BuilderExits => {
                    builder_exit_requests = ContiguousList::from_ssz_default(bytes)?;
                }
                RequestType::ValidatorPqRegistrations => {
                    validator_pq_registration_requests = ContiguousList::from_ssz_default(bytes)?;
                }
                RequestType::BuilderPqRegistrations => {
                    builder_pq_registration_requests = ContiguousList::from_ssz_default(bytes)?;
                }
                RequestType::ValidatorPqRegistrations
                | RequestType::BuilderPqRegistrations
                | RequestType::ValidatorPreregistrations
                | RequestType::BuilderPreregistrations
                | RequestType::VoluntaryExits => {
                    anyhow::bail!(
                        "Invalid execution requests - PQ request type 0x{:02x} is not supported",
                        ty.request_type_byte(),
                    );
                }
            }
        }

        Ok(RawExecutionRequests::new(
            deposit_requests,
            withdrawal_requests,
            consolidation_requests,
            builder_deposit_requests,
            builder_exit_requests,
            validator_pq_registration_requests,
            builder_pq_registration_requests,
        ))
    }
}

#[derive(Debug)]
#[repr(C)]
pub struct CBlobAndProofV2 {
    proof: CVec<CH384>,
    blob: CVec<u8>,
}

impl TryInto<BlobAndProofV2<Mainnet>> for CBlobAndProofV2 {
    type Error = ssz::ReadError;

    fn try_into(self) -> Result<BlobAndProofV2<Mainnet>, Self::Error> {
        Ok(BlobAndProofV2 {
            blob: self.blob.try_into()?,
            proofs: ContiguousVector::try_from_iter(self.proof.into_iter().map(Into::into))?,
        })
    }
}

#[derive(Debug)]
#[repr(C)]
pub struct CExecutionPayloadBodyV1 {
    transactions: CVec<CTransaction>,
    withdrawals: COption<CVec<CWithdrawalV1>>,
}

impl TryInto<ExecutionPayloadBodyV1<Mainnet>> for CExecutionPayloadBodyV1 {
    type Error = ssz::ReadError;

    fn try_into(self) -> Result<ExecutionPayloadBodyV1<Mainnet>, Self::Error> {
        let transactions = self
            .transactions
            .into_iter()
            .map(TryInto::try_into)
            .collect::<Result<Vec<_>, _>>()?;

        let withdrawals: Option<CVec<CWithdrawalV1>> = self.withdrawals.into();

        Ok(ExecutionPayloadBodyV1 {
            transactions: Arc::new(ContiguousList::try_from(transactions)?),
            withdrawals: withdrawals
                .map(|withdrawals| {
                    ContiguousList::try_from_iter(withdrawals.into_iter().map(Into::into))
                })
                .transpose()?,
        })
    }
}

#[derive(Debug)]
#[repr(C)]
pub struct CExecutionPayloadBodyV2 {
    transactions: CVec<CTransaction>,
    withdrawals: COption<CVec<CWithdrawalV1>>,
    block_access_list: COption<CVec<u8>>,
}

impl TryInto<ExecutionPayloadBodyV2<Mainnet>> for CExecutionPayloadBodyV2 {
    type Error = ssz::ReadError;

    fn try_into(self) -> Result<ExecutionPayloadBodyV2<Mainnet>, Self::Error> {
        let transactions = self
            .transactions
            .into_iter()
            .map(TryInto::try_into)
            .collect::<Result<Vec<_>, _>>()?;

        let withdrawals: Option<CVec<CWithdrawalV1>> = self.withdrawals.into();
        let block_access_list: Option<CVec<u8>> = self.block_access_list.into();

        Ok(ExecutionPayloadBodyV2 {
            transactions: Arc::new(ContiguousList::try_from(transactions)?),
            withdrawals: withdrawals
                .map(|withdrawals| {
                    ContiguousList::try_from_iter(withdrawals.into_iter().map(Into::into))
                })
                .transpose()?,
            block_access_list: block_access_list
                .map(|block_access_list| block_access_list.try_into().map(Arc::new))
                .transpose()?,
        })
    }
}

#[derive(Debug)]
#[repr(C)]
pub struct CBlobAndProofV1 {
    proof: CH384,
    blob: CVec<u8>,
}

impl TryInto<BlobAndProofV1<Mainnet>> for CBlobAndProofV1 {
    type Error = ssz::ReadError;

    fn try_into(self) -> Result<BlobAndProofV1<Mainnet>, Self::Error> {
        Ok(BlobAndProofV1 {
            blob: self.blob.try_into()?,
            proof: self.proof.into(),
        })
    }
}

#[derive(Debug)]
#[repr(C)]
pub struct CBlobsBundleV1 {
    commitments: CVec<CH384>,
    proofs: CVec<CH384>,
    blobs: CVec<CVec<u8>>,
}

impl TryInto<BlobsBundleV1<Mainnet>> for CBlobsBundleV1 {
    type Error = ssz::ReadError;

    fn try_into(self) -> Result<BlobsBundleV1<Mainnet>, Self::Error> {
        let commitments =
            ContiguousList::try_from_iter(self.commitments.into_iter().map(Into::into))?;

        let proofs = ContiguousList::try_from_iter(self.proofs.into_iter().map(Into::into))?;

        let blobs: Vec<Blob<Mainnet>> = self
            .blobs
            .into_iter()
            .map(TryInto::try_into)
            .collect::<Result<Vec<Blob<Mainnet>>, _>>()?;
        let blobs = ContiguousList::try_from(blobs)?;

        Ok(BlobsBundleV1 {
            commitments,
            proofs,
            blobs,
        })
    }
}

impl TryInto<BlobsBundleV2<Mainnet>> for CBlobsBundleV1 {
    type Error = ssz::ReadError;

    fn try_into(self) -> Result<BlobsBundleV2<Mainnet>, Self::Error> {
        let commitments =
            ContiguousList::try_from_iter(self.commitments.into_iter().map(Into::into))?;

        let proofs = ContiguousList::try_from_iter(self.proofs.into_iter().map(Into::into))?;

        let blobs = self
            .blobs
            .into_iter()
            .map(TryInto::try_into)
            .collect::<Result<Vec<Blob<Mainnet>>, _>>()?;

        let blobs = ContiguousList::try_from(blobs)?;

        Ok(BlobsBundleV2 {
            commitments,
            proofs,
            blobs,
        })
    }
}

#[derive(Debug)]
#[repr(C)]
pub struct CTransaction(CVec<u8>);

impl From<Transaction<Mainnet>> for CTransaction {
    fn from(value: Transaction<Mainnet>) -> Self {
        CTransaction(value.as_bytes().into())
    }
}

impl TryInto<Transaction<Mainnet>> for CTransaction {
    type Error = ssz::ReadError;

    fn try_into(self) -> Result<Transaction<Mainnet>, Self::Error> {
        let vec: Vec<_> = self.0.into();
        Transaction::<Mainnet>::try_from(vec)
    }
}

impl From<GloasTransaction<Mainnet>> for CTransaction {
    fn from(value: GloasTransaction<Mainnet>) -> Self {
        CTransaction(value.as_bytes().into())
    }
}

impl TryInto<GloasTransaction<Mainnet>> for CTransaction {
    type Error = ssz::ReadError;

    fn try_into(self) -> Result<GloasTransaction<Mainnet>, Self::Error> {
        let vec: Vec<_> = self.0.into();
        GloasTransaction::<Mainnet>::try_from(vec)
    }
}

#[derive(Debug)]
#[repr(C)]
pub struct CWithdrawalV1 {
    index: u64,
    validator_index: u64,
    address: CH160,
    amount: u64,
}

impl From<WithdrawalV1> for CWithdrawalV1 {
    fn from(value: WithdrawalV1) -> Self {
        Self {
            index: value.index,
            validator_index: value.validator_index,
            address: value.address.into(),
            amount: value.amount,
        }
    }
}

impl Into<WithdrawalV1> for CWithdrawalV1 {
    fn into(self) -> WithdrawalV1 {
        WithdrawalV1 {
            index: self.index,
            validator_index: self.validator_index,
            address: self.address.into(),
            amount: self.amount,
        }
    }
}

impl<N: ArrayLength<u8>> From<ByteVector<N>> for CVec<u8> {
    fn from(value: ByteVector<N>) -> Self {
        value.as_bytes().to_vec().into()
    }
}

impl<N: ArrayLength<u8>> TryInto<ByteVector<N>> for CVec<u8> {
    type Error = ssz::ReadError;

    fn try_into(self) -> Result<ByteVector<N>, Self::Error> {
        ByteVector::try_from(self.as_bytes())
    }
}

impl TryInto<Blob<Mainnet>> for CVec<u8> {
    type Error = ssz::ReadError;

    fn try_into(self) -> Result<Blob<Mainnet>, Self::Error> {
        Ok(Box::new(self.try_into()?))
    }
}

#[derive(Debug)]
#[repr(C)]
pub struct CClientVersionV1 {
    code: CH16,
    name: CGrandineString,
    version: CGrandineString,
    commit: CH32,
}

impl TryFrom<ClientVersionV1> for CClientVersionV1 {
    type Error = Error;

    fn try_from(value: ClientVersionV1) -> Result<Self, Self::Error> {
        Ok(CClientVersionV1 {
            code: value.code.try_into().context("invalid client code")?,
            name: CString::new(value.name)
                .context("invalid client name")?
                .into(),
            version: CString::new(value.version)
                .context("invalid client version")?
                .into(),
            commit: value.commit.into(),
        })
    }
}

impl TryInto<ClientVersionV1> for CClientVersionV1 {
    type Error = Error;

    fn try_into(self) -> Result<ClientVersionV1, Self::Error> {
        let name: Option<CString> = self.name.try_into().context("invalid client name")?;
        let name = name
            .ok_or(anyhow!("client name is missing"))?
            .into_string()
            .context("invalid client name")?;

        let version: Option<CString> = self.version.try_into().context("invalid client version")?;
        let version = version
            .ok_or(anyhow!("client version is missing"))?
            .into_string()
            .context("invalid client version")?;

        Ok(ClientVersionV1 {
            code: self.code.try_into().context("invalid client code")?,
            name,
            version,
            commit: self.commit.into(),
        })
    }
}
