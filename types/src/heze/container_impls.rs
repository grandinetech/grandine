use ssz::{H256, ProgressiveList};

use crate::{
    combined::UnblindError,
    gloas::{
        containers::{
            ExecutionPayload, ExecutionRequests as GloasExecutionRequests,
            PayloadEnvelopeIdentifier,
        },
        primitives::BuilderIndex,
    },
    heze::containers::{
        BlindedExecutionPayloadEnvelope, ExecutionPayloadEnvelope, ExecutionRequests,
        SignedBlindedExecutionPayloadEnvelope, SignedExecutionPayloadEnvelope,
    },
    nonstandard::ExecutionPayloadBody,
    phase0::primitives::Slot,
    preset::Preset,
};

impl<P: Preset> From<GloasExecutionRequests<P>> for ExecutionRequests<P> {
    fn from(requests: GloasExecutionRequests<P>) -> Self {
        let GloasExecutionRequests {
            deposits,
            withdrawals,
            consolidations,
            builder_deposits,
            builder_exits,
        } = requests;

        Self {
            deposits,
            withdrawals,
            consolidations,
            builder_deposits,
            builder_exits,
            validator_pq_registrations: ProgressiveList::default(),
            builder_pq_registrations: ProgressiveList::default(),
        }
    }
}

impl<P: Preset> ExecutionRequests<P> {
    /// The Gloas requests with the same content, or `None` if there are PQ registration requests.
    #[must_use]
    pub fn to_gloas(&self) -> Option<GloasExecutionRequests<P>> {
        if !self.validator_pq_registrations.is_empty() || !self.builder_pq_registrations.is_empty()
        {
            return None;
        }

        Some(GloasExecutionRequests {
            deposits: self.deposits.clone(),
            withdrawals: self.withdrawals.clone(),
            consolidations: self.consolidations.clone(),
            builder_deposits: self.builder_deposits.clone(),
            builder_exits: self.builder_exits.clone(),
        })
    }
}

impl<P: Preset> SignedExecutionPayloadEnvelope<P> {
    #[must_use]
    pub const fn slot(&self) -> Slot {
        self.message.payload.slot_number
    }

    #[must_use]
    pub const fn block_root(&self) -> H256 {
        self.message.beacon_block_root
    }

    #[must_use]
    pub const fn builder_index(&self) -> BuilderIndex {
        self.message.builder_index
    }

    #[must_use]
    pub fn execution_payload_body(&self) -> ExecutionPayloadBody<P> {
        (&self.message.payload).into()
    }
}

impl<P: Preset> SignedBlindedExecutionPayloadEnvelope<P> {
    pub fn unblind(
        self,
        payload_body: ExecutionPayloadBody<P>,
    ) -> Result<SignedExecutionPayloadEnvelope<P>, UnblindError> {
        let ExecutionPayloadBody {
            transactions,
            withdrawals,
            block_access_list,
        } = payload_body;

        let withdrawals = withdrawals.ok_or(UnblindError::MissingWithdrawals)?;
        let block_access_list = block_access_list.ok_or(UnblindError::MissingBlockAccessList)?;
        let header = self.message.payload_header;

        Ok(SignedExecutionPayloadEnvelope {
            signature: self.signature,
            message: ExecutionPayloadEnvelope {
                payload: ExecutionPayload {
                    parent_hash: header.parent_hash,
                    fee_recipient: header.fee_recipient,
                    state_root: header.state_root,
                    receipts_root: header.receipts_root,
                    logs_bloom: header.logs_bloom,
                    prev_randao: header.prev_randao,
                    block_number: header.block_number,
                    gas_limit: header.gas_limit,
                    gas_used: header.gas_used,
                    timestamp: header.timestamp,
                    extra_data: header.extra_data,
                    base_fee_per_gas: header.base_fee_per_gas,
                    block_hash: header.block_hash,
                    transactions,
                    withdrawals,
                    blob_gas_used: header.blob_gas_used,
                    excess_blob_gas: header.excess_blob_gas,
                    block_access_list,
                    slot_number: header.slot_number,
                },
                execution_requests: self.message.execution_requests,
                builder_index: self.message.builder_index,
                beacon_block_root: self.message.beacon_block_root,
                parent_beacon_block_root: self.message.parent_beacon_block_root,
            },
        })
    }
}

impl<P: Preset> From<&SignedExecutionPayloadEnvelope<P>> for PayloadEnvelopeIdentifier {
    fn from(payload: &SignedExecutionPayloadEnvelope<P>) -> Self {
        Self {
            beacon_block_root: payload.block_root(),
            builder_index: payload.builder_index(),
        }
    }
}

impl<P: Preset> From<SignedExecutionPayloadEnvelope<P>>
    for SignedBlindedExecutionPayloadEnvelope<P>
{
    fn from(value: SignedExecutionPayloadEnvelope<P>) -> Self {
        Self {
            signature: value.signature,
            message: value.message.into(),
        }
    }
}

impl<P: Preset> From<ExecutionPayloadEnvelope<P>> for BlindedExecutionPayloadEnvelope<P> {
    fn from(value: ExecutionPayloadEnvelope<P>) -> Self {
        Self {
            payload_header: (&value.payload).into(),
            execution_requests: value.execution_requests,
            builder_index: value.builder_index,
            beacon_block_root: value.beacon_block_root,
            parent_beacon_block_root: value.parent_beacon_block_root,
        }
    }
}
