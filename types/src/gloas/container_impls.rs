use core::{fmt, iter};
use std::sync::Arc;

use ssz::{ByteList, ContiguousList, H256, ProgressiveList, SszHash};
use std_ext::ArcExt as _;
use try_from_iterator::TryFromIterator as _;
use typenum::Unsigned;

use crate::{
    capella::containers::Withdrawal,
    combined::UnblindError,
    deneb::primitives::KzgProof,
    electra::containers::{
        Attestation as ElectraAttestation, AttesterSlashing as ElectraAttesterSlashing,
        ConsolidationRequest, DepositRequest, IndexedAttestation as ElectraIndexedAttestation,
        WithdrawalRequest,
    },
    gloas::{
        containers::{
            Attestation, AttesterSlashing, BlindedExecutionPayloadEnvelope, BuilderDepositRequest,
            BuilderExitRequest, CombinedPayloadAttestation, DataColumnSidecar, ExecutionPayload,
            ExecutionPayloadEnvelope, ExecutionPayloadHeader, ExecutionRequests,
            IndexedAttestation, PayloadAttestationData, PayloadAttestationMessage,
            PayloadEnvelopeIdentifier, SignedBlindedExecutionPayloadEnvelope,
            SignedExecutionPayloadBid, SignedExecutionPayloadEnvelope,
        },
        primitives::{BlobKzgCommitments, BuilderIndex},
    },
    nonstandard::ExecutionPayloadBody,
    phase0::primitives::{Slot, ValidatorIndex},
    preset::Preset,
};

fn repeat_to_limit<T: Clone, N: Unsigned>(element: T, limit: usize) -> ProgressiveList<T, N> {
    ProgressiveList::try_from_iter(iter::repeat_n(element, limit))
        .expect("limit should not exceed the limit of the list type")
}

impl<P: Preset> From<ElectraAttestation<P>> for Attestation<P> {
    fn from(attestation: ElectraAttestation<P>) -> Self {
        let ElectraAttestation {
            aggregation_bits,
            data,
            signature,
            committee_bits,
        } = attestation;

        Self {
            aggregation_bits: aggregation_bits.into(),
            data,
            signature,
            committee_bits,
        }
    }
}

impl<P: Preset> From<Attestation<P>> for ElectraAttestation<P> {
    fn from(attestation: Attestation<P>) -> Self {
        let Attestation {
            aggregation_bits,
            data,
            signature,
            committee_bits,
        } = attestation;

        Self {
            aggregation_bits: aggregation_bits.into(),
            data,
            signature,
            committee_bits,
        }
    }
}

impl<P: Preset> From<ElectraIndexedAttestation<P>> for IndexedAttestation<P> {
    fn from(indexed_attestation: ElectraIndexedAttestation<P>) -> Self {
        let ElectraIndexedAttestation {
            attesting_indices,
            data,
            signature,
        } = indexed_attestation;

        Self {
            attesting_indices: attesting_indices.into(),
            data,
            signature,
        }
    }
}

impl<P: Preset> From<ElectraAttesterSlashing<P>> for AttesterSlashing<P> {
    fn from(attester_slashing: ElectraAttesterSlashing<P>) -> Self {
        let ElectraAttesterSlashing {
            attestation_1,
            attestation_2,
        } = attester_slashing;

        Self {
            attestation_1: attestation_1.into(),
            attestation_2: attestation_2.into(),
        }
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

    /// Builds an envelope with every list at its maximum length, except `transactions` and
    /// `block_access_list`, which stay empty: both are bounded by `MaxBytesPerTransaction`, so one
    /// full transaction is a gigabyte and a full list of them is a petabyte. Callers that need
    /// their size add it arithmetically.
    #[must_use]
    pub fn full() -> Self {
        Self {
            message: ExecutionPayloadEnvelope {
                payload: ExecutionPayload {
                    extra_data: Arc::new(ByteList::from(ContiguousList::full(u8::MAX))),
                    withdrawals: repeat_to_limit(
                        Withdrawal::default(),
                        P::MaxWithdrawalsPerPayload::USIZE,
                    ),
                    ..Default::default()
                },
                execution_requests: ExecutionRequests {
                    deposits: repeat_to_limit(
                        DepositRequest::default(),
                        P::GloasDepositRequestsBound::USIZE,
                    ),
                    withdrawals: repeat_to_limit(
                        WithdrawalRequest::default(),
                        P::MaxWithdrawalRequestsPerPayload::USIZE,
                    ),
                    consolidations: repeat_to_limit(
                        ConsolidationRequest::default(),
                        P::MaxConsolidationRequestsPerPayload::USIZE,
                    ),
                    builder_deposits: repeat_to_limit(
                        BuilderDepositRequest::default(),
                        P::MaxBuilderDepositRequestsPerPayload::USIZE,
                    ),
                    builder_exits: repeat_to_limit(
                        BuilderExitRequest::default(),
                        P::MaxBuilderExitRequestsPerPayload::USIZE,
                    ),
                },
                ..Default::default()
            },
            ..Default::default()
        }
    }
}

impl<P: Preset> SignedBlindedExecutionPayloadEnvelope<P> {
    pub fn unblind(
        self,
        payload_body: ExecutionPayloadBody<P>,
    ) -> Result<SignedExecutionPayloadEnvelope<P>, UnblindError> {
        let Self { message, signature } = self;

        Ok(SignedExecutionPayloadEnvelope {
            signature,
            message: ExecutionPayloadEnvelope {
                payload: message.payload_header.unblind(payload_body)?,
                execution_requests: message.execution_requests,
                builder_index: message.builder_index,
                beacon_block_root: message.beacon_block_root,
                parent_beacon_block_root: message.parent_beacon_block_root,
            },
        })
    }
}

impl<P: Preset> ExecutionPayloadHeader<P> {
    pub fn unblind(
        self,
        payload_body: ExecutionPayloadBody<P>,
    ) -> Result<ExecutionPayload<P>, UnblindError> {
        let ExecutionPayloadBody {
            transactions,
            withdrawals,
            block_access_list,
        } = payload_body;

        let withdrawals = withdrawals.ok_or(UnblindError::MissingWithdrawals)?;
        let block_access_list = block_access_list.ok_or(UnblindError::MissingBlockAccessList)?;

        Ok(ExecutionPayload {
            parent_hash: self.parent_hash,
            fee_recipient: self.fee_recipient,
            state_root: self.state_root,
            receipts_root: self.receipts_root,
            logs_bloom: self.logs_bloom,
            prev_randao: self.prev_randao,
            block_number: self.block_number,
            gas_limit: self.gas_limit,
            gas_used: self.gas_used,
            timestamp: self.timestamp,
            extra_data: self.extra_data,
            base_fee_per_gas: self.base_fee_per_gas,
            block_hash: self.block_hash,
            transactions,
            withdrawals,
            blob_gas_used: self.blob_gas_used,
            excess_blob_gas: self.excess_blob_gas,
            block_access_list,
            slot_number: self.slot_number,
        })
    }
}

impl<P: Preset> DataColumnSidecar<P> {
    #[must_use]
    pub fn with_max_blobs(max_blobs: usize) -> Self {
        Self {
            column: repeat_to_limit(Box::default(), max_blobs),
            kzg_proofs: repeat_to_limit(KzgProof::default(), max_blobs),
            ..Default::default()
        }
    }
}

#[expect(clippy::missing_fields_in_debug)]
impl<P: Preset> fmt::Debug for DataColumnSidecar<P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DataColumnSidecar")
            .field("index", &self.index)
            .field("beacon_block_root", &self.beacon_block_root)
            .field("slot", &self.slot)
            .finish()
    }
}

impl<P: Preset> CombinedPayloadAttestation<P> {
    pub fn data(&self) -> PayloadAttestationData {
        match self {
            Self::Attestation(payload_attestation) => payload_attestation.data,
            Self::Message(payload_attestation) => payload_attestation.data,
            Self::IzarMessage(payload_attestation) => payload_attestation.data,
        }
    }

    pub const fn message(&self) -> Option<&Arc<PayloadAttestationMessage>> {
        match self {
            Self::Attestation(_) | Self::IzarMessage(_) => None,
            Self::Message(message) => Some(message),
        }
    }
    /// The signer of a single payload attestation message.
    #[must_use]
    pub fn validator_index(&self) -> Option<ValidatorIndex> {
        match self {
            Self::Attestation(_) => None,
            Self::Message(message) => Some(message.validator_index),
            Self::IzarMessage(message) => Some(message.validator_index),
        }
    }
}

impl<P: Preset> SignedExecutionPayloadBid<P> {
    #[must_use]
    pub const fn blob_kzg_commitments(&self) -> &BlobKzgCommitments<P> {
        &self.message.blob_kzg_commitments
    }
}

impl<P: Preset> From<&SignedExecutionPayloadEnvelope<P>> for PayloadEnvelopeIdentifier {
    fn from(payload: &SignedExecutionPayloadEnvelope<P>) -> Self {
        let beacon_block_root = payload.block_root();
        let builder_index = payload.builder_index();

        Self {
            beacon_block_root,
            builder_index,
        }
    }
}

impl<P: Preset> From<&ExecutionPayload<P>> for ExecutionPayloadHeader<P> {
    fn from(value: &ExecutionPayload<P>) -> Self {
        Self {
            parent_hash: value.parent_hash,
            fee_recipient: value.fee_recipient,
            state_root: value.state_root,
            receipts_root: value.receipts_root,
            logs_bloom: value.logs_bloom,
            prev_randao: value.prev_randao,
            block_number: value.block_number,
            gas_limit: value.gas_limit,
            gas_used: value.gas_used,
            timestamp: value.timestamp,
            extra_data: value.extra_data.clone_arc(),
            base_fee_per_gas: value.base_fee_per_gas,
            block_hash: value.block_hash,
            transactions_root: value.transactions.hash_tree_root(),
            withdrawals_root: value.withdrawals.hash_tree_root(),
            blob_gas_used: value.blob_gas_used,
            excess_blob_gas: value.excess_blob_gas,
            block_access_list_root: value.block_access_list.hash_tree_root(),
            slot_number: value.slot_number,
        }
    }
}

impl<P: Preset> From<&ExecutionPayload<P>> for ExecutionPayloadBody<P> {
    fn from(payload: &ExecutionPayload<P>) -> Self {
        Self {
            transactions: payload.transactions.clone_arc(),
            withdrawals: Some(payload.withdrawals.clone()),
            block_access_list: Some(payload.block_access_list.clone_arc()),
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

#[cfg(test)]
mod tests {
    use crate::{preset::Mainnet, traits::ExecutionPayloadEnvelope as _};

    use super::*;

    // Signature verification of a blinded envelope relies on this.
    #[test]
    fn blinded_envelope_message_has_same_root_as_full() {
        let full = SignedExecutionPayloadEnvelope::<Mainnet>::full();
        let blinded = SignedBlindedExecutionPayloadEnvelope::from(full.clone());

        assert_eq!(
            blinded.message.hash_tree_root(),
            full.message.hash_tree_root(),
        );
        assert_eq!(
            blinded.message.withdrawals_root(),
            full.message.withdrawals_root(),
        );
    }
}
