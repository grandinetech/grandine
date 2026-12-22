use bls::{PublicKeyBytes, SignatureBytes};
use serde::{Deserialize, Serialize};
use ssz::{Hc, Ssz};

use crate::{
    altair::containers::SyncAggregate,
    gloas::{
        containers::{ExecutionPayload, ExecutionPayloadHeader, SignedExecutionPayloadBid},
        primitives::{
            Attestations, AttesterSlashings, BlsToExecutionChanges, BuilderDepositRequests,
            BuilderExitRequests, BuilderIndex, ConsolidationRequests, DepositRequests,
            PayloadAttestations, ProposerSlashings, VoluntaryExits, WithdrawalRequests,
        },
    },
    heze::primitives::{
        BuilderPqRegistrationRequests, Bytes40, Bytes80, ValidatorPqRegistrationRequests,
    },
    phase0::primitives::{ExecutionAddress, H256, Slot, ValidatorIndex},
    preset::Preset,
};

#[derive(Clone, PartialEq, Eq, Debug, Default, Deserialize, Serialize, Ssz)]
#[serde(bound = "", deny_unknown_fields)]
pub struct BeaconBlock<P: Preset> {
    #[serde(with = "serde_utils::string_or_native")]
    pub slot: Slot,
    #[serde(with = "serde_utils::string_or_native")]
    pub proposer_index: ValidatorIndex,
    pub parent_root: H256,
    pub state_root: H256,
    pub body: BeaconBlockBody<P>,
}

#[derive(Clone, PartialEq, Eq, Debug, Default, Deserialize, Serialize, Ssz)]
#[serde(bound = "", deny_unknown_fields)]
#[ssz(stable(active = [1, 0, 1, 1, 1, 1, 0, 1, 1, 1, 1, 1, 1]))]
pub struct BeaconBlockBody<P: Preset> {
    pub randao_reveal: SignatureBytes,
    pub graffiti: H256,
    pub proposer_slashings: ProposerSlashings<P>,
    pub attester_slashings: AttesterSlashings<P>,
    pub attestations: Attestations<P>,
    pub voluntary_exits: VoluntaryExits<P>,
    pub sync_aggregate: SyncAggregate<P>,
    pub bls_to_execution_changes: BlsToExecutionChanges<P>,
    pub signed_execution_payload_bid: SignedExecutionPayloadBid<P>,
    pub payload_attestations: PayloadAttestations<P>,
    pub parent_execution_requests: ExecutionRequests<P>,
}

#[derive(Clone, Copy, PartialEq, Eq, Default, Debug, Deserialize, Serialize, Ssz)]
#[serde(deny_unknown_fields)]
pub struct BuilderPqRegistration {
    pub builder_pubkey: PublicKeyBytes,
    pub pq_data: Bytes40,
    #[serde(with = "serde_utils::string_or_native")]
    pub slot: Slot,
}

#[derive(Clone, Copy, PartialEq, Eq, Default, Debug, Deserialize, Serialize, Ssz)]
#[serde(deny_unknown_fields)]
pub struct BuilderPqRegistrationRequest {
    pub source_address: ExecutionAddress,
    pub builder_pubkey: PublicKeyBytes,
    pub pq_data: Bytes40,
}

#[derive(Clone, PartialEq, Eq, Debug, Default, Deserialize, Serialize, Ssz)]
#[serde(bound = "", deny_unknown_fields)]
#[ssz(stable(active = [1; 5]))]
pub struct ExecutionPayloadEnvelope<P: Preset> {
    pub payload: ExecutionPayload<P>,
    pub execution_requests: ExecutionRequests<P>,
    #[serde(with = "serde_utils::string_or_native")]
    pub builder_index: BuilderIndex,
    pub beacon_block_root: H256,
    pub parent_beacon_block_root: H256,
}

#[derive(Clone, PartialEq, Eq, Debug, Default, Ssz)]
#[ssz(stable(active = [1; 5]))]
pub struct BlindedExecutionPayloadEnvelope<P: Preset> {
    pub payload_header: ExecutionPayloadHeader<P>,
    pub execution_requests: ExecutionRequests<P>,
    pub builder_index: BuilderIndex,
    pub beacon_block_root: H256,
    pub parent_beacon_block_root: H256,
}

#[derive(Clone, PartialEq, Eq, Default, Debug, Deserialize, Serialize, Ssz)]
#[serde(bound = "", deny_unknown_fields)]
#[ssz(stable(active = [1; 7]))]
pub struct ExecutionRequests<P: Preset> {
    pub deposits: DepositRequests,
    pub withdrawals: WithdrawalRequests<P>,
    pub consolidations: ConsolidationRequests<P>,
    pub builder_deposits: BuilderDepositRequests<P>,
    pub builder_exits: BuilderExitRequests<P>,
    pub validator_pq_registrations: ValidatorPqRegistrationRequests<P>,
    pub builder_pq_registrations: BuilderPqRegistrationRequests<P>,
}

#[derive(Clone, PartialEq, Eq, Debug, Deserialize, Serialize, Ssz)]
#[serde(bound = "", deny_unknown_fields)]
pub struct SignedBeaconBlock<P: Preset> {
    pub message: Hc<BeaconBlock<P>>,
    pub signature: SignatureBytes,
}

#[derive(Clone, PartialEq, Eq, Debug, Default, Deserialize, Serialize, Ssz)]
#[serde(bound = "", deny_unknown_fields)]
pub struct SignedExecutionPayloadEnvelope<P: Preset> {
    pub message: ExecutionPayloadEnvelope<P>,
    pub signature: SignatureBytes,
}

#[derive(Clone, PartialEq, Eq, Debug, Default, Ssz)]
pub struct SignedBlindedExecutionPayloadEnvelope<P: Preset> {
    pub message: BlindedExecutionPayloadEnvelope<P>,
    pub signature: SignatureBytes,
}

#[derive(Clone, Copy, PartialEq, Eq, Default, Debug, Deserialize, Serialize, Ssz)]
#[serde(deny_unknown_fields)]
pub struct ValidatorPqRegistration {
    #[serde(with = "serde_utils::string_or_native")]
    pub validator_index: ValidatorIndex,
    pub pq_data: Bytes80,
    #[serde(with = "serde_utils::string_or_native")]
    pub target_index: ValidatorIndex,
    #[serde(with = "serde_utils::string_or_native")]
    pub sweep_threshold: u16,
    #[serde(with = "serde_utils::string_or_native")]
    pub slot: Slot,
}

#[derive(Clone, Copy, PartialEq, Eq, Default, Debug, Deserialize, Serialize, Ssz)]
#[serde(deny_unknown_fields)]
pub struct ValidatorPqRegistrationRequest {
    pub source_address: ExecutionAddress,
    pub validator_pubkey: PublicKeyBytes,
    pub pq_data: Bytes80,
    #[serde(with = "serde_utils::string_or_native")]
    pub sweep_threshold: u16,
}
