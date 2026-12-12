use std::sync::Arc;

use bls::PublicKeyBytes;
use serde::{Deserialize, Serialize};
use ssz::{BitVector, ByteVector, ContiguousList, Hc, Ssz};
use typenum::U72;
use xmss::{Bytes36, XmssPublicKey, XmssSignature};

use crate::{
    deneb::primitives::{Blob, KzgProof},
    gloas::{
        containers::{
            ExecutionPayload, ExecutionPayloadBid, ExecutionPayloadHeader, PayloadAttestationData,
            ProposerPreferences,
        },
        primitives::{
            AggregationBits, AttestingIndices, BuilderDepositRequests, BuilderExitRequests,
            BuilderIndex, ConsolidationRequests, DepositRequests, WithdrawalRequests,
        },
    },
    phase0::{
        containers::{AttestationData, BeaconBlockHeader},
        primitives::{CommitteeIndex, Epoch, ExecutionAddress, Gwei, H256, Slot, ValidatorIndex},
    },
    pq::primitives::{
        Attestations, AttesterSlashings, AttestingSetIndices, BuilderPqRegistrationRequests,
        BuilderPreregistrationRequests, ProposerSlashings, ValidatorPqRegistrationRequests,
        ValidatorPreregistrationRequests, VoluntaryExitRequests, VrfProof, VrfRoot, XmssSignatures,
    },
    preset::Preset,
};

#[derive(Clone, PartialEq, Eq, Default, Debug, Deserialize, Serialize, Ssz)]
#[serde(bound = "", deny_unknown_fields)]
#[ssz(stable(active = [1; 4]))]
pub struct Attestation<P: Preset> {
    pub aggregation_bits: AggregationBits<P>,
    pub data: AttestationData,
    pub signature: XmssSignatures<P>,
    pub committee_bits: BitVector<P::MaxCommitteesPerSlot>,
}

#[derive(Clone, PartialEq, Eq, Debug, Deserialize, Serialize, Ssz)]
#[serde(bound = "", deny_unknown_fields)]
pub struct AttesterSlashing<P: Preset> {
    pub attestation_1: IndexedAttestation<P>,
    pub attestation_2: IndexedAttestation<P>,
}

#[derive(Clone, PartialEq, Eq, Default, Debug, Deserialize, Serialize, Ssz)]
#[serde(bound = "", deny_unknown_fields)]
#[ssz(stable(active = [1; 3]))]
pub struct IndexedAttestation<P: Preset> {
    #[serde(with = "serde_utils::string_or_native_sequence")]
    pub attesting_indices: AttestingIndices<P>,
    pub data: AttestationData,
    pub signature: XmssSignatures<P>,
}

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
#[ssz(stable(active = [1, 0, 1, 1, 1, 1, 0, 0, 0, 0, 1, 0, 1]))]
pub struct BeaconBlockBody<P: Preset> {
    // A `VrfProof` is over 1 KiB, so it is kept out of line like `ExecutionPayload.extra_data`.
    pub randao_reveal: Arc<VrfProof>,
    pub graffiti: H256,
    pub proposer_slashings: ProposerSlashings<P>,
    pub attester_slashings: AttesterSlashings<P>,
    pub attestations: Attestations<P>,
    pub signed_execution_payload_bid: SignedExecutionPayloadBid<P>,
    pub parent_execution_requests: ExecutionRequests<P>,
}

#[derive(Clone, PartialEq, Eq, Default, Debug, Deserialize, Serialize, Ssz)]
#[serde(deny_unknown_fields)]
pub struct Builder {
    pub pubkey: XmssPublicKey,
    #[serde(with = "serde_utils::string_or_native")]
    pub version: u8,
    pub execution_address: ExecutionAddress,
    #[serde(with = "serde_utils::string_or_native")]
    pub balance: Gwei,
    #[serde(with = "serde_utils::string_or_native")]
    pub deposit_epoch: Epoch,
    #[serde(with = "serde_utils::string_or_native")]
    pub withdrawable_epoch: Epoch,
}

#[derive(Clone, Copy, PartialEq, Eq, Default, Debug, Deserialize, Serialize, Ssz)]
#[serde(deny_unknown_fields)]
pub struct BuilderPreregistration {
    pub pubkey: XmssPublicKey,
    pub withdrawal_credentials: H256,
    #[serde(with = "serde_utils::string_or_native")]
    pub expiry_epoch: Epoch,
}

#[derive(Clone, Copy, PartialEq, Eq, Default, Debug, Deserialize, Serialize, Ssz)]
#[serde(deny_unknown_fields)]
pub struct BuilderPreregistrationRequest {
    pub pubkey: XmssPublicKey,
    pub withdrawal_credentials: H256,
}

/// Heze's `BuilderPQRegistrationRequest`. PQ keeps its place in `ExecutionRequests` and ignores
/// it.
#[derive(Clone, Copy, PartialEq, Eq, Default, Debug, Deserialize, Serialize, Ssz)]
#[serde(deny_unknown_fields)]
pub struct BuilderPqRegistrationRequest {
    pub source_address: ExecutionAddress,
    pub builder_pubkey: PublicKeyBytes,
    pub pq_data: Bytes36,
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

/// Heze's `ExecutionRequests`, which the bid of a full parent from before the upgrade commits to.
#[derive(Clone, PartialEq, Eq, Default, Debug, Ssz)]
#[ssz(derive_read = false, derive_size = false, derive_write = false, stable(active = [1; 7]))]
pub struct HezeExecutionRequests<P: Preset> {
    pub deposits: DepositRequests,
    pub withdrawals: WithdrawalRequests<P>,
    pub consolidations: ConsolidationRequests<P>,
    pub builder_deposits: BuilderDepositRequests<P>,
    pub builder_exits: BuilderExitRequests<P>,
    pub validator_pq_registrations: ValidatorPqRegistrationRequests<P>,
    pub builder_pq_registrations: BuilderPqRegistrationRequests<P>,
}

#[derive(Clone, PartialEq, Eq, Default, Debug, Deserialize, Serialize, Ssz)]
#[serde(bound = "", deny_unknown_fields)]
#[ssz(stable(active = [1; 10]))]
pub struct ExecutionRequests<P: Preset> {
    pub deposits: DepositRequests,
    pub withdrawals: WithdrawalRequests<P>,
    pub consolidations: ConsolidationRequests<P>,
    pub builder_deposits: BuilderDepositRequests<P>,
    pub builder_exits: BuilderExitRequests<P>,
    pub validator_pq_registrations: ValidatorPqRegistrationRequests<P>,
    pub builder_pq_registrations: BuilderPqRegistrationRequests<P>,
    pub validator_preregistrations: ValidatorPreregistrationRequests<P>,
    pub builder_preregistrations: BuilderPreregistrationRequests<P>,
    pub voluntary_exits: VoluntaryExitRequests<P>,
}

#[derive(Clone, PartialEq, Eq, Debug, Default, Deserialize, Hash, Serialize, Ssz)]
#[serde(bound = "", deny_unknown_fields)]
pub struct PayloadAttestationMessage {
    #[serde(with = "serde_utils::string_or_native")]
    pub validator_index: ValidatorIndex,
    pub data: PayloadAttestationData,
    pub signature: XmssSignature,
}

#[derive(Clone, PartialEq, Eq, Default, Debug, Deserialize, Serialize, Ssz)]
#[serde(deny_unknown_fields)]
pub struct ProposerSlashing {
    pub signed_header_1: SignedBeaconBlockHeader,
    pub signed_header_2: SignedBeaconBlockHeader,
}

#[derive(Clone, PartialEq, Eq, Debug, Deserialize, Serialize, Ssz)]
#[serde(bound = "", deny_unknown_fields)]
pub struct SignedBeaconBlock<P: Preset> {
    pub message: Hc<BeaconBlock<P>>,
    pub signature: XmssSignature,
}

#[derive(Clone, PartialEq, Eq, Default, Debug, Deserialize, Serialize, Ssz)]
#[serde(deny_unknown_fields)]
pub struct SignedBeaconBlockHeader {
    pub message: BeaconBlockHeader,
    pub signature: XmssSignature,
}

#[derive(Clone, PartialEq, Eq, Debug, Default, Deserialize, Serialize, Ssz)]
#[serde(bound = "", deny_unknown_fields)]
pub struct SignedExecutionPayloadBid<P: Preset> {
    pub message: ExecutionPayloadBid<P>,
    pub signature: XmssSignature,
}

#[derive(Clone, PartialEq, Eq, Debug, Default, Deserialize, Serialize, Ssz)]
#[serde(bound = "", deny_unknown_fields)]
pub struct SignedExecutionPayloadEnvelope<P: Preset> {
    pub message: ExecutionPayloadEnvelope<P>,
    pub signature: XmssSignature,
}

#[derive(Clone, PartialEq, Eq, Debug, Default, Ssz)]
pub struct SignedBlindedExecutionPayloadEnvelope<P: Preset> {
    pub message: BlindedExecutionPayloadEnvelope<P>,
    pub signature: XmssSignature,
}

#[derive(Clone, PartialEq, Eq, Debug, Default, Deserialize, Serialize, Ssz)]
#[serde(bound = "", deny_unknown_fields)]
pub struct SignedExecutionPayloadEnvelopeContents<P: Preset> {
    pub signed_execution_payload_envelope: SignedExecutionPayloadEnvelope<P>,
    pub kzg_proofs: ContiguousList<KzgProof, P::MaxCellProofsPerBlock>,
    pub blobs: ContiguousList<Blob<P>, P::MaxBlobCommitmentsPerBlock>,
}

#[derive(Clone, PartialEq, Eq, Debug, Default, Deserialize, Serialize, Ssz)]
#[serde(bound = "", deny_unknown_fields)]
pub struct SignedProposerPreferences {
    pub message: ProposerPreferences,
    pub signature: XmssSignature,
}

#[derive(Clone, PartialEq, Eq, Debug, Default, Deserialize, Hash, Serialize, Ssz)]
#[serde(deny_unknown_fields)]
pub struct SingleAttestation {
    #[serde(with = "serde_utils::string_or_native")]
    pub committee_index: CommitteeIndex,
    #[serde(with = "serde_utils::string_or_native")]
    pub attester_index: ValidatorIndex,
    pub data: AttestationData,
    pub signature: XmssSignature,
}

#[derive(Clone, Copy, PartialEq, Eq, Default, Debug, Deserialize, Serialize, Ssz)]
#[serde(deny_unknown_fields)]
pub struct Validator {
    pub pubkey: XmssPublicKey,
    pub vrf_root: VrfRoot,
    pub withdrawal_credentials: H256,
    #[serde(with = "serde_utils::string_or_native")]
    pub effective_balance: Gwei,
    pub slashed: bool,
    #[serde(with = "serde_utils::string_or_native")]
    pub activation_eligibility_epoch: Epoch,
    #[serde(with = "serde_utils::string_or_native")]
    pub activation_epoch: Epoch,
    #[serde(with = "serde_utils::string_or_native")]
    pub exit_epoch: Epoch,
    #[serde(with = "serde_utils::string_or_native")]
    pub withdrawable_epoch: Epoch,
}

/// Heze's `ValidatorPQRegistrationRequest`. PQ keeps its place in `ExecutionRequests` and ignores
/// it.
#[derive(Clone, PartialEq, Eq, Default, Debug, Deserialize, Serialize, Ssz)]
#[serde(deny_unknown_fields)]
pub struct ValidatorPqRegistrationRequest {
    pub source_address: ExecutionAddress,
    pub validator_pubkey: PublicKeyBytes,
    pub pq_data: ByteVector<U72>,
}

#[derive(Clone, Copy, PartialEq, Eq, Default, Debug, Deserialize, Serialize, Ssz)]
#[serde(deny_unknown_fields)]
pub struct ValidatorPreregistration {
    pub pubkey: XmssPublicKey,
    pub withdrawal_credentials: H256,
    pub vrf_root: VrfRoot,
    #[serde(with = "serde_utils::string_or_native")]
    pub expiry_epoch: Epoch,
}

#[derive(Clone, Copy, PartialEq, Eq, Default, Debug, Deserialize, Serialize, Ssz)]
#[serde(deny_unknown_fields)]
pub struct ValidatorPreregistrationRequest {
    pub pubkey: XmssPublicKey,
    pub withdrawal_credentials: H256,
    pub vrf_root: VrfRoot,
}

#[derive(Clone, Copy, PartialEq, Eq, Default, Debug, Deserialize, Serialize, Ssz)]
#[serde(deny_unknown_fields)]
pub struct VoluntaryExitRequest {
    pub pubkey: XmssPublicKey,
}

#[derive(Clone, PartialEq, Eq, Default, Debug, Deserialize, Serialize, Ssz)]
#[serde(bound = "", deny_unknown_fields)]
pub struct AttestingSet<P: Preset> {
    #[serde(with = "serde_utils::string_or_native")]
    pub epoch: Epoch,
    #[serde(with = "serde_utils::string_or_native_sequence")]
    pub core: AttestingSetIndices<P>,
    #[serde(with = "serde_utils::string_or_native_sequence")]
    pub orbit: AttestingSetIndices<P>,
    #[serde(with = "serde_utils::string_or_native")]
    pub orbit_candidate_count: u64,
}
