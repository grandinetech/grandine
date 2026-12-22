use bls::SignatureBytes;
use serde::{Deserialize, Serialize};
use types::{phase0::primitives::H256, preset::Preset};

use crate::types::{ForkInfo, SigningMessage};

#[derive(Debug, Serialize)]
#[serde(bound = "")]
pub struct SigningRequest<'block, P: Preset> {
    // `type` is a keyword in Rust.
    #[serde(rename = "type")]
    message_type: MessageType,
    #[serde(skip_serializing_if = "Option::is_none")]
    fork_info: Option<ForkInfo>,
    #[serde(rename = "signingRoot")]
    signing_root: H256,
    #[serde(flatten)]
    message: SigningMessage<'block, P>,
}

impl<'block, P: Preset> SigningRequest<'block, P> {
    pub const fn new(
        message: SigningMessage<'block, P>,
        signing_root: H256,
        fork_info: Option<ForkInfo>,
    ) -> Self {
        let message_type = match message {
            SigningMessage::AggregationSlot { .. } => MessageType::AggregationSlot,
            SigningMessage::AggregateAndProof(_) => MessageType::AggregateAndProof,
            SigningMessage::Attestation(_) => MessageType::Attestation,
            SigningMessage::BeaconBlock { .. } => MessageType::BlockV2,
            SigningMessage::ExecutionPayloadEnvelope(_) => MessageType::ExecutionPayloadEnvelope,
            SigningMessage::RandaoReveal { .. } => MessageType::RandaoReveal,
            SigningMessage::PayloadAttestationMessage(_) => MessageType::PayloadAttestationMessage,
            SigningMessage::SyncCommitteeMessage { .. } => MessageType::SyncCommitteeMessage,
            SigningMessage::SyncAggregatorSelectionData(_) => {
                MessageType::SyncCommitteeSelectionProof
            }
            SigningMessage::ContributionAndProof(_) => {
                MessageType::SyncCommitteeContributionAndProof
            }
            SigningMessage::ValidatorRegistration(_) => MessageType::ValidatorRegistration,
            SigningMessage::VoluntaryExit(_) => MessageType::VoluntaryExit,
            SigningMessage::ProposerPreferences(_) => MessageType::ProposerPreferences,
            SigningMessage::BuilderRequestAuth(_) => MessageType::BuilderRequestAuth,
        };

        Self {
            message_type,
            fork_info,
            signing_root,
            message,
        }
    }
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
#[cfg_attr(test, derive(Clone, Copy, Deserialize))]
enum MessageType {
    AggregationSlot,
    AggregateAndProof,
    Attestation,
    BlockV2,
    ExecutionPayloadEnvelope,
    RandaoReveal,
    PayloadAttestationMessage,
    SyncCommitteeMessage,
    SyncCommitteeSelectionProof,
    SyncCommitteeContributionAndProof,
    ValidatorRegistration,
    VoluntaryExit,
    ProposerPreferences,
    BuilderRequestAuth,
}

#[derive(Debug, Deserialize)]
pub struct SigningResponse {
    pub signature: SignatureBytes,
}

#[cfg(test)]
mod tests {
    use builder_api::gloas::containers::BuilderRequestAuth;
    use serde_json::json;
    use types::{
        gloas::containers::{
            ExecutionPayloadEnvelope, PayloadAttestationData, ProposerPreferences,
        },
        phase0::primitives::ExecutionAddress,
        preset::Mainnet,
    };

    use super::*;

    // This exists mainly to ensure `MessageType::BlockV2` is renamed correctly.
    #[test]
    fn message_type_is_serialized_correctly() {
        assert_eq!(
            serde_aux::serde_introspection::serde_introspect::<MessageType>(),
            [
                "AGGREGATION_SLOT",
                "AGGREGATE_AND_PROOF",
                "ATTESTATION",
                "BLOCK_V2",
                "EXECUTION_PAYLOAD_ENVELOPE",
                "RANDAO_REVEAL",
                "PAYLOAD_ATTESTATION_MESSAGE",
                "SYNC_COMMITTEE_MESSAGE",
                "SYNC_COMMITTEE_SELECTION_PROOF",
                "SYNC_COMMITTEE_CONTRIBUTION_AND_PROOF",
                "VALIDATOR_REGISTRATION",
                "VOLUNTARY_EXIT",
                "PROPOSER_PREFERENCES",
                "BUILDER_REQUEST_AUTH",
            ],
        );
    }

    // from <https://github.com/ethereum/remote-signing-api/blob/master/signing/paths/sign.yaml>
    #[test]
    fn builder_request_auth_request_matches_the_remote_signing_api() {
        let builder_request_auth = BuilderRequestAuth {
            data: b"builder.example.org"
                .to_vec()
                .try_into()
                .expect("auth data fits in MaxBuilderAuthDataSize"),
            slot: 32,
        };

        let request = SigningRequest::<Mainnet>::new(
            SigningMessage::from(builder_request_auth),
            H256::zero(),
            None,
        );

        assert_eq!(
            serde_json::to_value(request).expect("request should serialize"),
            json!({
                "type": "BUILDER_REQUEST_AUTH",
                "signingRoot": "0x0000000000000000000000000000000000000000000000000000000000000000",
                "builder_request_auth": {
                    "version": "GLOAS",
                    "data": {
                        "data": "0x6275696c6465722e6578616d706c652e6f7267",
                        "slot": "32",
                    },
                },
            }),
        );
    }

    #[test]
    fn execution_payload_envelope_request_matches_the_remote_signing_api() {
        let envelope = ExecutionPayloadEnvelope::<Mainnet> {
            builder_index: 7,
            ..ExecutionPayloadEnvelope::default()
        };

        let combined = types::combined::ExecutionPayloadEnvelope::from(envelope.clone());
        let request = SigningRequest::new(SigningMessage::from(&combined), H256::zero(), None);
        let request = serde_json::to_value(request).expect("request should serialize");

        assert_eq!(request["type"], "EXECUTION_PAYLOAD_ENVELOPE");
        assert_eq!(request["execution_payload_envelope"]["version"], "GLOAS");
        assert_eq!(
            request["execution_payload_envelope"]["data"],
            serde_json::to_value(&envelope).expect("envelope should serialize"),
        );
    }

    #[test]
    fn payload_attestation_message_request_matches_the_remote_signing_api() {
        let data = PayloadAttestationData {
            beacon_block_root: H256::repeat_byte(1),
            slot: 8,
            payload_present: true,
            blob_data_available: false,
        };

        let request =
            SigningRequest::<Mainnet>::new(SigningMessage::from(data), H256::zero(), None);

        assert_eq!(
            serde_json::to_value(request).expect("request should serialize"),
            json!({
                "type": "PAYLOAD_ATTESTATION_MESSAGE",
                "signingRoot": "0x0000000000000000000000000000000000000000000000000000000000000000",
                "payload_attestation_message": {
                    "version": "GLOAS",
                    "data": {
                        "beacon_block_root": "0x0101010101010101010101010101010101010101010101010101010101010101",
                        "slot": "8",
                        "payload_present": true,
                        "blob_data_available": false,
                    },
                },
            }),
        );
    }

    #[test]
    fn proposer_preferences_request_matches_the_remote_signing_api() {
        let preferences = ProposerPreferences {
            dependent_root: H256::repeat_byte(2),
            proposal_slot: 49,
            validator_index: 10,
            fee_recipient: ExecutionAddress::repeat_byte(3),
            target_gas_limit: 60_000_000,
        };

        let request =
            SigningRequest::<Mainnet>::new(SigningMessage::from(preferences), H256::zero(), None);

        assert_eq!(
            serde_json::to_value(request).expect("request should serialize"),
            json!({
                "type": "PROPOSER_PREFERENCES",
                "signingRoot": "0x0000000000000000000000000000000000000000000000000000000000000000",
                "proposer_preferences": {
                    "version": "GLOAS",
                    "data": {
                        "dependent_root": "0x0202020202020202020202020202020202020202020202020202020202020202",
                        "proposal_slot": "49",
                        "validator_index": "10",
                        "fee_recipient": "0x0303030303030303030303030303030303030303",
                        "target_gas_limit": "60000000",
                    },
                },
            }),
        );
    }
}
