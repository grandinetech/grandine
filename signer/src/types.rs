use bls::PublicKeyBytes;
use builder_api::{
    gloas::containers::BuilderRequestAuth, unphased::containers::ValidatorRegistrationV1,
};
use serde::Serialize;
use ssz::Hc;
use strum::IntoStaticStr;
pub use types::nonstandard::ForkInfo;
use types::{
    altair::containers::{
        BeaconBlock as AltairBeaconBlock, ContributionAndProof, SyncAggregatorSelectionData,
    },
    bellatrix::containers::BeaconBlock as BellatrixBeaconBlock,
    capella::containers::BeaconBlock as CapellaBeaconBlock,
    combined::{
        AggregateAndProof, BeaconBlock as CombinedBeaconBlock,
        BlindedBeaconBlock as CombinedBlindedBeaconBlock,
        ExecutionPayloadEnvelope as CombinedExecutionPayloadEnvelope,
    },
    deneb::containers::{
        BeaconBlock as DenebBeaconBlock, BlindedBeaconBlock as DenebBlindedBeaconBlock,
    },
    electra::containers::{
        BeaconBlock as ElectraBeaconBlock, BlindedBeaconBlock as ElectraBlindedBeaconBlock,
    },
    fulu::containers::{
        BeaconBlock as FuluBeaconBlock, BlindedBeaconBlock as FuluBlindedBeaconBlock,
    },
    gloas::containers::{
        BeaconBlock as GloasBeaconBlock, ExecutionPayloadEnvelope as GloasExecutionPayloadEnvelope,
        PayloadAttestationData, ProposerPreferences,
    },
    heze::containers::ExecutionPayloadEnvelope as HezeExecutionPayloadEnvelope,
    izar::containers::ExecutionPayloadEnvelope as IzarExecutionPayloadEnvelope,
    phase0::{
        containers::{
            AttestationData, BeaconBlock as Phase0BeaconBlock, BeaconBlockHeader, VoluntaryExit,
        },
        primitives::{Epoch, H256, Slot},
    },
    preset::Preset,
    traits::BeaconBlock as _,
};

#[derive(Debug)]
pub struct SigningTriple<'block, P: Preset> {
    pub message: SigningMessage<'block, P>,
    pub signing_root: H256,
    pub public_key: PublicKeyBytes,
}

#[derive(Debug, IntoStaticStr, Serialize)]
#[serde(bound = "", rename_all = "snake_case")]
#[strum(serialize_all = "snake_case")]
pub enum SigningMessage<'block, P: Preset> {
    AggregationSlot {
        #[serde(with = "serde_utils::string_or_native")]
        slot: Slot,
    },
    AggregateAndProof(Box<AggregateAndProof<P>>),
    Attestation(AttestationData),
    BeaconBlock(SigningBlock<'block, P>),
    ExecutionPayloadEnvelope(VersionedExecutionPayloadEnvelope<'block, P>),
    RandaoReveal {
        #[serde(with = "serde_utils::string_or_native")]
        epoch: Epoch,
    },
    PayloadAttestationMessage(VersionedPayloadAttestationData),
    SyncCommitteeMessage {
        beacon_block_root: H256,
        #[serde(with = "serde_utils::string_or_native")]
        slot: Slot,
    },
    SyncAggregatorSelectionData(SyncAggregatorSelectionData),
    ContributionAndProof(ContributionAndProof<P>),
    ValidatorRegistration(ValidatorRegistrationV1),
    VoluntaryExit(VoluntaryExit),
    ProposerPreferences(VersionedProposerPreferences),
    BuilderRequestAuth(VersionedBuilderRequestAuth),
}

impl<P: Preset> From<BuilderRequestAuth> for SigningMessage<'_, P> {
    fn from(builder_request_auth: BuilderRequestAuth) -> Self {
        Self::BuilderRequestAuth(VersionedBuilderRequestAuth::Gloas(builder_request_auth))
    }
}

/// `BuilderRequestAuth` tagged with the fork it belongs to, as the remote signing API expects.
#[derive(Debug, Serialize)]
#[serde(tag = "version", content = "data", rename_all = "UPPERCASE")]
pub enum VersionedBuilderRequestAuth {
    Gloas(BuilderRequestAuth),
}

impl<'block, P: Preset> From<&'block CombinedExecutionPayloadEnvelope<P>>
    for SigningMessage<'block, P>
{
    fn from(envelope: &'block CombinedExecutionPayloadEnvelope<P>) -> Self {
        let envelope = match envelope {
            CombinedExecutionPayloadEnvelope::Gloas(envelope) => {
                VersionedExecutionPayloadEnvelope::Gloas(envelope)
            }
            CombinedExecutionPayloadEnvelope::Heze(envelope) => {
                VersionedExecutionPayloadEnvelope::Heze(envelope)
            }
            CombinedExecutionPayloadEnvelope::Izar(envelope) => {
                VersionedExecutionPayloadEnvelope::Izar(envelope)
            }
        };

        Self::ExecutionPayloadEnvelope(envelope)
    }
}

/// `ExecutionPayloadEnvelope` tagged with its fork, as the remote signing API expects.
#[derive(Debug, Serialize)]
#[serde(
    bound = "",
    tag = "version",
    content = "data",
    rename_all = "UPPERCASE"
)]
pub enum VersionedExecutionPayloadEnvelope<'block, P: Preset> {
    Gloas(&'block GloasExecutionPayloadEnvelope<P>),
    Heze(&'block HezeExecutionPayloadEnvelope<P>),
    Izar(&'block IzarExecutionPayloadEnvelope<P>),
}

impl<P: Preset> From<PayloadAttestationData> for SigningMessage<'_, P> {
    fn from(data: PayloadAttestationData) -> Self {
        Self::PayloadAttestationMessage(VersionedPayloadAttestationData::Gloas(data))
    }
}

/// `PayloadAttestationData` tagged with its fork, as the remote signing API expects.
#[derive(Debug, Serialize)]
#[serde(tag = "version", content = "data", rename_all = "UPPERCASE")]
pub enum VersionedPayloadAttestationData {
    Gloas(PayloadAttestationData),
}

impl<P: Preset> From<ProposerPreferences> for SigningMessage<'_, P> {
    fn from(preferences: ProposerPreferences) -> Self {
        Self::ProposerPreferences(VersionedProposerPreferences::Gloas(preferences))
    }
}

/// `ProposerPreferences` tagged with its fork, as the remote signing API expects.
#[derive(Debug, Serialize)]
#[serde(tag = "version", content = "data", rename_all = "UPPERCASE")]
pub enum VersionedProposerPreferences {
    Gloas(ProposerPreferences),
}

impl<'block, P: Preset> From<&'block Hc<Phase0BeaconBlock<P>>> for SigningMessage<'block, P> {
    fn from(block: &'block Hc<Phase0BeaconBlock<P>>) -> Self {
        Self::BeaconBlock(SigningBlock::Phase0 { block })
    }
}

impl<'block, P: Preset> From<&'block Hc<AltairBeaconBlock<P>>> for SigningMessage<'block, P> {
    fn from(block: &'block Hc<AltairBeaconBlock<P>>) -> Self {
        Self::BeaconBlock(SigningBlock::Altair { block })
    }
}

impl<P: Preset> From<&Hc<BellatrixBeaconBlock<P>>> for SigningMessage<'_, P> {
    fn from(block: &Hc<BellatrixBeaconBlock<P>>) -> Self {
        let block_header = block.to_header();
        Self::BeaconBlock(SigningBlock::Bellatrix { block_header })
    }
}

impl<P: Preset> From<&Hc<CapellaBeaconBlock<P>>> for SigningMessage<'_, P> {
    fn from(block: &Hc<CapellaBeaconBlock<P>>) -> Self {
        let block_header = block.to_header();
        Self::BeaconBlock(SigningBlock::Capella { block_header })
    }
}

impl<P: Preset> From<&Hc<DenebBeaconBlock<P>>> for SigningMessage<'_, P> {
    fn from(block: &Hc<DenebBeaconBlock<P>>) -> Self {
        let block_header = block.to_header();
        Self::BeaconBlock(SigningBlock::Deneb { block_header })
    }
}

impl<P: Preset> From<&DenebBlindedBeaconBlock<P>> for SigningMessage<'_, P> {
    fn from(blinded_block: &DenebBlindedBeaconBlock<P>) -> Self {
        let block_header = blinded_block.to_header();
        Self::BeaconBlock(SigningBlock::Deneb { block_header })
    }
}

impl<P: Preset> From<&Hc<ElectraBeaconBlock<P>>> for SigningMessage<'_, P> {
    fn from(block: &Hc<ElectraBeaconBlock<P>>) -> Self {
        let block_header = block.to_header();
        Self::BeaconBlock(SigningBlock::Electra { block_header })
    }
}

impl<P: Preset> From<&ElectraBlindedBeaconBlock<P>> for SigningMessage<'_, P> {
    fn from(blinded_block: &ElectraBlindedBeaconBlock<P>) -> Self {
        let block_header = blinded_block.to_header();
        Self::BeaconBlock(SigningBlock::Electra { block_header })
    }
}

impl<P: Preset> From<&Hc<FuluBeaconBlock<P>>> for SigningMessage<'_, P> {
    fn from(block: &Hc<FuluBeaconBlock<P>>) -> Self {
        let block_header = block.to_header();
        Self::BeaconBlock(SigningBlock::Fulu { block_header })
    }
}

impl<P: Preset> From<&FuluBlindedBeaconBlock<P>> for SigningMessage<'_, P> {
    fn from(blinded_block: &FuluBlindedBeaconBlock<P>) -> Self {
        let block_header = blinded_block.to_header();
        Self::BeaconBlock(SigningBlock::Fulu { block_header })
    }
}

impl<P: Preset> From<&Hc<GloasBeaconBlock<P>>> for SigningMessage<'_, P> {
    fn from(block: &Hc<GloasBeaconBlock<P>>) -> Self {
        let block_header = block.to_header();
        Self::BeaconBlock(SigningBlock::Gloas { block_header })
    }
}

impl<'block, P: Preset> From<&'block CombinedBeaconBlock<P>> for SigningMessage<'block, P> {
    fn from(block: &'block CombinedBeaconBlock<P>) -> Self {
        match block {
            CombinedBeaconBlock::Phase0(block) => block.into(),
            CombinedBeaconBlock::Altair(block) => block.into(),
            CombinedBeaconBlock::Bellatrix(block) => block.into(),
            CombinedBeaconBlock::Capella(block) => block.into(),
            CombinedBeaconBlock::Deneb(block) => block.into(),
            CombinedBeaconBlock::Electra(block) => block.into(),
            CombinedBeaconBlock::Fulu(block) => block.into(),
            CombinedBeaconBlock::Gloas(block) => block.into(),
            CombinedBeaconBlock::Heze(block) => {
                let block_header = block.to_header();
                Self::BeaconBlock(SigningBlock::Heze { block_header })
            }
            CombinedBeaconBlock::Izar(block) => {
                let block_header = block.to_header();
                Self::BeaconBlock(SigningBlock::Izar { block_header })
            }
        }
    }
}

impl<P: Preset> From<&CombinedBlindedBeaconBlock<P>> for SigningMessage<'_, P> {
    fn from(blinded_block: &CombinedBlindedBeaconBlock<P>) -> Self {
        match blinded_block {
            CombinedBlindedBeaconBlock::Bellatrix(blinded_block) => {
                let block_header = blinded_block.to_header();
                Self::BeaconBlock(SigningBlock::Bellatrix { block_header })
            }
            CombinedBlindedBeaconBlock::Capella(blinded_block) => {
                let block_header = blinded_block.to_header();
                Self::BeaconBlock(SigningBlock::Capella { block_header })
            }
            CombinedBlindedBeaconBlock::Deneb(blinded_block) => {
                let block_header = blinded_block.to_header();
                Self::BeaconBlock(SigningBlock::Deneb { block_header })
            }
            CombinedBlindedBeaconBlock::Electra(blinded_block) => {
                let block_header = blinded_block.to_header();
                Self::BeaconBlock(SigningBlock::Electra { block_header })
            }
            CombinedBlindedBeaconBlock::Fulu(blinded_block) => {
                let block_header = blinded_block.to_header();
                Self::BeaconBlock(SigningBlock::Fulu { block_header })
            }
        }
    }
}

// Web3Signer expects signing requests for Bellatrix and later phases to contain a `block_header`
// field instead of `block`. See:
// - <https://github.com/ConsenSys/web3signer/pull/547>
// - <https://github.com/ConsenSys/web3signer/blob/23.8.1/core/src/main/java/tech/pegasys/web3signer/core/service/http/handlers/signing/eth2/json/BlockRequestDeserializer.java#L58-L66>
// - <https://consensys.github.io/web3signer/web3signer-eth2.html?version=23.8.1#tag/Signing/operation/ETH2_SIGN>
#[derive(Debug, Serialize)]
#[serde(bound = "", rename_all = "UPPERCASE", tag = "version")]
pub enum SigningBlock<'block, P: Preset> {
    Phase0 { block: &'block Phase0BeaconBlock<P> },
    Altair { block: &'block AltairBeaconBlock<P> },
    Bellatrix { block_header: BeaconBlockHeader },
    Capella { block_header: BeaconBlockHeader },
    Deneb { block_header: BeaconBlockHeader },
    Electra { block_header: BeaconBlockHeader },
    Fulu { block_header: BeaconBlockHeader },
    Gloas { block_header: BeaconBlockHeader },
    Heze { block_header: BeaconBlockHeader },
    Izar { block_header: BeaconBlockHeader },
}

impl<P: Preset> SigningBlock<'_, P> {
    pub const fn slot(&self) -> Slot {
        match self {
            SigningBlock::Phase0 { block } => block.slot,
            SigningBlock::Altair { block } => block.slot,
            SigningBlock::Bellatrix { block_header }
            | SigningBlock::Capella { block_header }
            | SigningBlock::Deneb { block_header }
            | SigningBlock::Electra { block_header }
            | SigningBlock::Fulu { block_header }
            | SigningBlock::Gloas { block_header }
            | SigningBlock::Heze { block_header }
            | SigningBlock::Izar { block_header } => block_header.slot,
        }
    }
}

#[cfg(test)]
mod tests {
    use anyhow::Result;
    use serde_json::json;
    use types::preset::Minimal;

    use super::*;

    #[test]
    fn test_altair_block_serialization() -> Result<()> {
        let altair_block = Hc::new(AltairBeaconBlock::<Minimal>::default());
        let message = SigningMessage::from(&altair_block);

        assert_eq!(
            serde_json::to_value(&message)?,
            json!({
                "beacon_block": {
                    "version": "ALTAIR",
                    "block": {
                        "slot": "0",
                        "proposer_index": "0",
                        "parent_root": "0x0000000000000000000000000000000000000000000000000000000000000000",
                        "state_root": "0x0000000000000000000000000000000000000000000000000000000000000000",
                        "body": {
                            "randao_reveal":
                                "0x00000000000000000000000000000000000000000000000000000000000000\
                                00000000000000000000000000000000000000000000000000000000000000000\
                                00000000000000000000000000000000000000000000000000000000000000000",
                            "eth1_data": {
                                "deposit_root": "0x0000000000000000000000000000000000000000000000000000000000000000",
                                "deposit_count": "0",
                                "block_hash": "0x0000000000000000000000000000000000000000000000000000000000000000"
                            },
                            "graffiti":
                            "0x0000000000000000000000000000000000000000000000000000000000000000",
                            "proposer_slashings": [],
                            "attester_slashings": [],
                            "attestations": [],
                            "deposits": [],
                            "voluntary_exits": [],
                            "sync_aggregate": {
                                "sync_committee_bits": "0x00000000",
                                "sync_committee_signature":
                                    "0x00000000000000000000000000000000000000000000000000000000000000\
                                    00000000000000000000000000000000000000000000000000000000000000000\
                                    00000000000000000000000000000000000000000000000000000000000000000",
                            },
                        },
                    },
                },
            }),
        );

        Ok(())
    }

    #[test]
    fn test_bellatrix_block_serialization() -> Result<()> {
        let bellatrix_block = Hc::new(BellatrixBeaconBlock::<Minimal>::default());
        let message = SigningMessage::from(&bellatrix_block);

        assert_eq!(
            serde_json::to_value(&message)?,
            json!({
                "beacon_block": {
                    "version": "BELLATRIX",
                    "block_header": {
                        "slot": "0",
                        "proposer_index": "0",
                        "parent_root": "0x0000000000000000000000000000000000000000000000000000000000000000",
                        "state_root": "0x0000000000000000000000000000000000000000000000000000000000000000",
                        "body_root": "0x75851d2575738753ff630d9d443e725e1229ff5f21c2052bbc6cee3585bad895",
                    },
                },
            }),
        );

        Ok(())
    }
}
