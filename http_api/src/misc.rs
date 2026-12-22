use core::{
    marker::PhantomData,
    sync::atomic::{AtomicBool, Ordering},
};
use std::sync::Arc;

use block_producer::ValidatorBlindedBlock;
use builder_api::{
    consts::MaxBuilderPreferencesEntries,
    gloas::containers::{BuilderConfig, BuilderPreferencesEntry},
};
use derive_more::From;
use enum_iterator::Sequence as _;
use serde::{
    Deserialize, Serialize,
    de::{DeserializeSeed, Error as _},
};
use ssz::{
    ContiguousList, ReadError, Size, Ssz, SszHash, SszRead, SszReadDefault, SszSize, SszWrite,
    WriteError,
};
use types::{
    altair::containers::SignedBeaconBlock as AltairSignedBeaconBlock,
    bellatrix::containers::{
        SignedBeaconBlock as BellatrixSignedBeaconBlock,
        SignedBlindedBeaconBlock as BellatrixSignedBlindedBeaconBlock,
    },
    capella::containers::{
        SignedBeaconBlock as CapellaSignedBeaconBlock,
        SignedBlindedBeaconBlock as CapellaSignedBlindedBeaconBlock,
    },
    combined::{
        Attestation, BeaconBlock, ExecutionPayloadEnvelope, PayloadAttestationMessage,
        SignedAggregateAndProof, SignedBeaconBlock, SignedBlindedBeaconBlock,
        SignedExecutionPayloadBid, SignedExecutionPayloadEnvelope, SignedProposerPreferences,
    },
    deneb::{
        containers::{
            SignedBeaconBlock as DenebSignedBeaconBlock,
            SignedBlindedBeaconBlock as DenebSignedBlindedBeaconBlock,
        },
        primitives::{Blob, KzgProof},
    },
    electra::containers::{
        SignedAggregateAndProof as ElectraSignedAggregateAndProof,
        SignedBeaconBlock as ElectraSignedBeaconBlock,
        SignedBlindedBeaconBlock as ElectraSignedBlindedBeaconBlock, SingleAttestation,
    },
    fulu::containers::{
        SignedBeaconBlock as FuluSignedBeaconBlock,
        SignedBlindedBeaconBlock as FuluSignedBlindedBeaconBlock,
    },
    gloas::containers::{
        PayloadAttestationMessage as GloasPayloadAttestationMessage,
        SignedAggregateAndProof as GloasSignedAggregateAndProof,
        SignedBeaconBlock as GloasSignedBeaconBlock,
        SignedExecutionPayloadBid as GloasSignedExecutionPayloadBid,
        SignedProposerPreferences as GloasSignedProposerPreferences,
    },
    heze::containers::SignedBeaconBlock as HezeSignedBeaconBlock,
    izar::containers::{
        PayloadAttestationMessage as IzarPayloadAttestationMessage,
        SignedBeaconBlock as IzarSignedBeaconBlock,
        SignedExecutionPayloadBid as IzarSignedExecutionPayloadBid,
        SignedProposerPreferences as IzarSignedProposerPreferences,
        SingleAttestation as IzarSingleAttestation,
    },
    nonstandard::{KzgProofs, Phase, WithBlobsAndMev},
    phase0::{
        containers::{
            Attestation as Phase0Attestation,
            SignedAggregateAndProof as Phase0SignedAggregateAndProof,
            SignedBeaconBlock as Phase0SignedBeaconBlock,
        },
        primitives::Slot,
    },
    preset::{Preset, ProposerLookaheadLength},
};

#[cfg(test)]
use ::{
    crossbeam_utils::sync::WaitGroup,
    eth1_api::ApiController,
    futures::{channel::mpsc::UnboundedReceiver, lock::Mutex},
};

const ORDERING: Ordering = Ordering::SeqCst;

#[cfg(test)]
pub type TestApiController<P> = ApiController<P, WaitGroup>;

#[cfg(test)]
pub type SpyReceiver<T> = Arc<Mutex<UnboundedReceiver<T>>>;

#[derive(Default)]
pub struct SyncedStatus(AtomicBool);

impl SyncedStatus {
    pub const fn new(value: bool) -> Self {
        Self(AtomicBool::new(value))
    }

    pub fn get(&self) -> bool {
        self.0.load(ORDERING)
    }

    pub fn set(&self, value: bool) {
        self.0.store(value, ORDERING);
    }
}

pub type SignedBeaconBlockWithBlobsAndProofs<P> = (
    SignedBeaconBlock<P>,
    Option<KzgProofs<P>>,
    Option<ContiguousList<Blob<P>, <P as Preset>::MaxBlobCommitmentsPerBlock>>,
);

#[derive(Deserialize, Ssz)]
#[serde(bound = "")]
pub struct SignedDenebBlockWithBlobs<P: Preset> {
    pub signed_block: DenebSignedBeaconBlock<P>,
    pub kzg_proofs: ContiguousList<KzgProof, P::MaxBlobCommitmentsPerBlock>,
    pub blobs: ContiguousList<Blob<P>, P::MaxBlobCommitmentsPerBlock>,
}

#[derive(Deserialize, Ssz)]
#[serde(bound = "")]
pub struct SignedElectraBlockWithBlobs<P: Preset> {
    pub signed_block: ElectraSignedBeaconBlock<P>,
    pub kzg_proofs: ContiguousList<KzgProof, P::MaxBlobCommitmentsPerBlock>,
    pub blobs: ContiguousList<Blob<P>, P::MaxBlobCommitmentsPerBlock>,
}

#[derive(Deserialize, Ssz)]
#[serde(bound = "")]
pub struct SignedFuluBlockWithBlobs<P: Preset> {
    pub signed_block: FuluSignedBeaconBlock<P>,
    pub kzg_proofs: ContiguousList<KzgProof, P::MaxCellProofsPerBlock>,
    pub blobs: ContiguousList<Blob<P>, P::MaxBlobCommitmentsPerBlock>,
}

#[derive(Serialize, Ssz)]
#[serde(bound = "")]
#[ssz(derive_read = false, derive_hash = false)]
pub struct BlockWithBlobs<B: Serialize + SszWrite, P: Preset> {
    pub block: B,
    pub kzg_proofs: KzgProofs<P>,
    pub blobs: ContiguousList<Blob<P>, P::MaxBlobCommitmentsPerBlock>,
}

// Gloas stateless `produceBlockV4` response: the block bundled with the full execution payload
// envelope and the blobs plus their cell proofs, so the validator client can publish everything
// without the beacon node caching anything (beacon-APIs #580).
#[derive(Serialize, Ssz)]
#[serde(bound = "")]
#[ssz(derive_read = false, derive_hash = false)]
pub struct BlockContents<B: Serialize + SszWrite, P: Preset> {
    pub block: B,
    pub execution_payload_envelope: ExecutionPayloadEnvelope<P>,
    pub kzg_proofs: KzgProofs<P>,
    pub blobs: ContiguousList<Blob<P>, P::MaxBlobCommitmentsPerBlock>,
}

#[derive(Serialize)]
#[serde(bound = "", untagged)]
pub enum APIBlock<B: Serialize + SszWrite, P: Preset> {
    Other(B),
    WithBlobs(BlockWithBlobs<B, P>),
    WithContents(Box<BlockContents<B, P>>),
}

impl<B: Serialize + SszWrite, P: Preset> SszSize for APIBlock<B, P> {
    const SIZE: Size = BlockContents::<B, P>::SIZE;
}

impl<B: Serialize + SszWrite + SszHash, P: Preset> SszWrite for APIBlock<B, P> {
    fn write_variable(&self, bytes: &mut Vec<u8>) -> Result<(), WriteError> {
        match self {
            Self::Other(block) => block.write_variable(bytes),
            Self::WithBlobs(block) => block.write_variable(bytes),
            Self::WithContents(block) => block.write_variable(bytes),
        }
    }
}

impl<P: Preset> From<WithBlobsAndMev<BeaconBlock<P>, P>> for APIBlock<BeaconBlock<P>, P> {
    fn from(block: WithBlobsAndMev<BeaconBlock<P>, P>) -> Self {
        let WithBlobsAndMev {
            value: combined_block,
            proofs,
            blobs,
            ..
        } = block;

        match combined_block {
            BeaconBlock::Phase0(block) => Self::Other(block.into()),
            BeaconBlock::Altair(block) => Self::Other(block.into()),
            BeaconBlock::Bellatrix(block) => Self::Other(block.into()),
            BeaconBlock::Capella(block) => Self::Other(block.into()),
            BeaconBlock::Deneb(block) => Self::WithBlobs(BlockWithBlobs {
                block: block.into(),
                kzg_proofs: proofs.unwrap_or_else(KzgProofs::empty_deneb),
                blobs: blobs.unwrap_or_default(),
            }),
            BeaconBlock::Electra(block) => Self::WithBlobs(BlockWithBlobs {
                block: block.into(),
                kzg_proofs: proofs.unwrap_or_else(KzgProofs::empty_deneb),
                blobs: blobs.unwrap_or_default(),
            }),
            BeaconBlock::Fulu(block) => Self::WithBlobs(BlockWithBlobs {
                block: block.into(),
                kzg_proofs: proofs.unwrap_or_else(KzgProofs::empty_fulu),
                blobs: blobs.unwrap_or_default(),
            }),
            BeaconBlock::Gloas(block) => Self::Other(block.into()),
            BeaconBlock::Heze(block) => Self::Other(block.into()),
            BeaconBlock::Izar(block) => Self::Other(block.into()),
        }
    }
}

impl<P: Preset> From<WithBlobsAndMev<ValidatorBlindedBlock<P>, P>>
    for APIBlock<ValidatorBlindedBlock<P>, P>
{
    fn from(block: WithBlobsAndMev<ValidatorBlindedBlock<P>, P>) -> Self {
        let WithBlobsAndMev {
            value: validator_blinded_block,
            proofs,
            blobs,
            ..
        } = block;

        match validator_blinded_block {
            ValidatorBlindedBlock::BlindedBeaconBlock(blinded_block) => {
                Self::Other(ValidatorBlindedBlock::BlindedBeaconBlock(blinded_block))
            }
            ValidatorBlindedBlock::BeaconBlock(combined_block) => match combined_block {
                BeaconBlock::Phase0(block) => {
                    Self::Other(ValidatorBlindedBlock::BeaconBlock(block.into()))
                }
                BeaconBlock::Altair(block) => {
                    Self::Other(ValidatorBlindedBlock::BeaconBlock(block.into()))
                }
                BeaconBlock::Bellatrix(block) => {
                    Self::Other(ValidatorBlindedBlock::BeaconBlock(block.into()))
                }
                BeaconBlock::Capella(block) => {
                    Self::Other(ValidatorBlindedBlock::BeaconBlock(block.into()))
                }
                BeaconBlock::Deneb(block) => Self::WithBlobs(BlockWithBlobs {
                    block: ValidatorBlindedBlock::BeaconBlock(block.into()),
                    kzg_proofs: proofs.unwrap_or_else(KzgProofs::empty_deneb),
                    blobs: blobs.unwrap_or_default(),
                }),
                BeaconBlock::Electra(block) => Self::WithBlobs(BlockWithBlobs {
                    block: ValidatorBlindedBlock::BeaconBlock(block.into()),
                    kzg_proofs: proofs.unwrap_or_else(KzgProofs::empty_deneb),
                    blobs: blobs.unwrap_or_default(),
                }),
                BeaconBlock::Fulu(block) => Self::WithBlobs(BlockWithBlobs {
                    block: ValidatorBlindedBlock::BeaconBlock(block.into()),
                    kzg_proofs: proofs.unwrap_or_else(KzgProofs::empty_fulu),
                    blobs: blobs.unwrap_or_default(),
                }),
                // TODO(gloas): there is no blinded block in Gloas
                BeaconBlock::Gloas(block) => {
                    Self::Other(ValidatorBlindedBlock::BeaconBlock(block.into()))
                }
                BeaconBlock::Heze(block) => {
                    Self::Other(ValidatorBlindedBlock::BeaconBlock(block.into()))
                }
                BeaconBlock::Izar(block) => {
                    Self::Other(ValidatorBlindedBlock::BeaconBlock(block.into()))
                }
            },
        }
    }
}

pub type SignedAggregateAndProofs<P> =
    ContiguousList<Arc<SignedAggregateAndProof<P>>, <P as Preset>::MaxAggregatesPerSlot>;

pub struct SignedAggregateAndProofListFromPhaseDeserializer<P: Preset> {
    phase: Phase,
    phantom: PhantomData<P>,
}

impl<P: Preset> From<Phase> for SignedAggregateAndProofListFromPhaseDeserializer<P> {
    fn from(phase: Phase) -> Self {
        Self {
            phase,
            phantom: PhantomData,
        }
    }
}

impl<'de, P: Preset> DeserializeSeed<'de> for SignedAggregateAndProofListFromPhaseDeserializer<P> {
    type Value = SignedAggregateAndProofs<P>;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let result =
            match self.phase {
                Phase::Phase0
                | Phase::Altair
                | Phase::Bellatrix
                | Phase::Capella
                | Phase::Deneb => ContiguousList::<
                    Phase0SignedAggregateAndProof<P>,
                    P::MaxAggregatesPerSlot,
                >::deserialize(deserializer)?
                .map(Into::into)
                .map(Arc::new),
                Phase::Electra | Phase::Fulu => ContiguousList::<
                    ElectraSignedAggregateAndProof<P>,
                    P::MaxAggregatesPerSlot,
                >::deserialize(deserializer)?
                .map(Into::into)
                .map(Arc::new),
                Phase::Gloas | Phase::Heze => ContiguousList::<
                    GloasSignedAggregateAndProof<P>,
                    P::MaxAggregatesPerSlot,
                >::deserialize(deserializer)?
                .map(Into::into)
                .map(Arc::new),
                Phase::Izar => return Err(D::Error::custom("there are no aggregators in PQ")),
            };

        Ok(result)
    }
}

pub struct SignedProposerPreferencesListFromPhaseDeserializer<P: Preset> {
    phase: Phase,
    phantom: PhantomData<P>,
}

impl<P: Preset> From<Phase> for SignedProposerPreferencesListFromPhaseDeserializer<P> {
    fn from(phase: Phase) -> Self {
        Self {
            phase,
            phantom: PhantomData,
        }
    }
}

impl<'de, P: Preset> DeserializeSeed<'de>
    for SignedProposerPreferencesListFromPhaseDeserializer<P>
{
    type Value = SignedProposerPreferencesList<P>;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let list = if self.phase < Phase::Izar {
            ContiguousList::<GloasSignedProposerPreferences, _>::deserialize(deserializer)?
                .map(Into::into)
        } else {
            ContiguousList::<IzarSignedProposerPreferences, _>::deserialize(deserializer)?
                .map(Into::into)
        };

        Ok(SignedProposerPreferencesList(list))
    }
}

pub struct SingleApiAttestationListPhaseDeserializer<P: Preset> {
    phase: Phase,
    phantom: PhantomData<P>,
}

impl<P: Preset> From<Phase> for SingleApiAttestationListPhaseDeserializer<P> {
    fn from(phase: Phase) -> Self {
        Self {
            phase,
            phantom: PhantomData,
        }
    }
}

impl<'de, P: Preset> DeserializeSeed<'de> for SingleApiAttestationListPhaseDeserializer<P> {
    type Value = SingleApiAttestationList<P>;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let list = match self.phase {
            Phase::Phase0 | Phase::Altair | Phase::Bellatrix | Phase::Capella | Phase::Deneb => {
                ContiguousList::<Phase0Attestation<P>, _>::deserialize(deserializer)?
                    .map(Into::into)
            }
            Phase::Electra | Phase::Fulu | Phase::Gloas | Phase::Heze => {
                ContiguousList::<SingleAttestation, _>::deserialize(deserializer)?.map(Into::into)
            }
            Phase::Izar => ContiguousList::<IzarSingleAttestation, _>::deserialize(deserializer)?
                .map(Into::into),
        };

        Ok(SingleApiAttestationList(list))
    }
}

pub struct SignedExecutionPayloadBidPhaseDeserializer<P> {
    phase: Phase,
    phantom: PhantomData<P>,
}

impl<P: Preset> From<Phase> for SignedExecutionPayloadBidPhaseDeserializer<P> {
    fn from(phase: Phase) -> Self {
        Self {
            phase,
            phantom: PhantomData,
        }
    }
}

impl<'de, P: Preset> DeserializeSeed<'de> for SignedExecutionPayloadBidPhaseDeserializer<P> {
    type Value = Arc<SignedExecutionPayloadBid<P>>;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let bid = match self.phase {
            Phase::Phase0
            | Phase::Altair
            | Phase::Bellatrix
            | Phase::Capella
            | Phase::Deneb
            | Phase::Electra
            | Phase::Fulu => return Err(D::Error::custom("invalid phase")),
            Phase::Gloas | Phase::Heze => {
                GloasSignedExecutionPayloadBid::deserialize(deserializer)?.into()
            }
            Phase::Izar => IzarSignedExecutionPayloadBid::deserialize(deserializer)?.into(),
        };

        Ok(Arc::new(bid))
    }
}

pub struct BuilderConfigPhaseDeserializer {
    phase: Phase,
}

impl From<Phase> for BuilderConfigPhaseDeserializer {
    fn from(phase: Phase) -> Self {
        Self { phase }
    }
}

impl<'de> DeserializeSeed<'de> for BuilderConfigPhaseDeserializer {
    type Value = BuilderConfig;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        if self.phase >= Phase::Gloas {
            BuilderConfig::deserialize(deserializer)
        } else {
            Err(D::Error::custom("invalid phase"))
        }
    }
}

pub struct BuilderPreferencesEntryListPhaseDeserializer {
    phase: Phase,
}

impl From<Phase> for BuilderPreferencesEntryListPhaseDeserializer {
    fn from(phase: Phase) -> Self {
        Self { phase }
    }
}

impl<'de> DeserializeSeed<'de> for BuilderPreferencesEntryListPhaseDeserializer {
    type Value = ContiguousList<BuilderPreferencesEntry, MaxBuilderPreferencesEntries>;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        if self.phase >= Phase::Gloas {
            Self::Value::deserialize(deserializer)
        } else {
            Err(D::Error::custom("invalid phase"))
        }
    }
}

// The messages in these lists have different sizes in different phases. `ContiguousList` would expect
// them with offsets in SSZ, so each list is read as a list of the type of its phase.
pub struct SingleApiAttestationList<P: Preset>(
    pub ContiguousList<Attestation<P>, P::MaxAttestersPerSlot>,
);

pub struct PayloadAttestationMessageList<P: Preset>(
    pub ContiguousList<PayloadAttestationMessage, P::PtcSize>,
);

pub struct SignedProposerPreferencesList<P: Preset>(
    pub ContiguousList<SignedProposerPreferences, ProposerLookaheadLength<P>>,
);

impl<P: Preset> SszSize for SingleApiAttestationList<P> {
    const SIZE: Size = Size::Variable { minimum_size: 0 };
}

impl<P: Preset> SszSize for PayloadAttestationMessageList<P> {
    const SIZE: Size = Size::Variable { minimum_size: 0 };
}

impl<P: Preset> SszSize for SignedProposerPreferencesList<P> {
    const SIZE: Size = Size::Variable { minimum_size: 0 };
}

impl<P: Preset> SszRead<Phase> for SingleApiAttestationList<P> {
    fn from_ssz_unchecked(phase: &Phase, bytes: &[u8]) -> Result<Self, ReadError> {
        let list = match phase {
            Phase::Phase0 | Phase::Altair | Phase::Bellatrix | Phase::Capella | Phase::Deneb => {
                ContiguousList::<Phase0Attestation<P>, _>::from_ssz_default(bytes)?.map(Into::into)
            }
            Phase::Electra | Phase::Fulu | Phase::Gloas | Phase::Heze => {
                ContiguousList::<SingleAttestation, _>::from_ssz_default(bytes)?.map(Into::into)
            }
            Phase::Izar => {
                ContiguousList::<IzarSingleAttestation, _>::from_ssz_default(bytes)?.map(Into::into)
            }
        };

        Ok(Self(list))
    }
}

impl<P: Preset> SszRead<Phase> for PayloadAttestationMessageList<P> {
    fn from_ssz_unchecked(phase: &Phase, bytes: &[u8]) -> Result<Self, ReadError> {
        let list = if *phase < Phase::Izar {
            ContiguousList::<Arc<GloasPayloadAttestationMessage>, _>::from_ssz_default(bytes)?
                .map(Into::into)
        } else {
            ContiguousList::<Arc<IzarPayloadAttestationMessage>, _>::from_ssz_default(bytes)?
                .map(Into::into)
        };

        Ok(Self(list))
    }
}

impl<P: Preset> SszRead<Phase> for SignedProposerPreferencesList<P> {
    fn from_ssz_unchecked(phase: &Phase, bytes: &[u8]) -> Result<Self, ReadError> {
        let list = if *phase < Phase::Izar {
            ContiguousList::<GloasSignedProposerPreferences, _>::from_ssz_default(bytes)?
                .map(Into::into)
        } else {
            ContiguousList::<IzarSignedProposerPreferences, _>::from_ssz_default(bytes)?
                .map(Into::into)
        };

        Ok(Self(list))
    }
}

pub struct SignedBlindedBeaconPhaseDeserializer<P: Preset> {
    phase: Phase,
    phantom: PhantomData<P>,
}

impl<P: Preset> From<Phase> for SignedBlindedBeaconPhaseDeserializer<P> {
    fn from(phase: Phase) -> Self {
        Self {
            phase,
            phantom: PhantomData,
        }
    }
}

pub struct PayloadAttestationMessageListPhaseDeserializer<P: Preset> {
    phase: Phase,
    phantom: PhantomData<P>,
}

impl<P: Preset> From<Phase> for PayloadAttestationMessageListPhaseDeserializer<P> {
    fn from(phase: Phase) -> Self {
        Self {
            phase,
            phantom: PhantomData,
        }
    }
}

impl<'de, P: Preset> DeserializeSeed<'de> for PayloadAttestationMessageListPhaseDeserializer<P> {
    type Value = PayloadAttestationMessageList<P>;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let list = match self.phase {
            Phase::Phase0
            | Phase::Altair
            | Phase::Bellatrix
            | Phase::Capella
            | Phase::Deneb
            | Phase::Electra
            | Phase::Fulu => return Err(D::Error::custom("invalid phase")),
            Phase::Gloas | Phase::Heze => {
                ContiguousList::<Arc<GloasPayloadAttestationMessage>, _>::deserialize(deserializer)?
                    .map(Into::into)
            }
            Phase::Izar => {
                ContiguousList::<Arc<IzarPayloadAttestationMessage>, _>::deserialize(deserializer)?
                    .map(Into::into)
            }
        };

        Ok(PayloadAttestationMessageList(list))
    }
}

impl<'de, P: Preset> DeserializeSeed<'de> for SignedBlindedBeaconPhaseDeserializer<P> {
    type Value = Box<SignedBlindedBeaconBlock<P>>;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let result = match self.phase {
            Phase::Phase0 | Phase::Altair => return Err(D::Error::custom("invalid phase")),
            Phase::Bellatrix => {
                BellatrixSignedBlindedBeaconBlock::deserialize(deserializer)?.into()
            }
            Phase::Capella => CapellaSignedBlindedBeaconBlock::deserialize(deserializer)?.into(),
            Phase::Deneb => DenebSignedBlindedBeaconBlock::deserialize(deserializer)?.into(),
            Phase::Electra => ElectraSignedBlindedBeaconBlock::deserialize(deserializer)?.into(),
            Phase::Fulu => FuluSignedBlindedBeaconBlock::deserialize(deserializer)?.into(),
            Phase::Gloas | Phase::Heze | Phase::Izar => {
                return Err(D::Error::custom(
                    "there is no blinded block in Gloas or later",
                ));
            }
        };

        Ok(Box::new(result))
    }
}
pub struct SignedAPIBlockPhaseDeserializer<P: Preset> {
    phase: Phase,
    phantom: PhantomData<P>,
}

impl<P: Preset> From<Phase> for SignedAPIBlockPhaseDeserializer<P> {
    fn from(phase: Phase) -> Self {
        Self {
            phase,
            phantom: PhantomData,
        }
    }
}

impl<'de, P: Preset> DeserializeSeed<'de> for SignedAPIBlockPhaseDeserializer<P> {
    type Value = Box<SignedAPIBlock<P>>;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let result = match self.phase {
            Phase::Phase0 => Phase0SignedBeaconBlock::deserialize(deserializer)?.into(),
            Phase::Altair => AltairSignedBeaconBlock::deserialize(deserializer)?.into(),
            Phase::Bellatrix => BellatrixSignedBeaconBlock::deserialize(deserializer)?.into(),
            Phase::Capella => CapellaSignedBeaconBlock::deserialize(deserializer)?.into(),
            Phase::Deneb => SignedDenebBlockWithBlobs::deserialize(deserializer)?.into(),
            Phase::Electra => SignedElectraBlockWithBlobs::deserialize(deserializer)?.into(),
            Phase::Fulu => SignedFuluBlockWithBlobs::deserialize(deserializer)?.into(),
            Phase::Gloas => GloasSignedBeaconBlock::deserialize(deserializer)?.into(),
            Phase::Heze => HezeSignedBeaconBlock::deserialize(deserializer)?.into(),
            Phase::Izar => IzarSignedBeaconBlock::deserialize(deserializer)?.into(),
        };

        Ok(Box::new(result))
    }
}

// Deserialize does not correctly deserialize between Electra and Fulu versions
// because contents of the blocks are identical. Implemented for legacy reasons.
// Mainly `eth/v1/beacon/blocks`
#[derive(From, Deserialize)]
#[serde(bound = "", untagged)]
pub enum SignedAPIBlock<P: Preset> {
    Phase0(Phase0SignedBeaconBlock<P>),
    Altair(AltairSignedBeaconBlock<P>),
    Bellatrix(BellatrixSignedBeaconBlock<P>),
    Capella(CapellaSignedBeaconBlock<P>),
    Deneb(SignedDenebBlockWithBlobs<P>),
    Electra(SignedElectraBlockWithBlobs<P>),
    Fulu(SignedFuluBlockWithBlobs<P>),
    Gloas(GloasSignedBeaconBlock<P>),
    Heze(HezeSignedBeaconBlock<P>),
    Izar(IzarSignedBeaconBlock<P>),
}

impl<P: Preset> SignedAPIBlock<P> {
    pub fn slot(&self) -> Slot {
        match self {
            Self::Phase0(block) => block.message.slot,
            Self::Altair(block) => block.message.slot,
            Self::Bellatrix(block) => block.message.slot,
            Self::Capella(block) => block.message.slot,
            Self::Deneb(block) => block.signed_block.message.slot,
            Self::Electra(block) => block.signed_block.message.slot,
            Self::Fulu(block) => block.signed_block.message.slot,
            Self::Gloas(block) => block.message.slot,
            Self::Heze(block) => block.message.slot,
            Self::Izar(block) => block.message.slot,
        }
    }

    pub fn split(self) -> SignedBeaconBlockWithBlobsAndProofs<P> {
        match self {
            Self::Phase0(block) => (block.into(), None, None),
            Self::Altair(block) => (block.into(), None, None),
            Self::Bellatrix(block) => (block.into(), None, None),
            Self::Capella(block) => (block.into(), None, None),
            Self::Deneb(block) => {
                let SignedDenebBlockWithBlobs {
                    signed_block,
                    kzg_proofs,
                    blobs,
                } = block;

                (
                    signed_block.into(),
                    Some(KzgProofs::Deneb(kzg_proofs)),
                    Some(blobs),
                )
            }
            Self::Electra(block) => {
                let SignedElectraBlockWithBlobs {
                    signed_block,
                    kzg_proofs,
                    blobs,
                } = block;

                (
                    signed_block.into(),
                    Some(KzgProofs::Deneb(kzg_proofs)),
                    Some(blobs),
                )
            }
            Self::Fulu(block) => {
                let SignedFuluBlockWithBlobs {
                    signed_block,
                    kzg_proofs,
                    blobs,
                } = block;

                (
                    signed_block.into(),
                    Some(KzgProofs::Fulu(kzg_proofs)),
                    Some(blobs),
                )
            }
            Self::Gloas(block) => (block.into(), None, None),
            Self::Heze(block) => (block.into(), None, None),
            Self::Izar(block) => (block.into(), None, None),
        }
    }
}

impl<P: Preset> SszSize for SignedAPIBlock<P> {
    // The const parameter should be `Self::VARIANT_COUNT`, but `Self` refers to a generic type.
    // Type parameters cannot be used in `const` contexts until `generic_const_exprs` is stable.
    const SIZE: Size = Size::for_untagged_union::<{ Phase::CARDINALITY }>([
        Phase0SignedBeaconBlock::<P>::SIZE,
        AltairSignedBeaconBlock::<P>::SIZE,
        BellatrixSignedBeaconBlock::<P>::SIZE,
        CapellaSignedBeaconBlock::<P>::SIZE,
        SignedDenebBlockWithBlobs::<P>::SIZE,
        SignedElectraBlockWithBlobs::<P>::SIZE,
        SignedFuluBlockWithBlobs::<P>::SIZE,
        GloasSignedBeaconBlock::<P>::SIZE,
        HezeSignedBeaconBlock::<P>::SIZE,
        IzarSignedBeaconBlock::<P>::SIZE,
    ]);
}

impl<P: Preset> SszRead<Phase> for SignedAPIBlock<P> {
    fn from_ssz_unchecked(phase: &Phase, bytes: &[u8]) -> Result<Self, ReadError> {
        let api_block = match phase {
            Phase::Phase0 => Self::Phase0(SszReadDefault::from_ssz_default(bytes)?),
            Phase::Altair => Self::Altair(SszReadDefault::from_ssz_default(bytes)?),
            Phase::Bellatrix => Self::Bellatrix(SszReadDefault::from_ssz_default(bytes)?),
            Phase::Capella => Self::Capella(SszReadDefault::from_ssz_default(bytes)?),
            Phase::Deneb => Self::Deneb(SszReadDefault::from_ssz_default(bytes)?),
            Phase::Electra => Self::Electra(SszReadDefault::from_ssz_default(bytes)?),
            Phase::Fulu => Self::Fulu(SszReadDefault::from_ssz_default(bytes)?),
            Phase::Gloas => Self::Gloas(SszReadDefault::from_ssz_default(bytes)?),
            Phase::Heze => Self::Heze(SszReadDefault::from_ssz_default(bytes)?),
            Phase::Izar => Self::Izar(SszReadDefault::from_ssz_default(bytes)?),
        };

        Ok(api_block)
    }
}

#[derive(Deserialize, Ssz)]
#[serde(bound = "", deny_unknown_fields)]
#[ssz(derive_hash = false, derive_write = false)]
pub struct SignedExecutionPayloadEnvelopeContents<P: Preset> {
    pub signed_execution_payload_envelope: SignedExecutionPayloadEnvelope<P>,
    pub kzg_proofs: ContiguousList<KzgProof, P::MaxCellProofsPerBlock>,
    pub blobs: ContiguousList<Blob<P>, P::MaxBlobCommitmentsPerBlock>,
}

#[derive(PartialEq, Eq, Default, Deserialize)]
#[serde(bound = "", rename_all = "snake_case")]
pub enum BroadcastValidation {
    #[default]
    Gossip,
    Consensus,
    ConsensusAndEquivocation,
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};
    use types::preset::Minimal;

    use super::*;

    #[test]
    fn aggregate_request_may_hold_more_than_one_committee_of_aggregators()
    -> Result<(), serde_json::Error> {
        let root = format!("0x{}", "00".repeat(32));
        let signature = format!("0x{}", "00".repeat(96));
        let checkpoint = json!({ "epoch": "0", "root": root });

        let aggregate_and_proof = json!({
            "message": {
                "aggregator_index": "0",
                "aggregate": {
                    "aggregation_bits": "0x01",
                    "data": {
                        "slot": "0",
                        "index": "0",
                        "beacon_block_root": root,
                        "source": checkpoint,
                        "target": checkpoint,
                    },
                    "signature": signature,
                },
                "selection_proof": signature,
            },
            "signature": signature,
        });

        let aggregates =
            SignedAggregateAndProofListFromPhaseDeserializer::<Minimal>::from(Phase::Phase0)
                .deserialize(Value::Array(vec![aggregate_and_proof; 17]))?;

        assert_eq!(aggregates.len(), 17);

        Ok(())
    }

    #[test]
    fn single_attestations_are_read_from_ssz_without_offsets() -> Result<(), ReadError> {
        let bytes = [0; 2 * SingleAttestation::SIZE.get()];
        let SingleApiAttestationList(attestations) =
            SingleApiAttestationList::<Minimal>::from_ssz(&Phase::Electra, bytes)?;

        assert_eq!(attestations.len(), 2);

        Ok(())
    }
}
