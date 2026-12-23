use core::str::FromStr;
use std::{borrow::Cow, sync::Arc};

use anyhow::Error as AnyhowError;
use bls::{SignatureBytes, traits::SignatureBytes as _};
use derive_more::From;
use duplicate::duplicate_item;
use enum_iterator::Sequence as _;
use serde::{Deserialize, Deserializer, Serialize, de::Error as _};
use ssz::{
    BitVector, ContiguousList, H256, Hc, Offset, ReadError, Size, SszHash, SszList, SszRead,
    SszReadDefault, SszSize, SszWrite, WriteError,
};
use static_assertions::{assert_not_impl_any, const_assert_eq};
use thiserror::Error;
use typenum::U1;
use variant_count::VariantCount;
use xmss::XmssSignature;

use crate::{
    altair::{
        beacon_state::BeaconState as AltairBeaconState,
        containers::{
            BeaconBlock as AltairBeaconBlock, LightClientBootstrap as AltairLightClientBootstrap,
            LightClientFinalityUpdate as AltairLightClientFinalityUpdate,
            LightClientOptimisticUpdate as AltairLightClientOptimisticUpdate,
            LightClientUpdate as AltairLightClientUpdate,
            SignedBeaconBlock as AltairSignedBeaconBlock,
        },
    },
    bellatrix::{
        beacon_state::BeaconState as BellatrixBeaconState,
        containers::{
            BeaconBlock as BellatrixBeaconBlock, BlindedBeaconBlock as BellatrixBlindedBeaconBlock,
            ExecutionPayload as BellatrixExecutionPayload,
            ExecutionPayloadHeader as BellatrixExecutionPayloadHeader,
            SignedBeaconBlock as BellatrixSignedBeaconBlock,
            SignedBlindedBeaconBlock as BellatrixSignedBlindedBeaconBlock,
        },
        primitives::Gas,
    },
    capella::{
        beacon_state::BeaconState as CapellaBeaconState,
        containers::{
            BeaconBlock as CapellaBeaconBlock, BlindedBeaconBlock as CapellaBlindedBeaconBlock,
            ExecutionPayload as CapellaExecutionPayload,
            ExecutionPayloadHeader as CapellaExecutionPayloadHeader,
            LightClientBootstrap as CapellaLightClientBootstrap,
            LightClientFinalityUpdate as CapellaLightClientFinalityUpdate,
            LightClientOptimisticUpdate as CapellaLightClientOptimisticUpdate,
            LightClientUpdate as CapellaLightClientUpdate,
            SignedBeaconBlock as CapellaSignedBeaconBlock,
            SignedBlindedBeaconBlock as CapellaSignedBlindedBeaconBlock,
        },
    },
    config::Config,
    deneb::{
        beacon_state::BeaconState as DenebBeaconState,
        containers::{
            BeaconBlock as DenebBeaconBlock, BlindedBeaconBlock as DenebBlindedBeaconBlock,
            ExecutionPayload as DenebExecutionPayload,
            ExecutionPayloadHeader as DenebExecutionPayloadHeader,
            LightClientBootstrap as DenebLightClientBootstrap,
            LightClientFinalityUpdate as DenebLightClientFinalityUpdate,
            LightClientOptimisticUpdate as DenebLightClientOptimisticUpdate,
            LightClientUpdate as DenebLightClientUpdate,
            SignedBeaconBlock as DenebSignedBeaconBlock,
            SignedBlindedBeaconBlock as DenebSignedBlindedBeaconBlock,
        },
        primitives::{KzgCommitment, KzgProof, VersionedHash},
    },
    electra::{
        beacon_state::BeaconState as ElectraBeaconState,
        containers::{
            AggregateAndProof as ElectraAggregateAndProof, Attestation as ElectraAttestation,
            AttesterSlashing as ElectraAttesterSlashing, BeaconBlock as ElectraBeaconBlock,
            BeaconBlockBody as ElectraBeaconBlockBody,
            BlindedBeaconBlock as ElectraBlindedBeaconBlock,
            ExecutionRequests as ElectraExecutionRequests,
            LightClientBootstrap as ElectraLightClientBootstrap,
            LightClientFinalityUpdate as ElectraLightClientFinalityUpdate,
            LightClientOptimisticUpdate as ElectraLightClientOptimisticUpdate,
            LightClientUpdate as ElectraLightClientUpdate,
            SignedAggregateAndProof as ElectraSignedAggregateAndProof,
            SignedBeaconBlock as ElectraSignedBeaconBlock,
            SignedBlindedBeaconBlock as ElectraSignedBlindedBeaconBlock, SingleAttestation,
        },
    },
    fulu::{
        beacon_state::BeaconState as FuluBeaconState,
        containers::{
            BeaconBlock as FuluBeaconBlock, BeaconBlockBody as FuluBeaconBlockBody,
            BlindedBeaconBlock as FuluBlindedBeaconBlock, DataColumnIdentifier,
            DataColumnSidecar as FuluDataColumnSidecar,
            LightClientBootstrap as FuluLightClientBootstrap,
            LightClientFinalityUpdate as FuluLightClientFinalityUpdate,
            LightClientOptimisticUpdate as FuluLightClientOptimisticUpdate,
            LightClientUpdate as FuluLightClientUpdate, SignedBeaconBlock as FuluSignedBeaconBlock,
            SignedBlindedBeaconBlock as FuluSignedBlindedBeaconBlock,
        },
        primitives::{Cell, ColumnIndex},
    },
    gloas::{
        beacon_state::BeaconState as GloasBeaconState,
        containers::{
            AggregateAndProof as GloasAggregateAndProof, Attestation as GloasAttestation,
            AttesterSlashing as GloasAttesterSlashing, BeaconBlock as GloasBeaconBlock,
            CombinedPayloadAttestation, DataColumnSidecar as GloasDataColumnSidecar,
            ExecutionPayload as GloasExecutionPayload, ExecutionPayloadBid,
            ExecutionPayloadEnvelope as GloasExecutionPayloadEnvelope,
            ExecutionRequests as GloasExecutionRequests,
            LightClientBootstrap as GloasLightClientBootstrap,
            LightClientFinalityUpdate as GloasLightClientFinalityUpdate,
            LightClientOptimisticUpdate as GloasLightClientOptimisticUpdate,
            LightClientUpdate as GloasLightClientUpdate, PayloadAttestationData,
            PayloadAttestationMessage as GloasPayloadAttestationMessage, PayloadEnvelopeIdentifier,
            ProposerPreferences, SignedAggregateAndProof as GloasSignedAggregateAndProof,
            SignedBeaconBlock as GloasSignedBeaconBlock,
            SignedBlindedExecutionPayloadEnvelope as GloasSignedBlindedExecutionPayloadEnvelope,
            SignedExecutionPayloadBid as GloasSignedExecutionPayloadBid,
            SignedExecutionPayloadEnvelope as GloasSignedExecutionPayloadEnvelope,
            SignedProposerPreferences as GloasSignedProposerPreferences,
        },
        primitives::{BuilderExitRequests, BuilderIndex, DepositRequests as GloasDepositRequests},
    },
    heze::{
        beacon_state::BeaconState as HezeBeaconState,
        containers::{
            BeaconBlock as HezeBeaconBlock,
            ExecutionPayloadEnvelope as HezeExecutionPayloadEnvelope,
            ExecutionRequests as HezeExecutionRequests, SignedBeaconBlock as HezeSignedBeaconBlock,
            SignedBlindedExecutionPayloadEnvelope as HezeSignedBlindedExecutionPayloadEnvelope,
            SignedExecutionPayloadEnvelope as HezeSignedExecutionPayloadEnvelope,
        },
    },
    izar::{
        beacon_state::BeaconState as IzarBeaconState,
        containers::{
            Attestation as IzarAttestation, AttesterSlashing as IzarAttesterSlashing,
            BeaconBlock as IzarBeaconBlock,
            ExecutionPayloadEnvelope as IzarExecutionPayloadEnvelope,
            ExecutionRequests as IzarExecutionRequests,
            PayloadAttestationMessage as IzarPayloadAttestationMessage,
            ProposerSlashing as IzarProposerSlashing, SignedBeaconBlock as IzarSignedBeaconBlock,
            SignedBeaconBlockHeader as IzarSignedBeaconBlockHeader,
            SignedBlindedExecutionPayloadEnvelope as IzarSignedBlindedExecutionPayloadEnvelope,
            SignedExecutionPayloadBid as IzarSignedExecutionPayloadBid,
            SignedExecutionPayloadEnvelope as IzarSignedExecutionPayloadEnvelope,
            SignedProposerPreferences as IzarSignedProposerPreferences,
            SingleAttestation as IzarSingleAttestation,
        },
        primitives::VrfProof,
    },
    nonstandard::{ExecutionPayloadBody, Phase},
    phase0::{
        beacon_state::BeaconState as Phase0BeaconState,
        containers::{
            AggregateAndProof as Phase0AggregateAndProof, Attestation as Phase0Attestation,
            AttestationData, AttesterSlashing as Phase0AttesterSlashing,
            BeaconBlock as Phase0BeaconBlock, BeaconBlockHeader,
            ProposerSlashing as Phase0ProposerSlashing,
            SignedAggregateAndProof as Phase0SignedAggregateAndProof,
            SignedBeaconBlock as Phase0SignedBeaconBlock,
            SignedBeaconBlockHeader as Phase0SignedBeaconBlockHeader,
        },
        primitives::{
            DepositIndex, ExecutionBlockHash, ExecutionBlockNumber, Slot, UnixSeconds,
            ValidatorIndex,
        },
    },
    preset::{Mainnet, Preset},
    traits::{
        BeaconBlock as _, BeaconState as _, BlockBodyWithExecutionRequests,
        ExecutionPayload as ExecutionPayloadTrait,
        ExecutionPayloadEnvelope as ExecutionPayloadEnvelopeTrait, PostAltairBeaconState,
        PostBellatrixBeaconState, PostCapellaBeaconState, PostElectraBeaconState,
        PostFuluBeaconState, PostGloasBeaconState, PostHezeBeaconState, SignedBeaconBlock as _,
    },
};

#[derive(Clone, PartialEq, Eq, Debug, From, VariantCount, Serialize)]
#[serde(bound = "", untagged)]
pub enum BeaconState<P: Preset> {
    Phase0(Hc<Phase0BeaconState<P>>),
    Altair(Hc<AltairBeaconState<P>>),
    Bellatrix(Hc<BellatrixBeaconState<P>>),
    Capella(Hc<CapellaBeaconState<P>>),
    Deneb(Hc<DenebBeaconState<P>>),
    Electra(Hc<ElectraBeaconState<P>>),
    Fulu(Hc<FuluBeaconState<P>>),
    Gloas(Hc<GloasBeaconState<P>>),
    Heze(Hc<HezeBeaconState<P>>),
    Izar(Hc<IzarBeaconState<P>>),
}

// This assertion will become incorrect if later phases don't modify `BeaconState`.
const_assert_eq!(BeaconState::<Mainnet>::VARIANT_COUNT, Phase::CARDINALITY);

#[duplicate_item(
    implementor;
    [Phase0BeaconState];
    [AltairBeaconState];
    [BellatrixBeaconState];
    [CapellaBeaconState];
    [DenebBeaconState];
    [ElectraBeaconState];
    [FuluBeaconState];
    [GloasBeaconState];
    [HezeBeaconState];
    [IzarBeaconState];
)]
impl<P: Preset> From<implementor<P>> for BeaconState<P> {
    fn from(state: implementor<P>) -> Self {
        Hc::from(state).into()
    }
}

impl<P: Preset> SszSize for BeaconState<P> {
    // The const parameter should be `Self::VARIANT_COUNT`, but `Self` refers to a generic type.
    // Type parameters cannot be used in `const` contexts until `generic_const_exprs` is stable.
    const SIZE: Size = Size::for_untagged_union::<{ Phase::CARDINALITY }>([
        Phase0BeaconState::<P>::SIZE,
        AltairBeaconState::<P>::SIZE,
        BellatrixBeaconState::<P>::SIZE,
        CapellaBeaconState::<P>::SIZE,
        DenebBeaconState::<P>::SIZE,
        ElectraBeaconState::<P>::SIZE,
        FuluBeaconState::<P>::SIZE,
        GloasBeaconState::<P>::SIZE,
        HezeBeaconState::<P>::SIZE,
        IzarBeaconState::<P>::SIZE,
    ]);
}

impl<P: Preset> SszRead<Config> for BeaconState<P> {
    fn from_ssz_unchecked(config: &Config, bytes: &[u8]) -> Result<Self, ReadError> {
        let slot = Self::slot_from_ssz(bytes)?;
        let phase = config.phase_at_slot::<P>(slot);

        let state = Self::from_ssz_at_phase(phase, bytes)?;

        assert_eq!(slot, state.slot());

        Ok(state)
    }
}

impl<P: Preset> SszWrite for BeaconState<P> {
    fn write_variable(&self, bytes: &mut Vec<u8>) -> Result<(), WriteError> {
        match self {
            Self::Phase0(state) => state.write_variable(bytes),
            Self::Altair(state) => state.write_variable(bytes),
            Self::Bellatrix(state) => state.write_variable(bytes),
            Self::Capella(state) => state.write_variable(bytes),
            Self::Deneb(state) => state.write_variable(bytes),
            Self::Electra(state) => state.write_variable(bytes),
            Self::Fulu(state) => state.write_variable(bytes),
            Self::Gloas(state) => state.write_variable(bytes),
            Self::Heze(state) => state.write_variable(bytes),
            Self::Izar(state) => state.write_variable(bytes),
        }
    }
}

impl<P: Preset> SszHash for BeaconState<P> {
    type PackingFactor = U1;

    fn hash_tree_root(&self) -> H256 {
        match self {
            Self::Phase0(state) => state.hash_tree_root(),
            Self::Altair(state) => state.hash_tree_root(),
            Self::Bellatrix(state) => state.hash_tree_root(),
            Self::Capella(state) => state.hash_tree_root(),
            Self::Deneb(state) => state.hash_tree_root(),
            Self::Electra(state) => state.hash_tree_root(),
            Self::Fulu(state) => state.hash_tree_root(),
            Self::Gloas(state) => state.hash_tree_root(),
            Self::Heze(state) => state.hash_tree_root(),
            Self::Izar(state) => state.hash_tree_root(),
        }
    }
}

impl<P: Preset> BeaconState<P> {
    pub fn with_execution_payload_header(
        mut self,
        execution_payload_header: Option<ExecutionPayloadHeader<P>>,
    ) -> Result<Self, StatePhaseError> {
        let Some(execution_payload_header) = execution_payload_header else {
            return Ok(self);
        };

        match (&mut self, execution_payload_header) {
            (Self::Bellatrix(state), ExecutionPayloadHeader::Bellatrix(header)) => {
                state.latest_execution_payload_header = header;
            }
            (Self::Capella(state), ExecutionPayloadHeader::Capella(header)) => {
                state.latest_execution_payload_header = header;
            }
            (Self::Deneb(state), ExecutionPayloadHeader::Deneb(header)) => {
                state.latest_execution_payload_header = header;
            }
            (Self::Electra(state), ExecutionPayloadHeader::Deneb(header)) => {
                state.latest_execution_payload_header = header;
            }
            (Self::Fulu(state), ExecutionPayloadHeader::Deneb(header)) => {
                state.latest_execution_payload_header = header;
            }
            (_, header) => {
                // This match arm will silently match any new phases.
                // Cause a compilation error if a new phase is added.
                const_assert_eq!(Phase::CARDINALITY, 10);

                return Err(StatePhaseError {
                    state_phase: self.phase(),
                    payload_phase: header.phase(),
                });
            }
        }

        Ok(self)
    }

    pub fn with_execution_payload_bid(
        mut self,
        execution_payload_bid: Option<ExecutionPayloadBid<P>>,
    ) -> Result<Self, StatePhaseError> {
        let Some(execution_payload_bid) = execution_payload_bid else {
            return Ok(self);
        };

        match &mut self {
            Self::Gloas(state) => {
                state.latest_execution_payload_bid = execution_payload_bid;
            }
            _ => {
                // This match arm will silently match any new phases.
                // Cause a compilation error if a new phase is added.
                const_assert_eq!(Phase::CARDINALITY, 10);

                return Err(StatePhaseError {
                    state_phase: self.phase(),
                    payload_phase: Phase::Gloas,
                });
            }
        }

        Ok(self)
    }

    pub const fn phase(&self) -> Phase {
        match self {
            Self::Phase0(_) => Phase::Phase0,
            Self::Altair(_) => Phase::Altair,
            Self::Bellatrix(_) => Phase::Bellatrix,
            Self::Capella(_) => Phase::Capella,
            Self::Deneb(_) => Phase::Deneb,
            Self::Electra(_) => Phase::Electra,
            Self::Fulu(_) => Phase::Fulu,
            Self::Gloas(_) => Phase::Gloas,
            Self::Heze(_) => Phase::Heze,
            Self::Izar(_) => Phase::Izar,
        }
    }

    // TODO(Grandine Team): Consider turning `BeaconState::post_*` into trait methods too.
    //                      That would make it possible to downcast trait objects when needed.
    //                      Adding the methods to the `BeaconState` trait would be tricky due to the
    //                      use of `duplicate::duplicate_item`.
    //                      Consider defining a new trait. Implement it for `*BeaconBlock` too.

    pub const fn post_altair(&self) -> Option<&dyn PostAltairBeaconState<P>> {
        match self {
            Self::Phase0(_) => None,
            Self::Altair(state) => Some(state),
            Self::Bellatrix(state) => Some(state),
            Self::Capella(state) => Some(state),
            Self::Deneb(state) => Some(state),
            Self::Electra(state) => Some(state),
            Self::Fulu(state) => Some(state),
            Self::Gloas(state) => Some(state),
            Self::Heze(state) => Some(state),
            Self::Izar(state) => Some(state),
        }
    }

    pub fn post_altair_mut(&mut self) -> Option<&mut dyn PostAltairBeaconState<P>> {
        match self {
            Self::Phase0(_) => None,
            Self::Altair(state) => Some(state),
            Self::Bellatrix(state) => Some(state),
            Self::Capella(state) => Some(state),
            Self::Deneb(state) => Some(state),
            Self::Electra(state) => Some(state),
            Self::Fulu(state) => Some(state),
            Self::Gloas(state) => Some(state),
            Self::Heze(state) => Some(state),
            Self::Izar(state) => Some(state),
        }
    }

    pub const fn post_bellatrix(&self) -> Option<&dyn PostBellatrixBeaconState<P>> {
        match self {
            Self::Phase0(_) | Self::Altair(_) => None,
            Self::Bellatrix(state) => Some(state),
            Self::Capella(state) => Some(state),
            Self::Deneb(state) => Some(state),
            Self::Electra(state) => Some(state),
            Self::Fulu(state) => Some(state),
            Self::Gloas(state) => Some(state),
            Self::Heze(state) => Some(state),
            Self::Izar(state) => Some(state),
        }
    }

    pub fn post_bellatrix_mut(&mut self) -> Option<&mut dyn PostBellatrixBeaconState<P>> {
        match self {
            Self::Phase0(_) | Self::Altair(_) => None,
            Self::Bellatrix(state) => Some(state),
            Self::Capella(state) => Some(state),
            Self::Deneb(state) => Some(state),
            Self::Electra(state) => Some(state),
            Self::Fulu(state) => Some(state),
            Self::Gloas(state) => Some(state),
            Self::Heze(state) => Some(state),
            Self::Izar(state) => Some(state),
        }
    }

    pub const fn post_capella(&self) -> Option<&dyn PostCapellaBeaconState<P>> {
        match self {
            Self::Phase0(_) | Self::Altair(_) | Self::Bellatrix(_) => None,
            Self::Capella(state) => Some(state),
            Self::Deneb(state) => Some(state),
            Self::Electra(state) => Some(state),
            Self::Fulu(state) => Some(state),
            Self::Gloas(state) => Some(state),
            Self::Heze(state) => Some(state),
            Self::Izar(state) => Some(state),
        }
    }

    #[expect(clippy::same_name_method)]
    pub fn post_electra(&self) -> Option<&dyn PostElectraBeaconState<P>> {
        match self {
            Self::Phase0(_)
            | Self::Altair(_)
            | Self::Bellatrix(_)
            | Self::Capella(_)
            | Self::Deneb(_) => None,
            Self::Electra(state) => Some(state),
            Self::Fulu(state) => Some(state),
            Self::Gloas(state) => Some(state),
            Self::Heze(state) => Some(state),
            Self::Izar(state) => Some(state),
        }
    }

    pub fn post_electra_mut(&mut self) -> Option<&mut dyn PostElectraBeaconState<P>> {
        match self {
            Self::Phase0(_)
            | Self::Altair(_)
            | Self::Bellatrix(_)
            | Self::Capella(_)
            | Self::Deneb(_) => None,
            Self::Electra(state) => Some(state),
            Self::Fulu(state) => Some(state),
            Self::Gloas(state) => Some(state),
            Self::Heze(state) => Some(state),
            Self::Izar(state) => Some(state),
        }
    }

    #[expect(clippy::same_name_method)]
    pub fn post_fulu(&self) -> Option<&dyn PostFuluBeaconState<P>> {
        match self {
            Self::Phase0(_)
            | Self::Altair(_)
            | Self::Bellatrix(_)
            | Self::Capella(_)
            | Self::Deneb(_)
            | Self::Electra(_) => None,
            Self::Fulu(state) => Some(state),
            Self::Gloas(state) => Some(state),
            Self::Heze(state) => Some(state),
            Self::Izar(state) => Some(state),
        }
    }

    pub fn post_fulu_mut(&mut self) -> Option<&mut dyn PostFuluBeaconState<P>> {
        match self {
            Self::Phase0(_)
            | Self::Altair(_)
            | Self::Bellatrix(_)
            | Self::Capella(_)
            | Self::Deneb(_)
            | Self::Electra(_) => None,
            Self::Fulu(state) => Some(state),
            Self::Gloas(state) => Some(state),
            Self::Heze(state) => Some(state),
            Self::Izar(state) => Some(state),
        }
    }

    #[expect(clippy::same_name_method)]
    pub fn post_gloas(&self) -> Option<&dyn PostGloasBeaconState<P>> {
        match self {
            Self::Phase0(_)
            | Self::Altair(_)
            | Self::Bellatrix(_)
            | Self::Capella(_)
            | Self::Deneb(_)
            | Self::Electra(_)
            | Self::Fulu(_) => None,
            Self::Gloas(state) => Some(state),
            Self::Heze(state) => Some(state),
            Self::Izar(state) => Some(state),
        }
    }

    pub fn post_gloas_mut(&mut self) -> Option<&mut dyn PostGloasBeaconState<P>> {
        match self {
            Self::Phase0(_)
            | Self::Altair(_)
            | Self::Bellatrix(_)
            | Self::Capella(_)
            | Self::Deneb(_)
            | Self::Electra(_)
            | Self::Fulu(_) => None,
            Self::Gloas(state) => Some(state),
            Self::Heze(state) => Some(state),
            Self::Izar(state) => Some(state),
        }
    }

    #[expect(clippy::same_name_method)]
    pub fn post_heze_mut(&mut self) -> Option<&mut dyn PostHezeBeaconState<P>> {
        match self {
            Self::Heze(state) => Some(state),
            _ => None,
        }
    }

    pub fn set_cached_root(&self, root: H256) {
        match self {
            Self::Phase0(state) => state.set_cached_root(root),
            Self::Altair(state) => state.set_cached_root(root),
            Self::Bellatrix(state) => state.set_cached_root(root),
            Self::Capella(state) => state.set_cached_root(root),
            Self::Deneb(state) => state.set_cached_root(root),
            Self::Electra(state) => state.set_cached_root(root),
            Self::Fulu(state) => state.set_cached_root(root),
            Self::Gloas(state) => state.set_cached_root(root),
            Self::Heze(state) => state.set_cached_root(root),
            Self::Izar(state) => state.set_cached_root(root),
        }
    }

    pub fn deposit_requests_start_index(&self) -> Option<DepositIndex> {
        match self {
            Self::Phase0(_)
            | Self::Altair(_)
            | Self::Bellatrix(_)
            | Self::Capella(_)
            | Self::Deneb(_) => None,
            Self::Electra(state) => Some(state.deposit_requests_start_index),
            Self::Fulu(state) => Some(state.deposit_requests_start_index),
            Self::Gloas(state) => Some(state.deposit_requests_start_index),
            Self::Heze(state) => Some(state.deposit_requests_start_index),
            Self::Izar(state) => Some(state.deposit_requests_start_index),
        }
    }

    pub fn slot_from_ssz(bytes: &[u8]) -> Result<Slot, ReadError> {
        // There are 2 fixed parts before `state.slot`:
        // - The contents of `state.genesis_time`.
        // - The contents of `state.genesis_validators_root`.
        let slot_start = UnixSeconds::SIZE.get().saturating_add(H256::SIZE.get());
        let slot_end = slot_start.saturating_add(Slot::SIZE.get());
        let slot_bytes = ssz::subslice(bytes, slot_start..slot_end)?;

        Slot::from_ssz_default(slot_bytes)
    }

    pub fn from_ssz_at_phase(phase: Phase, bytes: &[u8]) -> Result<Self, ReadError> {
        let state = match phase {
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

        Ok(state)
    }
}

#[derive(Clone, PartialEq, Eq, Debug, From, VariantCount, Deserialize, Serialize)]
#[serde(bound = "", untagged)]
pub enum SignedBeaconBlock<P: Preset> {
    Phase0(Phase0SignedBeaconBlock<P>),
    Altair(AltairSignedBeaconBlock<P>),
    Bellatrix(BellatrixSignedBeaconBlock<P>),
    Capella(CapellaSignedBeaconBlock<P>),
    Deneb(DenebSignedBeaconBlock<P>),
    Electra(ElectraSignedBeaconBlock<P>),
    Fulu(FuluSignedBeaconBlock<P>),
    Gloas(GloasSignedBeaconBlock<P>),
    Heze(HezeSignedBeaconBlock<P>),
    Izar(IzarSignedBeaconBlock<P>),
}

// This assertion will become incorrect if later phases don't modify `SignedBeaconBlock`.
const_assert_eq!(
    SignedBeaconBlock::<Mainnet>::VARIANT_COUNT,
    Phase::CARDINALITY,
);

impl<P: Preset> SszSize for SignedBeaconBlock<P> {
    // The const parameter should be `Self::VARIANT_COUNT`, but `Self` refers to a generic type.
    // Type parameters cannot be used in `const` contexts until `generic_const_exprs` is stable.
    const SIZE: Size = Size::for_untagged_union::<{ Phase::CARDINALITY }>([
        Phase0SignedBeaconBlock::<P>::SIZE,
        AltairSignedBeaconBlock::<P>::SIZE,
        BellatrixSignedBeaconBlock::<P>::SIZE,
        CapellaSignedBeaconBlock::<P>::SIZE,
        DenebSignedBeaconBlock::<P>::SIZE,
        ElectraSignedBeaconBlock::<P>::SIZE,
        FuluSignedBeaconBlock::<P>::SIZE,
        GloasSignedBeaconBlock::<P>::SIZE,
        HezeSignedBeaconBlock::<P>::SIZE,
        IzarSignedBeaconBlock::<P>::SIZE,
    ]);
}

impl<P: Preset> SszRead<Config> for SignedBeaconBlock<P> {
    fn from_ssz_unchecked(config: &Config, bytes: &[u8]) -> Result<Self, ReadError> {
        // There are 2 fixed parts before `block.message.slot`:
        // - The offset of `block.message`.
        // - The contents of `block.signature`.
        // The offset is the size of both, so it tells a BLS signature from an XMSS one.
        let offset_end = Offset::SIZE.get();
        let slot_start = ssz::read_offset_unchecked(ssz::subslice(bytes, 0..offset_end)?)?;
        let slot_end = slot_start.saturating_add(Slot::SIZE.get());
        let slot = Slot::from_ssz_default(ssz::subslice(bytes, slot_start..slot_end)?)?;
        let phase = config.phase_at_slot::<P>(slot);

        let block = Self::from_ssz_at_phase(phase, bytes)?;

        assert_eq!(slot, block.message().slot());

        Ok(block)
    }
}

impl<P: Preset> SszWrite for SignedBeaconBlock<P> {
    fn write_variable(&self, bytes: &mut Vec<u8>) -> Result<(), WriteError> {
        match self {
            Self::Phase0(block) => block.write_variable(bytes),
            Self::Altair(block) => block.write_variable(bytes),
            Self::Bellatrix(block) => block.write_variable(bytes),
            Self::Capella(block) => block.write_variable(bytes),
            Self::Deneb(block) => block.write_variable(bytes),
            Self::Electra(block) => block.write_variable(bytes),
            Self::Fulu(block) => block.write_variable(bytes),
            Self::Gloas(block) => block.write_variable(bytes),
            Self::Heze(block) => block.write_variable(bytes),
            Self::Izar(block) => block.write_variable(bytes),
        }
    }
}

impl<P: Preset> SszHash for SignedBeaconBlock<P> {
    type PackingFactor = U1;

    fn hash_tree_root(&self) -> H256 {
        match self {
            Self::Phase0(block) => block.hash_tree_root(),
            Self::Altair(block) => block.hash_tree_root(),
            Self::Bellatrix(block) => block.hash_tree_root(),
            Self::Capella(block) => block.hash_tree_root(),
            Self::Deneb(block) => block.hash_tree_root(),
            Self::Electra(block) => block.hash_tree_root(),
            Self::Fulu(block) => block.hash_tree_root(),
            Self::Gloas(block) => block.hash_tree_root(),
            Self::Heze(block) => block.hash_tree_root(),
            Self::Izar(block) => block.hash_tree_root(),
        }
    }
}

impl<P: Preset> SignedBeaconBlock<P> {
    // TODO: remove this once `/eth/v1/beacon/blocks` is removed or
    //`types::combined::SignedBeaconBlock` no longer contains identical variants
    #[must_use]
    pub fn upgrade(self) -> Self {
        match self {
            Self::Electra(ElectraSignedBeaconBlock { message, signature }) => {
                let ElectraBeaconBlock {
                    slot,
                    proposer_index,
                    parent_root,
                    state_root,
                    body:
                        ElectraBeaconBlockBody {
                            randao_reveal,
                            eth1_data,
                            graffiti,
                            proposer_slashings,
                            attester_slashings,
                            attestations,
                            deposits,
                            voluntary_exits,
                            sync_aggregate,
                            execution_payload,
                            bls_to_execution_changes,
                            blob_kzg_commitments,
                            execution_requests,
                        },
                } = message.into_inner();

                Self::Fulu(FuluSignedBeaconBlock {
                    message: FuluBeaconBlock {
                        slot,
                        proposer_index,
                        parent_root,
                        state_root,
                        body: FuluBeaconBlockBody {
                            randao_reveal,
                            eth1_data,
                            graffiti,
                            proposer_slashings,
                            attester_slashings,
                            attestations,
                            deposits,
                            voluntary_exits,
                            sync_aggregate,
                            execution_payload,
                            bls_to_execution_changes,
                            blob_kzg_commitments,
                            execution_requests,
                        },
                    }
                    .into(),
                    signature,
                })
            }
            _ => self,
        }
    }

    pub fn split(self) -> (BeaconBlock<P>, SignatureBytes) {
        match self {
            Self::Phase0(block) => {
                let Phase0SignedBeaconBlock { message, signature } = block;
                (message.into(), signature)
            }
            Self::Altair(block) => {
                let AltairSignedBeaconBlock { message, signature } = block;
                (message.into(), signature)
            }
            Self::Bellatrix(block) => {
                let BellatrixSignedBeaconBlock { message, signature } = block;
                (message.into(), signature)
            }
            Self::Capella(block) => {
                let CapellaSignedBeaconBlock { message, signature } = block;
                (message.into(), signature)
            }
            Self::Deneb(block) => {
                let DenebSignedBeaconBlock { message, signature } = block;
                (message.into(), signature)
            }
            Self::Electra(block) => {
                let ElectraSignedBeaconBlock { message, signature } = block;
                (message.into(), signature)
            }
            Self::Fulu(block) => {
                let FuluSignedBeaconBlock { message, signature } = block;
                (message.into(), signature)
            }
            Self::Gloas(block) => {
                let GloasSignedBeaconBlock { message, signature } = block;
                (message.into(), signature)
            }
            Self::Heze(block) => {
                let HezeSignedBeaconBlock { message, signature } = block;
                (message.into(), signature)
            }
            Self::Izar(block) => (block.message.into(), SignatureBytes::zero()),
        }
    }

    pub fn execution_payload(self) -> Option<ExecutionPayload<P>> {
        match self {
            Self::Phase0(_) | Self::Altair(_) | Self::Gloas(_) | Self::Heze(_) | Self::Izar(_) => {
                None
            }
            Self::Bellatrix(block) => Some(ExecutionPayload::Bellatrix(
                block.message.into_inner().body.execution_payload,
            )),
            Self::Capella(block) => Some(ExecutionPayload::Capella(
                block.message.into_inner().body.execution_payload,
            )),
            Self::Deneb(block) => Some(ExecutionPayload::Deneb(
                block.message.into_inner().body.execution_payload,
            )),
            Self::Electra(block) => Some(ExecutionPayload::Deneb(
                block.message.into_inner().body.execution_payload,
            )),
            Self::Fulu(block) => Some(ExecutionPayload::Deneb(
                block.message.into_inner().body.execution_payload,
            )),
        }
    }

    pub fn execution_payload_body(self) -> Option<ExecutionPayloadBody<P>> {
        self.execution_payload().map(Into::into)
    }

    pub const fn phase(&self) -> Phase {
        match self {
            Self::Phase0(_) => Phase::Phase0,
            Self::Altair(_) => Phase::Altair,
            Self::Bellatrix(_) => Phase::Bellatrix,
            Self::Capella(_) => Phase::Capella,
            Self::Deneb(_) => Phase::Deneb,
            Self::Electra(_) => Phase::Electra,
            Self::Fulu(_) => Phase::Fulu,
            Self::Gloas(_) => Phase::Gloas,
            Self::Heze(_) => Phase::Heze,
            Self::Izar(_) => Phase::Izar,
        }
    }

    pub fn execution_block_hash(&self) -> Option<ExecutionBlockHash> {
        self.message()
            .body()
            .with_payload_bid()
            .map(|body| body.execution_payload_bid().block_hash)
            .or_else(|| {
                self.message()
                    .body()
                    .with_execution_payload()
                    .map(|body| body.execution_payload().block_hash())
            })
    }

    pub fn execution_gas_limit(&self) -> Option<Gas> {
        self.message()
            .body()
            .with_payload_bid()
            .map(|body| body.execution_payload_bid().gas_limit)
            .or_else(|| {
                self.message()
                    .body()
                    .with_execution_payload()
                    .map(|body| body.execution_payload().gas_limit())
            })
    }

    #[must_use]
    pub const fn xmss_signature(&self) -> Option<&XmssSignature> {
        match self {
            Self::Izar(block) => Some(&block.signature),
            _ => None,
        }
    }

    pub fn to_header(&self) -> Phase0SignedBeaconBlockHeader {
        self.message().to_header().with_signature(self.signature())
    }

    pub fn from_ssz_at_phase(phase: Phase, bytes: &[u8]) -> Result<Self, ReadError> {
        let block = match phase {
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

        Ok(block)
    }

    #[must_use]
    pub fn payload_bid(&self) -> Option<&ExecutionPayloadBid<P>> {
        self.message().payload_bid()
    }
}

#[derive(Clone, Debug, From, VariantCount, Serialize)]
#[serde(bound = "", untagged)]
pub enum BeaconBlock<P: Preset> {
    Phase0(Hc<Phase0BeaconBlock<P>>),
    Altair(Hc<AltairBeaconBlock<P>>),
    Bellatrix(Hc<BellatrixBeaconBlock<P>>),
    Capella(Hc<CapellaBeaconBlock<P>>),
    Deneb(Hc<DenebBeaconBlock<P>>),
    Electra(Hc<ElectraBeaconBlock<P>>),
    Fulu(Hc<FuluBeaconBlock<P>>),
    Gloas(Hc<GloasBeaconBlock<P>>),
    Heze(Hc<HezeBeaconBlock<P>>),
    Izar(Hc<IzarBeaconBlock<P>>),
}

// This assertion will become incorrect if later phases don't modify `BeaconBlock`.
const_assert_eq!(BeaconBlock::<Mainnet>::VARIANT_COUNT, Phase::CARDINALITY);

impl<P: Preset> SszSize for BeaconBlock<P> {
    // The const parameter should be `Self::VARIANT_COUNT`, but `Self` refers to a generic type.
    // Type parameters cannot be used in `const` contexts until `generic_const_exprs` is stable.
    const SIZE: Size = Size::for_untagged_union::<{ Phase::CARDINALITY }>([
        Phase0BeaconBlock::<P>::SIZE,
        AltairBeaconBlock::<P>::SIZE,
        BellatrixBeaconBlock::<P>::SIZE,
        CapellaBeaconBlock::<P>::SIZE,
        DenebBeaconBlock::<P>::SIZE,
        ElectraBeaconBlock::<P>::SIZE,
        FuluBeaconBlock::<P>::SIZE,
        GloasBeaconBlock::<P>::SIZE,
        HezeBeaconBlock::<P>::SIZE,
        IzarBeaconBlock::<P>::SIZE,
    ]);
}

impl<P: Preset> SszRead<Config> for BeaconBlock<P> {
    fn from_ssz_unchecked(config: &Config, bytes: &[u8]) -> Result<Self, ReadError> {
        // The offset of `block.slot` is the first fixed part in `block`.
        let slot_start = 0;
        let slot_end = slot_start + Slot::SIZE.get();
        let slot_bytes = ssz::subslice(bytes, slot_start..slot_end)?;
        let slot = Slot::from_ssz_default(slot_bytes)?;
        let phase = config.phase_at_slot::<P>(slot);

        let block = match phase {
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

        assert_eq!(slot, block.slot());

        Ok(block)
    }
}

impl<P: Preset> SszWrite for BeaconBlock<P> {
    fn write_variable(&self, bytes: &mut Vec<u8>) -> Result<(), WriteError> {
        match self {
            Self::Phase0(block) => block.write_variable(bytes),
            Self::Altair(block) => block.write_variable(bytes),
            Self::Bellatrix(block) => block.write_variable(bytes),
            Self::Capella(block) => block.write_variable(bytes),
            Self::Deneb(block) => block.write_variable(bytes),
            Self::Electra(block) => block.write_variable(bytes),
            Self::Fulu(block) => block.write_variable(bytes),
            Self::Gloas(block) => block.write_variable(bytes),
            Self::Heze(block) => block.write_variable(bytes),
            Self::Izar(block) => block.write_variable(bytes),
        }
    }
}

impl<P: Preset> SszHash for BeaconBlock<P> {
    type PackingFactor = U1;

    fn hash_tree_root(&self) -> H256 {
        match self {
            Self::Phase0(block) => block.hash_tree_root(),
            Self::Altair(block) => block.hash_tree_root(),
            Self::Bellatrix(block) => block.hash_tree_root(),
            Self::Capella(block) => block.hash_tree_root(),
            Self::Deneb(block) => block.hash_tree_root(),
            Self::Electra(block) => block.hash_tree_root(),
            Self::Fulu(block) => block.hash_tree_root(),
            Self::Gloas(block) => block.hash_tree_root(),
            Self::Heze(block) => block.hash_tree_root(),
            Self::Izar(block) => block.hash_tree_root(),
        }
    }
}

impl<P: Preset> BeaconBlock<P> {
    pub fn set_graffiti(&mut self, graffiti: H256) {
        match self {
            Self::Phase0(block) => {
                block.body.graffiti = graffiti;
            }
            Self::Altair(block) => {
                block.body.graffiti = graffiti;
            }
            Self::Bellatrix(block) => {
                block.body.graffiti = graffiti;
            }
            Self::Capella(block) => {
                block.body.graffiti = graffiti;
            }
            Self::Deneb(block) => {
                block.body.graffiti = graffiti;
            }
            Self::Electra(block) => {
                block.body.graffiti = graffiti;
            }
            Self::Fulu(block) => {
                block.body.graffiti = graffiti;
            }
            Self::Gloas(block) => {
                block.body.graffiti = graffiti;
            }
            Self::Heze(block) => {
                block.body.graffiti = graffiti;
            }
            Self::Izar(block) => {
                block.body.graffiti = graffiti;
            }
        }
    }

    pub fn with_zero_signature(self) -> SignedBeaconBlock<P> {
        self.with_signature(SignatureBytes::zero())
    }

    /// `None` unless the block is from PQ or later.
    #[must_use]
    pub fn with_xmss_signature(self, signature: XmssSignature) -> Option<SignedBeaconBlock<P>> {
        match self {
            Self::Izar(message) => Some(IzarSignedBeaconBlock { message, signature }.into()),
            _ => None,
        }
    }

    pub fn with_signature(self, signature: SignatureBytes) -> SignedBeaconBlock<P> {
        match self {
            Self::Phase0(message) => Phase0SignedBeaconBlock { message, signature }.into(),
            Self::Altair(message) => AltairSignedBeaconBlock { message, signature }.into(),
            Self::Bellatrix(message) => BellatrixSignedBeaconBlock { message, signature }.into(),
            Self::Capella(message) => CapellaSignedBeaconBlock { message, signature }.into(),
            Self::Deneb(message) => DenebSignedBeaconBlock { message, signature }.into(),
            Self::Electra(message) => ElectraSignedBeaconBlock { message, signature }.into(),
            Self::Fulu(message) => FuluSignedBeaconBlock { message, signature }.into(),
            Self::Gloas(message) => GloasSignedBeaconBlock { message, signature }.into(),
            Self::Heze(message) => HezeSignedBeaconBlock { message, signature }.into(),
            // PQ blocks carry XMSS signatures. See `BeaconBlock::with_xmss_signature`.
            Self::Izar(message) => IzarSignedBeaconBlock {
                message,
                signature: XmssSignature::empty(),
            }
            .into(),
        }
    }

    #[must_use]
    pub fn with_state_root(mut self, state_root: H256) -> Self {
        match &mut self {
            Self::Phase0(block) => block.state_root = state_root,
            Self::Altair(block) => block.state_root = state_root,
            Self::Bellatrix(block) => block.state_root = state_root,
            Self::Capella(block) => block.state_root = state_root,
            Self::Deneb(block) => block.state_root = state_root,
            Self::Electra(block) => block.state_root = state_root,
            Self::Fulu(block) => block.state_root = state_root,
            Self::Gloas(block) => block.state_root = state_root,
            Self::Heze(block) => block.state_root = state_root,
            Self::Izar(block) => block.state_root = state_root,
        }

        self
    }

    pub fn with_execution_payload(
        mut self,
        execution_payload: Option<ExecutionPayload<P>>,
    ) -> Result<Self, BlockPhaseError> {
        let Some(execution_payload) = execution_payload else {
            return Ok(self);
        };

        match (&mut self, execution_payload) {
            (Self::Bellatrix(block), ExecutionPayload::Bellatrix(payload)) => {
                block.body.execution_payload = payload;
            }
            (Self::Capella(block), ExecutionPayload::Capella(payload)) => {
                block.body.execution_payload = payload;
            }
            (Self::Deneb(block), ExecutionPayload::Deneb(payload)) => {
                block.body.execution_payload = payload;
            }
            (Self::Electra(block), ExecutionPayload::Deneb(payload)) => {
                block.body.execution_payload = payload;
            }
            (Self::Fulu(block), ExecutionPayload::Deneb(payload)) => {
                block.body.execution_payload = payload;
            }
            (_, payload) => {
                // This match arm will silently match any new phases.
                // Cause a compilation error if a new phase is added.
                const_assert_eq!(Phase::CARDINALITY, 10);

                return Err(BlockPhaseError {
                    block_phase: self.phase(),
                    payload_phase: payload.phase(),
                });
            }
        }

        Ok(self)
    }

    #[must_use]
    pub fn with_blob_kzg_commitments(
        mut self,
        blob_kzg_commitments: Option<ContiguousList<KzgCommitment, P::MaxBlobCommitmentsPerBlock>>,
    ) -> Self {
        let Some(commitments) = blob_kzg_commitments else {
            return self;
        };

        match &mut self {
            Self::Deneb(block) => block.body.blob_kzg_commitments = commitments,
            Self::Electra(block) => block.body.blob_kzg_commitments = commitments,
            Self::Fulu(block) => block.body.blob_kzg_commitments = commitments,
            _ => {
                // This match arm will silently match any new phases.
                // Cause a compilation error if a new phase is added.
                const_assert_eq!(Phase::CARDINALITY, 10);
            }
        }

        self
    }

    #[must_use]
    pub fn with_execution_requests(
        mut self,
        execution_requests: Option<ExecutionRequests<P>>,
    ) -> Self {
        let Some(ExecutionRequests::Electra(execution_requests)) = execution_requests else {
            return self;
        };

        match &mut self {
            Self::Electra(block) => block.body.execution_requests = execution_requests,
            Self::Fulu(block) => block.body.execution_requests = execution_requests,
            _ => {
                // This match arm will silently match any new phases.
                // Cause a compilation error if a new phase is added.
                const_assert_eq!(Phase::CARDINALITY, 10);
            }
        }

        self
    }

    #[must_use]
    pub fn with_signed_execution_payload_bid(
        mut self,
        payload_bid: Option<SignedExecutionPayloadBid<P>>,
    ) -> Self {
        let Some(payload_bid) = payload_bid else {
            return self;
        };

        match (&mut self, payload_bid) {
            (Self::Gloas(block), SignedExecutionPayloadBid::Gloas(payload_bid)) => {
                block.body.signed_execution_payload_bid = payload_bid;
            }
            (Self::Heze(block), SignedExecutionPayloadBid::Gloas(payload_bid)) => {
                block.body.signed_execution_payload_bid = payload_bid;
            }
            (Self::Izar(block), SignedExecutionPayloadBid::Izar(payload_bid)) => {
                block.body.signed_execution_payload_bid = payload_bid;
            }
            _ => {
                // This match arm will silently match any new phases.
                // Cause a compilation error if a new phase is added.
                const_assert_eq!(Phase::CARDINALITY, 10);
            }
        }

        self
    }

    pub fn into_blinded(
        self,
        execution_payload_header: ExecutionPayloadHeader<P>,
        kzg_commitments: Option<ContiguousList<KzgCommitment, P::MaxBlobCommitmentsPerBlock>>,
        execution_requests: Option<ElectraExecutionRequests<P>>,
    ) -> Result<BlindedBeaconBlock<P>, BlockPhaseError> {
        match (self, execution_payload_header) {
            (Self::Bellatrix(block), ExecutionPayloadHeader::Bellatrix(header)) => Ok(block
                .into_inner()
                .with_execution_payload_header(header)
                .into()),
            (Self::Capella(block), ExecutionPayloadHeader::Capella(header)) => Ok(block
                .into_inner()
                .with_execution_payload_header(header)
                .into()),
            (Self::Deneb(block), ExecutionPayloadHeader::Deneb(header)) => Ok(block
                .into_inner()
                .with_execution_payload_header_and_kzg_commitments(header, kzg_commitments)
                .into()),
            (Self::Electra(block), ExecutionPayloadHeader::Deneb(header)) => Ok(block
                .into_inner()
                .with_execution_payload_header_and_kzg_commitments(
                    header,
                    kzg_commitments,
                    execution_requests,
                )
                .into()),
            (Self::Fulu(block), ExecutionPayloadHeader::Deneb(header)) => Ok(block
                .into_inner()
                .with_execution_payload_header_and_kzg_commitments(
                    header,
                    kzg_commitments,
                    execution_requests,
                )
                .into()),
            (block, header) => {
                // This match arm will silently match any new phases.
                // Cause a compilation error if a new phase is added.
                const_assert_eq!(Phase::CARDINALITY, 10);

                Err(BlockPhaseError {
                    block_phase: block.phase(),
                    payload_phase: header.phase(),
                })
            }
        }
    }

    pub fn execution_payload(self) -> Option<ExecutionPayload<P>> {
        match self {
            Self::Phase0(_) | Self::Altair(_) | Self::Gloas(_) | Self::Heze(_) | Self::Izar(_) => {
                None
            }
            Self::Bellatrix(block) => Some(ExecutionPayload::Bellatrix(
                block.into_inner().body.execution_payload,
            )),
            Self::Capella(block) => Some(ExecutionPayload::Capella(
                block.into_inner().body.execution_payload,
            )),
            Self::Deneb(block) => Some(ExecutionPayload::Deneb(
                block.into_inner().body.execution_payload,
            )),
            Self::Electra(block) => Some(ExecutionPayload::Deneb(
                block.into_inner().body.execution_payload,
            )),
            Self::Fulu(block) => Some(ExecutionPayload::Deneb(
                block.into_inner().body.execution_payload,
            )),
        }
    }

    pub const fn phase(&self) -> Phase {
        match self {
            Self::Phase0(_) => Phase::Phase0,
            Self::Altair(_) => Phase::Altair,
            Self::Bellatrix(_) => Phase::Bellatrix,
            Self::Capella(_) => Phase::Capella,
            Self::Deneb(_) => Phase::Deneb,
            Self::Electra(_) => Phase::Electra,
            Self::Fulu(_) => Phase::Fulu,
            Self::Gloas(_) => Phase::Gloas,
            Self::Heze(_) => Phase::Heze,
            Self::Izar(_) => Phase::Izar,
        }
    }
}

#[derive(Debug, Error)]
#[error("{0} block has no blinded form")]
pub struct TryBlindedFromBlockError(Phase);

#[derive(Debug, Error)]
pub enum UnblindError {
    #[error("post-Gloas payload cannot be unblinded without block access list")]
    MissingBlockAccessList,
    #[error("post-Capella block cannot be unblinded without withdrawals")]
    MissingWithdrawals,
    #[error("pre-Capella block cannot be unblinded with withdrawals")]
    UnexpectedWithdrawals,
    #[error("payload body has more transactions than the block can hold")]
    TooManyTransactions,
    #[error("payload body has more withdrawals than the block can hold")]
    TooManyWithdrawals,
}

impl<P: Preset> TryFrom<BeaconBlock<P>> for BlindedBeaconBlock<P> {
    type Error = TryBlindedFromBlockError;

    fn try_from(block: BeaconBlock<P>) -> Result<Self, Self::Error> {
        let Some(body) = block.body().with_execution_payload() else {
            return Err(TryBlindedFromBlockError(block.phase()));
        };

        let kzg_commitments = block.body().with_blob_kzg_commitments().map(|body| {
            let commitments = body
                .blob_kzg_commitments()
                .iter()
                .copied()
                .collect::<Vec<_>>();
            ContiguousList::try_from(commitments)
                .expect("commitment count is bounded by MaxBlobCommitmentsPerBlock")
        });

        let execution_requests = block
            .body()
            .with_execution_requests()
            .map(BlockBodyWithExecutionRequests::execution_requests)
            .cloned();

        let payload_header = body.execution_payload().to_header();

        Ok(block
            .into_blinded(payload_header, kzg_commitments, execution_requests)
            .expect("phases should match because payload header was taken from block"))
    }
}

impl<P: Preset> From<BeaconBlock<P>> for SignedBeaconBlock<P> {
    fn from(beacon_block: BeaconBlock<P>) -> Self {
        match beacon_block {
            BeaconBlock::Phase0(message) => Phase0SignedBeaconBlock {
                message,
                signature: SignatureBytes::default(),
            }
            .into(),
            BeaconBlock::Altair(message) => AltairSignedBeaconBlock {
                message,
                signature: SignatureBytes::default(),
            }
            .into(),
            BeaconBlock::Bellatrix(message) => BellatrixSignedBeaconBlock {
                message,
                signature: SignatureBytes::default(),
            }
            .into(),
            BeaconBlock::Capella(message) => CapellaSignedBeaconBlock {
                message,
                signature: SignatureBytes::default(),
            }
            .into(),
            BeaconBlock::Deneb(message) => DenebSignedBeaconBlock {
                message,
                signature: SignatureBytes::default(),
            }
            .into(),
            BeaconBlock::Electra(message) => ElectraSignedBeaconBlock {
                message,
                signature: SignatureBytes::default(),
            }
            .into(),
            BeaconBlock::Fulu(message) => FuluSignedBeaconBlock {
                message,
                signature: SignatureBytes::default(),
            }
            .into(),
            BeaconBlock::Gloas(message) => GloasSignedBeaconBlock {
                message,
                signature: SignatureBytes::default(),
            }
            .into(),
            BeaconBlock::Heze(message) => HezeSignedBeaconBlock {
                message,
                signature: SignatureBytes::default(),
            }
            .into(),
            BeaconBlock::Izar(message) => IzarSignedBeaconBlock {
                message,
                signature: XmssSignature::empty(),
            }
            .into(),
        }
    }
}

impl<P: Preset> From<SignedBeaconBlock<P>> for BeaconBlock<P> {
    fn from(signed_block: SignedBeaconBlock<P>) -> Self {
        let (message, _) = signed_block.split();
        message
    }
}

// Deserialize does not correctly deserialize between Electra and Fulu versions
// because contents of the blocks are identical. Implemented for legacy reasons.
// Mainly `eth/v1/beacon/blinded_blocks`
#[derive(Clone, Debug, From, Deserialize, Serialize)]
#[serde(bound = "", untagged)]
#[cfg_attr(test, derive(VariantCount))]
pub enum SignedBlindedBeaconBlock<P: Preset> {
    Bellatrix(BellatrixSignedBlindedBeaconBlock<P>),
    Capella(CapellaSignedBlindedBeaconBlock<P>),
    Deneb(DenebSignedBlindedBeaconBlock<P>),
    Electra(ElectraSignedBlindedBeaconBlock<P>),
    Fulu(FuluSignedBlindedBeaconBlock<P>),
}

impl<P: Preset> SszSize for SignedBlindedBeaconBlock<P> {
    // The const parameter should be `Self::VARIANT_COUNT`, but `Self` refers to a generic type.
    // Type parameters cannot be used in `const` contexts until `generic_const_exprs` is stable.
    const SIZE: Size = Size::for_untagged_union::<{ Phase::CARDINALITY - 5 }>([
        BellatrixSignedBlindedBeaconBlock::<P>::SIZE,
        CapellaSignedBlindedBeaconBlock::<P>::SIZE,
        DenebSignedBlindedBeaconBlock::<P>::SIZE,
        ElectraSignedBlindedBeaconBlock::<P>::SIZE,
        FuluSignedBlindedBeaconBlock::<P>::SIZE,
    ]);
}

impl<P: Preset> SszRead<Config> for SignedBlindedBeaconBlock<P> {
    fn from_ssz_unchecked(config: &Config, bytes: &[u8]) -> Result<Self, ReadError> {
        // There are 2 fixed parts before `block.message.slot`:
        // - The offset of `block.message`.
        // - The contents of `block.signature`.
        let slot_start = Offset::SIZE
            .get()
            .saturating_add(SignatureBytes::SIZE.get());

        let slot_end = slot_start.saturating_add(Slot::SIZE.get());
        let slot_bytes = ssz::subslice(bytes, slot_start..slot_end)?;
        let slot = Slot::from_ssz_default(slot_bytes)?;
        let phase = config.phase_at_slot::<P>(slot);
        let block = Self::from_ssz(&phase, bytes)?;

        assert_eq!(slot, block.message().slot());

        Ok(block)
    }
}

impl<P: Preset> SszRead<Phase> for SignedBlindedBeaconBlock<P> {
    fn from_ssz_unchecked(phase: &Phase, bytes: &[u8]) -> Result<Self, ReadError> {
        let block = match phase {
            Phase::Phase0 => {
                return Err(ReadError::Custom {
                    message: "blinded block has slot in Phase 0",
                });
            }
            Phase::Altair => {
                return Err(ReadError::Custom {
                    message: "blinded block has slot in Altair",
                });
            }
            Phase::Bellatrix => Self::Bellatrix(SszReadDefault::from_ssz_default(bytes)?),
            Phase::Capella => Self::Capella(SszReadDefault::from_ssz_default(bytes)?),
            Phase::Deneb => Self::Deneb(SszReadDefault::from_ssz_default(bytes)?),
            Phase::Electra => Self::Electra(SszReadDefault::from_ssz_default(bytes)?),
            Phase::Fulu => Self::Fulu(SszReadDefault::from_ssz_default(bytes)?),
            Phase::Gloas | Phase::Heze | Phase::Izar => {
                return Err(ReadError::Custom {
                    message: "blinded block has slot in Gloas or later",
                });
            }
        };

        Ok(block)
    }
}

impl<P: Preset> SszWrite for SignedBlindedBeaconBlock<P> {
    fn write_variable(&self, bytes: &mut Vec<u8>) -> Result<(), WriteError> {
        match self {
            Self::Bellatrix(signed_blinded_block) => signed_blinded_block.write_variable(bytes),
            Self::Capella(signed_blinded_block) => signed_blinded_block.write_variable(bytes),
            Self::Deneb(signed_blinded_block) => signed_blinded_block.write_variable(bytes),
            Self::Electra(signed_blinded_block) => signed_blinded_block.write_variable(bytes),
            Self::Fulu(signed_blinded_block) => signed_blinded_block.write_variable(bytes),
        }
    }
}

impl<P: Preset> TryFrom<SignedBeaconBlock<P>> for SignedBlindedBeaconBlock<P> {
    type Error = TryBlindedFromBlockError;

    fn try_from(signed_block: SignedBeaconBlock<P>) -> Result<Self, Self::Error> {
        let (beacon_block, signature) = signed_block.split();

        let block = match beacon_block.try_into()? {
            BlindedBeaconBlock::Bellatrix(message) => {
                BellatrixSignedBlindedBeaconBlock { message, signature }.into()
            }
            BlindedBeaconBlock::Capella(message) => {
                CapellaSignedBlindedBeaconBlock { message, signature }.into()
            }
            BlindedBeaconBlock::Deneb(message) => {
                DenebSignedBlindedBeaconBlock { message, signature }.into()
            }
            BlindedBeaconBlock::Electra(message) => {
                ElectraSignedBlindedBeaconBlock { message, signature }.into()
            }
            BlindedBeaconBlock::Fulu(message) => {
                FuluSignedBlindedBeaconBlock { message, signature }.into()
            }
        };

        Ok(block)
    }
}

impl<P: Preset> SignedBlindedBeaconBlock<P> {
    pub fn unblind(
        self,
        payload_body: ExecutionPayloadBody<P>,
    ) -> Result<SignedBeaconBlock<P>, UnblindError> {
        let ExecutionPayloadBody {
            transactions,
            withdrawals,
            block_access_list: _,
        } = payload_body;

        let transactions = Arc::new(
            Arc::unwrap_or_clone(transactions)
                .map(Into::into)
                .try_into()
                .map_err(|_| UnblindError::TooManyTransactions)?,
        );

        let withdrawals = withdrawals
            .map(TryInto::try_into)
            .transpose()
            .map_err(|_| UnblindError::TooManyWithdrawals)?;

        let block: SignedBeaconBlock<P> = match (self, withdrawals) {
            (Self::Bellatrix(block), None) => {
                let BellatrixSignedBlindedBeaconBlock { message, signature } = block;
                let message = message.unblind(transactions);
                BellatrixSignedBeaconBlock { message, signature }.into()
            }
            (Self::Capella(block), Some(withdrawals)) => {
                let CapellaSignedBlindedBeaconBlock { message, signature } = block;
                let message = message.unblind(transactions, withdrawals);
                CapellaSignedBeaconBlock { message, signature }.into()
            }
            (Self::Deneb(block), Some(withdrawals)) => {
                let DenebSignedBlindedBeaconBlock { message, signature } = block;
                let message = message.unblind(transactions, withdrawals);
                DenebSignedBeaconBlock { message, signature }.into()
            }
            (Self::Electra(block), Some(withdrawals)) => {
                let ElectraSignedBlindedBeaconBlock { message, signature } = block;
                let message = message.unblind(transactions, withdrawals);
                ElectraSignedBeaconBlock { message, signature }.into()
            }
            (Self::Fulu(block), Some(withdrawals)) => {
                let FuluSignedBlindedBeaconBlock { message, signature } = block;
                let message = message.unblind(transactions, withdrawals);
                FuluSignedBeaconBlock { message, signature }.into()
            }
            (Self::Bellatrix(_), Some(_)) => return Err(UnblindError::UnexpectedWithdrawals),
            (_, None) => return Err(UnblindError::MissingWithdrawals),
        };

        Ok(block)
    }

    pub fn split(self) -> (BlindedBeaconBlock<P>, SignatureBytes) {
        match self {
            Self::Bellatrix(block) => {
                let BellatrixSignedBlindedBeaconBlock { message, signature } = block;
                (message.into(), signature)
            }
            Self::Capella(block) => {
                let CapellaSignedBlindedBeaconBlock { message, signature } = block;
                (message.into(), signature)
            }
            Self::Deneb(block) => {
                let DenebSignedBlindedBeaconBlock { message, signature } = block;
                (message.into(), signature)
            }
            Self::Electra(block) => {
                let ElectraSignedBlindedBeaconBlock { message, signature } = block;
                (message.into(), signature)
            }
            Self::Fulu(block) => {
                let FuluSignedBlindedBeaconBlock { message, signature } = block;
                (message.into(), signature)
            }
        }
    }

    pub const fn phase(&self) -> Phase {
        match self {
            Self::Bellatrix(_) => Phase::Bellatrix,
            Self::Capella(_) => Phase::Capella,
            Self::Deneb(_) => Phase::Deneb,
            Self::Electra(_) => Phase::Electra,
            Self::Fulu(_) => Phase::Fulu,
        }
    }

    // This could be decomposed like the old `SignedBeaconBlock::body_post_*` methods,
    // but that may require new traits for `BlindedBeaconBlock` and `BlindedBeaconBlockBody`.
    #[must_use]
    pub fn execution_payload_header(&self) -> &dyn ExecutionPayloadTrait<P> {
        match self {
            Self::Bellatrix(block) => &block.message.body.execution_payload_header,
            Self::Capella(block) => &block.message.body.execution_payload_header,
            Self::Deneb(block) => &block.message.body.execution_payload_header,
            Self::Electra(block) => &block.message.body.execution_payload_header,
            Self::Fulu(block) => &block.message.body.execution_payload_header,
        }
    }
}

#[derive(Debug, Clone, From, Deserialize, Serialize)]
#[serde(bound = "", untagged)]
#[cfg_attr(test, derive(VariantCount))]
pub enum BlindedBeaconBlock<P: Preset> {
    Bellatrix(BellatrixBlindedBeaconBlock<P>),
    Capella(CapellaBlindedBeaconBlock<P>),
    Deneb(DenebBlindedBeaconBlock<P>),
    Electra(ElectraBlindedBeaconBlock<P>),
    Fulu(FuluBlindedBeaconBlock<P>),
}

impl<P: Preset> SszSize for BlindedBeaconBlock<P> {
    // The const parameter should be `Self::VARIANT_COUNT`, but `Self` refers to a generic type.
    // Type parameters cannot be used in `const` contexts until `generic_const_exprs` is stable.
    const SIZE: Size = Size::for_untagged_union::<{ Phase::CARDINALITY - 5 }>([
        BellatrixBlindedBeaconBlock::<P>::SIZE,
        CapellaBlindedBeaconBlock::<P>::SIZE,
        DenebSignedBlindedBeaconBlock::<P>::SIZE,
        ElectraSignedBlindedBeaconBlock::<P>::SIZE,
        FuluBlindedBeaconBlock::<P>::SIZE,
    ]);
}

impl<P: Preset> SszRead<Phase> for BlindedBeaconBlock<P> {
    fn from_ssz_unchecked(phase: &Phase, bytes: &[u8]) -> Result<Self, ReadError> {
        let block = match phase {
            Phase::Phase0 => {
                return Err(ReadError::Custom {
                    message: "blinded block has slot in Phase 0",
                });
            }
            Phase::Altair => {
                return Err(ReadError::Custom {
                    message: "blinded block has slot in Altair",
                });
            }
            Phase::Bellatrix => Self::Bellatrix(SszReadDefault::from_ssz_default(bytes)?),
            Phase::Capella => Self::Capella(SszReadDefault::from_ssz_default(bytes)?),
            Phase::Deneb => Self::Deneb(SszReadDefault::from_ssz_default(bytes)?),
            Phase::Electra => Self::Electra(SszReadDefault::from_ssz_default(bytes)?),
            Phase::Fulu => Self::Fulu(SszReadDefault::from_ssz_default(bytes)?),
            Phase::Gloas | Phase::Heze | Phase::Izar => {
                return Err(ReadError::Custom {
                    message: "blinded block has slot in Gloas or later",
                });
            }
        };

        Ok(block)
    }
}

impl<P: Preset> SszWrite for BlindedBeaconBlock<P> {
    fn write_variable(&self, bytes: &mut Vec<u8>) -> Result<(), WriteError> {
        match self {
            Self::Bellatrix(block) => block.write_variable(bytes),
            Self::Capella(block) => block.write_variable(bytes),
            Self::Deneb(block) => block.write_variable(bytes),
            Self::Electra(block) => block.write_variable(bytes),
            Self::Fulu(block) => block.write_variable(bytes),
        }
    }
}

impl<P: Preset> SszHash for BlindedBeaconBlock<P> {
    type PackingFactor = U1;

    fn hash_tree_root(&self) -> H256 {
        match self {
            Self::Bellatrix(block) => block.hash_tree_root(),
            Self::Capella(block) => block.hash_tree_root(),
            Self::Deneb(block) => block.hash_tree_root(),
            Self::Electra(block) => block.hash_tree_root(),
            Self::Fulu(block) => block.hash_tree_root(),
        }
    }
}

impl<P: Preset> BlindedBeaconBlock<P> {
    pub fn with_signature(self, signature: SignatureBytes) -> SignedBlindedBeaconBlock<P> {
        match self {
            Self::Bellatrix(message) => {
                BellatrixSignedBlindedBeaconBlock { message, signature }.into()
            }
            Self::Capella(message) => CapellaSignedBlindedBeaconBlock { message, signature }.into(),
            Self::Deneb(message) => DenebSignedBlindedBeaconBlock { message, signature }.into(),
            Self::Electra(message) => ElectraSignedBlindedBeaconBlock { message, signature }.into(),
            Self::Fulu(message) => FuluSignedBlindedBeaconBlock { message, signature }.into(),
        }
    }

    #[must_use]
    pub const fn with_state_root(mut self, state_root: H256) -> Self {
        match &mut self {
            Self::Bellatrix(block) => block.state_root = state_root,
            Self::Capella(block) => block.state_root = state_root,
            Self::Deneb(block) => block.state_root = state_root,
            Self::Electra(block) => block.state_root = state_root,
            Self::Fulu(block) => block.state_root = state_root,
        }

        self
    }

    pub fn with_default_payload(self) -> BeaconBlock<P> {
        match self {
            Self::Bellatrix(block) => block
                .with_execution_payload(BellatrixExecutionPayload::default())
                .into(),
            Self::Capella(block) => block
                .with_execution_payload(CapellaExecutionPayload::default())
                .into(),
            Self::Deneb(block) => block
                .with_execution_payload(DenebExecutionPayload::default())
                .into(),
            Self::Electra(block) => block
                .with_execution_payload(DenebExecutionPayload::default())
                .into(),
            Self::Fulu(block) => block
                .with_execution_payload(DenebExecutionPayload::default())
                .into(),
        }
    }

    pub fn with_execution_payload(
        self,
        execution_payload: ExecutionPayload<P>,
    ) -> Result<BeaconBlock<P>, BlockPhaseError> {
        match (self, execution_payload) {
            (Self::Bellatrix(block), ExecutionPayload::Bellatrix(payload)) => {
                Ok(block.with_execution_payload(payload).into())
            }
            (Self::Capella(block), ExecutionPayload::Capella(payload)) => {
                Ok(block.with_execution_payload(payload).into())
            }
            (Self::Deneb(block), ExecutionPayload::Deneb(payload)) => {
                Ok(block.with_execution_payload(payload).into())
            }
            (Self::Electra(block), ExecutionPayload::Deneb(payload)) => {
                Ok(block.with_execution_payload(payload).into())
            }
            (Self::Fulu(block), ExecutionPayload::Deneb(payload)) => {
                Ok(block.with_execution_payload(payload).into())
            }
            (block, payload) => {
                // This match arm will silently match any new phases.
                // Cause a compilation error if a new phase is added.
                const_assert_eq!(Phase::CARDINALITY, 10);

                Err(BlockPhaseError {
                    block_phase: block.phase(),
                    payload_phase: payload.phase(),
                })
            }
        }
    }

    pub const fn phase(&self) -> Phase {
        match self {
            Self::Bellatrix(_) => Phase::Bellatrix,
            Self::Capella(_) => Phase::Capella,
            Self::Deneb(_) => Phase::Deneb,
            Self::Electra(_) => Phase::Electra,
            Self::Fulu(_) => Phase::Fulu,
        }
    }
}

#[derive(Clone, PartialEq, Eq, Debug, From, Deserialize, Serialize)]
#[serde(
    bound = "",
    deny_unknown_fields,
    rename_all = "lowercase",
    tag = "version",
    content = "data"
)]
pub enum ExecutionPayload<P: Preset> {
    Bellatrix(BellatrixExecutionPayload<P>),
    Capella(CapellaExecutionPayload<P>),
    Deneb(DenebExecutionPayload<P>),
    Gloas(GloasExecutionPayload<P>),
}

impl<P: Preset> SszHash for ExecutionPayload<P> {
    type PackingFactor = U1;

    fn hash_tree_root(&self) -> H256 {
        match self {
            Self::Bellatrix(payload) => payload.hash_tree_root(),
            Self::Capella(payload) => payload.hash_tree_root(),
            Self::Deneb(payload) => payload.hash_tree_root(),
            Self::Gloas(payload) => payload.hash_tree_root(),
        }
    }
}

impl<P: Preset> SszSize for ExecutionPayload<P> {
    // The const parameter should be `Self::VARIANT_COUNT`, but `Self` refers to a generic type.
    // Type parameters cannot be used in `const` contexts until `generic_const_exprs` is stable.
    const SIZE: Size = Size::for_untagged_union::<{ Phase::CARDINALITY - 6 }>([
        BellatrixExecutionPayload::<P>::SIZE,
        CapellaExecutionPayload::<P>::SIZE,
        DenebExecutionPayload::<P>::SIZE,
        GloasExecutionPayload::<P>::SIZE,
    ]);
}

impl<P: Preset> SszWrite for ExecutionPayload<P> {
    fn write_variable(&self, bytes: &mut Vec<u8>) -> Result<(), WriteError> {
        match self {
            Self::Bellatrix(payload) => payload.write_variable(bytes),
            Self::Capella(payload) => payload.write_variable(bytes),
            Self::Deneb(payload) => payload.write_variable(bytes),
            Self::Gloas(payload) => payload.write_variable(bytes),
        }
    }
}

impl<P: Preset> SszRead<Phase> for ExecutionPayload<P> {
    fn from_ssz_unchecked(phase: &Phase, bytes: &[u8]) -> Result<Self, ReadError> {
        let block = match phase {
            Phase::Phase0 => {
                return Err(ReadError::Custom {
                    message: "execution payload is not available in Phase 0",
                });
            }
            Phase::Altair => {
                return Err(ReadError::Custom {
                    message: "execution payload is not available in Altair",
                });
            }
            Phase::Bellatrix => Self::Bellatrix(SszReadDefault::from_ssz_default(bytes)?),
            Phase::Capella => Self::Capella(SszReadDefault::from_ssz_default(bytes)?),
            Phase::Deneb | Phase::Electra | Phase::Fulu => {
                Self::Deneb(SszReadDefault::from_ssz_default(bytes)?)
            }
            Phase::Gloas | Phase::Heze | Phase::Izar => {
                Self::Gloas(SszReadDefault::from_ssz_default(bytes)?)
            }
        };

        Ok(block)
    }
}

impl<P: Preset> ExecutionPayload<P> {
    pub const fn is_valid_with(&self, phase: Phase) -> bool {
        matches!(
            (self, phase),
            (Self::Bellatrix(_), Phase::Bellatrix)
                | (Self::Capella(_), Phase::Capella)
                | (Self::Deneb(_), Phase::Deneb | Phase::Electra | Phase::Fulu)
                | (Self::Gloas(_), Phase::Gloas | Phase::Heze)
        )
    }

    pub const fn phase(&self) -> Phase {
        match self {
            Self::Bellatrix(_) => Phase::Bellatrix,
            Self::Capella(_) => Phase::Capella,
            Self::Deneb(_) => Phase::Deneb,
            Self::Gloas(_) => Phase::Gloas,
        }
    }

    pub const fn block_number(&self) -> ExecutionBlockNumber {
        match self {
            Self::Bellatrix(payload) => payload.block_number,
            Self::Capella(payload) => payload.block_number,
            Self::Deneb(payload) => payload.block_number,
            Self::Gloas(payload) => payload.block_number,
        }
    }

    pub const fn block_hash(&self) -> ExecutionBlockHash {
        match self {
            Self::Bellatrix(payload) => payload.block_hash,
            Self::Capella(payload) => payload.block_hash,
            Self::Deneb(payload) => payload.block_hash,
            Self::Gloas(payload) => payload.block_hash,
        }
    }

    pub const fn gas_limit(&self) -> Gas {
        match self {
            Self::Bellatrix(payload) => payload.gas_limit,
            Self::Capella(payload) => payload.gas_limit,
            Self::Deneb(payload) => payload.gas_limit,
            Self::Gloas(payload) => payload.gas_limit,
        }
    }

    pub const fn parent_hash(&self) -> ExecutionBlockHash {
        match self {
            Self::Bellatrix(payload) => payload.parent_hash,
            Self::Capella(payload) => payload.parent_hash,
            Self::Deneb(payload) => payload.parent_hash,
            Self::Gloas(payload) => payload.parent_hash,
        }
    }

    pub const fn prev_randao(&self) -> H256 {
        match self {
            Self::Bellatrix(payload) => payload.prev_randao,
            Self::Capella(payload) => payload.prev_randao,
            Self::Deneb(payload) => payload.prev_randao,
            Self::Gloas(payload) => payload.prev_randao,
        }
    }
}

impl<P: Preset> From<ExecutionPayload<P>> for ExecutionPayloadBody<P> {
    fn from(payload: ExecutionPayload<P>) -> Self {
        match payload {
            ExecutionPayload::Bellatrix(payload) => payload.into(),
            ExecutionPayload::Capella(payload) => payload.into(),
            ExecutionPayload::Deneb(payload) => payload.into(),
            ExecutionPayload::Gloas(payload) => (&payload).into(),
        }
    }
}

#[derive(From, Deserialize)]
#[serde(bound = "", untagged)]
pub enum ExecutionPayloadHeader<P: Preset> {
    Bellatrix(BellatrixExecutionPayloadHeader<P>),
    Capella(CapellaExecutionPayloadHeader<P>),
    Deneb(DenebExecutionPayloadHeader<P>),
    Gloas(ExecutionPayloadBid<P>),
}

impl<P: Preset> ExecutionPayloadHeader<P> {
    pub const fn phase(&self) -> Phase {
        match self {
            Self::Bellatrix(_) => Phase::Bellatrix,
            Self::Capella(_) => Phase::Capella,
            Self::Deneb(_) => Phase::Deneb,
            Self::Gloas(_) => Phase::Gloas,
        }
    }
}

// TODO(feature/deneb): `ExecutionPayloadParams` seems to correspond to `NewPayloadRequest` from
//                      `consensus-specs`. Try redesigning to match it exactly or remove this type
//                      entirely. Is this module the right place for it? See:
//                      - <https://github.com/ethereum/consensus-specs/releases/tag/v1.4.0-alpha.0>
//                      - <https://github.com/ethereum/consensus-specs/pull/3359>
//                      - <https://github.com/ethereum/consensus-specs/pull/5619>
#[derive(Clone, Serialize)]
pub enum ExecutionPayloadParams<P: Preset> {
    Deneb {
        versioned_hashes: Vec<VersionedHash>,
        parent_beacon_block_root: H256,
    },
    Electra {
        versioned_hashes: Vec<VersionedHash>,
        parent_beacon_block_root: H256,
        execution_requests: ElectraExecutionRequests<P>,
    },
    Gloas {
        versioned_hashes: Vec<VersionedHash>,
        parent_beacon_block_root: H256,
        execution_requests: ExecutionRequests<P>,
    },
}

#[derive(Debug, Clone, From, PartialEq, Eq, Deserialize, Serialize)]
#[serde(bound = "", untagged)]
pub enum ExecutionRequests<P: Preset> {
    Electra(ElectraExecutionRequests<P>),
    Gloas(GloasExecutionRequests<P>),
    Heze(HezeExecutionRequests<P>),
    Izar(IzarExecutionRequests<P>),
}

impl<P: Preset> ExecutionRequests<P> {
    /// The requests in the layout of `phase`.
    /// Heze keeps the Gloas Engine API methods, so their responses do not say which one it is.
    #[must_use]
    pub fn at_phase(self, phase: Phase) -> Option<Self> {
        match (self, phase) {
            (Self::Gloas(requests), Phase::Heze) => Some(Self::Heze(requests.into())),
            (Self::Heze(requests), Phase::Gloas) => requests.to_gloas().map(Self::Gloas),
            (requests, _) => Some(requests),
        }
    }
}

impl<P: Preset> SszSize for ExecutionRequests<P> {
    // The const parameter should be `Self::VARIANT_COUNT`, but `Self` refers to a generic type.
    // Type parameters cannot be used in `const` contexts until `generic_const_exprs` is stable.
    const SIZE: Size = Size::for_untagged_union::<{ Phase::CARDINALITY - 6 }>([
        ElectraExecutionRequests::<P>::SIZE,
        GloasExecutionRequests::<P>::SIZE,
        HezeExecutionRequests::<P>::SIZE,
        IzarExecutionRequests::<P>::SIZE,
    ]);
}

impl<P: Preset> SszWrite for ExecutionRequests<P> {
    fn write_variable(&self, bytes: &mut Vec<u8>) -> Result<(), WriteError> {
        match self {
            Self::Electra(execution_requests) => execution_requests.write_variable(bytes),
            Self::Gloas(execution_requests) => execution_requests.write_variable(bytes),
            Self::Heze(execution_requests) => execution_requests.write_variable(bytes),
            Self::Izar(execution_requests) => execution_requests.write_variable(bytes),
        }
    }
}

impl<P: Preset> SszHash for ExecutionRequests<P> {
    type PackingFactor = U1;

    fn hash_tree_root(&self) -> H256 {
        match self {
            Self::Electra(execution_requests) => execution_requests.hash_tree_root(),
            Self::Gloas(execution_requests) => execution_requests.hash_tree_root(),
            Self::Heze(execution_requests) => execution_requests.hash_tree_root(),
            Self::Izar(execution_requests) => execution_requests.hash_tree_root(),
        }
    }
}

/// The execution requests of a payload envelope.
#[derive(Clone, Copy, Debug)]
pub enum EnvelopeExecutionRequests<'requests, P: Preset> {
    Gloas(&'requests GloasExecutionRequests<P>),
    Heze(&'requests HezeExecutionRequests<P>),
    Izar(&'requests IzarExecutionRequests<P>),
}

impl<'requests, P: Preset> EnvelopeExecutionRequests<'requests, P> {
    #[must_use]
    pub fn hash_tree_root(self) -> H256 {
        match self {
            Self::Gloas(execution_requests) => execution_requests.hash_tree_root(),
            Self::Heze(execution_requests) => execution_requests.hash_tree_root(),
            Self::Izar(execution_requests) => execution_requests.hash_tree_root(),
        }
    }

    #[must_use]
    pub fn is_empty(self) -> bool {
        match self {
            Self::Gloas(execution_requests) => {
                *execution_requests == GloasExecutionRequests::default()
            }
            Self::Heze(execution_requests) => {
                *execution_requests == HezeExecutionRequests::default()
            }
            Self::Izar(execution_requests) => {
                *execution_requests == IzarExecutionRequests::default()
            }
        }
    }

    #[must_use]
    pub const fn phase(self) -> Phase {
        match self {
            Self::Gloas(_) => Phase::Gloas,
            Self::Heze(_) => Phase::Heze,
            Self::Izar(_) => Phase::Izar,
        }
    }

    #[must_use]
    pub const fn deposits(self) -> &'requests GloasDepositRequests {
        match self {
            Self::Gloas(execution_requests) => &execution_requests.deposits,
            Self::Heze(execution_requests) => &execution_requests.deposits,
            Self::Izar(execution_requests) => &execution_requests.deposits,
        }
    }

    #[must_use]
    pub const fn builder_exits(self) -> &'requests BuilderExitRequests<P> {
        match self {
            Self::Gloas(execution_requests) => &execution_requests.builder_exits,
            Self::Heze(execution_requests) => &execution_requests.builder_exits,
            Self::Izar(execution_requests) => &execution_requests.builder_exits,
        }
    }

    #[must_use]
    pub const fn gloas(self) -> Option<&'requests GloasExecutionRequests<P>> {
        match self {
            Self::Gloas(execution_requests) => Some(execution_requests),
            Self::Heze(_) | Self::Izar(_) => None,
        }
    }

    #[must_use]
    pub fn to_owned(self) -> ExecutionRequests<P> {
        match self {
            Self::Gloas(execution_requests) => execution_requests.clone().into(),
            Self::Heze(execution_requests) => execution_requests.clone().into(),
            Self::Izar(execution_requests) => execution_requests.clone().into(),
        }
    }

    /// The requests in the Heze layout, which is a superset of the Gloas one.
    #[must_use]
    pub fn to_heze(self) -> Option<HezeExecutionRequests<P>> {
        match self {
            Self::Gloas(execution_requests) => Some(execution_requests.clone().into()),
            Self::Heze(execution_requests) => Some(execution_requests.clone()),
            Self::Izar(_) => None,
        }
    }

    /// The requests in the Izar layout, as an Izar block carries those of its parent.
    #[must_use]
    pub fn to_izar(self) -> IzarExecutionRequests<P> {
        match self {
            Self::Gloas(execution_requests) => {
                HezeExecutionRequests::from(execution_requests.clone()).into()
            }
            Self::Heze(execution_requests) => execution_requests.clone().into(),
            Self::Izar(execution_requests) => execution_requests.clone(),
        }
    }

    #[must_use]
    pub const fn izar(self) -> Option<&'requests IzarExecutionRequests<P>> {
        match self {
            Self::Gloas(_) | Self::Heze(_) => None,
            Self::Izar(execution_requests) => Some(execution_requests),
        }
    }

    #[must_use]
    pub fn payload_params(
        self,
        versioned_hashes: Vec<VersionedHash>,
        parent_beacon_block_root: H256,
    ) -> ExecutionPayloadParams<P> {
        ExecutionPayloadParams::Gloas {
            versioned_hashes,
            parent_beacon_block_root,
            execution_requests: self.to_owned(),
        }
    }
}

/// A BLS signature before PQ, an XMSS signature from PQ.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SignatureRef<'signature> {
    Bls(SignatureBytes),
    Xmss(&'signature XmssSignature),
}

// Envelopes cannot be told apart by their slot alone without a `Config`.
// PQ envelopes are signed with XMSS, which moves the offset of `message`.
// Gloas and Heze layouts differ in the number of fields in `execution_requests`, which the first
// offset inside it encodes.
#[derive(Clone, PartialEq, Eq, Debug, From, Deserialize, Serialize)]
#[serde(bound = "", untagged)]
pub enum SignedExecutionPayloadEnvelope<P: Preset> {
    Gloas(GloasSignedExecutionPayloadEnvelope<P>),
    Heze(HezeSignedExecutionPayloadEnvelope<P>),
    Izar(IzarSignedExecutionPayloadEnvelope<P>),
}

#[derive(Clone, PartialEq, Eq, Debug, From, Deserialize, Serialize)]
#[serde(bound = "", untagged)]
pub enum ExecutionPayloadEnvelope<P: Preset> {
    Gloas(GloasExecutionPayloadEnvelope<P>),
    Heze(HezeExecutionPayloadEnvelope<P>),
    Izar(IzarExecutionPayloadEnvelope<P>),
}

#[derive(Clone, PartialEq, Eq, Debug, From)]
pub enum SignedBlindedExecutionPayloadEnvelope<P: Preset> {
    Gloas(GloasSignedBlindedExecutionPayloadEnvelope<P>),
    Heze(HezeSignedBlindedExecutionPayloadEnvelope<P>),
    Izar(IzarSignedBlindedExecutionPayloadEnvelope<P>),
}

const BLS_ENVELOPE_MESSAGE_OFFSET: usize = Offset::SIZE.get() + SignatureBytes::SIZE.get();
const XMSS_ENVELOPE_MESSAGE_OFFSET: usize = Offset::SIZE.get() + XmssSignature::SIZE.get();
const GLOAS_EXECUTION_REQUESTS_FIXED_SIZE: usize = 5 * Offset::SIZE.get();
const HEZE_EXECUTION_REQUESTS_FIXED_SIZE: usize = 7 * Offset::SIZE.get();
const IZAR_EXECUTION_REQUESTS_FIXED_SIZE: usize = 10 * Offset::SIZE.get();

fn read_offset(bytes: &[u8], start: usize) -> Result<usize, ReadError> {
    let end = start.saturating_add(Offset::SIZE.get());
    let offset = u32::from_ssz_default(ssz::subslice(bytes, start..end)?)?;

    Ok(usize::try_from(offset).expect("u32 fits in usize on every supported platform"))
}

/// The phase of an unsigned envelope (full or blinded), from the layout of its requests.
fn envelope_message_phase(message: &[u8]) -> Result<Phase, ReadError> {
    // `execution_requests` is the second field. Its offset follows the offset of the payload.
    let requests_start = read_offset(message, Offset::SIZE.get())?;
    let requests = message.get(requests_start..).ok_or(ReadError::Custom {
        message: "payload envelope execution requests offset is out of bounds",
    })?;

    match read_offset(requests, 0)? {
        GLOAS_EXECUTION_REQUESTS_FIXED_SIZE => Ok(Phase::Gloas),
        HEZE_EXECUTION_REQUESTS_FIXED_SIZE => Ok(Phase::Heze),
        IZAR_EXECUTION_REQUESTS_FIXED_SIZE => Ok(Phase::Izar),
        _ => Err(ReadError::Custom {
            message: "payload envelope has an unknown layout",
        }),
    }
}

fn signed_envelope_phase(bytes: &[u8]) -> Result<Phase, ReadError> {
    match read_offset(bytes, 0)? {
        XMSS_ENVELOPE_MESSAGE_OFFSET => Ok(Phase::Izar),
        BLS_ENVELOPE_MESSAGE_OFFSET => envelope_message_phase(ssz::subslice(
            bytes,
            BLS_ENVELOPE_MESSAGE_OFFSET..bytes.len(),
        )?),
        _ => Err(ReadError::Custom {
            message: "signed payload envelope has an unexpected message offset",
        }),
    }
}

impl<P: Preset> SszSize for ExecutionPayloadEnvelope<P> {
    const SIZE: Size = Size::for_untagged_union([
        GloasExecutionPayloadEnvelope::<P>::SIZE,
        HezeExecutionPayloadEnvelope::<P>::SIZE,
        IzarExecutionPayloadEnvelope::<P>::SIZE,
    ]);
}

impl<P: Preset, C> SszRead<C> for ExecutionPayloadEnvelope<P> {
    fn from_ssz_unchecked(_context: &C, bytes: &[u8]) -> Result<Self, ReadError> {
        match envelope_message_phase(bytes)? {
            Phase::Heze => Ok(Self::Heze(SszReadDefault::from_ssz_default(bytes)?)),
            Phase::Izar => Ok(Self::Izar(SszReadDefault::from_ssz_default(bytes)?)),
            _ => Ok(Self::Gloas(SszReadDefault::from_ssz_default(bytes)?)),
        }
    }
}

impl<P: Preset> SszWrite for ExecutionPayloadEnvelope<P> {
    fn write_variable(&self, bytes: &mut Vec<u8>) -> Result<(), WriteError> {
        match self {
            Self::Gloas(envelope) => envelope.write_variable(bytes),
            Self::Heze(envelope) => envelope.write_variable(bytes),
            Self::Izar(envelope) => envelope.write_variable(bytes),
        }
    }
}

impl<P: Preset> SszHash for ExecutionPayloadEnvelope<P> {
    type PackingFactor = U1;

    fn hash_tree_root(&self) -> H256 {
        match self {
            Self::Gloas(envelope) => envelope.hash_tree_root(),
            Self::Heze(envelope) => envelope.hash_tree_root(),
            Self::Izar(envelope) => envelope.hash_tree_root(),
        }
    }
}

impl<P: Preset> ExecutionPayloadEnvelope<P> {
    #[must_use]
    pub fn message(&self) -> &dyn ExecutionPayloadEnvelopeTrait<P> {
        match self {
            Self::Gloas(envelope) => envelope,
            Self::Heze(envelope) => envelope,
            Self::Izar(envelope) => envelope,
        }
    }

    /// `None` if the envelope is from PQ or later.
    #[must_use]
    pub fn with_signature(
        self,
        signature: SignatureBytes,
    ) -> Option<SignedExecutionPayloadEnvelope<P>> {
        match self {
            Self::Gloas(message) => {
                Some(GloasSignedExecutionPayloadEnvelope { message, signature }.into())
            }
            Self::Heze(message) => {
                Some(HezeSignedExecutionPayloadEnvelope { message, signature }.into())
            }
            Self::Izar(_) => None,
        }
    }

    /// `None` unless the envelope is from PQ or later.
    #[must_use]
    pub fn with_xmss_signature(
        self,
        signature: XmssSignature,
    ) -> Option<SignedExecutionPayloadEnvelope<P>> {
        match self {
            Self::Gloas(_) | Self::Heze(_) => None,
            Self::Izar(message) => {
                Some(IzarSignedExecutionPayloadEnvelope { message, signature }.into())
            }
        }
    }

    pub const fn phase(&self) -> Phase {
        match self {
            Self::Gloas(_) => Phase::Gloas,
            Self::Heze(_) => Phase::Heze,
            Self::Izar(_) => Phase::Izar,
        }
    }
}

duplicate::duplicate! {
    [
        implementor                                  gloas_type                                     heze_type                                     izar_type;
        [SignedExecutionPayloadEnvelope<P>]          [GloasSignedExecutionPayloadEnvelope<P>]        [HezeSignedExecutionPayloadEnvelope<P>]        [IzarSignedExecutionPayloadEnvelope<P>];
        [SignedBlindedExecutionPayloadEnvelope<P>]   [GloasSignedBlindedExecutionPayloadEnvelope<P>] [HezeSignedBlindedExecutionPayloadEnvelope<P>] [IzarSignedBlindedExecutionPayloadEnvelope<P>];
    ]

    impl<P: Preset> SszSize for implementor {
        const SIZE: Size =
            Size::for_untagged_union([<gloas_type>::SIZE, <heze_type>::SIZE, <izar_type>::SIZE]);
    }

    impl<P: Preset, C> SszRead<C> for implementor {
        fn from_ssz_unchecked(_context: &C, bytes: &[u8]) -> Result<Self, ReadError> {
            match signed_envelope_phase(bytes)? {
                Phase::Heze => Ok(Self::Heze(SszReadDefault::from_ssz_default(bytes)?)),
                Phase::Izar => Ok(Self::Izar(SszReadDefault::from_ssz_default(bytes)?)),
                _ => Ok(Self::Gloas(SszReadDefault::from_ssz_default(bytes)?)),
            }
        }
    }

    impl<P: Preset> SszWrite for implementor {
        fn write_variable(&self, bytes: &mut Vec<u8>) -> Result<(), WriteError> {
            match self {
                Self::Gloas(envelope) => envelope.write_variable(bytes),
                Self::Heze(envelope) => envelope.write_variable(bytes),
                Self::Izar(envelope) => envelope.write_variable(bytes),
            }
        }
    }

    impl<P: Preset> SszHash for implementor {
        type PackingFactor = U1;

        fn hash_tree_root(&self) -> H256 {
            match self {
                Self::Gloas(envelope) => envelope.hash_tree_root(),
                Self::Heze(envelope) => envelope.hash_tree_root(),
                Self::Izar(envelope) => envelope.hash_tree_root(),
            }
        }
    }

    impl<P: Preset> implementor {
        #[expect(clippy::same_name_method)]
        #[must_use]
        pub fn message(&self) -> &dyn ExecutionPayloadEnvelopeTrait<P> {
            match self {
                Self::Gloas(envelope) => &envelope.message,
                Self::Heze(envelope) => &envelope.message,
                Self::Izar(envelope) => &envelope.message,
            }
        }

        #[expect(clippy::same_name_method)]
        #[must_use]
        pub const fn signature(&self) -> SignatureRef<'_> {
            match self {
                Self::Gloas(envelope) => SignatureRef::Bls(envelope.signature),
                Self::Heze(envelope) => SignatureRef::Bls(envelope.signature),
                Self::Izar(envelope) => SignatureRef::Xmss(&envelope.signature),
            }
        }

        #[must_use]
        pub fn slot(&self) -> Slot {
            self.message().slot()
        }

        #[must_use]
        pub fn block_root(&self) -> H256 {
            self.message().block_root()
        }

        #[must_use]
        pub fn builder_index(&self) -> BuilderIndex {
            self.message().builder_index()
        }

        pub const fn phase(&self) -> Phase {
            match self {
                Self::Gloas(_) => Phase::Gloas,
                Self::Heze(_) => Phase::Heze,
                Self::Izar(_) => Phase::Izar,
            }
        }
    }
}

#[expect(
    clippy::multiple_inherent_impl,
    reason = "the methods shared with the blinded envelope are generated by `duplicate!`"
)]
impl<P: Preset> SignedExecutionPayloadEnvelope<P> {
    #[must_use]
    pub const fn execution_payload(&self) -> &GloasExecutionPayload<P> {
        match self {
            Self::Gloas(envelope) => &envelope.message.payload,
            Self::Heze(envelope) => &envelope.message.payload,
            Self::Izar(envelope) => &envelope.message.payload,
        }
    }

    #[must_use]
    pub fn execution_payload_body(&self) -> ExecutionPayloadBody<P> {
        self.execution_payload().into()
    }

    #[must_use]
    pub const fn gloas(&self) -> Option<&GloasSignedExecutionPayloadEnvelope<P>> {
        match self {
            Self::Gloas(envelope) => Some(envelope),
            Self::Heze(_) | Self::Izar(_) => None,
        }
    }

    /// The message and BLS signature of a Gloas or Heze envelope. `None` for PQ envelopes.
    #[must_use]
    pub fn split(self) -> Option<(ExecutionPayloadEnvelope<P>, SignatureBytes)> {
        match self {
            Self::Gloas(envelope) => Some((envelope.message.into(), envelope.signature)),
            Self::Heze(envelope) => Some((envelope.message.into(), envelope.signature)),
            Self::Izar(_) => None,
        }
    }
}

impl<P: Preset> From<&SignedExecutionPayloadEnvelope<P>> for PayloadEnvelopeIdentifier {
    fn from(envelope: &SignedExecutionPayloadEnvelope<P>) -> Self {
        Self {
            beacon_block_root: envelope.block_root(),
            builder_index: envelope.builder_index(),
        }
    }
}

#[expect(
    clippy::multiple_inherent_impl,
    reason = "the methods shared with the full envelope are generated by `duplicate!`"
)]
impl<P: Preset> SignedBlindedExecutionPayloadEnvelope<P> {
    pub fn unblind(
        self,
        payload_body: ExecutionPayloadBody<P>,
    ) -> Result<SignedExecutionPayloadEnvelope<P>, UnblindError> {
        match self {
            Self::Gloas(envelope) => envelope.unblind(payload_body).map(Into::into),
            Self::Heze(envelope) => envelope.unblind(payload_body).map(Into::into),
            Self::Izar(envelope) => envelope.unblind(payload_body).map(Into::into),
        }
    }
}

impl<P: Preset> From<SignedExecutionPayloadEnvelope<P>>
    for SignedBlindedExecutionPayloadEnvelope<P>
{
    fn from(envelope: SignedExecutionPayloadEnvelope<P>) -> Self {
        match envelope {
            SignedExecutionPayloadEnvelope::Gloas(envelope) => Self::Gloas(envelope.into()),
            SignedExecutionPayloadEnvelope::Heze(envelope) => Self::Heze(envelope.into()),
            SignedExecutionPayloadEnvelope::Izar(envelope) => Self::Izar(envelope.into()),
        }
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum LightClientBootstrap<P: Preset> {
    Altair(Box<AltairLightClientBootstrap<P>>),
    Capella(Box<CapellaLightClientBootstrap<P>>),
    Deneb(Box<DenebLightClientBootstrap<P>>),
    Electra(Box<ElectraLightClientBootstrap<P>>),
    Fulu(Box<FuluLightClientBootstrap<P>>),
    Gloas(Box<GloasLightClientBootstrap<P>>),
}

impl<P: Preset> LightClientBootstrap<P> {
    #[must_use]
    pub const fn phase(&self) -> Phase {
        match self {
            Self::Altair(_) => Phase::Altair,
            Self::Capella(_) => Phase::Capella,
            Self::Deneb(_) => Phase::Deneb,
            Self::Electra(_) => Phase::Electra,
            Self::Fulu(_) => Phase::Fulu,
            Self::Gloas(_) => Phase::Gloas,
        }
    }

    #[must_use]
    pub const fn slot(&self) -> Slot {
        match self {
            Self::Altair(bootstrap) => bootstrap.header.beacon.slot,
            Self::Capella(bootstrap) => bootstrap.header.beacon.slot,
            Self::Deneb(bootstrap) => bootstrap.header.beacon.slot,
            Self::Electra(bootstrap) => bootstrap.header.beacon.slot,
            Self::Fulu(bootstrap) => bootstrap.header.beacon.slot,
            Self::Gloas(bootstrap) => bootstrap.header.beacon.slot,
        }
    }
}

impl<P: Preset> SszSize for LightClientBootstrap<P> {
    // The const parameter should be `Self::VARIANT_COUNT`, but `Self` refers to a generic type.
    // Type parameters cannot be used in `const` contexts until `generic_const_exprs` is stable.
    const SIZE: Size = Size::for_untagged_union::<{ Phase::CARDINALITY - 4 }>([
        AltairLightClientBootstrap::<P>::SIZE,
        CapellaLightClientBootstrap::<P>::SIZE,
        DenebLightClientBootstrap::<P>::SIZE,
        ElectraLightClientBootstrap::<P>::SIZE,
        FuluLightClientBootstrap::<P>::SIZE,
        GloasLightClientBootstrap::<P>::SIZE,
    ]);
}

impl<P: Preset> SszWrite for LightClientBootstrap<P> {
    fn write_variable(&self, bytes: &mut Vec<u8>) -> Result<(), WriteError> {
        match self {
            Self::Altair(update) => {
                let length_before = bytes.len();
                let length_after =
                    length_before.saturating_add(AltairLightClientBootstrap::<P>::SIZE.get());

                bytes.resize(length_after, 0);
                update.write_fixed(&mut bytes[length_before..]);

                Ok(())
            }
            Self::Capella(update) => update.write_variable(bytes),
            Self::Deneb(update) => update.write_variable(bytes),
            Self::Electra(update) => update.write_variable(bytes),
            Self::Fulu(update) => update.write_variable(bytes),
            Self::Gloas(update) => update.write_variable(bytes),
        }
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum LightClientFinalityUpdate<P: Preset> {
    // Boxed to pass `clippy::large_enum_variant`.
    Altair(Box<AltairLightClientFinalityUpdate<P>>),
    Capella(Box<CapellaLightClientFinalityUpdate<P>>),
    Deneb(Box<DenebLightClientFinalityUpdate<P>>),
    Electra(Box<ElectraLightClientFinalityUpdate<P>>),
    Fulu(Box<FuluLightClientFinalityUpdate<P>>),
    Gloas(Box<GloasLightClientFinalityUpdate<P>>),
}

// It is difficult to implement `SszRead` for the combined `LightClientFinalityUpdate`.
// `attested_header` starts with a slot, but `LightClientHeader` becomes variable-size in Capella.
// It is possible to distinguish variants of `LightClientFinalityUpdate` by length as of Capella,
// but it becomes more difficult in Deneb and may become impossible in later phases.
assert_not_impl_any!(LightClientFinalityUpdate<Mainnet>: SszRead<Config>);

impl<P: Preset> SszSize for LightClientFinalityUpdate<P> {
    // The const parameter should be `Self::VARIANT_COUNT`, but `Self` refers to a generic type.
    // Type parameters cannot be used in `const` contexts until `generic_const_exprs` is stable.
    const SIZE: Size = Size::for_untagged_union::<{ Phase::CARDINALITY - 4 }>([
        AltairLightClientFinalityUpdate::<P>::SIZE,
        CapellaLightClientFinalityUpdate::<P>::SIZE,
        DenebLightClientFinalityUpdate::<P>::SIZE,
        ElectraLightClientFinalityUpdate::<P>::SIZE,
        FuluLightClientFinalityUpdate::<P>::SIZE,
        GloasLightClientFinalityUpdate::<P>::SIZE,
    ]);
}

impl<P: Preset> SszWrite for LightClientFinalityUpdate<P> {
    fn write_variable(&self, bytes: &mut Vec<u8>) -> Result<(), WriteError> {
        match self {
            Self::Altair(update) => {
                let length_before = bytes.len();
                let length_after =
                    length_before.saturating_add(AltairLightClientFinalityUpdate::<P>::SIZE.get());

                bytes.resize(length_after, 0);
                update.write_fixed(&mut bytes[length_before..]);

                Ok(())
            }
            Self::Capella(update) => update.write_variable(bytes),
            Self::Deneb(update) => update.write_variable(bytes),
            Self::Electra(update) => update.write_variable(bytes),
            Self::Fulu(update) => update.write_variable(bytes),
            Self::Gloas(update) => update.write_variable(bytes),
        }
    }
}

impl<P: Preset> LightClientFinalityUpdate<P> {
    #[must_use]
    pub const fn phase(&self) -> Phase {
        match self {
            Self::Altair(_) => Phase::Altair,
            Self::Capella(_) => Phase::Capella,
            Self::Deneb(_) => Phase::Deneb,
            Self::Electra(_) => Phase::Electra,
            Self::Fulu(_) => Phase::Fulu,
            Self::Gloas(_) => Phase::Gloas,
        }
    }

    #[must_use]
    pub const fn signature_slot(&self) -> Slot {
        match self {
            Self::Altair(update) => update.signature_slot,
            Self::Capella(update) => update.signature_slot,
            Self::Deneb(update) => update.signature_slot,
            Self::Electra(update) => update.signature_slot,
            Self::Fulu(update) => update.signature_slot,
            Self::Gloas(update) => update.signature_slot,
        }
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum LightClientOptimisticUpdate<P: Preset> {
    // Boxed to pass `clippy::large_enum_variant`.
    Altair(Box<AltairLightClientOptimisticUpdate<P>>),
    Capella(Box<CapellaLightClientOptimisticUpdate<P>>),
    Deneb(Box<DenebLightClientOptimisticUpdate<P>>),
    Electra(Box<ElectraLightClientOptimisticUpdate<P>>),
    Fulu(Box<FuluLightClientOptimisticUpdate<P>>),
    Gloas(Box<GloasLightClientOptimisticUpdate<P>>),
}

// It is difficult to implement `SszRead` for the combined `LightClientOptimisticUpdate`.
// `attested_header` starts with a slot, but `LightClientHeader` becomes variable-size in Capella.
// It is possible to distinguish variants of `LightClientOptimisticUpdate` by length as of Capella,
// but it becomes more difficult in Deneb and may become impossible in later phases.
assert_not_impl_any!(LightClientOptimisticUpdate<Mainnet>: SszRead<Config>);

impl<P: Preset> SszSize for LightClientOptimisticUpdate<P> {
    // The const parameter should be `Self::VARIANT_COUNT`, but `Self` refers to a generic type.
    // Type parameters cannot be used in `const` contexts until `generic_const_exprs` is stable.
    const SIZE: Size = Size::for_untagged_union::<{ Phase::CARDINALITY - 4 }>([
        AltairLightClientOptimisticUpdate::<P>::SIZE,
        CapellaLightClientOptimisticUpdate::<P>::SIZE,
        DenebLightClientOptimisticUpdate::<P>::SIZE,
        ElectraLightClientOptimisticUpdate::<P>::SIZE,
        FuluLightClientOptimisticUpdate::<P>::SIZE,
        GloasLightClientOptimisticUpdate::<P>::SIZE,
    ]);
}

impl<P: Preset> SszWrite for LightClientOptimisticUpdate<P> {
    fn write_variable(&self, bytes: &mut Vec<u8>) -> Result<(), WriteError> {
        match self {
            Self::Altair(update) => {
                let size = AltairLightClientOptimisticUpdate::<P>::SIZE.get();
                let length_before = bytes.len();
                let length_after = length_before.saturating_add(size);

                bytes.resize(length_after, 0);
                update.write_fixed(&mut bytes[length_before..]);

                Ok(())
            }
            Self::Capella(update) => update.write_variable(bytes),
            Self::Deneb(update) => update.write_variable(bytes),
            Self::Electra(update) => update.write_variable(bytes),
            Self::Fulu(update) => update.write_variable(bytes),
            Self::Gloas(update) => update.write_variable(bytes),
        }
    }
}

impl<P: Preset> LightClientOptimisticUpdate<P> {
    #[must_use]
    pub const fn phase(&self) -> Phase {
        match self {
            Self::Altair(_) => Phase::Altair,
            Self::Capella(_) => Phase::Capella,
            Self::Deneb(_) => Phase::Deneb,
            Self::Electra(_) => Phase::Electra,
            Self::Fulu(_) => Phase::Fulu,
            Self::Gloas(_) => Phase::Gloas,
        }
    }

    #[must_use]
    pub const fn signature_slot(&self) -> Slot {
        match self {
            Self::Altair(update) => update.signature_slot,
            Self::Capella(update) => update.signature_slot,
            Self::Deneb(update) => update.signature_slot,
            Self::Electra(update) => update.signature_slot,
            Self::Fulu(update) => update.signature_slot,
            Self::Gloas(update) => update.signature_slot,
        }
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum LightClientUpdate<P: Preset> {
    // Boxed to pass `clippy::large_enum_variant`.
    Altair(Box<AltairLightClientUpdate<P>>),
    Capella(Box<CapellaLightClientUpdate<P>>),
    Deneb(Box<DenebLightClientUpdate<P>>),
    Electra(Box<ElectraLightClientUpdate<P>>),
    Fulu(Box<FuluLightClientUpdate<P>>),
    Gloas(Box<GloasLightClientUpdate<P>>),
}

// It is difficult to implement `SszRead` for the combined `LightClientUpdate`.
// `attested_header` starts with a slot, but `LightClientHeader` becomes variable-size in Capella.
// It is possible to distinguish variants of `LightClientUpdate` by length as of Capella,
// but it becomes more difficult in Deneb and may become impossible in later phases.
assert_not_impl_any!(LightClientUpdate<Mainnet>: SszRead<Config>);

impl<P: Preset> SszSize for LightClientUpdate<P> {
    // The const parameter should be `Self::VARIANT_COUNT`, but `Self` refers to a generic type.
    // Type parameters cannot be used in `const` contexts until `generic_const_exprs` is stable.
    const SIZE: Size = Size::for_untagged_union::<{ Phase::CARDINALITY - 4 }>([
        AltairLightClientUpdate::<P>::SIZE,
        CapellaLightClientUpdate::<P>::SIZE,
        DenebLightClientUpdate::<P>::SIZE,
        ElectraLightClientUpdate::<P>::SIZE,
        FuluLightClientUpdate::<P>::SIZE,
        GloasLightClientUpdate::<P>::SIZE,
    ]);
}

impl<P: Preset> SszWrite for LightClientUpdate<P> {
    fn write_variable(&self, bytes: &mut Vec<u8>) -> Result<(), WriteError> {
        match self {
            Self::Altair(update) => {
                let length_before = bytes.len();
                let length_after =
                    length_before.saturating_add(AltairLightClientUpdate::<P>::SIZE.get());

                bytes.resize(length_after, 0);
                update.write_fixed(&mut bytes[length_before..]);

                Ok(())
            }
            Self::Capella(update) => update.write_variable(bytes),
            Self::Deneb(update) => update.write_variable(bytes),
            Self::Electra(update) => update.write_variable(bytes),
            Self::Fulu(update) => update.write_variable(bytes),
            Self::Gloas(update) => update.write_variable(bytes),
        }
    }
}

impl<P: Preset> LightClientUpdate<P> {
    #[must_use]
    pub fn signature_slot(&self) -> Slot {
        match self {
            Self::Altair(update) => update.signature_slot,
            Self::Capella(update) => update.signature_slot,
            Self::Deneb(update) => update.signature_slot,
            Self::Electra(update) => update.signature_slot,
            Self::Fulu(update) => update.signature_slot,
            Self::Gloas(update) => update.signature_slot,
        }
    }
}

#[derive(Clone, PartialEq, Eq, Debug, From, Deserialize, Serialize)]
#[serde(bound = "", untagged)]
pub enum AggregateAndProof<P: Preset> {
    Phase0(Phase0AggregateAndProof<P>),
    Electra(ElectraAggregateAndProof<P>),
    Gloas(GloasAggregateAndProof<P>),
}

impl<P: Preset> AggregateAndProof<P> {
    pub const fn aggregator_index(&self) -> ValidatorIndex {
        match self {
            Self::Phase0(aggregate_and_proof) => aggregate_and_proof.aggregator_index,
            Self::Electra(aggregate_and_proof) => aggregate_and_proof.aggregator_index,
            Self::Gloas(aggregate_and_proof) => aggregate_and_proof.aggregator_index,
        }
    }

    pub const fn selection_proof(&self) -> SignatureBytes {
        match self {
            Self::Phase0(aggregate_and_proof) => aggregate_and_proof.selection_proof,
            Self::Electra(aggregate_and_proof) => aggregate_and_proof.selection_proof,
            Self::Gloas(aggregate_and_proof) => aggregate_and_proof.selection_proof,
        }
    }

    pub const fn slot(&self) -> Slot {
        match self {
            Self::Phase0(aggregate_and_proof) => aggregate_and_proof.aggregate.data.slot,
            Self::Electra(aggregate_and_proof) => aggregate_and_proof.aggregate.data.slot,
            Self::Gloas(aggregate_and_proof) => aggregate_and_proof.aggregate.data.slot,
        }
    }

    // TODO(feature/electra): eliminate clone
    pub fn aggregate(&self) -> Attestation<P> {
        match self {
            Self::Phase0(aggregate_and_proof) => aggregate_and_proof.aggregate.clone().into(),
            Self::Electra(aggregate_and_proof) => aggregate_and_proof.aggregate.clone().into(),
            Self::Gloas(aggregate_and_proof) => aggregate_and_proof.aggregate.clone().into(),
        }
    }
}

impl<P: Preset> SszHash for AggregateAndProof<P> {
    type PackingFactor = U1;

    fn hash_tree_root(&self) -> H256 {
        match self {
            Self::Phase0(aggregate_and_proof) => aggregate_and_proof.hash_tree_root(),
            Self::Electra(aggregate_and_proof) => aggregate_and_proof.hash_tree_root(),
            Self::Gloas(aggregate_and_proof) => aggregate_and_proof.hash_tree_root(),
        }
    }
}

#[derive(Clone, PartialEq, Eq, Debug, From, Deserialize, Serialize)]
#[serde(bound = "", untagged)]
pub enum SignedAggregateAndProof<P: Preset> {
    Phase0(Phase0SignedAggregateAndProof<P>),
    Electra(ElectraSignedAggregateAndProof<P>),
    Gloas(GloasSignedAggregateAndProof<P>),
}

impl<P: Preset> SszSize for SignedAggregateAndProof<P> {
    // The const parameter should be `Self::VARIANT_COUNT`, but `Self` refers to a generic type.
    // Type parameters cannot be used in `const` contexts until `generic_const_exprs` is stable.
    const SIZE: Size = Size::for_untagged_union::<{ Phase::CARDINALITY - 7 }>([
        Phase0SignedAggregateAndProof::<P>::SIZE,
        ElectraSignedAggregateAndProof::<P>::SIZE,
        GloasSignedAggregateAndProof::<P>::SIZE,
    ]);
}

impl<P: Preset> SszRead<Phase> for SignedAggregateAndProof<P> {
    fn from_ssz_unchecked(phase: &Phase, bytes: &[u8]) -> Result<Self, ReadError> {
        let signed_aggregate_and_proof = match phase {
            Phase::Phase0 | Phase::Altair | Phase::Bellatrix | Phase::Capella | Phase::Deneb => {
                Self::Phase0(SszReadDefault::from_ssz_default(bytes)?)
            }
            Phase::Electra | Phase::Fulu => Self::Electra(SszReadDefault::from_ssz_default(bytes)?),
            Phase::Gloas | Phase::Heze => Self::Gloas(SszReadDefault::from_ssz_default(bytes)?),
            Phase::Izar => {
                return Err(ReadError::Custom {
                    message: "PQ aggregates are not supported yet",
                });
            }
        };

        Ok(signed_aggregate_and_proof)
    }
}

impl<P: Preset> SszWrite for SignedAggregateAndProof<P> {
    fn write_variable(&self, bytes: &mut Vec<u8>) -> Result<(), WriteError> {
        match self {
            Self::Phase0(signed_aggregate_and_proof) => {
                signed_aggregate_and_proof.write_variable(bytes)
            }
            Self::Electra(signed_aggregate_and_proof) => {
                signed_aggregate_and_proof.write_variable(bytes)
            }
            Self::Gloas(signed_aggregate_and_proof) => {
                signed_aggregate_and_proof.write_variable(bytes)
            }
        }
    }
}

impl<P: Preset> SignedAggregateAndProof<P> {
    pub const fn aggregator_index(&self) -> ValidatorIndex {
        match self {
            Self::Phase0(aggregate_and_proof) => aggregate_and_proof.message.aggregator_index,
            Self::Electra(aggregate_and_proof) => aggregate_and_proof.message.aggregator_index,
            Self::Gloas(aggregate_and_proof) => aggregate_and_proof.message.aggregator_index,
        }
    }

    pub const fn signature(&self) -> SignatureBytes {
        match self {
            Self::Phase0(signed_aggregate_and_proof) => signed_aggregate_and_proof.signature,
            Self::Electra(signed_aggregate_and_proof) => signed_aggregate_and_proof.signature,
            Self::Gloas(signed_aggregate_and_proof) => signed_aggregate_and_proof.signature,
        }
    }

    pub const fn slot(&self) -> Slot {
        match self {
            Self::Phase0(aggregate_and_proof) => aggregate_and_proof.message.aggregate.data.slot,
            Self::Electra(aggregate_and_proof) => aggregate_and_proof.message.aggregate.data.slot,
            Self::Gloas(aggregate_and_proof) => aggregate_and_proof.message.aggregate.data.slot,
        }
    }

    pub fn aggregate(&self) -> Attestation<P> {
        match self {
            Self::Phase0(aggregate_and_proof) => {
                Attestation::from(aggregate_and_proof.message.aggregate.clone())
            }
            Self::Electra(aggregate_and_proof) => {
                Attestation::from(aggregate_and_proof.message.aggregate.clone())
            }
            Self::Gloas(aggregate_and_proof) => {
                Attestation::from(aggregate_and_proof.message.aggregate.clone())
            }
        }
    }

    // TODO(feature/electra): avoid clone
    pub fn message(&self) -> AggregateAndProof<P> {
        match self {
            Self::Phase0(signed_aggregate_and_proof) => {
                AggregateAndProof::Phase0(signed_aggregate_and_proof.message.clone())
            }
            Self::Electra(signed_aggregate_and_proof) => {
                AggregateAndProof::Electra(signed_aggregate_and_proof.message.clone())
            }
            Self::Gloas(signed_aggregate_and_proof) => {
                AggregateAndProof::Gloas(signed_aggregate_and_proof.message.clone())
            }
        }
    }
}

#[derive(Clone, PartialEq, Eq, Debug, From, Deserialize, Serialize)]
#[serde(bound = "", untagged)]
pub enum Attestation<P: Preset> {
    Phase0(Phase0Attestation<P>),
    Electra(ElectraAttestation<P>),
    Gloas(GloasAttestation<P>),
    Single(SingleAttestation),
    Izar(IzarAttestation<P>),
    IzarSingle(IzarSingleAttestation),
}

impl<P: Preset> SszSize for Attestation<P> {
    // The const parameter should be `Self::VARIANT_COUNT`, but `Self` refers to a generic type.
    // Type parameters cannot be used in `const` contexts until `generic_const_exprs` is stable.
    const SIZE: Size = Size::for_untagged_union::<{ Phase::CARDINALITY - 6 }>([
        Phase0Attestation::<P>::SIZE,
        ElectraAttestation::<P>::SIZE,
        GloasAttestation::<P>::SIZE,
        IzarAttestation::<P>::SIZE,
    ]);
}

impl<P: Preset> SszRead<Config> for Attestation<P> {
    fn from_ssz_unchecked(config: &Config, bytes: &[u8]) -> Result<Self, ReadError> {
        // There is 1 fixed part before `attestation.data.slot`:
        // - The offset of `attestation.aggregation_bits`.
        let slot_start = Offset::SIZE.get();
        let slot_end = slot_start.saturating_add(Slot::SIZE.get());
        let slot_bytes = ssz::subslice(bytes, slot_start..slot_end)?;
        let slot = Slot::from_ssz_default(slot_bytes)?;
        let phase = config.phase_at_slot::<P>(slot);

        let attestation = match phase {
            Phase::Phase0 | Phase::Altair | Phase::Bellatrix | Phase::Capella | Phase::Deneb => {
                Self::Phase0(SszReadDefault::from_ssz_default(bytes)?)
            }
            Phase::Electra | Phase::Fulu => Self::Electra(SszReadDefault::from_ssz_default(bytes)?),
            Phase::Gloas | Phase::Heze => Self::Gloas(SszReadDefault::from_ssz_default(bytes)?),
            Phase::Izar => Self::Izar(SszReadDefault::from_ssz_default(bytes)?),
        };

        assert_eq!(slot, attestation.data().slot);

        Ok(attestation)
    }
}

impl<P: Preset> SszWrite for Attestation<P> {
    fn write_variable(&self, bytes: &mut Vec<u8>) -> Result<(), WriteError> {
        match self {
            Self::Phase0(attestation) => attestation.write_variable(bytes),
            Self::Electra(attestation) => attestation.write_variable(bytes),
            Self::Gloas(attestation) => attestation.write_variable(bytes),
            Self::Single(attestation) => attestation.write_variable(bytes),
            Self::Izar(attestation) => attestation.write_variable(bytes),
            Self::IzarSingle(attestation) => attestation.write_variable(bytes),
        }
    }
}

impl<P: Preset> SszHash for Attestation<P> {
    type PackingFactor = U1;

    fn hash_tree_root(&self) -> H256 {
        match self {
            Self::Phase0(attestation) => attestation.hash_tree_root(),
            Self::Electra(attestation) => attestation.hash_tree_root(),
            Self::Gloas(attestation) => attestation.hash_tree_root(),
            Self::Single(attestation) => attestation.hash_tree_root(),
            Self::Izar(attestation) => attestation.hash_tree_root(),
            Self::IzarSingle(attestation) => attestation.hash_tree_root(),
        }
    }
}

impl<P: Preset> Attestation<P> {
    pub const fn data(&self) -> AttestationData {
        match self {
            Self::Phase0(attestation) => attestation.data,
            Self::Electra(attestation) => attestation.data,
            Self::Gloas(attestation) => attestation.data,
            Self::Single(attestation) => attestation.data,
            Self::Izar(attestation) => attestation.data,
            Self::IzarSingle(attestation) => attestation.data,
        }
    }

    pub fn committee_bits(&self) -> Option<BitVector<P::MaxCommitteesPerSlot>> {
        match self {
            Self::Phase0(_) => None,
            Self::Electra(attestation) => Some(attestation.committee_bits),
            Self::Gloas(attestation) => Some(attestation.committee_bits),
            Self::Izar(attestation) => Some(attestation.committee_bits),
            Self::IzarSingle(IzarSingleAttestation {
                committee_index, ..
            })
            | Self::Single(SingleAttestation {
                committee_index, ..
            }) => {
                let committee_index: usize = (*committee_index)
                    .try_into()
                    .expect("committee index should fit in usize");
                let mut bits = BitVector::default();
                bits.set(committee_index, true);
                Some(bits)
            }
        }
    }

    pub fn count_aggregation_bits(&self) -> usize {
        match self {
            Self::Phase0(attestation) => attestation.aggregation_bits.count_ones(),
            Self::Electra(attestation) => attestation.aggregation_bits.count_ones(),
            Self::Gloas(attestation) => attestation.aggregation_bits.count_ones(),
            Self::Izar(attestation) => attestation.aggregation_bits.count_ones(),
            Self::Single(_) | Self::IzarSingle(_) => 1,
        }
    }

    #[cfg(test)]
    pub const fn phase(&self) -> Phase {
        match self {
            Self::Phase0(_) => Phase::Phase0,
            Self::Electra(_) | Self::Single(_) => Phase::Electra,
            Self::Gloas(_) => Phase::Gloas,
            Self::Izar(_) | Self::IzarSingle(_) => Phase::Izar,
        }
    }
}

#[derive(Clone, PartialEq, Eq, Debug, From, Deserialize, Serialize)]
#[serde(untagged)]
pub enum SignedBeaconBlockHeader {
    Phase0(Phase0SignedBeaconBlockHeader),
    Izar(IzarSignedBeaconBlockHeader),
}

impl<P: Preset> From<&SignedBeaconBlock<P>> for SignedBeaconBlockHeader {
    fn from(block: &SignedBeaconBlock<P>) -> Self {
        match block.xmss_signature() {
            Some(signature) => Self::Izar(IzarSignedBeaconBlockHeader {
                message: block.message().to_header(),
                signature: signature.clone(),
            }),
            None => block.to_header().into(),
        }
    }
}

impl SignedBeaconBlockHeader {
    #[must_use]
    pub const fn message(&self) -> &BeaconBlockHeader {
        match self {
            Self::Phase0(header) => &header.message,
            Self::Izar(header) => &header.message,
        }
    }
}

#[derive(Clone, PartialEq, Eq, Debug, From, Serialize)]
#[serde(bound = "", untagged)]
pub enum AttesterSlashing<P: Preset> {
    Phase0(Phase0AttesterSlashing<P>),
    Electra(ElectraAttesterSlashing<P>),
    Gloas(GloasAttesterSlashing<P>),
    Izar(IzarAttesterSlashing<P>),
}

// It appears to be impossible to implement `SszRead` for the combined `AttesterSlashing`.
// `AttesterSlashing` does not contain any field that can be used to determine its phase.
// The attestations inside `AttesterSlashing` may be from a different phase.
assert_not_impl_any!(AttesterSlashing<Mainnet>: SszRead<Config>);

impl<P: Preset> SszSize for AttesterSlashing<P> {
    // The const parameter should be `Self::VARIANT_COUNT`, but `Self` refers to a generic type.
    // Type parameters cannot be used in `const` contexts until `generic_const_exprs` is stable.
    const SIZE: Size = Size::for_untagged_union::<{ Phase::CARDINALITY - 6 }>([
        Phase0AttesterSlashing::<P>::SIZE,
        ElectraAttesterSlashing::<P>::SIZE,
        GloasAttesterSlashing::<P>::SIZE,
        IzarAttesterSlashing::<P>::SIZE,
    ]);
}

impl<P: Preset> SszWrite for AttesterSlashing<P> {
    fn write_variable(&self, bytes: &mut Vec<u8>) -> Result<(), WriteError> {
        match self {
            Self::Phase0(attester_slashing) => attester_slashing.write_variable(bytes),
            Self::Electra(attester_slashing) => attester_slashing.write_variable(bytes),
            Self::Gloas(attester_slashing) => attester_slashing.write_variable(bytes),
            Self::Izar(attester_slashing) => attester_slashing.write_variable(bytes),
        }
    }
}

impl<P: Preset> AttesterSlashing<P> {
    #[must_use]
    pub fn pre_electra(self) -> Option<Phase0AttesterSlashing<P>> {
        match self {
            Self::Phase0(attester_slashing) => Some(attester_slashing),
            Self::Electra(_) | Self::Gloas(_) | Self::Izar(_) => None,
        }
    }

    #[must_use]
    pub fn post_electra(self) -> Option<ElectraAttesterSlashing<P>> {
        match self {
            Self::Phase0(_) | Self::Gloas(_) | Self::Izar(_) => None,
            Self::Electra(attester_slashing) => Some(attester_slashing),
        }
    }

    #[must_use]
    pub fn post_gloas(self) -> Option<GloasAttesterSlashing<P>> {
        match self {
            Self::Phase0(_) | Self::Izar(_) => None,
            Self::Electra(attester_slashing) => Some(attester_slashing.into()),
            Self::Gloas(attester_slashing) => Some(attester_slashing),
        }
    }
}

#[derive(Clone, PartialEq, Eq, Debug, From, Deserialize, Serialize)]
#[serde(untagged)]
pub enum ProposerSlashing {
    Phase0(Phase0ProposerSlashing),
    Izar(IzarProposerSlashing),
}

impl SszSize for ProposerSlashing {
    const SIZE: Size = Size::for_untagged_union::<{ Phase::CARDINALITY - 8 }>([
        Phase0ProposerSlashing::SIZE,
        IzarProposerSlashing::SIZE,
    ]);
}

impl SszWrite for ProposerSlashing {
    fn write_variable(&self, bytes: &mut Vec<u8>) -> Result<(), WriteError> {
        match self {
            Self::Phase0(proposer_slashing) => proposer_slashing.write_variable(bytes),
            Self::Izar(proposer_slashing) => proposer_slashing.write_variable(bytes),
        }
    }
}

impl ProposerSlashing {
    #[must_use]
    pub const fn proposer_index(&self) -> ValidatorIndex {
        match self {
            Self::Phase0(proposer_slashing) => {
                proposer_slashing.signed_header_1.message.proposer_index
            }
            Self::Izar(proposer_slashing) => {
                proposer_slashing.signed_header_1.message.proposer_index
            }
        }
    }

    #[must_use]
    pub const fn phase0(&self) -> Option<&Phase0ProposerSlashing> {
        match self {
            Self::Phase0(proposer_slashing) => Some(proposer_slashing),
            Self::Izar(_) => None,
        }
    }

    #[must_use]
    pub const fn izar(&self) -> Option<&IzarProposerSlashing> {
        match self {
            Self::Phase0(_) => None,
            Self::Izar(proposer_slashing) => Some(proposer_slashing),
        }
    }
}

#[derive(Clone, PartialEq, Eq, Debug, From, Deserialize, Serialize)]
#[serde(bound = "", untagged)]
pub enum SignedExecutionPayloadBid<P: Preset> {
    Gloas(GloasSignedExecutionPayloadBid<P>),
    Izar(IzarSignedExecutionPayloadBid<P>),
}

impl<P: Preset> SszSize for SignedExecutionPayloadBid<P> {
    const SIZE: Size = Size::for_untagged_union::<{ Phase::CARDINALITY - 8 }>([
        GloasSignedExecutionPayloadBid::<P>::SIZE,
        IzarSignedExecutionPayloadBid::<P>::SIZE,
    ]);
}

impl<P: Preset> SszRead<Phase> for SignedExecutionPayloadBid<P> {
    fn from_ssz_unchecked(phase: &Phase, bytes: &[u8]) -> Result<Self, ReadError> {
        if *phase < Phase::Izar {
            SszReadDefault::from_ssz_default(bytes).map(Self::Gloas)
        } else {
            SszReadDefault::from_ssz_default(bytes).map(Self::Izar)
        }
    }
}

impl<P: Preset> SszWrite for SignedExecutionPayloadBid<P> {
    fn write_variable(&self, bytes: &mut Vec<u8>) -> Result<(), WriteError> {
        match self {
            Self::Gloas(bid) => bid.write_variable(bytes),
            Self::Izar(bid) => bid.write_variable(bytes),
        }
    }
}

impl<P: Preset> SignedExecutionPayloadBid<P> {
    #[must_use]
    pub const fn phase(&self) -> Phase {
        match self {
            Self::Gloas(_) => Phase::Gloas,
            Self::Izar(_) => Phase::Izar,
        }
    }

    #[must_use]
    pub const fn message(&self) -> &ExecutionPayloadBid<P> {
        match self {
            Self::Gloas(bid) => &bid.message,
            Self::Izar(bid) => &bid.message,
        }
    }

    #[must_use]
    pub const fn signature(&self) -> SignatureRef<'_> {
        match self {
            Self::Gloas(bid) => SignatureRef::Bls(bid.signature),
            Self::Izar(bid) => SignatureRef::Xmss(&bid.signature),
        }
    }
}

/// The RANDAO reveal of a proposal: a BLS signature before PQ, a VRF proof from PQ.
#[derive(Clone, PartialEq, Eq, Debug, From)]
pub enum RandaoReveal {
    Bls(SignatureBytes),
    Vrf(Arc<VrfProof>),
}

impl FromStr for RandaoReveal {
    type Err = AnyhowError;

    fn from_str(string: &str) -> Result<Self, Self::Err> {
        let digits = string.strip_prefix("0x").unwrap_or(string);
        let bytes = hex::decode(digits)?;

        if bytes.len() == SignatureBytes::SIZE.get() {
            return Ok(Self::Bls(SignatureBytes::from_ssz_default(bytes)?));
        }

        Ok(Self::Vrf(Arc::new(VrfProof::from_ssz_default(bytes)?)))
    }
}

impl<'de> Deserialize<'de> for RandaoReveal {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let string = <Cow<str>>::deserialize(deserializer)?;
        string.parse().map_err(D::Error::custom)
    }
}

impl RandaoReveal {
    /// Whether this is the empty BLS signature, which a request sends when it asks to skip RANDAO
    /// verification. PQ verifies every VRF proof.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        match self {
            Self::Bls(signature) => (*signature).is_empty(),
            Self::Vrf(_) => false,
        }
    }
}

/// A message as validators publish it. See `CombinedPayloadAttestation` for what fork choice takes.
#[derive(Clone, PartialEq, Eq, Debug, From, Serialize)]
#[serde(untagged)]
pub enum PayloadAttestationMessage {
    Gloas(Arc<GloasPayloadAttestationMessage>),
    Izar(Arc<IzarPayloadAttestationMessage>),
}

impl SszSize for PayloadAttestationMessage {
    const SIZE: Size = Size::for_untagged_union::<{ Phase::CARDINALITY - 8 }>([
        GloasPayloadAttestationMessage::SIZE,
        IzarPayloadAttestationMessage::SIZE,
    ]);
}

impl SszWrite for PayloadAttestationMessage {
    fn write_variable(&self, bytes: &mut Vec<u8>) -> Result<(), WriteError> {
        match self {
            Self::Gloas(message) => message.write_variable(bytes),
            Self::Izar(message) => message.write_variable(bytes),
        }
    }
}

impl PayloadAttestationMessage {
    #[must_use]
    pub fn gloas(&self) -> Option<&GloasPayloadAttestationMessage> {
        match self {
            Self::Gloas(message) => Some(message),
            Self::Izar(_) => None,
        }
    }

    #[must_use]
    pub fn validator_index(&self) -> ValidatorIndex {
        match self {
            Self::Gloas(message) => message.validator_index,
            Self::Izar(message) => message.validator_index,
        }
    }

    #[must_use]
    pub fn data(&self) -> PayloadAttestationData {
        match self {
            Self::Gloas(message) => message.data,
            Self::Izar(message) => message.data,
        }
    }
}

impl<P: Preset> From<PayloadAttestationMessage> for CombinedPayloadAttestation<P> {
    fn from(message: PayloadAttestationMessage) -> Self {
        match message {
            PayloadAttestationMessage::Gloas(message) => message.into(),
            PayloadAttestationMessage::Izar(message) => message.into(),
        }
    }
}

#[derive(Clone, PartialEq, Eq, Debug, From, Deserialize, Serialize)]
#[serde(untagged)]
pub enum SignedProposerPreferences {
    Gloas(GloasSignedProposerPreferences),
    Izar(IzarSignedProposerPreferences),
}

impl SszSize for SignedProposerPreferences {
    const SIZE: Size = Size::for_untagged_union::<{ Phase::CARDINALITY - 8 }>([
        GloasSignedProposerPreferences::SIZE,
        IzarSignedProposerPreferences::SIZE,
    ]);
}

impl SszWrite for SignedProposerPreferences {
    fn write_variable(&self, bytes: &mut Vec<u8>) -> Result<(), WriteError> {
        match self {
            Self::Gloas(preferences) => preferences.write_variable(bytes),
            Self::Izar(preferences) => preferences.write_variable(bytes),
        }
    }
}

impl SignedProposerPreferences {
    #[must_use]
    pub const fn phase(&self) -> Phase {
        match self {
            Self::Gloas(_) => Phase::Gloas,
            Self::Izar(_) => Phase::Izar,
        }
    }

    #[must_use]
    pub const fn gloas(&self) -> Option<&GloasSignedProposerPreferences> {
        match self {
            Self::Gloas(preferences) => Some(preferences),
            Self::Izar(_) => None,
        }
    }

    #[must_use]
    pub const fn izar(&self) -> Option<&IzarSignedProposerPreferences> {
        match self {
            Self::Gloas(_) => None,
            Self::Izar(preferences) => Some(preferences),
        }
    }

    #[must_use]
    pub const fn message(&self) -> &ProposerPreferences {
        match self {
            Self::Gloas(preferences) => &preferences.message,
            Self::Izar(preferences) => &preferences.message,
        }
    }

    #[must_use]
    pub const fn signature(&self) -> SignatureRef<'_> {
        match self {
            Self::Gloas(preferences) => SignatureRef::Bls(preferences.signature),
            Self::Izar(preferences) => SignatureRef::Xmss(&preferences.signature),
        }
    }
}

#[derive(Clone, PartialEq, Eq, Debug, From, Deserialize, Serialize)]
#[serde(bound = "", untagged)]
pub enum DataColumnSidecar<P: Preset> {
    Fulu(FuluDataColumnSidecar<P>),
    Gloas(GloasDataColumnSidecar<P>),
}

impl<P: Preset> SszSize for DataColumnSidecar<P> {
    const SIZE: Size = Size::for_untagged_union::<{ Phase::CARDINALITY - 8 }>([
        FuluDataColumnSidecar::<P>::SIZE,
        GloasDataColumnSidecar::<P>::SIZE,
    ]);
}

impl<P: Preset> SszRead<Config> for DataColumnSidecar<P> {
    fn from_ssz_unchecked(_config: &Config, bytes: &[u8]) -> Result<Self, ReadError> {
        let sidecar = match GloasDataColumnSidecar::from_ssz_default(bytes) {
            Ok(data_column_sidecar) => Self::Gloas(data_column_sidecar),
            Err(_) => match FuluDataColumnSidecar::from_ssz_default(bytes) {
                Ok(data_column_sidecar) => Self::Fulu(data_column_sidecar),
                Err(_) => {
                    return Err(ReadError::Custom {
                        message: "failed to parse data column sidecar from ssz bytes",
                    });
                }
            },
        };

        Ok(sidecar)
    }
}

impl<P: Preset> SszWrite for DataColumnSidecar<P> {
    fn write_variable(&self, bytes: &mut Vec<u8>) -> Result<(), WriteError> {
        match self {
            Self::Fulu(sidecar) => sidecar.write_variable(bytes),
            Self::Gloas(sidecar) => sidecar.write_variable(bytes),
        }
    }
}

impl<P: Preset> SszHash for DataColumnSidecar<P> {
    type PackingFactor = U1;

    fn hash_tree_root(&self) -> H256 {
        match self {
            Self::Fulu(sidecar) => sidecar.hash_tree_root(),
            Self::Gloas(sidecar) => sidecar.hash_tree_root(),
        }
    }
}

impl<P: Preset> DataColumnSidecar<P> {
    pub const fn index(&self) -> ColumnIndex {
        match self {
            Self::Fulu(sidecar) => sidecar.index,
            Self::Gloas(sidecar) => sidecar.index,
        }
    }

    pub fn column(&self) -> &dyn SszList<Cell<P>> {
        match self {
            Self::Fulu(sidecar) => &sidecar.column,
            Self::Gloas(sidecar) => &sidecar.column,
        }
    }

    pub const fn kzg_commitments(
        &self,
    ) -> Option<&ContiguousList<KzgCommitment, P::MaxBlobCommitmentsPerBlock>> {
        match self {
            Self::Fulu(sidecar) => Some(&sidecar.kzg_commitments),
            Self::Gloas(_) => None,
        }
    }

    pub fn kzg_proofs(&self) -> &dyn SszList<KzgProof> {
        match self {
            Self::Fulu(sidecar) => &sidecar.kzg_proofs,
            Self::Gloas(sidecar) => &sidecar.kzg_proofs,
        }
    }

    pub fn beacon_block_root(&self) -> H256 {
        match self {
            Self::Fulu(sidecar) => sidecar.signed_block_header.message.hash_tree_root(),
            Self::Gloas(sidecar) => sidecar.beacon_block_root,
        }
    }

    pub const fn slot(&self) -> Slot {
        match self {
            Self::Fulu(sidecar) => sidecar.slot(),
            Self::Gloas(sidecar) => sidecar.slot,
        }
    }

    pub const fn signed_block_header(&self) -> Option<&Phase0SignedBeaconBlockHeader> {
        match self {
            Self::Fulu(sidecar) => Some(&sidecar.signed_block_header),
            Self::Gloas(_) => None,
        }
    }

    pub const fn pre_gloas(&self) -> Option<&FuluDataColumnSidecar<P>> {
        match self {
            Self::Fulu(sidecar) => Some(sidecar),
            Self::Gloas(_) => None,
        }
    }

    pub const fn post_gloas(&self) -> Option<&GloasDataColumnSidecar<P>> {
        match self {
            Self::Fulu(_) => None,
            Self::Gloas(sidecar) => Some(sidecar),
        }
    }

    pub const fn phase(&self) -> Phase {
        match self {
            Self::Fulu(_) => Phase::Fulu,
            Self::Gloas(_) => Phase::Gloas,
        }
    }
}

impl<P: Preset> From<&DataColumnSidecar<P>> for DataColumnIdentifier {
    fn from(sidecar: &DataColumnSidecar<P>) -> Self {
        let index = sidecar.index();
        let block_root = sidecar.beacon_block_root();

        Self { block_root, index }
    }
}

#[derive(Debug, Error)]
#[error("state and payload phases do not match (state: {state_phase}, payload: {payload_phase})")]
pub struct StatePhaseError {
    state_phase: Phase,
    payload_phase: Phase,
}

#[derive(Debug, Error)]
#[error("block and payload phases do not match (block: {block_phase}, payload: {payload_phase})")]
pub struct BlockPhaseError {
    block_phase: Phase,
    payload_phase: Phase,
}

#[cfg(test)]
mod spec_tests {
    use spec_test_utils::Case;
    use test_generator::test_resources;

    use crate::{
        preset::{Mainnet, Minimal},
        storage::BeaconStateFrame,
    };

    use super::*;

    #[duplicate_item(
        glob                                                                              function_name                           combined_type       preset    test_phase;
        ["consensus-spec-tests/tests/mainnet/phase0/ssz_static/BeaconState/*/*"]          [phase0_mainnet_beacon_state]           [BeaconState]       [Mainnet] [Phase0];
        ["consensus-spec-tests/tests/minimal/phase0/ssz_static/BeaconState/*/*"]          [phase0_minimal_beacon_state]           [BeaconState]       [Minimal] [Phase0];
        ["consensus-spec-tests/tests/mainnet/phase0/ssz_static/SignedBeaconBlock/*/*"]    [phase0_mainnet_signed_beacon_block]    [SignedBeaconBlock] [Mainnet] [Phase0];
        ["consensus-spec-tests/tests/minimal/phase0/ssz_static/SignedBeaconBlock/*/*"]    [phase0_minimal_signed_beacon_block]    [SignedBeaconBlock] [Minimal] [Phase0];
        ["consensus-spec-tests/tests/mainnet/phase0/ssz_static/Attestation/*/*"]          [phase0_mainnet_attestation]            [Attestation]       [Mainnet] [Phase0];
        ["consensus-spec-tests/tests/minimal/phase0/ssz_static/Attestation/*/*"]          [phase0_minimal_attestation]            [Attestation]       [Minimal] [Phase0];
        ["consensus-spec-tests/tests/mainnet/altair/ssz_static/BeaconState/*/*"]          [altair_mainnet_beacon_state]           [BeaconState]       [Mainnet] [Altair];
        ["consensus-spec-tests/tests/minimal/altair/ssz_static/BeaconState/*/*"]          [altair_minimal_beacon_state]           [BeaconState]       [Minimal] [Altair];
        ["consensus-spec-tests/tests/mainnet/altair/ssz_static/SignedBeaconBlock/*/*"]    [altair_mainnet_signed_beacon_block]    [SignedBeaconBlock] [Mainnet] [Altair];
        ["consensus-spec-tests/tests/minimal/altair/ssz_static/SignedBeaconBlock/*/*"]    [altair_minimal_signed_beacon_block]    [SignedBeaconBlock] [Minimal] [Altair];
        ["consensus-spec-tests/tests/mainnet/altair/ssz_static/Attestation/*/*"]          [altair_mainnet_attestation]            [Attestation]       [Mainnet] [Phase0];
        ["consensus-spec-tests/tests/minimal/altair/ssz_static/Attestation/*/*"]          [altair_minimal_attestation]            [Attestation]       [Minimal] [Phase0];
        ["consensus-spec-tests/tests/mainnet/bellatrix/ssz_static/BeaconState/*/*"]       [bellatrix_mainnet_beacon_state]        [BeaconState]       [Mainnet] [Bellatrix];
        ["consensus-spec-tests/tests/minimal/bellatrix/ssz_static/BeaconState/*/*"]       [bellatrix_minimal_beacon_state]        [BeaconState]       [Minimal] [Bellatrix];
        ["consensus-spec-tests/tests/mainnet/bellatrix/ssz_static/SignedBeaconBlock/*/*"] [bellatrix_mainnet_signed_beacon_block] [SignedBeaconBlock] [Mainnet] [Bellatrix];
        ["consensus-spec-tests/tests/minimal/bellatrix/ssz_static/SignedBeaconBlock/*/*"] [bellatrix_minimal_signed_beacon_block] [SignedBeaconBlock] [Minimal] [Bellatrix];
        ["consensus-spec-tests/tests/mainnet/bellatrix/ssz_static/Attestation/*/*"]       [bellatrix_mainnet_attestation]         [Attestation]       [Mainnet] [Phase0];
        ["consensus-spec-tests/tests/minimal/bellatrix/ssz_static/Attestation/*/*"]       [bellatrix_minimal_attestation]         [Attestation]       [Minimal] [Phase0];
        ["consensus-spec-tests/tests/mainnet/capella/ssz_static/BeaconState/*/*"]         [capella_mainnet_beacon_state]          [BeaconState]       [Mainnet] [Capella];
        ["consensus-spec-tests/tests/minimal/capella/ssz_static/BeaconState/*/*"]         [capella_minimal_beacon_state]          [BeaconState]       [Minimal] [Capella];
        ["consensus-spec-tests/tests/mainnet/capella/ssz_static/SignedBeaconBlock/*/*"]   [capella_mainnet_signed_beacon_block]   [SignedBeaconBlock] [Mainnet] [Capella];
        ["consensus-spec-tests/tests/minimal/capella/ssz_static/SignedBeaconBlock/*/*"]   [capella_minimal_signed_beacon_block]   [SignedBeaconBlock] [Minimal] [Capella];
        ["consensus-spec-tests/tests/mainnet/capella/ssz_static/Attestation/*/*"]         [capella_mainnet_attestation]           [Attestation]       [Mainnet] [Phase0];
        ["consensus-spec-tests/tests/minimal/capella/ssz_static/Attestation/*/*"]         [capella_minimal_attestation]           [Attestation]       [Minimal] [Phase0];
        ["consensus-spec-tests/tests/mainnet/deneb/ssz_static/BeaconState/*/*"]           [deneb_mainnet_beacon_state]            [BeaconState]       [Mainnet] [Deneb];
        ["consensus-spec-tests/tests/minimal/deneb/ssz_static/BeaconState/*/*"]           [deneb_minimal_beacon_state]            [BeaconState]       [Minimal] [Deneb];
        ["consensus-spec-tests/tests/mainnet/deneb/ssz_static/SignedBeaconBlock/*/*"]     [deneb_mainnet_signed_beacon_block]     [SignedBeaconBlock] [Mainnet] [Deneb];
        ["consensus-spec-tests/tests/minimal/deneb/ssz_static/SignedBeaconBlock/*/*"]     [deneb_minimal_signed_beacon_block]     [SignedBeaconBlock] [Minimal] [Deneb];
        ["consensus-spec-tests/tests/mainnet/deneb/ssz_static/Attestation/*/*"]           [deneb_mainnet_attestation]             [Attestation]       [Mainnet] [Phase0];
        ["consensus-spec-tests/tests/minimal/deneb/ssz_static/Attestation/*/*"]           [deneb_minimal_attestation]             [Attestation]       [Minimal] [Phase0];
        ["consensus-spec-tests/tests/mainnet/electra/ssz_static/BeaconState/*/*"]         [electra_mainnet_beacon_state]          [BeaconState]       [Mainnet] [Electra];
        ["consensus-spec-tests/tests/minimal/electra/ssz_static/BeaconState/*/*"]         [electra_minimal_beacon_state]          [BeaconState]       [Minimal] [Electra];
        ["consensus-spec-tests/tests/mainnet/electra/ssz_static/SignedBeaconBlock/*/*"]   [electra_mainnet_signed_beacon_block]   [SignedBeaconBlock] [Mainnet] [Electra];
        ["consensus-spec-tests/tests/minimal/electra/ssz_static/SignedBeaconBlock/*/*"]   [electra_minimal_signed_beacon_block]   [SignedBeaconBlock] [Minimal] [Electra];
        ["consensus-spec-tests/tests/mainnet/electra/ssz_static/Attestation/*/*"]         [electra_mainnet_attestation]           [Attestation]       [Mainnet] [Electra];
        ["consensus-spec-tests/tests/minimal/electra/ssz_static/Attestation/*/*"]         [electra_minimal_attestation]           [Attestation]       [Minimal] [Electra];
        ["consensus-spec-tests/tests/mainnet/fulu/ssz_static/BeaconState/*/*"]            [fulu_mainnet_beacon_state]             [BeaconState]       [Mainnet] [Fulu];
        ["consensus-spec-tests/tests/minimal/fulu/ssz_static/BeaconState/*/*"]            [fulu_minimal_beacon_state]             [BeaconState]       [Minimal] [Fulu];
        ["consensus-spec-tests/tests/mainnet/fulu/ssz_static/SignedBeaconBlock/*/*"]      [fulu_mainnet_signed_beacon_block]      [SignedBeaconBlock] [Mainnet] [Fulu];
        ["consensus-spec-tests/tests/minimal/fulu/ssz_static/SignedBeaconBlock/*/*"]      [fulu_minimal_signed_beacon_block]      [SignedBeaconBlock] [Minimal] [Fulu];
        ["consensus-spec-tests/tests/mainnet/fulu/ssz_static/Attestation/*/*"]            [fulu_mainnet_attestation]              [Attestation]       [Mainnet] [Electra];
        ["consensus-spec-tests/tests/minimal/fulu/ssz_static/Attestation/*/*"]            [fulu_minimal_attestation]              [Attestation]       [Minimal] [Electra];
        ["consensus-spec-tests/tests/mainnet/gloas/ssz_static/BeaconState/*/*"]           [gloas_mainnet_beacon_state]            [BeaconState]       [Mainnet] [Gloas];
        ["consensus-spec-tests/tests/mainnet/heze/ssz_static/BeaconState/*/*"]           [heze_mainnet_beacon_state]            [BeaconState]       [Mainnet] [Heze];
        ["consensus-spec-tests/tests/minimal/gloas/ssz_static/BeaconState/*/*"]           [gloas_minimal_beacon_state]            [BeaconState]       [Minimal] [Gloas];
        ["consensus-spec-tests/tests/minimal/heze/ssz_static/BeaconState/*/*"]           [heze_minimal_beacon_state]            [BeaconState]       [Minimal] [Heze];
        ["consensus-spec-tests/tests/mainnet/gloas/ssz_static/SignedBeaconBlock/*/*"]     [gloas_mainnet_signed_beacon_block]     [SignedBeaconBlock] [Mainnet] [Gloas];
        ["consensus-spec-tests/tests/mainnet/heze/ssz_static/SignedBeaconBlock/*/*"]     [heze_mainnet_signed_beacon_block]     [SignedBeaconBlock] [Mainnet] [Heze];
        ["consensus-spec-tests/tests/minimal/gloas/ssz_static/SignedBeaconBlock/*/*"]     [gloas_minimal_signed_beacon_block]     [SignedBeaconBlock] [Minimal] [Gloas];
        ["consensus-spec-tests/tests/minimal/heze/ssz_static/SignedBeaconBlock/*/*"]     [heze_minimal_signed_beacon_block]     [SignedBeaconBlock] [Minimal] [Heze];
        ["consensus-spec-tests/tests/mainnet/gloas/ssz_static/Attestation/*/*"]           [gloas_mainnet_attestation]             [Attestation]       [Mainnet] [Gloas];
        ["consensus-spec-tests/tests/mainnet/heze/ssz_static/Attestation/*/*"]           [heze_mainnet_attestation]             [Attestation]       [Mainnet] [Gloas];
        ["consensus-spec-tests/tests/minimal/gloas/ssz_static/Attestation/*/*"]           [gloas_minimal_attestation]             [Attestation]       [Minimal] [Gloas];
        ["consensus-spec-tests/tests/minimal/heze/ssz_static/Attestation/*/*"]           [heze_minimal_attestation]             [Attestation]       [Minimal] [Gloas];
    )]
    #[test_resources(glob)]
    fn function_name(case: Case) {
        let config = preset::default_config().start_and_stay_in(Phase::test_phase);
        let expected_ssz_bytes = case.bytes("serialized.ssz_snappy");

        // Over-limit cases of the `ssz_limit` suite.
        if !case.meta().valid.unwrap_or(true) {
            combined_type::<preset>::from_ssz(&config, expected_ssz_bytes.as_slice())
                .expect_err("SSZ decoding should fail for a list over its limit");

            return;
        }

        let value = combined_type::<preset>::from_ssz(&config, expected_ssz_bytes.as_slice())
            .expect("SSZ decoding should succeed");

        let actual_ssz_bytes = value.to_ssz().expect("SSZ encoding should succeed");

        assert_eq!(actual_ssz_bytes, expected_ssz_bytes);
        assert_eq!(value.phase(), Phase::test_phase);
    }

    #[duplicate_item(
        glob                                                                        function_name                          preset    test_phase;
        ["consensus-spec-tests/tests/mainnet/phase0/ssz_static/BeaconState/*/*"]    [phase0_mainnet_beacon_state_frame]    [Mainnet] [Phase0];
        ["consensus-spec-tests/tests/minimal/phase0/ssz_static/BeaconState/*/*"]    [phase0_minimal_beacon_state_frame]    [Minimal] [Phase0];
        ["consensus-spec-tests/tests/mainnet/altair/ssz_static/BeaconState/*/*"]    [altair_mainnet_beacon_state_frame]    [Mainnet] [Altair];
        ["consensus-spec-tests/tests/minimal/altair/ssz_static/BeaconState/*/*"]    [altair_minimal_beacon_state_frame]    [Minimal] [Altair];
        ["consensus-spec-tests/tests/mainnet/bellatrix/ssz_static/BeaconState/*/*"] [bellatrix_mainnet_beacon_state_frame] [Mainnet] [Bellatrix];
        ["consensus-spec-tests/tests/minimal/bellatrix/ssz_static/BeaconState/*/*"] [bellatrix_minimal_beacon_state_frame] [Minimal] [Bellatrix];
        ["consensus-spec-tests/tests/mainnet/capella/ssz_static/BeaconState/*/*"]   [capella_mainnet_beacon_state_frame]   [Mainnet] [Capella];
        ["consensus-spec-tests/tests/minimal/capella/ssz_static/BeaconState/*/*"]   [capella_minimal_beacon_state_frame]   [Minimal] [Capella];
        ["consensus-spec-tests/tests/mainnet/deneb/ssz_static/BeaconState/*/*"]     [deneb_mainnet_beacon_state_frame]     [Mainnet] [Deneb];
        ["consensus-spec-tests/tests/minimal/deneb/ssz_static/BeaconState/*/*"]     [deneb_minimal_beacon_state_frame]     [Minimal] [Deneb];
        ["consensus-spec-tests/tests/mainnet/electra/ssz_static/BeaconState/*/*"]   [electra_mainnet_beacon_state_frame]   [Mainnet] [Electra];
        ["consensus-spec-tests/tests/minimal/electra/ssz_static/BeaconState/*/*"]   [electra_minimal_beacon_state_frame]   [Minimal] [Electra];
        ["consensus-spec-tests/tests/mainnet/fulu/ssz_static/BeaconState/*/*"]      [fulu_mainnet_beacon_state_frame]      [Mainnet] [Fulu];
        ["consensus-spec-tests/tests/minimal/fulu/ssz_static/BeaconState/*/*"]      [fulu_minimal_beacon_state_frame]      [Minimal] [Fulu];
        ["consensus-spec-tests/tests/mainnet/gloas/ssz_static/BeaconState/*/*"]     [gloas_mainnet_beacon_state_frame]     [Mainnet] [Gloas];
        ["consensus-spec-tests/tests/mainnet/heze/ssz_static/BeaconState/*/*"]     [heze_mainnet_beacon_state_frame]     [Mainnet] [Heze];
        ["consensus-spec-tests/tests/minimal/gloas/ssz_static/BeaconState/*/*"]     [gloas_minimal_beacon_state_frame]     [Minimal] [Gloas];
        ["consensus-spec-tests/tests/minimal/heze/ssz_static/BeaconState/*/*"]     [heze_minimal_beacon_state_frame]     [Minimal] [Heze];
    )]
    #[test_resources(glob)]
    fn function_name(case: Case) {
        let config = preset::default_config().start_and_stay_in(Phase::test_phase);
        let ssz_bytes = case.bytes("serialized.ssz_snappy");

        // Over-limit cases of the `ssz_limit` suite.
        if !case.meta().valid.unwrap_or(true) {
            BeaconState::<preset>::from_ssz(&config, ssz_bytes.as_slice())
                .expect_err("SSZ decoding should fail for a list over its limit");

            return;
        }

        let state = BeaconState::<preset>::from_ssz(&config, ssz_bytes.as_slice())
            .expect("SSZ decoding should succeed");

        // Half of the registry is stored without public keys and half with them.
        let pubkeys = state.validators().pubkeys();

        let frame =
            BeaconStateFrame::new(&state, pubkeys.len() / 2, zstd::DEFAULT_COMPRESSION_LEVEL)
                .to_ssz()
                .expect("frame encoding should succeed");

        let restored = BeaconStateFrame::<preset>::from_ssz(&config, frame)
            .expect("frame decoding should succeed")
            .into_state(pubkeys)
            .expect("the state should be restored from the frame");

        assert_eq!(
            restored.to_ssz().expect("SSZ encoding should succeed"),
            ssz_bytes
        );
        assert_eq!(restored.phase(), Phase::test_phase);
    }

    #[duplicate_item(
        glob                                                                             function_name                         combined_type      preset    phase;
        ["consensus-spec-tests/tests/mainnet/bellatrix/ssz_static/ExecutionPayload/*/*"] [bellatrix_mainnet_execution_payload] [ExecutionPayload] [Mainnet] [Bellatrix];
        ["consensus-spec-tests/tests/minimal/bellatrix/ssz_static/ExecutionPayload/*/*"] [bellatrix_minimal_execution_payload] [ExecutionPayload] [Minimal] [Bellatrix];
        ["consensus-spec-tests/tests/mainnet/capella/ssz_static/ExecutionPayload/*/*"]   [capella_mainnet_execution_payload]   [ExecutionPayload] [Mainnet] [Capella];
        ["consensus-spec-tests/tests/minimal/capella/ssz_static/ExecutionPayload/*/*"]   [capella_minimal_execution_payload]   [ExecutionPayload] [Minimal] [Capella];
        ["consensus-spec-tests/tests/mainnet/deneb/ssz_static/ExecutionPayload/*/*"]     [deneb_mainnet_execution_payload]     [ExecutionPayload] [Mainnet] [Deneb];
        ["consensus-spec-tests/tests/minimal/deneb/ssz_static/ExecutionPayload/*/*"]     [deneb_minimal_execution_payload]     [ExecutionPayload] [Minimal] [Deneb];
        ["consensus-spec-tests/tests/mainnet/electra/ssz_static/ExecutionPayload/*/*"]   [electra_mainnet_execution_payload]   [ExecutionPayload] [Mainnet] [Electra];
        ["consensus-spec-tests/tests/minimal/electra/ssz_static/ExecutionPayload/*/*"]   [electra_minimal_execution_payload]   [ExecutionPayload] [Minimal] [Electra];
        ["consensus-spec-tests/tests/mainnet/fulu/ssz_static/ExecutionPayload/*/*"]      [fulu_mainnet_execution_payload]      [ExecutionPayload] [Mainnet] [Fulu];
        ["consensus-spec-tests/tests/minimal/fulu/ssz_static/ExecutionPayload/*/*"]      [fulu_minimal_execution_payload]      [ExecutionPayload] [Minimal] [Fulu];
        ["consensus-spec-tests/tests/mainnet/gloas/ssz_static/ExecutionPayload/*/*"]     [gloas_mainnet_execution_payload]     [ExecutionPayload] [Mainnet] [Gloas];
        ["consensus-spec-tests/tests/mainnet/heze/ssz_static/ExecutionPayload/*/*"]     [heze_mainnet_execution_payload]     [ExecutionPayload] [Mainnet] [Heze];
        ["consensus-spec-tests/tests/minimal/gloas/ssz_static/ExecutionPayload/*/*"]     [gloas_minimal_execution_payload]     [ExecutionPayload] [Minimal] [Gloas];
        ["consensus-spec-tests/tests/minimal/heze/ssz_static/ExecutionPayload/*/*"]     [heze_minimal_execution_payload]     [ExecutionPayload] [Minimal] [Heze];
    )]
    #[test_resources(glob)]
    fn function_name(case: Case) {
        let expected_ssz_bytes = case.bytes("serialized.ssz_snappy");
        let result =
            combined_type::<preset>::from_ssz(&Phase::phase, expected_ssz_bytes.as_slice());

        // Over-limit cases of the `ssz_limit` suite.
        if case.meta().valid.unwrap_or(true) {
            result.expect("SSZ decoding should succeed");
        } else {
            result.expect_err("SSZ decoding should fail for a list over its limit");
        }
    }

    #[duplicate_item(
        glob                                                                                        function_name                         combined_type                 preset    phase;
        ["consensus-spec-tests/tests/mainnet/altair/ssz_static/LightClientBootstrap/*/*"]           [altair_mainnet_bootstrap]            [LightClientBootstrap]        [Mainnet] [Altair];
        ["consensus-spec-tests/tests/minimal/altair/ssz_static/LightClientBootstrap/*/*"]           [altair_minimal_bootstrap]            [LightClientBootstrap]        [Minimal] [Altair];
        ["consensus-spec-tests/tests/mainnet/altair/ssz_static/LightClientFinalityUpdate/*/*"]      [altair_mainnet_finality_update]      [LightClientFinalityUpdate]   [Mainnet] [Altair];
        ["consensus-spec-tests/tests/minimal/altair/ssz_static/LightClientFinalityUpdate/*/*"]      [altair_minimal_finality_update]      [LightClientFinalityUpdate]   [Minimal] [Altair];
        ["consensus-spec-tests/tests/mainnet/altair/ssz_static/LightClientOptimisticUpdate/*/*"]    [altair_mainnet_optimistic_update]    [LightClientOptimisticUpdate] [Mainnet] [Altair];
        ["consensus-spec-tests/tests/minimal/altair/ssz_static/LightClientOptimisticUpdate/*/*"]    [altair_minimal_optimistic_update]    [LightClientOptimisticUpdate] [Minimal] [Altair];
        ["consensus-spec-tests/tests/mainnet/altair/ssz_static/LightClientUpdate/*/*"]              [altair_mainnet_update]               [LightClientUpdate]           [Mainnet] [Altair];
        ["consensus-spec-tests/tests/minimal/altair/ssz_static/LightClientUpdate/*/*"]              [altair_minimal_update]               [LightClientUpdate]           [Minimal] [Altair];
        ["consensus-spec-tests/tests/mainnet/bellatrix/ssz_static/LightClientBootstrap/*/*"]        [bellatrix_mainnet_bootstrap]         [LightClientBootstrap]        [Mainnet] [Altair];
        ["consensus-spec-tests/tests/minimal/bellatrix/ssz_static/LightClientBootstrap/*/*"]        [bellatrix_minimal_bootstrap]         [LightClientBootstrap]        [Minimal] [Altair];
        ["consensus-spec-tests/tests/mainnet/bellatrix/ssz_static/LightClientFinalityUpdate/*/*"]   [bellatrix_mainnet_finality_update]   [LightClientFinalityUpdate]   [Mainnet] [Altair];
        ["consensus-spec-tests/tests/minimal/bellatrix/ssz_static/LightClientFinalityUpdate/*/*"]   [bellatrix_minimal_finality_update]   [LightClientFinalityUpdate]   [Minimal] [Altair];
        ["consensus-spec-tests/tests/mainnet/bellatrix/ssz_static/LightClientOptimisticUpdate/*/*"] [bellatrix_mainnet_optimistic_update] [LightClientOptimisticUpdate] [Mainnet] [Altair];
        ["consensus-spec-tests/tests/minimal/bellatrix/ssz_static/LightClientOptimisticUpdate/*/*"] [bellatrix_minimal_optimistic_update] [LightClientOptimisticUpdate] [Minimal] [Altair];
        ["consensus-spec-tests/tests/mainnet/bellatrix/ssz_static/LightClientUpdate/*/*"]           [bellatrix_mainnet_update]            [LightClientUpdate]           [Mainnet] [Altair];
        ["consensus-spec-tests/tests/minimal/bellatrix/ssz_static/LightClientUpdate/*/*"]           [bellatrix_minimal_update]            [LightClientUpdate]           [Minimal] [Altair];
        ["consensus-spec-tests/tests/mainnet/capella/ssz_static/LightClientBootstrap/*/*"]          [capella_mainnet_bootstrap]           [LightClientBootstrap]        [Mainnet] [Capella];
        ["consensus-spec-tests/tests/minimal/capella/ssz_static/LightClientBootstrap/*/*"]          [capella_minimal_bootstrap]           [LightClientBootstrap]        [Minimal] [Capella];
        ["consensus-spec-tests/tests/mainnet/capella/ssz_static/LightClientFinalityUpdate/*/*"]     [capella_mainnet_finality_update]     [LightClientFinalityUpdate]   [Mainnet] [Capella];
        ["consensus-spec-tests/tests/minimal/capella/ssz_static/LightClientFinalityUpdate/*/*"]     [capella_minimal_finality_update]     [LightClientFinalityUpdate]   [Minimal] [Capella];
        ["consensus-spec-tests/tests/mainnet/capella/ssz_static/LightClientOptimisticUpdate/*/*"]   [capella_mainnet_optimistic_update]   [LightClientOptimisticUpdate] [Mainnet] [Capella];
        ["consensus-spec-tests/tests/minimal/capella/ssz_static/LightClientOptimisticUpdate/*/*"]   [capella_minimal_optimistic_update]   [LightClientOptimisticUpdate] [Minimal] [Capella];
        ["consensus-spec-tests/tests/mainnet/capella/ssz_static/LightClientUpdate/*/*"]             [capella_mainnet_update]              [LightClientUpdate]           [Mainnet] [Capella];
        ["consensus-spec-tests/tests/minimal/capella/ssz_static/LightClientUpdate/*/*"]             [capella_minimal_update]              [LightClientUpdate]           [Minimal] [Capella];
        ["consensus-spec-tests/tests/mainnet/deneb/ssz_static/LightClientBootstrap/*/*"]            [deneb_mainnet_bootstrap]             [LightClientBootstrap]        [Mainnet] [Deneb];
        ["consensus-spec-tests/tests/minimal/deneb/ssz_static/LightClientBootstrap/*/*"]            [deneb_minimal_bootstrap]             [LightClientBootstrap]        [Minimal] [Deneb];
        ["consensus-spec-tests/tests/mainnet/deneb/ssz_static/LightClientFinalityUpdate/*/*"]       [deneb_mainnet_finality_update]       [LightClientFinalityUpdate]   [Mainnet] [Deneb];
        ["consensus-spec-tests/tests/minimal/deneb/ssz_static/LightClientFinalityUpdate/*/*"]       [deneb_minimal_finality_update]       [LightClientFinalityUpdate]   [Minimal] [Deneb];
        ["consensus-spec-tests/tests/mainnet/deneb/ssz_static/LightClientOptimisticUpdate/*/*"]     [deneb_mainnet_optimistic_update]     [LightClientOptimisticUpdate] [Mainnet] [Deneb];
        ["consensus-spec-tests/tests/minimal/deneb/ssz_static/LightClientOptimisticUpdate/*/*"]     [deneb_minimal_optimistic_update]     [LightClientOptimisticUpdate] [Minimal] [Deneb];
        ["consensus-spec-tests/tests/mainnet/deneb/ssz_static/LightClientUpdate/*/*"]               [deneb_mainnet_update]                [LightClientUpdate]           [Mainnet] [Deneb];
        ["consensus-spec-tests/tests/minimal/deneb/ssz_static/LightClientUpdate/*/*"]               [deneb_minimal_update]                [LightClientUpdate]           [Minimal] [Deneb];
        ["consensus-spec-tests/tests/mainnet/electra/ssz_static/LightClientBootstrap/*/*"]          [electra_mainnet_bootstrap]           [LightClientBootstrap]        [Mainnet] [Electra];
        ["consensus-spec-tests/tests/minimal/electra/ssz_static/LightClientBootstrap/*/*"]          [electra_minimal_bootstrap]           [LightClientBootstrap]        [Minimal] [Electra];
        ["consensus-spec-tests/tests/mainnet/electra/ssz_static/LightClientFinalityUpdate/*/*"]     [electra_mainnet_finality_update]     [LightClientFinalityUpdate]   [Mainnet] [Electra];
        ["consensus-spec-tests/tests/minimal/electra/ssz_static/LightClientFinalityUpdate/*/*"]     [electra_minimal_finality_update]     [LightClientFinalityUpdate]   [Minimal] [Electra];
        ["consensus-spec-tests/tests/mainnet/electra/ssz_static/LightClientOptimisticUpdate/*/*"]   [electra_mainnet_optimistic_update]   [LightClientOptimisticUpdate] [Mainnet] [Electra];
        ["consensus-spec-tests/tests/minimal/electra/ssz_static/LightClientOptimisticUpdate/*/*"]   [electra_minimal_optimistic_update]   [LightClientOptimisticUpdate] [Minimal] [Electra];
        ["consensus-spec-tests/tests/mainnet/electra/ssz_static/LightClientUpdate/*/*"]             [electra_mainnet_update]              [LightClientUpdate]           [Mainnet] [Electra];
        ["consensus-spec-tests/tests/minimal/electra/ssz_static/LightClientUpdate/*/*"]             [electra_minimal_update]              [LightClientUpdate]           [Minimal] [Electra];
        ["consensus-spec-tests/tests/mainnet/fulu/ssz_static/LightClientBootstrap/*/*"]             [fulu_mainnet_bootstrap]              [LightClientBootstrap]        [Mainnet] [Fulu];
        ["consensus-spec-tests/tests/minimal/fulu/ssz_static/LightClientBootstrap/*/*"]             [fulu_minimal_bootstrap]              [LightClientBootstrap]        [Minimal] [Fulu];
        ["consensus-spec-tests/tests/mainnet/fulu/ssz_static/LightClientFinalityUpdate/*/*"]        [fulu_mainnet_finality_update]        [LightClientFinalityUpdate]   [Mainnet] [Fulu];
        ["consensus-spec-tests/tests/minimal/fulu/ssz_static/LightClientFinalityUpdate/*/*"]        [fulu_minimal_finality_update]        [LightClientFinalityUpdate]   [Minimal] [Fulu];
        ["consensus-spec-tests/tests/mainnet/fulu/ssz_static/LightClientOptimisticUpdate/*/*"]      [fulu_mainnet_optimistic_update]      [LightClientOptimisticUpdate] [Mainnet] [Fulu];
        ["consensus-spec-tests/tests/minimal/fulu/ssz_static/LightClientOptimisticUpdate/*/*"]      [fulu_minimal_optimistic_update]      [LightClientOptimisticUpdate] [Minimal] [Fulu];
        ["consensus-spec-tests/tests/mainnet/fulu/ssz_static/LightClientUpdate/*/*"]                [fulu_mainnet_update]                 [LightClientUpdate]           [Mainnet] [Fulu];
        ["consensus-spec-tests/tests/minimal/fulu/ssz_static/LightClientUpdate/*/*"]                [fulu_minimal_update]                 [LightClientUpdate]           [Minimal] [Fulu];
        ["consensus-spec-tests/tests/mainnet/gloas/ssz_static/LightClientBootstrap/*/*"]            [gloas_mainnet_bootstrap]             [LightClientBootstrap]        [Mainnet] [Gloas];
        ["consensus-spec-tests/tests/mainnet/heze/ssz_static/LightClientBootstrap/*/*"]            [heze_mainnet_bootstrap]             [LightClientBootstrap]        [Mainnet] [Gloas];
        ["consensus-spec-tests/tests/minimal/gloas/ssz_static/LightClientBootstrap/*/*"]            [gloas_minimal_bootstrap]             [LightClientBootstrap]        [Minimal] [Gloas];
        ["consensus-spec-tests/tests/minimal/heze/ssz_static/LightClientBootstrap/*/*"]            [heze_minimal_bootstrap]             [LightClientBootstrap]        [Minimal] [Gloas];
        ["consensus-spec-tests/tests/mainnet/gloas/ssz_static/LightClientFinalityUpdate/*/*"]       [gloas_mainnet_finality_update]       [LightClientFinalityUpdate]   [Mainnet] [Gloas];
        ["consensus-spec-tests/tests/mainnet/heze/ssz_static/LightClientFinalityUpdate/*/*"]       [heze_mainnet_finality_update]       [LightClientFinalityUpdate]   [Mainnet] [Gloas];
        ["consensus-spec-tests/tests/minimal/gloas/ssz_static/LightClientFinalityUpdate/*/*"]       [gloas_minimal_finality_update]       [LightClientFinalityUpdate]   [Minimal] [Gloas];
        ["consensus-spec-tests/tests/minimal/heze/ssz_static/LightClientFinalityUpdate/*/*"]       [heze_minimal_finality_update]       [LightClientFinalityUpdate]   [Minimal] [Gloas];
        ["consensus-spec-tests/tests/mainnet/gloas/ssz_static/LightClientOptimisticUpdate/*/*"]     [gloas_mainnet_optimistic_update]     [LightClientOptimisticUpdate] [Mainnet] [Gloas];
        ["consensus-spec-tests/tests/mainnet/heze/ssz_static/LightClientOptimisticUpdate/*/*"]     [heze_mainnet_optimistic_update]     [LightClientOptimisticUpdate] [Mainnet] [Gloas];
        ["consensus-spec-tests/tests/minimal/gloas/ssz_static/LightClientOptimisticUpdate/*/*"]     [gloas_minimal_optimistic_update]     [LightClientOptimisticUpdate] [Minimal] [Gloas];
        ["consensus-spec-tests/tests/minimal/heze/ssz_static/LightClientOptimisticUpdate/*/*"]     [heze_minimal_optimistic_update]     [LightClientOptimisticUpdate] [Minimal] [Gloas];
        ["consensus-spec-tests/tests/mainnet/gloas/ssz_static/LightClientUpdate/*/*"]               [gloas_mainnet_update]                [LightClientUpdate]           [Mainnet] [Gloas];
        ["consensus-spec-tests/tests/mainnet/heze/ssz_static/LightClientUpdate/*/*"]               [heze_mainnet_update]                [LightClientUpdate]           [Mainnet] [Gloas];
        ["consensus-spec-tests/tests/minimal/gloas/ssz_static/LightClientUpdate/*/*"]               [gloas_minimal_update]                [LightClientUpdate]           [Minimal] [Gloas];
        ["consensus-spec-tests/tests/minimal/heze/ssz_static/LightClientUpdate/*/*"]               [heze_minimal_update]                [LightClientUpdate]           [Minimal] [Gloas];

    )]
    #[test_resources(glob)]
    fn function_name(case: Case) {
        let expected_ssz_bytes = case.bytes("serialized.ssz_snappy");

        let phase_specific_value = SszReadDefault::from_ssz_default(expected_ssz_bytes.as_slice())
            .expect("SSZ decoding should succeed");

        let combined_value = combined_type::<preset>::phase(Box::new(phase_specific_value));

        let actual_ssz_bytes = combined_value
            .to_ssz()
            .expect("SSZ encoding should succeed");

        assert_eq!(actual_ssz_bytes, expected_ssz_bytes);
    }

    #[duplicate_item(
        glob                                                                             function_name                         preset    phase;
        ["consensus-spec-tests/tests/mainnet/phase0/ssz_static/AttesterSlashing/*/*"]    [phase0_mainnet_attester_slashing]    [Mainnet] [Phase0];
        ["consensus-spec-tests/tests/minimal/phase0/ssz_static/AttesterSlashing/*/*"]    [phase0_minimal_attester_slashing]    [Minimal] [Phase0];
        ["consensus-spec-tests/tests/mainnet/altair/ssz_static/AttesterSlashing/*/*"]    [altair_mainnet_attester_slashing]    [Mainnet] [Phase0];
        ["consensus-spec-tests/tests/minimal/altair/ssz_static/AttesterSlashing/*/*"]    [altair_minimal_attester_slashing]    [Minimal] [Phase0];
        ["consensus-spec-tests/tests/mainnet/bellatrix/ssz_static/AttesterSlashing/*/*"] [bellatrix_mainnet_attester_slashing] [Mainnet] [Phase0];
        ["consensus-spec-tests/tests/minimal/bellatrix/ssz_static/AttesterSlashing/*/*"] [bellatrix_minimal_attester_slashing] [Minimal] [Phase0];
        ["consensus-spec-tests/tests/mainnet/capella/ssz_static/AttesterSlashing/*/*"]   [capella_mainnet_attester_slashing]   [Mainnet] [Phase0];
        ["consensus-spec-tests/tests/minimal/capella/ssz_static/AttesterSlashing/*/*"]   [capella_minimal_attester_slashing]   [Minimal] [Phase0];
        ["consensus-spec-tests/tests/mainnet/deneb/ssz_static/AttesterSlashing/*/*"]     [deneb_mainnet_attester_slashing]     [Mainnet] [Phase0];
        ["consensus-spec-tests/tests/minimal/deneb/ssz_static/AttesterSlashing/*/*"]     [deneb_minimal_attester_slashing]     [Minimal] [Phase0];
        ["consensus-spec-tests/tests/mainnet/electra/ssz_static/AttesterSlashing/*/*"]   [electra_mainnet_attester_slashing]   [Mainnet] [Electra];
        ["consensus-spec-tests/tests/minimal/electra/ssz_static/AttesterSlashing/*/*"]   [electra_minimal_attester_slashing]   [Minimal] [Electra];
    )]
    #[test_resources(glob)]
    fn function_name(case: Case) {
        let expected_ssz_bytes = case.bytes("serialized.ssz_snappy");

        let phase_specific_value = SszReadDefault::from_ssz_default(expected_ssz_bytes.as_slice())
            .expect("SSZ decoding should succeed");

        let combined_value = AttesterSlashing::<preset>::phase(phase_specific_value);

        let actual_ssz_bytes = combined_value
            .to_ssz()
            .expect("SSZ encoding should succeed");

        assert_eq!(actual_ssz_bytes, expected_ssz_bytes);
    }
}

#[cfg(test)]
mod extra_tests {
    use serde_json::{Result, Value, json};
    use test_case::test_case;
    use xmss::Bytes40;

    use crate::preset::Mainnet;

    use super::*;

    #[test]
    fn pq_block_header_has_xmss_signature() -> Result<()> {
        let block = BeaconBlock::<Mainnet>::Izar(Hc::default()).with_zero_signature();
        let header = SignedBeaconBlockHeader::from(&block);

        assert_eq!(
            header,
            SignedBeaconBlockHeader::Izar(IzarSignedBeaconBlockHeader {
                message: block.message().to_header(),
                ..IzarSignedBeaconBlockHeader::default()
            }),
        );

        let json = serde_json::to_string(&header)?;

        assert_eq!(
            serde_json::from_str::<SignedBeaconBlockHeader>(&json)?,
            header,
        );

        Ok(())
    }

    #[test]
    fn randao_reveal_is_parsed_by_length() -> anyhow::Result<()> {
        let signature = format!("0x{}", "11".repeat(SignatureBytes::SIZE.get()));
        let vrf_proof = format!("0x{}", "22".repeat(VrfProof::SIZE.get()));

        assert!(matches!(signature.parse()?, RandaoReveal::Bls(_)));

        let RandaoReveal::Vrf(proof) = vrf_proof.parse()? else {
            panic!("a reveal longer than a BLS signature is a VRF proof");
        };

        assert_eq!(proof[0], Bytes40::from_array([0x22; xmss::MESSAGE_SIZE]));

        assert!(RandaoReveal::Bls(SignatureBytes::empty()).is_empty());
        assert!(!RandaoReveal::Vrf(proof).is_empty());
        "0x1234"
            .parse::<RandaoReveal>()
            .expect_err("a reveal is a BLS signature or a VRF proof");

        Ok(())
    }

    #[test_case(
        json!({
            "version": "bellatrix",
            "data": {
                "parent_hash": "0xcf8e0d4e9587369b2301d0790347320302cc0943d5a1884560367e8208d920f2",
                "fee_recipient": "0xabcf8e0d4e9587369b2301d0790347320302cc09",
                "state_root": "0xcf8e0d4e9587369b2301d0790347320302cc0943d5a1884560367e8208d920f2",
                "receipts_root": "0xcf8e0d4e9587369b2301d0790347320302cc0943d5a1884560367e8208d920f2",
                "logs_bloom": "0x00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
                "prev_randao": "0xcf8e0d4e9587369b2301d0790347320302cc0943d5a1884560367e8208d920f2",
                "block_number": "1",
                "gas_limit": "1",
                "gas_used": "1",
                "timestamp": "1",
                "extra_data": "0xcf8e0d4e9587369b2301d0790347320302cc0943d5a1884560367e8208d920f2",
                "base_fee_per_gas": "1",
                "block_hash": "0xcf8e0d4e9587369b2301d0790347320302cc0943d5a1884560367e8208d920f2",
                "transactions": [
                    "0x02f878831469668303f51d843b9ac9f9843b9aca0082520894c93269b73096998db66be0441e836d873535cb9c8894a19041886f000080c001a031cc29234036afbf9a1fb9476b463367cb1f957ac0b919b69bbc798436e604aaa018c4e9c3914eb27aadd0b91e10b18655739fcf8c1fc398763a9f1beecb8ddc86",
                ],
            },
        }),
        Phase::Bellatrix;
        "https://github.com/ethereum/builder-specs/blob/v0.3.0/examples/bellatrix/execution_payload.json"
    )]
    #[test_case(
        json!({
            "version": "capella",
            "data": {
                "parent_hash": "0xcf8e0d4e9587369b2301d0790347320302cc0943d5a1884560367e8208d920f2",
                "fee_recipient": "0xabcf8e0d4e9587369b2301d0790347320302cc09",
                "state_root": "0xcf8e0d4e9587369b2301d0790347320302cc0943d5a1884560367e8208d920f2",
                "receipts_root": "0xcf8e0d4e9587369b2301d0790347320302cc0943d5a1884560367e8208d920f2",
                "logs_bloom": "0x00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
                "prev_randao": "0xcf8e0d4e9587369b2301d0790347320302cc0943d5a1884560367e8208d920f2",
                "block_number": "1",
                "gas_limit": "1",
                "gas_used": "1",
                "timestamp": "1",
                "extra_data": "0xcf8e0d4e9587369b2301d0790347320302cc0943d5a1884560367e8208d920f2",
                "base_fee_per_gas": "1",
                "block_hash": "0xcf8e0d4e9587369b2301d0790347320302cc0943d5a1884560367e8208d920f2",
                "transactions": [
                    "0x02f878831469668303f51d843b9ac9f9843b9aca0082520894c93269b73096998db66be0441e836d873535cb9c8894a19041886f000080c001a031cc29234036afbf9a1fb9476b463367cb1f957ac0b919b69bbc798436e604aaa018c4e9c3914eb27aadd0b91e10b18655739fcf8c1fc398763a9f1beecb8ddc86",
                ],
                "withdrawals": [
                    {
                        "index": "1",
                        "validator_index": "1",
                        "address": "0xabcf8e0d4e9587369b2301d0790347320302cc09",
                        "amount": "32000000000",
                    },
                ],
            },
        }),
        Phase::Capella;
        "https://github.com/ethereum/builder-specs/blob/v0.3.0/examples/capella/execution_payload.json"
    )]
    fn deserializes_execution_payload_example(json: Value, expected_phase: Phase) -> Result<()> {
        let response = serde_json::from_value::<ExecutionPayload<Mainnet>>(json)?;
        assert_eq!(response.phase(), expected_phase);
        Ok(())
    }
}
