// TODO(Grandine Team): Consider adding associated types `BeaconBlock` and `SignedBeaconBlock` to
//                      `BeaconState` to enforce that state transitions are performed with the correct
//                      blocks.
// TODO(Grandine Team): Improve ergonomics.
//                      `&impl BeaconState<P>` would ideally be just `impl BeaconState`.
//
//                      Implementing traits for references would get rid of the `&`, but that forces
//                      functions that use `impl BeaconState` to borrow it when passing it elsewhere.
//                      Update the comment at the top of `ssz::traits` if needed.
// TODO(Grandine Team): GC unused impls for pointers.

use core::{fmt::Debug, ops::Range};
#[cfg(target_os = "zkvm")]
use std::slice::Iter as VectorIter;
use std::sync::{Arc, LazyLock};

use bls::{AggregateSignatureBytes, PublicKeyBytes, SignatureBytes};
use duplicate::duplicate_item;
#[cfg(not(target_os = "zkvm"))]
use im::vector::Iter as VectorIter;
use ssz::{
    BitVector, ContiguousList, Hc, IndexError, ProgressiveList, PushError, SszBitList, SszHash,
    SszList, SszListMut,
};
use std_ext::{ArcExt as _, DefaultExt as _};
use typenum::U1;

use crate::{
    altair::{
        beacon_state::BeaconState as AltairBeaconState,
        containers::{
            BeaconBlock as AltairBeaconBlock, BeaconBlockBody as AltairBeaconBlockBody,
            SyncAggregate, SyncCommittee,
        },
        primitives::ParticipationFlags,
    },
    bellatrix::{
        beacon_state::BeaconState as BellatrixBeaconState,
        containers::{
            BeaconBlock as BellatrixBeaconBlock, BeaconBlockBody as BellatrixBeaconBlockBody,
            BlindedBeaconBlock as BellatrixBlindedBeaconBlock,
            BlindedBeaconBlockBody as BellatrixBlindedBeaconBlockBody,
            ExecutionPayload as BellatrixExecutionPayload,
            ExecutionPayloadHeader as BellatrixExecutionPayloadHeader,
        },
        primitives::Gas,
    },
    cache::Cache,
    capella::{
        beacon_state::BeaconState as CapellaBeaconState,
        containers::{
            BeaconBlock as CapellaBeaconBlock, BeaconBlockBody as CapellaBeaconBlockBody,
            BlindedBeaconBlock as CapellaBlindedBeaconBlock,
            BlindedBeaconBlockBody as CapellaBlindedBeaconBlockBody,
            ExecutionPayload as CapellaExecutionPayload,
            ExecutionPayloadHeader as CapellaExecutionPayloadHeader, SignedBlsToExecutionChange,
            Withdrawal,
        },
        primitives::WithdrawalIndex,
    },
    collections::{
        BuilderPendingPayments, BuilderPendingWithdrawals, Builders, Eth1DataVotes,
        HistoricalRoots, PayloadExpectedWithdrawals, ProposerLookahead, PtcWindow, RandaoMixes,
        RecentRoots, Slashings,
    },
    combined::{
        Attestation as CombinedAtteststation, AttesterSlashing as CombinedAttesterSlashing,
        BeaconBlock as CombinedBeaconBlock, BeaconState as CombinedBeaconState,
        BlindedBeaconBlock as CombinedBlindedBeaconBlock, EnvelopeExecutionRequests,
        ExecutionPayloadHeader as CombinedExecutionPayloadHeader, SignatureRef,
        SignedBeaconBlock as CombinedSignedBeaconBlock,
        SignedBlindedBeaconBlock as CombinedSignedBlindedBeaconBlock,
        SignedBlindedExecutionPayloadEnvelope as CombinedSignedBlindedExecutionPayloadEnvelope,
        SignedExecutionPayloadEnvelope as CombinedSignedExecutionPayloadEnvelope,
    },
    deneb::{
        beacon_state::BeaconState as DenebBeaconState,
        containers::{
            BeaconBlock as DenebBeaconBlock, BeaconBlockBody as DenebBeaconBlockBody,
            BlindedBeaconBlock as DenebBlindedBeaconBlock,
            BlindedBeaconBlockBody as DenebBlindedBeaconBlockBody,
            ExecutionPayload as DenebExecutionPayload,
            ExecutionPayloadHeader as DenebExecutionPayloadHeader,
        },
        primitives::KzgCommitment,
    },
    electra::{
        beacon_state::BeaconState as ElectraBeaconState,
        containers::{
            Attestation as ElectraAttestation, AttesterSlashing as ElectraAttesterSlashing,
            BeaconBlock as ElectraBeaconBlock, BeaconBlockBody as ElectraBeaconBlockBody,
            BlindedBeaconBlock as ElectraBlindedBeaconBlock,
            BlindedBeaconBlockBody as ElectraBlindedBeaconBlockBody, ExecutionRequests,
            IndexedAttestation as ElectraIndexedAttestation, PendingConsolidation, PendingDeposit,
            PendingPartialWithdrawal,
        },
    },
    fulu::{
        beacon_state::BeaconState as FuluBeaconState,
        containers::{
            BeaconBlock as FuluBeaconBlock, BeaconBlockBody as FuluBeaconBlockBody,
            BlindedBeaconBlock as FuluBlindedBeaconBlock,
            BlindedBeaconBlockBody as FuluBlindedBeaconBlockBody,
        },
    },
    gloas::{
        beacon_state::BeaconState as GloasBeaconState,
        containers::{
            Attestation as GloasAttestation, AttesterSlashing as GloasAttesterSlashing,
            BeaconBlock as GloasBeaconBlock, BeaconBlockBody as GloasBeaconBlockBody,
            BlindedExecutionPayloadEnvelope as GloasBlindedExecutionPayloadEnvelope,
            ExecutionPayload as GloasExecutionPayload, ExecutionPayloadBid,
            ExecutionPayloadEnvelope as GloasExecutionPayloadEnvelope,
            IndexedAttestation as GloasIndexedAttestation,
        },
        primitives::{
            Attestations as GloasAttestations, AttesterSlashings as GloasAttesterSlashings,
            BuilderIndex, Deposits as GloasDeposits, PayloadAttestations,
        },
    },
    heze::{
        beacon_state::{
            BeaconState as HezeBeaconState, BuilderPqRegistrations, ValidatorPqRegistrations,
        },
        containers::{
            BeaconBlock as HezeBeaconBlock, BeaconBlockBody as HezeBeaconBlockBody,
            BlindedExecutionPayloadEnvelope as HezeBlindedExecutionPayloadEnvelope,
            ExecutionPayloadEnvelope as HezeExecutionPayloadEnvelope,
        },
    },
    izar::{
        beacon_state::{AttestingSets, BeaconState as IzarBeaconState, PtcWindowIzar},
        containers::{
            BeaconBlock as IzarBeaconBlock, BeaconBlockBody as IzarBeaconBlockBody,
            BlindedExecutionPayloadEnvelope as IzarBlindedExecutionPayloadEnvelope,
            ExecutionPayloadEnvelope as IzarExecutionPayloadEnvelope,
        },
    },
    nonstandard::{
        EffectiveBalanceList, PartialValidator, PartialValidatorList, Phase, PubkeyList,
    },
    phase0::{
        beacon_state::BeaconState as Phase0BeaconState,
        consts::JustificationBitsLength,
        containers::{
            Attestation as Phase0Attestation, AttestationData,
            AttesterSlashing as Phase0AttesterSlashing, BeaconBlock as Phase0BeaconBlock,
            BeaconBlockBody as Phase0BeaconBlockBody, BeaconBlockHeader, Checkpoint, Deposit,
            Eth1Data, Fork, IndexedAttestation as Phase0IndexedAttestation, ProposerSlashing,
            SignedVoluntaryExit, Validator,
        },
        primitives::{
            DepositIndex, Epoch, ExecutionBlockHash, ExecutionBlockNumber, Gwei, H256, Slot,
            UnixSeconds, ValidatorIndex,
        },
    },
    preset::{Preset, SlotsPerHistoricalRoot},
};

pub trait BeaconState<P: Preset>: SszHash<PackingFactor = U1> + Send + Sync {
    fn genesis_time(&self) -> UnixSeconds;
    fn genesis_validators_root(&self) -> H256;
    fn slot(&self) -> Slot;
    fn fork(&self) -> Fork;
    fn latest_block_header(&self) -> BeaconBlockHeader;
    fn block_roots(&self) -> &RecentRoots<P>;
    fn state_roots(&self) -> &RecentRoots<P>;
    fn historical_roots(&self) -> &HistoricalRoots<P>;
    fn eth1_data(&self) -> Eth1Data;
    fn eth1_data_votes(&self) -> &Eth1DataVotes<P>;
    fn eth1_deposit_index(&self) -> DepositIndex;
    // TODO(gloas): dyn SszList kills performance, especially for iterations, as
    // every item iteration becomes dynamic dispatch. To bring back performance,
    // the dyn SszList should be replaced with generic type, but this will make
    // BeaconState trait non object-safe (dyn-incompatible). This needs bigger
    // refactor, including `post_electra`/`post_fulu`/`post_gloas` methods, and
    // maybe few dozen other places.
    fn validators(&self) -> &dyn SszValidatorList;
    fn balances(&self) -> &dyn SszListMut<Gwei>;
    fn randao_mixes(&self) -> &RandaoMixes<P>;
    fn slashings(&self) -> &Slashings<P>;
    fn justification_bits(&self) -> BitVector<JustificationBitsLength>;
    fn previous_justified_checkpoint(&self) -> Checkpoint;
    fn current_justified_checkpoint(&self) -> Checkpoint;
    fn finalized_checkpoint(&self) -> Checkpoint;
    fn cache(&self) -> &Cache;

    fn genesis_time_mut(&mut self) -> &mut UnixSeconds;
    fn genesis_validators_root_mut(&mut self) -> &mut H256;
    fn slot_mut(&mut self) -> &mut Slot;
    fn latest_block_header_mut(&mut self) -> &mut BeaconBlockHeader;
    fn block_roots_mut(&mut self) -> &mut RecentRoots<P>;
    fn state_roots_mut(&mut self) -> &mut RecentRoots<P>;
    fn historical_roots_mut(&mut self) -> &mut HistoricalRoots<P>;
    fn eth1_data_mut(&mut self) -> &mut Eth1Data;
    fn eth1_data_votes_mut(&mut self) -> &mut Eth1DataVotes<P>;
    fn eth1_deposit_index_mut(&mut self) -> &mut DepositIndex;
    fn validators_mut(&mut self) -> &mut dyn SszValidatorList;
    fn balances_mut(&mut self) -> &mut dyn SszListMut<Gwei>;
    fn randao_mixes_mut(&mut self) -> &mut RandaoMixes<P>;
    fn slashings_mut(&mut self) -> &mut Slashings<P>;
    fn justification_bits_mut(&mut self) -> &mut BitVector<JustificationBitsLength>;
    fn previous_justified_checkpoint_mut(&mut self) -> &mut Checkpoint;
    fn current_justified_checkpoint_mut(&mut self) -> &mut Checkpoint;
    fn finalized_checkpoint_mut(&mut self) -> &mut Checkpoint;
    fn cache_mut(&mut self) -> &mut Cache;

    // These are needed to split borrows in epoch processing.
    // A more general way to do this would be to return a struct containing references to all fields
    // in the state, but that would be unnecessarily verbose for our use case.
    fn validators_mut_with_balances(&mut self) -> (&mut dyn SszValidatorList, &dyn SszList<Gwei>);
    fn balances_mut_with_slashings(&mut self) -> (&mut dyn SszListMut<Gwei>, &Slashings<P>);

    fn post_electra(&self) -> Option<&dyn PostElectraBeaconState<P>>;
    fn post_fulu(&self) -> Option<&dyn PostFuluBeaconState<P>>;
    fn post_gloas(&self) -> Option<&dyn PostGloasBeaconState<P>>;

    // TODO(feature/deneb): Try to come up with some other solution.
    //                      See the TODO in `types::combined`.
    fn is_post_deneb(&self) -> bool;
    fn is_post_electra(&self) -> bool;
    fn is_post_fulu(&self) -> bool;
    fn is_post_gloas(&self) -> bool;
    fn is_post_heze(&self) -> bool;

    fn post_heze_mut(&mut self) -> Option<&mut dyn PostHezeBeaconState<P>>;
    fn is_post_izar(&self) -> bool;
}

#[duplicate_item(
    parameters
    implementor
    get_copy(field)
    get_ref(field)
    get_ref_mut(field, method)
    validators_mut_with_balances_body
    balances_mut_with_slashings_body
    post_electra_body
    post_fulu_body
    post_gloas_body
    is_post_deneb_body
    is_post_electra_body
    is_post_fulu_body
    is_post_gloas_body
    is_post_heze_body
    post_heze_mut_body
    is_post_izar_body;

    [P: Preset, S: BeaconState<P> + Clone]
    [Arc<S>]
    [self.as_ref().field()]
    [self.as_ref().field()]
    [self.make_mut().method()]
    [self.make_mut().validators_mut_with_balances()]
    [self.make_mut().balances_mut_with_slashings()]
    [self.as_ref().post_electra()]
    [self.as_ref().post_fulu()]
    [self.as_ref().post_gloas()]
    [self.as_ref().is_post_deneb()]
    [self.as_ref().is_post_electra()]
    [self.as_ref().is_post_fulu()]
    [self.as_ref().is_post_gloas()]
    [self.as_ref().is_post_heze()]
    [self.make_mut().post_heze_mut()]
    [self.as_ref().is_post_izar()];

    [P: Preset, S: BeaconState<P>]
    [Hc<S>]
    [self.as_ref().field()]
    [self.as_ref().field()]
    [self.as_mut().method()]
    [self.as_mut().validators_mut_with_balances()]
    [self.as_mut().balances_mut_with_slashings()]
    [self.as_ref().post_electra()]
    [self.as_ref().post_fulu()]
    [self.as_ref().post_gloas()]
    [self.as_ref().is_post_deneb()]
    [self.as_ref().is_post_electra()]
    [self.as_ref().is_post_fulu()]
    [self.as_ref().is_post_gloas()]
    [self.as_ref().is_post_heze()]
    [self.as_mut().post_heze_mut()]
    [self.as_ref().is_post_izar()];

    [P: Preset]
    [Phase0BeaconState<P>]
    [self.field]
    [&self.field]
    [&mut self.field]
    [(&mut self.validators, &self.balances)]
    [(&mut self.balances, &self.slashings)]
    [None]
    [None]
    [None]
    [false]
    [false]
    [false]
    [false]
    [false]
    [None]
    [false];

    [P: Preset]
    [AltairBeaconState<P>]
    [self.field]
    [&self.field]
    [&mut self.field]
    [(&mut self.validators, &self.balances)]
    [(&mut self.balances, &self.slashings)]
    [None]
    [None]
    [None]
    [false]
    [false]
    [false]
    [false]
    [false]
    [None]
    [false];

    [P: Preset]
    [BellatrixBeaconState<P>]
    [self.field]
    [&self.field]
    [&mut self.field]
    [(&mut self.validators, &self.balances)]
    [(&mut self.balances, &self.slashings)]
    [None]
    [None]
    [None]
    [false]
    [false]
    [false]
    [false]
    [false]
    [None]
    [false];

    [P: Preset]
    [CapellaBeaconState<P>]
    [self.field]
    [&self.field]
    [&mut self.field]
    [(&mut self.validators, &self.balances)]
    [(&mut self.balances, &self.slashings)]
    [None]
    [None]
    [None]
    [false]
    [false]
    [false]
    [false]
    [false]
    [None]
    [false];

    [P: Preset]
    [DenebBeaconState<P>]
    [self.field]
    [&self.field]
    [&mut self.field]
    [(&mut self.validators, &self.balances)]
    [(&mut self.balances, &self.slashings)]
    [None]
    [None]
    [None]
    [true]
    [false]
    [false]
    [false]
    [false]
    [None]
    [false];

    [P: Preset]
    [ElectraBeaconState<P>]
    [self.field]
    [&self.field]
    [&mut self.field]
    [(&mut self.validators, &self.balances)]
    [(&mut self.balances, &self.slashings)]
    [Some(self)]
    [None]
    [None]
    [true]
    [true]
    [false]
    [false]
    [false]
    [None]
    [false];

    [P: Preset]
    [FuluBeaconState<P>]
    [self.field]
    [&self.field]
    [&mut self.field]
    [(&mut self.validators, &self.balances)]
    [(&mut self.balances, &self.slashings)]
    [Some(self)]
    [Some(self)]
    [None]
    [true]
    [true]
    [true]
    [false]
    [false]
    [None]
    [false];

    [P: Preset]
    [GloasBeaconState<P>]
    [self.field]
    [&self.field]
    [&mut self.field]
    [(&mut self.validators, &self.balances)]
    [(&mut self.balances, &self.slashings)]
    [Some(self)]
    [Some(self)]
    [Some(self)]
    [true]
    [true]
    [true]
    [true]
    [false]
    [None]
    [false];

    [P: Preset]
    [HezeBeaconState<P>]
    [self.field]
    [&self.field]
    [&mut self.field]
    [(&mut self.validators, &self.balances)]
    [(&mut self.balances, &self.slashings)]
    [Some(self)]
    [Some(self)]
    [Some(self)]
    [true]
    [true]
    [true]
    [true]
    [true]
    [Some(self)]
    [false];

    [P: Preset]
    [IzarBeaconState<P>]
    [self.field]
    [&self.field]
    [&mut self.field]
    [(&mut self.validators, &self.balances)]
    [(&mut self.balances, &self.slashings)]
    [Some(self)]
    [Some(self)]
    [Some(self)]
    [true]
    [true]
    [true]
    [true]
    [false]
    [None]
    [true];

    [P: Preset]
    [CombinedBeaconState<P>]
    [
        match self {
            Self::Phase0(state) => state.field,
            Self::Altair(state) => state.field,
            Self::Bellatrix(state) => state.field,
            Self::Capella(state) => state.field,
            Self::Deneb(state) => state.field,
            Self::Electra(state) => state.field,
            Self::Fulu(state) => state.field,
            Self::Gloas(state) => state.field,
            Self::Heze(state) => state.field,
            Self::Izar(state) => state.field,
        }
    ]
    [
        match self {
            Self::Phase0(state) => &state.field,
            Self::Altair(state) => &state.field,
            Self::Bellatrix(state) => &state.field,
            Self::Capella(state) => &state.field,
            Self::Deneb(state) => &state.field,
            Self::Electra(state) => &state.field,
            Self::Fulu(state) => &state.field,
            Self::Gloas(state) => &state.field,
            Self::Heze(state) => &state.field,
            Self::Izar(state) => &state.field,
        }
    ]
    [
        match self {
            Self::Phase0(state) => &mut state.field,
            Self::Altair(state) => &mut state.field,
            Self::Bellatrix(state) => &mut state.field,
            Self::Capella(state) => &mut state.field,
            Self::Deneb(state) => &mut state.field,
            Self::Electra(state) => &mut state.field,
            Self::Fulu(state) => &mut state.field,
            Self::Gloas(state) => &mut state.field,
            Self::Heze(state) => &mut state.field,
            Self::Izar(state) => &mut state.field,
        }
    ]
    [
        match self {
            Self::Phase0(state) => state.validators_mut_with_balances(),
            Self::Altair(state) => state.validators_mut_with_balances(),
            Self::Bellatrix(state) => state.validators_mut_with_balances(),
            Self::Capella(state) => state.validators_mut_with_balances(),
            Self::Deneb(state) => state.validators_mut_with_balances(),
            Self::Electra(state) => state.validators_mut_with_balances(),
            Self::Fulu(state) => state.validators_mut_with_balances(),
            Self::Gloas(state) => state.validators_mut_with_balances(),
            Self::Heze(state) => state.validators_mut_with_balances(),
            Self::Izar(state) => state.validators_mut_with_balances(),
        }
    ]
    [
        match self {
            Self::Phase0(state) => state.balances_mut_with_slashings(),
            Self::Altair(state) => state.balances_mut_with_slashings(),
            Self::Bellatrix(state) => state.balances_mut_with_slashings(),
            Self::Capella(state) => state.balances_mut_with_slashings(),
            Self::Deneb(state) => state.balances_mut_with_slashings(),
            Self::Electra(state) => state.balances_mut_with_slashings(),
            Self::Fulu(state) => state.balances_mut_with_slashings(),
            Self::Gloas(state) => state.balances_mut_with_slashings(),
            Self::Heze(state) => state.balances_mut_with_slashings(),
            Self::Izar(state) => state.balances_mut_with_slashings(),
        }
    ]
    [self.post_electra()]
    [self.post_fulu()]
    [self.post_gloas()]
    [
        self.phase() >= Phase::Deneb
    ]
    [
        self.phase() >= Phase::Electra
    ]
    [
        self.phase() >= Phase::Fulu
    ]
    [
        self.phase() >= Phase::Gloas
    ]
    [
        self.phase() >= Phase::Heze
    ]
    [
        self.post_heze_mut()
    ]
    [
        self.phase() >= Phase::Izar
    ];
)]
impl<parameters> BeaconState<P> for implementor {
    #[duplicate_item(
        field                           return_type;
        [genesis_time]                  [UnixSeconds];
        [genesis_validators_root]       [H256];
        [slot]                          [Slot];
        [fork]                          [Fork];
        [latest_block_header]           [BeaconBlockHeader];
        [eth1_data]                     [Eth1Data];
        [eth1_deposit_index]            [DepositIndex];
        [justification_bits]            [BitVector<JustificationBitsLength>];
        [previous_justified_checkpoint] [Checkpoint];
        [current_justified_checkpoint]  [Checkpoint];
        [finalized_checkpoint]          [Checkpoint];
    )]
    fn field(&self) -> return_type {
        get_copy([field])
    }

    #[duplicate_item(
        field              return_type;
        [block_roots]      [RecentRoots<P>];
        [state_roots]      [RecentRoots<P>];
        [historical_roots] [HistoricalRoots<P>];
        [eth1_data_votes]  [Eth1DataVotes<P>];
        [validators]       [dyn SszValidatorList];
        [balances]         [dyn SszListMut<Gwei>];
        [randao_mixes]     [RandaoMixes<P>];
        [slashings]        [Slashings<P>];
        [cache]            [Cache];
    )]
    fn field(&self) -> &return_type {
        get_ref([field])
    }

    #[duplicate_item(
        field                           method                              return_type;
        [genesis_time]                  [genesis_time_mut]                  [UnixSeconds];
        [genesis_validators_root]       [genesis_validators_root_mut]       [H256];
        [slot]                          [slot_mut]                          [Slot];
        [latest_block_header]           [latest_block_header_mut]           [BeaconBlockHeader];
        [block_roots]                   [block_roots_mut]                   [RecentRoots<P>];
        [state_roots]                   [state_roots_mut]                   [RecentRoots<P>];
        [historical_roots]              [historical_roots_mut]              [HistoricalRoots<P>];
        [eth1_data]                     [eth1_data_mut]                     [Eth1Data];
        [eth1_data_votes]               [eth1_data_votes_mut]               [Eth1DataVotes<P>];
        [eth1_deposit_index]            [eth1_deposit_index_mut]            [DepositIndex];
        [validators]                    [validators_mut]                    [dyn SszValidatorList];
        [balances]                      [balances_mut]                      [dyn SszListMut<Gwei>];
        [randao_mixes]                  [randao_mixes_mut]                  [RandaoMixes<P>];
        [slashings]                     [slashings_mut]                     [Slashings<P>];
        [justification_bits]            [justification_bits_mut]            [BitVector<JustificationBitsLength>];
        [previous_justified_checkpoint] [previous_justified_checkpoint_mut] [Checkpoint];
        [current_justified_checkpoint]  [current_justified_checkpoint_mut]  [Checkpoint];
        [finalized_checkpoint]          [finalized_checkpoint_mut]          [Checkpoint];
        [cache]                         [cache_mut]                         [Cache];
    )]
    fn method(&mut self) -> &mut return_type {
        get_ref_mut([field], [method])
    }

    fn validators_mut_with_balances(&mut self) -> (&mut dyn SszValidatorList, &dyn SszList<Gwei>) {
        validators_mut_with_balances_body
    }

    fn balances_mut_with_slashings(&mut self) -> (&mut dyn SszListMut<Gwei>, &Slashings<P>) {
        balances_mut_with_slashings_body
    }

    fn post_electra(&self) -> Option<&dyn PostElectraBeaconState<P>> {
        post_electra_body
    }

    fn post_fulu(&self) -> Option<&dyn PostFuluBeaconState<P>> {
        post_fulu_body
    }

    fn post_gloas(&self) -> Option<&dyn PostGloasBeaconState<P>> {
        post_gloas_body
    }

    fn is_post_deneb(&self) -> bool {
        is_post_deneb_body
    }

    fn is_post_electra(&self) -> bool {
        is_post_electra_body
    }

    fn is_post_fulu(&self) -> bool {
        is_post_fulu_body
    }

    fn is_post_gloas(&self) -> bool {
        is_post_gloas_body
    }

    fn is_post_heze(&self) -> bool {
        is_post_heze_body
    }

    fn post_heze_mut(&mut self) -> Option<&mut dyn PostHezeBeaconState<P>> {
        post_heze_mut_body
    }

    fn is_post_izar(&self) -> bool {
        is_post_izar_body
    }
}

pub trait PostAltairBeaconState<P: Preset>: BeaconState<P> {
    fn previous_epoch_participation(&self) -> &dyn SszListMut<ParticipationFlags>;
    fn current_epoch_participation(&self) -> &dyn SszListMut<ParticipationFlags>;
    fn inactivity_scores(&self) -> &dyn SszList<u64>;
    fn current_sync_committee(&self) -> &Arc<Hc<SyncCommittee<P>>>;
    fn next_sync_committee(&self) -> &Arc<Hc<SyncCommittee<P>>>;

    fn previous_epoch_participation_mut(&mut self) -> &mut dyn SszListMut<ParticipationFlags>;
    fn current_epoch_participation_mut(&mut self) -> &mut dyn SszListMut<ParticipationFlags>;
    fn inactivity_scores_mut(&mut self) -> &mut dyn SszListMut<u64>;
    fn current_sync_committee_mut(&mut self) -> &mut Arc<Hc<SyncCommittee<P>>>;
    fn next_sync_committee_mut(&mut self) -> &mut Arc<Hc<SyncCommittee<P>>>;

    fn previous_epoch_participation_mut_with_validators(
        &mut self,
    ) -> (
        &mut dyn SszListMut<ParticipationFlags>,
        &dyn SszValidatorList,
    );
    fn current_epoch_participation_mut_with_validators(
        &mut self,
    ) -> (
        &mut dyn SszListMut<ParticipationFlags>,
        &dyn SszValidatorList,
    );
}

#[duplicate_item(
    parameters
    implementor
    get_ref(field)
    get_ref_mut(field, method)
    get_ref_mut_with_validators(field, method);

    [P: Preset, S: PostAltairBeaconState<P>]
    [Hc<S>]
    [self.as_ref().field()]
    [self.as_mut().method()]
    [self.as_mut().method()];

    [P: Preset]
    [AltairBeaconState<P>]
    [&self.field]
    [&mut self.field]
    [(&mut self.field, &self.validators)];

    [P: Preset]
    [BellatrixBeaconState<P>]
    [&self.field]
    [&mut self.field]
    [(&mut self.field, &self.validators)];

    [P: Preset]
    [CapellaBeaconState<P>]
    [&self.field]
    [&mut self.field]
    [(&mut self.field, &self.validators)];

    [P: Preset]
    [DenebBeaconState<P>]
    [&self.field]
    [&mut self.field]
    [(&mut self.field, &self.validators)];

    [P: Preset]
    [ElectraBeaconState<P>]
    [&self.field]
    [&mut self.field]
    [(&mut self.field, &self.validators)];

    [P: Preset]
    [FuluBeaconState<P>]
    [&self.field]
    [&mut self.field]
    [(&mut self.field, &self.validators)];

    [P: Preset]
    [GloasBeaconState<P>]
    [&self.field]
    [&mut self.field]
    [(&mut self.field, &self.validators)];

    [P: Preset]
    [HezeBeaconState<P>]
    [&self.field]
    [&mut self.field]
    [(&mut self.field, &self.validators)];

    [P: Preset]
    [IzarBeaconState<P>]
    [&self.field]
    [&mut self.field]
    [(&mut self.field, &self.validators)];
)]
impl<parameters> PostAltairBeaconState<P> for implementor {
    #[duplicate_item(
        field                          return_type;
        [previous_epoch_participation] [dyn SszListMut<ParticipationFlags>];
        [current_epoch_participation]  [dyn SszListMut<ParticipationFlags>];
        [current_sync_committee]       [Arc<Hc<SyncCommittee<P>>>];
        [inactivity_scores]            [dyn SszList<u64>];
        [next_sync_committee]          [Arc<Hc<SyncCommittee<P>>>];
    )]
    fn field(&self) -> &return_type {
        get_ref([field])
    }

    #[duplicate_item(
        field                          method                             return_type;
        [previous_epoch_participation] [previous_epoch_participation_mut] [dyn SszListMut<ParticipationFlags>];
        [current_epoch_participation]  [current_epoch_participation_mut]  [dyn SszListMut<ParticipationFlags>];
        [inactivity_scores]            [inactivity_scores_mut]            [dyn SszListMut<u64>];
        [current_sync_committee]       [current_sync_committee_mut]       [Arc<Hc<SyncCommittee<P>>>];
        [next_sync_committee]          [next_sync_committee_mut]          [Arc<Hc<SyncCommittee<P>>>]
    )]
    fn method(&mut self) -> &mut return_type {
        get_ref_mut([field], [method])
    }

    #[duplicate_item(
        field                          method;
        [previous_epoch_participation] [previous_epoch_participation_mut_with_validators];
        [current_epoch_participation]  [current_epoch_participation_mut_with_validators];
    )]
    fn method(
        &mut self,
    ) -> (
        &mut dyn SszListMut<ParticipationFlags>,
        &dyn SszValidatorList,
    ) {
        get_ref_mut_with_validators([field], [method])
    }
}

pub trait PostBellatrixBeaconState<P: Preset>: PostAltairBeaconState<P> {
    fn latest_execution_payload_header(&self) -> &dyn ExecutionPayload<P>;
    fn latest_execution_payload_header_mut(&mut self) -> &mut dyn ExecutionPayload<P>;
}

impl<P: Preset, S: PostBellatrixBeaconState<P>> PostBellatrixBeaconState<P> for Hc<S> {
    fn latest_execution_payload_header(&self) -> &dyn ExecutionPayload<P> {
        self.as_ref().latest_execution_payload_header()
    }

    fn latest_execution_payload_header_mut(&mut self) -> &mut dyn ExecutionPayload<P> {
        self.as_mut().latest_execution_payload_header_mut()
    }
}

impl<P: Preset> PostBellatrixBeaconState<P> for BellatrixBeaconState<P> {
    fn latest_execution_payload_header(&self) -> &dyn ExecutionPayload<P> {
        &self.latest_execution_payload_header
    }

    fn latest_execution_payload_header_mut(&mut self) -> &mut dyn ExecutionPayload<P> {
        &mut self.latest_execution_payload_header
    }
}

impl<P: Preset> PostBellatrixBeaconState<P> for CapellaBeaconState<P> {
    fn latest_execution_payload_header(&self) -> &dyn ExecutionPayload<P> {
        &self.latest_execution_payload_header
    }

    fn latest_execution_payload_header_mut(&mut self) -> &mut dyn ExecutionPayload<P> {
        &mut self.latest_execution_payload_header
    }
}

impl<P: Preset> PostBellatrixBeaconState<P> for DenebBeaconState<P> {
    fn latest_execution_payload_header(&self) -> &dyn ExecutionPayload<P> {
        &self.latest_execution_payload_header
    }

    fn latest_execution_payload_header_mut(&mut self) -> &mut dyn ExecutionPayload<P> {
        &mut self.latest_execution_payload_header
    }
}

impl<P: Preset> PostBellatrixBeaconState<P> for ElectraBeaconState<P> {
    fn latest_execution_payload_header(&self) -> &dyn ExecutionPayload<P> {
        &self.latest_execution_payload_header
    }

    fn latest_execution_payload_header_mut(&mut self) -> &mut dyn ExecutionPayload<P> {
        &mut self.latest_execution_payload_header
    }
}

impl<P: Preset> PostBellatrixBeaconState<P> for FuluBeaconState<P> {
    fn latest_execution_payload_header(&self) -> &dyn ExecutionPayload<P> {
        &self.latest_execution_payload_header
    }

    fn latest_execution_payload_header_mut(&mut self) -> &mut dyn ExecutionPayload<P> {
        &mut self.latest_execution_payload_header
    }
}

impl<P: Preset> PostBellatrixBeaconState<P> for GloasBeaconState<P> {
    fn latest_execution_payload_header(&self) -> &dyn ExecutionPayload<P> {
        &self.latest_execution_payload_bid
    }

    fn latest_execution_payload_header_mut(&mut self) -> &mut dyn ExecutionPayload<P> {
        &mut self.latest_execution_payload_bid
    }
}

impl<P: Preset> PostBellatrixBeaconState<P> for HezeBeaconState<P> {
    fn latest_execution_payload_header(&self) -> &dyn ExecutionPayload<P> {
        &self.latest_execution_payload_bid
    }

    fn latest_execution_payload_header_mut(&mut self) -> &mut dyn ExecutionPayload<P> {
        &mut self.latest_execution_payload_bid
    }
}

impl<P: Preset> PostBellatrixBeaconState<P> for IzarBeaconState<P> {
    fn latest_execution_payload_header(&self) -> &dyn ExecutionPayload<P> {
        &self.latest_execution_payload_bid
    }

    fn latest_execution_payload_header_mut(&mut self) -> &mut dyn ExecutionPayload<P> {
        &mut self.latest_execution_payload_bid
    }
}

pub trait PostCapellaBeaconState<P: Preset>: PostBellatrixBeaconState<P> {
    fn next_withdrawal_index(&self) -> WithdrawalIndex;
    fn next_withdrawal_index_mut(&mut self) -> &mut WithdrawalIndex;

    fn next_withdrawal_validator_index(&self) -> ValidatorIndex;
    fn next_withdrawal_validator_index_mut(&mut self) -> &mut ValidatorIndex;
}

impl<P: Preset, S: PostCapellaBeaconState<P>> PostCapellaBeaconState<P> for Hc<S> {
    fn next_withdrawal_index(&self) -> WithdrawalIndex {
        self.as_ref().next_withdrawal_index()
    }

    fn next_withdrawal_index_mut(&mut self) -> &mut WithdrawalIndex {
        self.as_mut().next_withdrawal_index_mut()
    }

    fn next_withdrawal_validator_index(&self) -> ValidatorIndex {
        self.as_ref().next_withdrawal_validator_index()
    }

    fn next_withdrawal_validator_index_mut(&mut self) -> &mut ValidatorIndex {
        self.as_mut().next_withdrawal_validator_index_mut()
    }
}

impl<P: Preset> PostCapellaBeaconState<P> for CapellaBeaconState<P> {
    fn next_withdrawal_index(&self) -> WithdrawalIndex {
        self.next_withdrawal_index
    }

    fn next_withdrawal_index_mut(&mut self) -> &mut WithdrawalIndex {
        &mut self.next_withdrawal_index
    }

    fn next_withdrawal_validator_index(&self) -> ValidatorIndex {
        self.next_withdrawal_validator_index
    }

    fn next_withdrawal_validator_index_mut(&mut self) -> &mut ValidatorIndex {
        &mut self.next_withdrawal_validator_index
    }
}

impl<P: Preset> PostCapellaBeaconState<P> for DenebBeaconState<P> {
    fn next_withdrawal_index(&self) -> WithdrawalIndex {
        self.next_withdrawal_index
    }

    fn next_withdrawal_index_mut(&mut self) -> &mut WithdrawalIndex {
        &mut self.next_withdrawal_index
    }

    fn next_withdrawal_validator_index(&self) -> ValidatorIndex {
        self.next_withdrawal_validator_index
    }

    fn next_withdrawal_validator_index_mut(&mut self) -> &mut ValidatorIndex {
        &mut self.next_withdrawal_validator_index
    }
}

impl<P: Preset> PostCapellaBeaconState<P> for ElectraBeaconState<P> {
    fn next_withdrawal_index(&self) -> WithdrawalIndex {
        self.next_withdrawal_index
    }

    fn next_withdrawal_index_mut(&mut self) -> &mut WithdrawalIndex {
        &mut self.next_withdrawal_index
    }

    fn next_withdrawal_validator_index(&self) -> ValidatorIndex {
        self.next_withdrawal_validator_index
    }

    fn next_withdrawal_validator_index_mut(&mut self) -> &mut ValidatorIndex {
        &mut self.next_withdrawal_validator_index
    }
}

impl<P: Preset> PostCapellaBeaconState<P> for FuluBeaconState<P> {
    fn next_withdrawal_index(&self) -> WithdrawalIndex {
        self.next_withdrawal_index
    }

    fn next_withdrawal_index_mut(&mut self) -> &mut WithdrawalIndex {
        &mut self.next_withdrawal_index
    }

    fn next_withdrawal_validator_index(&self) -> ValidatorIndex {
        self.next_withdrawal_validator_index
    }

    fn next_withdrawal_validator_index_mut(&mut self) -> &mut ValidatorIndex {
        &mut self.next_withdrawal_validator_index
    }
}

impl<P: Preset> PostCapellaBeaconState<P> for GloasBeaconState<P> {
    fn next_withdrawal_index(&self) -> WithdrawalIndex {
        self.next_withdrawal_index
    }

    fn next_withdrawal_index_mut(&mut self) -> &mut WithdrawalIndex {
        &mut self.next_withdrawal_index
    }

    fn next_withdrawal_validator_index(&self) -> ValidatorIndex {
        self.next_withdrawal_validator_index
    }

    fn next_withdrawal_validator_index_mut(&mut self) -> &mut ValidatorIndex {
        &mut self.next_withdrawal_validator_index
    }
}

impl<P: Preset> PostCapellaBeaconState<P> for HezeBeaconState<P> {
    fn next_withdrawal_index(&self) -> WithdrawalIndex {
        self.next_withdrawal_index
    }

    fn next_withdrawal_index_mut(&mut self) -> &mut WithdrawalIndex {
        &mut self.next_withdrawal_index
    }

    fn next_withdrawal_validator_index(&self) -> ValidatorIndex {
        self.next_withdrawal_validator_index
    }

    fn next_withdrawal_validator_index_mut(&mut self) -> &mut ValidatorIndex {
        &mut self.next_withdrawal_validator_index
    }
}

impl<P: Preset> PostCapellaBeaconState<P> for IzarBeaconState<P> {
    fn next_withdrawal_index(&self) -> WithdrawalIndex {
        self.next_withdrawal_index
    }

    fn next_withdrawal_index_mut(&mut self) -> &mut WithdrawalIndex {
        &mut self.next_withdrawal_index
    }

    fn next_withdrawal_validator_index(&self) -> ValidatorIndex {
        self.next_withdrawal_validator_index
    }

    fn next_withdrawal_validator_index_mut(&mut self) -> &mut ValidatorIndex {
        &mut self.next_withdrawal_validator_index
    }
}

pub trait PostElectraBeaconState<P: Preset>: PostCapellaBeaconState<P> {
    fn deposit_requests_start_index(&self) -> u64;
    fn deposit_balance_to_consume(&self) -> Gwei;
    fn exit_balance_to_consume(&self) -> Gwei;
    fn earliest_exit_epoch(&self) -> Epoch;
    fn consolidation_balance_to_consume(&self) -> Gwei;
    fn earliest_consolidation_epoch(&self) -> Epoch;
    fn pending_deposits(&self) -> &dyn SszListMut<PendingDeposit>;
    fn pending_partial_withdrawals(&self) -> &dyn SszListMut<PendingPartialWithdrawal>;
    fn pending_consolidations(&self) -> &dyn SszListMut<PendingConsolidation>;

    fn deposit_requests_start_index_mut(&mut self) -> &mut u64;
    fn deposit_balance_to_consume_mut(&mut self) -> &mut Gwei;
    fn exit_balance_to_consume_mut(&mut self) -> &mut Gwei;
    fn earliest_exit_epoch_mut(&mut self) -> &mut Epoch;
    fn consolidation_balance_to_consume_mut(&mut self) -> &mut Gwei;
    fn earliest_consolidation_epoch_mut(&mut self) -> &mut Epoch;
    fn pending_deposits_mut(&mut self) -> &mut dyn SszListMut<PendingDeposit>;
    fn pending_partial_withdrawals_mut(&mut self) -> &mut dyn SszListMut<PendingPartialWithdrawal>;
    fn pending_consolidations_mut(&mut self) -> &mut dyn SszListMut<PendingConsolidation>;
}

#[duplicate_item(
    parameters
    implementor
    get_copy(field)
    get_ref(field)
    get_ref_mut(field, method);

    [P: Preset, S: PostElectraBeaconState<P>]
    [Hc<S>]
    [self.as_ref().field()]
    [self.as_ref().field()]
    [self.as_mut().method()];

    [P: Preset]
    [ElectraBeaconState<P>]
    [self.field]
    [&self.field]
    [&mut self.field];

    [P: Preset]
    [FuluBeaconState<P>]
    [self.field]
    [&self.field]
    [&mut self.field];

    [P: Preset]
    [GloasBeaconState<P>]
    [self.field]
    [&self.field]
    [&mut self.field];

    [P: Preset]
    [HezeBeaconState<P>]
    [self.field]
    [&self.field]
    [&mut self.field];

    [P: Preset]
    [IzarBeaconState<P>]
    [self.field]
    [&self.field]
    [&mut self.field];
)]
impl<parameters> PostElectraBeaconState<P> for implementor {
    #[duplicate_item(
        field                              return_type;
        [deposit_requests_start_index]     [u64];
        [deposit_balance_to_consume]       [Gwei];
        [exit_balance_to_consume]          [Gwei];
        [earliest_exit_epoch]              [Epoch];
        [consolidation_balance_to_consume] [Gwei];
        [earliest_consolidation_epoch]     [Epoch];
    )]
    fn field(&self) -> return_type {
        get_copy([field])
    }

    #[duplicate_item(
        field                         return_type;
        [pending_deposits]            [dyn SszListMut<PendingDeposit>];
        [pending_partial_withdrawals] [dyn SszListMut<PendingPartialWithdrawal>];
        [pending_consolidations]      [dyn SszListMut<PendingConsolidation>];
    )]
    fn field(&self) -> &return_type {
        get_ref([field])
    }

    #[duplicate_item(
        field                              method                                 return_type;
        [deposit_requests_start_index]     [deposit_requests_start_index_mut]     [u64];
        [deposit_balance_to_consume]       [deposit_balance_to_consume_mut]       [Gwei];
        [exit_balance_to_consume]          [exit_balance_to_consume_mut]          [Gwei];
        [earliest_exit_epoch]              [earliest_exit_epoch_mut]              [Epoch];
        [consolidation_balance_to_consume] [consolidation_balance_to_consume_mut] [Gwei];
        [earliest_consolidation_epoch]     [earliest_consolidation_epoch_mut]     [Epoch];
        [pending_deposits]                 [pending_deposits_mut]                 [dyn SszListMut<PendingDeposit>];
        [pending_partial_withdrawals]      [pending_partial_withdrawals_mut]      [dyn SszListMut<PendingPartialWithdrawal>];
        [pending_consolidations]           [pending_consolidations_mut]           [dyn SszListMut<PendingConsolidation>];
    )]
    fn method(&mut self) -> &mut return_type {
        get_ref_mut([field], [method])
    }
}

pub trait PostFuluBeaconState<P: Preset>: PostElectraBeaconState<P> {
    fn proposer_lookahead(&self) -> &ProposerLookahead<P>;
    fn proposer_lookahead_mut(&mut self) -> &mut ProposerLookahead<P>;
}

impl<P: Preset, S: PostFuluBeaconState<P>> PostFuluBeaconState<P> for Hc<S> {
    fn proposer_lookahead(&self) -> &ProposerLookahead<P> {
        self.as_ref().proposer_lookahead()
    }

    fn proposer_lookahead_mut(&mut self) -> &mut ProposerLookahead<P> {
        self.as_mut().proposer_lookahead_mut()
    }
}

impl<P: Preset> PostFuluBeaconState<P> for FuluBeaconState<P> {
    fn proposer_lookahead(&self) -> &ProposerLookahead<P> {
        &self.proposer_lookahead
    }

    fn proposer_lookahead_mut(&mut self) -> &mut ProposerLookahead<P> {
        &mut self.proposer_lookahead
    }
}

impl<P: Preset> PostFuluBeaconState<P> for GloasBeaconState<P> {
    fn proposer_lookahead(&self) -> &ProposerLookahead<P> {
        &self.proposer_lookahead
    }

    fn proposer_lookahead_mut(&mut self) -> &mut ProposerLookahead<P> {
        &mut self.proposer_lookahead
    }
}

impl<P: Preset> PostFuluBeaconState<P> for HezeBeaconState<P> {
    fn proposer_lookahead(&self) -> &ProposerLookahead<P> {
        &self.proposer_lookahead
    }

    fn proposer_lookahead_mut(&mut self) -> &mut ProposerLookahead<P> {
        &mut self.proposer_lookahead
    }
}

impl<P: Preset> PostFuluBeaconState<P> for IzarBeaconState<P> {
    fn proposer_lookahead(&self) -> &ProposerLookahead<P> {
        &self.proposer_lookahead
    }

    fn proposer_lookahead_mut(&mut self) -> &mut ProposerLookahead<P> {
        &mut self.proposer_lookahead
    }
}

pub trait PostGloasBeaconState<P: Preset>: PostFuluBeaconState<P> {
    fn latest_execution_payload_bid(&self) -> &ExecutionPayloadBid<P>;
    fn execution_payload_availability(&self) -> BitVector<SlotsPerHistoricalRoot<P>>;
    fn builder_pending_payments(&self) -> &BuilderPendingPayments<P>;
    fn builder_pending_withdrawals(&self) -> &BuilderPendingWithdrawals;
    fn latest_block_hash(&self) -> ExecutionBlockHash;
    fn payload_expected_withdrawals(&self) -> &PayloadExpectedWithdrawals<P>;
    fn builders(&self) -> &Builders;
    fn next_withdrawal_builder_index(&self) -> BuilderIndex;
    fn ptc_window(&self) -> Option<&PtcWindow<P>>;
    fn ptc_window_izar(&self) -> Option<&PtcWindowIzar<P>>;
    fn attesting_sets(&self) -> Option<&AttestingSets<P>>;

    fn latest_execution_payload_bid_mut(&mut self) -> &mut ExecutionPayloadBid<P>;
    fn execution_payload_availability_mut(&mut self) -> &mut BitVector<SlotsPerHistoricalRoot<P>>;
    fn builder_pending_payments_mut(&mut self) -> &mut BuilderPendingPayments<P>;
    fn builder_pending_withdrawals_mut(&mut self) -> &mut BuilderPendingWithdrawals;
    fn latest_block_hash_mut(&mut self) -> &mut ExecutionBlockHash;
    fn payload_expected_withdrawals_mut(&mut self) -> &mut PayloadExpectedWithdrawals<P>;
    fn builders_mut(&mut self) -> &mut Builders;
    fn next_withdrawal_builder_index_mut(&mut self) -> &mut BuilderIndex;
    fn ptc_window_mut(&mut self) -> Option<&mut PtcWindow<P>>;
}

#[duplicate_item(
    parameters
    implementor
    get_copy(field)
    get_ref(field)
    get_ref_mut(field, method)
    ptc_ref
    ptc_ref_mut
    ptc_izar_ref
    attesting_sets_ref;

    [P: Preset, S: PostGloasBeaconState<P>]
    [Hc<S>]
    [self.as_ref().field()]
    [self.as_ref().field()]
    [self.as_mut().method()]
    [self.as_ref().ptc_window()]
    [self.as_mut().ptc_window_mut()]
    [self.as_ref().ptc_window_izar()]
    [self.as_ref().attesting_sets()];

    [P: Preset]
    [GloasBeaconState<P>]
    [self.field]
    [&self.field]
    [&mut self.field]
    [Some(&self.ptc_window)]
    [Some(&mut self.ptc_window)]
    [None]
    [None];

    [P: Preset]
    [HezeBeaconState<P>]
    [self.field]
    [&self.field]
    [&mut self.field]
    [Some(&self.ptc_window)]
    [Some(&mut self.ptc_window)]
    [None]
    [None];

    [P: Preset]
    [IzarBeaconState<P>]
    [self.field]
    [&self.field]
    [&mut self.field]
    [None]
    [None]
    [Some(&self.ptc_window)]
    [Some(&self.attesting_sets)];
)]
impl<parameters> PostGloasBeaconState<P> for implementor {
    #[duplicate_item(
        field                              return_type;
        [execution_payload_availability]   [BitVector<SlotsPerHistoricalRoot<P>>];
        [latest_block_hash]                [ExecutionBlockHash];
        [next_withdrawal_builder_index]    [BuilderIndex];
    )]
    fn field(&self) -> return_type {
        get_copy([field])
    }

    #[duplicate_item(
        field                               return_type;
        [latest_execution_payload_bid]      [ExecutionPayloadBid<P>];
        [builder_pending_payments]          [BuilderPendingPayments<P>];
        [builder_pending_withdrawals]       [BuilderPendingWithdrawals];
        [payload_expected_withdrawals]      [PayloadExpectedWithdrawals<P>];
        [builders]                          [Builders];
    )]
    fn field(&self) -> &return_type {
        get_ref([field])
    }

    #[duplicate_item(
        field                              method                                 return_type;
        [latest_execution_payload_bid]     [latest_execution_payload_bid_mut]     [ExecutionPayloadBid<P>];
        [execution_payload_availability]   [execution_payload_availability_mut]   [BitVector<SlotsPerHistoricalRoot<P>>];
        [builder_pending_payments]         [builder_pending_payments_mut]         [BuilderPendingPayments<P>];
        [builder_pending_withdrawals]      [builder_pending_withdrawals_mut]      [BuilderPendingWithdrawals];
        [latest_block_hash]                [latest_block_hash_mut]                [ExecutionBlockHash];
        [payload_expected_withdrawals]     [payload_expected_withdrawals_mut]     [PayloadExpectedWithdrawals<P>];
        [builders]                         [builders_mut]                         [Builders];
        [next_withdrawal_builder_index]    [next_withdrawal_builder_index_mut]    [BuilderIndex];
    )]
    fn method(&mut self) -> &mut return_type {
        get_ref_mut([field], [method])
    }

    fn ptc_window(&self) -> Option<&PtcWindow<P>> {
        ptc_ref
    }

    fn ptc_window_mut(&mut self) -> Option<&mut PtcWindow<P>> {
        ptc_ref_mut
    }

    fn ptc_window_izar(&self) -> Option<&PtcWindowIzar<P>> {
        ptc_izar_ref
    }

    fn attesting_sets(&self) -> Option<&AttestingSets<P>> {
        attesting_sets_ref
    }
}

pub trait PostHezeBeaconState<P: Preset>: PostGloasBeaconState<P> {
    fn validator_pq_registrations(&self) -> &ValidatorPqRegistrations;
    fn builder_pq_registrations(&self) -> &BuilderPqRegistrations;

    fn validator_pq_registrations_mut(&mut self) -> &mut ValidatorPqRegistrations;
    fn builder_pq_registrations_mut(&mut self) -> &mut BuilderPqRegistrations;
}

impl<P: Preset, S: PostHezeBeaconState<P>> PostHezeBeaconState<P> for Hc<S> {
    fn validator_pq_registrations(&self) -> &ValidatorPqRegistrations {
        self.as_ref().validator_pq_registrations()
    }

    fn builder_pq_registrations(&self) -> &BuilderPqRegistrations {
        self.as_ref().builder_pq_registrations()
    }

    fn validator_pq_registrations_mut(&mut self) -> &mut ValidatorPqRegistrations {
        self.as_mut().validator_pq_registrations_mut()
    }

    fn builder_pq_registrations_mut(&mut self) -> &mut BuilderPqRegistrations {
        self.as_mut().builder_pq_registrations_mut()
    }
}

impl<P: Preset> PostHezeBeaconState<P> for HezeBeaconState<P> {
    fn validator_pq_registrations(&self) -> &ValidatorPqRegistrations {
        &self.validator_pq_registrations
    }

    fn builder_pq_registrations(&self) -> &BuilderPqRegistrations {
        &self.builder_pq_registrations
    }

    fn validator_pq_registrations_mut(&mut self) -> &mut ValidatorPqRegistrations {
        &mut self.validator_pq_registrations
    }

    fn builder_pq_registrations_mut(&mut self) -> &mut BuilderPqRegistrations {
        &mut self.builder_pq_registrations
    }
}

pub trait SignedBeaconBlock<P: Preset>: Debug + Send + Sync {
    type Message: BeaconBlock<P> + ?Sized;

    fn message(&self) -> &Self::Message;
    fn signature(&self) -> SignatureBytes;
}

impl<P: Preset, B: SignedBeaconBlock<P>> SignedBeaconBlock<P> for Arc<B> {
    type Message = B::Message;

    fn message(&self) -> &Self::Message {
        self.as_ref().message()
    }

    fn signature(&self) -> SignatureBytes {
        self.as_ref().signature()
    }
}

impl<P: Preset> SignedBeaconBlock<P> for CombinedSignedBeaconBlock<P> {
    type Message = dyn BeaconBlock<P>;

    fn message(&self) -> &Self::Message {
        match self {
            Self::Phase0(block) => &block.message,
            Self::Altair(block) => &block.message,
            Self::Bellatrix(block) => &block.message,
            Self::Capella(block) => &block.message,
            Self::Deneb(block) => &block.message,
            Self::Electra(block) => &block.message,
            Self::Fulu(block) => &block.message,
            Self::Gloas(block) => &block.message,
            Self::Heze(block) => &block.message,
            Self::Izar(block) => &block.message,
        }
    }

    // PQ blocks carry XMSS signatures, which never verify as BLS signatures.
    // See `CombinedSignedBeaconBlock::xmss_signature`.
    fn signature(&self) -> SignatureBytes {
        match self {
            Self::Phase0(block) => block.signature,
            Self::Altair(block) => block.signature,
            Self::Bellatrix(block) => block.signature,
            Self::Capella(block) => block.signature,
            Self::Deneb(block) => block.signature,
            Self::Electra(block) => block.signature,
            Self::Fulu(block) => block.signature,
            Self::Gloas(block) => block.signature,
            Self::Heze(block) => block.signature,
            Self::Izar(_) => SignatureBytes::zero(),
        }
    }
}

impl<P: Preset> SignedBeaconBlock<P> for CombinedSignedBlindedBeaconBlock<P> {
    type Message = dyn BeaconBlock<P>;

    fn message(&self) -> &Self::Message {
        match self {
            Self::Bellatrix(block) => &block.message,
            Self::Capella(block) => &block.message,
            Self::Deneb(block) => &block.message,
            Self::Electra(block) => &block.message,
            Self::Fulu(block) => &block.message,
        }
    }

    fn signature(&self) -> SignatureBytes {
        match self {
            Self::Bellatrix(block) => block.signature,
            Self::Capella(block) => block.signature,
            Self::Deneb(block) => block.signature,
            Self::Electra(block) => block.signature,
            Self::Fulu(block) => block.signature,
        }
    }
}

pub trait SignedExecutionPayloadEnvelope<P: Preset>: Debug + Send + Sync {
    fn message(&self) -> &dyn ExecutionPayloadEnvelope<P>;
    fn signature(&self) -> SignatureRef<'_>;

    // `None` when the payload body has been stripped.
    fn into_full(self: Arc<Self>) -> Option<Arc<CombinedSignedExecutionPayloadEnvelope<P>>>;
}

impl<P: Preset> SignedExecutionPayloadEnvelope<P> for CombinedSignedExecutionPayloadEnvelope<P> {
    fn message(&self) -> &dyn ExecutionPayloadEnvelope<P> {
        self.message()
    }

    fn signature(&self) -> SignatureRef<'_> {
        self.signature()
    }

    fn into_full(self: Arc<Self>) -> Option<Arc<Self>> {
        Some(self)
    }
}

impl<P: Preset> SignedExecutionPayloadEnvelope<P>
    for CombinedSignedBlindedExecutionPayloadEnvelope<P>
{
    fn message(&self) -> &dyn ExecutionPayloadEnvelope<P> {
        self.message()
    }

    fn signature(&self) -> SignatureRef<'_> {
        self.signature()
    }

    fn into_full(self: Arc<Self>) -> Option<Arc<CombinedSignedExecutionPayloadEnvelope<P>>> {
        None
    }
}

pub trait ExecutionPayloadEnvelope<P: Preset>: SszHash<PackingFactor = U1> {
    fn slot(&self) -> Slot;
    fn block_root(&self) -> H256;
    fn builder_index(&self) -> BuilderIndex;
    fn parent_root(&self) -> H256;
    fn execution_requests(&self) -> EnvelopeExecutionRequests<'_, P>;
    fn parent_hash(&self) -> ExecutionBlockHash;
    fn block_hash(&self) -> ExecutionBlockHash;
    fn prev_randao(&self) -> H256;
    fn gas_limit(&self) -> Gas;
    fn timestamp(&self) -> UnixSeconds;
    fn withdrawals_root(&self) -> H256;

    // `None` when the payload body has been stripped.
    fn execution_payload(&self) -> Option<&GloasExecutionPayload<P>>;
}

#[duplicate_item(
    implementor
    payload
    execution_requests_body
    withdrawals_root_body
    execution_payload_body;

    [GloasExecutionPayloadEnvelope<P>]
    [payload]
    [EnvelopeExecutionRequests::Gloas(&self.execution_requests)]
    [self.payload.withdrawals.hash_tree_root()]
    [Some(&self.payload)];

    [GloasBlindedExecutionPayloadEnvelope<P>]
    [payload_header]
    [EnvelopeExecutionRequests::Gloas(&self.execution_requests)]
    [self.payload_header.withdrawals_root]
    [None];

    [HezeExecutionPayloadEnvelope<P>]
    [payload]
    [EnvelopeExecutionRequests::Heze(&self.execution_requests)]
    [self.payload.withdrawals.hash_tree_root()]
    [Some(&self.payload)];

    [HezeBlindedExecutionPayloadEnvelope<P>]
    [payload_header]
    [EnvelopeExecutionRequests::Heze(&self.execution_requests)]
    [self.payload_header.withdrawals_root]
    [None];

    [IzarExecutionPayloadEnvelope<P>]
    [payload]
    [EnvelopeExecutionRequests::Izar(&self.execution_requests)]
    [self.payload.withdrawals.hash_tree_root()]
    [Some(&self.payload)];

    [IzarBlindedExecutionPayloadEnvelope<P>]
    [payload_header]
    [EnvelopeExecutionRequests::Izar(&self.execution_requests)]
    [self.payload_header.withdrawals_root]
    [None];
)]
impl<P: Preset> ExecutionPayloadEnvelope<P> for implementor {
    fn execution_requests(&self) -> EnvelopeExecutionRequests<'_, P> {
        execution_requests_body
    }

    fn withdrawals_root(&self) -> H256 {
        withdrawals_root_body
    }

    fn execution_payload(&self) -> Option<&GloasExecutionPayload<P>> {
        execution_payload_body
    }

    #[duplicate_item(
        method          field                      return_type;
        [slot]          [payload.slot_number]      [Slot];
        [block_root]    [beacon_block_root]        [H256];
        [builder_index] [builder_index]            [BuilderIndex];
        [parent_root]   [parent_beacon_block_root] [H256];
        [parent_hash]   [payload.parent_hash]      [ExecutionBlockHash];
        [block_hash]    [payload.block_hash]       [ExecutionBlockHash];
        [prev_randao]   [payload.prev_randao]      [H256];
        [gas_limit]     [payload.gas_limit]        [Gas];
        [timestamp]     [payload.timestamp]        [UnixSeconds];
    )]
    fn method(&self) -> return_type {
        self.field
    }
}

pub trait BeaconBlock<P: Preset>: SszHash<PackingFactor = U1> {
    fn slot(&self) -> Slot;
    fn proposer_index(&self) -> ValidatorIndex;
    fn parent_root(&self) -> H256;
    fn state_root(&self) -> H256;
    fn body(&self) -> &dyn BeaconBlockBody<P>;

    fn payload_bid(&self) -> Option<&ExecutionPayloadBid<P>> {
        Some(self.body().with_payload_bid()?.execution_payload_bid())
    }

    fn to_header(&self) -> BeaconBlockHeader {
        BeaconBlockHeader {
            slot: self.slot(),
            proposer_index: self.proposer_index(),
            parent_root: self.parent_root(),
            state_root: self.state_root(),
            body_root: self.body().hash_tree_root(),
        }
    }
}

#[duplicate_item(
    implementor                      get_copy(field) get_ref(field);

    [Hc<Phase0BeaconBlock<P>>]       [self.field]    [&self.field];
    [Hc<AltairBeaconBlock<P>>]       [self.field]    [&self.field];
    [Hc<BellatrixBeaconBlock<P>>]    [self.field]    [&self.field];
    [Hc<CapellaBeaconBlock<P>>]      [self.field]    [&self.field];
    [Hc<DenebBeaconBlock<P>>]        [self.field]    [&self.field];
    [Hc<ElectraBeaconBlock<P>>]      [self.field]    [&self.field];
    [Hc<FuluBeaconBlock<P>>]         [self.field]    [&self.field];
    [Hc<GloasBeaconBlock<P>>]        [self.field]    [&self.field];
    [Hc<HezeBeaconBlock<P>>]         [self.field]    [&self.field];
    [Hc<IzarBeaconBlock<P>>]           [self.field]    [&self.field];

    [BellatrixBlindedBeaconBlock<P>] [self.field]    [&self.field];
    [CapellaBlindedBeaconBlock<P>]   [self.field]    [&self.field];
    [DenebBlindedBeaconBlock<P>]     [self.field]    [&self.field];
    [ElectraBlindedBeaconBlock<P>]   [self.field]    [&self.field];
    [FuluBlindedBeaconBlock<P>]      [self.field]    [&self.field];

    [CombinedBeaconBlock<P>]
    [
        match self {
            Self::Phase0(block) => block.field,
            Self::Altair(block) => block.field,
            Self::Bellatrix(block) => block.field,
            Self::Capella(block) => block.field,
            Self::Deneb(block) => block.field,
            Self::Electra(block) => block.field,
            Self::Fulu(block) => block.field,
            Self::Gloas(block) => block.field,
            Self::Heze(block) => block.field,
            Self::Izar(block) => block.field,
        }
    ]
    [
        match self {
            Self::Phase0(block) => &block.field,
            Self::Altair(block) => &block.field,
            Self::Bellatrix(block) => &block.field,
            Self::Capella(block) => &block.field,
            Self::Deneb(block) => &block.field,
            Self::Electra(block) => &block.field,
            Self::Fulu(block) => &block.field,
            Self::Gloas(block) => &block.field,
            Self::Heze(block) => &block.field,
            Self::Izar(block) => &block.field,
        }
    ];

    [CombinedBlindedBeaconBlock<P>]
    [
        match self {
            Self::Bellatrix(block) => block.field,
            Self::Capella(block) => block.field,
            Self::Deneb(block) => block.field,
            Self::Electra(block) => block.field,
            Self::Fulu(block) => block.field,
        }
    ]
    [
        match self {
            Self::Bellatrix(block) => &block.field,
            Self::Capella(block) => &block.field,
            Self::Deneb(block) => &block.field,
            Self::Electra(block) => &block.field,
            Self::Fulu(block) => &block.field,
        }
    ];
)]
impl<P: Preset> BeaconBlock<P> for implementor {
    fn slot(&self) -> Slot {
        get_copy([slot])
    }

    fn proposer_index(&self) -> ValidatorIndex {
        get_copy([proposer_index])
    }

    fn parent_root(&self) -> H256 {
        get_copy([parent_root])
    }

    fn state_root(&self) -> H256 {
        get_copy([state_root])
    }

    fn body(&self) -> &dyn BeaconBlockBody<P> {
        get_ref([body])
    }
}

pub trait BeaconBlockBody<P: Preset>: SszHash<PackingFactor = U1> {
    fn randao_reveal(&self) -> SignatureBytes;
    fn eth1_data(&self) -> Eth1Data;
    fn graffiti(&self) -> H256;
    fn proposer_slashings(&self) -> &dyn SszList<ProposerSlashing>;
    fn deposits(&self) -> &dyn SszList<Deposit>;
    fn voluntary_exits(&self) -> &dyn SszList<SignedVoluntaryExit>;

    fn attester_slashings_len(&self) -> usize;
    fn attester_slashings_root(&self) -> H256;
    fn attestations_len(&self) -> usize;
    fn attestations_root(&self) -> H256;

    fn pre_electra(&self) -> Option<&dyn PreElectraBeaconBlockBody<P>>;

    fn with_sync_aggregate(&self) -> Option<&dyn BlockBodyWithSyncAggregate<P>>;
    fn with_execution_payload(&self) -> Option<&dyn BlockBodyWithExecutionPayload<P>>;
    fn with_bls_to_execution_changes(&self) -> Option<&dyn BlockBodyWithBlsToExecutionChanges<P>>;
    fn with_blob_kzg_commitments(&self) -> Option<&dyn BlockBodyWithBlobKzgCommitments<P>>;
    fn with_electra_attestations(&self) -> Option<&dyn BlockBodyWithElectraAttestations<P>>;
    fn with_gloas_attestations(&self) -> Option<&dyn BlockBodyWithGloasAttestations<P>>;
    fn with_execution_requests(&self) -> Option<&dyn BlockBodyWithExecutionRequests<P>>;
    fn with_payload_bid(&self) -> Option<&dyn BlockBodyWithPayloadBid<P>>;
    fn with_payload_attestations(&self) -> Option<&dyn BlockBodyWithPayloadAttestations<P>>;

    fn combined_attester_slashings(
        &self,
    ) -> Box<dyn Iterator<Item = CombinedAttesterSlashing<P>> + '_>;

    fn combined_attestations(&self) -> Box<dyn Iterator<Item = CombinedAtteststation<P>> + '_>;
}

#[duplicate_item(
    implementor                          pre_electra_body body_with_sync_aggregate body_with_execution_payload body_with_bls_to_execution_changes body_with_blob_kzg_commitments body_with_electra_attestations body_with_gloas_attestations body_with_execution_requests body_with_payload_bid body_with_payload_attestations eth1_data_body     deposits_body;

    [Phase0BeaconBlockBody<P>]           [Some(self)]     [None]           [None]           [None]           [None]           [None]           [None]           [None]           [None]           [None] [self.eth1_data] [&self.deposits];
    [AltairBeaconBlockBody<P>]           [Some(self)]     [Some(self)]     [None]           [None]           [None]           [None]           [None]           [None]           [None]           [None] [self.eth1_data] [&self.deposits];
    [BellatrixBeaconBlockBody<P>]        [Some(self)]     [Some(self)]     [Some(self)]     [None]           [None]           [None]           [None]           [None]           [None]           [None] [self.eth1_data] [&self.deposits];
    [CapellaBeaconBlockBody<P>]          [Some(self)]     [Some(self)]     [Some(self)]     [Some(self)]     [None]           [None]           [None]           [None]           [None]           [None] [self.eth1_data] [&self.deposits];
    [DenebBeaconBlockBody<P>]            [Some(self)]     [Some(self)]     [Some(self)]     [Some(self)]     [Some(self)]     [None]           [None]           [None]           [None]           [None] [self.eth1_data] [&self.deposits];
    [ElectraBeaconBlockBody<P>]          [None]           [Some(self)]     [Some(self)]     [Some(self)]     [Some(self)]     [Some(self)]     [None]           [Some(self)]     [None]           [None] [self.eth1_data] [&self.deposits];
    [FuluBeaconBlockBody<P>]             [None]           [Some(self)]     [Some(self)]     [Some(self)]     [Some(self)]     [Some(self)]     [None]           [Some(self)]     [None]           [None] [self.eth1_data] [&self.deposits];
    [GloasBeaconBlockBody<P>]            [None]           [Some(self)]     [None]           [Some(self)]     [Some(self)]     [None]           [Some(self)]     [None]           [Some(self)]     [Some(self)] [self.eth1_data] [&self.deposits];
    [HezeBeaconBlockBody<P>]             [None]           [Some(self)]     [None]           [Some(self)]     [Some(self)]     [None]           [Some(self)]     [None]           [Some(self)]     [Some(self)] [Eth1Data::default()] [&*EMPTY_DEPOSITS];

    // `BellatrixBlindedBeaconBlockBody` does not implement `BlockBodyWithExecutionPayload`
    // because it does not have an `execution_payload` field.
    [BellatrixBlindedBeaconBlockBody<P>] [Some(self)]     [Some(self)]     [None]           [None]           [None]           [None]           [None]           [None]           [None]           [None] [self.eth1_data] [&self.deposits];
    [CapellaBlindedBeaconBlockBody<P>]   [Some(self)]     [Some(self)]     [Some(self)]     [Some(self)]     [None]           [None]           [None]           [None]           [None]           [None] [self.eth1_data] [&self.deposits];
    [DenebBlindedBeaconBlockBody<P>]     [Some(self)]     [Some(self)]     [Some(self)]     [Some(self)]     [Some(self)]     [None]           [None]           [None]           [None]           [None] [self.eth1_data] [&self.deposits];
    [ElectraBlindedBeaconBlockBody<P>]   [None]           [Some(self)]     [Some(self)]     [Some(self)]     [Some(self)]     [Some(self)]     [None]           [Some(self)]     [None]           [None] [self.eth1_data] [&self.deposits];
    [FuluBlindedBeaconBlockBody<P>]      [None]           [Some(self)]     [Some(self)]     [Some(self)]     [Some(self)]     [Some(self)]     [None]           [Some(self)]     [None]           [None] [self.eth1_data] [&self.deposits];
)]
impl<P: Preset> BeaconBlockBody<P> for implementor {
    fn randao_reveal(&self) -> SignatureBytes {
        self.randao_reveal
    }

    fn eth1_data(&self) -> Eth1Data {
        eth1_data_body
    }

    fn graffiti(&self) -> H256 {
        self.graffiti
    }

    fn proposer_slashings(&self) -> &dyn SszList<ProposerSlashing> {
        &self.proposer_slashings
    }

    fn deposits(&self) -> &dyn SszList<Deposit> {
        deposits_body
    }

    fn voluntary_exits(&self) -> &dyn SszList<SignedVoluntaryExit> {
        &self.voluntary_exits
    }

    fn attester_slashings_len(&self) -> usize {
        self.attester_slashings.len()
    }

    fn attester_slashings_root(&self) -> H256 {
        self.attester_slashings.hash_tree_root()
    }

    fn attestations_len(&self) -> usize {
        self.attestations.len()
    }

    fn attestations_root(&self) -> H256 {
        self.attestations.hash_tree_root()
    }

    fn pre_electra(&self) -> Option<&dyn PreElectraBeaconBlockBody<P>> {
        pre_electra_body
    }

    fn with_sync_aggregate(&self) -> Option<&dyn BlockBodyWithSyncAggregate<P>> {
        body_with_sync_aggregate
    }

    fn with_execution_payload(&self) -> Option<&dyn BlockBodyWithExecutionPayload<P>> {
        body_with_execution_payload
    }

    fn with_bls_to_execution_changes(&self) -> Option<&dyn BlockBodyWithBlsToExecutionChanges<P>> {
        body_with_bls_to_execution_changes
    }

    fn with_blob_kzg_commitments(&self) -> Option<&dyn BlockBodyWithBlobKzgCommitments<P>> {
        body_with_blob_kzg_commitments
    }

    fn with_electra_attestations(&self) -> Option<&dyn BlockBodyWithElectraAttestations<P>> {
        body_with_electra_attestations
    }

    fn with_gloas_attestations(&self) -> Option<&dyn BlockBodyWithGloasAttestations<P>> {
        body_with_gloas_attestations
    }

    fn with_execution_requests(&self) -> Option<&dyn BlockBodyWithExecutionRequests<P>> {
        body_with_execution_requests
    }

    fn with_payload_bid(&self) -> Option<&dyn BlockBodyWithPayloadBid<P>> {
        body_with_payload_bid
    }

    fn with_payload_attestations(&self) -> Option<&dyn BlockBodyWithPayloadAttestations<P>> {
        body_with_payload_attestations
    }

    fn combined_attester_slashings(
        &self,
    ) -> Box<dyn Iterator<Item = CombinedAttesterSlashing<P>> + '_> {
        Box::new(self.attester_slashings.iter().cloned().map(Into::into))
    }

    // TODO(feature/electra): avoid clone
    fn combined_attestations(&self) -> Box<dyn Iterator<Item = CombinedAtteststation<P>> + '_> {
        Box::new(self.attestations.iter().cloned().map(Into::into))
    }
}

static EMPTY_DEPOSITS: LazyLock<GloasDeposits> = LazyLock::new(GloasDeposits::default);

// PQ replaces BLS-typed fields. Shared callers see values that are empty or never verify.
// PQ code reads the PQ fields directly.
impl<P: Preset> BeaconBlockBody<P> for IzarBeaconBlockBody<P> {
    fn randao_reveal(&self) -> SignatureBytes {
        SignatureBytes::zero()
    }

    fn eth1_data(&self) -> Eth1Data {
        Eth1Data::default()
    }

    fn graffiti(&self) -> H256 {
        self.graffiti
    }

    fn proposer_slashings(&self) -> &dyn SszList<ProposerSlashing> {
        &*EMPTY_PROPOSER_SLASHINGS
    }

    fn deposits(&self) -> &dyn SszList<Deposit> {
        &*EMPTY_DEPOSITS
    }

    fn voluntary_exits(&self) -> &dyn SszList<SignedVoluntaryExit> {
        &*EMPTY_VOLUNTARY_EXITS
    }

    fn attester_slashings_len(&self) -> usize {
        self.attester_slashings.len()
    }

    fn attester_slashings_root(&self) -> H256 {
        self.attester_slashings.hash_tree_root()
    }

    fn attestations_len(&self) -> usize {
        self.attestations.len()
    }

    fn attestations_root(&self) -> H256 {
        self.attestations.hash_tree_root()
    }

    fn pre_electra(&self) -> Option<&dyn PreElectraBeaconBlockBody<P>> {
        None
    }

    fn with_sync_aggregate(&self) -> Option<&dyn BlockBodyWithSyncAggregate<P>> {
        None
    }

    fn with_execution_payload(&self) -> Option<&dyn BlockBodyWithExecutionPayload<P>> {
        None
    }

    fn with_bls_to_execution_changes(&self) -> Option<&dyn BlockBodyWithBlsToExecutionChanges<P>> {
        None
    }

    fn with_blob_kzg_commitments(&self) -> Option<&dyn BlockBodyWithBlobKzgCommitments<P>> {
        Some(self)
    }

    fn with_electra_attestations(&self) -> Option<&dyn BlockBodyWithElectraAttestations<P>> {
        None
    }

    fn with_gloas_attestations(&self) -> Option<&dyn BlockBodyWithGloasAttestations<P>> {
        None
    }

    fn with_execution_requests(&self) -> Option<&dyn BlockBodyWithExecutionRequests<P>> {
        None
    }

    fn with_payload_bid(&self) -> Option<&dyn BlockBodyWithPayloadBid<P>> {
        Some(self)
    }

    fn with_payload_attestations(&self) -> Option<&dyn BlockBodyWithPayloadAttestations<P>> {
        None
    }

    fn combined_attester_slashings(
        &self,
    ) -> Box<dyn Iterator<Item = CombinedAttesterSlashing<P>> + '_> {
        Box::new(self.attester_slashings.iter().cloned().map(Into::into))
    }

    fn combined_attestations(&self) -> Box<dyn Iterator<Item = CombinedAtteststation<P>> + '_> {
        Box::new(self.attestations.iter().cloned().map(Into::into))
    }
}

static EMPTY_PROPOSER_SLASHINGS: LazyLock<ProgressiveList<ProposerSlashing>> =
    LazyLock::new(ProgressiveList::default);

static EMPTY_VOLUNTARY_EXITS: LazyLock<ProgressiveList<SignedVoluntaryExit>> =
    LazyLock::new(ProgressiveList::default);

pub trait PreElectraBeaconBlockBody<P: Preset>: BeaconBlockBody<P> {
    fn attestations(&self) -> &ContiguousList<Phase0Attestation<P>, P::MaxAttestations>;
    fn attester_slashings(
        &self,
    ) -> &ContiguousList<Phase0AttesterSlashing<P>, P::MaxAttesterSlashings>;
}

impl<P: Preset> PreElectraBeaconBlockBody<P> for Phase0BeaconBlockBody<P> {
    fn attestations(&self) -> &ContiguousList<Phase0Attestation<P>, P::MaxAttestations> {
        &self.attestations
    }

    fn attester_slashings(
        &self,
    ) -> &ContiguousList<Phase0AttesterSlashing<P>, P::MaxAttesterSlashings> {
        &self.attester_slashings
    }
}

impl<P: Preset> PreElectraBeaconBlockBody<P> for AltairBeaconBlockBody<P> {
    fn attestations(&self) -> &ContiguousList<Phase0Attestation<P>, P::MaxAttestations> {
        &self.attestations
    }

    fn attester_slashings(
        &self,
    ) -> &ContiguousList<Phase0AttesterSlashing<P>, P::MaxAttesterSlashings> {
        &self.attester_slashings
    }
}

impl<P: Preset> PreElectraBeaconBlockBody<P> for BellatrixBeaconBlockBody<P> {
    fn attestations(&self) -> &ContiguousList<Phase0Attestation<P>, P::MaxAttestations> {
        &self.attestations
    }

    fn attester_slashings(
        &self,
    ) -> &ContiguousList<Phase0AttesterSlashing<P>, P::MaxAttesterSlashings> {
        &self.attester_slashings
    }
}

impl<P: Preset> PreElectraBeaconBlockBody<P> for CapellaBeaconBlockBody<P> {
    fn attestations(&self) -> &ContiguousList<Phase0Attestation<P>, P::MaxAttestations> {
        &self.attestations
    }

    fn attester_slashings(
        &self,
    ) -> &ContiguousList<Phase0AttesterSlashing<P>, P::MaxAttesterSlashings> {
        &self.attester_slashings
    }
}

impl<P: Preset> PreElectraBeaconBlockBody<P> for DenebBeaconBlockBody<P> {
    fn attestations(&self) -> &ContiguousList<Phase0Attestation<P>, P::MaxAttestations> {
        &self.attestations
    }

    fn attester_slashings(
        &self,
    ) -> &ContiguousList<Phase0AttesterSlashing<P>, P::MaxAttesterSlashings> {
        &self.attester_slashings
    }
}

impl<P: Preset> PreElectraBeaconBlockBody<P> for BellatrixBlindedBeaconBlockBody<P> {
    fn attestations(&self) -> &ContiguousList<Phase0Attestation<P>, P::MaxAttestations> {
        &self.attestations
    }

    fn attester_slashings(
        &self,
    ) -> &ContiguousList<Phase0AttesterSlashing<P>, P::MaxAttesterSlashings> {
        &self.attester_slashings
    }
}

impl<P: Preset> PreElectraBeaconBlockBody<P> for CapellaBlindedBeaconBlockBody<P> {
    fn attestations(&self) -> &ContiguousList<Phase0Attestation<P>, P::MaxAttestations> {
        &self.attestations
    }

    fn attester_slashings(
        &self,
    ) -> &ContiguousList<Phase0AttesterSlashing<P>, P::MaxAttesterSlashings> {
        &self.attester_slashings
    }
}

impl<P: Preset> PreElectraBeaconBlockBody<P> for DenebBlindedBeaconBlockBody<P> {
    fn attestations(&self) -> &ContiguousList<Phase0Attestation<P>, P::MaxAttestations> {
        &self.attestations
    }

    fn attester_slashings(
        &self,
    ) -> &ContiguousList<Phase0AttesterSlashing<P>, P::MaxAttesterSlashings> {
        &self.attester_slashings
    }
}

// Previously `PostAltairBeaconBlockBody`
pub trait BlockBodyWithSyncAggregate<P: Preset>: BeaconBlockBody<P> {
    fn sync_aggregate(&self) -> SyncAggregate<P>;
}

impl<P: Preset> BlockBodyWithSyncAggregate<P> for AltairBeaconBlockBody<P> {
    fn sync_aggregate(&self) -> SyncAggregate<P> {
        self.sync_aggregate
    }
}

impl<P: Preset> BlockBodyWithSyncAggregate<P> for BellatrixBeaconBlockBody<P> {
    fn sync_aggregate(&self) -> SyncAggregate<P> {
        self.sync_aggregate
    }
}

impl<P: Preset> BlockBodyWithSyncAggregate<P> for CapellaBeaconBlockBody<P> {
    fn sync_aggregate(&self) -> SyncAggregate<P> {
        self.sync_aggregate
    }
}

impl<P: Preset> BlockBodyWithSyncAggregate<P> for DenebBeaconBlockBody<P> {
    fn sync_aggregate(&self) -> SyncAggregate<P> {
        self.sync_aggregate
    }
}

impl<P: Preset> BlockBodyWithSyncAggregate<P> for ElectraBeaconBlockBody<P> {
    fn sync_aggregate(&self) -> SyncAggregate<P> {
        self.sync_aggregate
    }
}

impl<P: Preset> BlockBodyWithSyncAggregate<P> for FuluBeaconBlockBody<P> {
    fn sync_aggregate(&self) -> SyncAggregate<P> {
        self.sync_aggregate
    }
}

impl<P: Preset> BlockBodyWithSyncAggregate<P> for GloasBeaconBlockBody<P> {
    fn sync_aggregate(&self) -> SyncAggregate<P> {
        self.sync_aggregate
    }
}

impl<P: Preset> BlockBodyWithSyncAggregate<P> for HezeBeaconBlockBody<P> {
    fn sync_aggregate(&self) -> SyncAggregate<P> {
        self.sync_aggregate
    }
}

impl<P: Preset> BlockBodyWithSyncAggregate<P> for BellatrixBlindedBeaconBlockBody<P> {
    fn sync_aggregate(&self) -> SyncAggregate<P> {
        self.sync_aggregate
    }
}

impl<P: Preset> BlockBodyWithSyncAggregate<P> for CapellaBlindedBeaconBlockBody<P> {
    fn sync_aggregate(&self) -> SyncAggregate<P> {
        self.sync_aggregate
    }
}

impl<P: Preset> BlockBodyWithSyncAggregate<P> for DenebBlindedBeaconBlockBody<P> {
    fn sync_aggregate(&self) -> SyncAggregate<P> {
        self.sync_aggregate
    }
}

impl<P: Preset> BlockBodyWithSyncAggregate<P> for ElectraBlindedBeaconBlockBody<P> {
    fn sync_aggregate(&self) -> SyncAggregate<P> {
        self.sync_aggregate
    }
}

impl<P: Preset> BlockBodyWithSyncAggregate<P> for FuluBlindedBeaconBlockBody<P> {
    fn sync_aggregate(&self) -> SyncAggregate<P> {
        self.sync_aggregate
    }
}

// Previously `PostBellatrixBeaconBlockBody`
pub trait BlockBodyWithExecutionPayload<P: Preset>: BeaconBlockBody<P> {
    fn execution_payload(&self) -> &dyn ExecutionPayload<P>;
}

impl<P: Preset> BlockBodyWithExecutionPayload<P> for BellatrixBeaconBlockBody<P> {
    fn execution_payload(&self) -> &dyn ExecutionPayload<P> {
        &self.execution_payload
    }
}

impl<P: Preset> BlockBodyWithExecutionPayload<P> for CapellaBeaconBlockBody<P> {
    fn execution_payload(&self) -> &dyn ExecutionPayload<P> {
        &self.execution_payload
    }
}

impl<P: Preset> BlockBodyWithExecutionPayload<P> for CapellaBlindedBeaconBlockBody<P> {
    fn execution_payload(&self) -> &dyn ExecutionPayload<P> {
        &self.execution_payload_header
    }
}

impl<P: Preset> BlockBodyWithExecutionPayload<P> for DenebBeaconBlockBody<P> {
    fn execution_payload(&self) -> &dyn ExecutionPayload<P> {
        &self.execution_payload
    }
}

impl<P: Preset> BlockBodyWithExecutionPayload<P> for DenebBlindedBeaconBlockBody<P> {
    fn execution_payload(&self) -> &dyn ExecutionPayload<P> {
        &self.execution_payload_header
    }
}

impl<P: Preset> BlockBodyWithExecutionPayload<P> for ElectraBeaconBlockBody<P> {
    fn execution_payload(&self) -> &dyn ExecutionPayload<P> {
        &self.execution_payload
    }
}

impl<P: Preset> BlockBodyWithExecutionPayload<P> for ElectraBlindedBeaconBlockBody<P> {
    fn execution_payload(&self) -> &dyn ExecutionPayload<P> {
        &self.execution_payload_header
    }
}

impl<P: Preset> BlockBodyWithExecutionPayload<P> for FuluBeaconBlockBody<P> {
    fn execution_payload(&self) -> &dyn ExecutionPayload<P> {
        &self.execution_payload
    }
}

impl<P: Preset> BlockBodyWithExecutionPayload<P> for FuluBlindedBeaconBlockBody<P> {
    fn execution_payload(&self) -> &dyn ExecutionPayload<P> {
        &self.execution_payload_header
    }
}

// Previously `PostCapellaBeaconBlockBody`
pub trait BlockBodyWithBlsToExecutionChanges<P: Preset>: BeaconBlockBody<P> {
    fn bls_to_execution_changes(&self) -> &dyn SszList<SignedBlsToExecutionChange>;
}

impl<P: Preset> BlockBodyWithBlsToExecutionChanges<P> for CapellaBeaconBlockBody<P> {
    fn bls_to_execution_changes(&self) -> &dyn SszList<SignedBlsToExecutionChange> {
        &self.bls_to_execution_changes
    }
}

impl<P: Preset> BlockBodyWithBlsToExecutionChanges<P> for CapellaBlindedBeaconBlockBody<P> {
    fn bls_to_execution_changes(&self) -> &dyn SszList<SignedBlsToExecutionChange> {
        &self.bls_to_execution_changes
    }
}

impl<P: Preset> BlockBodyWithBlsToExecutionChanges<P> for DenebBeaconBlockBody<P> {
    fn bls_to_execution_changes(&self) -> &dyn SszList<SignedBlsToExecutionChange> {
        &self.bls_to_execution_changes
    }
}

impl<P: Preset> BlockBodyWithBlsToExecutionChanges<P> for DenebBlindedBeaconBlockBody<P> {
    fn bls_to_execution_changes(&self) -> &dyn SszList<SignedBlsToExecutionChange> {
        &self.bls_to_execution_changes
    }
}

impl<P: Preset> BlockBodyWithBlsToExecutionChanges<P> for ElectraBeaconBlockBody<P> {
    fn bls_to_execution_changes(&self) -> &dyn SszList<SignedBlsToExecutionChange> {
        &self.bls_to_execution_changes
    }
}

impl<P: Preset> BlockBodyWithBlsToExecutionChanges<P> for ElectraBlindedBeaconBlockBody<P> {
    fn bls_to_execution_changes(&self) -> &dyn SszList<SignedBlsToExecutionChange> {
        &self.bls_to_execution_changes
    }
}

impl<P: Preset> BlockBodyWithBlsToExecutionChanges<P> for FuluBeaconBlockBody<P> {
    fn bls_to_execution_changes(&self) -> &dyn SszList<SignedBlsToExecutionChange> {
        &self.bls_to_execution_changes
    }
}

impl<P: Preset> BlockBodyWithBlsToExecutionChanges<P> for FuluBlindedBeaconBlockBody<P> {
    fn bls_to_execution_changes(&self) -> &dyn SszList<SignedBlsToExecutionChange> {
        &self.bls_to_execution_changes
    }
}

impl<P: Preset> BlockBodyWithBlsToExecutionChanges<P> for GloasBeaconBlockBody<P> {
    fn bls_to_execution_changes(&self) -> &dyn SszList<SignedBlsToExecutionChange> {
        &self.bls_to_execution_changes
    }
}

impl<P: Preset> BlockBodyWithBlsToExecutionChanges<P> for HezeBeaconBlockBody<P> {
    fn bls_to_execution_changes(&self) -> &dyn SszList<SignedBlsToExecutionChange> {
        &self.bls_to_execution_changes
    }
}

// Previously `PostDenebBeaconBlockBody`
pub trait BlockBodyWithBlobKzgCommitments<P: Preset>: BeaconBlockBody<P> {
    // TODO(feature/deneb): method for state is_post_deneb
    fn blob_kzg_commitments(&self) -> &dyn SszList<KzgCommitment>;
}

impl<P: Preset> BlockBodyWithBlobKzgCommitments<P> for DenebBeaconBlockBody<P> {
    fn blob_kzg_commitments(&self) -> &dyn SszList<KzgCommitment> {
        &self.blob_kzg_commitments
    }
}

impl<P: Preset> BlockBodyWithBlobKzgCommitments<P> for DenebBlindedBeaconBlockBody<P> {
    fn blob_kzg_commitments(&self) -> &dyn SszList<KzgCommitment> {
        &self.blob_kzg_commitments
    }
}

impl<P: Preset> BlockBodyWithBlobKzgCommitments<P> for ElectraBeaconBlockBody<P> {
    fn blob_kzg_commitments(&self) -> &dyn SszList<KzgCommitment> {
        &self.blob_kzg_commitments
    }
}

impl<P: Preset> BlockBodyWithBlobKzgCommitments<P> for ElectraBlindedBeaconBlockBody<P> {
    fn blob_kzg_commitments(&self) -> &dyn SszList<KzgCommitment> {
        &self.blob_kzg_commitments
    }
}

impl<P: Preset> BlockBodyWithBlobKzgCommitments<P> for FuluBeaconBlockBody<P> {
    fn blob_kzg_commitments(&self) -> &dyn SszList<KzgCommitment> {
        &self.blob_kzg_commitments
    }
}

impl<P: Preset> BlockBodyWithBlobKzgCommitments<P> for FuluBlindedBeaconBlockBody<P> {
    fn blob_kzg_commitments(&self) -> &dyn SszList<KzgCommitment> {
        &self.blob_kzg_commitments
    }
}

#[duplicate_item(
    implementor;
    [GloasBeaconBlockBody<P>];
    [HezeBeaconBlockBody<P>];
    [IzarBeaconBlockBody<P>];
)]
impl<P: Preset> BlockBodyWithBlobKzgCommitments<P> for implementor {
    fn blob_kzg_commitments(&self) -> &dyn SszList<KzgCommitment> {
        &self.execution_payload_bid().blob_kzg_commitments
    }
}

// Previously in `PostElectraBeaconBlockBody`
pub trait BlockBodyWithElectraAttestations<P: Preset>: BeaconBlockBody<P> {
    fn attestations(&self) -> &ContiguousList<ElectraAttestation<P>, P::MaxAttestationsElectra>;
}

#[duplicate_item(
    implementor;
    [ElectraBeaconBlockBody<P>];
    [ElectraBlindedBeaconBlockBody<P>];
    [FuluBeaconBlockBody<P>];
    [FuluBlindedBeaconBlockBody<P>];
)]
impl<P: Preset> BlockBodyWithElectraAttestations<P> for implementor {
    fn attestations(&self) -> &ContiguousList<ElectraAttestation<P>, P::MaxAttestationsElectra> {
        &self.attestations
    }
}

pub trait BlockBodyWithGloasAttestations<P: Preset>: BeaconBlockBody<P> {
    fn attestations(&self) -> &GloasAttestations<P>;
}

impl<P: Preset> BlockBodyWithGloasAttestations<P> for GloasBeaconBlockBody<P> {
    fn attestations(&self) -> &GloasAttestations<P> {
        &self.attestations
    }
}

impl<P: Preset> BlockBodyWithGloasAttestations<P> for HezeBeaconBlockBody<P> {
    fn attestations(&self) -> &GloasAttestations<P> {
        &self.attestations
    }
}

pub trait BlockBodyWithElectraAttesterSlashings<P: Preset>: BeaconBlockBody<P> {
    fn attester_slashings(
        &self,
    ) -> &ContiguousList<ElectraAttesterSlashing<P>, P::MaxAttesterSlashingsElectra>;
}

#[duplicate_item(
    implementor;
    [ElectraBeaconBlockBody<P>];
    [ElectraBlindedBeaconBlockBody<P>];
    [FuluBeaconBlockBody<P>];
    [FuluBlindedBeaconBlockBody<P>];
)]
impl<P: Preset> BlockBodyWithElectraAttesterSlashings<P> for implementor {
    fn attester_slashings(
        &self,
    ) -> &ContiguousList<ElectraAttesterSlashing<P>, P::MaxAttesterSlashingsElectra> {
        &self.attester_slashings
    }
}

pub trait BlockBodyWithGloasAttesterSlashings<P: Preset>: BeaconBlockBody<P> {
    fn attester_slashings(&self) -> &GloasAttesterSlashings<P>;
}

impl<P: Preset> BlockBodyWithGloasAttesterSlashings<P> for GloasBeaconBlockBody<P> {
    fn attester_slashings(&self) -> &GloasAttesterSlashings<P> {
        &self.attester_slashings
    }
}

impl<P: Preset> BlockBodyWithGloasAttesterSlashings<P> for HezeBeaconBlockBody<P> {
    fn attester_slashings(&self) -> &GloasAttesterSlashings<P> {
        &self.attester_slashings
    }
}

// Previously in `PostElectraBeaconBlockBody`
pub trait BlockBodyWithExecutionRequests<P: Preset>: BeaconBlockBody<P> {
    fn execution_requests(&self) -> &ExecutionRequests<P>;
}

impl<P: Preset> BlockBodyWithExecutionRequests<P> for ElectraBeaconBlockBody<P> {
    fn execution_requests(&self) -> &ExecutionRequests<P> {
        &self.execution_requests
    }
}

impl<P: Preset> BlockBodyWithExecutionRequests<P> for ElectraBlindedBeaconBlockBody<P> {
    fn execution_requests(&self) -> &ExecutionRequests<P> {
        &self.execution_requests
    }
}

impl<P: Preset> BlockBodyWithExecutionRequests<P> for FuluBeaconBlockBody<P> {
    fn execution_requests(&self) -> &ExecutionRequests<P> {
        &self.execution_requests
    }
}

impl<P: Preset> BlockBodyWithExecutionRequests<P> for FuluBlindedBeaconBlockBody<P> {
    fn execution_requests(&self) -> &ExecutionRequests<P> {
        &self.execution_requests
    }
}

pub trait BlockBodyWithPayloadBid<P: Preset>: BeaconBlockBody<P> {
    fn execution_payload_bid(&self) -> &ExecutionPayloadBid<P>;
}

#[duplicate_item(
    implementor;
    [GloasBeaconBlockBody<P>];
    [HezeBeaconBlockBody<P>];
    [IzarBeaconBlockBody<P>];
)]
impl<P: Preset> BlockBodyWithPayloadBid<P> for implementor {
    fn execution_payload_bid(&self) -> &ExecutionPayloadBid<P> {
        &self.signed_execution_payload_bid.message
    }
}

pub trait BlockBodyWithPayloadAttestations<P: Preset>: BeaconBlockBody<P> {
    fn payload_attestations(&self) -> &PayloadAttestations<P>;
}

impl<P: Preset> BlockBodyWithPayloadAttestations<P> for GloasBeaconBlockBody<P> {
    fn payload_attestations(&self) -> &PayloadAttestations<P> {
        &self.payload_attestations
    }
}

impl<P: Preset> BlockBodyWithPayloadAttestations<P> for HezeBeaconBlockBody<P> {
    fn payload_attestations(&self) -> &PayloadAttestations<P> {
        &self.payload_attestations
    }
}

pub trait ExecutionPayload<P: Preset>: SszHash<PackingFactor = U1> {
    fn block_hash(&self) -> ExecutionBlockHash;
    fn block_number(&self) -> Option<ExecutionBlockNumber>;
    fn parent_hash(&self) -> ExecutionBlockHash;
    fn gas_limit(&self) -> Gas;

    fn is_default_payload(&self) -> bool;
    fn to_header(&self) -> CombinedExecutionPayloadHeader<P>;
}

impl<P: Preset> ExecutionPayload<P> for BellatrixExecutionPayload<P> {
    fn block_hash(&self) -> ExecutionBlockHash {
        self.block_hash
    }

    fn block_number(&self) -> Option<ExecutionBlockNumber> {
        Some(self.block_number)
    }

    fn parent_hash(&self) -> ExecutionBlockHash {
        self.parent_hash
    }

    fn gas_limit(&self) -> Gas {
        self.gas_limit
    }

    fn is_default_payload(&self) -> bool {
        self.is_default()
    }

    fn to_header(&self) -> CombinedExecutionPayloadHeader<P> {
        BellatrixExecutionPayloadHeader::from(self).into()
    }
}

impl<P: Preset> ExecutionPayload<P> for BellatrixExecutionPayloadHeader<P> {
    fn block_hash(&self) -> ExecutionBlockHash {
        self.block_hash
    }

    fn block_number(&self) -> Option<ExecutionBlockNumber> {
        Some(self.block_number)
    }

    fn parent_hash(&self) -> ExecutionBlockHash {
        self.parent_hash
    }

    fn gas_limit(&self) -> Gas {
        self.gas_limit
    }

    fn is_default_payload(&self) -> bool {
        self.is_default()
    }

    fn to_header(&self) -> CombinedExecutionPayloadHeader<P> {
        self.clone().into()
    }
}

impl<P: Preset> ExecutionPayload<P> for CapellaExecutionPayload<P> {
    fn block_hash(&self) -> ExecutionBlockHash {
        self.block_hash
    }

    fn block_number(&self) -> Option<ExecutionBlockNumber> {
        Some(self.block_number)
    }

    fn parent_hash(&self) -> ExecutionBlockHash {
        self.parent_hash
    }

    fn gas_limit(&self) -> Gas {
        self.gas_limit
    }

    fn is_default_payload(&self) -> bool {
        self.is_default()
    }

    fn to_header(&self) -> CombinedExecutionPayloadHeader<P> {
        CapellaExecutionPayloadHeader::from(self).into()
    }
}

impl<P: Preset> ExecutionPayload<P> for CapellaExecutionPayloadHeader<P> {
    fn block_hash(&self) -> ExecutionBlockHash {
        self.block_hash
    }

    fn block_number(&self) -> Option<ExecutionBlockNumber> {
        Some(self.block_number)
    }

    fn parent_hash(&self) -> ExecutionBlockHash {
        self.parent_hash
    }

    fn gas_limit(&self) -> Gas {
        self.gas_limit
    }

    fn is_default_payload(&self) -> bool {
        self.is_default()
    }

    fn to_header(&self) -> CombinedExecutionPayloadHeader<P> {
        self.clone().into()
    }
}

impl<P: Preset> ExecutionPayload<P> for DenebExecutionPayload<P> {
    fn block_hash(&self) -> ExecutionBlockHash {
        self.block_hash
    }

    fn block_number(&self) -> Option<ExecutionBlockNumber> {
        Some(self.block_number)
    }

    fn parent_hash(&self) -> ExecutionBlockHash {
        self.parent_hash
    }

    fn gas_limit(&self) -> Gas {
        self.gas_limit
    }

    fn is_default_payload(&self) -> bool {
        self.is_default()
    }

    fn to_header(&self) -> CombinedExecutionPayloadHeader<P> {
        DenebExecutionPayloadHeader::from(self).into()
    }
}

impl<P: Preset> ExecutionPayload<P> for DenebExecutionPayloadHeader<P> {
    fn block_hash(&self) -> ExecutionBlockHash {
        self.block_hash
    }

    fn block_number(&self) -> Option<ExecutionBlockNumber> {
        Some(self.block_number)
    }

    fn parent_hash(&self) -> ExecutionBlockHash {
        self.parent_hash
    }

    fn gas_limit(&self) -> Gas {
        self.gas_limit
    }

    fn is_default_payload(&self) -> bool {
        self.is_default()
    }

    fn to_header(&self) -> CombinedExecutionPayloadHeader<P> {
        self.clone().into()
    }
}

impl<P: Preset> ExecutionPayload<P> for ExecutionPayloadBid<P> {
    fn block_hash(&self) -> ExecutionBlockHash {
        self.block_hash
    }

    fn block_number(&self) -> Option<ExecutionBlockNumber> {
        None
    }

    fn parent_hash(&self) -> ExecutionBlockHash {
        self.parent_block_hash
    }

    fn gas_limit(&self) -> Gas {
        self.gas_limit
    }

    fn is_default_payload(&self) -> bool {
        self.is_default()
    }

    fn to_header(&self) -> CombinedExecutionPayloadHeader<P> {
        self.clone().into()
    }
}

pub trait PostCapellaExecutionPayload<P: Preset>: ExecutionPayload<P> {
    fn withdrawals(&self) -> &ContiguousList<Withdrawal, P::MaxWithdrawalsPerPayload>;
}

impl<P: Preset> PostCapellaExecutionPayload<P> for CapellaExecutionPayload<P> {
    fn withdrawals(&self) -> &ContiguousList<Withdrawal, P::MaxWithdrawalsPerPayload> {
        &self.withdrawals
    }
}

impl<P: Preset> PostCapellaExecutionPayload<P> for DenebExecutionPayload<P> {
    fn withdrawals(&self) -> &ContiguousList<Withdrawal, P::MaxWithdrawalsPerPayload> {
        &self.withdrawals
    }
}

pub trait PostCapellaExecutionPayloadHeader<P: Preset>: ExecutionPayload<P> {
    fn withdrawals_root(&self) -> H256;
}

impl<P: Preset> PostCapellaExecutionPayloadHeader<P> for CapellaExecutionPayloadHeader<P> {
    fn withdrawals_root(&self) -> H256 {
        self.withdrawals_root
    }
}

impl<P: Preset> PostCapellaExecutionPayloadHeader<P> for DenebExecutionPayloadHeader<P> {
    fn withdrawals_root(&self) -> H256 {
        self.withdrawals_root
    }
}

pub trait Attestation<P: Preset> {
    fn data(&self) -> AttestationData;
    fn signature(&self) -> AggregateSignatureBytes;
    fn aggregation_bits(&self) -> &dyn SszBitList;
}

impl<P: Preset> Attestation<P> for Phase0Attestation<P> {
    fn data(&self) -> AttestationData {
        self.data
    }

    fn signature(&self) -> AggregateSignatureBytes {
        self.signature
    }

    fn aggregation_bits(&self) -> &dyn SszBitList {
        &self.aggregation_bits
    }
}

impl<P: Preset> Attestation<P> for ElectraAttestation<P> {
    fn data(&self) -> AttestationData {
        self.data
    }

    fn signature(&self) -> AggregateSignatureBytes {
        self.signature
    }

    fn aggregation_bits(&self) -> &dyn SszBitList {
        &self.aggregation_bits
    }
}

impl<P: Preset> Attestation<P> for GloasAttestation<P> {
    fn data(&self) -> AttestationData {
        self.data
    }

    fn signature(&self) -> AggregateSignatureBytes {
        self.signature
    }

    fn aggregation_bits(&self) -> &dyn SszBitList {
        &self.aggregation_bits
    }
}

pub trait PostElectraAttestation<P: Preset>: Attestation<P> {
    fn committee_bits(&self) -> BitVector<P::MaxCommitteesPerSlot>;
}

impl<P: Preset> PostElectraAttestation<P> for ElectraAttestation<P> {
    fn committee_bits(&self) -> BitVector<P::MaxCommitteesPerSlot> {
        self.committee_bits
    }
}

impl<P: Preset> PostElectraAttestation<P> for GloasAttestation<P> {
    fn committee_bits(&self) -> BitVector<P::MaxCommitteesPerSlot> {
        self.committee_bits
    }
}

pub trait AttesterSlashing<P: Preset> {
    fn attestation_1(&self) -> &impl IndexedAttestation<P>;
    fn attestation_2(&self) -> &impl IndexedAttestation<P>;
}

impl<P: Preset> AttesterSlashing<P> for Phase0AttesterSlashing<P> {
    fn attestation_1(&self) -> &impl IndexedAttestation<P> {
        &self.attestation_1
    }

    fn attestation_2(&self) -> &impl IndexedAttestation<P> {
        &self.attestation_2
    }
}

impl<P: Preset> AttesterSlashing<P> for ElectraAttesterSlashing<P> {
    fn attestation_1(&self) -> &impl IndexedAttestation<P> {
        &self.attestation_1
    }

    fn attestation_2(&self) -> &impl IndexedAttestation<P> {
        &self.attestation_2
    }
}

pub trait IndexedAttestation<P: Preset> {
    fn attesting_indices(&self) -> impl Iterator<Item = ValidatorIndex> + Send;
    fn data(&self) -> AttestationData;
    fn signature(&self) -> AggregateSignatureBytes;
}

impl<P: Preset> IndexedAttestation<P> for Phase0IndexedAttestation<P> {
    fn attesting_indices(&self) -> impl Iterator<Item = ValidatorIndex> + Send {
        self.attesting_indices.as_ref().iter().copied()
    }

    fn data(&self) -> AttestationData {
        self.data
    }

    fn signature(&self) -> AggregateSignatureBytes {
        self.signature
    }
}

impl<P: Preset> IndexedAttestation<P> for ElectraIndexedAttestation<P> {
    fn attesting_indices(&self) -> impl Iterator<Item = ValidatorIndex> + Send {
        self.attesting_indices.as_ref().iter().copied()
    }

    fn data(&self) -> AttestationData {
        self.data
    }

    fn signature(&self) -> AggregateSignatureBytes {
        self.signature
    }
}

impl<P: Preset> IndexedAttestation<P> for GloasIndexedAttestation<P> {
    fn attesting_indices(&self) -> impl Iterator<Item = ValidatorIndex> + Send {
        self.attesting_indices.as_ref().iter().copied()
    }

    fn data(&self) -> AttestationData {
        self.data
    }

    fn signature(&self) -> AggregateSignatureBytes {
        self.signature
    }
}

impl<P: Preset> AttesterSlashing<P> for GloasAttesterSlashing<P> {
    fn attestation_1(&self) -> &impl IndexedAttestation<P> {
        &self.attestation_1
    }

    fn attestation_2(&self) -> &impl IndexedAttestation<P> {
        &self.attestation_2
    }
}

pub trait SszValidatorList: SszHash<PackingFactor = U1> {
    fn get(&self, index: u64) -> Result<Validator, IndexError>;

    fn pubkey(&self, index: u64) -> Result<&PublicKeyBytes, IndexError>;

    fn effective_balance(&self, index: u64) -> Result<u64, IndexError>;

    fn effective_balance_mut(&mut self, index: u64) -> Result<&mut u64, IndexError>;

    fn partial_validator(&self, index: u64) -> Result<&PartialValidator, IndexError>;

    fn partial_validator_mut(&mut self, index: u64) -> Result<&mut PartialValidator, IndexError>;

    fn pubkeys(&self) -> &PubkeyList;

    /// Restores the public keys that were removed by [`Self::clear_pubkeys`].
    fn restore_pubkeys(&mut self, pubkeys: &PubkeyList) -> Result<(), anyhow::Error>;

    /// Fills in the public keys in `range` from `pubkeys`, leaving the keys outside it as they
    /// are.
    fn restore_pubkeys_in(
        &mut self,
        pubkeys: &PubkeyList,
        range: Range<usize>,
    ) -> Result<(), anyhow::Error>;

    fn clear_pubkeys(&mut self, count: usize);

    fn partial_validators(&self) -> VectorIter<'_, PartialValidator>;

    fn effective_balances(&self) -> VectorIter<'_, Gwei>;

    fn columns(&self) -> (&PubkeyList, &EffectiveBalanceList, &PartialValidatorList);

    fn update_effective_balances(
        &mut self,
        updater: &mut dyn FnMut(&PartialValidator, Gwei) -> Result<Gwei, anyhow::Error>,
    ) -> Result<(), anyhow::Error>;

    fn push(&mut self, validator: Validator) -> Result<(), PushError>;

    fn len_usize(&self) -> usize;

    fn len_u64(&self) -> u64;

    fn iter<'a>(&'a self) -> Box<dyn ExactSizeIterator<Item = Validator> + 'a>;

    fn clone_boxed(&self) -> Box<dyn SszValidatorList>;

    /// Whether the public keys are the XMSS ones that the Izar upgrade puts in place of BLS ones.
    fn has_xmss_pubkeys(&self) -> bool {
        false
    }
}
