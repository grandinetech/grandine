use std::sync::Arc;

use anyhow::Result;
use bls::{PublicKey, SecretKey, Signature, SignatureBytes, traits::SecretKey as _};
use derive_more::From;
use ssz::{Ssz, SszHash};
use types::{
    altair::{
        consts::{
            DOMAIN_CONTRIBUTION_AND_PROOF, DOMAIN_SYNC_COMMITTEE,
            DOMAIN_SYNC_COMMITTEE_SELECTION_PROOF,
        },
        containers::{
            BeaconBlock as AltairBeaconBlock, ContributionAndProof, SyncAggregatorSelectionData,
        },
    },
    bellatrix::containers::BeaconBlock as BellatrixBeaconBlock,
    capella::{
        consts::DOMAIN_BLS_TO_EXECUTION_CHANGE,
        containers::{BeaconBlock as CapellaBeaconBlock, BlsToExecutionChange},
    },
    combined::{
        AggregateAndProof as CombinedAggregateAndProof, BeaconBlock as CombinedBeaconBlock,
        BlindedBeaconBlock, ExecutionPayloadEnvelope as CombinedExecutionPayloadEnvelope,
    },
    config::Config,
    deneb::containers::BeaconBlock as DenebBeaconBlock,
    electra::containers::{
        AggregateAndProof as ElectraAggregateAndProof, BeaconBlock as ElectraBeaconBlock,
    },
    fulu::containers::BeaconBlock as FuluBeaconBlock,
    gloas::{
        consts::{
            DOMAIN_BEACON_BUILDER, DOMAIN_BUILDER_DEPOSIT, DOMAIN_PROPOSER_PREFERENCES,
            DOMAIN_PTC_ATTESTER,
        },
        containers::{
            AggregateAndProof as GloasAggregateAndProof, BeaconBlock as GloasBeaconBlock,
            BuilderDepositMessage, ExecutionPayloadBid, ExecutionPayloadEnvelope,
            PayloadAttestationData, ProposerPreferences,
        },
    },
    heze::containers::{
        BeaconBlock as HezeBeaconBlock, ExecutionPayloadEnvelope as HezeExecutionPayloadEnvelope,
    },
    nonstandard::ForkInfo,
    phase0::{
        consts::{
            DOMAIN_AGGREGATE_AND_PROOF, DOMAIN_BEACON_ATTESTER, DOMAIN_BEACON_PROPOSER,
            DOMAIN_DEPOSIT, DOMAIN_RANDAO, DOMAIN_SELECTION_PROOF, DOMAIN_VOLUNTARY_EXIT,
        },
        containers::{
            AggregateAndProof as Phase0AggregateAndProof, AttestationData,
            BeaconBlock as Phase0BeaconBlock, BeaconBlockHeader, DepositMessage, VoluntaryExit,
        },
        primitives::{DomainType, Epoch, H256, Slot},
    },
    preset::Preset,
    traits::{self, BeaconBlock, BeaconState},
};
use xmss::{XmssPublicKey, XmssSignature};

use crate::{
    accessors,
    error::SignatureKind,
    izar, misc,
    verifier::{SingleVerifier, Verifier as _},
};

// This wrapper is needed to differentiate between `Epoch` and `Slot`.
// They are aliased to the same type and thus cannot have different trait implementations.
#[derive(From, Ssz)]
#[ssz(
    derive_read = false,
    derive_size = false,
    derive_write = false,
    transparent
)]
pub struct RandaoEpoch(Epoch);

pub trait SignForAllForks: SszHash {
    const DOMAIN_TYPE: DomainType;
    const SIGNATURE_KIND: SignatureKind;

    fn signing_root(&self, config: &Config) -> H256 {
        let domain = misc::compute_domain(config, Self::DOMAIN_TYPE, None, None);
        misc::compute_signing_root(self, domain)
    }

    fn sign(&self, config: &Config, secret_key: &SecretKey) -> Signature {
        secret_key.sign(self.signing_root(config))
    }

    fn verify(
        &self,
        config: &Config,
        signature_bytes: SignatureBytes,
        public_key: Arc<PublicKey>,
    ) -> Result<()> {
        SingleVerifier.verify_singular(
            self.signing_root(config),
            signature_bytes,
            public_key,
            Self::SIGNATURE_KIND,
        )
    }
}

pub trait SignForAllForksWithGenesis<P: Preset>: SszHash {
    const DOMAIN_TYPE: DomainType;
    const SIGNATURE_KIND: SignatureKind;

    fn signing_root(&self, config: &Config, beacon_state: &(impl BeaconState<P> + ?Sized)) -> H256 {
        let genesis_validators_root = Some(beacon_state.genesis_validators_root());
        let domain = misc::compute_domain(config, Self::DOMAIN_TYPE, None, genesis_validators_root);
        misc::compute_signing_root(self, domain)
    }

    fn sign(
        &self,
        config: &Config,
        beacon_state: &impl BeaconState<P>,
        secret_key: &SecretKey,
    ) -> Signature {
        secret_key.sign(self.signing_root(config, beacon_state))
    }

    fn verify(
        &self,
        config: &Config,
        beacon_state: &(impl BeaconState<P> + ?Sized),
        signature_bytes: SignatureBytes,
        public_key: Arc<PublicKey>,
    ) -> Result<()> {
        SingleVerifier.verify_singular(
            self.signing_root(config, beacon_state),
            signature_bytes,
            public_key,
            Self::SIGNATURE_KIND,
        )
    }
}

pub trait SignForSingleFork<P: Preset>: SszHash {
    const DOMAIN_TYPE: DomainType;
    const SIGNATURE_KIND: SignatureKind;

    fn epoch(&self) -> Epoch;

    fn signing_root(&self, config: &Config, beacon_state: &(impl BeaconState<P> + ?Sized)) -> H256 {
        self.signing_root_from_fork_info(config, ForkInfo::from_state(beacon_state))
    }

    /// [`Self::signing_root`] for a fork that is already known.
    fn signing_root_from_fork_info(&self, config: &Config, fork_info: ForkInfo) -> H256 {
        let domain = accessors::get_domain_from_fork_info(
            config,
            fork_info,
            Self::DOMAIN_TYPE,
            self.epoch(),
        );

        misc::compute_signing_root(self, domain)
    }

    fn sign(
        &self,
        config: &Config,
        beacon_state: &impl BeaconState<P>,
        secret_key: &SecretKey,
    ) -> Signature {
        secret_key.sign(self.signing_root(config, beacon_state))
    }

    fn verify(
        &self,
        config: &Config,
        beacon_state: &(impl BeaconState<P> + ?Sized),
        signature_bytes: SignatureBytes,
        public_key: Arc<PublicKey>,
    ) -> Result<()> {
        SingleVerifier.verify_singular(
            self.signing_root(config, beacon_state),
            signature_bytes,
            public_key,
            Self::SIGNATURE_KIND,
        )
    }

    fn verify_xmss(
        &self,
        config: &Config,
        beacon_state: &(impl BeaconState<P> + ?Sized),
        signature: &XmssSignature,
        public_key: &XmssPublicKey,
    ) -> Result<()> {
        izar::verify_signature(
            public_key,
            &izar::signing_root_message(self.signing_root(config, beacon_state)),
            signature,
            Self::SIGNATURE_KIND,
        )
    }
}

pub trait SignForSingleForkAtSlot<P: Preset>: SszHash {
    const DOMAIN_TYPE: DomainType;
    const SIGNATURE_KIND: SignatureKind;

    fn signing_root(
        &self,
        config: &Config,
        beacon_state: &(impl BeaconState<P> + ?Sized),
        slot: Slot,
    ) -> H256 {
        self.signing_root_from_fork_info(config, ForkInfo::from_state(beacon_state), slot)
    }

    /// [`Self::signing_root`] for a fork that is already known.
    fn signing_root_from_fork_info(
        &self,
        config: &Config,
        fork_info: ForkInfo,
        slot: Slot,
    ) -> H256 {
        let epoch = misc::compute_epoch_at_slot::<P>(slot);
        let domain =
            accessors::get_domain_from_fork_info(config, fork_info, Self::DOMAIN_TYPE, epoch);

        misc::compute_signing_root(self, domain)
    }

    fn sign(
        &self,
        config: &Config,
        beacon_state: &impl BeaconState<P>,
        slot: Slot,
        secret_key: &SecretKey,
    ) -> Signature {
        secret_key.sign(self.signing_root(config, beacon_state, slot))
    }

    fn verify(
        &self,
        config: &Config,
        beacon_state: &(impl BeaconState<P> + ?Sized),
        slot: Slot,
        signature_bytes: SignatureBytes,
        public_key: Arc<PublicKey>,
    ) -> Result<()> {
        SingleVerifier.verify_singular(
            self.signing_root(config, beacon_state, slot),
            signature_bytes,
            public_key,
            Self::SIGNATURE_KIND,
        )
    }
}

/// <https://github.com/ethereum/consensus-specs/blob/99934ee16c7e990c8c39bc66e1aa58845057faa0/specs/phase0/validator.md#submit-deposit>
impl SignForAllForks for DepositMessage {
    const DOMAIN_TYPE: DomainType = DOMAIN_DEPOSIT;
    const SIGNATURE_KIND: SignatureKind = SignatureKind::Deposit;
}

/// <https://github.com/ethereum/consensus-specs/blob/0f2d25d919bf19d3421df791533d553af679a54f/specs/capella/beacon-chain.md#new-process_bls_to_execution_change>
impl<P: Preset> SignForAllForksWithGenesis<P> for BlsToExecutionChange {
    const DOMAIN_TYPE: DomainType = DOMAIN_BLS_TO_EXECUTION_CHANGE;
    const SIGNATURE_KIND: SignatureKind = SignatureKind::BlsToExecutionChange;
}

/// <https://github.com/ethereum/consensus-specs/blob/99934ee16c7e990c8c39bc66e1aa58845057faa01/specs/phase0/validator.md#broadcast-aggregate>
impl<P: Preset> SignForSingleFork<P> for Phase0AggregateAndProof<P> {
    const DOMAIN_TYPE: DomainType = DOMAIN_AGGREGATE_AND_PROOF;
    const SIGNATURE_KIND: SignatureKind = SignatureKind::AggregateAndProof;

    fn epoch(&self) -> Epoch {
        misc::compute_epoch_at_slot::<P>(self.aggregate.data.slot)
    }
}

/// <https://github.com/ethereum/consensus-specs/blob/99934ee16c7e990c8c39bc66e1aa58845057faa01/specs/phase0/validator.md#broadcast-aggregate>
impl<P: Preset> SignForSingleFork<P> for ElectraAggregateAndProof<P> {
    const DOMAIN_TYPE: DomainType = DOMAIN_AGGREGATE_AND_PROOF;
    const SIGNATURE_KIND: SignatureKind = SignatureKind::AggregateAndProof;

    fn epoch(&self) -> Epoch {
        misc::compute_epoch_at_slot::<P>(self.aggregate.data.slot)
    }
}

impl<P: Preset> SignForSingleFork<P> for GloasAggregateAndProof<P> {
    const DOMAIN_TYPE: DomainType = DOMAIN_AGGREGATE_AND_PROOF;
    const SIGNATURE_KIND: SignatureKind = SignatureKind::AggregateAndProof;

    fn epoch(&self) -> Epoch {
        misc::compute_epoch_at_slot::<P>(self.aggregate.data.slot)
    }
}

impl<P: Preset> SignForSingleFork<P> for CombinedAggregateAndProof<P> {
    const DOMAIN_TYPE: DomainType = DOMAIN_AGGREGATE_AND_PROOF;
    const SIGNATURE_KIND: SignatureKind = SignatureKind::AggregateAndProof;

    fn epoch(&self) -> Epoch {
        misc::compute_epoch_at_slot::<P>(self.slot())
    }
}

/// <https://github.com/ethereum/consensus-specs/blob/99934ee16c7e990c8c39bc66e1aa58845057faa0/specs/phase0/validator.md#aggregate-signature>
impl<P: Preset> SignForSingleFork<P> for AttestationData {
    const DOMAIN_TYPE: DomainType = DOMAIN_BEACON_ATTESTER;
    const SIGNATURE_KIND: SignatureKind = SignatureKind::Attestation;

    fn epoch(&self) -> Epoch {
        self.target.epoch
    }
}

/// <https://github.com/ethereum/consensus-specs/blob/99934ee16c7e990c8c39bc66e1aa58845057faa0/specs/phase0/validator.md#signature>
impl<P: Preset> SignForSingleFork<P> for Phase0BeaconBlock<P> {
    const DOMAIN_TYPE: DomainType = DOMAIN_BEACON_PROPOSER;
    const SIGNATURE_KIND: SignatureKind = SignatureKind::Block;

    fn epoch(&self) -> Epoch {
        misc::compute_epoch_at_slot::<P>(self.slot)
    }
}

/// <https://github.com/ethereum/consensus-specs/blob/99934ee16c7e990c8c39bc66e1aa58845057faa0/specs/phase0/validator.md#signature>
impl<P: Preset> SignForSingleFork<P> for AltairBeaconBlock<P> {
    const DOMAIN_TYPE: DomainType = DOMAIN_BEACON_PROPOSER;
    const SIGNATURE_KIND: SignatureKind = SignatureKind::Block;

    fn epoch(&self) -> Epoch {
        misc::compute_epoch_at_slot::<P>(self.slot)
    }
}

/// <https://github.com/ethereum/consensus-specs/blob/99934ee16c7e990c8c39bc66e1aa58845057faa0/specs/phase0/validator.md#signature>
impl<P: Preset> SignForSingleFork<P> for BellatrixBeaconBlock<P> {
    const DOMAIN_TYPE: DomainType = DOMAIN_BEACON_PROPOSER;
    const SIGNATURE_KIND: SignatureKind = SignatureKind::Block;

    fn epoch(&self) -> Epoch {
        misc::compute_epoch_at_slot::<P>(self.slot)
    }
}

/// <https://github.com/ethereum/consensus-specs/blob/99934ee16c7e990c8c39bc66e1aa58845057faa0/specs/phase0/validator.md#signature>
impl<P: Preset> SignForSingleFork<P> for CapellaBeaconBlock<P> {
    const DOMAIN_TYPE: DomainType = DOMAIN_BEACON_PROPOSER;
    const SIGNATURE_KIND: SignatureKind = SignatureKind::Block;

    fn epoch(&self) -> Epoch {
        misc::compute_epoch_at_slot::<P>(self.slot)
    }
}

/// <https://github.com/ethereum/consensus-specs/blob/99934ee16c7e990c8c39bc66e1aa58845057faa0/specs/phase0/validator.md#signature>
impl<P: Preset> SignForSingleFork<P> for DenebBeaconBlock<P> {
    const DOMAIN_TYPE: DomainType = DOMAIN_BEACON_PROPOSER;
    const SIGNATURE_KIND: SignatureKind = SignatureKind::Block;

    fn epoch(&self) -> Epoch {
        misc::compute_epoch_at_slot::<P>(self.slot)
    }
}

/// <https://github.com/ethereum/consensus-specs/blob/99934ee16c7e990c8c39bc66e1aa58845057faa0/specs/phase0/validator.md#signature>
impl<P: Preset> SignForSingleFork<P> for ElectraBeaconBlock<P> {
    const DOMAIN_TYPE: DomainType = DOMAIN_BEACON_PROPOSER;
    const SIGNATURE_KIND: SignatureKind = SignatureKind::Block;

    fn epoch(&self) -> Epoch {
        misc::compute_epoch_at_slot::<P>(self.slot)
    }
}

impl<P: Preset> SignForSingleFork<P> for FuluBeaconBlock<P> {
    const DOMAIN_TYPE: DomainType = DOMAIN_BEACON_PROPOSER;
    const SIGNATURE_KIND: SignatureKind = SignatureKind::Block;

    fn epoch(&self) -> Epoch {
        misc::compute_epoch_at_slot::<P>(self.slot)
    }
}

impl<P: Preset> SignForSingleFork<P> for GloasBeaconBlock<P> {
    const DOMAIN_TYPE: DomainType = DOMAIN_BEACON_PROPOSER;
    const SIGNATURE_KIND: SignatureKind = SignatureKind::Block;

    fn epoch(&self) -> Epoch {
        misc::compute_epoch_at_slot::<P>(self.slot)
    }
}

impl<P: Preset> SignForSingleFork<P> for HezeBeaconBlock<P> {
    const DOMAIN_TYPE: DomainType = DOMAIN_BEACON_PROPOSER;
    const SIGNATURE_KIND: SignatureKind = SignatureKind::Block;

    fn epoch(&self) -> Epoch {
        misc::compute_epoch_at_slot::<P>(self.slot)
    }
}

impl<P: Preset> SignForSingleFork<P> for CombinedBeaconBlock<P> {
    const DOMAIN_TYPE: DomainType = DOMAIN_BEACON_PROPOSER;
    const SIGNATURE_KIND: SignatureKind = SignatureKind::Block;

    fn epoch(&self) -> Epoch {
        misc::compute_epoch_at_slot::<P>(self.slot())
    }
}

impl<P: Preset> SignForSingleFork<P> for dyn BeaconBlock<P> {
    const DOMAIN_TYPE: DomainType = DOMAIN_BEACON_PROPOSER;
    const SIGNATURE_KIND: SignatureKind = SignatureKind::Block;

    fn epoch(&self) -> Epoch {
        misc::compute_epoch_at_slot::<P>(self.slot())
    }
}

impl<P: Preset> SignForSingleFork<P> for dyn traits::ExecutionPayloadEnvelope<P> + '_ {
    const DOMAIN_TYPE: DomainType = DOMAIN_BEACON_BUILDER;
    const SIGNATURE_KIND: SignatureKind = SignatureKind::ExecutionPayloadEnvelope;

    fn epoch(&self) -> Epoch {
        misc::compute_epoch_at_slot::<P>(self.slot())
    }
}

/// <https://github.com/ethereum/consensus-specs/blob/99934ee16c7e990c8c39bc66e1aa58845057faa0/specs/phase0/validator.md#signature>
impl<P: Preset> SignForSingleFork<P> for BeaconBlockHeader {
    const DOMAIN_TYPE: DomainType = DOMAIN_BEACON_PROPOSER;
    const SIGNATURE_KIND: SignatureKind = SignatureKind::Block;

    fn epoch(&self) -> Epoch {
        misc::compute_epoch_at_slot::<P>(self.slot)
    }
}

impl<P: Preset> SignForSingleFork<P> for BlindedBeaconBlock<P> {
    const DOMAIN_TYPE: DomainType = DOMAIN_BEACON_PROPOSER;
    const SIGNATURE_KIND: SignatureKind = SignatureKind::Block;

    fn epoch(&self) -> Epoch {
        misc::compute_epoch_at_slot::<P>(self.slot())
    }
}

/// <https://github.com/ethereum/consensus-specs/blob/v1.1.1/specs/altair/validator.md#broadcast-sync-committee-contribution>
impl<P: Preset> SignForSingleFork<P> for ContributionAndProof<P> {
    const DOMAIN_TYPE: DomainType = DOMAIN_CONTRIBUTION_AND_PROOF;
    const SIGNATURE_KIND: SignatureKind = SignatureKind::ContributionAndProof;

    fn epoch(&self) -> Epoch {
        misc::compute_epoch_at_slot::<P>(self.contribution.slot)
    }
}

/// <https://github.com/ethereum/consensus-specs/blob/99934ee16c7e990c8c39bc66e1aa58845057faa0/specs/phase0/validator.md#randao-reveal>
impl<P: Preset> SignForSingleFork<P> for RandaoEpoch {
    const DOMAIN_TYPE: DomainType = DOMAIN_RANDAO;
    const SIGNATURE_KIND: SignatureKind = SignatureKind::Randao;

    fn epoch(&self) -> Epoch {
        self.0
    }
}

/// <https://github.com/ethereum/consensus-specs/blob/99934ee16c7e990c8c39bc66e1aa58845057faa0/specs/phase0/validator.md#aggregation-selection>
impl<P: Preset> SignForSingleFork<P> for Slot {
    const DOMAIN_TYPE: DomainType = DOMAIN_SELECTION_PROOF;
    const SIGNATURE_KIND: SignatureKind = SignatureKind::SelectionProof;

    fn epoch(&self) -> Epoch {
        misc::compute_epoch_at_slot::<P>(*self)
    }
}

/// <https://github.com/ethereum/consensus-specs/blob/v1.1.1/specs/altair/validator.md#aggregation-selection>
impl<P: Preset> SignForSingleFork<P> for SyncAggregatorSelectionData {
    const DOMAIN_TYPE: DomainType = DOMAIN_SYNC_COMMITTEE_SELECTION_PROOF;
    const SIGNATURE_KIND: SignatureKind = SignatureKind::SyncCommitteeSelectionProof;

    fn epoch(&self) -> Epoch {
        misc::compute_epoch_at_slot::<P>(self.slot)
    }
}

// TODO(feature/deneb): Consider duplicating `process_voluntary_exit` for Deneb.
//                      The fork version check in this impl will break starting with the next phase.
impl<P: Preset> SignForSingleFork<P> for VoluntaryExit {
    const DOMAIN_TYPE: DomainType = DOMAIN_VOLUNTARY_EXIT;
    const SIGNATURE_KIND: SignatureKind = SignatureKind::VoluntaryExit;

    fn epoch(&self) -> Epoch {
        self.epoch
    }

    fn signing_root_from_fork_info(&self, config: &Config, fork_info: ForkInfo) -> H256 {
        let domain_type = <Self as SignForSingleFork<P>>::DOMAIN_TYPE;
        let current_fork_version = fork_info.fork.current_version;

        // EIP-7044 pins the domain to Capella, keyed on the fork as in `process_voluntary_exit`.
        let domain = if current_fork_version == config.deneb_fork_version
            || current_fork_version == config.electra_fork_version
            || current_fork_version == config.fulu_fork_version
            || current_fork_version == config.gloas_fork_version
            || current_fork_version == config.heze_fork_version
        {
            let fork_version = Some(config.capella_fork_version);
            let genesis_validators_root = Some(fork_info.genesis_validators_root);
            misc::compute_domain(config, domain_type, fork_version, genesis_validators_root)
        } else {
            let epoch = <Self as SignForSingleFork<P>>::epoch(self);
            accessors::get_domain_from_fork_info(config, fork_info, domain_type, epoch)
        };

        misc::compute_signing_root(self, domain)
    }
}

/// <https://github.com/ethereum/consensus-specs/blob/ac911558acb9e4f1a1e7274a520c6182b1fe2146/specs/altair/beacon-chain.md#sync-aggregate-processing>
impl<P: Preset> SignForSingleForkAtSlot<P> for H256 {
    const DOMAIN_TYPE: DomainType = DOMAIN_SYNC_COMMITTEE;
    const SIGNATURE_KIND: SignatureKind = SignatureKind::SyncCommitteeMessage;
}

// <https://github.com/ethereum/consensus-specs/blob/v1.6.0-beta.0/specs/gloas/beacon-chain.md#new-is_valid_indexed_payload_attestation>
impl<P: Preset> SignForSingleFork<P> for PayloadAttestationData {
    const DOMAIN_TYPE: DomainType = DOMAIN_PTC_ATTESTER;
    const SIGNATURE_KIND: SignatureKind = SignatureKind::PayloadAttestation;

    fn epoch(&self) -> Epoch {
        misc::compute_epoch_at_slot::<P>(self.slot)
    }
}

// <https://github.com/ethereum/consensus-specs/blob/v1.6.0-beta.0/specs/gloas/beacon-chain.md#new-verify_execution_payload_bid_signature>
impl<P: Preset> SignForSingleFork<P> for ExecutionPayloadBid<P> {
    const DOMAIN_TYPE: DomainType = DOMAIN_BEACON_BUILDER;
    const SIGNATURE_KIND: SignatureKind = SignatureKind::ExecutionPayloadBid;

    fn epoch(&self) -> Epoch {
        misc::compute_epoch_at_slot::<P>(self.slot)
    }
}

// <https://github.com/ethereum/consensus-specs/blob/v1.6.0-beta.0/specs/gloas/beacon-chain.md#new-verify_execution_payload_envelope_signature>
impl<P: Preset> SignForSingleFork<P> for ExecutionPayloadEnvelope<P> {
    const DOMAIN_TYPE: DomainType = DOMAIN_BEACON_BUILDER;
    const SIGNATURE_KIND: SignatureKind = SignatureKind::ExecutionPayloadEnvelope;

    fn epoch(&self) -> Epoch {
        misc::compute_epoch_at_slot::<P>(self.payload.slot_number)
    }
}

impl<P: Preset> SignForSingleFork<P> for HezeExecutionPayloadEnvelope<P> {
    const DOMAIN_TYPE: DomainType = DOMAIN_BEACON_BUILDER;
    const SIGNATURE_KIND: SignatureKind = SignatureKind::ExecutionPayloadEnvelope;

    fn epoch(&self) -> Epoch {
        misc::compute_epoch_at_slot::<P>(self.payload.slot_number)
    }
}

impl<P: Preset> SignForSingleFork<P> for CombinedExecutionPayloadEnvelope<P> {
    const DOMAIN_TYPE: DomainType = DOMAIN_BEACON_BUILDER;
    const SIGNATURE_KIND: SignatureKind = SignatureKind::ExecutionPayloadEnvelope;

    fn epoch(&self) -> Epoch {
        misc::compute_epoch_at_slot::<P>(self.message().slot())
    }
}

impl<P: Preset> SignForSingleFork<P> for ProposerPreferences {
    const DOMAIN_TYPE: DomainType = DOMAIN_PROPOSER_PREFERENCES;
    const SIGNATURE_KIND: SignatureKind = SignatureKind::ProposerPreferences;

    fn epoch(&self) -> Epoch {
        misc::compute_epoch_at_slot::<P>(self.proposal_slot)
    }

    fn signing_root_from_fork_info(&self, config: &Config, fork_info: ForkInfo) -> H256 {
        let epoch = <Self as SignForSingleFork<P>>::epoch(self);
        let domain_type = <Self as SignForSingleFork<P>>::DOMAIN_TYPE;
        // The proposal epoch's fork, even when signed from a state before the fork.
        let fork_version = config.version_at_epoch(epoch);
        let domain = misc::compute_domain(
            config,
            domain_type,
            Some(fork_version),
            Some(fork_info.genesis_validators_root),
        );
        misc::compute_signing_root(self, domain)
    }
}

// <https://github.com/ethereum/consensus-specs/blob/v1.7.0-alpha.11/specs/gloas/beacon-chain.md#new-is_valid_builder_deposit_signature>
impl SignForAllForks for BuilderDepositMessage {
    const DOMAIN_TYPE: DomainType = DOMAIN_BUILDER_DEPOSIT;
    const SIGNATURE_KIND: SignatureKind = SignatureKind::BuilderDeposit;
}

#[cfg(test)]
mod tests {
    use types::{
        phase0::{
            containers::Fork,
            primitives::{ExecutionAddress, Version},
        },
        preset::Mainnet,
    };

    use super::*;

    fn fork_info(previous_version: Version, current_version: Version) -> ForkInfo {
        ForkInfo {
            fork: Fork {
                previous_version,
                current_version,
                epoch: 0,
            },
            genesis_validators_root: H256::repeat_byte(1),
        }
    }

    #[test]
    fn voluntary_exit_domain_is_pinned_to_capella_from_deneb_on() {
        let config = Config::mainnet();

        let exit = VoluntaryExit {
            epoch: 0,
            validator_index: 1,
        };

        let capella = fork_info(config.bellatrix_fork_version, config.capella_fork_version);

        let capella_root =
            SignForSingleFork::<Mainnet>::signing_root_from_fork_info(&exit, &config, capella);

        for current_version in [
            config.deneb_fork_version,
            config.electra_fork_version,
            config.fulu_fork_version,
            config.gloas_fork_version,
        ] {
            let later = fork_info(config.capella_fork_version, current_version);

            assert_eq!(
                SignForSingleFork::<Mainnet>::signing_root_from_fork_info(&exit, &config, later),
                capella_root,
                "exit domain under {current_version:?} should be pinned to Capella",
            );
        }
    }

    #[test]
    fn voluntary_exit_domain_follows_the_fork_before_deneb() {
        let config = Config::mainnet();

        let exit = VoluntaryExit {
            epoch: 0,
            validator_index: 1,
        };

        let bellatrix = fork_info(config.altair_fork_version, config.bellatrix_fork_version);
        let capella = fork_info(config.bellatrix_fork_version, config.capella_fork_version);

        assert_ne!(
            SignForSingleFork::<Mainnet>::signing_root_from_fork_info(&exit, &config, bellatrix),
            SignForSingleFork::<Mainnet>::signing_root_from_fork_info(&exit, &config, capella),
        );
    }

    // Preferences for the first Gloas epoch are signed an epoch early, from a Fulu fork.
    #[test]
    fn proposer_preferences_domain_follows_the_proposal_epoch() {
        let mut config = Config::mainnet();
        config.gloas_fork_epoch = 10;

        let preferences = |proposal_slot| ProposerPreferences {
            dependent_root: H256::repeat_byte(2),
            proposal_slot,
            validator_index: 1,
            fee_recipient: ExecutionAddress::zero(),
            target_gas_limit: 0,
        };

        let gloas_slot = misc::compute_start_slot_at_epoch::<Mainnet>(10);
        let fulu = fork_info(config.electra_fork_version, config.fulu_fork_version);
        let gloas = fork_info(config.fulu_fork_version, config.gloas_fork_version);

        let root_from_fulu = SignForSingleFork::<Mainnet>::signing_root_from_fork_info(
            &preferences(gloas_slot),
            &config,
            fulu,
        );

        assert_eq!(
            root_from_fulu,
            SignForSingleFork::<Mainnet>::signing_root_from_fork_info(
                &preferences(gloas_slot),
                &config,
                gloas,
            ),
        );

        assert_ne!(
            root_from_fulu,
            SignForSingleFork::<Mainnet>::signing_root_from_fork_info(
                &preferences(gloas_slot - 1),
                &config,
                fulu,
            ),
        );
    }
}
