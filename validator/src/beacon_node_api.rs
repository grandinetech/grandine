use core::future::Future;
use std::{collections::BTreeMap, sync::Arc};

use anyhow::Result;
use block_producer::{ProposerData, ValidatorBlindedBlock};
use bls::SignatureBytes;
use builder_api::{
    consts::MaxBuilderEntries,
    gloas::containers::{BuilderEntry, BuilderPreferencesEntry, BuilderUrl},
    unphased::containers::SignedValidatorRegistrationV1,
};
use http_api_utils::{
    ValidatorAttesterDutyResponse, ValidatorLivenessResponse, ValidatorPTCDutyResponse,
    ValidatorProposerDutyResponse, ValidatorSyncDutyResponse,
};
use p2p::{BeaconCommitteeSubscription, SyncCommitteeSubscription};
use ssz::ContiguousList;
use types::{
    altair::{
        containers::{SignedContributionAndProof, SyncCommitteeContribution, SyncCommitteeMessage},
        primitives::SubcommitteeIndex,
    },
    combined::{
        Attestation, BeaconBlock, SignedAggregateAndProof, SignedBeaconBlock,
        SignedBlindedBeaconBlock,
    },
    deneb::primitives::{Blob, KzgProof},
    gloas::containers::{
        ExecutionPayloadEnvelope, PayloadAttestationData, PayloadAttestationMessage,
        SignedExecutionPayloadEnvelope, SignedProposerPreferences,
    },
    nonstandard::{KzgProofs, OwnAttestation},
    phase0::{
        containers::AttestationData,
        primitives::{CommitteeIndex, Epoch, Gwei, H256, Slot, Uint256, ValidatorIndex},
    },
    preset::Preset,
    traits::BeaconBlock as _,
};

/// Duties of an epoch with the root they depend on, which a reorg can change.
pub struct Duties<T> {
    pub dependent_root: H256,
    pub duties: Vec<T>,
}

pub type AttesterDuties = Duties<ValidatorAttesterDutyResponse>;
pub type PtcDuties = Duties<ValidatorPTCDutyResponse>;
pub type ProposerDuties = Duties<ValidatorProposerDutyResponse>;

pub struct ProducedBlock<P: Preset> {
    pub block: ValidatorBlindedBlock<P>,
    pub kzg_proofs: Option<KzgProofs<P>>,
    pub blobs: Option<ContiguousList<Blob<P>, P::MaxBlobCommitmentsPerBlock>>,
    /// The payload of a self-built Gloas block, which its proposer reveals after the block.
    pub envelope_contents: Option<EnvelopeContents<P>>,
    /// The builder whose bid the block takes, which is sent the signed block when published.
    pub builder_url: Option<BuilderUrl>,
}

impl<P: Preset> ProducedBlock<P> {
    #[must_use]
    pub fn slot_and_proposer(&self) -> (Slot, ValidatorIndex) {
        match &self.block {
            ValidatorBlindedBlock::BlindedBeaconBlock(block) => {
                (block.slot(), block.proposer_index())
            }
            ValidatorBlindedBlock::BeaconBlock(block) => (block.slot(), block.proposer_index()),
        }
    }

    #[must_use]
    pub const fn without_blobs(block: ValidatorBlindedBlock<P>) -> Self {
        Self {
            block,
            kzg_proofs: None,
            blobs: None,
            envelope_contents: None,
            builder_url: None,
        }
    }

    #[must_use]
    pub const fn with_blobs(
        block: BeaconBlock<P>,
        kzg_proofs: KzgProofs<P>,
        blobs: ContiguousList<Blob<P>, P::MaxBlobCommitmentsPerBlock>,
    ) -> Self {
        Self {
            block: ValidatorBlindedBlock::BeaconBlock(block),
            kzg_proofs: Some(kzg_proofs),
            blobs: Some(blobs),
            envelope_contents: None,
            builder_url: None,
        }
    }
}

pub struct EnvelopeContents<P: Preset> {
    pub envelope: ExecutionPayloadEnvelope<P>,
    pub kzg_proofs: ContiguousList<KzgProof, P::MaxCellProofsPerBlock>,
    pub blobs: ContiguousList<Blob<P>, P::MaxBlobCommitmentsPerBlock>,
}

/// A beacon node the validator can perform duties against.
pub trait BeaconNodeApi<P: Preset> {
    /// <https://ethereum.github.io/beacon-APIs/#/Validator/getLiveness>
    fn liveness(
        &self,
        epoch: Epoch,
        validator_indices: &[ValidatorIndex],
    ) -> impl Future<Output = Result<Vec<ValidatorLivenessResponse>>> + Send;

    fn dependent_root(
        &self,
        epoch: Epoch,
        validator_index: ValidatorIndex,
    ) -> impl Future<Output = Result<H256>> + Send;

    /// <https://ethereum.github.io/beacon-APIs/#/Validator/produceAttestationData>
    fn attestation_data(
        &self,
        slot: Slot,
        committee_index: CommitteeIndex,
    ) -> impl Future<Output = Result<AttestationData>> + Send;

    /// <https://ethereum.github.io/beacon-APIs/#/Validator/getAggregatedAttestationV2>
    fn aggregate_attestation(
        &self,
        data: AttestationData,
        committee_index: CommitteeIndex,
    ) -> impl Future<Output = Result<Attestation<P>>> + Send;

    /// <https://ethereum.github.io/beacon-APIs/#/Beacon/submitPoolAttestationsV2>
    fn publish_singular_attestations(
        &self,
        attestations: &[OwnAttestation<P>],
    ) -> impl Future<Output = Result<()>> + Send;

    /// <https://ethereum.github.io/beacon-APIs/#/Validator/publishAggregateAndProofsV2>
    fn publish_aggregates_and_proofs(
        &self,
        aggregates_and_proofs: &[Arc<SignedAggregateAndProof<P>>],
    ) -> impl Future<Output = Result<()>> + Send;

    /// <https://ethereum.github.io/beacon-APIs/#/Validator/prepareBeaconCommitteeSubnet>
    fn subscribe_to_beacon_committees(
        &self,
        current_slot: Slot,
        subscriptions: &[BeaconCommitteeSubscription],
    ) -> impl Future<Output = Result<()>> + Send;

    /// <https://ethereum.github.io/beacon-APIs/#/Validator/getSyncCommitteeDuties>
    fn sync_committee_duties(
        &self,
        epoch: Epoch,
        validator_indices: &[ValidatorIndex],
    ) -> impl Future<Output = Result<Vec<ValidatorSyncDutyResponse>>> + Send;

    // Grouped by subcommittee, as the built-in node gossips on each subcommittee's subnet.
    /// <https://ethereum.github.io/beacon-APIs/#/Beacon/submitPoolSyncCommitteeSignatures>
    fn publish_sync_committee_messages(
        &self,
        messages: &BTreeMap<SubcommitteeIndex, Vec<SyncCommitteeMessage>>,
    ) -> impl Future<Output = Result<()>> + Send;

    /// <https://ethereum.github.io/beacon-APIs/#/Validator/prepareSyncCommitteeSubnets>
    fn subscribe_to_sync_committees(
        &self,
        current_epoch: Epoch,
        subscriptions: &[SyncCommitteeSubscription],
    ) -> impl Future<Output = Result<()>> + Send;

    /// <https://ethereum.github.io/beacon-APIs/#/Validator/produceSyncCommitteeContribution>
    fn sync_committee_contribution(
        &self,
        slot: Slot,
        subcommittee_index: SubcommitteeIndex,
        beacon_block_root: H256,
    ) -> impl Future<Output = Result<SyncCommitteeContribution<P>>> + Send;

    /// <https://ethereum.github.io/beacon-APIs/#/Validator/publishContributionAndProofs>
    fn publish_contributions_and_proofs(
        &self,
        contributions_and_proofs: &[SignedContributionAndProof<P>],
    ) -> impl Future<Output = Result<()>> + Send;

    /// <https://ethereum.github.io/beacon-APIs/#/Validator/getPtcDuties>
    fn ptc_duties(
        &self,
        epoch: Epoch,
        validator_indices: &[ValidatorIndex],
    ) -> impl Future<Output = Result<PtcDuties>> + Send;

    /// <https://ethereum.github.io/beacon-APIs/#/Validator/getProposerDutiesV2>
    fn proposer_duties(&self, epoch: Epoch) -> impl Future<Output = Result<ProposerDuties>> + Send;

    /// <https://ethereum.github.io/beacon-APIs/#/Validator/produceBlockV3> before Gloas and
    /// <https://ethereum.github.io/beacon-APIs/#/Validator/produceBlockV4> from it on.
    ///
    /// `min_bid` and `builders` only apply from Gloas on, when bids are requested from `builders`.
    ///
    /// `proposer_index` is the proposer the block is for. A block for another slot or proposer
    /// cannot be signed, so with several nodes the next one is asked instead.
    #[expect(
        clippy::too_many_arguments,
        reason = "mirrors the parameters of the produceBlock endpoints"
    )]
    fn produce_block(
        &self,
        slot: Slot,
        proposer_index: ValidatorIndex,
        randao_reveal: SignatureBytes,
        graffiti: Option<H256>,
        builder_boost_factor: Uint256,
        min_bid: Gwei,
        builders: &ContiguousList<BuilderEntry, MaxBuilderEntries>,
    ) -> impl Future<Output = Result<ProducedBlock<P>>> + Send;

    /// <https://ethereum.github.io/beacon-APIs/#/Beacon/publishBlockV2>
    ///
    /// `builder_url` is [`ProducedBlock::builder_url`], to which the signed block is forwarded.
    fn publish_block(
        &self,
        signed_block: &Arc<SignedBeaconBlock<P>>,
        kzg_proofs: Option<&KzgProofs<P>>,
        blobs: Option<&ContiguousList<Blob<P>, P::MaxBlobCommitmentsPerBlock>>,
        builder_url: Option<&BuilderUrl>,
    ) -> impl Future<Output = Result<()>> + Send;

    /// <https://ethereum.github.io/beacon-APIs/#/Beacon/publishBlindedBlockV2>
    fn publish_blinded_block(
        &self,
        signed_block: &SignedBlindedBeaconBlock<P>,
    ) -> impl Future<Output = Result<()>> + Send;

    /// <https://ethereum.github.io/beacon-APIs/#/Beacon/publishExecutionPayloadEnvelope>
    fn publish_execution_payload_envelope(
        &self,
        signed_envelope: &Arc<SignedExecutionPayloadEnvelope<P>>,
        kzg_proofs: &ContiguousList<KzgProof, P::MaxCellProofsPerBlock>,
        blobs: &ContiguousList<Blob<P>, P::MaxBlobCommitmentsPerBlock>,
    ) -> impl Future<Output = Result<()>> + Send;

    /// <https://ethereum.github.io/beacon-APIs/#/Validator/producePayloadAttestationData>
    fn payload_attestation_data(
        &self,
        slot: Slot,
    ) -> impl Future<Output = Result<Option<PayloadAttestationData>>> + Send;

    /// <https://ethereum.github.io/beacon-APIs/#/Beacon/submitPayloadAttestationMessages>
    fn publish_payload_attestations(
        &self,
        messages: &[Arc<PayloadAttestationMessage>],
    ) -> impl Future<Output = Result<()>> + Send;

    /// <https://ethereum.github.io/beacon-APIs/#/Validator/prepareBeaconProposer>
    fn prepare_beacon_proposer(
        &self,
        current_slot: Slot,
        proposers: &[ProposerData],
    ) -> impl Future<Output = Result<()>> + Send;

    /// <https://ethereum.github.io/beacon-APIs/#/Validator/registerValidator>
    fn register_validators(
        &self,
        registrations: &[SignedValidatorRegistrationV1],
    ) -> impl Future<Output = Result<()>> + Send;

    /// <https://ethereum.github.io/beacon-APIs/#/Validator/submitProposerPreferences>
    fn publish_proposer_preferences(
        &self,
        preferences: &[Arc<SignedProposerPreferences>],
    ) -> impl Future<Output = Result<()>> + Send;

    /// <https://ethereum.github.io/beacon-APIs/#/Validator/submitBuilderPreferences>
    fn submit_builder_preferences(
        &self,
        entries: &[BuilderPreferencesEntry],
    ) -> impl Future<Output = Result<()>> + Send;
}
