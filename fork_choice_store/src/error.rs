use std::sync::Arc;

use anyhow::Error as AnyhowError;
use ssz::SszList;
use static_assertions::assert_eq_size;
use thiserror::Error;
use types::{
    bellatrix::{containers::PowBlock, primitives::Gas},
    combined::{Attestation, DataColumnSidecar, SignedAggregateAndProof, SignedBeaconBlock},
    deneb::containers::BlobSidecar,
    gloas::containers::{SignedExecutionPayloadBid, SignedProposerPreferences},
    phase0::primitives::{
        Epoch, ExecutionBlockHash, H256, Slot, SubnetId, UnixSeconds, ValidatorIndex,
    },
    preset::{Mainnet, Preset},
    traits::SignedBeaconBlock as _,
};

#[derive(Debug, Error)]
pub enum Error<P: Preset> {
    #[error("attestation data should have index as zero")]
    AttestationDataIndexNotZero { attestation: Arc<Attestation<P>> },
    #[error("attestation data with invalid payload status")]
    AttestationDataInvalidPayloadStatus { attestation: Arc<Attestation<P>> },
    #[error("attestation data for current slot with payload presence")]
    AttestationDataPayloadPresenceForCurrentSlot { attestation: Arc<Attestation<P>> },
    #[error("attestation with multiple committee bits")]
    AttestationFromMultipleCommittees { attestation: Arc<Attestation<P>> },
    #[error("aggregate attestation has no aggregation bits set: {aggregate_and_proof:?}")]
    AggregateAttestationHasNoAggregationBitsSet {
        aggregate_and_proof: Arc<SignedAggregateAndProof<P>>,
    },
    #[error(
        "aggregator is not in committee \
         (aggregate_and_proof: {aggregate_and_proof:?}, committee: {committee:?})"
    )]
    AggregatorNotInCommittee {
        aggregate_and_proof: Arc<SignedAggregateAndProof<P>>,
        committee: Box<[ValidatorIndex]>,
    },
    #[error("block being voted for failed validation (attestation: {attestation:?})")]
    AttestationForRejectedBlock { attestation: Arc<Attestation<P>> },
    #[error("attestation asserts a payload the execution engine rejected: {attestation:?}")]
    AttestationForInvalidPayload { attestation: Arc<Attestation<P>> },
    #[error("attestation votes for a checkpoint in the wrong epoch: {attestation:?}")]
    AttestationTargetsWrongEpoch { attestation: Arc<Attestation<P>> },
    #[error(
        "the current finalized_checkpoint is not an ancestor of the sidecar's block: {blob_sidecar:?}"
    )]
    BlobSidecarBlockNotADescendantOfFinalized { blob_sidecar: Arc<BlobSidecar<P>> },
    // TODO(feature/deneb): This is vague.
    //                      The validation that fails with this error actually checks commitments.
    #[error("blob sidecar is invalid: {blob_sidecar:?}")]
    BlobSidecarInvalid { blob_sidecar: Arc<BlobSidecar<P>> },
    #[error("blob sidecar's block's parent is invalid: {blob_sidecar:?}")]
    BlobSidecarInvalidParentOfBlock { blob_sidecar: Arc<BlobSidecar<P>> },
    #[error("blob sidecar contains invalid inclusion proof: {blob_sidecar:?}")]
    BlobSidecarInvalidInclusionProof { blob_sidecar: Arc<BlobSidecar<P>> },
    #[error("blob sidecar index is invalid: {blob_sidecar:?}")]
    BlobSidecarInvalidIndex { blob_sidecar: Arc<BlobSidecar<P>> },
    #[error("delayed until slot blob sidecar queue is full (slot: {slot})")]
    BlobSidecarSlotQueueFull { slot: Slot },
    #[error(
        "blob sidecar is not newer than block parent \
         (blob sidecar: {blob_sidecar:?}, parent_slot: {parent_slot})"
    )]
    BlobSidecarNotNewerThanBlockParent {
        blob_sidecar: Arc<BlobSidecar<P>>,
        parent_slot: Slot,
    },
    #[error(
        "blob sidecar published on incorrect subnet \
         (blob_sidecar: {blob_sidecar:?}, expected: {expected}, actual: {actual})"
    )]
    BlobSidecarOnIncorrectSubnet {
        blob_sidecar: Arc<BlobSidecar<P>>,
        expected: SubnetId,
        actual: SubnetId,
    },
    #[error(
        "blob sidecar has incorrect proposer index \
         (blob_sidecar: {blob_sidecar:?}, computed: {computed})"
    )]
    BlobSidecarProposerIndexMismatch {
        blob_sidecar: Arc<BlobSidecar<P>>,
        computed: ValidatorIndex,
    },
    #[error("builder index mismatch: expected {expected}, actual {actual}")]
    BuilderIndexMismatch {
        expected: ValidatorIndex,
        actual: ValidatorIndex,
    },
    #[error("block with root {block_root} not found in fork choice")]
    BlockNotFound { block_root: H256 },
    #[error(
        "block proposer index is past the parent state's validators: {}",
        block_summary(.block),
    )]
    BlockProposerIndexOutOfRange { block: Arc<SignedBeaconBlock<P>> },
    #[error(
        "block is not from the expected proposer \
         (expected proposer index: {expected_proposer_index}, block: {})",
        block_summary(.block),
    )]
    BlockProposerUnexpected {
        block: Arc<SignedBeaconBlock<P>>,
        expected_proposer_index: ValidatorIndex,
    },
    #[error("block rejected without a valid proposer signature (block root: {block_root:?})")]
    BlockWithoutValidProposerSignature { block_root: H256 },
    #[error("block parent or one of its ancestors has an invalid payload (block: {block:?})")]
    BlockParentHasInvalidPayload { block: Arc<SignedBeaconBlock<P>> },
    #[error("block parent rejected (block: {block:?}")]
    BlockParentRejectedBlock { block: Arc<SignedBeaconBlock<P>> },
    #[error("the current finalized_checkpoint is not an ancestor of the block: {block:?}")]
    BlockNotADescendantOfFinalized { block: Arc<SignedBeaconBlock<P>> },
    #[error("delayed until slot block queue is full (slot: {slot})")]
    BlockSlotQueueFull { slot: Slot },
    #[error(
        "the current finalized_checkpoint is not an ancestor of the sidecar's block: {}",
        sidecar_summary(.data_column_sidecar),
    )]
    DataColumnSidecarBlockNotADescendantOfFinalized {
        data_column_sidecar: Arc<DataColumnSidecar<P>>,
    },
    #[error(
        "data column sidecar's block has no signed execution payload bid: {}",
        sidecar_summary(.data_column_sidecar),
    )]
    DataColumnSidecarBlockWithoutPayloadBid {
        data_column_sidecar: Arc<DataColumnSidecar<P>>,
    },
    #[error(
        "data column sidecar is invalid: {}",
        sidecar_summary(.data_column_sidecar),
    )]
    DataColumnSidecarInvalid {
        data_column_sidecar: Arc<DataColumnSidecar<P>>,
    },
    #[error(
        "data column sidecar's kzg commitments is invalid: {}",
        sidecar_summary(.data_column_sidecar),
    )]
    DataColumnSidecarInvalidKzgCommitments {
        data_column_sidecar: Arc<DataColumnSidecar<P>>,
    },
    // TODO(feature/deneb): This is vague.
    //                      The validation that fails with this error actually checks commitments.
    #[error(
        "data column sidecar's kzg proofs is invalid: {} error: {error}",
        sidecar_summary(.data_column_sidecar),
    )]
    DataColumnSidecarInvalidKzgProofs {
        data_column_sidecar: Arc<DataColumnSidecar<P>>,
        error: AnyhowError,
    },
    #[error(
        "data column sidecar's block's parent is invalid: {}",
        sidecar_summary(.data_column_sidecar),
    )]
    DataColumnSidecarInvalidParentOfBlock {
        data_column_sidecar: Arc<DataColumnSidecar<P>>,
    },
    #[error(
        "data column sidecar contains invalid inclusion proof: {}",
        sidecar_summary(.data_column_sidecar),
    )]
    DataColumnSidecarInvalidInclusionProof {
        data_column_sidecar: Arc<DataColumnSidecar<P>>,
    },
    #[error(
        "data column sidecar is not newer than block parent \
         (data_column_sidecar: {}, parent_slot: {parent_slot})",
        sidecar_summary(.data_column_sidecar),
    )]
    DataColumnSidecarNotNewerThanBlockParent {
        data_column_sidecar: Arc<DataColumnSidecar<P>>,
        parent_slot: Slot,
    },
    #[error(
        "data column sidecar published on incorrect subnet \
         (data_column_sidecar: {}, expected: {expected}, actual: {actual})",
        sidecar_summary(.data_column_sidecar),
    )]
    DataColumnSidecarOnIncorrectSubnet {
        data_column_sidecar: Arc<DataColumnSidecar<P>>,
        expected: SubnetId,
        actual: SubnetId,
    },
    #[error(
        "data column sidecar's slot mismatch the slot in beacon block: {}, block_slot: {block_slot}",
        sidecar_summary(.data_column_sidecar),
    )]
    DataColumnSidecarSlotMismatch {
        data_column_sidecar: Arc<DataColumnSidecar<P>>,
        block_slot: Slot,
    },
    #[error("delayed until slot data column sidecar queue is full (slot: {slot})")]
    DataColumnSidecarSlotQueueFull { slot: Slot },
    #[error(
        "data column sidecar has incorrect proposer index \
         (data_column_sidecar: {}, computed: {computed})",
        sidecar_summary(.data_column_sidecar),
    )]
    DataColumnSidecarProposerIndexMismatch {
        data_column_sidecar: Arc<DataColumnSidecar<P>>,
        computed: ValidatorIndex,
    },
    #[error("delayed until block queue is full")]
    DelayedUntilBlockQueueFull,
    #[error("delayed objects until parent queue is full")]
    DelayedUntilParentQueueFull,
    #[error("delayed objects until state queue is full")]
    DelayedUntilStateQueueFull,
    #[error("bid's block hash equals its parent block hash: {}", bid_summary(.payload_bid))]
    ExecutionPayloadBidBlockHashEqualsParent {
        payload_bid: Arc<SignedExecutionPayloadBid<P>>,
    },
    #[error(
        "execution payload bid's builder is not active at epoch {epoch}: {}",
        bid_summary(.payload_bid),
    )]
    ExecutionPayloadBidBuilderInactive {
        payload_bid: Arc<SignedExecutionPayloadBid<P>>,
        epoch: Epoch,
    },
    #[error(
        "execution payload bid's slot {bid_slot} is not greater than parent slot {parent_slot}"
    )]
    ExecutionPayloadBidSlotNotGreaterThanParent { bid_slot: Slot, parent_slot: Slot },
    #[error(
        "off-protocol payment is disallowed in gossip: {}",
        bid_summary(.payload_bid),
    )]
    ExecutionPayloadBidOffProtocolPaymentDisallowed {
        payload_bid: Arc<SignedExecutionPayloadBid<P>>,
    },
    #[error(
        "execution payload bid's prev rando is incorrect (in_bid: {bid_prev_randao:?}, expected: {prev_randao:?})"
    )]
    ExecutionPayloadBidPrevRandaoIncorrect {
        bid_prev_randao: Box<H256>,
        prev_randao: Box<H256>,
    },
    #[error(
        "self-build execution payload bids are never broadcast: {}",
        bid_summary(.payload_bid),
    )]
    ExecutionPayloadBidSelfBuild {
        payload_bid: Arc<SignedExecutionPayloadBid<P>>,
    },
    #[error(
        "execution payload bid's builder version mismatch \
         (payload_bid: {}, builder_version: {builder_version}, expected: {expected})",
        bid_summary(.payload_bid),
    )]
    ExecutionPayloadBidBuilderVersionMismatch {
        payload_bid: Arc<SignedExecutionPayloadBid<P>>,
        builder_version: u8,
        expected: u8,
    },
    #[error("execution payload block hash mismatch (expected: {expected:?}, actual: {actual:?})")]
    ExecutionPayloadBlockHashMismatch {
        expected: Box<ExecutionBlockHash>,
        actual: Box<ExecutionBlockHash>,
    },
    #[error(
        "execution payload block hash is not computed correctly \
         (envelope: {in_envelope:?}, computed: {computed:?})"
    )]
    ExecutionPayloadBlockHashInvalid {
        in_envelope: Box<H256>,
        computed: Box<H256>,
    },
    #[error(
        "execution payload beacon block root mismatch (expected: {expected:?}, actual: {actual:?})"
    )]
    ExecutionPayloadBeaconBlockRootMismatch {
        expected: Box<H256>,
        actual: Box<H256>,
    },
    #[error(
        "execution payload parent beacon block root mismatch (expected: {expected:?}, actual: {actual:?})"
    )]
    ExecutionPayloadParentBeaconBlockRootMismatch {
        expected: Box<H256>,
        actual: Box<H256>,
    },
    #[error("execution payload gas_limit mismatch (expected: {expected}, actual: {actual})")]
    ExecutionPayloadGasLimitMismatch { expected: Gas, actual: Gas },
    #[error("execution payload parent hash mismatch (expected: {expected:?}, actual: {actual:?})")]
    ExecutionPayloadParentHashMismatch {
        expected: Box<ExecutionBlockHash>,
        actual: Box<ExecutionBlockHash>,
    },
    #[error("execution payload prev randao mismatch (expected: {expected:?}, actual: {actual:?})")]
    ExecutionPayloadPrevRandaoMismatch {
        expected: Box<H256>,
        actual: Box<H256>,
    },
    #[error(
        "execution payload requests hash mismatch (expected: {expected:?}, actual: {actual:?})"
    )]
    ExecutionPayloadRequestsHashMismatch {
        expected: Box<H256>,
        actual: Box<H256>,
    },
    #[error("execution payload envelope slot mismatch: expected {expected}, actual {actual}")]
    ExecutionPayloadEnvelopeSlotMismatch { expected: Slot, actual: Slot },
    #[error(
        "execution payload envelope slot does not match the slot of its block: \
         block slot {block_slot}, envelope slot {envelope_slot}"
    )]
    ExecutionPayloadEnvelopeBlockSlotMismatch {
        block_slot: Slot,
        envelope_slot: Slot,
    },
    #[error("execution payload timestamp mismatch (expected: {expected}, actual: {actual})")]
    ExecutionPayloadTimestampMismatch {
        expected: UnixSeconds,
        actual: UnixSeconds,
    },
    #[error(
        "execution payload withdrawals root mismatch (expected: {expected:?}, actual: {actual:?})"
    )]
    ExecutionPayloadWithdrawalsHashMismatch {
        expected: Box<H256>,
        actual: Box<H256>,
    },
    #[error("execution payload has too many transactions: {in_payload} > {maximum}")]
    ExecutionPayloadTooManyTransactions { in_payload: u64, maximum: u64 },
    #[error("execution payload contains an empty transaction")]
    ExecutionPayloadEmptyTransaction,
    #[error("proposer preferences has invalid proposal slot: {signed_preferences:?}")]
    InvalidProposerPreferencesProposalSlot {
        signed_preferences: Arc<SignedProposerPreferences>,
    },
    #[error("proposer preferences has invalid dependent root: {signed_preferences:?}")]
    InvalidProposerPreferencesDependentRoot {
        signed_preferences: Arc<SignedProposerPreferences>,
    },
    #[error("proposer preferences has invalid signature: {signed_preferences:?}")]
    InvalidProposerPreferencesSignature {
        signed_preferences: Arc<SignedProposerPreferences>,
    },
    #[error("aggregate and proof has invalid signature: {aggregate_and_proof:?}")]
    InvalidAggregateAndProofSignature {
        aggregate_and_proof: Arc<SignedAggregateAndProof<P>>,
    },
    #[error("block has invalid execution payload")]
    InvalidExecutionPayload,
    #[error(
        "execution payload bid has invalid signature: {}",
        bid_summary(.payload_bid),
    )]
    InvalidExecutionPayloadBidSignature {
        payload_bid: Arc<SignedExecutionPayloadBid<P>>,
    },
    #[error("aggregate has invalid selection proof: {aggregate_and_proof:?}")]
    InvalidSelectionProof {
        aggregate_and_proof: Arc<SignedAggregateAndProof<P>>,
    },
    #[error("LMD GHOST vote is inconsistent with FFG vote target (attestation: {attestation:?})")]
    LmdGhostInconsistentWithFfgTarget { attestation: Arc<Attestation<P>> },
    #[error("merge block proposed before activation epoch: {block:?}")]
    MergeBlockBeforeActivationEpoch { block: Arc<SignedBeaconBlock<P>> },
    #[error("payload envelope's block is invalid (block root: {block_root:?})")]
    PayloadEnvelopeInvalidBlock { block_root: H256 },
    #[error(
        "payload envelope validation with pre-Gloas state: (envelope_slot: {envelope_slot}, state_slot: {state_slot})"
    )]
    PayloadEnvelopeWithPreGloasState {
        envelope_slot: Slot,
        state_slot: Slot,
    },
    #[error("validator {validator_index} is not a member of PTC at slot {slot}")]
    PayloadAttestationNotInCommittee {
        validator_index: ValidatorIndex,
        slot: Slot,
    },
    #[error("terminal PoW block has incorrect hash: {block:?}")]
    TerminalBlockHashMismatch { block: Arc<SignedBeaconBlock<P>> },
    #[error(
        "terminal PoW block did not reach terminal total difficulty \
         (block: {block:?}, pow_block: {pow_block:?})"
    )]
    TerminalTotalDifficultyNotReached {
        block: Arc<SignedBeaconBlock<P>>,
        pow_block: Box<PowBlock>,
    },
    #[error(
        "parent of terminal PoW block reached terminal total difficulty \
         (block: {block:?}, pow_block: {pow_block:?}, parent: {parent:?})"
    )]
    TerminalTotalDifficultyReachedByParent {
        block: Arc<SignedBeaconBlock<P>>,
        pow_block: Box<PowBlock>,
        parent: Box<PowBlock>,
    },
    #[error("too many blob KZG commitments (maximum: {maximum}, in_bid: {in_bid})")]
    TooManyBlobKzgCommitments { maximum: usize, in_bid: usize },
    #[error("validator is not an aggregator: {aggregate_and_proof:?}")]
    ValidatorNotAggregator {
        aggregate_and_proof: Arc<SignedAggregateAndProof<P>>,
    },
}

assert_eq_size!(Error<Mainnet>, [usize; 5]);

// A block carries its payload or, from Gloas, a bid. Errors raised before the proposer signature is
// checked can be caused by anyone, so they name the block without them.
fn block_summary<P: Preset>(block: &SignedBeaconBlock<P>) -> String {
    let message = block.message();

    format!(
        "slot: {}, proposer_index: {}, parent_root: {:?}, block_root: {:?}",
        message.slot(),
        message.proposer_index(),
        message.parent_root(),
        message.hash_tree_root(),
    )
}

// A sidecar carries a whole column with its proofs and, before Gloas, up to
// `MAX_BLOB_COMMITMENTS_PER_BLOCK` commitments. Anyone can send one that is rejected, so errors name
// it without them.
fn sidecar_summary<P: Preset>(data_column_sidecar: &DataColumnSidecar<P>) -> String {
    format!(
        "index: {}, slot: {}, beacon_block_root: {:?}, cells: {}, kzg_commitments: {:?}",
        data_column_sidecar.index(),
        data_column_sidecar.slot(),
        data_column_sidecar.beacon_block_root(),
        data_column_sidecar.column().len_usize(),
        data_column_sidecar
            .kzg_commitments()
            .map(SszList::len_usize),
    )
}

// A bid carries up to `MAX_BLOB_COMMITMENTS_PER_BLOCK` commitments.
// Anyone can send a bid that is rejected, so errors name it without them.
fn bid_summary<P: Preset>(payload_bid: &SignedExecutionPayloadBid<P>) -> String {
    let bid = &payload_bid.message;

    format!(
        "slot: {}, builder_index: {}, parent_block_root: {:?}, block_hash: {:?}, value: {}, \
         execution_payment: {}, blob_kzg_commitments: {}",
        bid.slot,
        bid.builder_index,
        bid.parent_block_root,
        bid.block_hash,
        bid.value,
        bid.execution_payment,
        bid.blob_kzg_commitments.len(),
    )
}

#[cfg(test)]
mod tests {
    use ssz::{ByteList, ContiguousList, ProgressiveList};
    use typenum::Unsigned as _;
    use types::{
        bellatrix::containers::{
            BeaconBlock as BellatrixBeaconBlock, BeaconBlockBody as BellatrixBeaconBlockBody,
            ExecutionPayload, SignedBeaconBlock as BellatrixSignedBeaconBlock,
        },
        deneb::primitives::KzgCommitment,
        fulu::containers::DataColumnSidecar as FuluDataColumnSidecar,
        gloas::containers::ExecutionPayloadBid,
        preset::Mainnet,
    };

    use super::*;

    // A block rejected before its signature is checked must not turn into a log line with its
    // payload.
    #[test]
    fn block_rejected_before_its_signature_is_logged_without_its_payload() {
        let transaction = ByteList::try_from(vec![0; 10_000]).expect("the transaction fits");

        let block = Arc::new(SignedBeaconBlock::<Mainnet>::from(
            BellatrixSignedBeaconBlock {
                message: BellatrixBeaconBlock {
                    proposer_index: 7,
                    body: BellatrixBeaconBlockBody {
                        execution_payload: ExecutionPayload {
                            transactions: Arc::new(
                                ContiguousList::try_from(vec![transaction])
                                    .expect("one transaction fits"),
                            ),
                            ..ExecutionPayload::default()
                        },
                        ..BellatrixBeaconBlockBody::default()
                    },
                    ..BellatrixBeaconBlock::default()
                }
                .into(),
                ..BellatrixSignedBeaconBlock::default()
            },
        ));

        let message = Error::BlockProposerUnexpected {
            block,
            expected_proposer_index: 8,
        }
        .to_string();

        assert!(message.len() < 400, "{} bytes: {message}", message.len());
        assert!(message.contains("proposer_index: 7"));
    }

    // A rejected bid must not turn into a log line with every commitment.
    #[test]
    fn rejected_bid_is_logged_without_its_commitments() {
        let commitments = <Mainnet as Preset>::MaxBlobCommitmentsPerBlock::USIZE;

        let payload_bid = Arc::new(SignedExecutionPayloadBid::<Mainnet> {
            message: ExecutionPayloadBid {
                blob_kzg_commitments: ProgressiveList::try_from(vec![
                    KzgCommitment::default();
                    commitments
                ])
                .expect("the list is at its limit"),
                ..ExecutionPayloadBid::default()
            },
            ..SignedExecutionPayloadBid::default()
        });

        let message = Error::ExecutionPayloadBidSelfBuild { payload_bid }.to_string();

        assert!(message.len() < 400, "{} bytes: {message}", message.len());
        assert!(message.contains(&format!("blob_kzg_commitments: {commitments}")));
    }

    // A rejected sidecar must not turn into a log line with every commitment.
    #[test]
    fn rejected_data_column_sidecar_is_logged_without_its_commitments() {
        let commitments = <Mainnet as Preset>::MaxBlobCommitmentsPerBlock::USIZE;

        let data_column_sidecar = Arc::new(DataColumnSidecar::Fulu(FuluDataColumnSidecar::<
            Mainnet,
        > {
            kzg_commitments: ContiguousList::try_from(vec![KzgCommitment::default(); commitments])
                .expect("the list is at its limit"),
            ..FuluDataColumnSidecar::default()
        }));

        let message = Error::DataColumnSidecarInvalid {
            data_column_sidecar,
        }
        .to_string();

        assert!(message.len() < 400, "{} bytes: {message}", message.len());
        assert!(message.contains(&format!("kzg_commitments: Some({commitments})")));
    }
}
