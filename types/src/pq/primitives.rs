use ssz::{ByteList, ContiguousVector, ProgressiveList};
use typenum::{U6, U32, U64, U16384};

use crate::{
    phase0::primitives::{H256, ValidatorIndex},
    preset::{Preset, PtcWindowLength},
};

/// A leaf of the tree under a validator's VRF root, followed by the leaf's Merkle branch
/// (`VRF_TREE_DEPTH + 1` = 32 entries).
pub type VrfProof = ContiguousVector<H256, U32>;

/// A STARK proof of the XMSS signatures of attestations.
pub type AttestationProof<P> = ByteList<<P as Preset>::MaxStarkProofSize>;

/// `TOTAL_PROOF_CHUNKS`.
pub type TotalProofChunks = U64;

/// `PROOF_CHUNK_INCLUSION_PROOF_DEPTH`.
pub type ProofChunkInclusionProofDepth = U6;

/// `MAX_PROOF_CHUNK_SIZE`: `MAX_STARK_PROOF_SIZE // TOTAL_PROOF_CHUNKS`.
pub type MaxProofChunkSize = U16384;

/// `ChunkIndex`.
pub type ChunkIndex = u8;

/// `Chunk`: a contiguous slice of a serialized [`AttestationProof`].
pub type Chunk = ByteList<MaxProofChunkSize>;

/// The aggregators of a beacon committee.
pub type AggregationCommittee = ProgressiveList<ValidatorIndex>;

/// The aggregation committee of each beacon committee of a slot, in committee order.
pub type AggregationCommittees = ProgressiveList<AggregationCommittee>;

/// The aggregation committees of the previous, current, and lookahead epochs.
///
/// Same length as the PTC window: `(MIN_SEED_LOOKAHEAD + 2) * SLOTS_PER_EPOCH`.
pub type AggregationCommitteeWindow<P> =
    ContiguousVector<AggregationCommittees, PtcWindowLength<P>>;
