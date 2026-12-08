//! Chunking of aggregate proofs ([EIP-8529]).
//!
//! [EIP-8529]: https://github.com/ethereum/EIPs/blob/d8b7046df4a344907247bcc3c0c5fd82834cbf41/EIPS/eip-8529.md#chunking

use anyhow::{Result, ensure};
use sha2::{Digest as _, Sha256};
use ssz::{ContiguousVector, H256, MerkleTree, SszHash as _};
use try_from_iterator::TryFromIterator as _;
use typenum::Unsigned as _;
use types::{
    pq::{
        consts::TOTAL_PROOF_CHUNKS,
        containers::ProofChunk,
        primitives::{
            AttestationProof, Chunk, ChunkIndex, ProofChunkInclusionProofDepth, TotalProofChunks,
        },
    },
    preset::Preset,
};

use crate::{error::Error, predicates::is_valid_merkle_branch};

/// `compute_proof_chunks`, given the serialized proof.
pub fn compute_proof_chunks(proof: &[u8]) -> Result<Vec<Chunk>> {
    chunk_slices(proof)
        .map(|slice| Chunk::try_from(slice.to_vec()).map_err(Into::into))
        .collect()
}

/// `compute_proof_chunks_root`, given the serialized proof.
pub fn compute_proof_chunks_root(proof: &[u8]) -> Result<H256> {
    leaves_root(chunk_slices(proof).map(hash_chunk))
}

/// The `ProofChunk` of every chunk of the serialized `proof`, in index order, and the
/// `proof_chunks_root` their inclusion proofs verify against.
pub fn build_proof_chunks(proof: &[u8]) -> Result<(Vec<ProofChunk>, H256)> {
    let chunks = compute_proof_chunks(proof)?;
    let leaves = chunks
        .iter()
        .map(|chunk| hash_chunk(chunk.as_bytes()))
        .collect::<Vec<_>>();
    let root = leaves_root(leaves.iter().copied())?;

    let depth = ProofChunkInclusionProofDepth::USIZE;

    let mut merkle_tree = MerkleTree::<ProofChunkInclusionProofDepth>::default();
    let branches = merkle_tree.extend_and_construct_proofs(
        leaves,
        0..TOTAL_PROOF_CHUNKS,
        0..TOTAL_PROOF_CHUNKS,
    );

    let proof_chunks = chunks
        .into_iter()
        .zip(branches)
        .enumerate()
        .map(|(index, (chunk, branch))| {
            // The last node of `branch` is the length mix-in, which a vector does not have.
            let chunk_inclusion_proof =
                ContiguousVector::try_from_iter(branch.into_iter().take(depth))?;

            Ok(ProofChunk {
                index: ChunkIndex::try_from(index)?,
                chunk,
                chunk_inclusion_proof,
            })
        })
        .collect::<Result<_>>()?;

    Ok((proof_chunks, root))
}

/// `verify_proof_chunk_inclusion_proof`
///
/// Only the low `PROOF_CHUNK_INCLUSION_PROOF_DEPTH` bits of the index are checked.
/// Callers must check that it is less than `TOTAL_PROOF_CHUNKS`.
#[must_use]
pub fn verify_proof_chunk_inclusion_proof(
    proof_chunk: &ProofChunk,
    proof_chunks_root: H256,
) -> bool {
    is_valid_merkle_branch(
        hash_chunk(proof_chunk.chunk.as_bytes()),
        proof_chunk.chunk_inclusion_proof.iter().copied(),
        proof_chunk.index.into(),
        proof_chunks_root,
    )
}

/// Concatenates all chunks of a proof, in index order.
///
/// Fails unless each chunk has the length `compute_proof_chunks` gives it, which the EIP allows in
/// place of recomputing `proof_chunks_root` after reconstruction.
pub fn proof_from_chunks<'chunks, P: Preset>(
    chunks: impl IntoIterator<Item = &'chunks Chunk>,
) -> Result<AttestationProof<P>> {
    let chunks = chunks.into_iter().collect::<Vec<_>>();

    ensure!(
        chunks.len() == TOTAL_PROOF_CHUNKS,
        Error::ProofChunksNotCanonical,
    );

    let data = chunks
        .iter()
        .flat_map(|chunk| chunk.as_bytes())
        .copied()
        .collect::<Vec<_>>();

    ensure!(
        chunk_slices(&data)
            .zip(&chunks)
            .all(|(slice, chunk)| slice.len() == chunk.as_bytes().len()),
        Error::ProofChunksNotCanonical,
    );

    AttestationProof::<P>::try_from(data).map_err(Into::into)
}

fn chunk_slices(data: &[u8]) -> impl Iterator<Item = &[u8]> {
    let chunk_size = data.len().div_ceil(TOTAL_PROOF_CHUNKS);

    (0..TOTAL_PROOF_CHUNKS).map(move |index| {
        let start = index.saturating_mul(chunk_size).min(data.len());
        let end = start.saturating_add(chunk_size).min(data.len());
        data.get(start..end).unwrap_or_default()
    })
}

fn hash_chunk(chunk: &[u8]) -> H256 {
    H256(Sha256::digest(chunk).into())
}

fn leaves_root(leaves: impl IntoIterator<Item = H256>) -> Result<H256> {
    Ok(ContiguousVector::<H256, TotalProofChunks>::try_from_iter(leaves)?.hash_tree_root())
}

#[cfg(test)]
mod tests {
    use ssz::{BitList, ContiguousList, SszWrite as _};
    use types::{
        pq::{
            consts::{MAX_AGGREGATE_PIECE_SIZE, MAX_SIGNED_AGGREGATE_HEADER_SIZE},
            containers::{
                AggregateHeader, AggregateId, AggregatePiece, Attestation, SignedAggregateHeader,
            },
        },
        preset::Mainnet,
    };
    use xmss::XmssSignature;

    use super::*;

    fn proof(length: usize) -> AttestationProof<Mainnet> {
        (0..=250_u8)
            .cycle()
            .take(length)
            .collect::<Vec<_>>()
            .try_into()
            .expect("length is within MAX_STARK_PROOF_SIZE")
    }

    #[test]
    fn max_proof_chunk_size_matches_max_stark_proof_size() {
        assert_eq!(
            types::pq::primitives::MaxProofChunkSize::USIZE,
            <Mainnet as Preset>::MaxStarkProofSize::USIZE / TOTAL_PROOF_CHUNKS,
        );
        assert_eq!(TotalProofChunks::USIZE, TOTAL_PROOF_CHUNKS);
        assert_eq!(
            1 << ProofChunkInclusionProofDepth::USIZE,
            TOTAL_PROOF_CHUNKS
        );
        assert_eq!(MAX_SIGNED_AGGREGATE_HEADER_SIZE, 6683);
    }

    #[test]
    fn chunks_reassemble_into_the_proof() -> Result<()> {
        for length in [0, 1, 63, 64, 65, 129, 200_000, 1 << 20] {
            let proof = proof(length);
            let chunks = compute_proof_chunks(proof.as_bytes())?;

            assert_eq!(chunks.len(), TOTAL_PROOF_CHUNKS);
            assert_eq!(proof_from_chunks::<Mainnet>(&chunks)?, proof);
        }

        Ok(())
    }

    #[test]
    fn chunk_size_matches_the_eip_example() -> Result<()> {
        let chunks = compute_proof_chunks(proof(200_000).as_bytes())?;

        assert!(chunks.iter().all(|chunk| chunk.as_bytes().len() == 3125));

        Ok(())
    }

    #[test]
    fn trailing_chunks_are_empty_and_unpadded() -> Result<()> {
        // 65 bytes split into chunks of 2: 32 full chunks, one of 1 byte, 31 empty.
        let lengths = compute_proof_chunks(proof(65).as_bytes())?
            .iter()
            .map(|chunk| chunk.as_bytes().len())
            .collect::<Vec<_>>();

        assert_eq!(lengths[..32], [2; 32]);
        assert_eq!(lengths[32], 1);
        assert_eq!(lengths[33..], [0; 31]);

        Ok(())
    }

    #[test]
    fn non_canonical_splits_are_rejected() -> Result<()> {
        let mut chunks = compute_proof_chunks(proof(200).as_bytes())?;
        let moved = chunks[0].as_bytes()[..1].to_vec();

        chunks[0] = Chunk::try_from(chunks[0].as_bytes()[1..].to_vec())?;
        chunks[1] = Chunk::try_from([moved, chunks[1].as_bytes().to_vec()].concat())?;

        proof_from_chunks::<Mainnet>(&chunks).expect_err("chunks are not split canonically");
        proof_from_chunks::<Mainnet>(&chunks[1..]).expect_err("a chunk is missing");

        Ok(())
    }

    #[test]
    fn every_chunk_verifies_against_the_root() -> Result<()> {
        for length in [0, 1, 65, 200_000] {
            let proof = proof(length);
            let (proof_chunks, root) = build_proof_chunks(proof.as_bytes())?;

            assert_eq!(root, compute_proof_chunks_root(proof.as_bytes())?);
            assert_eq!(proof_chunks.len(), TOTAL_PROOF_CHUNKS);

            for (index, proof_chunk) in proof_chunks.iter().enumerate() {
                assert_eq!(usize::from(proof_chunk.index), index);
                assert!(verify_proof_chunk_inclusion_proof(proof_chunk, root));
            }
        }

        Ok(())
    }

    #[test]
    fn tampered_chunks_do_not_verify() -> Result<()> {
        let (proof_chunks, root) = build_proof_chunks(proof(200_000).as_bytes())?;

        let mut wrong_data = proof_chunks[5].clone();
        wrong_data.chunk = proof_chunks[6].chunk.clone();

        let mut wrong_index = proof_chunks[5].clone();
        wrong_index.index = 6;

        assert!(!verify_proof_chunk_inclusion_proof(&wrong_data, root));
        assert!(!verify_proof_chunk_inclusion_proof(&wrong_index, root));
        assert!(!verify_proof_chunk_inclusion_proof(
            &proof_chunks[5],
            H256::zero()
        ));

        Ok(())
    }

    // The sizes the EIP states in its Commitment and Messages sections.
    #[test]
    fn encoded_sizes_match_the_eip() -> Result<()> {
        let header = |attesters| SignedAggregateHeader::<Mainnet> {
            message: AggregateHeader {
                aggregator_index: 0,
                aggregate: Attestation {
                    aggregation_bits: BitList::with_length(attesters).into(),
                    ..Attestation::default()
                },
                proof_chunks_root: H256::zero(),
            },
            signature: XmssSignature::default(),
        };

        // `aggregation_bits` is progressive, so the bound is the one PQ validation enforces.
        let largest_header = header(
            <Mainnet as Preset>::MaxValidatorsPerCommittee::USIZE
                * <Mainnet as Preset>::MaxCommitteesPerSlotPq::USIZE,
        );

        let (mut proof_chunks, _) = build_proof_chunks(proof(1 << 20).as_bytes())?;

        let largest_piece = AggregatePiece {
            signed_header: ContiguousList::try_from(vec![largest_header.clone()])?,
            chunk: proof_chunks.swap_remove(0),
        };

        let id = AggregateId {
            slot: 0,
            aggregator_index: 0,
            header_root: H256::zero(),
        };

        assert_eq!(header(2048).to_ssz()?.len(), 2843);
        assert_eq!(
            largest_header.to_ssz()?.len(),
            MAX_SIGNED_AGGREGATE_HEADER_SIZE
        );
        assert_eq!(largest_piece.to_ssz()?.len(), MAX_AGGREGATE_PIECE_SIZE);
        assert_eq!(id.to_ssz()?.len(), 48);

        Ok(())
    }

    // The tree over the chunk hashes is the SSZ tree of a `Vector[Bytes32, TOTAL_PROOF_CHUNKS]`.
    #[test]
    fn root_matches_a_manual_merkleization() -> Result<()> {
        let proof = proof(1000);

        let mut level = chunk_slices(proof.as_bytes())
            .map(hash_chunk)
            .collect::<Vec<_>>();

        while level.len() > 1 {
            level = level
                .as_chunks::<2>()
                .0
                .iter()
                .map(|[left, right]| hashing::hash_256_256(*left, *right))
                .collect();
        }

        assert_eq!(compute_proof_chunks_root(proof.as_bytes())?, level[0]);

        Ok(())
    }
}
