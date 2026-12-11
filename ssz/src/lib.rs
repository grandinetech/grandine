// These are re-exported primarily to make `ssz_derive` work without additional dependencies.
pub use ethereum_types::H256;
pub use hashing;
pub use ssz_derive::Ssz;
pub use typenum::U1;

pub use crate::{
    bit_list::BitList,
    bit_vector::BitVector,
    bundle_size::BundleSize,
    byte_list::ByteList,
    byte_vector::ByteVector,
    consts::{BYTES_PER_LENGTH_OFFSET, Endianness, Offset},
    contiguous_list::ContiguousList,
    contiguous_vector::ContiguousVector,
    cursor::{SszContainerCursor, SszCursor},
    dynamic_list::DynamicList,
    error::{IndexError, PushError, ReadError, WriteError},
    hc::Hc,
    incomplete_persistent_vector::IncompletePersistentVector,
    list::{SszBitList, SszList, SszListMut},
    merkle_tree::{
        MerkleTree, ProgressiveMerkleTree, ProofWithLength, mix_in_active_fields, mix_in_length,
    },
    persistent_list::PersistentList,
    persistent_progressive_list::PersistentProgressiveList,
    persistent_vector::PersistentVector,
    porcelain::{SszContainer, SszHash, SszNavigable, SszRead, SszReadDefault, SszSize, SszWrite},
    progressive_bit_list::ProgressiveBitList,
    progressive_byte_list::ProgressiveByteList,
    progressive_list::ProgressiveList,
    shared::{
        read_list, read_offset_unchecked, saturating_usize, subslice, write_list, write_offset,
    },
    size::Size,
    type_level::{
        BitVectorBits, ByteVectorBytes, BytesToDepth, ContiguousVectorElements, FitsInU64,
        IncompletePersistentVectorElements, MerkleBits, MerkleElements, MinimumBundleSize,
        PersistentVectorElements, ProofSize, UnhashedBundleSize, Unlimited,
    },
    uint256::Uint256,
    zero_default::ZeroDefault,
};

// zkVM guests never compress, and zstd is a C library they would otherwise have to cross-compile.
#[cfg(not(target_os = "zkvm"))]
pub use crate::compressed::Compressed;

mod arrays;
mod basic;
mod bit_list;
mod bit_vector;
mod bundle_size;
mod byte_list;
mod byte_vector;
#[cfg(not(target_os = "zkvm"))]
mod compressed;
mod consts;
mod contiguous_list;
mod contiguous_vector;
mod cursor;
mod dynamic_list;
mod error;
mod hc;
mod incomplete_persistent_vector;
mod iter;
mod list;
mod merkle_tree;
mod negative;
mod option;
mod persistent_list;
mod persistent_progressive_list;
mod persistent_vector;
mod pointers;
mod porcelain;
mod progressive_bit_list;
mod progressive_byte_list;
mod progressive_list;
mod shared;
mod size;
mod type_level;
mod uint256;
mod zero_default;

#[cfg(test)]
mod spec_tests;
