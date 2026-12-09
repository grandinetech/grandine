pub mod beacon_block;
pub mod beacon_state;
pub mod slot_index;
pub mod version;

use core::fmt::{self, Display};

use types::config::Config;

use crate::error::{ReadError, WriteError};

#[derive(Debug, Clone)]
pub struct Record {
    pub kind: RecordKind,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordKind {
    Empty,
    CompressedSignedBeaconBlock,
    CompressedBeaconState,
    CompressedHeader,
    CompressedHeaderWithProof,
    CompressedBody,
    CompressedReceipts,
    TotalDifficulty,
    Accumulator,
    CompressedAccount,
    CompressedStorage,
    CompressedSlimReceipts,
    Proof,
    CompressedBlobsAndProofs,
    CompressedSignedBlindedBeaconBlock,
    Version,
    BlockIndex,
    DynamicBlockIndex,
    SlotIndex,
    Unknown([u8; 2]),
}

impl Display for RecordKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:#06x}", u16::from_be_bytes((*self).into()))
    }
}

impl From<[u8; 2]> for RecordKind {
    fn from(value: [u8; 2]) -> Self {
        match value {
            [0x00, 0x00] => Self::Empty,
            [0x01, 0x00] => Self::CompressedSignedBeaconBlock,
            [0x02, 0x00] => Self::CompressedBeaconState,
            [0x03, 0x00] => Self::CompressedHeader,
            [0x03, 0x01] => Self::CompressedHeaderWithProof,
            [0x04, 0x00] => Self::CompressedBody,
            [0x05, 0x00] => Self::CompressedReceipts,
            [0x06, 0x00] => Self::TotalDifficulty,
            [0x07, 0x00] => Self::Accumulator,
            [0x08, 0x00] => Self::CompressedAccount,
            [0x09, 0x00] => Self::CompressedStorage,
            [0x0a, 0x00] => Self::CompressedSlimReceipts,
            [0x0b, 0x00] => Self::Proof,
            [0x0c, 0x00] => Self::CompressedBlobsAndProofs,
            [0x0d, 0x00] => Self::CompressedSignedBlindedBeaconBlock,
            [0x65, 0x32] => Self::Version,
            [0x66, 0x32] => Self::BlockIndex,
            [0x67, 0x32] => Self::DynamicBlockIndex,
            [0x69, 0x32] => Self::SlotIndex,

            other => Self::Unknown(other),
        }
    }
}

impl From<RecordKind> for [u8; 2] {
    fn from(kind: RecordKind) -> Self {
        match kind {
            RecordKind::Empty => [0x00, 0x00],
            RecordKind::CompressedSignedBeaconBlock => [0x01, 0x00],
            RecordKind::CompressedBeaconState => [0x02, 0x00],
            RecordKind::CompressedHeader => [0x03, 0x00],
            RecordKind::CompressedHeaderWithProof => [0x03, 0x01],
            RecordKind::CompressedBody => [0x04, 0x00],
            RecordKind::CompressedReceipts => [0x05, 0x00],
            RecordKind::TotalDifficulty => [0x06, 0x00],
            RecordKind::Accumulator => [0x07, 0x00],
            RecordKind::CompressedAccount => [0x08, 0x00],
            RecordKind::CompressedStorage => [0x09, 0x00],
            RecordKind::CompressedSlimReceipts => [0x0a, 0x00],
            RecordKind::Proof => [0x0b, 0x00],
            RecordKind::CompressedBlobsAndProofs => [0x0c, 0x00],
            RecordKind::CompressedSignedBlindedBeaconBlock => [0x0d, 0x00],
            RecordKind::Version => [0x65, 0x32],
            RecordKind::BlockIndex => [0x66, 0x32],
            RecordKind::DynamicBlockIndex => [0x67, 0x32],
            RecordKind::SlotIndex => [0x69, 0x32],

            RecordKind::Unknown(other) => other,
        }
    }
}

pub trait TypedRecord: Sized {
    fn decode(record: &Record, config: &Config) -> Result<Self, ReadError>;

    fn encode(self) -> Result<Record, WriteError>;
}
