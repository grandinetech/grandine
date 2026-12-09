use core::{num::ParseIntError, ops::Range};

use thiserror::Error;
use tokio::io;

use crate::record::RecordKind;

#[derive(Debug, Error)]
pub enum ReadError {
    #[error("io error occurred")]
    IoError(#[from] io::Error),

    #[error("record size {size} does not fit in usize")]
    DoesNotFitInUsize { size: u64 },

    #[error("expected record to be no more than {maximum} bytes, found {actual} bytes")]
    RecordTooLarge { maximum: usize, actual: usize },

    #[error("expected record to be at least {minimum} bytes, found {actual} bytes")]
    RecordTooSmall { minimum: usize, actual: usize },

    #[error("expected record to be {expected} bytes, found {actual} bytes")]
    RecordLengthMismatch { expected: usize, actual: usize },

    #[error("unable to read the data, because offset is missing")]
    MissingOffset,

    #[error("expected slot index to start at slot {expected}, found {actual}")]
    SlotIndexStartMismatch { expected: u64, actual: u64 },

    #[error("expected slot index to have {expected} entries, found {actual}")]
    SlotIndexCountMismatch { expected: usize, actual: usize },

    #[error("expected block slot in {expected:?}, found {actual}")]
    UnexpectedBlockSlot { expected: Range<u64>, actual: u64 },

    #[error("provided data caused arithmetic overflow")]
    ArithmeticOverflow,

    #[error("expected record of type {expected} but got {actual}")]
    WrongKind {
        expected: RecordKind,
        actual: RecordKind,
    },

    #[error("expected a record but reached end of file")]
    UnexpectedEof,

    #[error("type expects data of length 0, but actual payload was not empty")]
    DataNotEmpty,

    #[error("expected to be valid snappy-compressed value")]
    SnappyDecompressionError(#[from] snap::Error),

    #[error("expected to be valid ssz-encoded data")]
    SszDecodeError(#[from] ssz::ReadError),

    #[error("stream has terminated, no more data is present")]
    StreamTerminated,
}

#[derive(Debug, Error)]
pub enum WriteError {
    #[error("io error occurred")]
    IoError(#[from] io::Error),

    #[error("records longer than {maximum} bytes can't be encoded ({actual} bytes)")]
    RecordTooLarge { maximum: usize, actual: usize },

    #[error("failed to encode payload via ssz")]
    SszEncodeError(#[from] ssz::WriteError),

    #[error("tried to write slot which is out of range for this chunk")]
    SlotOutOfRange { slot: u64, range: Range<u64> },

    #[error("provided data caused arithmetic overflow")]
    ArithmeticOverflow,
}

#[derive(Debug, Error)]
pub enum EraNameError {
    #[error("file name must end with .era")]
    MissingExtension,

    #[error("file name must have the form <network>-<era>-<short root>.era")]
    MissingSeparator,

    #[error("era number must be a valid integer")]
    InvalidEra(#[from] ParseIntError),

    #[error("short root must be 8 lowercase hex digits")]
    InvalidShortRoot,
}
