use types::config::Config;

use crate::{
    error::{ReadError, WriteError},
    record::{Record, RecordKind, TypedRecord},
};

pub struct Version;

impl TypedRecord for Version {
    fn decode(record: &Record, _config: &Config) -> Result<Self, ReadError> {
        match record {
            Record {
                kind: RecordKind::Version,
                data,
            } if data.is_empty() => Ok(Self),

            Record {
                kind: RecordKind::Version,
                ..
            } => Err(ReadError::DataNotEmpty),

            Record { kind, .. } => Err(ReadError::WrongKind {
                expected: RecordKind::Version,
                actual: *kind,
            }),
        }
    }

    fn encode(self) -> Result<Record, WriteError> {
        Ok(Record {
            kind: RecordKind::Version,
            data: Vec::new(),
        })
    }
}
