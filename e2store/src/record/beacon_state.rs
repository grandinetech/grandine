use std::io::{Read as _, Write as _};

use snap::write::FrameEncoder;
use ssz::{SszRead, SszWrite as _};
use types::{combined::BeaconState, config::Config, preset::Preset};

use crate::{
    error::WriteError,
    record::{ReadError, Record, RecordKind, TypedRecord},
};

#[derive(Debug, Clone)]
pub struct CompressedBeaconState<P: Preset>(pub BeaconState<P>);

impl<P: Preset> TypedRecord for CompressedBeaconState<P> {
    fn decode(record: &Record, config: &Config) -> Result<Self, ReadError> {
        if record.kind == RecordKind::CompressedBeaconState {
            let mut decompressed = Vec::new();
            snap::read::FrameDecoder::new(record.data.as_slice()).read_to_end(&mut decompressed)?;

            BeaconState::<P>::from_ssz(config, &decompressed)
                .map(Self)
                .map_err(Into::into)
        } else {
            Err(ReadError::WrongKind {
                expected: RecordKind::CompressedBeaconState,
                actual: record.kind,
            })
        }
    }

    fn encode(self) -> Result<Record, WriteError> {
        let mut buffer = Vec::new();
        let mut encoder = FrameEncoder::new(&mut buffer);
        let ssz = self.0.to_ssz()?;

        encoder.write_all(&ssz)?;
        drop(encoder);

        Ok(Record {
            kind: RecordKind::CompressedBeaconState,
            data: buffer,
        })
    }
}
