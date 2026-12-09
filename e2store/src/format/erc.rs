use core::{marker::PhantomData, str::FromStr};
use std::{io::SeekFrom, path::Path, sync::Arc};

use fs_err::tokio::File;
use futures::{Stream, stream};
use tokio::io::{AsyncRead, AsyncSeek};
use types::{combined::BeaconState, config::Config, preset::Preset};

use crate::{
    error::{EraNameError, ReadError},
    reader::E2Reader,
    record::{
        beacon_block::{CompressedSignedBlindedBeaconBlock, ErcBlock},
        beacon_state::CompressedBeaconState,
    },
};

pub struct ErcReader<P: Preset, R: AsyncRead + Unpin = File> {
    reader: E2Reader<R>,

    _marker: PhantomData<P>,
}

impl<P: Preset, R: AsyncRead + Unpin> ErcReader<P, R> {
    pub async fn new(reader: R, config: Arc<Config>) -> Result<Self, ReadError> {
        Ok(Self {
            reader: E2Reader::new(reader, config).await?,

            _marker: PhantomData,
        })
    }

    pub fn blocks(&mut self) -> impl Stream<Item = Result<ErcBlock<P>, ReadError>> {
        stream::unfold(self, |state| async move {
            state
                .reader
                .read_if::<CompressedSignedBlindedBeaconBlock<P>>()
                .await
                .transpose()
                .map(|value| (value.map(|b| b.0), state))
        })
    }
}

impl<P: Preset, R: AsyncRead + Unpin + AsyncSeek> ErcReader<P, R> {
    pub async fn state(&mut self) -> Result<BeaconState<P>, ReadError> {
        self.reader.seek(SeekFrom::End(0)).await?;
        let slot_index = self.reader.read_slot_index().await?;

        let state_offset = slot_index
            .index_of_slot(slot_index.starting_slot())
            .ok_or(ReadError::MissingOffset)?;

        self.reader.seek(SeekFrom::Current(state_offset)).await?;

        self.reader
            .read::<CompressedBeaconState<P>>()
            .await
            .map(|state| state.0)
    }
}

impl<P: Preset> ErcReader<P> {
    pub async fn open(path: impl AsRef<Path>, config: Arc<Config>) -> Result<Self, ReadError> {
        let file = File::open(path.as_ref()).await?;

        Self::new(file, config).await
    }
}

pub struct ErcFileName {
    pub network: String,
    pub era: u64,
    pub short_root: [u8; 4],
}

impl FromStr for ErcFileName {
    type Err = EraNameError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let name = s
            .strip_suffix(".erc")
            .ok_or(EraNameError::MissingExtension)?;

        let (start, short_root) = name
            .rsplit_once('-')
            .ok_or(EraNameError::MissingSeparator)?;

        let (network, era) = start
            .rsplit_once('-')
            .ok_or(EraNameError::MissingSeparator)?;

        let era = era.parse::<u64>()?;

        if short_root.len() != 8
            || !short_root
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(EraNameError::InvalidShortRoot);
        }

        let short_root = u32::from_str_radix(short_root, 16)
            .map_err(|_| EraNameError::InvalidShortRoot)?
            .to_be_bytes();

        Ok(Self {
            network: network.to_owned(),
            era,
            short_root,
        })
    }
}
