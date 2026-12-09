use std::{io::SeekFrom, marker::PhantomData, ops::Range, path::Path, str::FromStr, sync::Arc};

use futures::{Stream, stream};
use tokio::{
    fs::File,
    io::{AsyncRead, AsyncSeek, AsyncWrite},
};
use typenum::Unsigned as _;
use types::{
    combined::{BeaconState, SignedBeaconBlock},
    config::Config,
    preset::{Preset, SlotsPerHistoricalRoot},
    traits::{BeaconState as _, SignedBeaconBlock as _},
};

use crate::{
    error::{EraNameError, ReadError, WriteError},
    reader::E2Reader,
    record::{
        beacon_block::CompressedSignedBeaconBlock, beacon_state::CompressedBeaconState,
        slot_index::SlotIndex, version::Version,
    },
    writer::E2Writer,
};

pub struct EraReader<P: Preset, R: AsyncRead + Unpin = File> {
    reader: E2Reader<R>,
    block_slots: Range<u64>,

    _marker: PhantomData<P>,
}

impl<P: Preset, R: AsyncRead + Unpin> EraReader<P, R> {
    pub async fn new(reader: R, config: Arc<Config>) -> Result<Self, ReadError> {
        Ok(Self {
            reader: E2Reader::new(reader, config).await?,
            block_slots: 0..u64::MAX,

            _marker: PhantomData,
        })
    }

    pub async fn blocks(&mut self) -> impl Stream<Item = Result<SignedBeaconBlock<P>, ReadError>> {
        let expected = self.block_slots.clone();

        stream::unfold((self, expected), |(state, expected)| async move {
            let block = match state
                .reader
                .read_if::<CompressedSignedBeaconBlock<P>>()
                .await
                .transpose()?
            {
                Ok(block) => block.0,
                Err(error) => return Some((Err(error), (state, expected))),
            };

            let actual = block.message().slot();

            if !expected.contains(&actual) {
                let error = ReadError::UnexpectedBlockSlot { expected, actual };

                return Some((Err(error), (state, actual..actual)));
            }

            Some((Ok(block), (state, actual.saturating_add(1)..expected.end)))
        })
    }
}

impl<P: Preset, R: AsyncRead + Unpin + AsyncSeek> EraReader<P, R> {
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

impl<P: Preset> EraReader<P> {
    pub async fn open(path: impl AsRef<Path>, config: Arc<Config>) -> Result<Self, ReadError> {
        let file = File::open(path).await?;
        let mut era_reader = Self::new(file, config).await?;
        let reader = &mut era_reader.reader;

        reader.seek(SeekFrom::End(0)).await?;

        let state_index = reader.read_slot_index().await?;

        if state_index.indices.len() != 1 {
            return Err(ReadError::SlotIndexCountMismatch {
                expected: 1,
                actual: state_index.indices.len(),
            });
        }

        if let Some(block_start) = state_index
            .starting_slot
            .checked_sub(SlotsPerHistoricalRoot::<P>::U64)
        {
            let block_index = reader.read_slot_index().await?;

            if block_index.starting_slot != block_start {
                return Err(ReadError::SlotIndexStartMismatch {
                    expected: block_start,
                    actual: block_index.starting_slot,
                });
            }

            if block_index.indices.len() != SlotsPerHistoricalRoot::<P>::USIZE {
                return Err(ReadError::SlotIndexCountMismatch {
                    expected: SlotsPerHistoricalRoot::<P>::USIZE,
                    actual: block_index.indices.len(),
                });
            }
        }

        reader.seek(SeekFrom::Start(0)).await?;
        reader.read::<Version>().await?;

        era_reader.block_slots = state_index
            .starting_slot
            .saturating_sub(SlotsPerHistoricalRoot::<P>::U64)
            ..state_index.starting_slot;

        Ok(era_reader)
    }
}

pub struct EraWriter<P: Preset, W: AsyncWrite + AsyncSeek + Unpin> {
    writer: E2Writer<W>,

    start_slot: u64,
    indices: Vec<u64>,

    _marker: PhantomData<P>,
}

impl<P: Preset, W: AsyncWrite + AsyncSeek + Unpin> EraWriter<P, W> {
    pub async fn new(writer: W, start_slot: u64) -> Result<Self, WriteError> {
        Ok(Self {
            writer: E2Writer::new(writer).await?,

            start_slot,
            indices: vec![0; 8192],

            _marker: PhantomData,
        })
    }

    pub async fn add_block(&mut self, block: SignedBeaconBlock<P>) -> Result<(), WriteError> {
        let pos = self.writer.position().await?;

        let header = block.to_header();

        let index =
            header
                .message
                .slot
                .checked_sub(self.start_slot)
                .ok_or(WriteError::SlotOutOfRange {
                    slot: header.message.slot,
                    range: self.start_slot..self.start_slot + 8192,
                })?;

        let index: usize = index.try_into().or(Err(WriteError::SlotOutOfRange {
            slot: header.message.slot,
            range: self.start_slot..self.start_slot + 8192,
        }))?;

        if index > self.indices.len() {
            return Err(WriteError::SlotOutOfRange {
                slot: header.message.slot,
                range: self.start_slot..self.start_slot + 8192,
            });
        }

        self.indices[index] = pos;

        self.writer.write(CompressedSignedBeaconBlock(block)).await
    }

    pub async fn finish(mut self, state: BeaconState<P>) -> Result<(), WriteError> {
        assert!(state.slot() == self.start_slot + 8192);

        let state_pos = self.writer.position().await?;

        self.writer.write(CompressedBeaconState(state)).await?;

        let index_pos = self.writer.position().await?;

        let indices = self
            .indices
            .into_iter()
            .map(|index| {
                if index == 0 {
                    Ok(0)
                } else {
                    index
                        .checked_signed_diff(index_pos)
                        .ok_or(WriteError::ArithmeticOverflow)
                }
            })
            .collect::<Result<_, _>>()?;

        self.writer
            .write(SlotIndex {
                starting_slot: self.start_slot,
                indices,
            })
            .await?;

        let index_pos = self.writer.position().await?;

        self.writer
            .write(SlotIndex {
                starting_slot: self.start_slot + 8192,
                indices: vec![
                    state_pos
                        .checked_signed_diff(index_pos)
                        .ok_or(WriteError::ArithmeticOverflow)?,
                ],
            })
            .await
    }
}

pub struct EraFileName {
    pub network: String,
    pub era: u64,
    pub short_root: [u8; 4],
}

impl FromStr for EraFileName {
    type Err = EraNameError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let name = s
            .strip_suffix(".era")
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
