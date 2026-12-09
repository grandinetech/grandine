use std::{io::SeekFrom, sync::Arc};

use futures::StreamExt;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncSeek, AsyncSeekExt as _};
use tokio_util::codec::FramedRead;
use types::config::Config;

use crate::{
    codec::E2StoreCodec,
    error::ReadError,
    record::{Record, TypedRecord, slot_index::SlotIndex, version::Version},
};

/// Reader for [e2store] file format.
///
/// The implementation is generic over any AsyncRead-implementing object,
/// although in practice only File is used. The generic implementation was made
/// to support decoding streamed responses from server on the fly, although
/// implementation is relatively large for this optimization, and has a ton of
/// edge cases.
///
/// [e2store]: https://github.com/status-im/nimbus-eth2/blob/613f4a9a50c9c4bd8568844eaffb3ac15d067e56/docs/e2store.md
pub struct E2Reader<R: AsyncRead + Unpin> {
    config: Arc<Config>,
    reader: FramedRead<R, E2StoreCodec>,
    peeked: Option<Record>,
}

impl<R: AsyncRead + Unpin> E2Reader<R> {
    pub async fn new(reader: R, config: Arc<Config>) -> Result<Self, ReadError> {
        let mut instance = Self {
            config,
            reader: FramedRead::new(reader, E2StoreCodec),
            peeked: None,
        };

        instance.read::<Version>().await.map(|_| instance)
    }

    pub async fn read<T: TypedRecord>(&mut self) -> Result<T, ReadError> {
        let record = if let Some(peeked) = self.peeked.take() {
            peeked
        } else {
            self.reader
                .next()
                .await
                .unwrap_or(Err(ReadError::UnexpectedEof))?
        };

        T::decode(&record, &self.config)
    }

    pub async fn read_if<T: TypedRecord>(&mut self) -> Result<Option<T>, ReadError> {
        let next = match self.peeked.take() {
            Some(value) => value,
            None if let Some(next) = self.reader.next().await => next?,
            None => return Ok(None),
        };

        match T::decode(&next, &self.config) {
            Ok(v) => Ok(Some(v)),
            Err(ReadError::WrongKind { .. }) => {
                self.peeked = Some(next);
                Ok(None)
            }
            Err(error) => Err(error),
        }
    }
}

impl<R: AsyncRead + AsyncSeek + Unpin> E2Reader<R> {
    pub async fn seek(&mut self, pos: SeekFrom) -> Result<u64, ReadError> {
        self.peeked = None;
        self.reader.read_buffer_mut().clear();
        self.reader.get_mut().seek(pos).await.map_err(Into::into)
    }

    pub async fn read_slot_index(&mut self) -> Result<SlotIndex, ReadError> {
        let record_end = self.reader.get_mut().stream_position().await?;

        self.seek(SeekFrom::Current(-8)).await?;

        let mut buf = [0u8; size_of::<u64>()];
        self.reader.get_mut().read_exact(&mut buf).await?;
        let count = u64::from_le_bytes(buf);

        let offset = count
            .checked_mul(size_of::<i64>() as u64)
            .ok_or(ReadError::ArithmeticOverflow)?;
        let offset = offset
            .checked_add(24)
            .ok_or(ReadError::ArithmeticOverflow)?;
        let record_start = record_end
            .checked_sub(offset)
            .ok_or(ReadError::ArithmeticOverflow)?;

        self.seek(SeekFrom::Start(record_start)).await?;

        let entry = self.read::<SlotIndex>().await?;

        // place cursor back to the start of record, in case caller wants to
        // read one more index, that goes before this one
        self.seek(SeekFrom::Start(record_start)).await?;

        Ok(entry)
    }
}
