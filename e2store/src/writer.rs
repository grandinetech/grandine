use futures::SinkExt;
use tokio::io::{AsyncSeek, AsyncSeekExt, AsyncWrite};
use tokio_util::codec::FramedWrite;

use crate::{
    codec::E2StoreCodec,
    error::WriteError,
    record::{TypedRecord, version::Version},
};

pub struct E2Writer<W: AsyncWrite + Unpin> {
    writer: FramedWrite<W, E2StoreCodec>,
}

impl<R: AsyncWrite + Unpin> E2Writer<R> {
    pub async fn new(writer: R) -> Result<Self, WriteError> {
        let mut instance = Self {
            writer: FramedWrite::new(writer, E2StoreCodec),
        };

        instance.write(Version).await.map(|()| instance)
    }

    pub async fn write<T: TypedRecord>(&mut self, record: T) -> Result<(), WriteError> {
        let record = record.encode()?;
        self.writer.send(record).await?;

        Ok(())
    }
}

impl<R: AsyncWrite + AsyncSeek + Unpin> E2Writer<R> {
    pub async fn position(&mut self) -> Result<u64, WriteError> {
        self.writer.flush().await?;

        self.writer
            .get_mut()
            .stream_position()
            .await
            .map_err(Into::into)
    }
}
