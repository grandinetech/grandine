use tokio_util::{
    bytes::{Buf, BytesMut},
    codec::{Decoder, Encoder},
};

use crate::{
    error::{ReadError, WriteError},
    record::Record,
};

pub struct E2StoreCodec;

/// e2store doesn't define max record size, but 4GiB should be plenty for any
/// type of record out there.
const MAX_RECORD_SIZE: usize = 4294967296;

impl Decoder for E2StoreCodec {
    type Item = Record;
    type Error = ReadError;

    fn decode(&mut self, src: &mut BytesMut) -> Result<Option<Self::Item>, Self::Error> {
        let Some(header) = src.get(0..8) else {
            return Ok(None);
        };

        let kind: [u8; 2] = header[0..2].try_into().expect("exactly 2 bytes");
        let mut len_buf = [0u8; size_of::<u64>()];
        // length is stored in little-endian, so we pad it with zeros at the end
        len_buf[0..6].copy_from_slice(&header[2..]);

        let len = u64::from_le_bytes(len_buf);

        let len = usize::try_from(len).or(Err(ReadError::DoesNotFitInUsize { size: len }))?;

        if len > MAX_RECORD_SIZE {
            return Err(ReadError::RecordTooLarge {
                maximum: MAX_RECORD_SIZE,
                actual: len,
            });
        }

        if src.len() < 8 + len {
            // docs say this isn't necessary, but is recommended for better perf
            src.reserve(8 + len - src.len());

            return Ok(None);
        }

        let data = src[8..8 + len].to_vec();
        src.advance(8 + len);

        Ok(Some(Record {
            kind: kind.into(),
            data,
        }))
    }
}

impl Encoder<Record> for E2StoreCodec {
    type Error = WriteError;

    fn encode(&mut self, item: Record, dst: &mut BytesMut) -> Result<(), Self::Error> {
        if item.data.len() > MAX_RECORD_SIZE {
            return Err(WriteError::RecordTooLarge {
                maximum: MAX_RECORD_SIZE,
                actual: item.data.len(),
            });
        }

        dst.reserve(item.data.len() + 8);

        let kind: [u8; 2] = item.kind.into();
        let len: u64 = item
            .data
            .len()
            .try_into()
            .expect("usize always fits in u64");

        let mut header = [0u8; 8];
        header[..2].copy_from_slice(&kind);
        header[2..].copy_from_slice(&len.to_le_bytes()[0..6]);

        dst.extend_from_slice(&header);
        dst.extend_from_slice(&item.data);

        Ok(())
    }
}
