use types::config::Config;

use crate::{
    error::{ReadError, WriteError},
    record::{Record, RecordKind, TypedRecord},
};

#[derive(Debug, Clone)]
pub struct SlotIndex {
    pub starting_slot: u64,
    pub indices: Vec<i64>,
}

impl SlotIndex {
    pub fn starting_slot(&self) -> u64 {
        self.starting_slot
    }

    pub fn index_of_slot(&self, slot: u64) -> Option<i64> {
        let distance = slot.checked_sub(self.starting_slot)?;
        let distance = usize::try_from(distance).ok()?;

        let index = *self.indices.get(distance)?;

        (index != 0).then_some(index)
    }
}

impl TypedRecord for SlotIndex {
    fn decode(record: &Record, _config: &Config) -> Result<Self, ReadError> {
        if record.kind != RecordKind::SlotIndex {
            return Err(ReadError::WrongKind {
                expected: RecordKind::SlotIndex,
                actual: record.kind,
            });
        }

        const MIN_SIZE: usize = size_of::<u64>() * 2;

        if record.data.len() < MIN_SIZE {
            return Err(ReadError::RecordTooSmall {
                minimum: MIN_SIZE,
                actual: record.data.len(),
            });
        }

        let count = u64::from_le_bytes(
            record.data[record.data.len() - size_of::<u64>()..]
                .try_into()
                .expect("amount of bytes is taken directly from size of u64"),
        );

        let count = usize::try_from(count).or(Err(ReadError::DoesNotFitInUsize { size: count }))?;

        let expected_indices_size = count
            .checked_mul(size_of::<i64>())
            .ok_or(ReadError::ArithmeticOverflow)?;
        let expected_len = expected_indices_size
            .checked_add(MIN_SIZE)
            .ok_or(ReadError::ArithmeticOverflow)?;

        // There is no need in checking expected_len for sanity, because record
        // data is already capped to 4GiB
        if record.data.len() != expected_len {
            return Err(ReadError::RecordLengthMismatch {
                expected: expected_len,
                actual: record.data.len(),
            });
        }

        let starting_slot = u64::from_le_bytes(
            record.data[0..size_of::<u64>()]
                .try_into()
                .expect("amount of bytes is taken directly from size of u64"),
        );

        let indices = record
            .data
            .chunks_exact(size_of::<i64>())
            .skip(1)
            .take(count)
            .map(|bytes| {
                i64::from_le_bytes(
                    bytes
                        .try_into()
                        .expect("amount of bytes is taken directly from size of i64"),
                )
            })
            .collect();

        Ok(Self {
            starting_slot,
            indices,
        })
    }

    fn encode(self) -> Result<Record, WriteError> {
        let len: u64 = self
            .indices
            .len()
            .try_into()
            .expect("usize always fits in u64");

        let mut buffer = Vec::with_capacity(self.indices.len() * 8 + 16);

        buffer.extend_from_slice(&self.starting_slot.to_le_bytes());

        for i in self.indices {
            buffer.extend_from_slice(&i.to_le_bytes());
        }

        buffer.extend_from_slice(&len.to_le_bytes());

        Ok(Record {
            kind: RecordKind::SlotIndex,
            data: buffer,
        })
    }
}
