use core::marker::PhantomData;

use anyhow::Result;
use database::Database;
use ssz::{SszHash as _, SszReadDefault as _, SszWrite as _};
use types::{
    phase0::{
        containers::IndexedAttestation,
        primitives::{Epoch, H256},
    },
    preset::Preset,
};

const EPOCH_SIZE: usize = size_of::<Epoch>();
const H256_SIZE: usize = size_of::<H256>();
const INDEXED_ATTESTATION_KEY_LENGTH: usize = EPOCH_SIZE + H256_SIZE;

type IndexedAttestationKey = [u8; INDEXED_ATTESTATION_KEY_LENGTH];

// TargetEpoch,AttestationDataHash -> IndexedAttestation (TODO: store without attestation data as its duplicate data)
pub struct IndexedAttestations<P: Preset> {
    db: Database,
    phantom: PhantomData<P>,
}

impl<P: Preset> IndexedAttestations<P> {
    pub const fn new(db: Database) -> Self {
        Self {
            db,
            phantom: PhantomData,
        }
    }

    fn key(target_epoch: Epoch, attestation_data_hash: H256) -> IndexedAttestationKey {
        let mut key = [0; INDEXED_ATTESTATION_KEY_LENGTH];
        // Big-endian, so that the database orders keys by epoch and a key range is an epoch range.
        key[..EPOCH_SIZE].copy_from_slice(&target_epoch.to_be_bytes());
        key[EPOCH_SIZE..].copy_from_slice(attestation_data_hash.as_bytes());
        key
    }

    pub fn find(
        &self,
        attestation_data_root: H256,
        target_epoch: Epoch,
    ) -> Result<Option<IndexedAttestation<P>>> {
        let key = Self::key(target_epoch, attestation_data_root);
        let bytes = self.db.get(key)?;

        if let Some(bytes) = bytes {
            return Ok(Some(IndexedAttestation::from_ssz_default(&bytes)?));
        }

        Ok(None)
    }

    pub fn insert(
        &self,
        target_epoch: Epoch,
        indexed_attestation: &IndexedAttestation<P>,
    ) -> Result<()> {
        let attestation_data_root = indexed_attestation.data.hash_tree_root();
        let key = Self::key(target_epoch, attestation_data_root);
        self.db.put(key, indexed_attestation.to_ssz()?)?;
        Ok(())
    }

    pub fn cleanup(&self, current_epoch: Epoch, epochs_to_keep: u64) -> Result<()> {
        // Attestations with target epochs up to and including this one are deleted.
        let last_deleted_epoch = current_epoch.saturating_sub(epochs_to_keep.saturating_add(1));

        let first_key = Self::key(0, H256::zero());
        let end_key = Self::key(last_deleted_epoch.saturating_add(1), H256::zero());

        self.db.delete_range(&first_key..&end_key)?;

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use types::{
        phase0::containers::{AttestationData, Checkpoint},
        preset::Minimal,
    };

    use super::*;

    const LIMIT: u64 = 54_000;

    fn attestation_at(target_epoch: Epoch) -> IndexedAttestation<Minimal> {
        IndexedAttestation {
            data: AttestationData {
                target: Checkpoint {
                    epoch: target_epoch,
                    ..Checkpoint::default()
                },
                ..AttestationData::default()
            },
            ..IndexedAttestation::default()
        }
    }

    // Epochs past 255 put the bytes of an epoch out of order in little-endian keys,
    // so a key range would miss old epochs or hit recent ones.
    #[test]
    fn cleanup_keeps_recent_epochs_and_deletes_old_ones() -> Result<()> {
        for current_epoch in [200_000, 210_406] {
            let attestations = IndexedAttestations::<Minimal>::new(Database::in_memory());
            let recent = [current_epoch - LIMIT, current_epoch - 1, current_epoch];
            let old = [100_000, 120_000, current_epoch - LIMIT - 1];

            for epoch in recent.into_iter().chain(old) {
                attestations.insert(epoch, &attestation_at(epoch))?;
            }

            attestations.cleanup(current_epoch, LIMIT)?;

            let find =
                |epoch| attestations.find(attestation_at(epoch).data.hash_tree_root(), epoch);

            for epoch in recent {
                assert!(find(epoch)?.is_some(), "recent epoch {epoch} was deleted");
            }

            for epoch in old {
                assert!(find(epoch)?.is_none(), "old epoch {epoch} was kept");
            }
        }

        Ok(())
    }
}
