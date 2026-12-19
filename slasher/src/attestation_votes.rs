use anyhow::Result;
use database::Database;
use derive_more::Constructor;
use ssz::SszHash as _;
use types::phase0::{
    containers::AttestationData,
    primitives::{Epoch, H256, ValidatorIndex},
};

const EPOCH_SIZE: usize = size_of::<Epoch>();
const VALIDATOR_INDEX_SIZE: usize = size_of::<ValidatorIndex>();
const ATTESTATION_VOTE_KEY_LENGTH: usize = EPOCH_SIZE + VALIDATOR_INDEX_SIZE;

// TargetEpoch,ValidatorIndex -> AttestationDataRoot
//
// Big-endian, so that the database orders keys by epoch and a key range is an epoch range.
type AttestationVoteKey = [u8; ATTESTATION_VOTE_KEY_LENGTH];

#[derive(Constructor)]
pub struct AttestationVotes {
    db: Database,
}

impl AttestationVotes {
    fn key(target_epoch: Epoch, validator_index: ValidatorIndex) -> AttestationVoteKey {
        let mut key = [0; ATTESTATION_VOTE_KEY_LENGTH];
        key[..EPOCH_SIZE].copy_from_slice(&target_epoch.to_be_bytes());
        key[EPOCH_SIZE..].copy_from_slice(&validator_index.to_be_bytes());
        key
    }

    pub fn find(
        &self,
        validator_index: ValidatorIndex,
        target_epoch: Epoch,
    ) -> Result<Option<H256>> {
        let key = Self::key(target_epoch, validator_index);
        let bytes = self.db.get(key)?;

        if let Some(bytes) = bytes {
            return Ok(Some(H256::from_slice(&bytes)));
        }

        Ok(None)
    }

    pub fn insert(
        &self,
        validator_index: ValidatorIndex,
        target_epoch: Epoch,
        attestation_data: AttestationData,
    ) -> Result<()> {
        let key = Self::key(target_epoch, validator_index);
        self.db.put(key, attestation_data.hash_tree_root())?;
        Ok(())
    }

    pub fn cleanup(&self, current_epoch: Epoch, epochs_to_keep: u64) -> Result<()> {
        // Votes with target epochs up to and including this one are deleted.
        let last_deleted_epoch = current_epoch.saturating_sub(epochs_to_keep.saturating_add(1));

        let first_key = Self::key(0, 0);
        let end_key = Self::key(last_deleted_epoch.saturating_add(1), 0);

        self.db.delete_range(&first_key..&end_key)?;

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIMIT: u64 = 54_000;

    fn votes_with(epochs: &[Epoch]) -> Result<AttestationVotes> {
        let votes = AttestationVotes::new(Database::in_memory());

        for &epoch in epochs {
            votes.insert(1, epoch, AttestationData::default())?;
        }

        Ok(votes)
    }

    // Epochs past 255 and a limit that is not a multiple of 256 put the bytes of an epoch out of
    // order in little-endian keys, so a key range would miss old epochs or hit recent ones.
    #[test]
    fn cleanup_keeps_recent_epochs_and_deletes_old_ones() -> Result<()> {
        for current_epoch in [200_000, 210_406] {
            let recent = [current_epoch - LIMIT, current_epoch - 1, current_epoch];
            let old = [100_000, 120_000, current_epoch - LIMIT - 1];
            let votes = votes_with(&[recent, old].concat())?;

            votes.cleanup(current_epoch, LIMIT)?;

            for epoch in recent {
                assert!(
                    votes.find(1, epoch)?.is_some(),
                    "recent epoch {epoch} was deleted"
                );
            }

            for epoch in old {
                assert!(
                    votes.find(1, epoch)?.is_none(),
                    "old epoch {epoch} was kept"
                );
            }
        }

        Ok(())
    }
}
