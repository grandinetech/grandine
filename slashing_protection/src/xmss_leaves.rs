//! Leaf counters of XMSS keys.
//!
//! Signing two different messages at one leaf lets anyone forge signatures there. A leaf is
//! recorded as used before the signature exists, so a crash can skip leaves but not reuse them.
//! A key without a counter cannot sign: starting it over would reuse its leaves.
//!
//! See [`get_next_xmss_leaf_index`](https://github.com/ethereum/consensus-specs/blob/v1.7.2/specs/izar/validator.md#new-get_next_xmss_leaf_index).
//
// TODO(PQ): Detect an old copy of the database. After one is restored, keys sign again at leaves
//           they used since the copy was made. Until then the operator has to skip ahead with
//           `grandine interchange raise-xmss-leaf`. With full keys, never signing below one leaf
//           per slot since genesis would prevent it, but that uses up pruned keys within days.

use std::{
    collections::HashMap,
    io::{BufWriter, Write as _},
    path::{Path, PathBuf},
};

use anyhow::{Result, ensure};
use bls::PublicKeyBytes;
use fs_err::File;
use helper_functions::izar::is_legacy_pubkey;
use rusqlite::{OptionalExtension as _, Transaction};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use types::{
    izar::validator_list::{padded_pubkey, unpadded_pubkey},
    phase0::primitives::H256,
};
use xmss::{LeafIndex, XmssPublicKey};

use crate::{
    ImportReport, SlashingProtector,
    interchange_format::{
        InterchangeAttestation, InterchangeBlock, InterchangeData, InterchangeMeta,
        XMSS_INTERCHANGE_FORMAT_VERSION,
    },
};

#[derive(Debug, Error)]
#[cfg_attr(test, derive(PartialEq, Eq))]
pub enum XmssLeafError {
    #[error("no XMSS leaf counter (pubkey: {pubkey:?})")]
    NoCounter { pubkey: PublicKeyBytes },
    #[error("all XMSS leaves are used, the key must be rotated (pubkey: {pubkey:?})")]
    Exhausted { pubkey: PublicKeyBytes },
}

#[derive(Debug, Error)]
enum Error {
    #[error("{} already exists", file_path.display())]
    FileExists { file_path: PathBuf },
    #[error("{} holds keys that were already exported", file_path.display())]
    FileHoldsExportedKeys { file_path: PathBuf },
    #[error("signing history was not fully imported, the key stays disabled (pubkey: {pubkey:?})")]
    IncompleteHistory { pubkey: PublicKeyBytes },
    #[error("no XMSS leaf counters to export")]
    NothingToExport,
    #[error(
        "a used leaf range ends before it starts \
         (pubkey: {pubkey:?}, first: {first}, last: {last})"
    )]
    InvalidLeafRange {
        pubkey: XmssPublicKey,
        first: LeafIndex,
        last: LeafIndex,
    },
    #[error(
        "an XMSS key was exported with later leaves \
         (pubkey: {pubkey:?}, leaf: {leaf}, exported leaf: {exported})"
    )]
    OlderThanExport {
        pubkey: PublicKeyBytes,
        leaf: u64,
        exported: u64,
    },
    #[error("not an XMSS public key: {pubkey:?}")]
    NotXmssPublicKey { pubkey: PublicKeyBytes },
}

/// [EIP-8559](https://eips.ethereum.org/EIPS/eip-8559): everything another signer needs to take
/// over XMSS keys.
#[derive(Clone, PartialEq, Eq, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct XmssInterchange {
    pub metadata: InterchangeMeta,
    pub data: Vec<XmssInterchangeData>,
}

#[derive(Clone, PartialEq, Eq, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct XmssInterchangeData {
    pub pubkey: XmssPublicKey,
    pub used_leaf_ranges: Vec<LeafRange>,
    pub signed_blocks: Vec<InterchangeBlock>,
    pub signed_attestations: Vec<InterchangeAttestation>,
}

/// Leaves that may have been used, both ends included.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LeafRange {
    #[serde(with = "serde_utils::string_or_native")]
    pub first: LeafIndex,
    #[serde(with = "serde_utils::string_or_native")]
    pub last: LeafIndex,
}

impl XmssInterchangeData {
    /// The first leaf after all the ranges. Leaves between them are left unused.
    fn next_leaf(&self) -> Result<u64> {
        let mut next_leaf = 0;

        for &LeafRange { first, last } in &self.used_leaf_ranges {
            ensure!(
                first <= last,
                Error::InvalidLeafRange {
                    pubkey: self.pubkey,
                    first,
                    last,
                },
            );

            next_leaf = next_leaf.max(u64::from(last).saturating_add(1));
        }

        Ok(next_leaf)
    }
}

impl SlashingProtector {
    /// Takes the next leaf of each key and records it as used. A key may appear more than once.
    pub fn reserve_xmss_leaves(
        &mut self,
        pubkeys: impl IntoIterator<Item = PublicKeyBytes>,
    ) -> Result<Vec<Result<LeafIndex, XmssLeafError>>> {
        let transaction = self.transaction()?;

        let leaves = pubkeys
            .into_iter()
            .map(|pubkey| {
                let Some(next_leaf) = Self::find_next_xmss_leaf(&transaction, pubkey)? else {
                    return Ok(Err(XmssLeafError::NoCounter { pubkey }));
                };

                let Ok(leaf) = LeafIndex::try_from(next_leaf) else {
                    return Ok(Err(XmssLeafError::Exhausted { pubkey }));
                };

                transaction
                    .prepare_cached(
                        "UPDATE xmss_leaves SET next_leaf = next_leaf + 1
                        WHERE validator_id = (SELECT id FROM validators WHERE pubkey = ?1)",
                    )?
                    .execute([pubkey.as_bytes()])?;

                Ok(Ok(leaf))
            })
            .collect::<Result<_>>()?;

        transaction.commit()?;

        Ok(leaves)
    }

    /// Gives each key that never had a counter one that starts at the given leaf.
    ///
    /// The caller must know that the keys have signed nothing from that leaf on. Keys that were
    /// exported stay unusable.
    pub fn start_xmss_keys(
        &mut self,
        first_leaves: impl IntoIterator<Item = (PublicKeyBytes, u64)>,
    ) -> Result<()> {
        let transaction = self.transaction()?;

        for (pubkey, first_leaf) in first_leaves {
            ensure!(
                !is_legacy_pubkey(&pubkey),
                Error::NotXmssPublicKey { pubkey }
            );

            let validator_id = Self::find_or_store_validator(&transaction, pubkey)?;

            transaction
                .prepare_cached(
                    "INSERT INTO xmss_leaves (validator_id, next_leaf) VALUES (?1, ?2)
                    ON CONFLICT (validator_id) DO NOTHING",
                )?
                .execute((validator_id, first_leaf))?;
        }

        transaction.commit().map_err(Into::into)
    }

    /// Makes each key sign at the given leaf or later, whether it has a counter or not.
    ///
    /// The caller must know that the keys have signed nothing from that leaf on. Keys that were
    /// exported become usable again, but not at leaves before the export.
    pub fn raise_xmss_leaves(
        &mut self,
        next_leaves: impl IntoIterator<Item = (PublicKeyBytes, u64)>,
    ) -> Result<()> {
        let transaction = self.transaction()?;

        for (pubkey, next_leaf) in next_leaves {
            Self::ensure_can_raise(&transaction, pubkey, next_leaf)?;

            let validator_id = Self::find_or_store_validator(&transaction, pubkey)?;

            transaction
                .prepare_cached(
                    "INSERT INTO xmss_leaves (validator_id, next_leaf) VALUES (?1, ?2)
                    ON CONFLICT (validator_id)
                    DO UPDATE SET next_leaf = MAX(next_leaf, excluded.next_leaf), exported = FALSE",
                )?
                .execute((validator_id, next_leaf))?;
        }

        transaction.commit().map_err(Into::into)
    }

    pub fn next_xmss_leaf(&mut self, pubkey: PublicKeyBytes) -> Result<Option<u64>> {
        Self::find_next_xmss_leaf(&self.transaction()?, pubkey)
    }

    pub fn is_xmss_key_exported(&mut self, pubkey: PublicKeyBytes) -> Result<bool> {
        Self::find_exported_xmss_leaf(&self.transaction()?, pubkey).map(|leaf| leaf.is_some())
    }

    /// Moves all XMSS keys to a file for another signer. They cannot sign here anymore.
    pub fn export_xmss_keys(
        &mut self,
        file_path: impl AsRef<Path>,
        genesis_validators_root: H256,
    ) -> Result<XmssInterchange> {
        let file_path = file_path.as_ref();
        let temporary_path = file_path.with_added_extension("tmp");

        // It may hold the only copy of other counters.
        ensure!(
            !file_path.try_exists()?,
            Error::FileExists {
                file_path: file_path.to_path_buf(),
            },
        );

        let transaction = self.transaction()?;

        let next_leaves = transaction
            .prepare(
                "SELECT pubkey, next_leaf
                FROM xmss_leaves, validators
                WHERE xmss_leaves.validator_id = validators.id
                AND NOT exported
                ORDER BY pubkey",
            )?
            .query_map([], |row| {
                Ok((PublicKeyBytes(row.get(0)?), row.get::<_, u64>(1)?))
            })?
            .collect::<Result<Vec<_>, _>>()?;

        ensure!(!next_leaves.is_empty(), Error::NothingToExport);

        let mut records = Self::interchange_records(&transaction)?
            .into_iter()
            .map(|record| (record.pubkey, record))
            .collect::<HashMap<_, _>>();

        let data = next_leaves
            .into_iter()
            .map(|(pubkey, next_leaf)| {
                let xmss_pubkey =
                    unpadded_pubkey(&pubkey).ok_or(Error::NotXmssPublicKey { pubkey })?;

                // Every leaf below the counter counts as used, even one that was skipped.
                let used_leaf_ranges = match next_leaf.checked_sub(1) {
                    Some(last) => vec![LeafRange {
                        first: 0,
                        last: last.try_into()?,
                    }],
                    None => vec![],
                };

                let (signed_blocks, signed_attestations) = records
                    .remove(&pubkey)
                    .map(|record| (record.signed_blocks, record.signed_attestations))
                    .unwrap_or_default();

                Ok(XmssInterchangeData {
                    pubkey: xmss_pubkey,
                    used_leaf_ranges,
                    signed_blocks,
                    signed_attestations,
                })
            })
            .collect::<Result<_>>()?;

        let interchange = XmssInterchange {
            metadata: InterchangeMeta::new(
                XMSS_INTERCHANGE_FORMAT_VERSION,
                genesis_validators_root,
            ),
            data,
        };

        ensure!(
            !Self::holds_exported_keys(&transaction, &temporary_path)?,
            Error::FileHoldsExportedKeys {
                file_path: temporary_path,
            },
        );

        // The file gets its final name only once the keys cannot sign here. A crash in between
        // leaves them in the temporary file.
        if let Err(error) = write_synced(&temporary_path, &interchange) {
            fs_err::remove_file(temporary_path).ok();
            return Err(error);
        }

        transaction.execute("UPDATE xmss_leaves SET exported = TRUE", [])?;
        transaction.commit()?;

        fs_err::rename(temporary_path, file_path)?;
        sync_parent_directory(file_path)?;

        Ok(interchange)
    }

    /// Whether an export was interrupted after its keys could not sign here anymore.
    fn holds_exported_keys(transaction: &Transaction, file_path: &Path) -> Result<bool> {
        if !file_path.try_exists()? {
            return Ok(false);
        }

        // Keys are marked as exported only after the file is complete.
        let Ok(interchange) = serde_json::from_slice::<XmssInterchange>(&fs_err::read(file_path)?)
        else {
            return Ok(false);
        };

        for data in interchange.data {
            if Self::find_exported_xmss_leaf(transaction, padded_pubkey(data.pubkey))?.is_some() {
                return Ok(true);
            }
        }

        Ok(false)
    }

    /// Takes over the XMSS keys that [`Self::export_xmss_keys`] moved to a file.
    pub fn import_xmss_keys(
        &mut self,
        file_path: impl AsRef<Path>,
        genesis_validators_root: H256,
    ) -> Result<ImportReport> {
        let bytes = fs_err::read(file_path)?;
        let XmssInterchange { metadata, data } = serde_json::from_slice(&bytes)?;

        metadata.validate(XMSS_INTERCHANGE_FORMAT_VERSION, genesis_validators_root)?;

        let mut next_leaves = HashMap::<_, u64>::new();
        let mut records = vec![];

        // A key may appear more than once. All of its ranges count.
        for data in data {
            let pubkey = padded_pubkey(data.pubkey);
            let next_leaf = data.next_leaf()?;

            next_leaves
                .entry(pubkey)
                .and_modify(|leaf| *leaf = next_leaf.max(*leaf))
                .or_insert(next_leaf);

            records.push(InterchangeData {
                pubkey,
                signed_blocks: data.signed_blocks,
                signed_attestations: data.signed_attestations,
            });
        }

        let transaction = self.transaction()?;

        // Checked again when the counters are raised, but a refused file should change nothing.
        for (&pubkey, &leaf) in &next_leaves {
            Self::ensure_can_raise(&transaction, pubkey, leaf)?;
        }

        drop(transaction);

        // The counters come last: without them the keys cannot sign before their history is there.
        let report = self.import_records(records.clone())?;
        let transaction = self.transaction()?;

        for data in &records {
            ensure!(
                Self::has_history(&transaction, data)?,
                Error::IncompleteHistory {
                    pubkey: data.pubkey,
                },
            );
        }

        drop(transaction);

        self.raise_xmss_leaves(next_leaves)?;

        Ok(report)
    }

    fn ensure_can_raise(
        transaction: &Transaction,
        pubkey: PublicKeyBytes,
        leaf: u64,
    ) -> Result<()> {
        ensure!(
            !is_legacy_pubkey(&pubkey),
            Error::NotXmssPublicKey { pubkey }
        );

        // The signer that the key was exported to may have used the leaves after `exported`.
        if let Some(exported) = Self::find_exported_xmss_leaf(transaction, pubkey)? {
            ensure!(
                leaf >= exported,
                Error::OlderThanExport {
                    pubkey,
                    leaf,
                    exported,
                },
            );
        }

        Ok(())
    }

    /// Whether every record is in the database. [`ImportReport`] cannot tell, as it counts the
    /// records that were there before the import as failed.
    fn has_history(transaction: &Transaction, data: &InterchangeData) -> Result<bool> {
        let Some(validator_id) = Self::find_validator_record(transaction, data.pubkey)? else {
            return Ok(false);
        };

        let mut find_block = transaction.prepare_cached(
            "SELECT 1 FROM block_proposals WHERE validator_id = ?1 AND slot = ?2",
        )?;

        for block in &data.signed_blocks {
            if !find_block.exists((validator_id, block.slot))? {
                return Ok(false);
            }
        }

        let mut find_attestation = transaction.prepare_cached(
            "SELECT 1 FROM attestation_proposals WHERE validator_id = ?1 AND target_epoch = ?2",
        )?;

        for attestation in &data.signed_attestations {
            if !find_attestation.exists((validator_id, attestation.target_epoch))? {
                return Ok(false);
            }
        }

        Ok(true)
    }

    fn find_next_xmss_leaf(
        transaction: &Transaction,
        pubkey: PublicKeyBytes,
    ) -> Result<Option<u64>> {
        Self::find_xmss_leaf(transaction, pubkey, false)
    }

    fn find_exported_xmss_leaf(
        transaction: &Transaction,
        pubkey: PublicKeyBytes,
    ) -> Result<Option<u64>> {
        Self::find_xmss_leaf(transaction, pubkey, true)
    }

    fn find_xmss_leaf(
        transaction: &Transaction,
        pubkey: PublicKeyBytes,
        exported: bool,
    ) -> Result<Option<u64>> {
        transaction
            .prepare_cached(
                "SELECT next_leaf FROM xmss_leaves
                WHERE validator_id = (SELECT id FROM validators WHERE pubkey = ?1)
                AND exported = ?2",
            )?
            .query_row((pubkey.as_bytes(), exported), |row| row.get(0))
            .optional()
            .map_err(Into::into)
    }
}

fn write_synced(file_path: &Path, interchange: &XmssInterchange) -> Result<()> {
    let file = File::create(file_path)?;
    let mut writer = BufWriter::new(&file);
    serde_json::to_writer(&mut writer, interchange)?;
    writer.flush()?;
    file.sync_all()?;
    sync_parent_directory(file_path)
}

/// Makes a created or renamed file survive a power failure.
#[cfg(unix)]
fn sync_parent_directory(file_path: &Path) -> Result<()> {
    let directory = file_path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    File::open(directory)?.sync_all().map_err(Into::into)
}

// Directories cannot be opened as files on other systems.
#[cfg(not(unix))]
const fn sync_parent_directory(_file_path: &Path) -> Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use tempfile::TempDir;
    use types::{izar::validator_list::padded_pubkey, phase0::primitives::Slot};
    use xmss::XmssPublicKey;

    use crate::{
        Attestation, BlockProposal, DEFAULT_SLASHING_PROTECTION_HISTORY_LIMIT,
        SlashingValidationOutcome, interchange_format::InterchangeFormat,
    };

    use super::*;

    const GENESIS_VALIDATORS_ROOT: H256 = H256::repeat_byte(1);

    fn open(directory: &TempDir) -> Result<SlashingProtector> {
        SlashingProtector::persistent(
            directory.path(),
            directory.path(),
            DEFAULT_SLASHING_PROTECTION_HISTORY_LIMIT,
            GENESIS_VALIDATORS_ROOT,
        )
    }

    fn in_memory() -> Result<SlashingProtector> {
        SlashingProtector::in_memory(DEFAULT_SLASHING_PROTECTION_HISTORY_LIMIT)
    }

    fn pubkey(byte: u8) -> PublicKeyBytes {
        padded_pubkey(XmssPublicKey::from_array([byte; xmss::PUBLIC_KEY_SIZE]))
    }

    fn proposal(slot: Slot) -> BlockProposal {
        BlockProposal {
            slot,
            signing_root: Some(H256::repeat_byte(2)),
        }
    }

    fn attestation() -> Attestation {
        Attestation {
            source_epoch: 0,
            target_epoch: 1,
            signing_root: Some(H256::repeat_byte(3)),
        }
    }

    fn reserve(
        protector: &mut SlashingProtector,
        pubkeys: impl IntoIterator<Item = PublicKeyBytes>,
    ) -> Result<Vec<LeafIndex>> {
        protector
            .reserve_xmss_leaves(pubkeys)?
            .into_iter()
            .map(|leaf| leaf.map_err(Into::into))
            .collect()
    }

    #[test]
    fn leaves_are_not_reused_across_restarts() -> Result<()> {
        let directory = TempDir::new()?;
        let (first, second) = (pubkey(1), pubkey(2));

        let mut protector = open(&directory)?;
        protector.start_xmss_keys([(first, 1), (second, 7)])?;
        assert_eq!(reserve(&mut protector, [first, second, first])?, [1, 7, 2]);
        drop(protector);

        let mut protector = open(&directory)?;
        protector.start_xmss_keys([(first, 1), (second, 7)])?;
        assert_eq!(reserve(&mut protector, [first, second])?, [3, 8]);

        protector.raise_xmss_leaves([(first, 100), (second, 2)])?;
        assert_eq!(reserve(&mut protector, [first, second])?, [100, 9]);

        Ok(())
    }

    #[test]
    fn keys_without_a_counter_or_leaves_do_not_hold_back_others() -> Result<()> {
        let mut protector = in_memory()?;
        let (unknown, exhausted, usable) = (pubkey(1), pubkey(2), pubkey(3));

        // Having signed before is not enough.
        protector.validate_and_store_proposal(proposal(1), unknown, 0)?;
        protector.start_xmss_keys([(exhausted, LeafIndex::MAX.into()), (usable, 1)])?;

        assert_eq!(
            protector.reserve_xmss_leaves([unknown, exhausted, exhausted, usable])?,
            [
                Err(XmssLeafError::NoCounter { pubkey: unknown }),
                Ok(LeafIndex::MAX),
                Err(XmssLeafError::Exhausted { pubkey: exhausted }),
                Ok(1),
            ],
        );

        Ok(())
    }

    #[test]
    fn exported_keys_sign_only_where_they_are_imported() -> Result<()> {
        let directory = TempDir::new()?;
        let file_path = directory.path().join("xmss.json");
        let (active, idle, new) = (pubkey(1), pubkey(2), pubkey(3));

        let mut source = open(&directory)?;
        source.start_xmss_keys([(active, 1), (idle, 1)])?;
        source.validate_and_store_proposal(proposal(5), active, 0)?;
        source.validate_and_store_own_attestations(0, [(attestation(), active)])?;
        assert_eq!(reserve(&mut source, [active, active])?, [1, 2]);

        source.export_xmss_keys(&file_path, GENESIS_VALIDATORS_ROOT)?;
        drop(source);

        let mut source = open(&directory)?;
        source.start_xmss_keys([(active, 1), (idle, 1), (new, 1)])?;
        assert_eq!(source.next_xmss_leaf(active)?, None);
        assert_eq!(source.next_xmss_leaf(idle)?, None);
        source
            .export_xmss_keys(&file_path, GENESIS_VALIDATORS_ROOT)
            .expect_err("the file should not be replaced");
        assert_eq!(reserve(&mut source, [new])?, [1]);

        let mut target = in_memory()?;
        target
            .import_xmss_keys(&file_path, H256::zero())
            .expect_err("the file is from another chain");

        // Both keys, the block and the attestation.
        let report = target.import_xmss_keys(&file_path, GENESIS_VALIDATORS_ROOT)?;
        assert_eq!(report.imported_records(), 4);
        assert_eq!(report.failed_records(), 0);
        assert_eq!(reserve(&mut target, [active, idle])?, [3, 1]);

        let conflicting = BlockProposal {
            slot: 5,
            signing_root: None,
        };

        assert!(matches!(
            target.validate_and_store_proposal(conflicting, active, 0)?,
            SlashingValidationOutcome::Reject(_),
        ));

        // Importing the same file again does not bring used leaves back.
        target.import_xmss_keys(&file_path, GENESIS_VALIDATORS_ROOT)?;
        assert_eq!(reserve(&mut target, [active, idle])?, [4, 2]);

        // The keys can come back.
        let file_path = file_path.with_file_name("back.json");
        target.export_xmss_keys(&file_path, GENESIS_VALIDATORS_ROOT)?;
        source.import_xmss_keys(&file_path, GENESIS_VALIDATORS_ROOT)?;
        assert_eq!(reserve(&mut source, [active, idle])?, [5, 3]);

        Ok(())
    }

    #[test]
    fn keys_stay_disabled_until_their_history_is_imported() -> Result<()> {
        let directory = TempDir::new()?;
        let file_path = directory.path().join("xmss.json");
        let pubkey = pubkey(1);

        let mut source = in_memory()?;
        source.start_xmss_keys([(pubkey, 1)])?;
        source.validate_and_store_proposal(proposal(5), pubkey, 0)?;
        source.validate_and_store_own_attestations(0, [(attestation(), pubkey)])?;
        source.export_xmss_keys(&file_path, GENESIS_VALIDATORS_ROOT)?;

        for table in ["block_proposals", "attestation_proposals"] {
            let mut target = in_memory()?;

            target.connection.execute_batch(&format!(
                "CREATE TRIGGER fail BEFORE INSERT ON {table}
                BEGIN SELECT RAISE(ABORT, 'disk failure'); END",
            ))?;

            target
                .import_xmss_keys(&file_path, GENESIS_VALIDATORS_ROOT)
                .expect_err("a record was not stored");
            assert_eq!(target.next_xmss_leaf(pubkey)?, None);

            target.connection.execute_batch("DROP TRIGGER fail")?;

            // The records that were stored the first time are in the way now, which is fine.
            let report = target.import_xmss_keys(&file_path, GENESIS_VALIDATORS_ROOT)?;
            assert_eq!(report.failed_records(), 1);
            assert_eq!(reserve(&mut target, [pubkey])?, [1]);
        }

        // The key can come back to where its whole history already is.
        let report = source.import_xmss_keys(&file_path, GENESIS_VALIDATORS_ROOT)?;
        assert_eq!(report.failed_records(), 2);
        assert_eq!(reserve(&mut source, [pubkey])?, [1]);

        Ok(())
    }

    #[test]
    fn leaves_before_the_last_export_are_refused() -> Result<()> {
        let directory = TempDir::new()?;
        let older_path = directory.path().join("older.json");
        let newer_path = directory.path().join("newer.json");
        let pubkey = pubkey(1);

        let mut protector = in_memory()?;
        protector.start_xmss_keys([(pubkey, 5)])?;
        protector.export_xmss_keys(&older_path, GENESIS_VALIDATORS_ROOT)?;
        protector.import_xmss_keys(&older_path, GENESIS_VALIDATORS_ROOT)?;
        assert_eq!(reserve(&mut protector, [pubkey, pubkey])?, [5, 6]);
        protector.export_xmss_keys(&newer_path, GENESIS_VALIDATORS_ROOT)?;

        protector
            .import_xmss_keys(&older_path, GENESIS_VALIDATORS_ROOT)
            .expect_err("leaves 5 and 6 were used after the first export");
        protector
            .raise_xmss_leaves([(pubkey, 6)])
            .expect_err("leaf 6 was used before the export");
        assert_eq!(protector.next_xmss_leaf(pubkey)?, None);

        protector.import_xmss_keys(&newer_path, GENESIS_VALIDATORS_ROOT)?;
        assert_eq!(reserve(&mut protector, [pubkey])?, [7]);

        Ok(())
    }

    #[test]
    fn interrupted_exports_can_be_retried_without_losing_keys() -> Result<()> {
        let directory = TempDir::new()?;
        let file_path = directory.path().join("xmss.json");
        let temporary_path = directory.path().join("xmss.json.tmp");
        let (first, second) = (pubkey(1), pubkey(2));

        let mut protector = in_memory()?;
        protector.start_xmss_keys([(first, 1)])?;

        // Interrupted while writing the file.
        fs_err::write(&temporary_path, "{")?;
        protector.export_xmss_keys(&file_path, GENESIS_VALIDATORS_ROOT)?;
        assert!(!temporary_path.try_exists()?);
        protector.import_xmss_keys(&file_path, GENESIS_VALIDATORS_ROOT)?;

        // Interrupted before the keys were marked as exported.
        fs_err::rename(&file_path, &temporary_path)?;
        assert_eq!(reserve(&mut protector, [first])?, [1]);
        let interchange = protector.export_xmss_keys(&file_path, GENESIS_VALIDATORS_ROOT)?;
        assert_eq!(
            interchange.data[0].used_leaf_ranges,
            [LeafRange { first: 0, last: 1 }],
        );

        // Interrupted before the file got its final name.
        fs_err::rename(&file_path, &temporary_path)?;
        let exported = fs_err::read(&temporary_path)?;
        protector.start_xmss_keys([(second, 1)])?;
        protector
            .export_xmss_keys(&file_path, GENESIS_VALIDATORS_ROOT)
            .expect_err("the temporary file has the only copy of the first key");
        assert_eq!(fs_err::read(&temporary_path)?, exported);
        assert_eq!(reserve(&mut protector, [second])?, [1]);

        Ok(())
    }

    #[test]
    fn exports_follow_eip_8559() -> Result<()> {
        let directory = TempDir::new()?;
        let file_path = directory.path().join("xmss.json");
        let pubkey = pubkey(1);

        let mut protector = in_memory()?;
        protector.start_xmss_keys([(pubkey, 1)])?;
        protector.validate_and_store_proposal(proposal(5), pubkey, 0)?;
        protector.validate_and_store_own_attestations(0, [(attestation(), pubkey)])?;
        assert_eq!(reserve(&mut protector, [pubkey, pubkey])?, [1, 2]);
        protector.export_xmss_keys(&file_path, GENESIS_VALIDATORS_ROOT)?;

        let json = serde_json::from_slice::<serde_json::Value>(&fs_err::read(&file_path)?)?;

        assert_eq!(
            json,
            json!({
                "metadata": {
                    "interchange_format_version": "6",
                    "genesis_validators_root": GENESIS_VALIDATORS_ROOT,
                },
                "data": [{
                    "pubkey": format!("0x{}", "01".repeat(xmss::PUBLIC_KEY_SIZE)),
                    "used_leaf_ranges": [{ "first": "0", "last": "2" }],
                    "signed_blocks": [{
                        "slot": "5",
                        "signing_root": H256::repeat_byte(2),
                    }],
                    "signed_attestations": [{
                        "source_epoch": "0",
                        "target_epoch": "1",
                        "signing_root": H256::repeat_byte(3),
                    }],
                }],
            }),
        );

        Ok(())
    }

    #[test]
    fn imports_sign_after_every_used_range() -> Result<()> {
        let directory = TempDir::new()?;
        let file_path = directory.path().join("xmss.json");
        let repeated = pubkey(1);
        let unused = pubkey(2);

        let item = |byte: u8, ranges: serde_json::Value| {
            json!({
                "pubkey": format!("0x{}", format!("{byte:02x}").repeat(xmss::PUBLIC_KEY_SIZE)),
                "used_leaf_ranges": ranges,
                "signed_blocks": [],
                "signed_attestations": [],
            })
        };

        let json = json!({
            "metadata": {
                "interchange_format_version": "6",
                "genesis_validators_root": GENESIS_VALIDATORS_ROOT,
            },
            "data": [
                // Overlapping, out of order and with a gap.
                item(1, json!([{ "first": "30", "last": "40" }, { "first": "0", "last": "9" }])),
                item(1, json!([{ "first": "35", "last": "35" }])),
                // A key that has signed nothing.
                item(2, json!([])),
            ],
        });

        fs_err::write(&file_path, serde_json::to_vec(&json)?)?;

        let mut protector = in_memory()?;
        protector.import_xmss_keys(&file_path, GENESIS_VALIDATORS_ROOT)?;
        assert_eq!(reserve(&mut protector, [repeated, unused])?, [41, 0]);

        Ok(())
    }

    #[test]
    fn imports_with_a_reversed_range_change_nothing() -> Result<()> {
        let directory = TempDir::new()?;
        let file_path = directory.path().join("xmss.json");
        let pubkey = pubkey(1);

        let json = json!({
            "metadata": {
                "interchange_format_version": "6",
                "genesis_validators_root": GENESIS_VALIDATORS_ROOT,
            },
            "data": [{
                "pubkey": format!("0x{}", "01".repeat(xmss::PUBLIC_KEY_SIZE)),
                "used_leaf_ranges": [{ "first": "0", "last": "9" }, { "first": "5", "last": "4" }],
                "signed_blocks": [{ "slot": "5" }],
                "signed_attestations": [],
            }],
        });

        fs_err::write(&file_path, serde_json::to_vec(&json)?)?;

        let mut protector = in_memory()?;
        protector
            .import_xmss_keys(&file_path, GENESIS_VALIDATORS_ROOT)
            .expect_err("a range ends before it starts");

        assert_eq!(protector.next_xmss_leaf(pubkey)?, None);

        // The block in the file was not recorded.
        let proposal = BlockProposal {
            slot: 5,
            signing_root: None,
        };

        assert!(matches!(
            protector.validate_and_store_proposal(proposal, pubkey, 0)?,
            SlashingValidationOutcome::Accept,
        ));

        Ok(())
    }

    #[test]
    fn eip_3076_files_leave_out_xmss_keys() -> Result<()> {
        let mut protector = in_memory()?;
        let bls_pubkey = PublicKeyBytes::repeat_byte(0x80);
        let xmss_pubkey = pubkey(1);

        protector.validate_and_store_proposal(proposal(1), bls_pubkey, 0)?;
        protector.validate_and_store_proposal(proposal(1), xmss_pubkey, 0)?;

        let [record] = protector
            .build_interchange_data(GENESIS_VALIDATORS_ROOT)?
            .data
            .try_into()
            .expect("only the BLS key should be exported");

        assert_eq!(record.pubkey, bls_pubkey);
        assert!(
            protector
                .build_interchange_data_for_validators(GENESIS_VALIDATORS_ROOT, [xmss_pubkey])?
                .data
                .is_empty()
        );

        protector
            .import(InterchangeFormat::new(
                GENESIS_VALIDATORS_ROOT,
                vec![InterchangeData {
                    pubkey: xmss_pubkey,
                    ..record
                }],
            ))
            .expect_err("the file does not have the leaf counter");

        protector
            .start_xmss_keys([(bls_pubkey, 1)])
            .expect_err("only XMSS keys have leaves");

        Ok(())
    }
}
