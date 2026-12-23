use core::ops::ControlFlow;
use std::{collections::HashMap, path::Path};

use anyhow::{Result, ensure};
use bls::PublicKeyBytes;
use derivative::Derivative;
use fs_err::File;
use helper_functions::{izar::is_legacy_pubkey, misc};
use itertools::Itertools as _;
use logging::{debug_with_peers, info_with_peers, warn_with_peers};
use rusqlite::{Connection, OptionalExtension, Rows, Transaction, TransactionBehavior};
use ssz::{SszReadDefault as _, SszWrite as _};
use thiserror::Error;
use types::{
    phase0::primitives::{Epoch, H256, Slot},
    preset::Preset,
};

use crate::interchange_format::{
    InterchangeAttestation, InterchangeBlock, InterchangeData, InterchangeFormat,
};

pub use crate::xmss_leaves::{LeafRange, XmssInterchange, XmssInterchangeData, XmssLeafError};

pub mod interchange_format;

mod xmss_leaves;

mod schema {
    use refinery::embed_migrations;
    embed_migrations!();
}

pub const DEFAULT_SLASHING_PROTECTION_HISTORY_LIMIT: u64 = 256;

const DB_PATH: &str = "slashing_protection.sqlite";
const CURRENT_EPOCH_KEY: &str = "current_epoch";

type ValidatorId = i32;

#[derive(Debug, Error)]
#[cfg_attr(test, derive(PartialEq, Eq))]
pub enum SlashingValidationError {
    #[error(
        "duplicate signed beacon block proposal \
         (proposal: {proposal:?}, matching proposal: {matching_proposal:?})"
    )]
    DuplicateProposal {
        proposal: BlockProposal,
        matching_proposal: BlockProposal,
    },
    #[error(
        "signed beacon block proposal attempts to change the past \
         (proposal: {proposal:?}, min slot: {min_slot:?})"
    )]
    PastProposal {
        proposal: BlockProposal,
        min_slot: Slot,
    },
    #[error("invalid attestation (attestation: {attestation:?})")]
    InvalidAttestation { attestation: Attestation },
    #[error(
        "past epoch proposal (current_epoch: {current_epoch:?}, stored_epoch: {stored_epoch:?})"
    )]
    PastEpochPropoal {
        current_epoch: Epoch,
        stored_epoch: Epoch,
    },
}

#[derive(Debug, Error)]
#[error("validator not found in database (pubkey: {pubkey:?})")]
pub struct DbError {
    pubkey: PublicKeyBytes,
}

#[derive(Debug, Error)]
#[error(
    "EIP-3076 files do not say which leaves an XMSS key has used, \
     import it with `interchange import-xmss` instead (pubkey: {pubkey:?})"
)]
struct XmssKeyInInterchangeError {
    pubkey: PublicKeyBytes,
}

#[cfg_attr(test, derive(PartialEq, Eq, Debug))]
pub enum SlashingValidationOutcome {
    Accept,
    Ignore,
    Reject(SlashingValidationError),
}

#[cfg(test)]
impl SlashingValidationOutcome {
    const fn is_slashing_violation(&self) -> bool {
        match self {
            Self::Accept | Self::Ignore => false,
            Self::Reject(_) => true,
        }
    }
}

#[derive(Clone, Copy, Debug)]
#[cfg_attr(test, derive(PartialEq, Eq))]
pub struct BlockProposal {
    pub slot: Slot,
    pub signing_root: Option<H256>,
}

#[derive(Clone, Copy, Debug)]
#[cfg_attr(test, derive(PartialEq, Eq))]
pub struct Attestation {
    pub source_epoch: Epoch,
    pub target_epoch: Epoch,
    pub signing_root: Option<H256>,
}

#[derive(Default)]
#[cfg_attr(test, derive(Debug))]
pub struct ImportReport {
    validators: ImportRecords<PublicKeyBytes>,
    blocks: ImportRecords<BlockProposal>,
    attestations: ImportRecords<Attestation>,
}

impl ImportReport {
    #[must_use]
    pub const fn imported_records(&self) -> usize {
        self.validators
            .succeeded
            .len()
            .saturating_add(self.blocks.succeeded.len())
            .saturating_add(self.attestations.succeeded.len())
    }

    #[must_use]
    pub const fn failed_records(&self) -> usize {
        self.validators
            .failed
            .len()
            .saturating_add(self.blocks.failed.len())
            .saturating_add(self.attestations.failed.len())
    }
}

#[derive(Derivative)]
#[derivative(Default(bound = ""))]
#[cfg_attr(test, derive(Debug))]
pub struct ImportRecords<T> {
    succeeded: Vec<T>,
    failed: Vec<T>,
}

pub struct SlashingProtector {
    connection: Connection,
    history_limit: u64,
}

impl SlashingProtector {
    pub fn persistent(
        store_directory: impl AsRef<Path>,
        validator_directory: impl AsRef<Path>,
        history_limit: u64,
        genesis_validators_root: H256,
    ) -> Result<Self> {
        move_interchange_backup_files_to_validator_dir(&store_directory, &validator_directory)?;
        move_slashing_protection_db_to_validator_dir(&store_directory, &validator_directory)?;

        remove_fork_version_from_validators_if_needed(
            &validator_directory,
            history_limit,
            genesis_validators_root,
        )?;

        let connection = Self::initialize_persistent_db(validator_directory)?;

        Ok(Self {
            connection,
            history_limit,
        })
    }

    pub fn in_memory(history_limit: u64) -> Result<Self> {
        let mut connection = Connection::open_in_memory()?;
        schema::migrations::runner().run(&mut connection)?;
        Self::set_shared_pragma(&connection)?;

        // See the last paragraph of <https://www.sqlite.org/pragma.html#pragma_journal_mode>.
        connection.pragma_update(None, "journal_mode", "MEMORY")?;

        Ok(Self {
            connection,
            history_limit,
        })
    }

    fn initialize_persistent_db(validator_directory: impl AsRef<Path>) -> Result<Connection> {
        let validator_directory = validator_directory.as_ref();

        let mut connection = Self::open_connection_from_path(validator_directory, DB_PATH)?;
        schema::migrations::runner().run(&mut connection)?;
        Self::set_shared_pragma(&connection)?;

        connection.pragma_update(None, "journal_mode", "WAL")?;

        Ok(connection)
    }

    fn set_shared_pragma(connection: &Connection) -> Result<()> {
        // Foreign key constraints are not enforced by default as of SQLite 3.41.2.
        // Enable enforcement for correctness.
        // See <https://sqlite.org/pragma.html#pragma_foreign_keys>.
        connection.pragma_update(None, "foreign_keys", true)?;

        // Increase the size of the page cache to over 20 MB to speed up attestation checks.
        // The default is -2000, which means a little over 2 MB.
        // See <https://sqlite.org/pragma.html#pragma_cache_size>.
        connection.pragma_update(None, "cache_size", -20000)?;

        // Sync every commit to disk. A commit lost in a power failure would let XMSS keys reuse
        // leaves. This is the default, but builds of SQLite may change it.
        // See <https://sqlite.org/pragma.html#pragma_synchronous>.
        connection.pragma_update(None, "synchronous", "FULL")?;

        // Prevent other processes from accessing the database file.
        // See <https://eips.ethereum.org/EIPS/eip-3076#general-recommendations>.
        connection.pragma_update(None, "locking_mode", "EXCLUSIVE")?;

        Ok(())
    }

    fn open_connection_from_path(directory: impl AsRef<Path>, db_path: &str) -> Result<Connection> {
        let path = directory.as_ref().join(db_path);

        if !path.try_exists()? {
            fs_err::create_dir_all(directory)?;
        }

        Connection::open(path).map_err(Into::into)
    }

    pub fn import_interchange_file(
        &mut self,
        interchange_file_path: impl AsRef<Path>,
        genesis_validators_root: H256,
    ) -> Result<ImportReport> {
        let interchange = InterchangeFormat::load_from_file(interchange_file_path)?;

        debug_with_peers!("loaded interchange file for import: {interchange:?}");

        interchange.validate(genesis_validators_root)?;

        self.import(interchange)
    }

    // https://ethereum-magicians.org/t/eip-3076-validator-client-interchange-format-slashing-protection/4883/3
    // Decision 1: Duplicate Pubkeys - ACCEPT
    // Decision 2: Importing Slashable Data - ACCEPT_PARTIAL
    // Decision 3: Ordering - UNORDERED
    // Decision 4: Signing Roots - OPTIONAL
    pub fn import(&mut self, interchange: InterchangeFormat) -> Result<ImportReport> {
        for InterchangeData { pubkey, .. } in &interchange.data {
            ensure!(
                is_legacy_pubkey(pubkey),
                XmssKeyInInterchangeError { pubkey: *pubkey },
            );
        }

        self.import_records(interchange.data)
    }

    fn import_records(&mut self, records: Vec<InterchangeData>) -> Result<ImportReport> {
        let mut report = ImportReport::default();

        for interchange_record in records {
            let transaction = self.transaction()?;
            let pubkey = interchange_record.pubkey;
            let result = Self::find_or_store_validator(&transaction, pubkey);

            if let Ok(validator_id) = result {
                debug_with_peers!("successfully imported validator (pubkey: {pubkey:?})");

                report.validators.succeeded.push(interchange_record.pubkey);

                for signed_block in interchange_record.signed_blocks {
                    let proposal = BlockProposal {
                        slot: signed_block.slot,
                        signing_root: signed_block.signing_root,
                    };

                    match Self::store_proposal(&transaction, validator_id, &proposal) {
                        Ok(()) => {
                            debug_with_peers!("successfully imported block: {proposal:?}");
                            report.blocks.succeeded.push(proposal);
                        }
                        Err(error) => {
                            debug_with_peers!(
                                "failed to import block (block: {proposal:?}, error: {error})"
                            );
                            report.blocks.failed.push(proposal);
                        }
                    }
                }

                for signed_attestation in interchange_record.signed_attestations {
                    let attestation = Attestation {
                        source_epoch: signed_attestation.source_epoch,
                        target_epoch: signed_attestation.target_epoch,
                        signing_root: signed_attestation.signing_root,
                    };

                    match Self::store_attestation(&transaction, validator_id, &attestation) {
                        Ok(()) => {
                            debug_with_peers!("successfully imported attestation: {attestation:?}");
                            report.attestations.succeeded.push(attestation);
                        }
                        Err(error) => {
                            debug_with_peers!(
                                "failed to import attestation \
                                 (attestation: {attestation:?}, error: {error})",
                            );
                            report.attestations.failed.push(attestation);
                        }
                    }
                }
            } else {
                debug_with_peers!("failed to import validator (pubkey: {pubkey:?})");
                report.validators.failed.push(pubkey);
                continue;
            }

            transaction.commit()?;
        }

        Ok(report)
    }

    pub fn export_to_interchange_file(
        &mut self,
        interchange_file_path: impl AsRef<Path>,
        genesis_validators_root: H256,
    ) -> Result<InterchangeFormat> {
        let interchange = self.build_interchange_data(genesis_validators_root)?;

        let interchange_file_path = interchange_file_path.as_ref();

        info_with_peers!(
            "saving validator information to interchange file: {}",
            interchange_file_path.display()
        );

        let file = File::create(interchange_file_path)?;
        serde_json::to_writer(file, &interchange)?;

        info_with_peers!("interchange file saved");

        Ok(interchange)
    }

    pub fn build_interchange_data(
        &mut self,
        genesis_validators_root: H256,
    ) -> Result<InterchangeFormat> {
        let records = Self::interchange_records(&self.transaction()?)?;

        Ok(build_interchange(genesis_validators_root, records))
    }

    fn interchange_records(transaction: &Transaction) -> Result<Vec<InterchangeData>> {
        let mut builder = InterchangeBuilder::default();

        // export proposed blocks
        let mut stmt = transaction.prepare(
            "SELECT validator_id, pubkey, slot, signing_root
                FROM block_proposals, validators
                WHERE block_proposals.validator_id = validators.id",
        )?;

        let rows = stmt.query([])?;

        builder.append_blocks_from_rows(rows)?;

        // export proposed atttestations
        let mut stmt = transaction.prepare(
            "SELECT validator_id, pubkey, source_epoch, target_epoch, signing_root
                FROM attestation_proposals, validators
                WHERE attestation_proposals.validator_id = validators.id",
        )?;

        let rows = stmt.query([])?;

        builder.append_attestations_from_rows(rows)?;

        Ok(builder.build())
    }

    pub fn build_interchange_data_for_validators(
        &mut self,
        genesis_validators_root: H256,
        validator_public_keys: impl IntoIterator<Item = PublicKeyBytes>,
    ) -> Result<InterchangeFormat> {
        let mut builder = InterchangeBuilder::default();

        let transaction = self.transaction()?;

        for pubkey in validator_public_keys {
            // export proposed blocks
            let mut stmt = transaction.prepare(
                "SELECT validator_id, pubkey, slot, signing_root
                    FROM block_proposals, validators
                    WHERE block_proposals.validator_id = validators.id
                    AND validators.pubkey = ?1",
            )?;

            let rows = stmt.query([pubkey.as_bytes()])?;

            builder.append_blocks_from_rows(rows)?;

            // export proposed atttestations
            let mut stmt = transaction.prepare(
                "SELECT validator_id, pubkey, source_epoch, target_epoch, signing_root
                    FROM attestation_proposals, validators
                    WHERE attestation_proposals.validator_id = validators.id
                    AND validators.pubkey = ?1",
            )?;

            let rows = stmt.query([pubkey.as_bytes()])?;

            builder.append_attestations_from_rows(rows)?;
        }

        Ok(build_interchange(genesis_validators_root, builder.build()))
    }

    pub fn register_validators(
        &mut self,
        pubkeys: impl IntoIterator<Item = PublicKeyBytes>,
    ) -> Result<()> {
        let transaction = self.transaction()?;

        for pubkey in pubkeys {
            Self::find_or_store_validator(&transaction, pubkey)?;
        }

        transaction.commit()?;

        Ok(())
    }

    fn find_or_store_validator(
        transaction: &Transaction,
        pubkey: PublicKeyBytes,
    ) -> Result<ValidatorId> {
        if let Some(validator_id) = Self::find_validator_record(transaction, pubkey)? {
            return Ok(validator_id);
        }

        debug_with_peers!(
            "saving validator information to slashing protection db (pubkey: {pubkey:?})"
        );

        transaction.execute(
            "INSERT INTO validators (pubkey) VALUES (?1)",
            [pubkey.as_bytes()],
        )?;

        Self::find_validator_record(transaction, pubkey)?
            .ok_or(DbError { pubkey })
            .map_err(Into::into)
    }

    fn find_validator_record(
        transaction: &Transaction,
        pubkey: PublicKeyBytes,
    ) -> Result<Option<ValidatorId>> {
        transaction
            .query_row(
                "SELECT id FROM validators WHERE pubkey = ?1",
                [pubkey.as_bytes()],
                |row| row.get(0),
            )
            .optional()
            .map_err(Into::into)
    }

    fn store_attestation(
        transaction: &Transaction,
        validator_id: ValidatorId,
        attestation: &Attestation,
    ) -> Result<()> {
        transaction.execute(
            "INSERT INTO attestation_proposals (
                validator_id, source_epoch, target_epoch, signing_root
            ) VALUES (?1, ?2, ?3, ?4)",
            (
                validator_id,
                attestation.source_epoch,
                attestation.target_epoch,
                attestation.signing_root.as_ref().map(H256::as_bytes),
            ),
        )?;

        Ok(())
    }

    fn store_proposal(
        transaction: &Transaction,
        validator_id: ValidatorId,
        proposal: &BlockProposal,
    ) -> Result<()> {
        transaction.execute(
            "INSERT INTO block_proposals (validator_id, slot, signing_root) VALUES (?1, ?2, ?3)",
            (
                validator_id,
                proposal.slot,
                proposal.signing_root.as_ref().map(H256::as_bytes),
            ),
        )?;

        Ok(())
    }

    fn find_proposal(
        transaction: &Transaction,
        validator_id: ValidatorId,
        proposal: &BlockProposal,
    ) -> Result<Option<BlockProposal>> {
        Ok(transaction
            .query_row(
                "SELECT slot, signing_root
                FROM block_proposals
                WHERE validator_id = ?1
                AND slot = ?2",
                (validator_id, proposal.slot),
                |row| {
                    let (slot, signing_root_bytes) = row.try_into()?;
                    let signing_root = Option::map(signing_root_bytes, H256);
                    Ok(BlockProposal { slot, signing_root })
                },
            )
            .optional()?)
    }

    fn find_min_slot(transaction: &Transaction, validator_id: ValidatorId) -> Result<Option<Slot>> {
        transaction
            .query_row(
                "SELECT MIN(slot)
                FROM block_proposals
                WHERE validator_id = ?1",
                [validator_id],
                |row| row.get(0),
            )
            .map_err(Into::into)
    }

    fn validate_and_store_proposal(
        &mut self,
        proposal: BlockProposal,
        pubkey: PublicKeyBytes,
        current_epoch: Epoch,
    ) -> Result<SlashingValidationOutcome> {
        if let Some(error) = self.validate_current_epoch(current_epoch)? {
            return Ok(error);
        }

        let transaction = self.transaction()?;
        let validator_id = Self::find_or_store_validator(&transaction, pubkey)?;
        let matching_proposal = Self::find_proposal(&transaction, validator_id, &proposal)?;

        if let Some(matching_proposal) = matching_proposal {
            if matching_proposal.signing_root == proposal.signing_root {
                debug_with_peers!(
                    "found identical block proposal in database \
                     (matching proposal: {matching_proposal:?})",
                );
                return Ok(SlashingValidationOutcome::Ignore);
            }

            let error = SlashingValidationError::DuplicateProposal {
                proposal,
                matching_proposal,
            };

            return Ok(SlashingValidationOutcome::Reject(error));
        }

        let min_slot = Self::find_min_slot(&transaction, validator_id)?;
        if let Some(min_slot) = min_slot
            && proposal.slot < min_slot
        {
            let error = SlashingValidationError::PastProposal { proposal, min_slot };
            return Ok(SlashingValidationOutcome::Reject(error));
        }

        Self::store_proposal(&transaction, validator_id, &proposal)?;

        transaction.commit()?;

        debug_with_peers!(
            "inserted block proposal into database (validator_id: {}, slot: {}, signing_root: {:?})",
            validator_id,
            proposal.slot,
            proposal.signing_root,
        );

        Ok(SlashingValidationOutcome::Accept)
    }

    pub fn validate_and_store_own_block_proposal(
        &mut self,
        proposal: BlockProposal,
        pubkey: PublicKeyBytes,
        current_epoch: Epoch,
    ) -> Result<ControlFlow<()>> {
        let validation_outcome =
            self.validate_and_store_proposal(proposal, pubkey, current_epoch)?;

        let control_flow = match validation_outcome {
            SlashingValidationOutcome::Accept => ControlFlow::Continue(()),
            SlashingValidationOutcome::Ignore => {
                warn_with_peers!("slashing protector ignored duplicate beacon block: {proposal:?}");
                ControlFlow::Break(())
            }
            SlashingValidationOutcome::Reject(error) => {
                warn_with_peers!(
                    "slashing protector rejected slashable beacon block \
                     (error: {error}, block: {proposal:?})",
                );

                ControlFlow::Break(())
            }
        };

        Ok(control_flow)
    }

    fn validate_and_store_attestations(
        &mut self,
        attestations: impl IntoIterator<Item = (Attestation, PublicKeyBytes)>,
    ) -> Result<Vec<Result<SlashingValidationOutcome>>> {
        let transaction = self.transaction()?;
        let result = attestations
            .into_iter()
            .map(|(attestation, pubkey)| {
                Self::validate_attestation(attestation, pubkey, &transaction)
            })
            .collect_vec();

        transaction.commit()?;

        Ok(result)
    }

    pub fn validate_and_store_own_attestations(
        &mut self,
        current_epoch: Epoch,
        attestations: impl IntoIterator<Item = (Attestation, PublicKeyBytes)> + Clone,
    ) -> Result<Vec<Option<Attestation>>> {
        if self.validate_current_epoch(current_epoch)?.is_some() {
            return Ok(vec![]);
        }

        let outcomes = self.validate_and_store_attestations(attestations.clone())?;

        Ok(attestations
            .into_iter()
            .zip(outcomes)
            .map(|((attestation, _), outcome_result)| match outcome_result {
                Ok(outcome) => match outcome {
                    SlashingValidationOutcome::Accept => Some(attestation),
                    SlashingValidationOutcome::Ignore => {
                        warn_with_peers!(
                            "slashing protector ignored duplicate attestation: {attestation:?}"
                        );

                        None
                    }
                    SlashingValidationOutcome::Reject(error) => {
                        warn_with_peers!(
                            "slashing protector rejected slashable attestation \
                                 (error: {error}, attestation: {attestation:?})",
                        );

                        None
                    }
                },
                Err(error) => {
                    warn_with_peers!(
                        "slashing protector returned an error while checking proposable \
                             attestation (error: {error}, attestation: {attestation:?})",
                    );
                    None
                }
            })
            .collect_vec())
    }

    fn validate_attestation(
        attestation: Attestation,
        pubkey: PublicKeyBytes,
        transaction: &Transaction,
    ) -> Result<SlashingValidationOutcome> {
        let rows_changed = transaction.execute(
            "WITH
                validator AS (SELECT id FROM validators WHERE pubkey = ?1),
                matching AS (SELECT source_epoch, target_epoch, signing_root FROM attestation_proposals, validator WHERE validator_id = validator.id AND
                    (target_epoch = ?3
                        OR (source_epoch < ?2 AND target_epoch > ?3)
                        OR (source_epoch > ?2 AND target_epoch < ?3)
                    ))
            INSERT OR REPLACE INTO attestation_proposals(validator_id, source_epoch, target_epoch, signing_root)
                SELECT id, ?2, ?3, ?4 FROM validator
            WHERE (
                SELECT CASE
                    -- Check every conflicting row, not just the first one.
                    -- Only an exact repeat with a known, equal signing root is safe.
                    WHEN EXISTS (SELECT 1 FROM matching WHERE
                        signing_root IS NULL OR ?4 IS NULL OR signing_root != ?4
                            OR source_epoch != ?2 OR target_epoch != ?3
                    ) THEN 1
                    WHEN ?2 < (SELECT MIN(source_epoch) FROM attestation_proposals, validator WHERE validator_id = validator.id) THEN 2
                    WHEN ?3 < (SELECT MIN(target_epoch) FROM attestation_proposals, validator WHERE validator_id = validator.id) THEN 3
                    ELSE 0
                END) == 0",
            (
                pubkey.as_bytes(),
                attestation.source_epoch,
                attestation.target_epoch,
                attestation.signing_root.as_ref().map(H256::as_bytes),
            ),
        )?;

        if rows_changed == 0 {
            let error = SlashingValidationError::InvalidAttestation { attestation };
            return Ok(SlashingValidationOutcome::Reject(error));
        }

        Ok(SlashingValidationOutcome::Accept)
    }

    fn validate_current_epoch(
        &mut self,
        current_epoch: Epoch,
    ) -> Result<Option<SlashingValidationOutcome>> {
        if let Some(stored_epoch) = self.stored_current_epoch()?
            && current_epoch < stored_epoch
        {
            let error = SlashingValidationError::PastEpochPropoal {
                current_epoch,
                stored_epoch,
            };

            warn_with_peers!("slashing protector rejected current_epoch: {error:?}");

            return Ok(Some(SlashingValidationOutcome::Reject(error)));
        }

        Ok(None)
    }

    fn stored_current_epoch(&mut self) -> Result<Option<Epoch>> {
        let transaction = self.transaction()?;

        let bytes: Option<Vec<u8>> = transaction
            .query_row(
                "SELECT value FROM slashing_protection_meta WHERE id = ?1",
                [CURRENT_EPOCH_KEY],
                |row| row.get(0),
            )
            .optional()?;

        bytes
            .map(Epoch::from_ssz_default)
            .transpose()
            .map_err(Into::into)
    }

    fn store_current_epoch(&mut self, epoch: Epoch) -> Result<()> {
        let transaction = self.transaction()?;

        transaction.execute(
            "INSERT OR REPLACE INTO slashing_protection_meta (id, value) VALUES (?1, ?2)",
            (CURRENT_EPOCH_KEY, epoch.to_ssz()?),
        )?;

        transaction.commit().map_err(Into::into)
    }

    pub fn prune<P: Preset>(&mut self, current_epoch: Epoch) -> Result<()> {
        match self.stored_current_epoch()? {
            Some(stored_epoch) => {
                if current_epoch > stored_epoch {
                    self.store_current_epoch(current_epoch)?;
                }
            }
            None => self.store_current_epoch(current_epoch)?,
        }

        info_with_peers!("pruning slashing protection db, current epoch: {current_epoch}");

        let Some(prune_up_to_epoch) = current_epoch.checked_sub(self.history_limit) else {
            debug_with_peers!("skipping slashing protection db pruning for epoch: {current_epoch}");

            return Ok(());
        };

        let prune_up_to_slot = misc::compute_start_slot_at_epoch::<P>(prune_up_to_epoch);

        let mut run = || {
            self.prune_attestations(prune_up_to_epoch)?;
            self.prune_blocks(prune_up_to_slot)
        };

        match run() {
            Ok(()) => info_with_peers!(
                "slashing protection db pruning completed for epoch: {current_epoch}"
            ),
            Err(error) => {
                warn_with_peers!("error occurred while pruning slashing protection db: {error:?}")
            }
        }

        Ok(())
    }

    fn prune_attestations(&mut self, epoch: Epoch) -> Result<()> {
        let transaction = self.transaction()?;

        // Keep the attestation with the highest target epoch of each validator.
        // Later checks use the remaining rows as lower bounds (EIP-3076 conditions 4 and 5),
        // so a validator must never be left without one.
        transaction.execute(
            "DELETE FROM attestation_proposals
            WHERE target_epoch < ?1
            AND target_epoch < (
                SELECT MAX(latest.target_epoch)
                FROM attestation_proposals AS latest
                WHERE latest.validator_id = attestation_proposals.validator_id
            )",
            [epoch],
        )?;

        transaction.commit().map_err(Into::into)
    }

    fn prune_blocks(&mut self, slot: Slot) -> Result<()> {
        let transaction = self.transaction()?;

        // Keep the block with the highest slot of each validator.
        // Later checks use the remaining rows as a lower bound (EIP-3076 condition 2),
        // so a validator must never be left without one.
        transaction.execute(
            "DELETE FROM block_proposals
            WHERE slot < ?1
            AND slot < (
                SELECT MAX(latest.slot)
                FROM block_proposals AS latest
                WHERE latest.validator_id = block_proposals.validator_id
            )",
            [slot],
        )?;

        transaction.commit().map_err(Into::into)
    }

    fn transaction(&mut self) -> Result<Transaction<'_>> {
        self.connection
            .transaction_with_behavior(TransactionBehavior::Exclusive)
            .map_err(Into::into)
    }

    #[cfg(test)]
    fn count_attestations_with_target(&mut self, epoch: Epoch) -> Result<usize> {
        self.transaction()?
            .query_row(
                "SELECT count(*) FROM attestation_proposals WHERE target_epoch = ?1",
                [epoch],
                |row| row.get(0),
            )
            .map_err(Into::into)
    }

    #[cfg(test)]
    fn count_blocks_at_slot(&mut self, slot: Slot) -> Result<usize> {
        self.transaction()?
            .query_row(
                "SELECT count(*) FROM block_proposals WHERE slot = ?1",
                [slot],
                |row| row.get(0),
            )
            .map_err(Into::into)
    }
}

#[derive(Default)]
struct InterchangeBuilder {
    map: HashMap<
        ValidatorId,
        (
            PublicKeyBytes,
            Vec<InterchangeBlock>,
            Vec<InterchangeAttestation>,
        ),
    >,
}

impl InterchangeBuilder {
    fn append_blocks_from_rows(&mut self, mut rows: Rows<'_>) -> Result<()> {
        while let Some(row) = rows.next()? {
            let (validator_id, pubkey_bytes, slot, signing_root_bytes) = row.try_into()?;

            let pubkey = PublicKeyBytes(pubkey_bytes);
            let signing_root = Option::map(signing_root_bytes, H256);

            let interchange_block = InterchangeBlock { slot, signing_root };

            self.map
                .entry(validator_id)
                .or_insert_with(|| (pubkey, vec![], vec![]))
                .1
                .push(interchange_block);
        }

        Ok(())
    }

    fn append_attestations_from_rows(&mut self, mut rows: Rows<'_>) -> Result<()> {
        while let Some(row) = rows.next()? {
            let (validator_id, pubkey_bytes, source_epoch, target_epoch, signing_root_bytes) =
                row.try_into()?;

            let pubkey = PublicKeyBytes(pubkey_bytes);
            let signing_root = Option::map(signing_root_bytes, H256);

            let interchange_attestation = InterchangeAttestation {
                source_epoch,
                target_epoch,
                signing_root,
            };

            self.map
                .entry(validator_id)
                .or_insert_with(|| (pubkey, vec![], vec![]))
                .2
                .push(interchange_attestation);
        }

        Ok(())
    }

    fn build(self) -> Vec<InterchangeData> {
        self.map
            .into_values()
            .map(
                |(pubkey, signed_blocks, signed_attestations)| InterchangeData {
                    pubkey,
                    signed_blocks,
                    signed_attestations,
                },
            )
            .collect()
    }
}

fn build_interchange(
    genesis_validators_root: H256,
    records: Vec<InterchangeData>,
) -> InterchangeFormat {
    let (data, xmss) = records
        .into_iter()
        .partition::<Vec<_>, _>(|record| is_legacy_pubkey(&record.pubkey));

    if !xmss.is_empty() {
        warn_with_peers!(
            "left {} XMSS key(s) out of the interchange data because the format has no place for \
             their leaf counters, use `interchange export-xmss` to move them",
            xmss.len(),
        );
    }

    InterchangeFormat::new(genesis_validators_root, data)
}

fn remove_fork_version_from_validators_if_needed(
    validator_directory: impl AsRef<Path>,
    history_limit: u64,
    genesis_validators_root: H256,
) -> Result<()> {
    let mut slashing_protector = SlashingProtector {
        connection: SlashingProtector::open_connection_from_path(&validator_directory, DB_PATH)?,
        history_limit,
    };

    let Some(last_migration) = schema::migrations::runner()
        .get_last_applied_migration(&mut slashing_protector.connection)
        .ok()
        .flatten()
    else {
        return Ok(());
    };

    if last_migration.version() >= 3 {
        return Ok(());
    }

    info_with_peers!("migrating the slashing protection database. Please wait…");

    let interchange = slashing_protector.build_interchange_data(genesis_validators_root)?;

    let interchange_file_path = validator_directory.as_ref().join(format!(
        "interchange-{}.json",
        chrono::Local::now().format("%Y-%m-%dT%H_%M_%S"),
    ));

    info_with_peers!(
        "saving validator information to interchange file as a backup: {}",
        interchange_file_path.display(),
    );

    let file = File::create(interchange_file_path)?;
    serde_json::to_writer(file, &interchange)?;

    info_with_peers!("interchange file saved");

    fs_err::remove_file(validator_directory.as_ref().join(DB_PATH))?;

    let mut slashing_protector = SlashingProtector {
        connection: SlashingProtector::initialize_persistent_db(&validator_directory)?,
        history_limit,
    };

    slashing_protector.import(interchange)?;

    Ok(())
}

fn move_interchange_backup_files_to_validator_dir(
    store_directory: impl AsRef<Path>,
    validator_directory: impl AsRef<Path>,
) -> Result<()> {
    if let Some(glob_pattern) = &store_directory.as_ref().join("interchange-*.json").to_str() {
        let movable_backup_files = glob::glob(glob_pattern)
            .expect("glob pattern should be valid")
            .flatten();

        for interchange_backup_file in movable_backup_files {
            if let Some(file_name) = interchange_backup_file.file_name() {
                let beacon_backup_path = store_directory.as_ref().join(file_name);
                let validator_backup_path = validator_directory.as_ref().join(file_name);

                if !validator_backup_path.try_exists()? {
                    fs_err::create_dir_all(validator_directory.as_ref())?;
                    fs_err::copy(&beacon_backup_path, &validator_backup_path)?;
                    fs_err::remove_file(&beacon_backup_path)?;

                    info_with_peers!(
                        "moved interchange backup file from {} to {}",
                        beacon_backup_path.display(),
                        validator_backup_path.display(),
                    );
                }
            }
        }
    }

    Ok(())
}

fn move_slashing_protection_db_to_validator_dir(
    store_directory: impl AsRef<Path>,
    validator_directory: impl AsRef<Path>,
) -> Result<()> {
    let beacon_db_path = store_directory.as_ref().join(DB_PATH);
    let validator_db_path = validator_directory.as_ref().join(DB_PATH);

    // If database already exists, don't overwrite
    if validator_db_path.try_exists()? {
        return Ok(());
    }

    if beacon_db_path.try_exists()? {
        fs_err::create_dir_all(validator_directory)?;
        fs_err::copy(&beacon_db_path, &validator_db_path)?;
        fs_err::remove_file(&beacon_db_path)?;

        info_with_peers!(
            "moved {DB_PATH} from {} to {}",
            beacon_db_path.display(),
            validator_db_path.display()
        );
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use duplicate::duplicate_item;
    use hex_literal::hex;
    use serde::{Deserialize, de::IgnoredAny};
    use tempfile::{Builder, TempDir};
    use test_case::test_case;
    use test_generator::test_resources;
    use types::preset::Minimal;

    use super::*;

    const PUBKEY: PublicKeyBytes = PublicKeyBytes(hex!(
        "b845089a1457f811bfc000588fbb4e713669be8ce060ea6be3c6ece09afc3794106c91ca73acda5e5457122d58723bed"
    ));

    const BLOCK_SIGNING_ROOT: H256 = H256(hex!(
        "4ff6f743a43f3b4f95350831aeaf0a122a1a392922c45d804280284a69eb850b"
    ));

    const ATTESTATION_SIGNING_ROOT: H256 = H256(hex!(
        "587d6a4f59a58fe24f406e0502413e77fe1babddee641fda30034ed37ecc884d"
    ));

    // Bundle `TempDir` with `SlashingProtector` to prevent the directory from being dropped early.
    // Calls to SQLite fail if the directory containing the database is deleted.
    // `libmdbx` doesn't seem to have the same problem.
    type ConstructorResult = Result<(SlashingProtector, Option<TempDir>, Option<TempDir>)>;
    type Constructor = fn() -> ConstructorResult;

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct TestData {
        #[expect(dead_code)]
        name: IgnoredAny,
        genesis_validators_root: H256,
        steps: Vec<TestStep>,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct TestStep {
        should_succeed: bool,
        contains_slashable_data: bool,
        interchange: InterchangeFormat,
        blocks: Vec<TestBlock>,
        attestations: Vec<TestAttestation>,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct TestBlock {
        #[serde(with = "serde_utils::string_or_native")]
        slot: Slot,
        signing_root: H256,
        pubkey: PublicKeyBytes,
        #[expect(dead_code)]
        should_succeed: bool,
        should_succeed_complete: bool,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct TestAttestation {
        #[serde(with = "serde_utils::string_or_native")]
        source_epoch: Epoch,
        #[serde(with = "serde_utils::string_or_native")]
        target_epoch: Epoch,
        signing_root: H256,
        pubkey: PublicKeyBytes,
        #[expect(dead_code)]
        should_succeed: bool,
        should_succeed_complete: bool,
    }

    const fn build_own_attestation(source: Epoch, target: Epoch) -> Attestation {
        Attestation {
            source_epoch: source,
            target_epoch: target,
            signing_root: None,
        }
    }

    fn build_persistent_slashing_protector() -> ConstructorResult {
        let temp_store_dir = Builder::new()
            .prefix("slashing_protector")
            .rand_bytes(10)
            .tempdir()?;

        let temp_validator_dir = Builder::new()
            .prefix("slashing_protector_validator")
            .rand_bytes(10)
            .tempdir()?;

        let slashing_protector = SlashingProtector::persistent(
            temp_store_dir.path(),
            temp_validator_dir.path(),
            DEFAULT_SLASHING_PROTECTION_HISTORY_LIMIT,
            H256::default(),
        )?;

        Ok((
            slashing_protector,
            Some(temp_store_dir),
            Some(temp_validator_dir),
        ))
    }

    fn build_in_memory_slashing_protector() -> ConstructorResult {
        Ok((
            SlashingProtector::in_memory(DEFAULT_SLASHING_PROTECTION_HISTORY_LIMIT)?,
            None,
            None,
        ))
    }

    fn count_some<T>(options: &[Option<T>]) -> usize {
        options.iter().flatten().count()
    }

    // SQLite silently ignores invalid values in most pragma statements.
    // Invalid integers and booleans are converted to 0.
    // Invalid non-boolean keywords leave the pragma set to the current value.
    // Invalid encodings appear to be the only type rejected with an error message.
    #[test_case(build_persistent_slashing_protector)]
    #[test_case(build_in_memory_slashing_protector)]
    fn test_slashing_protection_shared_pragma(constructor: Constructor) -> Result<()> {
        let (slashing_protector, _store_dir, _validator_dir) = constructor()?;

        let foreign_keys = slashing_protector.connection.query_row(
            "SELECT foreign_keys FROM pragma_foreign_keys",
            (),
            |row| row.get::<_, bool>(0),
        )?;

        let cache_size = slashing_protector.connection.query_row(
            "SELECT cache_size FROM pragma_cache_size",
            (),
            |row| row.get::<_, i64>(0),
        )?;

        let locking_mode = slashing_protector.connection.query_row(
            "SELECT locking_mode FROM pragma_locking_mode",
            (),
            |row| row.get::<_, String>(0),
        )?;

        let synchronous = slashing_protector.connection.query_row(
            "SELECT synchronous FROM pragma_synchronous",
            (),
            |row| row.get::<_, i64>(0),
        )?;

        assert!(foreign_keys);
        assert_eq!(cache_size, -20000);
        // 2 is `FULL`.
        assert_eq!(synchronous, 2);
        assert_eq!(locking_mode, "exclusive");

        Ok(())
    }

    #[test_case(build_persistent_slashing_protector)]
    #[test_case(build_in_memory_slashing_protector)]
    fn test_slashing_protection_on_empty_db_block(constructor: Constructor) -> Result<()> {
        let (mut slashing_protector, _store_dir, _validator_dir) = constructor()?;

        let proposal = BlockProposal {
            slot: 81952,
            signing_root: Some(BLOCK_SIGNING_ROOT),
        };

        let outcome = slashing_protector.validate_and_store_proposal(proposal, PUBKEY, 3007)?;

        assert_eq!(outcome, SlashingValidationOutcome::Accept);

        Ok(())
    }

    #[test_case(build_persistent_slashing_protector)]
    #[test_case(build_in_memory_slashing_protector)]
    fn test_slashing_protection_on_empty_db_attestation(constructor: Constructor) -> Result<()> {
        let (mut slashing_protector, _store_dir, _validator_dir) = constructor()?;

        slashing_protector.register_validators(core::iter::once(PUBKEY))?;

        let attestation = Attestation {
            source_epoch: 2290,
            target_epoch: 3007,
            signing_root: Some(ATTESTATION_SIGNING_ROOT),
        };

        let outcome = SlashingProtector::validate_attestation(
            attestation,
            PUBKEY,
            &slashing_protector.transaction()?,
        )?;

        assert_eq!(outcome, SlashingValidationOutcome::Accept);

        Ok(())
    }

    #[test_case(build_persistent_slashing_protector)]
    #[test_case(build_in_memory_slashing_protector)]
    fn test_slashing_protection_surround_vote_after_import(constructor: Constructor) -> Result<()> {
        let (mut slashing_protector, _store_dir, _validator_dir) = constructor()?;

        slashing_protector.register_validators(core::iter::once(PUBKEY))?;

        let outer = Attestation {
            source_epoch: 3,
            target_epoch: 6,
            signing_root: Some(ATTESTATION_SIGNING_ROOT),
        };

        let outcome = slashing_protector
            .validate_and_store_attestations([(outer, PUBKEY)])?
            .remove(0)?;
        assert_eq!(outcome, SlashingValidationOutcome::Accept);

        let report = slashing_protector.import(InterchangeFormat::new(
            H256::default(),
            vec![InterchangeData {
                pubkey: PUBKEY,
                signed_blocks: vec![],
                signed_attestations: vec![InterchangeAttestation {
                    source_epoch: 4,
                    target_epoch: 5,
                    signing_root: Some(H256::repeat_byte(0xab)),
                }],
            }],
        ))?;
        assert_eq!(report.attestations.succeeded.len(), 1);

        let outcome = slashing_protector
            .validate_and_store_attestations([(outer, PUBKEY)])?
            .remove(0)?;
        assert_ne!(outcome, SlashingValidationOutcome::Accept);

        Ok(())
    }

    #[test_case(build_persistent_slashing_protector)]
    #[test_case(build_in_memory_slashing_protector)]
    fn test_slashing_protection_current_epoch(constructor: Constructor) -> Result<()> {
        let (mut slashing_protector, _store_dir, _validator_dir) = constructor()?;

        assert_eq!(slashing_protector.stored_current_epoch()?, None);
        assert_eq!(slashing_protector.validate_current_epoch(0)?, None);

        slashing_protector.prune::<Minimal>(1024)?;

        assert_eq!(slashing_protector.stored_current_epoch()?, Some(1024));
        assert_eq!(
            slashing_protector.validate_current_epoch(0)?,
            Some(SlashingValidationOutcome::Reject(
                SlashingValidationError::PastEpochPropoal {
                    current_epoch: 0,
                    stored_epoch: 1024,
                },
            )),
        );

        slashing_protector.register_validators(core::iter::once(PUBKEY))?;

        let attestation = build_own_attestation(2, 32);

        let accepted_attestations = slashing_protector
            .validate_and_store_own_attestations(32, core::iter::once((attestation, PUBKEY)))?;

        assert_eq!(count_some(&accepted_attestations), 0);
        assert_eq!(
            slashing_protector.validate_current_epoch(32)?,
            Some(SlashingValidationOutcome::Reject(
                SlashingValidationError::PastEpochPropoal {
                    current_epoch: 32,
                    stored_epoch: 1024,
                },
            )),
        );

        let accepted_attestations = slashing_protector
            .validate_and_store_own_attestations(1024, core::iter::once((attestation, PUBKEY)))?;

        assert_eq!(slashing_protector.validate_current_epoch(1024)?, None);
        assert_eq!(count_some(&accepted_attestations), 1);

        let proposal = BlockProposal {
            slot: 32,
            signing_root: Some(BLOCK_SIGNING_ROOT),
        };

        assert_eq!(
            slashing_protector.validate_and_store_proposal(proposal, PUBKEY, 32)?,
            SlashingValidationOutcome::Reject(SlashingValidationError::PastEpochPropoal {
                current_epoch: 32,
                stored_epoch: 1024,
            }),
        );

        assert_eq!(
            slashing_protector.validate_and_store_proposal(proposal, PUBKEY, 1024)?,
            SlashingValidationOutcome::Accept,
        );

        Ok(())
    }

    #[test_case(build_persistent_slashing_protector)]
    #[test_case(build_in_memory_slashing_protector)]
    fn test_slashing_protection_attestation_pruning(constructor: Constructor) -> Result<()> {
        let (mut slashing_protector, _store_dir, _validator_dir) = constructor()?;

        slashing_protector.register_validators(core::iter::once(PUBKEY))?;

        let attestation_1 = build_own_attestation(2, 32);
        let attestation_2 = build_own_attestation(34, 64);
        let attestation_3 = build_own_attestation(64, 66);

        let accepted_attestations = slashing_protector.validate_and_store_own_attestations(
            0,
            [
                (attestation_1, PUBKEY),
                (attestation_2, PUBKEY),
                (attestation_3, PublicKeyBytes::default()),
            ],
        )?;

        assert_eq!(count_some(&accepted_attestations), 2);
        assert_eq!(slashing_protector.count_attestations_with_target(32)?, 1);
        assert_eq!(slashing_protector.count_attestations_with_target(64)?, 1);
        assert_eq!(slashing_protector.count_attestations_with_target(66)?, 0);

        slashing_protector.prune::<Minimal>(100)?;

        assert_eq!(slashing_protector.count_attestations_with_target(32)?, 1);
        assert_eq!(slashing_protector.count_attestations_with_target(64)?, 1);

        slashing_protector.prune::<Minimal>(290)?;

        assert_eq!(slashing_protector.count_attestations_with_target(32)?, 0);
        assert_eq!(slashing_protector.count_attestations_with_target(64)?, 1);

        Ok(())
    }

    #[test_case(build_persistent_slashing_protector)]
    #[test_case(build_in_memory_slashing_protector)]
    fn test_slashing_protection_block_proposal_pruning(constructor: Constructor) -> Result<()> {
        let (mut slashing_protector, _store_dir, _validator_dir) = constructor()?;

        let proposal = BlockProposal {
            slot: 32,
            signing_root: Some(BLOCK_SIGNING_ROOT),
        };

        slashing_protector.validate_and_store_proposal(proposal, PUBKEY, 1)?;

        let proposal = BlockProposal {
            slot: 64,
            signing_root: Some(BLOCK_SIGNING_ROOT),
        };

        slashing_protector.validate_and_store_proposal(proposal, PUBKEY, 2)?;

        assert_eq!(slashing_protector.count_blocks_at_slot(32)?, 1);
        assert_eq!(slashing_protector.count_blocks_at_slot(64)?, 1);

        slashing_protector.prune::<Minimal>(100)?;

        assert_eq!(slashing_protector.count_blocks_at_slot(32)?, 1);
        assert_eq!(slashing_protector.count_blocks_at_slot(64)?, 1);

        slashing_protector.prune::<Minimal>(261)?;

        assert_eq!(slashing_protector.count_blocks_at_slot(32)?, 0);
        assert_eq!(slashing_protector.count_blocks_at_slot(64)?, 1);

        Ok(())
    }

    #[test_case(build_persistent_slashing_protector)]
    #[test_case(build_in_memory_slashing_protector)]
    fn test_slashing_protection_pruning_keeps_latest_records(
        constructor: Constructor,
    ) -> Result<()> {
        let (mut slashing_protector, _store_dir, _validator_dir) = constructor()?;

        slashing_protector.register_validators(core::iter::once(PUBKEY))?;

        let accepted_attestations = slashing_protector.validate_and_store_own_attestations(
            0,
            [
                (build_own_attestation(8, 9), PUBKEY),
                (build_own_attestation(10, 11), PUBKEY),
            ],
        )?;

        assert_eq!(count_some(&accepted_attestations), 2);

        let proposal = BlockProposal {
            slot: 80,
            signing_root: Some(BLOCK_SIGNING_ROOT),
        };

        assert_eq!(
            slashing_protector.validate_and_store_proposal(proposal, PUBKEY, 10)?,
            SlashingValidationOutcome::Accept,
        );

        // Every record is older than the history limit.
        slashing_protector.prune::<Minimal>(1000)?;

        assert_eq!(slashing_protector.count_attestations_with_target(9)?, 0);
        assert_eq!(slashing_protector.count_attestations_with_target(11)?, 1);
        assert_eq!(slashing_protector.count_blocks_at_slot(80)?, 1);

        // Requests at or below the latest records are still refused.
        let accepted_attestations = slashing_protector.validate_and_store_own_attestations(
            1000,
            [
                (build_own_attestation(8, 9), PUBKEY),
                (build_own_attestation(10, 11), PUBKEY),
                (build_own_attestation(9, 12), PUBKEY),
            ],
        )?;

        assert_eq!(count_some(&accepted_attestations), 0);

        for slot in [79, 80] {
            let proposal = BlockProposal {
                slot,
                signing_root: Some(H256::repeat_byte(1)),
            };

            assert!(matches!(
                slashing_protector.validate_and_store_proposal(proposal, PUBKEY, 1000)?,
                SlashingValidationOutcome::Reject(_),
            ));
        }

        // Requests above them are accepted.
        let accepted_attestations = slashing_protector
            .validate_and_store_own_attestations(1000, [(build_own_attestation(10, 12), PUBKEY)])?;

        assert_eq!(count_some(&accepted_attestations), 1);

        let proposal = BlockProposal {
            slot: 81,
            signing_root: Some(H256::repeat_byte(1)),
        };

        assert_eq!(
            slashing_protector.validate_and_store_proposal(proposal, PUBKEY, 1000)?,
            SlashingValidationOutcome::Accept,
        );

        Ok(())
    }

    #[duplicate_item(
        glob                                                             function_name                     constructor;
        ["slashing-protection-interchange-tests/tests/generated/*.json"] [run_interchange_test_in_memory]  [build_in_memory_slashing_protector];
        ["slashing-protection-interchange-tests/tests/generated/*.json"] [run_interchange_test_persistent] [build_persistent_slashing_protector];
    )]
    #[test_resources(glob)]
    fn function_name(json_path: &str) {
        let run = || -> Result<()> {
            let (mut slashing_protector, _store_dir, _validator_dir) = constructor()?;

            // read .json test file
            let json_path = Path::new("..").join(json_path);
            let bytes = fs_err::read(json_path)?;
            let data = serde_json::from_slice::<TestData>(bytes.as_slice())?;

            for step in data.steps {
                // validate & import interchange data
                let result = step
                    .interchange
                    .validate(data.genesis_validators_root)
                    .and_then(|()| slashing_protector.import(step.interchange));

                if step.should_succeed {
                    let import_report = result.expect("importing interchange data should succeed");

                    if !step.contains_slashable_data {
                        assert_eq!(import_report.failed_records(), 0);
                    }
                } else {
                    result.expect_err("importing interchange data should fail");
                }

                // process blocks
                for test_block in step.blocks {
                    let proposal = BlockProposal {
                        slot: test_block.slot,
                        signing_root: Some(test_block.signing_root),
                    };

                    let validation_outcome = slashing_protector.validate_and_store_proposal(
                        proposal,
                        test_block.pubkey,
                        0,
                    )?;

                    assert_ne!(
                        test_block.should_succeed_complete,
                        validation_outcome.is_slashing_violation(),
                    );

                    // Test that valid block proposals are persisted in DB
                    if test_block.should_succeed_complete {
                        let count: usize = slashing_protector.transaction()?.query_row(
                            "SELECT count(*) FROM block_proposals \
                             WHERE slot = ?1 \
                             AND validator_id = (select id from validators where pubkey = ?2)",
                            (test_block.slot, test_block.pubkey.as_bytes()),
                            |row| row.get(0),
                        )?;

                        assert_eq!(count, 1);
                    }
                }

                let outcomes = slashing_protector.validate_and_store_attestations(
                    step.attestations.iter().map(|test_attestation| {
                        let attestation = Attestation {
                            source_epoch: test_attestation.source_epoch,
                            target_epoch: test_attestation.target_epoch,
                            signing_root: Some(test_attestation.signing_root),
                        };

                        (attestation, test_attestation.pubkey)
                    }),
                )?;

                for (test_attestation, outcome) in step.attestations.iter().zip(outcomes) {
                    assert_ne!(
                        test_attestation.should_succeed_complete,
                        outcome?.is_slashing_violation(),
                    );

                    // Test that valid attestations are persisted in DB
                    if test_attestation.should_succeed_complete {
                        let count: usize = slashing_protector.transaction()?.query_row(
                            "SELECT count(*) FROM attestation_proposals \
                             WHERE source_epoch = ?1 \
                             AND target_epoch = ?2 \
                             AND validator_id = (select id from validators where pubkey = ?3)",
                            (
                                test_attestation.source_epoch,
                                test_attestation.target_epoch,
                                test_attestation.pubkey.as_bytes(),
                            ),
                            |row| row.get(0),
                        )?;

                        assert_eq!(count, 1);
                    }
                }
            }

            Ok(())
        };

        run().expect("slashing protection interchange test should succeed")
    }

    #[test]
    fn test_migrations_from_store_to_validator_dir() -> Result<()> {
        let store_dir = Builder::new()
            .prefix("slashing_protector")
            .rand_bytes(10)
            .tempdir()?;

        let validator_dir = Builder::new()
            .prefix("slashing_protector_validator")
            .rand_bytes(10)
            .tempdir()?;

        let backup_file_path = store_dir
            .as_ref()
            .join("interchange-2024-04-09T12_51_36.json");

        let db_file_path = store_dir.as_ref().join(DB_PATH);

        let validator_file_path = validator_dir
            .as_ref()
            .join("interchange-2024-04-09T12_51_36.json");

        let validator_db_file_path = validator_dir.as_ref().join(DB_PATH);

        let _backup_file = File::create(&backup_file_path)?;
        let _db_file = File::create(&db_file_path)?;

        assert!(backup_file_path.try_exists()?);
        assert!(db_file_path.try_exists()?);
        assert!(!validator_file_path.try_exists()?);
        assert!(!validator_db_file_path.try_exists()?);

        let _slashing_protector = SlashingProtector::persistent(
            store_dir.path(),
            validator_dir.path(),
            DEFAULT_SLASHING_PROTECTION_HISTORY_LIMIT,
            H256::default(),
        )?;

        assert!(!backup_file_path.try_exists()?);
        assert!(!db_file_path.try_exists()?);
        assert!(validator_file_path.try_exists()?);
        assert!(validator_db_file_path.try_exists()?);

        Ok(())
    }
}
