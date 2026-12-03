use std::{collections::HashMap, io::ErrorKind, path::Path, str, sync::Arc};

use anyhow::{Result, ensure};
use bls::PublicKeyBytes;
use bytesize::ByteSize;
use database::{Database, DatabaseMode};
use derive_more::Display;
use helper_functions::misc;
use hex_literal::hex;
use serde::de::DeserializeOwned;
use ssz::Uint256;
use types::{
    bellatrix::primitives::Gas,
    phase0::primitives::{ExecutionAddress, Gwei, H160, H256},
};

use crate::{
    builder_config::{
        BuilderConfigDefaults, BuilderConfigOptions, BuilderSettings, ResolvedBuilderConfig,
        resolve_builder_config,
    },
    misc::Error,
    validator_definitions::{
        BuilderOptions, ValidatorDefinitions, ValidatorDefinitionsWithStorage,
    },
};

const DB_MAX_SIZE: ByteSize = ByteSize::gib(1);

pub const GRANDINE_DONATION_ADDRESS: ExecutionAddress =
    H160(hex!("e7cf7C3BA875Dd3884Ed6a9082d342cb4FBb1f1b"));

pub struct ProposerConfigs {
    default_fee_recipient: Option<ExecutionAddress>,
    default_gas_limit: Option<Gas>,
    default_graffiti: H256,
    builder_settings: BuilderSettings,
    validator_definitions: Arc<ValidatorDefinitionsWithStorage>,
}

impl ProposerConfigs {
    #[must_use]
    pub const fn new(
        default_fee_recipient: Option<ExecutionAddress>,
        default_gas_limit: Option<Gas>,
        default_graffiti: H256,
        builder_settings: BuilderSettings,
        validator_definitions: Arc<ValidatorDefinitionsWithStorage>,
    ) -> Self {
        Self {
            default_fee_recipient,
            default_gas_limit,
            default_graffiti,
            builder_settings,
            validator_definitions,
        }
    }

    #[must_use]
    pub fn fee_recipient(&self, pubkey: PublicKeyBytes) -> ExecutionAddress {
        self.configured_fee_recipient(pubkey)
            .unwrap_or(GRANDINE_DONATION_ADDRESS)
    }

    /// [`Self::fee_recipient`] without the fallback, for what is told to other beacon nodes.
    #[must_use]
    pub fn configured_fee_recipient(&self, pubkey: PublicKeyBytes) -> Option<ExecutionAddress> {
        self.validator_definitions
            .read()
            .get(pubkey)
            .and_then(|definition| definition.fee_recipient)
            .or(self.default_fee_recipient)
    }

    /// [`Self::configured_fee_recipient`] for many keys, with the definitions read only once.
    pub fn configured_fee_recipients(&self) -> impl Fn(PublicKeyBytes) -> Option<ExecutionAddress> {
        let fee_recipients = self
            .validator_definitions
            .read()
            .fee_recipients()
            .collect::<HashMap<_, _>>();

        let default_fee_recipient = self.default_fee_recipient;

        move |pubkey| {
            fee_recipients
                .get(&pubkey)
                .copied()
                .or(default_fee_recipient)
        }
    }

    pub fn set_fee_recipient(
        &self,
        pubkey: PublicKeyBytes,
        fee_recipient: ExecutionAddress,
    ) -> Result<()> {
        ensure!(!fee_recipient.is_zero(), Error::ZeroFeeRecipient);

        self.validator_definitions.update(|validator_definitions| {
            let definition = validator_definitions
                .get_mut(pubkey)
                .ok_or(Error::NotFound)?;

            definition.fee_recipient = Some(fee_recipient);

            Ok(())
        })?
    }

    pub fn delete_fee_recipient(&self, pubkey: PublicKeyBytes) -> Result<()> {
        self.validator_definitions.update(|validator_definitions| {
            let definition = validator_definitions
                .get_mut(pubkey)
                .ok_or(Error::NotFound)?;

            definition.fee_recipient = None;

            Ok(())
        })?
    }

    /// Returns the gas limit configured for `pubkey`, if any.
    #[must_use]
    pub fn gas_limit(&self, pubkey: PublicKeyBytes) -> Option<Gas> {
        self.validator_definitions
            .read()
            .get(pubkey)
            .and_then(|definition| definition.gas_limit)
            .or(self.default_gas_limit)
    }

    pub fn set_gas_limit(&self, pubkey: PublicKeyBytes, gas_limit: Gas) -> Result<()> {
        self.validator_definitions.update(|validator_definitions| {
            let definition = validator_definitions
                .get_mut(pubkey)
                .ok_or(Error::NotFound)?;

            definition.gas_limit = Some(gas_limit);

            Ok(())
        })?
    }

    pub fn delete_gas_limit(&self, pubkey: PublicKeyBytes) -> Result<()> {
        self.validator_definitions.update(|validator_definitions| {
            let definition = validator_definitions
                .get_mut(pubkey)
                .ok_or(Error::NotFound)?;

            definition.gas_limit = None;

            Ok(())
        })?
    }

    pub fn set_builder_config(
        &self,
        pubkey: PublicKeyBytes,
        builder_config: BuilderConfigOptions,
    ) -> Result<()> {
        let BuilderConfigOptions {
            min_bid,
            builder_boost_factor,
            builders,
        } = builder_config;

        resolve_builder_config(builders.as_deref(), &self.builder_config_defaults(pubkey))?;

        self.validator_definitions.update(|validator_definitions| {
            let definition = validator_definitions
                .get_mut(pubkey)
                .ok_or(Error::NotFound)?;

            definition.builder_options = BuilderOptions {
                builder_boost_factor,
                min_bid,
                builders,
                ..BuilderOptions::default()
            };

            Ok(())
        })?
    }

    /// Resolve the builder boost factor for `pubkey`: per-validator overrides declared in
    /// `validators.yml` take precedence over the process-wide default.
    ///
    /// - `prefer_builder_proposals == Some(true)` → `u64::MAX` (always prefer the builder)
    /// - `builder_boost_factor == Some(n)`        → `n` (percentage applied to the builder bid)
    /// - `builder_proposals == Some(false)`       → `Uint256::ZERO` (always prefer local)
    /// - otherwise                                → the process-wide default
    #[must_use]
    pub fn builder_boost_factor(&self, pubkey: PublicKeyBytes) -> Uint256 {
        let validator_definitions = self.validator_definitions.read();
        let default_builder_boost_factor = self.builder_settings.default_builder_boost_factor;

        let Some(definition) = validator_definitions.get(pubkey) else {
            return default_builder_boost_factor;
        };

        let BuilderOptions {
            prefer_builder_proposals,
            builder_boost_factor,
            builder_proposals,
            ..
        } = definition.builder_options;

        if prefer_builder_proposals == Some(true) {
            Uint256::from_u64(u64::MAX)
        } else if let Some(factor) = builder_boost_factor {
            Uint256::from_u64(factor)
        } else if builder_proposals == Some(false) {
            Uint256::ZERO
        } else {
            default_builder_boost_factor
        }
    }

    #[must_use]
    pub fn builder_min_bid(&self, pubkey: PublicKeyBytes) -> Gwei {
        self.validator_definitions
            .read()
            .get(pubkey)
            .and_then(|definition| definition.builder_options.min_bid)
            .unwrap_or(self.builder_settings.default_builder_min_bid)
    }

    pub fn resolved_builder_config(&self, pubkey: PublicKeyBytes) -> Result<ResolvedBuilderConfig> {
        let builders = self
            .validator_definitions
            .read()
            .get(pubkey)
            .ok_or(Error::NotFound)?
            .builder_options
            .builders
            .clone();

        resolve_builder_config(builders.as_deref(), &self.builder_config_defaults(pubkey))
            .map_err(Into::into)
    }

    fn builder_config_defaults(&self, pubkey: PublicKeyBytes) -> BuilderConfigDefaults<'_> {
        let BuilderSettings {
            default_builder_max_execution_payment,
            allow_trusted_payments,
            payload_builder_urls,
            ..
        } = &self.builder_settings;

        BuilderConfigDefaults {
            urls: payload_builder_urls,
            min_bid: self.builder_min_bid(pubkey),
            builder_boost_factor: u64::try_from(self.builder_boost_factor(pubkey))
                .unwrap_or(u64::MAX),
            max_execution_payment: *default_builder_max_execution_payment,
            allow_trusted_payments: *allow_trusted_payments,
        }
    }

    pub fn delete_builder_config(&self, pubkey: PublicKeyBytes) -> Result<()> {
        self.validator_definitions.update(|validator_definitions| {
            let definition = validator_definitions
                .get_mut(pubkey)
                .ok_or(Error::NotFound)?;

            definition.builder_options = BuilderOptions::default();

            Ok(())
        })?
    }

    pub fn graffiti_bytes(&self, pubkey: PublicKeyBytes) -> Result<Option<H256>> {
        self.validator_definitions
            .read()
            .get(pubkey)
            .and_then(|definition| definition.graffiti.as_deref())
            .map(misc::parse_graffiti)
            .transpose()
    }

    pub fn graffiti(&self, pubkey: PublicKeyBytes) -> Result<String> {
        let graffiti_bytes = self
            .graffiti_bytes(pubkey)?
            .unwrap_or(self.default_graffiti);

        Ok(str::from_utf8(graffiti_bytes.as_bytes())?
            .trim_end_matches('\0')
            .into())
    }

    pub fn set_graffiti(&self, pubkey: PublicKeyBytes, graffiti: &str) -> Result<()> {
        // Validate before storing so an unparsable graffiti never reaches the file.
        misc::parse_graffiti(graffiti)?;

        self.validator_definitions.update(|validator_definitions| {
            let definition = validator_definitions
                .get_mut(pubkey)
                .ok_or(Error::NotFound)?;

            definition.graffiti = Some(graffiti.to_owned());

            Ok(())
        })?
    }

    pub fn delete_graffiti(&self, pubkey: PublicKeyBytes) -> Result<()> {
        self.validator_definitions.update(|validator_definitions| {
            let definition = validator_definitions
                .get_mut(pubkey)
                .ok_or(Error::NotFound)?;

            definition.graffiti = None;

            Ok(())
        })?
    }
}

/// Legacy `proposer-configs` validators, split by whether they had a definition to attach to.
#[derive(Debug)]
pub struct LegacyMigration {
    /// Migrated into the definitions; [`prune_legacy_database`] removes their rows.
    pub migrated: Vec<PublicKeyBytes>,
    /// No entry; their rows stay in the database for a later run.
    pub skipped: Vec<PublicKeyBytes>,
}

/// Fold the legacy `proposer-configs` database into `validator_definitions`, or `None` if absent.
///
/// Existing settings win. Read-only: rows are deleted by [`prune_legacy_database`] after a save.
pub fn migrate_legacy_database(
    validator_definitions: &mut ValidatorDefinitions,
    validator_directory: &Path,
) -> Result<Option<LegacyMigration>> {
    if !validator_directory.join("mdbx.dat").exists() {
        return Ok(None);
    }

    let database = Database::persistent(
        "proposer-configs",
        validator_directory,
        DB_MAX_SIZE,
        DatabaseMode::ReadOnly,
        None,
    )?;

    // The named database is absent until a setting was stored; opening it then fails: nothing to migrate.
    let Ok(iterator) = database.iterator_ascending(Vec::<u8>::new()..) else {
        return Ok(Some(LegacyMigration {
            migrated: vec![],
            skipped: vec![],
        }));
    };

    // Keys are a one-byte setting prefix plus the hex public key; collect the distinct validators.
    let mut pubkeys = Vec::new();

    for result in iterator {
        let (key, _) = result?;

        let Some((_, pubkey_hex)) = key.split_first() else {
            continue;
        };

        let pubkey = str::from_utf8(pubkey_hex)?.parse::<PublicKeyBytes>()?;

        if !pubkeys.contains(&pubkey) {
            pubkeys.push(pubkey);
        }
    }

    let mut migrated = vec![];
    let mut skipped = vec![];

    for pubkey in pubkeys {
        // Only attach settings to validators that have an entry; others keep their rows.
        let Some(definition) = validator_definitions.get_mut(pubkey) else {
            skipped.push(pubkey);
            continue;
        };

        migrated.push(pubkey);

        // Existing settings win.
        if definition.fee_recipient.is_none() {
            definition.fee_recipient = db_get(&database, FeeRecipientByPubkey(pubkey))?;
        }

        if definition.gas_limit.is_none() {
            definition.gas_limit = db_get(&database, GasLimitByPubkey(pubkey))?;
        }

        if definition.graffiti.is_none()
            && let Some(graffiti) = db_get::<H256>(&database, GraffitiByPubkey(pubkey))?
        {
            definition.graffiti = Some(graffiti_to_string(graffiti));
        }
    }

    Ok(Some(LegacyMigration { migrated, skipped }))
}

/// Delete the migrated validators' rows from the legacy `proposer-configs` database, and the
/// database files themselves once it holds nothing more. Returns whether the database was removed.
pub fn prune_legacy_database(
    validator_directory: &Path,
    migrated: &[PublicKeyBytes],
) -> Result<bool> {
    let database = Database::persistent(
        "proposer-configs",
        validator_directory,
        DB_MAX_SIZE,
        DatabaseMode::ReadWrite,
        None,
    )?;

    for pubkey in migrated.iter().copied() {
        database.delete(FeeRecipientByPubkey(pubkey).to_string())?;
        database.delete(GasLimitByPubkey(pubkey).to_string())?;
        database.delete(GraffitiByPubkey(pubkey).to_string())?;
    }

    let is_empty = match database.iterator_ascending(Vec::<u8>::new()..) {
        Ok(mut iterator) => iterator.next().is_none(),
        // The named database is absent until a setting is stored; nothing is left to keep.
        Err(_) => true,
    };

    drop(database);

    if is_empty {
        remove_legacy_database(validator_directory)?;
    }

    Ok(is_empty)
}

/// Remove the legacy `proposer-configs` database from the validator directory.
fn remove_legacy_database(validator_directory: &Path) -> Result<()> {
    for name in ["mdbx.dat", "mdbx.lck"] {
        let path = validator_directory.join(name);

        match fs_err::remove_file(&path) {
            Ok(()) => {}
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
    }

    Ok(())
}

/// Convert a raw graffiti value into text, trimming trailing null padding (inverse of `parse_graffiti`).
///
/// Non-UTF-8 graffiti falls back to a lossy conversion so migration never fails.
fn graffiti_to_string(graffiti: H256) -> String {
    String::from_utf8_lossy(graffiti.as_bytes())
        .trim_end_matches('\0')
        .to_owned()
}

/// Read and JSON-decode a single value from the legacy database, if the key is present.
fn db_get<V: DeserializeOwned>(
    database: &Database,
    key: impl core::fmt::Display,
) -> Result<Option<V>> {
    database
        .get(key.to_string())?
        .map(|bytes| serde_json::from_slice(&bytes))
        .transpose()
        .map_err(Into::into)
}

/// Keys of the legacy `proposer-configs` database: a one-byte setting prefix plus the lower-hex pubkey.
#[derive(Display)]
#[display("{}{_0:x}", Self::PREFIX)]
struct FeeRecipientByPubkey(PublicKeyBytes);

impl FeeRecipientByPubkey {
    const PREFIX: &'static str = "f";
}

#[derive(Display)]
#[display("{}{_0:x}", Self::PREFIX)]
struct GasLimitByPubkey(PublicKeyBytes);

impl GasLimitByPubkey {
    const PREFIX: &'static str = "g";
}

#[derive(Display)]
#[display("{}{_0:x}", Self::PREFIX)]
struct GraffitiByPubkey(PublicKeyBytes);

impl GraffitiByPubkey {
    const PREFIX: &'static str = "r";
}

#[cfg(test)]
mod tests {
    use std::sync::RwLock;

    use tempfile::Builder;

    use super::*;
    use crate::validator_definitions::{
        DefinitionsStorage, SigningMethod, ValidatorDefinition, ValidatorDefinitions,
    };

    /// Definitions seeded with an entry for [`PUBKEY`]; setters only mutate existing entries.
    fn definitions_with_pubkey() -> ValidatorDefinitions {
        let mut validator_definitions = ValidatorDefinitions::default();
        validator_definitions.push(ValidatorDefinition::new(
            PUBKEY,
            SigningMethod::KeystoreStorage,
        ));
        validator_definitions
    }

    const DEFAULT_GRAFFITI: &str = "Grandine";
    const DEFAULT_FEE_RECIPIENT: ExecutionAddress = ExecutionAddress::repeat_byte(1);
    const DEFAULT_GAS_LIMIT: Gas = 60_000_000;
    const TEST_FEE_RECIPIENT: ExecutionAddress = ExecutionAddress::repeat_byte(2);
    const PUBKEY: PublicKeyBytes = PublicKeyBytes::repeat_byte(1);

    fn in_memory() -> Result<ProposerConfigs> {
        let graffiti_bytes = misc::parse_graffiti(DEFAULT_GRAFFITI)?;

        let validator_definitions = Arc::new(ValidatorDefinitionsWithStorage::new(
            Arc::new(RwLock::new(definitions_with_pubkey())),
            DefinitionsStorage::InMemory,
        ));

        Ok(ProposerConfigs::new(
            Some(DEFAULT_FEE_RECIPIENT),
            Some(DEFAULT_GAS_LIMIT),
            graffiti_bytes,
            BuilderSettings::default(),
            validator_definitions,
        ))
    }

    #[test]
    fn test_get_fee_recipient_when_recipient_is_not_set() -> Result<()> {
        let proposer_configs = in_memory()?;

        assert_eq!(
            proposer_configs.fee_recipient(PUBKEY),
            DEFAULT_FEE_RECIPIENT
        );

        Ok(())
    }

    // Only a configured fee recipient may be told to other beacon nodes.
    #[test]
    fn configured_fee_recipient_has_no_fallback() -> Result<()> {
        let validator_definitions = Arc::new(ValidatorDefinitionsWithStorage::new(
            Arc::new(RwLock::new(definitions_with_pubkey())),
            DefinitionsStorage::InMemory,
        ));

        let proposer_configs = ProposerConfigs::new(
            None,
            Some(DEFAULT_GAS_LIMIT),
            H256::default(),
            BuilderSettings::default(),
            validator_definitions,
        );

        assert_eq!(proposer_configs.configured_fee_recipient(PUBKEY), None);
        assert_eq!(
            proposer_configs.fee_recipient(PUBKEY),
            GRANDINE_DONATION_ADDRESS
        );

        proposer_configs.set_fee_recipient(PUBKEY, TEST_FEE_RECIPIENT)?;

        assert_eq!(
            proposer_configs.configured_fee_recipient(PUBKEY),
            Some(TEST_FEE_RECIPIENT),
        );

        Ok(())
    }

    // Proposers are prepared from the lookup for many keys, which must answer as the one for a
    // single key does: the definition's own recipient, else the default.
    #[test]
    fn configured_fee_recipients_match_the_lookup_for_one_key() -> Result<()> {
        let proposer_configs = in_memory()?;
        let pubkey_without_definition = PublicKeyBytes::repeat_byte(2);

        proposer_configs.set_fee_recipient(PUBKEY, TEST_FEE_RECIPIENT)?;

        let configured_fee_recipient = proposer_configs.configured_fee_recipients();

        assert_eq!(configured_fee_recipient(PUBKEY), Some(TEST_FEE_RECIPIENT));

        assert_eq!(
            configured_fee_recipient(pubkey_without_definition),
            Some(DEFAULT_FEE_RECIPIENT),
        );

        for pubkey in [PUBKEY, pubkey_without_definition] {
            assert_eq!(
                configured_fee_recipient(pubkey),
                proposer_configs.configured_fee_recipient(pubkey),
            );
        }

        Ok(())
    }

    #[test]
    fn test_set_and_get_fee_recipient() -> Result<()> {
        let proposer_configs = in_memory()?;

        proposer_configs.set_fee_recipient(PUBKEY, TEST_FEE_RECIPIENT)?;

        assert_eq!(proposer_configs.fee_recipient(PUBKEY), TEST_FEE_RECIPIENT);

        Ok(())
    }

    #[test]
    fn test_set_zero_fee_recipient_is_refused() -> Result<()> {
        let proposer_configs = in_memory()?;

        proposer_configs.set_fee_recipient(PUBKEY, TEST_FEE_RECIPIENT)?;

        let error = proposer_configs
            .set_fee_recipient(PUBKEY, ExecutionAddress::zero())
            .expect_err("the zero fee recipient should be refused");

        assert!(matches!(
            error.downcast_ref::<Error>(),
            Some(Error::ZeroFeeRecipient),
        ));
        assert_eq!(proposer_configs.fee_recipient(PUBKEY), TEST_FEE_RECIPIENT);

        Ok(())
    }

    #[test]
    fn test_delete_fee_recipient() -> Result<()> {
        let proposer_configs = in_memory()?;

        proposer_configs.set_fee_recipient(PUBKEY, TEST_FEE_RECIPIENT)?;
        proposer_configs.delete_fee_recipient(PUBKEY)?;

        assert_eq!(
            proposer_configs.fee_recipient(PUBKEY),
            DEFAULT_FEE_RECIPIENT
        );

        Ok(())
    }

    #[test]
    fn test_get_gas_limit_when_gas_limit_is_not_set() -> Result<()> {
        let proposer_configs = in_memory()?;

        assert_eq!(proposer_configs.gas_limit(PUBKEY), Some(DEFAULT_GAS_LIMIT));

        Ok(())
    }

    #[test]
    fn test_set_and_get_gas_limit() -> Result<()> {
        let proposer_configs = in_memory()?;

        proposer_configs.set_gas_limit(PUBKEY, 12345)?;

        assert_eq!(proposer_configs.gas_limit(PUBKEY), Some(12345));

        Ok(())
    }

    #[test]
    fn test_delete_gas_limit() -> Result<()> {
        let proposer_configs = in_memory()?;

        proposer_configs.set_gas_limit(PUBKEY, 12345)?;
        proposer_configs.delete_gas_limit(PUBKEY)?;

        assert_eq!(proposer_configs.gas_limit(PUBKEY), Some(DEFAULT_GAS_LIMIT));

        Ok(())
    }

    #[test]
    fn test_get_graffiti_when_graffiti_is_not_set() -> Result<()> {
        let proposer_configs = in_memory()?;

        assert_eq!(proposer_configs.graffiti(PUBKEY)?, DEFAULT_GRAFFITI);

        Ok(())
    }

    #[test]
    fn test_set_and_get_graffiti() -> Result<()> {
        let proposer_configs = in_memory()?;

        proposer_configs.set_graffiti(PUBKEY, "Hello, world!")?;

        assert_eq!(proposer_configs.graffiti(PUBKEY)?, "Hello, world!");

        Ok(())
    }

    /// A setting for a validator with no entry must be refused, not silently dropped.
    #[test]
    fn test_settings_for_an_unknown_validator_are_refused() -> Result<()> {
        const UNKNOWN_PUBKEY: PublicKeyBytes = PublicKeyBytes::repeat_byte(9);

        let proposer_configs = in_memory()?;

        proposer_configs
            .set_fee_recipient(UNKNOWN_PUBKEY, TEST_FEE_RECIPIENT)
            .expect_err("setting a fee recipient for an unknown validator must fail");
        proposer_configs
            .set_gas_limit(UNKNOWN_PUBKEY, 12345)
            .expect_err("setting a gas limit for an unknown validator must fail");
        proposer_configs
            .set_graffiti(UNKNOWN_PUBKEY, "graffiti")
            .expect_err("setting a graffiti for an unknown validator must fail");
        proposer_configs
            .delete_fee_recipient(UNKNOWN_PUBKEY)
            .expect_err("deleting a fee recipient for an unknown validator must fail");

        assert!(
            !proposer_configs
                .validator_definitions
                .read()
                .contains(UNKNOWN_PUBKEY)
        );

        Ok(())
    }

    #[test]
    fn test_delete_graffiti() -> Result<()> {
        let proposer_configs = in_memory()?;

        proposer_configs.set_graffiti(PUBKEY, "Hello, world!")?;
        proposer_configs.delete_graffiti(PUBKEY)?;

        assert_eq!(proposer_configs.graffiti(PUBKEY)?, DEFAULT_GRAFFITI);

        Ok(())
    }

    fn rejected_builder_config(builder_config: serde_json::Value) -> Result<()> {
        let proposer_configs = in_memory()?;

        proposer_configs
            .set_builder_config(PUBKEY, serde_json::from_value(builder_config)?)
            .expect_err("an invalid builder config must be rejected");

        let builder_options = proposer_configs
            .validator_definitions
            .read()
            .get(PUBKEY)
            .map(|definition| definition.builder_options.clone())
            .expect("the validator has an entry");

        assert_eq!(builder_options.min_bid, None);
        assert_eq!(builder_options.builders, None);

        Ok(())
    }

    #[test]
    fn test_set_builder_config_rejects_duplicate_builders() -> Result<()> {
        rejected_builder_config(serde_json::json!({
            "min_bid": "10",
            "builders": [
                {"url": "https://builder.example.com"},
                {"url": "https://builder.example.com", "auth_data": "0x6275696c6465722e6578616d706c652e636f6d"},
            ],
        }))
    }

    #[test]
    fn test_set_builder_config_rejects_trusted_payments_without_opting_in() -> Result<()> {
        rejected_builder_config(serde_json::json!({
            "min_bid": "10",
            "builders": [{"url": "https://builder.example.com", "max_execution_payment": "1"}],
        }))
    }

    #[test]
    fn test_settings_persist_across_reload() -> Result<()> {
        let tempdir = Builder::new()
            .prefix("validators")
            .rand_bytes(10)
            .tempdir()?;

        let path = ValidatorDefinitions::file_path(tempdir.path());
        let graffiti_bytes = misc::parse_graffiti(DEFAULT_GRAFFITI)?;
        let mut loaded = ValidatorDefinitions::load_or_default(&path)?;

        loaded.push(ValidatorDefinition::new(
            PUBKEY,
            SigningMethod::KeystoreStorage,
        ));

        let validator_definitions = Arc::new(ValidatorDefinitionsWithStorage::new(
            Arc::new(RwLock::new(loaded)),
            DefinitionsStorage::Persistent(path.clone()),
        ));

        let proposer_configs = ProposerConfigs::new(
            Some(DEFAULT_FEE_RECIPIENT),
            Some(DEFAULT_GAS_LIMIT),
            graffiti_bytes,
            BuilderSettings::default(),
            validator_definitions,
        );

        proposer_configs.set_gas_limit(PUBKEY, 12345)?;
        proposer_configs.set_fee_recipient(PUBKEY, TEST_FEE_RECIPIENT)?;

        // A freshly loaded instance must observe the previously persisted settings.
        let reloaded_definitions = Arc::new(ValidatorDefinitionsWithStorage::new(
            Arc::new(RwLock::new(ValidatorDefinitions::load(&path)?)),
            DefinitionsStorage::Persistent(path),
        ));

        let reloaded = ProposerConfigs::new(
            Some(DEFAULT_FEE_RECIPIENT),
            Some(DEFAULT_GAS_LIMIT),
            graffiti_bytes,
            BuilderSettings::default(),
            reloaded_definitions,
        );

        assert_eq!(reloaded.gas_limit(PUBKEY), Some(12345));
        assert_eq!(reloaded.fee_recipient(PUBKEY), TEST_FEE_RECIPIENT);

        Ok(())
    }

    /// Settings for entryless validators survive in the legacy database until they gain an entry.
    #[test]
    fn test_legacy_database_migration_keeps_homeless_settings() -> Result<()> {
        const OTHER_PUBKEY: PublicKeyBytes = PublicKeyBytes::repeat_byte(2);

        let tempdir = Builder::new()
            .prefix("proposer-configs")
            .rand_bytes(10)
            .tempdir()?;
        let validator_directory = tempdir.path();

        let database = Database::persistent(
            "proposer-configs",
            validator_directory,
            DB_MAX_SIZE,
            DatabaseMode::ReadWrite,
            None,
        )?;

        for pubkey in [PUBKEY, OTHER_PUBKEY] {
            database.put(
                FeeRecipientByPubkey(pubkey).to_string(),
                serde_json::to_string(&TEST_FEE_RECIPIENT)?,
            )?;
        }

        drop(database);

        // Only `PUBKEY` has an entry, so only its row is migrated and pruned.
        let mut validator_definitions = definitions_with_pubkey();

        let migration = migrate_legacy_database(&mut validator_definitions, validator_directory)?
            .expect("the legacy database exists");

        assert_eq!(migration.migrated, vec![PUBKEY]);
        assert_eq!(migration.skipped, vec![OTHER_PUBKEY]);
        assert_eq!(
            validator_definitions
                .get(PUBKEY)
                .and_then(|definition| definition.fee_recipient),
            Some(TEST_FEE_RECIPIENT),
        );

        assert!(!prune_legacy_database(
            validator_directory,
            &migration.migrated
        )?);
        assert!(validator_directory.join("mdbx.dat").exists());

        // Once the validator gains an entry, a later run migrates it and removes the empty database.
        validator_definitions.push(ValidatorDefinition::new(
            OTHER_PUBKEY,
            SigningMethod::KeystoreStorage,
        ));

        let migration = migrate_legacy_database(&mut validator_definitions, validator_directory)?
            .expect("the legacy database still exists");

        assert_eq!(migration.migrated, vec![OTHER_PUBKEY]);
        assert_eq!(migration.skipped, vec![]);
        assert_eq!(
            validator_definitions
                .get(OTHER_PUBKEY)
                .and_then(|definition| definition.fee_recipient),
            Some(TEST_FEE_RECIPIENT),
        );

        assert!(prune_legacy_database(
            validator_directory,
            &migration.migrated
        )?);
        assert!(!validator_directory.join("mdbx.dat").exists());

        Ok(())
    }
}
