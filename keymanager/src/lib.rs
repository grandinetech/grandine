pub use keystores::{ValidatingPubkey, load_key_storage, load_key_storage_password};
pub use misc::{Error as KeymanagerError, OperationStatus as KeymanagerOperationStatus};
pub use remote_keys::{ListedRemoteKey, RemoteKey};
pub use types::bellatrix::primitives::Gas;

pub use crate::{
    builder_config::{
        BuilderConfigDefaults, BuilderConfigError, BuilderConfigOptions, BuilderEntryOptions,
        BuilderSettings, ResolvedBuilderConfig, ResolvedBuilderEntry, resolve_builder_config,
    },
    proposer_configs::{
        GRANDINE_DONATION_ADDRESS, LegacyMigration, ProposerConfigs, migrate_legacy_database,
        prune_legacy_database,
    },
    validator_definitions::{
        BuilderOptions, DefinitionsStorage, KeystorePassword, SigningMethod, ValidatorDefinition,
        ValidatorDefinitions, ValidatorDefinitionsWithStorage, Web3SignerOptions,
    },
};

use std::{
    path::{Path, PathBuf},
    sync::Arc,
};

use anyhow::Result;
use futures::lock::Mutex;
use signer::Signer;
use slashing_protection::SlashingProtector;
use std_ext::ArcExt as _;
use types::phase0::primitives::H256;

use crate::{keystores::KeystoreManager, remote_keys::RemoteKeyManager};

mod builder_config;
mod keystores;
mod misc;
mod proposer_configs;
mod remote_keys;
mod validator_definitions;

pub struct KeyManager {
    proposer_configs: Arc<ProposerConfigs>,
    keystores: KeystoreManager,
    remote_keys: RemoteKeyManager,
}

impl KeyManager {
    pub fn new_in_memory(
        signer: Arc<Signer>,
        slashing_protector: Arc<Mutex<SlashingProtector>>,
        genesis_validators_root: H256,
        proposer_configs: Arc<ProposerConfigs>,
        validator_definitions: Arc<ValidatorDefinitionsWithStorage>,
    ) -> Self {
        let keystore_manager = KeystoreManager::new_in_memory(
            signer.clone_arc(),
            slashing_protector.clone_arc(),
            genesis_validators_root,
            validator_definitions.clone_arc(),
        );

        let remote_keys_manager =
            RemoteKeyManager::new(signer, slashing_protector, validator_definitions);

        Self {
            proposer_configs,
            keystores: keystore_manager,
            remote_keys: remote_keys_manager,
        }
    }

    #[expect(clippy::too_many_arguments)]
    pub fn new_persistent(
        signer: Arc<Signer>,
        slashing_protector: Arc<Mutex<SlashingProtector>>,
        genesis_validators_root: H256,
        validator_directory: PathBuf,
        secrets_directory: PathBuf,
        keystore_storage_password_path: Option<&Path>,
        proposer_configs: Arc<ProposerConfigs>,
        validator_definitions: Arc<ValidatorDefinitionsWithStorage>,
    ) -> Result<Self> {
        let keystore_manager = KeystoreManager::new_persistent(
            signer.clone_arc(),
            slashing_protector.clone_arc(),
            genesis_validators_root,
            validator_directory,
            secrets_directory,
            keystore_storage_password_path,
            validator_definitions.clone_arc(),
        )?;

        let remote_keys_manager =
            RemoteKeyManager::new(signer, slashing_protector, validator_definitions);

        Ok(Self {
            proposer_configs,
            keystores: keystore_manager,
            remote_keys: remote_keys_manager,
        })
    }

    /// Refuses keystore imports: the BLS keys they bring cannot sign on a PQ network.
    #[must_use]
    pub const fn require_pq_keystores(mut self) -> Self {
        self.keystores.pq_keystores_required = true;
        self
    }

    #[must_use]
    pub const fn proposer_configs(&self) -> &Arc<ProposerConfigs> {
        &self.proposer_configs
    }

    #[must_use]
    pub const fn keystores(&self) -> &KeystoreManager {
        &self.keystores
    }

    #[must_use]
    pub const fn remote_keys(&self) -> &RemoteKeyManager {
        &self.remote_keys
    }
}
