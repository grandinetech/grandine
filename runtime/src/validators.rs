use std::{
    collections::{HashMap, HashSet},
    path::{Path, PathBuf},
    sync::Arc,
    thread,
    time::Instant,
};

use anyhow::{Context as _, Error, Result, bail, ensure};
use bls::{PublicKeyBytes, SecretKey, traits::SecretKey as _};
use eip_2335::Keystore;
use erc_8519::{Erc8517Path, PqKeystore};
use helper_functions::accessors;
use itertools::{Either, Itertools as _};
use keymanager::{SigningMethod, ValidatorDefinition, ValidatorDefinitions};
use logging::{info_with_peers, warn_with_peers};
use rayon::{
    ThreadPoolBuilder,
    iter::{IntoParallelIterator as _, IntoParallelRefIterator as _, ParallelIterator as _},
};
use serde::Deserialize;
use signer::{KeyOrigin, PqKey, PqKeyRanges, PublishedKeyCaches};
use slashing_protection::SlashingProtector;
use std_ext::ArcExt;
use tap::{Pipe as _, TryConv as _};
use tokio::sync::watch;
use types::{
    combined::BeaconState,
    izar::validator_list::{padded_pubkey, unpadded_pubkey},
    phase0::{
        consts::FAR_FUTURE_EPOCH,
        primitives::{ChainId, ValidatorIndex},
    },
    preset::Preset,
    traits::BeaconState as _,
};
use validator_key_cache::ValidatorKeyCache;
use xmss::XmssPublicKey;
use zeroize::Zeroizing;

use crate::runtime::Error as RuntimeError;

#[derive(Clone, Default)]
#[cfg_attr(test, derive(PartialEq, Eq, Debug))]
pub struct Validators {
    pub keystore_dir: PathBuf,
    pub keystore_password_file: PathBuf,
}

enum KeystoreExtension {
    Json,
    None,
}

impl Validators {
    fn keymap_from_paths(&self) -> Result<HashMap<PathBuf, PathBuf>> {
        let keystore_password_file = self.keystore_password_file.as_path();
        let individual_passwords = keystore_password_file.is_dir();

        let keystores = fs_err::read_dir(&self.keystore_dir)?
            .map(|entry| entry.map(|entry| entry.path()))
            .collect::<Result<Vec<_>, _>>()?
            .into_iter()
            .filter_map(|keystore_file| {
                // None is a supported extension
                let supported_extension = match keystore_file.extension() {
                    None => Some(KeystoreExtension::None),
                    Some(extension) => (extension == "json").then_some(KeystoreExtension::Json),
                };

                if let Some(extension) = supported_extension {
                    let password_file = if individual_passwords {
                        let file_stem = keystore_file
                            .file_stem()
                            .expect("directory entries have file names");

                        let password_file = keystore_password_file.join(file_stem);

                        match extension {
                            KeystoreExtension::Json => password_file.with_extension("txt"),
                            KeystoreExtension::None => password_file,
                        }
                    } else {
                        keystore_password_file.to_path_buf()
                    };

                    Some((keystore_file, password_file))
                } else {
                    None
                }
            })
            .collect();

        Ok(keystores)
    }

    /// Auto-discover keystores, appending an entry for each whose pubkey is not already in `definitions`.
    ///
    /// Additive only. A keystore without a declared `pubkey` field is skipped.
    pub fn discover(&self, definitions: &mut ValidatorDefinitions) -> Result<()> {
        for (keystore_path, password_path) in self.keymap_from_paths()? {
            let keystore = match parse_keystore(&keystore_path) {
                Ok(keystore) => keystore,
                Err(error) => {
                    // A keystore directory may contain unrelated files (e.g. `deposit_data*`).
                    if keystore_path.file_name().is_some_and(|filename| {
                        filename.to_string_lossy().starts_with("deposit_data")
                    }) {
                        warn_with_peers!(
                            "Ignoring loading {} file because it's not a valid keystore file. \
                            Keystore can only contain valid keystore files. \
                            Please make sure that keystore dir does not contain deposit_data* file",
                            keystore_path.display()
                        );

                        continue;
                    }

                    return Err(error);
                }
            };

            let Some(pubkey) = keystore.pubkey() else {
                warn_with_peers!(
                    "keystore {} has no public key field; skipping auto-discovery",
                    keystore_path.display(),
                );

                continue;
            };

            if definitions.contains(pubkey) {
                continue;
            }

            definitions.push(ValidatorDefinition::new(
                pubkey,
                SigningMethod::LocalKeystore {
                    keystore_path,
                    keystore_password_path: Some(password_path),
                    keystore_password: None,
                },
            ));
        }

        Ok(())
    }
}

enum AnyKeystore {
    Bls(Keystore),
    Pq(PqKeystore),
}

impl AnyKeystore {
    /// The public key that states hold: a padded one for an ERC-8519 keystore.
    fn pubkey(&self) -> Option<PublicKeyBytes> {
        match self {
            Self::Bls(keystore) => keystore.pubkey(),
            Self::Pq(keystore) => Some(padded_pubkey(keystore.pubkey().into())),
        }
    }
}

#[derive(Deserialize)]
struct KeystoreVersion {
    version: u64,
}

/// Read and parse a keystore file by its version, without decrypting it.
fn parse_keystore(keystore_path: &Path) -> Result<AnyKeystore> {
    let keystore_bytes = Zeroizing::new(fs_err::read(keystore_path)?);
    let bytes = keystore_bytes.as_slice();

    let keystore = serde_json::from_slice(bytes).and_then(|KeystoreVersion { version }| {
        if version == erc_8519::VERSION {
            serde_json::from_slice(bytes).map(AnyKeystore::Pq)
        } else {
            serde_json::from_slice(bytes).map(AnyKeystore::Bls)
        }
    });

    keystore.map_err(|error| {
        Error::new(error).context(format!(
            "Failed to load a keystore from file {}",
            keystore_path.display(),
        ))
    })
}

pub type BlsValidator = (PublicKeyBytes, Arc<SecretKey>, KeyOrigin);
pub type PqValidator = (PublicKeyBytes, Arc<PqKey>);

/// What loading the keys of ERC-8519 keystores takes.
pub struct PqKeyOptions {
    /// Before Izar, validators sign with BLS keys, so a network that forks to Izar needs both.
    pub bls_keys_allowed: bool,
    pub chain_id: ChainId,
    pub ranges: Option<PqKeyRanges>,
    pub cache_directory: Option<PathBuf>,
    pub published_caches: Option<PublishedKeyCaches>,
}

/// Decrypted ERC-8519 keystores whose keys are not built yet. Building them takes minutes for
/// many keys.
pub struct PendingPqKeys {
    keys: Vec<PendingPqKey>,
    ranges: PqKeyRanges,
    cache_directory: Option<PathBuf>,
    published_caches: Option<PublishedKeyCaches>,
}

struct PendingPqKey {
    pubkey: PublicKeyBytes,
    public_key: XmssPublicKey,
    account_seed: Zeroizing<[u8; 32]>,
    account: Option<u32>,
    keystore_path: PathBuf,
}

impl PendingPqKeys {
    #[must_use]
    pub const fn len(&self) -> usize {
        self.keys.len()
    }

    pub fn load(self) -> Result<Vec<PqValidator>> {
        let Self {
            keys,
            ranges,
            cache_directory,
            published_caches,
        } = self;

        keys.into_par_iter()
            .map(|key| {
                let pq_key = PqKey::load(
                    &key.account_seed,
                    key.public_key,
                    &ranges,
                    cache_directory.as_deref(),
                    published_caches.as_ref().zip(key.account),
                )
                .with_context(|| {
                    format!("failed to load PQ keystore {}", key.keystore_path.display())
                })?;

                Ok((key.pubkey, Arc::new(pq_key)))
            })
            .collect()
    }
}

/// PQ keys built on a thread of their own, so that BLS keys can sign while they are.
#[derive(Clone)]
pub struct BackgroundPqKeys(watch::Receiver<Option<Arc<Result<Vec<PqValidator>>>>>);

impl BackgroundPqKeys {
    pub fn start(pending_pq_keys: PendingPqKeys) -> Result<Self> {
        let (sender, receiver) = watch::channel(None);
        let count = pending_pq_keys.len();

        // Builds take seconds per key and cannot be preempted, so on the global pool they would
        // hold up the work of the node.
        let pool = ThreadPoolBuilder::new()
            .num_threads((num_cpus::get() / 2).max(1))
            .thread_name(|index| format!("pq-key-builder-{index}"))
            .build()?;

        info_with_peers!("building {count} PQ key(s) in the background");

        thread::Builder::new()
            .name("pq-key-builder".to_owned())
            .spawn(move || {
                let started_at = Instant::now();
                let result = pool.install(|| pending_pq_keys.load());

                if result.is_ok() {
                    info_with_peers!("built {count} PQ key(s) in {:?}", started_at.elapsed());
                }

                sender.send_replace(Some(Arc::new(result)));
            })?;

        Ok(Self(receiver))
    }

    pub async fn wait(mut self) -> Result<Vec<PqValidator>> {
        let built = self.0.wait_for(Option::is_some).await;

        match built.as_deref().map(Option::as_deref) {
            Ok(Some(Ok(pq_validators))) => Ok(pq_validators.clone()),
            Ok(Some(Err(error))) => bail!("{error:?}"),
            Ok(None) | Err(_) => bail!("the PQ key builder stopped"),
        }
    }
}

/// Decrypt the keystores of all enabled validator definitions into signing keys.
///
/// Sources keystores and passwords from `validators.yml`; settings-only entries are skipped.
/// `pq_options` is `None` on networks without Izar, which refuse ERC-8519 keystores. PQ keystores
/// are only decrypted: [`PendingPqKeys::load`] builds their keys.
pub fn normalize_definitions(
    definitions: &ValidatorDefinitions,
    validator_directory: Option<&Path>,
    validator_key_cache: Option<&mut ValidatorKeyCache>,
    pq_options: Option<PqKeyOptions>,
) -> Result<(Vec<BlsValidator>, Option<PendingPqKeys>)> {
    let key_definitions = definitions.enabled_keystores().collect::<Vec<_>>();

    // Collect keystores and passwords first; keys are loaded from the cache or decrypted below.
    let (bls_keystores, pq_keystores): (Vec<_>, Vec<_>) = key_definitions
        .par_iter()
        .map(|definition| {
            let keystore_path = definition
                .keystore_file()
                .expect("enabled_keystores yields only file-backed entries");

            let password = definition
                .keystore_password()?
                .expect("enabled_keystores yields only file-backed entries");

            let normalized_password = eip_2335::normalize_password(password.as_str().as_bytes())?;
            let keystore = parse_keystore(keystore_path)?;

            Ok((*definition, keystore, normalized_password))
        })
        .collect::<Result<Vec<_>>>()?
        .into_iter()
        .partition_map(|(definition, keystore, password)| match keystore {
            AnyKeystore::Bls(keystore) => Either::Left((definition, (keystore, password))),
            AnyKeystore::Pq(keystore) => Either::Right((definition, keystore, password)),
        });

    // Building PQ keys can take minutes, so refuse before that.
    ensure!(
        bls_keys_allowed(pq_options.as_ref()) || bls_keystores.is_empty(),
        RuntimeError::BlsKeysOnPqNetwork,
    );

    let bls_validators = load_bls_keys(bls_keystores, validator_directory, validator_key_cache)?;

    if pq_keystores.is_empty() {
        return Ok((bls_validators, None));
    }

    let PqKeyOptions {
        bls_keys_allowed: _,
        chain_id,
        ranges,
        cache_directory,
        published_caches,
    } = pq_options.context("only networks with Izar use ERC-8519 keystores")?;

    let ranges = ranges.context("--xmss-leaves and --vrf-slots are required")?;

    let keys = pq_keystores
        .into_par_iter()
        .map(|(definition, keystore, normalized_password)| {
            let keystore_path = definition
                .keystore_file()
                .expect("enabled_keystores yields only file-backed entries");

            decrypt_pq_keystore(
                definition,
                keystore_path,
                &keystore,
                &normalized_password,
                chain_id,
            )
            .with_context(|| format!("failed to load PQ keystore {}", keystore_path.display()))
        })
        .collect::<Result<_>>()?;

    let pending_pq_keys = PendingPqKeys {
        keys,
        ranges,
        cache_directory,
        published_caches,
    };

    Ok((bls_validators, Some(pending_pq_keys)))
}

#[must_use]
pub fn bls_keys_allowed(pq_options: Option<&PqKeyOptions>) -> bool {
    pq_options.is_none_or(|options| options.bls_keys_allowed)
}

fn load_bls_keys(
    keystores: Vec<(&ValidatorDefinition, (Keystore, Zeroizing<String>))>,
    validator_directory: Option<&Path>,
    mut validator_key_cache: Option<&mut ValidatorKeyCache>,
) -> Result<Vec<BlsValidator>> {
    let (key_definitions, keystores_with_passwords): (Vec<_>, Vec<_>) =
        keystores.into_iter().unzip();

    // Collect all passwords for decrypting the cache.
    let passwords = keystores_with_passwords
        .iter()
        .map(|(keystore, normalized_password)| (keystore.uuid(), normalized_password.clone()))
        .collect();

    if let Some(cache) = validator_key_cache.as_mut()
        && let Err(error) = cache.load(passwords)
    {
        warn_with_peers!(
            "Unable to load validator key cache: {error:?}; \
                 Validator key cache will be reset",
        );
    }

    let keypairs = keystores_with_passwords
        .into_par_iter()
        .map(|(keystore, normalized_password)| {
            let uuid = keystore.uuid();

            let keypair = validator_key_cache
                .as_ref()
                .and_then(|cache| cache.get(uuid))
                .map(Ok::<_, Error>)
                .unwrap_or_else(|| {
                    let secret_key = keystore
                        .decrypt(normalized_password.as_str())?
                        .try_conv::<SecretKey>()?
                        .pipe(Arc::new);

                    let public_key = secret_key.to_public_key().into();

                    info_with_peers!("decrypted validator key {public_key:?}");

                    Ok((public_key, secret_key))
                })?;

            Ok((uuid, normalized_password, keypair))
        })
        .collect::<Result<Vec<_>>>()?
        .into_iter()
        .map(|(uuid, normalized_password, (public_key, secret_key))| {
            if let Some(cache) = validator_key_cache.as_mut() {
                cache.add_with_password(
                    normalized_password,
                    uuid,
                    public_key,
                    secret_key.clone_arc(),
                );
            }

            (public_key, secret_key)
        })
        .collect::<Vec<_>>();

    // Order is preserved, so verify each decrypted key against its declared pubkey and tag its origin.
    key_definitions
        .iter()
        .zip(keypairs)
        .map(|(definition, (public_key, secret_key))| {
            ensure!(
                public_key == definition.pubkey,
                "keystore {:?} contains key {public_key:?} but validators.yml declares pubkey {:?}",
                definition.keystore_file(),
                definition.pubkey,
            );

            let keystore_path = definition
                .keystore_file()
                .expect("enabled_keystores yields only file-backed entries");

            Ok((
                public_key,
                secret_key,
                keystore_origin(validator_directory, keystore_path),
            ))
        })
        .collect()
}

fn decrypt_pq_keystore(
    definition: &ValidatorDefinition,
    keystore_path: &Path,
    keystore: &PqKeystore,
    normalized_password: &str,
    chain_id: ChainId,
) -> Result<PendingPqKey> {
    let public_key = XmssPublicKey::from_array(keystore.pubkey());

    ensure!(
        padded_pubkey(public_key) == definition.pubkey,
        "it contains key {public_key:?} but validators.yml declares pubkey {:?}",
        definition.pubkey,
    );

    let path = keystore.path();

    if let Some(path) = path {
        ensure!(
            u64::from(path.chain_id) == chain_id && path.role == Erc8517Path::VALIDATOR_ROLE,
            "its path {path} is not of a validator on chain {chain_id}",
        );
    }

    Ok(PendingPqKey {
        pubkey: definition.pubkey,
        public_key,
        account_seed: keystore.decrypt(normalized_password)?,
        account: path.map(|path| path.account),
        keystore_path: keystore_path.to_path_buf(),
    })
}

/// Starts the leaf counters of PQ keys that have none, which keys need to sign.
///
/// The first leaf of a key signed its registration. A key that signed nothing else can start at
/// the next one. That is certain before Izar only: later the key may have signed with a database
/// that is gone.
pub fn start_leaf_counters<'key>(
    pq_keys: impl IntoIterator<Item = (PublicKeyBytes, &'key Arc<PqKey>)>,
    slashing_protector: &mut SlashingProtector,
    started_before_izar: bool,
) -> Result<()> {
    let mut to_start = vec![];
    let mut to_raise = vec![];

    for (pubkey, pq_key) in pq_keys {
        let public_key = pq_key.xmss().public_key();
        let first_unused = u64::from(*pq_key.xmss().leaf_indices().start()).saturating_add(1);

        match slashing_protector.next_xmss_leaf(pubkey)? {
            // `raise-xmss-leaf` does not know where the leaves of a key start.
            Some(next_leaf) if next_leaf < first_unused => to_raise.push((pubkey, first_unused)),
            Some(_) => {}
            None if slashing_protector.is_xmss_key_exported(pubkey)? => warn_with_peers!(
                "XMSS key {public_key:?} will not sign: it was moved to another signer with \
                 `interchange export-xmss`",
            ),
            None if started_before_izar => to_start.push((pubkey, first_unused)),
            None => warn_with_peers!(
                "XMSS key {public_key:?} will not sign: the slashing protection database has no \
                 record of the leaves it used, and signing at one of them again would expose the \
                 key. Move the record here with `interchange import-xmss`, or set the first unused \
                 leaf with `interchange raise-xmss-leaf`",
            ),
        }
    }

    slashing_protector.raise_xmss_leaves(to_raise)?;
    slashing_protector.start_xmss_keys(to_start)
}

/// A keystore's origin by location: under the validator directory it is `Internal` (API-deletable),
/// elsewhere it is an operator's `--keystore-dir` keystore, `External` (read-only). Stable across restarts.
fn keystore_origin(validator_directory: Option<&Path>, keystore_path: &Path) -> KeyOrigin {
    match validator_directory {
        Some(directory) if keystore_path.starts_with(directory) => KeyOrigin::Internal,
        _ => KeyOrigin::External,
    }
}

/// Own validators that the upgrade to Izar would exit if it happened now.
#[derive(PartialEq, Eq, Debug)]
pub struct UnregisteredValidators {
    /// Those without a self-registration in the finalized state.
    pub indices: Vec<ValidatorIndex>,
    /// How many of them have one that is not finalized yet.
    pub pending: usize,
}

/// The upgrade exits every validator without a finalized self-registration. Validators that are
/// already exiting are left out.
pub fn unregistered_validators<P: Preset>(
    finalized_state: &BeaconState<P>,
    head_state: &BeaconState<P>,
    pubkeys: impl IntoIterator<Item = PublicKeyBytes>,
) -> UnregisteredValidators {
    let self_registered = |state: &BeaconState<P>| match state {
        BeaconState::Heze(state) => (&state.validator_pq_registrations)
            .into_iter()
            .filter(|registration| registration.validator_index == registration.target_index)
            .map(|registration| registration.validator_index)
            .collect(),
        _ => HashSet::new(),
    };

    let finalized = self_registered(finalized_state);
    let registered = self_registered(head_state);

    let indices = pubkeys
        .into_iter()
        .filter(|pubkey| unpadded_pubkey(pubkey).is_none())
        .filter_map(|pubkey| accessors::index_of_public_key(head_state, &pubkey))
        .filter(|index| {
            head_state
                .validators()
                .partial_validator(*index)
                .is_ok_and(|validator| validator.exit_epoch == FAR_FUTURE_EPOCH)
        })
        .filter(|index| !finalized.contains(index))
        .sorted()
        .collect_vec();

    let pending = indices
        .iter()
        .filter(|index| registered.contains(index))
        .count();

    UnregisteredValidators { indices, pending }
}

#[cfg(test)]
mod tests {
    use reqwest::Client;
    use serde_json::{Value, json};
    use signer::{Signer, Web3SignerConfig};
    use slashing_protection::DEFAULT_SLASHING_PROTECTION_HISTORY_LIMIT;
    use ssz::{ByteVector, SszListMut as _};
    use test_case::test_case;
    use types::{
        heze::{beacon_state::BeaconState as HezeBeaconState, containers::ValidatorPqRegistration},
        phase0::{containers::Validator, primitives::H256},
        preset::Minimal,
    };

    use super::*;

    // Account 0 of test case 0 of ERC-8517, as leanXMSS makes it over these leaves.
    const XMSS_PUBLIC_KEY: &str =
        "2800e8e0ff40c6fe75454b44d343a50f126e1d06a7bf79c61f70c4fa58f1ada34499a949a72a7b58";
    const RANGES: PqKeyRanges = PqKeyRanges {
        xmss_leaves: 0..=15,
        vrf_slots: 0..=255,
    };

    const PASSWORD: &str = "𝔱𝔢𝔰𝔱𝔭𝔞𝔰𝔰𝔴𝔬𝔯𝔡🔑\n";

    // The PBKDF2 keystore of ERC-8519 for that account, with the checksum of `eth2-val-tools`.
    fn pq_keystore(path: &str) -> Value {
        json!({
            "crypto": {
                "kdf": {
                    "function": "pbkdf2",
                    "params": {
                        "dklen": 64,
                        "c": 1 << 18,
                        "prf": "hmac-sha256",
                        "salt": "d4e56740f876aef8c010b86a40d5f56745a118d0906a34e69aec8c0db1cb8fa3",
                    },
                    "message": "",
                },
                "checksum": {
                    "function": "sha256",
                    "params": {},
                    "message": "a205b2c54f55e442302f1b9757abdb17e218c19ec0c507c15bcaea08022c0168",
                },
                "cipher": {
                    "function": "aes-256-ctr",
                    "params": {"iv": "264daa3f303d7259501c93d997d84fe6"},
                    "message": "8e4864769eed6c16d233a8f0a3ae8b273d0369f9acc79a562d171ab1b132e1b8",
                },
            },
            "description": format!("0x{XMSS_PUBLIC_KEY}"),
            "scheme": "leanxmss",
            "pubkey": XMSS_PUBLIC_KEY,
            "path": path,
            "uuid": "3e1f7a92-6c4d-4b8e-b5a1-9d2c0f6e7b34",
            "version": 5,
        })
    }

    // Discovers and loads a keystore laid out as `eth2-val-tools` does for Teku.
    // The PBKDF2 test vector of EIP-2335, which has the same password.
    const BLS_PUBLIC_KEY: &str = "9612d7a727c9d0a22e185a1c768478dfe919cada9266988cb32359c11f2b7b27f4ae4040902382ae2910c15e2b420d07";

    fn bls_keystore() -> Value {
        json!({
            "crypto": {
                "kdf": {
                    "function": "pbkdf2",
                    "params": {
                        "dklen": 32,
                        "c": 1 << 18,
                        "prf": "hmac-sha256",
                        "salt": "d4e56740f876aef8c010b86a40d5f56745a118d0906a34e69aec8c0db1cb8fa3",
                    },
                    "message": "",
                },
                "checksum": {
                    "function": "sha256",
                    "params": {},
                    "message": "8a9f5d9912ed7e75ea794bc5a89bca5f193721d30868ade6f73043c6ea6febf1",
                },
                "cipher": {
                    "function": "aes-128-ctr",
                    "params": {"iv": "264daa3f303d7259501c93d997d84fe6"},
                    "message": "cee03fde2af33149775b7223e7845e4fb2c8ae1792e5f99fe9ecf474cc8c16ad",
                },
            },
            "pubkey": BLS_PUBLIC_KEY,
            "path": "m/12381/60/0/0",
            "uuid": "64625def-3331-4eea-ab6f-782f3ed16a83",
            "version": 4,
        })
    }

    fn load_pq_keystore(
        path: &str,
        pq_options: Option<PqKeyOptions>,
    ) -> Result<(Vec<BlsValidator>, Vec<PqValidator>)> {
        load_keystores(path, false, pq_options)
    }

    fn load_keystores(
        path: &str,
        with_bls_keystore: bool,
        pq_options: Option<PqKeyOptions>,
    ) -> Result<(Vec<BlsValidator>, Vec<PqValidator>)> {
        let (bls_validators, pending_pq_keys) =
            decrypt_keystores(path, with_bls_keystore, pq_options)?;

        let pq_validators = pending_pq_keys
            .map(PendingPqKeys::load)
            .transpose()?
            .unwrap_or_default();

        Ok((bls_validators, pq_validators))
    }

    fn decrypt_keystores(
        path: &str,
        with_bls_keystore: bool,
        pq_options: Option<PqKeyOptions>,
    ) -> Result<(Vec<BlsValidator>, Option<PendingPqKeys>)> {
        let directory = tempfile::tempdir()?;
        let keystore_dir = directory.path().join("teku-keys");
        let keystore_password_file = directory.path().join("teku-secrets");

        fs_err::create_dir(&keystore_dir)?;
        fs_err::create_dir(&keystore_password_file)?;
        fs_err::write(
            keystore_dir.join(format!("0x{XMSS_PUBLIC_KEY}.json")),
            serde_json::to_vec(&pq_keystore(path))?,
        )?;
        fs_err::write(
            keystore_password_file.join(format!("0x{XMSS_PUBLIC_KEY}.txt")),
            PASSWORD,
        )?;

        if with_bls_keystore {
            fs_err::write(
                keystore_dir.join(format!("0x{BLS_PUBLIC_KEY}.json")),
                serde_json::to_vec(&bls_keystore())?,
            )?;
            fs_err::write(
                keystore_password_file.join(format!("0x{BLS_PUBLIC_KEY}.txt")),
                PASSWORD,
            )?;
        }

        let mut definitions = ValidatorDefinitions::default();

        Validators {
            keystore_dir,
            keystore_password_file,
        }
        .discover(&mut definitions)?;

        normalize_definitions(&definitions, None, None, pq_options)
    }

    const fn pq_options(chain_id: ChainId, ranges: Option<PqKeyRanges>) -> PqKeyOptions {
        PqKeyOptions {
            bls_keys_allowed: false,
            chain_id,
            ranges,
            cache_directory: None,
            published_caches: None,
        }
    }

    #[test_case("m/5326/3600/1/0/0"; "validator path")]
    #[test_case(""; "unknown path")]
    fn pq_keystore_is_loaded(path: &str) -> Result<()> {
        let (bls_validators, pq_validators) =
            load_pq_keystore(path, Some(pq_options(1, Some(RANGES))))?;

        assert!(bls_validators.is_empty());

        let [(public_key, pq_key)] = pq_validators.as_slice() else {
            panic!("one PQ validator should be loaded");
        };

        let xmss_public_key = XMSS_PUBLIC_KEY.parse()?;

        assert_eq!(*public_key, padded_pubkey(xmss_public_key));
        assert_eq!(pq_key.xmss().public_key(), xmss_public_key);

        Ok(())
    }

    fn load_pq_signer() -> Result<(Signer, SlashingProtector, PublicKeyBytes)> {
        let (_, pq_validators) = load_pq_keystore("", Some(pq_options(1, Some(RANGES))))?;
        let signer = Signer::new([], Client::new(), Web3SignerConfig::default(), None);
        signer.add_pq_keys(&pq_validators);

        let protector = SlashingProtector::in_memory(DEFAULT_SLASHING_PROTECTION_HISTORY_LIMIT)?;

        Ok((signer, protector, pq_validators[0].0))
    }

    #[test]
    fn leaf_counters_start_before_izar_only() -> Result<()> {
        let (signer, mut protector, public_key) = load_pq_signer()?;

        start_leaf_counters(signer.load().pq_keys(), &mut protector, false)?;
        assert_eq!(protector.next_xmss_leaf(public_key)?, None);

        // Leaf 0 signed the registration.
        start_leaf_counters(signer.load().pq_keys(), &mut protector, true)?;
        assert_eq!(protector.next_xmss_leaf(public_key)?, Some(1));

        protector.raise_xmss_leaves([(public_key, 9)])?;
        start_leaf_counters(signer.load().pq_keys(), &mut protector, true)?;
        assert_eq!(protector.next_xmss_leaf(public_key)?, Some(9));

        let directory = tempfile::tempdir()?;
        protector.export_xmss_keys(directory.path().join("xmss.json"), H256::zero())?;
        start_leaf_counters(signer.load().pq_keys(), &mut protector, true)?;
        assert_eq!(protector.next_xmss_leaf(public_key)?, None);

        Ok(())
    }

    #[test]
    fn leaf_counters_skip_the_leaf_of_the_registration() -> Result<()> {
        let (signer, mut protector, public_key) = load_pq_signer()?;

        protector.raise_xmss_leaves([(public_key, 0)])?;
        start_leaf_counters(signer.load().pq_keys(), &mut protector, false)?;
        assert_eq!(protector.next_xmss_leaf(public_key)?, Some(1));

        Ok(())
    }

    #[test]
    fn imported_keys_sign_after_the_leaf_of_the_registration() -> Result<()> {
        let (signer, mut protector, public_key) = load_pq_signer()?;
        let directory = tempfile::tempdir()?;
        let file_path = directory.path().join("xmss.json");

        let file = json!({
            "metadata": {
                "interchange_format_version": "6",
                "genesis_validators_root": H256::zero(),
            },
            "data": [{
                "pubkey": XMSS_PUBLIC_KEY,
                // Another tool signed the registration at leaf 5.
                "used_leaf_ranges": [{ "first": "5", "last": "5" }],
                "signed_blocks": [],
                "signed_attestations": [],
            }],
        });

        fs_err::write(&file_path, serde_json::to_vec(&file)?)?;
        protector.import_xmss_keys(&file_path, H256::zero())?;
        start_leaf_counters(signer.load().pq_keys(), &mut protector, false)?;

        assert_eq!(protector.next_xmss_leaf(public_key)?, Some(6));

        Ok(())
    }

    #[test]
    fn bls_and_pq_keystores_load_on_a_network_that_forks_to_izar() -> Result<()> {
        let pq_options = PqKeyOptions {
            bls_keys_allowed: true,
            ..pq_options(1, Some(RANGES))
        };

        let (bls_validators, pq_validators) =
            load_keystores("m/5326/3600/1/0/0", true, Some(pq_options))?;

        assert_eq!(
            bls_validators
                .iter()
                .map(|(public_key, _, _)| *public_key)
                .collect_vec(),
            [format!("0x{BLS_PUBLIC_KEY}").parse()?],
        );
        assert_eq!(pq_validators.len(), 1);

        Ok(())
    }

    #[tokio::test]
    async fn pq_keys_build_in_the_background() -> Result<()> {
        let (_, pending_pq_keys) = decrypt_keystores(
            "m/5326/3600/1/0/0",
            false,
            Some(pq_options(1, Some(RANGES))),
        )?;

        let pending_pq_keys = pending_pq_keys.expect("the keystore is a PQ one");
        let background_pq_keys = BackgroundPqKeys::start(pending_pq_keys)?;

        let public_key = format!("0x{XMSS_PUBLIC_KEY}").parse::<XmssPublicKey>()?;

        // Every clone gets the keys, as `Context` is cloned for each restart.
        for background_pq_keys in [background_pq_keys.clone(), background_pq_keys] {
            let pq_validators = background_pq_keys.wait().await?;

            assert_eq!(
                pq_validators
                    .iter()
                    .map(|(pubkey, pq_key)| (*pubkey, pq_key.xmss().public_key()))
                    .collect_vec(),
                [(padded_pubkey(public_key), public_key)],
            );
        }

        Ok(())
    }

    #[test]
    fn bls_keystores_are_refused_on_a_network_with_izar_at_genesis() {
        let error = load_keystores("m/5326/3600/1/0/0", true, Some(pq_options(1, Some(RANGES))))
            .map(drop)
            .expect_err("BLS keystores should be refused");

        assert!(matches!(
            error.downcast_ref(),
            Some(RuntimeError::BlsKeysOnPqNetwork),
        ));
    }

    #[test_case("m/5326/3600/1/0/0", Some(pq_options(2, Some(RANGES))); "other chain")]
    #[test_case("m/5326/3600/1/1/0", Some(pq_options(1, Some(RANGES))); "builder role")]
    #[test_case("m/5326/3600/1/0/0", Some(pq_options(1, None)); "unknown ranges")]
    #[test_case("m/5326/3600/1/0/0", None; "network without Izar")]
    fn pq_keystore_is_refused(path: &str, pq_options: Option<PqKeyOptions>) {
        load_pq_keystore(path, pq_options)
            .map(drop)
            .expect_err("the keystore should be refused");
    }

    /// A keystore under the validator directory is `Internal`; one outside it is `External`.
    #[test]
    fn test_keystore_origin_is_by_location() {
        let validator_directory = Path::new("/data/validator");
        let api_keystore = validator_directory.join("0xabc").join("keystore.json");
        let external_keystore = Path::new("/keys/voting-keystore.json");

        assert!(matches!(
            keystore_origin(Some(validator_directory), &api_keystore),
            KeyOrigin::Internal,
        ));

        assert!(matches!(
            keystore_origin(Some(validator_directory), external_keystore),
            KeyOrigin::External,
        ));

        // With no validator directory, no keystore can be under it, so every keystore is external.
        assert!(matches!(
            keystore_origin(None, &api_keystore),
            KeyOrigin::External,
        ));
    }

    #[test]
    fn validators_without_a_finalized_self_registration_are_listed() -> Result<()> {
        let bls_pubkey = |index: u8| PublicKeyBytes::repeat_byte(index.saturating_add(0x80));

        let registration = |validator_index, target_index| ValidatorPqRegistration {
            validator_index,
            pq_data: ByteVector::default(),
            target_index,
            sweep_threshold: 0,
            slot: 0,
        };

        let mut head_state = HezeBeaconState::<Minimal> {
            validators: (0..5)
                .map(|index| Validator {
                    pubkey: bls_pubkey(index),
                    // Validator 4 is already exiting.
                    exit_epoch: if index == 4 { 3 } else { FAR_FUTURE_EPOCH },
                    ..Validator::default()
                })
                .collect(),
            ..HezeBeaconState::default()
        };

        let mut finalized_state = head_state.clone();

        finalized_state
            .validator_pq_registrations
            .push(registration(0, 0))?;

        // Validator 3 registered for another validator only.
        for (validator_index, target_index) in [(0, 0), (1, 1), (3, 0)] {
            head_state
                .validator_pq_registrations
                .push(registration(validator_index, target_index))?;
        }

        let own_pubkeys = (0..5).map(bls_pubkey).chain([
            padded_pubkey(XmssPublicKey::from_array([1; xmss::PUBLIC_KEY_SIZE])),
            bls_pubkey(9),
        ]);

        assert_eq!(
            unregistered_validators(
                &BeaconState::from(finalized_state),
                &BeaconState::from(head_state),
                own_pubkeys,
            ),
            UnregisteredValidators {
                indices: vec![1, 2, 3],
                pending: 1,
            },
        );

        Ok(())
    }
}
