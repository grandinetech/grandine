use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::Arc,
};

use anyhow::{Error, Result, anyhow, ensure};
use bls::{PublicKeyBytes, SecretKey, traits::SecretKey as _};
use eip_2335::Keystore;
use erc_8519::{Erc8517Path, PqKeystore};
use itertools::{Either, Itertools as _};
use keymanager::{SigningMethod, ValidatorDefinition, ValidatorDefinitions};
use logging::{info_with_peers, warn_with_peers};
use rayon::iter::{IntoParallelIterator as _, IntoParallelRefIterator as _, ParallelIterator as _};
use serde::Deserialize;
use signer::{KeyOrigin, PqSeeds};
use std_ext::ArcExt;
use tap::{Pipe as _, TryConv as _};
use types::{phase0::primitives::ChainId, pq::validator_list::padded_pubkey};
use validator_key_cache::ValidatorKeyCache;
use xmss::XmssPublicKey;
use zeroize::Zeroizing;

// ERC-8519 keystores have version 5, EIP-2335 ones version 4.
const PQ_KEYSTORE_VERSION: u64 = 5;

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
        let keystore_dir = self.keystore_dir.as_path();
        let keystore_password_file = self.keystore_password_file.as_path();
        let individual_passwords = keystore_password_file.is_dir();

        // Not a glob under a changed working directory: that is process-wide, and races with
        // anything else that resolves a relative path.
        let keystores = fs_err::read_dir(keystore_dir)?
            .map(|entry| entry.map(|entry| PathBuf::from(entry.file_name())))
            .collect::<Result<Vec<_>, _>>()?
            .into_iter()
            .filter_map(|path| {
                // None is a supported extension
                let supported_extension = match path.extension() {
                    None => Some(KeystoreExtension::None),
                    Some(extension) => (extension == "json").then_some(KeystoreExtension::Json),
                };

                if let Some(extension) = supported_extension {
                    let keystore_file = keystore_dir.join(path.as_path());

                    let password_file = if individual_passwords {
                        let file_stem =
                            path.file_stem().expect("directory entries have file names");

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

/// An EIP-2335 keystore, or an ERC-8519 one, which has version 5.
enum AnyKeystore {
    Bls(Keystore),
    Pq(PqKeystore),
}

impl AnyKeystore {
    /// The public key of the keystore: an ERC-8519 one's padded XMSS public key, as a PQ state
    /// holds it.
    fn pubkey(&self) -> Option<PublicKeyBytes> {
        match self {
            Self::Bls(keystore) => keystore.pubkey(),
            Self::Pq(keystore) => Some(padded_pubkey(XmssPublicKey::from_array(keystore.pubkey()))),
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

    let keystore = serde_json::from_slice::<KeystoreVersion>(bytes).and_then(|keystore| {
        match keystore.version {
            PQ_KEYSTORE_VERSION => serde_json::from_slice(bytes).map(AnyKeystore::Pq),
            _ => serde_json::from_slice(bytes).map(AnyKeystore::Bls),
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
pub type PqValidator = (PublicKeyBytes, PqSeeds, KeyOrigin);

/// Decrypt the keystores of all enabled validator definitions into signing keys: EIP-2335
/// keystores into BLS keys, and ERC-8519 keystores into the seeds of PQ keys. `pq_chain_id` is the
/// `DEPOSIT_CHAIN_ID` of a network with a PQ fork, and `None` on other networks, which have no use
/// for ERC-8519 keystores.
///
/// Sources keystores and passwords from `validators.yml`; settings-only entries are skipped.
pub fn normalize_definitions(
    definitions: &ValidatorDefinitions,
    validator_directory: Option<&Path>,
    validator_key_cache: Option<&mut ValidatorKeyCache>,
    pq_chain_id: Option<ChainId>,
) -> Result<(Vec<BlsValidator>, Vec<PqValidator>)> {
    // Collect keystores and passwords first; keys are loaded from the cache or decrypted below.
    let (bls_keystores, pq_keystores): (Vec<_>, Vec<_>) = definitions
        .enabled_keystores()
        .collect::<Vec<_>>()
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
        .partition_map(
            |(definition, keystore, normalized_password)| match keystore {
                AnyKeystore::Bls(keystore) => {
                    Either::Left((definition, keystore, normalized_password))
                }
                AnyKeystore::Pq(keystore) => {
                    Either::Right((definition, keystore, normalized_password))
                }
            },
        );

    let pq_validators = pq_keystores
        .into_par_iter()
        .map(|(definition, keystore, normalized_password)| {
            decrypt_pq_keystore(
                definition,
                keystore,
                &normalized_password,
                validator_directory,
                pq_chain_id,
            )
        })
        .collect::<Result<Vec<_>>>()?;

    let bls_validators =
        decrypt_bls_keystores(bls_keystores, validator_directory, validator_key_cache)?;

    Ok((bls_validators, pq_validators))
}

fn decrypt_bls_keystores(
    keystores: Vec<(&ValidatorDefinition, Keystore, Zeroizing<String>)>,
    validator_directory: Option<&Path>,
    mut validator_key_cache: Option<&mut ValidatorKeyCache>,
) -> Result<Vec<BlsValidator>> {
    let (key_definitions, keystores_with_passwords): (Vec<_>, Vec<_>) = keystores
        .into_iter()
        .map(|(definition, keystore, normalized_password)| {
            (definition, (keystore, normalized_password))
        })
        .unzip();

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
    keystore: PqKeystore,
    normalized_password: &str,
    validator_directory: Option<&Path>,
    pq_chain_id: Option<ChainId>,
) -> Result<PqValidator> {
    let keystore_path = definition
        .keystore_file()
        .expect("enabled_keystores yields only file-backed entries");

    let chain_id = pq_chain_id.ok_or_else(|| {
        anyhow!(
            "keystore {} is an ERC-8519 keystore, but the network has no PQ fork",
            keystore_path.display(),
        )
    })?;

    if let Some(path) = keystore.path() {
        ensure!(
            u64::from(path.chain_id) == chain_id && path.role == Erc8517Path::VALIDATOR_ROLE,
            "keystore {} has path {path}, which is not of a validator on chain {chain_id}",
            keystore_path.display(),
        );
    }

    let xmss_public_key = XmssPublicKey::from_array(keystore.pubkey());
    let public_key = padded_pubkey(xmss_public_key);

    ensure!(
        public_key == definition.pubkey,
        "keystore {} contains key {public_key:?} but validators.yml declares pubkey {:?}",
        keystore_path.display(),
        definition.pubkey,
    );

    let account_seed = keystore.decrypt(normalized_password).map_err(|error| {
        error.context(format!(
            "failed to decrypt PQ keystore {}",
            keystore_path.display(),
        ))
    })?;

    info_with_peers!("decrypted PQ keystore of validator {public_key:?}");

    Ok((
        public_key,
        signer::validator_seeds(account_seed.as_bytes(), xmss_public_key),
        keystore_origin(validator_directory, keystore_path),
    ))
}

/// A keystore's origin by location: under the validator directory it is `Internal` (API-deletable),
/// elsewhere it is an operator's `--keystore-dir` keystore, `External` (read-only). Stable across restarts.
fn keystore_origin(validator_directory: Option<&Path>, keystore_path: &Path) -> KeyOrigin {
    match validator_directory {
        Some(directory) if keystore_path.starts_with(directory) => KeyOrigin::Internal,
        _ => KeyOrigin::External,
    }
}

#[cfg(test)]
mod tests {
    use hex_literal::hex;
    use serde_json::{Value, json};
    use ssz::H256;

    use super::*;

    const XMSS_PUBLIC_KEY: &str =
        "9023e9124c4c6a0af5f47af8c4d042dcb93c2341654d727c3d8ec48199d05b04";
    const PASSWORD: &str = "𝔱𝔢𝔰𝔱𝔭𝔞𝔰𝔰𝔴𝔬𝔯𝔡🔑\n";

    // The PBKDF2 test vector of ERC-8519: account 0 on chain 1.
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

    // Keystores with a password each, as for `--keystore-dir`.
    fn write_pq_keystores(directory: &Path, keystore_paths: &[&str]) -> Result<Validators> {
        let keys = directory.join("keys");
        let secrets = directory.join("secrets");

        fs_err::create_dir_all(&keys)?;
        fs_err::create_dir_all(&secrets)?;

        for (index, path) in keystore_paths.iter().enumerate() {
            fs_err::write(
                keys.join(format!("keystore-{index}.json")),
                serde_json::to_vec(&pq_keystore(path))?,
            )?;
            fs_err::write(secrets.join(format!("keystore-{index}.txt")), PASSWORD)?;
        }

        Ok(Validators {
            keystore_dir: keys,
            keystore_password_file: secrets,
        })
    }

    // Discovers the keystores of `validators` and decrypts them, as the runtime does.
    fn load(validators: &Validators, pq_chain_id: Option<ChainId>) -> Result<Vec<PqValidator>> {
        let mut definitions = ValidatorDefinitions::default();

        validators.discover(&mut definitions)?;

        let (bls_validators, pq_validators) =
            normalize_definitions(&definitions, None, None, pq_chain_id)?;

        assert!(bls_validators.is_empty());

        Ok(pq_validators)
    }

    // The seeds are those of test case 0 of ERC-8517, whose account seed the ERC-8519 vector holds.
    #[test_case::test_case("m/5326/3600/1/0/0"; "validator path")]
    #[test_case::test_case(""; "unknown path")]
    fn loads_pq_keystores(path: &str) -> Result<()> {
        let directory = tempfile::tempdir()?;
        let validators = write_pq_keystores(directory.path(), &[path])?;
        let pq_validators = load(&validators, Some(1))?;

        let xmss_public_key = XmssPublicKey::from_array(hex!(
            "9023e9124c4c6a0af5f47af8c4d042dcb93c2341654d727c3d8ec48199d05b04"
        ));

        let [(public_key, seeds, origin)] = pq_validators.as_slice() else {
            panic!("one PQ validator should be loaded");
        };

        assert_eq!(*public_key, padded_pubkey(xmss_public_key));
        assert_eq!(
            *seeds.xmss,
            hex!("aa81fb7ad2abaadad451a643181480e0c96b3edbfd71a09aea5fe5032072227e"),
        );
        assert_eq!(
            seeds.vrf,
            H256(hex!(
                "e5048c4e07939596458c5b78ce63143c8ba44d228254ab5d8e8325349d740b42"
            )),
        );
        assert_eq!(seeds.xmss_public_key, xmss_public_key);
        assert!(matches!(origin, KeyOrigin::External));

        Ok(())
    }

    #[test]
    fn loads_pq_keystores_with_one_password() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let keystore_dir = directory.path().join("keys");
        let password_file = directory.path().join("password");

        fs_err::create_dir(&keystore_dir)?;
        fs_err::write(
            keystore_dir.join("keystore.json"),
            serde_json::to_vec(&pq_keystore("m/5326/3600/1/0/0"))?,
        )?;
        fs_err::write(&password_file, PASSWORD)?;

        let validators = Validators {
            keystore_dir,
            keystore_password_file: password_file,
        };

        assert_eq!(load(&validators, Some(1))?.len(), 1);

        Ok(())
    }

    #[test_case::test_case("m/5326/3600/2/0/0", Some(1); "other chain")]
    #[test_case::test_case("m/5326/3600/1/1/0", Some(1); "builder role")]
    #[test_case::test_case("m/5326/3600/1/0/0", None; "network without a PQ fork")]
    fn refuses_pq_keystores(keystore_path: &str, pq_chain_id: Option<ChainId>) -> Result<()> {
        let directory = tempfile::tempdir()?;
        let validators = write_pq_keystores(directory.path(), &[keystore_path])?;

        load(&validators, pq_chain_id)
            .map(drop)
            .expect_err("the keystore should be refused");

        Ok(())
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
}
