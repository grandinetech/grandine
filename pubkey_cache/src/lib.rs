use std::sync::Arc;
#[cfg(target_os = "zkvm")]
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::RwLock,
};

use anyhow::Result;
use bls::{COMPRESSED_SIZE, DECOMPRESSED_SIZE, PublicKey, PublicKeyBytes, traits::PublicKey as _};
use core::ops::RangeFrom;
use database::{Database, InMemoryMap, PrefixableKey};
use logging::{debug_with_peers, info_with_peers, warn_with_peers};
#[cfg(not(target_os = "zkvm"))]
use prometheus_metrics::Metrics;
#[cfg(not(target_os = "zkvm"))]
use scc::{HashMap as SccHashMap, HashSet as SccHashSet};
use ssz::{ContiguousList, Size, Ssz, SszRead, SszSize, SszWrite};
use std_ext::ArcExt;
use typenum::U65536;
use types::{combined::BeaconState, preset::Preset, traits::BeaconState as _};

pub use crate::deposit_signature_cache::{DepositSignatureCache, DepositSignatureKey};

mod deposit_signature_cache;

type CachedKeys = SccHashMap<PublicKeyBytes, Arc<PublicKey>>;

/// Reimplement the subset of `scc::HashMap` used in this module because `scc`
/// uses `Instant` internally, which is unsupported in zkVM guests.
#[cfg(target_os = "zkvm")]
#[derive(Default)]
struct SccHashMap<K, V>(RwLock<BTreeMap<K, V>>);

#[cfg(target_os = "zkvm")]
impl<K: Ord, V: Clone> SccHashMap<K, V> {
    fn new() -> Self {
        Self(RwLock::new(BTreeMap::new()))
    }

    fn get_sync(&self, key: &K) -> Option<V> {
        self.0.read().expect("read lock poisoned").get(key).cloned()
    }

    fn upsert_sync(&self, key: K, value: V) {
        self.0
            .write()
            .expect("write lock poisoned")
            .insert(key, value);
    }

    fn remove_sync(&self, key: &K) {
        self.0.write().expect("write lock poisoned").remove(key);
    }

    fn len(&self) -> usize {
        self.0.read().expect("read lock poisoned").len()
    }
}

/// Reimplement the subset of `scc::HashSet` used in this module because `scc`
/// uses `Instant` internally, which is unsupported in zkVM guests.
#[cfg(target_os = "zkvm")]
#[derive(Default)]
struct SccHashSet<K>(RwLock<BTreeSet<K>>);

#[cfg(target_os = "zkvm")]
impl<K: Ord + Copy> SccHashSet<K> {
    fn insert_sync(&self, key: K) -> Result<(), ()> {
        self.0.write().expect("write lock poisoned").insert(key);

        Ok(())
    }

    fn remove_sync(&self, key: &K) -> Option<K> {
        self.0.write().expect("write lock poisoned").take(key)
    }

    fn iter_sync(&self, mut f: impl FnMut(&K) -> bool) {
        for key in self.0.read().expect("read lock poisoned").iter() {
            if !f(key) {
                break;
            }
        }
    }

    fn clear_sync(&self) {
        self.0.write().expect("write lock poisoned").clear();
    }
}

#[derive(Default)]
pub struct PubkeyCache {
    database: Option<Database>,
    keys: CachedKeys,
    unpersisted: SccHashSet<PublicKeyBytes>,
    /// Results of `DepositMessage` signature verifications.
    /// Unrelated to the keys above. Kept here because this cache is already threaded through
    /// everything that verifies deposits.
    deposit_signatures: DepositSignatureCache,
}

impl SszSize for PubkeyCache {
    const SIZE: Size = Size::Variable { minimum_size: 0 };
}

#[derive(Ssz)]
struct CacheKeyPair {
    key: ContiguousList<u8, U65536>,
    value: ContiguousList<u8, U65536>,
}

impl<C> SszRead<C> for PubkeyCache {
    fn from_ssz_unchecked(context: &C, bytes: &[u8]) -> core::result::Result<Self, ssz::ReadError> {
        let vals: ContiguousList<CacheKeyPair, U65536> = ContiguousList::from_ssz(context, bytes)?;

        let map: InMemoryMap = vals
            .as_ref()
            .iter()
            .map(|v| {
                let key: Arc<[u8]> = v.key.as_ref().into();
                let value: Arc<[u8]> = v.value.as_ref().into();
                (key, value)
            })
            .collect();

        Ok(Self::load(Database::from(map)))
    }
}

impl SszWrite for PubkeyCache {
    fn to_ssz(&self) -> core::result::Result<Vec<u8>, ssz::WriteError> {
        let Some(ref database) = self.database else {
            return Ok(Vec::new());
        };

        let vals: ContiguousList<CacheKeyPair, U65536> = database
            .iterator_ascending(RangeFrom { start: [] })
            .map_err(|_| ssz::WriteError::Custom {
                message: "failed to read database entries",
            })?
            .map(|v| {
                v.and_then(|(key, value)| {
                    Ok(CacheKeyPair {
                        key: key.try_into()?,
                        value: value.try_into()?,
                    })
                })
            })
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| ssz::WriteError::Custom {
                message: "failed to serialize cache key pairs",
            })?
            .try_into()
            .map_err(|_| ssz::WriteError::Custom {
                message: "failed to convert vector",
            })?;

        vals.to_ssz()
    }
}

impl PubkeyCache {
    pub fn load(database: Database) -> Self {
        let keys = Self::load_all_keys_from_db(&database)
            .inspect_err(|error| {
                warn_with_peers!("failed to load cached public keys from database: {error}")
            })
            .unwrap_or_default();

        Self {
            database: Some(database),
            keys,
            unpersisted: SccHashSet::default(),
            deposit_signatures: DepositSignatureCache::default(),
        }
    }

    #[must_use]
    pub const fn deposit_signatures(&self) -> &DepositSignatureCache {
        &self.deposit_signatures
    }

    // Intended for use with anchor state during startup:
    // - Inserts any missing pubkeys from anchor state into the cache
    // - Persists unpersisted pubkeys to disk, making persist task on finalization faster
    pub fn load_and_persist_state_keys<P: Preset>(&self, state: &BeaconState<P>) -> Result<()> {
        // Izar states hold XMSS keys, which are plain bytes and need no decompression.
        if state.is_post_izar() {
            return Ok(());
        }

        info_with_peers!(
            "decompressing new validator keys for state at slot: {}",
            state.slot()
        );

        let mut batch = vec![];

        for validator in state.validators().iter() {
            let decompressed = self.get_or_insert(validator.pubkey)?;

            if let Some(pubkey) = self.unpersisted.remove_sync(&validator.pubkey) {
                batch.push(serialize(&PublicKeyDbKey(pubkey), &decompressed));
            }
        }

        if let Some(database) = self.database.as_ref() {
            let entries = batch.len();
            database.put_batch(batch)?;
            debug_with_peers!("persisted {entries} validator pubkeys to pubkey cache db");
        }

        info_with_peers!(
            "finished decompressing new validator keys for state at slot: {}",
            state.slot()
        );

        Ok(())
    }

    pub fn persist<P: Preset>(&self, state: &BeaconState<P>) -> Result<()> {
        let Some(database) = self.database.as_ref() else {
            return Ok(());
        };

        let mut batch = vec![];

        // persist decompressed bytes to disk only for finalized validators,
        // avoiding storage of validator pubkeys from invalid deposits.
        for validator in state.validators().iter() {
            if let Some(pubkey) = self.unpersisted.remove_sync(&validator.pubkey)
                && let Some(decompressed) = self.get(&pubkey)
            {
                batch.push(serialize(&PublicKeyDbKey(pubkey), &decompressed));
            }
        }

        let entries = batch.len();
        database.put_batch(batch)?;

        self.unpersisted.iter_sync(|pubkey| {
            debug_with_peers!("pubkey {:?} unpersisted: removing from cache", *pubkey);
            self.keys.remove_sync(pubkey);
            true
        });

        self.unpersisted.clear_sync();

        debug_with_peers!("persisted {entries} validator pubkeys to pubkey cache db");

        Ok(())
    }

    pub fn get(&self, public_key_bytes: &PublicKeyBytes) -> Option<Arc<PublicKey>> {
        self.keys
            .get_sync(public_key_bytes)
            .map(|pubkey| pubkey.clone_arc())
    }

    pub fn get_or_insert(&self, public_key_bytes: PublicKeyBytes) -> Result<Arc<PublicKey>> {
        if let Some(pubkey) = self.get(&public_key_bytes) {
            return Ok(pubkey);
        }

        let pubkey: Arc<PublicKey> = Arc::new(public_key_bytes.try_into()?);

        self.keys.upsert_sync(public_key_bytes, pubkey.clone_arc());
        self.unpersisted.insert_sync(public_key_bytes).ok();

        Ok(pubkey)
    }

    #[cfg(not(target_os = "zkvm"))]
    pub fn track_collection_metrics(&self, metrics: &Arc<Metrics>) {
        let type_name = tynm::type_name::<Self>();

        metrics.set_collection_length(module_path!(), &type_name, "keys", self.keys.len());

        metrics.set_collection_length(
            module_path!(),
            &type_name,
            "unpersisted",
            self.unpersisted.len(),
        );

        metrics.set_collection_length(
            module_path!(),
            &type_name,
            "deposit_signatures",
            self.deposit_signatures.len(),
        );
    }

    fn load_all_keys_from_db(database: &Database) -> Result<CachedKeys> {
        let map = SccHashMap::new();
        let results = database
            .iterator_ascending(serialize_key(&PublicKeyDbKey(PublicKeyBytes::zero()))..)?;

        for result in results {
            let (key_bytes, value_bytes) = result?;

            if !PublicKeyDbKey::has_prefix(&key_bytes) {
                break;
            }

            let pubkey_bytes = PublicKeyBytes::from_slice(&key_bytes[PREFIX_LEN..]);
            let pubkey = Arc::new(PublicKey::deserialize_from_decompressed_bytes(
                &value_bytes,
            )?);

            map.upsert_sync(pubkey_bytes, pubkey);
        }

        debug_with_peers!("loaded {} cached public keys from the database", map.len());

        Ok(map)
    }
}

pub struct PublicKeyDbKey(PublicKeyBytes);

impl PrefixableKey for PublicKeyDbKey {
    const PREFIX: &'static str = "p";
}

const PREFIX_LEN: usize = PublicKeyDbKey::PREFIX.len();
const KEY_LEN: usize = PREFIX_LEN + COMPRESSED_SIZE;

fn serialize_key(key: &PublicKeyDbKey) -> [u8; KEY_LEN] {
    let mut result = [0u8; KEY_LEN];
    result[..PREFIX_LEN].copy_from_slice(PublicKeyDbKey::PREFIX.as_bytes());
    result[PREFIX_LEN..].copy_from_slice(key.0.as_fixed_bytes());
    result
}

fn serialize_value(value: &PublicKey) -> [u8; DECOMPRESSED_SIZE] {
    value.serialize_to_decompressed_bytes()
}

#[must_use]
pub fn serialize(
    key: &PublicKeyDbKey,
    value: &PublicKey,
) -> ([u8; KEY_LEN], [u8; DECOMPRESSED_SIZE]) {
    (serialize_key(key), serialize_value(value))
}

#[cfg(test)]
#[cfg(feature = "eth2-cache")]
mod tests {
    use super::*;

    use bytesize::ByteSize;
    use database::DatabaseMode;
    use hex_literal::hex;
    use tempfile::TempDir;
    use types::{
        izar::{
            beacon_state::BeaconState as IzarBeaconState, containers::Validator as IzarValidator,
        },
        preset::Minimal,
    };

    #[test]
    fn test_validator_pubkey_cache() -> Result<()> {
        let database = build_persistent_database()?;
        let pubkey_cache = PubkeyCache::load(database);

        assert_eq!(pubkey_cache.keys.len(), 0);

        let pubkey_bytes = PublicKeyBytes::from(hex!(
            "b6f4de08c2c1401c9f0fd4f1f366e1ec8704f58ebb69d4b218cc290d7ecd63103718ff69d9f725da1f4427a8328b86be"
        ));

        let pubkey: PublicKey = pubkey_bytes
            .try_into()
            .expect("mainnet validator 0 has a valid pubkey");

        let pubkey = Arc::new(pubkey);

        assert_eq!(pubkey_cache.get_or_insert(pubkey_bytes)?, pubkey);
        assert_eq!(pubkey_cache.keys.len(), 1);
        assert_eq!(pubkey_cache.unpersisted.len(), 1);

        let genesis_state = eth2_cache_utils::mainnet::GENESIS_BEACON_STATE
            .force()
            .clone_arc();

        pubkey_cache.load_and_persist_state_keys(&genesis_state)?;

        assert_eq!(pubkey_cache.keys.len(), 21_063);
        assert_eq!(pubkey_cache.unpersisted.len(), 0);

        assert_eq!(pubkey_cache.get_or_insert(pubkey_bytes)?, pubkey);
        assert_eq!(pubkey_cache.unpersisted.len(), 0);

        let map = PubkeyCache::load_all_keys_from_db(
            pubkey_cache.database.as_ref().expect("database is present"),
        )?;

        assert_eq!(map.len(), 21_063);
        assert_eq!(
            map.get_sync(&pubkey_bytes).map(|value| **value),
            Some(*pubkey)
        );

        Ok(())
    }

    #[test]
    fn test_validator_pubkey_cache_persist() -> Result<()> {
        let database = build_persistent_database()?;
        let pubkey_cache = PubkeyCache::load(database);

        assert_eq!(pubkey_cache.keys.len(), 0);

        let genesis_state = eth2_cache_utils::mainnet::GENESIS_BEACON_STATE
            .force()
            .clone_arc();

        for validator in genesis_state.validators().iter() {
            pubkey_cache.get_or_insert(validator.pubkey)?;
        }

        assert_eq!(pubkey_cache.keys.len(), 21_063);
        assert_eq!(pubkey_cache.unpersisted.len(), 21_063);

        pubkey_cache.persist(&genesis_state)?;

        assert_eq!(pubkey_cache.keys.len(), 21_063);
        assert_eq!(pubkey_cache.unpersisted.len(), 0);

        let map = PubkeyCache::load_all_keys_from_db(
            pubkey_cache.database.as_ref().expect("database is present"),
        )?;

        assert_eq!(map.len(), 21_063);

        Ok(())
    }

    #[test]
    fn izar_state_keys_are_not_loaded() -> Result<()> {
        let pubkey_cache = PubkeyCache::load(build_persistent_database()?);
        let mut state = IzarBeaconState::<Minimal>::default();

        state.validators.push_izar(IzarValidator::default())?;

        pubkey_cache.load_and_persist_state_keys(&BeaconState::Izar(state.into()))?;

        assert_eq!(pubkey_cache.keys.len(), 0);

        Ok(())
    }

    fn build_persistent_database() -> Result<Database> {
        Database::persistent(
            "test_db",
            TempDir::new()?,
            ByteSize::mib(5),
            DatabaseMode::ReadWrite,
            None,
        )
    }
}
