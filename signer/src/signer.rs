use core::{
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};
use std::{
    collections::{HashMap, hash_map::Entry},
    path::Path,
    sync::{
        Arc, Mutex as StdMutex, MutexGuard, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard,
    },
    time::Instant,
};

use anyhow::{Error as AnyhowError, Result, anyhow};
use arc_swap::{ArcSwap, Guard};
use arithmetic::U64Ext as _;
use bls::{PublicKeyBytes, SecretKey, Signature, traits::SecretKey as _};
use doppelganger_protection::DoppelgangerProtection;
use futures::{
    StreamExt as _, TryFutureExt as _,
    lock::Mutex,
    stream::{self, TryStreamExt as _},
    try_join,
};
use helper_functions::misc;
use itertools::{Itertools as _, izip};
use logging::{debug_with_peers, info_with_peers, warn_with_peers};
use prometheus_metrics::Metrics;
use rayon::{
    ThreadPoolBuilder,
    iter::{
        IndexedParallelIterator as _, IntoParallelIterator as _, IntoParallelRefIterator as _,
        ParallelIterator as _,
    },
};
use reqwest::Client;
use slashing_protection::{Attestation, BlockProposal, SlashingProtector};
use std_ext::ArcExt as _;
use thiserror::Error;
use tokio::sync::Notify;
use tracing::instrument;
use types::{
    phase0::primitives::{Epoch, H256, Slot},
    pq::consts::XMSS_LEAVES_PER_SLOT,
    preset::Preset,
    redacting_url::RedactingUrl,
};

use xmss::{LeafIndex, PUBLIC_PARAMETER_SIZE, XmssSecretKey, XmssSignature};

use crate::{
    PqSeeds, VrfStateArtifact, Web3SignerConfig, XmssCacheRecord,
    pq::{self, PqKey, PqKeys},
    types::{ForkInfo, SigningMessage, SigningTriple},
    web3signer::{FetchedKeys, Web3Signer},
};

// Whole epochs of selection proofs and registrations are signed at once, which would otherwise
// open thousands of requests to a Web3Signer.
const MAX_CONCURRENT_WEB3SIGNER_REQUESTS: usize = 32;

// How often [`Signer::prepare_pq_keys_serially`] logs its progress, in keys.
const PQ_TREE_PROGRESS_INTERVAL: usize = 100;

#[derive(Debug, Error)]
enum Error {
    #[error("Cannot sign due to missing credentials for a public key: {public_key:?}")]
    MissingCredentials { public_key: PublicKeyBytes },
    #[error("Cannot sign with XMSS due to a missing PQ key for a public key: {public_key:?}")]
    MissingPqKey { public_key: PublicKeyBytes },
    #[error("Cannot sign with BLS: validator {public_key:?} only has PQ keys")]
    NoBlsKey { public_key: PublicKeyBytes },
}

#[derive(Clone, Copy)]
pub enum KeyOrigin {
    /// A key Grandine manages itself: the `keystores.json` blob or a keystore under the validator
    /// directory. Deletable via the API.
    Internal,
    /// A key from outside the validator directory (`--keystore-dir`, interop/CLI). Read-only to the API.
    External,
    /// A remote Web3Signer key, managed via the remotekeys API.
    Web3Signer,
}

#[derive(Clone)]
enum SignMethod {
    SecretKey(Arc<SecretKey>, KeyOrigin),
    Web3Signer(RedactingUrl),
    /// A PQ validator from an ERC-8519 keystore, which has no BLS key. It is keyed by its padded
    /// XMSS public key, the key a PQ state holds.
    Xmss(KeyOrigin),
}

pub struct Signer {
    snapshot: ArcSwap<Snapshot>,
    keys_changed: Notify,
    // Keyed like `Snapshot::sign_methods`.
    pq_keys: RwLock<PqKeys>,
    // The seeds of the PQ validators whose keys `load_pq_keys` has not built yet.
    pq_seeds: StdMutex<HashMap<PublicKeyBytes, PqSeeds>>,
    precomputing_vrf_proofs: AtomicBool,
}

impl Signer {
    pub fn new(
        validator_keys: impl IntoIterator<Item = (PublicKeyBytes, Arc<SecretKey>, KeyOrigin)>,
        web3signer_client: Client,
        web3signer_config: Web3SignerConfig,
        metrics: Option<Arc<Metrics>>,
    ) -> Self {
        let sign_methods = validator_keys
            .into_iter()
            .map(|(public_key, secret_key, origin)| {
                (public_key, SignMethod::SecretKey(secret_key, origin))
            })
            .collect();

        let snapshot = ArcSwap::from_pointee(Snapshot {
            sign_methods,
            web3signer: Web3Signer::new(web3signer_client, web3signer_config, metrics),
            doppelganger_protection: None,
        });

        Self {
            snapshot,
            keys_changed: Notify::new(),
            pq_keys: RwLock::default(),
            pq_seeds: StdMutex::default(),
            precomputing_vrf_proofs: AtomicBool::new(false),
        }
    }

    /// Adds PQ validators with the seeds of their keys, keyed by their padded XMSS public keys. Their keys are
    /// built by [`Self::load_pq_keys`].
    pub fn add_pq_validators(
        &self,
        validators: impl IntoIterator<Item = (PublicKeyBytes, PqSeeds, KeyOrigin)>,
    ) {
        let validators = validators.into_iter().collect::<Vec<_>>();

        self.update(|snapshot| {
            let mut snapshot = snapshot.as_ref().clone();

            for (public_key, _, origin) in &validators {
                snapshot
                    .sign_methods
                    .entry(*public_key)
                    .or_insert(SignMethod::Xmss(*origin));
            }

            snapshot
        });

        self.pq_seeds_lock().extend(
            validators
                .into_iter()
                .map(|(public_key, seeds, _)| (public_key, seeds)),
        );
    }

    /// Generates the PQ keys of the local keys that do not have them yet from the seeds of
    /// [`Self::add_pq_validators`], caching their XMSS trees in `cache_directory`. Fails if a local
    /// key has no seeds, as a BLS key on a PQ network has none.
    ///
    /// Do not call on an async executor thread.
    pub fn load_pq_keys(
        &self,
        cache_directory: Option<&Path>,
        xmss_caches: &HashMap<PublicKeyBytes, XmssCacheRecord>,
    ) -> Result<()> {
        let local_keys = self
            .load()
            .sign_methods
            .iter()
            .filter_map(|(public_key, sign_method)| match sign_method {
                SignMethod::SecretKey(..) | SignMethod::Xmss(_) => Some(*public_key),
                // TODO(PQ): Sign with XMSS through Web3Signer.
                SignMethod::Web3Signer(_) => None,
            })
            .filter(|public_key| !self.pq_keys_read().contains_key(public_key))
            .collect_vec();

        let seeds = core::mem::take(&mut *self.pq_seeds_lock());

        let pq_keys = local_keys
            .into_par_iter()
            .map(|public_key| {
                let seeds = seeds.get(&public_key).ok_or_else(|| {
                    anyhow!(
                        "validator {public_key:?} has no PQ keys: \
                         PQ validators need ERC-8519 keystores"
                    )
                })?;

                let pq_key = PqKey::load(
                    public_key,
                    seeds,
                    cache_directory,
                    xmss_caches.get(&public_key),
                )?;

                info_with_peers!(
                    "loaded PQ key for validator {public_key:?} (XMSS public key: {:?})",
                    pq_key.xmss_public_key(),
                );

                Ok((public_key, Arc::new(pq_key)))
            })
            .collect::<Result<Vec<_>>>()?;

        self.pq_keys_write().extend(pq_keys);

        Ok(())
    }

    /// Builds the trees the XMSS keys sign attestations of `epoch` and duties of `slot` at, which
    /// signing would otherwise build first. Takes seconds per key.
    ///
    /// Do not call on an async executor thread.
    pub fn prepare_pq_keys(&self, epoch: Epoch, slot: Slot) -> Result<()> {
        let leaves = [
            helper_functions::pq::compute_xmss_attestation_leaf_index(epoch)?,
            helper_functions::pq::compute_xmss_leaf_index(slot, 0)?,
        ]
        .into_iter()
        .map(LeafIndex::try_from)
        .collect::<Result<Vec<_>, _>>()?;

        let pq_keys = self.pq_keys_read().values().cloned().collect_vec();
        let key_count = pq_keys.len();
        let started_at = Instant::now();

        pq_keys.into_par_iter().try_for_each(|pq_key| {
            leaves
                .iter()
                .try_for_each(|leaf_index| pq_key.xmss().prepare(*leaf_index))?;

            pq_key.save_xmss_cache()
        })?;

        info_with_peers!(
            "prepared the XMSS trees of {key_count} validators in {:?} (leaves: {leaves:?})",
            started_at.elapsed(),
        );

        Ok(())
    }

    /// The first leaves of the trees [`Self::prepare_pq_keys_serially`] builds at `slot`: those of
    /// the attestation and duty leaves of `slot`, then the next duty tree and the attestation tree
    /// of the epoch of its last slot. They change only when `slot` enters another duty tree. The
    /// trees in use come first so that they stay among the most recently used when the next ones
    /// fill the key's tree cache.
    pub fn pq_leaves_to_prepare<P: Preset>(slot: Slot) -> Result<[LeafIndex; 4]> {
        let tree_leaves = xmss::LEAVES_PER_TREE;
        let duty_leaf = helper_functions::pq::compute_xmss_leaf_index(slot, 0)?;
        let first_duty_leaf = helper_functions::pq::compute_xmss_leaf_index(0, 0)?;

        let next_duty_leaf = duty_leaf
            .prev_multiple_of(tree_leaves)
            .try_add(tree_leaves.get())?;

        let next_tree_last_slot = next_duty_leaf
            .try_add(tree_leaves.get())?
            .try_sub(1)?
            .try_sub(first_duty_leaf)?
            .try_div(XMSS_LEAVES_PER_SLOT)?;

        let leaves = [
            helper_functions::pq::compute_xmss_attestation_leaf_index(
                misc::compute_epoch_at_slot::<P>(slot),
            )?,
            duty_leaf,
            helper_functions::pq::compute_xmss_attestation_leaf_index(
                misc::compute_epoch_at_slot::<P>(next_tree_last_slot),
            )?,
            next_duty_leaf,
        ];

        let [first, second, third, fourth] =
            leaves.map(|leaf| LeafIndex::try_from(leaf.prev_multiple_of(tree_leaves)));

        Ok([first?, second?, third?, fourth?])
    }

    /// Builds the trees the XMSS keys sign at `leaves` from, one key at a time on the calling
    /// thread, and saves each key's cache after its trees. Takes seconds per key, but only one
    /// core.
    ///
    /// Do not call on an async executor thread.
    pub fn prepare_pq_keys_serially(&self, leaves: &[LeafIndex]) -> Result<()> {
        let pq_keys = self
            .pq_keys_read()
            .iter()
            .map(|(public_key, pq_key)| (*public_key, pq_key.clone_arc()))
            .collect_vec();
        let key_count = pq_keys.len();
        let started_at = Instant::now();
        let mut slowest = Duration::ZERO;

        info_with_peers!(
            "building the XMSS trees of {key_count} validators one at a time (leaves: {leaves:?})",
        );

        for (index, (public_key, pq_key)) in pq_keys.into_iter().enumerate() {
            let key_started_at = Instant::now();

            for leaf_index in leaves {
                pq_key.xmss().prepare(*leaf_index)?;
            }

            pq_key.save_xmss_cache()?;

            let key_time = key_started_at.elapsed();
            slowest = slowest.max(key_time);

            debug_with_peers!("built the XMSS trees of validator {public_key:?} in {key_time:?}");

            let done = index.saturating_add(1);

            if done.is_multiple_of(PQ_TREE_PROGRESS_INTERVAL) && done < key_count {
                info_with_peers!(
                    "built the XMSS trees of {done} of {key_count} validators in {:?}",
                    started_at.elapsed(),
                );
            }
        }

        let elapsed = started_at.elapsed();
        let average = elapsed
            .checked_div(u32::try_from(key_count)?)
            .unwrap_or_default();

        info_with_peers!(
            "built the XMSS trees of {key_count} validators in {elapsed:?} \
             (average: {average:?}, slowest: {slowest:?})",
        );

        Ok(())
    }

    /// The public parameters of the XMSS keys [`Self::load_pq_keys`] would generate and has no
    /// saved XMSS cache for in `cache_directory`, which find their XMSS cache records. Cheap.
    #[must_use]
    pub fn pq_public_parameters(
        &self,
        cache_directory: Option<&Path>,
    ) -> Vec<(PublicKeyBytes, [u8; PUBLIC_PARAMETER_SIZE])> {
        let seeds = self.pq_seeds_lock();

        self.load()
            .sign_methods
            .keys()
            .copied()
            .filter(|public_key| !self.pq_keys_read().contains_key(public_key))
            .filter(|public_key| {
                cache_directory
                    .is_none_or(|directory| !pq::xmss_cache_path(directory, *public_key).exists())
            })
            .filter_map(|public_key| {
                let seeds = seeds.get(&public_key)?;
                Some((public_key, XmssSecretKey::public_parameter(&seeds.xmss)))
            })
            .collect()
    }

    /// Takes the VRF trees the loaded PQ keys do not have yet from `artifact`, checked against
    /// `state_vrf_roots`, the VRF roots in the state by state public key. Returns how many it
    /// loaded. Keys it has no valid record for are left to [`Self::build_missing_vrf_trees`].
    pub fn load_vrf_trees_from_artifact(
        &self,
        artifact: &VrfStateArtifact,
        state_vrf_roots: &HashMap<PublicKeyBytes, H256>,
    ) -> usize {
        let missing = self
            .pq_keys_read()
            .iter()
            .filter(|(_, pq_key)| !pq_key.has_vrf_tree())
            .map(|(public_key, pq_key)| (*public_key, pq_key.clone_arc()))
            .collect_vec();

        missing
            .into_iter()
            .filter(|(public_key, pq_key)| {
                let state_vrf_root = state_vrf_roots.get(&pq_key.state_public_key()).copied();

                match pq_key.load_vrf_tree_from_artifact(artifact, state_vrf_root) {
                    Ok(()) => true,
                    Err(error) => {
                        warn_with_peers!(
                            "no usable VRF state for validator {public_key:?}: {error:?}",
                        );
                        false
                    }
                }
            })
            .count()
    }

    /// Builds the VRF trees the loaded PQ keys do not have yet, one at a time. Takes minutes per
    /// key. Until its tree is built, a validator cannot propose.
    ///
    /// Do not call on an async executor thread.
    pub fn build_missing_vrf_trees(&self) -> Result<()> {
        // Building a tree on the global pool would stall every other task on it until it is done.
        let threads = std::thread::available_parallelism().map_or(1, |threads| threads.get() / 4);

        let pool = ThreadPoolBuilder::new()
            .num_threads(threads.max(1))
            .thread_name(|index| format!("vrf-tree-{index}"))
            .build()?;

        let missing = self
            .pq_keys_read()
            .iter()
            .filter(|(_, pq_key)| !pq_key.has_vrf_tree())
            .map(|(public_key, pq_key)| (*public_key, pq_key.clone_arc()))
            .collect_vec();

        for (index, (public_key, pq_key)) in missing.iter().enumerate() {
            info_with_peers!(
                "building VRF tree {} of {} (validator: {public_key:?})",
                index.saturating_add(1),
                missing.len(),
            );

            pool.install(|| pq_key.build_vrf_tree())?;
        }

        Ok(())
    }

    /// Computes the RANDAO reveals of `proposals` (BLS public key and slot) ahead of time, in
    /// parallel. Skipped while an earlier call is still running.
    ///
    /// Do not call on an async executor thread.
    pub fn precompute_vrf_proofs(&self, proposals: &[(PublicKeyBytes, Slot)], current_slot: Slot) {
        if self.precomputing_vrf_proofs.swap(true, Ordering::Acquire) {
            return;
        }

        proposals.par_iter().for_each(|(public_key, slot)| {
            let Some(pq_key) = self.pq_key(*public_key) else {
                return;
            };

            if let Err(error) = pq_key.precompute_vrf_proof(*slot, current_slot) {
                warn_with_peers!(
                    "failed to compute the RANDAO reveal of {public_key:?} for slot {slot}: \
                     {error:?}",
                );
            }
        });

        self.precomputing_vrf_proofs.store(false, Ordering::Release);
    }

    /// The signer key of the local key whose PQ key a PQ state holds as `state_public_key`.
    #[must_use]
    pub fn bls_public_key_of(&self, state_public_key: PublicKeyBytes) -> Option<PublicKeyBytes> {
        self.pq_keys_read()
            .iter()
            .find(|(_, pq_key)| pq_key.state_public_key() == state_public_key)
            .map(|(public_key, _)| *public_key)
    }

    #[must_use]
    pub fn pq_key(&self, public_key: PublicKeyBytes) -> Option<Arc<PqKey>> {
        self.pq_keys_read().get(&public_key).cloned()
    }

    /// [`Self::sign_pq_streaming`] without a callback.
    pub async fn sign_pq(
        &self,
        requests: Vec<(PublicKeyBytes, u64, H256)>,
        slashing_protector: &Mutex<SlashingProtector>,
    ) -> Result<Vec<Option<XmssSignature>>> {
        self.sign_pq_streaming(requests, slashing_protector, |_, _, _| {})
            .await
    }

    /// Signs each signing root at its leaf after recording the leaf in `slashing_protector`.
    ///
    /// Each request is signed with the XMSS key loaded for its public key.
    /// `on_signed` gets the position of each request as soon as it is signed.
    ///
    /// A leaf that already holds a different signing root is not signed again: its entry is `None`.
    /// Signing it would let anyone forge signatures at that leaf.
    ///
    /// A key not yet cleared by doppelganger protection signs nothing: its entries are `None`.
    /// Another instance of the key may sign other roots at the same leaves.
    /// Two roots at one leaf would let anyone forge signatures there.
    pub async fn sign_pq_streaming(
        &self,
        requests: Vec<(PublicKeyBytes, u64, H256)>,
        slashing_protector: &Mutex<SlashingProtector>,
        on_signed: impl Fn(usize, &XmssSignature, Duration) + Send + Sync + 'static,
    ) -> Result<Vec<Option<XmssSignature>>> {
        let request_count = requests.len();

        let doppelganger_protection = self
            .load()
            .doppelganger_protection
            .as_deref()
            .map(DoppelgangerProtection::load);

        // Uncleared keys are dropped before the reservation, so they spend no leaf.
        let permitted = requests
            .into_iter()
            .enumerate()
            .filter(|(_, (public_key, leaf_index, _))| {
                let cleared = doppelganger_protection
                    .as_ref()
                    .is_none_or(|snapshot| snapshot.is_validator_active(*public_key));

                if !cleared {
                    warn_with_peers!(
                        "Doppelganger protection prevented validator {public_key:?} from signing \
                         at XMSS leaf {leaf_index} since not enough time has passed to ensure \
                         there are no duplicate validators participating on network",
                    );
                }

                cleared
            })
            .collect_vec();

        let reservations = slashing_protector
            .lock()
            .await
            .reserve_xmss_leaves(permitted.iter().map(|(_, request)| *request))?;

        let mut to_sign = vec![None; request_count];

        for ((index, (public_key, leaf_index, signing_root)), reservation) in
            izip!(permitted, reservations)
        {
            if !reservation.may_sign() {
                warn_with_peers!(
                    "refusing to sign at XMSS leaf {leaf_index} of {public_key:?} again \
                     ({reservation:?}, signing root: {signing_root:?})",
                );

                continue;
            }

            let pq_key = self
                .pq_key(public_key)
                .ok_or(Error::MissingPqKey { public_key })?;

            to_sign[index] = Some((pq_key, LeafIndex::try_from(leaf_index)?, signing_root));
        }

        tokio::task::spawn_blocking(move || {
            to_sign
                .into_par_iter()
                .enumerate()
                .map(|(index, request)| {
                    let started_at = Instant::now();

                    let signature = request
                        .map(|(pq_key, leaf_index, signing_root)| {
                            pq_key
                                .xmss()
                                .sign(signing_root.as_fixed_bytes(), leaf_index)
                        })
                        .transpose()?;

                    if let Some(signature) = &signature {
                        on_signed(index, signature, started_at.elapsed());
                    }

                    Ok(signature)
                })
                .collect()
        })
        .await?
    }

    fn pq_seeds_lock(&self) -> MutexGuard<'_, HashMap<PublicKeyBytes, PqSeeds>> {
        self.pq_seeds.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn pq_keys_read(&self) -> RwLockReadGuard<'_, PqKeys> {
        self.pq_keys.read().unwrap_or_else(PoisonError::into_inner)
    }

    fn pq_keys_write(&self) -> RwLockWriteGuard<'_, PqKeys> {
        self.pq_keys.write().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn enable_doppelganger_protection(
        &self,
        doppelganger_protection: &Arc<DoppelgangerProtection>,
    ) {
        self.update(|snapshot| {
            let mut snapshot = snapshot.as_ref().clone();

            snapshot.enable_doppelganger_protection(doppelganger_protection.clone_arc());

            snapshot
        });
    }

    pub async fn load_keys_from_web3signer(&self) {
        let keys = self.load().fetch_keys_from_web3signer().await;

        self.update(|snapshot| {
            let mut snapshot = snapshot.as_ref().clone();

            snapshot.save_fetched_keys_from_web3signer(&keys);

            snapshot
        });

        for (url, remote_keys) in keys {
            match remote_keys {
                Some(keys) => {
                    info_with_peers!(
                        "loaded {} validator key(s) from Web3Signer at {url}",
                        keys.len(),
                    );
                }
                None => {
                    warn_with_peers!(
                        "Web3Signer at {url} did not return any validator keys. \
                        It will retry to fetch keys again in the next epoch.",
                    );
                }
            }
        }
    }

    #[must_use]
    pub fn load(&self) -> Guard<Arc<Snapshot>> {
        self.snapshot.load()
    }

    pub fn update<R, F>(&self, f: F) -> Arc<Snapshot>
    where
        F: FnMut(&Arc<Snapshot>) -> R,
        R: Into<Arc<Snapshot>>,
    {
        let previous = self.snapshot.rcu(f);
        let current = self.snapshot.load();

        let keys_changed = previous.sign_methods.len() != current.sign_methods.len()
            || previous
                .sign_methods
                .keys()
                .any(|public_key| !current.sign_methods.contains_key(public_key));

        if keys_changed {
            // Unlike `notify_waiters`, this keeps a permit for a waiter that comes later.
            self.keys_changed.notify_one();
        }

        previous
    }

    #[must_use]
    pub const fn keys_changed(&self) -> &Notify {
        &self.keys_changed
    }

    pub fn update_doppelganger_protection_pubkeys(&self, current_slot: Slot) {
        let snapshot = self.load();
        let public_keys = snapshot.keys().copied();

        if let Some(doppelganger_protection) = &snapshot.doppelganger_protection {
            doppelganger_protection.add_tracked_validators(public_keys, current_slot);
        }
    }
}

#[derive(Clone)]
pub struct Snapshot {
    sign_methods: HashMap<PublicKeyBytes, SignMethod>,
    web3signer: Web3Signer,
    doppelganger_protection: Option<Arc<DoppelgangerProtection>>,
}

impl Snapshot {
    pub fn enable_doppelganger_protection(
        &mut self,
        doppelganger_protection: Arc<DoppelgangerProtection>,
    ) {
        self.doppelganger_protection = Some(doppelganger_protection);
    }

    #[must_use]
    pub fn has_key(&self, public_key: PublicKeyBytes) -> bool {
        self.sign_methods.contains_key(&public_key)
    }

    #[must_use]
    pub fn is_web3signer_key(&self, public_key: PublicKeyBytes) -> bool {
        matches!(
            self.sign_methods.get(&public_key),
            Some(SignMethod::Web3Signer(_)),
        )
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.sign_methods.is_empty()
    }

    pub fn keys(&self) -> impl ExactSizeIterator<Item = &PublicKeyBytes> {
        self.sign_methods.keys()
    }

    pub fn keys_with_origin(&self) -> impl Iterator<Item = (PublicKeyBytes, KeyOrigin)> + '_ {
        self.sign_methods
            .iter()
            .map(|(pubkey, sign_method)| match sign_method {
                SignMethod::SecretKey(_, origin) | SignMethod::Xmss(origin) => (*pubkey, *origin),
                SignMethod::Web3Signer(_) => (*pubkey, KeyOrigin::Web3Signer),
            })
    }

    pub fn web3signer_keys(&self) -> impl Iterator<Item = (PublicKeyBytes, RedactingUrl)> + '_ {
        self.sign_methods
            .iter()
            .filter_map(|(pubkey, sign_method)| match sign_method {
                SignMethod::SecretKey(_, _) | SignMethod::Xmss(_) => None,
                SignMethod::Web3Signer(url) => Some((*pubkey, url.clone())),
            })
    }

    pub fn append_keys(
        &mut self,
        keys: impl IntoIterator<Item = (PublicKeyBytes, Arc<SecretKey>)>,
    ) {
        for (public_key, secret_key) in keys {
            self.sign_methods
                .entry(public_key)
                .or_insert(SignMethod::SecretKey(secret_key, KeyOrigin::Internal));
        }
    }

    pub fn append_remote_key(&mut self, public_key: PublicKeyBytes, url: RedactingUrl) -> bool {
        match self.sign_methods.entry(public_key) {
            Entry::Occupied(_) => false,
            Entry::Vacant(vacant) => {
                vacant.insert(SignMethod::Web3Signer(url));
                true
            }
        }
    }

    pub fn delete_key(&mut self, public_key: PublicKeyBytes) {
        self.sign_methods.remove(&public_key);
    }

    pub async fn fetch_keys_from_web3signer(&self) -> FetchedKeys {
        self.web3signer.fetch_public_keys().await
    }

    #[must_use]
    pub fn no_keys(&self) -> bool {
        self.sign_methods.is_empty()
    }

    pub fn save_fetched_keys_from_web3signer(&mut self, keys: &FetchedKeys) {
        for (url, remote_keys) in keys {
            if let Some(keys) = remote_keys {
                for public_key in keys {
                    self.sign_methods
                        .entry(*public_key)
                        .or_insert_with(|| SignMethod::Web3Signer(url.clone()));
                }

                self.web3signer.mark_keys_loaded_from(url.clone());
            }
        }
    }

    pub async fn sign_without_slashing_protection<P: Preset>(
        &self,
        message: SigningMessage<'_, P>,
        signing_root: H256,
        fork_info: Option<ForkInfo>,
        public_key: PublicKeyBytes,
    ) -> Result<Signature> {
        let signature = match self.sign_method(public_key)? {
            SignMethod::SecretKey(secret_key, _) => secret_key.sign(signing_root),
            SignMethod::Xmss(_) => return Err(Error::NoBlsKey { public_key }.into()),
            SignMethod::Web3Signer(url) => self
                .web3signer
                .sign(url, message, signing_root, fork_info, public_key)
                .await?
                .try_into()?,
        };

        Ok(signature)
    }

    #[expect(clippy::too_many_lines)]
    #[instrument(level = "debug", skip_all)]
    pub async fn sign_triples<P: Preset>(
        &self,
        triples: impl IntoIterator<Item = SigningTriple<'_, P>> + Send,
        fork_info: ForkInfo,
        current_epoch: Epoch,
        slashing_protector: Arc<Mutex<SlashingProtector>>,
    ) -> Result<impl Iterator<Item = Option<Signature>>> {
        let mut message_indices = vec![];
        let mut block_proposal_indices = vec![];
        let mut attestation_indices = vec![];
        let mut block_messages = vec![];
        let mut attestation_triples = vec![];
        let mut attestations = vec![];
        let mut block_proposals = vec![];
        let mut signable_messages = vec![];

        let mut signing_triples_count: usize = 0;

        let doppelganger_protection = self
            .doppelganger_protection
            .as_deref()
            .map(DoppelgangerProtection::load);

        for (index, triple) in triples.into_iter().enumerate() {
            let SigningTriple {
                message,
                signing_root,
                public_key,
            } = triple;

            if let Some(doppelganger_protection) = &doppelganger_protection
                && !doppelganger_protection.is_validator_active(public_key)
            {
                warn_with_peers!(
                    "Doppelganger protection prevented validator {public_key:?} from signing a message \
                         since not enough time has passed to ensure there are no duplicate validators participating on network",
                );
                continue;
            }

            match message {
                SigningMessage::Attestation(attestation_data) => {
                    attestation_triples.push((message, signing_root, public_key));
                    attestation_indices.push(index);

                    attestations.push((
                        Attestation {
                            source_epoch: attestation_data.source.epoch,
                            target_epoch: attestation_data.target.epoch,
                            signing_root: Some(signing_root),
                        },
                        public_key,
                    ));
                }
                SigningMessage::BeaconBlock(ref signing_block) => {
                    let slot = signing_block.slot();
                    let proposal = BlockProposal {
                        slot,
                        signing_root: Some(signing_root),
                    };

                    block_messages.push((message, signing_root, public_key));
                    block_proposal_indices.push(index);
                    block_proposals.push((
                        proposal,
                        public_key,
                        misc::compute_epoch_at_slot::<P>(slot),
                    ));
                }
                SigningMessage::AggregationSlot { .. }
                | SigningMessage::AggregateAndProof(_)
                | SigningMessage::ExecutionPayloadEnvelope(_)
                | SigningMessage::RandaoReveal { .. }
                | SigningMessage::SyncCommitteeMessage { .. }
                | SigningMessage::SyncAggregatorSelectionData(_)
                | SigningMessage::ContributionAndProof(_)
                | SigningMessage::ValidatorRegistration(_)
                | SigningMessage::VoluntaryExit(_)
                | SigningMessage::ProposerPreferences(_)
                | SigningMessage::BuilderRequestAuth(_)
                | SigningMessage::PayloadAttestation(_) => {
                    signable_messages.push(SigningTriple {
                        message,
                        signing_root,
                        public_key,
                    });
                    message_indices.push(index);
                }
            }

            signing_triples_count = signing_triples_count.saturating_add(1);
        }

        let mut protector = slashing_protector.lock().await;

        tokio::task::block_in_place(|| {
            let slashing_outcome =
                protector.validate_and_store_own_attestations(current_epoch, attestations)?;

            for (outcome, data, index) in izip!(
                slashing_outcome.iter(),
                attestation_triples,
                attestation_indices
            ) {
                let (message, signing_root, public_key) = data;

                if outcome.is_some() {
                    signable_messages.push(SigningTriple {
                        message,
                        signing_root,
                        public_key,
                    });

                    message_indices.push(index);
                }
            }

            for ((proposal, pubkey, current_epoch), (message, signing_root, public_key), index) in izip!(
                block_proposals.into_iter(),
                block_messages,
                block_proposal_indices
            ) {
                let control_flow = protector.validate_and_store_own_block_proposal(
                    proposal,
                    pubkey,
                    current_epoch,
                )?;

                if control_flow.is_continue() {
                    signable_messages.push(SigningTriple {
                        message,
                        signing_root,
                        public_key,
                    });

                    message_indices.push(index);
                }
            }

            Ok::<_, AnyhowError>(())
        })?;

        let signed_messages = self
            .sign_triples_without_slashing_protection(signable_messages, Some(fork_info))
            .await?;

        let mut answer = vec![None; signing_triples_count];
        for (signed_message, index) in signed_messages.zip(message_indices) {
            answer[index] = Some(signed_message);
        }

        Ok(answer.into_iter())
    }

    pub async fn sign_triples_without_slashing_protection<P: Preset>(
        &self,
        triples: impl IntoIterator<Item = SigningTriple<'_, P>> + Send,
        fork_info: Option<ForkInfo>,
    ) -> Result<impl Iterator<Item = Signature>> {
        self.sign_triples_with_request_limit(triples, fork_info, usize::MAX)
            .await
    }

    pub async fn sign_triples_throttled_without_slashing_protection<P: Preset>(
        &self,
        triples: impl IntoIterator<Item = SigningTriple<'_, P>> + Send,
        fork_info: Option<ForkInfo>,
    ) -> Result<impl Iterator<Item = Signature>> {
        self.sign_triples_with_request_limit(triples, fork_info, MAX_CONCURRENT_WEB3SIGNER_REQUESTS)
            .await
    }

    async fn sign_triples_with_request_limit<P: Preset>(
        &self,
        triples: impl IntoIterator<Item = SigningTriple<'_, P>> + Send,
        fork_info: Option<ForkInfo>,
        max_concurrent_requests: usize,
    ) -> Result<impl Iterator<Item = Signature>> {
        let mut sign_locally = vec![];
        let mut sign_remotely = vec![];

        for (index, triple) in triples.into_iter().enumerate() {
            let SigningTriple {
                message,
                signing_root,
                public_key,
            } = triple;

            match self.sign_method(public_key)? {
                SignMethod::SecretKey(secret_key, _) => {
                    sign_locally.push((index, signing_root, secret_key.clone_arc()));
                }
                SignMethod::Web3Signer(_) => {
                    sign_remotely.push((index, message, signing_root, public_key))
                }
                SignMethod::Xmss(_) => return Err(Error::NoBlsKey { public_key }.into()),
            }
        }

        let sign_locally_future = tokio::task::spawn_blocking(|| {
            sign_locally
                .into_par_iter()
                .map(|(index, signing_root, secret_key)| {
                    let signature = secret_key.sign(signing_root);
                    (index, signature)
                })
                .collect::<Vec<_>>()
        })
        .map_err(Into::into);

        let sign_remotely_future = async {
            let requests = sign_remotely
                .into_iter()
                .map(|(index, message, signing_root, public_key)| async move {
                    self.sign_without_slashing_protection(
                        message,
                        signing_root,
                        fork_info,
                        public_key,
                    )
                    .await
                    .map(|signature| (index, signature))
                })
                .collect_vec();

            stream::iter(requests)
                .buffer_unordered(max_concurrent_requests)
                .try_collect::<Vec<_>>()
                .await
        };

        let (local, remote) = try_join!(sign_locally_future, sign_remotely_future)?;

        Ok(local
            .into_iter()
            .chain(remote)
            .sorted_by_key(|(index, _)| *index)
            .map(|(_, signature)| signature))
    }

    fn sign_method(&self, public_key: PublicKeyBytes) -> Result<&SignMethod> {
        self.sign_methods
            .get(&public_key)
            .ok_or(Error::MissingCredentials { public_key })
            .map_err(Into::into)
    }
}

#[cfg(test)]
mod tests {
    use bls::SecretKeyBytes;
    use futures::FutureExt as _;
    use hex_literal::hex;
    use std_ext::ArcExt;

    use super::*;

    const PUBLIC_KEY: PublicKeyBytes = PublicKeyBytes(hex!(
        "b301803f8b5ac4a1133581fc676dfedc60d891dd5fa99028805e5ea5b08d3491af75d0707adab3b70c6a6a580217bf81"
    ));

    const SECRET_KEY: [u8; 32] =
        hex!("47b8192d77bf871b62e87859d653922725724a5c031afeabc60bcef5ff665138");

    // On Mainnet the duty trees change at slot 4096 and then every 8192 slots.
    #[test]
    fn pq_leaves_to_prepare_are_those_of_the_current_and_next_duty_trees() -> Result<()> {
        use arithmetic::U64Ext as _;
        use helper_functions::pq::{compute_xmss_attestation_leaf_index, compute_xmss_leaf_index};
        use types::preset::Mainnet;

        let tree = |leaf: u64| -> Result<LeafIndex> {
            Ok(leaf.prev_multiple_of(xmss::LEAVES_PER_TREE).try_into()?)
        };

        let leaves = |epoch, slot, next_epoch, next_slot| -> Result<[LeafIndex; 4]> {
            Ok([
                tree(compute_xmss_attestation_leaf_index(epoch)?)?,
                tree(compute_xmss_leaf_index(slot, 0)?)?,
                tree(compute_xmss_attestation_leaf_index(next_epoch)?)?,
                tree(compute_xmss_leaf_index(next_slot, 0)?)?,
            ])
        };

        assert_eq!(
            Signer::pq_leaves_to_prepare::<Mainnet>(0)?,
            leaves(0, 0, 383, 4096)?,
        );
        assert_eq!(
            Signer::pq_leaves_to_prepare::<Mainnet>(4096)?,
            leaves(128, 4096, 639, 12288)?,
        );

        // The leaves stay the same within a duty tree, so the trees are built once per tree.
        for (first, last) in [(0, 4095), (4096, 12287), (12288, 20479)] {
            assert_eq!(
                Signer::pq_leaves_to_prepare::<Mainnet>(first)?,
                Signer::pq_leaves_to_prepare::<Mainnet>(last)?,
            );
        }

        assert_ne!(
            Signer::pq_leaves_to_prepare::<Mainnet>(12287)?,
            Signer::pq_leaves_to_prepare::<Mainnet>(12288)?,
        );

        Ok(())
    }

    // The account seed of test case 0 of ERC-8517 and its leanXMSS public key.
    fn pq_seeds() -> (PublicKeyBytes, PqSeeds) {
        let xmss_public_key = xmss::XmssPublicKey::from_array(hex!(
            "9023e9124c4c6a0af5f47af8c4d042dcb93c2341654d727c3d8ec48199d05b04"
        ));

        let seeds = crate::validator_seeds(
            &hex!("78897286a417216b2c8fed7023496767bff03e25ce194c3c8123ab1a93feaed1"),
            xmss_public_key,
        );

        (
            types::pq::validator_list::padded_pubkey(xmss_public_key),
            seeds,
        )
    }

    #[tokio::test]
    async fn pq_validators_sign_only_with_xmss() -> Result<()> {
        let signer = Signer::new([], Client::new(), Web3SignerConfig::default(), None);
        let (public_key, seeds) = pq_seeds();

        signer.add_pq_validators([(public_key, seeds, KeyOrigin::External)]);

        assert!(signer.keys_changed().notified().now_or_never().is_some());
        assert_eq!(signer.load().keys().copied().collect_vec(), [public_key]);

        signer.load_pq_keys(None, &HashMap::new())?;

        let pq_key = signer.pq_key(public_key).expect("the PQ key is loaded");

        assert_eq!(pq_key.state_public_key(), public_key);
        assert_eq!(signer.bls_public_key_of(public_key), Some(public_key));

        signer
            .load()
            .sign_without_slashing_protection::<types::preset::Mainnet>(
                SigningMessage::AggregationSlot { slot: 0 },
                H256::zero(),
                None,
                public_key,
            )
            .await
            .map(drop)
            .expect_err("a PQ validator has no BLS key");

        Ok(())
    }

    // A PQ validator whose key is generated from `account_seed`.
    fn pq_seeds_from(account_seed: [u8; 32]) -> (PublicKeyBytes, PqSeeds) {
        let seeds = crate::validator_seeds(&account_seed, xmss::XmssPublicKey::default());
        let xmss_public_key = XmssSecretKey::from_seed(&seeds.xmss).public_key();

        (
            types::pq::validator_list::padded_pubkey(xmss_public_key),
            crate::validator_seeds(&account_seed, xmss_public_key),
        )
    }

    fn in_memory_slashing_protector() -> Result<Mutex<SlashingProtector>> {
        let history_limit = slashing_protection::DEFAULT_SLASHING_PROTECTION_HISTORY_LIMIT;

        Ok(Mutex::new(SlashingProtector::in_memory(history_limit)?))
    }

    #[tokio::test]
    async fn doppelganger_protection_stops_xmss_signing_until_the_key_is_cleared() -> Result<()> {
        use slashing_protection::LeafReservation;

        let (cleared_key, cleared_seeds) = pq_seeds();
        let (detected_key, detected_seeds) = pq_seeds_from([7; 32]);
        let leaf_index = 0;
        let signing_root = H256::repeat_byte(1);

        let signer = Signer::new([], Client::new(), Web3SignerConfig::default(), None);
        let doppelganger_protection = Arc::new(DoppelgangerProtection::new());
        let slashing_protector = in_memory_slashing_protector()?;

        signer.enable_doppelganger_protection(&doppelganger_protection);

        // A key added at genesis is cleared at once, and one added later stays under detection.
        signer.add_pq_validators([(cleared_key, cleared_seeds, KeyOrigin::External)]);
        signer.update_doppelganger_protection_pubkeys(0);
        signer.add_pq_validators([(detected_key, detected_seeds, KeyOrigin::External)]);
        signer.update_doppelganger_protection_pubkeys(1);
        signer.load_pq_keys(None, &HashMap::new())?;

        let signed_indices = Arc::new(StdMutex::new(vec![]));

        let signatures = signer
            .sign_pq_streaming(
                vec![
                    (detected_key, leaf_index, signing_root),
                    (cleared_key, leaf_index, signing_root),
                ],
                &slashing_protector,
                {
                    let signed_indices = signed_indices.clone_arc();
                    move |index, _, _| signed_indices.lock().expect("no panic").push(index)
                },
            )
            .await?;

        let [None, Some(signature)] = signatures.as_slice() else {
            panic!("only the cleared key signs, at its own position: {signatures:?}");
        };

        let cleared_xmss_key = signer
            .pq_key(cleared_key)
            .expect("loaded")
            .xmss_public_key();

        assert!(xmss::verify(
            &cleared_xmss_key,
            LeafIndex::try_from(leaf_index)?,
            signing_root.as_fixed_bytes(),
            signature,
        ));
        assert_eq!(*signed_indices.lock().expect("no panic"), [1]);

        // The refused request leaves its leaf free for the first message signed once cleared.
        let other_root = H256::repeat_byte(2);
        let reservations = slashing_protector.lock().await.reserve_xmss_leaves([
            (detected_key, leaf_index, other_root),
            (cleared_key, leaf_index, other_root),
        ])?;

        assert_eq!(
            reservations,
            [
                LeafReservation::New,
                LeafReservation::Conflict {
                    signed_root: signing_root,
                },
            ],
        );

        Ok(())
    }

    #[tokio::test]
    async fn every_key_signs_with_xmss_without_doppelganger_protection() -> Result<()> {
        let (public_key, seeds) = pq_seeds_from([7; 32]);
        let signer = Signer::new([], Client::new(), Web3SignerConfig::default(), None);
        let slashing_protector = in_memory_slashing_protector()?;

        signer.add_pq_validators([(public_key, seeds, KeyOrigin::External)]);
        signer.load_pq_keys(None, &HashMap::new())?;

        let signatures = signer
            .sign_pq(
                vec![(public_key, 0, H256::repeat_byte(1))],
                &slashing_protector,
            )
            .await?;

        assert!(matches!(signatures.as_slice(), [Some(_)]));

        Ok(())
    }

    #[test]
    fn load_pq_keys_refuses_bls_keys_without_pq_keys() -> Result<()> {
        let secret_key: Arc<SecretKey> = Arc::new(SecretKeyBytes::from(SECRET_KEY).try_into()?);

        let signer = Signer::new(
            [(PUBLIC_KEY, secret_key, KeyOrigin::External)],
            Client::new(),
            Web3SignerConfig::default(),
            None,
        );

        signer
            .load_pq_keys(None, &HashMap::new())
            .expect_err("a BLS key has no PQ keys");

        Ok(())
    }

    // The index resolver waits on the notification, so it must fire on a key change and only then.
    #[test]
    fn update_notifies_only_when_the_key_set_changes() -> Result<()> {
        let signer = Signer::new([], Client::new(), Web3SignerConfig::default(), None);

        let secret_key: Arc<SecretKey> = Arc::new(SecretKeyBytes::from(SECRET_KEY).try_into()?);

        signer.update(ArcExt::clone_arc);
        assert!(signer.keys_changed().notified().now_or_never().is_none());

        signer.update(|snapshot| {
            let mut snapshot = snapshot.as_ref().clone();
            snapshot.append_keys([(PUBLIC_KEY, secret_key.clone_arc())]);
            snapshot
        });
        assert!(signer.keys_changed().notified().now_or_never().is_some());

        signer.update(ArcExt::clone_arc);
        assert!(signer.keys_changed().notified().now_or_never().is_none());

        signer.update(|snapshot| {
            let mut snapshot = snapshot.as_ref().clone();
            snapshot.delete_key(PUBLIC_KEY);
            snapshot
        });
        assert!(signer.keys_changed().notified().now_or_never().is_some());

        Ok(())
    }
}
