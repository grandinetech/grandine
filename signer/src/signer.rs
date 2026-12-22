use core::{borrow::Borrow, slice};
use std::{
    collections::{HashMap, hash_map::Entry},
    sync::Arc,
    time::Instant,
};

use anyhow::{Error as AnyhowError, Result};
use arc_swap::{ArcSwap, Guard};
use bls::{PublicKeyBytes, SecretKey, Signature, traits::SecretKey as _};
use doppelganger_protection::DoppelgangerProtection;
use futures::{
    StreamExt as _, TryFutureExt as _,
    channel::mpsc::{self, UnboundedReceiver},
    lock::Mutex,
    stream::{self, TryStreamExt as _},
    try_join,
};
use helper_functions::{izar, misc};
use itertools::Itertools as _;
use logging::{info_with_peers, warn_with_peers};
use prometheus_metrics::{METRICS, Metrics};
use rayon::iter::{IndexedParallelIterator as _, IntoParallelIterator as _, ParallelIterator as _};
use reqwest::Client;
use slashing_protection::{Attestation, BlockProposal, SlashingProtector};
use std_ext::ArcExt as _;
use thiserror::Error;
use tokio::sync::Notify;
use tracing::instrument;
use types::{
    phase0::primitives::{Epoch, H256, Slot},
    preset::Preset,
    redacting_url::RedactingUrl,
};
use xmss::XmssSignature;

use crate::{
    Web3SignerConfig,
    pq::PqKey,
    types::{ForkInfo, SigningMessage, SigningTriple},
    web3signer::{FetchedKeys, Web3Signer},
};

// Whole epochs of selection proofs and registrations are signed at once, which would otherwise
// open thousands of requests to a Web3Signer.
const MAX_CONCURRENT_WEB3SIGNER_REQUESTS: usize = 32;

#[derive(Debug, Error)]
enum Error {
    #[error("Cannot sign due to missing credentials for a public key: {public_key:?}")]
    MissingCredentials { public_key: PublicKeyBytes },
    #[error("cannot sign with BLS: validator {public_key:?} has PQ keys")]
    NoBlsKey { public_key: PublicKeyBytes },
    #[error("cannot sign with XMSS: validator {public_key:?} has no PQ keys")]
    NoPqKey { public_key: PublicKeyBytes },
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
    /// A PQ validator, which has no BLS key. Its public key is padded, as a PQ state holds it.
    Pq(Arc<PqKey>),
}

pub struct Signer {
    snapshot: ArcSwap<Snapshot>,
    keys_changed: Notify,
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
        }
    }

    pub fn add_pq_keys(&self, pq_keys: &[(PublicKeyBytes, Arc<PqKey>)]) {
        self.update(|snapshot| {
            let mut snapshot = snapshot.as_ref().clone();

            snapshot.sign_methods.extend(
                pq_keys
                    .iter()
                    .map(|(public_key, pq_key)| (*public_key, SignMethod::Pq(pq_key.clone_arc()))),
            );

            snapshot
        });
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

    pub fn pq_keys(&self) -> impl Iterator<Item = (PublicKeyBytes, &Arc<PqKey>)> {
        self.sign_methods
            .iter()
            .filter_map(|(public_key, sign_method)| match sign_method {
                SignMethod::Pq(pq_key) => Some((*public_key, pq_key)),
                SignMethod::SecretKey(_, _) | SignMethod::Web3Signer(_) => None,
            })
    }

    #[must_use]
    pub fn pq_key(&self, public_key: PublicKeyBytes) -> Option<&Arc<PqKey>> {
        match self.sign_methods.get(&public_key)? {
            SignMethod::Pq(pq_key) => Some(pq_key),
            SignMethod::SecretKey(_, _) | SignMethod::Web3Signer(_) => None,
        }
    }

    pub fn keys_with_origin(&self) -> impl Iterator<Item = (PublicKeyBytes, KeyOrigin)> + '_ {
        self.sign_methods
            .iter()
            .map(|(pubkey, sign_method)| match sign_method {
                SignMethod::SecretKey(_, origin) => (*pubkey, *origin),
                // Read-only to the API: what it returns for a deleted key has no leaf counter, and
                // another signer without one would sign at used leaves.
                SignMethod::Pq(_) => (*pubkey, KeyOrigin::External),
                SignMethod::Web3Signer(_) => (*pubkey, KeyOrigin::Web3Signer),
            })
    }

    pub fn web3signer_keys(&self) -> impl Iterator<Item = (PublicKeyBytes, RedactingUrl)> + '_ {
        self.sign_methods
            .iter()
            .filter_map(|(pubkey, sign_method)| match sign_method {
                SignMethod::SecretKey(_, _) | SignMethod::Pq(_) => None,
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
            SignMethod::Web3Signer(url) => self
                .web3signer
                .sign(url, message, signing_root, fork_info, public_key)
                .await?
                .try_into()?,
            SignMethod::Pq(_) => return Err(Error::NoBlsKey { public_key }.into()),
        };

        Ok(signature)
    }

    #[instrument(level = "debug", skip_all)]
    pub async fn sign_triples<P: Preset>(
        &self,
        triples: impl IntoIterator<Item = SigningTriple<'_, P>> + Send,
        fork_info: ForkInfo,
        current_epoch: Epoch,
        slashing_protector: Arc<Mutex<SlashingProtector>>,
    ) -> Result<impl Iterator<Item = Option<Signature>>> {
        let triples = triples.into_iter().collect_vec();
        let mut answer = vec![None; triples.len()];

        let permitted = {
            let mut protector = slashing_protector.lock().await;

            tokio::task::block_in_place(|| {
                self.permit_triples(triples, current_epoch, &mut protector)
            })?
        };

        let (indices, permitted): (Vec<_>, Vec<_>) = permitted.into_iter().unzip();

        let signatures = self
            .sign_triples_without_slashing_protection(permitted, Some(fork_info))
            .await?;

        for (index, signature) in indices.into_iter().zip(signatures) {
            answer[index] = Some(signature);
        }

        Ok(answer.into_iter())
    }

    /// Signs messages of PQ validators, each at a leaf of its own.
    ///
    /// Yields every signature as soon as it is made, with the position of its message in `triples`.
    /// Messages that must not be signed get none. Signing goes on if the receiver is dropped.
    #[instrument(level = "debug", skip_all)]
    pub async fn sign_pq_triples<P: Preset>(
        &self,
        triples: &[SigningTriple<'_, P>],
        current_epoch: Epoch,
        slashing_protector: &Mutex<SlashingProtector>,
    ) -> Result<UnboundedReceiver<(usize, XmssSignature)>> {
        // Both are recorded before signing, which takes much longer and does not need the lock.
        let (requests, leaves) = {
            let mut protector = slashing_protector.lock().await;

            tokio::task::block_in_place(|| {
                let requests = self
                    .permit_triples(triples, current_epoch, &mut protector)?
                    .into_iter()
                    .map(|(index, triple)| {
                        let public_key = triple.public_key;

                        let SignMethod::Pq(pq_key) = self.sign_method(public_key)? else {
                            return Err(Error::NoPqKey { public_key }.into());
                        };

                        let metrics = METRICS
                            .get()
                            .filter(|_| matches!(triple.message, SigningMessage::Attestation(_)));

                        Ok((
                            index,
                            public_key,
                            pq_key.clone_arc(),
                            triple.signing_root,
                            metrics,
                        ))
                    })
                    .collect::<Result<Vec<_>>>()?;

                let leaves = protector
                    .reserve_xmss_leaves(requests.iter().map(|(_, public_key, ..)| *public_key))?;

                Ok::<_, AnyhowError>((requests, leaves))
            })?
        };

        let (signed_tx, signed_rx) = mpsc::unbounded();

        tokio::task::spawn_blocking(move || {
            requests.into_par_iter().zip(leaves).for_each(
                |((index, public_key, pq_key, signing_root, metrics), leaf)| {
                    let signature = leaf.map_err(AnyhowError::new).and_then(|leaf| {
                        let started_at = Instant::now();

                        let signature = pq_key
                            .xmss()
                            .sign(&izar::signing_root_message(signing_root), leaf)?;

                        if let Some(metrics) = metrics {
                            metrics.pq_attestation_signatures.inc();
                            metrics
                                .pq_attestation_signing_time
                                .observe(started_at.elapsed().as_secs_f64());
                        }

                        Ok(signature)
                    });

                    match signature {
                        Ok(signature) => {
                            signed_tx.unbounded_send((index, signature)).ok();
                        }
                        Err(error) => {
                            warn_with_peers!("failed to sign with {public_key:?}: {error}");
                        }
                    }
                },
            );
        });

        Ok(signed_rx)
    }

    pub async fn sign_pq_triple<P: Preset>(
        &self,
        triple: &SigningTriple<'_, P>,
        current_epoch: Epoch,
        slashing_protector: &Mutex<SlashingProtector>,
    ) -> Result<Option<XmssSignature>> {
        let mut signatures = self
            .sign_pq_triples(slice::from_ref(triple), current_epoch, slashing_protector)
            .await?;

        Ok(signatures.next().await.map(|(_, signature)| signature))
    }

    /// The messages that may be signed, with their positions in `triples`. Records the attestations
    /// and block proposals among them.
    fn permit_triples<'block, P: Preset, T: Borrow<SigningTriple<'block, P>>>(
        &self,
        triples: impl IntoIterator<Item = T>,
        current_epoch: Epoch,
        protector: &mut SlashingProtector,
    ) -> Result<Vec<(usize, T)>> {
        let mut permitted = vec![];
        let mut attestations = vec![];
        let mut attestation_triples = vec![];

        let doppelganger_protection = self
            .doppelganger_protection
            .as_deref()
            .map(DoppelgangerProtection::load);

        for (index, triple) in triples.into_iter().enumerate() {
            let SigningTriple {
                ref message,
                signing_root,
                public_key,
            } = *triple.borrow();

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
                    attestations.push((
                        Attestation {
                            source_epoch: attestation_data.source.epoch,
                            target_epoch: attestation_data.target.epoch,
                            signing_root: Some(signing_root),
                        },
                        public_key,
                    ));

                    attestation_triples.push((index, triple));
                }
                SigningMessage::BeaconBlock(signing_block) => {
                    let slot = signing_block.slot();

                    let control_flow = protector.validate_and_store_own_block_proposal(
                        BlockProposal {
                            slot,
                            signing_root: Some(signing_root),
                        },
                        public_key,
                        misc::compute_epoch_at_slot::<P>(slot),
                    )?;

                    if control_flow.is_continue() {
                        permitted.push((index, triple));
                    }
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
                | SigningMessage::PayloadAttestationMessage(_) => permitted.push((index, triple)),
            }
        }

        let outcomes =
            protector.validate_and_store_own_attestations(current_epoch, attestations)?;

        permitted.extend(
            attestation_triples
                .into_iter()
                .zip(outcomes)
                .filter_map(|(triple, outcome)| outcome.map(|_| triple)),
        );

        Ok(permitted)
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
                SignMethod::Pq(_) => return Err(Error::NoBlsKey { public_key }.into()),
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
