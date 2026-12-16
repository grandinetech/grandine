//! The keys of a PQ validator: its XMSS key and its VRF tree, both made from the
//! [ERC-8517](https://github.com/ethereum/ERCs/blob/master/ERCS/erc-8517.md) account seed that its
//! keystore holds.

use core::ops::RangeInclusive;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, ensure};
use fs_err as fs;
use hmac::{Hmac, Mac as _};
use lean_vrf::VrfKey;
use logging::{info_with_peers, warn_with_peers};
use sha2::Sha256;
use try_from_iterator::TryFromIterator as _;
use types::{phase0::primitives::Slot, pq::primitives::VrfProof};
use xmss::{Bytes40, MESSAGE_SIZE, XmssPublicKey, XmssSecretKey};
use zeroize::Zeroizing;

const XMSS_SEED_INFO: &[u8] = b"leanXMSS key";
const VRF_SEED_INFO: &[u8] = b"VRF key";

pub type KeyRange = RangeInclusive<u32>;

/// What the keys of a network cover. The same seed over other ranges makes other keys.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct PqKeyRanges {
    pub xmss_leaves: KeyRange,
    pub vrf_slots: KeyRange,
}

pub struct PqKey {
    xmss: XmssSecretKey,
    vrf: VrfKey,
}

impl PqKey {
    /// Makes the keys of `account_seed`, or loads what `cache_directory` has of them.
    ///
    /// Fails if the XMSS public key is not `public_key`. Without a cache this takes seconds for
    /// keys over a few thousand epochs and days for full ones. Do not call on an async executor
    /// thread.
    pub fn load(
        account_seed: &[u8; 32],
        public_key: XmssPublicKey,
        ranges: &PqKeyRanges,
        cache_directory: Option<&Path>,
    ) -> Result<Self> {
        let xmss_seed = hkdf_expand(account_seed, XMSS_SEED_INFO);
        let vrf_seed = hkdf_expand(account_seed, VRF_SEED_INFO);

        let xmss = load_or_build(
            "XMSS key",
            public_key,
            cache_directory.map(|directory| directory.join(format!("{public_key}.xmss"))),
            |bytes| XmssSecretKey::from_cache_bytes(&xmss_seed, public_key, bytes),
            || {
                let xmss = XmssSecretKey::pruned(&xmss_seed, ranges.xmss_leaves.clone())?;

                ensure!(
                    xmss.public_key() == public_key,
                    "the keystore of XMSS key {public_key:?} holds the seed of {:?} over leaves \
                     {:?}; check --xmss-leaves",
                    xmss.public_key(),
                    ranges.xmss_leaves,
                );

                Ok(xmss)
            },
            XmssSecretKey::cache_to_bytes,
        )?;

        let vrf = load_or_build(
            "VRF tree",
            public_key,
            cache_directory.map(|directory| directory.join(format!("{public_key}.vrf"))),
            |bytes| read_vrf_cache(&vrf_seed, &ranges.vrf_slots, bytes),
            || {
                VrfKey::pruned(*vrf_seed, ranges.vrf_slots.clone())
                    .context("the range of VRF slots is empty")
            },
            |vrf| [vrf.root().as_slice(), &vrf.cache_to_bytes()].concat(),
        )?;

        Ok(Self { xmss, vrf })
    }

    #[must_use]
    pub const fn xmss(&self) -> &XmssSecretKey {
        &self.xmss
    }

    #[must_use]
    pub fn vrf_root(&self) -> Bytes40 {
        Bytes40::from_array(self.vrf.root())
    }

    /// The RANDAO reveal for `slot`, or `None` if the key does not cover it. Takes about a
    /// millisecond.
    #[must_use]
    pub fn vrf_proof(&self, slot: Slot) -> Option<VrfProof> {
        let proof = self.vrf.proof(slot.try_into().ok()?)?;

        VrfProof::try_from_iter(proof.map(Bytes40::from_array)).ok()
    }
}

fn load_or_build<T>(
    name: &str,
    public_key: XmssPublicKey,
    cache_path: Option<PathBuf>,
    from_cache: impl FnOnce(&[u8]) -> Option<T>,
    build: impl FnOnce() -> Result<T>,
    to_cache: impl FnOnce(&T) -> Vec<u8>,
) -> Result<T> {
    if let Some(path) = cache_path.as_deref().filter(|path| path.exists()) {
        if let Some(key) = from_cache(&fs::read(path)?) {
            return Ok(key);
        }

        warn_with_peers!(
            "ignoring {}: it is not the cache of this {name}",
            path.display(),
        );
    }

    info_with_peers!("building the {name} of validator {public_key:?}");

    let key = build()?;

    if let Some(path) = cache_path
        && let Err(error) = write_cache(&path, &to_cache(&key))
    {
        warn_with_peers!("unable to save the {name} of validator {public_key:?}: {error}");
    }

    Ok(key)
}

fn write_cache(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    if let Some(directory) = path.parent() {
        fs::create_dir_all(directory)?;
    }

    fs::write(path, bytes)
}

// The VRF root, then the cache as `VrfKey::cache_to_bytes` writes it.
fn read_vrf_cache(vrf_seed: &[u8; 32], slots: &KeyRange, bytes: &[u8]) -> Option<VrfKey> {
    let (root, cache) = bytes.split_first_chunk::<MESSAGE_SIZE>()?;

    // The cache starts with its first and last slot. Unlike an XMSS key, a VRF tree is not pinned
    // by the keystore, so nothing else would notice that the cached one covers other slots.
    cache
        .starts_with([slots.start().to_le_bytes(), slots.end().to_le_bytes()].as_flattened())
        .then(|| VrfKey::from_cache_bytes(*vrf_seed, root, cache))
        .flatten()
}

// HKDF-Expand with SHA-256 for 32 bytes: a single block.
fn hkdf_expand(prk: &[u8; 32], info: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut mac = Hmac::<Sha256>::new_from_slice(prk).expect("HMAC accepts keys of any length");
    mac.update(info);
    mac.update(&[1]);

    Zeroizing::new(mac.finalize().into_bytes().into())
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use bls::PublicKeyBytes;
    use futures::{StreamExt as _, lock::Mutex};
    use helper_functions::pq::{is_valid_vrf_proof, signing_root_message};
    use hex_literal::hex;
    use reqwest::Client;
    use slashing_protection::{DEFAULT_SLASHING_PROTECTION_HISTORY_LIMIT, SlashingProtector};
    use std_ext::ArcExt as _;
    use tempfile::tempdir;
    use types::{
        gloas::containers::PayloadAttestationData,
        phase0::{
            containers::{AttestationData, Checkpoint},
            primitives::H256,
        },
        pq::validator_list::padded_pubkey,
        preset::Minimal,
    };

    use crate::{Signer, SigningMessage, SigningTriple, Web3SignerConfig};

    use super::*;

    // Account 0 of test case 0 of ERC-8517. The public key is the one `eth2-val-tools` makes of it
    // over these leaves.
    const ACCOUNT_SEED: [u8; 32] =
        hex!("78897286a417216b2c8fed7023496767bff03e25ce194c3c8123ab1a93feaed1");
    const PUBLIC_KEY: XmssPublicKey = XmssPublicKey::from_array(hex!(
        "a7bf79c61f70c4fa58f1ada34499a949a72a7b582800e8e0ff40c6fe75454b44d343a50f126e1d06"
    ));

    const RANGES: PqKeyRanges = PqKeyRanges {
        xmss_leaves: 0..=15,
        vrf_slots: 0..=255,
    };

    #[test]
    fn seeds_match_erc_8517() {
        assert_eq!(
            *hkdf_expand(&ACCOUNT_SEED, XMSS_SEED_INFO),
            hex!("aa81fb7ad2abaadad451a643181480e0c96b3edbfd71a09aea5fe5032072227e"),
        );
        assert_eq!(
            *hkdf_expand(&ACCOUNT_SEED, VRF_SEED_INFO),
            hex!("e5048c4e07939596458c5b78ce63143c8ba44d228254ab5d8e8325349d740b42"),
        );
    }

    // The root `eth2-val-tools` pins for this seed over the slots of the devnet's keys.
    #[test]
    fn vrf_root_matches_eth2_val_tools() {
        let mut seed = [0; 32];
        seed[0] = 1;

        assert_eq!(
            VrfKey::pruned(seed, 0..=(1 << 20) - 1).map(|vrf| vrf.root()),
            Some(hex!(
                "e2ccab16ee0eb9f65934addf8b38b063e6935729f771b86265845951b984187a5f07f5aadeddcbe9"
            )),
        );
    }

    #[test]
    fn reveals_are_valid_for_their_slot_only() -> Result<()> {
        let pq_key = PqKey::load(&ACCOUNT_SEED, PUBLIC_KEY, &RANGES, None)?;

        for slot in [0, 100, 255] {
            let proof = pq_key.vrf_proof(slot).expect("the key covers the slot");

            assert!(is_valid_vrf_proof(pq_key.vrf_root(), slot, &proof));
            assert!(!is_valid_vrf_proof(pq_key.vrf_root(), slot + 1, &proof));
        }

        assert!(pq_key.vrf_proof(256).is_none());

        Ok(())
    }

    #[test]
    fn keys_load_from_their_cache() -> Result<()> {
        let directory = tempdir()?;
        let load = |ranges| PqKey::load(&ACCOUNT_SEED, PUBLIC_KEY, ranges, Some(directory.path()));

        let built = load(&RANGES)?;
        let cache_path = directory.path().join(format!("{PUBLIC_KEY}.xmss"));
        let cache = fs::read(&cache_path)?;

        // The leaves are only used for building, so these would fail without the cache.
        let other_leaves = PqKeyRanges {
            xmss_leaves: 0..=31,
            ..RANGES
        };

        assert_eq!(load(&other_leaves)?.vrf_root(), built.vrf_root());

        let other_slots = PqKeyRanges {
            vrf_slots: 0..=511,
            ..RANGES
        };

        assert_ne!(load(&other_slots)?.vrf_root(), built.vrf_root());

        fs::write(&cache_path, &cache[..cache.len() / 2])?;
        load(&RANGES)?;

        assert_eq!(fs::read(&cache_path)?, cache);

        Ok(())
    }

    #[test]
    fn keys_load_when_their_cache_cannot_be_saved() -> Result<()> {
        let directory = tempdir()?;
        let file_path = directory.path().join("file");

        fs::write(&file_path, [])?;
        PqKey::load(&ACCOUNT_SEED, PUBLIC_KEY, &RANGES, Some(&file_path))?;

        Ok(())
    }

    #[test]
    fn keys_over_other_leaves_are_refused() {
        let ranges = PqKeyRanges {
            xmss_leaves: 0..=31,
            ..RANGES
        };

        PqKey::load(&ACCOUNT_SEED, PUBLIC_KEY, &ranges, None)
            .map(drop)
            .expect_err("the public key depends on the leaves");
    }

    const fn triple(
        message: SigningMessage<'static, Minimal>,
        signing_root: H256,
        public_key: PublicKeyBytes,
    ) -> SigningTriple<'static, Minimal> {
        SigningTriple {
            message,
            signing_root,
            public_key,
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn messages_are_signed_at_leaves_of_their_own() -> Result<()> {
        const NO_COUNTER: PublicKeyBytes = PublicKeyBytes::repeat_byte(1);

        let pq_key = Arc::new(PqKey::load(&ACCOUNT_SEED, PUBLIC_KEY, &RANGES, None)?);
        let public_key = padded_pubkey(PUBLIC_KEY);
        let signer = Signer::new([], Client::new(), Web3SignerConfig::default(), None);
        signer.add_pq_keys(&[(public_key, pq_key.clone_arc()), (NO_COUNTER, pq_key)]);

        let mut protector =
            SlashingProtector::in_memory(DEFAULT_SLASHING_PROTECTION_HISTORY_LIMIT)?;
        protector.start_xmss_keys([(public_key, 1)])?;
        let protector = Mutex::new(protector);

        let attestation = |beacon_block_root| {
            SigningMessage::Attestation(AttestationData {
                beacon_block_root,
                target: Checkpoint {
                    epoch: 1,
                    ..Checkpoint::default()
                },
                ..AttestationData::default()
            })
        };
        let vote = || SigningMessage::PayloadAttestation(PayloadAttestationData::default());
        let root = H256::repeat_byte;

        let triples = [
            triple(vote(), root(0), public_key),
            triple(attestation(root(1)), root(1), public_key),
            // A double vote.
            triple(attestation(root(2)), root(2), public_key),
            triple(vote(), root(3), NO_COUNTER),
            triple(vote(), root(4), public_key),
        ];

        let mut signatures = signer
            .load()
            .sign_pq_triples(&triples, 1, &protector)
            .await?
            .collect::<Vec<_>>()
            .await;

        signatures.sort_unstable_by_key(|(index, _)| *index);

        for (index, signature) in &signatures {
            let message = signing_root_message(root((*index).try_into()?));
            assert!(xmss::verify(&PUBLIC_KEY, &message, signature));
        }

        let (indices, mut leaves): (Vec<_>, Vec<_>) = signatures
            .iter()
            .map(|(index, signature)| (*index, signature.leaf_index()))
            .unzip();

        leaves.sort_unstable();

        assert_eq!(indices, [0, 1, 4]);
        assert_eq!(leaves, [1, 2, 3]);
        assert_eq!(protector.lock().await.next_xmss_leaf(public_key)?, Some(4));

        Ok(())
    }
}
