//! Post-quantum seed derivation from [ERC-8517](https://github.com/ethereum/ERCs/blob/master/ERCS/erc-8517.md).

use anyhow::{Result, anyhow, ensure};
use hmac::{Hmac, Mac as _};
use sha2::{Sha256, Sha512};
use ssz::H256;
use types::phase0::primitives::ChainId;
use unicode_normalization::UnicodeNormalization as _;
use xmss::XmssPublicKey;
use zeroize::Zeroizing;

const MASTER_KEY_DOMAIN: &[u8] = b"Ethereum PQ seed";
const PQ_PURPOSE: u32 = 5326;
const COIN_TYPE: u32 = 3600;
const HARDENED_OFFSET: u32 = 1 << 31;
const ROLE_VALIDATOR: u32 = 0;
const XMSS_SEED_INFO: &[u8] = b"leanXMSS key";
const VRF_SEED_INFO: &[u8] = b"VRF key";

const BIP_39_ITERATIONS: u32 = 2048;

type Key = Zeroizing<[u8; 32]>;

/// The leanXMSS seed and the VRF seed of a validator, with the leanXMSS public key its keystore
/// declares, which the key generated from the seed must match.
pub struct PqSeeds {
    pub xmss: Key,
    pub vrf: H256,
    pub xmss_public_key: XmssPublicKey,
}

/// The BIP-39 seed of `mnemonic` with an empty passphrase.
#[must_use]
pub fn mnemonic_to_seed(mnemonic: &str) -> Zeroizing<[u8; 64]> {
    bip_39_seed(mnemonic, "")
}

fn bip_39_seed(mnemonic: &str, passphrase: &str) -> Zeroizing<[u8; 64]> {
    let mnemonic = Zeroizing::new(mnemonic.trim().nfkd().collect::<String>());
    let salt = format!("mnemonic{}", passphrase.nfkd().collect::<String>());
    let mut seed = Zeroizing::new([0; 64]);

    pbkdf2::pbkdf2::<Hmac<Sha512>>(
        mnemonic.as_bytes(),
        salt.as_bytes(),
        BIP_39_ITERATIONS,
        seed.as_mut_slice(),
    )
    .expect("HMAC accepts passwords of any length");

    seed
}

/// The seeds expanded from the account seed of a validator, as an ERC-8519 keystore holds it.
#[must_use]
pub fn validator_seeds(account_seed: &[u8; 32], xmss_public_key: XmssPublicKey) -> PqSeeds {
    PqSeeds {
        xmss: hkdf_expand(account_seed, XMSS_SEED_INFO),
        vrf: H256(*hkdf_expand(account_seed, VRF_SEED_INFO)),
        xmss_public_key,
    }
}

/// The account seed of the validator at `account` on the network of `chain_id`, derived from
/// the BIP-39 `seed`, for tools that write ERC-8519 keystores.
pub fn validator_account_seed(seed: &[u8], chain_id: ChainId, account: u64) -> Result<Key> {
    account_seed(seed, chain_id, ROLE_VALIDATOR, account)
}

fn account_seed(seed: &[u8], chain_id: ChainId, role: u32, account: u64) -> Result<Key> {
    ensure!(
        (16..=64).contains(&seed.len()),
        "seed has {} bytes, outside 16 to 64",
        seed.len(),
    );

    let chain_id = u32::try_from(chain_id)
        .ok()
        .filter(|chain_id| (1..HARDENED_OFFSET).contains(chain_id))
        .ok_or_else(|| anyhow!("chain ID {chain_id} is outside [1, 2^31)"))?;

    let account = u32::try_from(account)
        .ok()
        .filter(|account| *account < HARDENED_OFFSET)
        .ok_or_else(|| anyhow!("account {account} is outside [0, 2^31)"))?;

    let (mut key, mut chain_code) = split(&hmac_sha512(MASTER_KEY_DOMAIN, &[seed]));

    for index in [PQ_PURPOSE, COIN_TYPE, chain_id, role, account] {
        let hardened_index = (index | HARDENED_OFFSET).to_be_bytes();
        (key, chain_code) = split(&hmac_sha512(
            chain_code.as_slice(),
            &[&[0], key.as_slice(), &hardened_index],
        ));
    }

    Ok(key)
}

fn hmac_sha512(key: &[u8], data: &[&[u8]]) -> Zeroizing<[u8; 64]> {
    let mut mac = Hmac::<Sha512>::new_from_slice(key).expect("HMAC accepts keys of any length");

    for part in data {
        mac.update(part);
    }

    Zeroizing::new(mac.finalize().into_bytes().into())
}

fn split(bytes: &[u8; 64]) -> (Key, Key) {
    let (key, chain_code) = bytes.split_at(32);

    (
        Zeroizing::new(key.try_into().expect("half of 64 bytes is 32")),
        Zeroizing::new(chain_code.try_into().expect("half of 64 bytes is 32")),
    )
}

// HKDF-Expand with SHA-256 for 32 bytes: a single block.
fn hkdf_expand(prk: &[u8; 32], info: &[u8]) -> Key {
    let mut mac = Hmac::<Sha256>::new_from_slice(prk).expect("HMAC accepts keys of any length");
    mac.update(info);
    mac.update(&[1]);

    Zeroizing::new(mac.finalize().into_bytes().into())
}

#[cfg(test)]
mod tests {
    use hex_literal::hex;
    use xmss::XmssSecretKey;

    use super::*;

    const ROLE_BUILDER: u32 = 1;

    // Test cases 0 to 3 of the ERC use this mnemonic with the passphrase "TREZOR".
    fn trezor_seed() -> Zeroizing<[u8; 64]> {
        bip_39_seed(
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon \
             abandon about",
            "TREZOR",
        )
    }

    fn assert_validator_seeds(
        seed: &[u8],
        chain_id: ChainId,
        account: u64,
        expected_xmss_seed: [u8; 32],
        expected_vrf_seed: [u8; 32],
    ) -> Result<PqSeeds> {
        let account_seed = validator_account_seed(seed, chain_id, account)?;
        let seeds = validator_seeds(&account_seed, XmssPublicKey::default());

        assert_eq!(*seeds.xmss, expected_xmss_seed);
        assert_eq!(seeds.vrf, H256(expected_vrf_seed));

        Ok(seeds)
    }

    #[test]
    fn erc_test_case_0() -> Result<()> {
        let seed = trezor_seed();

        assert_eq!(
            *seed,
            hex!(
                "c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e53495531f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04"
            ),
        );

        let (master_key, master_chain_code) = split(&hmac_sha512(MASTER_KEY_DOMAIN, &[&*seed]));

        assert_eq!(
            *master_key,
            hex!("677bd6e9a2326115c3ab6bba3b781135e055220703b4049b3a68f3b44e3bc6ce"),
        );
        assert_eq!(
            *master_chain_code,
            hex!("608452b43eb5cffb4c40cad053235bd7daae1dcab03c53ccdfea69a7e92982ce"),
        );
        assert_eq!(
            *account_seed(&*seed, 1, ROLE_VALIDATOR, 0)?,
            hex!("78897286a417216b2c8fed7023496767bff03e25ce194c3c8123ab1a93feaed1"),
        );

        assert_validator_seeds(
            &*seed,
            1,
            0,
            hex!("aa81fb7ad2abaadad451a643181480e0c96b3edbfd71a09aea5fe5032072227e"),
            hex!("e5048c4e07939596458c5b78ce63143c8ba44d228254ab5d8e8325349d740b42"),
        )?;

        Ok(())
    }

    #[test]
    fn erc_test_case_1() -> Result<()> {
        assert_validator_seeds(
            &*trezor_seed(),
            1,
            1,
            hex!("635f163bd9e56ed4bfd6728a222848d9b165dc239f14addaa92f0831549555bb"),
            hex!("8d3511f06d95a8e1a6ec04693bb5ad23c6315981472872529f70ef95795f528b"),
        )?;

        Ok(())
    }

    #[test]
    fn erc_test_case_2_builder() -> Result<()> {
        let account_seed = account_seed(&*trezor_seed(), 1, ROLE_BUILDER, 0)?;

        assert_eq!(
            *account_seed,
            hex!("c7e588290de2bacb01c12a2fdab2e5cb7d92d3eaa0ca7dd4964cc5dadc0004c6"),
        );
        assert_eq!(
            *hkdf_expand(&account_seed, XMSS_SEED_INFO),
            hex!("00d635c0a0c0ff0790158dde24c629ccfdf0e91ee5d3d871fc902a470b68c203"),
        );

        Ok(())
    }

    #[test]
    fn erc_test_case_3() -> Result<()> {
        assert_validator_seeds(
            &*trezor_seed(),
            560_048,
            0,
            hex!("0e3230b57757ab5f11b934431ddf1e487ef36d66bbd334b00aec0e70f95345ea"),
            hex!("170aed89e7a5927d5d51f4879f26c35f20fc09fdc4d921bae4e9decd336b8e53"),
        )?;

        Ok(())
    }

    #[test]
    fn erc_test_case_4() -> Result<()> {
        assert_validator_seeds(
            &hex!("3141592653589793238462643383279502884197169399375105820974944592"),
            0x7FFF_FFFF,
            0x7FFF_FFFF,
            hex!("3379ba16de185155bdb07f291453a6bd7892c2ec2bd18ee4133d849a38b29ca6"),
            hex!("44c79c2244df1d8e6b4b30393e223681ed1e6f60c8d74640a63dcd7841b49ca6"),
        )?;

        Ok(())
    }

    // The check values of the pq-devnet-2 notes: the ethereum-package mnemonic on chain 3151908.
    // The XMSS public keys come from the genesis tool
    // (`ethpandaops/eth-beacon-genesis@d1a8253d`), so matching them checks the key generation too.
    #[test]
    fn devnet_check_values() -> Result<()> {
        let seed = mnemonic_to_seed(
            "giant issue aisle success illegal bike spike question tent bar rely arctic volcano \
             long crawl hungry vocal artwork sniff fantasy very lucky have athlete",
        );

        let cases = [
            (
                0,
                hex!("b4d657dc50d99079133fae51fcc31fad26ec6b0c015fa5935996a3cebe3f92ce"),
                hex!("8f08bcd86f555c7254b14cb2f9b35afaea02a09eb79e7c60b59d11ec9f5ca9fa"),
                hex!("7af1834ab2c0d654f5f7a262e1c7d1422a57718cb03a1a437072a22087d08da1"),
            ),
            (
                1,
                hex!("b6903608efa51df64db66792d6000d31fc2d5b95e1f7ed53a8dc203bc1838cb1"),
                hex!("7982f43ebd688c15a05996ac701abbf8968821a2753ec5d66f30b68971d2292d"),
                hex!("dbd6d5a5e0ac91de2d96f48d3b0a4811dc549e671386e6854f6d8ca73e912ba4"),
            ),
        ];

        for (account, xmss_seed, vrf_seed, xmss_public_key) in cases {
            let seeds = assert_validator_seeds(&*seed, 3_151_908, account, xmss_seed, vrf_seed)?;

            assert_eq!(
                H256::from(XmssSecretKey::from_seed(&seeds.xmss).public_key()),
                H256(xmss_public_key),
            );
        }

        Ok(())
    }

    #[test]
    fn refuses_out_of_range_inputs() {
        let seed = [0; 32];

        account_seed(&[0; 15], 1, ROLE_VALIDATOR, 0).expect_err("out of range");
        account_seed(&[0; 65], 1, ROLE_VALIDATOR, 0).expect_err("out of range");
        account_seed(&seed, 0, ROLE_VALIDATOR, 0).expect_err("out of range");
        account_seed(&seed, 1 << 31, ROLE_VALIDATOR, 0).expect_err("out of range");
        account_seed(&seed, 1, ROLE_VALIDATOR, 1 << 31).expect_err("out of range");
        account_seed(&seed, 1, ROLE_VALIDATOR, (1 << 31) - 1).expect("in range");
    }
}
