//! Post-quantum keystores from [ERC-8519](https://github.com/ethereum/ERCs/blob/master/ERCS/erc-8519.md).

use core::fmt::{Display, Formatter, Result as FmtResult};

use anyhow::Result;
use serde::{Deserialize, Deserializer, de::Error as _};
use thiserror::Error;
use zeroize::Zeroizing;

use crate::crypto::Crypto;

mod crypto;

pub const VERSION: u64 = 5;

// The size of a leanXMSS public key since leanVM 0.24 (<https://github.com/ethereum/ERCs/pull/2381>).
const PUBLIC_KEY_SIZE: usize = 40;

const PQ_PURPOSE: u32 = 5326;
const COIN_TYPE: u32 = 3600;
const HARDENED_OFFSET: u32 = 1 << 31;

#[expect(dead_code)]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PqKeystore {
    crypto: Crypto,
    description: Option<String>,
    scheme: Scheme,
    #[serde(with = "hex::serde")]
    pubkey: [u8; PUBLIC_KEY_SIZE],
    path: KeystorePath,
    uuid: String,
    version: Version,
}

impl PqKeystore {
    /// The leanXMSS public key. Unverified until it is checked against the key of the decrypted
    /// seed.
    #[must_use]
    pub const fn pubkey(&self) -> [u8; PUBLIC_KEY_SIZE] {
        self.pubkey
    }

    /// The ERC-8517 path of the account seed, if the keystore records one.
    #[must_use]
    pub const fn path(&self) -> Option<Erc8517Path> {
        self.path.0
    }

    /// The ERC-8517 account seed, decrypted with a password normalized as EIP-2335 specifies.
    pub fn decrypt(&self, normalized_password: &str) -> Result<Zeroizing<[u8; 32]>> {
        self.crypto.decrypt(normalized_password, &self.pubkey)
    }
}

/// An ERC-8517 path, `m/5326/3600/<chain_id>/<role>/<account>`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Erc8517Path {
    pub chain_id: u32,
    pub role: u32,
    pub account: u32,
}

impl Display for Erc8517Path {
    fn fmt(&self, formatter: &mut Formatter) -> FmtResult {
        let Self {
            chain_id,
            role,
            account,
        } = self;

        write!(
            formatter,
            "m/{PQ_PURPOSE}/{COIN_TYPE}/{chain_id}/{role}/{account}",
        )
    }
}

impl Erc8517Path {
    pub const VALIDATOR_ROLE: u32 = 0;

    fn parse(string: &str) -> Option<Self> {
        let levels = string
            .strip_prefix("m/")?
            .split('/')
            .map(|level| level.parse().ok().filter(|index| *index < HARDENED_OFFSET))
            .collect::<Option<Vec<_>>>()?;

        let [PQ_PURPOSE, COIN_TYPE, chain_id, role, account] = *levels.as_slice() else {
            return None;
        };

        Some(Self {
            chain_id,
            role,
            account,
        })
    }
}

/// The empty string when the path is unknown.
struct KeystorePath(Option<Erc8517Path>);

impl<'de> Deserialize<'de> for KeystorePath {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let string = String::deserialize(deserializer)?;

        if string.is_empty() {
            return Ok(Self(None));
        }

        Erc8517Path::parse(&string)
            .map(|path| Self(Some(path)))
            .ok_or_else(|| {
                D::Error::custom(format!(
                    "expected path m/{PQ_PURPOSE}/{COIN_TYPE}/<chain_id>/<role>/<account>, \
                     found {string:?}",
                ))
            })
    }
}

#[derive(Deserialize)]
enum Scheme {
    #[serde(rename = "leanxmss")]
    LeanXmss,
}

struct Version;

impl<'de> Deserialize<'de> for Version {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let actual_version = u64::deserialize(deserializer)?;

        if actual_version != VERSION {
            return Err(D::Error::custom(format!(
                "expected version {VERSION}, found version {actual_version}",
            )));
        }

        Ok(Self)
    }
}

#[derive(Debug, Error)]
enum Error {
    #[error("checksum does not match")]
    ChecksumMismatch,
    #[error("KDF message is not empty")]
    KdfMessageNotEmpty,
    #[error("scrypt cost is zero")]
    ScryptCostZero,
}

#[cfg(test)]
mod tests {
    use eip_2335::normalize_password;
    use hex_literal::hex;
    use serde_json::{Value, json};
    use test_case::test_case;

    use super::*;

    const SECRET: [u8; 32] =
        hex!("78897286a417216b2c8fed7023496767bff03e25ce194c3c8123ab1a93feaed1");

    const PUBKEY: [u8; PUBLIC_KEY_SIZE] =
        hex!("783b39ff49d3bd750b317fb11a4c1b5d14cf2666a981d7cfc5f9ca875237a6beb0db78ecc00eb892");

    const PASSWORD: &str = "𝔱𝔢𝔰𝔱𝔭𝔞𝔰𝔰𝔴𝔬𝔯𝔡🔑";

    const SCRYPT_CHECKSUM: &str =
        "ec103821a5fbdda943b3ecfb58d6f754f25cbd3abf673a34a1bb07715cd67fa8";
    const PBKDF2_CHECKSUM: &str =
        "cc664cb8e099dd9fecb84a51c81eeda314f9a1a73da5fa4dd5224f901c5fc334";

    // The checksum of the PBKDF2 keystore before ERC-8519 added the public key to it.
    const OLD_PBKDF2_CHECKSUM: &str =
        "a205b2c54f55e442302f1b9757abdb17e218c19ec0c507c15bcaea08022c0168";

    fn keystore(kdf: &Value, checksum: &str, cipher_message: &str) -> Value {
        json!({
            "crypto": {
                "kdf": kdf,
                "checksum": {
                    "function": "sha256",
                    "params": {},
                    "message": checksum,
                },
                "cipher": {
                    "function": "aes-256-ctr",
                    "params": {
                        "iv": "264daa3f303d7259501c93d997d84fe6",
                    },
                    "message": cipher_message,
                },
            },
            "description": "This is a test keystore.",
            "scheme": "leanxmss",
            "pubkey": hex::encode(PUBKEY),
            "path": "m/5326/3600/1/0/0",
            "uuid": "8c5b9f4a-2f0e-4b6d-9a3c-1e7d5f2b8a60",
            "version": 5,
        })
    }

    fn scrypt_vector() -> Value {
        keystore(
            &json!({
                "function": "scrypt",
                "params": {
                    "dklen": 64,
                    "n": 1 << 18,
                    "p": 1,
                    "r": 8,
                    "salt": "d4e56740f876aef8c010b86a40d5f56745a118d0906a34e69aec8c0db1cb8fa3",
                },
                "message": "",
            }),
            SCRYPT_CHECKSUM,
            "418939abcc4966a0a8e8a9963704429ba647c66579fe594b08964fa5dbce5fb2",
        )
    }

    fn pbkdf2_vector(checksum: &str) -> Value {
        keystore(
            &json!({
                "function": "pbkdf2",
                "params": {
                    "dklen": 64,
                    "c": 1 << 18,
                    "prf": "hmac-sha256",
                    "salt": "d4e56740f876aef8c010b86a40d5f56745a118d0906a34e69aec8c0db1cb8fa3",
                },
                "message": "",
            }),
            checksum,
            "8e4864769eed6c16d233a8f0a3ae8b273d0369f9acc79a562d171ab1b132e1b8",
        )
    }

    #[test_case(scrypt_vector(); "scrypt")]
    #[test_case(pbkdf2_vector(PBKDF2_CHECKSUM); "PBKDF2")]
    #[test_case(pbkdf2_vector(OLD_PBKDF2_CHECKSUM); "PBKDF2 with the old checksum")]
    fn decrypts_erc_8519_vector(vector: Value) -> Result<()> {
        let keystore = serde_json::from_value::<PqKeystore>(vector)?;

        assert_eq!(keystore.pubkey(), PUBKEY);
        assert_eq!(
            keystore.path(),
            Some(Erc8517Path {
                chain_id: 1,
                role: 0,
                account: 0,
            }),
        );
        assert_eq!(*keystore.decrypt(&normalize_password(PASSWORD)?)?, SECRET);

        Ok(())
    }

    #[test]
    fn refuses_wrong_password_and_public_key() -> Result<()> {
        let mut vector = pbkdf2_vector(PBKDF2_CHECKSUM);

        serde_json::from_value::<PqKeystore>(vector.clone())?
            .decrypt("wrong")
            .expect_err("checksum should not match");

        vector["pubkey"] = json!("00".repeat(PUBLIC_KEY_SIZE));

        serde_json::from_value::<PqKeystore>(vector)?
            .decrypt(&normalize_password(PASSWORD)?)
            .expect_err("checksum should cover the public key");

        Ok(())
    }

    #[test]
    fn accepts_unknown_path() -> Result<()> {
        let mut vector = pbkdf2_vector(PBKDF2_CHECKSUM);
        vector["path"] = json!("");

        assert_eq!(serde_json::from_value::<PqKeystore>(vector)?.path(), None);

        Ok(())
    }

    #[test_case("/path", json!("m/12381/3600/0/0/0"); "BLS path")]
    #[test_case("/path", json!("m/5326/3600/1/0"); "short path")]
    #[test_case("/path", json!("m/5326/3600/2147483648/0/0"); "hardened index")]
    #[test_case("/version", json!(4); "version 4")]
    #[test_case("/scheme", json!("bls"); "unknown scheme")]
    #[test_case("/pubkey", json!("9023"); "short public key")]
    #[test_case("/crypto/cipher/function", json!("aes-128-ctr"); "AES-128")]
    #[test_case("/crypto/kdf/params/dklen", json!(32); "32-byte derived key")]
    fn refuses_to_parse(pointer: &str, value: Value) {
        let mut vector = pbkdf2_vector(PBKDF2_CHECKSUM);
        *vector.pointer_mut(pointer).expect("the field exists") = value;

        serde_json::from_value::<PqKeystore>(vector)
            .map(drop)
            .expect_err("keystore should be refused");
    }
}
