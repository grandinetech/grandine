//! Post-quantum keystores from [ERC-8519](https://github.com/ethereum/ERCs/blob/master/ERCS/erc-8519.md).

use core::fmt::{Display, Formatter, Result as FmtResult};

use anyhow::Result;
use hex::FromHex;
use serde::{
    Deserialize, Deserializer, Serialize, Serializer,
    de::{Error as DeserializeError, Visitor},
};
use thiserror::Error;
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::crypto::Crypto;

mod crypto;

const PQ_PURPOSE: u32 = 5326;
const COIN_TYPE: u32 = 3600;
const HARDENED_OFFSET: u32 = 1 << 31;
const VERSION: u8 = 5;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PqKeystore {
    crypto: Crypto<PqAccountSeed>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    description: Option<String>,
    scheme: Scheme,
    #[serde(with = "hex::serde")]
    pubkey: [u8; 32],
    path: KeystorePath,
    uuid: Uuid,
    version: Version,
}

impl PqKeystore {
    /// Encrypts `account_seed` under a scrypt key, with `pubkey`, the leanXMSS public key generated
    /// from it, in clear.
    pub fn encrypt(
        account_seed: PqAccountSeed,
        normalized_password: &str,
        pubkey: [u8; 32],
        path: Option<Erc8517Path>,
        description: Option<String>,
    ) -> Result<Self> {
        Ok(Self {
            crypto: Crypto::encrypt(account_seed, normalized_password)?,
            description,
            scheme: Scheme::LeanXmss,
            pubkey,
            path: KeystorePath(path),
            uuid: Uuid::new_v4(),
            version: Version,
        })
    }

    #[must_use]
    pub const fn uuid(&self) -> Uuid {
        self.uuid
    }

    /// The leanXMSS public key, read without decrypting. Unverified until the key generated from
    /// the decrypted seed is checked against it.
    #[must_use]
    pub const fn pubkey(&self) -> [u8; 32] {
        self.pubkey
    }

    /// The ERC-8517 path of the account seed, if the keystore records one.
    #[must_use]
    pub const fn path(&self) -> Option<Erc8517Path> {
        self.path.0
    }

    /// Decrypts the account seed with a password normalized as EIP-2335 specifies.
    pub fn decrypt(self, normalized_password: &str) -> Result<PqAccountSeed> {
        self.crypto.decrypt(normalized_password)
    }
}

/// The ERC-8517 account seed of a validator or builder.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct PqAccountSeed([u8; 32]);

impl PqAccountSeed {
    #[must_use]
    pub const fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl AsRef<[u8]> for PqAccountSeed {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl AsMut<[u8]> for PqAccountSeed {
    fn as_mut(&mut self) -> &mut [u8] {
        &mut self.0
    }
}

impl FromHex for PqAccountSeed {
    type Error = hex::FromHexError;

    fn from_hex<T: AsRef<[u8]>>(digits: T) -> Result<Self, Self::Error> {
        FromHex::from_hex(digits).map(Self)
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

    fn parse(string: &str) -> Result<Self, String> {
        let levels = string
            .strip_prefix("m/")
            .ok_or_else(|| format!("expected path to start with m/, found {string:?}"))?
            .split('/')
            .map(|level| {
                level
                    .parse::<u32>()
                    .ok()
                    .filter(|index| *index < HARDENED_OFFSET)
                    .ok_or_else(|| format!("path level {level:?} is not an index below 2^31"))
            })
            .collect::<Result<Vec<_>, _>>()?;

        let [PQ_PURPOSE, COIN_TYPE, chain_id, role, account] = levels.as_slice() else {
            return Err(format!(
                "expected path m/{PQ_PURPOSE}/{COIN_TYPE}/<chain_id>/<role>/<account>, \
                 found {string:?}",
            ));
        };

        Ok(Self {
            chain_id: *chain_id,
            role: *role,
            account: *account,
        })
    }
}

/// The empty string when the path is unknown.
struct KeystorePath(Option<Erc8517Path>);

impl Serialize for KeystorePath {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self.0 {
            Some(path) => serializer.collect_str(&path),
            None => serializer.serialize_str(""),
        }
    }
}

impl<'de> Deserialize<'de> for KeystorePath {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct PathVisitor;

        impl Visitor<'_> for PathVisitor {
            type Value = KeystorePath;

            fn expecting(&self, formatter: &mut Formatter) -> FmtResult {
                formatter.write_str("ERC-8517 path as a string")
            }

            fn visit_str<E: DeserializeError>(self, string: &str) -> Result<Self::Value, E> {
                if string.is_empty() {
                    return Ok(KeystorePath(None));
                }

                Erc8517Path::parse(string)
                    .map(Some)
                    .map(KeystorePath)
                    .map_err(E::custom)
            }
        }

        deserializer.deserialize_str(PathVisitor)
    }
}

#[derive(Deserialize, Serialize)]
enum Scheme {
    #[serde(rename = "leanxmss")]
    LeanXmss,
}

struct Version;

impl Serialize for Version {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        VERSION.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for Version {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let actual_version = u8::deserialize(deserializer)?;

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
    use hex_literal::hex;
    use serde_json::{Value, json};
    use test_case::test_case;

    use eip_2335::normalize_password;

    use super::*;

    const SECRET: [u8; 32] =
        hex!("78897286a417216b2c8fed7023496767bff03e25ce194c3c8123ab1a93feaed1");

    const PUBKEY: [u8; 32] =
        hex!("9023e9124c4c6a0af5f47af8c4d042dcb93c2341654d727c3d8ec48199d05b04");

    const PASSWORD: &str = "𝔱𝔢𝔰𝔱𝔭𝔞𝔰𝔰𝔴𝔬𝔯𝔡🔑";

    fn scrypt_vector() -> Value {
        json!({
            "crypto": {
                "kdf": {
                    "function": "scrypt",
                    "params": {
                        "dklen": 64,
                        "n": 1 << 18,
                        "p": 1,
                        "r": 8,
                        "salt": "d4e56740f876aef8c010b86a40d5f56745a118d0906a34e69aec8c0db1cb8fa3",
                    },
                    "message": "",
                },
                "checksum": {
                    "function": "sha256",
                    "params": {},
                    "message": "beacf7fc11c7cc9d51031d749e111ba5fcbd0d7afc7e4bac9d071b4deb3a1003",
                },
                "cipher": {
                    "function": "aes-256-ctr",
                    "params": {
                        "iv": "264daa3f303d7259501c93d997d84fe6",
                    },
                    "message": "418939abcc4966a0a8e8a9963704429ba647c66579fe594b08964fa5dbce5fb2",
                },
            },
            "description": "This is a test keystore that uses scrypt to secure the secret.",
            "scheme": "leanxmss",
            "pubkey": "9023e9124c4c6a0af5f47af8c4d042dcb93c2341654d727c3d8ec48199d05b04",
            "path": "m/5326/3600/1/0/0",
            "uuid": "8c5b9f4a-2f0e-4b6d-9a3c-1e7d5f2b8a60",
            "version": 5,
        })
    }

    fn pbkdf2_vector() -> Value {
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
                    "params": {
                        "iv": "264daa3f303d7259501c93d997d84fe6",
                    },
                    "message": "8e4864769eed6c16d233a8f0a3ae8b273d0369f9acc79a562d171ab1b132e1b8",
                },
            },
            "description": "This is a test keystore that uses PBKDF2 to secure the secret.",
            "scheme": "leanxmss",
            "pubkey": "9023e9124c4c6a0af5f47af8c4d042dcb93c2341654d727c3d8ec48199d05b04",
            "path": "m/5326/3600/1/0/0",
            "uuid": "3e1f7a92-6c4d-4b8e-b5a1-9d2c0f6e7b34",
            "version": 5,
        })
    }

    #[test_case(scrypt_vector(); "scrypt test vector from ERC-8519")]
    #[test_case(pbkdf2_vector(); "PBKDF2 test vector from ERC-8519")]
    fn decrypts_test_vector(vector: Value) -> Result<()> {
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

        let password = normalize_password(PASSWORD)?;

        assert_eq!(keystore.decrypt(&password)?.as_bytes(), &SECRET);

        Ok(())
    }

    #[test]
    fn refuses_wrong_password() -> Result<()> {
        let keystore = serde_json::from_value::<PqKeystore>(pbkdf2_vector())?;

        keystore
            .decrypt("wrong")
            .map(drop)
            .expect_err("checksum should not match");

        Ok(())
    }

    #[test]
    fn encrypts_and_decrypts() -> Result<()> {
        let path = Erc8517Path {
            chain_id: 3_151_908,
            role: 0,
            account: 7,
        };

        let keystore = PqKeystore::encrypt(
            PqAccountSeed::new(SECRET),
            "password",
            PUBKEY,
            Some(path),
            None,
        )?;

        let json = serde_json::to_value(&keystore)?;

        assert_eq!(json["version"], 5);
        assert_eq!(json["scheme"], "leanxmss");
        assert_eq!(json["path"], "m/5326/3600/3151908/0/7");
        assert_eq!(json["crypto"]["kdf"]["params"]["dklen"], 64);
        assert_eq!(json["crypto"]["cipher"]["function"], "aes-256-ctr");

        let keystore = serde_json::from_value::<PqKeystore>(json)?;

        assert_eq!(keystore.pubkey(), PUBKEY);
        assert_eq!(keystore.path(), Some(path));
        assert_eq!(keystore.decrypt("password")?.as_bytes(), &SECRET);

        Ok(())
    }

    #[test]
    fn accepts_unknown_path() -> Result<()> {
        let mut vector = pbkdf2_vector();
        vector["path"] = json!("");

        let keystore = serde_json::from_value::<PqKeystore>(vector)?;

        assert_eq!(keystore.path(), None);
        assert_eq!(serde_json::to_value(&keystore)?["path"], "");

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
        let mut vector = pbkdf2_vector();
        *vector.pointer_mut(pointer).expect("the field exists") = value;

        serde_json::from_value::<PqKeystore>(vector)
            .map(drop)
            .expect_err("keystore should be refused");
    }
}
