//! The `crypto` module of an ERC-8519 keystore: EIP-2335's, with a 64-byte derived key and
//! AES-256-CTR.

use core::fmt::Display;

use aes::Aes256;
use anyhow::{Result, ensure};
use ctr::{
    Ctr128BE,
    cipher::{KeyIvInit as _, StreamCipher as _},
};
use hex::{FromHex, ToHex};
use hmac::Hmac;
use rand::Rng as _;
use scrypt::Params;
use serde::{Deserialize, Deserializer, Serialize, de::Error as _};
use sha2::{Digest as _, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{Error, crypto::checksum::Checksum};

const DERIVED_KEY_LENGTH: usize = 64;

type DerivedKey = Zeroizing<[u8; DERIVED_KEY_LENGTH]>;
type ScryptCost = u64;

#[derive(Deserialize, Serialize)]
#[serde(
    bound(
        serialize = "for <'t> &'t T: ToHex",
        deserialize = "T: FromHex<Error: Display>",
    ),
    deny_unknown_fields
)]
pub struct Crypto<T> {
    kdf: Module<Kdf, KdfMessage>,
    checksum: Module<Checksum, ChecksumMessage>,
    cipher: Module<Cipher, T>,
}

impl<T: AsRef<[u8]> + AsMut<[u8]>> Crypto<T> {
    pub fn encrypt(message: T, password: &str) -> Result<Self> {
        // `ThreadRng` is cryptographically secure.
        let mut rng = rand::thread_rng();

        let mut crypto = Self {
            kdf: Module {
                function: Kdf::Scrypt {
                    dklen: DerivedKeyLength,
                    n: 1 << 18,
                    p: 1,
                    r: 8,
                    salt: Salt { bytes: rng.r#gen() },
                },
                message: KdfMessage,
            },
            checksum: Module {
                function: Checksum::Sha256 {},
                message: ChecksumMessage::default(),
            },
            cipher: Module {
                function: Cipher::Aes256Ctr { iv: rng.r#gen() },
                message,
            },
        };

        let encryption_key = crypto.kdf.function.derive_key(password)?;
        let (first_half, second_half) = encryption_key.split_at(DERIVED_KEY_LENGTH / 2);

        crypto
            .cipher
            .function
            .apply_keystream(first_half, crypto.cipher.message.as_mut());

        crypto.checksum.message = checksum(second_half, crypto.cipher.message.as_ref());

        Ok(crypto)
    }

    pub fn decrypt(mut self, password: &str) -> Result<T> {
        let decryption_key = self.kdf.function.derive_key(password)?;
        let (first_half, second_half) = decryption_key.split_at(DERIVED_KEY_LENGTH / 2);

        ensure!(
            checksum(second_half, self.cipher.message.as_ref()) == self.checksum.message,
            Error::ChecksumMismatch,
        );

        self.cipher
            .function
            .apply_keystream(first_half, self.cipher.message.as_mut());

        Ok(self.cipher.message)
    }
}

fn checksum(key: &[u8], cipher_message: &[u8]) -> ChecksumMessage {
    let mut checksum = ChecksumMessage::default();

    Sha256::new()
        .chain_update(key)
        .chain_update(cipher_message)
        .finalize_into((&mut checksum.bytes).into());

    checksum
}

#[derive(Deserialize, Serialize)]
#[serde(
    bound(
        serialize = "F: Serialize, for <'m> &'m M: ToHex",
        deserialize = "F: Deserialize<'de>, M: FromHex<Error: Display>",
    ),
    deny_unknown_fields
)]
struct Module<F, M> {
    #[serde(flatten)]
    function: F,
    #[serde(with = "hex::serde")]
    message: M,
}

/// Key derivation function.
#[derive(Zeroize, ZeroizeOnDrop, Deserialize, Serialize)]
#[serde(
    deny_unknown_fields,
    rename_all = "lowercase",
    tag = "function",
    content = "params"
)]
enum Kdf {
    Pbkdf2 {
        c: u32,
        dklen: DerivedKeyLength,
        prf: PseudoRandomFunction,
        salt: Salt,
    },
    Scrypt {
        dklen: DerivedKeyLength,
        n: ScryptCost,
        p: u32,
        r: u32,
        salt: Salt,
    },
}

impl Kdf {
    fn derive_key(&self, password: &str) -> Result<DerivedKey> {
        let mut key = Zeroizing::new([0; DERIVED_KEY_LENGTH]);

        match self {
            Self::Pbkdf2 {
                c,
                prf: PseudoRandomFunction::HmacSha256,
                salt,
                ..
            } => pbkdf2::pbkdf2::<Hmac<Sha256>>(
                password.as_bytes(),
                &salt.bytes,
                *c,
                key.as_mut_slice(),
            )?,
            Self::Scrypt { n, p, r, salt, .. } => {
                let log_n = n
                    .checked_ilog2()
                    .ok_or(Error::ScryptCostZero)?
                    .try_into()
                    .expect("binary logarithm of u64 should fit in u8");

                let params = Params::new(log_n, *r, *p, DERIVED_KEY_LENGTH)?;

                scrypt::scrypt(
                    password.as_bytes(),
                    &salt.bytes,
                    &params,
                    key.as_mut_slice(),
                )?;
            }
        }

        Ok(key)
    }
}

// `Checksum` is in a separate module because `#[expect]` on the enum itself
// does not cover the code generated by `#[derive(Deserialize)]`.
mod checksum {
    #![expect(
        clippy::empty_enums,
        reason = "`#[derive(Deserialize)]` generates an empty enum for the fields of `Checksum::Sha256`."
    )]

    use serde::{Deserialize, Serialize};
    use zeroize::{Zeroize, ZeroizeOnDrop};

    #[derive(Zeroize, ZeroizeOnDrop, Deserialize, Serialize)]
    #[serde(
        deny_unknown_fields,
        rename_all = "lowercase",
        tag = "function",
        content = "params"
    )]
    pub enum Checksum {
        #[expect(
            clippy::empty_enum_variants_with_brackets,
            reason = "The empty braces affect the generated Serde impls."
        )]
        Sha256 {},
    }
}

#[derive(Zeroize, ZeroizeOnDrop, Deserialize, Serialize)]
#[serde(deny_unknown_fields, tag = "function", content = "params")]
enum Cipher {
    #[serde(rename = "aes-256-ctr")]
    Aes256Ctr {
        #[serde(with = "hex::serde")]
        iv: [u8; 16],
    },
}

impl Cipher {
    // Counts blocks with all 128 bits of the IV, as NIST SP 800-38A specifies.
    fn apply_keystream(&self, key: &[u8], message: &mut [u8]) {
        match self {
            Self::Aes256Ctr { iv } => Ctr128BE::<Aes256>::new_from_slices(key, iv)
                .expect("AES-256-CTR key and IV lengths are fixed")
                .apply_keystream(message),
        }
    }
}

#[derive(Zeroize, ZeroizeOnDrop)]
struct DerivedKeyLength;

impl Serialize for DerivedKeyLength {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        DERIVED_KEY_LENGTH.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for DerivedKeyLength {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let actual_dklen = usize::deserialize(deserializer)?;

        if actual_dklen != DERIVED_KEY_LENGTH {
            return Err(D::Error::custom(format!(
                "expected dklen to be {DERIVED_KEY_LENGTH}, found {actual_dklen}",
            )));
        }

        Ok(Self)
    }
}

#[derive(Zeroize, ZeroizeOnDrop, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
enum PseudoRandomFunction {
    HmacSha256,
}

#[derive(Zeroize, ZeroizeOnDrop, Deserialize, Serialize)]
#[serde(transparent)]
struct Salt {
    #[serde(with = "hex::serde")]
    bytes: [u8; 32],
}

/// An empty message.
#[derive(Zeroize, ZeroizeOnDrop)]
struct KdfMessage;

impl AsRef<[u8]> for KdfMessage {
    fn as_ref(&self) -> &[u8] {
        &[]
    }
}

impl FromHex for KdfMessage {
    type Error = Error;

    fn from_hex<T: AsRef<[u8]>>(bytes: T) -> Result<Self, Self::Error> {
        if !bytes.as_ref().is_empty() {
            return Err(Error::KdfMessageNotEmpty);
        }

        Ok(Self)
    }
}

#[derive(PartialEq, Eq, Default, Zeroize, ZeroizeOnDrop)]
struct ChecksumMessage {
    bytes: [u8; 32],
}

impl AsRef<[u8]> for ChecksumMessage {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

impl FromHex for ChecksumMessage {
    type Error = hex::FromHexError;

    fn from_hex<T: AsRef<[u8]>>(digits: T) -> Result<Self, Self::Error> {
        FromHex::from_hex(digits).map(|bytes| Self { bytes })
    }
}

#[cfg(test)]
mod tests {
    use aes::cipher::{BlockCipherEncrypt as _, KeyInit as _};
    use hex_literal::hex;

    use super::*;

    // The counter carries past the low 32 bits of the IV.
    #[test]
    fn ctr_counter_carries_past_32_bits() {
        let key = [7; 32];
        let iv = hex!("000102030405060708090a0bffffffff");
        let next_iv = hex!("000102030405060708090a0c00000000");

        let mut keystream = [0; 32];
        Cipher::Aes256Ctr { iv }.apply_keystream(&key, &mut keystream);

        let aes = Aes256::new(&key.into());
        let mut expected = [iv, next_iv];

        for block in &mut expected {
            aes.encrypt_block(block.into());
        }

        assert_eq!(keystream, *expected.as_flattened());
    }
}
