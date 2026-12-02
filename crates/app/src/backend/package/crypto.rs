//! Outer layer of a package file: passphrase encryption.
//!
//! ```text
//! "RFWTPKG\0"                 magic
//! u16 BE  1                   format version
//! u8      1                   KDF: Argon2id (v0x13)
//! u32 BE  m_cost (KiB), u32 BE t_cost, u32 BE p_cost
//! [16]    salt
//! [24]    nonce
//! ...     XChaCha20-Poly1305 ciphertext of the archive, with 16-byte tag
//! ```
//!
//! The whole header is the AEAD's associated data, so changing any parameter
//! makes decryption fail. A wrong passphrase and a damaged file look the same
//! on purpose.

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305, XNonce,
    aead::{Aead, Payload},
};

use super::PackageError;

const MAGIC: &[u8; 8] = b"RFWTPKG\0";
const VERSION: u16 = 1;
const KDF_ARGON2ID: u8 = 1;
pub const HEADER_LEN: usize = 8 + 2 + 1 + 12 + 16 + 24;

/// Shortest passphrase accepted when making a package.
pub const MIN_PASSPHRASE: usize = 12;

/// Argon2id cost. Stored in each file, so it can be raised later without
/// breaking older packages.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KdfParams {
    pub m_cost_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
}

impl KdfParams {
    /// For real packages: 64 MiB, 3 passes (about a second on a laptop).
    pub const RECOMMENDED: KdfParams = KdfParams {
        m_cost_kib: 64 * 1024,
        t_cost: 3,
        p_cost: 1,
    };

    /// Upper bounds accepted when opening, so a crafted header cannot make
    /// the reader allocate gigabytes or spin for minutes.
    fn within_limits(&self) -> bool {
        (8..=1024 * 1024).contains(&self.m_cost_kib)
            && (1..=16).contains(&self.t_cost)
            && (1..=8).contains(&self.p_cost)
    }
}

/// Values a package needs that are normally random; fixed only in tests.
pub struct Randomness {
    pub salt: [u8; 16],
    pub nonce: [u8; 24],
}

impl Randomness {
    pub fn fresh() -> Result<Self, PackageError> {
        let mut salt = [0u8; 16];
        let mut nonce = [0u8; 24];
        getrandom::fill(&mut salt).map_err(|_| PackageError::Internal)?;
        getrandom::fill(&mut nonce).map_err(|_| PackageError::Internal)?;
        Ok(Self { salt, nonce })
    }
}

fn derive_key(passphrase: &str, salt: &[u8], p: KdfParams) -> Result<[u8; 32], PackageError> {
    let params = Params::new(p.m_cost_kib, p.t_cost, p.p_cost, Some(32))
        .map_err(|_| PackageError::format("invalid key derivation settings"))?;
    let mut key = [0u8; 32];
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(passphrase.as_bytes(), salt, &mut key)
        .map_err(|_| PackageError::Internal)?;
    Ok(key)
}

pub fn encrypt(
    plaintext: &[u8],
    passphrase: &str,
    params: KdfParams,
    random: &Randomness,
) -> Result<Vec<u8>, PackageError> {
    if passphrase.chars().count() < MIN_PASSPHRASE {
        return Err(PackageError::Invalid(format!(
            "Use a passphrase of at least {MIN_PASSPHRASE} characters."
        )));
    }
    let mut header = Vec::with_capacity(HEADER_LEN);
    header.extend_from_slice(MAGIC);
    header.extend_from_slice(&VERSION.to_be_bytes());
    header.push(KDF_ARGON2ID);
    header.extend_from_slice(&params.m_cost_kib.to_be_bytes());
    header.extend_from_slice(&params.t_cost.to_be_bytes());
    header.extend_from_slice(&params.p_cost.to_be_bytes());
    header.extend_from_slice(&random.salt);
    header.extend_from_slice(&random.nonce);
    debug_assert_eq!(header.len(), HEADER_LEN);

    let key = derive_key(passphrase, &random.salt, params)?;
    let cipher = XChaCha20Poly1305::new(&key.into());
    let nonce = XNonce::from(random.nonce);
    let ciphertext = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext,
                aad: &header,
            },
        )
        .map_err(|_| PackageError::Internal)?;
    let mut out = header;
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

pub fn decrypt(file: &[u8], passphrase: &str) -> Result<Vec<u8>, PackageError> {
    if file.len() < HEADER_LEN + 16 || &file[..8] != MAGIC {
        return Err(PackageError::format("not an RFWT package"));
    }
    let version = u16::from_be_bytes([file[8], file[9]]);
    if version != VERSION {
        return Err(PackageError::format(format!(
            "package format {version} is not supported by this version of RFWT"
        )));
    }
    if file[10] != KDF_ARGON2ID {
        return Err(PackageError::format("unknown key derivation"));
    }
    let u32_at = |i: usize| u32::from_be_bytes(file[i..i + 4].try_into().expect("4 bytes"));
    let params = KdfParams {
        m_cost_kib: u32_at(11),
        t_cost: u32_at(15),
        p_cost: u32_at(19),
    };
    if !params.within_limits() {
        return Err(PackageError::format("key derivation settings out of range"));
    }
    let salt = &file[23..39];
    let nonce: [u8; 24] = file[39..63].try_into().expect("24 bytes");
    let (header, ciphertext) = file.split_at(HEADER_LEN);

    let key = derive_key(passphrase, salt, params)?;
    XChaCha20Poly1305::new(&key.into())
        .decrypt(
            &XNonce::from(nonce),
            Payload {
                msg: ciphertext,
                aad: header,
            },
        )
        .map_err(|_| PackageError::WrongPassphraseOrDamaged)
}

#[cfg(test)]
mod tests {
    use super::*;

    pub const FAST: KdfParams = KdfParams {
        m_cost_kib: 8,
        t_cost: 1,
        p_cost: 1,
    };

    #[test]
    fn round_trip_and_failures() {
        let random = Randomness::fresh().unwrap();
        let file = encrypt(b"secret evidence", "long passphrase!", FAST, &random).unwrap();
        assert_eq!(file.len(), HEADER_LEN + 15 + 16);
        assert_eq!(
            decrypt(&file, "long passphrase!").unwrap(),
            b"secret evidence"
        );
        assert!(
            !file.windows(15).any(|w| w == b"secret evidence"),
            "plaintext must not appear"
        );
        assert_eq!(
            decrypt(&file, "wrong passphrase"),
            Err(PackageError::WrongPassphraseOrDamaged)
        );
        // Any flipped bit, header or body, fails authentication.
        for i in [8 + 2 + 1 + 3, 30, HEADER_LEN, file.len() - 1] {
            let mut bad = file.clone();
            bad[i] ^= 1;
            assert!(decrypt(&bad, "long passphrase!").is_err(), "byte {i}");
        }
        assert!(encrypt(b"x", "short", FAST, &random).is_err());
        assert!(decrypt(b"nope", "long passphrase!").is_err());
    }

    #[test]
    fn hostile_kdf_settings_are_refused_before_hashing() {
        let random = Randomness::fresh().unwrap();
        let mut file = encrypt(b"x", "long passphrase!", FAST, &random).unwrap();
        file[11..15].copy_from_slice(&u32::MAX.to_be_bytes());
        assert_eq!(
            decrypt(&file, "long passphrase!"),
            Err(PackageError::format("key derivation settings out of range"))
        );
    }
}
