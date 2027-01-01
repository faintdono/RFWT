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
//!
//! A package for an RFWT whose key is already known needs no passphrase: it is
//! encrypted to that RFWT's key, and only its workspace can open it.
//!
//! ```text
//! "RFWTPKG\0"                 magic
//! u16 BE  2                   format version
//! u8      2                   key agreement: X25519
//! [32]    sender's one-time X25519 public key
//! [32]    recipient's X25519 public key
//! [24]    nonce
//! ...     XChaCha20-Poly1305 ciphertext of the archive, with 16-byte tag
//! ```
//!
//! The key is `SHA-256("rfwt-package-v2\0" || shared secret || one-time public
//! key || recipient public key)`. The recipient's X25519 key is its Ed25519
//! instance key converted to the same curve's other form, so the key that was
//! pinned for signatures is also the key packages are encrypted to. This gives
//! secrecy only; who made the package is proved by its signature inside.

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305, XNonce,
    aead::{Aead, Payload},
};

use ed25519_dalek::{SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};

use super::PackageError;

pub(super) const MAGIC: &[u8; 8] = b"RFWTPKG\0";
const VERSION: u16 = 1;
const KDF_ARGON2ID: u8 = 1;
pub const HEADER_LEN: usize = 8 + 2 + 1 + 12 + 16 + 24;

const VERSION_KEY: u16 = 2;
const KEX_X25519: u8 = 2;
pub const KEY_HEADER_LEN: usize = 8 + 2 + 1 + 32 + 32 + 24;
const KEY_DOMAIN: &[u8] = b"rfwt-package-v2\0";

/// How a package file is locked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// With a passphrase (or a handoff code).
    Passphrase,
    /// To the key of the RFWT it is for.
    Key,
}

/// Reads how a file is locked from its first bytes, without opening it.
pub fn mode(file: &[u8]) -> Result<Mode, PackageError> {
    if file.len() < 11 || &file[..8] != MAGIC {
        return Err(PackageError::format("not an RFWT package"));
    }
    match (u16::from_be_bytes([file[8], file[9]]), file[10]) {
        (VERSION, KDF_ARGON2ID) => Ok(Mode::Passphrase),
        (VERSION_KEY, KEX_X25519) => Ok(Mode::Key),
        // Written in pieces (see `stream`): the same two locks.
        (super::stream::VERSION, KDF_ARGON2ID) => Ok(Mode::Passphrase),
        (super::stream::VERSION, KEX_X25519) => Ok(Mode::Key),
        (version, _)
            if version != VERSION
                && version != VERSION_KEY
                && version != super::stream::VERSION =>
        {
            Err(PackageError::format(format!(
                "package format {version} is not supported by this version of RFWT"
            )))
        }
        _ => Err(PackageError::format("unknown key derivation")),
    }
}

/// Whether a file that starts with these bytes is written in pieces (file
/// version 3) and must not be read whole.
pub fn in_pieces(start: &[u8]) -> bool {
    start.len() >= 10
        && &start[..8] == MAGIC
        && u16::from_be_bytes([start[8], start[9]]) == super::stream::VERSION
}

fn shared_key(shared: &[u8; 32], one_time: &[u8; 32], recipient: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(KEY_DOMAIN);
    h.update(shared);
    h.update(one_time);
    h.update(recipient);
    h.finalize().into()
}

/// The X25519 form of an RFWT's Ed25519 public key.
pub(super) fn x25519_public(ed25519_public: &[u8; 32]) -> Result<[u8; 32], PackageError> {
    Ok(VerifyingKey::from_bytes(ed25519_public)
        .map_err(|_| PackageError::format("bad recipient key"))?
        .to_montgomery()
        .to_bytes())
}

/// Encrypts `plaintext` so that only the RFWT with this Ed25519 instance key
/// can read it.
pub fn seal_to(plaintext: &[u8], recipient_ed25519: &[u8; 32]) -> Result<Vec<u8>, PackageError> {
    let recipient = x25519_public(recipient_ed25519)?;
    let mut secret = [0u8; 32];
    let mut nonce = [0u8; 24];
    getrandom::fill(&mut secret).map_err(|_| PackageError::Internal)?;
    getrandom::fill(&mut nonce).map_err(|_| PackageError::Internal)?;
    let one_time = StaticSecret::from(secret);
    let one_time_public = PublicKey::from(&one_time).to_bytes();
    let shared = one_time.diffie_hellman(&PublicKey::from(recipient));
    // A key that forces the same shared secret for everyone is not a key.
    if !shared.was_contributory() {
        return Err(PackageError::format("bad recipient key"));
    }

    let mut header = Vec::with_capacity(KEY_HEADER_LEN);
    header.extend_from_slice(MAGIC);
    header.extend_from_slice(&VERSION_KEY.to_be_bytes());
    header.push(KEX_X25519);
    header.extend_from_slice(&one_time_public);
    header.extend_from_slice(&recipient);
    header.extend_from_slice(&nonce);
    debug_assert_eq!(header.len(), KEY_HEADER_LEN);

    let key = shared_key(shared.as_bytes(), &one_time_public, &recipient);
    let ciphertext = XChaCha20Poly1305::new(&key.into())
        .encrypt(
            &XNonce::from(nonce),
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

/// Opens a file made by [`seal_to`] for this RFWT's instance key.
pub fn open_sealed(file: &[u8], key: &SigningKey) -> Result<Vec<u8>, PackageError> {
    if mode(file)? != Mode::Key || file.len() < KEY_HEADER_LEN + 16 {
        return Err(PackageError::format("not a package encrypted to a key"));
    }
    let version = u16::from_be_bytes([file[8], file[9]]);
    if version != VERSION_KEY {
        return Err(PackageError::format(format!(
            "package format {version} is not supported by this version of RFWT"
        )));
    }
    let one_time: [u8; 32] = file[11..43].try_into().expect("32 bytes");
    let recipient: [u8; 32] = file[43..75].try_into().expect("32 bytes");
    let nonce: [u8; 24] = file[75..99].try_into().expect("24 bytes");
    let (header, ciphertext) = file.split_at(KEY_HEADER_LEN);

    let ours = x25519_public(&key.verifying_key().to_bytes())?;
    if recipient != ours {
        return Err(PackageError::Invalid(
            "This file was made for another RFWT, not this one.".into(),
        ));
    }
    let secret = StaticSecret::from(key.to_scalar_bytes());
    let shared = secret.diffie_hellman(&PublicKey::from(one_time));
    if !shared.was_contributory() {
        return Err(PackageError::WrongPassphraseOrDamaged);
    }
    let derived = shared_key(shared.as_bytes(), &one_time, &recipient);
    XChaCha20Poly1305::new(&derived.into())
        .decrypt(
            &XNonce::from(nonce),
            Payload {
                msg: ciphertext,
                aad: header,
            },
        )
        .map_err(|_| PackageError::WrongPassphraseOrDamaged)
}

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
    pub(super) fn within_limits(&self) -> bool {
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

pub(super) fn derive_key(
    passphrase: &str,
    salt: &[u8],
    p: KdfParams,
) -> Result<[u8; 32], PackageError> {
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
    if version == VERSION_KEY {
        return Err(PackageError::Invalid(
            "This file is encrypted to an RFWT's key and has no passphrase. Import it in the \
             RFWT it was made for."
                .into(),
        ));
    }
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

    fn instance_key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    #[test]
    fn a_file_for_a_key_opens_only_in_that_workspace() {
        let (pm, tester, other) = (instance_key(1), instance_key(2), instance_key(3));
        let file = seal_to(b"secret evidence", &pm.verifying_key().to_bytes()).unwrap();
        assert_eq!(file.len(), KEY_HEADER_LEN + 15 + 16);
        assert_eq!(mode(&file).unwrap(), Mode::Key);
        assert_eq!(open_sealed(&file, &pm).unwrap(), b"secret evidence");
        assert!(
            !file.windows(15).any(|w| w == b"secret evidence"),
            "plaintext must not appear"
        );
        // Another workspace is told the file is not for it, and learns nothing.
        for wrong in [&tester, &other] {
            assert!(matches!(
                open_sealed(&file, wrong),
                Err(PackageError::Invalid(_))
            ));
        }
        // Any flipped bit fails: one-time key, recipient, nonce, body, tag.
        for i in [11, 42, 43, 74, 75, 98, KEY_HEADER_LEN, file.len() - 1] {
            let mut bad = file.clone();
            bad[i] ^= 1;
            assert!(open_sealed(&bad, &pm).is_err(), "byte {i}");
        }
        // Two files for the same key and content share nothing.
        let again = seal_to(b"secret evidence", &pm.verifying_key().to_bytes()).unwrap();
        assert_ne!(file[11..43], again[11..43]);
        assert_ne!(file[KEY_HEADER_LEN..], again[KEY_HEADER_LEN..]);
        // A passphrase does not open it, and says why.
        assert!(matches!(
            decrypt(&file, "long passphrase!"),
            Err(PackageError::Invalid(_))
        ));
        // A passphrase file is not mistaken for one.
        let random = Randomness::fresh().unwrap();
        let old = encrypt(b"x", "long passphrase!", FAST, &random).unwrap();
        assert_eq!(mode(&old).unwrap(), Mode::Passphrase);
        assert!(open_sealed(&old, &pm).is_err());
        assert!(mode(b"nope").is_err());
    }

    #[test]
    fn keys_that_cancel_the_secret_are_refused() {
        // The neutral point as a "public key" makes every shared secret zero.
        let mut neutral = [0u8; 32];
        neutral[0] = 1;
        assert!(seal_to(b"x", &neutral).is_err());
        let pm = instance_key(1);
        let mut file = seal_to(b"x", &pm.verifying_key().to_bytes()).unwrap();
        file[11..43].copy_from_slice(&[0u8; 32]);
        assert!(open_sealed(&file, &pm).is_err());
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
