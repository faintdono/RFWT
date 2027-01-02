//! Optional sealing of RFWT's own secrets.
//!
//! RFWT keeps a few values that are usable as they are stored: the two-step
//! sign-in secrets, this RFWT's private key and the handoff secrets (see
//! [`COLUMNS`]). By default they are stored plain, as they always were. When
//! the operator supplies a secrets key at start, they are stored encrypted
//! with it instead. The key is never written to the database, so a copy of
//! the database alone (a backup, a stolen disk image without the key) does
//! not give them away.
//!
//! This is not encryption of the database: evidence, findings and everything
//! else stay as they are. An encrypted disk is what protects those.
//!
//! A sealed value is text:
//!
//! ```text
//! sealed:v1:<key id>:<hex of 24-byte nonce, ciphertext and 16-byte tag>
//! ```
//!
//! XChaCha20-Poly1305 with a random nonce per value. The associated data is
//! the table, column and row the value belongs to and the key id, so a sealed
//! value copied to another row or column does not open. A value without the
//! prefix is plain; that is how the two are told apart while a database is
//! being changed over.
//!
//! The `secrets_sealing` table has one row while secrets are sealed. It holds
//! the key id, the passphrase salt if the key comes from a passphrase, and a
//! check value sealed with the key, which tells a wrong key before anything
//! is served.
//!
//! Callers use [`seal`] where a secret is written and [`open`] where it is
//! read; both pass plain values through when sealing is off. The key itself
//! is held by this module only, for the life of the process.
//!
//! One column is different: the secrets of stored credentials
//! ([`CREDENTIAL_SECRET`]) are never stored plain. They are written with
//! [`seal_text_only`], which refuses when sealing is off, so the credential
//! store exists only where sealing is on. Turning sealing off does not write
//! them plain either (see [`unseal`]).

use std::{
    collections::HashMap,
    fmt,
    path::{Path, PathBuf},
    sync::{Arc, LazyLock, RwLock},
};

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305, XNonce,
    aead::{Aead, Payload},
};
use sqlx::{AssertSqlSafe, SqliteConnection, SqlitePool};
use zeroize::Zeroizing;

use super::{AppError, hex, package::KdfParams, server_log};

/// Setting: path of a file that holds the 32-byte key.
pub const KEY_FILE_SETTING: &str = "RFWT_SECRETS_KEY_FILE";
/// Setting: a passphrase the key is stretched from.
pub const PASSPHRASE_SETTING: &str = "RFWT_SECRETS_PASSPHRASE";

const PREFIX: &str = "sealed:v1:";
const AD_DOMAIN: &[u8] = b"rfwt-secret-v1\0";
const CHECK_TEXT: &[u8] = b"rfwt-secrets-check-v1";
const NONCE_LEN: usize = 24;
const TAG_LEN: usize = 16;
/// The shortest passphrase accepted when sealing is turned on or the key is
/// changed, the same as for package files.
pub const MIN_PASSPHRASE: usize = super::package::crypto::MIN_PASSPHRASE;

/// A column that holds a secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Column {
    table: &'static str,
    column: &'static str,
    /// The column that identifies the row.
    id: &'static str,
    /// A TEXT column; the others are BLOB.
    text: bool,
    /// Never stored plain: there is no such value where sealing is off.
    sealed_only: bool,
}

impl Column {
    /// The value of this column in the row `row`.
    pub const fn row(self, row: i64) -> Place {
        Place { column: self, row }
    }
}

/// A person's confirmed two-step sign-in secret.
pub const TOTP_SECRET: Column = Column {
    table: "users",
    column: "totp_secret",
    id: "id",
    text: false,
    sealed_only: false,
};
/// A two-step sign-in secret during enrollment.
pub const TOTP_PENDING: Column = Column {
    table: "users",
    column: "totp_pending",
    id: "id",
    text: false,
    sealed_only: false,
};
/// This RFWT's Ed25519 private key. Packages are also encrypted to it.
pub const INSTANCE_KEY: Column = Column {
    table: "instance",
    column: "private_key",
    id: "singleton",
    text: false,
    sealed_only: false,
};
/// The one-time secret of a handoff.
pub const HANDOFF_SECRET: Column = Column {
    table: "handoff_pairings",
    column: "secret",
    id: "id",
    text: true,
    sealed_only: false,
};
/// The secret value of a stored credential (`backend::credentials`). Never
/// stored plain.
pub const CREDENTIAL_SECRET: Column = Column {
    table: "credentials",
    column: "secret",
    id: "id",
    text: true,
    sealed_only: true,
};

/// Every stored secret. Turning sealing on or off and changing the key go
/// through this list, so a new secret column must be added here.
pub const COLUMNS: [Column; 5] = [
    TOTP_SECRET,
    TOTP_PENDING,
    INSTANCE_KEY,
    HANDOFF_SECRET,
    CREDENTIAL_SECRET,
];

const CHECK_VALUE: Column = Column {
    table: "secrets_sealing",
    column: "check_value",
    id: "singleton",
    text: true,
    sealed_only: false,
};

/// Where one secret is stored. Part of what a sealed value is bound to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Place {
    column: Column,
    row: i64,
}

impl fmt::Display for Place {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}.{} of row {}",
            self.column.table, self.column.column, self.row
        )
    }
}

/// Why sealing could not start, or a key could not be used. The messages
/// name settings and files, never a key or passphrase.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SealError {
    /// Both settings are set.
    BothSet,
    /// The key file cannot be read or does not hold a key.
    KeyFile(String),
    /// A new passphrase is too short.
    WeakPassphrase,
    /// The secrets are sealed and no key was supplied. `passphrase` says
    /// which kind of key sealed them.
    KeyMissing {
        passphrase: bool,
    },
    /// The supplied key does not open the check value.
    WrongKey {
        setting: &'static str,
    },
    /// The secrets were sealed with the other kind of key.
    WrongKind {
        sealed_with: &'static str,
    },
    /// Asked to change the key or unseal, and nothing is sealed.
    NotSealed,
    /// Asked to unseal while this many credentials are stored. They are
    /// never stored plain, so unsealing would have to delete them.
    CredentialsStored(u64),
    /// A sealed value does not open with the right key: it was altered, or
    /// moved from another row.
    Damaged(String),
    Internal,
}

impl fmt::Display for SealError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BothSet => write!(
                f,
                "{KEY_FILE_SETTING} and {PASSPHRASE_SETTING} are both set. Set only one of them."
            ),
            Self::KeyFile(m) => write!(f, "{KEY_FILE_SETTING}: {m}"),
            Self::WeakPassphrase => write!(
                f,
                "the secrets passphrase must have at least {MIN_PASSPHRASE} characters"
            ),
            Self::KeyMissing { passphrase } => write!(
                f,
                "the secrets in this database are sealed, and no key was given. Set {} to the \
                 {} they were sealed with. Nothing was changed.",
                if *passphrase {
                    PASSPHRASE_SETTING
                } else {
                    KEY_FILE_SETTING
                },
                if *passphrase {
                    "passphrase"
                } else {
                    "key file"
                },
            ),
            Self::WrongKey { setting } => write!(
                f,
                "the key from {setting} is not the one the secrets in this database were sealed \
                 with. Nothing was changed."
            ),
            Self::WrongKind { sealed_with } => write!(
                f,
                "the secrets in this database were sealed with {sealed_with}. Set that setting \
                 instead. Nothing was changed."
            ),
            Self::NotSealed => f.write_str("the secrets in this database are not sealed"),
            Self::CredentialsStored(n) => write!(
                f,
                "{n} stored credentials (the Credentials page of an engagement) are kept only \
                 sealed, so they cannot stay when sealing is turned off. Export what you still \
                 need from them first, then run unseal again with --delete-credentials to \
                 delete them. Nothing was changed."
            ),
            Self::Damaged(place) => write!(
                f,
                "the sealed value in {place} does not open with this key: it was altered or \
                 copied from another row. Nothing was changed."
            ),
            Self::Internal => f.write_str("sealing failed because of an internal error"),
        }
    }
}

impl std::error::Error for SealError {}

impl From<sqlx::Error> for SealError {
    fn from(e: sqlx::Error) -> Self {
        eprintln!("database error: {e}");
        Self::Internal
    }
}

/// The key the operator supplied.
pub enum KeySource {
    /// From a key file.
    Key(Zeroizing<[u8; 32]>),
    /// A passphrase, stretched with Argon2id and a salt kept in the database.
    /// `params` are used when a new salt is made; an existing one keeps the
    /// settings it was made with.
    Passphrase {
        passphrase: Zeroizing<String>,
        params: KdfParams,
    },
}

impl KeySource {
    /// Reads the two settings from the environment. `None` when neither is
    /// set; an empty value counts as not set.
    pub fn from_env() -> Result<Option<Self>, SealError> {
        let var = |name: &str| std::env::var(name).ok().filter(|v| !v.is_empty());
        Self::from_settings(
            var(KEY_FILE_SETTING).map(PathBuf::from),
            var(PASSPHRASE_SETTING),
        )
    }

    /// The key for the given values of the two settings.
    pub fn from_settings(
        key_file: Option<PathBuf>,
        passphrase: Option<String>,
    ) -> Result<Option<Self>, SealError> {
        match (key_file, passphrase) {
            (Some(_), Some(passphrase)) => {
                drop(Zeroizing::new(passphrase));
                Err(SealError::BothSet)
            }
            (Some(path), None) => Ok(Some(Self::from_key_file(&path)?)),
            (None, Some(passphrase)) => Ok(Some(Self::passphrase(passphrase))),
            (None, None) => Ok(None),
        }
    }

    /// A passphrase with the key derivation settings for real use.
    pub fn passphrase(passphrase: String) -> Self {
        Self::Passphrase {
            passphrase: Zeroizing::new(passphrase),
            params: KdfParams::RECOMMENDED,
        }
    }

    /// Reads a key file: 32 bytes written as 64 hex characters or as base64,
    /// with spaces and line ends around it ignored.
    pub fn from_key_file(path: &Path) -> Result<Self, SealError> {
        let text = Zeroizing::new(std::fs::read_to_string(path).map_err(|e| {
            SealError::KeyFile(format!("cannot read {}: {}", path.display(), e.kind()))
        })?);
        parse_key(text.trim()).map(Self::Key).ok_or_else(|| {
            SealError::KeyFile(format!(
                "{} does not hold a key. It must be 32 bytes written as 64 hex characters or \
                 as base64; make one with: rfwt-server secrets keygen <file>",
                path.display()
            ))
        })
    }

    /// The setting this kind of key comes from.
    pub fn setting(&self) -> &'static str {
        match self {
            Self::Key(_) => KEY_FILE_SETTING,
            Self::Passphrase { .. } => PASSPHRASE_SETTING,
        }
    }
}

/// A new random key as it is written to a key file: 64 hex characters.
pub fn new_key_text() -> Result<Zeroizing<String>, SealError> {
    let key = Zeroizing::new(random::<32>()?);
    Ok(Zeroizing::new(hex(key.as_slice())))
}

fn random<const N: usize>() -> Result<[u8; N], SealError> {
    let mut bytes = [0u8; N];
    getrandom::fill(&mut bytes).map_err(|e| {
        eprintln!("random source failed: {e}");
        SealError::Internal
    })?;
    Ok(bytes)
}

fn unhex(text: &str) -> Option<Zeroizing<Vec<u8>>> {
    let digit = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
    let bytes = text.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Zeroizing::new(Vec::with_capacity(bytes.len() / 2));
    for pair in bytes.chunks(2) {
        out.push(digit(pair[0])? << 4 | digit(pair[1])?);
    }
    Some(out)
}

/// Base64 in the standard or the URL-safe alphabet, padded or not.
fn unbase64(text: &str) -> Option<Zeroizing<Vec<u8>>> {
    let text = text.trim_end_matches('=');
    let mut out = Zeroizing::new(Vec::with_capacity(text.len() * 3 / 4));
    let (mut buffer, mut bits) = (0u32, 0u32);
    for c in text.bytes() {
        let value = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return None,
        };
        buffer = (buffer << 6) | u32::from(value);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buffer >> bits) as u8);
            buffer &= (1 << bits) - 1;
        }
    }
    // Left-over bits of a whole encoding are zero.
    (buffer == 0 && bits < 6).then_some(out)
}

fn parse_key(text: &str) -> Option<Zeroizing<[u8; 32]>> {
    let bytes = if text.len() == 64 {
        unhex(text)?
    } else {
        unbase64(text)?
    };
    let mut key = Zeroizing::new([0u8; 32]);
    (bytes.len() == 32).then(|| {
        key.copy_from_slice(&bytes);
        key
    })
}

/// A key ready for use. The cipher wipes its copy of the key when dropped.
#[derive(Clone)]
struct Sealer {
    key_id: String,
    cipher: Arc<XChaCha20Poly1305>,
}

/// The keys this process was given, by key id. A server has one. Sealed
/// values name their key, so a value is opened without asking the database.
static KEYS: LazyLock<RwLock<HashMap<String, Sealer>>> = LazyLock::new(Default::default);

fn register(sealer: &Sealer) {
    KEYS.write()
        .unwrap_or_else(|e| e.into_inner())
        .insert(sealer.key_id.clone(), sealer.clone());
}

fn registered(key_id: &str) -> Option<Sealer> {
    KEYS.read()
        .unwrap_or_else(|e| e.into_inner())
        .get(key_id)
        .cloned()
}

fn associated_data(place: Place, key_id: &str) -> Vec<u8> {
    let mut ad = AD_DOMAIN.to_vec();
    for part in [
        place.column.table,
        place.column.column,
        &place.row.to_string(),
        key_id,
    ] {
        ad.extend_from_slice(&(part.len() as u64).to_be_bytes());
        ad.extend_from_slice(part.as_bytes());
    }
    ad
}

impl Sealer {
    fn new(key_id: String, key: &Zeroizing<[u8; 32]>) -> Self {
        Self {
            key_id,
            cipher: Arc::new(XChaCha20Poly1305::new((&**key).into())),
        }
    }

    fn seal(&self, place: Place, plain: &[u8]) -> Result<Vec<u8>, SealError> {
        let nonce = random::<NONCE_LEN>()?;
        let ciphertext = self
            .cipher
            .encrypt(
                &XNonce::from(nonce),
                Payload {
                    msg: plain,
                    aad: &associated_data(place, &self.key_id),
                },
            )
            .map_err(|_| SealError::Internal)?;
        let mut body = nonce.to_vec();
        body.extend_from_slice(&ciphertext);
        Ok(format!("{PREFIX}{}:{}", self.key_id, hex(&body)).into_bytes())
    }

    /// `body` is the part of a sealed value after the key id.
    fn open(&self, place: Place, body: &str) -> Option<Zeroizing<Vec<u8>>> {
        let body = unhex(body)?;
        if body.len() < NONCE_LEN + TAG_LEN {
            return None;
        }
        let (nonce, ciphertext) = body.split_at(NONCE_LEN);
        let nonce: [u8; NONCE_LEN] = nonce.try_into().ok()?;
        self.cipher
            .decrypt(
                &XNonce::from(nonce),
                Payload {
                    msg: ciphertext,
                    aad: &associated_data(place, &self.key_id),
                },
            )
            .ok()
            .map(Zeroizing::new)
    }
}

/// The key id and body of a sealed value, or `None` for a plain one.
fn parse(stored: &[u8]) -> Option<(&str, &str)> {
    let rest = stored.strip_prefix(PREFIX.as_bytes())?;
    std::str::from_utf8(rest).ok()?.split_once(':')
}

/// Whether a stored value is sealed. Plain secrets are random bytes or hex
/// text and never start with the prefix.
pub fn is_sealed(stored: &[u8]) -> bool {
    stored.starts_with(PREFIX.as_bytes())
}

async fn key_id_of(conn: &mut SqliteConnection) -> Result<Option<String>, sqlx::Error> {
    Ok(
        sqlx::query_as::<_, (String,)>("SELECT key_id FROM secrets_sealing")
            .fetch_optional(conn)
            .await?
            .map(|(id,)| id),
    )
}

/// The form in which `plain` is stored at `place`: sealed if this database's
/// secrets are sealed, otherwise unchanged. Bind the result as it is for a
/// BLOB column; use [`seal_text`] for a TEXT column.
pub async fn seal(
    conn: &mut SqliteConnection,
    place: Place,
    plain: &[u8],
) -> Result<Vec<u8>, AppError> {
    let Some(key_id) = key_id_of(conn).await? else {
        return Ok(plain.to_vec());
    };
    // A sealed database is only opened with its key (see `start`), so this
    // means the key was changed underneath a running RFWT. Never fall back
    // to storing the secret plain.
    let Some(sealer) = registered(&key_id) else {
        eprintln!("cannot seal {place}: the secrets key changed; restart RFWT with the new key");
        return Err(AppError::Internal);
    };
    sealer.seal(place, plain).map_err(|_| AppError::Internal)
}

/// [`seal`] for a TEXT column.
pub async fn seal_text(
    conn: &mut SqliteConnection,
    place: Place,
    plain: &str,
) -> Result<String, AppError> {
    let stored = seal(conn, place, plain.as_bytes()).await?;
    String::from_utf8(stored).map_err(|_| AppError::Internal)
}

/// The secret stored at `place`. A plain value is returned as it is; a sealed
/// one is opened, and fails if it was sealed for another row or column, was
/// altered, or its key is not the one this process was started with.
pub fn open(place: Place, stored: &[u8]) -> Result<Zeroizing<Vec<u8>>, AppError> {
    let Some((key_id, body)) = parse(stored) else {
        if is_sealed(stored) {
            eprintln!("cannot open {place}: not a sealed value this version of RFWT knows");
            return Err(AppError::Internal);
        }
        return Ok(Zeroizing::new(stored.to_vec()));
    };
    let Some(sealer) = registered(key_id) else {
        eprintln!("cannot open {place}: it was sealed with a key this RFWT was not started with");
        return Err(AppError::Internal);
    };
    sealer.open(place, body).ok_or_else(|| {
        eprintln!("cannot open {place}: the sealed value was altered or belongs to another row");
        AppError::Internal
    })
}

/// Whether this database's secrets are sealed.
pub async fn is_on(conn: &mut SqliteConnection) -> Result<bool, AppError> {
    Ok(key_id_of(conn).await?.is_some())
}

/// [`seal_text`] for a value that is never stored plain: where sealing is
/// off this refuses instead of passing the value through.
pub async fn seal_text_only(
    conn: &mut SqliteConnection,
    place: Place,
    plain: &str,
) -> Result<String, AppError> {
    if !is_on(conn).await? {
        eprintln!("cannot store {place}: it is stored only sealed, and sealing is off");
        return Err(AppError::Internal);
    }
    let stored = seal_text(conn, place, plain).await?;
    if !is_sealed(stored.as_bytes()) {
        return Err(AppError::Internal);
    }
    Ok(stored)
}

/// [`open`] for a TEXT column.
pub fn open_text(place: Place, stored: &str) -> Result<Zeroizing<String>, AppError> {
    let plain = open(place, stored.as_bytes())?;
    std::str::from_utf8(&plain)
        .map(|text| Zeroizing::new(text.to_owned()))
        .map_err(|_| AppError::Internal)
}

/// The `secrets_sealing` row.
struct Record {
    key_id: String,
    kdf: Option<(Vec<u8>, KdfParams)>,
    check_value: String,
}

type RecordRow = (
    String,
    Option<Vec<u8>>,
    Option<i64>,
    Option<i64>,
    Option<i64>,
    String,
);

async fn record(conn: &mut SqliteConnection) -> Result<Option<Record>, SealError> {
    let row: Option<RecordRow> = sqlx::query_as(
        "SELECT key_id, kdf_salt, kdf_m_kib, kdf_t, kdf_p, check_value FROM secrets_sealing",
    )
    .fetch_optional(conn)
    .await?;
    let Some((key_id, salt, m, t, p, check_value)) = row else {
        return Ok(None);
    };
    let kdf = match salt {
        Some(salt) => {
            let part = |v: Option<i64>| v.and_then(|v| u32::try_from(v).ok());
            let (Some(m_cost_kib), Some(t_cost), Some(p_cost)) = (part(m), part(t), part(p)) else {
                return Err(SealError::Damaged("secrets_sealing".into()));
            };
            Some((
                salt,
                KdfParams {
                    m_cost_kib,
                    t_cost,
                    p_cost,
                },
            ))
        }
        None => None,
    };
    Ok(Some(Record {
        key_id,
        kdf,
        check_value,
    }))
}

fn stretch(passphrase: &str, salt: &[u8], p: KdfParams) -> Result<Zeroizing<[u8; 32]>, SealError> {
    // The same bounds as for package files, so a changed row cannot make
    // RFWT allocate gigabytes at start.
    let in_range = (8..=1024 * 1024).contains(&p.m_cost_kib)
        && (1..=16).contains(&p.t_cost)
        && (1..=8).contains(&p.p_cost);
    if !in_range {
        return Err(SealError::Damaged("secrets_sealing".into()));
    }
    let params = Params::new(p.m_cost_kib, p.t_cost, p.p_cost, Some(32))
        .map_err(|_| SealError::Damaged("secrets_sealing".into()))?;
    let mut key = Zeroizing::new([0u8; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(passphrase.as_bytes(), salt, &mut *key)
        .map_err(|_| SealError::Internal)?;
    Ok(key)
}

/// The key that `source` gives for an already sealed database, checked
/// against the stored check value.
fn unlock(source: &KeySource, record: &Record) -> Result<Sealer, SealError> {
    let key = match (source, &record.kdf) {
        (KeySource::Key(key), None) => key.clone(),
        (KeySource::Passphrase { passphrase, .. }, Some((salt, params))) => {
            stretch(passphrase, salt, *params)?
        }
        (KeySource::Key(_), Some(_)) => {
            return Err(SealError::WrongKind {
                sealed_with: PASSPHRASE_SETTING,
            });
        }
        (KeySource::Passphrase { .. }, None) => {
            return Err(SealError::WrongKind {
                sealed_with: KEY_FILE_SETTING,
            });
        }
    };
    let sealer = Sealer::new(record.key_id.clone(), &key);
    let checked = parse(record.check_value.as_bytes())
        .filter(|(key_id, _)| *key_id == record.key_id)
        .and_then(|(_, body)| sealer.open(CHECK_VALUE.row(1), body));
    match checked {
        Some(text) if text.as_slice() == CHECK_TEXT => Ok(sealer),
        _ => Err(SealError::WrongKey {
            setting: source.setting(),
        }),
    }
}

/// A new key id (and salt, for a passphrase) for `source`, and the row that
/// records them.
async fn enroll(conn: &mut SqliteConnection, source: &KeySource) -> Result<Sealer, SealError> {
    let key_id = hex(&random::<8>()?);
    let (key, kdf) = match source {
        KeySource::Key(key) => (key.clone(), None),
        KeySource::Passphrase { passphrase, params } => {
            if passphrase.chars().count() < MIN_PASSPHRASE {
                return Err(SealError::WeakPassphrase);
            }
            let salt = random::<16>()?;
            (stretch(passphrase, &salt, *params)?, Some((salt, *params)))
        }
    };
    let sealer = Sealer::new(key_id, &key);
    let check_value = String::from_utf8(sealer.seal(CHECK_VALUE.row(1), CHECK_TEXT)?)
        .map_err(|_| SealError::Internal)?;
    sqlx::query("DELETE FROM secrets_sealing")
        .execute(&mut *conn)
        .await?;
    sqlx::query(
        "INSERT INTO secrets_sealing (singleton, key_id, kdf_salt, kdf_m_kib, kdf_t, kdf_p,
                                      check_value)
         VALUES (1, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&sealer.key_id)
    .bind(kdf.as_ref().map(|(salt, _)| salt.to_vec()))
    .bind(kdf.as_ref().map(|(_, p)| i64::from(p.m_cost_kib)))
    .bind(kdf.as_ref().map(|(_, p)| i64::from(p.t_cost)))
    .bind(kdf.as_ref().map(|(_, p)| i64::from(p.p_cost)))
    .bind(check_value)
    .execute(&mut *conn)
    .await?;
    Ok(sealer)
}

/// Brings every stored secret to one form: sealed with `to`, or plain when
/// `to` is `None`. Values sealed with `from` are opened first; a sealed value
/// that does not open stops the whole change. Returns how many values were
/// rewritten. Call inside a transaction.
async fn rewrite(
    conn: &mut SqliteConnection,
    from: Option<&Sealer>,
    to: Option<&Sealer>,
) -> Result<usize, SealError> {
    let mut rewritten = 0;
    for column in COLUMNS {
        let Column {
            table,
            column: name,
            id,
            text,
            sealed_only,
        } = column;
        // Never written plain. [`unseal`] has removed these rows by now.
        if sealed_only && to.is_none() {
            continue;
        }
        let rows: Vec<(i64, Vec<u8>)> = sqlx::query_as(AssertSqlSafe(format!(
            "SELECT {id}, CAST({name} AS BLOB) FROM {table} WHERE {name} IS NOT NULL"
        )))
        .fetch_all(&mut *conn)
        .await?;
        for (row, stored) in rows {
            let place = column.row(row);
            let stored = Zeroizing::new(stored);
            let plain = match parse(&stored) {
                Some((key_id, _)) if to.is_some_and(|to| to.key_id == key_id) => continue,
                Some((key_id, body)) => from
                    .filter(|from| from.key_id == key_id)
                    .and_then(|from| from.open(place, body))
                    .ok_or_else(|| SealError::Damaged(place.to_string()))?,
                None if is_sealed(&stored) => return Err(SealError::Damaged(place.to_string())),
                None if to.is_none() => continue,
                None => stored,
            };
            let new = match to {
                Some(to) => to.seal(place, &plain)?,
                None => plain.to_vec(),
            };
            let update = AssertSqlSafe(format!("UPDATE {table} SET {name} = ? WHERE {id} = ?"));
            let query = if text {
                sqlx::query(update).bind(String::from_utf8(new).map_err(|_| SealError::Internal)?)
            } else {
                sqlx::query(update).bind(new)
            };
            query.bind(row).execute(&mut *conn).await?;
            rewritten += 1;
        }
    }
    Ok(rewritten)
}

/// Writes what was done to the server log, in the transaction that does it:
/// these changes are made at start and from the command line, with nobody
/// signed in. The sentence names settings and counts, never a key.
async fn log(
    conn: &mut SqliteConnection,
    actor: server_log::Actor<'_>,
    action: &str,
    summary: String,
) -> Result<(), SealError> {
    server_log::append(conn, actor, action, &summary)
        .await
        .map_err(|_| SealError::Internal)
}

/// "1 stored secret", "3 stored secrets".
fn values(n: usize) -> String {
    format!("{n} stored {}", if n == 1 { "secret" } else { "secrets" })
}

/// What [`start`] found and did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Started {
    /// No key and nothing sealed: RFWT as it always was.
    Plain,
    /// The secrets are sealed and the key is right. `turned_on` is true when
    /// this start sealed them for the first time; `sealed_now` counts the
    /// plain values this start sealed.
    Sealed { turned_on: bool, sealed_now: usize },
}

/// Run once when a database is opened, before anything is served.
///
/// * No key, nothing sealed: nothing happens.
/// * A key, nothing sealed: every plain secret is sealed, in one transaction.
/// * A key, already sealed: the key is checked. Any plain secret left over is
///   sealed.
/// * Sealed, and no key or the wrong one: an error, and nothing is changed.
pub async fn start(pool: &SqlitePool, key: Option<&KeySource>) -> Result<Started, SealError> {
    let Some(source) = key else {
        // Without a key nothing is written and no lock is taken.
        let sealed: Option<(bool,)> =
            sqlx::query_as("SELECT kdf_salt IS NOT NULL FROM secrets_sealing")
                .fetch_optional(pool)
                .await?;
        return match sealed {
            None => Ok(Started::Plain),
            Some((passphrase,)) => Err(SealError::KeyMissing { passphrase }),
        };
    };
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    let started = match record(&mut tx).await? {
        Some(record) => {
            let sealer = unlock(source, &record)?;
            let sealed_now = rewrite(&mut tx, Some(&sealer), Some(&sealer)).await?;
            if sealed_now > 0 {
                let summary = format!("Sealed {} that were still plain", values(sealed_now));
                log(&mut tx, server_log::Actor::Rfwt, "secrets.sealed", summary).await?;
            }
            register(&sealer);
            Started::Sealed {
                turned_on: false,
                sealed_now,
            }
        }
        None => {
            let sealer = enroll(&mut tx, source).await?;
            let sealed_now = rewrite(&mut tx, None, Some(&sealer)).await?;
            let summary = format!(
                "Sealed RFWT's stored secrets at start, with the key from {} ({})",
                source.setting(),
                values(sealed_now)
            );
            log(&mut tx, server_log::Actor::Rfwt, "secrets.sealed", summary).await?;
            register(&sealer);
            Started::Sealed {
                turned_on: true,
                sealed_now,
            }
        }
    };
    tx.commit().await?;
    Ok(started)
}

/// Seals every secret with `new` instead of `old`, in one transaction.
/// Returns how many values were rewritten. Stop RFWT first: a running RFWT
/// keeps the old key until it is restarted.
pub async fn change_key(
    pool: &SqlitePool,
    old: &KeySource,
    new: &KeySource,
) -> Result<usize, SealError> {
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    let record = record(&mut tx).await?.ok_or(SealError::NotSealed)?;
    let old = unlock(old, &record)?;
    let new_setting = new.setting();
    let new = enroll(&mut tx, new).await?;
    let rewritten = rewrite(&mut tx, Some(&old), Some(&new)).await?;
    let summary = format!(
        "Changed the secrets key: the new key comes from {new_setting} ({} sealed again)",
        values(rewritten)
    );
    log(
        &mut tx,
        server_log::Actor::CommandLine,
        "secrets.key_changed",
        summary,
    )
    .await?;
    tx.commit().await?;
    register(&new);
    Ok(rewritten)
}

/// Stores every secret plain again and turns sealing off, in one
/// transaction. Returns how many values were rewritten.
///
/// Stored credentials are never written plain, and without sealing there is
/// no credential store. So while any are stored this refuses with
/// [`SealError::CredentialsStored`] and changes nothing;
/// [`unseal_deleting_credentials`] is the way to go on.
pub async fn unseal(pool: &SqlitePool, key: &KeySource) -> Result<usize, SealError> {
    unseal_with(pool, key, false).await.map(|(n, _)| n)
}

/// [`unseal`] that deletes the stored credentials instead of refusing.
/// Returns how many secrets were rewritten and how many credentials were
/// deleted. Each engagement that lost credentials gets an entry in its
/// activity log.
pub async fn unseal_deleting_credentials(
    pool: &SqlitePool,
    key: &KeySource,
) -> Result<(usize, u64), SealError> {
    unseal_with(pool, key, true).await
}

async fn unseal_with(
    pool: &SqlitePool,
    key: &KeySource,
    delete_credentials: bool,
) -> Result<(usize, u64), SealError> {
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    let record = record(&mut tx).await?.ok_or(SealError::NotSealed)?;
    let sealer = unlock(key, &record)?;
    let (stored,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM credentials")
        .fetch_one(&mut *tx)
        .await?;
    if stored > 0 && !delete_credentials {
        return Err(SealError::CredentialsStored(stored as u64));
    }
    let credentials = delete_credentials_logged(
        &mut tx,
        "sealing was turned off on this RFWT, and credentials are kept only sealed",
    )
    .await
    .map_err(|_| SealError::Internal)?;
    let rewritten = rewrite(&mut tx, Some(&sealer), None).await?;
    sqlx::query("DELETE FROM secrets_sealing")
        .execute(&mut *tx)
        .await?;
    let summary = format!(
        "Unsealed RFWT's stored secrets: they are stored plain again ({})",
        values(rewritten)
    );
    log(
        &mut tx,
        server_log::Actor::CommandLine,
        "secrets.unsealed",
        summary,
    )
    .await?;
    tx.commit().await?;
    Ok((rewritten, credentials))
}

/// Deletes every stored credential and says so, with the count and `why`, in
/// the activity log of each engagement that had some. Returns how many were
/// deleted. Call inside a transaction.
async fn delete_credentials_logged(
    conn: &mut SqliteConnection,
    why: &str,
) -> Result<u64, AppError> {
    let per_engagement: Vec<(i64, i64)> = sqlx::query_as(
        "SELECT engagement_id, COUNT(*) FROM credentials GROUP BY engagement_id ORDER BY 1",
    )
    .fetch_all(&mut *conn)
    .await?;
    let deleted = sqlx::query("DELETE FROM credentials")
        .execute(&mut *conn)
        .await?
        .rows_affected();
    for (engagement_id, count) in per_engagement {
        super::activity::append(
            conn,
            engagement_id,
            None,
            "RFWT",
            "credential.discarded",
            &format!("Deleted {count} stored credentials: {why}"),
        )
        .await?;
    }
    Ok(deleted)
}

/// What [`discard`] removed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Discarded {
    /// People whose two-step sign-in was turned off.
    pub two_step: u64,
    /// Handoffs whose secret is gone: open codes and paired field copies.
    pub handoffs: u64,
    /// This RFWT's private key was sealed: the next start makes a new one.
    pub identity: bool,
    /// Stored credentials that were deleted. Their secrets are sealed and
    /// nothing else of an entry is of use without it.
    pub credentials: u64,
}

/// For a lost key: removes every sealed secret, which nothing can open any
/// more, and turns sealing off so RFWT starts again. Needs no key. Plain
/// secrets and everything that is not a secret are left as they are.
///
/// Two-step sign-in is turned off for the people whose secret was sealed
/// (their recovery codes go with it), handoffs with a sealed secret are
/// forgotten, and a sealed private key is deleted, so this RFWT gets a new
/// identity at its next start. Stored credentials are deleted, and each
/// engagement that had some gets an entry in its activity log. One
/// transaction.
pub async fn discard(pool: &SqlitePool) -> Result<Discarded, SealError> {
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    if record(&mut tx).await?.is_none() {
        return Err(SealError::NotSealed);
    }
    let sealed = format!("{PREFIX}%");
    // Before the private key goes: the log entries are still this RFWT's.
    // The log is best effort here, so a damaged log cannot keep an RFWT
    // whose key is lost from starting again.
    let (stored,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM credentials")
        .fetch_one(&mut *tx)
        .await?;
    let credentials = stored as u64;
    let logged = delete_credentials_logged(
        &mut tx,
        "the secrets key of this RFWT was lost, so they could not be opened any more",
    )
    .await;
    if logged.is_err() {
        eprintln!("the deleted credentials could not be noted in the activity log");
        sqlx::query("DELETE FROM credentials")
            .execute(&mut *tx)
            .await?;
    }
    sqlx::query(
        "DELETE FROM recovery_codes WHERE user_id IN
             (SELECT id FROM users WHERE CAST(totp_secret AS TEXT) LIKE ?1
                                      OR CAST(totp_pending AS TEXT) LIKE ?1)",
    )
    .bind(&sealed)
    .execute(&mut *tx)
    .await?;
    let two_step = sqlx::query(
        "UPDATE users SET totp_secret = NULL, totp_pending = NULL, totp_last_step = 0
         WHERE CAST(totp_secret AS TEXT) LIKE ?1 OR CAST(totp_pending AS TEXT) LIKE ?1",
    )
    .bind(&sealed)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    let handoffs = sqlx::query("DELETE FROM handoff_pairings WHERE secret LIKE ?")
        .bind(&sealed)
        .execute(&mut *tx)
        .await?
        .rows_affected();
    let identity = sqlx::query("DELETE FROM instance WHERE CAST(private_key AS TEXT) LIKE ?")
        .bind(&sealed)
        .execute(&mut *tx)
        .await?
        .rows_affected()
        > 0;
    sqlx::query("DELETE FROM secrets_sealing")
        .execute(&mut *tx)
        .await?;
    let summary = format!(
        "Discarded the sealed secrets, which nothing could open without the key, and turned \
         sealing off: two-step sign-in turned off for {two_step} {}, {handoffs} {} forgotten, \
         this RFWT's private key {}",
        if two_step == 1 { "account" } else { "accounts" },
        if handoffs == 1 { "handoff" } else { "handoffs" },
        if identity {
            "removed (a new one is made at the next start)"
        } else {
            "kept"
        },
    );
    log(
        &mut tx,
        server_log::Actor::CommandLine,
        "secrets.discarded",
        summary,
    )
    .await?;
    tx.commit().await?;
    Ok(Discarded {
        two_step,
        handoffs,
        identity,
        credentials,
    })
}

/// How this database's secrets are sealed, for the administrator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sealing {
    /// The setting the key comes from.
    pub setting: &'static str,
    /// When sealing was turned on or the key last changed (UTC).
    pub since: String,
}

/// `None` when the secrets are stored plain. Needs no key.
pub async fn status(pool: &SqlitePool) -> Result<Option<Sealing>, AppError> {
    let row: Option<(bool, String)> =
        sqlx::query_as("SELECT kdf_salt IS NOT NULL, sealed_at FROM secrets_sealing")
            .fetch_optional(pool)
            .await?;
    Ok(row.map(|(passphrase, since)| Sealing {
        setting: if passphrase {
            PASSPHRASE_SETTING
        } else {
            KEY_FILE_SETTING
        },
        since,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::{SecretsKey, connect_with, identity, totp};
    use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};

    /// Cheap key derivation so tests stay fast; real use is RECOMMENDED.
    const FAST: KdfParams = KdfParams {
        m_cost_kib: 8,
        t_cost: 1,
        p_cost: 1,
    };

    fn key(byte: u8) -> KeySource {
        KeySource::Key(Zeroizing::new([byte; 32]))
    }

    fn passphrase(text: &str) -> KeySource {
        KeySource::Passphrase {
            passphrase: Zeroizing::new(text.to_owned()),
            params: FAST,
        }
    }

    /// A migrated database with an identity, two people and an engagement.
    async fn database() -> SqlitePool {
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        sqlx::migrate!("./migrations").run(&pool).await.unwrap();
        sqlx::query(
            "INSERT INTO users (username, display_name, password_hash)
             VALUES ('ann', 'Ann', 'x'), ('ben', 'Ben', 'x');
             INSERT INTO engagements (name, client, kind, starts_on, ends_on, status)
             VALUES ('E', 'C', 'web', '2026-01-01', '2026-01-31', 'active');",
        )
        .execute(&pool)
        .await
        .unwrap();
        let mut conn = pool.acquire().await.unwrap();
        identity::ensure(&mut conn).await.unwrap();
        drop(conn);
        pool
    }

    /// Turns two-step sign-in on for `user_id` and returns the plain secret.
    async fn enroll_two_step(pool: &SqlitePool, user_id: i64) -> Vec<u8> {
        totp::start(pool, user_id, "someone").await.unwrap();
        let (pending,): (Vec<u8>,) = sqlx::query_as("SELECT totp_pending FROM users WHERE id = ?")
            .bind(user_id)
            .fetch_one(pool)
            .await
            .unwrap();
        let secret = open(TOTP_PENDING.row(user_id), &pending).unwrap().to_vec();
        totp::confirm(pool, user_id, &totp::code_for_tests(&secret, 0))
            .await
            .unwrap();
        secret
    }

    /// One of every kind of secret, stored plain: Ann's confirmed two-step
    /// secret, Ben's pending one, the private key and two handoff secrets.
    /// Returns Ann's secret.
    async fn plain_secrets(pool: &SqlitePool) -> Vec<u8> {
        let ann = enroll_two_step(pool, 1).await;
        totp::start(pool, 2, "ben").await.unwrap();
        sqlx::query(
            "INSERT INTO handoff_pairings (engagement_id, user_id, secret)
             VALUES (1, 1, 'aa11'), (1, 2, 'bb22')",
        )
        .execute(pool)
        .await
        .unwrap();
        ann
    }

    /// Every stored secret as it is in the database, and the sealing row.
    async fn stored(pool: &SqlitePool) -> Vec<(String, Vec<u8>)> {
        let mut all = Vec::new();
        for c in COLUMNS {
            let rows: Vec<(i64, Vec<u8>)> = sqlx::query_as(AssertSqlSafe(format!(
                "SELECT {}, CAST({} AS BLOB) FROM {} WHERE {} IS NOT NULL ORDER BY 1",
                c.id, c.column, c.table, c.column
            )))
            .fetch_all(pool)
            .await
            .unwrap();
            all.extend(rows.into_iter().map(|(row, v)| (c.row(row).to_string(), v)));
        }
        let sealing: Vec<(String, String)> =
            sqlx::query_as("SELECT key_id, check_value FROM secrets_sealing")
                .fetch_all(pool)
                .await
                .unwrap();
        all.extend(
            sealing
                .into_iter()
                .map(|(id, check)| (id, check.into_bytes())),
        );
        all
    }

    async fn private_key(pool: &SqlitePool) -> [u8; 32] {
        let mut conn = pool.acquire().await.unwrap();
        identity::signing_key(&mut conn).await.unwrap().to_bytes()
    }

    #[tokio::test]
    async fn without_a_key_nothing_is_sealed_or_changed() {
        let pool = database().await;
        plain_secrets(&pool).await;
        let before = stored(&pool).await;
        assert_eq!(start(&pool, None).await.unwrap(), Started::Plain);
        assert_eq!(stored(&pool).await, before);
        assert_eq!(before.len(), 5);
        assert!(before.iter().all(|(_, v)| !is_sealed(v)));
        assert_eq!(status(&pool).await.unwrap(), None);
    }

    #[tokio::test]
    async fn a_key_seals_every_secret_and_two_step_sign_in_still_works() {
        let pool = database().await;
        let ann = plain_secrets(&pool).await;
        let before = stored(&pool).await;
        let signing = private_key(&pool).await;

        assert_eq!(
            start(&pool, Some(&key(1))).await.unwrap(),
            Started::Sealed {
                turned_on: true,
                sealed_now: 5
            }
        );
        let after = stored(&pool).await;
        // Five secrets and the sealing row; none of the plain values is left.
        assert_eq!(after.len(), 6);
        for ((place, plain), (_, sealed)) in before.iter().zip(&after) {
            assert!(is_sealed(sealed), "{place} is still plain");
            assert!(
                !sealed.windows(plain.len()).any(|w| w == plain.as_slice()),
                "{place} still holds the plain value"
            );
        }
        assert_eq!(
            status(&pool).await.unwrap().unwrap().setting,
            KEY_FILE_SETTING
        );

        // Signing in with a code from the authenticator app still works, and
        // a wrong code still does not.
        assert!(!totp::check(&pool, 1, "000000").await.unwrap());
        assert!(
            totp::check(&pool, 1, &totp::code_for_tests(&ann, 1))
                .await
                .unwrap()
        );
        // Ben finishes the enrollment he began before sealing.
        let (pending,): (Vec<u8>,) = sqlx::query_as("SELECT totp_pending FROM users WHERE id = 2")
            .fetch_one(&pool)
            .await
            .unwrap();
        let ben = open(TOTP_PENDING.row(2), &pending).unwrap();
        totp::confirm(&pool, 2, &totp::code_for_tests(&ben, 0))
            .await
            .unwrap();
        assert!(
            totp::check(&pool, 2, &totp::code_for_tests(&ben, 1))
                .await
                .unwrap()
        );
        assert_eq!(private_key(&pool).await, signing);

        // The next start with the same key has nothing left to do.
        assert_eq!(
            start(&pool, Some(&key(1))).await.unwrap(),
            Started::Sealed {
                turned_on: false,
                sealed_now: 0
            }
        );
        assert!(stored(&pool).await.iter().all(|(_, v)| is_sealed(v)));
    }

    #[tokio::test]
    async fn secrets_made_while_sealed_are_stored_sealed() {
        let pool = database().await;
        start(&pool, Some(&key(2))).await.unwrap();
        let secret = enroll_two_step(&pool, 1).await;
        totp::start(&pool, 2, "ben").await.unwrap();
        let all = stored(&pool).await;
        // The private key (made before sealing, sealed at start), Ann's
        // secret, Ben's pending secret and the sealing row.
        assert_eq!(all.len(), 4);
        assert!(all.iter().all(|(_, v)| is_sealed(v)), "{all:?}");
        assert!(
            totp::check(&pool, 1, &totp::code_for_tests(&secret, 1))
                .await
                .unwrap()
        );

        // A plain value that turns up in a sealed database (a restored row)
        // is sealed at the next start.
        sqlx::query("UPDATE users SET totp_secret = x'0102030405' WHERE id = 2")
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(
            start(&pool, Some(&key(2))).await.unwrap(),
            Started::Sealed {
                turned_on: false,
                sealed_now: 1
            }
        );
        let (again,): (Vec<u8>,) = sqlx::query_as("SELECT totp_secret FROM users WHERE id = 2")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert!(is_sealed(&again));
        assert_eq!(
            open(TOTP_SECRET.row(2), &again).unwrap().as_slice(),
            [1, 2, 3, 4, 5]
        );
    }

    #[tokio::test]
    async fn a_new_database_started_with_a_key_seals_its_private_key() {
        let dir = std::env::temp_dir().join(format!("rfwt-seal-new-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let options = || SqliteConnectOptions::new().filename(dir.join("rfwt.db"));
        let pool = connect_with(options(), SecretsKey::Given(Some(&key(3))))
            .await
            .unwrap();
        let (stored,): (Vec<u8>,) = sqlx::query_as("SELECT private_key FROM instance")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert!(is_sealed(&stored));
        let signing = private_key(&pool).await;
        pool.close().await;

        // Starting again without the key, or with another one, is refused
        // with a message that names the setting, and the file is not changed.
        let before = std::fs::read(dir.join("rfwt.db")).unwrap();
        let missing = connect_with(options(), SecretsKey::Given(None))
            .await
            .expect_err("a sealed database must not open without its key")
            .to_string();
        assert!(missing.contains(KEY_FILE_SETTING), "{missing}");
        let wrong = connect_with(options(), SecretsKey::Given(Some(&key(4))))
            .await
            .expect_err("a sealed database must not open with another key")
            .to_string();
        assert!(wrong.contains(KEY_FILE_SETTING), "{wrong}");
        assert_eq!(std::fs::read(dir.join("rfwt.db")).unwrap(), before);

        let pool = connect_with(options(), SecretsKey::Given(Some(&key(3))))
            .await
            .unwrap();
        assert_eq!(private_key(&pool).await, signing);
        pool.close().await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn a_missing_or_wrong_key_is_refused_and_changes_nothing() {
        let pool = database().await;
        plain_secrets(&pool).await;
        start(&pool, Some(&key(5))).await.unwrap();
        let before = stored(&pool).await;

        assert_eq!(
            start(&pool, None).await,
            Err(SealError::KeyMissing { passphrase: false })
        );
        assert_eq!(
            start(&pool, Some(&key(6))).await,
            Err(SealError::WrongKey {
                setting: KEY_FILE_SETTING
            })
        );
        assert_eq!(
            start(&pool, Some(&passphrase("a long enough passphrase"))).await,
            Err(SealError::WrongKind {
                sealed_with: KEY_FILE_SETTING
            })
        );
        // The commands that change things want the right key too.
        assert!(matches!(
            unseal(&pool, &key(6)).await,
            Err(SealError::WrongKey { .. })
        ));
        assert!(matches!(
            change_key(&pool, &key(6), &key(7)).await,
            Err(SealError::WrongKey { .. })
        ));
        assert_eq!(stored(&pool).await, before);
        // No message gives the key away.
        for e in [
            SealError::KeyMissing { passphrase: true }.to_string(),
            SealError::WrongKey {
                setting: PASSPHRASE_SETTING,
            }
            .to_string(),
        ] {
            assert!(e.contains(PASSPHRASE_SETTING) && e.contains("Nothing was changed"));
        }
    }

    #[tokio::test]
    async fn a_passphrase_seals_and_only_the_same_passphrase_opens() {
        let pool = database().await;
        let ann = plain_secrets(&pool).await;
        // Too short a passphrase turns nothing on.
        let before = stored(&pool).await;
        assert_eq!(
            start(&pool, Some(&passphrase("short"))).await,
            Err(SealError::WeakPassphrase)
        );
        assert_eq!(stored(&pool).await, before);

        assert!(matches!(
            start(&pool, Some(&passphrase("correct horse battery"))).await,
            Ok(Started::Sealed {
                turned_on: true,
                sealed_now: 5
            })
        ));
        assert_eq!(
            status(&pool).await.unwrap().unwrap().setting,
            PASSPHRASE_SETTING
        );
        let sealed = stored(&pool).await;
        assert_eq!(
            start(&pool, Some(&passphrase("correct horse battery"))).await,
            Ok(Started::Sealed {
                turned_on: false,
                sealed_now: 0
            })
        );
        assert_eq!(
            start(&pool, Some(&passphrase("correct horse battery!"))).await,
            Err(SealError::WrongKey {
                setting: PASSPHRASE_SETTING
            })
        );
        assert_eq!(
            start(&pool, None).await,
            Err(SealError::KeyMissing { passphrase: true })
        );
        assert_eq!(
            start(&pool, Some(&key(8))).await,
            Err(SealError::WrongKind {
                sealed_with: PASSPHRASE_SETTING
            })
        );
        assert_eq!(stored(&pool).await, sealed);
        assert!(
            totp::check(&pool, 1, &totp::code_for_tests(&ann, 1))
                .await
                .unwrap()
        );
    }

    #[tokio::test]
    async fn the_key_can_be_changed() {
        let pool = database().await;
        let ann = plain_secrets(&pool).await;
        let signing = private_key(&pool).await;
        start(&pool, Some(&key(9))).await.unwrap();
        let with_old = stored(&pool).await;

        assert_eq!(change_key(&pool, &key(9), &key(10)).await, Ok(5));
        let with_new = stored(&pool).await;
        for ((place, old), (_, new)) in with_old.iter().zip(&with_new) {
            assert!(is_sealed(new) && old != new, "{place} was not sealed again");
        }
        // The old key is refused from now on; the new one starts RFWT, and
        // every secret is what it was.
        assert!(matches!(
            start(&pool, Some(&key(9))).await,
            Err(SealError::WrongKey { .. })
        ));
        assert_eq!(
            start(&pool, Some(&key(10))).await,
            Ok(Started::Sealed {
                turned_on: false,
                sealed_now: 0
            })
        );
        assert_eq!(private_key(&pool).await, signing);
        assert!(
            totp::check(&pool, 1, &totp::code_for_tests(&ann, 1))
                .await
                .unwrap()
        );

        // To a passphrase and back to a key file; repeating a change with
        // the key that is no longer current does nothing.
        let pass = passphrase("correct horse battery");
        assert_eq!(change_key(&pool, &key(10), &pass).await, Ok(5));
        assert!(matches!(
            change_key(&pool, &key(10), &pass).await,
            Err(SealError::WrongKind { .. })
        ));
        assert_eq!(change_key(&pool, &pass, &key(11)).await, Ok(5));
        assert_eq!(private_key(&pool).await, signing);
        let (secret,): (String,) =
            sqlx::query_as("SELECT secret FROM handoff_pairings WHERE id = 2")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(
            open_text(HANDOFF_SECRET.row(2), &secret).unwrap().as_str(),
            "bb22"
        );
    }

    #[tokio::test]
    async fn unsealing_puts_every_secret_back_as_it_was() {
        let pool = database().await;
        plain_secrets(&pool).await;
        let plain = stored(&pool).await;
        start(&pool, Some(&key(12))).await.unwrap();
        assert_ne!(stored(&pool).await, plain);

        assert_eq!(unseal(&pool, &key(12)).await, Ok(5));
        assert_eq!(
            stored(&pool).await,
            plain,
            "byte for byte, and no sealing row"
        );
        // RFWT starts without a key again, and a second unseal has nothing
        // to do.
        assert_eq!(start(&pool, None).await, Ok(Started::Plain));
        assert_eq!(unseal(&pool, &key(12)).await, Err(SealError::NotSealed));
        assert_eq!(
            change_key(&pool, &key(12), &key(13)).await,
            Err(SealError::NotSealed)
        );
        // The columns keep their types: text stays text.
        let (kind,): (String,) =
            sqlx::query_as("SELECT typeof(secret) FROM handoff_pairings WHERE id = 1")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(kind, "text");
    }

    #[tokio::test]
    async fn a_sealed_value_moved_to_another_row_or_column_does_not_open() {
        let pool = database().await;
        let ann = enroll_two_step(&pool, 1).await;
        enroll_two_step(&pool, 2).await;
        sqlx::query(
            "INSERT INTO handoff_pairings (engagement_id, user_id, secret)
             VALUES (1, 1, 'aa11'), (1, 2, 'bb22')",
        )
        .execute(&pool)
        .await
        .unwrap();
        start(&pool, Some(&key(14))).await.unwrap();

        // Someone who can write the database gives Ben's account Ann's
        // secret, which they hold. Ann's code must not sign Ben in.
        sqlx::query(
            "UPDATE users SET totp_secret = (SELECT totp_secret FROM users WHERE id = 1)
             WHERE id = 2",
        )
        .execute(&pool)
        .await
        .unwrap();
        assert_eq!(
            totp::check(&pool, 2, &totp::code_for_tests(&ann, 1)).await,
            Err(AppError::Internal)
        );
        // The same value in its own row still opens.
        let (own,): (Vec<u8>,) = sqlx::query_as("SELECT totp_secret FROM users WHERE id = 1")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(open(TOTP_SECRET.row(1), &own).unwrap().as_slice(), ann);
        // Not in another column of the same row, and not after a change.
        assert_eq!(open(TOTP_PENDING.row(1), &own), Err(AppError::Internal));
        let mut altered = own.clone();
        *altered.last_mut().unwrap() ^= 1;
        assert_eq!(open(TOTP_SECRET.row(1), &altered), Err(AppError::Internal));

        // A handoff secret copied onto another handoff.
        let (first,): (String,) =
            sqlx::query_as("SELECT secret FROM handoff_pairings WHERE id = 1")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(
            open_text(HANDOFF_SECRET.row(1), &first).unwrap().as_str(),
            "aa11"
        );
        assert!(open_text(HANDOFF_SECRET.row(2), &first).is_err());

        // A moved value also stops a key change and an unseal, whole.
        let before = stored(&pool).await;
        assert!(matches!(
            change_key(&pool, &key(14), &key(15)).await,
            Err(SealError::Damaged(_))
        ));
        assert!(matches!(
            unseal(&pool, &key(14)).await,
            Err(SealError::Damaged(_))
        ));
        assert_eq!(stored(&pool).await, before);
    }

    #[tokio::test]
    async fn a_lost_key_costs_the_sealed_secrets_and_nothing_else() {
        let pool = database().await;
        plain_secrets(&pool).await;
        assert_eq!(discard(&pool).await, Err(SealError::NotSealed));
        let (old_id,): (String,) = sqlx::query_as("SELECT id FROM instance")
            .fetch_one(&pool)
            .await
            .unwrap();
        start(&pool, Some(&key(16))).await.unwrap();

        // No key is needed, because there is none any more.
        assert_eq!(
            discard(&pool).await,
            Ok(Discarded {
                two_step: 2,
                handoffs: 2,
                identity: true,
                credentials: 0
            })
        );
        assert!(stored(&pool).await.is_empty());
        assert_eq!(start(&pool, None).await, Ok(Started::Plain));
        // Two-step sign-in is off, so the password alone signs Ann in.
        assert!(totp::check(&pool, 1, "").await.unwrap());
        assert_eq!(totp::recovery_left(&pool, 1).await.unwrap(), 0);
        // People, the engagement and their rows are still there, and the
        // next start gives this RFWT a new identity.
        let (users, engagements): (i64, i64) = sqlx::query_as(
            "SELECT (SELECT COUNT(*) FROM users), (SELECT COUNT(*) FROM engagements)",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!((users, engagements), (2, 1));
        let mut conn = pool.acquire().await.unwrap();
        assert_ne!(identity::ensure(&mut conn).await.unwrap(), old_id);
    }

    /// A credential on the engagement, added the way the page adds one.
    async fn add_credential(pool: &SqlitePool, account: &str, secret: &str) -> i64 {
        use crate::backend::credentials::{self, NewEntry};
        credentials::add(
            pool,
            1,
            &ann(),
            NewEntry {
                kind: "password",
                system: "dc01",
                account,
                secret,
                ..NewEntry::default()
            },
        )
        .await
        .unwrap()
    }

    fn ann() -> crate::model::CurrentUser {
        crate::model::CurrentUser {
            id: 1,
            username: "ann".into(),
            display_name: "Ann".into(),
            is_admin: false,
        }
    }

    async fn credential_log(pool: &SqlitePool) -> Vec<String> {
        sqlx::query_as::<_, (String,)>(
            "SELECT summary FROM activity WHERE action = 'credential.discarded' ORDER BY id",
        )
        .fetch_all(pool)
        .await
        .unwrap()
        .into_iter()
        .map(|(summary,)| summary)
        .collect()
    }

    #[tokio::test]
    async fn stored_credentials_follow_a_key_change() {
        use crate::backend::credentials::{self, Via};
        let pool = database().await;
        start(&pool, Some(&key(21))).await.unwrap();
        let id = add_credential(&pool, "svc_backup", "Zz-rekey-canary").await;
        let before: (String,) = sqlx::query_as("SELECT secret FROM credentials WHERE id = ?")
            .bind(id)
            .fetch_one(&pool)
            .await
            .unwrap();

        // The private key and the credential.
        assert_eq!(change_key(&pool, &key(21), &key(22)).await, Ok(2));
        let after: (String,) = sqlx::query_as("SELECT secret FROM credentials WHERE id = ?")
            .bind(id)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert!(is_sealed(after.0.as_bytes()) && after != before);
        assert!(matches!(
            start(&pool, Some(&key(21))).await,
            Err(SealError::WrongKey { .. })
        ));
        start(&pool, Some(&key(22))).await.unwrap();
        assert_eq!(
            credentials::reveal(&pool, 1, &ann(), id, Via::Page)
                .await
                .unwrap()
                .as_str(),
            "Zz-rekey-canary"
        );
        // A credential that does not open stops a key change whole.
        sqlx::query("UPDATE credentials SET secret = ? WHERE id = ?")
            .bind(&before.0)
            .bind(id)
            .execute(&pool)
            .await
            .unwrap();
        let stored_before = stored(&pool).await;
        assert!(matches!(
            change_key(&pool, &key(22), &key(23)).await,
            Err(SealError::Damaged(_))
        ));
        assert_eq!(stored(&pool).await, stored_before);
    }

    #[tokio::test]
    async fn unsealing_never_writes_a_credential_plain() {
        let pool = database().await;
        plain_secrets(&pool).await;
        start(&pool, Some(&key(24))).await.unwrap();
        add_credential(&pool, "svc_backup", "Zz-unseal-canary").await;
        add_credential(&pool, "admin", "Zz-unseal-canary-2").await;

        // With credentials stored, unseal refuses, says how many there are
        // and what to do, and changes nothing.
        let sealed = stored(&pool).await;
        let refused = unseal(&pool, &key(24)).await;
        assert_eq!(refused, Err(SealError::CredentialsStored(2)));
        let message = refused.unwrap_err().to_string();
        assert!(
            message.contains("2 stored credentials")
                && message.contains("--delete-credentials")
                && message.contains("Nothing was changed"),
            "{message}"
        );
        assert_eq!(stored(&pool).await, sealed);
        assert!(credential_log(&pool).await.is_empty());

        // Asked to, it deletes them, says so in the engagement's activity
        // log, and puts the other five secrets back plain.
        assert_eq!(
            unseal_deleting_credentials(&pool, &key(24)).await,
            Ok((5, 2))
        );
        let (left,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM credentials")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(left, 0);
        assert_eq!(start(&pool, None).await, Ok(Started::Plain));
        let log = credential_log(&pool).await;
        assert_eq!(log.len(), 1);
        assert!(log[0].starts_with("Deleted 2 stored credentials: sealing was turned off"));
        let all = crate::backend::credentials::tests::whole_database(&pool).await;
        assert!(!all.contains("Zz-unseal-canary"));
        // Without any stored, unseal is as it was.
        start(&pool, Some(&key(25))).await.unwrap();
        assert_eq!(unseal(&pool, &key(25)).await, Ok(5));
    }

    #[tokio::test]
    async fn a_lost_key_also_costs_the_stored_credentials() {
        let pool = database().await;
        start(&pool, Some(&key(26))).await.unwrap();
        add_credential(&pool, "svc_backup", "Zz-discard-canary").await;
        assert_eq!(
            discard(&pool).await,
            Ok(Discarded {
                two_step: 0,
                handoffs: 0,
                identity: true,
                credentials: 1
            })
        );
        let (left,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM credentials")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(left, 0);
        let log = credential_log(&pool).await;
        assert_eq!(log.len(), 1);
        assert!(log[0].starts_with("Deleted 1 stored credentials: the secrets key"));
        assert_eq!(start(&pool, None).await, Ok(Started::Plain));
    }

    #[test]
    fn key_files_hold_hex_or_base64() {
        let dir = std::env::temp_dir().join(format!("rfwt-seal-key-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("key");
        let read = |text: &str| {
            std::fs::write(&file, text).unwrap();
            KeySource::from_key_file(&file)
        };
        let bytes: Vec<u8> = (0u8..32).collect();
        let is = |source: Result<KeySource, SealError>| match source {
            Ok(KeySource::Key(k)) => k.as_slice() == bytes.as_slice(),
            _ => false,
        };
        assert!(is(read(&format!("{}\n", hex(&bytes)))));
        assert!(is(read(&format!("  {}\r\n", hex(&bytes).to_uppercase()))));
        // `openssl rand -base64 32` style, padded or not, and URL-safe.
        assert!(is(read("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\n")));
        assert!(is(read("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8")));
        let all_ones = read("__________________________________________8=");
        assert!(matches!(all_ones, Ok(KeySource::Key(k)) if *k == [0xff; 32]));
        // What `secrets keygen` writes reads back.
        assert!(matches!(
            read(&format!("{}\n", new_key_text().unwrap().as_str())),
            Ok(KeySource::Key(_))
        ));
        for bad in [
            "",
            "hunter2",
            &hex(&bytes)[2..],
            "AAECAwQF",
            &"zz".repeat(32),
        ] {
            let Err(SealError::KeyFile(message)) = read(bad) else {
                panic!("a bad key file was accepted");
            };
            // The message names the file, never its contents.
            assert!(message.contains("key") && (bad.len() < 4 || !message.contains(bad)));
        }
        assert!(matches!(
            KeySource::from_key_file(&dir.join("missing")),
            Err(SealError::KeyFile(_))
        ));

        // The two settings: none, one, or an error for both.
        assert!(matches!(KeySource::from_settings(None, None), Ok(None)));
        assert!(matches!(
            KeySource::from_settings(Some(file.clone()), Some("a passphrase".into())),
            Err(SealError::BothSet)
        ));
        std::fs::write(&file, hex(&bytes)).unwrap();
        assert!(matches!(
            KeySource::from_settings(Some(file.clone()), None),
            Ok(Some(KeySource::Key(_)))
        ));
        assert!(matches!(
            KeySource::from_settings(None, Some("a passphrase".into())),
            Ok(Some(KeySource::Passphrase { .. }))
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
