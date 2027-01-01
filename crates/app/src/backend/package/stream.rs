//! The package file written and read in pieces (file version 3), so that a
//! package of many gigabytes needs only a fixed buffer of memory.
//!
//! ```text
//! prelude, not encrypted, 54 or 94 bytes
//!   "RFWTPKG\0"                 magic
//!   u16 BE  3                   file version
//!   u8      1 | 2               lock: 1 passphrase (Argon2id v0x13), 2 key (X25519)
//!   lock 1: u32 BE m_cost (KiB), u32 BE t_cost, u32 BE p_cost, [16] salt
//!   lock 2: [32] sender's one-time X25519 public key,
//!           [32] recipient's X25519 public key
//!   [11]    nonce prefix, random for each package
//!   u32 BE  length of the head that follows, with its tag
//! head
//!   XChaCha20-Poly1305 of an archive (see `archive`) holding manifest.json,
//!   manifest.sig and every JSON entry; the prelude is its associated data
//! files, in the order of the manifest's `files`
//!   each file in pieces of 1 MiB of plaintext (the last one shorter; an
//!   empty file is one empty piece), each piece followed by its 16-byte tag
//! ```
//!
//! The master key is Argon2id of the passphrase (lock 1) or
//! `SHA-256("rfwt-package-v3\0" || shared secret || one-time public key ||
//! recipient public key)` (lock 2). The key everything is encrypted with is
//! `SHA-256("rfwt-package-v3 key\0" || master key || prelude)`, so it is
//! different for every package and changing any byte of the prelude changes
//! it.
//!
//! Every piece is encrypted on its own. Its nonce says where it belongs:
//!
//! ```text
//! [11] nonce prefix | u32 BE segment | u64 BE piece number | u8 last
//! ```
//!
//! Segment 0 is the head (one piece, marked last); segment `n` is the `n`th
//! file. `last` is 1 on the final piece of a segment. A piece that is moved,
//! repeated, dropped, taken from another file or from another package, or
//! whose file was cut short, does not decrypt. There are no lengths between
//! the pieces to trust: how long each file is, and so how many pieces it has
//! and how long the whole package file must be, comes from the signed
//! manifest inside the head.
//!
//! Who made the package is proved by the Ed25519 signature on the manifest,
//! which lists the SHA-256 of every JSON entry and the SHA-256 and length of
//! every file. The reader checks the signature and the entries before it
//! reads the first piece of a file, and each file's SHA-256 once its last
//! piece is in.

use std::io::{Read, Write};

use chacha20poly1305::{
    KeyInit, Tag, XChaCha20Poly1305, XNonce,
    aead::{Aead, AeadInOut, Payload},
};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use super::{
    PackageError, Seal, Unlock,
    crypto::{self, KdfParams, Mode},
};

/// The file version of a package written in pieces.
pub const VERSION: u16 = 3;
/// Plaintext bytes in one piece of a file. Fixed: it is not read from the file.
pub const CHUNK: usize = 1024 * 1024;
const TAG: usize = 16;
const PREFIX: usize = 11;
const LOCK_PASSPHRASE: u8 = 1;
const LOCK_KEY: u8 = 2;
const PRELUDE_PASSPHRASE: usize = 8 + 2 + 1 + 12 + 16 + PREFIX + 4;
const PRELUDE_KEY: usize = 8 + 2 + 1 + 32 + 32 + PREFIX + 4;
const KEY_DOMAIN: &[u8] = b"rfwt-package-v3\0";
const STREAM_DOMAIN: &[u8] = b"rfwt-package-v3 key\0";

/// Largest head: everything of a package that is not an evidence file. It is
/// read whole, so it stays small.
pub const MAX_HEAD_BYTES: usize = 128 * 1024 * 1024;
/// Largest package written in pieces, and largest total of its evidence files.
pub const MAX_PACKAGE_BYTES: u64 = 64 * 1024 * 1024 * 1024;
/// More evidence files than any engagement has; bounds work on hostile input.
pub const MAX_FILES: usize = 1_000_000;

/// Pieces a file of `len` bytes is written in.
pub fn pieces(len: u64) -> u64 {
    len.div_ceil(CHUNK as u64).max(1)
}

/// Bytes a file of `len` bytes takes in the package, with its tags. `None`
/// for a length no package can hold.
pub fn sealed_len(len: u64) -> Option<u64> {
    if len > MAX_PACKAGE_BYTES {
        return None;
    }
    len.checked_add(pieces(len).checked_mul(TAG as u64)?)
}

/// Encrypts and decrypts the pieces of one package.
pub struct Pieces {
    cipher: XChaCha20Poly1305,
    prefix: [u8; PREFIX],
}

impl Pieces {
    fn new(master: &[u8; 32], prelude: &[u8], prefix: [u8; PREFIX]) -> Self {
        let mut h = Sha256::new();
        h.update(STREAM_DOMAIN);
        h.update(master);
        h.update(prelude);
        let key: Zeroizing<[u8; 32]> = Zeroizing::new(h.finalize().into());
        Self {
            cipher: XChaCha20Poly1305::new((&*key).into()),
            prefix,
        }
    }

    fn nonce(&self, segment: u32, piece: u64, last: bool) -> XNonce {
        let mut nonce = [0u8; 24];
        nonce[..PREFIX].copy_from_slice(&self.prefix);
        nonce[PREFIX..PREFIX + 4].copy_from_slice(&segment.to_be_bytes());
        nonce[PREFIX + 4..PREFIX + 12].copy_from_slice(&piece.to_be_bytes());
        nonce[23] = u8::from(last);
        XNonce::from(nonce)
    }

    /// Encrypts `piece` where it lies and returns its tag.
    pub(super) fn seal(
        &self,
        segment: u32,
        number: u64,
        last: bool,
        piece: &mut [u8],
    ) -> Result<Tag, PackageError> {
        self.cipher
            .encrypt_inout_detached(&self.nonce(segment, number, last), &[], piece.into())
            .map_err(|_| PackageError::Internal)
    }

    /// Decrypts `piece` where it lies; fails unless it is exactly the piece
    /// that was written at this place in this package.
    fn open(
        &self,
        segment: u32,
        number: u64,
        last: bool,
        piece: &mut [u8],
        tag: &[u8],
    ) -> Result<(), PackageError> {
        let tag = Tag::try_from(tag).map_err(|_| damaged())?;
        self.cipher
            .decrypt_inout_detached(&self.nonce(segment, number, last), &[], piece.into(), &tag)
            .map_err(|_| damaged())
    }
}

fn damaged() -> PackageError {
    PackageError::Tampered(
        "a part of an evidence file is damaged, was changed, or is not where it belongs".into(),
    )
}

fn cut_short() -> PackageError {
    PackageError::Tampered("the file ends before the package does; it was cut short".into())
}

/// The prelude and the encrypted head of a new package, and what encrypts
/// its files.
pub fn begin(seal: Seal<'_>, head: &[u8]) -> Result<(Vec<u8>, Pieces), PackageError> {
    if head.len() > MAX_HEAD_BYTES {
        return Err(PackageError::Invalid(format!(
            "The engagement's findings, notes and logs are too large for one package (limit {} \
             MB without evidence files).",
            MAX_HEAD_BYTES / (1024 * 1024)
        )));
    }
    let mut prefix = [0u8; PREFIX];
    getrandom::fill(&mut prefix).map_err(|_| PackageError::Internal)?;
    let mut prelude = Vec::with_capacity(PRELUDE_KEY);
    prelude.extend_from_slice(crypto::MAGIC);
    prelude.extend_from_slice(&VERSION.to_be_bytes());
    let master: Zeroizing<[u8; 32]> = match seal {
        Seal::Passphrase {
            passphrase,
            params,
            random,
        } => {
            if passphrase.chars().count() < crypto::MIN_PASSPHRASE {
                return Err(PackageError::Invalid(format!(
                    "Use a passphrase of at least {} characters.",
                    crypto::MIN_PASSPHRASE
                )));
            }
            prelude.push(LOCK_PASSPHRASE);
            prelude.extend_from_slice(&params.m_cost_kib.to_be_bytes());
            prelude.extend_from_slice(&params.t_cost.to_be_bytes());
            prelude.extend_from_slice(&params.p_cost.to_be_bytes());
            prelude.extend_from_slice(&random.salt);
            Zeroizing::new(crypto::derive_key(passphrase, &random.salt, params)?)
        }
        Seal::Recipient(recipient_ed25519) => {
            let recipient = crypto::x25519_public(recipient_ed25519)?;
            let mut secret = Zeroizing::new([0u8; 32]);
            getrandom::fill(&mut *secret).map_err(|_| PackageError::Internal)?;
            let one_time = StaticSecret::from(*secret);
            let one_time_public = PublicKey::from(&one_time).to_bytes();
            let shared = one_time.diffie_hellman(&PublicKey::from(recipient));
            // A key that forces the same shared secret for everyone is not a key.
            if !shared.was_contributory() {
                return Err(PackageError::format("bad recipient key"));
            }
            prelude.push(LOCK_KEY);
            prelude.extend_from_slice(&one_time_public);
            prelude.extend_from_slice(&recipient);
            Zeroizing::new(master_key(shared.as_bytes(), &one_time_public, &recipient))
        }
    };
    prelude.extend_from_slice(&prefix);
    let head_len = u32::try_from(head.len() + TAG).map_err(|_| PackageError::Internal)?;
    prelude.extend_from_slice(&head_len.to_be_bytes());

    let pieces = Pieces::new(&master, &prelude, prefix);
    let sealed = pieces
        .cipher
        .encrypt(
            &pieces.nonce(0, 0, true),
            Payload {
                msg: head,
                aad: &prelude,
            },
        )
        .map_err(|_| PackageError::Internal)?;
    let mut out = prelude;
    out.extend_from_slice(&sealed);
    Ok((out, pieces))
}

fn master_key(shared: &[u8; 32], one_time: &[u8; 32], recipient: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(KEY_DOMAIN);
    h.update(shared);
    h.update(one_time);
    h.update(recipient);
    h.finalize().into()
}

/// Why a file could not be written into a package.
pub enum WriteError {
    /// The file to read is shorter or longer than the manifest says.
    Length,
    /// Reading the evidence file failed.
    Source(std::io::Error),
    /// Writing the package failed.
    Sink(std::io::Error),
    Package(PackageError),
}

/// Fills `buf` from `src`; fewer bytes only at the end of `src`.
fn fill(src: &mut impl Read, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut got = 0;
    while got < buf.len() {
        match src.read(&mut buf[got..]) {
            Ok(0) => break,
            Ok(n) => got += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(got)
}

/// Writes segment `segment`: the `len` bytes of `src` in encrypted pieces.
/// Returns the SHA-256 of what was read, for the caller to compare with the
/// manifest. `buf` is the one buffer this needs; it is resized as required.
pub fn write_file(
    pieces: &Pieces,
    segment: u32,
    len: u64,
    src: &mut impl Read,
    out: &mut impl Write,
    buf: &mut Vec<u8>,
) -> Result<[u8; 32], WriteError> {
    buf.resize(CHUNK, 0);
    let mut hash = Sha256::new();
    let mut left = len;
    let mut number = 0u64;
    loop {
        let want = left.min(CHUNK as u64) as usize;
        let got = fill(src, &mut buf[..want]).map_err(WriteError::Source)?;
        if got != want {
            return Err(WriteError::Length);
        }
        left -= want as u64;
        let last = left == 0;
        hash.update(&buf[..want]);
        let tag = pieces
            .seal(segment, number, last, &mut buf[..want])
            .map_err(WriteError::Package)?;
        out.write_all(&buf[..want]).map_err(WriteError::Sink)?;
        out.write_all(&tag).map_err(WriteError::Sink)?;
        number += 1;
        if last {
            break;
        }
    }
    // A file that grew since its length was read must not pass as its start.
    let mut one = [0u8; 1];
    if fill(src, &mut one).map_err(WriteError::Source)? != 0 {
        return Err(WriteError::Length);
    }
    Ok(hash.finalize().into())
}

/// The start of a package file as read, before anything is decrypted.
pub struct Prelude {
    bytes: Vec<u8>,
    lock: Lock,
    prefix: [u8; PREFIX],
    /// The encrypted head, with its tag.
    head: Vec<u8>,
}

enum Lock {
    Passphrase {
        params: KdfParams,
        salt: [u8; 16],
    },
    Key {
        one_time: [u8; 32],
        recipient: [u8; 32],
    },
}

impl Prelude {
    pub fn mode(&self) -> Mode {
        match self.lock {
            Lock::Passphrase { .. } => Mode::Passphrase,
            Lock::Key { .. } => Mode::Key,
        }
    }

    /// Bytes of the package file up to the first evidence file.
    pub fn size(&self) -> u64 {
        (self.bytes.len() + self.head.len()) as u64
    }
}

fn exact(r: &mut impl Read, buf: &mut [u8]) -> Result<(), PackageError> {
    match fill(r, buf) {
        Ok(n) if n == buf.len() => Ok(()),
        Ok(_) => Err(cut_short()),
        Err(e) => Err(read_error(e)),
    }
}

fn read_error(e: std::io::Error) -> PackageError {
    eprintln!("package file: {e}");
    PackageError::Invalid("The package file could not be read.".into())
}

/// Reads the prelude and the encrypted head. `size` is the length of the
/// whole file where it is known: a head longer than the file is refused
/// before any memory is set aside for it.
pub fn read_prelude(r: &mut impl Read, size: Option<u64>) -> Result<Prelude, PackageError> {
    let mut bytes = vec![0u8; 11];
    match fill(r, &mut bytes) {
        Ok(11) => {}
        Ok(_) => return Err(PackageError::format("not an RFWT package")),
        Err(e) => return Err(read_error(e)),
    }
    if &bytes[..8] != crypto::MAGIC {
        return Err(PackageError::format("not an RFWT package"));
    }
    let version = u16::from_be_bytes([bytes[8], bytes[9]]);
    if version != VERSION {
        return Err(PackageError::format(format!(
            "package format {version} is not supported by this version of RFWT"
        )));
    }
    let rest = match bytes[10] {
        LOCK_PASSPHRASE => PRELUDE_PASSPHRASE - 11,
        LOCK_KEY => PRELUDE_KEY - 11,
        _ => return Err(PackageError::format("unknown key derivation")),
    };
    bytes.resize(11 + rest, 0);
    exact(r, &mut bytes[11..])?;
    let at = |i: usize, n: usize| &bytes[i..i + n];
    let u32_at = |i: usize| u32::from_be_bytes(at(i, 4).try_into().expect("4 bytes"));
    let (lock, after) = if bytes[10] == LOCK_PASSPHRASE {
        let params = KdfParams {
            m_cost_kib: u32_at(11),
            t_cost: u32_at(15),
            p_cost: u32_at(19),
        };
        if !params.within_limits() {
            return Err(PackageError::format("key derivation settings out of range"));
        }
        (
            Lock::Passphrase {
                params,
                salt: at(23, 16).try_into().expect("16 bytes"),
            },
            39,
        )
    } else {
        (
            Lock::Key {
                one_time: at(11, 32).try_into().expect("32 bytes"),
                recipient: at(43, 32).try_into().expect("32 bytes"),
            },
            75,
        )
    };
    let prefix: [u8; PREFIX] = at(after, PREFIX).try_into().expect("11 bytes");
    let head_len = u32_at(after + PREFIX) as usize;
    if !(TAG..=MAX_HEAD_BYTES + TAG).contains(&head_len) {
        return Err(PackageError::format("the package's head is out of range"));
    }
    if size.is_some_and(|size| size < (bytes.len() + head_len) as u64) {
        return Err(cut_short());
    }
    // Grows as bytes arrive, so a length that lies costs nothing.
    let mut head = Vec::new();
    match r.take(head_len as u64).read_to_end(&mut head) {
        Ok(n) if n == head_len => {}
        Ok(_) => return Err(cut_short()),
        Err(e) => return Err(read_error(e)),
    }
    Ok(Prelude {
        bytes,
        lock,
        prefix,
        head,
    })
}

/// Decrypts the head. A wrong passphrase or key and a changed prelude or
/// head look the same on purpose. Nothing of the files is touched.
pub fn open_head(
    prelude: &Prelude,
    unlock: &Unlock<'_>,
) -> Result<(Vec<u8>, Pieces), PackageError> {
    let master: Zeroizing<[u8; 32]> = match (&prelude.lock, unlock) {
        (Lock::Passphrase { params, salt }, Unlock::Passphrase(passphrase)) => {
            Zeroizing::new(crypto::derive_key(passphrase, salt, *params)?)
        }
        (
            Lock::Key {
                one_time,
                recipient,
            },
            Unlock::Key(key),
        ) => {
            let ours = crypto::x25519_public(&key.verifying_key().to_bytes())?;
            if *recipient != ours {
                return Err(PackageError::Invalid(
                    "This file was made for another RFWT, not this one.".into(),
                ));
            }
            let secret = StaticSecret::from(key.to_scalar_bytes());
            let shared = secret.diffie_hellman(&PublicKey::from(*one_time));
            if !shared.was_contributory() {
                return Err(PackageError::WrongPassphraseOrDamaged);
            }
            Zeroizing::new(master_key(shared.as_bytes(), one_time, recipient))
        }
        (Lock::Key { .. }, Unlock::Passphrase(_)) => {
            return Err(PackageError::Invalid(
                "This file is encrypted to an RFWT's key and has no passphrase. Import it in the \
                 RFWT it was made for."
                    .into(),
            ));
        }
        (Lock::Passphrase { .. }, Unlock::Key(_)) => {
            return Err(PackageError::format("not a package encrypted to a key"));
        }
    };
    let pieces = Pieces::new(&master, &prelude.bytes, prelude.prefix);
    let head = pieces
        .cipher
        .decrypt(
            &pieces.nonce(0, 0, true),
            Payload {
                msg: &prelude.head,
                aad: &prelude.bytes,
            },
        )
        .map_err(|_| PackageError::WrongPassphraseOrDamaged)?;
    Ok((head, pieces))
}

/// Reads segment `segment`, a file of `len` bytes, and writes its plaintext
/// to `out`. Returns the SHA-256 of what was written, for the caller to
/// compare with the signed manifest. `buf` is the one buffer this needs.
pub fn read_file(
    pieces: &Pieces,
    segment: u32,
    len: u64,
    r: &mut impl Read,
    out: &mut impl Write,
    buf: &mut Vec<u8>,
) -> Result<[u8; 32], PackageError> {
    buf.resize(CHUNK + TAG, 0);
    let mut hash = Sha256::new();
    let mut left = len;
    let mut number = 0u64;
    loop {
        let want = left.min(CHUNK as u64) as usize;
        exact(r, &mut buf[..want + TAG])?;
        left -= want as u64;
        let last = left == 0;
        let (piece, tag) = buf[..want + TAG].split_at_mut(want);
        pieces.open(segment, number, last, piece, tag)?;
        hash.update(&*piece);
        out.write_all(piece).map_err(|e| {
            eprintln!("unpacking a package: {e}");
            if e.kind() == std::io::ErrorKind::StorageFull {
                PackageError::Invalid(super::disk::MSG_DISK_FULL.into())
            } else {
                PackageError::Invalid(
                    "Could not write the package's files to the files folder.".into(),
                )
            }
        })?;
        number += 1;
        if last {
            return Ok(hash.finalize().into());
        }
    }
}

/// After the last file: the package file must end here.
pub fn end(r: &mut impl Read) -> Result<(), PackageError> {
    let mut one = [0u8; 1];
    match fill(r, &mut one) {
        Ok(0) => Ok(()),
        Ok(_) => Err(PackageError::Tampered(
            "the file goes on after the package ends".into(),
        )),
        Err(e) => Err(read_error(e)),
    }
}
