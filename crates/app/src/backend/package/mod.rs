//! Engagement packages: one engagement in one signed, encrypted file, for
//! moving work between RFWT instances without a server
//! (docs/offline-field-mode-design.md, sections 5.2–5.4).
//!
//! Layers, outside in:
//! 1. [`crypto`]: passphrase encryption of the whole file.
//! 2. [`archive`]: named entries.
//! 3. `manifest.json`, signed by the making instance's Ed25519 key in
//!    `manifest.sig`, listing the SHA-256 of every other entry and the head
//!    of every activity chain.
//! 4. JSON entries keyed by UUIDs, and `blobs/<sha256>` for screenshots.
//!
//! That is the file as it was first made (file versions 1 and 2), built and
//! read whole in memory. [`stream`] is the file written and read in pieces
//! (file version 3): the same manifest, signature and JSON entries in an
//! encrypted head, then each evidence file in encrypted pieces, so a package
//! of many gigabytes needs a fixed buffer. Both are read; which one is
//! written is decided in [`collect`].
//!
//! [`build`] and [`open`] are pure functions; [`collect`] reads an engagement
//! from the database and [`history`] checks a package against what this
//! instance already holds.

pub mod archive;
pub mod collect;
pub mod crypto;
pub mod disk;
pub mod history;
pub mod import;
pub mod pairing;
pub mod stream;

use std::{
    collections::{BTreeMap, BTreeSet},
    io::{Read, Write},
    path::{Path, PathBuf},
};

use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::{
    activity::{ChainFields, entry_hash},
    hex,
    identity::fingerprint,
};
pub use crypto::{KdfParams, Randomness};

/// Value of [`Manifest::format`]; bumped when entries change meaning.
pub const FORMAT: &str = "rfwt-package/1";
/// The format of a package that leaves evidence files out. An RFWT from
/// before that existed reads only [`FORMAT`] and says so, instead of
/// calling the file tampered because files are missing.
pub const FORMAT_LEFT_OUT: &str = "rfwt-package/2";
/// The format of a package written in pieces ([`stream`]): its manifest
/// lists the evidence files with their lengths in `files`, and they follow
/// the head instead of being entries. Files may be left out in it too.
pub const FORMAT_PIECES: &str = "rfwt-package/3";
/// The newest file version this RFWT reads. Every package made from the
/// database says so in its manifest (`reads`), which is how the other side
/// learns that it may answer in pieces.
pub const READS: u32 = stream::VERSION as u32;
/// Conventional file extension.
pub const EXTENSION: &str = "rfwtpkg";

/// Largest package in the file versions that are held in memory (1 and 2).
/// A package written in pieces is limited by [`MAX_PACKAGE_BYTES`] instead.
pub const MAX_WHOLE_BYTES: usize = 512 * 1024 * 1024;
/// Kept free in a package held in memory for everything that is not an
/// evidence file.
pub const WHOLE_HEADROOM: usize = 32 * 1024 * 1024;
/// Largest package written in pieces, and largest total of its evidence
/// files. What is not an evidence file is limited by
/// [`stream::MAX_HEAD_BYTES`].
pub const MAX_PACKAGE_BYTES: u64 = stream::MAX_PACKAGE_BYTES;
/// Largest package file the pages take in one upload, unless
/// `RFWT_MAX_PACKAGE_GB` says otherwise.
const DEFAULT_UPLOAD_GB: u64 = 8;

/// The largest package file accepted as an upload for one engagement:
/// `RFWT_MAX_PACKAGE_GB` (1 to 64), 8 GB unless set. It bounds what one
/// signed-in person can put on this RFWT's disk with an upload; the free
/// space is checked as well.
pub fn max_upload_bytes() -> u64 {
    std::env::var("RFWT_MAX_PACKAGE_GB")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(DEFAULT_UPLOAD_GB)
        .clamp(1, MAX_PACKAGE_BYTES / (1024 * 1024 * 1024))
        * 1024
        * 1024
        * 1024
}

/// A redacted copy and the screenshot it was made from are compared in
/// memory; neither may be larger than the largest evidence file RFWT takes.
pub(crate) const MAX_IMAGE_BYTES: u64 = 200 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PackageError {
    /// Not a package, or a package this version cannot read.
    Format(String),
    /// Authentication failed: the passphrase is wrong or the file was changed.
    WrongPassphraseOrDamaged,
    /// Decrypted, but its content does not match its signed manifest.
    Tampered(String),
    /// Valid, but conflicts with what this instance already holds.
    Rejected(String),
    /// Valid, but it leaves out an evidence file (named here by its
    /// evidence title) that this RFWT turned out not to have, or no longer
    /// has intact. The sender must send again with every file included.
    MissingFile(String),
    /// A problem with the request (passphrase too short, unknown engagement).
    Invalid(String),
    /// Valid, but signed by an RFWT seen for the first time: a person must
    /// compare this fingerprint (its instance id) with the sender first.
    Unconfirmed(String),
    /// Details are logged.
    Internal,
}

impl PackageError {
    pub fn format(msg: impl Into<String>) -> Self {
        Self::Format(msg.into())
    }
    fn tampered(msg: impl Into<String>) -> Self {
        Self::Tampered(msg.into())
    }
}

impl std::fmt::Display for PackageError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Format(m) => write!(f, "Not a usable package: {m}"),
            Self::WrongPassphraseOrDamaged => {
                f.write_str("Wrong passphrase, or the file was damaged or altered.")
            }
            Self::Tampered(m) => write!(f, "Package content does not match its signature: {m}"),
            Self::Rejected(m) => write!(f, "Package refused: {m}"),
            Self::MissingFile(title) => write!(
                f,
                "Package refused: the sender left out the file of \"{title}\" because this RFWT \
                 should already have it, but it does not. Ask them to send again with every \
                 file included"
            ),
            Self::Invalid(m) => f.write_str(m),
            Self::Unconfirmed(id) => write!(
                f,
                "First package from the RFWT with fingerprint {id}. Confirm the fingerprint with \
                 the sender, then import again."
            ),
            Self::Internal => f.write_str(
                "RFWT could not finish that because of an internal error. Try again; if it keeps \
                 failing, tell whoever runs this RFWT what you were doing and when.",
            ),
        }
    }
}

impl std::error::Error for PackageError {}

impl From<sqlx::Error> for PackageError {
    fn from(e: sqlx::Error) -> Self {
        eprintln!("database error: {e}");
        Self::Internal
    }
}

impl From<super::AppError> for PackageError {
    fn from(e: super::AppError) -> Self {
        match e {
            super::AppError::Invalid(m) => Self::Invalid(m),
            super::AppError::NotFound => Self::Invalid("That engagement does not exist.".into()),
            _ => Self::Internal,
        }
    }
}

// Manifest ------------------------------------------------------------------

#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    /// PM to pentester: sets up or updates the engagement on a field instance.
    Issue,
    /// Pentester to PM: the day's work.
    Return,
    /// Pentester to PM: the last return; the field copy locks after it.
    Final,
}

impl Kind {
    pub fn key(self) -> &'static str {
        match self {
            Kind::Issue => "issue",
            Kind::Return => "return",
            Kind::Final => "final",
        }
    }
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct Signer {
    pub instance_id: String,
    /// Ed25519 public key, hex.
    pub public_key: String,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ChainHead {
    pub instance_id: String,
    pub lseq: i64,
    pub hash: String,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    pub format: String,
    pub kind: Kind,
    pub engagement_uuid: String,
    pub engagement_name: String,
    pub signer: Signer,
    /// 1 for the signer's first package on this engagement, then 2, 3...
    pub seq: i64,
    /// The signer's previous package on this engagement.
    pub parent_id: Option<String>,
    pub app_version: String,
    pub schema_version: i64,
    pub created_at: String,
    /// SHA-256 (hex) of every entry except the manifest and its signature.
    pub entries: BTreeMap<String, String>,
    /// Head of every activity chain in the package, sorted.
    pub chains: Vec<ChainHead>,
    /// One-code handoff (see [`pairing`]). Absent in packages that do not use
    /// it, so those keep their exact bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pairing: Option<Pairing>,
    /// SHA-256 of evidence files left out because the receiver already has
    /// them (sorted). The evidence itself is still listed; only the file's
    /// bytes are missing. Empty, and absent, in a package that carries
    /// every file.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub omitted: Vec<String>,
    /// In a package written in pieces ([`FORMAT_PIECES`]): the evidence
    /// files it carries, in the order they follow the head, each with its
    /// SHA-256 and length. Absent in the other formats, where files are
    /// entries.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub files: Vec<FileEntry>,
    /// The newest file version the RFWT that made this package reads
    /// ([`READS`]). Absent in packages from before packages were written in
    /// pieces; an older RFWT ignores it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reads: Option<u32>,
}

/// One evidence file of a package written in pieces.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct FileEntry {
    pub sha256: String,
    pub len: u64,
}

/// An evidence file on disk: one this RFWT holds, when a package is made, or
/// one unpacked from a package and checked against its signed manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileRef {
    pub path: PathBuf,
    pub len: u64,
}

/// What a one-code handoff adds to a manifest.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq, Default)]
pub struct Pairing {
    /// In the PM's first file for a person: the one-time secret, 32 bytes hex.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret: Option<String>,
    /// In the PM's first file for a person: who it is for (username).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub for_user: Option<String>,
    /// In a return: proof that the signer holds the secret (see
    /// [`pairing::proof`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proof: Option<String>,
}

// Content -------------------------------------------------------------------
// Everything is keyed by UUID; local integer ids never leave the instance.
// Users appear only as `people`: no password hashes, no admin flags.

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct Person {
    pub uuid: String,
    pub username: String,
    pub display_name: String,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct Member {
    pub user_uuid: String,
    pub role: String,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct CustomField {
    pub uuid: String,
    pub key: String,
    pub label: String,
    pub field_type: String,
    pub required: bool,
    pub placeholder: String,
    pub help_text: String,
    pub sort_order: i64,
    pub value: String,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct EngagementData {
    pub uuid: String,
    pub name: String,
    pub client: String,
    pub kind: String,
    pub starts_on: String,
    pub ends_on: String,
    pub status: String,
    pub scope: String,
    pub created_at: String,
    pub members: Vec<Member>,
    pub custom_fields: Vec<CustomField>,
    pub people: Vec<Person>,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct FindingData {
    pub uuid: String,
    pub title: String,
    pub severity: String,
    pub target: String,
    pub description: String,
    pub impact: String,
    pub remediation: String,
    pub refs: String,
    pub cvss_vector: String,
    pub checklist_ref: Option<String>,
    pub created_by: String,
    pub created_at: String,
    pub updated_at: String,
    /// Instance that owns this row (only it changes or deletes it). Empty in
    /// packages from before owners were recorded: the signer.
    #[serde(default)]
    pub origin: String,
    /// The PM's review: pending, approved or changes_requested.
    #[serde(default = "pending")]
    pub review_state: String,
    #[serde(default)]
    pub review_note: String,
    /// Retest status: a `FixStatus` key.
    #[serde(default = "pending_fix")]
    pub fix_status: String,
    #[serde(default)]
    pub retest_note: String,
    #[serde(default)]
    pub retested_on: Option<String>,
}

fn pending() -> String {
    "pending".into()
}

fn pending_fix() -> String {
    "pending_fix".into()
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct EvidenceLinkData {
    pub uuid: String,
    pub finding_uuid: Option<String>,
    pub checklist_item_uuid: Option<String>,
    pub created_by: Option<String>,
    pub created_at: String,
    /// Instance that owns this row (only it changes or deletes it). Empty in
    /// packages from before owners were recorded: the signer.
    #[serde(default)]
    pub origin: String,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct EvidenceData {
    pub uuid: String,
    pub kind: String,
    pub title: String,
    pub body: String,
    pub body2: String,
    pub original_name: Option<String>,
    pub mime: Option<String>,
    /// For screenshots, also the name of the blob entry.
    pub sha256: String,
    pub created_by: String,
    pub created_at: String,
    pub links: Vec<EvidenceLinkData>,
    /// Instance that owns this row (only it changes or deletes it). Empty in
    /// packages from before owners were recorded: the signer.
    #[serde(default)]
    pub origin: String,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct ChecklistCommentData {
    pub uuid: String,
    pub user_uuid: String,
    pub body: String,
    pub created_at: String,
    /// Instance that owns this row (only it changes or deletes it). Empty in
    /// packages from before owners were recorded: the signer.
    #[serde(default)]
    pub origin: String,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct ChecklistItemData {
    pub uuid: String,
    pub position: i64,
    pub source: String,
    #[serde(rename = "ref")]
    pub item_ref: String,
    pub category: String,
    pub title: String,
    pub status: String,
    pub note: String,
    pub updated_by: Option<String>,
    pub updated_at: Option<String>,
    pub comments: Vec<ChecklistCommentData>,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct OplogData {
    pub uuid: String,
    pub at: String,
    pub operator_uuid: Option<String>,
    pub operator: String,
    pub source: String,
    pub destination: String,
    pub user_context: String,
    pub tool: String,
    pub command: String,
    pub output: String,
    pub note: String,
    pub finding_uuid: Option<String>,
    pub created_at: String,
    /// Instance that owns this row (only it changes or deletes it). Empty in
    /// packages from before owners were recorded: the signer.
    #[serde(default)]
    pub origin: String,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct CleanupData {
    pub uuid: String,
    pub kind: String,
    pub location: String,
    pub detail: String,
    pub status: String,
    pub note: String,
    pub added_by: String,
    pub created_at: String,
    pub updated_at: String,
    pub origin: String,
}

/// Who a finding is assigned to, in `assignees.json`. PM-owned: a field copy
/// takes the set from the PM's issue package as a whole and never sends it
/// back.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct AssigneeData {
    pub finding_uuid: String,
    pub user_uuid: String,
    pub assigned_by: Option<String>,
    pub assigned_at: String,
    /// Instance that owns the assignment: the PM's RFWT.
    pub origin: String,
}

// Redaction ----------------------------------------------------------------

/// A redacted copy of text evidence, in `redactions.json`. The original text
/// and hash always travel in `evidence.json`; this adds the derived copy.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct RedactionData {
    pub uuid: String,
    pub evidence_uuid: String,
    pub body: String,
    pub body2: String,
    pub original_sha256: String,
    pub redacted_sha256: String,
    /// Offsets into the original; never the removed text.
    pub spans: Vec<crate::redact::Span>,
    pub created_by: String,
    pub created_at: String,
    /// Instance that owns this row (only it changes or deletes it).
    #[serde(default)]
    pub origin: String,
    /// Set for the redacted copy of a screenshot: the copy is the file
    /// `blobs/<redacted_sha256>`, and `body`, `body2` and `spans` are empty.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image: Option<RedactionImageData>,
}

/// What is recorded about the redacted copy of a screenshot.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct RedactionImageData {
    pub mime: String,
    /// The boxes drawn over the original, in its pixels.
    pub regions: Vec<crate::model::Region>,
}

// Taxonomy -------------------------------------------------------------

/// One CWE id or ATT&CK technique id on a finding or an operation log entry,
/// in `taxonomy.json`. Owned, like other rows, by the instance that added it.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct TaxonomyData {
    /// `finding` or `oplog`.
    pub parent: String,
    /// The uuid of that finding or log entry.
    pub uuid: String,
    /// `cwe` or `attack`.
    pub kind: String,
    /// `CWE-79` or `T1059.001`.
    pub id: String,
    pub origin: String,
}

// Scope ----------------------------------------------------------------

/// The rules of engagement, in `scope.json`. PM-owned: replaced as a whole.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq, Default)]
pub struct ScopeData {
    pub rules: String,
    pub entries: Vec<ScopeEntryData>,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct ScopeEntryData {
    pub section: String,
    pub value: String,
    pub detail: String,
    pub note: String,
    pub added_by: String,
    pub created_at: String,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct ActivityData {
    pub uuid: String,
    pub instance_id: String,
    pub lseq: i64,
    pub at: String,
    pub actor: String,
    pub action: String,
    pub summary: String,
    pub prev_hash: String,
    pub hash: String,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct FindingTemplateData {
    pub uuid: String,
    pub title: String,
    pub severity: String,
    pub cvss_vector: String,
    pub description: String,
    pub impact: String,
    pub remediation: String,
    pub refs: String,
    pub updated_at: String,
}

// Assets ----------------------------------------------------------------

/// The asset inventory, in `assets.json`. Each asset and each link to a
/// finding has an owner, like the rows of the other lists.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq, Default)]
pub struct AssetsData {
    pub assets: Vec<AssetData>,
    pub links: Vec<AssetLinkData>,
    /// Evidence and log entries a person linked to an asset. Absent in
    /// packages made before these links existed, and when there are none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence_links: Vec<AssetRowLinkData>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub oplog_links: Vec<AssetRowLinkData>,
}

/// A link between a piece of evidence or a log entry (`row`, its uuid) and
/// an asset.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct AssetRowLinkData {
    pub row: String,
    pub asset: String,
    pub origin: String,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct AssetData {
    pub uuid: String,
    pub name: String,
    pub kind: String,
    /// One address per line.
    pub addresses: String,
    pub notes: String,
    pub added_by: String,
    pub created_at: String,
    pub updated_at: String,
    pub origin: String,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct AssetLinkData {
    pub finding: String,
    pub asset: String,
    pub origin: String,
}

// Infrastructure ---------------------------------------------------------

/// A redirector, domain, C2 server, implant or other piece of the team's own
/// infrastructure, in `infrastructure.json`. Each has an owner, like the
/// rows of the other lists.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct InfrastructureData {
    pub uuid: String,
    pub kind: String,
    pub name: String,
    pub address: String,
    pub status: String,
    pub notes: String,
    /// The uuid of the asset an implant runs on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asset: Option<String>,
    pub added_by: String,
    pub created_at: String,
    pub updated_at: String,
    pub origin: String,
}

// Credentials -----------------------------------------------------------

/// A stored credential, in `credentials.json`, with its secret value. A
/// package is always encrypted, to the receiving RFWT or with a passphrase,
/// so the secret travels inside that and is in no file as plain text. The
/// receiver seals it again with its own secrets key; a receiver that does
/// not seal its secrets leaves the entries out and says so. Each entry has
/// an owner, like the rows of the other lists.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct CredentialData {
    pub uuid: String,
    pub kind: String,
    pub system: String,
    pub account: String,
    pub secret: String,
    pub found: String,
    pub status: String,
    pub notes: String,
    /// The uuid of the asset it is for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asset: Option<String>,
    pub added_by: String,
    pub created_at: String,
    pub updated_at: String,
    pub origin: String,
}

impl std::fmt::Debug for CredentialData {
    /// Everything but the secret, so printing a package does not show one.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CredentialData")
            .field("uuid", &self.uuid)
            .field("kind", &self.kind)
            .field("system", &self.system)
            .field("account", &self.account)
            .field("secret", &"(not shown)")
            .field("status", &self.status)
            .field("origin", &self.origin)
            .finish_non_exhaustive()
    }
}

/// Everything a package carries about one engagement.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Contents {
    pub engagement: Option<EngagementData>,
    pub findings: Vec<FindingData>,
    pub evidence: Vec<EvidenceData>,
    pub checklist: Vec<ChecklistItemData>,
    pub oplog: Vec<OplogData>,
    /// In `cleanup.json`, written only when there is something to carry.
    pub cleanup: Vec<CleanupData>,
    /// In `assignees.json`, written only when there is something to carry.
    pub assignees: Vec<AssigneeData>,
    /// In `redactions.json`, written only when there is something to carry.
    pub redactions: Vec<RedactionData>,
    /// In `scope.json`, written only when there is something to carry.
    pub scope: ScopeData,
    /// In `assets.json`, written only when there is something to carry.
    pub assets: AssetsData,
    /// In `infrastructure.json`, written only when there is something to
    /// carry. An RFWT from before this list existed refuses a package that
    /// has the entry, whole, as it does any entry it does not know.
    pub infrastructure: Vec<InfrastructureData>,
    /// In `credentials.json`, written only when there is something to
    /// carry. An RFWT from before the credential store existed refuses a
    /// package that has the entry, whole, as it does any entry it does not
    /// know.
    pub credentials: Vec<CredentialData>,
    /// In `taxonomy.json`, written only when there is something to carry.
    pub taxonomy: Vec<TaxonomyData>,
    pub activity: Vec<ActivityData>,
    /// The finding library; filled in issue packages only.
    pub library: Vec<FindingTemplateData>,
    /// Screenshot bytes by SHA-256 (hex).
    pub blobs: BTreeMap<String, Vec<u8>>,
    /// Evidence files that stay on disk, by SHA-256 (hex): the same as
    /// `blobs`, for files too large to hold. A file is in one of the two.
    pub files: BTreeMap<String, FileRef>,
}

impl Contents {
    fn engagement(&self) -> Result<&EngagementData, PackageError> {
        self.engagement
            .as_ref()
            .ok_or_else(|| PackageError::format("no engagement"))
    }

    /// Whether the package carries the evidence file with this SHA-256.
    pub fn has_file(&self, sha: &str) -> bool {
        self.blobs.contains_key(sha) || self.files.contains_key(sha)
    }

    /// How many evidence files the package carries.
    pub fn file_count(&self) -> usize {
        self.blobs.len() + self.files.len()
    }

    /// The title of the evidence a file belongs to, for messages.
    fn title_of(&self, sha: &str) -> String {
        self.evidence
            .iter()
            .find(|e| e.sha256 == sha)
            .map_or_else(|| "a redacted screenshot".to_owned(), |e| e.title.clone())
    }
}

/// Reads a file of at most `limit` bytes whole and checks it against `sha`.
/// `None` when it cannot be read, is larger, or is not that file.
pub(crate) fn read_checked(path: &Path, sha: &str, limit: u64) -> Option<Vec<u8>> {
    let len = std::fs::metadata(path).ok()?.len();
    if len > limit {
        return None;
    }
    let bytes = std::fs::read(path).ok()?;
    (sha256_hex(&bytes) == sha).then_some(bytes)
}

/// The SHA-256 (hex) and length of a file, read through a fixed buffer.
pub(crate) fn hash_file(path: &Path) -> std::io::Result<(String, u64)> {
    let mut file = std::fs::File::open(path)?;
    let mut hash = Sha256::new();
    let mut buf = vec![0u8; 256 * 1024];
    let mut len = 0u64;
    loop {
        match file.read(&mut buf) {
            Ok(0) => return Ok((hex(&hash.finalize()), len)),
            Ok(n) => {
                hash.update(&buf[..n]);
                len += n as u64;
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
}

const JSON_ENTRIES: [&str; 7] = [
    "engagement.json",
    "findings.json",
    "evidence.json",
    "checklist.json",
    "oplog.json",
    "activity.json",
    "library.json",
];

fn sha256_hex(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

fn to_json<T: Serialize>(value: &T) -> Result<Vec<u8>, PackageError> {
    serde_json::to_vec_pretty(value).map_err(|e| {
        eprintln!("package serialization failed: {e}");
        PackageError::Internal
    })
}

fn from_json<T: for<'de> Deserialize<'de>>(name: &str, bytes: &[u8]) -> Result<T, PackageError> {
    serde_json::from_slice(bytes).map_err(|e| PackageError::format(format!("{name}: {e}")))
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect()
}

fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Groups activity by instance, checks each chain from entry 1, and returns
/// the heads, sorted.
fn chain_heads(
    engagement_uuid: &str,
    activity: &[ActivityData],
) -> Result<Vec<ChainHead>, PackageError> {
    let mut by_instance: BTreeMap<&str, Vec<&ActivityData>> = BTreeMap::new();
    for a in activity {
        by_instance.entry(&a.instance_id).or_default().push(a);
    }
    let mut heads = Vec::new();
    for (instance, mut entries) in by_instance {
        entries.sort_by_key(|a| a.lseq);
        let mut prev = String::new();
        for (i, a) in entries.iter().enumerate() {
            let expected = i as i64 + 1;
            if a.lseq != expected {
                return Err(PackageError::tampered(format!(
                    "activity chain of {instance}: entry {} found where {expected} was expected",
                    a.lseq
                )));
            }
            if a.prev_hash != prev {
                return Err(PackageError::tampered(format!(
                    "activity chain of {instance}: entry {expected} does not link to the one before"
                )));
            }
            let hash = entry_hash(&ChainFields {
                engagement_uuid,
                uuid: &a.uuid,
                instance_id: &a.instance_id,
                lseq: a.lseq,
                at: &a.at,
                actor: &a.actor,
                action: &a.action,
                summary: &a.summary,
                prev_hash: &a.prev_hash,
            });
            if hash != a.hash {
                return Err(PackageError::tampered(format!(
                    "activity chain of {instance}: entry {expected} does not match its hash"
                )));
            }
            prev = hash;
        }
        let last = entries.last().expect("non-empty group");
        heads.push(ChainHead {
            instance_id: instance.to_owned(),
            lseq: last.lseq,
            hash: last.hash.clone(),
        });
    }
    Ok(heads)
}

/// Checks that every evidence file is either in the package exactly once
/// (`present`) or named in `omitted`, that the redacted copy of every
/// redacted screenshot is in the package (a copy is never left out: without
/// it the receiver would show the original), and that nothing else is.
fn check_files(
    contents: &Contents,
    present: &BTreeSet<&str>,
    omitted: &[String],
) -> Result<(), PackageError> {
    let needed: BTreeSet<&str> = contents
        .evidence
        .iter()
        .filter(|e| matches!(e.kind.as_str(), "screenshot" | "file"))
        .map(|e| e.sha256.as_str())
        .collect();
    let copies: BTreeSet<&str> = contents
        .redactions
        .iter()
        .filter(|r| r.image.is_some())
        .map(|r| r.redacted_sha256.as_str())
        .collect();
    if let Some(missing) = copies.iter().find(|s| !present.contains(**s)) {
        return Err(PackageError::tampered(format!(
            "redacted copy {missing} is missing"
        )));
    }
    if let Some(sha) = present
        .iter()
        .find(|s| !needed.contains(**s) && !copies.contains(**s))
    {
        return Err(PackageError::tampered(format!(
            "unreferenced file blobs/{sha}"
        )));
    }
    let mut left_out = BTreeSet::new();
    for sha in omitted {
        if !needed.contains(sha.as_str()) {
            return Err(PackageError::tampered(format!(
                "left-out file {sha} belongs to no evidence"
            )));
        }
        if present.contains(sha.as_str()) {
            return Err(PackageError::tampered(format!(
                "file {sha} is both included and listed as left out"
            )));
        }
        if !left_out.insert(sha.as_str()) {
            return Err(PackageError::tampered(format!(
                "left-out file {sha} is listed twice"
            )));
        }
    }
    if let Some(missing) = needed
        .iter()
        .find(|s| !present.contains(**s) && !left_out.contains(**s))
    {
        return Err(PackageError::tampered(format!(
            "screenshot {missing} is missing"
        )));
    }
    Ok(())
}

/// [`check_files`] for files held in memory and on disk, and that each one
/// held in memory is the file its name says.
fn check_blobs(contents: &Contents, omitted: &[String]) -> Result<(), PackageError> {
    if let Some(sha) = contents
        .files
        .keys()
        .find(|s| contents.blobs.contains_key(*s))
    {
        return Err(PackageError::tampered(format!(
            "file {sha} is in the package twice"
        )));
    }
    let present: BTreeSet<&str> = contents
        .blobs
        .keys()
        .chain(contents.files.keys())
        .map(String::as_str)
        .collect();
    check_files(contents, &present, omitted)?;
    for (sha, bytes) in &contents.blobs {
        if sha256_hex(bytes) != *sha {
            return Err(PackageError::tampered(format!(
                "file blobs/{sha} does not match its name"
            )));
        }
    }
    Ok(())
}

/// What a package says about itself, apart from its contents.
pub struct Header {
    pub kind: Kind,
    pub seq: i64,
    pub parent_id: Option<String>,
    pub created_at: String,
    pub schema_version: i64,
}

/// A package ready to write: its id, the file bytes and its manifest.
pub struct Built {
    /// SHA-256 of the signed manifest.
    pub id: String,
    pub file: Vec<u8>,
    pub manifest: Manifest,
}

/// Runs work that keeps a processor busy for a while (deriving a key from a
/// code or passphrase, hashing and encrypting a whole package) so that it
/// does not hold up other requests: the server's worker thread hands its
/// other tasks to the rest of the pool first. On a single-threaded runtime
/// (tests) it simply runs.
pub fn heavy<T>(work: impl FnOnce() -> T) -> T {
    match tokio::runtime::Handle::try_current().map(|h| h.runtime_flavor()) {
        Ok(tokio::runtime::RuntimeFlavor::MultiThread) => tokio::task::block_in_place(work),
        _ => work(),
    }
}

/// How a package being made is locked.
pub enum Seal<'a> {
    /// With a passphrase, or a handoff code used as one.
    Passphrase {
        passphrase: &'a str,
        params: KdfParams,
        random: &'a Randomness,
    },
    /// To the Ed25519 instance key of the RFWT it is for.
    Recipient(&'a [u8; 32]),
}

/// What opens a package file.
#[derive(Clone, Copy)]
pub enum Unlock<'a> {
    Passphrase(&'a str),
    /// This RFWT's instance key, for a file encrypted to it.
    Key(&'a SigningKey),
}

/// What a package made from the database adds to its manifest.
#[derive(Default)]
pub struct Extras {
    /// One-code handoff (see [`pairing`]).
    pub pairing: Option<Pairing>,
    /// The newest file version the maker reads ([`READS`]).
    pub reads: Option<u32>,
}

/// Makes a package file from `contents`, signed with `key` and locked with a
/// passphrase.
pub fn build(
    contents: &Contents,
    header: Header,
    key: &SigningKey,
    passphrase: &str,
    params: KdfParams,
    random: &Randomness,
) -> Result<Built, PackageError> {
    build_sealed(
        contents,
        header,
        key,
        Seal::Passphrase {
            passphrase,
            params,
            random,
        },
        None,
        &BTreeSet::new(),
    )
}

/// Makes a package file from `contents`, signed with `key`.
pub fn build_sealed(
    contents: &Contents,
    header: Header,
    key: &SigningKey,
    seal: Seal<'_>,
    pairing: Option<Pairing>,
    // Evidence files the receiver already has; those `contents` references
    // are left out and named in the manifest.
    receiver_has: &BTreeSet<String>,
) -> Result<Built, PackageError> {
    build_whole(
        contents,
        header,
        key,
        seal,
        Extras {
            pairing,
            reads: None,
        },
        receiver_has,
    )
}

/// The signed manifest of a package and its JSON entries.
struct Signed {
    id: String,
    manifest: Manifest,
    /// `manifest.json`, `manifest.sig`, then the JSON entries.
    entries: Vec<(String, Vec<u8>)>,
}

/// Checks `contents`, and signs a manifest over its JSON entries and over
/// `files`: entries named `blobs/<sha256>` in a package held in memory, the
/// list of files with their lengths in one written in pieces.
fn sign(
    contents: &Contents,
    header: Header,
    key: &SigningKey,
    extras: Extras,
    receiver_has: &BTreeSet<String>,
    files: Result<&[(String, Vec<u8>)], Vec<FileEntry>>,
) -> Result<Signed, PackageError> {
    let engagement = contents.engagement()?;
    let omitted: Vec<String> = contents
        .evidence
        .iter()
        .filter(|e| matches!(e.kind.as_str(), "screenshot" | "file"))
        .map(|e| &e.sha256)
        .filter(|sha| receiver_has.contains(*sha) && !contents.has_file(sha))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .cloned()
        .collect();
    check_blobs(contents, &omitted)?;
    let chains = chain_heads(&engagement.uuid, &contents.activity)?;

    let mut entries: Vec<(String, Vec<u8>)> = vec![
        ("engagement.json".into(), to_json(engagement)?),
        ("findings.json".into(), to_json(&contents.findings)?),
        ("evidence.json".into(), to_json(&contents.evidence)?),
        ("checklist.json".into(), to_json(&contents.checklist)?),
        ("oplog.json".into(), to_json(&contents.oplog)?),
        ("activity.json".into(), to_json(&contents.activity)?),
        ("library.json".into(), to_json(&contents.library)?),
    ];
    if !contents.cleanup.is_empty() {
        entries.push(("cleanup.json".into(), to_json(&contents.cleanup)?));
    }
    if !contents.assignees.is_empty() {
        entries.push(("assignees.json".into(), to_json(&contents.assignees)?));
    }
    if !contents.redactions.is_empty() {
        entries.push(("redactions.json".into(), to_json(&contents.redactions)?));
    }
    if contents.scope != ScopeData::default() {
        entries.push(("scope.json".into(), to_json(&contents.scope)?));
    }
    if contents.assets != AssetsData::default() {
        entries.push(("assets.json".into(), to_json(&contents.assets)?));
    }
    if !contents.infrastructure.is_empty() {
        entries.push((
            "infrastructure.json".into(),
            to_json(&contents.infrastructure)?,
        ));
    }
    if !contents.credentials.is_empty() {
        entries.push(("credentials.json".into(), to_json(&contents.credentials)?));
    }
    if !contents.taxonomy.is_empty() {
        entries.push(("taxonomy.json".into(), to_json(&contents.taxonomy)?));
    }

    let mut listed: BTreeMap<String, String> = entries
        .iter()
        .map(|(n, d)| (n.clone(), sha256_hex(d)))
        .collect();
    let (format, files) = match files {
        Ok(blobs) => {
            listed.extend(blobs.iter().map(|(n, d)| (n.clone(), sha256_hex(d))));
            (
                if omitted.is_empty() {
                    FORMAT
                } else {
                    FORMAT_LEFT_OUT
                },
                Vec::new(),
            )
        }
        Err(files) => (FORMAT_PIECES, files),
    };
    let public = key.verifying_key().to_bytes();
    let manifest = Manifest {
        format: format.into(),
        kind: header.kind,
        engagement_uuid: engagement.uuid.clone(),
        engagement_name: engagement.name.clone(),
        signer: Signer {
            instance_id: fingerprint(&public),
            public_key: hex(&public),
        },
        seq: header.seq,
        parent_id: header.parent_id,
        app_version: env!("CARGO_PKG_VERSION").into(),
        schema_version: header.schema_version,
        created_at: header.created_at,
        entries: listed,
        chains,
        pairing: extras.pairing,
        omitted,
        files,
        reads: extras.reads,
    };
    let manifest_bytes = to_json(&manifest)?;
    let signature = key.sign(&manifest_bytes);
    let id = sha256_hex(&manifest_bytes);

    let mut all = vec![
        ("manifest.json".to_owned(), manifest_bytes),
        ("manifest.sig".to_owned(), signature.to_bytes().to_vec()),
    ];
    all.extend(entries);
    Ok(Signed {
        id,
        manifest,
        entries: all,
    })
}

/// Makes a package file held in memory (file version 1 or 2), which every
/// RFWT reads. Evidence files of `contents` that are on disk are read in.
pub fn build_whole(
    contents: &Contents,
    header: Header,
    key: &SigningKey,
    seal: Seal<'_>,
    extras: Extras,
    receiver_has: &BTreeSet<String>,
) -> Result<Built, PackageError> {
    let mut blobs: Vec<(String, Vec<u8>)> = Vec::new();
    let names: BTreeSet<&String> = contents.blobs.keys().chain(contents.files.keys()).collect();
    for sha in names {
        let bytes = match (contents.blobs.get(sha), contents.files.get(sha)) {
            (Some(bytes), _) => bytes.clone(),
            (None, Some(file)) => read_checked(&file.path, sha, MAX_WHOLE_BYTES as u64)
                .ok_or_else(|| changed(contents, sha))?,
            (None, None) => return Err(PackageError::Internal),
        };
        blobs.push((format!("blobs/{sha}"), bytes));
    }
    let signed = sign(contents, header, key, extras, receiver_has, Ok(&blobs))?;
    let mut all = signed.entries;
    all.extend(blobs);
    let archive = archive::write(&all)?;
    let file = match seal {
        Seal::Passphrase {
            passphrase,
            params,
            random,
        } => crypto::encrypt(&archive, passphrase, params, random)?,
        Seal::Recipient(public_key) => crypto::seal_to(&archive, public_key)?,
    };
    Ok(Built {
        id: signed.id,
        file,
        manifest: signed.manifest,
    })
}

fn changed(contents: &Contents, sha: &str) -> PackageError {
    PackageError::Invalid(format!(
        "The file of \"{}\" no longer matches the hash recorded at upload.",
        contents.title_of(sha)
    ))
}

/// Where the bytes of an evidence file come from when a package is written.
enum Source {
    Memory(Vec<u8>),
    Disk(PathBuf),
}

/// A package written in pieces (file version 3) whose head is made and
/// signed. Its evidence files are read, checked and encrypted only when it
/// is written, one piece at a time.
pub struct Pieces {
    /// SHA-256 of the signed manifest.
    pub id: String,
    pub manifest: Manifest,
    /// The prelude and the encrypted head.
    start: Vec<u8>,
    sealer: stream::Pieces,
    /// In the order of the manifest's `files`: what to read, and the title
    /// of the evidence for messages.
    files: Vec<(Source, String)>,
}

/// Makes the head of a package written in pieces from `contents`, signed
/// with `key`. Nothing is read from the evidence files yet.
pub fn build_pieces(
    contents: &Contents,
    header: Header,
    key: &SigningKey,
    seal: Seal<'_>,
    extras: Extras,
    receiver_has: &BTreeSet<String>,
) -> Result<Pieces, PackageError> {
    let mut listed = Vec::new();
    let mut files = Vec::new();
    let mut total = 0u64;
    let names: BTreeSet<&String> = contents.blobs.keys().chain(contents.files.keys()).collect();
    if names.len() > stream::MAX_FILES {
        return Err(PackageError::Invalid(
            "There are too many evidence files for one package.".into(),
        ));
    }
    for sha in names {
        let (source, len) = match (contents.blobs.get(sha), contents.files.get(sha)) {
            (Some(bytes), _) => (Source::Memory(bytes.clone()), bytes.len() as u64),
            (None, Some(file)) => (Source::Disk(file.path.clone()), file.len),
            (None, None) => return Err(PackageError::Internal),
        };
        total = total.saturating_add(len);
        if total > MAX_PACKAGE_BYTES {
            return Err(PackageError::Invalid(format!(
                "Evidence files are too large for one package (limit {} GB). \"{}\" is the \
                 file that crossed it.",
                MAX_PACKAGE_BYTES / (1024 * 1024 * 1024),
                contents.title_of(sha)
            )));
        }
        listed.push(FileEntry {
            sha256: sha.clone(),
            len,
        });
        files.push((source, contents.title_of(sha)));
    }
    let signed = sign(contents, header, key, extras, receiver_has, Err(listed))?;
    let head = archive::write(&signed.entries)?;
    let (start, sealer) = stream::begin(seal, &head)?;
    Ok(Pieces {
        id: signed.id,
        manifest: signed.manifest,
        start,
        sealer,
        files,
    })
}

impl Pieces {
    /// The exact length of the package file.
    pub fn file_len(&self) -> u64 {
        self.manifest
            .files
            .iter()
            .filter_map(|f| stream::sealed_len(f.len))
            .fold(self.start.len() as u64, u64::saturating_add)
    }

    /// Writes the package file to `out`, reading each evidence file through
    /// one buffer. A file that is gone, or is no longer the file whose hash
    /// was recorded at upload, stops the package: what was written so far is
    /// not a package, and the caller must throw it away.
    pub fn write_to(self, out: &mut impl Write) -> Result<(), PackageError> {
        let sink = |e: std::io::Error| {
            eprintln!("writing a package: {e}");
            PackageError::Invalid("The package file could not be written.".into())
        };
        out.write_all(&self.start).map_err(sink)?;
        let mut buf = Vec::new();
        for (i, ((source, title), entry)) in self.files.iter().zip(&self.manifest.files).enumerate()
        {
            let segment = u32::try_from(i + 1).map_err(|_| PackageError::Internal)?;
            let gone = |e: std::io::Error| {
                eprintln!("evidence file of \"{title}\": {e}");
                PackageError::Invalid(format!(
                    "The file of \"{title}\" is missing from the files folder."
                ))
            };
            let written = match source {
                Source::Memory(bytes) => stream::write_file(
                    &self.sealer,
                    segment,
                    entry.len,
                    &mut &bytes[..],
                    out,
                    &mut buf,
                ),
                Source::Disk(path) => {
                    let mut file = std::fs::File::open(path).map_err(gone)?;
                    stream::write_file(&self.sealer, segment, entry.len, &mut file, out, &mut buf)
                }
            };
            let not_that_file = || {
                PackageError::Invalid(format!(
                    "The file of \"{title}\" no longer matches the hash recorded at upload."
                ))
            };
            match written {
                Ok(hash) if hex(&hash) == entry.sha256 => {}
                Ok(_) | Err(stream::WriteError::Length) => return Err(not_that_file()),
                Err(stream::WriteError::Source(e)) => return Err(gone(e)),
                Err(stream::WriteError::Sink(e)) => return Err(sink(e)),
                Err(stream::WriteError::Package(e)) => return Err(e),
            }
        }
        out.flush().map_err(sink)
    }

    /// The package file in memory, for small packages and tests.
    pub fn into_built(self) -> Result<Built, PackageError> {
        let (id, manifest) = (self.id.clone(), self.manifest.clone());
        let mut file = Vec::with_capacity(usize::try_from(self.file_len()).unwrap_or(0));
        self.write_to(&mut file)?;
        Ok(Built { id, file, manifest })
    }
}

/// A package whose signature, entries, files and activity chains all check out.
#[derive(Debug)]
pub struct Opened {
    /// SHA-256 of the signed manifest.
    pub id: String,
    pub manifest: Manifest,
    pub contents: Contents,
    /// How the file was locked.
    pub locked: crypto::Mode,
    /// The string that opened it was a generated handoff code, exactly as
    /// RFWT writes one. A chosen passphrase never is (making a package
    /// refuses passphrases of that shape), so this cannot be set by the
    /// sender of a passphrase package.
    pub opened_with_code: bool,
    /// The folder the evidence files were unpacked into, when they were
    /// unpacked to disk. It is removed, with the files, when this is dropped.
    staging: Option<disk::Scratch>,
}

impl Opened {
    /// The one-code handoff this file starts, if it is one: opened with a
    /// generated code, and carrying both the secret and the person it is
    /// for. Only then does the code stand in for a fingerprint check.
    pub fn handoff(&self) -> Option<(&str, &str)> {
        let pairing = self.manifest.pairing.as_ref()?;
        match (self.opened_with_code, &pairing.secret, &pairing.for_user) {
            (true, Some(secret), Some(for_user)) => Some((secret, for_user)),
            _ => None,
        }
    }

    /// Whether the evidence files were unpacked to disk, into a folder that
    /// goes away with this.
    pub fn is_staged(&self) -> bool {
        self.staging.is_some()
    }
}

/// What a person typed, as the passphrases to try in order: a handoff code
/// in its canonical spelling first, then the text exactly as typed.
fn spellings(typed: &str) -> Vec<String> {
    match pairing::canonical_code(typed) {
        // Shaped like a code but maybe not one: it may be a passphrase.
        Some(code) if code != typed => vec![code, typed.to_owned()],
        _ => vec![typed.to_owned()],
    }
}

/// Opens a file with what a person typed: a handoff code in any spelling
/// (case, spaces, dashes), or a passphrase exactly as typed.
pub fn open_typed(file: &[u8], typed: &str) -> Result<Opened, PackageError> {
    heavy(|| {
        let spellings = spellings(typed);
        let tries: Vec<Unlock<'_>> = spellings.iter().map(|p| Unlock::Passphrase(p)).collect();
        open_bytes(file, &tries)
    })
}

/// Decrypts and fully verifies a package file. Nothing is trusted until this
/// returns; it does not consult the database (see [`history`] for that).
pub fn open(file: &[u8], passphrase: &str) -> Result<Opened, PackageError> {
    open_with(file, Unlock::Passphrase(passphrase))
}

/// [`open`], for either way a file can be locked. The evidence files are
/// held in memory; [`open_file`] is for packages too large for that.
pub fn open_with(file: &[u8], unlock: Unlock<'_>) -> Result<Opened, PackageError> {
    open_bytes(file, &[unlock])
}

fn open_bytes(file: &[u8], tries: &[Unlock<'_>]) -> Result<Opened, PackageError> {
    if crypto::in_pieces(file) {
        return open_pieces(
            &mut &file[..],
            Some(file.len() as u64),
            tries,
            Unpack::Memory,
        );
    }
    for unlock in tries {
        match open_whole(file, *unlock) {
            Err(PackageError::WrongPassphraseOrDamaged) => {}
            other => return other,
        }
    }
    Err(PackageError::WrongPassphraseOrDamaged)
}

/// How a package file on disk is locked, read from its first bytes.
pub fn file_mode(path: &Path) -> Result<crypto::Mode, PackageError> {
    let mut start = [0u8; 11];
    let mut file = std::fs::File::open(path).map_err(unreadable)?;
    let mut got = 0;
    while got < start.len() {
        match file.read(&mut start[got..]) {
            Ok(0) => break,
            Ok(n) => got += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(unreadable(e)),
        }
    }
    crypto::mode(&start[..got])
}

fn unreadable(e: std::io::Error) -> PackageError {
    eprintln!("package file: {e}");
    PackageError::Invalid("The package file could not be read.".into())
}

/// Opens the package file at `path` and fully verifies it, without holding
/// its evidence files in memory: a package written in pieces is read one
/// piece at a time, and its evidence files are unpacked into a folder of
/// their own under `files_dir` (see [`disk`]), each checked against the
/// signed manifest. That folder is not part of the workspace: nothing in it
/// is evidence until an import moves it, and it is removed when the returned
/// [`Opened`] is dropped, or here when the file is refused.
///
/// A package in the older file versions is read whole, as before.
pub fn open_file(
    path: &Path,
    unlock: Unlock<'_>,
    files_dir: &Path,
) -> Result<Opened, PackageError> {
    heavy(|| open_path(path, &[unlock], Unpack::Disk(files_dir)))
}

/// [`open_file`] with what a person typed (see [`open_typed`]).
pub fn open_file_typed(path: &Path, typed: &str, files_dir: &Path) -> Result<Opened, PackageError> {
    heavy(|| {
        let spellings = spellings(typed);
        let tries: Vec<Unlock<'_>> = spellings.iter().map(|p| Unlock::Passphrase(p)).collect();
        open_path(path, &tries, Unpack::Disk(files_dir))
    })
}

/// Verifies the package file at `path` as [`open_file`] does, every piece
/// and every file's hash, but keeps no evidence file: each is checked and
/// dropped. For looking at a package of any size without a workspace to
/// unpack it into. What it returns lists the evidence and carries none of
/// the files, so it cannot be imported (an import would find them missing
/// and stop).
pub fn check_file(path: &Path, unlock: Unlock<'_>) -> Result<Opened, PackageError> {
    heavy(|| open_path(path, &[unlock], Unpack::Nowhere))
}

/// [`check_file`] with what a person typed (see [`open_typed`]).
pub fn check_file_typed(path: &Path, typed: &str) -> Result<Opened, PackageError> {
    heavy(|| {
        let spellings = spellings(typed);
        let tries: Vec<Unlock<'_>> = spellings.iter().map(|p| Unlock::Passphrase(p)).collect();
        open_path(path, &tries, Unpack::Nowhere)
    })
}

/// Where the evidence files of a package written in pieces go as it is read.
#[derive(Clone, Copy)]
enum Unpack<'a> {
    /// Into memory: the caller holds the whole package file already.
    Memory,
    /// Into a folder of their own under this files folder.
    Disk(&'a Path),
    /// Nowhere: each is checked and dropped.
    Nowhere,
}

fn open_path(
    path: &Path,
    tries: &[Unlock<'_>],
    unpack: Unpack<'_>,
) -> Result<Opened, PackageError> {
    let mut file = std::fs::File::open(path).map_err(unreadable)?;
    let size = file.metadata().map_err(unreadable)?.len();
    let mut start = [0u8; 10];
    let in_pieces = match file.read_exact(&mut start) {
        Ok(()) => crypto::in_pieces(&start),
        Err(_) => false,
    };
    std::io::Seek::rewind(&mut file).map_err(unreadable)?;
    if in_pieces {
        return open_pieces(&mut file, Some(size), tries, unpack);
    }
    if size > MAX_WHOLE_BYTES as u64 {
        return Err(PackageError::format(
            "the file is larger than a package in its format can be",
        ));
    }
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).map_err(unreadable)?;
    let mut opened = open_bytes(&bytes, tries)?;
    if matches!(unpack, Unpack::Nowhere) {
        opened.contents.blobs.clear();
    }
    Ok(opened)
}

/// Reads a package written in pieces from `r`.
///
/// In order: the prelude and head are read and the head decrypted, which
/// proves the key; the manifest's signature, every JSON entry, the list of
/// files and the activity chains are checked ([`verify`]); the length of
/// the whole file is compared with what the manifest makes it; only then
/// are the files read, piece by piece, and each compared with its SHA-256 in
/// the manifest; last, the file must end.
fn open_pieces(
    r: &mut impl Read,
    size: Option<u64>,
    tries: &[Unlock<'_>],
    unpack: Unpack<'_>,
) -> Result<Opened, PackageError> {
    let prelude = stream::read_prelude(r, size)?;
    let mut opened = None;
    for unlock in tries {
        match stream::open_head(&prelude, unlock) {
            Ok((head, sealer)) => {
                let with_code = match unlock {
                    Unlock::Passphrase(p) => pairing::canonical_code(p).as_deref() == Some(*p),
                    Unlock::Key(_) => false,
                };
                opened = Some((head, sealer, with_code));
                break;
            }
            Err(PackageError::WrongPassphraseOrDamaged) => {}
            Err(e) => return Err(e),
        }
    }
    let (head, sealer, opened_with_code) = opened.ok_or(PackageError::WrongPassphraseOrDamaged)?;
    let entries: BTreeMap<String, Vec<u8>> = archive::read(&head)?.into_iter().collect();
    drop(head);
    let (id, manifest, mut contents) = verify(entries, true)?;

    // The manifest says how long each file is, and so how long the whole
    // package file is. One that is shorter or longer is refused here, before
    // a byte of it is unpacked.
    let mut expected = prelude.size();
    let mut total = 0u64;
    for f in &manifest.files {
        let sealed = stream::sealed_len(f.len)
            .ok_or_else(|| PackageError::format("an evidence file is out of range"))?;
        expected = expected.saturating_add(sealed);
        total = total.saturating_add(f.len);
    }
    if total > MAX_PACKAGE_BYTES {
        return Err(PackageError::format(
            "the package is larger than this version of RFWT accepts",
        ));
    }
    match size {
        Some(size) if size < expected => {
            return Err(PackageError::tampered(
                "the file ends before the package does; it was cut short",
            ));
        }
        Some(size) if size > expected => {
            return Err(PackageError::tampered(
                "the file goes on after the package ends",
            ));
        }
        _ => {}
    }

    let staging = match unpack {
        Unpack::Disk(files_dir) if !manifest.files.is_empty() => {
            let scratch = disk::Scratch::new(files_dir)?;
            disk::require_free(scratch.path(), total)?;
            Some(scratch)
        }
        _ => None,
    };
    let mut buf = Vec::new();
    for (i, f) in manifest.files.iter().enumerate() {
        let segment = u32::try_from(i + 1).map_err(|_| PackageError::Internal)?;
        let not_signed = || {
            PackageError::tampered(format!(
                "file {} is not the file the manifest names",
                f.sha256
            ))
        };
        match &staging {
            Some(scratch) => {
                let path = scratch.path().join(format!("{segment:07}"));
                let mut options = std::fs::OpenOptions::new();
                options.write(true).create_new(true);
                #[cfg(unix)]
                std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
                let mut out = options.open(&path).map_err(|e| {
                    eprintln!("unpacking a package: {e}");
                    PackageError::Invalid(
                        "Could not write the package's files to the files folder.".into(),
                    )
                })?;
                let hash = stream::read_file(&sealer, segment, f.len, r, &mut out, &mut buf)?;
                if hex(&hash) != f.sha256 {
                    return Err(not_signed());
                }
                contents
                    .files
                    .insert(f.sha256.clone(), FileRef { path, len: f.len });
            }
            None if matches!(unpack, Unpack::Nowhere) => {
                let mut out = std::io::sink();
                let hash = stream::read_file(&sealer, segment, f.len, r, &mut out, &mut buf)?;
                if hex(&hash) != f.sha256 {
                    return Err(not_signed());
                }
            }
            None => {
                // In memory: the caller already holds the whole file.
                let mut out = Vec::new();
                let hash = stream::read_file(&sealer, segment, f.len, r, &mut out, &mut buf)?;
                if hex(&hash) != f.sha256 {
                    return Err(not_signed());
                }
                contents.blobs.insert(f.sha256.clone(), out);
            }
        }
    }
    stream::end(r)?;
    Ok(Opened {
        id,
        manifest,
        contents,
        locked: prelude.mode(),
        opened_with_code,
        staging,
    })
}

/// Opens a package file held in memory (file version 1 or 2).
fn open_whole(file: &[u8], unlock: Unlock<'_>) -> Result<Opened, PackageError> {
    let (plaintext, locked, opened_with_code) = match unlock {
        Unlock::Passphrase(passphrase) => (
            crypto::decrypt(file, passphrase)?,
            crypto::Mode::Passphrase,
            pairing::canonical_code(passphrase).as_deref() == Some(passphrase),
        ),
        Unlock::Key(key) => (crypto::open_sealed(file, key)?, crypto::Mode::Key, false),
    };
    let entries: BTreeMap<String, Vec<u8>> = archive::read(&plaintext)?.into_iter().collect();
    drop(plaintext);
    let (id, manifest, contents) = verify(entries, false)?;
    Ok(Opened {
        id,
        manifest,
        contents,
        locked,
        opened_with_code,
        staging: None,
    })
}

/// Checks the decrypted entries of a package: the manifest's signature, that
/// the entries are exactly the ones it lists and unchanged, that every
/// evidence file is carried or named as left out and nothing else is, and
/// the activity chains. Returns the package id, the manifest and the
/// contents.
///
/// `in_pieces` says which file this came out of. In a file held in memory
/// the evidence files are entries and are returned in the contents. In a
/// file written in pieces they are not among `entries`: the manifest's
/// `files` names them, and they are read afterwards.
fn verify(
    mut entries: BTreeMap<String, Vec<u8>>,
    in_pieces: bool,
) -> Result<(String, Manifest, Contents), PackageError> {
    let manifest_bytes = entries
        .remove("manifest.json")
        .ok_or_else(|| PackageError::format("no manifest"))?;
    let signature = entries
        .remove("manifest.sig")
        .ok_or_else(|| PackageError::format("no signature"))?;
    let manifest: Manifest = from_json("manifest.json", &manifest_bytes)?;
    // Files may be left out only in the formats that say so, and a manifest
    // lists files with lengths only in the file written in pieces.
    if manifest.format == FORMAT && !manifest.omitted.is_empty() {
        return Err(PackageError::tampered(
            "files are left out of a package whose format does not allow it",
        ));
    }
    let known = if in_pieces {
        manifest.format == FORMAT_PIECES
    } else {
        manifest.format == FORMAT && manifest.omitted.is_empty()
            || manifest.format == FORMAT_LEFT_OUT && !manifest.omitted.is_empty()
    };
    if !known {
        return Err(PackageError::format(format!(
            "format {} is not supported by this version of RFWT",
            manifest.format
        )));
    }
    if !in_pieces && !manifest.files.is_empty() {
        return Err(PackageError::tampered(
            "the manifest lists files in a way its format does not allow",
        ));
    }

    // Signature: by the key the manifest names, which must match its id.
    let public: [u8; 32] = unhex(&manifest.signer.public_key)
        .and_then(|k| k.try_into().ok())
        .ok_or_else(|| PackageError::format("bad signer key"))?;
    if fingerprint(&public) != manifest.signer.instance_id {
        return Err(PackageError::tampered("signer id does not match its key"));
    }
    let key =
        VerifyingKey::from_bytes(&public).map_err(|_| PackageError::format("bad signer key"))?;
    let signature =
        Signature::from_slice(&signature).map_err(|_| PackageError::format("bad signature"))?;
    key.verify_strict(&manifest_bytes, &signature)
        .map_err(|_| PackageError::tampered("the manifest signature is not valid"))?;

    // Entries: exactly the ones the manifest lists, unchanged.
    let listed: BTreeSet<&String> = manifest.entries.keys().collect();
    let present: BTreeSet<&String> = entries.keys().collect();
    if let Some(extra) = present.difference(&listed).next() {
        return Err(PackageError::tampered(format!("unlisted entry {extra}")));
    }
    if let Some(missing) = listed.difference(&present).next() {
        return Err(PackageError::tampered(format!("missing entry {missing}")));
    }
    for (name, sha) in &manifest.entries {
        if sha256_hex(&entries[name]) != *sha {
            return Err(PackageError::tampered(format!("entry {name} was changed")));
        }
    }
    for name in JSON_ENTRIES {
        if !entries.contains_key(name) {
            return Err(PackageError::format(format!("missing {name}")));
        }
    }

    let engagement: EngagementData = from_json("engagement.json", &entries["engagement.json"])?;
    if engagement.uuid != manifest.engagement_uuid {
        return Err(PackageError::tampered(
            "engagement does not match the manifest",
        ));
    }
    let mut blobs = BTreeMap::new();
    let names: Vec<String> = entries.keys().cloned().collect();
    for name in names {
        if let Some(sha) = name.strip_prefix("blobs/") {
            if in_pieces {
                return Err(PackageError::format(
                    "an evidence file is an entry in a package written in pieces",
                ));
            }
            if !is_sha256_hex(sha) {
                return Err(PackageError::format(format!("bad file name {name}")));
            }
            if let Some(bytes) = entries.remove(&name) {
                blobs.insert(sha.to_owned(), bytes);
            }
        } else if !JSON_ENTRIES.contains(&name.as_str())
            && name != "cleanup.json"
            && name != "assignees.json"
            && name != "redactions.json"
            && name != "scope.json"
            && name != "assets.json"
            && name != "infrastructure.json"
            && name != "credentials.json"
            && name != "taxonomy.json"
        {
            return Err(PackageError::format(format!("unknown entry {name}")));
        }
    }
    let cleanup = match entries.get("cleanup.json") {
        Some(bytes) => from_json("cleanup.json", bytes)?,
        None => Vec::new(),
    };
    let assignees = match entries.get("assignees.json") {
        Some(bytes) => from_json("assignees.json", bytes)?,
        None => Vec::new(),
    };
    let redactions = match entries.get("redactions.json") {
        Some(bytes) => from_json("redactions.json", bytes)?,
        None => Vec::new(),
    };
    let scope = match entries.get("scope.json") {
        Some(bytes) => from_json("scope.json", bytes)?,
        None => ScopeData::default(),
    };
    let assets = match entries.get("assets.json") {
        Some(bytes) => from_json("assets.json", bytes)?,
        None => AssetsData::default(),
    };
    let infrastructure = match entries.get("infrastructure.json") {
        Some(bytes) => from_json("infrastructure.json", bytes)?,
        None => Vec::new(),
    };
    // The parser's own message can quote a value, and this entry holds
    // secrets, so a bad one is refused with a fixed message.
    let credentials = match entries.get("credentials.json") {
        Some(bytes) => serde_json::from_slice(bytes).map_err(|_| {
            PackageError::format("credentials.json is not in a form this version of RFWT reads")
        })?,
        None => Vec::new(),
    };
    let taxonomy = match entries.get("taxonomy.json") {
        Some(bytes) => from_json("taxonomy.json", bytes)?,
        None => Vec::new(),
    };
    let contents = Contents {
        infrastructure,
        credentials,
        taxonomy,
        scope,
        assets,
        assignees,
        redactions,
        cleanup,
        findings: from_json("findings.json", &entries["findings.json"])?,
        evidence: from_json("evidence.json", &entries["evidence.json"])?,
        checklist: from_json("checklist.json", &entries["checklist.json"])?,
        oplog: from_json("oplog.json", &entries["oplog.json"])?,
        activity: from_json("activity.json", &entries["activity.json"])?,
        library: from_json("library.json", &entries["library.json"])?,
        engagement: Some(engagement),
        blobs,
        files: BTreeMap::new(),
    };
    if in_pieces {
        // The files are not read yet. Their list must be one a writer makes:
        // names that are hashes, in ascending order (so none twice), and
        // lengths a package can hold. Which files must be there is the same
        // rule as for a file held in memory.
        if manifest.files.len() > stream::MAX_FILES {
            return Err(PackageError::format("too many evidence files"));
        }
        let mut before: Option<&str> = None;
        for f in &manifest.files {
            if !is_sha256_hex(&f.sha256) {
                return Err(PackageError::format("bad file name in the manifest"));
            }
            if before.is_some_and(|b| b >= f.sha256.as_str()) {
                return Err(PackageError::tampered(
                    "the manifest's files are not in order, or one is listed twice",
                ));
            }
            if f.len > MAX_PACKAGE_BYTES {
                return Err(PackageError::format("an evidence file is out of range"));
            }
            before = Some(&f.sha256);
        }
        let present: BTreeSet<&str> = manifest.files.iter().map(|f| f.sha256.as_str()).collect();
        check_files(&contents, &present, &manifest.omitted)?;
    } else {
        check_blobs(&contents, &manifest.omitted)?;
    }
    let heads = chain_heads(&manifest.engagement_uuid, &contents.activity)?;
    if heads != manifest.chains {
        return Err(PackageError::tampered(
            "activity chain heads do not match the manifest",
        ));
    }
    Ok((sha256_hex(&manifest_bytes), manifest, contents))
}

#[cfg(test)]
mod tests;
