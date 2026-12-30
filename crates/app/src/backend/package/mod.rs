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
//! [`build`] and [`open`] are pure functions; [`collect`] reads an engagement
//! from the database and [`history`] checks a package against what this
//! instance already holds.

pub mod archive;
pub mod collect;
pub mod crypto;
pub mod history;
pub mod import;
pub mod pairing;

use std::collections::{BTreeMap, BTreeSet};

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
/// Conventional file extension.
pub const EXTENSION: &str = "rfwtpkg";

/// Largest package the web import accepts (it is held in memory).
pub const MAX_PACKAGE_BYTES: usize = 512 * 1024 * 1024;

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
    /// In `taxonomy.json`, written only when there is something to carry.
    pub taxonomy: Vec<TaxonomyData>,
    pub activity: Vec<ActivityData>,
    /// The finding library; filled in issue packages only.
    pub library: Vec<FindingTemplateData>,
    /// Screenshot bytes by SHA-256 (hex).
    pub blobs: BTreeMap<String, Vec<u8>>,
}

impl Contents {
    fn engagement(&self) -> Result<&EngagementData, PackageError> {
        self.engagement
            .as_ref()
            .ok_or_else(|| PackageError::format("no engagement"))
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
/// or named in `omitted`, that the redacted copy of every redacted
/// screenshot is in the package (a copy is never left out: without it the
/// receiver would show the original), and that nothing else is.
fn check_blobs(contents: &Contents, omitted: &[String]) -> Result<(), PackageError> {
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
    if let Some(missing) = copies.iter().find(|s| !contents.blobs.contains_key(**s)) {
        return Err(PackageError::tampered(format!(
            "redacted copy {missing} is missing"
        )));
    }
    for (sha, bytes) in &contents.blobs {
        if !needed.contains(sha.as_str()) && !copies.contains(sha.as_str()) {
            return Err(PackageError::tampered(format!(
                "unreferenced file blobs/{sha}"
            )));
        }
        if sha256_hex(bytes) != *sha {
            return Err(PackageError::tampered(format!(
                "file blobs/{sha} does not match its name"
            )));
        }
    }
    let mut left_out = BTreeSet::new();
    for sha in omitted {
        if !needed.contains(sha.as_str()) {
            return Err(PackageError::tampered(format!(
                "left-out file {sha} belongs to no evidence"
            )));
        }
        if contents.blobs.contains_key(sha) {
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
        .find(|s| !contents.blobs.contains_key(**s) && !left_out.contains(**s))
    {
        return Err(PackageError::tampered(format!(
            "screenshot {missing} is missing"
        )));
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
pub enum Unlock<'a> {
    Passphrase(&'a str),
    /// This RFWT's instance key, for a file encrypted to it.
    Key(&'a SigningKey),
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
    let engagement = contents.engagement()?;
    let omitted: Vec<String> = contents
        .evidence
        .iter()
        .filter(|e| matches!(e.kind.as_str(), "screenshot" | "file"))
        .map(|e| &e.sha256)
        .filter(|sha| receiver_has.contains(*sha) && !contents.blobs.contains_key(*sha))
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
    if !contents.taxonomy.is_empty() {
        entries.push(("taxonomy.json".into(), to_json(&contents.taxonomy)?));
    }
    for (sha, bytes) in &contents.blobs {
        entries.push((format!("blobs/{sha}"), bytes.clone()));
    }

    let public = key.verifying_key().to_bytes();
    let manifest = Manifest {
        format: if omitted.is_empty() {
            FORMAT
        } else {
            FORMAT_LEFT_OUT
        }
        .into(),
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
        entries: entries
            .iter()
            .map(|(n, d)| (n.clone(), sha256_hex(d)))
            .collect(),
        chains,
        pairing,
        omitted,
    };
    let manifest_bytes = to_json(&manifest)?;
    let signature = key.sign(&manifest_bytes);
    let id = sha256_hex(&manifest_bytes);

    let mut all = vec![
        ("manifest.json".to_owned(), manifest_bytes),
        ("manifest.sig".to_owned(), signature.to_bytes().to_vec()),
    ];
    all.extend(entries);
    let archive = archive::write(&all)?;
    let file = match seal {
        Seal::Passphrase {
            passphrase,
            params,
            random,
        } => crypto::encrypt(&archive, passphrase, params, random)?,
        Seal::Recipient(public_key) => crypto::seal_to(&archive, public_key)?,
    };
    Ok(Built { id, file, manifest })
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
}

/// Opens a file with what a person typed: a handoff code in any spelling
/// (case, spaces, dashes), or a passphrase exactly as typed.
pub fn open_typed(file: &[u8], typed: &str) -> Result<Opened, PackageError> {
    heavy(|| open_typed_now(file, typed))
}

fn open_typed_now(file: &[u8], typed: &str) -> Result<Opened, PackageError> {
    match pairing::canonical_code(typed) {
        Some(code) if code != typed => match open(file, &code) {
            // Shaped like a code but not one: it may be a passphrase.
            Err(PackageError::WrongPassphraseOrDamaged) => open(file, typed),
            other => other,
        },
        _ => open(file, typed),
    }
}

/// Decrypts and fully verifies a package file. Nothing is trusted until this
/// returns; it does not consult the database (see [`history`] for that).
pub fn open(file: &[u8], passphrase: &str) -> Result<Opened, PackageError> {
    open_with(file, Unlock::Passphrase(passphrase))
}

/// [`open`], for either way a file can be locked.
pub fn open_with(file: &[u8], unlock: Unlock<'_>) -> Result<Opened, PackageError> {
    let (plaintext, locked, opened_with_code) = match unlock {
        Unlock::Passphrase(passphrase) => (
            crypto::decrypt(file, passphrase)?,
            crypto::Mode::Passphrase,
            pairing::canonical_code(passphrase).as_deref() == Some(passphrase),
        ),
        Unlock::Key(key) => (crypto::open_sealed(file, key)?, crypto::Mode::Key, false),
    };
    let mut entries: BTreeMap<String, Vec<u8>> = archive::read(&plaintext)?.into_iter().collect();

    let manifest_bytes = entries
        .remove("manifest.json")
        .ok_or_else(|| PackageError::format("no manifest"))?;
    let signature = entries
        .remove("manifest.sig")
        .ok_or_else(|| PackageError::format("no signature"))?;
    let manifest: Manifest = from_json("manifest.json", &manifest_bytes)?;
    // Files may be left out only in the format that says so.
    let known = manifest.format == FORMAT && manifest.omitted.is_empty()
        || manifest.format == FORMAT_LEFT_OUT && !manifest.omitted.is_empty();
    if manifest.format == FORMAT && !manifest.omitted.is_empty() {
        return Err(PackageError::tampered(
            "files are left out of a package whose format does not allow it",
        ));
    }
    if !known {
        return Err(PackageError::format(format!(
            "format {} is not supported by this version of RFWT",
            manifest.format
        )));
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
    for (name, bytes) in &entries {
        if let Some(sha) = name.strip_prefix("blobs/") {
            if !is_sha256_hex(sha) {
                return Err(PackageError::format(format!("bad file name {name}")));
            }
            blobs.insert(sha.to_owned(), bytes.clone());
        } else if !JSON_ENTRIES.contains(&name.as_str())
            && name != "cleanup.json"
            && name != "assignees.json"
            && name != "redactions.json"
            && name != "scope.json"
            && name != "assets.json"
            && name != "infrastructure.json"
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
    let taxonomy = match entries.get("taxonomy.json") {
        Some(bytes) => from_json("taxonomy.json", bytes)?,
        None => Vec::new(),
    };
    let contents = Contents {
        infrastructure,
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
    };
    check_blobs(&contents, &manifest.omitted)?;
    let heads = chain_heads(&manifest.engagement_uuid, &contents.activity)?;
    if heads != manifest.chains {
        return Err(PackageError::tampered(
            "activity chain heads do not match the manifest",
        ));
    }
    Ok(Opened {
        id: sha256_hex(&manifest_bytes),
        manifest,
        contents,
        locked,
        opened_with_code,
    })
}

#[cfg(test)]
mod tests;
