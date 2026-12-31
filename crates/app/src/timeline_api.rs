//! Server functions for the time line, and for the filters of the Activity
//! page (person, kind and dates, applied in the database so they cover the
//! whole log and not only the entries loaded so far). Reading needs
//! membership of the engagement.

use leptos::prelude::*;
use serde::{Deserialize, Serialize};

use crate::model::ActivityEntry;

#[cfg(feature = "ssr")]
use crate::backend::{
    self,
    auth::{self, Need},
};

/// What an entry on the time line is.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum TimelineKind {
    /// An operation log entry.
    #[serde(rename = "log")]
    Log,
    /// Evidence was added.
    #[serde(rename = "evidence")]
    Evidence,
    /// A finding was created or changed (from the activity log).
    #[serde(rename = "finding")]
    Finding,
}

impl TimelineKind {
    /// In the order entries with the same time are shown.
    pub const ALL: [TimelineKind; 3] = [Self::Log, Self::Evidence, Self::Finding];

    /// Value used in the address.
    pub fn key(self) -> &'static str {
        match self {
            Self::Log => "log",
            Self::Evidence => "evidence",
            Self::Finding => "finding",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Log => "Log entry",
            Self::Evidence => "Evidence",
            Self::Finding => "Finding",
        }
    }

    pub fn from_key(key: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|k| k.key() == key)
    }
}

/// One entry on the time line.
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct TimelineEntry {
    pub kind: TimelineKind,
    /// Of the log entry, the evidence or the activity entry.
    pub id: i64,
    /// UTC, ISO 8601. For a log entry, when the action happened.
    pub at: String,
    pub who: String,
    /// The command, the evidence title or the sentence from the activity log.
    pub what: String,
    /// Tool and destination of a log entry, or the kind of evidence.
    pub detail: String,
    /// The finding the entry is about or linked to, while it exists.
    pub finding: Option<i64>,
    /// Evidence linked to nothing (see the Checks page).
    pub loose: bool,
    /// Name of the RFWT the row came from, when it came through a handoff.
    pub source: Option<String>,
    /// The entry was recorded after one from the same RFWT that carries a
    /// later time: that RFWT's clock may have been wrong or changed.
    pub clock_note: bool,
}

/// One page of the time line, newest first.
#[derive(Clone, PartialEq, Debug, Default, Serialize, Deserialize)]
pub struct TimelinePage {
    pub entries: Vec<TimelineEntry>,
    /// Where the next older page starts, when there is one. Goes into the
    /// `before` part of the address as it is.
    pub older: Option<String>,
}

/// What the time line's filters can be set to.
#[derive(Clone, PartialEq, Debug, Default, Serialize, Deserialize)]
pub struct TimelineOptions {
    /// Everyone who logged, added or changed something, by name.
    pub people: Vec<String>,
    /// The engagement's assets: id and name.
    pub assets: Vec<(i64, String)>,
}

/// One entry under a technique, or with none.
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct TechniqueEntry {
    /// As on the time line. For a finding, `id` is the finding's own id and
    /// `at` is when it was recorded.
    pub entry: TimelineEntry,
    /// The entry has no technique of its own: this one is on the finding it
    /// is linked to.
    pub through_finding: bool,
}

/// One technique under a tactic, with what was done under it, oldest first.
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct TechniqueGroup {
    /// `T1059.001`.
    pub id: String,
    /// Empty when the bundled list does not have the id.
    pub name: String,
    /// The other tactics this technique is listed under, by name. RFWT does
    /// not record which tactic an action served, so the technique and its
    /// entries are shown under each.
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub also_under: Vec<String>,
    /// Time of the first and of the last entry (UTC, ISO 8601).
    pub first: String,
    pub last: String,
    pub count: usize,
    pub entries: Vec<TechniqueEntry>,
}

/// One ATT&CK tactic with the techniques used under it, by first use.
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct TacticGroup {
    /// Short name (`lateral-movement`); empty for techniques that the
    /// bundled list does not have.
    pub key: String,
    pub label: String,
    pub techniques: Vec<TechniqueGroup>,
}

/// The entries that carry no technique.
#[derive(Clone, PartialEq, Debug, Default, Serialize, Deserialize)]
pub struct Untagged {
    pub count: usize,
    /// Empty when there is none.
    pub first: String,
    pub last: String,
    /// The oldest entries, up to a limit; `count` covers all of them.
    pub entries: Vec<TimelineEntry>,
}

/// The engagement's activity by ATT&CK tactic, then technique.
#[derive(Clone, PartialEq, Debug, Default, Serialize, Deserialize)]
pub struct ByTechnique {
    /// In the order of the ATT&CK matrix; tactics with nothing are left out.
    pub tactics: Vec<TacticGroup>,
    /// How many entries carry at least one technique.
    pub tagged: usize,
    pub untagged: Untagged,
}

/// How RFWT knows that an entry is about an asset.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum PathBasis {
    /// A person linked the entry to the asset.
    #[serde(rename = "linked")]
    Linked,
    /// The destination of the log entry, or the target of the finding, names
    /// one of the asset's addresses.
    #[serde(rename = "named")]
    Named,
    /// The entry is linked to a finding on the asset.
    #[serde(rename = "finding")]
    Finding,
}

impl PathBasis {
    /// Completes "Known from this entry: ...".
    pub fn sentence(self, kind: TimelineKind) -> &'static str {
        match (self, kind) {
            (Self::Linked, _) => "a person linked it to the asset",
            (Self::Named, TimelineKind::Finding) => "its target names the asset",
            (Self::Named, _) => "its destination names the asset",
            (Self::Finding, _) => "it is linked to a finding on the asset",
        }
    }
}

/// A technique seen on an asset, and when first.
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct PathTechnique {
    pub id: String,
    pub name: String,
    pub first: String,
}

/// An asset that a logged action against this one ran from. Inferred: the
/// source of the log entry names an address of that asset.
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct PathFrom {
    pub asset: i64,
    pub name: String,
    /// The earliest such log entry: its id, its time and its source as typed.
    pub log: i64,
    pub at: String,
    pub source: String,
}

/// One step of the path: an asset, at the time it was first touched.
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct PathStep {
    pub asset: i64,
    pub name: String,
    /// The asset's kind, as its key (`host`).
    pub kind: String,
    /// Time of the first and of the last entry about the asset.
    pub first: String,
    pub last: String,
    /// How many entries are about the asset.
    pub count: usize,
    /// The earliest entry about the asset, and how it is known to be.
    pub known_from: TimelineEntry,
    pub basis: PathBasis,
    /// The techniques of the entries about the asset, by first use on it.
    pub techniques: Vec<PathTechnique>,
    /// Inferred, never recorded as such. Empty when no logged action
    /// against the asset ran from another asset.
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub from: Vec<PathFrom>,
}

/// The assets in the order they were first touched.
#[derive(Clone, PartialEq, Debug, Default, Serialize, Deserialize)]
pub struct AttackPath {
    pub steps: Vec<PathStep>,
    /// Assets that no dated entry is about: id and name.
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub untouched: Vec<(i64, String)>,
}

/// Both views worked out from the log, the evidence and the findings.
#[derive(Clone, PartialEq, Debug, Default, Serialize, Deserialize)]
pub struct AttackViews {
    pub by_technique: ByTechnique,
    pub path: AttackPath,
}

/// The kinds of activity the Activity page filters by: label, and the
/// prefixes of the actions it covers (none means everything).
pub const ACTIVITY_KINDS: [(&str, &[&str]); 8] = [
    ("All", &[]),
    ("Evidence", &["evidence."]),
    ("Findings", &["finding."]),
    ("Checklist", &["checklist."]),
    ("Operation log", &["oplog."]),
    ("Cleanup", &["cleanup."]),
    ("Team", &["member.", "engagement."]),
    ("Exports", &["export."]),
];

/// One page of the time line. `asset` must be an asset of this engagement;
/// `kind` is a [`TimelineKind`] key; `from` and `to` are days (YYYY-MM-DD,
/// UTC, both included); `before` is [`TimelinePage::older`] of the page
/// before. Empty means "not filtered".
#[server]
pub async fn get_timeline(
    id: i64,
    asset: Option<i64>,
    #[server(default)] person: String,
    #[server(default)] kind: String,
    #[server(default)] from: String,
    #[server(default)] to: String,
    #[server(default)] before: String,
) -> Result<TimelinePage, ServerFnError> {
    let (state, user) = auth::require_user().await?;
    auth::authorize(&state.pool, &user, id, Need::Read).await?;
    let filter = backend::timeline::Filter::parse(asset, &person, &kind, &from, &to)?;
    Ok(backend::timeline::page(&state.pool, id, &filter, &before, backend::timeline::PAGE).await?)
}

/// The people and assets the time line can be filtered by.
#[server]
pub async fn get_timeline_options(id: i64) -> Result<TimelineOptions, ServerFnError> {
    let (state, user) = auth::require_user().await?;
    auth::authorize(&state.pool, &user, id, Need::Read).await?;
    Ok(backend::timeline::options(&state.pool, id).await?)
}

/// The time line by ATT&CK technique and the path through the assets. Both
/// are worked out from what is already stored; see `backend::attack` for the
/// rules. `person` is a name; `from` and `to` are days (YYYY-MM-DD, UTC,
/// both included). Empty means "not filtered": the whole engagement.
#[server]
pub async fn get_attack_views(
    id: i64,
    #[server(default)] person: String,
    #[server(default)] from: String,
    #[server(default)] to: String,
) -> Result<AttackViews, ServerFnError> {
    let (state, user) = auth::require_user().await?;
    auth::authorize(&state.pool, &user, id, Need::Read).await?;
    let filter = backend::attack::Filter::parse(&person, &from, &to)?;
    Ok(backend::attack::views(&state.pool, id, &filter).await?)
}

/// Everyone named in the engagement's activity log, for the Activity page.
#[server]
pub async fn list_activity_people(id: i64) -> Result<Vec<String>, ServerFnError> {
    let (state, user) = auth::require_user().await?;
    auth::authorize(&state.pool, &user, id, Need::Read).await?;
    Ok(backend::timeline::activity_people(&state.pool, id).await?)
}

/// The activity log, newest first, filtered: `show` is a label from
/// [`ACTIVITY_KINDS`], `person` a name, `from` and `to` days (YYYY-MM-DD,
/// UTC, both included). `before` pages to older entries.
#[server]
pub async fn list_activity_filtered(
    id: i64,
    #[server(default)] show: String,
    #[server(default)] person: String,
    #[server(default)] from: String,
    #[server(default)] to: String,
    before: Option<i64>,
) -> Result<Vec<ActivityEntry>, ServerFnError> {
    let (state, user) = auth::require_user().await?;
    auth::authorize(&state.pool, &user, id, Need::Read).await?;
    let filter = backend::timeline::ActivityFilter::parse(&show, &person, &from, &to)?;
    Ok(
        backend::timeline::activity(&state.pool, id, &filter, before, backend::timeline::PAGE)
            .await?,
    )
}
