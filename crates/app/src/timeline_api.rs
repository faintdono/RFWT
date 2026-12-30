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
