//! "Today": the top of the engagement Overview. It lists what needs the
//! signed-in person, by their role on the engagement. The server decides the
//! role and returns only the lists that role may read.

use leptos::prelude::*;
use serde::{Deserialize, Serialize};

use crate::model::{ActivityEntry, EngagementStatus, Role, Severity};

/// The most rows a list on Today shows before it links to the full page.
pub const TODAY_ROWS: usize = 7;

/// The first rows of a list, and how many rows there are in all.
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct TodayList<T> {
    pub rows: Vec<T>,
    pub total: i64,
}

// Written out so that an empty list does not need `T: Default`.
impl<T> Default for TodayList<T> {
    fn default() -> Self {
        Self {
            rows: Vec::new(),
            total: 0,
        }
    }
}

impl<T> TodayList<T> {
    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }
}

/// A finding on one of the lists.
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct TodayFinding {
    pub id: i64,
    pub title: String,
    pub severity: Severity,
    /// The PM's note where changes were requested; empty on other lists.
    pub note: String,
}

/// A checklist item the person updated and has not finished.
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct TodayChecklistItem {
    pub id: i64,
    pub item_ref: String,
    pub title: String,
}

/// Findings that wait for the PM's review, from one person's field copy.
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct ReviewGroup {
    /// Whose field copy they came from, or "a field copy" when unknown.
    pub from: String,
    pub findings: TodayList<TodayFinding>,
}

/// What one member has done on the engagement so far.
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct MemberProgress {
    pub user_id: i64,
    pub name: String,
    pub role: Role,
    /// Findings they created.
    pub findings: i64,
    /// Checklist items they were the last to update.
    pub checklist_items: i64,
}

/// Where the engagement stands, and what comes next.
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct TodayState {
    pub status: EngagementStatus,
    /// Where an offline handoff stands ("issued", "in_review", "returned").
    pub handoff: Option<String>,
    /// This RFWT holds a field copy of the engagement.
    pub field_copy: bool,
    /// One sentence saying what the next step is.
    pub next_step: String,
}

/// Today for someone who tests: a pentester, or anyone who can contribute on
/// a field copy (the PM's duties stay on the PM's RFWT).
#[derive(Clone, PartialEq, Debug, Default, Serialize, Deserialize)]
pub struct PentesterToday {
    pub assigned: TodayList<TodayFinding>,
    /// Findings the PM asked to change, with the PM's note.
    pub changes_requested: TodayList<TodayFinding>,
    /// The person's findings with no evidence linked.
    pub no_evidence: TodayList<TodayFinding>,
    pub checklist: TodayList<TodayChecklistItem>,
    /// Field copy only: the "Send to the PM" line is shown.
    pub can_send: bool,
    /// Field copy only: when the last return was made here.
    pub last_return: Option<String>,
}

/// Today for the PM, on the PM's RFWT.
#[derive(Clone, PartialEq, Debug, Default, Serialize, Deserialize)]
pub struct PmToday {
    /// Findings awaiting review, grouped by whose field copy they came from.
    pub review: Vec<ReviewGroup>,
    pub unassigned: TodayList<TodayFinding>,
    pub progress: Vec<MemberProgress>,
    /// A handoff exists, so returns can be imported.
    pub can_import: bool,
}

/// Today for a viewer: read-only.
#[derive(Clone, PartialEq, Debug, Default, Serialize, Deserialize)]
pub struct ViewerToday {
    /// Finding counts in `Severity::ALL` order.
    pub severity: Vec<(Severity, i64)>,
    /// The latest activity entries, newest first.
    pub recent: Vec<ActivityEntry>,
}

/// The lists for the person's role. Only one role's data is ever sent.
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub enum TodayLists {
    Pentester(PentesterToday),
    Pm(PmToday),
    Viewer(ViewerToday),
}

#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct Today {
    pub state: TodayState,
    pub lists: TodayLists,
}

/// What needs the signed-in person on this engagement. Members only; the
/// role is read on the server, never taken from the request.
#[server]
pub async fn get_today(id: i64) -> Result<Today, ServerFnError> {
    use crate::backend::{auth, today};
    let (state, user) = auth::require_user().await?;
    // `load_for` checks membership (`auth::authorize`, `Need::Read`) and
    // picks the lists from the role it finds.
    Ok(today::load_for(&state.pool, &user, id).await?)
}
