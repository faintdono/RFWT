//! Server function for the Checks page: lists to work through, worked out
//! when read. Reading needs membership of the engagement.

use leptos::prelude::*;
use serde::{Deserialize, Serialize};

use crate::model::{ScopeVerdict, Severity};

#[cfg(feature = "ssr")]
use crate::backend::{
    self,
    auth::{self, Need},
};

/// A finding named by a check.
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct CheckFinding {
    pub id: i64,
    pub title: String,
    pub severity: Severity,
    pub target: String,
}

/// Evidence that is linked to no finding and no checklist item.
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct CheckEvidence {
    pub id: i64,
    /// Label of the kind, for example "Tool output".
    pub kind: String,
    pub title: String,
    pub added_by: String,
    /// As stored: UTC.
    pub added_at: String,
    /// A stored file (screenshot or other file) that can be opened by id.
    pub is_file: bool,
}

/// A screenshot whose redacted copy was drawn by a browser, before the
/// server made the copies itself.
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct CheckOldCopy {
    pub id: i64,
    pub title: String,
    /// Who made the copy, and when (UTC).
    pub made_by: String,
    pub made_at: String,
    /// The page that shows the screenshot.
    pub href: String,
}

/// A finding whose target is outside the scope.
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct CheckScopeFinding {
    pub finding: CheckFinding,
    pub verdict: ScopeVerdict,
}

/// A destination outside the scope, with the log entries that name it.
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct CheckScopeLog {
    pub destination: String,
    /// Log entries with exactly this destination.
    pub entries: i64,
    /// When the latest of them happened, UTC.
    pub last_at: String,
    pub verdict: ScopeVerdict,
}

/// One list: how many items it has in all, and the first of them.
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct CheckList<T> {
    pub count: i64,
    pub items: Vec<T>,
}

impl<T> Default for CheckList<T> {
    fn default() -> Self {
        Self {
            count: 0,
            items: Vec::new(),
        }
    }
}

/// Everything on the Checks page.
#[derive(Clone, PartialEq, Debug, Default, Serialize, Deserialize)]
pub struct Checks {
    pub unlinked_evidence: CheckList<CheckEvidence>,
    pub no_evidence: CheckList<CheckFinding>,
    pub no_cvss: CheckList<CheckFinding>,
    /// Groups of findings that may be the same one; `count` is the number
    /// of groups.
    pub duplicates: CheckList<Vec<CheckFinding>>,
    pub scope_findings: CheckList<CheckScopeFinding>,
    /// `count` is the number of log entries, `items` one row per destination.
    pub scope_log: CheckList<CheckScopeLog>,
    /// Redacted copies of screenshots that an older version made.
    #[serde(default)]
    pub old_copies: CheckList<CheckOldCopy>,
    /// Redacted copies that could not be checked yet: more than one load of
    /// the page checks, or their files cannot be read.
    #[serde(default)]
    pub unchecked_copies: i64,
}

impl Checks {
    /// Items waiting in all the lists together.
    pub fn total(&self) -> i64 {
        self.unlinked_evidence.count
            + self.no_evidence.count
            + self.no_cvss.count
            + self.duplicates.count
            + self.scope_findings.count
            + self.scope_log.count
            + self.old_copies.count
    }
}

#[server]
pub async fn get_checks(id: i64) -> Result<Checks, ServerFnError> {
    let (state, user) = auth::require_user().await?;
    auth::authorize(&state.pool, &user, id, Need::Read).await?;
    let mut checks = backend::checks::get(&state.pool, id).await?;
    // Copies that were never checked are checked here, some at each load,
    // and the answer is kept, so this costs decoding a picture once a copy.
    checks.unchecked_copies = backend::redaction::check_unchecked(
        &state.pool,
        &state.files_dir,
        id,
        COPIES_CHECKED_PER_LOAD,
    )
    .await?;
    let (count, items) = backend::redaction::old_copies(&state.pool, id, OLD_COPIES_SHOWN).await?;
    checks.old_copies = CheckList {
        count,
        items: items
            .into_iter()
            .map(|c| CheckOldCopy {
                id: c.evidence_id,
                title: c.title,
                made_by: c.made_by,
                made_at: c.made_at,
                href: c.href,
            })
            .collect(),
    };
    Ok(checks)
}

/// How many redacted copies one load of the Checks page checks.
#[cfg(feature = "ssr")]
const COPIES_CHECKED_PER_LOAD: i64 = 25;
/// How many old copies the Checks page lists.
#[cfg(feature = "ssr")]
const OLD_COPIES_SHOWN: i64 = 50;
