//! The preview of one finding beside the findings list: the few facts that
//! say what it is, the start of its description and its first evidence item.
//! Reading needs membership of the engagement, like the finding itself.

use leptos::prelude::*;
use serde::{Deserialize, Serialize};

use crate::model::{EvidenceKind, FixStatus, ReviewState, Severity};

#[cfg(feature = "ssr")]
use crate::backend::{
    AppError,
    auth::{self, Need},
};

/// What the preview pane shows. Text is cut on the server, so a long write-up
/// or a large capture is never sent for a preview.
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct FindingPreview {
    pub id: i64,
    pub title: String,
    pub severity: Severity,
    pub fix_status: FixStatus,
    /// The PM's review, only on engagements handed off with packages.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub review: Option<ReviewState>,
    /// Display name of the person the finding is assigned to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assignee: Option<String>,
    pub target: String,
    /// The first lines of the description.
    pub description: String,
    /// The description goes on after what is shown.
    pub description_cut: bool,
    pub evidence_count: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_evidence: Option<PreviewEvidence>,
    pub updated_at: String,
}

/// The first evidence item of a finding, cut down for the preview.
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct PreviewEvidence {
    pub id: i64,
    pub kind: EvidenceKind,
    pub title: String,
    /// The first lines of the request or the tool output (the redacted copy
    /// when one exists); the file name for a screenshot or a file.
    pub text: String,
    /// The text goes on after what is shown.
    pub text_cut: bool,
}

/// Lines of the description shown in the preview.
#[cfg(feature = "ssr")]
const DESCRIPTION_LINES: usize = 6;
/// Lines of the first evidence item shown in the preview.
#[cfg(feature = "ssr")]
const EVIDENCE_LINES: usize = 8;
/// Characters shown of either, whatever the number of lines.
#[cfg(feature = "ssr")]
const PREVIEW_CHARS: usize = 600;
/// Characters read from the database for either: one more than is shown, so a
/// longer text is known to be cut.
#[cfg(feature = "ssr")]
const READ_CHARS: i64 = 601;

/// The start of `text`: at most `max_lines` lines and `max_chars` characters,
/// and whether anything was left out.
#[cfg(feature = "ssr")]
fn first_lines(text: &str, max_lines: usize, max_chars: usize) -> (String, bool) {
    let text = text.trim();
    let mut end = 0;
    for (lines, line) in text.split_inclusive('\n').enumerate() {
        if lines == max_lines {
            break;
        }
        end += line.len();
    }
    let mut shown = &text[..end];
    if let Some((at, _)) = shown.char_indices().nth(max_chars) {
        shown = &shown[..at];
    }
    let shown = shown.trim_end();
    (shown.to_owned(), shown.len() < text.len())
}

/// The preview of finding `finding_id`, which must be on engagement `id`.
#[server]
pub async fn get_finding_preview(
    id: i64,
    finding_id: i64,
) -> Result<FindingPreview, ServerFnError> {
    Ok(load(id, finding_id).await?)
}

#[cfg(feature = "ssr")]
async fn load(id: i64, finding_id: i64) -> Result<FindingPreview, AppError> {
    let (state, user) = auth::require_user().await?;
    auth::authorize(&state.pool, &user, id, Need::Read).await?;
    type Row = (
        String,
        String,
        String,
        String,
        String,
        String,
        i64,
        Option<String>,
        Option<String>,
    );
    // The engagement is part of the lookup: a finding of another engagement
    // is "not found" here, whatever the user may read elsewhere.
    let row: Option<Row> = sqlx::query_as(
        "SELECT f.title, f.severity, f.fix_status, f.target, substr(f.description, 1, ?),
                f.updated_at,
                (SELECT COUNT(*) FROM evidence_links l WHERE l.finding_id = f.id),
                CASE WHEN e.handoff_state IS NOT NULL THEN f.review_state END,
                (SELECT u.display_name FROM finding_assignees a
                 JOIN users u ON u.id = a.assignee_user_id WHERE a.finding_id = f.id)
         FROM findings f JOIN engagements e ON e.id = f.engagement_id
         WHERE f.id = ? AND f.engagement_id = ?",
    )
    .bind(READ_CHARS)
    .bind(finding_id)
    .bind(id)
    .fetch_optional(&state.pool)
    .await?;
    let (
        title,
        severity,
        fix_status,
        target,
        description,
        updated_at,
        evidence_count,
        review,
        assignee,
    ) = row.ok_or(AppError::NotFound)?;
    let unknown = |what: &str| AppError::invalid(format!("Unknown {what}."));
    let review = match review {
        Some(r) => Some(ReviewState::from_key(&r).ok_or_else(|| unknown("review state"))?),
        None => None,
    };

    // Text evidence that has a redacted copy is shown from that copy, as on
    // every other page; screenshots and files have none.
    let first: Option<(i64, String, String, String, Option<String>)> = sqlx::query_as(
        "SELECT v.id, v.kind, v.title,
                CASE WHEN v.kind IN ('screenshot', 'file') THEN ''
                     ELSE substr(COALESCE(r.body, v.body), 1, ?) END,
                v.original_name
         FROM evidence_links l
         JOIN evidence v ON v.id = l.evidence_id
         LEFT JOIN evidence_redactions r ON r.evidence_id = v.id
         WHERE l.finding_id = ? AND v.engagement_id = ?
         ORDER BY l.id LIMIT 1",
    )
    .bind(READ_CHARS)
    .bind(finding_id)
    .bind(id)
    .fetch_optional(&state.pool)
    .await?;
    let first_evidence = match first {
        Some((evidence_id, kind, title, body, original_name)) => {
            let kind = EvidenceKind::from_key(&kind).ok_or_else(|| unknown("evidence kind"))?;
            let (text, text_cut) = if kind.has_file() {
                (original_name.unwrap_or_default().trim().to_owned(), false)
            } else {
                first_lines(&body, EVIDENCE_LINES, PREVIEW_CHARS)
            };
            Some(PreviewEvidence {
                id: evidence_id,
                kind,
                title,
                text,
                text_cut,
            })
        }
        None => None,
    };

    let (description, description_cut) =
        first_lines(&description, DESCRIPTION_LINES, PREVIEW_CHARS);
    Ok(FindingPreview {
        id: finding_id,
        title,
        severity: Severity::from_key(&severity).ok_or_else(|| unknown("severity"))?,
        fix_status: FixStatus::from_key(&fix_status).ok_or_else(|| unknown("fix status"))?,
        review,
        assignee,
        target,
        description,
        description_cut,
        evidence_count,
        first_evidence,
        updated_at,
    })
}

#[cfg(all(test, feature = "ssr"))]
mod tests {
    use super::first_lines;

    #[test]
    fn short_text_is_kept_whole() {
        assert_eq!(
            first_lines("  one\ntwo \n", 6, 600),
            ("one\ntwo".to_owned(), false)
        );
        assert_eq!(first_lines("", 6, 600), (String::new(), false));
    }

    #[test]
    fn long_text_is_cut_by_lines_then_by_characters() {
        assert_eq!(first_lines("a\nb\nc\nd", 2, 600), ("a\nb".to_owned(), true));
        // Characters, not bytes: a cut never lands inside one.
        assert_eq!(first_lines("ééééé", 6, 3), ("ééé".to_owned(), true));
        assert_eq!(first_lines("abc", 6, 3), ("abc".to_owned(), false));
    }
}
