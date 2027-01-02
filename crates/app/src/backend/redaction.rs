//! Redacted copies of text evidence (migration 0025) and of screenshots (0033).
//!
//! The evidence row, its text or file and its SHA-256 are never changed. A
//! redaction is a derived copy in its own table: the redacted text, the hash
//! of the original it was made from, who made it and when, and the regions
//! removed (offsets into the original, never the removed text). Every region
//! is replaced by a visible marker.
//!
//! For a screenshot the copy is a second image file with black boxes over
//! what must not be seen. The browser says where the boxes are and the
//! server makes the copy from the original (`redact_image`), so the copy is
//! the original with exactly those boxes painted and nothing else changed. A
//! copy that arrives in a handoff file is checked against the same rule
//! before it is stored. Neither can tell whether the boxes cover what they
//! should; the person who draws them answers for that, by name, in the
//! activity log.
//!
//! Who sees what, enforced here and in the callers:
//! - Everyone who can read the engagement, and every API token, MCP client,
//!   report and export, gets the redacted text once a redaction exists.
//! - Only a PM (or the person who made the redaction, to edit it) can read the
//!   original, on request, and each such read is written to the activity log.
//! - Packages carry both, so a field copy loses nothing.
//!
//! Not covered: the activity log is append-only and hash-chained and is left
//! alone; copies kept in `deleted_items` keep the original text; titles are
//! not redacted; attached files other than screenshots cannot be redacted.
//!
//! Deleted evidence keeps its redaction with its copy in `deleted_items`
//! (migration 0034), and `trash::restore` puts it back, so the redacted copy
//! is what shows again. The file of a screenshot's copy stays on disk for as
//! long as the deleted item does.

use std::collections::HashMap;
use std::path::Path;

use sqlx::SqlitePool;

use super::{
    AppError, activity,
    auth::{self, Owned},
    evidence, redact_image,
};
use crate::{
    model::{CurrentUser, Evidence, EvidenceKind, OriginalText, RedactionInfo, Region},
    redact::{self, Rules, Span},
};

/// A stored redaction with the name of its author.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stored {
    pub evidence_id: i64,
    pub body: String,
    pub body2: String,
    pub original_sha256: String,
    pub redacted_sha256: String,
    pub spans: usize,
    pub author_id: i64,
    pub made_by: String,
    pub made_at: String,
    /// Written on another RFWT; read-only here.
    pub foreign: bool,
    /// The redacted copy of a screenshot: its stored file. `None` for text.
    pub file_name: Option<String>,
    /// The copy was checked and is not its original with the boxes painted
    /// (see [`check_unchecked`]). Read from what the check left; nothing is
    /// decoded to know it.
    pub old_copy: bool,
}

impl Stored {
    /// The public facts, flagging a redaction made for different text than
    /// the evidence has now.
    pub fn info(&self, current_sha256: &str) -> RedactionInfo {
        RedactionInfo {
            original_sha256: self.original_sha256.clone(),
            redacted_sha256: self.redacted_sha256.clone(),
            spans: self.spans,
            made_by: self.made_by.clone(),
            made_at: self.made_at.clone(),
            stale: self.original_sha256 != current_sha256,
            old_copy: self.old_copy,
        }
    }
}

/// evidence_id, body, body2, original_sha256, redacted_sha256, spans, created_by,
/// author name, created_at, origin_instance, file_name, regions, whether
/// the copy was found to be an old one
type Row = (
    i64,
    String,
    String,
    String,
    String,
    String,
    i64,
    String,
    String,
    Option<String>,
    Option<String>,
    String,
    bool,
);

/// The columns of [`Row`], then `$tail`, as one static string.
macro_rules! select {
    ($tail:literal) => {
        concat!(
            "SELECT r.evidence_id, r.body, r.body2, r.original_sha256, r.redacted_sha256,
                    r.spans, r.created_by, u.display_name, r.created_at, r.origin_instance,
                    r.file_name, r.regions,
                    r.file_name IS NOT NULL AND COALESCE(r.copy_check = 'old'
                        AND r.copy_check_sha256 = r.redacted_sha256, 0)
             FROM evidence_redactions r JOIN users u ON u.id = r.created_by ",
            $tail
        )
    };
}

fn stored(r: Row) -> Stored {
    Stored {
        evidence_id: r.0,
        body: r.1,
        body2: r.2,
        original_sha256: r.3,
        redacted_sha256: r.4,
        // Boxes on an image, or regions of text.
        spans: if r.10.is_some() {
            serde_json::from_str::<Vec<Region>>(&r.11).map_or(0, |b| b.len())
        } else {
            serde_json::from_str::<Vec<Span>>(&r.5).map_or(0, |s| s.len())
        },
        author_id: r.6,
        made_by: r.7,
        made_at: r.8,
        foreign: r.9.is_some(),
        file_name: r.10,
        old_copy: r.12,
    }
}

/// The redaction of one piece of evidence, if any.
pub async fn get(pool: &SqlitePool, evidence_id: i64) -> Result<Option<Stored>, AppError> {
    let row: Option<Row> = sqlx::query_as(select!("WHERE r.evidence_id = ?"))
        .bind(evidence_id)
        .fetch_optional(pool)
        .await?;
    Ok(row.map(stored))
}

/// Every redaction on an engagement, by evidence id.
pub async fn for_engagement(
    pool: &SqlitePool,
    engagement_id: i64,
) -> Result<HashMap<i64, Stored>, AppError> {
    let rows: Vec<Row> = sqlx::query_as(select!(
        "JOIN evidence v ON v.id = r.evidence_id WHERE v.engagement_id = ?"
    ))
    .bind(engagement_id)
    .fetch_all(pool)
    .await?;
    Ok(rows.into_iter().map(|r| (r.0, stored(r))).collect())
}

/// Replaces the text of every redacted item in `list` with its redacted copy
/// and says so. Every route that hands evidence text to a user, a token or an
/// export calls this (or the equivalent in `report`).
pub async fn overlay<'a>(
    pool: &SqlitePool,
    list: impl IntoIterator<Item = &'a mut Evidence>,
) -> Result<(), AppError> {
    // Screenshots too: their file is swapped where it is served, and here
    // the evidence only learns that a redacted copy exists.
    let mut list: Vec<&mut Evidence> = list
        .into_iter()
        .filter(|e| e.kind != EvidenceKind::File)
        .collect();
    if list.is_empty() {
        return Ok(());
    }
    let json = format!(
        "[{}]",
        list.iter()
            .map(|e| e.id.to_string())
            .collect::<Vec<_>>()
            .join(",")
    );
    let rows: Vec<Row> = sqlx::query_as(select!(
        "WHERE r.evidence_id IN (SELECT value FROM json_each(?))"
    ))
    .bind(json)
    .fetch_all(pool)
    .await?;
    let mut found: HashMap<i64, Stored> = rows.into_iter().map(|r| (r.0, stored(r))).collect();
    for e in &mut list {
        if let Some(r) = found.remove(&e.id) {
            // A text redaction on a screenshot, or the reverse, is not shown.
            if e.kind.has_file() != r.file_name.is_some() {
                continue;
            }
            e.redaction = Some(r.info(&e.sha256));
            e.redacted = true;
            if !e.kind.has_file() {
                e.body = r.body;
                e.body2 = r.body2;
            }
        }
    }
    Ok(())
}

/// The evidence row a redaction is made from.
struct Source {
    kind: EvidenceKind,
    body: String,
    body2: String,
    sha256: String,
}

async fn source(
    pool: &SqlitePool,
    engagement_id: i64,
    evidence_id: i64,
) -> Result<Source, AppError> {
    let row: Option<(String, String, String, String)> = sqlx::query_as(
        "SELECT kind, body, body2, sha256 FROM evidence WHERE id = ? AND engagement_id = ?",
    )
    .bind(evidence_id)
    .bind(engagement_id)
    .fetch_optional(pool)
    .await?;
    let (kind, body, body2, sha256) = row.ok_or(AppError::NotFound)?;
    Ok(Source {
        kind: EvidenceKind::from_key(&kind).ok_or(AppError::Internal)?,
        body,
        body2,
        sha256,
    })
}

const MSG_FILES: &str = "This is done on text evidence. A screenshot is redacted with boxes drawn over it; other files cannot be redacted.";
const MSG_NOT_IMAGE: &str = "Only screenshots are redacted with boxes.";
const MSG_OWNER: &str = "Only a PM, or the person who made this redaction, can change it.";

/// The original text, for the viewer's "Show original" (PMs only) and for the
/// redaction dialog (`editing`: also the person who made the redaction). With
/// no redaction the text is what everyone already sees. Reading the original
/// of redacted evidence is written to the activity log.
pub async fn original(
    pool: &SqlitePool,
    engagement_id: i64,
    user: &CurrentUser,
    is_pm: bool,
    evidence_id: i64,
    editing: bool,
) -> Result<OriginalText, AppError> {
    let src = source(pool, engagement_id, evidence_id).await?;
    if src.kind.has_file() {
        return Err(AppError::invalid(MSG_FILES));
    }
    if let Some(r) = get(pool, evidence_id).await? {
        let author = editing && r.author_id == user.id;
        if !is_pm && !author {
            return Err(AppError::Forbidden);
        }
        let label = activity::evidence_label(pool, evidence_id).await?;
        activity::record(
            pool,
            engagement_id,
            user,
            "redaction.original_viewed",
            format!("Viewed the original of redacted {label}"),
        )
        .await?;
    }
    Ok(OriginalText {
        body: src.body,
        body2: src.body2,
    })
}

/// Makes (or replaces) the redaction of text evidence from `rules`, applied to
/// the original. The caller has authorized `Need::Contribute`.
pub async fn save(
    pool: &SqlitePool,
    engagement_id: i64,
    user: &CurrentUser,
    is_pm: bool,
    evidence_id: i64,
    rules: &Rules,
) -> Result<RedactionInfo, AppError> {
    let src = source(pool, engagement_id, evidence_id).await?;
    if src.kind.has_file() {
        return Err(AppError::invalid(MSG_FILES));
    }
    auth::ensure_local(pool, Owned::Evidence, evidence_id).await?;
    let existing = get(pool, evidence_id).await?;
    if let Some(r) = &existing {
        if r.foreign {
            return Err(AppError::invalid(auth::MSG_FOREIGN));
        }
        if !is_pm && r.author_id != user.id {
            return Err(AppError::invalid(MSG_OWNER));
        }
    }
    let done = redact::apply(&src.body, &src.body2, rules).map_err(AppError::invalid)?;
    if done.spans.is_empty() {
        return Err(AppError::invalid(
            "Nothing matched, so nothing was redacted.",
        ));
    }
    let redacted_sha256 = evidence::text_digest(&done.body, &done.body2);
    let spans = serde_json::to_string(&done.spans).map_err(|_| AppError::Internal)?;
    let (made_at,): (String,) = sqlx::query_as(
        "INSERT INTO evidence_redactions
             (evidence_id, body, body2, original_sha256, redacted_sha256, spans, created_by)
         VALUES (?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT (evidence_id) DO UPDATE SET
             body = excluded.body, body2 = excluded.body2,
             original_sha256 = excluded.original_sha256,
             redacted_sha256 = excluded.redacted_sha256, spans = excluded.spans,
             created_by = excluded.created_by,
             file_name = NULL, mime = NULL, regions = '[]',
             copy_check = NULL, copy_check_sha256 = NULL,
             created_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now')
         RETURNING created_at",
    )
    .bind(evidence_id)
    .bind(&done.body)
    .bind(&done.body2)
    .bind(&src.sha256)
    .bind(&redacted_sha256)
    .bind(&spans)
    .bind(user.id)
    .fetch_one(pool)
    .await?;
    let label = activity::evidence_label(pool, evidence_id).await?;
    let short: String = redacted_sha256.chars().take(12).collect();
    let (action, verb) = if existing.is_some() {
        ("redaction.replaced", "Replaced the redaction of")
    } else {
        ("redaction.created", "Redacted")
    };
    activity::record(
        pool,
        engagement_id,
        user,
        action,
        format!(
            "{verb} {label}: {} regions hidden, redacted copy sha256 {short}…",
            done.spans.len()
        ),
    )
    .await?;
    Ok(RedactionInfo {
        original_sha256: src.sha256,
        redacted_sha256,
        spans: done.spans.len(),
        made_by: user.display_name.clone(),
        made_at,
        stale: false,
        old_copy: false,
    })
}

/// The stored file of a screenshot, checked against the hash recorded when
/// it was captured.
async fn original_file(
    pool: &SqlitePool,
    files_dir: &Path,
    evidence_id: i64,
    sha256: &str,
) -> Result<Vec<u8>, AppError> {
    let (name,): (Option<String>,) = sqlx::query_as("SELECT file_name FROM evidence WHERE id = ?")
        .bind(evidence_id)
        .fetch_one(pool)
        .await?;
    let name = name.ok_or(AppError::Internal)?;
    if !name.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(AppError::Internal);
    }
    let bytes = tokio::fs::read(files_dir.join(&name)).await?;
    if super::files::sha256_hex(&bytes) != sha256 {
        return Err(AppError::invalid(
            "The stored screenshot no longer matches the hash recorded when it was captured, so no copy was made from it.",
        ));
    }
    Ok(bytes)
}

/// Makes (or replaces) the redacted copy of a screenshot: the original with
/// `regions` painted black, made here from the stored file. `seen` is the
/// size the browser showed the screenshot at, so boxes drawn on a picture of
/// another size are refused. The caller has authorized `Need::Contribute`.
#[allow(clippy::too_many_arguments)]
pub async fn save_image(
    pool: &SqlitePool,
    files_dir: &Path,
    engagement_id: i64,
    user: &CurrentUser,
    is_pm: bool,
    evidence_id: i64,
    regions: &[Region],
    seen: Option<(u32, u32)>,
) -> Result<RedactionInfo, AppError> {
    let src = source(pool, engagement_id, evidence_id).await?;
    if src.kind != EvidenceKind::Screenshot {
        return Err(AppError::invalid(MSG_NOT_IMAGE));
    }
    auth::ensure_local(pool, Owned::Evidence, evidence_id).await?;
    let existing = get(pool, evidence_id).await?;
    if let Some(r) = &existing {
        if r.foreign {
            return Err(AppError::invalid(auth::MSG_FOREIGN));
        }
        if !is_pm && r.author_id != user.id {
            return Err(AppError::invalid(MSG_OWNER));
        }
    }
    // Before any file is read: a request with no box, or far too many.
    redact_image::check_count(regions).map_err(AppError::invalid)?;
    let original = original_file(pool, files_dir, evidence_id, &src.sha256).await?;
    let made = redact_image::make_copy(original, regions.to_vec(), seen)
        .await
        .map_err(AppError::invalid)?;
    let bytes = &made.png[..];
    if bytes.len() > super::files::MAX_UPLOAD_BYTES {
        return Err(AppError::invalid(
            "The redacted copy would be larger than the upload limit, so it was not made.",
        ));
    }
    let redacted_sha256 = super::files::sha256_hex(bytes);
    if redacted_sha256 == src.sha256 {
        return Err(AppError::invalid(
            "The copy is the same as the original: nothing was redacted.",
        ));
    }
    let file_name = super::files::random_name()?;
    tokio::fs::write(files_dir.join(&file_name), bytes).await?;
    let boxes = serde_json::to_string(regions).map_err(|_| AppError::Internal)?;
    // The rule above is repeated in the statement: two people saving at once
    // both saw no copy, and the second must not replace the first's. The
    // copy was made here from the original and the boxes, so it is recorded
    // as checked without decoding it again.
    let saved: Result<Option<(String,)>, sqlx::Error> = sqlx::query_as(
        "INSERT INTO evidence_redactions
             (evidence_id, body, body2, original_sha256, redacted_sha256, spans, created_by,
              file_name, mime, regions, copy_check, copy_check_sha256)
         VALUES (?, '', '', ?, ?, '[]', ?, ?, 'image/png', ?, 'ok', ?)
         ON CONFLICT (evidence_id) DO UPDATE SET
             body = '', body2 = '', spans = '[]',
             original_sha256 = excluded.original_sha256,
             redacted_sha256 = excluded.redacted_sha256,
             created_by = excluded.created_by,
             file_name = excluded.file_name, mime = excluded.mime,
             regions = excluded.regions,
             copy_check = excluded.copy_check,
             copy_check_sha256 = excluded.copy_check_sha256,
             created_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now')
         WHERE evidence_redactions.origin_instance IS NULL
           AND (evidence_redactions.created_by = excluded.created_by OR ?)
         RETURNING created_at",
    )
    .bind(evidence_id)
    .bind(&src.sha256)
    .bind(&redacted_sha256)
    .bind(user.id)
    .bind(&file_name)
    .bind(&boxes)
    .bind(&redacted_sha256)
    .bind(is_pm)
    .fetch_optional(pool)
    .await;
    let (made_at,) = match saved {
        Ok(Some(row)) => row,
        Ok(None) => {
            let _ = tokio::fs::remove_file(files_dir.join(&file_name)).await;
            return Err(AppError::invalid(MSG_OWNER));
        }
        Err(e) => {
            let _ = tokio::fs::remove_file(files_dir.join(&file_name)).await;
            return Err(e.into());
        }
    };
    sweep(pool, files_dir).await?;
    let label = activity::evidence_label(pool, evidence_id).await?;
    let short: String = redacted_sha256.chars().take(12).collect();
    let (action, verb) = if existing.is_some() {
        ("redaction.replaced", "Replaced the redaction of")
    } else {
        ("redaction.created", "Redacted")
    };
    activity::record(
        pool,
        engagement_id,
        user,
        action,
        format!(
            "{verb} {label}: {} boxes drawn, redacted copy sha256 {short}…",
            regions.len()
        ),
    )
    .await?;
    Ok(RedactionInfo {
        original_sha256: src.sha256,
        redacted_sha256,
        spans: regions.len(),
        made_by: user.display_name.clone(),
        made_at,
        stale: false,
        old_copy: false,
    })
}

/// The file to send in place of a screenshot: its redacted copy, when it has
/// one. (stored file name, content type)
pub async fn shown_file(
    pool: &SqlitePool,
    evidence_id: i64,
) -> Result<Option<(String, String)>, AppError> {
    // Only for a screenshot: a row of this shape on anything else is not
    // made here and is refused on import, and must never swap a file.
    let row: Option<(String, Option<String>)> = sqlx::query_as(
        "SELECT r.file_name, r.mime FROM evidence_redactions r
         JOIN evidence v ON v.id = r.evidence_id
         WHERE r.evidence_id = ? AND r.file_name IS NOT NULL AND v.kind = 'screenshot'",
    )
    .bind(evidence_id)
    .fetch_optional(pool)
    .await?;
    Ok(row.map(|(name, mime)| (name, mime.unwrap_or_else(|| "image/png".to_owned()))))
}

/// Checks that `user` may fetch the original file of a screenshot, and logs
/// it when the screenshot has a redacted copy: a PM, or the person who made
/// the copy while they can still contribute (to make it again). With no
/// redacted copy there is nothing to protect and nothing is logged.
pub async fn allow_original_file(
    pool: &SqlitePool,
    engagement_id: i64,
    user: &CurrentUser,
    is_pm: bool,
    can_contribute: bool,
    evidence_id: i64,
) -> Result<(), AppError> {
    let Some(r) = get(pool, evidence_id).await? else {
        return Ok(());
    };
    if r.file_name.is_none() {
        return Ok(());
    }
    if !is_pm && !(can_contribute && r.author_id == user.id) {
        return Err(AppError::Forbidden);
    }
    let label = activity::evidence_label(pool, evidence_id).await?;
    activity::record(
        pool,
        engagement_id,
        user,
        "redaction.original_viewed",
        format!("Viewed the original of redacted {label}"),
    )
    .await
}

/// Removes the files of redacted copies that are gone (see migration 0033).
/// A name still used by a redaction or by evidence is left alone, and so is
/// one kept with deleted evidence, which a restore would need (0034).
pub async fn sweep(pool: &SqlitePool, files_dir: &Path) -> Result<(), AppError> {
    let names: Vec<(String, bool)> = sqlx::query_as(
        "SELECT t.file_name,
                EXISTS (SELECT 1 FROM evidence_redactions r WHERE r.file_name = t.file_name)
             OR EXISTS (SELECT 1 FROM evidence v WHERE v.file_name = t.file_name)
             OR EXISTS (SELECT 1 FROM deleted_items d WHERE d.file_name = t.file_name)
             OR EXISTS (SELECT 1 FROM deleted_items d
                        WHERE d.kind = 'evidence'
                          AND d.data ->> '$.redaction.file_name' = t.file_name)
         FROM redaction_files_to_remove t",
    )
    .fetch_all(pool)
    .await?;
    for (name, in_use) in names {
        // Only a note that was dealt with is taken off the list: a name noted
        // meanwhile, or a file that could not be removed, waits for next time.
        let done = if in_use || name.is_empty() || !name.bytes().all(|b| b.is_ascii_hexdigit()) {
            true
        } else {
            match tokio::fs::remove_file(files_dir.join(&name)).await {
                Ok(()) => true,
                Err(e) => e.kind() == std::io::ErrorKind::NotFound,
            }
        };
        if done {
            sqlx::query("DELETE FROM redaction_files_to_remove WHERE file_name = ?")
                .bind(&name)
                .execute(pool)
                .await?;
        }
    }
    Ok(())
}

/// Deletes the redaction, so the original is shown again. PM or its author.
pub async fn remove(
    pool: &SqlitePool,
    engagement_id: i64,
    user: &CurrentUser,
    is_pm: bool,
    evidence_id: i64,
) -> Result<(), AppError> {
    source(pool, engagement_id, evidence_id).await?;
    let r = get(pool, evidence_id).await?.ok_or(AppError::NotFound)?;
    if r.foreign {
        return Err(AppError::invalid(auth::MSG_FOREIGN));
    }
    if !is_pm && r.author_id != user.id {
        return Err(AppError::invalid(MSG_OWNER));
    }
    let label = activity::evidence_label(pool, evidence_id).await?;
    sqlx::query("DELETE FROM evidence_redactions WHERE evidence_id = ?")
        .bind(evidence_id)
        .execute(pool)
        .await?;
    activity::record(
        pool,
        engagement_id,
        user,
        "redaction.removed",
        format!("Removed the redaction of {label}; the original shows again"),
    )
    .await?;
    Ok(())
}

/// What `rfwt-server verify` reports about the redacted copy of one
/// screenshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CopyReport {
    pub engagement_id: i64,
    pub evidence_id: i64,
    pub title: String,
    /// `None` when the copy is the original with its boxes painted.
    pub problem: Option<String>,
}

/// Checks every stored redacted copy of a screenshot against its original
/// and its boxes, read-only. Copies made before the server made them itself
/// were never checked; this is how to find the ones that do not hold. Copies
/// kept with deleted evidence are not looked at.
pub async fn verify_copies(
    pool: &SqlitePool,
    files_dir: &Path,
) -> Result<Vec<CopyReport>, AppError> {
    type CopyRow = (
        i64,
        i64,
        String,
        Option<String>,
        String,
        String,
        String,
        String,
    );
    let rows: Vec<CopyRow> = sqlx::query_as(
        "SELECT v.engagement_id, v.id, v.title, v.file_name, v.sha256,
                r.file_name, r.redacted_sha256, r.regions
         FROM evidence_redactions r JOIN evidence v ON v.id = r.evidence_id
         WHERE r.file_name IS NOT NULL AND v.kind = 'screenshot'
         ORDER BY v.engagement_id, v.id",
    )
    .fetch_all(pool)
    .await?;
    let mut reports = Vec::with_capacity(rows.len());
    for (engagement_id, evidence_id, title, original, sha256, copy, copy_sha256, regions) in rows {
        let problem = check_copy(files_dir, original, &sha256, copy, &copy_sha256, &regions)
            .await
            .err()
            .map(|p| match p {
                CopyProblem::Unusable(why) | CopyProblem::NotTheOriginalPainted(why) => why,
            });
        reports.push(CopyReport {
            engagement_id,
            evidence_id,
            title,
            problem,
        });
    }
    Ok(reports)
}

/// Why the redacted copy of a screenshot does not hold.
enum CopyProblem {
    /// The check could not be made: a file is missing or no longer matches
    /// its recorded hash, or the boxes cannot be read. Says nothing about
    /// how the copy was made.
    Unusable(String),
    /// Both pictures were read, and the copy is not the original with the
    /// boxes painted.
    NotTheOriginalPainted(String),
}

/// Checks one stored redacted copy against its original and its boxes.
async fn check_copy(
    files_dir: &Path,
    original: Option<String>,
    sha256: &str,
    copy: String,
    copy_sha256: &str,
    regions: &str,
) -> Result<(), CopyProblem> {
    let read = |name: String, what: &'static str| async move {
        if name.is_empty() || !name.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(CopyProblem::Unusable(format!(
                "the {what} has no usable file name"
            )));
        }
        tokio::fs::read(files_dir.join(&name)).await.map_err(|e| {
            CopyProblem::Unusable(format!(
                "the {what} cannot be read from the files folder: {e}"
            ))
        })
    };
    let original = read(original.unwrap_or_default(), "original").await?;
    let copy = read(copy, "redacted copy").await?;
    if super::files::sha256_hex(&original) != sha256 {
        return Err(CopyProblem::Unusable(
            "the original no longer matches its recorded hash".to_owned(),
        ));
    }
    if super::files::sha256_hex(&copy) != copy_sha256 {
        return Err(CopyProblem::Unusable(
            "the redacted copy no longer matches its recorded hash".to_owned(),
        ));
    }
    let regions: Vec<Region> = serde_json::from_str(regions)
        .map_err(|_| CopyProblem::Unusable("the recorded boxes cannot be read".to_owned()))?;
    redact_image::verify_copy(original, copy, regions)
        .await
        .map_err(CopyProblem::NotTheOriginalPainted)
}

/// The copies of screenshots that were not checked yet, or were replaced
/// since they were checked. `$tail` narrows and orders them.
macro_rules! unchecked {
    ($tail:literal) => {
        concat!(
            "SELECT v.id, v.file_name, v.sha256, r.file_name, r.redacted_sha256, r.regions
             FROM evidence_redactions r JOIN evidence v ON v.id = r.evidence_id
             WHERE r.file_name IS NOT NULL AND v.kind = 'screenshot'
               AND (r.copy_check IS NULL OR r.copy_check_sha256 IS NOT r.redacted_sha256) ",
            $tail
        )
    };
}

type UncheckedRow = (i64, Option<String>, String, String, String, String);

/// Checks the copies in `rows` and keeps each answer in its row, so a copy
/// is decoded once and not on every view. It stops after `budget` answers:
/// that is how many pairs of pictures one call decodes. A copy the server
/// made is stored as checked by [`save_image`] and never comes here. A check
/// that could not be made (a missing file) is not kept and does not count
/// against the budget: it says nothing about the copy, it decodes nothing,
/// and `rfwt-server verify` reports it. Returns the evidence whose copy is
/// an old one.
async fn check_rows(
    pool: &SqlitePool,
    files_dir: &Path,
    rows: Vec<UncheckedRow>,
    budget: i64,
) -> Result<Vec<i64>, AppError> {
    let mut old = Vec::new();
    let mut answers = 0;
    for (evidence_id, original, sha256, copy, copy_sha256, regions) in rows {
        if answers >= budget {
            break;
        }
        let found =
            match check_copy(files_dir, original, &sha256, copy, &copy_sha256, &regions).await {
                Ok(()) => "ok",
                Err(CopyProblem::NotTheOriginalPainted(_)) => "old",
                Err(CopyProblem::Unusable(_)) => continue,
            };
        // Only for the copy that was checked: one replaced meanwhile keeps
        // what its own save wrote.
        sqlx::query(
            "UPDATE evidence_redactions SET copy_check = ?, copy_check_sha256 = redacted_sha256
             WHERE evidence_id = ? AND redacted_sha256 = ?",
        )
        .bind(found)
        .bind(evidence_id)
        .bind(&copy_sha256)
        .execute(pool)
        .await?;
        answers += 1;
        if found == "old" {
            old.push(evidence_id);
        }
    }
    Ok(old)
}

/// Checks copies of the engagement's screenshots that were not checked yet,
/// until `limit` of them have an answer, and returns how many are still not
/// checked after that (copies whose files cannot be read stay among them).
pub async fn check_unchecked(
    pool: &SqlitePool,
    files_dir: &Path,
    engagement_id: i64,
    limit: i64,
) -> Result<i64, AppError> {
    let rows: Vec<UncheckedRow> =
        sqlx::query_as(unchecked!("AND v.engagement_id = ? ORDER BY v.id"))
            .bind(engagement_id)
            .fetch_all(pool)
            .await?;
    check_rows(pool, files_dir, rows, limit).await?;
    let (left,): (i64,) = sqlx::query_as(concat!(
        "SELECT COUNT(*) FROM (",
        unchecked!("AND v.engagement_id = ?"),
        ")"
    ))
    .bind(engagement_id)
    .fetch_one(pool)
    .await?;
    Ok(left)
}

/// How many unchecked copies one page view checks. Each costs decoding two
/// pictures, once.
pub const CHECKED_PER_VIEW: i64 = 4;

/// For evidence that [`overlay`] was applied to: checks up to
/// [`CHECKED_PER_VIEW`] of the listed screenshots whose copy was never
/// checked, keeps the answers, and marks the ones found to be old. Copies
/// that were checked before cost nothing here beyond one query.
pub async fn note_old_copies<'a>(
    pool: &SqlitePool,
    files_dir: &Path,
    list: impl IntoIterator<Item = &'a mut Evidence>,
) -> Result<(), AppError> {
    let mut list: Vec<&mut Evidence> = list
        .into_iter()
        .filter(|e| e.kind == EvidenceKind::Screenshot && e.redaction.is_some())
        .collect();
    if list.is_empty() {
        return Ok(());
    }
    let json = format!(
        "[{}]",
        list.iter()
            .map(|e| e.id.to_string())
            .collect::<Vec<_>>()
            .join(",")
    );
    let rows: Vec<UncheckedRow> = sqlx::query_as(unchecked!(
        "AND v.id IN (SELECT value FROM json_each(?)) ORDER BY v.id"
    ))
    .bind(json)
    .fetch_all(pool)
    .await?;
    if rows.is_empty() {
        return Ok(());
    }
    let old = check_rows(pool, files_dir, rows, CHECKED_PER_VIEW).await?;
    for e in &mut list {
        if old.contains(&e.id)
            && let Some(info) = &mut e.redaction
        {
            info.old_copy = true;
        }
    }
    Ok(())
}

/// A screenshot whose redacted copy is an old one, for the Checks page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OldCopy {
    pub evidence_id: i64,
    pub title: String,
    pub made_by: String,
    pub made_at: String,
    /// The page that shows the screenshot, with the control to redact it
    /// again.
    pub href: String,
}

/// The screenshots of the engagement whose copy was checked and found to be
/// an old one, newest first, and how many there are in all.
pub async fn old_copies(
    pool: &SqlitePool,
    engagement_id: i64,
    limit: i64,
) -> Result<(i64, Vec<OldCopy>), AppError> {
    const OLD: &str = "FROM evidence_redactions r JOIN evidence v ON v.id = r.evidence_id
         JOIN users u ON u.id = r.created_by
         WHERE v.engagement_id = ? AND v.kind = 'screenshot' AND r.file_name IS NOT NULL
           AND r.copy_check = 'old' AND r.copy_check_sha256 = r.redacted_sha256";
    let (count,): (i64,) = sqlx::query_as(sqlx::AssertSqlSafe(format!("SELECT COUNT(*) {OLD}")))
        .bind(engagement_id)
        .fetch_one(pool)
        .await?;
    type OldRow = (
        i64,
        String,
        String,
        String,
        Option<i64>,
        Option<i64>,
        Option<String>,
    );
    let rows: Vec<OldRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT v.id, v.title, u.display_name, r.created_at, {} {OLD} ORDER BY v.id DESC LIMIT ?",
        evidence::PLACE
    )))
    .bind(engagement_id)
    .bind(limit)
    .fetch_all(pool)
    .await?;
    let items = rows
        .into_iter()
        .map(
            |(evidence_id, title, made_by, made_at, finding, item, list)| OldCopy {
                evidence_id,
                title,
                made_by,
                made_at,
                href: evidence::place_href(engagement_id, finding, item, list.as_deref()),
            },
        )
        .collect();
    Ok((count, items))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::EvidenceOwner;

    struct Fixture {
        pool: SqlitePool,
        user: CurrentUser,
        engagement: i64,
        evidence: i64,
        sha: String,
    }

    async fn user(pool: &SqlitePool, name: &str) -> CurrentUser {
        let (id,): (i64,) = sqlx::query_as(
            "INSERT INTO users (username, display_name, password_hash) VALUES (?, ?, 'x') RETURNING id",
        )
        .bind(name)
        .bind(name)
        .fetch_one(pool)
        .await
        .unwrap();
        CurrentUser {
            id,
            username: name.into(),
            display_name: name.into(),
            is_admin: false,
        }
    }

    async fn setup() -> Fixture {
        let pool = SqlitePool::connect("sqlite::memory:").await.unwrap();
        sqlx::migrate!("./migrations").run(&pool).await.unwrap();
        let user = user(&pool, "ann").await;
        let (engagement,): (i64,) = sqlx::query_as(
            "INSERT INTO engagements (name, client, kind, starts_on, ends_on, status)
             VALUES ('E', 'C', 'AD', '2026-01-01', '2026-01-31', 'active') RETURNING id",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        let (finding,): (i64,) = sqlx::query_as(
            "INSERT INTO findings (engagement_id, title, severity, created_by) VALUES (?, 'F', 'high', ?) RETURNING id",
        )
        .bind(engagement)
        .bind(user.id)
        .fetch_one(&pool)
        .await
        .unwrap();
        let saved = evidence::add_text(
            &pool,
            engagement,
            EvidenceOwner::Finding(finding),
            EvidenceKind::Http,
            "Login",
            "POST /login HTTP/1.1\r\nAuthorization: Bearer abc.def\r\n\r\nuser=ann&password=hunter2",
            "HTTP/1.1 200 OK\r\n\r\n{\"token\": \"hunter2\"}",
            user.id,
        )
        .await
        .unwrap();
        Fixture {
            pool,
            user,
            engagement,
            evidence: saved.id,
            sha: saved.sha256,
        }
    }

    fn rules() -> Rules {
        Rules::parse("hunter2", "authorization").unwrap()
    }

    #[tokio::test]
    async fn redaction_is_a_copy_and_leaves_the_original_alone() {
        let f = setup().await;
        let before: (String, String, String) =
            sqlx::query_as("SELECT body, body2, sha256 FROM evidence WHERE id = ?")
                .bind(f.evidence)
                .fetch_one(&f.pool)
                .await
                .unwrap();
        let info = save(&f.pool, f.engagement, &f.user, false, f.evidence, &rules())
            .await
            .unwrap();
        assert_eq!(info.original_sha256, f.sha);
        assert_ne!(info.redacted_sha256, f.sha);
        assert_eq!(info.spans, 3);
        let after: (String, String, String) =
            sqlx::query_as("SELECT body, body2, sha256 FROM evidence WHERE id = ?")
                .bind(f.evidence)
                .fetch_one(&f.pool)
                .await
                .unwrap();
        assert_eq!(before, after, "the evidence row is untouched");

        let stored = get(&f.pool, f.evidence).await.unwrap().unwrap();
        assert!(stored.body.contains("Authorization: [REDACTED]"));
        assert!(!stored.body.contains("hunter2") && !stored.body2.contains("hunter2"));
        assert_eq!(
            stored.redacted_sha256,
            evidence::text_digest(&stored.body, &stored.body2)
        );
        let (spans,): (String,) =
            sqlx::query_as("SELECT spans FROM evidence_redactions WHERE evidence_id = ?")
                .bind(f.evidence)
                .fetch_one(&f.pool)
                .await
                .unwrap();
        assert!(!spans.contains("hunter2") && !spans.contains("abc.def"));
    }

    #[tokio::test]
    async fn overlay_shows_redacted_text_and_flags_it() {
        let f = setup().await;
        let mut list = vec![Evidence {
            id: f.evidence,
            kind: EvidenceKind::Http,
            title: "Login".into(),
            body: "orig".into(),
            body2: "orig".into(),
            original_name: None,
            sha256: f.sha.clone(),
            created_by: "ann".into(),
            created_at: String::new(),
            links: Vec::new(),
            redacted: false,
            redaction: None,
        }];
        overlay(&f.pool, &mut list).await.unwrap();
        assert!(!list[0].redacted && list[0].body == "orig");
        save(&f.pool, f.engagement, &f.user, false, f.evidence, &rules())
            .await
            .unwrap();
        overlay(&f.pool, &mut list).await.unwrap();
        let e = &list[0];
        assert!(e.redacted);
        assert!(e.body.contains("[REDACTED]"));
        let info = e.redaction.as_ref().unwrap();
        assert_eq!(info.original_sha256, f.sha);
        assert!(!info.stale);
        // A changed original is flagged but the redacted text still shows.
        list[0].sha256 = "other".into();
        overlay(&f.pool, &mut list).await.unwrap();
        assert!(list[0].redaction.as_ref().unwrap().stale);
        assert!(list[0].body.contains("[REDACTED]"));
    }

    #[tokio::test]
    async fn only_pm_or_author_reads_the_original_and_it_is_logged() {
        let f = setup().await;
        let bob = user(&f.pool, "bob").await;
        // No redaction yet: nothing hidden, nothing logged.
        let text = original(&f.pool, f.engagement, &bob, false, f.evidence, false)
            .await
            .unwrap();
        assert!(text.body.contains("hunter2"));
        save(&f.pool, f.engagement, &f.user, false, f.evidence, &rules())
            .await
            .unwrap();
        assert_eq!(
            original(&f.pool, f.engagement, &bob, false, f.evidence, true).await,
            Err(AppError::Forbidden)
        );
        // The author may read it to edit, but not through "Show original".
        assert_eq!(
            original(&f.pool, f.engagement, &f.user, false, f.evidence, false).await,
            Err(AppError::Forbidden)
        );
        original(&f.pool, f.engagement, &f.user, false, f.evidence, true)
            .await
            .unwrap();
        let text = original(&f.pool, f.engagement, &bob, true, f.evidence, false)
            .await
            .unwrap();
        assert!(text.body.contains("hunter2"));
        let (n,): (i64,) = sqlx::query_as(
            "SELECT COUNT(*) FROM activity WHERE action = 'redaction.original_viewed'",
        )
        .fetch_one(&f.pool)
        .await
        .unwrap();
        assert_eq!(n, 2);
    }

    #[tokio::test]
    async fn others_cannot_replace_or_remove_and_the_log_never_holds_secrets() {
        let f = setup().await;
        let bob = user(&f.pool, "bob").await;
        save(&f.pool, f.engagement, &f.user, false, f.evidence, &rules())
            .await
            .unwrap();
        assert!(
            save(&f.pool, f.engagement, &bob, false, f.evidence, &rules())
                .await
                .is_err()
        );
        assert!(
            remove(&f.pool, f.engagement, &bob, false, f.evidence)
                .await
                .is_err()
        );
        // A PM may replace it, which keeps one row, then remove it.
        let again = Rules::parse("ann", "").unwrap();
        save(&f.pool, f.engagement, &bob, true, f.evidence, &again)
            .await
            .unwrap();
        let (n,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM evidence_redactions")
            .fetch_one(&f.pool)
            .await
            .unwrap();
        assert_eq!(n, 1);
        remove(&f.pool, f.engagement, &bob, true, f.evidence)
            .await
            .unwrap();
        assert!(get(&f.pool, f.evidence).await.unwrap().is_none());
        let rows: Vec<(String, String)> =
            sqlx::query_as("SELECT action, summary FROM activity WHERE action LIKE 'redaction.%'")
                .fetch_all(&f.pool)
                .await
                .unwrap();
        assert_eq!(rows.len(), 3);
        for (_, summary) in rows {
            assert!(!summary.contains("hunter2") && !summary.contains("abc.def"));
        }
    }

    #[tokio::test]
    async fn refuses_files_nothing_matched_and_foreign_evidence() {
        let f = setup().await;
        assert!(
            save(
                &f.pool,
                f.engagement,
                &f.user,
                true,
                f.evidence,
                &Rules::parse("not present", "").unwrap()
            )
            .await
            .is_err()
        );
        let (file,): (i64,) = sqlx::query_as(
            "INSERT INTO evidence (engagement_id, kind, title, file_name, sha256, created_by)
             VALUES (?, 'file', 'cap', 'aa', 'x', ?) RETURNING id",
        )
        .bind(f.engagement)
        .bind(f.user.id)
        .fetch_one(&f.pool)
        .await
        .unwrap();
        assert!(
            save(&f.pool, f.engagement, &f.user, true, file, &rules())
                .await
                .is_err()
        );
        sqlx::query("UPDATE evidence SET origin_instance = 'other' WHERE id = ?")
            .bind(f.evidence)
            .execute(&f.pool)
            .await
            .unwrap();
        assert!(
            save(&f.pool, f.engagement, &f.user, true, f.evidence, &rules())
                .await
                .is_err()
        );
        // Another engagement's evidence is not found.
        assert_eq!(
            save(
                &f.pool,
                f.engagement + 1,
                &f.user,
                true,
                f.evidence,
                &rules()
            )
            .await
            .unwrap_err(),
            AppError::NotFound
        );
    }

    #[tokio::test]
    async fn reports_and_exports_use_the_redacted_text_and_say_so() {
        use crate::backend::report;
        let f = setup().await;
        let plain = report::collect(&f.pool, f.engagement).await.unwrap();
        let json = report::json(&plain).unwrap();
        assert!(json.contains("hunter2"));
        assert!(
            !json.contains("\"redacted\""),
            "nothing redacted, nothing added"
        );

        let info = save(&f.pool, f.engagement, &f.user, false, f.evidence, &rules())
            .await
            .unwrap();
        let data = report::collect(&f.pool, f.engagement).await.unwrap();
        let ev = &data.findings[0].evidence[0];
        assert!(ev.redacted);
        assert_eq!(ev.sha256, f.sha);
        assert_eq!(
            ev.redacted_sha256.as_deref(),
            Some(info.redacted_sha256.as_str())
        );
        let json = report::json(&data).unwrap();
        assert!(!json.contains("hunter2") && !json.contains("abc.def"));
        assert!(json.contains("\"redacted\": true") || json.contains("\"redacted\":true"));
        assert!(json.contains(&info.redacted_sha256) && json.contains(&f.sha));
        let md = report::markdown(&data);
        assert!(!md.contains("hunter2") && !md.contains("abc.def"));
        assert!(md.contains("[REDACTED]") && md.contains("redacted copy"));
        assert!(md.contains(&f.sha[..12]) && md.contains(&info.redacted_sha256[..12]));
    }

    #[tokio::test]
    async fn deleting_the_evidence_removes_its_redaction() {
        let f = setup().await;
        save(&f.pool, f.engagement, &f.user, false, f.evidence, &rules())
            .await
            .unwrap();
        evidence::delete(&f.pool, f.engagement, f.evidence)
            .await
            .unwrap();
        let (n,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM evidence_redactions")
            .fetch_one(&f.pool)
            .await
            .unwrap();
        assert_eq!(n, 0);
    }

    /// Found in the browser: a restored screenshot still had its copy's file
    /// noted for removal (the note is only cleared by the next sweep), and
    /// redacting it again then failed on that note with an internal error.
    #[tokio::test]
    async fn a_restored_screenshot_can_be_redacted_again_before_any_sweep() {
        use crate::backend::trash;
        let f = setup().await;
        let dir = std::env::temp_dir().join(format!("rfwt-redaction-again-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let original = redact_image::testing::png(100, 50, 1);
        std::fs::write(dir.join("0a1c"), &original).unwrap();
        let (shot,): (i64,) = sqlx::query_as(
            "INSERT INTO evidence (engagement_id, kind, title, file_name, mime, sha256, created_by)
             VALUES (?, 'screenshot', 'Admin page', '0a1c', 'image/png', ?, ?) RETURNING id",
        )
        .bind(f.engagement)
        .bind(crate::backend::files::sha256_hex(&original))
        .bind(f.user.id)
        .fetch_one(&f.pool)
        .await
        .unwrap();
        let region = |x| {
            [Region {
                x,
                y: 2,
                w: 30,
                h: 4,
            }]
        };
        save_image(
            &f.pool,
            &dir,
            f.engagement,
            &f.user,
            false,
            shot,
            &region(1),
            Some((100, 50)),
        )
        .await
        .unwrap();
        evidence::delete(&f.pool, f.engagement, shot).await.unwrap();
        for item in trash::list(&f.pool, f.engagement).await.unwrap() {
            trash::restore(&f.pool, f.engagement, item.id)
                .await
                .unwrap();
        }
        let (shot,): (i64,) = sqlx::query_as("SELECT id FROM evidence WHERE title = 'Admin page'")
            .fetch_one(&f.pool)
            .await
            .unwrap();
        let first = get(&f.pool, shot)
            .await
            .unwrap()
            .unwrap()
            .file_name
            .unwrap();
        // No sweep in between, as in the pages.
        save_image(
            &f.pool,
            &dir,
            f.engagement,
            &f.user,
            false,
            shot,
            &region(40),
            Some((100, 50)),
        )
        .await
        .unwrap();
        let second = get(&f.pool, shot)
            .await
            .unwrap()
            .unwrap()
            .file_name
            .unwrap();
        assert_ne!(first, second);
        sweep(&f.pool, &dir).await.unwrap();
        assert!(
            !dir.join(&first).exists(),
            "the replaced copy's file is removed"
        );
        assert!(dir.join(&second).exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn a_redaction_survives_the_trash_and_goes_with_a_purge() {
        use crate::backend::trash;
        let f = setup().await;
        let dir = std::env::temp_dir().join(format!("rfwt-redaction-trash-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let original = redact_image::testing::png(100, 50, 1);
        std::fs::write(dir.join("0a1b"), &original).unwrap();
        let (shot,): (i64,) = sqlx::query_as(
            "INSERT INTO evidence (engagement_id, kind, title, file_name, mime, sha256, created_by)
             VALUES (?, 'screenshot', 'Admin page', '0a1b', 'image/png', ?, ?) RETURNING id",
        )
        .bind(f.engagement)
        .bind(crate::backend::files::sha256_hex(&original))
        .bind(f.user.id)
        .fetch_one(&f.pool)
        .await
        .unwrap();
        let boxes = [Region {
            x: 1,
            y: 2,
            w: 30,
            h: 4,
        }];
        save_image(
            &f.pool,
            &dir,
            f.engagement,
            &f.user,
            false,
            shot,
            &boxes,
            Some((100, 50)),
        )
        .await
        .unwrap();
        save(&f.pool, f.engagement, &f.user, false, f.evidence, &rules())
            .await
            .unwrap();
        let text_before = get(&f.pool, f.evidence).await.unwrap().unwrap();
        let image_before = get(&f.pool, shot).await.unwrap().unwrap();
        let copy_file = image_before.file_name.clone().unwrap();
        let copy = std::fs::read(dir.join(&copy_file)).unwrap();
        assert!(redact_image::testing::is_redacted(&original, &copy, &boxes));
        assert_eq!(std::fs::read(dir.join("0a1b")).unwrap(), original);
        let uuids = async || -> Vec<(String,)> {
            sqlx::query_as("SELECT uuid FROM evidence_redactions ORDER BY uuid")
                .fetch_all(&f.pool)
                .await
                .unwrap()
        };
        let uuids_before = uuids().await;

        // Deleted: the copy's file is kept for as long as the deleted item.
        let delete_both = async || {
            for id in [f.evidence, shot] {
                let file = evidence::delete(&f.pool, f.engagement, id).await.unwrap();
                trash::remove_unkept(&f.pool, &dir, file).await.unwrap();
            }
        };
        delete_both().await;
        assert!(
            dir.join(&copy_file).exists(),
            "kept while it can be restored"
        );
        assert!(dir.join("0a1b").exists());

        // Restored: the redacted copy shows again, not the original.
        for item in trash::list(&f.pool, f.engagement).await.unwrap() {
            trash::restore(&f.pool, f.engagement, item.id)
                .await
                .unwrap();
        }
        let id_of = async |title: &'static str| -> i64 {
            sqlx::query_as::<_, (i64,)>("SELECT id FROM evidence WHERE title = ?")
                .bind(title)
                .fetch_one(&f.pool)
                .await
                .unwrap()
                .0
        };
        let (text, shot) = (id_of("Login").await, id_of("Admin page").await);
        let text_after = get(&f.pool, text).await.unwrap().unwrap();
        assert_eq!(
            Stored {
                evidence_id: f.evidence,
                ..text_after.clone()
            },
            text_before
        );
        assert!(!text_after.body.contains("hunter2"));
        let image_after = get(&f.pool, shot).await.unwrap().unwrap();
        assert_eq!(
            Stored {
                evidence_id: image_before.evidence_id,
                ..image_after
            },
            image_before
        );
        assert_eq!(uuids().await, uuids_before, "the same redactions as before");
        assert_eq!(
            shown_file(&f.pool, shot).await.unwrap(),
            Some((copy_file.clone(), "image/png".to_owned()))
        );
        sweep(&f.pool, &dir).await.unwrap();
        assert_eq!(std::fs::read(dir.join(&copy_file)).unwrap(), copy);
        let mut list = vec![Evidence {
            id: text,
            kind: EvidenceKind::Http,
            title: "Login".into(),
            body: "orig hunter2".into(),
            body2: String::new(),
            original_name: None,
            sha256: f.sha.clone(),
            created_by: "ann".into(),
            created_at: String::new(),
            links: Vec::new(),
            redacted: false,
            redaction: None,
        }];
        overlay(&f.pool, &mut list).await.unwrap();
        assert!(list[0].redacted && !list[0].body.contains("hunter2"));

        // Deleted again and removed for good: the copy's file goes too.
        for id in [text, shot] {
            let file = evidence::delete(&f.pool, f.engagement, id).await.unwrap();
            trash::remove_unkept(&f.pool, &dir, file).await.unwrap();
        }
        assert!(dir.join(&copy_file).exists());
        for item in trash::list(&f.pool, f.engagement).await.unwrap() {
            trash::purge(&f.pool, &dir, f.engagement, item.id)
                .await
                .unwrap();
        }
        assert!(!dir.join(&copy_file).exists(), "the kept copy is removed");
        assert!(!dir.join("0a1b").exists());
        let (noted,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM redaction_files_to_remove")
            .fetch_one(&f.pool)
            .await
            .unwrap();
        assert_eq!(noted, 0);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    fn screenshot(id: i64, sha256: &str) -> Evidence {
        Evidence {
            id,
            kind: EvidenceKind::Screenshot,
            title: "Admin page".into(),
            body: String::new(),
            body2: String::new(),
            original_name: None,
            sha256: sha256.to_owned(),
            created_by: "ann".into(),
            created_at: String::new(),
            links: Vec::new(),
            redacted: false,
            redaction: None,
        }
    }

    /// A copy drawn by a browser is found once, remembered, and replaced by
    /// redacting again; a copy the server made is never taken for one.
    #[tokio::test]
    async fn an_old_copy_is_found_once_remembered_and_renewed_by_redacting_again() {
        let f = setup().await;
        let dir = std::env::temp_dir().join(format!("rfwt-old-copy-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let original = redact_image::testing::png(100, 50, 1);
        let sha = crate::backend::files::sha256_hex(&original);
        // Not the original with the box painted: another picture altogether.
        let drawn = redact_image::testing::png(100, 50, 2);
        std::fs::write(dir.join("0a1c"), &original).unwrap();
        std::fs::write(dir.join("0b2d"), &drawn).unwrap();
        let mut shots = Vec::new();
        for title in ["Admin page", "Unreadable", "Made here"] {
            let (shot,): (i64,) = sqlx::query_as(
                "INSERT INTO evidence (engagement_id, kind, title, file_name, mime, sha256, created_by)
                 VALUES (?, 'screenshot', ?, '0a1c', 'image/png', ?, ?) RETURNING id",
            )
            .bind(f.engagement)
            .bind(title)
            .bind(&sha)
            .bind(f.user.id)
            .fetch_one(&f.pool)
            .await
            .unwrap();
            shots.push(shot);
        }
        let (old, unreadable, made_here) = (shots[0], shots[1], shots[2]);
        // As an older version stored a copy: no word on how it was made. The
        // second one's file is not in the files folder.
        for (shot, file) in [(old, "0b2d"), (unreadable, "0c3e")] {
            sqlx::query(
                "INSERT INTO evidence_redactions
                     (evidence_id, body, body2, original_sha256, redacted_sha256, spans,
                      created_by, file_name, mime, regions)
                 VALUES (?, '', '', ?, ?, '[]', ?, ?, 'image/png',
                         '[{\"x\":1,\"y\":2,\"w\":30,\"h\":4}]')",
            )
            .bind(shot)
            .bind(&sha)
            .bind(crate::backend::files::sha256_hex(&drawn))
            .bind(f.user.id)
            .bind(file)
            .execute(&f.pool)
            .await
            .unwrap();
        }
        let region = [Region {
            x: 1,
            y: 2,
            w: 30,
            h: 4,
        }];
        save_image(
            &f.pool,
            &dir,
            f.engagement,
            &f.user,
            false,
            made_here,
            &region,
            Some((100, 50)),
        )
        .await
        .unwrap();
        let state = async |shot: i64| -> Option<String> {
            sqlx::query_as::<_, (Option<String>,)>(
                "SELECT copy_check FROM evidence_redactions WHERE evidence_id = ?",
            )
            .bind(shot)
            .fetch_one(&f.pool)
            .await
            .unwrap()
            .0
        };
        // The server's own copy is stored as checked; the others are not
        // checked by being stored or read.
        assert_eq!(state(made_here).await.as_deref(), Some("ok"));
        assert_eq!(state(old).await, None);
        let mut list = vec![
            screenshot(old, &sha),
            screenshot(unreadable, &sha),
            screenshot(made_here, &sha),
        ];
        overlay(&f.pool, &mut list).await.unwrap();
        assert!(list.iter().all(|e| !e.redaction.as_ref().unwrap().old_copy));
        assert_eq!(old_copies(&f.pool, f.engagement, 10).await.unwrap().0, 0);

        // Shown on a page: the unchecked ones are checked and the answer kept.
        note_old_copies(&f.pool, &dir, &mut list).await.unwrap();
        let flags: Vec<bool> = list
            .iter()
            .map(|e| e.redaction.as_ref().unwrap().old_copy)
            .collect();
        assert_eq!(flags, [true, false, false]);
        assert_eq!(state(old).await.as_deref(), Some("old"));
        // A copy that could not be read is not called old, and not called fine.
        assert_eq!(state(unreadable).await, None);
        assert_eq!(state(made_here).await.as_deref(), Some("ok"));

        // From here the answer is read, not worked out: with the copy's file
        // gone a second check could only fail.
        std::fs::remove_file(dir.join("0b2d")).unwrap();
        let mut again = vec![screenshot(old, &sha)];
        overlay(&f.pool, &mut again).await.unwrap();
        assert!(again[0].redaction.as_ref().unwrap().old_copy);
        note_old_copies(&f.pool, &dir, &mut again).await.unwrap();
        assert!(again[0].redaction.as_ref().unwrap().old_copy);
        assert!(get(&f.pool, old).await.unwrap().unwrap().old_copy);
        // The Checks page: one old copy, with where to renew it, and one
        // that could not be checked.
        assert_eq!(
            check_unchecked(&f.pool, &dir, f.engagement, 25)
                .await
                .unwrap(),
            1
        );
        let (count, items) = old_copies(&f.pool, f.engagement, 10).await.unwrap();
        assert_eq!(count, 1);
        assert_eq!(items[0].evidence_id, old);
        assert_eq!(items[0].title, "Admin page");
        assert_eq!(
            items[0].href,
            format!("/engagements/{}/unsorted", f.engagement)
        );
        // Another engagement has none of it.
        assert_eq!(
            old_copies(&f.pool, f.engagement + 1, 10).await.unwrap().0,
            0
        );

        // Redacting again replaces the copy with one the server makes.
        save_image(
            &f.pool,
            &dir,
            f.engagement,
            &f.user,
            false,
            old,
            &region,
            Some((100, 50)),
        )
        .await
        .unwrap();
        assert_eq!(state(old).await.as_deref(), Some("ok"));
        assert!(!get(&f.pool, old).await.unwrap().unwrap().old_copy);
        assert_eq!(old_copies(&f.pool, f.engagement, 10).await.unwrap().0, 0);
        let reports = verify_copies(&f.pool, &dir).await.unwrap();
        let problem = |shot: i64| {
            reports
                .iter()
                .find(|r| r.evidence_id == shot)
                .unwrap()
                .problem
                .clone()
        };
        assert_eq!(problem(old), None);
        assert_eq!(problem(made_here), None);
        assert!(problem(unreadable).unwrap().contains("cannot be read"));

        // An answer is for the copy it was given for: a copy replaced behind
        // the check's back counts as not checked.
        std::fs::write(dir.join("0d4f"), &drawn).unwrap();
        sqlx::query(
            "UPDATE evidence_redactions SET file_name = '0d4f', redacted_sha256 = ?
             WHERE evidence_id = ?",
        )
        .bind(crate::backend::files::sha256_hex(&drawn))
        .bind(made_here)
        .execute(&f.pool)
        .await
        .unwrap();
        assert!(!get(&f.pool, made_here).await.unwrap().unwrap().old_copy);
        check_unchecked(&f.pool, &dir, f.engagement, 25)
            .await
            .unwrap();
        assert_eq!(state(made_here).await.as_deref(), Some("old"));
        assert!(get(&f.pool, made_here).await.unwrap().unwrap().old_copy);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
