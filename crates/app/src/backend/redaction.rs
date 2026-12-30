//! Redacted copies of text evidence (migration 0025) and of screenshots (0033).
//!
//! The evidence row, its text or file and its SHA-256 are never changed. A
//! redaction is a derived copy in its own table: the redacted text, the hash
//! of the original it was made from, who made it and when, and the regions
//! removed (offsets into the original, never the removed text). Every region
//! is replaced by a visible marker.
//!
//! For a screenshot the copy is a second image file with boxes drawn over
//! what must not be seen. The browser draws the boxes and sends the copy:
//! the server never decodes an image. It checks that the copy is a PNG of
//! the original's size (when the original is a PNG too), that it differs
//! from the original, and records the boxes it was told about. It cannot
//! check that the boxes cover what they should; the person who makes the
//! copy answers for that, by name, in the activity log.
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
    evidence,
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
        }
    }
}

/// evidence_id, body, body2, original_sha256, redacted_sha256, spans, created_by,
/// author name, created_at, origin_instance, file_name, regions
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
);

/// The columns of [`Row`], then `$tail`, as one static string.
macro_rules! select {
    ($tail:literal) => {
        concat!(
            "SELECT r.evidence_id, r.body, r.body2, r.original_sha256, r.redacted_sha256,
                    r.spans, r.created_by, u.display_name, r.created_at, r.origin_instance,
                    r.file_name, r.regions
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
/// Most boxes on one screenshot.
const MAX_REGIONS: usize = 200;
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
    })
}

/// Width and height from a PNG's first chunk, when `bytes` starts like one.
fn png_size(bytes: &[u8]) -> Option<(u32, u32)> {
    if bytes.len() < 24 || !bytes.starts_with(b"\x89PNG\r\n\x1a\n") || &bytes[12..16] != b"IHDR" {
        return None;
    }
    let n =
        |at: usize| u32::from_be_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]]);
    Some((n(16), n(20)))
}

/// What can be checked about a redacted copy without decoding it, here and
/// when one arrives in a handoff file: it starts like a PNG, and it has
/// between one and [`MAX_REGIONS`] boxes, all inside the size it states.
/// Returns that size.
pub fn check_copy(bytes: &[u8], regions: &[Region]) -> Result<(u32, u32), &'static str> {
    if regions.is_empty() {
        return Err("Draw at least one box first.");
    }
    if regions.len() > MAX_REGIONS {
        return Err("Too many boxes on one screenshot (at most 200).");
    }
    let (width, height) = png_size(bytes).ok_or("The redacted copy must be a PNG image.")?;
    if regions.iter().any(|r| {
        r.w == 0
            || r.h == 0
            || r.x.checked_add(r.w).is_none_or(|right| right > width)
            || r.y.checked_add(r.h).is_none_or(|bottom| bottom > height)
    }) {
        return Err("A box lies outside the image.");
    }
    Ok((width, height))
}

/// Makes (or replaces) the redacted copy of a screenshot. `bytes` is the copy
/// the browser drew: the original with `regions` painted over. The caller has
/// authorized `Need::Contribute`.
#[allow(clippy::too_many_arguments)]
pub async fn save_image(
    pool: &SqlitePool,
    files_dir: &Path,
    engagement_id: i64,
    user: &CurrentUser,
    is_pm: bool,
    evidence_id: i64,
    bytes: &[u8],
    regions: &[Region],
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
    if bytes.len() > super::files::MAX_UPLOAD_BYTES {
        return Err(AppError::invalid("The redacted copy is too large."));
    }
    let (width, height) = check_copy(bytes, regions).map_err(AppError::invalid)?;
    let (original_file,): (Option<String>,) =
        sqlx::query_as("SELECT file_name FROM evidence WHERE id = ?")
            .bind(evidence_id)
            .fetch_one(pool)
            .await?;
    let original_file = original_file.ok_or(AppError::Internal)?;
    if !original_file.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(AppError::Internal);
    }
    let original = tokio::fs::read(files_dir.join(&original_file)).await?;
    // A PNG original must keep its size, so the boxes mean what they say.
    // Other formats would need decoding, which the server does not do.
    if let Some(size) = png_size(&original)
        && size != (width, height)
    {
        return Err(AppError::invalid(
            "The redacted copy must have the size of the original.",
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
    // both saw no copy, and the second must not replace the first's.
    let saved: Result<Option<(String,)>, sqlx::Error> = sqlx::query_as(
        "INSERT INTO evidence_redactions
             (evidence_id, body, body2, original_sha256, redacted_sha256, spans, created_by,
              file_name, mime, regions)
         VALUES (?, '', '', ?, ?, '[]', ?, ?, 'image/png', ?)
         ON CONFLICT (evidence_id) DO UPDATE SET
             body = '', body2 = '', spans = '[]',
             original_sha256 = excluded.original_sha256,
             redacted_sha256 = excluded.redacted_sha256,
             created_by = excluded.created_by,
             file_name = excluded.file_name, mime = excluded.mime,
             regions = excluded.regions,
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

    /// The start of a PNG that says it is `w` by `h` pixels.
    fn sized_png(w: u32, h: u32) -> Vec<u8> {
        let mut v = b"\x89PNG\r\n\x1a\n\x00\x00\x00\x0dIHDR".to_vec();
        v.extend_from_slice(&w.to_be_bytes());
        v.extend_from_slice(&h.to_be_bytes());
        v.extend_from_slice(&[7; 16]);
        v
    }

    #[tokio::test]
    async fn a_redaction_survives_the_trash_and_goes_with_a_purge() {
        use crate::backend::trash;
        let f = setup().await;
        let dir = std::env::temp_dir().join(format!("rfwt-redaction-trash-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("0a1b"), b"the original screenshot").unwrap();
        let (shot,): (i64,) = sqlx::query_as(
            "INSERT INTO evidence (engagement_id, kind, title, file_name, mime, sha256, created_by)
             VALUES (?, 'screenshot', 'Admin page', '0a1b', 'image/png', 'orig', ?) RETURNING id",
        )
        .bind(f.engagement)
        .bind(f.user.id)
        .fetch_one(&f.pool)
        .await
        .unwrap();
        let copy = sized_png(100, 50);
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
            &copy,
            &boxes,
        )
        .await
        .unwrap();
        save(&f.pool, f.engagement, &f.user, false, f.evidence, &rules())
            .await
            .unwrap();
        let text_before = get(&f.pool, f.evidence).await.unwrap().unwrap();
        let image_before = get(&f.pool, shot).await.unwrap().unwrap();
        let copy_file = image_before.file_name.clone().unwrap();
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
}
