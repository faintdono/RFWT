//! Evidence file storage. Files live outside the web root under random,
//! server-generated names; the uploader's file name is kept for display only.

use std::path::Path;

use sha2::{Digest, Sha256};
use sqlx::SqlitePool;

use super::{AppError, evidence, hex};
use crate::model::{EvidenceKind, EvidenceOwner};

pub const MAX_UPLOAD_BYTES: usize = 10 * 1024 * 1024;
/// Largest other attachment, unless `RFWT_MAX_ATTACHMENT_MB` says otherwise.
const DEFAULT_ATTACHMENT_MB: usize = 50;
/// Files are held in memory, and a package carries all of them.
const MAX_ATTACHMENT_MB: usize = 200;

pub fn max_attachment_bytes() -> usize {
    std::env::var("RFWT_MAX_ATTACHMENT_MB")
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .unwrap_or(DEFAULT_ATTACHMENT_MB)
        .clamp(1, MAX_ATTACHMENT_MB)
        * 1024
        * 1024
}

pub const MAX_LOGO_BYTES: usize = 2 * 1024 * 1024;

/// Identifies an allowed image type from its leading bytes. The declared
/// content type and file extension are ignored.
pub fn sniff_image(bytes: &[u8]) -> Option<&'static str> {
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        Some("image/png")
    } else if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        Some("image/jpeg")
    } else if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        Some("image/gif")
    } else if bytes.len() >= 12 && &bytes[..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        Some("image/webp")
    } else {
        None
    }
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

/// Keeps a user-supplied file name safe to display: no paths, no control characters.
pub fn display_name(name: &str) -> String {
    let base = name.rsplit(['/', '\\']).next().unwrap_or_default();
    let clean: String = base.chars().filter(|c| !c.is_control()).take(200).collect();
    if clean.trim().is_empty() {
        "upload".to_owned()
    } else {
        clean
    }
}

pub(crate) fn random_name() -> Result<String, AppError> {
    let mut raw = [0u8; 16];
    getrandom::fill(&mut raw).map_err(|e| {
        eprintln!("random source failed: {e}");
        AppError::Internal
    })?;
    Ok(hex(&raw))
}

/// Validates and stores an uploaded screenshot as evidence on `owner`. An
/// identical image already on the engagement is linked instead of stored
/// again. The caller must already have authorized the user for the engagement
/// and checked that `owner` is on it.
#[allow(clippy::too_many_arguments)]
pub async fn store_screenshot(
    pool: &SqlitePool,
    files_dir: &Path,
    engagement_id: i64,
    owner: EvidenceOwner,
    user_id: i64,
    title: &str,
    original_name: &str,
    bytes: &[u8],
) -> Result<evidence::Saved, AppError> {
    if bytes.is_empty() {
        return Err(AppError::invalid("Choose a file to upload."));
    }
    if bytes.len() > MAX_UPLOAD_BYTES {
        return Err(AppError::invalid("File is larger than 10 MB."));
    }
    let mime = sniff_image(bytes)
        .ok_or_else(|| AppError::invalid("Only PNG, JPEG, GIF and WebP images are accepted."))?;
    store(
        pool,
        files_dir,
        engagement_id,
        Some(owner),
        user_id,
        title,
        original_name,
        bytes,
        EvidenceKind::Screenshot,
        mime,
    )
    .await
}

/// Stores any uploaded file: an image within the screenshot limit becomes a
/// screenshot, everything else a file that is only ever offered as a download.
/// Same authorization duty on the caller as [`store_screenshot`].
#[allow(clippy::too_many_arguments)]
pub async fn store_upload(
    pool: &SqlitePool,
    files_dir: &Path,
    engagement_id: i64,
    owner: EvidenceOwner,
    user_id: i64,
    title: &str,
    original_name: &str,
    bytes: &[u8],
) -> Result<(EvidenceKind, evidence::Saved), AppError> {
    if bytes.is_empty() {
        return Err(AppError::invalid("Choose a file to upload."));
    }
    let (kind, mime) = upload_kind(bytes)?;
    let saved = store(
        pool,
        files_dir,
        engagement_id,
        Some(owner),
        user_id,
        title,
        original_name,
        bytes,
        kind,
        mime,
    )
    .await?;
    Ok((kind, saved))
}

/// [`store_upload`] with no owner: the file waits in the engagement's
/// Unsorted list until someone attaches it to a finding. Same limits and type
/// rules. A file already on the engagement is left where it is (`reused`).
/// The caller must already have authorized the user for the engagement.
pub async fn store_unsorted(
    pool: &SqlitePool,
    files_dir: &Path,
    engagement_id: i64,
    user_id: i64,
    title: &str,
    original_name: &str,
    bytes: &[u8],
) -> Result<(EvidenceKind, evidence::Saved), AppError> {
    if bytes.is_empty() {
        return Err(AppError::invalid("Choose a file to upload."));
    }
    let (kind, mime) = upload_kind(bytes)?;
    let saved = store(
        pool,
        files_dir,
        engagement_id,
        None,
        user_id,
        title,
        original_name,
        bytes,
        kind,
        mime,
    )
    .await?;
    Ok((kind, saved))
}

/// The size limit and the kind of any uploaded file: an image within the
/// screenshot limit is a screenshot, everything else a plain file.
fn upload_kind(bytes: &[u8]) -> Result<(EvidenceKind, &'static str), AppError> {
    let max = max_attachment_bytes();
    if bytes.len() > max {
        return Err(AppError::invalid(format!(
            "File is larger than {} MB.",
            max / (1024 * 1024)
        )));
    }
    Ok(match sniff_image(bytes) {
        Some(mime) if bytes.len() <= MAX_UPLOAD_BYTES => (EvidenceKind::Screenshot, mime),
        _ => (EvidenceKind::File, "application/octet-stream"),
    })
}

#[allow(clippy::too_many_arguments)]
async fn store(
    pool: &SqlitePool,
    files_dir: &Path,
    engagement_id: i64,
    owner: Option<EvidenceOwner>,
    user_id: i64,
    title: &str,
    original_name: &str,
    bytes: &[u8],
    kind: EvidenceKind,
    mime: &str,
) -> Result<evidence::Saved, AppError> {
    let title = super::required("Title", title, 300)?;

    let digest = sha256_hex(bytes);
    if let Some((id, created_at)) = evidence::find_same(pool, engagement_id, kind, &digest).await? {
        if let Some(owner) = owner {
            evidence::link(pool, id, owner, user_id).await?;
        }
        return Ok(evidence::Saved {
            id,
            sha256: digest,
            created_at,
            reused: true,
        });
    }
    let file_name = random_name()?;
    tokio::fs::create_dir_all(files_dir).await?;
    let path = files_dir.join(&file_name);
    tokio::fs::write(&path, bytes).await?;

    let saved = evidence::add_file(
        pool,
        engagement_id,
        owner,
        kind,
        &title,
        &file_name,
        &display_name(original_name),
        mime,
        &digest,
        user_id,
    )
    .await;
    if saved.is_err() {
        let _ = tokio::fs::remove_file(&path).await;
    }
    saved
}

/// (finding_id, checklist_item_id) column values for an owner.
pub fn owner_columns(owner: EvidenceOwner) -> (Option<i64>, Option<i64>) {
    match owner {
        EvidenceOwner::Finding(id) => (Some(id), None),
        EvidenceOwner::ChecklistItem(id) => (None, Some(id)),
    }
}

/// The engagement an evidence owner belongs to; `NotFound` if it doesn't exist.
pub async fn owner_engagement(pool: &SqlitePool, owner: EvidenceOwner) -> Result<i64, AppError> {
    let sql = match owner {
        EvidenceOwner::Finding(_) => "SELECT engagement_id FROM findings WHERE id = ?",
        EvidenceOwner::ChecklistItem(_) => "SELECT engagement_id FROM checklist_items WHERE id = ?",
    };
    let (engagement_id,): (i64,) = sqlx::query_as(sql).bind(owner.id()).fetch_one(pool).await?;
    Ok(engagement_id)
}

/// Removes stored files after their database rows are gone.
pub async fn remove(files_dir: &Path, names: impl IntoIterator<Item = String>) {
    for name in names {
        // Names are server-generated hex; refuse anything else.
        if name.bytes().all(|b| b.is_ascii_hexdigit())
            && let Err(e) = tokio::fs::remove_file(files_dir.join(&name)).await
        {
            eprintln!("could not delete evidence file {name}: {e}");
        }
    }
}

/// Validates and stores the workspace's company CI logo, replacing any prior logo.
pub async fn store_brand_logo(
    pool: &SqlitePool,
    files_dir: &Path,
    bytes: &[u8],
) -> Result<(), AppError> {
    if bytes.is_empty() {
        return Err(AppError::invalid("Choose a logo image to upload."));
    }
    if bytes.len() > MAX_LOGO_BYTES {
        return Err(AppError::invalid("Logo file is larger than 2 MB."));
    }
    let mime = sniff_image(bytes)
        .ok_or_else(|| AppError::invalid("Only PNG, JPEG, GIF and WebP images are accepted."))?;

    let file_name = random_name()?;
    tokio::fs::create_dir_all(files_dir).await?;
    let path = files_dir.join(&file_name);
    tokio::fs::write(&path, bytes).await?;

    let old: Option<(Option<String>,)> =
        sqlx::query_as("SELECT logo_file_name FROM workspace_settings WHERE id = 1")
            .fetch_optional(pool)
            .await?;

    let res = sqlx::query(
        "UPDATE workspace_settings
         SET logo_file_name = ?, logo_mime = ?, logo_updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
         WHERE id = 1",
    )
    .bind(&file_name)
    .bind(mime)
    .execute(pool)
    .await;

    if let Err(e) = res {
        let _ = tokio::fs::remove_file(&path).await;
        return Err(e.into());
    }
    if let Some((Some(prev),)) = old {
        remove(files_dir, [prev]).await;
    }
    Ok(())
}

/// Removes the workspace's company CI logo, reverting to the default mark.
pub async fn remove_brand_logo(pool: &SqlitePool, files_dir: &Path) -> Result<(), AppError> {
    let old: Option<(Option<String>,)> =
        sqlx::query_as("SELECT logo_file_name FROM workspace_settings WHERE id = 1")
            .fetch_optional(pool)
            .await?;
    sqlx::query(
        "UPDATE workspace_settings
         SET logo_file_name = NULL, logo_mime = NULL, logo_updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
         WHERE id = 1",
    )
    .execute(pool)
    .await?;
    if let Some((Some(prev),)) = old {
        remove(files_dir, [prev]).await;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sniffs_allowed_images_only() {
        assert_eq!(sniff_image(b"\x89PNG\r\n\x1a\n...."), Some("image/png"));
        assert_eq!(sniff_image(&[0xFF, 0xD8, 0xFF, 0xE0]), Some("image/jpeg"));
        assert_eq!(sniff_image(b"RIFF\0\0\0\0WEBPVP8 "), Some("image/webp"));
        assert_eq!(
            sniff_image(b"<svg xmlns=\"http://www.w3.org/2000/svg\">"),
            None
        );
        assert_eq!(sniff_image(b"<html><script>alert(1)</script>"), None);
    }

    #[test]
    fn display_name_strips_paths_and_controls() {
        assert_eq!(display_name("../../etc/passwd"), "passwd");
        assert_eq!(display_name("C:\\shots\\a\u{0}b.png"), "ab.png");
        assert_eq!(display_name("///"), "upload");
    }
}
