//! Capturing evidence without choosing where it belongs, and the Unsorted
//! list it then waits in (docs/adr/0004, part 3).
//!
//! Unsorted evidence is an evidence row with no row in `evidence_links`. It
//! is stored, hashed and logged like any other evidence; attaching it to a
//! finding adds its first link. Callers authorize the user for the
//! engagement first; every id from the client is checked against it here.

use std::path::Path;

use sqlx::SqlitePool;

use super::{AppError, activity, auth, evidence, files, limit, redaction, required, trash};
use crate::{
    capture_api::{CapturePlace, CaptureSaved, FindingOption, UnsortedItem},
    model::{CurrentUser, Evidence, EvidenceKind, EvidenceOwner},
};

/// How the Unsorted list is named in the activity log.
const UNSORTED: &str = "the Unsorted list";
/// Characters of each text shown in the Unsorted list.
const PREVIEW_CHARS: usize = 1200;
/// Characters of the first line used as a title when none was typed.
const TITLE_CHARS: usize = 120;

/// Whether a line is an HTTP request line: `GET /path HTTP/1.1`.
fn is_request_line(line: &str) -> bool {
    let mut parts = line.trim_end().split(' ');
    let (Some(method), Some(target), Some(version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    (3..=10).contains(&method.len())
        && method.bytes().all(|b| b.is_ascii_uppercase())
        && !target.is_empty()
        && is_http_version(version)
}

/// `HTTP/1.1`, `HTTP/2`.
fn is_http_version(word: &str) -> bool {
    word.strip_prefix("HTTP/")
        .is_some_and(|v| v.starts_with(|c: char| c.is_ascii_digit()))
}

/// Whether a line is an HTTP status line: `HTTP/1.1 200 OK`.
fn is_status_line(line: &str) -> bool {
    let mut parts = line.trim_end().splitn(3, ' ');
    let (Some(version), Some(code)) = (parts.next(), parts.next()) else {
        return false;
    };
    is_http_version(version) && code.len() == 3 && code.bytes().all(|b| b.is_ascii_digit())
}

/// Pasted text that starts with an HTTP request line, as (request, response).
/// The response starts at the first status line after it and is empty when
/// there is none. Anything else is not HTTP: `None`.
pub fn split_http(text: &str) -> Option<(String, String)> {
    let text = text.trim_start();
    let mut lines = text.split_inclusive('\n');
    let first = lines.next()?;
    if !is_request_line(first) {
        return None;
    }
    let mut at = first.len();
    for line in lines {
        if is_status_line(line) {
            return Some((
                text[..at].trim_end().to_owned(),
                text[at..].trim_end().to_owned(),
            ));
        }
        at += line.len();
    }
    Some((text.trim_end().to_owned(), String::new()))
}

/// At most `max` characters of `text`, and whether anything was left out.
fn cut(text: &str, max: usize) -> (String, bool) {
    match text.char_indices().nth(max) {
        Some((end, _)) => (text[..end].to_owned(), true),
        None => (text.to_owned(), false),
    }
}

/// A title for text captured without one: its first line, shortened.
pub fn default_title(text: &str) -> String {
    let line = text.lines().map(str::trim).find(|l| !l.is_empty());
    let (mut title, more) = cut(line.unwrap_or_default(), TITLE_CHARS);
    if more {
        title.push('…');
    }
    title
}

/// The finding, checked to be on the engagement; `NotFound` otherwise.
async fn finding_on(
    pool: &SqlitePool,
    engagement_id: i64,
    finding_id: i64,
) -> Result<FindingOption, AppError> {
    let (title,): (String,) =
        sqlx::query_as("SELECT title FROM findings WHERE id = ? AND engagement_id = ?")
            .bind(finding_id)
            .bind(engagement_id)
            .fetch_one(pool)
            .await?;
    Ok(FindingOption {
        id: finding_id,
        title,
    })
}

/// The engagement's findings, last changed first.
pub async fn findings(
    pool: &SqlitePool,
    engagement_id: i64,
) -> Result<Vec<FindingOption>, AppError> {
    let rows: Vec<(i64, String)> = sqlx::query_as(
        "SELECT id, title FROM findings WHERE engagement_id = ?
         ORDER BY updated_at DESC, id DESC",
    )
    .bind(engagement_id)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(id, title)| FindingOption { id, title })
        .collect())
}

/// Where a piece of evidence is now: its first finding, else a checklist
/// item, else nowhere.
async fn place_of(pool: &SqlitePool, evidence_id: i64) -> Result<CapturePlace, AppError> {
    let link: Option<(Option<i64>, Option<String>)> = sqlx::query_as(
        "SELECT l.finding_id, f.title FROM evidence_links l
         LEFT JOIN findings f ON f.id = l.finding_id
         WHERE l.evidence_id = ? ORDER BY l.finding_id IS NULL, l.id LIMIT 1",
    )
    .bind(evidence_id)
    .fetch_optional(pool)
    .await?;
    Ok(match link {
        None => CapturePlace::Unsorted,
        Some((Some(id), Some(title))) => CapturePlace::Finding(FindingOption { id, title }),
        Some(_) => CapturePlace::Checklist,
    })
}

/// Writes the activity entry for a capture and says where the item is.
async fn finish(
    pool: &SqlitePool,
    engagement_id: i64,
    user: &CurrentUser,
    kind: EvidenceKind,
    title: &str,
    saved: evidence::Saved,
    finding: Option<FindingOption>,
) -> Result<CaptureSaved, AppError> {
    let entry = match (&finding, saved.reused) {
        (Some(f), reused) => {
            let on = format!("finding \"{}\"", f.title);
            let what = activity::describe_evidence(kind.key(), title, &on, &saved.sha256);
            Some(if reused {
                ("evidence.linked", format!("Linked existing {what}"))
            } else {
                ("evidence.added", format!("Captured {what}"))
            })
        }
        (None, false) => {
            let what = activity::describe_evidence(kind.key(), title, UNSORTED, &saved.sha256);
            Some(("evidence.added", format!("Captured {what}")))
        }
        // Already on the engagement and left where it is: nothing changed.
        (None, true) => None,
    };
    if let Some((action, summary)) = entry {
        activity::record(pool, engagement_id, user, action, summary).await?;
    }
    let place = match finding {
        Some(f) => CapturePlace::Finding(f),
        None => place_of(pool, saved.id).await?,
    };
    Ok(CaptureSaved {
        evidence_id: saved.id,
        kind,
        reused: saved.reused,
        place,
    })
}

/// Captures pasted text: an HTTP request and response when it looks like
/// one, tool output otherwise; on `finding_id`, or unsorted without one. An
/// empty title becomes the first line of the text.
pub async fn save_text(
    pool: &SqlitePool,
    engagement_id: i64,
    finding_id: Option<i64>,
    title: &str,
    text: &str,
    user: &CurrentUser,
) -> Result<CaptureSaved, AppError> {
    let finding = match finding_id {
        Some(id) => Some(finding_on(pool, engagement_id, id).await?),
        None => None,
    };
    if text.trim().is_empty() {
        return Err(AppError::invalid(
            "Paste some text, or choose a file, to capture.",
        ));
    }
    let text = limit("Content", text, 1_000_000)?;
    let (kind, body, body2) = match split_http(&text) {
        Some((request, response)) => (EvidenceKind::Http, request, response),
        None => (EvidenceKind::Output, text, String::new()),
    };
    let title = if title.trim().is_empty() {
        default_title(&body)
    } else {
        title.to_owned()
    };
    let title = required("Title", &title, 300)?;
    let saved = match &finding {
        Some(f) => {
            let owner = EvidenceOwner::Finding(f.id);
            evidence::add_text(
                pool,
                engagement_id,
                owner,
                kind,
                &title,
                &body,
                &body2,
                user.id,
            )
            .await?
        }
        None => {
            evidence::add_text_unsorted(pool, engagement_id, kind, &title, &body, &body2, user.id)
                .await?
        }
    };
    finish(pool, engagement_id, user, kind, &title, saved, finding).await
}

/// Captures an uploaded file, with the limits and type rules of every
/// upload; on `finding_id`, or unsorted without one. An empty title becomes
/// the file's name.
#[allow(clippy::too_many_arguments)]
pub async fn save_file(
    pool: &SqlitePool,
    files_dir: &Path,
    engagement_id: i64,
    finding_id: Option<i64>,
    title: &str,
    original_name: &str,
    bytes: &[u8],
    user: &CurrentUser,
) -> Result<CaptureSaved, AppError> {
    let finding = match finding_id {
        Some(id) => Some(finding_on(pool, engagement_id, id).await?),
        None => None,
    };
    let title = if title.trim().is_empty() && !bytes.is_empty() {
        files::display_name(original_name)
    } else {
        title.trim().to_owned()
    };
    let (kind, saved) = match &finding {
        Some(f) => {
            files::store_upload(
                pool,
                files_dir,
                engagement_id,
                EvidenceOwner::Finding(f.id),
                user.id,
                &title,
                original_name,
                bytes,
            )
            .await?
        }
        None => {
            files::store_unsorted(
                pool,
                files_dir,
                engagement_id,
                user.id,
                &title,
                original_name,
                bytes,
            )
            .await?
        }
    };
    finish(pool, engagement_id, user, kind, &title, saved, finding).await
}

/// id, kind, title, body, body2, original_name, sha256, author, created_at, foreign
type UnsortedRow = (
    i64,
    String,
    String,
    String,
    String,
    Option<String>,
    String,
    String,
    String,
    bool,
);

/// Evidence on the engagement with no link, newest first. Redacted text is
/// listed as its redacted copy, like everywhere else.
pub async fn list_unsorted(
    pool: &SqlitePool,
    engagement_id: i64,
) -> Result<Vec<UnsortedItem>, AppError> {
    let rows: Vec<UnsortedRow> = sqlx::query_as(
        "SELECT v.id, v.kind, v.title, v.body, v.body2, v.original_name, v.sha256,
                u.display_name, v.created_at, v.origin_instance IS NOT NULL
         FROM evidence v JOIN users u ON u.id = v.created_by
         WHERE v.engagement_id = ?
           AND NOT EXISTS (SELECT 1 FROM evidence_links l WHERE l.evidence_id = v.id)
         ORDER BY v.id DESC",
    )
    .bind(engagement_id)
    .fetch_all(pool)
    .await?;
    let mut foreign = Vec::with_capacity(rows.len());
    let mut list = Vec::with_capacity(rows.len());
    for (id, kind, title, body, body2, original_name, sha256, created_by, created_at, f) in rows {
        let kind = EvidenceKind::from_key(&kind)
            .ok_or_else(|| AppError::invalid("Unknown evidence kind."))?;
        foreign.push(f);
        list.push(Evidence {
            id,
            kind,
            title,
            body,
            body2,
            original_name,
            sha256,
            created_by,
            created_at,
            links: Vec::new(),
            redacted: false,
            redaction: None,
        });
    }
    redaction::overlay(pool, &mut list).await?;
    Ok(list
        .into_iter()
        .zip(foreign)
        .map(|(e, foreign)| {
            let (text, more) = cut(&e.body, PREVIEW_CHARS);
            let (text2, more2) = cut(&e.body2, PREVIEW_CHARS);
            UnsortedItem {
                id: e.id,
                kind: e.kind,
                title: e.title,
                text,
                text2,
                cut: more || more2,
                redacted: e.redacted,
                original_name: e.original_name,
                sha256: e.sha256,
                created_by: e.created_by,
                created_at: e.created_at,
                foreign,
            }
        })
        .collect())
}

/// Attaches evidence of the engagement to one of its findings, which takes
/// it out of Unsorted. Both ids must belong to the engagement.
pub async fn attach(
    pool: &SqlitePool,
    engagement_id: i64,
    evidence_id: i64,
    finding_id: i64,
    user: &CurrentUser,
) -> Result<(), AppError> {
    let finding = finding_on(pool, engagement_id, finding_id).await?;
    if evidence::engagement_of(pool, evidence_id).await? != engagement_id {
        return Err(AppError::NotFound);
    }
    let owner = EvidenceOwner::Finding(finding.id);
    if evidence::link(pool, evidence_id, owner, user.id).await? {
        let label = activity::evidence_label(pool, evidence_id).await?;
        activity::record(
            pool,
            engagement_id,
            user,
            "evidence.linked",
            format!("Linked to finding \"{}\": {label}", finding.title),
        )
        .await?;
    }
    Ok(())
}

/// Deletes evidence that is still unsorted. Like every evidence delete, a
/// copy is kept for the PM to restore, evidence written on another RFWT is
/// refused, and the delete is logged. Evidence that has a link is refused:
/// it is deleted from where it is attached, by a PM.
pub async fn delete_unsorted(
    pool: &SqlitePool,
    files_dir: &Path,
    engagement_id: i64,
    evidence_id: i64,
    user: &CurrentUser,
) -> Result<(), AppError> {
    if evidence::engagement_of(pool, evidence_id).await? != engagement_id {
        return Err(AppError::NotFound);
    }
    auth::ensure_local(pool, auth::Owned::Evidence, evidence_id).await?;
    // One statement, so a link added meanwhile keeps the evidence.
    let row: Option<(Option<String>, String, String, String)> = sqlx::query_as(
        "DELETE FROM evidence
         WHERE id = ?1 AND engagement_id = ?2
           AND NOT EXISTS (SELECT 1 FROM evidence_links l WHERE l.evidence_id = ?1)
         RETURNING file_name, kind, title, sha256",
    )
    .bind(evidence_id)
    .bind(engagement_id)
    .fetch_optional(pool)
    .await?;
    let Some((file, kind, title, sha256)) = row else {
        return Err(AppError::invalid(
            "This evidence is attached to a finding or checklist item now. A PM can delete it from there.",
        ));
    };
    trash::remove_unkept(pool, files_dir, file).await?;
    let what = activity::describe_evidence(&kind, &title, UNSORTED, &sha256);
    activity::record(
        pool,
        engagement_id,
        user,
        "evidence.deleted",
        format!("Deleted {what}"),
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn http_is_recognised_and_split() {
        let pasted = "\nPOST /login HTTP/1.1\r\nHost: app.test\r\n\r\nuser=a\r\n\r\nHTTP/1.1 302 Found\r\nLocation: /home\r\n\r\n";
        let (request, response) = split_http(pasted).unwrap();
        assert_eq!(
            request,
            "POST /login HTTP/1.1\r\nHost: app.test\r\n\r\nuser=a"
        );
        assert_eq!(response, "HTTP/1.1 302 Found\r\nLocation: /home");
        // A request alone is still HTTP, with no response.
        assert_eq!(
            split_http("GET / HTTP/2\nHost: a\n"),
            Some(("GET / HTTP/2\nHost: a".to_owned(), String::new()))
        );
        // Tool output is not, even when it mentions HTTP.
        for text in [
            "$ curl -i http://app.test\nHTTP/1.1 200 OK\n",
            "HTTP/1.1 200 OK\nServer: x\n",
            "nmap -sV 10.0.0.1\nPORT STATE SERVICE\n",
            "get / HTTP/1.1\n",
            "GET /a b HTTP/1.1\n",
            "",
        ] {
            assert_eq!(split_http(text), None, "{text:?}");
        }
    }

    #[test]
    fn a_missing_title_is_the_first_line() {
        assert_eq!(default_title("\n  whoami /all  \nmore"), "whoami /all");
        let long = "é".repeat(200);
        let title = default_title(&long);
        assert_eq!(title.chars().count(), TITLE_CHARS + 1);
        assert!(title.ends_with('…'));
        assert_eq!(default_title(" \n"), "");
    }

    async fn setup() -> (SqlitePool, CurrentUser, i64, i64) {
        let pool = SqlitePool::connect("sqlite::memory:").await.unwrap();
        sqlx::migrate!("./migrations").run(&pool).await.unwrap();
        for sql in [
            "INSERT INTO users (username, display_name, password_hash) VALUES ('t', 'Tess', 'x')",
            "INSERT INTO engagements (name, client, kind, starts_on, ends_on, status)
             VALUES ('E', 'C', 'K', '2026-01-01', '2026-01-31', 'active'),
                    ('Other', 'C', 'K', '2026-01-01', '2026-01-31', 'active')",
            "INSERT INTO findings (engagement_id, title, severity, created_by)
             VALUES (1, 'SQL injection', 'high', 1), (2, 'Elsewhere', 'low', 1)",
        ] {
            sqlx::query(sql).execute(&pool).await.unwrap();
        }
        let user = CurrentUser {
            id: 1,
            username: "t".into(),
            display_name: "Tess".into(),
            is_admin: false,
        };
        (pool, user, 1, 1)
    }

    async fn actions(pool: &SqlitePool) -> Vec<(String, String)> {
        sqlx::query_as("SELECT action, summary FROM activity ORDER BY id")
            .fetch_all(pool)
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn captured_text_lands_unsorted_and_is_attached_to_a_finding() {
        let (pool, user, e, finding) = setup().await;
        let http = save_text(
            &pool,
            e,
            None,
            "",
            "GET /admin HTTP/1.1\nHost: a\n\nHTTP/1.1 200 OK\n\nhi",
            &user,
        )
        .await
        .unwrap();
        assert_eq!(http.kind, EvidenceKind::Http);
        assert_eq!(http.place, CapturePlace::Unsorted);
        assert!(!http.reused);
        let output = save_text(&pool, e, None, "Who am I", "uid=0(root)", &user)
            .await
            .unwrap();
        assert_eq!(output.kind, EvidenceKind::Output);

        let list = list_unsorted(&pool, e).await.unwrap();
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].title, "Who am I");
        assert_eq!(list[0].text, "uid=0(root)");
        assert_eq!(list[1].title, "GET /admin HTTP/1.1");
        assert_eq!(list[1].text, "GET /admin HTTP/1.1\nHost: a");
        assert_eq!(list[1].text2, "HTTP/1.1 200 OK\n\nhi");
        assert_eq!(list[1].created_by, "Tess");
        assert!(!list[1].foreign && !list[1].cut);
        assert!(list_unsorted(&pool, 2).await.unwrap().is_empty());

        // The same text again is not stored twice and stays where it is.
        let again = save_text(&pool, e, None, "Again", "uid=0(root)", &user)
            .await
            .unwrap();
        assert!(again.reused);
        assert_eq!(again.evidence_id, output.evidence_id);
        assert_eq!(again.place, CapturePlace::Unsorted);
        assert_eq!(list_unsorted(&pool, e).await.unwrap().len(), 2);

        // Ids from another engagement are refused, whichever one is wrong.
        assert!(matches!(
            attach(&pool, e, http.evidence_id, 2, &user).await,
            Err(AppError::NotFound)
        ));
        assert!(matches!(
            attach(&pool, 2, http.evidence_id, 2, &user).await,
            Err(AppError::NotFound)
        ));
        assert!(matches!(
            save_text(&pool, e, Some(2), "x", "y", &user).await,
            Err(AppError::NotFound)
        ));
        assert_eq!(list_unsorted(&pool, e).await.unwrap().len(), 2);

        attach(&pool, e, http.evidence_id, finding, &user)
            .await
            .unwrap();
        // Attaching twice changes nothing and is not logged twice.
        attach(&pool, e, http.evidence_id, finding, &user)
            .await
            .unwrap();
        let list = list_unsorted(&pool, e).await.unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].id, output.evidence_id);
        assert_eq!(
            evidence::link_count(&pool, http.evidence_id).await.unwrap(),
            1
        );
        // Captured again, it is found on its finding.
        let found = save_text(
            &pool,
            e,
            None,
            "",
            "GET /admin HTTP/1.1\nHost: a\n\nHTTP/1.1 200 OK\n\nhi",
            &user,
        )
        .await
        .unwrap();
        assert!(found.reused);
        assert_eq!(
            found.place,
            CapturePlace::Finding(FindingOption {
                id: finding,
                title: "SQL injection".into()
            })
        );

        // Straight onto a finding.
        let direct = save_text(&pool, e, Some(finding), "Direct", "id", &user)
            .await
            .unwrap();
        assert!(matches!(direct.place, CapturePlace::Finding(_)));
        assert_eq!(list_unsorted(&pool, e).await.unwrap().len(), 1);

        let log = actions(&pool).await;
        let kinds: Vec<&str> = log.iter().map(|(a, _)| a.as_str()).collect();
        assert_eq!(
            kinds,
            [
                "evidence.added",
                "evidence.added",
                "evidence.linked",
                "evidence.added"
            ]
        );
        assert!(log[0].1.starts_with(
            "Captured HTTP evidence \"GET /admin HTTP/1.1\" on the Unsorted list (sha256 "
        ));
        assert!(
            log[2].1.starts_with(
                "Linked to finding \"SQL injection\": HTTP evidence \"GET /admin HTTP/1.1\" on finding \"SQL injection\""
            ),
            "{}",
            log[2].1
        );

        assert!(save_text(&pool, e, None, "t", "  \n", &user).await.is_err());
        let big = "a".repeat(1_000_001);
        assert!(save_text(&pool, e, None, "t", &big, &user).await.is_err());
    }

    #[tokio::test]
    async fn only_unsorted_evidence_is_deleted_here_and_it_can_be_restored() {
        let (pool, user, e, finding) = setup().await;
        let dir = std::env::temp_dir().join(format!("rfwt-capture-{}", std::process::id()));
        let png = b"\x89PNG\r\n\x1a\ncapture-test".to_vec();
        let shot = save_file(&pool, &dir, e, None, " ", "shot.png", &png, &user)
            .await
            .unwrap();
        assert_eq!(shot.kind, EvidenceKind::Screenshot);
        assert_eq!(shot.place, CapturePlace::Unsorted);
        let list = list_unsorted(&pool, e).await.unwrap();
        assert_eq!(list[0].title, "shot.png");
        assert_eq!(list[0].original_name.as_deref(), Some("shot.png"));
        assert_eq!(list[0].sha256, files::sha256_hex(&png));
        let (file_name,): (String,) = sqlx::query_as("SELECT file_name FROM evidence WHERE id = ?")
            .bind(shot.evidence_id)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert!(dir.join(&file_name).is_file());

        // Not from another engagement.
        assert!(matches!(
            delete_unsorted(&pool, &dir, 2, shot.evidence_id, &user).await,
            Err(AppError::NotFound)
        ));
        // Not once it is attached.
        let text = save_text(&pool, e, None, "Out", "id", &user).await.unwrap();
        attach(&pool, e, text.evidence_id, finding, &user)
            .await
            .unwrap();
        assert!(matches!(
            delete_unsorted(&pool, &dir, e, text.evidence_id, &user).await,
            Err(AppError::Invalid(_))
        ));
        // Not when it was written on another RFWT.
        let other = save_text(&pool, e, None, "Theirs", "whoami", &user)
            .await
            .unwrap();
        sqlx::query("UPDATE evidence SET origin_instance = 'abc' WHERE id = ?")
            .bind(other.evidence_id)
            .execute(&pool)
            .await
            .unwrap();
        assert!(
            list_unsorted(&pool, e)
                .await
                .unwrap()
                .iter()
                .any(|i| i.foreign)
        );
        assert!(
            delete_unsorted(&pool, &dir, e, other.evidence_id, &user)
                .await
                .is_err()
        );

        delete_unsorted(&pool, &dir, e, shot.evidence_id, &user)
            .await
            .unwrap();
        assert_eq!(list_unsorted(&pool, e).await.unwrap().len(), 1);
        // Kept for restoring, with its file.
        assert!(dir.join(&file_name).is_file());
        let kept = trash::list(&pool, e).await.unwrap();
        assert_eq!(kept.len(), 1);
        trash::restore(&pool, e, kept[0].id).await.unwrap();
        let list = list_unsorted(&pool, e).await.unwrap();
        assert!(list.iter().any(|i| i.title == "shot.png"));
        let log = actions(&pool).await;
        assert!(log.iter().any(|(a, s)| a == "evidence.deleted"
            && s.starts_with("Deleted Screenshot evidence \"shot.png\" on the Unsorted list")));

        // Deleting a finding takes only the evidence that was on it.
        let mut tx = pool.begin().await.unwrap();
        let linked = evidence::linked_to(&mut *tx, EvidenceOwner::Finding(finding))
            .await
            .unwrap();
        sqlx::query("DELETE FROM findings WHERE id = ?")
            .bind(finding)
            .execute(&mut *tx)
            .await
            .unwrap();
        evidence::prune(&mut *tx, e, &linked).await.unwrap();
        tx.commit().await.unwrap();
        let left: Vec<String> = list_unsorted(&pool, e)
            .await
            .unwrap()
            .into_iter()
            .map(|i| i.title)
            .collect();
        assert_eq!(left, ["shot.png", "Theirs"]);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
