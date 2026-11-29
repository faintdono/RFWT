//! Engagement activity log: the chain-of-custody record. Rows are append-only
//! (enforced by database triggers); each records the actor, a machine-readable
//! action and a sentence a client or reviewer can read.

use sqlx::SqlitePool;

use super::AppError;
use crate::model::{ActivityEntry, CurrentUser, EvidenceKind, EvidenceOwner, csv_row};

/// Records one action on an engagement.
pub async fn record(
    pool: &SqlitePool,
    engagement_id: i64,
    user: &CurrentUser,
    action: &str,
    summary: impl Into<String>,
) -> Result<(), AppError> {
    sqlx::query(
        "INSERT INTO activity (engagement_id, user_id, actor, action, summary) VALUES (?, ?, ?, ?, ?)",
    )
    .bind(engagement_id)
    .bind(user.id)
    .bind(&user.display_name)
    .bind(action)
    .bind(summary.into())
    .execute(pool)
    .await?;
    Ok(())
}

/// Newest first; `before` pages to older entries.
pub async fn list(
    pool: &SqlitePool,
    engagement_id: i64,
    before: Option<i64>,
    limit: i64,
) -> Result<Vec<ActivityEntry>, AppError> {
    let rows: Vec<(i64, String, String, String, String)> = sqlx::query_as(
        "SELECT id, at, actor, action, summary FROM activity
         WHERE engagement_id = ? AND id < ? ORDER BY id DESC LIMIT ?",
    )
    .bind(engagement_id)
    .bind(before.unwrap_or(i64::MAX))
    .bind(limit)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(id, at, actor, action, summary)| ActivityEntry {
            id,
            at,
            actor,
            action,
            summary,
        })
        .collect())
}

/// The whole log as CSV, oldest first, for handing to a client or reviewer.
pub async fn csv(pool: &SqlitePool, engagement_id: i64) -> Result<String, AppError> {
    let mut entries = list(pool, engagement_id, None, i64::MAX).await?;
    entries.reverse();
    let mut out = csv_row(["Time (UTC)", "Actor", "Action", "Summary"]);
    for e in entries {
        out.push_str(&csv_row([e.at, e.actor, e.action, e.summary]));
    }
    Ok(out)
}

// Labels for summaries ------------------------------------------------------

async fn one(pool: &SqlitePool, sql: &'static str, id: i64) -> Result<String, AppError> {
    let row: Option<(String,)> = sqlx::query_as(sql).bind(id).fetch_optional(pool).await?;
    Ok(row.map(|(s,)| s).unwrap_or_else(|| format!("#{id}")))
}

pub async fn user_name(pool: &SqlitePool, user_id: i64) -> Result<String, AppError> {
    one(pool, "SELECT display_name FROM users WHERE id = ?", user_id).await
}

pub async fn finding_title(pool: &SqlitePool, finding_id: i64) -> Result<String, AppError> {
    one(
        pool,
        "SELECT '\"' || title || '\"' FROM findings WHERE id = ?",
        finding_id,
    )
    .await
}

pub async fn item_ref(pool: &SqlitePool, item_id: i64) -> Result<String, AppError> {
    one(
        pool,
        "SELECT ref FROM checklist_items WHERE id = ?",
        item_id,
    )
    .await
}

pub async fn group_name(pool: &SqlitePool, group_id: i64) -> Result<String, AppError> {
    one(pool, "SELECT name FROM user_groups WHERE id = ?", group_id).await
}

pub async fn template_name(pool: &SqlitePool, template_id: i64) -> Result<String, AppError> {
    one(
        pool,
        "SELECT name FROM checklist_templates WHERE id = ?",
        template_id,
    )
    .await
}

/// "finding \"Title\"" or "checklist item AD-01".
pub async fn owner_label(pool: &SqlitePool, owner: EvidenceOwner) -> Result<String, AppError> {
    Ok(match owner {
        EvidenceOwner::Finding(id) => format!("finding {}", finding_title(pool, id).await?),
        EvidenceOwner::ChecklistItem(id) => format!("checklist item {}", item_ref(pool, id).await?),
    })
}

/// "HTTP evidence \"Title\" on finding \"X\" and AD-03 … (sha256 3f2a1c9e…)",
/// naming every place the evidence is linked to.
pub async fn evidence_label(pool: &SqlitePool, evidence_id: i64) -> Result<String, AppError> {
    let row: Option<(String, String, String)> =
        sqlx::query_as("SELECT kind, title, sha256 FROM evidence WHERE id = ?")
            .bind(evidence_id)
            .fetch_optional(pool)
            .await?;
    let Some((kind, title, sha)) = row else {
        return Ok(format!("evidence #{evidence_id}"));
    };
    let links = super::evidence::links_of(pool, &[evidence_id]).await?;
    let labels: Vec<String> = links
        .get(&evidence_id)
        .map(|l| l.iter().map(|l| l.label.clone()).collect())
        .unwrap_or_default();
    let owners = match labels.as_slice() {
        [] => "nothing".to_owned(),
        [one] => one.clone(),
        [rest @ .., last] => format!("{} and {last}", rest.join(", ")),
    };
    Ok(describe_evidence(&kind, &title, &owners, &sha))
}

/// Shared wording so "added" and "deleted" entries match.
pub fn describe_evidence(kind: &str, title: &str, owner: &str, sha256: &str) -> String {
    let kind = EvidenceKind::from_key(kind).map_or("Evidence", EvidenceKind::label);
    let short: String = sha256.chars().take(12).collect();
    format!("{kind} evidence \"{title}\" on {owner} (sha256 {short}…)")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn log_is_append_only() {
        let pool = SqlitePool::connect("sqlite::memory:").await.unwrap();
        sqlx::migrate!("./migrations").run(&pool).await.unwrap();
        sqlx::query(
            "INSERT INTO users (username, display_name, password_hash) VALUES ('a', 'Ann', 'x')",
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO engagements (name, client, kind, starts_on, ends_on, status) VALUES ('E', 'C', 'K', '2026-01-01', '2026-01-02', 'active')",
        )
        .execute(&pool)
        .await
        .unwrap();
        let user = CurrentUser {
            id: 1,
            username: "a".into(),
            display_name: "Ann".into(),
            is_admin: false,
        };
        record(&pool, 1, &user, "finding.created", "Created finding \"X\"")
            .await
            .unwrap();
        let entries = list(&pool, 1, None, 10).await.unwrap();
        assert_eq!(entries.len(), 1);
        assert!(
            entries[0].at.ends_with('Z'),
            "UTC ISO 8601: {}",
            entries[0].at
        );
        assert!(
            sqlx::query("UPDATE activity SET summary = 'edited'")
                .execute(&pool)
                .await
                .is_err()
        );
        assert!(
            sqlx::query("DELETE FROM activity")
                .execute(&pool)
                .await
                .is_err()
        );
        assert_eq!(
            list(&pool, 1, None, 10).await.unwrap()[0].summary,
            "Created finding \"X\""
        );
    }
}
