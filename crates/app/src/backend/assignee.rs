//! Who a finding is assigned to. One engagement member per finding, stored in
//! `finding_assignees` (migration 0026).
//!
//! Assignments belong to the PM's RFWT, like the rules of engagement: they are
//! made there, travel to field copies in the issue package (`assignees.json`)
//! and are never sent back. The assignment is not part of the finding row, so
//! a PM can assign a finding that arrived from a field copy even though its
//! text is read-only. Callers authorize the user or token first.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};
use sqlx::{SqliteConnection, SqlitePool};

use super::{
    AppError, activity,
    rest_api::{self},
    tokens::AuthenticatedToken,
};
use crate::model::{Assignee, CurrentUser, FindingAssignment, FindingSummary};

/// Shown when a field copy is asked to assign.
pub const MSG_PM_ASSIGNS: &str = "This is a field copy. The PM assigns findings on their RFWT, \
     and assignments arrive with the next package from them.";

/// Shown when the assignee changed between opening the form and saving it.
pub const MSG_STALE: &str = "Someone else changed this assignment. The page now shows the \
     current assignee; choose again if you still want to change it.";

/// Members who can take a finding: PMs and pentesters with an active account.
pub async fn assignable(pool: &SqlitePool, engagement_id: i64) -> Result<Vec<Assignee>, AppError> {
    let rows: Vec<(i64, String, String)> = sqlx::query_as(
        "SELECT u.id, u.username, u.display_name
         FROM members m JOIN users u ON u.id = m.user_id
         WHERE m.engagement_id = ? AND m.role IN ('pm', 'pentester') AND u.disabled = 0
         ORDER BY u.display_name COLLATE NOCASE, u.id",
    )
    .bind(engagement_id)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(user_id, username, display_name)| Assignee {
            user_id,
            username,
            display_name,
        })
        .collect())
}

/// Every assignment on the engagement.
pub async fn list(
    pool: &SqlitePool,
    engagement_id: i64,
) -> Result<Vec<FindingAssignment>, AppError> {
    let rows: Vec<(i64, i64, String, String, String)> = sqlx::query_as(
        "SELECT a.finding_id, u.id, u.username, u.display_name, a.assigned_at
         FROM finding_assignees a
         JOIN findings f ON f.id = a.finding_id
         JOIN users u ON u.id = a.assignee_user_id
         WHERE f.engagement_id = ?
         ORDER BY a.finding_id",
    )
    .bind(engagement_id)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(
            |(finding_id, user_id, username, display_name, assigned_at)| FindingAssignment {
                finding_id,
                assignee: Assignee {
                    user_id,
                    username,
                    display_name,
                },
                assigned_at,
            },
        )
        .collect())
}

/// The assignee of one finding on the engagement.
pub async fn of_finding(
    pool: &SqlitePool,
    engagement_id: i64,
    finding_id: i64,
) -> Result<Option<Assignee>, AppError> {
    let row: Option<(i64, String, String)> = sqlx::query_as(
        "SELECT u.id, u.username, u.display_name
         FROM finding_assignees a
         JOIN findings f ON f.id = a.finding_id
         JOIN users u ON u.id = a.assignee_user_id
         WHERE a.finding_id = ? AND f.engagement_id = ?",
    )
    .bind(finding_id)
    .bind(engagement_id)
    .fetch_optional(pool)
    .await?;
    Ok(row.map(|(user_id, username, display_name)| Assignee {
        user_id,
        username,
        display_name,
    }))
}

/// Assignees by finding id, for exports.
pub async fn by_finding(
    pool: &SqlitePool,
    engagement_id: i64,
) -> Result<HashMap<i64, Assignee>, AppError> {
    Ok(list(pool, engagement_id)
        .await?
        .into_iter()
        .map(|a| (a.finding_id, a.assignee))
        .collect())
}

/// Assigns the finding to `assignee` (a user id), or clears the assignment
/// with `None`. `expected` is what the caller last saw: the previous
/// assignee's user id as text, or empty for nobody. When it is given and the
/// assignment has changed since, nothing is saved, so two people cannot
/// silently overwrite each other. Returns the assignee now in place.
///
/// The caller has authorized the change (PM, engagement open). A field copy is
/// refused here as well, since the package from the PM would replace it.
pub async fn set(
    pool: &SqlitePool,
    engagement_id: i64,
    actor: &CurrentUser,
    finding_id: i64,
    assignee: Option<i64>,
    expected: Option<&str>,
) -> Result<Option<Assignee>, AppError> {
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    let (managed,): (bool,) =
        sqlx::query_as("SELECT managed_by IS NOT NULL FROM engagements WHERE id = ?")
            .bind(engagement_id)
            .fetch_optional(&mut *tx)
            .await?
            .ok_or(AppError::NotFound)?;
    if managed {
        return Err(AppError::invalid(MSG_PM_ASSIGNS));
    }
    let (title,): (String,) =
        sqlx::query_as("SELECT title FROM findings WHERE id = ? AND engagement_id = ?")
            .bind(finding_id)
            .bind(engagement_id)
            .fetch_optional(&mut *tx)
            .await?
            .ok_or(AppError::NotFound)?;
    let current: Option<(i64, String)> = sqlx::query_as(
        "SELECT u.id, u.display_name FROM finding_assignees a
         JOIN users u ON u.id = a.assignee_user_id WHERE a.finding_id = ?",
    )
    .bind(finding_id)
    .fetch_optional(&mut *tx)
    .await?;
    if let Some(expected) = expected {
        let now = current.as_ref().map(|(id, _)| id.to_string());
        if now.as_deref().unwrap_or("") != expected.trim() {
            return Err(AppError::invalid(MSG_STALE));
        }
    }
    if current.as_ref().map(|(id, _)| *id) == assignee {
        tx.commit().await?;
        return of_finding(pool, engagement_id, finding_id).await;
    }

    let new_name = match assignee {
        None => {
            sqlx::query("DELETE FROM finding_assignees WHERE finding_id = ?")
                .bind(finding_id)
                .execute(&mut *tx)
                .await?;
            None
        }
        Some(user_id) => {
            let member: Option<(String,)> = sqlx::query_as(
                "SELECT u.display_name FROM members m JOIN users u ON u.id = m.user_id
                 WHERE m.engagement_id = ? AND m.user_id = ?
                   AND m.role IN ('pm', 'pentester') AND u.disabled = 0",
            )
            .bind(engagement_id)
            .bind(user_id)
            .fetch_optional(&mut *tx)
            .await?;
            let Some((name,)) = member else {
                return Err(AppError::invalid(
                    "Assign to a PM or pentester who is on this engagement.",
                ));
            };
            sqlx::query(
                "INSERT INTO finding_assignees (finding_id, assignee_user_id, assigned_by)
                 VALUES (?1, ?2, ?3)
                 ON CONFLICT (finding_id) DO UPDATE SET
                    assignee_user_id = excluded.assignee_user_id,
                    assigned_by = excluded.assigned_by,
                    assigned_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now')",
            )
            .bind(finding_id)
            .bind(user_id)
            .bind(actor.id)
            .execute(&mut *tx)
            .await?;
            Some(name)
        }
    };
    tx.commit().await?;

    match new_name {
        Some(name) => {
            let verb = match &current {
                Some((_, old)) => format!("Reassigned finding \"{title}\" from {old} to {name}"),
                None => format!("Assigned finding \"{title}\" to {name}"),
            };
            activity::record(pool, engagement_id, actor, "assignee.set", verb).await?;
        }
        None => {
            let old = current.map(|(_, n)| n).unwrap_or_default();
            activity::record(
                pool,
                engagement_id,
                actor,
                "assignee.cleared",
                format!("Removed the assignee ({old}) from finding \"{title}\""),
            )
            .await?;
        }
    }
    of_finding(pool, engagement_id, finding_id).await
}

/// Gives a restored finding its assignee back, when that person still has an
/// active account and is still a PM or pentester on the engagement. Otherwise
/// the finding comes back unassigned.
pub async fn restore(
    conn: &mut SqliteConnection,
    finding_id: i64,
    deleted_id: i64,
) -> Result<(), AppError> {
    sqlx::query(
        "INSERT OR IGNORE INTO finding_assignees (finding_id, assignee_user_id)
         SELECT ?1, u.id
         FROM deleted_items d
         JOIN users u ON u.uuid = d.data ->> 'assignee'
         JOIN members m ON m.user_id = u.id AND m.engagement_id = d.engagement_id
         WHERE d.id = ?2 AND u.disabled = 0 AND m.role IN ('pm', 'pentester')",
    )
    .bind(finding_id)
    .bind(deleted_id)
    .execute(&mut *conn)
    .await?;
    Ok(())
}

// REST and MCP ------------------------------------------------------------

/// An API item together with its assignee. The assignee is left out when the
/// finding has none, so existing clients see the same JSON as before.
#[derive(Serialize)]
pub struct WithAssignee<T> {
    #[serde(flatten)]
    pub item: T,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub assignee: Option<Assignee>,
}

/// Body of `PUT .../findings/{finding_id}/assignee`.
#[derive(Deserialize)]
pub struct SetAssigneeInput {
    /// Username of a PM or pentester on the engagement; absent or null clears.
    #[serde(default)]
    pub assignee: Option<String>,
}

/// The answer of the assignee endpoint.
#[derive(Debug, Serialize)]
pub struct AssigneeView {
    pub finding_id: i64,
    pub assignee: Option<Assignee>,
}

/// `list_findings` with each finding's assignee.
pub async fn api_findings(
    pool: &SqlitePool,
    token: &AuthenticatedToken,
    engagement_id: i64,
    query: Option<&str>,
    severity: Option<&str>,
) -> Result<Vec<WithAssignee<FindingSummary>>, AppError> {
    let findings = rest_api::list_findings(pool, token, engagement_id, query, severity).await?;
    let mut by_finding = by_finding(pool, engagement_id).await?;
    Ok(findings
        .into_iter()
        .map(|f| WithAssignee {
            assignee: by_finding.remove(&f.id),
            item: f,
        })
        .collect())
}

/// `get_finding` with its assignee.
pub async fn api_finding(
    pool: &SqlitePool,
    token: &AuthenticatedToken,
    engagement_id: i64,
    finding_id: i64,
) -> Result<WithAssignee<rest_api::ApiFinding>, AppError> {
    let finding = rest_api::get_finding(pool, token, engagement_id, finding_id).await?;
    Ok(WithAssignee {
        assignee: of_finding(pool, engagement_id, finding_id).await?,
        item: finding,
    })
}

/// The assignee endpoint: reads it, or sets it when `input` is given.
pub async fn api_set(
    pool: &SqlitePool,
    token: &AuthenticatedToken,
    engagement_id: i64,
    finding_id: i64,
    input: SetAssigneeInput,
) -> Result<AssigneeView, AppError> {
    token.require_engagement(engagement_id)?;
    token.require_write()?;
    super::auth::ensure_open(pool, engagement_id).await?;
    let user_id = match input.assignee.as_deref().map(str::trim) {
        None | Some("") => None,
        Some(name) => {
            let found: Option<(i64,)> =
                sqlx::query_as("SELECT id FROM users WHERE username = ? COLLATE NOCASE")
                    .bind(name)
                    .fetch_optional(pool)
                    .await?;
            Some(
                found
                    .ok_or_else(|| AppError::invalid("There is no user with that username."))?
                    .0,
            )
        }
    };
    let assignee = set(
        pool,
        engagement_id,
        &token.actor_user(),
        finding_id,
        user_id,
        None,
    )
    .await?;
    Ok(AssigneeView {
        finding_id,
        assignee,
    })
}

/// The assignee endpoint for a read.
pub async fn api_get(
    pool: &SqlitePool,
    token: &AuthenticatedToken,
    engagement_id: i64,
    finding_id: i64,
) -> Result<AssigneeView, AppError> {
    token.require_engagement(engagement_id)?;
    // Same check as reading the finding itself.
    rest_api::get_finding(pool, token, engagement_id, finding_id).await?;
    Ok(AssigneeView {
        finding_id,
        assignee: of_finding(pool, engagement_id, finding_id).await?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn setup() -> SqlitePool {
        let pool = SqlitePool::connect("sqlite::memory:").await.unwrap();
        sqlx::migrate!("./migrations").run(&pool).await.unwrap();
        for sql in [
            "INSERT INTO users (username, display_name, password_hash) VALUES ('pm', 'Pia', 'x')",
            "INSERT INTO users (username, display_name, password_hash) VALUES ('tess', 'Tess', 'x')",
            "INSERT INTO users (username, display_name, password_hash) VALUES ('vera', 'Vera', 'x')",
            "INSERT INTO users (username, display_name, password_hash) VALUES ('out', 'Out', 'x')",
            "INSERT INTO engagements (name, client, kind, starts_on, ends_on, status)
             VALUES ('E', 'C', 'K', '2026-01-01', '2026-01-02', 'active')",
            "INSERT INTO members (engagement_id, user_id, role) VALUES (1, 1, 'pm')",
            "INSERT INTO members (engagement_id, user_id, role) VALUES (1, 2, 'pentester')",
            "INSERT INTO members (engagement_id, user_id, role) VALUES (1, 3, 'viewer')",
            "INSERT INTO findings (engagement_id, title, severity, created_by)
             VALUES (1, 'XSS', 'high', 2)",
        ] {
            sqlx::query(sql).execute(&pool).await.unwrap();
        }
        pool
    }

    fn user(id: i64, name: &str) -> CurrentUser {
        CurrentUser {
            id,
            username: name.into(),
            display_name: name.into(),
            is_admin: false,
        }
    }

    async fn actions(pool: &SqlitePool) -> Vec<String> {
        sqlx::query_as::<_, (String,)>("SELECT action FROM activity ORDER BY id")
            .fetch_all(pool)
            .await
            .unwrap()
            .into_iter()
            .map(|r| r.0)
            .collect()
    }

    #[tokio::test]
    async fn assigns_reassigns_and_clears_with_activity() {
        let pool = setup().await;
        let pm = user(1, "Pia");
        let names: Vec<String> = assignable(&pool, 1)
            .await
            .unwrap()
            .into_iter()
            .map(|a| a.username)
            .collect();
        assert_eq!(names, ["pm", "tess"], "viewers cannot take findings");

        let a = set(&pool, 1, &pm, 1, Some(2), Some("")).await.unwrap();
        assert_eq!(a.unwrap().username, "tess");
        // Same assignee again changes nothing and logs nothing.
        set(&pool, 1, &pm, 1, Some(2), None).await.unwrap();
        let a = set(&pool, 1, &pm, 1, Some(1), None).await.unwrap();
        assert_eq!(a.unwrap().username, "pm");
        assert_eq!(list(&pool, 1).await.unwrap().len(), 1);
        set(&pool, 1, &pm, 1, None, None).await.unwrap();
        assert!(of_finding(&pool, 1, 1).await.unwrap().is_none());
        assert_eq!(
            actions(&pool).await,
            ["assignee.set", "assignee.set", "assignee.cleared"]
        );
    }

    #[tokio::test]
    async fn refuses_non_contributors_other_engagements_and_field_copies() {
        let pool = setup().await;
        let pm = user(1, "Pia");
        for bad in [3, 4, 99] {
            assert!(
                set(&pool, 1, &pm, 1, Some(bad), None).await.is_err(),
                "user {bad}"
            );
        }
        assert_eq!(
            set(&pool, 2, &pm, 1, Some(2), None).await.unwrap_err(),
            AppError::NotFound
        );
        sqlx::query(
            "INSERT INTO engagements (name, client, kind, starts_on, ends_on, status)
             VALUES ('F', 'C', 'K', '2026-01-01', '2026-01-02', 'active')",
        )
        .execute(&pool)
        .await
        .unwrap();
        assert_eq!(
            set(&pool, 2, &pm, 1, Some(2), None).await.unwrap_err(),
            AppError::NotFound,
            "a finding of another engagement"
        );
        sqlx::query("UPDATE engagements SET managed_by = 'pm-rfwt' WHERE id = 1")
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(
            set(&pool, 1, &pm, 1, Some(2), None).await.unwrap_err(),
            AppError::invalid(MSG_PM_ASSIGNS)
        );
        assert!(actions(&pool).await.is_empty());
    }

    #[tokio::test]
    async fn a_stale_form_does_not_overwrite_a_newer_assignment() {
        let pool = setup().await;
        let pm = user(1, "Pia");
        // Both forms were opened with nobody assigned.
        set(&pool, 1, &pm, 1, Some(2), Some("")).await.unwrap();
        let err = set(&pool, 1, &pm, 1, Some(1), Some("")).await.unwrap_err();
        assert_eq!(err, AppError::invalid(MSG_STALE));
        assert_eq!(
            of_finding(&pool, 1, 1).await.unwrap().unwrap().username,
            "tess"
        );
        // A form that saw tess can change it.
        set(&pool, 1, &pm, 1, Some(1), Some("2")).await.unwrap();
    }

    #[tokio::test]
    async fn assignment_goes_with_the_finding_and_comes_back_on_restore() {
        let pool = setup().await;
        let pm = user(1, "Pia");
        set(&pool, 1, &pm, 1, Some(2), None).await.unwrap();
        sqlx::query("DELETE FROM findings")
            .execute(&pool)
            .await
            .unwrap();
        let (n,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM finding_assignees")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(n, 0, "cascade");
        let kept = super::super::trash::list(&pool, 1).await.unwrap();
        super::super::trash::restore(&pool, 1, kept[0].id)
            .await
            .unwrap();
        let back = list(&pool, 1).await.unwrap();
        assert_eq!(back.len(), 1);
        assert_eq!(back[0].assignee.username, "tess");

        // The assignee left the team meanwhile: it comes back unassigned.
        sqlx::query("DELETE FROM findings")
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("DELETE FROM members WHERE user_id = 2")
            .execute(&pool)
            .await
            .unwrap();
        let kept = super::super::trash::list(&pool, 1).await.unwrap();
        super::super::trash::restore(&pool, 1, kept[0].id)
            .await
            .unwrap();
        assert!(list(&pool, 1).await.unwrap().is_empty());
        let (n,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM findings")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(n, 1);
    }

    #[tokio::test]
    async fn the_api_reads_and_sets_the_assignee() {
        use crate::model::TokenScope;
        let pool = setup().await;
        let token = |scope, engagement_id| AuthenticatedToken {
            id: 1,
            name: "Bot".into(),
            scope,
            engagement_id,
            creator_user_id: 1,
        };
        let rw = token(TokenScope::ReadWrite, Some(1));
        let ro = token(TokenScope::Read, None);
        let input = |name: Option<&str>| SetAssigneeInput {
            assignee: name.map(str::to_owned),
        };

        assert!(
            api_set(&pool, &ro, 1, 1, input(Some("tess")))
                .await
                .is_err()
        );
        assert!(
            api_set(&pool, &rw, 1, 1, input(Some("nobody")))
                .await
                .is_err()
        );
        assert!(
            api_set(&pool, &rw, 1, 1, input(Some("vera")))
                .await
                .is_err()
        );
        let view = api_set(&pool, &rw, 1, 1, input(Some("TESS")))
            .await
            .unwrap();
        assert_eq!(view.assignee.unwrap().username, "tess");

        let finding = serde_json::to_value(api_finding(&pool, &ro, 1, 1).await.unwrap()).unwrap();
        assert_eq!(finding["assignee"]["username"], "tess");
        assert_eq!(finding["title"], "XSS", "the finding's own fields stay");
        let list =
            serde_json::to_value(api_findings(&pool, &ro, 1, None, None).await.unwrap()).unwrap();
        assert_eq!(list[0]["assignee"]["display_name"], "Tess");
        assert_eq!(api_get(&pool, &ro, 1, 1).await.unwrap().finding_id, 1);

        api_set(&pool, &rw, 1, 1, input(None)).await.unwrap();
        let finding = serde_json::to_value(api_finding(&pool, &ro, 1, 1).await.unwrap()).unwrap();
        assert!(finding.get("assignee").is_none(), "left out when nobody");
        // A token scoped to another engagement sees nothing.
        let other = token(TokenScope::ReadWrite, Some(2));
        assert_eq!(
            api_set(&pool, &other, 1, 1, input(None)).await.unwrap_err(),
            AppError::NotFound
        );
    }

    #[tokio::test]
    async fn deleting_the_user_drops_the_assignment() {
        let pool = setup().await;
        set(&pool, 1, &user(1, "Pia"), 1, Some(2), None)
            .await
            .unwrap();
        sqlx::query("UPDATE findings SET created_by = 1")
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("DELETE FROM members WHERE user_id = 2")
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("DELETE FROM users WHERE id = 2")
            .execute(&pool)
            .await
            .unwrap();
        assert!(list(&pool, 1).await.unwrap().is_empty());
    }
}
