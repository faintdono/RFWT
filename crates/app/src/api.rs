//! Server functions called by the UI. Every function authenticates the caller
//! and checks their engagement role on the server before touching data.

// Server function arguments mirror form fields, and the client stubs `#[server]`
// generates don't inherit a per-function allow, so it is set for this module.
#![allow(clippy::too_many_arguments)]

use leptos::prelude::*;

use crate::model::*;

#[cfg(feature = "ssr")]
use crate::backend::{
    self, AppError,
    auth::{self, Need},
    date, limit, required,
};

#[cfg(feature = "ssr")]
async fn run<T>(f: impl Future<Output = Result<T, AppError>>) -> Result<T, ServerFnError> {
    f.await.map_err(Into::into)
}

#[cfg(feature = "ssr")]
fn parse<T>(field: &str, value: &str, from_key: fn(&str) -> Option<T>) -> Result<T, AppError> {
    from_key(value).ok_or_else(|| AppError::invalid(format!("Unknown {field}.")))
}

/// A finding's checklist link: empty for none, else a ref on this engagement's checklist.
#[cfg(feature = "ssr")]
async fn checklist_ref(
    pool: &sqlx::SqlitePool,
    engagement_id: i64,
    value: &str,
) -> Result<Option<String>, AppError> {
    let v = value.trim();
    if v.is_empty() {
        return Ok(None);
    }
    let found: Option<(String,)> =
        sqlx::query_as("SELECT ref FROM checklist_items WHERE engagement_id = ? AND ref = ?")
            .bind(engagement_id)
            .bind(v)
            .fetch_optional(pool)
            .await?;
    found
        .map(|(r,)| Some(r))
        .ok_or_else(|| AppError::invalid("That checklist item is not on this engagement."))
}

// Session ----------------------------------------------------------------

#[server]
pub async fn get_current_user() -> Result<Option<CurrentUser>, ServerFnError> {
    run(async { Ok(auth::current_user().await?.1) }).await
}

#[server]
pub async fn login(username: String, password: String) -> Result<(), ServerFnError> {
    run(async move {
        let state = backend::state()?;
        let row: Option<(i64, String)> =
            sqlx::query_as("SELECT id, password_hash FROM users WHERE username = ?")
                .bind(username.trim())
                .fetch_optional(&state.pool)
                .await?;
        let (id, hash) = row.map_or((None, None), |(id, h)| (Some(id), Some(h)));
        if !auth::verify_password(password, hash).await {
            return Err(AppError::invalid("Wrong username or password."));
        }
        let cookie = auth::create_session(&state.pool, id.ok_or(AppError::Internal)?).await?;
        set_cookie(&cookie)?;
        leptos_axum::redirect("/");
        Ok(())
    })
    .await
}

#[server]
pub async fn logout() -> Result<(), ServerFnError> {
    run(async {
        let state = backend::state()?;
        let headers = auth::request_headers().await?;
        auth::delete_session(&state.pool, &headers).await?;
        set_cookie(&auth::clear_session_cookie())?;
        leptos_axum::redirect("/login");
        Ok(())
    })
    .await
}

#[cfg(feature = "ssr")]
fn set_cookie(value: &str) -> Result<(), AppError> {
    let response = use_context::<leptos_axum::ResponseOptions>().ok_or(AppError::Internal)?;
    let value = http::HeaderValue::from_str(value).map_err(|_| AppError::Internal)?;
    response.append_header(http::header::SET_COOKIE, value);
    Ok(())
}

// Users (administrators) ---------------------------------------------------

#[server]
pub async fn list_users() -> Result<Vec<UserSummary>, ServerFnError> {
    run(async {
        let (state, _) = auth::require_admin().await?;
        let rows: Vec<(i64, String, String, bool, String)> = sqlx::query_as(
            "SELECT id, username, display_name, is_admin, created_at FROM users ORDER BY username",
        )
        .fetch_all(&state.pool)
        .await?;
        Ok(rows
            .into_iter()
            .map(
                |(id, username, display_name, is_admin, created_at)| UserSummary {
                    id,
                    username,
                    display_name,
                    is_admin,
                    created_at,
                },
            )
            .collect())
    })
    .await
}

#[server]
pub async fn create_user(
    username: String,
    display_name: String,
    password: String,
    is_admin: Option<String>,
) -> Result<(), ServerFnError> {
    run(async move {
        let (state, _) = auth::require_admin().await?;
        let username = auth::validate_username(&username)?;
        let display_name = required("Display name", &display_name, 100)?;
        auth::validate_password(&password)?;
        let hash = auth::hash_password(password).await?;
        sqlx::query(
            "INSERT INTO users (username, display_name, password_hash, is_admin) VALUES (?, ?, ?, ?)",
        )
        .bind(username)
        .bind(display_name)
        .bind(hash)
        .bind(is_admin.is_some())
        .execute(&state.pool)
        .await
        .map_err(|e| {
            if backend::is_unique_violation(&e) {
                AppError::invalid("That username is taken.")
            } else {
                e.into()
            }
        })?;
        Ok(())
    })
    .await
}

// Groups (administrators) --------------------------------------------------

#[server]
pub async fn list_groups() -> Result<Vec<Group>, ServerFnError> {
    run(async {
        let (state, _) = auth::require_admin().await?;
        let groups: Vec<(i64, String)> =
            sqlx::query_as("SELECT id, name FROM user_groups ORDER BY name")
                .fetch_all(&state.pool)
                .await?;
        let rows: Vec<(i64, i64, String, String)> = sqlx::query_as(
            "SELECT gm.group_id, u.id, u.username, u.display_name
             FROM user_group_members gm JOIN users u ON u.id = gm.user_id
             ORDER BY u.display_name",
        )
        .fetch_all(&state.pool)
        .await?;
        Ok(groups
            .into_iter()
            .map(|(id, name)| Group {
                id,
                name,
                members: rows
                    .iter()
                    .filter(|(group_id, ..)| *group_id == id)
                    .map(|(_, user_id, username, display_name)| GroupMember {
                        user_id: *user_id,
                        username: username.clone(),
                        display_name: display_name.clone(),
                    })
                    .collect(),
            })
            .collect())
    })
    .await
}

#[server]
pub async fn create_group(name: String) -> Result<(), ServerFnError> {
    run(async move {
        let (state, _) = auth::require_admin().await?;
        sqlx::query("INSERT INTO user_groups (name) VALUES (?)")
            .bind(required("Group name", &name, 100)?)
            .execute(&state.pool)
            .await
            .map_err(|e| {
                if backend::is_unique_violation(&e) {
                    AppError::invalid("A group with that name already exists.")
                } else {
                    e.into()
                }
            })?;
        Ok(())
    })
    .await
}

/// Deleting a group leaves engagement memberships it was used to add untouched.
#[server]
pub async fn delete_group(group_id: i64) -> Result<(), ServerFnError> {
    run(async move {
        let (state, _) = auth::require_admin().await?;
        let done = sqlx::query("DELETE FROM user_groups WHERE id = ?")
            .bind(group_id)
            .execute(&state.pool)
            .await?;
        if done.rows_affected() == 0 {
            return Err(AppError::NotFound);
        }
        Ok(())
    })
    .await
}

#[server]
pub async fn add_group_member(group_id: i64, username: String) -> Result<(), ServerFnError> {
    run(async move {
        let (state, _) = auth::require_admin().await?;
        let (user_id,) = user_by_username(&state.pool, &username).await?;
        sqlx::query("INSERT INTO user_group_members (group_id, user_id) VALUES (?, ?)")
            .bind(group_id)
            .bind(user_id)
            .execute(&state.pool)
            .await
            .map_err(|e| match &e {
                _ if backend::is_unique_violation(&e) => {
                    AppError::invalid("That user is already in the group.")
                }
                // The group was deleted meanwhile.
                sqlx::Error::Database(d) if d.is_foreign_key_violation() => AppError::NotFound,
                _ => e.into(),
            })?;
        Ok(())
    })
    .await
}

#[server]
pub async fn remove_group_member(group_id: i64, user_id: i64) -> Result<(), ServerFnError> {
    run(async move {
        let (state, _) = auth::require_admin().await?;
        sqlx::query("DELETE FROM user_group_members WHERE group_id = ? AND user_id = ?")
            .bind(group_id)
            .bind(user_id)
            .execute(&state.pool)
            .await?;
        Ok(())
    })
    .await
}

#[cfg(feature = "ssr")]
async fn user_by_username(pool: &sqlx::SqlitePool, username: &str) -> Result<(i64,), AppError> {
    sqlx::query_as("SELECT id FROM users WHERE username = ?")
        .bind(username.trim())
        .fetch_optional(pool)
        .await?
        .ok_or_else(|| AppError::invalid("No user with that username."))
}

// Query row shapes, in SELECT column order.
/// id, name, client, kind, starts_on, ends_on, status, role, finding count
#[cfg(feature = "ssr")]
type EngagementRow = (
    i64,
    String,
    String,
    String,
    String,
    String,
    String,
    String,
    i64,
);
/// id, title, severity, target, checklist_ref, evidence count, updated_at
#[cfg(feature = "ssr")]
type FindingRow = (i64, String, String, String, Option<String>, i64, String);
/// id, kind, title, body, body2, original_name, sha256, author, created_at
#[cfg(feature = "ssr")]
type EvidenceRow = (
    i64,
    String,
    String,
    String,
    String,
    Option<String>,
    String,
    String,
    String,
);

/// Evidence row plus the linked finding (id, title) when it came from one.
#[cfg(feature = "ssr")]
type ItemEvidenceRow = (
    i64,
    String,
    String,
    String,
    String,
    Option<String>,
    String,
    String,
    String,
    Option<i64>,
    Option<String>,
);

#[cfg(feature = "ssr")]
fn evidence_from_row(row: EvidenceRow) -> Result<Evidence, AppError> {
    let (id, kind, title, body, body2, original_name, sha256, created_by, created_at) = row;
    Ok(Evidence {
        id,
        kind: parse("evidence kind", &kind, EvidenceKind::from_key)?,
        title,
        body,
        body2,
        original_name,
        sha256,
        created_by,
        created_at,
    })
}

// Engagements --------------------------------------------------------------

#[server]
pub async fn list_engagements() -> Result<Vec<EngagementSummary>, ServerFnError> {
    run(async {
        let (state, user) = auth::require_user().await?;
        let rows: Vec<EngagementRow> = sqlx::query_as(
            "SELECT e.id, e.name, e.client, e.kind, e.starts_on, e.ends_on, e.status, m.role,
                        (SELECT COUNT(*) FROM findings f WHERE f.engagement_id = e.id)
                 FROM engagements e JOIN members m ON m.engagement_id = e.id AND m.user_id = ?
                 ORDER BY e.status = 'closed', e.starts_on DESC",
        )
        .bind(user.id)
        .fetch_all(&state.pool)
        .await?;
        rows.into_iter()
            .map(
                |(id, name, client, kind, starts_on, ends_on, status, role, finding_count)| {
                    Ok(EngagementSummary {
                        id,
                        name,
                        client,
                        kind,
                        starts_on,
                        ends_on,
                        status: parse("status", &status, EngagementStatus::from_key)?,
                        role: parse("role", &role, Role::from_key)?,
                        finding_count,
                    })
                },
            )
            .collect()
    })
    .await
}

/// Administrators create engagements and become their first PM.
#[server]
pub async fn create_engagement(
    name: String,
    client: String,
    kind: String,
    starts_on: String,
    ends_on: String,
    scope: String,
    /// Checklist template IDs, comma-separated; may be empty.
    checklists: String,
) -> Result<(), ServerFnError> {
    run(async move {
        let (state, user) = auth::require_admin().await?;
        let template_ids = checklists
            .split(',')
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(|v| {
                v.parse::<i64>()
                    .map_err(|_| AppError::invalid("Unknown checklist."))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let mut tx = state.pool.begin().await?;
        let (id,): (i64,) = sqlx::query_as(
            "INSERT INTO engagements (name, client, kind, starts_on, ends_on, status, scope)
             VALUES (?, ?, ?, ?, ?, 'active', ?) RETURNING id",
        )
        .bind(required("Name", &name, 200)?)
        .bind(required("Client", &client, 200)?)
        .bind(required("Type", &kind, 100)?)
        .bind(date("Start date", &starts_on)?)
        .bind(date("End date", &ends_on)?)
        .bind(limit("Scope", scope.trim(), 20_000)?)
        .fetch_one(&mut *tx)
        .await?;
        sqlx::query("INSERT INTO members (engagement_id, user_id, role) VALUES (?, ?, 'pm')")
            .bind(id)
            .bind(user.id)
            .execute(&mut *tx)
            .await?;
        for template_id in template_ids {
            backend::checklists::copy_template(&mut tx, id, template_id).await?;
        }
        tx.commit().await?;
        leptos_axum::redirect(&format!("/engagements/{id}"));
        Ok(())
    })
    .await
}

#[server]
pub async fn get_engagement(id: i64) -> Result<Engagement, ServerFnError> {
    run(async move {
        let (state, user) = auth::require_user().await?;
        let role = auth::authorize(&state.pool, &user, id, Need::Read).await?;
        let (name, client, kind, starts_on, ends_on, status, scope): (
            String,
            String,
            String,
            String,
            String,
            String,
            String,
        ) = sqlx::query_as(
            "SELECT name, client, kind, starts_on, ends_on, status, scope FROM engagements WHERE id = ?",
        )
        .bind(id)
        .fetch_one(&state.pool)
        .await?;
        Ok(Engagement {
            id,
            name,
            client,
            kind,
            starts_on,
            ends_on,
            status: parse("status", &status, EngagementStatus::from_key)?,
            scope,
            role,
        })
    })
    .await
}

#[server]
pub async fn update_engagement(
    id: i64,
    name: String,
    client: String,
    kind: String,
    starts_on: String,
    ends_on: String,
    status: String,
    scope: String,
) -> Result<(), ServerFnError> {
    run(async move {
        let (state, user) = auth::require_user().await?;
        auth::authorize(&state.pool, &user, id, Need::Manage).await?;
        sqlx::query(
            "UPDATE engagements SET name = ?, client = ?, kind = ?, starts_on = ?, ends_on = ?,
                    status = ?, scope = ? WHERE id = ?",
        )
        .bind(required("Name", &name, 200)?)
        .bind(required("Client", &client, 200)?)
        .bind(required("Type", &kind, 100)?)
        .bind(date("Start date", &starts_on)?)
        .bind(date("End date", &ends_on)?)
        .bind(parse("status", &status, EngagementStatus::from_key)?.key())
        .bind(limit("Scope", scope.trim(), 20_000)?)
        .bind(id)
        .execute(&state.pool)
        .await?;
        Ok(())
    })
    .await
}

// Members ----------------------------------------------------------------

#[server]
pub async fn list_members(id: i64) -> Result<Vec<Member>, ServerFnError> {
    run(async move {
        let (state, user) = auth::require_user().await?;
        auth::authorize(&state.pool, &user, id, Need::Read).await?;
        let rows: Vec<(i64, String, String, String)> = sqlx::query_as(
            "SELECT u.id, u.username, u.display_name, m.role
             FROM members m JOIN users u ON u.id = m.user_id
             WHERE m.engagement_id = ?
             ORDER BY CASE m.role WHEN 'pm' THEN 0 WHEN 'pentester' THEN 1 ELSE 2 END, u.display_name",
        )
        .bind(id)
        .fetch_all(&state.pool)
        .await?;
        rows.into_iter()
            .map(|(user_id, username, display_name, role)| {
                Ok(Member {
                    user_id,
                    username,
                    display_name,
                    role: parse("role", &role, Role::from_key)?,
                })
            })
            .collect()
    })
    .await
}

#[server]
pub async fn add_member(id: i64, username: String, role: String) -> Result<(), ServerFnError> {
    run(async move {
        let (state, user) = auth::require_user().await?;
        auth::authorize(&state.pool, &user, id, Need::Manage).await?;
        let role = parse("role", &role, Role::from_key)?;
        let (target,) = user_by_username(&state.pool, &username).await?;
        sqlx::query("INSERT INTO members (engagement_id, user_id, role) VALUES (?, ?, ?)")
            .bind(id)
            .bind(target)
            .bind(role.key())
            .execute(&state.pool)
            .await
            .map_err(|e| {
                if backend::is_unique_violation(&e) {
                    AppError::invalid("That user is already a member.")
                } else {
                    e.into()
                }
            })?;
        Ok(())
    })
    .await
}

#[cfg(feature = "ssr")]
async fn ensure_another_pm(
    tx: &mut sqlx::SqliteConnection,
    engagement_id: i64,
    user_id: i64,
) -> Result<(), AppError> {
    let (others,): (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM members WHERE engagement_id = ? AND role = 'pm' AND user_id != ?",
    )
    .bind(engagement_id)
    .bind(user_id)
    .fetch_one(&mut *tx)
    .await?;
    if others == 0 {
        return Err(AppError::invalid(
            "An engagement needs at least one PM. Make someone else PM first.",
        ));
    }
    Ok(())
}

#[server]
pub async fn set_member_role(id: i64, user_id: i64, role: String) -> Result<(), ServerFnError> {
    run(async move {
        let (state, user) = auth::require_user().await?;
        auth::authorize(&state.pool, &user, id, Need::Manage).await?;
        let role = parse("role", &role, Role::from_key)?;
        let mut tx = state.pool.begin().await?;
        if role != Role::Pm {
            ensure_another_pm(&mut tx, id, user_id).await?;
        }
        let done =
            sqlx::query("UPDATE members SET role = ? WHERE engagement_id = ? AND user_id = ?")
                .bind(role.key())
                .bind(id)
                .bind(user_id)
                .execute(&mut *tx)
                .await?;
        if done.rows_affected() == 0 {
            return Err(AppError::NotFound);
        }
        tx.commit().await?;
        Ok(())
    })
    .await
}

#[server]
pub async fn remove_member(id: i64, user_id: i64) -> Result<(), ServerFnError> {
    run(async move {
        let (state, user) = auth::require_user().await?;
        auth::authorize(&state.pool, &user, id, Need::Manage).await?;
        let mut tx = state.pool.begin().await?;
        ensure_another_pm(&mut tx, id, user_id).await?;
        sqlx::query("DELETE FROM members WHERE engagement_id = ? AND user_id = ?")
            .bind(id)
            .bind(user_id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(())
    })
    .await
}

/// Adds every current member of a group to the engagement with one role.
/// People already on the engagement keep their role. Later changes to the
/// group do not change who has access here.
#[server]
pub async fn add_group_to_engagement(
    id: i64,
    group_id: i64,
    role: String,
) -> Result<GroupAdded, ServerFnError> {
    run(async move {
        let (state, user) = auth::require_user().await?;
        auth::authorize(&state.pool, &user, id, Need::Manage).await?;
        let role = parse("role", &role, Role::from_key)?;
        let mut tx = state.pool.begin().await?;
        let size: Option<(i64,)> = sqlx::query_as(
            "SELECT COUNT(gm.user_id)
             FROM user_groups g LEFT JOIN user_group_members gm ON gm.group_id = g.id
             WHERE g.id = ? GROUP BY g.id",
        )
        .bind(group_id)
        .fetch_optional(&mut *tx)
        .await?;
        let (size,) = size.ok_or_else(|| AppError::invalid("That group no longer exists."))?;
        if size == 0 {
            return Err(AppError::invalid("That group has no members yet."));
        }
        let added = sqlx::query(
            "INSERT OR IGNORE INTO members (engagement_id, user_id, role)
             SELECT ?, user_id, ? FROM user_group_members WHERE group_id = ?",
        )
        .bind(id)
        .bind(role.key())
        .bind(group_id)
        .execute(&mut *tx)
        .await?
        .rows_affected() as i64;
        tx.commit().await?;
        Ok(GroupAdded {
            added,
            already_members: size - added,
        })
    })
    .await
}

// Search --------------------------------------------------------------------

/// Longest search text accepted; anything longer cannot match a name anyway.
#[cfg(feature = "ssr")]
const MAX_QUERY: usize = 100;
/// Suggestions returned per kind (people, groups).
#[cfg(feature = "ssr")]
const MAX_HITS: i64 = 8;

#[cfg(feature = "ssr")]
fn search_text(q: &str) -> Option<String> {
    let q: String = q.trim().chars().take(MAX_QUERY).collect();
    (!q.is_empty()).then_some(q)
}

/// People search. Matches anywhere in the username or display name, username
/// prefixes first. `?1` is the engagement or group the `already` flag refers to.
#[cfg(feature = "ssr")]
macro_rules! people_query {
    ($already:literal) => {
        concat!(
            "SELECT u.id, u.username, u.display_name, ",
            $already,
            " FROM users u
             WHERE instr(lower(u.username), lower(?2)) > 0
                OR instr(lower(u.display_name), lower(?2)) > 0
             ORDER BY instr(lower(u.username), lower(?2)) != 1, u.display_name
             LIMIT ?3"
        )
    };
}

#[cfg(feature = "ssr")]
const PEOPLE_FOR_ENGAGEMENT: &str = people_query!(
    "EXISTS (SELECT 1 FROM members m WHERE m.engagement_id = ?1 AND m.user_id = u.id)"
);
#[cfg(feature = "ssr")]
const PEOPLE_FOR_GROUP: &str = people_query!(
    "EXISTS (SELECT 1 FROM user_group_members gm WHERE gm.group_id = ?1 AND gm.user_id = u.id)"
);

/// Runs one of the fixed people queries above.
#[cfg(feature = "ssr")]
async fn search_people(
    pool: &sqlx::SqlitePool,
    q: &str,
    sql: &'static str,
    scope_id: i64,
) -> Result<Vec<SearchHit>, AppError> {
    let rows: Vec<(i64, String, String, bool)> = sqlx::query_as(sql)
        .bind(scope_id)
        .bind(q)
        .bind(MAX_HITS)
        .fetch_all(pool)
        .await?;
    Ok(rows
        .into_iter()
        .map(|(id, username, display_name, already)| SearchHit::User {
            id,
            username,
            display_name,
            already,
        })
        .collect())
}

/// Team page: people and groups a PM can add to engagement `id`.
#[server]
pub async fn search_for_engagement(id: i64, q: String) -> Result<Vec<SearchHit>, ServerFnError> {
    run(async move {
        let (state, user) = auth::require_user().await?;
        auth::authorize(&state.pool, &user, id, Need::Manage).await?;
        let Some(q) = search_text(&q) else {
            return Ok(Vec::new());
        };
        let mut hits = search_people(&state.pool, &q, PEOPLE_FOR_ENGAGEMENT, id).await?;
        // Group size, and how many of its people are not on the engagement yet.
        let groups: Vec<(i64, String, i64, i64)> = sqlx::query_as(
            "SELECT g.id, g.name, COUNT(gm.user_id), COUNT(gm.user_id) - COUNT(m.user_id)
             FROM user_groups g
             LEFT JOIN user_group_members gm ON gm.group_id = g.id
             LEFT JOIN members m ON m.engagement_id = ?1 AND m.user_id = gm.user_id
             WHERE instr(lower(g.name), lower(?2)) > 0
             GROUP BY g.id
             ORDER BY instr(lower(g.name), lower(?2)) != 1, g.name
             LIMIT ?3",
        )
        .bind(id)
        .bind(&q)
        .bind(MAX_HITS)
        .fetch_all(&state.pool)
        .await?;
        hits.extend(
            groups
                .into_iter()
                .map(|(id, name, member_count, not_yet)| SearchHit::Group {
                    id,
                    name,
                    member_count,
                    already: member_count > 0 && not_yet == 0,
                }),
        );
        Ok(hits)
    })
    .await
}

/// Groups page: people an administrator can add to group `group_id`.
#[server]
pub async fn search_users_for_group(
    group_id: i64,
    q: String,
) -> Result<Vec<SearchHit>, ServerFnError> {
    run(async move {
        let (state, _) = auth::require_admin().await?;
        let Some(q) = search_text(&q) else {
            return Ok(Vec::new());
        };
        search_people(&state.pool, &q, PEOPLE_FOR_GROUP, group_id).await
    })
    .await
}

// Findings -----------------------------------------------------------------

#[server]
pub async fn list_findings(id: i64) -> Result<Vec<FindingSummary>, ServerFnError> {
    run(async move {
        let (state, user) = auth::require_user().await?;
        auth::authorize(&state.pool, &user, id, Need::Read).await?;
        let rows: Vec<FindingRow> = sqlx::query_as(
            "SELECT f.id, f.title, f.severity, f.target, f.checklist_ref,
                    (SELECT COUNT(*) FROM evidence v WHERE v.finding_id = f.id), f.updated_at
             FROM findings f WHERE f.engagement_id = ?
             ORDER BY CASE f.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2
                      WHEN 'low' THEN 3 ELSE 4 END, f.updated_at DESC",
        )
        .bind(id)
        .fetch_all(&state.pool)
        .await?;
        rows.into_iter()
            .map(
                |(id, title, severity, target, checklist_ref, evidence_count, updated_at)| {
                    Ok(FindingSummary {
                        id,
                        title,
                        severity: parse("severity", &severity, Severity::from_key)?,
                        target,
                        checklist_ref,
                        evidence_count,
                        updated_at,
                    })
                },
            )
            .collect()
    })
    .await
}

#[server]
pub async fn get_finding(id: i64, finding_id: i64) -> Result<Finding, ServerFnError> {
    run(async move {
        let (state, user) = auth::require_user().await?;
        auth::authorize(&state.pool, &user, id, Need::Read).await?;
        let (
            title,
            severity,
            target,
            description,
            checklist_ref,
            checklist_title,
            created_by,
            created_at,
            updated_at,
        ): (
            String,
            String,
            String,
            String,
            Option<String>,
            Option<String>,
            String,
            String,
            String,
        ) = sqlx::query_as(
            "SELECT f.title, f.severity, f.target, f.description, f.checklist_ref, ci.title,
                    u.display_name, f.created_at, f.updated_at
             FROM findings f
             JOIN users u ON u.id = f.created_by
             LEFT JOIN checklist_items ci ON ci.engagement_id = f.engagement_id AND ci.ref = f.checklist_ref
             WHERE f.id = ? AND f.engagement_id = ?",
        )
        .bind(finding_id)
        .bind(id)
        .fetch_one(&state.pool)
        .await?;
        let rows: Vec<EvidenceRow> = sqlx::query_as(
            "SELECT v.id, v.kind, v.title, v.body, v.body2, v.original_name, v.sha256,
                        u.display_name, v.created_at
                 FROM evidence v JOIN users u ON u.id = v.created_by
                 WHERE v.finding_id = ? ORDER BY v.id",
        )
        .bind(finding_id)
        .fetch_all(&state.pool)
        .await?;
        let evidence = rows
            .into_iter()
            .map(evidence_from_row)
            .collect::<Result<_, AppError>>()?;
        Ok(Finding {
            id: finding_id,
            title,
            severity: parse("severity", &severity, Severity::from_key)?,
            target,
            description,
            checklist_ref,
            checklist_title,
            created_by,
            created_at,
            updated_at,
            evidence,
        })
    })
    .await
}

#[server]
pub async fn create_finding(
    id: i64,
    title: String,
    severity: String,
    target: String,
    description: String,
    checklist_ref: String,
) -> Result<(), ServerFnError> {
    run(async move {
        let (state, user) = auth::require_user().await?;
        auth::authorize(&state.pool, &user, id, Need::Contribute).await?;
        let (finding_id,): (i64,) = sqlx::query_as(
            "INSERT INTO findings (engagement_id, title, severity, target, description, checklist_ref, created_by)
             VALUES (?, ?, ?, ?, ?, ?, ?) RETURNING id",
        )
        .bind(id)
        .bind(required("Title", &title, 300)?)
        .bind(parse("severity", &severity, Severity::from_key)?.key())
        .bind(limit("Target", target.trim(), 2_000)?)
        .bind(limit("Description", &description, 100_000)?)
        .bind(self::checklist_ref(&state.pool, id, &checklist_ref).await?)
        .bind(user.id)
        .fetch_one(&state.pool)
        .await?;
        leptos_axum::redirect(&format!("/engagements/{id}/findings/{finding_id}"));
        Ok(())
    })
    .await
}

#[server]
pub async fn update_finding(
    id: i64,
    finding_id: i64,
    title: String,
    severity: String,
    target: String,
    description: String,
    checklist_ref: String,
) -> Result<(), ServerFnError> {
    run(async move {
        let (state, user) = auth::require_user().await?;
        auth::authorize(&state.pool, &user, id, Need::Contribute).await?;
        let done = sqlx::query(
            "UPDATE findings SET title = ?, severity = ?, target = ?, description = ?, checklist_ref = ?,
                    updated_at = strftime('%Y-%m-%d %H:%M', 'now')
             WHERE id = ? AND engagement_id = ?",
        )
        .bind(required("Title", &title, 300)?)
        .bind(parse("severity", &severity, Severity::from_key)?.key())
        .bind(limit("Target", target.trim(), 2_000)?)
        .bind(limit("Description", &description, 100_000)?)
        .bind(self::checklist_ref(&state.pool, id, &checklist_ref).await?)
        .bind(finding_id)
        .bind(id)
        .execute(&state.pool)
        .await?;
        if done.rows_affected() == 0 {
            return Err(AppError::NotFound);
        }
        Ok(())
    })
    .await
}

#[server]
pub async fn delete_finding(id: i64, finding_id: i64) -> Result<(), ServerFnError> {
    run(async move {
        let (state, user) = auth::require_user().await?;
        auth::authorize(&state.pool, &user, id, Need::Manage).await?;
        let mut tx = state.pool.begin().await?;
        let files: Vec<(String,)> = sqlx::query_as(
            "SELECT v.file_name FROM evidence v JOIN findings f ON f.id = v.finding_id
             WHERE f.id = ? AND f.engagement_id = ? AND v.file_name IS NOT NULL",
        )
        .bind(finding_id)
        .bind(id)
        .fetch_all(&mut *tx)
        .await?;
        let done = sqlx::query("DELETE FROM findings WHERE id = ? AND engagement_id = ?")
            .bind(finding_id)
            .bind(id)
            .execute(&mut *tx)
            .await?;
        if done.rows_affected() == 0 {
            return Err(AppError::NotFound);
        }
        tx.commit().await?;
        backend::files::remove(&state.files_dir, files.into_iter().map(|(f,)| f)).await;
        leptos_axum::redirect(&format!("/engagements/{id}/findings"));
        Ok(())
    })
    .await
}

// Evidence -------------------------------------------------------------------

/// Text evidence: an HTTP request/response pair, or tool output.
/// Screenshots are uploaded through `POST /upload` (multipart) instead.
#[server]
pub async fn add_text_evidence(
    id: i64,
    /// Exactly one of these: the finding or the checklist item it proves.
    finding_id: Option<i64>,
    checklist_item_id: Option<i64>,
    kind: String,
    title: String,
    body: String,
    body2: Option<String>,
) -> Result<(), ServerFnError> {
    run(async move {
        let (state, user) = auth::require_user().await?;
        auth::authorize(&state.pool, &user, id, Need::Contribute).await?;
        let owner = match (finding_id, checklist_item_id) {
            (Some(f), None) => EvidenceOwner::Finding(f),
            (None, Some(i)) => EvidenceOwner::ChecklistItem(i),
            _ => return Err(AppError::invalid("Choose a finding or a checklist item.")),
        };
        if backend::files::owner_engagement(&state.pool, owner).await? != id {
            return Err(AppError::NotFound);
        }
        let kind = parse("evidence kind", &kind, EvidenceKind::from_key)?;
        if kind == EvidenceKind::Screenshot {
            return Err(AppError::invalid("Upload screenshots as files."));
        }
        let body = limit("Content", &body, 1_000_000)?;
        let body2 = match kind {
            EvidenceKind::Http => {
                limit("Response", body2.as_deref().unwrap_or_default(), 1_000_000)?
            }
            _ => String::new(),
        };
        if body.trim().is_empty() {
            return Err(AppError::invalid("Content is required."));
        }
        let digest = backend::files::sha256_hex(format!("{body}\n{body2}").as_bytes());
        let (finding_id, checklist_item_id) = backend::files::owner_columns(owner);
        sqlx::query(
            "INSERT INTO evidence (finding_id, checklist_item_id, kind, title, body, body2, sha256, created_by)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(finding_id)
        .bind(checklist_item_id)
        .bind(kind.key())
        .bind(required("Title", &title, 300)?)
        .bind(body)
        .bind(body2)
        .bind(digest)
        .bind(user.id)
        .execute(&state.pool)
        .await?;
        Ok(())
    })
    .await
}

#[server]
pub async fn delete_evidence(id: i64, evidence_id: i64) -> Result<(), ServerFnError> {
    run(async move {
        let (state, user) = auth::require_user().await?;
        auth::authorize(&state.pool, &user, id, Need::Manage).await?;
        let file: Option<(Option<String>,)> = sqlx::query_as(
            "DELETE FROM evidence WHERE id = ?1 AND (
               finding_id IN (SELECT id FROM findings WHERE engagement_id = ?2)
               OR checklist_item_id IN (SELECT id FROM checklist_items WHERE engagement_id = ?2))
             RETURNING file_name",
        )
        .bind(evidence_id)
        .bind(id)
        .fetch_optional(&state.pool)
        .await?;
        let (file,) = file.ok_or(AppError::NotFound)?;
        backend::files::remove(&state.files_dir, file).await;
        Ok(())
    })
    .await
}

// Checklist ------------------------------------------------------------------

/// The engagement's checklist items, in order, with finding and comment counts.
#[server]
pub async fn get_checklist(id: i64) -> Result<Vec<ChecklistEntry>, ServerFnError> {
    run(async move {
        let (state, user) = auth::require_user().await?;
        auth::authorize(&state.pool, &user, id, Need::Read).await?;
        backend::checklists::entries(&state.pool, id).await
    })
    .await
}

/// Errors unless checklist item `item_id` belongs to engagement `id`.
#[cfg(feature = "ssr")]
async fn ensure_item(
    pool: &sqlx::SqlitePool,
    engagement_id: i64,
    item_id: i64,
) -> Result<(), AppError> {
    sqlx::query_as::<_, (i64,)>(
        "SELECT id FROM checklist_items WHERE id = ? AND engagement_id = ?",
    )
    .bind(item_id)
    .bind(engagement_id)
    .fetch_one(pool)
    .await?;
    Ok(())
}

#[server]
pub async fn set_checklist_status(
    id: i64,
    item_id: i64,
    status: String,
) -> Result<(), ServerFnError> {
    run(async move {
        let (state, user) = auth::require_user().await?;
        auth::authorize(&state.pool, &user, id, Need::Contribute).await?;
        let status = parse("status", &status, ItemStatus::from_key)?;
        let done = sqlx::query(
            "UPDATE checklist_items SET status = ?, updated_by = ?,
                    updated_at = strftime('%Y-%m-%d %H:%M', 'now')
             WHERE id = ? AND engagement_id = ?",
        )
        .bind(status.key())
        .bind(user.id)
        .bind(item_id)
        .bind(id)
        .execute(&state.pool)
        .await?;
        if done.rows_affected() == 0 {
            return Err(AppError::NotFound);
        }
        Ok(())
    })
    .await
}

/// Saves the item's testing note (how it was tested, what was covered).
#[server]
pub async fn set_checklist_note(id: i64, item_id: i64, note: String) -> Result<(), ServerFnError> {
    run(async move {
        let (state, user) = auth::require_user().await?;
        auth::authorize(&state.pool, &user, id, Need::Contribute).await?;
        let done = sqlx::query(
            "UPDATE checklist_items SET note = ?, updated_by = ?,
                    updated_at = strftime('%Y-%m-%d %H:%M', 'now')
             WHERE id = ? AND engagement_id = ?",
        )
        .bind(limit("Note", note.trim(), 20_000)?)
        .bind(user.id)
        .bind(item_id)
        .bind(id)
        .execute(&state.pool)
        .await?;
        if done.rows_affected() == 0 {
            return Err(AppError::NotFound);
        }
        Ok(())
    })
    .await
}

#[server]
pub async fn list_checklist_comments(
    id: i64,
    item_id: i64,
) -> Result<Vec<ChecklistComment>, ServerFnError> {
    run(async move {
        let (state, user) = auth::require_user().await?;
        auth::authorize(&state.pool, &user, id, Need::Read).await?;
        ensure_item(&state.pool, id, item_id).await?;
        let rows: Vec<(i64, i64, String, String, String)> = sqlx::query_as(
            "SELECT c.id, c.user_id, u.display_name, c.body, c.created_at
             FROM checklist_comments c JOIN users u ON u.id = c.user_id
             WHERE c.item_id = ? ORDER BY c.id",
        )
        .bind(item_id)
        .fetch_all(&state.pool)
        .await?;
        Ok(rows
            .into_iter()
            .map(
                |(id, author_id, author, body, created_at)| ChecklistComment {
                    id,
                    author_id,
                    author,
                    body,
                    created_at,
                },
            )
            .collect())
    })
    .await
}

#[server]
pub async fn add_checklist_comment(
    id: i64,
    item_id: i64,
    body: String,
) -> Result<(), ServerFnError> {
    run(async move {
        let (state, user) = auth::require_user().await?;
        auth::authorize(&state.pool, &user, id, Need::Contribute).await?;
        ensure_item(&state.pool, id, item_id).await?;
        sqlx::query("INSERT INTO checklist_comments (item_id, user_id, body) VALUES (?, ?, ?)")
            .bind(item_id)
            .bind(user.id)
            .bind(required("Comment", &body, 5_000)?)
            .execute(&state.pool)
            .await?;
        Ok(())
    })
    .await
}

/// Authors delete their own comments; PMs can delete any on their engagement.
#[server]
pub async fn delete_checklist_comment(id: i64, comment_id: i64) -> Result<(), ServerFnError> {
    run(async move {
        let (state, user) = auth::require_user().await?;
        let role = auth::authorize(&state.pool, &user, id, Need::Contribute).await?;
        let (author,): (i64,) = sqlx::query_as(
            "SELECT c.user_id FROM checklist_comments c
             JOIN checklist_items i ON i.id = c.item_id
             WHERE c.id = ? AND i.engagement_id = ?",
        )
        .bind(comment_id)
        .bind(id)
        .fetch_one(&state.pool)
        .await?;
        if author != user.id && !role.can_manage() {
            return Err(AppError::Forbidden);
        }
        sqlx::query("DELETE FROM checklist_comments WHERE id = ?")
            .bind(comment_id)
            .execute(&state.pool)
            .await?;
        Ok(())
    })
    .await
}

/// Evidence shown on a checklist item: its own, and that of findings linked to it.
#[server]
pub async fn list_checklist_evidence(
    id: i64,
    item_id: i64,
) -> Result<Vec<ItemEvidence>, ServerFnError> {
    run(async move {
        let (state, user) = auth::require_user().await?;
        auth::authorize(&state.pool, &user, id, Need::Read).await?;
        ensure_item(&state.pool, id, item_id).await?;
        let rows: Vec<ItemEvidenceRow> = sqlx::query_as(
            "SELECT v.id, v.kind, v.title, v.body, v.body2, v.original_name, v.sha256,
                    u.display_name, v.created_at, f.id, f.title
             FROM evidence v
             JOIN users u ON u.id = v.created_by
             JOIN checklist_items i ON i.id = ?1
             LEFT JOIN findings f ON f.id = v.finding_id
             WHERE v.checklist_item_id = i.id
                OR (f.engagement_id = i.engagement_id AND f.checklist_ref = i.ref)
             ORDER BY v.finding_id IS NOT NULL, v.id",
        )
        .bind(item_id)
        .fetch_all(&state.pool)
        .await?;
        rows.into_iter()
            .map(
                |(
                    id,
                    kind,
                    title,
                    body,
                    body2,
                    original_name,
                    sha256,
                    created_by,
                    created_at,
                    fid,
                    ftitle,
                )| {
                    Ok(ItemEvidence {
                        evidence: evidence_from_row((
                            id,
                            kind,
                            title,
                            body,
                            body2,
                            original_name,
                            sha256,
                            created_by,
                            created_at,
                        ))?,
                        finding: fid.zip(ftitle),
                    })
                },
            )
            .collect()
    })
    .await
}

/// Copies a template's items onto the engagement. Refs already on the
/// engagement are skipped. Returns how many items were added.
#[server]
pub async fn add_checklist_to_engagement(id: i64, template_id: i64) -> Result<i64, ServerFnError> {
    run(async move {
        let (state, user) = auth::require_user().await?;
        auth::authorize(&state.pool, &user, id, Need::Manage).await?;
        let mut tx = state.pool.begin().await?;
        let added = backend::checklists::copy_template(&mut tx, id, template_id).await?;
        tx.commit().await?;
        Ok(added)
    })
    .await
}

// Checklist templates ----------------------------------------------------

/// Every template, for picking one; any signed-in user may list them.
#[server]
pub async fn list_checklist_templates() -> Result<Vec<ChecklistTemplate>, ServerFnError> {
    run(async {
        let (state, _) = auth::require_user().await?;
        let rows: Vec<(i64, String, String, i64)> = sqlx::query_as(
            "SELECT t.id, t.name, t.engagement_type, COUNT(i.id)
             FROM checklist_templates t LEFT JOIN checklist_template_items i ON i.template_id = t.id
             GROUP BY t.id ORDER BY t.engagement_type, t.name",
        )
        .fetch_all(&state.pool)
        .await?;
        Ok(rows
            .into_iter()
            .map(
                |(id, name, engagement_type, item_count)| ChecklistTemplate {
                    id,
                    name,
                    engagement_type,
                    item_count,
                },
            )
            .collect())
    })
    .await
}

/// A template's items, for editing in the builder.
#[server]
pub async fn get_checklist_template(template_id: i64) -> Result<Vec<TemplateItem>, ServerFnError> {
    run(async move {
        let (state, _) = auth::require_admin().await?;
        backend::checklists::template_items(&state.pool, template_id).await
    })
    .await
}

/// Creates a template, or replaces one when `template_id` is given. Items
/// arrive as checklist CSV (the builder serializes to the same format as
/// file import) and are validated here.
#[server]
pub async fn save_checklist_template(
    template_id: Option<i64>,
    name: String,
    engagement_type: String,
    csv: String,
) -> Result<i64, ServerFnError> {
    run(async move {
        let (state, _) = auth::require_admin().await?;
        let name = required("Checklist name", &name, 120)?;
        let engagement_type = required("Engagement type", &engagement_type, 100)?;
        let items = parse_checklist_csv(&csv).map_err(AppError::Invalid)?;
        let mut tx = state.pool.begin().await?;
        let saved = match template_id {
            Some(tid) => {
                sqlx::query("UPDATE checklist_templates SET name = ?, engagement_type = ? WHERE id = ?")
                    .bind(&name)
                    .bind(&engagement_type)
                    .bind(tid)
                    .execute(&mut *tx)
                    .await
                    .map(|done| (done.rows_affected() > 0).then_some(tid))
            }
            None => sqlx::query_as::<_, (i64,)>(
                "INSERT INTO checklist_templates (name, engagement_type) VALUES (?, ?) RETURNING id",
            )
            .bind(&name)
            .bind(&engagement_type)
            .fetch_one(&mut *tx)
            .await
            .map(|(tid,)| Some(tid)),
        };
        let tid = saved
            .map_err(|e| {
                if backend::is_unique_violation(&e) {
                    AppError::invalid("A checklist with that name already exists.")
                } else {
                    e.into()
                }
            })?
            .ok_or(AppError::NotFound)?;
        sqlx::query("DELETE FROM checklist_template_items WHERE template_id = ?")
            .bind(tid)
            .execute(&mut *tx)
            .await?;
        for (position, item) in items.iter().enumerate() {
            sqlx::query(
                "INSERT INTO checklist_template_items (template_id, position, ref, category, title)
                 VALUES (?, ?, ?, ?, ?)",
            )
            .bind(tid)
            .bind(position as i64 + 1)
            .bind(&item.item_ref)
            .bind(&item.category)
            .bind(&item.title)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(tid)
    })
    .await
}

/// Engagements that already copied the template keep their items.
#[server]
pub async fn delete_checklist_template(template_id: i64) -> Result<(), ServerFnError> {
    run(async move {
        let (state, _) = auth::require_admin().await?;
        let done = sqlx::query("DELETE FROM checklist_templates WHERE id = ?")
            .bind(template_id)
            .execute(&state.pool)
            .await?;
        if done.rows_affected() == 0 {
            return Err(AppError::NotFound);
        }
        Ok(())
    })
    .await
}
