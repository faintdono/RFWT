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
    server_log::{self, Actor},
};

#[cfg(feature = "ssr")]
const WRONG_SIGN_IN: &str = "Wrong username, password or authentication code.";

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

/// A finding score vector (CVSS 3.x, Risk Matrix, OWASP Risk, or DREAD):
/// empty, or valid and normalised to its canonical form.
#[cfg(feature = "ssr")]
fn cvss(value: &str) -> Result<String, AppError> {
    crate::cvss::normalize(value).map_err(|e| AppError::invalid(format!("Score vector: {e}")))
}

// Session ----------------------------------------------------------------

#[server]
pub async fn get_current_user() -> Result<Option<CurrentUser>, ServerFnError> {
    run(async { Ok(auth::current_user().await?.1) }).await
}

#[server]
pub async fn login(
    username: String,
    password: String,
    #[server(default)] code: String,
) -> Result<(), ServerFnError> {
    run(async move {
        let state = backend::state()?;
        let username = username.trim();
        if let Some(minutes) = backend::security::locked_for(&state.pool, username).await? {
            return Err(AppError::invalid(format!(
                "Too many failed sign-ins for this account. Try again in {minutes} min."
            )));
        }
        let row: Option<(i64, String, bool)> =
            sqlx::query_as("SELECT id, password_hash, disabled FROM users WHERE username = ?")
                .bind(username)
                .fetch_optional(&state.pool)
                .await?;
        let (id, hash, disabled) =
            row.map_or((None, None, false), |(id, h, d)| (Some(id), Some(h), d));
        if !auth::verify_password(password, hash).await {
            backend::security::record_failure(&state.pool, username).await?;
            return Err(AppError::invalid(WRONG_SIGN_IN));
        }
        // Checked after the password, so only the account holder learns this.
        if disabled {
            return Err(AppError::invalid(
                "This account is disabled. Ask an administrator to enable it.",
            ));
        }
        let id = id.ok_or(AppError::Internal)?;
        // A wrong code counts toward the lockout and reads like a wrong password,
        // so the answer never confirms a guessed password.
        if !backend::totp::check(&state.pool, id, &code).await? {
            backend::security::record_failure(&state.pool, username).await?;
            return Err(AppError::invalid(WRONG_SIGN_IN));
        }
        backend::security::clear_failures(&state.pool, username).await?;
        let cookie = auth::create_session(&state.pool, id).await?;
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

/// Whether this RFWT's own secrets are sealed (docs/deployment.md), as one
/// sentence for administrators.
#[server]
pub async fn secrets_state() -> Result<String, ServerFnError> {
    run(async {
        let (state, _) = auth::require_admin().await?;
        Ok(match crate::backend::seal::status(&state.pool).await? {
            Some(sealing) => format!(
                "RFWT's stored secrets are sealed (since {}, key from {}).",
                sealing.since, sealing.setting
            ),
            None => "RFWT's stored secrets are not sealed.".to_owned(),
        })
    })
    .await
}

#[server]
pub async fn list_users() -> Result<Vec<UserSummary>, ServerFnError> {
    run(async {
        let (state, _) = auth::require_admin().await?;
        // The last two: two-step sign-in is on, and how many of the
        // account's recovery codes are old short ones.
        type Row = (i64, String, String, bool, bool, String, bool, i64);
        let rows: Vec<Row> = sqlx::query_as(
            "SELECT id, username, display_name, is_admin, disabled, created_at, totp_secret IS NOT NULL,
                    (SELECT COUNT(*) FROM recovery_codes r WHERE r.user_id = users.id AND r.strong = 0)
             FROM users ORDER BY username",
        )
        .fetch_all(&state.pool)
        .await?;
        Ok(rows
            .into_iter()
            .map(
                |(id, username, display_name, is_admin, disabled, created_at, mfa, old)| UserSummary {
                    mfa,
                    old_recovery_codes: old,
                    id,
                    username,
                    display_name,
                    is_admin,
                    disabled,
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
        let (state, me) = auth::require_admin().await?;
        let username = auth::validate_username(&username)?;
        let display_name = required("Display name", &display_name, 100)?;
        auth::validate_password(&password)?;
        let hash = auth::hash_password(password).await?;
        sqlx::query(
            "INSERT INTO users (username, display_name, password_hash, is_admin) VALUES (?, ?, ?, ?)",
        )
        .bind(&username)
        .bind(&display_name)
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
        server_log::record(
            &state.pool,
            Actor::Person(&me),
            "account.created",
            format!(
                "Created the account {}{}",
                server_log::label(&username, &display_name),
                if is_admin.is_some() {
                    ", an administrator"
                } else {
                    ""
                }
            ),
        )
        .await?;
        Ok(())
    })
    .await
}

/// Sets a new password for someone who lost theirs, and signs them out
/// everywhere. Administrators only.
#[server]
pub async fn reset_password(user_id: i64, password: String) -> Result<(), ServerFnError> {
    run(async move {
        let (state, me) = auth::require_admin().await?;
        auth::validate_password(&password)?;
        let hash = auth::hash_password(password).await?;
        let username: Option<(String,)> =
            sqlx::query_as("UPDATE users SET password_hash = ? WHERE id = ? RETURNING username")
                .bind(hash)
                .bind(user_id)
                .fetch_optional(&state.pool)
                .await?;
        let (username,) = username.ok_or(AppError::NotFound)?;
        auth::revoke_sessions(&state.pool, user_id, None).await?;
        backend::security::clear_failures(&state.pool, &username).await?;
        server_log::record_account(
            &state.pool,
            Actor::Person(&me),
            "account.password_reset",
            user_id,
            |who| format!("Reset the password of {who} and signed them out everywhere"),
        )
        .await?;
        Ok(())
    })
    .await
}

/// Disables or re-enables an account. Disabling signs the user out everywhere.
/// Administrators cannot disable themselves, so one administrator always remains.
#[server]
pub async fn set_user_disabled(user_id: i64, disabled: bool) -> Result<(), ServerFnError> {
    run(async move {
        let (state, me) = auth::require_admin().await?;
        if disabled && user_id == me.id {
            return Err(AppError::invalid("You cannot disable your own account."));
        }
        let done = sqlx::query("UPDATE users SET disabled = ? WHERE id = ?")
            .bind(disabled)
            .bind(user_id)
            .execute(&state.pool)
            .await?;
        if done.rows_affected() == 0 {
            return Err(AppError::NotFound);
        }
        if disabled {
            auth::revoke_sessions(&state.pool, user_id, None).await?;
        }
        let action = if disabled {
            "account.disabled"
        } else {
            "account.enabled"
        };
        server_log::record_account(&state.pool, Actor::Person(&me), action, user_id, |who| {
            if disabled {
                format!("Disabled the account {who} and signed it out everywhere")
            } else {
                format!("Enabled the account {who}")
            }
        })
        .await?;
        Ok(())
    })
    .await
}

// Your account --------------------------------------------------------------

/// Changes your own password. Other sessions are signed out; this one stays.
#[server]
pub async fn change_password(
    current: String,
    password: String,
    confirm: String,
) -> Result<(), ServerFnError> {
    run(async move {
        let (state, me) = auth::require_user().await?;
        let (hash,): (String,) = sqlx::query_as("SELECT password_hash FROM users WHERE id = ?")
            .bind(me.id)
            .fetch_one(&state.pool)
            .await?;
        if !auth::verify_password(current, Some(hash)).await {
            return Err(AppError::invalid("Your current password is not right."));
        }
        if password != confirm {
            return Err(AppError::invalid("The new passwords do not match."));
        }
        auth::validate_password(&password)?;
        let hash = auth::hash_password(password).await?;
        sqlx::query("UPDATE users SET password_hash = ? WHERE id = ?")
            .bind(hash)
            .bind(me.id)
            .execute(&state.pool)
            .await?;
        let headers = auth::request_headers().await?;
        auth::revoke_sessions(&state.pool, me.id, Some(&headers)).await?;
        server_log::record(
            &state.pool,
            Actor::Person(&me),
            "account.password_changed",
            "Changed their own password; their other sessions were signed out",
        )
        .await?;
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
        let (state, me) = auth::require_admin().await?;
        let name = required("Group name", &name, 100)?;
        sqlx::query("INSERT INTO user_groups (name) VALUES (?)")
            .bind(&name)
            .execute(&state.pool)
            .await
            .map_err(|e| {
                if backend::is_unique_violation(&e) {
                    AppError::invalid("A group with that name already exists.")
                } else {
                    e.into()
                }
            })?;
        server_log::record(
            &state.pool,
            Actor::Person(&me),
            "group.created",
            format!("Created the group \"{name}\""),
        )
        .await?;
        Ok(())
    })
    .await
}

/// Deleting a group leaves engagement memberships it was used to add untouched.
#[server]
pub async fn delete_group(group_id: i64) -> Result<(), ServerFnError> {
    run(async move {
        let (state, me) = auth::require_admin().await?;
        let deleted: Option<(String,)> =
            sqlx::query_as("DELETE FROM user_groups WHERE id = ? RETURNING name")
                .bind(group_id)
                .fetch_optional(&state.pool)
                .await?;
        let (name,) = deleted.ok_or(AppError::NotFound)?;
        server_log::record(
            &state.pool,
            Actor::Person(&me),
            "group.deleted",
            format!("Deleted the group \"{name}\""),
        )
        .await?;
        Ok(())
    })
    .await
}

#[server]
pub async fn add_group_member(group_id: i64, username: String) -> Result<(), ServerFnError> {
    run(async move {
        let (state, me) = auth::require_admin().await?;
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
        let group = backend::activity::group_name(&state.pool, group_id).await?;
        server_log::record_account(
            &state.pool,
            Actor::Person(&me),
            "group.member_added",
            user_id,
            |who| format!("Added {who} to the group \"{group}\""),
        )
        .await?;
        Ok(())
    })
    .await
}

#[server]
pub async fn remove_group_member(group_id: i64, user_id: i64) -> Result<(), ServerFnError> {
    run(async move {
        let (state, me) = auth::require_admin().await?;
        let done = sqlx::query("DELETE FROM user_group_members WHERE group_id = ? AND user_id = ?")
            .bind(group_id)
            .bind(user_id)
            .execute(&state.pool)
            .await?;
        if done.rows_affected() > 0 {
            let group = backend::activity::group_name(&state.pool, group_id).await?;
            server_log::record_account(
                &state.pool,
                Actor::Person(&me),
                "group.member_removed",
                user_id,
                |who| format!("Removed {who} from the group \"{group}\""),
            )
            .await?;
        }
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
/// id, title, severity, fix_status, target, checklist_ref, evidence count, updated_at, cvss_vector
#[cfg(feature = "ssr")]
type FindingRow = (
    i64,
    String,
    String,
    String,
    String,
    Option<String>,
    i64,
    String,
    String,
);
/// id, title, severity, cvss_vector, description, impact, remediation, refs
#[cfg(feature = "ssr")]
type TemplateRow = (i64, String, String, String, String, String, String, String);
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
        links: Vec::new(),
        redacted: false,
        redaction: None,
    })
}

/// Fills in where each piece of evidence is linked.
#[cfg(feature = "ssr")]
async fn attach_links(pool: &sqlx::SqlitePool, evidence: &mut [Evidence]) -> Result<(), AppError> {
    let ids: Vec<i64> = evidence.iter().map(|e| e.id).collect();
    let mut links = backend::evidence::links_of(pool, &ids).await?;
    for e in evidence {
        e.links = links.remove(&e.id).unwrap_or_default();
    }
    Ok(())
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

/// Loads all custom engagement field definitions and their values for one engagement.
#[cfg(feature = "ssr")]
async fn load_custom_fields(
    pool: &sqlx::SqlitePool,
    engagement_id: i64,
) -> Result<Vec<EngagementFieldValue>, AppError> {
    type CustomFieldRow = (
        i64,
        String,
        String,
        String,
        i64,
        String,
        String,
        Option<String>,
    );
    let rows: Vec<CustomFieldRow> = sqlx::query_as(
        "SELECT d.id, d.key, d.label, d.field_type, d.required, d.placeholder, d.help_text, v.value
             FROM engagement_field_defs d
             LEFT JOIN engagement_field_values v
               ON v.field_id = d.id AND v.engagement_id = ?
             ORDER BY d.sort_order ASC, d.id ASC",
    )
    .bind(engagement_id)
    .fetch_all(pool)
    .await?;
    rows.into_iter()
        .map(
            |(field_id, key, label, field_type, req, placeholder, help_text, value)| {
                Ok(EngagementFieldValue {
                    field_id,
                    key,
                    label,
                    field_type: parse("field_type", &field_type, EngagementFieldType::from_key)?,
                    required: req != 0,
                    placeholder,
                    help_text,
                    value: value.unwrap_or_default(),
                })
            },
        )
        .collect()
}

/// Validates and stores custom engagement field values from a JSON map (`{ "<id>": "<val>" }`).
#[cfg(feature = "ssr")]
async fn save_custom_fields(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    engagement_id: i64,
    custom_fields_json: &str,
) -> Result<(), AppError> {
    let defs: Vec<(i64, String, String, i64)> = sqlx::query_as(
        "SELECT id, label, field_type, required FROM engagement_field_defs ORDER BY sort_order ASC, id ASC",
    )
    .fetch_all(&mut **tx)
    .await?;
    if defs.is_empty() {
        return Ok(());
    }
    let parsed: std::collections::HashMap<String, String> = if custom_fields_json.trim().is_empty()
    {
        std::collections::HashMap::new()
    } else {
        serde_json::from_str(custom_fields_json)
            .map_err(|_| AppError::invalid("Invalid custom fields payload."))?
    };

    for (field_id, label, field_type, req) in defs {
        let raw = parsed
            .get(&field_id.to_string())
            .map(String::as_str)
            .unwrap_or("");
        let val = raw.trim();
        let kind = parse("field_type", &field_type, EngagementFieldType::from_key)?;
        if req != 0 && val.is_empty() {
            return Err(AppError::invalid(format!("{label} is required.")));
        }
        let clean = if val.is_empty() {
            String::new()
        } else {
            match kind {
                EngagementFieldType::Date => date(&label, val)?,
                EngagementFieldType::Url => {
                    let u = limit(&label, val, 1000)?;
                    if !u.starts_with("https://") && !u.starts_with("http://") {
                        return Err(AppError::invalid(format!(
                            "{label} must start with http:// or https://."
                        )));
                    }
                    u
                }
                EngagementFieldType::Text | EngagementFieldType::Textarea => {
                    limit(&label, val, 5000)?
                }
            }
        };
        sqlx::query(
            "INSERT INTO engagement_field_values (engagement_id, field_id, value)
             VALUES (?, ?, ?)
             ON CONFLICT (engagement_id, field_id) DO UPDATE SET value = excluded.value",
        )
        .bind(engagement_id)
        .bind(field_id)
        .bind(clean)
        .execute(&mut **tx)
        .await?;
    }
    Ok(())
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
    /// JSON map of custom field ID -> value.
    custom_fields_json: String,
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
        save_custom_fields(&mut tx, id, &custom_fields_json).await?;
        sqlx::query("INSERT INTO members (engagement_id, user_id, role) VALUES (?, ?, 'pm')")
            .bind(id)
            .bind(user.id)
            .execute(&mut *tx)
            .await?;
        for template_id in template_ids {
            backend::checklists::copy_template(&mut tx, id, template_id).await?;
        }
        tx.commit().await?;
        backend::activity::record(
            &state.pool,
            id,
            &user,
            "engagement.created",
            format!("Created the engagement {}", name.trim()),
        )
        .await?;
        // The engagement's own log ends up out of sight if the engagement is
        // deleted, so that it existed is also on record above it.
        server_log::record(
            &state.pool,
            Actor::Person(&user),
            "engagement.created",
            format!(
                "Created the engagement \"{}\" for the client \"{}\"",
                name.trim(),
                client.trim()
            ),
        )
        .await?;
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
        let (name, client, kind, starts_on, ends_on, status, scope, managed_by, handoff): (
            String,
            String,
            String,
            String,
            String,
            String,
            String,
            Option<String>,
            Option<String>,
        ) = sqlx::query_as(
            "SELECT name, client, kind, starts_on, ends_on, status, scope, managed_by,
                    handoff_state
             FROM engagements WHERE id = ?",
        )
        .bind(id)
        .fetch_one(&state.pool)
        .await?;
        let custom_fields = load_custom_fields(&state.pool, id).await?;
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
            custom_fields,
            managed_by,
            handoff,
        })
    })
    .await
}

/// Packages made and imported for an engagement, newest first. PMs on the
/// PM's RFWT and the team on a field copy see them.
#[server]
pub async fn list_packages(id: i64) -> Result<Vec<PackageRecord>, ServerFnError> {
    run(async move {
        let (state, user) = auth::require_user().await?;
        auth::authorize(&state.pool, &user, id, Need::Read).await?;
        let rows: Vec<(String, String, i64, String, String, String)> = sqlx::query_as(
            "SELECT direction, kind, seq, signer_instance_id, at, note
             FROM packages WHERE engagement_id = ?
             ORDER BY at DESC, rowid DESC LIMIT 200",
        )
        .bind(id)
        .fetch_all(&state.pool)
        .await?;
        Ok(rows
            .into_iter()
            .map(|(direction, kind, seq, signer, at, note)| PackageRecord {
                direction,
                kind,
                seq,
                signer,
                at,
                note,
            })
            .collect())
    })
    .await
}

/// The pentesters a PM can hand this engagement to, each with a fresh handoff
/// code. Empty on a field copy, which hands nothing off.
#[server]
pub async fn handoff_people(id: i64) -> Result<Vec<HandoffPerson>, ServerFnError> {
    run(async move {
        let (state, user) = auth::require_user().await?;
        // Not a PM here: the Team page simply shows no handoff list.
        if auth::authorize(&state.pool, &user, id, Need::ManageEngagement)
            .await
            .is_err()
        {
            return Ok(Vec::new());
        }
        /// id, name, username, the field copy that answered and still
        /// stands, last return, whether a copy of theirs was retired.
        type Row = (i64, String, String, Option<String>, Option<String>, bool);
        let rows: Vec<Row> = sqlx::query_as(
            "SELECT u.id, u.display_name, u.username,
                    (SELECT h.peer_instance_id FROM handoff_pairings h
                     WHERE h.engagement_id = m.engagement_id AND h.user_id = u.id
                       AND h.peer_instance_id IS NOT NULL AND h.retired_at IS NULL
                     ORDER BY h.id DESC LIMIT 1),
                    (SELECT MAX(p.at) FROM packages p
                     JOIN handoff_pairings h ON h.peer_instance_id = p.signer_instance_id
                     WHERE p.engagement_id = m.engagement_id AND p.direction = 'in'
                       AND h.engagement_id = m.engagement_id AND h.user_id = u.id),
                    EXISTS (SELECT 1 FROM handoff_pairings h
                            WHERE h.engagement_id = m.engagement_id AND h.user_id = u.id
                              AND h.retired_at IS NOT NULL)
             FROM members m
             JOIN users u ON u.id = m.user_id
             JOIN engagements e ON e.id = m.engagement_id
             WHERE m.engagement_id = ? AND m.role = 'pentester' AND e.managed_by IS NULL
             ORDER BY u.display_name, u.id",
        )
        .bind(id)
        .fetch_all(&state.pool)
        .await?;
        rows.into_iter()
            .map(|(user_id, name, username, peer, last_return, retired)| {
                Ok(HandoffPerson {
                    user_id,
                    name,
                    username,
                    paired: peer.is_some(),
                    replaced: retired && peer.is_none(),
                    last_return,
                    code: crate::backend::package::pairing::new_code()
                        .map_err(|_| AppError::Internal)?,
                })
            })
            .collect()
    })
    .await
}

/// What waits after a handoff file was imported (see [`ReviewItem`]):
/// findings to review on the PM's RFWT, findings to change on a field copy.
#[server]
pub async fn review_queue(id: i64) -> Result<Vec<ReviewItem>, ServerFnError> {
    run(async move {
        let (state, user) = auth::require_user().await?;
        auth::authorize(&state.pool, &user, id, Need::Read).await?;
        let rows: Vec<(i64, String, String, String, String)> = sqlx::query_as(
            "SELECT f.id, f.title, f.severity,
                    CASE WHEN e.managed_by IS NULL THEN COALESCE(
                           (SELECT u.display_name FROM handoff_pairings h
                            JOIN users u ON u.id = h.user_id
                            WHERE h.engagement_id = f.engagement_id
                              AND h.peer_instance_id = f.origin_instance
                            ORDER BY h.id DESC LIMIT 1),
                           'a field copy')
                         ELSE f.review_note END,
                    f.updated_at
             FROM findings f JOIN engagements e ON e.id = f.engagement_id
             WHERE f.engagement_id = ?
               AND ((e.managed_by IS NULL AND e.handoff_state IS NOT NULL
                     AND f.origin_instance IS NOT NULL AND f.review_state = 'pending')
                 OR (e.managed_by IS NOT NULL
                     AND f.origin_instance IS NULL AND f.review_state = 'changes_requested'))
             ORDER BY f.updated_at DESC, f.id DESC LIMIT 200",
        )
        .bind(id)
        .fetch_all(&state.pool)
        .await?;
        Ok(rows
            .into_iter()
            .map(
                |(finding_id, title, severity, detail, updated_at)| ReviewItem {
                    finding_id,
                    title,
                    severity,
                    detail,
                    updated_at,
                },
            )
            .collect())
    })
    .await
}

/// This installation's fingerprint, for confirming packages it signs.
#[server]
pub async fn instance_fingerprint() -> Result<String, ServerFnError> {
    run(async move {
        let (state, _) = auth::require_user().await?;
        let mut conn = state.pool.acquire().await?;
        crate::backend::identity::ensure(&mut conn).await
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
    custom_fields_json: String,
) -> Result<(), ServerFnError> {
    run(async move {
        let (state, user) = auth::require_user().await?;
        auth::authorize(&state.pool, &user, id, Need::ManageEngagement).await?;
        let mut tx = state.pool.begin().await?;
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
        .execute(&mut *tx)
        .await?;
        save_custom_fields(&mut tx, id, &custom_fields_json).await?;
        tx.commit().await?;
        backend::activity::record(
            &state.pool,
            id,
            &user,
            "engagement.updated",
            "Updated the engagement details",
        )
        .await?;
        Ok(())
    })
    .await
}

/// Deletes an engagement for good: findings, evidence and stored files,
/// checklists, comments, the operation log, members and engagement-scoped API
/// tokens. PMs only, and only when `confirm_name` matches the engagement's
/// name. The engagement row stays as a tombstone so the append-only activity
/// log keeps its record, ending with who deleted the engagement.
#[server]
pub async fn delete_engagement(id: i64, confirm_name: String) -> Result<(), ServerFnError> {
    run(async move {
        let (state, user) = auth::require_user().await?;
        auth::authorize(&state.pool, &user, id, Need::ManageEngagement).await?;
        let (name,): (String,) =
            sqlx::query_as("SELECT name FROM engagements WHERE id = ? AND deleted_at IS NULL")
                .bind(id)
                .fetch_one(&state.pool)
                .await?;
        if confirm_name.trim() != name.trim() {
            return Err(AppError::invalid(
                "Type the engagement name exactly as shown to confirm.",
            ));
        }
        let mut tx = state.pool.begin().await?;
        let files: Vec<(String,)> = sqlx::query_as(
            "SELECT file_name FROM evidence WHERE engagement_id = ?1 AND file_name IS NOT NULL
             UNION SELECT file_name FROM deleted_items WHERE engagement_id = ?1 AND file_name IS NOT NULL",
        )
        .bind(id)
        .fetch_all(&mut *tx)
        .await?;
        let count = |sql: &'static str| sqlx::query(sql).bind(id);
        // Evidence links, checklist comments and item links go with these (ON DELETE CASCADE).
        let evidence = count("DELETE FROM evidence WHERE engagement_id = ?").execute(&mut *tx).await?.rows_affected();
        let findings = count("DELETE FROM findings WHERE engagement_id = ?").execute(&mut *tx).await?.rows_affected();
        count("DELETE FROM checklist_items WHERE engagement_id = ?").execute(&mut *tx).await?;
        count("DELETE FROM oplog_entries WHERE engagement_id = ?").execute(&mut *tx).await?;
        count("DELETE FROM members WHERE engagement_id = ?").execute(&mut *tx).await?;
        count("DELETE FROM cleanup_items WHERE engagement_id = ?").execute(&mut *tx).await?;
        count("DELETE FROM deleted_items WHERE engagement_id = ?").execute(&mut *tx).await?;
        count("DELETE FROM scope_entries WHERE engagement_id = ?").execute(&mut *tx).await?;
        count("DELETE FROM scope_rules WHERE engagement_id = ?").execute(&mut *tx).await?;
        // Links to findings go with them (ON DELETE CASCADE).
        count("DELETE FROM infrastructure WHERE engagement_id = ?").execute(&mut *tx).await?;
        count("DELETE FROM credentials WHERE engagement_id = ?").execute(&mut *tx).await?;
        count("DELETE FROM assets WHERE engagement_id = ?").execute(&mut *tx).await?;
        let tokens = count(
            "UPDATE api_tokens SET revoked_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now')
             WHERE engagement_id = ? AND revoked_at IS NULL",
        )
        .execute(&mut *tx)
        .await?
        .rows_affected();
        sqlx::query(
            "UPDATE engagements SET deleted_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now'),
                    deleted_by = ?, scope = '' WHERE id = ?",
        )
        .bind(user.id)
        .bind(id)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        backend::files::remove(&state.files_dir, files.into_iter().map(|(f,)| f)).await;
        // The redacted copies of its screenshots.
        backend::redaction::sweep(&state.pool, &state.files_dir).await?;
        backend::activity::record(
            &state.pool,
            id,
            &user,
            "engagement.deleted",
            format!(
                "Deleted the engagement \"{name}\" with {findings} findings, {evidence} pieces of evidence, its checklists and operation log"
            ),
        )
        .await?;
        server_log::record(
            &state.pool,
            Actor::Person(&user),
            "engagement.deleted",
            format!(
                "Deleted the engagement \"{name}\" with {findings} findings and {evidence} pieces of evidence; API tokens limited to it that were revoked: {tokens}"
            ),
        )
        .await?;
        leptos_axum::redirect("/");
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
        auth::authorize(&state.pool, &user, id, Need::ManageEngagement).await?;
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
        backend::activity::record(
            &state.pool,
            id,
            &user,
            "member.added",
            format!(
                "Added {} as {}",
                backend::activity::user_name(&state.pool, target).await?,
                role.label()
            ),
        )
        .await?;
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
        auth::authorize(&state.pool, &user, id, Need::ManageEngagement).await?;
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
        backend::activity::record(
            &state.pool,
            id,
            &user,
            "member.role",
            format!(
                "Changed {}'s role to {}",
                backend::activity::user_name(&state.pool, user_id).await?,
                role.label()
            ),
        )
        .await?;
        Ok(())
    })
    .await
}

#[server]
pub async fn remove_member(id: i64, user_id: i64) -> Result<(), ServerFnError> {
    run(async move {
        let (state, user) = auth::require_user().await?;
        auth::authorize(&state.pool, &user, id, Need::ManageEngagement).await?;
        let mut tx = state.pool.begin().await?;
        ensure_another_pm(&mut tx, id, user_id).await?;
        sqlx::query("DELETE FROM members WHERE engagement_id = ? AND user_id = ?")
            .bind(id)
            .bind(user_id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        backend::activity::record(
            &state.pool,
            id,
            &user,
            "member.removed",
            format!(
                "Removed {} from the engagement",
                backend::activity::user_name(&state.pool, user_id).await?
            ),
        )
        .await?;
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
        auth::authorize(&state.pool, &user, id, Need::ManageEngagement).await?;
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
        backend::activity::record(
            &state.pool,
            id,
            &user,
            "member.group_added",
            format!(
                "Added group {} as {} ({} people added)",
                backend::activity::group_name(&state.pool, group_id).await?,
                role.label(),
                added
            ),
        )
        .await?;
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
        auth::authorize(&state.pool, &user, id, Need::ManageEngagement).await?;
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
            "SELECT f.id, f.title, f.severity, f.fix_status, f.target, f.checklist_ref,
                    (SELECT COUNT(*) FROM evidence_links l WHERE l.finding_id = f.id), f.updated_at, f.cvss_vector
             FROM findings f WHERE f.engagement_id = ?
             ORDER BY CASE f.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2
                      WHEN 'low' THEN 3 ELSE 4 END, f.updated_at DESC",
        )
        .bind(id)
        .fetch_all(&state.pool)
        .await?;
        rows.into_iter()
            .map(
                |(
                    id,
                    title,
                    severity,
                    fix_status,
                    target,
                    checklist_ref,
                    evidence_count,
                    updated_at,
                    cvss_vector,
                )| {
                    Ok(FindingSummary {
                        id,
                        title,
                        severity: parse("severity", &severity, Severity::from_key)?,
                        fix_status: parse("fix status", &fix_status, FixStatus::from_key)?,
                        target,
                        checklist_ref,
                        evidence_count,
                        updated_at,
                        cvss_vector,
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
        let (
            impact,
            remediation,
            refs,
            cvss_vector,
            fix_status,
            retest_note,
            retested_on,
        ): (
            String,
            String,
            String,
            String,
            String,
            String,
            Option<String>,
        ) = sqlx::query_as(
            "SELECT impact, remediation, refs, cvss_vector, fix_status, retest_note, retested_on
             FROM findings WHERE id = ?",
        )
        .bind(finding_id)
        .fetch_one(&state.pool)
        .await?;
        let rows: Vec<EvidenceRow> = sqlx::query_as(
            "SELECT v.id, v.kind, v.title, v.body, v.body2, v.original_name, v.sha256,
                        u.display_name, v.created_at
                 FROM evidence v JOIN users u ON u.id = v.created_by
                 JOIN evidence_links l ON l.evidence_id = v.id
                 WHERE l.finding_id = ? ORDER BY l.id",
        )
        .bind(finding_id)
        .fetch_all(&state.pool)
        .await?;
        let mut evidence = rows
            .into_iter()
            .map(evidence_from_row)
            .collect::<Result<Vec<_>, AppError>>()?;
        attach_links(&state.pool, &mut evidence).await?;
        backend::redaction::overlay(&state.pool, &mut evidence).await?;
        backend::redaction::note_old_copies(&state.pool, &state.files_dir, &mut evidence).await?;
        let handoff: Option<(String, String, bool)> = sqlx::query_as(
            "SELECT f.review_state, f.review_note, f.origin_instance IS NOT NULL
             FROM findings f JOIN engagements e ON e.id = f.engagement_id
             WHERE f.id = ? AND e.handoff_state IS NOT NULL",
        )
        .bind(finding_id)
        .fetch_optional(&state.pool)
        .await?;
        let handoff = match handoff {
            Some((state, review_note, foreign)) => Some(FindingHandoff {
                review: parse("review state", &state, ReviewState::from_key)?,
                review_note,
                foreign,
            }),
            None => None,
        };
        let revision = backend::findings::revision(&state.pool, finding_id).await?;
        Ok(Finding {
            revision,
            id: finding_id,
            title,
            severity: parse("severity", &severity, Severity::from_key)?,
            fix_status: parse("fix status", &fix_status, FixStatus::from_key)?,
            retest_note,
            retested_on,
            target,
            description,
            impact,
            remediation,
            refs,
            cvss_vector,
            checklist_ref,
            checklist_title,
            created_by,
            created_at,
            updated_at,
            evidence,
            handoff,
        })
    })
    .await
}

/// The PM's review of a finding on a handed-off engagement. Travels to the
/// field copy in the next issue package; a returned change resets it.
#[server]
pub async fn review_finding(
    id: i64,
    finding_id: i64,
    state: String,
    note: String,
) -> Result<(), ServerFnError> {
    run(async move {
        let (app, user) = auth::require_user().await?;
        auth::authorize(&app.pool, &user, id, Need::Manage).await?;
        let review = parse("review state", &state, ReviewState::from_key)?;
        let note = limit("Review note", note.trim(), 10_000)?;
        let done = sqlx::query(
            "UPDATE findings SET review_state = ?, review_note = ?
             WHERE id = ? AND engagement_id = ?
               AND (SELECT handoff_state FROM engagements WHERE id = ?) IS NOT NULL",
        )
        .bind(review.key())
        .bind(&note)
        .bind(finding_id)
        .bind(id)
        .bind(id)
        .execute(&app.pool)
        .await?;
        if done.rows_affected() == 0 {
            return Err(AppError::NotFound);
        }
        let title = backend::activity::finding_title(&app.pool, finding_id).await?;
        backend::activity::record(
            &app.pool,
            id,
            &user,
            "finding.reviewed",
            format!("Review of \"{title}\": {}", review.label()),
        )
        .await?;
        Ok(())
    })
    .await
}

/// Records whether the client's fix for a finding is still pending or verified
/// fixed during a retest.
#[server]
pub async fn set_fix_status(
    id: i64,
    finding_id: i64,
    status: String,
    note: String,
    retested_on: String,
) -> Result<(), ServerFnError> {
    run(async move {
        let (app, user) = auth::require_user().await?;
        auth::authorize(&app.pool, &user, id, Need::Contribute).await?;
        auth::ensure_local(&app.pool, auth::Owned::Finding, finding_id).await?;
        let fix_status = parse("fix status", &status, FixStatus::from_key)?;
        let note = limit("Retest note", note.trim(), 10_000)?;
        let retested_on = match retested_on.trim() {
            "" => None,
            d => Some(backend::date("Retest date", d)?),
        };
        let done = sqlx::query(
            "UPDATE findings SET fix_status = ?, retest_note = ?, retested_on = ?,
                    updated_at = strftime('%Y-%m-%d %H:%M', 'now')
             WHERE id = ? AND engagement_id = ?",
        )
        .bind(fix_status.key())
        .bind(&note)
        .bind(retested_on.as_deref())
        .bind(finding_id)
        .bind(id)
        .execute(&app.pool)
        .await?;
        if done.rows_affected() == 0 {
            return Err(AppError::NotFound);
        }
        let title = backend::activity::finding_title(&app.pool, finding_id).await?;
        let summary = match &retested_on {
            Some(date) => format!(
                "Fix status of \"{title}\": {} (retested {date})",
                fix_status.label()
            ),
            None => format!("Fix status of \"{title}\": {}", fix_status.label()),
        };
        backend::activity::record(&app.pool, id, &user, "finding.fix_status", summary).await?;
        Ok(())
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
    impact: String,
    remediation: String,
    refs: String,
    cvss_vector: String,
    checklist_ref: String,
    /// A checklist item whose evidence is linked to the new finding.
    #[server(default)]
    from_item: Option<i64>,
    /// CWE, ATT&CK and OWASP ids, separated by commas or spaces.
    #[server(default)]
    cwe: String,
    #[server(default)] attack: String,
    #[server(default)] owasp: String,
) -> Result<(), ServerFnError> {
    run(async move {
        let (state, user) = auth::require_user().await?;
        auth::authorize(&state.pool, &user, id, Need::Contribute).await?;
        let tags = backend::taxonomy::parse(&cwe, &attack, &owasp)?;
        if let Some(item) = from_item {
            ensure_item(&state.pool, id, item).await?;
        }
        let (finding_id,): (i64,) = sqlx::query_as(
            "INSERT INTO findings (engagement_id, title, severity, target, description, impact, remediation,
                                   refs, cvss_vector, checklist_ref, created_by)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) RETURNING id",
        )
        .bind(id)
        .bind(required("Title", &title, 300)?)
        .bind(parse("severity", &severity, Severity::from_key)?.key())
        .bind(limit("Target", target.trim(), 2_000)?)
        .bind(limit("Description", &description, 100_000)?)
        .bind(limit("Impact", &impact, 50_000)?)
        .bind(limit("Remediation", &remediation, 50_000)?)
        .bind(limit("References", refs.trim(), 10_000)?)
        .bind(cvss(&cvss_vector)?)
        .bind(self::checklist_ref(&state.pool, id, &checklist_ref).await?)
        .bind(user.id)
        .fetch_one(&state.pool)
        .await?;
        backend::activity::record(&state.pool, id, &user, "finding.created", format!("Created finding \"{}\"", title.trim())).await?;
        backend::taxonomy::set_finding(&state.pool, id, finding_id, &user, &tags).await?;
        if let Some(item) = from_item {
            let linked = sqlx::query(
                "INSERT OR IGNORE INTO evidence_links (evidence_id, finding_id, created_by)
                 SELECT evidence_id, ?, ? FROM evidence_links WHERE checklist_item_id = ?",
            )
            .bind(finding_id)
            .bind(user.id)
            .bind(item)
            .execute(&state.pool)
            .await?
            .rows_affected();
            if linked > 0 {
                let item = backend::activity::item_ref(&state.pool, item).await?;
                backend::activity::record(&state.pool, id, &user, "evidence.linked", format!("Linked {linked} evidence from {item} to finding \"{}\"", title.trim())).await?;
            }
        }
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
    impact: String,
    remediation: String,
    refs: String,
    cvss_vector: String,
    checklist_ref: String,
    revision: String,
    /// CWE, ATT&CK and OWASP ids, separated by commas or spaces.
    #[server(default)]
    cwe: String,
    #[server(default)] attack: String,
    #[server(default)] owasp: String,
    /// `1` when the form had loaded the finding's ids; without it they are
    /// left as they are, so a form that could not load them never clears them.
    #[server(default)]
    taxonomy_loaded: String,
) -> Result<(), ServerFnError> {
    run(async move {
        let (state, user) = auth::require_user().await?;
        auth::authorize(&state.pool, &user, id, Need::Contribute).await?;
        auth::ensure_local(&state.pool, auth::Owned::Finding, finding_id).await?;
        let tags = backend::taxonomy::parse(&cwe, &attack, &owasp)?;
        let checklist_ref = self::checklist_ref(&state.pool, id, &checklist_ref).await?;
        // IMMEDIATE: nobody can save between the comparison and the update.
        let mut tx = state.pool.begin_with("BEGIN IMMEDIATE").await?;
        let found: Option<(i64,)> =
            sqlx::query_as("SELECT id FROM findings WHERE id = ? AND engagement_id = ?")
                .bind(finding_id)
                .bind(id)
                .fetch_optional(&mut *tx)
                .await?;
        found.ok_or(AppError::NotFound)?;
        if backend::findings::revision(&mut *tx, finding_id).await? != revision {
            return Err(AppError::invalid(
                "Someone else changed this finding while you were editing. Copy your text, then close and reopen the form to see their version.",
            ));
        }
        let done = sqlx::query(
            "UPDATE findings SET title = ?, severity = ?, target = ?, description = ?, impact = ?,
                    remediation = ?, refs = ?, cvss_vector = ?, checklist_ref = ?,
                    updated_at = strftime('%Y-%m-%d %H:%M', 'now')
             WHERE id = ? AND engagement_id = ?",
        )
        .bind(required("Title", &title, 300)?)
        .bind(parse("severity", &severity, Severity::from_key)?.key())
        .bind(limit("Target", target.trim(), 2_000)?)
        .bind(limit("Description", &description, 100_000)?)
        .bind(limit("Impact", &impact, 50_000)?)
        .bind(limit("Remediation", &remediation, 50_000)?)
        .bind(limit("References", refs.trim(), 10_000)?)
        .bind(cvss(&cvss_vector)?)
        .bind(checklist_ref)
        .bind(finding_id)
        .bind(id)
        .execute(&mut *tx)
        .await?;
        if done.rows_affected() == 0 {
            return Err(AppError::NotFound);
        }
        tx.commit().await?;
        backend::activity::record(
            &state.pool,
            id,
            &user,
            "finding.updated",
            format!("Updated finding \"{}\"", title.trim()),
        )
        .await?;
        if taxonomy_loaded == "1" {
            backend::taxonomy::set_finding(&state.pool, id, finding_id, &user, &tags).await?;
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
        auth::ensure_local(&state.pool, auth::Owned::Finding, finding_id).await?;
        let label = backend::activity::finding_title(&state.pool, finding_id).await?;
        let mut tx = state.pool.begin().await?;
        let linked =
            backend::evidence::linked_to(&mut *tx, EvidenceOwner::Finding(finding_id)).await?;
        let done = sqlx::query("DELETE FROM findings WHERE id = ? AND engagement_id = ?")
            .bind(finding_id)
            .bind(id)
            .execute(&mut *tx)
            .await?;
        if done.rows_affected() == 0 {
            return Err(AppError::NotFound);
        }
        // Evidence also linked elsewhere stays; the rest goes with the finding.
        let files = backend::evidence::prune(&mut *tx, id, &linked).await?;
        tx.commit().await?;
        backend::trash::remove_unkept(&state.pool, &state.files_dir, files).await?;
        leptos_axum::redirect(&format!("/engagements/{id}/findings"));
        backend::activity::record(
            &state.pool,
            id,
            &user,
            "finding.deleted",
            format!("Deleted finding {label} and the evidence linked only to it"),
        )
        .await?;
        Ok(())
    })
    .await
}

// Evidence -------------------------------------------------------------------

/// The finding or checklist item named in a form, checked to be on engagement `id`.
#[cfg(feature = "ssr")]
async fn evidence_owner(
    pool: &sqlx::SqlitePool,
    id: i64,
    finding_id: Option<i64>,
    checklist_item_id: Option<i64>,
) -> Result<EvidenceOwner, AppError> {
    let owner = match (finding_id, checklist_item_id) {
        (Some(f), None) => EvidenceOwner::Finding(f),
        (None, Some(i)) => EvidenceOwner::ChecklistItem(i),
        _ => return Err(AppError::invalid("Choose a finding or a checklist item.")),
    };
    if backend::files::owner_engagement(pool, owner).await? != id {
        return Err(AppError::NotFound);
    }
    Ok(owner)
}

/// Text evidence: an HTTP request/response pair, or tool output. Content
/// already on the engagement is linked here instead of stored twice.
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
        let owner = evidence_owner(&state.pool, id, finding_id, checklist_item_id).await?;
        let kind = parse("evidence kind", &kind, EvidenceKind::from_key)?;
        if kind.has_file() {
            return Err(AppError::invalid(
                "Upload screenshots and files with the upload form.",
            ));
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
        let title = required("Title", &title, 300)?;
        let saved = backend::evidence::add_text(
            &state.pool,
            id,
            owner,
            kind,
            &title,
            &body,
            &body2,
            user.id,
        )
        .await?;
        let owner_label = backend::activity::owner_label(&state.pool, owner).await?;
        let summary =
            backend::activity::describe_evidence(kind.key(), &title, &owner_label, &saved.sha256);
        let (action, verb) = if saved.reused {
            ("evidence.linked", "Linked existing")
        } else {
            ("evidence.added", "Added")
        };
        backend::activity::record(&state.pool, id, &user, action, format!("{verb} {summary}"))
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
        let label = backend::activity::evidence_label(&state.pool, evidence_id).await?;
        let file = backend::evidence::delete(&state.pool, id, evidence_id).await?;
        backend::trash::remove_unkept(&state.pool, &state.files_dir, file).await?;
        backend::activity::record(
            &state.pool,
            id,
            &user,
            "evidence.deleted",
            format!("Deleted {label}"),
        )
        .await?;
        Ok(())
    })
    .await
}

/// Links evidence already on the engagement to a finding or checklist item.
#[server]
pub async fn link_evidence(
    id: i64,
    evidence_id: i64,
    #[server(default)] finding_id: Option<i64>,
    #[server(default)] checklist_item_id: Option<i64>,
) -> Result<(), ServerFnError> {
    run(async move {
        let (state, user) = auth::require_user().await?;
        auth::authorize(&state.pool, &user, id, Need::Contribute).await?;
        let owner = evidence_owner(&state.pool, id, finding_id, checklist_item_id).await?;
        if backend::evidence::engagement_of(&state.pool, evidence_id).await? != id {
            return Err(AppError::NotFound);
        }
        if backend::evidence::link(&state.pool, evidence_id, owner, user.id).await? {
            let label = backend::activity::evidence_label(&state.pool, evidence_id).await?;
            let to = backend::activity::owner_label(&state.pool, owner).await?;
            backend::activity::record(
                &state.pool,
                id,
                &user,
                "evidence.linked",
                format!("Linked to {to}: {label}"),
            )
            .await?;
        }
        Ok(())
    })
    .await
}

/// Removes evidence from one finding or checklist item. It stays wherever
/// else it is linked; evidence linked only here can only be deleted (PMs).
#[server]
pub async fn unlink_evidence(
    id: i64,
    evidence_id: i64,
    #[server(default)] finding_id: Option<i64>,
    #[server(default)] checklist_item_id: Option<i64>,
) -> Result<(), ServerFnError> {
    run(async move {
        let (state, user) = auth::require_user().await?;
        auth::authorize(&state.pool, &user, id, Need::Contribute).await?;
        let owner = evidence_owner(&state.pool, id, finding_id, checklist_item_id).await?;
        if backend::evidence::engagement_of(&state.pool, evidence_id).await? != id {
            return Err(AppError::NotFound);
        }
        let from = backend::activity::owner_label(&state.pool, owner).await?;
        if !backend::evidence::unlink(&state.pool, evidence_id, owner).await? {
            return Err(AppError::invalid(
                "This is the only place the evidence is linked. Delete it instead.",
            ));
        }
        let label = backend::activity::evidence_label(&state.pool, evidence_id).await?;
        backend::activity::record(
            &state.pool,
            id,
            &user,
            "evidence.unlinked",
            format!("Unlinked from {from}: {label}"),
        )
        .await?;
        Ok(())
    })
    .await
}

/// All evidence on the engagement, newest first, for linking it elsewhere.
#[server]
pub async fn list_engagement_evidence(id: i64) -> Result<Vec<Evidence>, ServerFnError> {
    run(async move {
        let (state, user) = auth::require_user().await?;
        auth::authorize(&state.pool, &user, id, Need::Read).await?;
        let rows: Vec<EvidenceRow> = sqlx::query_as(
            "SELECT v.id, v.kind, v.title, v.body, v.body2, v.original_name, v.sha256,
                    u.display_name, v.created_at
             FROM evidence v JOIN users u ON u.id = v.created_by
             WHERE v.engagement_id = ? ORDER BY v.id DESC",
        )
        .bind(id)
        .fetch_all(&state.pool)
        .await?;
        let mut evidence = rows
            .into_iter()
            .map(evidence_from_row)
            .collect::<Result<Vec<_>, AppError>>()?;
        attach_links(&state.pool, &mut evidence).await?;
        backend::redaction::overlay(&state.pool, &mut evidence).await?;
        backend::redaction::note_old_copies(&state.pool, &state.files_dir, &mut evidence).await?;
        Ok(evidence)
    })
    .await
}

/// Turns an operation log entry (command and output, with when, where and as
/// whom) into tool-output evidence on a finding or checklist item.
#[server]
pub async fn evidence_from_oplog(
    id: i64,
    entry_id: i64,
    #[server(default)] finding_id: Option<i64>,
    #[server(default)] checklist_item_id: Option<i64>,
) -> Result<(), ServerFnError> {
    run(async move {
        let (state, user) = auth::require_user().await?;
        auth::authorize(&state.pool, &user, id, Need::Contribute).await?;
        let owner = evidence_owner(&state.pool, id, finding_id, checklist_item_id).await?;
        let entry = backend::oplog::list(&state.pool, id)
            .await?
            .into_iter()
            .find(|e| e.id == entry_id)
            .ok_or(AppError::NotFound)?;
        let title = backend::evidence::oplog_title(&entry);
        let body = backend::evidence::oplog_body(&entry);
        let saved = backend::evidence::add_text(
            &state.pool,
            id,
            owner,
            EvidenceKind::Output,
            &title,
            &body,
            "",
            user.id,
        )
        .await?;
        let to = backend::activity::owner_label(&state.pool, owner).await?;
        let summary = backend::activity::describe_evidence("output", &title, &to, &saved.sha256);
        let (action, verb) = if saved.reused {
            ("evidence.linked", "Linked existing")
        } else {
            ("evidence.added", "Added from the operation log:")
        };
        backend::activity::record(&state.pool, id, &user, action, format!("{verb} {summary}"))
            .await?;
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
        backend::activity::record(
            &state.pool,
            id,
            &user,
            "checklist.status",
            format!(
                "Set {} to {}",
                backend::activity::item_ref(&state.pool, item_id).await?,
                status.label()
            ),
        )
        .await?;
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
        backend::activity::record(
            &state.pool,
            id,
            &user,
            "checklist.note",
            format!(
                "Updated the testing note on {}",
                backend::activity::item_ref(&state.pool, item_id).await?
            ),
        )
        .await?;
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
        backend::activity::record(
            &state.pool,
            id,
            &user,
            "checklist.comment",
            format!(
                "Commented on {}",
                backend::activity::item_ref(&state.pool, item_id).await?
            ),
        )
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
        let item: Option<(String,)> = sqlx::query_as(
            "SELECT i.ref FROM checklist_comments c JOIN checklist_items i ON i.id = c.item_id WHERE c.id = ?",
        )
        .bind(comment_id)
        .fetch_optional(&state.pool)
        .await?;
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
        auth::ensure_local(&state.pool, auth::Owned::Comment, comment_id).await?;
        sqlx::query("DELETE FROM checklist_comments WHERE id = ?")
            .bind(comment_id)
            .execute(&state.pool)
            .await?;
        backend::activity::record(&state.pool, id, &user, "checklist.comment_deleted", format!("Deleted a comment on {}", item.map(|(r,)| r).unwrap_or_default())).await?;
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
                    u.display_name, v.created_at,
                    CASE WHEN direct.id IS NULL THEN f.id END,
                    CASE WHEN direct.id IS NULL THEN f.title END
             FROM checklist_items i
             JOIN evidence v ON v.engagement_id = i.engagement_id
             JOIN users u ON u.id = v.created_by
             LEFT JOIN evidence_links direct
                    ON direct.evidence_id = v.id AND direct.checklist_item_id = i.id
             LEFT JOIN findings f ON f.id = (
                    SELECT l.finding_id FROM evidence_links l JOIN findings lf ON lf.id = l.finding_id
                    WHERE l.evidence_id = v.id AND lf.checklist_ref = i.ref
                    ORDER BY l.id LIMIT 1)
             WHERE i.id = ?1 AND (direct.id IS NOT NULL OR f.id IS NOT NULL)
             ORDER BY direct.id IS NULL, COALESCE(direct.id, v.id)",
        )
        .bind(item_id)
        .fetch_all(&state.pool)
        .await?;
        let mut list: Vec<ItemEvidence> = rows
            .into_iter()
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
            .collect::<Result<_, AppError>>()?;
        let ids: Vec<i64> = list.iter().map(|e| e.evidence.id).collect();
        let mut links = backend::evidence::links_of(&state.pool, &ids).await?;
        for e in &mut list {
            e.evidence.links = links.remove(&e.evidence.id).unwrap_or_default();
        }
        backend::redaction::overlay(&state.pool, list.iter_mut().map(|e| &mut e.evidence)).await?;
        backend::redaction::note_old_copies(
            &state.pool,
            &state.files_dir,
            list.iter_mut().map(|e| &mut e.evidence),
        )
        .await?;
        Ok(list)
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
        backend::activity::record(
            &state.pool,
            id,
            &user,
            "checklist.added",
            format!(
                "Added the checklist {} ({added} items)",
                backend::activity::template_name(&state.pool, template_id).await?
            ),
        )
        .await?;
        Ok(added)
    })
    .await
}

/// Removes one checklist (all items copied from `source`) from the engagement,
/// with their notes, comments and evidence. Findings linked to those items stay
/// but are unlinked. PMs only. Returns how many items were removed.
#[server]
pub async fn remove_checklist_from_engagement(
    id: i64,
    source: String,
) -> Result<i64, ServerFnError> {
    run(async move {
        let (state, user) = auth::require_user().await?;
        auth::authorize(&state.pool, &user, id, Need::Manage).await?;
        let mut tx = state.pool.begin().await?;
        sqlx::query(
            "UPDATE findings SET checklist_ref = NULL
             WHERE engagement_id = ?1 AND checklist_ref IN
               (SELECT ref FROM checklist_items WHERE engagement_id = ?1 AND source = ?2)",
        )
        .bind(id)
        .bind(&source)
        .execute(&mut *tx)
        .await?;
        let linked = backend::evidence::linked_to_checklist(&mut *tx, id, &source).await?;
        // Comments and evidence links go with the items (ON DELETE CASCADE).
        let removed =
            sqlx::query("DELETE FROM checklist_items WHERE engagement_id = ? AND source = ?")
                .bind(id)
                .bind(&source)
                .execute(&mut *tx)
                .await?
                .rows_affected();
        if removed == 0 {
            return Err(AppError::NotFound);
        }
        // Evidence also linked to a finding stays; the rest goes with the items.
        let files = backend::evidence::prune(&mut *tx, id, &linked).await?;
        tx.commit().await?;
        backend::trash::remove_unkept(&state.pool, &state.files_dir, files).await?;
        backend::activity::record(&state.pool, id, &user, "checklist.removed", format!("Removed the checklist {source} ({removed} items, with their notes, comments and the evidence linked only to them)")).await?;
        Ok(removed as i64)
    })
    .await
}

// Operation log ---------------------------------------------------------------

#[server]
pub async fn list_oplog(id: i64) -> Result<Vec<OplogEntry>, ServerFnError> {
    run(async move {
        let (state, user) = auth::require_user().await?;
        auth::authorize(&state.pool, &user, id, Need::Read).await?;
        backend::oplog::list(&state.pool, id).await
    })
    .await
}

/// Logs one action. `at` is UTC (blank = now); `finding_id` is empty or a
/// finding on this engagement.
#[server]
pub async fn add_oplog_entry(
    id: i64,
    at: String,
    source: String,
    destination: String,
    user_context: String,
    tool: String,
    command: String,
    output: String,
    note: String,
    finding_id: String,
    /// ATT&CK technique ids, separated by commas or spaces.
    #[server(default)]
    attack: String,
) -> Result<(), ServerFnError> {
    run(async move {
        let (state, user) = auth::require_user().await?;
        auth::authorize(&state.pool, &user, id, Need::Contribute).await?;
        let tags = backend::taxonomy::parse("", &attack, "")?;
        let at = backend::oplog::utc_time(&at)?;
        let finding = match finding_id.trim() {
            "" => None,
            v => {
                let fid: i64 = v.parse().map_err(|_| AppError::invalid("Unknown finding."))?;
                let found: Option<(i64,)> =
                    sqlx::query_as("SELECT id FROM findings WHERE id = ? AND engagement_id = ?")
                        .bind(fid)
                        .bind(id)
                        .fetch_optional(&state.pool)
                        .await?;
                Some(found.ok_or_else(|| AppError::invalid("That finding is not on this engagement."))?.0)
            }
        };
        let destination = limit("Destination", destination.trim(), 500)?;
        let (entry_id,): (i64,) = sqlx::query_as(
            "INSERT INTO oplog_entries (engagement_id, at, operator_id, operator, source, destination,
                                        user_context, tool, command, output, note, finding_id)
             VALUES (?, COALESCE(?, strftime('%Y-%m-%dT%H:%M:%SZ', 'now')), ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
             RETURNING id",
        )
        .bind(id)
        .bind(at)
        .bind(user.id)
        .bind(&user.display_name)
        .bind(limit("Source", source.trim(), 500)?)
        .bind(&destination)
        .bind(limit("User context", user_context.trim(), 200)?)
        .bind(limit("Tool", tool.trim(), 100)?)
        .bind(required("Command", &command, 20_000)?)
        .bind(limit("Output", &output, 500_000)?)
        .bind(limit("Note", note.trim(), 5_000)?)
        .bind(finding)
        .fetch_one(&state.pool)
        .await?;
        let target = if destination.is_empty() { String::new() } else { format!(" against {destination}") };
        backend::activity::record(&state.pool, id, &user, "oplog.added", format!("Logged an action{target}")).await?;
        backend::taxonomy::set_oplog(&state.pool, id, entry_id, &user, &tags).await?;
        Ok(())
    })
    .await
}

/// The operator who logged an entry, or a PM, may delete it. The whole entry is
/// kept in the activity log.
#[server]
pub async fn delete_oplog_entry(id: i64, entry_id: i64) -> Result<(), ServerFnError> {
    run(async move {
        let (state, user) = auth::require_user().await?;
        let role = auth::authorize(&state.pool, &user, id, Need::Contribute).await?;
        let (operator_id,): (Option<i64>,) = sqlx::query_as(
            "SELECT operator_id FROM oplog_entries WHERE id = ? AND engagement_id = ?",
        )
        .bind(entry_id)
        .bind(id)
        .fetch_one(&state.pool)
        .await?;
        if operator_id != Some(user.id) && !role.can_manage() {
            return Err(AppError::Forbidden);
        }
        auth::ensure_local(&state.pool, auth::Owned::Oplog, entry_id).await?;
        backend::oplog::remove(&state.pool, id, entry_id, &user).await
    })
    .await
}

// Finding library ------------------------------------------------------------

/// Library entries, for starting a finding; any signed-in user may list them.
#[server]
pub async fn list_finding_templates() -> Result<Vec<FindingTemplate>, ServerFnError> {
    run(async {
        let (state, _) = auth::require_user().await?;
        let rows: Vec<TemplateRow> = sqlx::query_as(
            "SELECT id, title, severity, cvss_vector, description, impact, remediation, refs
             FROM finding_templates ORDER BY title",
        )
        .fetch_all(&state.pool)
        .await?;
        rows.into_iter()
            .map(
                |(id, title, severity, cvss_vector, description, impact, remediation, refs)| {
                    Ok(FindingTemplate {
                        id,
                        title,
                        severity: parse("severity", &severity, Severity::from_key)?,
                        cvss_vector,
                        description,
                        impact,
                        remediation,
                        refs,
                    })
                },
            )
            .collect()
    })
    .await
}

/// Creates a library entry, or replaces one when `template_id` is given. Admins only.
#[server]
pub async fn save_finding_template(
    template_id: Option<i64>,
    title: String,
    severity: String,
    cvss_vector: String,
    description: String,
    impact: String,
    remediation: String,
    refs: String,
) -> Result<(), ServerFnError> {
    run(async move {
        let (state, _) = auth::require_admin().await?;
        let title = required("Title", &title, 300)?;
        let severity = parse("severity", &severity, Severity::from_key)?;
        let vector = cvss(&cvss_vector)?;
        let (description, impact, remediation, refs) = (
            limit("Description", &description, 100_000)?,
            limit("Impact", &impact, 50_000)?,
            limit("Remediation", &remediation, 50_000)?,
            limit("References", refs.trim(), 10_000)?,
        );
        let result = match template_id {
            Some(tid) => sqlx::query(
                "UPDATE finding_templates SET title = ?, severity = ?, cvss_vector = ?, description = ?,
                        impact = ?, remediation = ?, refs = ?, updated_at = strftime('%Y-%m-%d %H:%M', 'now')
                 WHERE id = ?",
            )
            .bind(&title)
            .bind(severity.key())
            .bind(&vector)
            .bind(&description)
            .bind(&impact)
            .bind(&remediation)
            .bind(&refs)
            .bind(tid)
            .execute(&state.pool)
            .await
            .map(|d| d.rows_affected()),
            None => sqlx::query(
                "INSERT INTO finding_templates (title, severity, cvss_vector, description, impact, remediation, refs)
                 VALUES (?, ?, ?, ?, ?, ?, ?)",
            )
            .bind(&title)
            .bind(severity.key())
            .bind(&vector)
            .bind(&description)
            .bind(&impact)
            .bind(&remediation)
            .bind(&refs)
            .execute(&state.pool)
            .await
            .map(|d| d.rows_affected()),
        };
        match result {
            Ok(0) => Err(AppError::NotFound),
            Ok(_) => Ok(()),
            Err(e) if backend::is_unique_violation(&e) => {
                Err(AppError::invalid("The library already has an entry with that title."))
            }
            Err(e) => Err(e.into()),
        }
    })
    .await
}

#[server]
pub async fn delete_finding_template(template_id: i64) -> Result<(), ServerFnError> {
    run(async move {
        let (state, _) = auth::require_admin().await?;
        let done = sqlx::query("DELETE FROM finding_templates WHERE id = ?")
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

/// Copies a finding's write-up (not its evidence or target) into the library.
/// Admins only, and only for engagements they can read.
#[server]
pub async fn add_finding_to_library(id: i64, finding_id: i64) -> Result<(), ServerFnError> {
    run(async move {
        let (state, user) = auth::require_admin().await?;
        auth::authorize(&state.pool, &user, id, Need::Read).await?;
        let inserted = sqlx::query(
            "INSERT INTO finding_templates (title, severity, cvss_vector, description, impact, remediation, refs)
             SELECT title, severity, cvss_vector, description, impact, remediation, refs
             FROM findings WHERE id = ? AND engagement_id = ?",
        )
        .bind(finding_id)
        .bind(id)
        .execute(&state.pool)
        .await;
        match inserted {
            Ok(d) if d.rows_affected() == 0 => Err(AppError::NotFound),
            Ok(_) => Ok(()),
            Err(e) if backend::is_unique_violation(&e) => {
                Err(AppError::invalid("The library already has an entry with that title."))
            }
            Err(e) => Err(e.into()),
        }
    })
    .await
}

// Activity ------------------------------------------------------------------

/// The engagement's activity log, newest first; `before` pages to older entries.
#[server]
pub async fn list_activity(
    id: i64,
    before: Option<i64>,
) -> Result<Vec<ActivityEntry>, ServerFnError> {
    run(async move {
        let (state, user) = auth::require_user().await?;
        auth::authorize(&state.pool, &user, id, Need::Read).await?;
        backend::activity::list(&state.pool, id, before, 100).await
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

// API tokens (administrators) ------------------------------------------------

#[server]
pub async fn list_api_tokens() -> Result<Vec<ApiTokenSummary>, ServerFnError> {
    run(async {
        let (state, _) = auth::require_admin().await?;
        backend::tokens::list(&state.pool).await
    })
    .await
}

#[server]
pub async fn list_engagement_options() -> Result<Vec<EngagementOption>, ServerFnError> {
    run(async {
        let (state, _) = auth::require_admin().await?;
        let rows: Vec<(i64, String, String)> = sqlx::query_as(
            "SELECT id, name, client FROM engagements WHERE deleted_at IS NULL ORDER BY id DESC",
        )
        .fetch_all(&state.pool)
        .await?;
        Ok(rows
            .into_iter()
            .map(|(id, name, client)| EngagementOption { id, name, client })
            .collect())
    })
    .await
}

#[server]
pub async fn create_api_token(
    name: String,
    scope: String,
    engagement_id: String,
    expires_in_days: String,
    // A checkbox: sent only when it is ticked.
    #[server(default)] read_secrets: Option<String>,
) -> Result<CreatedApiToken, ServerFnError> {
    run(async move {
        let (state, admin) = auth::require_admin().await?;
        let scope = parse("scope", &scope, TokenScope::from_key)?;
        let engagement_id = match engagement_id.trim() {
            "" => None,
            v => Some(
                v.parse::<i64>()
                    .map_err(|_| AppError::invalid("Unknown engagement."))?,
            ),
        };
        let expires_in_days = match expires_in_days.trim() {
            "" | "0" => None,
            v => Some(
                v.parse::<i64>()
                    .map_err(|_| AppError::invalid("Invalid expiration period."))?,
            ),
        };
        let created = backend::tokens::create_with(
            &state.pool,
            admin.id,
            &name,
            scope,
            engagement_id,
            expires_in_days,
            read_secrets.is_some(),
        )
        .await?;
        // The name, what it may do and until when. Never the token itself.
        server_log::record(
            &state.pool,
            Actor::Person(&admin),
            "token.created",
            format!(
                "Created the API token \"{}\": scope {}, {}, {}{}",
                created.name,
                created.scope.key(),
                match &created.engagement_name {
                    Some(name) => format!("limited to the engagement \"{name}\""),
                    None => "not limited to one engagement".to_owned(),
                },
                match &created.expires_at {
                    Some(at) => format!("expires {at}"),
                    None => "never expires".to_owned(),
                },
                // Worth its own words: such a token reads stored credentials.
                if read_secrets.is_some() {
                    ", may read stored secrets"
                } else {
                    ""
                },
            ),
        )
        .await?;
        Ok(created)
    })
    .await
}

#[server]
pub async fn revoke_api_token(token_id: i64) -> Result<(), ServerFnError> {
    run(async move {
        let (state, admin) = auth::require_admin().await?;
        let name = api_token_name(&state.pool, token_id).await?;
        backend::tokens::revoke(&state.pool, token_id).await?;
        server_log::record(
            &state.pool,
            Actor::Person(&admin),
            "token.revoked",
            format!("Revoked the API token \"{name}\""),
        )
        .await
    })
    .await
}

#[server]
pub async fn delete_api_token(token_id: i64) -> Result<(), ServerFnError> {
    run(async move {
        let (state, admin) = auth::require_admin().await?;
        let name = api_token_name(&state.pool, token_id).await?;
        backend::tokens::delete(&state.pool, token_id).await?;
        server_log::record(
            &state.pool,
            Actor::Person(&admin),
            "token.deleted",
            format!("Deleted the API token \"{name}\" from the list; it no longer works"),
        )
        .await
    })
    .await
}

/// The name an API token was given, for the server log.
#[cfg(feature = "ssr")]
async fn api_token_name(pool: &sqlx::SqlitePool, token_id: i64) -> Result<String, AppError> {
    let (name,): (String,) = sqlx::query_as("SELECT name FROM api_tokens WHERE id = ?")
        .bind(token_id)
        .fetch_optional(pool)
        .await?
        .ok_or(AppError::NotFound)?;
    Ok(name)
}

// ---------------------------------------------------------------------------
// Workspace customization: Company CI (logo + name) & custom engagement fields
// ---------------------------------------------------------------------------

/// Public branding configuration shown in the sidebar wordmark and sign-in hero.
#[server]
pub async fn get_brand_config() -> Result<BrandConfig, ServerFnError> {
    run(async move {
        let state = expect_context::<backend::AppState>();
        let row: Option<(String, Option<String>, String)> = sqlx::query_as(
            "SELECT company_name, logo_file_name, logo_updated_at FROM workspace_settings WHERE id = 1",
        )
        .fetch_optional(&state.pool)
        .await?;
        Ok(match row {
            Some((company_name, logo_file_name, logo_version)) => BrandConfig {
                company_name,
                has_logo: logo_file_name.is_some(),
                logo_version,
            },
            None => BrandConfig::default(),
        })
    })
    .await
}

#[server]
pub async fn update_brand_name(company_name: String) -> Result<(), ServerFnError> {
    run(async move {
        let (state, _) = auth::require_admin().await?;
        let clean = limit("Company name", company_name.trim(), 100)?;
        sqlx::query("UPDATE workspace_settings SET company_name = ? WHERE id = 1")
            .bind(clean)
            .execute(&state.pool)
            .await?;
        Ok(())
    })
    .await
}

#[server]
pub async fn remove_brand_logo() -> Result<(), ServerFnError> {
    run(async move {
        let (state, _) = auth::require_admin().await?;
        backend::files::remove_brand_logo(&state.pool, &state.files_dir).await
    })
    .await
}

#[server]
pub async fn list_engagement_field_defs() -> Result<Vec<EngagementFieldDef>, ServerFnError> {
    run(async move {
        type FieldDefRow = (i64, String, String, String, i64, String, String, i64);
        let (state, _) = auth::require_user().await?;
        let rows: Vec<FieldDefRow> = sqlx::query_as(
            "SELECT id, key, label, field_type, required, placeholder, help_text, sort_order
             FROM engagement_field_defs
             ORDER BY sort_order ASC, id ASC",
        )
        .fetch_all(&state.pool)
        .await?;
        rows.into_iter()
            .map(
                |(id, key, label, field_type, req, placeholder, help_text, sort_order)| {
                    Ok(EngagementFieldDef {
                        id,
                        key,
                        label,
                        field_type: parse(
                            "field_type",
                            &field_type,
                            EngagementFieldType::from_key,
                        )?,
                        required: req != 0,
                        placeholder,
                        help_text,
                        sort_order,
                    })
                },
            )
            .collect()
    })
    .await
}

#[cfg(feature = "ssr")]
fn slugify_field_key(label: &str) -> String {
    let mut out = String::new();
    let mut prev_sep = false;
    for ch in label.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_sep = false;
        } else if !prev_sep && !out.is_empty() {
            out.push('_');
            prev_sep = true;
        }
    }
    let trimmed = out.trim_matches('_').to_owned();
    if trimmed.is_empty() {
        "custom_field".to_owned()
    } else {
        trimmed
    }
}

#[server]
pub async fn create_engagement_field_def(
    label: String,
    field_type: String,
    #[server(default)] required_field: bool,
    placeholder: String,
    help_text: String,
) -> Result<(), ServerFnError> {
    run(async move {
        let (state, _) = auth::require_admin().await?;
        let label = required("Field label", &label, 80)?;
        let kind = parse("field_type", &field_type, EngagementFieldType::from_key)?;
        let placeholder = limit("Placeholder", placeholder.trim(), 120)?;
        let help_text = limit("Help text", help_text.trim(), 200)?;

        let base_key = slugify_field_key(&label);
        const STANDARD_KEYS: &[&str] = &[
            "name",
            "client",
            "kind",
            "status",
            "starts_on",
            "ends_on",
            "scope",
        ];
        let mut candidate = if STANDARD_KEYS.contains(&base_key.as_str()) {
            format!("custom_{base_key}")
        } else {
            base_key.clone()
        };
        let mut suffix = 2usize;
        loop {
            let exists: Option<(i64,)> =
                sqlx::query_as("SELECT id FROM engagement_field_defs WHERE key = ?")
                    .bind(&candidate)
                    .fetch_optional(&state.pool)
                    .await?;
            if exists.is_none() {
                break;
            }
            candidate = format!("{base_key}_{suffix}");
            suffix += 1;
        }

        let (next_order,): (i64,) =
            sqlx::query_as("SELECT COALESCE(MAX(sort_order), 0) + 1 FROM engagement_field_defs")
                .fetch_one(&state.pool)
                .await?;

        sqlx::query(
            "INSERT INTO engagement_field_defs (key, label, field_type, required, placeholder, help_text, sort_order)
             VALUES (?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(candidate)
        .bind(label)
        .bind(kind.key())
        .bind(if required_field { 1 } else { 0 })
        .bind(placeholder)
        .bind(help_text)
        .bind(next_order)
        .execute(&state.pool)
        .await?;
        Ok(())
    })
    .await
}

#[server]
pub async fn delete_engagement_field_def(field_id: i64) -> Result<(), ServerFnError> {
    run(async move {
        let (state, _) = auth::require_admin().await?;
        sqlx::query("DELETE FROM engagement_field_defs WHERE id = ?")
            .bind(field_id)
            .execute(&state.pool)
            .await?;
        Ok(())
    })
    .await
}

// Deleted items ---------------------------------------------------------------

/// What a PM can restore; empty for everyone else.
#[server]
pub async fn list_deleted(id: i64) -> Result<Vec<DeletedItem>, ServerFnError> {
    run(async move {
        let (state, user) = auth::require_user().await?;
        let role = auth::authorize(&state.pool, &user, id, Need::Read).await?;
        if !role.can_manage() {
            return Ok(Vec::new());
        }
        backend::trash::list(&state.pool, id).await
    })
    .await
}

#[server]
pub async fn restore_deleted(id: i64, item_id: i64) -> Result<(), ServerFnError> {
    run(async move {
        let (state, user) = auth::require_user().await?;
        auth::authorize(&state.pool, &user, id, Need::Manage).await?;
        let (kind, title) = backend::trash::restore(&state.pool, id, item_id).await?;
        backend::activity::record(
            &state.pool,
            id,
            &user,
            &format!("{kind}.restored"),
            format!("Restored the deleted {kind} \"{title}\""),
        )
        .await?;
        Ok(())
    })
    .await
}

#[server]
pub async fn purge_deleted(id: i64, item_id: i64) -> Result<(), ServerFnError> {
    run(async move {
        let (state, user) = auth::require_user().await?;
        auth::authorize(&state.pool, &user, id, Need::Manage).await?;
        let (kind, title) =
            backend::trash::purge(&state.pool, &state.files_dir, id, item_id).await?;
        backend::activity::record(
            &state.pool,
            id,
            &user,
            &format!("{kind}.purged"),
            format!("Permanently removed the deleted {kind} \"{title}\""),
        )
        .await?;
        Ok(())
    })
    .await
}

// Cleanup list ----------------------------------------------------------------

#[server]
pub async fn list_cleanup(id: i64) -> Result<Vec<CleanupItem>, ServerFnError> {
    run(async move {
        let (state, user) = auth::require_user().await?;
        auth::authorize(&state.pool, &user, id, Need::Read).await?;
        backend::cleanup::list(&state.pool, id).await
    })
    .await
}

#[server]
pub async fn add_cleanup_item(
    id: i64,
    kind: String,
    location: String,
    detail: String,
    note: String,
) -> Result<(), ServerFnError> {
    run(async move {
        let (state, user) = auth::require_user().await?;
        auth::authorize(&state.pool, &user, id, Need::Contribute).await?;
        backend::cleanup::add(&state.pool, id, &user, &kind, &location, &detail, &note).await?;
        Ok(())
    })
    .await
}

#[server]
pub async fn set_cleanup_status(
    id: i64,
    item_id: i64,
    status: String,
    note: String,
) -> Result<(), ServerFnError> {
    run(async move {
        let (state, user) = auth::require_user().await?;
        auth::authorize(&state.pool, &user, id, Need::Contribute).await?;
        backend::cleanup::set_status(&state.pool, id, &user, item_id, &status, &note).await
    })
    .await
}

#[server]
pub async fn delete_cleanup_item(id: i64, item_id: i64) -> Result<(), ServerFnError> {
    run(async move {
        let (state, user) = auth::require_user().await?;
        auth::authorize(&state.pool, &user, id, Need::Contribute).await?;
        backend::cleanup::delete(&state.pool, id, &user, item_id).await
    })
    .await
}

// Scan import ----------------------------------------------------------------

#[server(endpoint = "scan_preview")]
pub async fn preview_scan(id: i64, content: String) -> Result<ScanSummary, ServerFnError> {
    run(async move {
        let (state, user) = auth::require_user().await?;
        auth::authorize(&state.pool, &user, id, Need::Contribute).await?;
        backend::scan::import(&state.pool, &state.files_dir, id, &user, &content, false).await
    })
    .await
}

#[server(endpoint = "scan_apply")]
pub async fn apply_scan(id: i64, content: String) -> Result<ScanSummary, ServerFnError> {
    run(async move {
        let (state, user) = auth::require_user().await?;
        auth::authorize(&state.pool, &user, id, Need::Contribute).await?;
        backend::scan::import(&state.pool, &state.files_dir, id, &user, &content, true).await
    })
    .await
}

// C2 log import ----------------------------------------------------------------

/// The year field of the form: blank means the year the engagement starts in.
#[cfg(feature = "ssr")]
fn c2_year(year: &str) -> Result<Option<i32>, AppError> {
    match year.trim() {
        "" => Ok(None),
        y => y
            .parse()
            .map(Some)
            .map_err(|_| AppError::invalid("Give the year of the log in four digits.")),
    }
}

#[server(endpoint = "c2_preview")]
pub async fn preview_c2(
    id: i64,
    tool: String,
    year: String,
    file_name: String,
    content: String,
) -> Result<C2Summary, ServerFnError> {
    run(async move {
        let (state, user) = auth::require_user().await?;
        auth::authorize(&state.pool, &user, id, Need::Contribute).await?;
        let upload = backend::c2::Upload {
            tool: &tool,
            file_name: &file_name,
            content: content.as_bytes(),
            year: c2_year(&year)?,
        };
        backend::c2::import(&state.pool, id, &user, upload, false).await
    })
    .await
}

#[server(endpoint = "c2_apply")]
pub async fn apply_c2(
    id: i64,
    tool: String,
    year: String,
    file_name: String,
    content: String,
) -> Result<C2Summary, ServerFnError> {
    run(async move {
        let (state, user) = auth::require_user().await?;
        auth::authorize(&state.pool, &user, id, Need::Contribute).await?;
        let upload = backend::c2::Upload {
            tool: &tool,
            file_name: &file_name,
            content: content.as_bytes(),
            year: c2_year(&year)?,
        };
        backend::c2::import(&state.pool, id, &user, upload, true).await
    })
    .await
}

// Two-step sign-in ------------------------------------------------------------

/// The caller's password, checked again before changing how they sign in.
#[cfg(feature = "ssr")]
async fn confirm_password(
    state: &backend::AppState,
    user_id: i64,
    password: String,
) -> Result<(), AppError> {
    let (hash,): (String,) = sqlx::query_as("SELECT password_hash FROM users WHERE id = ?")
        .bind(user_id)
        .fetch_one(&state.pool)
        .await?;
    if !auth::verify_password(password, Some(hash)).await {
        return Err(AppError::invalid("Your current password is not right."));
    }
    Ok(())
}

/// How many recovery codes are left and how many of them are old short
/// ones, or `None` when two-step sign-in is off.
#[server]
pub async fn totp_status() -> Result<Option<TwoStepStatus>, ServerFnError> {
    run(async move {
        let (state, me) = auth::require_user().await?;
        if !backend::totp::enabled(&state.pool, me.id).await? {
            return Ok(None);
        }
        Ok(Some(TwoStepStatus {
            left: backend::totp::recovery_left(&state.pool, me.id).await?,
            old: backend::totp::old_recovery_codes(&state.pool, me.id).await?,
        }))
    })
    .await
}

#[server]
pub async fn start_totp(current: String) -> Result<TotpEnrollment, ServerFnError> {
    run(async move {
        let (state, me) = auth::require_user().await?;
        confirm_password(&state, me.id, current).await?;
        backend::totp::start(&state.pool, me.id, &me.username).await
    })
    .await
}

/// Turns it on and returns the recovery codes. Other devices are signed out.
#[server]
pub async fn confirm_totp(code: String) -> Result<Vec<String>, ServerFnError> {
    run(async move {
        let (state, me) = auth::require_user().await?;
        let codes = backend::totp::confirm(&state.pool, me.id, &code).await?;
        let headers = auth::request_headers().await?;
        auth::revoke_sessions(&state.pool, me.id, Some(&headers)).await?;
        server_log::record(
            &state.pool,
            Actor::Person(&me),
            "account.two_step_on",
            "Turned two-step sign-in on for their own account",
        )
        .await?;
        Ok(codes)
    })
    .await
}

#[server]
pub async fn disable_totp(current: String, code: String) -> Result<(), ServerFnError> {
    run(async move {
        let (state, me) = auth::require_user().await?;
        // Same lockout as signing in, so a stolen session cannot guess codes.
        if backend::security::locked_for(&state.pool, &me.username)
            .await?
            .is_some()
        {
            return Err(AppError::invalid(
                "Too many failed attempts. Try again later.",
            ));
        }
        confirm_password(&state, me.id, current).await?;
        if !backend::totp::check(&state.pool, me.id, &code).await? {
            backend::security::record_failure(&state.pool, &me.username).await?;
            return Err(AppError::invalid("That code does not match."));
        }
        backend::totp::disable(&state.pool, me.id).await?;
        server_log::record(
            &state.pool,
            Actor::Person(&me),
            "account.two_step_off",
            "Turned two-step sign-in off for their own account",
        )
        .await
    })
    .await
}

/// For someone who lost both their device and their recovery codes.
#[server]
pub async fn reset_totp(user_id: i64) -> Result<(), ServerFnError> {
    run(async move {
        let (state, me) = auth::require_admin().await?;
        backend::totp::disable(&state.pool, user_id).await?;
        auth::revoke_sessions(&state.pool, user_id, None).await?;
        server_log::record_account(
            &state.pool,
            Actor::Person(&me),
            "account.two_step_reset",
            user_id,
            |who| {
                format!(
                    "Reset two-step sign-in for {who}: it is off, and they were signed out \
                     everywhere"
                )
            },
        )
        .await?;
        Ok(())
    })
    .await
}

// Search ----------------------------------------------------------------------

#[server]
pub async fn search_workspace(query: String) -> Result<SearchResults, ServerFnError> {
    run(async move {
        let (state, user) = auth::require_user().await?;
        backend::search::for_user(&state.pool, user.id, &query).await
    })
    .await
}
