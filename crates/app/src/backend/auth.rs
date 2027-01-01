//! Password hashing, sessions and per-engagement authorization.

use std::{
    sync::LazyLock,
    time::{SystemTime, UNIX_EPOCH},
};

use argon2::{
    Argon2,
    password_hash::{PasswordHasher, PasswordVerifier, phc::PasswordHash},
};
use http::HeaderMap;
use sha2::{Digest, Sha256};
use sqlx::SqlitePool;

use super::{AppError, AppState, hex, server_log, state};
use crate::model::{CurrentUser, Role};

pub const SESSION_COOKIE: &str = "rfwt_session";
const SESSION_SECS: i64 = 12 * 60 * 60;
pub const MIN_PASSWORD_LEN: usize = 12;

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or_default()
}

/// Argon2id hash in PHC format. Runs off the async runtime (it is CPU heavy).
pub async fn hash_password(password: String) -> Result<String, AppError> {
    tokio::task::spawn_blocking(move || {
        Argon2::default()
            .hash_password(password.as_bytes())
            .map(|h| h.to_string())
    })
    .await
    .map_err(|_| AppError::Internal)?
    .map_err(|e| {
        eprintln!("password hashing failed: {e}");
        AppError::Internal
    })
}

/// Verified against a dummy hash when the user does not exist, so response
/// time does not reveal which usernames are registered.
static DUMMY_HASH: LazyLock<String> = LazyLock::new(|| {
    Argon2::default()
        .hash_password(b"rfwt-dummy-password")
        .map(|h| h.to_string())
        .unwrap_or_default()
});

pub async fn verify_password(password: String, phc: Option<String>) -> bool {
    tokio::task::spawn_blocking(move || {
        let (phc, real) = match phc {
            Some(p) => (p, true),
            None => (DUMMY_HASH.clone(), false),
        };
        let ok = PasswordHash::new(&phc)
            .map(|h| {
                Argon2::default()
                    .verify_password(password.as_bytes(), &h)
                    .is_ok()
            })
            .unwrap_or(false);
        ok && real
    })
    .await
    .unwrap_or(false)
}

pub fn validate_password(password: &str) -> Result<(), AppError> {
    if password.chars().count() < MIN_PASSWORD_LEN {
        return Err(AppError::invalid(format!(
            "Password must be at least {MIN_PASSWORD_LEN} characters."
        )));
    }
    if password.len() > 1024 {
        return Err(AppError::invalid("Password is too long."));
    }
    Ok(())
}

pub fn validate_username(username: &str) -> Result<String, AppError> {
    let u = username.trim().to_ascii_lowercase();
    let ok = (3..=64).contains(&u.len())
        && u.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b));
    if ok {
        Ok(u)
    } else {
        Err(AppError::invalid(
            "Username must be 3-64 characters: letters, digits, '.', '_' or '-'.",
        ))
    }
}

fn token_hash(token: &str) -> Vec<u8> {
    Sha256::digest(token.as_bytes()).to_vec()
}

/// Creates a session and returns the `Set-Cookie` header value.
pub async fn create_session(pool: &SqlitePool, user_id: i64) -> Result<String, AppError> {
    let mut raw = [0u8; 32];
    getrandom::fill(&mut raw).map_err(|e| {
        eprintln!("random source failed: {e}");
        AppError::Internal
    })?;
    let token = hex(&raw);
    sqlx::query("DELETE FROM sessions WHERE expires_at <= ?")
        .bind(now())
        .execute(pool)
        .await?;
    sqlx::query("INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?)")
        .bind(token_hash(&token))
        .bind(user_id)
        .bind(now() + SESSION_SECS)
        .execute(pool)
        .await?;
    Ok(format!(
        "{SESSION_COOKIE}={token}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age={SESSION_SECS}"
    ))
}

pub fn clear_session_cookie() -> String {
    format!("{SESSION_COOKIE}=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0")
}

fn session_token(headers: &HeaderMap) -> Option<&str> {
    headers
        .get_all(http::header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(name, _)| *name == SESSION_COOKIE)
        .map(|(_, value)| value)
        .filter(|v| v.len() == 64)
}

pub async fn delete_session(pool: &SqlitePool, headers: &HeaderMap) -> Result<(), AppError> {
    if let Some(token) = session_token(headers) {
        sqlx::query("DELETE FROM sessions WHERE token_hash = ?")
            .bind(token_hash(token))
            .execute(pool)
            .await?;
    }
    Ok(())
}

/// Ends a user's sessions, except the one making this request when `keep`
/// holds its headers (changing your own password keeps you signed in here).
pub async fn revoke_sessions(
    pool: &SqlitePool,
    user_id: i64,
    keep: Option<&HeaderMap>,
) -> Result<(), AppError> {
    let keep = keep
        .and_then(session_token)
        .map(token_hash)
        .unwrap_or_default();
    sqlx::query("DELETE FROM sessions WHERE user_id = ? AND token_hash != ?")
        .bind(user_id)
        .bind(keep)
        .execute(pool)
        .await?;
    Ok(())
}

pub async fn user_from_headers(
    pool: &SqlitePool,
    headers: &HeaderMap,
) -> Result<Option<CurrentUser>, AppError> {
    let Some(token) = session_token(headers) else {
        return Ok(None);
    };
    let row: Option<(i64, String, String, bool)> = sqlx::query_as(
        "SELECT u.id, u.username, u.display_name, u.is_admin
         FROM sessions s JOIN users u ON u.id = s.user_id
         WHERE s.token_hash = ? AND s.expires_at > ? AND u.disabled = 0",
    )
    .bind(token_hash(token))
    .bind(now())
    .fetch_optional(pool)
    .await?;
    Ok(
        row.map(|(id, username, display_name, is_admin)| CurrentUser {
            id,
            username,
            display_name,
            is_admin,
        }),
    )
}

pub async fn request_headers() -> Result<HeaderMap, AppError> {
    leptos_axum::extract::<HeaderMap>()
        .await
        .map_err(|_| AppError::Internal)
}

/// The signed-in user for the current server function call.
pub async fn current_user() -> Result<(AppState, Option<CurrentUser>), AppError> {
    let state = state()?;
    let headers = request_headers().await?;
    let user = user_from_headers(&state.pool, &headers).await?;
    Ok((state, user))
}

pub async fn require_user() -> Result<(AppState, CurrentUser), AppError> {
    match current_user().await? {
        (state, Some(user)) => Ok((state, user)),
        (_, None) => Err(AppError::Unauthorized),
    }
}

pub async fn require_admin() -> Result<(AppState, CurrentUser), AppError> {
    let (state, user) = require_user().await?;
    if !user.is_admin {
        return Err(AppError::Forbidden);
    }
    Ok((state, user))
}

/// What an action needs on an engagement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Need {
    Read,
    /// Add or change findings, evidence, checklist results and the oplog.
    /// Refused while the engagement is closed.
    Contribute,
    /// Delete or restructure engagement content (PM only).
    /// Refused while the engagement is closed.
    Manage,
    /// Engagement settings and team (PM only). Allowed while closed, so a PM
    /// can reopen the engagement or change who can read it.
    ManageEngagement,
}

/// Shown when a write is attempted on a closed engagement.
pub const MSG_CLOSED: &str = "This engagement is closed. A PM can reopen it to make changes.";

/// Shown on a field copy after its final return was made.
pub const MSG_FINAL: &str = "The final return was sent to the PM, so this field copy is \
     read-only. It opens again if the PM issues the engagement again.";

/// Shown when changing something another RFWT wrote (offline handoff).
pub const MSG_FOREIGN: &str = "This was written on another RFWT. Only its author can change \
     it; changes arrive with their next package.";

/// Rows that can belong to another RFWT (see `backend::package::import`).
#[derive(Clone, Copy, Debug)]
pub enum Owned {
    Finding,
    Evidence,
    Comment,
    Oplog,
}

/// Refuses changes to a row written on another RFWT.
pub async fn ensure_local(pool: &SqlitePool, what: Owned, id: i64) -> Result<(), AppError> {
    let sql = match what {
        Owned::Finding => "SELECT origin_instance IS NOT NULL FROM findings WHERE id = ?",
        Owned::Evidence => "SELECT origin_instance IS NOT NULL FROM evidence WHERE id = ?",
        Owned::Comment => "SELECT origin_instance IS NOT NULL FROM checklist_comments WHERE id = ?",
        Owned::Oplog => "SELECT origin_instance IS NOT NULL FROM oplog_entries WHERE id = ?",
    };
    let foreign: Option<(bool,)> = sqlx::query_as(sql).bind(id).fetch_optional(pool).await?;
    match foreign {
        Some((true,)) => Err(AppError::invalid(MSG_FOREIGN)),
        _ => Ok(()),
    }
}

/// Shown on a field copy when its settings, team or structure would change.
pub const MSG_MANAGED: &str = "This is a field copy. Its settings and team are managed by the PM \
     and arrive with the next package from them.";

/// The user's role on the engagement, if it permits `need`.
/// Non-members get [`AppError::NotFound`] so engagement IDs cannot be probed.
pub async fn authorize(
    pool: &SqlitePool,
    user: &CurrentUser,
    engagement_id: i64,
    need: Need,
) -> Result<Role, AppError> {
    let row: Option<(String, String, Option<String>, Option<String>)> = sqlx::query_as(
        "SELECT m.role, e.status, e.managed_by, e.handoff_state
         FROM members m JOIN engagements e ON e.id = m.engagement_id
         WHERE m.engagement_id = ? AND m.user_id = ?",
    )
    .bind(engagement_id)
    .bind(user.id)
    .fetch_optional(pool)
    .await?;
    let (role, status, managed_by, handoff) = row.ok_or(AppError::NotFound)?;
    let role = Role::from_key(&role).ok_or(AppError::NotFound)?;
    let allowed = match need {
        Need::Read => true,
        Need::Contribute => role.can_contribute(),
        Need::Manage | Need::ManageEngagement => role.can_manage(),
    };
    if !allowed {
        return Err(AppError::Forbidden);
    }
    // Field copies (offline handoff): PM-owned parts live on the PM's RFWT.
    if matches!(need, Need::Manage | Need::ManageEngagement) && managed_by.is_some() {
        return Err(AppError::invalid(MSG_MANAGED));
    }
    if need == Need::Contribute && managed_by.is_some() && handoff.as_deref() == Some("returned") {
        return Err(AppError::invalid(MSG_FINAL));
    }
    if matches!(need, Need::Contribute | Need::Manage) && status == "closed" {
        return Err(AppError::invalid(MSG_CLOSED));
    }
    Ok(role)
}

/// For writes that are not tied to a member's role (API tokens): refuses
/// them while the engagement is closed.
pub async fn ensure_open(pool: &SqlitePool, engagement_id: i64) -> Result<(), AppError> {
    let status: Option<(String, bool)> = sqlx::query_as(
        "SELECT status, managed_by IS NOT NULL AND handoff_state IS 'returned'
         FROM engagements WHERE id = ? AND deleted_at IS NULL",
    )
    .bind(engagement_id)
    .fetch_optional(pool)
    .await?;
    match status {
        None => Err(AppError::NotFound),
        Some((s, _)) if s == "closed" => Err(AppError::invalid(MSG_CLOSED)),
        Some((_, true)) => Err(AppError::invalid(MSG_FINAL)),
        Some(_) => Ok(()),
    }
}

/// Sets the password of an account created by importing an issue package
/// (it has none until then) and enables it. Refuses accounts that already
/// have a password.
pub async fn activate_local_account(
    pool: &SqlitePool,
    user_id: i64,
    password: String,
) -> Result<(), AppError> {
    validate_password(&password)?;
    let hash = hash_password(password).await?;
    let done = sqlx::query(
        "UPDATE users SET password_hash = ?, disabled = 0 WHERE id = ? AND password_hash = ?",
    )
    .bind(hash)
    .bind(user_id)
    .bind(crate::backend::package::import::NO_PASSWORD)
    .execute(pool)
    .await?;
    if done.rows_affected() == 1 {
        // Done on the first-run page or the command line, before anyone can
        // be signed in.
        server_log::record_account(
            pool,
            server_log::Actor::Rfwt,
            "account.password_set",
            user_id,
            |who| {
                format!(
                    "Set the first password of the account {who}, which a handoff file created, \
                     and enabled it"
                )
            },
        )
        .await
    } else {
        Err(AppError::invalid("That account already has a password."))
    }
}

/// The account of a field workspace still waiting for its password, if any.
pub async fn account_without_password(
    pool: &SqlitePool,
) -> Result<Option<(i64, String)>, AppError> {
    Ok(sqlx::query_as(
        "SELECT id, username FROM users WHERE password_hash = ? AND disabled = 0 ORDER BY id LIMIT 1",
    )
    .bind(crate::backend::package::import::NO_PASSWORD)
    .fetch_optional(pool)
    .await?)
}

/// Creates the first administrator from the environment when no users exist.
pub async fn bootstrap_admin(
    pool: &SqlitePool,
    username: &str,
    password: String,
) -> Result<bool, AppError> {
    let (count,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM users")
        .fetch_one(pool)
        .await?;
    if count > 0 {
        return Ok(false);
    }
    let username = validate_username(username)?;
    validate_password(&password)?;
    let hash = hash_password(password).await?;
    sqlx::query(
        "INSERT INTO users (username, display_name, password_hash, is_admin) VALUES (?, ?, ?, 1)",
    )
    .bind(&username)
    .bind(&username)
    .bind(hash)
    .execute(pool)
    .await?;
    // From the settings, the first-run page or the command line: nobody is
    // signed in yet.
    server_log::record(
        pool,
        server_log::Actor::Rfwt,
        "account.created",
        format!("Created the first account, {username}, an administrator"),
    )
    .await?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_session_cookie_among_others() {
        let token = "a".repeat(64);
        let mut headers = HeaderMap::new();
        headers.insert(
            http::header::COOKIE,
            format!("theme=dark; {SESSION_COOKIE}={token}; other=1")
                .parse()
                .unwrap(),
        );
        assert_eq!(session_token(&headers), Some(token.as_str()));
    }

    #[test]
    fn rejects_malformed_session_cookie() {
        let mut headers = HeaderMap::new();
        headers.insert(
            http::header::COOKIE,
            format!("{SESSION_COOKIE}=short").parse().unwrap(),
        );
        assert_eq!(session_token(&headers), None);
    }

    #[test]
    fn username_rules() {
        assert_eq!(validate_username(" Nok.S ").unwrap(), "nok.s");
        assert!(validate_username("ab").is_err());
        assert!(validate_username("has space").is_err());
    }

    #[tokio::test]
    async fn password_hash_round_trip() {
        let hash = hash_password("correct horse battery".into()).await.unwrap();
        assert!(verify_password("correct horse battery".into(), Some(hash.clone())).await);
        assert!(!verify_password("wrong".into(), Some(hash)).await);
        assert!(!verify_password("rfwt-dummy-password".into(), None).await);
    }
}

/// Role rules and session revocation against a real (in-memory) database.
#[cfg(test)]
mod access_tests {
    use super::*;

    async fn pool() -> SqlitePool {
        let pool = SqlitePool::connect("sqlite::memory:").await.unwrap();
        sqlx::migrate!("./migrations").run(&pool).await.unwrap();
        pool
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
            username: name.to_owned(),
            display_name: name.to_owned(),
            is_admin: false,
        }
    }

    async fn engagement(pool: &SqlitePool) -> i64 {
        let (id,): (i64,) = sqlx::query_as(
            "INSERT INTO engagements (name, client, kind, starts_on, ends_on, status)
             VALUES ('E', 'C', 'Web', '2026-01-01', '2026-01-31', 'active') RETURNING id",
        )
        .fetch_one(pool)
        .await
        .unwrap();
        id
    }

    async fn join(pool: &SqlitePool, engagement: i64, user: &CurrentUser, role: Role) {
        sqlx::query("INSERT INTO members (engagement_id, user_id, role) VALUES (?, ?, ?)")
            .bind(engagement)
            .bind(user.id)
            .bind(role.key())
            .execute(pool)
            .await
            .unwrap();
    }

    fn cookie_headers(set_cookie: &str) -> HeaderMap {
        let pair = set_cookie.split(';').next().unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(http::header::COOKIE, pair.parse().unwrap());
        headers
    }

    #[tokio::test]
    async fn each_role_gets_exactly_its_rights() {
        let pool = pool().await;
        let e = engagement(&pool).await;
        let other = engagement(&pool).await;
        let pm = user(&pool, "pm").await;
        let tester = user(&pool, "tester").await;
        let viewer = user(&pool, "viewer").await;
        let outsider = user(&pool, "outsider").await;
        join(&pool, e, &pm, Role::Pm).await;
        join(&pool, e, &tester, Role::Pentester).await;
        join(&pool, e, &viewer, Role::Viewer).await;
        join(&pool, other, &outsider, Role::Pm).await;

        use AppError::{Forbidden, NotFound};
        let expected: [(&CurrentUser, [Result<(), AppError>; 4]); 4] = [
            (&pm, [Ok(()), Ok(()), Ok(()), Ok(())]),
            (&tester, [Ok(()), Ok(()), Err(Forbidden), Err(Forbidden)]),
            (
                &viewer,
                [Ok(()), Err(Forbidden), Err(Forbidden), Err(Forbidden)],
            ),
            // Not a member: hidden, even with the PM role somewhere else.
            (
                &outsider,
                [Err(NotFound), Err(NotFound), Err(NotFound), Err(NotFound)],
            ),
        ];
        for (who, results) in expected {
            for (need, want) in [
                Need::Read,
                Need::Contribute,
                Need::Manage,
                Need::ManageEngagement,
            ]
            .into_iter()
            .zip(results)
            {
                let got = authorize(&pool, who, e, need).await.map(|_| ());
                assert_eq!(got, want, "{} needing {need:?}", who.username);
            }
        }
    }

    #[tokio::test]
    async fn closed_engagements_are_read_only_but_can_be_reopened() {
        let pool = pool().await;
        let e = engagement(&pool).await;
        let pm = user(&pool, "pm").await;
        let tester = user(&pool, "tester").await;
        join(&pool, e, &pm, Role::Pm).await;
        join(&pool, e, &tester, Role::Pentester).await;
        sqlx::query("UPDATE engagements SET status = 'closed' WHERE id = ?")
            .bind(e)
            .execute(&pool)
            .await
            .unwrap();

        let closed = Err(AppError::invalid(MSG_CLOSED));
        for who in [&pm, &tester] {
            assert_eq!(
                authorize(&pool, who, e, Need::Read).await.map(|_| ()),
                Ok(())
            );
            assert_eq!(
                authorize(&pool, who, e, Need::Contribute).await.map(|_| ()),
                closed
            );
        }
        assert_eq!(
            authorize(&pool, &pm, e, Need::Manage).await.map(|_| ()),
            closed
        );
        // Role checks still come first: a tester learns nothing new.
        assert_eq!(
            authorize(&pool, &tester, e, Need::Manage).await,
            Err(AppError::Forbidden)
        );
        // The PM can still change settings, e.g. reopen it.
        assert_eq!(
            authorize(&pool, &pm, e, Need::ManageEngagement)
                .await
                .map(|_| ()),
            Ok(())
        );
        assert_eq!(ensure_open(&pool, e).await, closed);

        for status in ["active", "reporting"] {
            sqlx::query("UPDATE engagements SET status = ? WHERE id = ?")
                .bind(status)
                .bind(e)
                .execute(&pool)
                .await
                .unwrap();
            assert_eq!(
                authorize(&pool, &tester, e, Need::Contribute)
                    .await
                    .map(|_| ()),
                Ok(()),
                "{status}"
            );
            assert_eq!(ensure_open(&pool, e).await, Ok(()), "{status}");
        }
    }

    #[tokio::test]
    async fn admins_are_not_members_by_default() {
        let pool = pool().await;
        let e = engagement(&pool).await;
        let mut admin = user(&pool, "admin").await;
        admin.is_admin = true;
        assert_eq!(
            authorize(&pool, &admin, e, Need::Read).await,
            Err(AppError::NotFound)
        );
    }

    #[tokio::test]
    async fn disabling_and_revoking_end_sessions() {
        let pool = pool().await;
        let alice = user(&pool, "alice").await;
        let here = cookie_headers(&create_session(&pool, alice.id).await.unwrap());
        let elsewhere = cookie_headers(&create_session(&pool, alice.id).await.unwrap());
        assert!(user_from_headers(&pool, &here).await.unwrap().is_some());

        // Changing your password keeps this session and ends the others.
        revoke_sessions(&pool, alice.id, Some(&here)).await.unwrap();
        assert!(user_from_headers(&pool, &here).await.unwrap().is_some());
        assert!(
            user_from_headers(&pool, &elsewhere)
                .await
                .unwrap()
                .is_none()
        );

        // A disabled account's remaining session stops working at once.
        sqlx::query("UPDATE users SET disabled = 1 WHERE id = ?")
            .bind(alice.id)
            .execute(&pool)
            .await
            .unwrap();
        assert!(user_from_headers(&pool, &here).await.unwrap().is_none());
    }
}
