//! Administrator-created bearer tokens for the REST API (`/api/v1`) and MCP (`/mcp`).
//!
//! Tokens follow the format `rfwt_<64 hex chars>` (256 bits of entropy).
//! Only the SHA-256 hash and a short display prefix are stored in SQLite.

use std::time::{SystemTime, UNIX_EPOCH};

use http::HeaderMap;
use sha2::{Digest, Sha256};
use sqlx::SqlitePool;

use super::{AppError, hex, required};
use crate::model::{ApiTokenSummary, CreatedApiToken, CurrentUser, TokenScope};

pub const TOKEN_PREFIX: &str = "rfwt_";
const TOKEN_HEX_LEN: usize = 64;
const DISPLAY_PREFIX_LEN: usize = TOKEN_PREFIX.len() + 8;

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or_default()
}

fn token_hash(token: &str) -> Vec<u8> {
    Sha256::digest(token.as_bytes()).to_vec()
}

/// Extracts `Authorization: Bearer <token>` if present and syntactically valid.
pub fn bearer_token(headers: &HeaderMap) -> Option<&str> {
    let raw = headers.get(http::header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, value) = raw.trim().split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let token = value.trim();
    let hex_part = token.strip_prefix(TOKEN_PREFIX)?;
    if hex_part.len() == TOKEN_HEX_LEN && hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(token)
    } else {
        None
    }
}

/// Validated API token resolved from a `Bearer` header.
#[derive(Clone, Debug)]
pub struct AuthenticatedToken {
    pub id: i64,
    pub name: String,
    pub scope: TokenScope,
    pub engagement_id: Option<i64>,
    pub creator_user_id: i64,
}

impl AuthenticatedToken {
    /// Whether this token is permitted to access `engagement_id`.
    pub fn can_access_engagement(&self, engagement_id: i64) -> bool {
        self.engagement_id.is_none_or(|id| id == engagement_id)
    }

    /// Returns `NotFound` when the token is scoped to a different engagement,
    /// matching RFWT's rule of not leaking engagement existence.
    pub fn require_engagement(&self, engagement_id: i64) -> Result<(), AppError> {
        if self.can_access_engagement(engagement_id) {
            Ok(())
        } else {
            Err(AppError::NotFound)
        }
    }

    /// Requires `read-write` scope.
    pub fn require_write(&self) -> Result<(), AppError> {
        if self.scope.can_write() {
            Ok(())
        } else {
            Err(AppError::Forbidden)
        }
    }

    /// Synthetic `CurrentUser` for activity-log and oplog attribution.
    /// Uses the creating administrator's user ID for foreign-key integrity while
    /// clearly labeling the actor as the API token.
    pub fn actor_user(&self) -> CurrentUser {
        CurrentUser {
            id: self.creator_user_id,
            username: format!("api-token-{}", self.id),
            display_name: format!("{} (API)", self.name),
            is_admin: false,
        }
    }
}

/// Validates a `Bearer` token against `api_tokens`, updates `last_used_at`,
/// and returns its claims.
pub async fn authenticate_bearer(
    pool: &SqlitePool,
    headers: &HeaderMap,
) -> Result<AuthenticatedToken, AppError> {
    let token = bearer_token(headers).ok_or(AppError::Unauthorized)?;
    let hash = token_hash(token);
    let now = now_unix();
    let row: Option<(i64, String, String, Option<i64>, i64)> = sqlx::query_as(
        "SELECT id, name, scope, engagement_id, created_by
         FROM api_tokens
         WHERE token_hash = ?
           AND revoked_at IS NULL
           AND (expires_at IS NULL OR expires_at > ?)",
    )
    .bind(&hash)
    .bind(now)
    .fetch_optional(pool)
    .await?;

    let (id, name, scope_key, engagement_id, creator_user_id) =
        row.ok_or(AppError::Unauthorized)?;
    let scope = TokenScope::from_key(&scope_key).ok_or(AppError::Internal)?;

    // Best-effort last_used_at update.
    let _ = sqlx::query(
        "UPDATE api_tokens SET last_used_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now') WHERE id = ?",
    )
    .bind(id)
    .execute(pool)
    .await;

    Ok(AuthenticatedToken {
        id,
        name,
        scope,
        engagement_id,
        creator_user_id,
    })
}

/// Whether the token may read the secrets of stored credentials (see
/// [`super::credentials`]). Asked of the database each time, so it holds
/// for the token as it is now. A token has this only if it was chosen when
/// the token was made; a token that is gone has it not.
pub async fn may_read_secrets(pool: &SqlitePool, token_id: i64) -> Result<bool, AppError> {
    let row: Option<(bool,)> =
        sqlx::query_as("SELECT read_secrets FROM api_tokens WHERE id = ? AND revoked_at IS NULL")
            .bind(token_id)
            .fetch_optional(pool)
            .await?;
    Ok(row.is_some_and(|(allowed,)| allowed))
}

/// Generates a new API token and stores its SHA-256 hash.
/// `expires_in_days`: `None` or `Some(0)` means no expiration.
/// The token cannot read the secrets of stored credentials; see
/// [`create_with`].
pub async fn create(
    pool: &SqlitePool,
    creator_user_id: i64,
    name: &str,
    scope: TokenScope,
    engagement_id: Option<i64>,
    expires_in_days: Option<i64>,
) -> Result<CreatedApiToken, AppError> {
    create_with(
        pool,
        creator_user_id,
        name,
        scope,
        engagement_id,
        expires_in_days,
        false,
    )
    .await
}

/// [`create`], saying whether the token may read the secrets of stored
/// credentials. That is a permission of its own, apart from the scope, and
/// cannot be given to a token later.
pub async fn create_with(
    pool: &SqlitePool,
    creator_user_id: i64,
    name: &str,
    scope: TokenScope,
    engagement_id: Option<i64>,
    expires_in_days: Option<i64>,
    read_secrets: bool,
) -> Result<CreatedApiToken, AppError> {
    let name = required("Token name", name, 100)?;
    let engagement_name = match engagement_id {
        Some(eid) => {
            let row: Option<(String,)> =
                sqlx::query_as("SELECT name FROM engagements WHERE id = ? AND deleted_at IS NULL")
                    .bind(eid)
                    .fetch_optional(pool)
                    .await?;
            Some(
                row.ok_or_else(|| AppError::invalid("Selected engagement does not exist."))?
                    .0,
            )
        }
        None => None,
    };

    let expires_at = match expires_in_days {
        None | Some(0) => None,
        Some(days) if (1..=3650).contains(&days) => Some(now_unix() + days * 86_400),
        Some(_) => {
            return Err(AppError::invalid(
                "Expiration must be between 1 and 3650 days, or never.",
            ));
        }
    };

    let mut raw = [0u8; 32];
    getrandom::fill(&mut raw).map_err(|e| {
        eprintln!("random source failed: {e}");
        AppError::Internal
    })?;
    let token = format!("{TOKEN_PREFIX}{}", hex(&raw));
    let prefix = token[..DISPLAY_PREFIX_LEN].to_owned();
    let hash = token_hash(&token);

    let (id, expires_iso): (i64, Option<String>) = sqlx::query_as(
        "INSERT INTO api_tokens (name, token_prefix, token_hash, scope, engagement_id, created_by, expires_at, read_secrets)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)
         RETURNING id, CASE WHEN expires_at IS NOT NULL THEN strftime('%Y-%m-%dT%H:%M:%SZ', expires_at, 'unixepoch') END",
    )
    .bind(&name)
    .bind(&prefix)
    .bind(&hash)
    .bind(scope.key())
    .bind(engagement_id)
    .bind(creator_user_id)
    .bind(expires_at)
    .bind(read_secrets)
    .fetch_one(pool)
    .await?;

    Ok(CreatedApiToken {
        id,
        name,
        token,
        prefix,
        scope,
        engagement_name,
        expires_at: expires_iso,
        read_secrets,
    })
}

/// Lists all API tokens, newest first.
pub async fn list(pool: &SqlitePool) -> Result<Vec<ApiTokenSummary>, AppError> {
    let now = now_unix();
    #[allow(clippy::type_complexity)]
    let rows: Vec<(
        i64,
        String,
        String,
        String,
        Option<i64>,
        Option<String>,
        String,
        String,
        Option<i64>,
        Option<String>,
        Option<String>,
        Option<String>,
        bool,
    )> = sqlx::query_as(
        "SELECT t.id, t.name, t.token_prefix, t.scope, t.engagement_id, e.name,
                u.display_name, t.created_at, t.expires_at,
                CASE WHEN t.expires_at IS NOT NULL THEN strftime('%Y-%m-%dT%H:%M:%SZ', t.expires_at, 'unixepoch') END,
                t.last_used_at, t.revoked_at, t.read_secrets
         FROM api_tokens t
         JOIN users u ON u.id = t.created_by
         LEFT JOIN engagements e ON e.id = t.engagement_id
         ORDER BY t.revoked_at IS NOT NULL, t.id DESC",
    )
    .fetch_all(pool)
    .await?;

    let mut out = Vec::with_capacity(rows.len());
    for (
        id,
        name,
        prefix,
        scope_key,
        engagement_id,
        engagement_name,
        created_by,
        created_at,
        expires_unix,
        expires_at,
        last_used_at,
        revoked_at,
        read_secrets,
    ) in rows
    {
        let scope = TokenScope::from_key(&scope_key).ok_or(AppError::Internal)?;
        let is_expired = expires_unix.is_some_and(|exp| exp <= now);
        out.push(ApiTokenSummary {
            id,
            name,
            prefix,
            scope,
            engagement_id,
            engagement_name,
            created_by,
            created_at,
            expires_at,
            last_used_at,
            revoked_at,
            is_expired,
            read_secrets,
        });
    }
    Ok(out)
}

/// Immediately invalidates a token while keeping its audit row.
pub async fn revoke(pool: &SqlitePool, token_id: i64) -> Result<(), AppError> {
    let done = sqlx::query(
        "UPDATE api_tokens
         SET revoked_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now')
         WHERE id = ? AND revoked_at IS NULL",
    )
    .bind(token_id)
    .execute(pool)
    .await?;
    if done.rows_affected() == 0 {
        return Err(AppError::NotFound);
    }
    Ok(())
}

/// Permanently removes a token record.
pub async fn delete(pool: &SqlitePool, token_id: i64) -> Result<(), AppError> {
    let done = sqlx::query("DELETE FROM api_tokens WHERE id = ?")
        .bind(token_id)
        .execute(pool)
        .await?;
    if done.rows_affected() == 0 {
        return Err(AppError::NotFound);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn pool() -> SqlitePool {
        let pool = SqlitePool::connect("sqlite::memory:").await.unwrap();
        sqlx::migrate!("./migrations").run(&pool).await.unwrap();
        sqlx::query(
            "INSERT INTO users (username, display_name, password_hash, is_admin) VALUES ('admin', 'Admin', 'x', 1)",
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO engagements (name, client, kind, starts_on, ends_on, status)
             VALUES ('Web App', 'Acme', 'Web', '2026-01-01', '2026-01-31', 'active')",
        )
        .execute(&pool)
        .await
        .unwrap();
        pool
    }

    fn bearer_headers(token: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(
            http::header::AUTHORIZATION,
            format!("Bearer {token}").parse().unwrap(),
        );
        headers
    }

    #[tokio::test]
    async fn token_lifecycle_and_scoping() {
        let pool = pool().await;
        let created = create(
            &pool,
            1,
            "MCP Client",
            TokenScope::ReadWrite,
            Some(1),
            Some(30),
        )
        .await
        .unwrap();
        assert!(created.token.starts_with(TOKEN_PREFIX));
        assert_eq!(created.token.len(), TOKEN_PREFIX.len() + TOKEN_HEX_LEN);
        assert!(created.expires_at.is_some());

        let authed = authenticate_bearer(&pool, &bearer_headers(&created.token))
            .await
            .unwrap();
        assert_eq!(authed.name, "MCP Client");
        assert_eq!(authed.scope, TokenScope::ReadWrite);
        assert!(authed.require_engagement(1).is_ok());
        assert_eq!(authed.require_engagement(2), Err(AppError::NotFound));
        assert!(authed.require_write().is_ok());

        // last_used_at is recorded after authentication.
        let listed = list(&pool).await.unwrap();
        assert_eq!(listed.len(), 1);
        assert!(listed[0].last_used_at.is_some());
        assert!(listed[0].revoked_at.is_none());

        // Revoking immediately stops authentication.
        revoke(&pool, created.id).await.unwrap();
        assert_eq!(
            authenticate_bearer(&pool, &bearer_headers(&created.token))
                .await
                .unwrap_err(),
            AppError::Unauthorized
        );

        // Deleting removes the row.
        delete(&pool, created.id).await.unwrap();
        assert!(list(&pool).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn expired_and_read_only_tokens() {
        let pool = pool().await;
        let created = create(&pool, 1, "Read Only", TokenScope::Read, None, None)
            .await
            .unwrap();
        let authed = authenticate_bearer(&pool, &bearer_headers(&created.token))
            .await
            .unwrap();
        assert!(authed.require_engagement(1).is_ok());
        assert!(authed.require_engagement(99).is_ok());
        assert_eq!(authed.require_write(), Err(AppError::Forbidden));

        // Force expiration in the past.
        sqlx::query("UPDATE api_tokens SET expires_at = 1 WHERE id = ?")
            .bind(created.id)
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(
            authenticate_bearer(&pool, &bearer_headers(&created.token))
                .await
                .unwrap_err(),
            AppError::Unauthorized
        );
        let listed = list(&pool).await.unwrap();
        assert!(listed[0].is_expired);
    }

    #[tokio::test]
    async fn reading_secrets_is_off_unless_chosen_when_the_token_is_made() {
        let pool = pool().await;
        // A token from before the permission existed, as the migration
        // leaves it, and one made now without asking for it.
        sqlx::query(
            "INSERT INTO api_tokens (name, token_prefix, token_hash, scope, created_by)
             VALUES ('old', 'rfwt_old', x'00', 'read-write', 1)",
        )
        .execute(&pool)
        .await
        .unwrap();
        let plain = create(&pool, 1, "plain", TokenScope::ReadWrite, None, None)
            .await
            .unwrap();
        let chosen = create_with(&pool, 1, "loot", TokenScope::Read, None, None, true)
            .await
            .unwrap();
        assert!(!plain.read_secrets && chosen.read_secrets);
        assert!(!may_read_secrets(&pool, 1).await.unwrap());
        assert!(!may_read_secrets(&pool, plain.id).await.unwrap());
        assert!(may_read_secrets(&pool, chosen.id).await.unwrap());
        // The list for administrators says which token has it.
        let listed = list(&pool).await.unwrap();
        let has: Vec<(&str, bool)> = listed
            .iter()
            .map(|t| (t.name.as_str(), t.read_secrets))
            .collect();
        assert_eq!(has, [("loot", true), ("plain", false), ("old", false)]);
        // Revoked or deleted, the permission is gone with the token.
        revoke(&pool, chosen.id).await.unwrap();
        assert!(!may_read_secrets(&pool, chosen.id).await.unwrap());
        assert!(!may_read_secrets(&pool, 999).await.unwrap());
    }

    #[test]
    fn rejects_malformed_bearer() {
        let mut h = HeaderMap::new();
        h.insert(http::header::AUTHORIZATION, "Bearer short".parse().unwrap());
        assert_eq!(bearer_token(&h), None);

        let mut h2 = HeaderMap::new();
        h2.insert(
            http::header::AUTHORIZATION,
            format!("Basic rfwt_{}", "a".repeat(64)).parse().unwrap(),
        );
        assert_eq!(bearer_token(&h2), None);
    }
}
