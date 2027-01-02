//! Sign-in lockout and the page Content Security Policy.

use sqlx::SqlitePool;

use super::{AppError, server_log};

/// Failed sign-ins allowed per account within [`LOCKOUT_SECS`].
pub const MAX_FAILURES: i64 = 5;
/// The lockout window: failures older than this no longer count.
pub const LOCKOUT_SECS: i64 = 15 * 60;

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or_default()
}

/// Minutes until the account may try again, or `None` if it isn't locked.
pub async fn locked_for(pool: &SqlitePool, username: &str) -> Result<Option<i64>, AppError> {
    let since = now() - LOCKOUT_SECS;
    let (count, oldest): (i64, Option<i64>) = sqlx::query_as(
        "SELECT COUNT(*), MIN(at) FROM login_failures WHERE username = ? AND at > ?",
    )
    .bind(username)
    .bind(since)
    .fetch_one(pool)
    .await?;
    Ok((count >= MAX_FAILURES).then(|| {
        let unlock = oldest.unwrap_or(since) + LOCKOUT_SECS;
        ((unlock - now()) as f64 / 60.0).ceil().max(1.0) as i64
    }))
}

/// Counts one failed sign-in. The failure that locks an account is written
/// to the server log; single failures and sign-ins are not.
pub async fn record_failure(pool: &SqlitePool, username: &str) -> Result<(), AppError> {
    let mut tx = pool.begin().await?;
    sqlx::query("INSERT INTO login_failures (username, at) VALUES (?, ?)")
        .bind(username)
        .bind(now())
        .execute(&mut *tx)
        .await?;
    let (failures,): (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM login_failures WHERE username = ? AND at > ?")
            .bind(username)
            .bind(now() - LOCKOUT_SECS)
            .fetch_one(&mut *tx)
            .await?;
    // Exactly the failure that locks it: nothing is counted while locked.
    // Only for a real account, and under the name the account has: what was
    // typed into the form can be anything, a password included.
    if failures == MAX_FAILURES {
        let account: Option<(String, String)> =
            sqlx::query_as("SELECT username, display_name FROM users WHERE username = ?")
                .bind(username)
                .fetch_optional(&mut *tx)
                .await?;
        if let Some((username, display_name)) = account {
            server_log::append(
                &mut tx,
                server_log::Actor::Rfwt,
                "account.locked",
                &format!(
                    "Locked the account {} for {} minutes after {MAX_FAILURES} wrong passwords \
                     or codes",
                    server_log::label(&username, &display_name),
                    LOCKOUT_SECS / 60
                ),
            )
            .await?;
        }
    }
    // Keep the table small: anything outside the window is irrelevant.
    sqlx::query("DELETE FROM login_failures WHERE at <= ?")
        .bind(now() - LOCKOUT_SECS)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(())
}

pub async fn clear_failures(pool: &SqlitePool, username: &str) -> Result<(), AppError> {
    sqlx::query("DELETE FROM login_failures WHERE username = ?")
        .bind(username)
        .execute(pool)
        .await?;
    Ok(())
}

/// Content Security Policy for app pages. Scripts run only from this origin or
/// with this response's nonce (Leptos adds it to its hydration scripts);
/// `wasm-unsafe-eval` lets the hydration bundle compile. Inline style
/// attributes are allowed (progress bars set widths); style elements are not.
pub fn page_csp(nonce: &str) -> String {
    format!(
        "default-src 'self'; script-src 'self' 'nonce-{nonce}' 'wasm-unsafe-eval'; \
         style-src 'self'; style-src-attr 'unsafe-inline'; img-src 'self' data:; \
         connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; \
         form-action 'self'"
    )
}

/// Sets the page CSP on the current server-rendered response.
pub fn set_page_csp() {
    if let (Some(nonce), Some(response)) = (
        leptos::nonce::use_nonce(),
        leptos::prelude::use_context::<leptos_axum::ResponseOptions>(),
    ) && let Ok(value) = http::HeaderValue::from_str(&page_csp(&nonce.to_string()))
    {
        response.insert_header(http::header::CONTENT_SECURITY_POLICY, value);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn pool() -> SqlitePool {
        let pool = SqlitePool::connect("sqlite::memory:").await.unwrap();
        sqlx::migrate!("./migrations").run(&pool).await.unwrap();
        pool
    }

    #[tokio::test]
    async fn locks_after_max_failures_and_clears_on_success() {
        let pool = pool().await;
        for _ in 0..MAX_FAILURES - 1 {
            record_failure(&pool, "alice").await.unwrap();
        }
        assert_eq!(locked_for(&pool, "alice").await.unwrap(), None);
        record_failure(&pool, "ALICE").await.unwrap(); // usernames match case-insensitively
        let minutes = locked_for(&pool, "alice").await.unwrap();
        assert!(matches!(minutes, Some(1..=15)), "{minutes:?}");
        assert_eq!(
            locked_for(&pool, "bob").await.unwrap(),
            None,
            "other accounts unaffected"
        );
        clear_failures(&pool, "alice").await.unwrap();
        assert_eq!(locked_for(&pool, "alice").await.unwrap(), None);
    }

    #[test]
    fn csp_is_strict() {
        let csp = page_csp("abc");
        assert!(csp.contains("script-src 'self' 'nonce-abc' 'wasm-unsafe-eval';"));
        assert!(!csp.contains("script-src 'self' 'unsafe-inline'"));
        assert!(csp.contains("frame-ancestors 'none'") && csp.contains("object-src 'none'"));
    }
}
