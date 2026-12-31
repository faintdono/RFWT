//! Server-only code: database, authentication, authorization and evidence files.

pub mod activity;
pub mod assets;
pub mod assignee;
pub mod attack;
pub mod attention;
pub mod auth;
pub mod c2;
pub mod capture;
pub mod checklists;
pub mod checks;
pub mod cleanup;
pub mod evidence;
pub mod example;
pub mod files;
pub mod findings;
pub mod identity;
pub mod infrastructure;
pub mod mcp;
pub mod oplog;
pub mod package;
pub mod pulse;
pub mod redaction;
pub mod report;
pub mod rest_api;
pub mod scan;
pub mod scope;
pub mod scope_match;
pub mod search;
pub mod security;
pub mod taxonomy;
pub mod timeline;
pub mod today;
pub mod tokens;
pub mod totp;
pub mod trash;
pub mod views;

use std::{fmt, path::PathBuf, str::FromStr};

use leptos::prelude::*;
use sqlx::{
    SqlitePool,
    sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions},
};

#[derive(Clone)]
pub struct AppState {
    pub pool: SqlitePool,
    /// Uploaded evidence files, outside the web root.
    pub files_dir: PathBuf,
}

/// Opens (creating if needed) the SQLite database and applies migrations.
pub async fn connect(database_url: &str) -> Result<SqlitePool, Box<dyn std::error::Error>> {
    connect_with(SqliteConnectOptions::from_str(database_url)?).await
}

/// [`connect`] for a database file path (local workspaces), so the path is
/// never parsed as a URL.
pub async fn connect_file(
    path: &std::path::Path,
) -> Result<SqlitePool, Box<dyn std::error::Error>> {
    connect_with(SqliteConnectOptions::new().filename(path)).await
}

async fn connect_with(
    options: SqliteConnectOptions,
) -> Result<SqlitePool, Box<dyn std::error::Error>> {
    let options = options
        .create_if_missing(true)
        .foreign_keys(true)
        .journal_mode(SqliteJournalMode::Wal)
        // 16 MiB of pages kept in memory per connection (the default is 2 MiB),
        // so large engagements are read from disk less often.
        .pragma("cache_size", "-16384")
        // Sorting and search use memory, not temporary files.
        .pragma("temp_store", "memory");
    // `synchronous` stays at FULL on purpose: every commit reaches the disk
    // before it is reported as done. Packages sign the activity chain heads,
    // so a commit lost in a power cut after a package left this machine would
    // make the next package contradict the previous one.
    let db_file = options.get_filename().to_path_buf();
    let pool = SqlitePoolOptions::new()
        .max_connections(8)
        .connect_with(options)
        .await?;
    let migrator = sqlx::migrate!("./migrations");
    if let Some(backup) = backup_before_migrating(&pool, &migrator, &db_file).await? {
        println!(
            "backed up the database to {} before migrating",
            backup.display()
        );
    }
    migrator.run(&pool).await?;
    // Every database is an instance with its own key, and every activity
    // entry belongs to a hash chain (see backend::identity, backend::activity).
    let mut conn = pool.acquire().await?;
    identity::ensure(&mut conn)
        .await
        .map_err(|e| format!("could not set up the instance identity: {e}"))?;
    drop(conn);
    let sealed = activity::seal_legacy(&pool)
        .await
        .map_err(|e| format!("could not chain the activity log: {e}"))?;
    if sealed > 0 {
        println!("added {sealed} earlier activity entries to the hash chain");
    }
    Ok(pool)
}

/// Migrations change data and can't be undone, so an existing database is
/// copied to `<file>.before-<version>.bak` (a consistent `VACUUM INTO`
/// snapshot) before any pending migration runs. Returns the backup's path.
/// New and in-memory databases are not backed up.
async fn backup_before_migrating(
    pool: &SqlitePool,
    migrator: &sqlx::migrate::Migrator,
    db_file: &std::path::Path,
) -> Result<Option<PathBuf>, Box<dyn std::error::Error>> {
    let in_memory =
        db_file.as_os_str().is_empty() || db_file.to_string_lossy().contains(":memory:");
    let tracked: Option<(String,)> = sqlx::query_as(
        "SELECT name FROM sqlite_master WHERE type = 'table' AND name = '_sqlx_migrations'",
    )
    .fetch_optional(pool)
    .await?;
    if in_memory || tracked.is_none() {
        return Ok(None);
    }
    let applied: Vec<(i64,)> =
        sqlx::query_as("SELECT version FROM _sqlx_migrations WHERE success = 1")
            .fetch_all(pool)
            .await?;
    let Some(first_pending) = migrator
        .iter()
        .map(|m| m.version)
        .filter(|v| !applied.iter().any(|(a,)| a == v))
        .min()
    else {
        return Ok(None);
    };
    let mut name = db_file.as_os_str().to_owned();
    name.push(format!(".before-{first_pending:04}.bak"));
    let backup = PathBuf::from(name);
    if backup.exists() {
        // A retry after a failed start: keep the first, untouched copy.
        return Ok(Some(backup));
    }
    sqlx::query("VACUUM INTO ?")
        .bind(backup.to_string_lossy().into_owned())
        .execute(pool)
        .await?;
    Ok(Some(backup))
}

/// Errors shown to users. Database and I/O details are logged, never returned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AppError {
    Unauthorized,
    /// Also used when the user is not a member, so existence is not revealed.
    NotFound,
    Forbidden,
    Invalid(String),
    Internal,
}

impl AppError {
    pub fn invalid(msg: impl Into<String>) -> Self {
        Self::Invalid(msg.into())
    }

    pub fn status(&self) -> http::StatusCode {
        use http::StatusCode;
        match self {
            Self::Unauthorized => StatusCode::UNAUTHORIZED,
            Self::NotFound => StatusCode::NOT_FOUND,
            Self::Forbidden => StatusCode::FORBIDDEN,
            Self::Invalid(_) => StatusCode::BAD_REQUEST,
            Self::Internal => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }
}

impl fmt::Display for AppError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unauthorized => f.write_str(crate::model::MSG_UNAUTHORIZED),
            Self::NotFound => f.write_str(crate::model::MSG_NOT_FOUND),
            Self::Forbidden => f.write_str("Your role on this engagement does not allow that."),
            Self::Invalid(msg) => f.write_str(msg),
            Self::Internal => f.write_str(
                "RFWT could not finish that because of an internal error. Try again; if it keeps \
                 failing, tell whoever runs this RFWT what you were doing and when.",
            ),
        }
    }
}

impl From<sqlx::Error> for AppError {
    fn from(e: sqlx::Error) -> Self {
        if let sqlx::Error::RowNotFound = e {
            return Self::NotFound;
        }
        eprintln!("database error: {e}");
        Self::Internal
    }
}

impl From<std::io::Error> for AppError {
    fn from(e: std::io::Error) -> Self {
        eprintln!("file error: {e}");
        Self::Internal
    }
}

impl From<AppError> for ServerFnError {
    fn from(e: AppError) -> Self {
        if let Some(response) = use_context::<leptos_axum::ResponseOptions>() {
            response.set_status(e.status());
        }
        ServerFnError::new(e)
    }
}

pub fn state() -> Result<AppState, AppError> {
    use_context::<AppState>().ok_or_else(|| {
        eprintln!("AppState missing from server context");
        AppError::Internal
    })
}

pub fn is_unique_violation(e: &sqlx::Error) -> bool {
    matches!(e, sqlx::Error::Database(d) if d.is_unique_violation())
}

/// Trims a required text field and enforces a maximum length.
pub fn required(field: &str, value: &str, max: usize) -> Result<String, AppError> {
    let v = value.trim();
    if v.is_empty() {
        return Err(AppError::invalid(format!("{field} is required.")));
    }
    limit(field, v, max)
}

/// Enforces a maximum length (in bytes) on a free-text field.
pub fn limit(field: &str, value: &str, max: usize) -> Result<String, AppError> {
    if value.len() > max {
        return Err(AppError::invalid(format!("{field} is too long.")));
    }
    Ok(value.to_owned())
}

/// Accepts `YYYY-MM-DD`.
pub fn date(field: &str, value: &str) -> Result<String, AppError> {
    let v = value.trim();
    let b = v.as_bytes();
    let ok = b.len() == 10
        && b[4] == b'-'
        && b[7] == b'-'
        && b.iter()
            .enumerate()
            .all(|(i, c)| i == 4 || i == 7 || c.is_ascii_digit());
    if ok {
        Ok(v.to_owned())
    } else {
        Err(AppError::invalid(format!(
            "{field} must be a date (YYYY-MM-DD)."
        )))
    }
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_dates() {
        assert!(date("d", "2026-11-28").is_ok());
        assert!(date("d", "2026-1-28").is_err());
        assert!(date("d", "28/11/2026").is_err());
    }

    #[test]
    fn required_rejects_blank_and_long() {
        assert!(required("x", "   ", 10).is_err());
        assert!(required("x", "12345678901", 10).is_err());
        assert_eq!(required("x", " ok ", 10).unwrap(), "ok");
    }
}
