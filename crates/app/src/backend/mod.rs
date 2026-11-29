//! Server-only code: database, authentication, authorization and evidence files.

pub mod activity;
pub mod auth;
pub mod checklists;
pub mod files;
pub mod mcp;
pub mod oplog;
pub mod report;
pub mod rest_api;
pub mod security;
pub mod tokens;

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
    let options = SqliteConnectOptions::from_str(database_url)?
        .create_if_missing(true)
        .foreign_keys(true)
        .journal_mode(SqliteJournalMode::Wal);
    let pool = SqlitePoolOptions::new()
        .max_connections(8)
        .connect_with(options)
        .await?;
    sqlx::migrate!("./migrations").run(&pool).await?;
    Ok(pool)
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
            Self::Internal => f.write_str("Something went wrong. The server log has details."),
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
