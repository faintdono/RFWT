//! Server functions for the server log: what happened to this RFWT itself
//! (accounts, groups, API tokens, sealing, engagements created and deleted).
//! Administrators only. See `backend::server_log`.

use leptos::prelude::*;

use crate::model::ActivityEntry;

#[cfg(feature = "ssr")]
use crate::backend::{self, auth};

/// The kinds of entry the page filters by: label, and the prefixes of the
/// actions it covers (none means everything).
pub const SERVER_LOG_KINDS: [(&str, &[&str]); 8] = [
    ("All", &[]),
    ("Accounts", &["account."]),
    ("Groups", &["group."]),
    ("API tokens", &["token."]),
    ("Secrets", &["secrets."]),
    ("Engagements", &["engagement."]),
    ("Templates", &["templates."]),
    ("This log", &["log."]),
];

/// The server log, newest first, filtered: `show` is a label from
/// [`SERVER_LOG_KINDS`], `person` a name as the log has it, `from` and `to`
/// days (YYYY-MM-DD, UTC, both included). `before` pages to older entries.
#[server]
pub async fn list_server_log(
    #[server(default)] show: String,
    #[server(default)] person: String,
    #[server(default)] from: String,
    #[server(default)] to: String,
    before: Option<i64>,
) -> Result<Vec<ActivityEntry>, ServerFnError> {
    let (state, _) = auth::require_admin().await?;
    let filter = backend::timeline::ActivityFilter::parse_kinds(
        &SERVER_LOG_KINDS,
        &show,
        &person,
        &from,
        &to,
    )?;
    Ok(backend::server_log::list(&state.pool, &filter, before, backend::timeline::PAGE).await?)
}

/// Everyone and everything the server log names as having done something.
#[server]
pub async fn list_server_log_people() -> Result<Vec<String>, ServerFnError> {
    let (state, _) = auth::require_admin().await?;
    Ok(backend::server_log::people(&state.pool).await?)
}
