//! Server functions for CWE and MITRE ATT&CK ids on findings and operation log
//! entries. Reading needs membership; changing needs a contributing role on an
//! open engagement and a row that this RFWT owns. The forms that create or
//! edit a finding or create a log entry send their ids with the form itself
//! (see `api.rs`); these functions serve the pages that show them and change
//! the techniques of a log entry afterwards.

use leptos::prelude::*;

use crate::model::EngagementTaxonomy;

#[cfg(feature = "ssr")]
use crate::backend::{
    self, AppError,
    auth::{self, Need},
};

/// The ids of every finding and log entry on the engagement.
#[server]
pub async fn get_taxonomy(id: i64) -> Result<EngagementTaxonomy, ServerFnError> {
    let (state, user) = auth::require_user().await?;
    auth::authorize(&state.pool, &user, id, Need::Read).await?;
    Ok(backend::taxonomy::engagement(&state.pool, id).await?)
}

/// Replaces the ATT&CK techniques of a log entry. The operator who logged it
/// or a PM may change them, as for deleting an entry.
#[server]
pub async fn set_oplog_techniques(
    id: i64,
    entry_id: i64,
    attack: String,
) -> Result<(), ServerFnError> {
    let (state, user) = auth::require_user().await?;
    let role = auth::authorize(&state.pool, &user, id, Need::Contribute).await?;
    let found: Option<(Option<i64>,)> =
        sqlx::query_as("SELECT operator_id FROM oplog_entries WHERE id = ? AND engagement_id = ?")
            .bind(entry_id)
            .bind(id)
            .fetch_optional(&state.pool)
            .await
            .map_err(AppError::from)?;
    let (operator_id,) = found.ok_or(AppError::NotFound)?;
    if operator_id != Some(user.id) && !role.can_manage() {
        return Err(AppError::Forbidden.into());
    }
    auth::ensure_local(&state.pool, auth::Owned::Oplog, entry_id).await?;
    let tags = backend::taxonomy::parse("", &attack, "")?;
    backend::taxonomy::set_oplog(&state.pool, id, entry_id, &user, &tags).await?;
    Ok(())
}
