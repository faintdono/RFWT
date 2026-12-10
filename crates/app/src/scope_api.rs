//! Server functions for the Scope page. Reading needs membership; changing
//! needs the PM, an open engagement and an RFWT that is not a field copy.

use leptos::prelude::*;

use crate::model::RulesOfEngagement;

#[cfg(feature = "ssr")]
use crate::backend::{
    self,
    auth::{self, Need},
};

#[server]
pub async fn get_scope(id: i64) -> Result<RulesOfEngagement, ServerFnError> {
    let (state, user) = auth::require_user().await?;
    auth::authorize(&state.pool, &user, id, Need::Read).await?;
    Ok(backend::scope::get(&state.pool, id).await?)
}

#[server]
pub async fn add_scope_entry(
    id: i64,
    section: String,
    value: String,
    #[server(default)] detail: String,
    #[server(default)] note: String,
) -> Result<(), ServerFnError> {
    let (state, user) = auth::require_user().await?;
    auth::authorize(&state.pool, &user, id, Need::Manage).await?;
    backend::scope::add(&state.pool, id, &user, &section, &value, &detail, &note).await?;
    Ok(())
}

#[server]
pub async fn remove_scope_entry(id: i64, entry_id: i64) -> Result<(), ServerFnError> {
    let (state, user) = auth::require_user().await?;
    auth::authorize(&state.pool, &user, id, Need::Manage).await?;
    Ok(backend::scope::remove(&state.pool, id, &user, entry_id).await?)
}

#[server]
pub async fn save_scope_rules(id: i64, rules: String) -> Result<(), ServerFnError> {
    let (state, user) = auth::require_user().await?;
    auth::authorize(&state.pool, &user, id, Need::Manage).await?;
    Ok(backend::scope::set_rules(&state.pool, id, &user, &rules).await?)
}
