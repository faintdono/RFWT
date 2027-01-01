//! Server functions for the credential store. Seeing that entries exist
//! needs membership. Adding, changing and removing need a role that can
//! contribute and an open engagement, as for the infrastructure list.
//!
//! Reading a secret needs a role that can contribute, and works on a closed
//! engagement too: the pentesters who found a credential are the ones who
//! use it, and the report is often written after the engagement is closed.
//! A viewer sees which credentials exist and never their secrets.

// Server function arguments mirror form fields, and the client stubs `#[server]`
// generates don't inherit a per-function allow, so it is set for this module.
#![allow(clippy::too_many_arguments)]

use leptos::prelude::*;

use crate::model::CredentialStore;

#[cfg(feature = "ssr")]
use crate::backend::{
    self,
    auth::{self, Need},
    credentials::{Change, NewEntry, Refusal, Via, chosen_source},
};

/// The asset chosen in a form: empty for none.
#[cfg(feature = "ssr")]
fn chosen_asset(text: &str) -> Result<Option<i64>, backend::AppError> {
    let text = text.trim();
    if text.is_empty() {
        return Ok(None);
    }
    text.parse()
        .map(Some)
        .map_err(|_| backend::AppError::invalid("That asset is not on this engagement."))
}

/// The entries without their secrets, or `sealed: false` and nothing else
/// where this RFWT does not seal its secrets.
#[server]
pub async fn list_credentials(id: i64) -> Result<CredentialStore, ServerFnError> {
    let (state, user) = auth::require_user().await?;
    auth::authorize(&state.pool, &user, id, Need::Read).await?;
    Ok(backend::credentials::store(&state.pool, id).await?)
}

#[server]
pub async fn add_credential(
    id: i64,
    kind: String,
    system: String,
    #[server(default)] account: String,
    secret: String,
    #[server(default)] found: String,
    #[server(default)] status: String,
    #[server(default)] notes: String,
    #[server(default)] asset_id: String,
    #[server(default)] source: String,
) -> Result<(), ServerFnError> {
    let (state, user) = auth::require_user().await?;
    auth::authorize(&state.pool, &user, id, Need::Contribute).await?;
    let new = NewEntry {
        kind: &kind,
        system: &system,
        account: &account,
        secret: &secret,
        found: &found,
        status: &status,
        notes: &notes,
        asset_id: chosen_asset(&asset_id)?,
        source: chosen_source(&source)?,
    };
    backend::credentials::add(&state.pool, id, &user, new).await?;
    Ok(())
}

/// Saves the form of one entry. An empty `secret` keeps the stored one; an
/// empty `source` takes the link to where it was found off.
#[server]
pub async fn update_credential(
    id: i64,
    entry_id: i64,
    kind: String,
    system: String,
    #[server(default)] account: String,
    #[server(default)] secret: String,
    #[server(default)] found: String,
    status: String,
    #[server(default)] notes: String,
    #[server(default)] asset_id: String,
    #[server(default)] source: String,
) -> Result<(), ServerFnError> {
    let (state, user) = auth::require_user().await?;
    auth::authorize(&state.pool, &user, id, Need::Contribute).await?;
    let change = Change {
        kind: Some(&kind),
        system: Some(&system),
        account: Some(&account),
        secret: (!secret.is_empty()).then_some(secret.as_str()),
        found: Some(&found),
        status: Some(&status),
        notes: Some(&notes),
        asset_id: Some(chosen_asset(&asset_id)?),
        source: Some(chosen_source(&source)?),
    };
    Ok(backend::credentials::update(&state.pool, id, &user, entry_id, change).await?)
}

/// Changes only the status, from the row itself.
#[server]
pub async fn set_credential_status(
    id: i64,
    entry_id: i64,
    status: String,
) -> Result<(), ServerFnError> {
    let (state, user) = auth::require_user().await?;
    auth::authorize(&state.pool, &user, id, Need::Contribute).await?;
    let change = Change {
        status: Some(&status),
        ..Change::default()
    };
    Ok(backend::credentials::update(&state.pool, id, &user, entry_id, change).await?)
}

/// The secret of one entry, for a member who can contribute. Each call is
/// written to the activity log before the value is returned. Reading is not
/// a change, so this is not refused on a closed engagement. A viewer is
/// refused, and that is written to the activity log too.
#[server]
pub async fn reveal_credential(id: i64, entry_id: i64) -> Result<String, ServerFnError> {
    let (state, user) = auth::require_user().await?;
    let role = auth::authorize(&state.pool, &user, id, Need::Read).await?;
    if !role.can_contribute() {
        // The refusal stands whether or not it could be written down.
        let _ =
            backend::credentials::note_refused(&state.pool, id, &user, entry_id, Refusal::Viewer)
                .await;
        return Err(backend::AppError::Forbidden.into());
    }
    let secret = backend::credentials::reveal(&state.pool, id, &user, entry_id, Via::Page).await?;
    // The browser must not keep the answer.
    if let Some(response) = use_context::<leptos_axum::ResponseOptions>() {
        response.insert_header(
            http::header::CACHE_CONTROL,
            http::HeaderValue::from_static("no-store"),
        );
    }
    Ok(secret.to_string())
}

#[server]
pub async fn delete_credential(id: i64, entry_id: i64) -> Result<(), ServerFnError> {
    let (state, user) = auth::require_user().await?;
    auth::authorize(&state.pool, &user, id, Need::Contribute).await?;
    Ok(backend::credentials::delete(&state.pool, id, &user, entry_id).await?)
}
