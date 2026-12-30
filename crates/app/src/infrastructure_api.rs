//! Server functions for the team's own infrastructure. Reading needs
//! membership; changing needs a role that can contribute and an open
//! engagement, as for assets.

// Server function arguments mirror form fields, and the client stubs `#[server]`
// generates don't inherit a per-function allow, so it is set for this module.
#![allow(clippy::too_many_arguments)]

use leptos::prelude::*;

use crate::model::{AssetRef, InfraItem};

#[cfg(feature = "ssr")]
use crate::backend::{
    self,
    auth::{self, Need},
    infrastructure::{Change, NewItem},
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

#[server]
pub async fn list_infrastructure(id: i64) -> Result<Vec<InfraItem>, ServerFnError> {
    let (state, user) = auth::require_user().await?;
    auth::authorize(&state.pool, &user, id, Need::Read).await?;
    Ok(backend::infrastructure::list(&state.pool, id).await?)
}

/// The engagement's assets by name, for the picker of the asset an implant
/// runs on.
#[server]
pub async fn infrastructure_assets(id: i64) -> Result<Vec<AssetRef>, ServerFnError> {
    let (state, user) = auth::require_user().await?;
    auth::authorize(&state.pool, &user, id, Need::Read).await?;
    Ok(backend::infrastructure::asset_choices(&state.pool, id).await?)
}

#[server]
pub async fn add_infrastructure(
    id: i64,
    kind: String,
    name: String,
    #[server(default)] address: String,
    #[server(default)] status: String,
    #[server(default)] notes: String,
    #[server(default)] asset_id: String,
) -> Result<(), ServerFnError> {
    let (state, user) = auth::require_user().await?;
    auth::authorize(&state.pool, &user, id, Need::Contribute).await?;
    let new = NewItem {
        kind: &kind,
        name: &name,
        address: &address,
        status: &status,
        notes: &notes,
        asset_id: chosen_asset(&asset_id)?,
    };
    backend::infrastructure::add(&state.pool, id, &user, new).await?;
    Ok(())
}

#[server]
pub async fn update_infrastructure(
    id: i64,
    item_id: i64,
    kind: String,
    name: String,
    #[server(default)] address: String,
    status: String,
    #[server(default)] notes: String,
    #[server(default)] asset_id: String,
) -> Result<(), ServerFnError> {
    let (state, user) = auth::require_user().await?;
    auth::authorize(&state.pool, &user, id, Need::Contribute).await?;
    let change = Change {
        kind: Some(&kind),
        name: Some(&name),
        address: Some(&address),
        status: Some(&status),
        notes: Some(&notes),
        asset_id: Some(chosen_asset(&asset_id)?),
    };
    Ok(backend::infrastructure::update(&state.pool, id, &user, item_id, change).await?)
}

/// Changes only the status, from the row itself.
#[server]
pub async fn set_infrastructure_status(
    id: i64,
    item_id: i64,
    status: String,
) -> Result<(), ServerFnError> {
    let (state, user) = auth::require_user().await?;
    auth::authorize(&state.pool, &user, id, Need::Contribute).await?;
    let change = Change {
        status: Some(&status),
        ..Change::default()
    };
    Ok(backend::infrastructure::update(&state.pool, id, &user, item_id, change).await?)
}

#[server]
pub async fn delete_infrastructure(id: i64, item_id: i64) -> Result<(), ServerFnError> {
    let (state, user) = auth::require_user().await?;
    auth::authorize(&state.pool, &user, id, Need::Contribute).await?;
    Ok(backend::infrastructure::delete(&state.pool, id, &user, item_id).await?)
}
