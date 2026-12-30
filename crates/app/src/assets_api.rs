//! Server functions for the asset inventory. Reading needs membership;
//! changing needs a role that can contribute and an open engagement.

use leptos::prelude::*;

use crate::model::{Asset, AssetCandidate, AssetMatches, FindingAssets};

#[cfg(feature = "ssr")]
use crate::backend::{
    self,
    auth::{self, Need},
};

#[server]
pub async fn list_assets(id: i64) -> Result<Vec<Asset>, ServerFnError> {
    let (state, user) = auth::require_user().await?;
    auth::authorize(&state.pool, &user, id, Need::Read).await?;
    Ok(backend::assets::list(&state.pool, id).await?)
}

/// Which assets each finding and log entry mentions, for the chips.
#[server]
pub async fn get_asset_matches(id: i64) -> Result<AssetMatches, ServerFnError> {
    let (state, user) = auth::require_user().await?;
    auth::authorize(&state.pool, &user, id, Need::Read).await?;
    Ok(backend::assets::matches(&state.pool, id).await?)
}

#[server]
pub async fn get_finding_assets(id: i64, finding_id: i64) -> Result<FindingAssets, ServerFnError> {
    let (state, user) = auth::require_user().await?;
    auth::authorize(&state.pool, &user, id, Need::Read).await?;
    Ok(backend::assets::for_finding(&state.pool, id, finding_id).await?)
}

#[server]
pub async fn add_asset(
    id: i64,
    kind: String,
    name: String,
    #[server(default)] addresses: String,
    #[server(default)] notes: String,
) -> Result<(), ServerFnError> {
    let (state, user) = auth::require_user().await?;
    auth::authorize(&state.pool, &user, id, Need::Contribute).await?;
    backend::assets::add(&state.pool, id, &user, &kind, &name, &addresses, &notes).await?;
    Ok(())
}

#[server]
pub async fn update_asset(
    id: i64,
    asset_id: i64,
    kind: String,
    name: String,
    #[server(default)] addresses: String,
    #[server(default)] notes: String,
) -> Result<(), ServerFnError> {
    let (state, user) = auth::require_user().await?;
    auth::authorize(&state.pool, &user, id, Need::Contribute).await?;
    Ok(backend::assets::update(
        &state.pool,
        id,
        &user,
        asset_id,
        &kind,
        &name,
        &addresses,
        &notes,
    )
    .await?)
}

#[server]
pub async fn delete_asset(id: i64, asset_id: i64) -> Result<(), ServerFnError> {
    let (state, user) = auth::require_user().await?;
    auth::authorize(&state.pool, &user, id, Need::Contribute).await?;
    Ok(backend::assets::delete(&state.pool, id, &user, asset_id).await?)
}

#[server]
pub async fn link_asset(id: i64, finding_id: i64, asset_id: i64) -> Result<(), ServerFnError> {
    let (state, user) = auth::require_user().await?;
    auth::authorize(&state.pool, &user, id, Need::Contribute).await?;
    Ok(backend::assets::link(&state.pool, id, &user, finding_id, asset_id).await?)
}

#[server]
pub async fn unlink_asset(id: i64, finding_id: i64, asset_id: i64) -> Result<(), ServerFnError> {
    let (state, user) = auth::require_user().await?;
    auth::authorize(&state.pool, &user, id, Need::Contribute).await?;
    Ok(backend::assets::unlink(&state.pool, id, &user, finding_id, asset_id).await?)
}

/// What a person links to an asset besides a finding: `evidence` or `oplog`.
#[cfg(feature = "ssr")]
fn linked_row(kind: &str, row_id: i64) -> Result<backend::assets::Linked, backend::AppError> {
    match kind {
        "evidence" => Ok(backend::assets::Linked::Evidence(row_id)),
        "oplog" => Ok(backend::assets::Linked::Oplog(row_id)),
        _ => Err(backend::AppError::invalid("Unknown kind of row.")),
    }
}

/// Links a piece of evidence (`kind` "evidence") or a log entry ("oplog") to
/// an asset.
#[server]
pub async fn link_asset_row(
    id: i64,
    kind: String,
    row_id: i64,
    asset_id: i64,
) -> Result<(), ServerFnError> {
    let (state, user) = auth::require_user().await?;
    auth::authorize(&state.pool, &user, id, Need::Contribute).await?;
    let row = linked_row(&kind, row_id)?;
    Ok(backend::assets::link_row(&state.pool, id, &user, row, asset_id).await?)
}

#[server]
pub async fn unlink_asset_row(
    id: i64,
    kind: String,
    row_id: i64,
    asset_id: i64,
) -> Result<(), ServerFnError> {
    let (state, user) = auth::require_user().await?;
    auth::authorize(&state.pool, &user, id, Need::Contribute).await?;
    let row = linked_row(&kind, row_id)?;
    Ok(backend::assets::unlink_row(&state.pool, id, &user, row, asset_id).await?)
}

/// Targets and destinations that no asset covers yet.
#[server]
pub async fn asset_candidates(id: i64) -> Result<Vec<AssetCandidate>, ServerFnError> {
    let (state, user) = auth::require_user().await?;
    auth::authorize(&state.pool, &user, id, Need::Read).await?;
    Ok(backend::assets::candidates(&state.pool, id).await?)
}

/// Creates assets for the chosen candidate texts, one per line.
#[server]
pub async fn create_assets_from_targets(id: i64, chosen: String) -> Result<usize, ServerFnError> {
    let (state, user) = auth::require_user().await?;
    auth::authorize(&state.pool, &user, id, Need::Contribute).await?;
    Ok(backend::assets::create_from_targets(&state.pool, id, &user, &chosen).await?)
}
