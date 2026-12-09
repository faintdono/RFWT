//! Server functions for live updates and finding assignees. Reading needs
//! membership; assigning needs the PM, an open engagement and an RFWT that is
//! not a field copy (the PM's RFWT owns assignments).

use leptos::prelude::*;

use crate::model::{Assignee, FindingAssignment};

#[cfg(feature = "ssr")]
use crate::backend::{
    self,
    auth::{self, Need},
};

/// A marker that changes whenever anything on the engagement is recorded in
/// its activity log. Pages poll it and reload their data when it changes.
#[server]
pub async fn engagement_pulse(id: i64) -> Result<String, ServerFnError> {
    let (state, user) = auth::require_user().await?;
    Ok(backend::pulse::pulse(&state.pool, &user, id).await?)
}

/// Who each assigned finding is assigned to.
#[server]
pub async fn list_assignments(id: i64) -> Result<Vec<FindingAssignment>, ServerFnError> {
    let (state, user) = auth::require_user().await?;
    auth::authorize(&state.pool, &user, id, Need::Read).await?;
    Ok(backend::assignee::list(&state.pool, id).await?)
}

/// Members a finding can be assigned to.
#[server]
pub async fn list_assignable(id: i64) -> Result<Vec<Assignee>, ServerFnError> {
    let (state, user) = auth::require_user().await?;
    auth::authorize(&state.pool, &user, id, Need::Read).await?;
    Ok(backend::assignee::assignable(&state.pool, id).await?)
}

/// Assigns a finding to the user with id `assignee`, or to nobody when it is
/// empty. `expected` is the assignee the form was shown with (empty for
/// nobody); a different current one means someone else changed it first.
#[server]
pub async fn set_assignee(
    id: i64,
    finding_id: i64,
    assignee: String,
    expected: String,
) -> Result<(), ServerFnError> {
    let (state, user) = auth::require_user().await?;
    auth::authorize(&state.pool, &user, id, Need::Manage).await?;
    let assignee = match assignee.trim() {
        "" => None,
        id => Some(
            id.parse::<i64>()
                .map_err(|_| backend::AppError::invalid("Choose a member from the list."))?,
        ),
    };
    backend::assignee::set(
        &state.pool,
        id,
        &user,
        finding_id,
        assignee,
        Some(&expected),
    )
    .await?;
    Ok(())
}
