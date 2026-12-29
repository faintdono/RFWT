//! What waits for the signed-in person on an engagement, as the counts
//! beside the entries of the engagement menu. Reading needs membership.

use leptos::prelude::*;
use serde::{Deserialize, Serialize};

#[cfg(feature = "ssr")]
use crate::backend::{
    self,
    auth::{self, Need},
};

/// How many things wait for one person on one engagement. A zero shows
/// nothing in the menu.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default, Serialize, Deserialize)]
pub struct Attention {
    /// PM's RFWT, for a PM: findings from field copies not reviewed yet.
    /// Field copy, for the pentester: own findings the PM asked to change.
    pub findings: i64,
    /// Evidence that is linked to no finding and no checklist item, for the
    /// people who can sort it.
    pub unsorted: i64,
    /// The length of the review list on the Handoff page, for the people
    /// who may use that page.
    pub handoff: i64,
}

/// The counts for engagement `id` and the person signed in.
#[server]
pub async fn attention_counts(id: i64) -> Result<Attention, ServerFnError> {
    let (state, user) = auth::require_user().await?;
    let role = auth::authorize(&state.pool, &user, id, Need::Read).await?;
    Ok(backend::attention::counts(&state.pool, id, role).await?)
}
