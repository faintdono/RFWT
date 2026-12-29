//! Server functions that show what an action would do before it is done.

use leptos::prelude::*;
use serde::{Deserialize, Serialize};

use crate::model::TemplateItem;

#[cfg(feature = "ssr")]
use crate::backend::{
    self,
    auth::{self, Need},
};

/// What adding a checklist template to an engagement would add.
#[derive(Clone, PartialEq, Debug, Default, Serialize, Deserialize)]
pub struct TemplatePreview {
    /// The items that would be added, in checklist order.
    pub items: Vec<TemplateItem>,
    /// Items left out because the engagement already has their refs.
    pub skipped: i64,
}

/// The items `add_checklist_to_engagement` would add for this template.
/// PMs only, like the add itself. Changes nothing.
#[server]
pub async fn preview_checklist_template(
    id: i64,
    template_id: i64,
) -> Result<TemplatePreview, ServerFnError> {
    let (state, user) = auth::require_user().await?;
    auth::authorize(&state.pool, &user, id, Need::Manage).await?;
    let (items, skipped) =
        backend::checklists::template_preview(&state.pool, id, template_id).await?;
    Ok(TemplatePreview { items, skipped })
}
