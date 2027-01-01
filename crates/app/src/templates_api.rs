//! Server functions for template bundles: checklists and finding library
//! entries as one file, to carry between RFWTs or keep under version control.
//! Administrators only, as for editing them. See `backend::template_bundle`
//! and `docs/templates.md`.

use leptos::prelude::*;
use serde::{Deserialize, Serialize};

#[cfg(feature = "ssr")]
use crate::backend::{auth, server_log::Actor, template_bundle};

/// Largest bundle file that is read.
pub const MAX_BUNDLE_BYTES: usize = 4 * 1024 * 1024;

/// What to do with the items of a bundle that differ from what is here.
pub const ON_DIFFERENCE: [(&str, &str, &str); 3] = [
    (
        "keep",
        "Keep mine",
        "Leave what is here as it is. Only new items are added.",
    ),
    (
        "take",
        "Take the file's",
        "Replace the text of what is here with the file's. A checklist gets the file's list of items.",
    ),
    (
        "both",
        "Keep both",
        "Leave what is here and add the file's next to it, with \"(imported)\" after its name.",
    ),
];

/// How an item of a bundle compares with what is here.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum ItemState {
    /// Nothing here has its name.
    New,
    /// Here, and the same in every field.
    Identical,
    /// Here, with other content.
    Different,
}

/// One checklist or library entry of a bundle, compared with what is here.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct PreviewItem {
    /// The checklist's name or the entry's title, as the file has it.
    pub name: String,
    pub state: ItemState,
    /// For a different item: what differs, one phrase per field.
    pub differs: Vec<String>,
    /// For a different item: the name its copy gets with "Keep both".
    pub copy_name: String,
    /// That copy is already here, from an earlier import of the same content.
    pub copy_exists: bool,
}

/// What importing a bundle would do. Nothing is written to make it.
#[derive(Clone, PartialEq, Eq, Debug, Default, Serialize, Deserialize)]
pub struct BundlePreview {
    /// When the bundle was made and by which RFWT version, as the file says.
    pub created_at: String,
    pub rfwt_version: String,
    pub checklists: Vec<PreviewItem>,
    pub library: Vec<PreviewItem>,
}

/// What an import did to the checklists or to the library.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default, Serialize, Deserialize)]
pub struct ImportCounts {
    /// New here.
    pub added: usize,
    /// Different, and replaced with the file's.
    pub replaced: usize,
    /// Different, and the file's added next to it.
    pub copied: usize,
    /// Different, and left as it is.
    pub kept: usize,
    /// The same here already.
    pub unchanged: usize,
}

impl ImportCounts {
    /// Whether the import wrote anything.
    pub fn changed(&self) -> bool {
        self.added + self.replaced + self.copied > 0
    }

    /// "2 added, 1 replaced, 3 unchanged": only what is not zero.
    pub fn sentence(&self) -> String {
        let parts: Vec<String> = [
            (self.added, "added"),
            (self.replaced, "replaced"),
            (self.copied, "added as a copy"),
            (self.kept, "different and left as it is"),
            (self.unchanged, "unchanged"),
        ]
        .into_iter()
        .filter(|(n, _)| *n > 0)
        .map(|(n, what)| format!("{n} {what}"))
        .collect();
        if parts.is_empty() {
            "none in the file".to_owned()
        } else {
            parts.join(", ")
        }
    }
}

/// What an import did.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default, Serialize, Deserialize)]
pub struct ImportDone {
    pub checklists: ImportCounts,
    pub library: ImportCounts,
}

/// Compares a bundle file with the checklists and the library here.
#[server(endpoint = "templates_preview")]
pub async fn preview_templates(content: String) -> Result<BundlePreview, ServerFnError> {
    let (state, _) = auth::require_admin().await?;
    let bundle = template_bundle::parse(&content)?;
    Ok(template_bundle::preview(&state.pool, &bundle).await?)
}

/// Imports a bundle file. `on_difference` is a key of [`ON_DIFFERENCE`];
/// anything else is refused, and an empty value keeps what is here.
#[server(endpoint = "templates_apply")]
pub async fn apply_templates(
    content: String,
    #[server(default)] on_difference: String,
) -> Result<ImportDone, ServerFnError> {
    let (state, admin) = auth::require_admin().await?;
    let choice = template_bundle::Choice::from_key(&on_difference)?;
    let bundle = template_bundle::parse(&content)?;
    Ok(template_bundle::apply(&state.pool, &bundle, choice, Actor::Person(&admin)).await?)
}
