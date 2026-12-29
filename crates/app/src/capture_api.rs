//! Server functions for capturing evidence without leaving the page, and for
//! the Unsorted list it lands in (docs/adr/0004, part 3). Files are captured
//! through `POST /capture` (multipart) instead. Every function authenticates
//! the caller and checks their engagement role on the server.

use leptos::prelude::*;
use serde::{Deserialize, Serialize};

use crate::model::EvidenceKind;

#[cfg(feature = "ssr")]
use crate::backend::{
    auth::{self, Need},
    capture,
};

/// A finding to choose, in the capture box, the command box and Unsorted.
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct FindingOption {
    pub id: i64,
    pub title: String,
}

/// Where a captured item is now.
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub enum CapturePlace {
    /// Not attached to anything yet.
    Unsorted,
    Finding(FindingOption),
    /// Already on the engagement, on a checklist item only.
    Checklist,
}

/// The answer to a capture, from `capture_text` and from `POST /capture`.
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct CaptureSaved {
    pub evidence_id: i64,
    pub kind: EvidenceKind,
    /// The same content was already on the engagement; nothing was stored twice.
    pub reused: bool,
    pub place: CapturePlace,
}

/// One row of the Unsorted list. Text is cut to a preview on the server.
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct UnsortedItem {
    pub id: i64,
    pub kind: EvidenceKind,
    pub title: String,
    /// Start of the HTTP request or the tool output.
    pub text: String,
    /// Start of the HTTP response.
    pub text2: String,
    /// The text is longer than what is shown.
    pub cut: bool,
    /// A redacted copy exists, and the text above is that copy.
    pub redacted: bool,
    /// Uploaded file name as given by the uploader (display only).
    pub original_name: Option<String>,
    pub sha256: String,
    pub created_by: String,
    pub created_at: String,
    /// Written on another RFWT (arrived in a package): it can be attached
    /// here, but only its author can delete it.
    pub foreign: bool,
}

/// Captures pasted text as evidence: an HTTP request and response when it
/// looks like one, tool output otherwise. With no finding it goes to Unsorted.
#[server]
pub async fn capture_text(
    id: i64,
    title: String,
    text: String,
    #[server(default)] finding_id: Option<i64>,
) -> Result<CaptureSaved, ServerFnError> {
    let (state, user) = auth::require_user().await?;
    auth::authorize(&state.pool, &user, id, Need::Contribute).await?;
    Ok(capture::save_text(&state.pool, id, finding_id, &title, &text, &user).await?)
}

/// The engagement's findings, last changed first, to choose from.
#[server]
pub async fn capture_findings(id: i64) -> Result<Vec<FindingOption>, ServerFnError> {
    let (state, user) = auth::require_user().await?;
    auth::authorize(&state.pool, &user, id, Need::Read).await?;
    Ok(capture::findings(&state.pool, id).await?)
}

/// Evidence on the engagement that is not attached to anything, newest first.
#[server]
pub async fn list_unsorted(id: i64) -> Result<Vec<UnsortedItem>, ServerFnError> {
    let (state, user) = auth::require_user().await?;
    auth::authorize(&state.pool, &user, id, Need::Read).await?;
    Ok(capture::list_unsorted(&state.pool, id).await?)
}

/// Attaches evidence of this engagement to one of its findings.
#[server]
pub async fn attach_unsorted(
    id: i64,
    evidence_id: i64,
    finding_id: i64,
) -> Result<(), ServerFnError> {
    let (state, user) = auth::require_user().await?;
    auth::authorize(&state.pool, &user, id, Need::Contribute).await?;
    Ok(capture::attach(&state.pool, id, evidence_id, finding_id, &user).await?)
}

/// Deletes evidence that is still unsorted. Evidence attached to a finding or
/// a checklist item is deleted from there, by a PM.
#[server]
pub async fn delete_unsorted(id: i64, evidence_id: i64) -> Result<(), ServerFnError> {
    let (state, user) = auth::require_user().await?;
    auth::authorize(&state.pool, &user, id, Need::Contribute).await?;
    Ok(capture::delete_unsorted(&state.pool, &state.files_dir, id, evidence_id, &user).await?)
}
