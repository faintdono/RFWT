//! Server functions for redacting text evidence. Making or removing a
//! redaction needs a role that can contribute and an open engagement; the
//! original is returned only to a PM, or to the author of the redaction while
//! editing it. Rules live in `backend::redaction`.

use leptos::prelude::*;

use crate::model::{OriginalText, RedactionInfo};

#[cfg(feature = "ssr")]
use crate::{
    backend::{
        self, AppError,
        auth::{self, Need},
    },
    redact::Rules,
};

#[cfg(feature = "ssr")]
async fn run<T>(f: impl Future<Output = Result<T, AppError>>) -> Result<T, ServerFnError> {
    f.await.map_err(Into::into)
}

/// The original text of text evidence. For evidence with a redaction this is
/// "Show original" (PMs only, logged); with `editing` it also serves the
/// redaction dialog to the person who made the redaction.
#[server]
pub async fn get_original_evidence(
    id: i64,
    evidence_id: i64,
    #[server(default)] editing: bool,
) -> Result<OriginalText, ServerFnError> {
    run(async move {
        let (state, user) = auth::require_user().await?;
        let need = if editing {
            Need::Contribute
        } else {
            Need::Read
        };
        let role = auth::authorize(&state.pool, &user, id, need).await?;
        backend::redaction::original(
            &state.pool,
            id,
            &user,
            role.can_manage(),
            evidence_id,
            editing,
        )
        .await
    })
    .await
}

/// Makes the redacted copy from the original, or replaces the existing one.
/// `exact` holds one string to hide per line; `patterns` the keys of
/// built-in patterns, separated by commas.
#[server]
pub async fn save_redaction(
    id: i64,
    evidence_id: i64,
    #[server(default)] exact: String,
    #[server(default)] patterns: String,
) -> Result<RedactionInfo, ServerFnError> {
    run(async move {
        let (state, user) = auth::require_user().await?;
        let role = auth::authorize(&state.pool, &user, id, Need::Contribute).await?;
        let rules = Rules::parse(&exact, &patterns).map_err(AppError::invalid)?;
        backend::redaction::save(
            &state.pool,
            id,
            &user,
            role.can_manage(),
            evidence_id,
            &rules,
        )
        .await
    })
    .await
}

/// Removes the redacted copy; the original shows again.
#[server]
pub async fn remove_redaction(id: i64, evidence_id: i64) -> Result<(), ServerFnError> {
    run(async move {
        let (state, user) = auth::require_user().await?;
        let role = auth::authorize(&state.pool, &user, id, Need::Contribute).await?;
        backend::redaction::remove(&state.pool, id, &user, role.can_manage(), evidence_id).await?;
        // The file of a screenshot's redacted copy goes with it.
        backend::redaction::sweep(&state.pool, &state.files_dir).await
    })
    .await
}
