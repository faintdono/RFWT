//! Axum HTTP handlers for the bearer-token REST API (`/api/v1/*`) and the
//! MCP Streamable HTTP endpoint (`/mcp`).

use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Multipart, Path, Query, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, patch, post},
};
use rfwt_app::{
    backend::{
        AppError, AppState, assignee,
        files::max_attachment_bytes,
        mcp,
        rest_api::{
            self, AddAssetInput, AddCleanupInput, AddEvidenceInput, AddInfrastructureInput,
            AddOplogInput, AssetLinkInput, CreateFindingInput, UpdateChecklistItemInput,
            UpdateCleanupInput, UpdateFindingInput, UpdateInfrastructureInput,
        },
        tokens::authenticate_bearer,
    },
    model::EvidenceOwner,
};
use serde::Deserialize;
use serde_json::json;

use crate::ServerState;

pub fn router() -> Router<ServerState> {
    Router::new()
        .route("/api/v1/health", get(health))
        .route("/api/v1/engagements", get(list_engagements))
        .route("/api/v1/engagements/{id}", get(get_engagement))
        .route("/api/v1/engagements/{id}/export", get(export_json))
        .route("/api/v1/engagements/{id}/report.md", get(export_markdown))
        .route(
            "/api/v1/engagements/{id}/sysreptor.json",
            get(export_sysreptor),
        )
        .route(
            "/api/v1/engagements/{id}/findings",
            get(list_findings).post(create_finding),
        )
        .route(
            "/api/v1/engagements/{id}/findings/{finding_id}",
            get(get_finding).patch(update_finding),
        )
        .route(
            "/api/v1/engagements/{id}/findings/{finding_id}/evidence",
            post(add_finding_evidence),
        )
        .route(
            "/api/v1/engagements/{id}/findings/{finding_id}/files",
            post(add_finding_file).layer(DefaultBodyLimit::max(max_attachment_bytes() + 64 * 1024)),
        )
        .route(
            "/api/v1/engagements/{id}/findings/{finding_id}/assignee",
            get(get_finding_assignee).put(set_finding_assignee),
        )
        .route("/api/v1/engagements/{id}/scope", get(get_scope))
        .route(
            "/api/v1/engagements/{id}/assets",
            get(list_assets).post(add_asset),
        )
        .route(
            "/api/v1/engagements/{id}/assets/{asset_id}/links",
            post(link_asset).delete(unlink_asset),
        )
        .route(
            "/api/v1/engagements/{id}/infrastructure",
            get(list_infrastructure).post(add_infrastructure),
        )
        .route(
            "/api/v1/engagements/{id}/infrastructure/{item_id}",
            patch(update_infrastructure),
        )
        .route(
            "/api/v1/engagements/{id}/credentials",
            get(list_credentials).post(add_credential),
        )
        .route(
            "/api/v1/engagements/{id}/credentials/{credential_id}",
            patch(update_credential),
        )
        .route(
            "/api/v1/engagements/{id}/credentials/{credential_id}/secret",
            get(reveal_credential),
        )
        .route(
            "/api/v1/engagements/{id}/cleanup",
            get(list_cleanup).post(add_cleanup),
        )
        .route(
            "/api/v1/engagements/{id}/cleanup/{item_id}",
            patch(update_cleanup),
        )
        .route(
            "/api/v1/engagements/{id}/evidence/{evidence_id}/file",
            get(download_evidence),
        )
        .route("/api/v1/engagements/{id}/checklist", get(get_checklist))
        .route(
            "/api/v1/engagements/{id}/checklist/{item_id}",
            patch(update_checklist_item),
        )
        .route(
            "/api/v1/engagements/{id}/oplog",
            get(list_oplog).post(add_oplog),
        )
        .route(
            "/api/v1/engagements/{id}/oplog/import",
            // JSON escaping can double the size of the log inside the body.
            post(import_c2).layer(DefaultBodyLimit::max(
                2 * rfwt_app::backend::c2::MAX_C2_BYTES + 64 * 1024,
            )),
        )
        .route("/api/v1/engagements/{id}/activity", get(list_activity))
        .route("/api/v1/library", get(list_library))
        .route("/api/v1/search", get(search))
        .route("/api/v1/checklists", get(list_checklist_templates))
        .route("/api/v1/templates/export", get(export_templates))
        .route("/mcp", post(mcp_post).get(mcp_get).delete(mcp_delete))
}

fn api_error(err: AppError) -> Response {
    let status = err.status();
    let mut resp = (status, Json(json!({ "error": err.to_string() }))).into_response();
    if status == StatusCode::UNAUTHORIZED {
        resp.headers_mut().insert(
            header::WWW_AUTHENTICATE,
            HeaderValue::from_static("Bearer realm=\"rfwt\""),
        );
    }
    resp.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, no-store"),
    );
    resp
}

fn json_ok<T: serde::Serialize>(status: StatusCode, value: T) -> Response {
    let mut resp = (status, Json(value)).into_response();
    resp.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, no-store"),
    );
    resp
}

async fn auth(
    app: &AppState,
    headers: &HeaderMap,
) -> Result<rfwt_app::backend::tokens::AuthenticatedToken, AppError> {
    authenticate_bearer(&app.pool, headers).await
}

// REST API v1 handlers -------------------------------------------------------

async fn health(State(state): State<ServerState>, headers: HeaderMap) -> Response {
    match auth(&state.app, &headers).await {
        Ok(tok) => json_ok(StatusCode::OK, rest_api::token_info(&tok)),
        Err(e) => api_error(e),
    }
}

async fn list_engagements(State(state): State<ServerState>, headers: HeaderMap) -> Response {
    let result = async {
        let tok = auth(&state.app, &headers).await?;
        rest_api::list_engagements(&state.app.pool, &tok).await
    }
    .await;
    match result {
        Ok(v) => json_ok(StatusCode::OK, v),
        Err(e) => api_error(e),
    }
}

async fn get_engagement(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Response {
    let result = async {
        let tok = auth(&state.app, &headers).await?;
        rest_api::get_engagement(&state.app.pool, &tok, id).await
    }
    .await;
    match result {
        Ok(v) => json_ok(StatusCode::OK, v),
        Err(e) => api_error(e),
    }
}

async fn export_json(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Response {
    let result = async {
        let tok = auth(&state.app, &headers).await?;
        rest_api::export_engagement_json(&state.app.pool, &tok, id).await
    }
    .await;
    match result {
        Ok(v) => json_ok(StatusCode::OK, v),
        Err(e) => api_error(e),
    }
}

async fn export_sysreptor(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Response {
    let result = async {
        let tok = auth(&state.app, &headers).await?;
        rest_api::export_engagement_sysreptor(&state.app.pool, &tok, id).await
    }
    .await;
    match result {
        Ok(body) => (
            [
                (
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("application/json"),
                ),
                (
                    header::CACHE_CONTROL,
                    HeaderValue::from_static("private, no-store"),
                ),
            ],
            body,
        )
            .into_response(),
        Err(e) => api_error(e),
    }
}

async fn export_markdown(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Response {
    let result = async {
        let tok = auth(&state.app, &headers).await?;
        rest_api::export_engagement_markdown(&state.app.pool, &tok, id).await
    }
    .await;
    match result {
        Ok(md) => (
            [
                (
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("text/markdown; charset=utf-8"),
                ),
                (
                    header::CACHE_CONTROL,
                    HeaderValue::from_static("private, no-store"),
                ),
            ],
            md,
        )
            .into_response(),
        Err(e) => api_error(e),
    }
}

#[derive(Deserialize)]
struct FindingQuery {
    q: Option<String>,
    severity: Option<String>,
}

async fn list_findings(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
    Query(params): Query<FindingQuery>,
) -> Response {
    let result = async {
        let tok = auth(&state.app, &headers).await?;
        assignee::api_findings(
            &state.app.pool,
            &tok,
            id,
            params.q.as_deref(),
            params.severity.as_deref(),
        )
        .await
    }
    .await;
    match result {
        Ok(v) => json_ok(StatusCode::OK, v),
        Err(e) => api_error(e),
    }
}

async fn get_finding(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Path((id, finding_id)): Path<(i64, i64)>,
) -> Response {
    let result = async {
        let tok = auth(&state.app, &headers).await?;
        assignee::api_finding(&state.app.pool, &tok, id, finding_id).await
    }
    .await;
    match result {
        Ok(v) => json_ok(StatusCode::OK, v),
        Err(e) => api_error(e),
    }
}

async fn get_finding_assignee(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Path((id, finding_id)): Path<(i64, i64)>,
) -> Response {
    let result = async {
        let tok = auth(&state.app, &headers).await?;
        assignee::api_get(&state.app.pool, &tok, id, finding_id).await
    }
    .await;
    match result {
        Ok(v) => json_ok(StatusCode::OK, v),
        Err(e) => api_error(e),
    }
}

/// Body: `{"assignee": "username"}`, or `null` to clear.
async fn set_finding_assignee(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Path((id, finding_id)): Path<(i64, i64)>,
    Json(input): Json<assignee::SetAssigneeInput>,
) -> Response {
    let result = async {
        let tok = auth(&state.app, &headers).await?;
        assignee::api_set(&state.app.pool, &tok, id, finding_id, input).await
    }
    .await;
    match result {
        Ok(v) => json_ok(StatusCode::OK, v),
        Err(e) => api_error(e),
    }
}

async fn create_finding(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
    Json(input): Json<CreateFindingInput>,
) -> Response {
    let result = async {
        let tok = auth(&state.app, &headers).await?;
        rest_api::create_finding(&state.app.pool, &tok, id, input).await
    }
    .await;
    match result {
        Ok(v) => json_ok(StatusCode::CREATED, v),
        Err(e) => api_error(e),
    }
}

async fn update_finding(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Path((id, finding_id)): Path<(i64, i64)>,
    Json(input): Json<UpdateFindingInput>,
) -> Response {
    let result = async {
        let tok = auth(&state.app, &headers).await?;
        rest_api::update_finding(&state.app.pool, &tok, id, finding_id, input).await
    }
    .await;
    match result {
        Ok(v) => json_ok(StatusCode::OK, v),
        Err(e) => api_error(e),
    }
}

async fn add_finding_evidence(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Path((id, finding_id)): Path<(i64, i64)>,
    Json(input): Json<AddEvidenceInput>,
) -> Response {
    let result = async {
        let tok = auth(&state.app, &headers).await?;
        rest_api::add_text_evidence(
            &state.app.pool,
            &tok,
            id,
            EvidenceOwner::Finding(finding_id),
            input,
        )
        .await
    }
    .await;
    match result {
        Ok(v) => json_ok(StatusCode::CREATED, v),
        Err(e) => api_error(e),
    }
}

/// Multipart: `title` and `file`.
async fn add_finding_file(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Path((id, finding_id)): Path<(i64, i64)>,
    mut form: Multipart,
) -> Response {
    let result = async {
        // Authenticate before reading the body.
        let tok = auth(&state.app, &headers).await?;
        let bad = || AppError::invalid("Send multipart form data with a title and a file.");
        let (mut title, mut name, mut bytes) = (String::new(), String::new(), None);
        while let Some(field) = form.next_field().await.map_err(|_| bad())? {
            match field.name() {
                Some("title") => title = field.text().await.map_err(|_| bad())?,
                Some("file") => {
                    name = field.file_name().unwrap_or_default().to_owned();
                    bytes = Some(field.bytes().await.map_err(|_| bad())?);
                }
                _ => {}
            }
        }
        rest_api::add_file_evidence(
            &state.app.pool,
            &state.app.files_dir,
            &tok,
            id,
            EvidenceOwner::Finding(finding_id),
            &title,
            &name,
            &bytes.unwrap_or_default(),
        )
        .await
    }
    .await;
    match result {
        Ok(v) => json_ok(StatusCode::CREATED, v),
        Err(e) => api_error(e),
    }
}

async fn download_evidence(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Path((id, evidence_id)): Path<(i64, i64)>,
) -> Response {
    let result = async {
        let tok = auth(&state.app, &headers).await?;
        let file = rest_api::evidence_file(&state.app.pool, &tok, id, evidence_id).await?;
        crate::token_file_response(&state.app, evidence_id, file).await
    }
    .await;
    result.unwrap_or_else(api_error)
}

async fn get_checklist(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Response {
    let result = async {
        let tok = auth(&state.app, &headers).await?;
        rest_api::get_checklist(&state.app.pool, &tok, id).await
    }
    .await;
    match result {
        Ok(v) => json_ok(StatusCode::OK, v),
        Err(e) => api_error(e),
    }
}

async fn update_checklist_item(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Path((id, item_id)): Path<(i64, i64)>,
    Json(input): Json<UpdateChecklistItemInput>,
) -> Response {
    let result = async {
        let tok = auth(&state.app, &headers).await?;
        rest_api::update_checklist_item(&state.app.pool, &tok, id, item_id, input).await
    }
    .await;
    match result {
        Ok(()) => json_ok(StatusCode::OK, json!({ "ok": true, "item_id": item_id })),
        Err(e) => api_error(e),
    }
}

async fn list_oplog(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Response {
    let result = async {
        let tok = auth(&state.app, &headers).await?;
        rest_api::list_oplog(&state.app.pool, &tok, id).await
    }
    .await;
    match result {
        Ok(v) => json_ok(StatusCode::OK, v),
        Err(e) => api_error(e),
    }
}

async fn list_cleanup(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Response {
    let result = async {
        let tok = auth(&state.app, &headers).await?;
        rest_api::list_cleanup(&state.app.pool, &tok, id).await
    }
    .await;
    match result {
        Ok(v) => json_ok(StatusCode::OK, v),
        Err(e) => api_error(e),
    }
}

async fn add_cleanup(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
    Json(input): Json<AddCleanupInput>,
) -> Response {
    let result = async {
        let tok = auth(&state.app, &headers).await?;
        rest_api::add_cleanup(&state.app.pool, &tok, id, input).await
    }
    .await;
    match result {
        Ok(item) => json_ok(StatusCode::CREATED, json!({ "ok": true, "id": item })),
        Err(e) => api_error(e),
    }
}

async fn update_cleanup(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Path((id, item_id)): Path<(i64, i64)>,
    Json(input): Json<UpdateCleanupInput>,
) -> Response {
    let result = async {
        let tok = auth(&state.app, &headers).await?;
        rest_api::update_cleanup(&state.app.pool, &tok, id, item_id, input).await
    }
    .await;
    match result {
        Ok(()) => json_ok(StatusCode::OK, json!({ "ok": true })),
        Err(e) => api_error(e),
    }
}

async fn add_oplog(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
    Json(input): Json<AddOplogInput>,
) -> Response {
    let result = async {
        let tok = auth(&state.app, &headers).await?;
        rest_api::add_oplog_entry(&state.app.pool, &tok, id, input).await
    }
    .await;
    match result {
        Ok(entry_id) => json_ok(StatusCode::CREATED, json!({ "ok": true, "id": entry_id })),
        Err(e) => api_error(e),
    }
}

async fn import_c2(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
    Json(input): Json<rest_api::ImportC2Input>,
) -> Response {
    let result = async {
        let tok = auth(&state.app, &headers).await?;
        rest_api::import_c2(&state.app.pool, &tok, id, input).await
    }
    .await;
    match result {
        Ok(summary) => json_ok(StatusCode::OK, json!(summary)),
        Err(e) => api_error(e),
    }
}

#[derive(Deserialize)]
struct ActivityQuery {
    limit: Option<i64>,
}

async fn list_activity(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
    Query(params): Query<ActivityQuery>,
) -> Response {
    let result = async {
        let tok = auth(&state.app, &headers).await?;
        rest_api::list_activity(&state.app.pool, &tok, id, params.limit).await
    }
    .await;
    match result {
        Ok(v) => json_ok(StatusCode::OK, v),
        Err(e) => api_error(e),
    }
}

async fn list_library(State(state): State<ServerState>, headers: HeaderMap) -> Response {
    let result = async {
        let _tok = auth(&state.app, &headers).await?;
        rest_api::list_finding_library(&state.app.pool).await
    }
    .await;
    match result {
        Ok(v) => json_ok(StatusCode::OK, v),
        Err(e) => api_error(e),
    }
}

async fn list_checklist_templates(
    State(state): State<ServerState>,
    headers: HeaderMap,
) -> Response {
    let result = async {
        let _tok = auth(&state.app, &headers).await?;
        rest_api::list_checklist_templates(&state.app.pool).await
    }
    .await;
    match result {
        Ok(v) => json_ok(StatusCode::OK, v),
        Err(e) => api_error(e),
    }
}

#[derive(Deserialize)]
struct TemplatesQuery {
    /// `checklists` or `library` for those alone; both when left out.
    only: Option<String>,
}

/// The checklists and the finding library as a template bundle
/// (docs/templates.md): the text of the file, for any token, as listing them.
async fn export_templates(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Query(params): Query<TemplatesQuery>,
) -> Response {
    let result = async {
        let tok = auth(&state.app, &headers).await?;
        rest_api::export_templates(&state.app.pool, &tok, params.only.as_deref()).await
    }
    .await;
    match result {
        Ok(text) => (
            StatusCode::OK,
            [
                (header::CONTENT_TYPE, "application/json; charset=utf-8"),
                (header::CACHE_CONTROL, "private, no-store"),
            ],
            text,
        )
            .into_response(),
        Err(e) => api_error(e),
    }
}

// Search ---------------------------------------------------------------------

#[derive(Deserialize)]
struct SearchQuery {
    #[serde(default)]
    q: String,
}

async fn search(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Query(params): Query<SearchQuery>,
) -> Response {
    let result = async {
        let tok = auth(&state.app, &headers).await?;
        rfwt_app::backend::search::for_token(&state.app.pool, &tok, &params.q).await
    }
    .await;
    match result {
        Ok(v) => json_ok(StatusCode::OK, v),
        Err(e) => api_error(e),
    }
}

// MCP Streamable HTTP handlers -----------------------------------------------

/// `POST /mcp`: stateless MCP Streamable HTTP JSON-RPC 2.0 endpoint.
async fn mcp_post(State(state): State<ServerState>, headers: HeaderMap, body: String) -> Response {
    let tok = match auth(&state.app, &headers).await {
        Ok(t) => t,
        Err(e) => return api_error(e),
    };
    match mcp::handle_message(&state.app.pool, &tok, &body).await {
        Some(resp) => json_ok(StatusCode::OK, resp),
        None => StatusCode::ACCEPTED.into_response(),
    }
}

/// `GET /mcp`: per MCP Streamable HTTP spec, stateless servers without SSE
/// push return 405 Method Not Allowed.
async fn mcp_get() -> Response {
    (
        StatusCode::METHOD_NOT_ALLOWED,
        [(header::ALLOW, HeaderValue::from_static("POST, DELETE"))],
    )
        .into_response()
}

/// `DELETE /mcp`: stateless session teardown acknowledgement.
async fn mcp_delete() -> Response {
    StatusCode::OK.into_response()
}

// Scope ----------------------------------------------------------------

async fn get_scope(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Response {
    let result = async {
        let tok = auth(&state.app, &headers).await?;
        rest_api::get_scope(&state.app.pool, &tok, id).await
    }
    .await;
    match result {
        Ok(v) => json_ok(StatusCode::OK, v),
        Err(e) => api_error(e),
    }
}

// Assets ----------------------------------------------------------------

async fn list_assets(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Response {
    let result = async {
        let tok = auth(&state.app, &headers).await?;
        rest_api::list_assets(&state.app.pool, &tok, id).await
    }
    .await;
    match result {
        Ok(v) => json_ok(StatusCode::OK, v),
        Err(e) => api_error(e),
    }
}

async fn add_asset(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
    Json(input): Json<AddAssetInput>,
) -> Response {
    let result = async {
        let tok = auth(&state.app, &headers).await?;
        rest_api::add_asset(&state.app.pool, &tok, id, input).await
    }
    .await;
    match result {
        Ok(asset) => json_ok(StatusCode::CREATED, json!({ "ok": true, "id": asset })),
        Err(e) => api_error(e),
    }
}

/// POST links an asset to a finding, a piece of evidence or a log entry;
/// DELETE with the same body takes the link away.
async fn link_asset(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Path((id, asset_id)): Path<(i64, i64)>,
    Json(input): Json<AssetLinkInput>,
) -> Response {
    asset_link(state, headers, id, asset_id, input, true).await
}

async fn unlink_asset(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Path((id, asset_id)): Path<(i64, i64)>,
    Json(input): Json<AssetLinkInput>,
) -> Response {
    asset_link(state, headers, id, asset_id, input, false).await
}

async fn asset_link(
    state: ServerState,
    headers: HeaderMap,
    id: i64,
    asset_id: i64,
    input: AssetLinkInput,
    linked: bool,
) -> Response {
    let result = async {
        let tok = auth(&state.app, &headers).await?;
        rest_api::set_asset_link(&state.app.pool, &tok, id, asset_id, input, linked).await
    }
    .await;
    match result {
        Ok(()) => json_ok(StatusCode::OK, json!({ "ok": true })),
        Err(e) => api_error(e),
    }
}

// Infrastructure ---------------------------------------------------------

async fn list_infrastructure(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Response {
    let result = async {
        let tok = auth(&state.app, &headers).await?;
        rest_api::list_infrastructure(&state.app.pool, &tok, id).await
    }
    .await;
    match result {
        Ok(v) => json_ok(StatusCode::OK, v),
        Err(e) => api_error(e),
    }
}

async fn add_infrastructure(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
    Json(input): Json<AddInfrastructureInput>,
) -> Response {
    let result = async {
        let tok = auth(&state.app, &headers).await?;
        rest_api::add_infrastructure(&state.app.pool, &tok, id, input).await
    }
    .await;
    match result {
        Ok(item) => json_ok(StatusCode::CREATED, json!({ "ok": true, "id": item })),
        Err(e) => api_error(e),
    }
}

/// Changes the fields that are given, most often the status.
async fn update_infrastructure(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Path((id, item_id)): Path<(i64, i64)>,
    Json(input): Json<UpdateInfrastructureInput>,
) -> Response {
    let result = async {
        let tok = auth(&state.app, &headers).await?;
        rest_api::update_infrastructure(&state.app.pool, &tok, id, item_id, input).await
    }
    .await;
    match result {
        Ok(()) => json_ok(StatusCode::OK, json!({ "ok": true })),
        Err(e) => api_error(e),
    }
}

// Credentials --------------------------------------------------------------

/// The stored credentials without their secrets.
async fn list_credentials(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Response {
    let result = async {
        let tok = auth(&state.app, &headers).await?;
        rest_api::list_credentials(&state.app.pool, &tok, id).await
    }
    .await;
    match result {
        Ok(v) => json_ok(StatusCode::OK, v),
        Err(e) => api_error(e),
    }
}

/// The body is taken as plain JSON and read by `credential_input`, so a
/// body that does not fit is refused without quoting what was sent.
async fn add_credential(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
    Json(body): Json<serde_json::Value>,
) -> Response {
    let result = async {
        let tok = auth(&state.app, &headers).await?;
        let input = rest_api::credential_input(body)?;
        rest_api::add_credential(&state.app.pool, &tok, id, input).await
    }
    .await;
    match result {
        Ok(entry) => json_ok(StatusCode::CREATED, json!({ "ok": true, "id": entry })),
        Err(e) => api_error(e),
    }
}

/// Changes the fields that are given, most often the status.
async fn update_credential(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Path((id, credential_id)): Path<(i64, i64)>,
    Json(body): Json<serde_json::Value>,
) -> Response {
    let result = async {
        let tok = auth(&state.app, &headers).await?;
        let input = rest_api::credential_input(body)?;
        rest_api::update_credential(&state.app.pool, &tok, id, credential_id, input).await
    }
    .await;
    match result {
        Ok(()) => json_ok(StatusCode::OK, json!({ "ok": true })),
        Err(e) => api_error(e),
    }
}

/// The secret of one entry, for a token with the permission to read
/// secrets. Each read is written to the activity log.
async fn reveal_credential(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Path((id, credential_id)): Path<(i64, i64)>,
) -> Response {
    let result = async {
        let tok = auth(&state.app, &headers).await?;
        rest_api::reveal_credential(&state.app.pool, &tok, id, credential_id).await
    }
    .await;
    match result {
        Ok(secret) => json_ok(
            StatusCode::OK,
            json!({ "id": credential_id, "secret": secret.as_str() }),
        ),
        // Say which permission is missing, not that a role is.
        Err(AppError::Forbidden) => {
            let mut response = api_error(AppError::invalid(rest_api::MSG_TOKEN_SECRETS));
            *response.status_mut() = StatusCode::FORBIDDEN;
            response
        }
        Err(e) => api_error(e),
    }
}
