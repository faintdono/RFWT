//! RFWT HTTP server: the Axum router shared by the `rfwt-server` binary and
//! the integration tests.

// The release build of this crate monomorphizes every page's view type together;
// the deepest ones (finding detail, checklist rows) exceed rustc's default limit
// of 128 ("queries overflow the depth limit", E0275).
#![recursion_limit = "256"]

mod api_routes;
mod package_io;
pub mod setup;
pub mod workspace;

/// Site files built into the binary (see `build.rs`); empty unless the build
/// set `RFWT_EMBED_SITE`.
mod embedded_site {
    include!(concat!(env!("OUT_DIR"), "/embedded_site.rs"));
}

use axum::{
    Form, Router,
    body::Body,
    extract::{DefaultBodyLimit, Multipart, Path, Query, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Redirect, Response},
    routing::{get, post},
};
use leptos::prelude::*;
use leptos_axum::{LeptosRoutes, generate_route_list};
use rfwt_app::{
    App,
    backend::{
        AppError, AppState, activity,
        auth::{MSG_CLOSED, Need, authorize, user_from_headers},
        capture, checklists,
        files::{
            MAX_LOGO_BYTES, max_attachment_bytes, owner_engagement, store_brand_logo, store_upload,
        },
        redaction, report,
    },
    model::{EvidenceOwner, Region},
    shell,
};

/// Router state: Leptos options for rendering plus the app's database and file store.
#[derive(Clone)]
pub struct ServerState {
    leptos: LeptosOptions,
    pub(crate) app: AppState,
}

impl axum::extract::FromRef<ServerState> for LeptosOptions {
    fn from_ref(state: &ServerState) -> Self {
        state.leptos.clone()
    }
}

const FAVICON_SVG: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32"><rect width="32" height="32" rx="6" fill="#0b1120"/><rect x="9" y="9" width="14" height="14" rx="3" fill="#6aa2ff"/></svg>"##;

async fn favicon() -> Response {
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "image/svg+xml; charset=utf-8"),
            (header::CACHE_CONTROL, "public, max-age=86400"),
        ],
        FAVICON_SVG,
    )
        .into_response()
}

/// The whole HTTP application: pages, uploads, file downloads, exports,
/// REST API and MCP, wrapped in the security headers. Used by the binary and
/// A scan file or a C2 log travels inside a form-encoded server function
/// call, which can triple its size. Only these calls get the room.
async fn allow_scan_upload(
    mut request: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    if matches!(
        request.uri().path(),
        "/api/scan_preview"
            | "/api/scan_apply"
            | "/api/c2_preview"
            | "/api/c2_apply"
            // A template bundle is at most 4 MB and travels the same way.
            | "/api/templates_preview"
            | "/api/templates_apply"
    ) {
        DefaultBodyLimit::max(3 * rfwt_app::backend::scan::MAX_SCAN_BYTES + 64 * 1024)
            .apply(&mut request);
    }
    next.run(request).await
}

/// by the integration tests, so tests exercise the exact production router.
pub fn router(leptos_options: LeptosOptions, app: AppState) -> Router {
    router_with_setup(leptos_options, app, None)
}

/// [`router`], plus the first-run pages while a local workspace has no
/// account yet (see [`setup`]).
pub fn router_with_setup(
    leptos_options: LeptosOptions,
    app: AppState,
    setup: Option<std::sync::Arc<setup::Setup>>,
) -> Router {
    let setup_app = app.clone();
    let routes = generate_route_list(App);
    let state = ServerState {
        leptos: leptos_options.clone(),
        app: app.clone(),
    };

    // Site files: from `LEPTOS_SITE_ROOT` on disk when present (dev, and
    // every existing deployment), otherwise from the copy built into the
    // binary, if any.
    let pkg_on_disk = std::path::Path::new(&*leptos_options.site_root)
        .join(&*leptos_options.site_pkg_dir)
        .is_dir();
    let mut base = Router::new();
    if !pkg_on_disk && !embedded_site::FILES.is_empty() {
        base = base.route("/pkg/{*file}", get(embedded_asset));
    }

    let fallback_app = app.clone();
    let main = base
        // Headroom over the file limit for the other form fields and multipart framing.
        .route(
            "/upload",
            post(upload).layer(DefaultBodyLimit::max(max_attachment_bytes() + 64 * 1024)),
        )
        .route(
            "/capture",
            post(capture_file).layer(DefaultBodyLimit::max(max_attachment_bytes() + 64 * 1024)),
        )
        // The boxes to redact a screenshot with; the copy is made here.
        .route(
            "/redact-image",
            post(redact_image).layer(DefaultBodyLimit::max(64 * 1024)),
        )
        .route("/files/{id}", get(evidence_file))
        .route("/files/{id}/download", get(evidence_download))
        .route("/brand/logo", get(brand_logo_file))
        .route("/favicon.ico", get(favicon))
        .route("/favicon.svg", get(favicon))
        .route(
            "/admin/brand/logo",
            post(brand_logo_upload).layer(DefaultBodyLimit::max(MAX_LOGO_BYTES + 64 * 1024)),
        )
        .route(
            "/engagements/{id}/checklist/csv",
            get(engagement_checklist_csv),
        )
        .route("/checklists/{id}/csv", get(template_csv))
        .route("/admin/templates/export", post(templates_export))
        .route("/engagements/{id}/activity/csv", get(activity_csv))
        .route("/admin/activity/csv", get(server_log_csv))
        .route("/engagements/{id}/oplog/csv", get(oplog_csv))
        .route("/engagements/{id}/report.md", get(report_markdown))
        .route("/engagements/{id}/export.json", get(export_json))
        .route("/engagements/{id}/summary.md", get(summary_markdown))
        .route("/engagements/{id}/sysreptor.json", get(sysreptor_json))
        .route("/engagements/{id}/defenders.md", get(defenders_markdown))
        .route("/engagements/{id}/defenders.csv", get(defenders_csv))
        .route("/engagements/{id}/package", post(make_package))
        // No fixed body limit: the handler checks who asks before it reads
        // anything, then takes the file in pieces to disk and stops at the
        // package limit or when the disk runs low (see `package_io`).
        .route(
            "/engagements/{id}/package/import",
            post(import_package).layer(DefaultBodyLimit::disable()),
        )
        .merge(api_routes::router())
        .leptos_routes_with_context(
            &state,
            routes,
            move || {
                provide_context(app.clone());
                // Per-request nonce for the page CSP (see backend::security).
                leptos::nonce::provide_nonce();
            },
            {
                let leptos_options = leptos_options.clone();
                move || shell(leptos_options.clone())
            },
        )
        // Unknown URLs render the app's not-found page: same context and nonce.
        .fallback(leptos_axum::file_and_error_handler_with_context::<
            ServerState,
            _,
        >(
            {
                let app = fallback_app;
                move || {
                    provide_context(app.clone());
                    leptos::nonce::provide_nonce();
                }
            },
            shell,
        ))
        .layer(axum::middleware::from_fn(allow_scan_upload))
        .layer(axum::middleware::from_fn(security_headers))
        .with_state(state);
    match setup {
        None => main,
        Some(setup) => main
            .merge(setup::routes(setup.clone(), setup_app))
            .layer(axum::middleware::from_fn_with_state(setup, setup::gate)),
    }
}

/// Whether this binary carries the site files itself.
pub fn has_embedded_site() -> bool {
    !embedded_site::FILES.is_empty()
}

/// `GET /pkg/{file}`: a site file built into the binary.
///
/// Files are stored brotli-compressed and sent that way to every client that
/// accepts it. Each answer carries an `ETag` made from the file's hash, so a
/// browser that already has the file gets `304 Not Modified` and no body.
async fn embedded_asset(Path(file): Path<String>, request_headers: HeaderMap) -> Response {
    let wanted = format!("pkg/{file}");
    let Some((name, compressed, digest, raw_len)) =
        embedded_site::FILES.iter().find(|(n, ..)| *n == wanted)
    else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let content_type = match name.rsplit('.').next() {
        Some("js") => "text/javascript; charset=utf-8",
        Some("wasm") => "application/wasm",
        Some("css") => "text/css; charset=utf-8",
        _ => return StatusCode::NOT_FOUND.into_response(),
    };
    let header_text = |name: header::HeaderName| {
        request_headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
    };
    let brotli = accepts_brotli(header_text(header::ACCEPT_ENCODING));
    // The two encodings are different bytes, so they get different tags.
    let etag = if brotli {
        format!("\"{digest}-br\"")
    } else {
        format!("\"{digest}\"")
    };
    let mut headers = HeaderMap::new();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    // File names are not content-hashed: the browser asks each time and the
    // tag answers whether its copy is still current.
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    headers.insert(header::VARY, HeaderValue::from_static("Accept-Encoding"));
    if let Ok(value) = HeaderValue::from_str(&etag) {
        headers.insert(header::ETAG, value);
    }
    if etag_matches(header_text(header::IF_NONE_MATCH), &etag) {
        headers.remove(header::CONTENT_TYPE);
        return (StatusCode::NOT_MODIFIED, headers).into_response();
    }
    if brotli {
        headers.insert(header::CONTENT_ENCODING, HeaderValue::from_static("br"));
        return (headers, *compressed).into_response();
    }
    match decompressed(name, compressed, *raw_len) {
        Some(bytes) => (headers, bytes).into_response(),
        None => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

/// Whether an `Accept-Encoding` header allows brotli (`br` listed and not
/// refused with `q=0`).
fn accepts_brotli(accept_encoding: &str) -> bool {
    accept_encoding.split(',').any(|item| {
        let mut parts = item.split(';').map(str::trim);
        if !parts
            .next()
            .is_some_and(|coding| coding.eq_ignore_ascii_case("br"))
        {
            return false;
        }
        !parts.any(|param| {
            param
                .strip_prefix("q=")
                .or_else(|| param.strip_prefix("Q="))
                .and_then(|q| q.trim().parse::<f32>().ok())
                .is_some_and(|q| q <= 0.0)
        })
    })
}

/// Whether an `If-None-Match` header names this tag (or any tag, with `*`).
/// A weak tag (`W/"…"`) counts: this comparison is always the weak one.
fn etag_matches(if_none_match: &str, etag: &str) -> bool {
    if_none_match.split(',').map(str::trim).any(|candidate| {
        candidate == "*" || candidate.strip_prefix("W/").unwrap_or(candidate) == etag
    })
}

/// The original bytes of an embedded file, for a client that does not accept
/// brotli. Decompressed on first use and kept for the life of the process.
fn decompressed(
    name: &'static str,
    compressed: &'static [u8],
    raw_len: usize,
) -> Option<axum::body::Bytes> {
    use std::{
        collections::HashMap,
        sync::{Mutex, OnceLock},
    };
    static CACHE: OnceLock<Mutex<HashMap<&'static str, axum::body::Bytes>>> = OnceLock::new();
    let mut cache = CACHE
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Some(bytes) = cache.get(name) {
        return Some(bytes.clone());
    }
    let mut raw = Vec::with_capacity(raw_len);
    brotli_decompressor::BrotliDecompress(&mut &compressed[..], &mut raw).ok()?;
    if raw.len() != raw_len {
        return None;
    }
    let bytes = axum::body::Bytes::from(raw);
    cache.insert(name, bytes.clone());
    Some(bytes)
}

/// Baseline security headers on every response. Pages set their own nonce CSP;
/// anything else (server functions, files, CSV) gets a deny-all policy.
async fn security_headers(
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let mut response = next.run(request).await;
    let h = response.headers_mut();
    for (name, value) in [
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (header::X_FRAME_OPTIONS, "DENY"),
        (header::REFERRER_POLICY, "no-referrer"),
        (header::STRICT_TRANSPORT_SECURITY, "max-age=31536000"),
        (
            header::HeaderName::from_static("cross-origin-opener-policy"),
            "same-origin",
        ),
        (
            header::HeaderName::from_static("permissions-policy"),
            "camera=(), microphone=(), geolocation=()",
        ),
    ] {
        h.entry(name).or_insert(HeaderValue::from_static(value));
    }
    h.entry(header::CONTENT_SECURITY_POLICY)
        .or_insert(HeaderValue::from_static(
            "default-src 'none'; frame-ancestors 'none'",
        ));
    response
}

/// `POST /upload`: multipart screenshot upload from a finding or a checklist item.
/// Redirects back with `?upload=<code>` so the page can show the outcome.
async fn upload(
    State(state): State<ServerState>,
    headers: HeaderMap,
    mut form: Multipart,
) -> Response {
    let app = &state.app;
    let Ok(Some(user)) = user_from_headers(&app.pool, &headers).await else {
        return Redirect::to("/login").into_response();
    };

    let (mut finding_id, mut item_id, mut title, mut original_name, mut bytes) =
        (None, None, String::new(), String::new(), None);
    loop {
        match form.next_field().await {
            Ok(Some(field)) => match field.name() {
                Some("finding_id") => {
                    finding_id = field.text().await.ok().and_then(|v| v.parse::<i64>().ok())
                }
                Some("checklist_item_id") => {
                    item_id = field.text().await.ok().and_then(|v| v.parse::<i64>().ok())
                }
                Some("title") => title = field.text().await.unwrap_or_default(),
                Some("file") => {
                    original_name = field.file_name().unwrap_or_default().to_owned();
                    match field.bytes().await {
                        Ok(b) => bytes = Some(b),
                        Err(_) => return StatusCode::PAYLOAD_TOO_LARGE.into_response(),
                    }
                }
                // `id` (the engagement) is ignored: it is derived from the owner.
                _ => {}
            },
            Ok(None) => break,
            Err(_) => return StatusCode::BAD_REQUEST.into_response(),
        }
    }
    let owner = match (finding_id, item_id) {
        (Some(f), None) => EvidenceOwner::Finding(f),
        (None, Some(i)) => EvidenceOwner::ChecklistItem(i),
        _ => return StatusCode::BAD_REQUEST.into_response(),
    };

    // Authorize against the owner's real engagement, never a client-supplied ID.
    let engagement_id = match owner_engagement(&app.pool, owner).await {
        Ok(id) => id,
        Err(e) => return (e.status(), e.to_string()).into_response(),
    };
    let back = |code: &str| {
        let page = match owner {
            EvidenceOwner::Finding(f) => {
                format!("/engagements/{engagement_id}/findings/{f}?upload={code}")
            }
            // Reopen the same checklist item on return.
            EvidenceOwner::ChecklistItem(i) => {
                format!("/engagements/{engagement_id}/checklist?item={i}&upload={code}")
            }
        };
        Redirect::to(&page).into_response()
    };
    match authorize(&app.pool, &user, engagement_id, Need::Contribute).await {
        Ok(_) => {}
        Err(AppError::Forbidden) => return back("denied"),
        Err(AppError::Invalid(msg)) if msg == MSG_CLOSED => return back("closed"),
        Err(e) => return (e.status(), e.to_string()).into_response(),
    }

    let bytes = bytes.unwrap_or_default();
    let result = store_upload(
        &app.pool,
        &app.files_dir,
        engagement_id,
        owner,
        user.id,
        &title,
        &original_name,
        &bytes,
    )
    .await;
    if let Ok((kind, saved)) = &result {
        let owner_label = activity::owner_label(&app.pool, owner)
            .await
            .unwrap_or_default();
        let summary =
            activity::describe_evidence(kind.key(), title.trim(), &owner_label, &saved.sha256);
        let (action, verb) = if saved.reused {
            ("evidence.linked", "Linked existing")
        } else {
            ("evidence.added", "Uploaded")
        };
        let _ = activity::record(
            &app.pool,
            engagement_id,
            &user,
            action,
            format!("{verb} {summary}"),
        )
        .await;
    }
    back(match result {
        Ok((_, saved)) if saved.reused => "linked",
        Ok(_) => "ok",
        Err(AppError::Invalid(msg)) => match msg.as_str() {
            m if m.starts_with("File is larger") => "size",
            m if m.starts_with("Choose a file") => "empty",
            _ => "title",
        },
        Err(_) => "error",
    })
}

/// `POST /capture`: multipart file upload from the capture box, called by
/// the page's script and answered with JSON instead of a redirect. Fields:
/// `id` (the engagement), `title` (the file's name when empty), `file`, and
/// optionally `finding_id`. With no finding the file goes to the engagement's
/// Unsorted list. Same limits, type rules and activity entry as `/upload`.
async fn capture_file(
    State(state): State<ServerState>,
    headers: HeaderMap,
    mut form: Multipart,
) -> Response {
    let app = &state.app;
    let user = match user_from_headers(&app.pool, &headers).await {
        Ok(Some(user)) => user,
        Ok(None) => return fail(AppError::Unauthorized),
        Err(e) => return fail(e),
    };

    let (mut engagement_id, mut finding_id, mut title, mut original_name, mut bytes) =
        (None, None, String::new(), String::new(), None);
    loop {
        match form.next_field().await {
            Ok(Some(field)) => match field.name() {
                Some("id") => {
                    engagement_id = field.text().await.ok().and_then(|v| v.parse::<i64>().ok())
                }
                // Empty means no finding; anything else must be a number.
                Some("finding_id") => match field.text().await.as_deref().map(str::trim) {
                    Ok("") => {}
                    Ok(v) => match v.parse::<i64>() {
                        Ok(id) => finding_id = Some(id),
                        Err(_) => return StatusCode::BAD_REQUEST.into_response(),
                    },
                    Err(_) => return StatusCode::BAD_REQUEST.into_response(),
                },
                Some("title") => title = field.text().await.unwrap_or_default(),
                Some("file") => {
                    original_name = field.file_name().unwrap_or_default().to_owned();
                    match field.bytes().await {
                        Ok(b) => bytes = Some(b),
                        // 413 when the body is over the limit, else 400.
                        Err(e) => return e.status().into_response(),
                    }
                }
                _ => {}
            },
            Ok(None) => break,
            Err(e) => return e.status().into_response(),
        }
    }
    let Some(engagement_id) = engagement_id else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    // The role is checked on the engagement named in the form; a finding
    // from any other engagement is then refused as not found.
    if let Err(e) = authorize(&app.pool, &user, engagement_id, Need::Contribute).await {
        return fail(e);
    }
    match capture::save_file(
        &app.pool,
        &app.files_dir,
        engagement_id,
        finding_id,
        &title,
        &original_name,
        &bytes.unwrap_or_default(),
        &user,
    )
    .await
    {
        Ok(saved) => axum::Json(saved).into_response(),
        Err(e) => fail(e),
    }
}

/// `POST /redact-image`: redacts a screenshot, asked for by the page's
/// script and answered with JSON. Fields: `id` (the engagement),
/// `evidence_id`, `regions` (JSON: the boxes, in the original's pixels) and
/// `width` and `height` (the size the browser showed the screenshot at). The
/// server makes the copy from the stored original and these boxes; no image
/// is sent, and the original is not touched.
async fn redact_image(
    State(state): State<ServerState>,
    headers: HeaderMap,
    mut form: Multipart,
) -> Response {
    let app = &state.app;
    let user = match user_from_headers(&app.pool, &headers).await {
        Ok(Some(user)) => user,
        Ok(None) => return fail(AppError::Unauthorized),
        Err(e) => return fail(e),
    };
    let (mut engagement_id, mut evidence_id, mut regions) = (None, None, None);
    let (mut width, mut height) = (None, None);
    loop {
        match form.next_field().await {
            Ok(Some(field)) => match field.name() {
                Some("id") => {
                    engagement_id = field.text().await.ok().and_then(|v| v.parse::<i64>().ok())
                }
                Some("evidence_id") => {
                    evidence_id = field.text().await.ok().and_then(|v| v.parse::<i64>().ok())
                }
                Some("regions") => {
                    regions = field
                        .text()
                        .await
                        .ok()
                        .and_then(|v| serde_json::from_str::<Vec<Region>>(&v).ok())
                }
                Some("width") => {
                    width = field.text().await.ok().and_then(|v| v.parse::<u32>().ok())
                }
                Some("height") => {
                    height = field.text().await.ok().and_then(|v| v.parse::<u32>().ok())
                }
                _ => {}
            },
            Ok(None) => break,
            // 413 when the body is over the limit, else 400.
            Err(e) => return e.status().into_response(),
        }
    }
    let (Some(engagement_id), Some(evidence_id), Some(regions), Some(width), Some(height)) =
        (engagement_id, evidence_id, regions, width, height)
    else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    // The role is checked on the engagement named in the form; evidence of
    // any other engagement is then refused as not found.
    let role = match authorize(&app.pool, &user, engagement_id, Need::Contribute).await {
        Ok(role) => role,
        Err(e) => return fail(e),
    };
    match redaction::save_image(
        &app.pool,
        &app.files_dir,
        engagement_id,
        &user,
        role.can_manage(),
        evidence_id,
        &regions,
        Some((width, height)),
    )
    .await
    {
        Ok(info) => axum::Json(info).into_response(),
        Err(e) => fail(e),
    }
}

/// An error as its status and message, for a script to show.
fn fail(e: AppError) -> Response {
    (e.status(), e.to_string()).into_response()
}

/// A CSV download: UTF-8 with a byte order mark so spreadsheets read non-ASCII correctly.
fn csv_download(file_name: &str, csv: String) -> Response {
    // The byte-order mark makes spreadsheet apps read the file as UTF-8.
    download(
        "text/csv; charset=utf-8",
        file_name,
        format!("\u{feff}{csv}"),
    )
}

/// A private, uncached attachment.
fn download(content_type: &'static str, file_name: &str, body: String) -> Response {
    (
        [
            (header::CONTENT_TYPE, HeaderValue::from_static(content_type)),
            (
                header::CONTENT_DISPOSITION,
                HeaderValue::from_str(&attachment_header(0, file_name))
                    .unwrap_or_else(|_| HeaderValue::from_static("attachment")),
            ),
            (
                header::CACHE_CONTROL,
                HeaderValue::from_static("private, no-store"),
            ),
            (
                header::X_CONTENT_TYPE_OPTIONS,
                HeaderValue::from_static("nosniff"),
            ),
        ],
        body,
    )
        .into_response()
}

/// Lowercase file-name slug: letters and digits, words joined by hyphens.
fn slug(name: &str) -> String {
    let s: String = name
        .chars()
        .map(|c| {
            if c.is_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                ' '
            }
        })
        .collect();
    let s = s.split_whitespace().collect::<Vec<_>>().join("-");
    if s.is_empty() {
        "checklist".to_owned()
    } else {
        s
    }
}

/// `GET /engagements/{id}/checklist/csv`: checklist results, for members only.
async fn engagement_checklist_csv(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Response {
    let result = async {
        let app = &state.app;
        let user = user_from_headers(&app.pool, &headers)
            .await?
            .ok_or(AppError::Unauthorized)?;
        authorize(&app.pool, &user, id, Need::Read).await?;
        let (name,): (String,) = sqlx::query_as("SELECT name FROM engagements WHERE id = ?")
            .bind(id)
            .fetch_one(&app.pool)
            .await?;
        let csv = checklists::engagement_csv(&app.pool, id).await?;
        activity::record(
            &app.pool,
            id,
            &user,
            "export.checklist",
            "Exported the checklist results (CSV)",
        )
        .await?;
        Ok::<_, AppError>(csv_download(&format!("{}-checklist.csv", slug(&name)), csv))
    }
    .await;
    result.unwrap_or_else(|e| (e.status(), e.to_string()).into_response())
}

/// `GET /engagements/{id}/activity/csv`: the activity log, for members only.
/// The export itself is logged.
async fn activity_csv(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Response {
    let result = async {
        let app = &state.app;
        let user = user_from_headers(&app.pool, &headers)
            .await?
            .ok_or(AppError::Unauthorized)?;
        authorize(&app.pool, &user, id, Need::Read).await?;
        let (name,): (String,) = sqlx::query_as("SELECT name FROM engagements WHERE id = ?")
            .bind(id)
            .fetch_one(&app.pool)
            .await?;
        activity::record(
            &app.pool,
            id,
            &user,
            "export.activity",
            "Exported the activity log (CSV)",
        )
        .await?;
        let csv = activity::csv(&app.pool, id).await?;
        Ok::<_, AppError>(csv_download(&format!("{}-activity.csv", slug(&name)), csv))
    }
    .await;
    result.unwrap_or_else(|e| (e.status(), e.to_string()).into_response())
}

/// `GET /admin/activity/csv`: the server log, for administrators only. The
/// download itself is logged.
async fn server_log_csv(State(state): State<ServerState>, headers: HeaderMap) -> Response {
    use rfwt_app::backend::server_log::{self, Actor};
    let result = async {
        let app = &state.app;
        let user = user_from_headers(&app.pool, &headers)
            .await?
            .ok_or(AppError::Unauthorized)?;
        if !user.is_admin {
            return Err(AppError::Forbidden);
        }
        server_log::record(
            &app.pool,
            Actor::Person(&user),
            "log.exported",
            "Downloaded this log (CSV)",
        )
        .await?;
        let csv = server_log::csv(&app.pool).await?;
        Ok::<_, AppError>(csv_download("rfwt-server-log.csv", csv))
    }
    .await;
    result.unwrap_or_else(|e| (e.status(), e.to_string()).into_response())
}

/// `GET /engagements/{id}/report.md`: a Markdown report draft, for members.
async fn report_markdown(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Response {
    export(&state, &headers, id, Export::Markdown).await
}

/// `GET /engagements/{id}/export.json`: everything a report is built from.
async fn export_json(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Response {
    export(&state, &headers, id, Export::Json).await
}

/// `GET /engagements/{id}/sysreptor.json`: the findings as SysReptor's
/// `reptor finding` command reads them.
async fn sysreptor_json(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Response {
    export(&state, &headers, id, Export::SysReptor).await
}

/// `GET /engagements/{id}/summary.md`: the findings counted and listed, for
/// members. No write-ups and no evidence.
async fn summary_markdown(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Response {
    export(&state, &headers, id, Export::Summary).await
}

/// `GET /engagements/{id}/defenders.md`: the time line of logged actions and
/// the targets touched, for members to hand to the client's defenders.
async fn defenders_markdown(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Response {
    export(&state, &headers, id, Export::DefendersMarkdown).await
}

/// `GET /engagements/{id}/defenders.csv`: the same list as a spreadsheet.
async fn defenders_csv(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Response {
    export(&state, &headers, id, Export::DefendersCsv).await
}

enum Export {
    Json,
    Markdown,
    SysReptor,
    Summary,
    DefendersMarkdown,
    DefendersCsv,
}

/// Engagement exports for members. Every one leaves the application with
/// engagement data, so every one is logged.
async fn export(state: &ServerState, headers: &HeaderMap, id: i64, format: Export) -> Response {
    let result = async {
        let app = &state.app;
        let user = user_from_headers(&app.pool, headers)
            .await?
            .ok_or(AppError::Unauthorized)?;
        authorize(&app.pool, &user, id, Need::Read).await?;
        let data = report::collect(&app.pool, id).await?;
        let name = slug(&data.engagement.name);
        let (action, summary, response) = match format {
            Export::Json => (
                "export.json",
                "Exported the engagement (JSON)",
                download(
                    "application/json",
                    &format!("{name}-export.json"),
                    report::json(&data)?,
                ),
            ),
            Export::Markdown => (
                "export.report",
                "Exported a report draft (Markdown)",
                download(
                    "text/markdown; charset=utf-8",
                    &format!("{name}-report.md"),
                    report::markdown(&data),
                ),
            ),
            Export::SysReptor => (
                "export.sysreptor",
                "Exported the findings for SysReptor (JSON)",
                download(
                    "application/json",
                    &format!("{name}-sysreptor.json"),
                    report::sysreptor_json(&data)?,
                ),
            ),
            Export::Summary => (
                "export.summary",
                "Exported a summary of findings (Markdown)",
                download(
                    "text/markdown; charset=utf-8",
                    &format!("{name}-summary.md"),
                    report::summary_markdown(&data),
                ),
            ),
            Export::DefendersMarkdown => (
                "export.defenders",
                "Exported the list for the client's defenders (Markdown)",
                download(
                    "text/markdown; charset=utf-8",
                    &format!("{name}-defenders.md"),
                    report::defenders_markdown(&data),
                ),
            ),
            Export::DefendersCsv => (
                "export.defenders",
                "Exported the list for the client's defenders (CSV)",
                csv_download(
                    &format!("{name}-defenders.csv"),
                    report::defenders_csv(&data),
                ),
            ),
        };
        activity::record(&app.pool, id, &user, action, summary).await?;
        Ok::<_, AppError>(response)
    }
    .await;
    result.unwrap_or_else(|e| (e.status(), e.to_string()).into_response())
}

#[derive(serde::Deserialize)]
struct PackageForm {
    /// Empty unless the package is locked with a passphrase a person chose.
    #[serde(default)]
    passphrase: String,
    #[serde(default)]
    repeat: String,
    /// PM's RFWT: the pentester the file is for.
    #[serde(default)]
    user_id: Option<i64>,
    /// PM's RFWT: the handoff code shown for that person. Without it the
    /// file is an update for a person whose field copy has already answered.
    #[serde(default)]
    code: String,
    /// Present when ticked: include every evidence file, even those the
    /// receiver is known to hold (after it reported one missing).
    #[serde(default)]
    all_files: Option<String>,
    /// "final" on a field copy for the last return; anything else is a
    /// daily return there, and an issue package on the PM's RFWT.
    #[serde(default)]
    kind: String,
}

/// `POST /engagements/{id}/package`: on the PM's RFWT, a PM downloads an
/// issue package for a pentester who works offline; on a field copy, the
/// pentester downloads a return (or the final return) for the PM. Problems
/// redirect back to the Handoff page with `?package=<code>`.
async fn make_package(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
    Form(form): Form<PackageForm>,
) -> Response {
    use rfwt_app::backend::package::{
        self, KdfParams, Kind, PackageError, collect::Lock, crypto::MIN_PASSPHRASE, pairing,
    };

    let app = &state.app;
    let user = match user_from_headers(&app.pool, &headers).await {
        Ok(Some(u)) => u,
        _ => return Redirect::to("/login").into_response(),
    };
    let back = |code: &str| {
        Redirect::to(&format!("/engagements/{id}/handoff?package={code}")).into_response()
    };
    let field_copy: Result<Option<(bool,)>, _> =
        sqlx::query_as("SELECT managed_by IS NOT NULL FROM engagements WHERE id = ?")
            .bind(id)
            .fetch_optional(&app.pool)
            .await;
    let field_copy = match field_copy {
        Ok(Some((f,))) => f,
        Ok(None) => return (StatusCode::NOT_FOUND, "Not found").into_response(),
        Err(e) => {
            eprintln!("package: {e}");
            return back("error");
        }
    };
    let (kind, need) = match (field_copy, form.kind.as_str()) {
        (false, _) => (Kind::Issue, Need::ManageEngagement),
        (true, "final") => (Kind::Final, Need::Contribute),
        (true, _) => (Kind::Return, Need::Contribute),
    };
    // A field copy is read-only after its final return, but that return may
    // have to be made again (the PM's RFWT reported a missing file): a
    // contributor may repeat it, and nothing else.
    let resend_final = field_copy
        && kind == Kind::Final
        && matches!(
            sqlx::query_as::<_, (Option<String>,)>(
                "SELECT handoff_state FROM engagements WHERE id = ?"
            )
            .bind(id)
            .fetch_one(&app.pool)
            .await,
            Ok((Some(state),)) if state == "returned"
        );
    let allowed = if resend_final {
        authorize(&app.pool, &user, id, Need::Read)
            .await
            .map(|role| role.can_contribute())
    } else {
        authorize(&app.pool, &user, id, need).await.map(|_| true)
    };
    match allowed {
        Ok(true) => {}
        Ok(false) => return (StatusCode::FORBIDDEN, "Forbidden").into_response(),
        Err(e) => return (e.status(), e.to_string()).into_response(),
    }
    // How the file is locked. A field copy encrypts returns to the PM's key.
    // The PM's RFWT hands off to one person with a generated code, and later
    // encrypts to that person's field copy. A chosen passphrase still works.
    let code;
    let lock = if field_copy && form.passphrase.is_empty() {
        Lock::Manager
    } else if let (false, Some(user_id)) = (field_copy, form.user_id) {
        if form.code.trim().is_empty() {
            Lock::Person { user_id }
        } else {
            let Some(canonical) = pairing::canonical_code(&form.code) else {
                return back("code");
            };
            code = canonical;
            Lock::Handoff {
                code: &code,
                params: KdfParams::RECOMMENDED,
                user_id,
            }
        }
    } else {
        if form.passphrase.chars().count() < MIN_PASSPHRASE {
            return back("short");
        }
        if form.passphrase != form.repeat {
            return back("mismatch");
        }
        Lock::Passphrase {
            passphrase: &form.passphrase,
            params: KdfParams::RECOMMENDED,
        }
    };
    let for_person = matches!(lock, Lock::Person { .. } | Lock::Handoff { .. });
    if kind == Kind::Issue {
        let pentesters: Result<(i64,), _> = sqlx::query_as(
            "SELECT COUNT(*) FROM members WHERE engagement_id = ? AND role = 'pentester'",
        )
        .bind(id)
        .fetch_one(&app.pool)
        .await;
        match pentesters {
            Ok((0,)) => return back("no-pentester"),
            Ok(_) => {}
            Err(e) => {
                eprintln!("package: {e}");
                return back("error");
            }
        }
    }
    // Recorded and signed here; the evidence files of a package written in
    // pieces are read while the response is sent.
    let built = match package::collect::prepare(
        &app.pool,
        &app.files_dir,
        id,
        kind,
        lock,
        form.all_files.is_some(),
    )
    .await
    {
        Ok(b) => b,
        Err(PackageError::Invalid(msg)) if msg == package::collect::MSG_UNCONFIRMED_PM => {
            return back("unconfirmed");
        }
        // A chosen passphrase must not look like a handoff code.
        Err(PackageError::Invalid(msg)) if !for_person && !field_copy => {
            eprintln!("{} package for engagement {id}: {msg}", kind.key());
            return back("passphrase-shape");
        }
        // For example: an update asked for a person who has not answered yet.
        Err(PackageError::Invalid(msg)) if for_person => {
            eprintln!("{} package for engagement {id}: {msg}", kind.key());
            return back("person");
        }
        Err(e) => {
            eprintln!("{} package for engagement {id}: {e}", kind.key());
            return back("error");
        }
    };
    let (action, what) = match kind {
        Kind::Issue => ("package.issued", "issue package"),
        Kind::Return => ("package.returned", "return package"),
        Kind::Final => ("package.returned", "final return package"),
    };
    let _ = activity::record(
        &app.pool,
        id,
        &user,
        action,
        &format!(
            "Downloaded {what} #{} ({})",
            built.manifest().seq,
            &built.id()[..16]
        ),
    )
    .await;
    // The name says what the file is and who it is for or from.
    let who = match (kind, form.user_id) {
        (Kind::Issue, Some(user_id)) if for_person => {
            sqlx::query_as::<_, (String,)>("SELECT username FROM users WHERE id = ?")
                .bind(user_id)
                .fetch_optional(&app.pool)
                .await
                .ok()
                .flatten()
                .map(|(username,)| username)
        }
        (Kind::Issue, _) => None,
        _ => Some(user.username.clone()),
    };
    let name = format!(
        "{}-{}-{}{}.{}",
        slug(&built.manifest().engagement_name),
        match (for_person, form.code.trim().is_empty()) {
            (true, false) => "handoff",
            (true, true) => "update",
            (false, _) => kind.key(),
        },
        built.manifest().seq,
        who.map(|w| format!("-{}", slug(&w))).unwrap_or_default(),
        package::EXTENSION
    );
    // The exact length is known before the first byte, also for a package
    // that is produced while it is sent: a download that breaks off is then
    // seen as incomplete by the browser.
    let length = package_io::body_len(&built);
    let what = format!("{what} #{} of engagement {id}", built.manifest().seq);
    (
        [
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/octet-stream"),
            ),
            (
                header::CONTENT_DISPOSITION,
                HeaderValue::from_str(&attachment_header(0, &name))
                    .unwrap_or_else(|_| HeaderValue::from_static("attachment")),
            ),
            (
                header::CACHE_CONTROL,
                HeaderValue::from_static("private, no-store"),
            ),
            (header::CONTENT_LENGTH, HeaderValue::from(length)),
        ],
        package_io::body(built, what),
    )
        .into_response()
}

/// `POST /engagements/{id}/package/import`: a return from a field copy (PMs,
/// on the PM's RFWT) or a newer issue package from the PM (the pentester, on
/// a field copy). Multipart: `file`, `passphrase`, and `fingerprint` once the
/// user confirmed a new sender's fingerprint. Redirects back to the Handoff
/// page with `?import=<code>` (and `&fp=<fingerprint>` to confirm one, or
/// `&receipt=<user id>` when a receipt can be sent back to that person).
///
/// The route has no fixed body limit, so the order here matters: who asks
/// and what they may do is settled before anything of the body is read; the
/// file then goes to disk as it arrives, up to the package limit
/// (`RFWT_MAX_PACKAGE_GB`) and only while enough disk is free; one upload
/// runs for an engagement at a time. The uploaded file and what is unpacked
/// from it are removed when this returns, whatever the outcome.
async fn import_package(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
    mut form: Multipart,
) -> Response {
    use rfwt_app::backend::package::{self, PackageError, import};

    let app = &state.app;
    let user = match user_from_headers(&app.pool, &headers).await {
        Ok(Some(u)) => u,
        _ => return Redirect::to("/login").into_response(),
    };
    let back = |code: &str| {
        Redirect::to(&format!("/engagements/{id}/handoff?import={code}")).into_response()
    };
    let local: Result<Option<(String, bool)>, _> = sqlx::query_as(
        "SELECT uuid, managed_by IS NOT NULL FROM engagements WHERE id = ? AND deleted_at IS NULL",
    )
    .bind(id)
    .fetch_optional(&app.pool)
    .await;
    let (uuid, field_copy) = match local {
        Ok(Some(row)) => row,
        Ok(None) => return (StatusCode::NOT_FOUND, "Not found").into_response(),
        Err(e) => {
            eprintln!("import: {e}");
            return back("error");
        }
    };
    // PMs import returns; on a field copy the pentester imports the PM's
    // update (allowed after the final return too: that is how it reopens).
    let allowed = match authorize(&app.pool, &user, id, Need::Read).await {
        Ok(role) if field_copy => role.can_contribute(),
        Ok(_) => authorize(&app.pool, &user, id, Need::ManageEngagement)
            .await
            .is_ok(),
        Err(e) => return (e.status(), e.to_string()).into_response(),
    };
    if !allowed {
        return (StatusCode::FORBIDDEN, "Forbidden").into_response();
    }
    // From here the person may import into this engagement. Nothing of the
    // body was read so far.
    let Some(_turn) = package_io::Turn::take(id) else {
        return back("busy");
    };
    let limit = package_io::upload_limit();
    let refused = |why: package_io::Refused| {
        back(match why {
            package_io::Refused::TooLarge => "too-large",
            package_io::Refused::DiskFull => "disk-full",
            package_io::Refused::Failed => "upload",
        })
    };
    if let Err(why) = package_io::admit(&app.files_dir, package_io::declared_len(&headers), limit) {
        return refused(why);
    }

    let (mut upload, mut passphrase, mut fingerprint) = (None, String::new(), String::new());
    // Set by the "Preview" button: report what the file would change, import nothing.
    let mut preview_only = false;
    loop {
        match form.next_field().await {
            Ok(Some(field)) => match field.name() {
                Some("file") => match package_io::receive(field, &app.files_dir, limit).await {
                    Ok(received) => upload = Some(received),
                    Err(why) => return refused(why),
                },
                Some("passphrase") => passphrase = field.text().await.unwrap_or_default(),
                Some("fingerprint") => fingerprint = field.text().await.unwrap_or_default(),
                Some("preview") => {
                    preview_only = !field.text().await.unwrap_or_default().is_empty()
                }
                _ => {}
            },
            Ok(None) => break,
            Err(_) => return back("upload"),
        }
    }
    let Some(upload) = upload.filter(|u| u.len > 0) else {
        return back("no-file");
    };
    // A file encrypted to this RFWT's key needs nothing typed; one locked
    // with a code or a passphrase needs that. A package written in pieces is
    // read piece by piece, and its evidence files are unpacked beside the
    // upload and checked; nothing of them is evidence yet.
    let path = upload.path();
    let opened = match package::file_mode(&path) {
        Ok(package::crypto::Mode::Key) => {
            let key = async {
                let mut conn = app.pool.acquire().await.ok()?;
                package::collect::signing_key(&mut conn).await.ok()
            }
            .await;
            let Some(key) = key else {
                return back("error");
            };
            package::open_file(&path, package::Unlock::Key(&key), &app.files_dir)
        }
        Ok(package::crypto::Mode::Passphrase) => {
            if passphrase.trim().is_empty() {
                return back("needs-passphrase");
            }
            // A handoff code is accepted however it was typed.
            package::open_file_typed(&path, &passphrase, &app.files_dir)
        }
        Err(e) => Err(e),
    };
    // The encrypted upload is not needed again: its room on disk is free
    // before the import starts.
    drop(upload);
    let opened = match opened {
        Ok(o) => o,
        Err(PackageError::WrongPassphraseOrDamaged) => return back("passphrase"),
        Err(PackageError::Format(_)) => return back("format"),
        Err(PackageError::Invalid(m)) if m == package::disk::MSG_DISK_FULL => {
            return back("disk-full");
        }
        Err(PackageError::Invalid(m)) => {
            eprintln!("import into engagement {id}: {m}");
            return back("not-for-this");
        }
        Err(e) => {
            eprintln!("import into engagement {id}: {e}");
            return back("tampered");
        }
    };
    if opened.manifest.engagement_uuid != uuid {
        return back("other-engagement");
    }
    let confirmed = fingerprint.trim() == opened.manifest.signer.instance_id;
    if preview_only {
        // The same checks as an import, in a transaction that is rolled back.
        return match import::preview(&app.pool, &app.files_dir, &opened, confirmed).await {
            Ok(preview) => {
                let mut what = preview.changes.to_string();
                for finding in &preview.findings {
                    what.push_str(if finding.added {
                        "; new: "
                    } else {
                        "; changed: "
                    });
                    what.push_str(&finding.title);
                }
                // Kept short enough for an address; the page shows it as text.
                let what: String = what.chars().take(1_200).collect();
                let query = rfwt_app::views_api::build_query([
                    ("import", "preview"),
                    ("what", what.as_str()),
                ]);
                Redirect::to(&format!("/engagements/{id}/handoff?{query}")).into_response()
            }
            Err(PackageError::Unconfirmed(fp)) => {
                Redirect::to(&format!("/engagements/{id}/handoff?import=confirm&fp={fp}"))
                    .into_response()
            }
            Err(e) => {
                eprintln!("preview for engagement {id}: {e}");
                back(match e {
                    PackageError::MissingFile(_) => "missing-file",
                    PackageError::Rejected(m) if m == import::MSG_RETIRED => "retired",
                    PackageError::Rejected(_) => "rejected",
                    PackageError::Invalid(_) => "invalid",
                    _ => "error",
                })
            }
        };
    }
    match import::apply(&app.pool, &app.files_dir, &opened, confirmed).await {
        Ok(applied) => {
            let _ = activity::record(
                &app.pool,
                id,
                &user,
                "package.imported",
                &format!(
                    "Imported {} package #{}: {}",
                    applied.kind.key(),
                    applied.seq,
                    applied.changes
                ),
            )
            .await;
            // After a return that carried evidence files, the page offers a
            // receipt for the person whose field copy sent it.
            match applied.receipt_for {
                Some(person) => Redirect::to(&format!(
                    "/engagements/{id}/handoff?import=ok&receipt={person}"
                ))
                .into_response(),
                None => back("ok"),
            }
        }
        Err(PackageError::Unconfirmed(fp)) => {
            Redirect::to(&format!("/engagements/{id}/handoff?import=confirm&fp={fp}"))
                .into_response()
        }
        Err(e) => {
            eprintln!("import into engagement {id}: {e}");
            back(match e {
                // The sender left out a file this RFWT turned out not to have.
                PackageError::MissingFile(_) => "missing-file",
                // A field copy that a newer handoff replaced.
                PackageError::Rejected(m) if m == import::MSG_RETIRED => "retired",
                PackageError::Rejected(_) => "rejected",
                PackageError::Invalid(m) if m == package::disk::MSG_DISK_FULL => "disk-full",
                PackageError::Invalid(_) => "invalid",
                _ => "error",
            })
        }
    }
}

/// `GET /engagements/{id}/oplog/csv`: the operation log, for members only.
async fn oplog_csv(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Response {
    let result = async {
        let app = &state.app;
        let user = user_from_headers(&app.pool, &headers)
            .await?
            .ok_or(AppError::Unauthorized)?;
        authorize(&app.pool, &user, id, Need::Read).await?;
        let (name,): (String,) = sqlx::query_as("SELECT name FROM engagements WHERE id = ?")
            .bind(id)
            .fetch_one(&app.pool)
            .await?;
        activity::record(
            &app.pool,
            id,
            &user,
            "export.oplog",
            "Exported the operation log (CSV)",
        )
        .await?;
        let csv = rfwt_app::backend::oplog::csv(&app.pool, id).await?;
        Ok::<_, AppError>(csv_download(
            &format!("{}-operation-log.csv", slug(&name)),
            csv,
        ))
    }
    .await;
    result.unwrap_or_else(|e| (e.status(), e.to_string()).into_response())
}

/// `GET /checklists/{id}/csv`: a checklist template, for any signed-in user.
async fn template_csv(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Response {
    let result = async {
        let app = &state.app;
        user_from_headers(&app.pool, &headers)
            .await?
            .ok_or(AppError::Unauthorized)?;
        let (name, csv) = checklists::template_csv(&app.pool, id).await?;
        Ok::<_, AppError>(csv_download(&format!("{}.csv", slug(&name)), csv))
    }
    .await;
    result.unwrap_or_else(|e| (e.status(), e.to_string()).into_response())
}

/// `POST /admin/templates/export`: checklists and library entries as a
/// bundle file (docs/templates.md), for administrators. The form of the
/// Checklists or the Finding library page sends `kind` (`checklists` or
/// `library`, the page), `which` (`all`, or `selected` with one `id` per
/// ticked item) and `with_other` to add everything of the other kind.
async fn templates_export(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Form(form): Form<Vec<(String, String)>>,
) -> Response {
    use rfwt_app::backend::{
        server_log::Actor,
        template_bundle::{self, Pick},
    };

    let result = async {
        let app = &state.app;
        let user = user_from_headers(&app.pool, &headers)
            .await?
            .ok_or(AppError::Unauthorized)?;
        if !user.is_admin {
            return Err(AppError::Forbidden);
        }
        let value = |name: &str| {
            form.iter()
                .find(|(k, _)| k == name)
                .map(|(_, v)| v.as_str())
        };
        let page = match value("which") {
            Some("all") => Pick::All,
            Some("selected") => {
                let ids = form
                    .iter()
                    .filter(|(k, _)| k == "id")
                    .map(|(_, v)| v.parse::<i64>())
                    .collect::<Result<Vec<i64>, _>>()
                    .map_err(|_| AppError::invalid("An id is not a number."))?;
                if ids.is_empty() {
                    return Err(AppError::invalid(
                        "Nothing is selected. Go back and tick what to export.",
                    ));
                }
                Pick::Ids(ids)
            }
            _ => return Err(AppError::invalid("Choose what to export.")),
        };
        let other = if value("with_other").is_some() {
            Pick::All
        } else {
            Pick::None
        };
        let (checklists, library) = match value("kind") {
            Some("checklists") => (page, other),
            Some("library") => (other, page),
            _ => return Err(AppError::invalid("Choose what to export.")),
        };
        let text =
            template_bundle::export(&app.pool, &checklists, &library, Actor::Person(&user)).await?;
        // Named by the day it was made: the fifth line says when.
        let day = text
            .lines()
            .find_map(|l| l.trim().strip_prefix("\"created_at\": \""))
            .and_then(|at| at.get(..10))
            .unwrap_or("export");
        Ok::<_, AppError>(download(
            "application/json; charset=utf-8",
            &format!("rfwt-templates-{day}.json"),
            text,
        ))
    }
    .await;
    result.unwrap_or_else(|e| (e.status(), e.to_string()).into_response())
}

/// How a stored file is sent: shown in the browser, or saved under its original name.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Disposition {
    Inline,
    Download,
}

/// `GET /brand/logo`: serves the workspace's uploaded company CI logo (if any).
async fn brand_logo_file(State(state): State<ServerState>) -> Response {
    serve_brand_logo(&state.app)
        .await
        .unwrap_or_else(|e| (e.status(), e.to_string()).into_response())
}

async fn serve_brand_logo(app: &AppState) -> Result<Response, AppError> {
    let row: Option<(Option<String>, Option<String>)> =
        sqlx::query_as("SELECT logo_file_name, logo_mime FROM workspace_settings WHERE id = 1")
            .fetch_optional(&app.pool)
            .await?;
    let (Some(file_name), Some(mime)) = row.unwrap_or((None, None)) else {
        return Err(AppError::NotFound);
    };
    if !file_name.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(AppError::NotFound);
    }
    let bytes = tokio::fs::read(app.files_dir.join(&file_name)).await?;
    let mime = HeaderValue::from_str(&mime).map_err(|_| AppError::Internal)?;
    Ok((
        [
            (header::CONTENT_TYPE, mime),
            (
                header::X_CONTENT_TYPE_OPTIONS,
                HeaderValue::from_static("nosniff"),
            ),
            (
                header::CONTENT_DISPOSITION,
                HeaderValue::from_static("inline; filename=\"brand-logo\""),
            ),
            (
                header::CACHE_CONTROL,
                HeaderValue::from_static("public, max-age=300"),
            ),
        ],
        bytes,
    )
        .into_response())
}

/// `POST /admin/brand/logo`: administrator multipart upload for the company CI logo.
async fn brand_logo_upload(
    State(state): State<ServerState>,
    headers: HeaderMap,
    mut multipart: Multipart,
) -> Response {
    let app = &state.app;
    let user = match user_from_headers(&app.pool, &headers).await {
        Ok(Some(u)) => u,
        Ok(None) => return Redirect::to("/login").into_response(),
        Err(e) => return (e.status(), e.to_string()).into_response(),
    };
    if !user.is_admin {
        return Redirect::to("/admin/customization?logo=denied").into_response();
    }
    let mut bytes = None;
    loop {
        match multipart.next_field().await {
            Ok(Some(field)) if field.name() == Some("file") => {
                let data = match field.bytes().await {
                    Ok(d) => d,
                    Err(_) => {
                        return Redirect::to("/admin/customization?logo=size").into_response();
                    }
                };
                if data.len() > MAX_LOGO_BYTES {
                    return Redirect::to("/admin/customization?logo=size").into_response();
                }
                bytes = Some(data.to_vec());
            }
            Ok(Some(_)) => {}
            Ok(None) => break,
            Err(_) => return Redirect::to("/admin/customization?logo=error").into_response(),
        }
    }
    let data = bytes.unwrap_or_default();
    let code = match store_brand_logo(&app.pool, &app.files_dir, &data).await {
        Ok(()) => "ok",
        Err(AppError::Invalid(msg)) => {
            if msg.starts_with("Only ") {
                "type"
            } else if msg.starts_with("Logo file is larger") {
                "size"
            } else {
                "empty"
            }
        }
        Err(_) => "error",
    };
    Redirect::to(&format!("/admin/customization?logo={code}")).into_response()
}

/// `GET /files/{id}`: a stored screenshot, for members of its engagement only.
async fn evidence_file(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
    Query(query): Query<FileQuery>,
) -> Response {
    file_response(
        &state.app,
        &headers,
        id,
        Disposition::Inline,
        query.original(),
    )
    .await
}

/// `?original=1` asks for the original of a screenshot that has a redacted
/// copy. Only a PM, or the person who made the copy, gets it, and it is logged.
#[derive(serde::Deserialize, Default)]
struct FileQuery {
    #[serde(default)]
    original: Option<String>,
}

impl FileQuery {
    fn original(&self) -> bool {
        self.original.as_deref() == Some("1")
    }
}

/// `GET /files/{id}/download`: the same file, saved under the uploader's file name.
async fn evidence_download(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
    Query(query): Query<FileQuery>,
) -> Response {
    file_response(
        &state.app,
        &headers,
        id,
        Disposition::Download,
        query.original(),
    )
    .await
}

async fn file_response(
    app: &AppState,
    headers: &HeaderMap,
    id: i64,
    disposition: Disposition,
    original: bool,
) -> Response {
    match serve_file(app, headers, id, disposition, original).await {
        Ok(response) => response,
        Err(e) => (e.status(), e.to_string()).into_response(),
    }
}

/// `Content-Disposition` for a download: an ASCII fallback name plus the
/// original (already display-safe) name, percent-encoded per RFC 6266 / 5987.
fn attachment_header(id: i64, original: &str) -> String {
    let fallback: String = original
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let fallback = if fallback.trim_matches('_').is_empty() {
        format!("evidence-{id}")
    } else {
        fallback
    };
    let encoded: String = original
        .bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_') {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect();
    format!("attachment; filename=\"{fallback}\"; filename*=UTF-8''{encoded}")
}

async fn serve_file(
    app: &AppState,
    headers: &HeaderMap,
    id: i64,
    disposition: Disposition,
    want_original: bool,
) -> Result<Response, AppError> {
    let user = user_from_headers(&app.pool, headers)
        .await?
        .ok_or(AppError::Unauthorized)?;
    let (engagement_id, file_name, mime, mut original): (
        i64,
        Option<String>,
        Option<String>,
        Option<String>,
    ) = sqlx::query_as(
        "SELECT engagement_id, file_name, mime, original_name FROM evidence WHERE id = ?",
    )
    .bind(id)
    .fetch_one(&app.pool)
    .await?;
    let role = authorize(&app.pool, &user, engagement_id, Need::Read).await?;

    let (Some(mut file_name), Some(mut mime)) = (file_name, mime) else {
        return Err(AppError::NotFound);
    };
    // A screenshot with a redacted copy is sent as that copy to everyone.
    // The original goes only to who may see it, on request.
    if want_original {
        redaction::allow_original_file(
            &app.pool,
            engagement_id,
            &user,
            role.can_manage(),
            role.can_contribute(),
            id,
        )
        .await?;
    } else if let Some((copy, copy_mime)) = redaction::shown_file(&app.pool, id).await? {
        file_name = copy;
        mime = copy_mime;
        // Saved under a name that says what it is, and with the right ending.
        original = original.map(|name| format!("{name}.redacted.png"));
    }
    let (mime, disposition) = safe_type(mime, disposition);
    if disposition == Disposition::Download {
        let label = activity::evidence_label(&app.pool, id).await?;
        activity::record(
            &app.pool,
            engagement_id,
            &user,
            "evidence.downloaded",
            format!("Downloaded {label}"),
        )
        .await?;
    }
    send_file(app, id, &file_name, mime, original, disposition).await
}

/// Only the four image types are ever shown in the browser. Everything else,
/// including whatever type an imported package claims, is a plain download.
fn safe_type(mime: String, disposition: Disposition) -> (String, Disposition) {
    if matches!(
        mime.as_str(),
        "image/png" | "image/jpeg" | "image/gif" | "image/webp"
    ) {
        (mime, disposition)
    } else {
        ("application/octet-stream".to_owned(), Disposition::Download)
    }
}

async fn send_file(
    app: &AppState,
    id: i64,
    file_name: &str,
    mime: String,
    original: Option<String>,
    disposition: Disposition,
) -> Result<Response, AppError> {
    // Stored names are server-generated hex; anything else is never opened.
    if !file_name.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(AppError::NotFound);
    }
    let bytes = tokio::fs::read(app.files_dir.join(file_name)).await?;
    let mime = HeaderValue::from_str(&mime).map_err(|_| AppError::Internal)?;
    let content_disposition = match disposition {
        Disposition::Inline => format!("inline; filename=\"evidence-{id}\""),
        Disposition::Download => attachment_header(id, original.as_deref().unwrap_or_default()),
    };

    Ok((
        [
            (header::CONTENT_TYPE, mime),
            (
                header::X_CONTENT_TYPE_OPTIONS,
                HeaderValue::from_static("nosniff"),
            ),
            (
                header::CONTENT_DISPOSITION,
                HeaderValue::from_str(&content_disposition).map_err(|_| AppError::Internal)?,
            ),
            (
                header::CONTENT_SECURITY_POLICY,
                HeaderValue::from_static("default-src 'none'; sandbox"),
            ),
            (
                header::CACHE_CONTROL,
                HeaderValue::from_static("private, no-store"),
            ),
        ],
        Body::from(bytes),
    )
        .into_response())
}

/// The same file for a bearer token, always as a download.
pub(crate) async fn token_file_response(
    app: &AppState,
    id: i64,
    (file_name, mime, original): (String, String, Option<String>),
) -> Result<Response, AppError> {
    let (mime, _) = safe_type(mime, Disposition::Download);
    send_file(app, id, &file_name, mime, original, Disposition::Download).await
}

#[cfg(test)]
mod tests {
    use super::{accepts_brotli, attachment_header, etag_matches};

    #[test]
    fn brotli_is_used_only_when_offered() {
        assert!(accepts_brotli("gzip, deflate, br, zstd"));
        assert!(accepts_brotli("BR"));
        assert!(accepts_brotli("br;q=0.5, gzip"));
        assert!(!accepts_brotli(""));
        assert!(!accepts_brotli("gzip, deflate"));
        assert!(!accepts_brotli("br;q=0, gzip"));
        assert!(!accepts_brotli("br; q=0.0"));
        // A coding that only starts with the same letters is another coding.
        assert!(!accepts_brotli("brotli-x, gzip"));
    }

    #[test]
    fn a_known_tag_answers_not_modified() {
        let tag = "\"abc-br\"";
        assert!(etag_matches("\"abc-br\"", tag));
        assert!(etag_matches("\"old\", W/\"abc-br\"", tag));
        assert!(etag_matches("*", tag));
        assert!(!etag_matches("", tag));
        // The uncompressed copy has its own tag.
        assert!(!etag_matches("\"abc\"", tag));
    }

    #[test]
    fn download_names_are_header_safe() {
        assert_eq!(
            attachment_header(7, "login page.png"),
            "attachment; filename=\"login_page.png\"; filename*=UTF-8''login%20page.png"
        );
        // Quotes and non-ASCII never reach the plain filename parameter.
        let h = attachment_header(7, "a\"b ภาพ.png");
        assert!(
            h.starts_with("attachment; filename=\"a_b____.png\"; filename*=UTF-8''a%22b%20%E0%B8")
        );
        assert!(axum::http::HeaderValue::from_str(&h).is_ok());
        assert_eq!(
            attachment_header(7, ""),
            "attachment; filename=\"evidence-7\"; filename*=UTF-8''"
        );
    }
}
