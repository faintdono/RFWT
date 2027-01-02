use leptos::prelude::*;
use leptos_meta::Title;

use super::{
    ConfirmDelete, Loading, action_error, error_view, form_status, modal::Modal, ok_version,
};
use super::{PAGE_ACTIONS, PAGE_HEADER, PAGE_META, PAGE_TITLE};
use crate::{
    api::*,
    model::{ApiTokenSummary, CreatedApiToken, EngagementOption, TokenScope},
};

/// A tag for something switched off: dashed and muted.
const TAG_OFF: &str = "tag border-dashed border-control-edge text-ink-muted";
/// The row of a token that no longer works: muted text except in its actions.
const ROW_OFF: &str = "*:not-[.row-actions]:text-ink-muted";

/// The tag for an access level: blue for read, amber for read and write.
fn scope_tag(key: &str) -> &'static str {
    match key {
        "read" => "tag bg-action-soft text-action",
        "read-write" => "tag bg-warn-soft text-warn",
        _ => "tag",
    }
}

/// Administrator-only API & MCP token management and integration reference.
#[component]
pub fn ApiPage() -> impl IntoView {
    let create = ServerAction::<CreateApiToken>::new();
    let revoke = ServerAction::<RevokeApiToken>::new();
    let delete = ServerAction::<DeleteApiToken>::new();

    let refresh = RwSignal::new(0usize);
    let last_ok = RwSignal::new(None::<&'static str>);
    let (c_ok, r_ok, d_ok) = (ok_version(create), ok_version(revoke), ok_version(delete));
    Effect::new(move |prev: Option<(usize, usize, usize)>| {
        let cur = (c_ok.get(), r_ok.get(), d_ok.get());
        if let Some(p) = prev {
            if cur.0 > p.0 {
                last_ok.set(None);
                refresh.update(|n| *n += 1);
            } else if cur.1 > p.1 {
                last_ok.set(Some("Token revoked. It can no longer be used."));
                refresh.update(|n| *n += 1);
            } else if cur.2 > p.2 {
                last_ok.set(Some("Token deleted."));
                refresh.update(|n| *n += 1);
            }
        }
        cur
    });
    let tokens = Resource::new(move || refresh.get(), |_| list_api_tokens());
    let engagements = Resource::new(|| (), |_| list_engagement_options());
    // Create in one dialog; on success it closes and a second dialog shows
    // the token, which is never shown again, until the admin confirms.
    let create_open = RwSignal::new(false);
    let reveal_open = RwSignal::new(false);
    let create_form = NodeRef::<leptos::html::Form>::new();
    Effect::new(move |_| {
        if let Some(Ok(_)) = create.value().get() {
            create_open.set(false);
            reveal_open.set(true);
            if let Some(f) = create_form.get_untracked() {
                f.reset();
            }
        }
    });

    view! {
        <Title text="API | RFWT"/>
        <Transition fallback=move || {
            view! {
                <header class=PAGE_HEADER>
                    <div class=PAGE_TITLE>
                        <h1>"API"</h1>
                    </div>
                </header>
                <Loading/>
            }
        }>
            {move || Suspend::new(async move {
                let list = match tokens.await {
                    Err(e) => return error_view(e),
                    Ok(t) => t,
                };
                let active_count = list
                    .iter()
                    .filter(|t| t.revoked_at.is_none() && !t.is_expired)
                    .count();

                view! {
                    <header class=PAGE_HEADER>
                        <div class=PAGE_TITLE>
                            <h1>"API"</h1>
                            <p class=PAGE_META>
                                <span class="num">{active_count}</span>
                                {if active_count == 1 { " active token" } else { " active tokens" }}
                                " · REST API (/api/v1) and MCP (/mcp)"
                            </p>
                        </div>
                        <div class=PAGE_ACTIONS>
                            <button
                                type="button"
                                class="btn primary"
                                aria-haspopup="dialog"
                                on:click=move |_| create_open.set(true)
                            >
                                "New token"
                            </button>
                        </div>
                    </header>

                    {move || last_ok.get().map(|msg| view! { <p class="form-ok" role="status">{msg}</p> })}

                    {tokens_table(list, revoke, delete, create_open)}

                    <ApiReferenceSection/>
                }
                    .into_any()
            })}
        </Transition>
        <Modal open=create_open title="New API token" wide=true>
            <Suspense fallback=Loading>
                {move || Suspend::new(async move {
                    let options = engagements.await.unwrap_or_default();
                    view! { <CreateTokenForm create=create engagements=options form=create_form open=create_open/> }
                })}
            </Suspense>
        </Modal>
        <Modal open=reveal_open title="Copy your new token">
            {move || {
                create
                    .value()
                    .get()
                    .and_then(|res| res.ok())
                    .map(|created| view! { <CreatedTokenBanner created=created/> })
            }}
            <div class="modal-actions">
                <button type="button" class="btn primary" on:click=move |_| reveal_open.set(false)>
                    "I have copied it"
                </button>
            </div>
        </Modal>
    }
}

#[component]
fn CreatedTokenBanner(created: CreatedApiToken) -> impl IntoView {
    let mcp_config = format!(
        "{{\n  \"mcpServers\": {{\n    \"rfwt\": {{\n      \"url\": \"http://127.0.0.1:3000/mcp\",\n      \"headers\": {{\n        \"Authorization\": \"Bearer {}\"\n      }}\n    }}\n  }}\n}}",
        created.token
    );
    let scope_target = created
        .engagement_name
        .unwrap_or_else(|| "All engagements".to_owned());
    let expiry_text = created
        .expires_at
        .unwrap_or_else(|| "Never expires".to_owned());

    view! {
        // The parts are stacked 8px apart.
        <div class="mb-5 rounded-base border border-ok p-4 bg-[color-mix(in_srgb,var(--color-ok-soft)_45%,var(--color-panel))]">
            <p>
                <strong>{created.name}</strong>
            </p>
            <p class="muted mt-2">
                "Copy this bearer token now. Only its SHA-256 hash is stored, so it will not be shown again."
            </p>
            <p class=format!("{PAGE_META} mt-2")>
                {created.scope.label()} " · " {scope_target} " · " {expiry_text}
                {created.read_secrets.then_some(" · May read stored secrets")}
            </p>
            <pre class="code mt-2 break-all select-all">{created.token}</pre>
            <details class="mt-2">
                <summary class="btn small inline-flex cursor-pointer [list-style:none] [&::-webkit-details-marker]:hidden">
                    "Show MCP client config"
                </summary>
                <pre class="code mt-2">{mcp_config}</pre>
            </details>
        </div>
    }
}

fn tokens_table(
    tokens: Vec<ApiTokenSummary>,
    revoke: ServerAction<RevokeApiToken>,
    delete: ServerAction<DeleteApiToken>,
    create_open: RwSignal<bool>,
) -> AnyView {
    if tokens.is_empty() {
        return view! {
            <div class="empty">
                <h2>"No API tokens"</h2>
                <p class="muted">
                    "Issue an administrator bearer token so external tools, scripts or MCP clients can work with RFWT."
                </p>
                <button
                    type="button"
                    class="btn"
                    aria-haspopup="dialog"
                    on:click=move |_| create_open.set(true)
                >
                    "New token"
                </button>
            </div>
        }
            .into_any();
    }

    view! {
        <div class="table-wrap" tabindex="0" role="region" aria-label="API tokens">
            <table class="data-table">
                <thead>
                    <tr>
                        <th scope="col">"Name"</th>
                        <th scope="col">"Prefix"</th>
                        <th scope="col">"Access"</th>
                        <th scope="col">"Scope"</th>
                        <th scope="col">"Expires"</th>
                        <th scope="col">"Last used"</th>
                        <th scope="col">"Status"</th>
                        <th scope="col">
                            <span class="sr-only">"Actions"</span>
                        </th>
                    </tr>
                </thead>
                <tbody>
                    {tokens
                        .into_iter()
                        .map(|t| {
                            let tid = t.id;
                            let name = t.name.clone();
                            let is_revoked = t.revoked_at.is_some();
                            let inactive = is_revoked || t.is_expired;
                            let scope_label = t
                                .engagement_name
                                .unwrap_or_else(|| "All engagements".to_owned());
                            let expires_label = t
                                .expires_at
                                .unwrap_or_else(|| "Never".to_owned());
                            let last_used_label = t
                                .last_used_at
                                .unwrap_or_else(|| "Never".to_owned());

                            view! {
                                <tr class=if inactive { ROW_OFF } else { "" }>
                                    <th scope="row">
                                        <div>{t.name}</div>
                                        <div class="muted text-sm">"by " {t.created_by}</div>
                                    </th>
                                    <td class="mono muted" data-label="Prefix">{t.prefix} "…"</td>
                                    <td data-label="Access">
                                        <span class=scope_tag(t.scope.key()) data-scope=t.scope.key()>
                                            {t.scope.label()}
                                        </span>
                                        {t.read_secrets.then(|| view! {
                                            " "
                                            <span class="chip danger">"Reads secrets"</span>
                                        })}
                                    </td>
                                    <td data-label="Scope">{scope_label}</td>
                                    <td class="mono muted" data-label="Expires">{expires_label}</td>
                                    <td class="mono muted" data-label="Last used">{last_used_label}</td>
                                    <td data-label="Status">
                                        {if is_revoked {
                                            view! { <span class=TAG_OFF data-account="disabled">"Revoked"</span> }.into_any()
                                        } else if t.is_expired {
                                            view! { <span class=TAG_OFF data-account="disabled">"Expired"</span> }.into_any()
                                        } else {
                                            view! { <span class="tag" data-account="active">"Active"</span> }.into_any()
                                        }}
                                    </td>
                                    <td class="row-actions">
                                        {if !inactive {
                                            view! {
                                                <ConfirmDelete
                                                    label="Revoke"
                                                    aria_label=format!("Revoke token {name}")
                                                    close_on=ok_version(revoke)
                                                    error=action_error(revoke)
                                                >
                                                    <ActionForm action=revoke>
                                                        <input type="hidden" name="token_id" value=tid/>
                                                        <p class="muted">
                                                            "Stops all REST API and MCP requests using this token immediately."
                                                        </p>
                                                        <button
                                                            class="btn danger small"
                                                            type="submit"
                                                            disabled=move || revoke.pending().get()
                                                            aria-busy=move || revoke.pending().get().to_string()
                                                        >
                                                            {move || if revoke.pending().get() { "Revoking…" } else { "Revoke token" }}
                                                        </button>
                                                    </ActionForm>
                                                </ConfirmDelete>
                                            }
                                                .into_any()
                                        } else {
                                            view! {
                                                <ConfirmDelete
                                                    label="Delete"
                                                    aria_label=format!("Delete token {name}")
                                                    close_on=ok_version(delete)
                                                    error=action_error(delete)
                                                >
                                                    <ActionForm action=delete>
                                                        <input type="hidden" name="token_id" value=tid/>
                                                        <p class="muted">
                                                            "Removes this token record from the list permanently."
                                                        </p>
                                                        <button
                                                            class="btn danger small"
                                                            type="submit"
                                                            disabled=move || delete.pending().get()
                                                            aria-busy=move || delete.pending().get().to_string()
                                                        >
                                                            {move || if delete.pending().get() { "Deleting…" } else { "Delete token" }}
                                                        </button>
                                                    </ActionForm>
                                                </ConfirmDelete>
                                            }
                                                .into_any()
                                        }}
                                    </td>
                                </tr>
                            }
                        })
                        .collect_view()}
                </tbody>
            </table>
        </div>
    }
        .into_any()
}

#[component]
fn CreateTokenForm(
    create: ServerAction<CreateApiToken>,
    engagements: Vec<EngagementOption>,
    form: NodeRef<leptos::html::Form>,
    open: RwSignal<bool>,
) -> impl IntoView {
    view! {
            <p class="muted">
                "Only administrators can issue API tokens. Anyone holding a valid token can call the REST API and MCP server within its granted scope."
            </p>
            <ActionForm action=create node_ref=form>
                <div class="form-grid">
                    <div class="field">
                        <label for="at-name">"Token name"</label>
                        <input
                            id="at-name"
                            name="name"
                            autofocus
                            placeholder="e.g. Claude Desktop MCP, CI Export"
                            required
                            maxlength="100"
                            autocomplete="off"
                        />
                    </div>
                    <div class="field">
                        <label for="at-scope">"Access level"</label>
                        <select id="at-scope" name="scope">
                            {TokenScope::ALL
                                .iter()
                                .map(|s| {
                                    view! { <option value=s.key()>{s.label()}</option> }
                                })
                                .collect_view()}
                        </select>
                    </div>
                    <div class="field">
                        <label for="at-engagement">"Engagement scope"</label>
                        <select id="at-engagement" name="engagement_id">
                            <option value="">"All engagements"</option>
                            {engagements
                                .into_iter()
                                .map(|e| {
                                    view! {
                                        <option value=e.id.to_string()>
                                            {format!("{} ({})", e.name, e.client)}
                                        </option>
                                    }
                                })
                                .collect_view()}
                        </select>
                    </div>
                    <div class="field">
                        <label for="at-expires">"Expiration"</label>
                        <select id="at-expires" name="expires_in_days">
                            <option value="30">"30 days"</option>
                            <option value="90">"90 days"</option>
                            <option value="7">"7 days"</option>
                            <option value="365">"1 year"</option>
                            <option value="0">"Never expires"</option>
                        </select>
                    </div>
                    <div class="field wide">
                        <label class="flex items-start gap-2" for="at-secrets">
                            <input id="at-secrets" name="read_secrets" type="checkbox" value="1" aria-describedby="at-secrets-help"/>
                            <span>"May read stored secrets"</span>
                        </label>
                        <p class="help" id="at-secrets-help">
                            "Off unless you tick it. Without it the token lists stored credentials but cannot read their secret values, whatever its access level. It cannot be added to a token later; every read is written to the engagement's activity log under the token's name."
                        </p>
                    </div>
                </div>
                {form_status(create.value(), None)}
                <div class="modal-actions">
                    <button type="button" class="btn" on:click=move |_| open.set(false)>
                        "Cancel"
                    </button>
                    <button
                        class="btn primary"
                        type="submit"
                        disabled=move || create.pending().get()
                        aria-busy=move || create.pending().get().to_string()
                    >
                        {move || if create.pending().get() { "Creating…" } else { "Create token" }}
                    </button>
                </div>
            </ActionForm>
    }
}

#[component]
fn ApiReferenceSection() -> impl IntoView {
    let curl_example = "curl -H \"Authorization: Bearer <token>\" \\\n  http://127.0.0.1:3000/api/v1/engagements\n\ncurl -H \"Authorization: Bearer <token>\" \\\n  \"http://127.0.0.1:3000/api/v1/engagements/1/findings?q=idor\"";

    let mcp_example = "{\n  \"mcpServers\": {\n    \"rfwt\": {\n      \"url\": \"http://127.0.0.1:3000/mcp\",\n      \"headers\": {\n        \"Authorization\": \"Bearer <token>\"\n      }\n    }\n  }\n}";

    let endpoints = [
        (
            "GET",
            "/api/v1/health",
            "read",
            "Verify token and inspect its scope",
        ),
        (
            "GET",
            "/api/v1/engagements",
            "read",
            "List accessible engagements",
        ),
        (
            "GET",
            "/api/v1/engagements/{id}",
            "read",
            "Engagement details, scope, and progress",
        ),
        (
            "GET",
            "/api/v1/engagements/{id}/findings",
            "read",
            "List or search findings (?q=&severity=)",
        ),
        (
            "POST",
            "/api/v1/engagements/{id}/findings",
            "read-write",
            "Create a new finding",
        ),
        (
            "GET",
            "/api/v1/engagements/{id}/findings/{fid}",
            "read",
            "Finding details with attached evidence",
        ),
        (
            "PATCH",
            "/api/v1/engagements/{id}/findings/{fid}",
            "read-write",
            "Update finding fields",
        ),
        (
            "POST",
            "/api/v1/engagements/{id}/findings/{fid}/evidence",
            "read-write",
            "Attach HTTP or tool output evidence",
        ),
        (
            "GET",
            "/api/v1/engagements/{id}/checklist",
            "read",
            "List checklist items and statuses",
        ),
        (
            "PATCH",
            "/api/v1/engagements/{id}/checklist/{item_id}",
            "read-write",
            "Update checklist item status or note",
        ),
        (
            "GET",
            "/api/v1/engagements/{id}/oplog",
            "read",
            "List operation log entries",
        ),
        (
            "POST",
            "/api/v1/engagements/{id}/oplog",
            "read-write",
            "Record an operation log entry",
        ),
        (
            "POST",
            "/api/v1/engagements/{id}/oplog/import",
            "read-write",
            "Preview or import a Cobalt Strike, Sliver or Mythic log as log entries",
        ),
        (
            "GET",
            "/api/v1/engagements/{id}/assets",
            "read",
            "List assets with scope status and what is linked to each",
        ),
        (
            "POST",
            "/api/v1/engagements/{id}/assets",
            "read-write",
            "Add an asset",
        ),
        (
            "POST",
            "/api/v1/engagements/{id}/assets/{asset_id}/links",
            "read-write",
            "Link an asset to a finding, evidence or a log entry (DELETE unlinks)",
        ),
        (
            "GET",
            "/api/v1/engagements/{id}/infrastructure",
            "read",
            "List the team's own redirectors, domains, C2 servers and implants with their status",
        ),
        (
            "POST",
            "/api/v1/engagements/{id}/infrastructure",
            "read-write",
            "Record a piece of the team's own infrastructure",
        ),
        (
            "PATCH",
            "/api/v1/engagements/{id}/infrastructure/{item_id}",
            "read-write",
            "Change its status (planned, active, burned, retired) or other fields",
        ),
        (
            "GET",
            "/api/v1/engagements/{id}/credentials",
            "read",
            "List the stored credentials without their secrets (only where this RFWT seals its secrets)",
        ),
        (
            "POST",
            "/api/v1/engagements/{id}/credentials",
            "read-write",
            "Store a credential found during the work",
        ),
        (
            "PATCH",
            "/api/v1/engagements/{id}/credentials/{credential_id}",
            "read-write",
            "Change its status (unknown, valid, invalid, changed) or other fields",
        ),
        (
            "GET",
            "/api/v1/engagements/{id}/credentials/{credential_id}/secret",
            "read secrets",
            "Read one secret; only a token made with \"May read stored secrets\", and each read is logged",
        ),
        (
            "GET",
            "/api/v1/engagements/{id}/activity",
            "read",
            "List append-only activity log (?limit=)",
        ),
        (
            "GET",
            "/api/v1/engagements/{id}/export",
            "read",
            "Full structured JSON engagement export",
        ),
        (
            "GET",
            "/api/v1/engagements/{id}/report.md",
            "read",
            "Markdown report draft",
        ),
        (
            "GET",
            "/api/v1/engagements/{id}/sysreptor.json",
            "read",
            "Findings as SysReptor's reptor finding command reads them",
        ),
        (
            "GET",
            "/api/v1/library",
            "read",
            "List finding library templates",
        ),
        (
            "GET",
            "/api/v1/checklists",
            "read",
            "List checklist templates",
        ),
        (
            "GET",
            "/api/v1/templates/export",
            "read",
            "Checklists and finding library as a template bundle (?only=checklists or library)",
        ),
    ];

    view! {
        // One column; the REST reference gets the wider of two from 1440px.
        <div class="mt-6 grid grid-cols-[minmax(0,1fr)] gap-5 min-[1440px]:grid-cols-[minmax(0,1.35fr)_minmax(0,1fr)] min-[1440px]:[align-items:start]">
            <section class="section panel-static mt-0 min-w-0" aria-labelledby="rest-api-h">
                <h2 id="rest-api-h">"REST API"</h2>
                <p class="muted mt-3">
                    "Authenticate every request with "
                    <code class="mono">"Authorization: Bearer <token>"</code>
                    ". Write endpoints require a Read & write token and record all changes to the engagement activity log."
                </p>
                <pre class="code mt-3">{curl_example}</pre>
                <div class="table-wrap mt-3" tabindex="0" role="region" aria-label="REST API endpoints">
                    <table class="data-table">
                        <thead>
                            <tr>
                                <th scope="col" class="px-3">"Method"</th>
                                <th scope="col" class="px-3">"Path"</th>
                                <th scope="col" class="px-3">"Scope"</th>
                                <th scope="col" class="px-3">"Description"</th>
                            </tr>
                        </thead>
                        <tbody>
                            {endpoints
                                .into_iter()
                                .map(|(method, path, scope, desc)| {
                                    view! {
                                        <tr>
                                            <td class="mono px-3" data-label="Method">{method}</td>
                                            <td class="mono px-3 whitespace-normal wrap-anywhere" data-label="Path">{path}</td>
                                            <td class="px-3" data-label="Scope">
                                                <span class=scope_tag(scope) data-scope=scope>{scope}</span>
                                            </td>
                                            <td class="muted px-3" data-label="Description">{desc}</td>
                                        </tr>
                                    }
                                })
                                .collect_view()}
                        </tbody>
                    </table>
                </div>
            </section>

            <section class="section panel-static mt-0 min-w-0" aria-labelledby="mcp-server-h">
                <h2 id="mcp-server-h">"MCP server"</h2>
                <p class="muted mt-3">
                    "RFWT exposes a stateless Model Context Protocol (MCP) Streamable HTTP endpoint at "
                    <code class="mono">"POST /mcp"</code>
                    " (JSON-RPC 2.0, protocol 2025-03-26 / 2024-11-05) authenticated with the same bearer tokens."
                </p>
                <pre class="code mt-3">{mcp_example}</pre>
                <div class="mt-3">
                    <h3 class="mt-3">"Exposed MCP tools"</h3>
                    <p class="muted mt-2">
                        <strong>"Read: "</strong>
                        <code class="mono">"list_engagements"</code> ", "
                        <code class="mono">"get_engagement"</code> ", "
                        <code class="mono">"search_findings"</code> ", "
                        <code class="mono">"get_finding"</code> ", "
                        <code class="mono">"get_checklist"</code> ", "
                        <code class="mono">"get_oplog"</code> ", "
                        <code class="mono">"get_activity"</code> ", "
                        <code class="mono">"get_activity_by_technique"</code> ", "
                        <code class="mono">"get_attack_path"</code> ", "
                        <code class="mono">"get_infrastructure"</code> ", "
                        <code class="mono">"get_credentials"</code> ", "
                        <code class="mono">"export_engagement"</code> ", "
                        <code class="mono">"list_finding_library"</code> ", "
                        <code class="mono">"export_templates"</code>
                    </p>
                    <p class="muted mt-2">
                        <strong>"Read & write: "</strong>
                        <code class="mono">"create_finding"</code> ", "
                        <code class="mono">"update_finding"</code> ", "
                        <code class="mono">"add_evidence"</code> ", "
                        <code class="mono">"update_checklist_item"</code> ", "
                        <code class="mono">"add_infrastructure"</code> ", "
                        <code class="mono">"update_infrastructure"</code> ", "
                        <code class="mono">"add_credential"</code> ", "
                        <code class="mono">"update_credential"</code> ", "
                        <code class="mono">"add_oplog_entry"</code> ", "
                        <code class="mono">"import_c2_log"</code>
                    </p>
                    <p class="muted mt-2">
                        <strong>"Read stored secrets: "</strong>
                        <code class="mono">"reveal_credential"</code>
                        ", for a token made with that permission only; each read is written to the engagement's activity log."
                    </p>
                    <h3 class="mt-3">"Exposed MCP resources"</h3>
                    <p class="muted mt-2">
                        <code class="mono">"rfwt://engagements/{id}"</code> " (JSON export) and "
                        <code class="mono">"rfwt://engagements/{id}/report.md"</code> " (Markdown draft)"
                    </p>
                </div>
            </section>
        </div>
    }
}
