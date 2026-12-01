//! Operation log: one entry per action taken against the target.

use leptos::prelude::*;
use leptos_meta::Title;

use super::{
    Avatar, ConfirmDelete, Loading, error_view, form_status, ok_version, use_engagement, use_id,
    with_id,
};
use crate::{
    api::*,
    model::{CurrentUser, FindingSummary, OplogEntry, Role},
};

fn matches(e: &OplogEntry, q: &str) -> bool {
    let q = q.trim().to_lowercase();
    q.is_empty()
        || [
            &e.operator,
            &e.source,
            &e.destination,
            &e.user_context,
            &e.tool,
            &e.command,
            &e.note,
        ]
        .iter()
        .any(|f| f.to_lowercase().contains(&q))
}

/// Moves focus to the element with this id. Only called from event handlers
/// and animation frames, so it never runs during server rendering.
fn focus_id(id: &'static str) {
    if let Some(el) = document().get_element_by_id(id) {
        use leptos::wasm_bindgen::JsCast;
        if let Ok(el) = el.dyn_into::<leptos::web_sys::HtmlElement>() {
            let _ = el.focus();
        }
    }
}

#[component]
pub fn OplogPage() -> impl IntoView {
    let id = use_id("id");
    let engagement = use_engagement();
    let add = ServerAction::<AddOplogEntry>::new();
    let remove = ServerAction::<DeleteOplogEntry>::new();
    let entries = Resource::new(
        move || (id.get(), add.version().get(), remove.version().get()),
        |(id, ..)| with_id(id, list_oplog),
    );
    let findings = Resource::new(move || id.get(), |id| with_id(id, list_findings));
    let query = RwSignal::new(String::new());
    let adding = RwSignal::new(false);
    // A logged entry closes the form; the new row shows the result.
    Effect::new(move |prev: Option<usize>| {
        let v = add.version().get();
        if prev.is_some_and(|p| p != v) && matches!(add.value().get_untracked(), Some(Ok(()))) {
            adding.set(false);
        }
        v
    });

    view! {
        // Transition keeps the list on screen while it refreshes after a save.
        <Transition fallback=Loading>
            {move || Suspend::new(async move {
                let (e, list, findings) = match (engagement.await, entries.await, findings.await) {
                    (Ok(e), Ok(l), Ok(f)) => (e, l, f),
                    (Err(err), _, _) | (_, Err(err), _) | (_, _, Err(err)) => return error_view(err),
                };
                let eid = e.id;
                let role = e.role;
                let empty = list.is_empty();
                let total = list.len();
                let list = StoredValue::new(list);
                let can_log = role.can_contribute();
                let cancellable = !empty;
                // Evidence counts of the findings entries can link to (already loaded for the form).
                let evidence_counts = StoredValue::new(
                    findings.iter().map(|f| (f.id, f.evidence_count)).collect::<Vec<(i64, i64)>>(),
                );
                view! {
                    <Title text=format!("Operation log | {} | RFWT", e.name)/>
                    <header class="page-header">
                        <div class="page-title">
                            <h1>"Operation log"</h1>
                            <p class="page-meta">
                                <span class="num">{total}</span>
                                {if total == 1 { " entry" } else { " entries" }}
                                " · times in UTC"
                            </p>
                        </div>
                        {(!empty)
                            .then(|| {
                                view! {
                                    <div class="page-actions">
                                        <a class="btn" href=format!("/engagements/{eid}/oplog/csv") download="">
                                            "Download CSV"
                                        </a>
                                        {can_log
                                            .then(|| {
                                                view! {
                                                    <Show when=move || !adding.get()>
                                                        <button
                                                            type="button"
                                                            id="oplog-add-toggle"
                                                            class="btn primary"
                                                            on:click=move |_| {
                                                                adding.set(true);
                                                                request_animation_frame(|| focus_id("op-at"));
                                                            }
                                                        >
                                                            "Log an action"
                                                        </button>
                                                    </Show>
                                                }
                                            })}
                                    </div>
                                }
                            })}
                    </header>
                    {can_log
                        .then(|| {
                            view! {
                                <Show when=move || empty || adding.get()>
                                    <OplogForm engagement=eid findings=findings.clone() action=add adding=adding cancellable=cancellable/>
                                </Show>
                            }
                        })}
                    {form_status(remove.value(), None)}
                    {if empty {
                        view! {
                            <div class="empty">
                                <h2>"No actions logged yet"</h2>
                                <p class="muted">
                                    {if can_log {
                                        "Log each command or action as you run it, with the host it ran from and the target."
                                    } else {
                                        "Actions the team logs during testing appear here."
                                    }}
                                </p>
                            </div>
                        }
                            .into_any()
                    } else {
                        view! {
                            <div class="toolbar" role="search" aria-label="Filter operation log">
                                <input
                                    id="oplog-q"
                                    class="toolbar-search"
                                    type="search"
                                    aria-label="Filter the operation log"
                                    placeholder="Filter by host, tool, command or operator…"
                                    autocomplete="off"
                                    prop:value=move || query.get()
                                    on:input=move |ev| query.set(event_target_value(&ev))
                                />
                                <span class="toolbar-count" role="status">
                                    {move || {
                                        let q = query.get();
                                        let n = list.with_value(|l| l.iter().filter(|e| matches(e, &q)).count());
                                        format!("Showing {n} of {total}")
                                    }}
                                </span>
                            </div>
                            {move || {
                                let q = query.get();
                                let shown: Vec<OplogEntry> = list.with_value(|l| l.iter().filter(|e| matches(e, &q)).cloned().collect());
                                if shown.is_empty() {
                                    return view! {
                                        <div class="empty">
                                            <h2>"No entries match"</h2>
                                            <p class="muted">"Try a host name, tool, operator or part of the command."</p>
                                        </div>
                                    }
                                        .into_any();
                                }
                                view! {
                                    <ol class="plain oplog-list">
                                        {shown
                                            .into_iter()
                                            .map(|entry| {
                                                let evidence = entry.finding.as_ref().and_then(|(fid, _)| {
                                                    evidence_counts
                                                        .with_value(|c| c.iter().find(|(id, _)| id == fid).map(|(_, n)| *n))
                                                });
                                                view! { <OplogRow engagement=eid role=role entry=entry evidence=evidence remove=remove/> }
                                            })
                                            .collect_view()}
                                    </ol>
                                }
                                    .into_any()
                            }}
                        }
                            .into_any()
                    }}
                }
                    .into_any()
            })}
        </Transition>
    }
}

#[component]
fn OplogRow(
    engagement: i64,
    role: Role,
    entry: OplogEntry,
    /// Evidence count of the linked finding, when the finding is loaded.
    evidence: Option<i64>,
    remove: ServerAction<DeleteOplogEntry>,
) -> impl IntoView {
    let me = expect_context::<CurrentUser>();
    let e = entry;
    let removable = role.can_manage() || (role.can_contribute() && e.operator_id == Some(me.id));
    let date = e.at.get(..10).unwrap_or_default().to_owned();
    let time = e.at.get(11..19).unwrap_or_default().to_owned();
    let route = match (e.source.is_empty(), e.destination.is_empty()) {
        (true, true) => None,
        (false, true) => Some(format!("from {}", e.source)),
        (true, false) => Some(format!("against {}", e.destination)),
        (false, false) => Some(format!("{} to {}", e.source, e.destination)),
    };

    let delete_label = format!("Delete the entry logged {date} {time} by {}", e.operator);
    let output_lines = e.output.lines().count();
    let output_label = if output_lines == 1 {
        "1 line".to_owned()
    } else {
        format!("{output_lines} lines")
    };

    view! {
        <li class="oplog-entry">
            <div class="oplog-meta">
                <time class="mono oplog-time" datetime=e.at.clone()>
                    <span class="muted">{date}</span>
                    " "
                    {time}
                </time>
                <span class="oplog-operator">
                    <Avatar name=e.operator.clone()/>
                    <span>{e.operator.clone()}</span>
                </span>
                {route.map(|r| view! { <span class="mono oplog-route">{r}</span> })}
                {(!e.user_context.is_empty())
                    .then(|| {
                        view! {
                            <span class="muted oplog-context">
                                "as " <span class="mono">{e.user_context.clone()}</span>
                            </span>
                        }
                    })}
                {(!e.tool.is_empty()).then(|| view! { <span class="chip neutral mono">{e.tool.clone()}</span> })}
                {removable
                    .then(|| {
                        view! {
                            <div class="oplog-delete">
                                <ConfirmDelete label="Delete" aria_label=delete_label.clone() close_on=ok_version(remove)>
                                    <ActionForm action=remove>
                                        <input type="hidden" name="id" value=engagement/>
                                        <input type="hidden" name="entry_id" value=e.id/>
                                        <p class="help">"The deletion is recorded in the activity log."</p>
                                        <button
                                            class="btn danger small"
                                            type="submit"
                                            disabled=move || remove.pending().get()
                                            aria-busy=move || remove.pending().get().to_string()
                                        >
                                            {move || if remove.pending().get() { "Deleting…" } else { "Delete entry" }}
                                        </button>
                                    </ActionForm>
                                </ConfirmDelete>
                            </div>
                        }
                    })}
            </div>
            // Inert text: the command and its output are never interpreted.
            <span class="visually-hidden">"Command"</span>
            <pre class="code oplog-command">{e.command.clone()}</pre>
            {(!e.output.is_empty())
                .then(|| {
                    view! {
                        <details class="oplog-output">
                            <summary>"Output " <span class="muted num">{output_label}</span></summary>
                            <section class="viewer">
                                <header class="viewer-head">
                                    <div class="viewer-title">"Output"</div>
                                </header>
                                <pre class="code">{e.output.clone()}</pre>
                            </section>
                        </details>
                    }
                })}
            {(!e.note.is_empty()).then(|| view! { <p class="oplog-note">{e.note.clone()}</p> })}
            {e
                .finding
                .clone()
                .map(|(fid, title)| {
                    view! {
                        <p class="oplog-finding">
                            <span class="muted">"Finding "</span>
                            <a href=format!("/engagements/{engagement}/findings/{fid}")>{title}</a>
                            {match evidence {
                                Some(0) => Some(view! { <span class="chip warn">"No evidence yet"</span> }.into_any()),
                                Some(n) => Some(
                                    view! {
                                        <span class="muted oplog-evidence">
                                            <span class="num">{n}</span>
                                            {if n == 1 { " evidence item" } else { " evidence items" }}
                                        </span>
                                    }
                                        .into_any(),
                                ),
                                None => None,
                            }}
                        </p>
                    }
                })}
        </li>
    }
}

#[component]
fn OplogForm(
    engagement: i64,
    findings: Vec<FindingSummary>,
    action: ServerAction<AddOplogEntry>,
    adding: RwSignal<bool>,
    cancellable: bool,
) -> impl IntoView {
    view! {
        <section class="section panel-static oplog-form" aria-labelledby="oplog-form-h">
            <h2 id="oplog-form-h">"Log an action"</h2>
            <p class="muted measure">
                "What ran, from where, against what and as whom. The log rebuilds the timeline and answers the client's \"was that you?\" questions."
            </p>
            <ActionForm action=action>
                <input type="hidden" name="id" value=engagement/>
                <div class="form-grid">
                    <div class="field">
                        <label for="op-at">"When (UTC)"</label>
                        <input id="op-at" name="at" placeholder="2026-11-28 09:14" autocomplete="off" aria-describedby="op-at-help"/>
                        <p id="op-at-help" class="help">"Leave blank for now."</p>
                    </div>
                    <div class="field">
                        <label for="op-tool">"Tool"</label>
                        <input id="op-tool" name="tool" maxlength="100" placeholder="nxc" autocomplete="off"/>
                    </div>
                    <div class="field">
                        <label for="op-src">"Source"</label>
                        <input id="op-src" name="source" maxlength="500" placeholder="kali01 (10.10.14.7)" autocomplete="off"/>
                    </div>
                    <div class="field">
                        <label for="op-dst">"Destination"</label>
                        <input id="op-dst" name="destination" maxlength="500" placeholder="dc01.corp.example" autocomplete="off"/>
                    </div>
                    <div class="field">
                        <label for="op-user">"User context"</label>
                        <input id="op-user" name="user_context" maxlength="200" placeholder="CORP\\svc_sql" autocomplete="off"/>
                    </div>
                    <div class="field">
                        <label for="op-finding">"Linked finding"</label>
                        <select id="op-finding" name="finding_id">
                            <option value="">"None"</option>
                            {findings
                                .into_iter()
                                .map(|f| view! { <option value=f.id>{f.title}</option> })
                                .collect_view()}
                        </select>
                    </div>
                    <div class="field wide">
                        <label for="op-cmd">"Command"</label>
                        <textarea id="op-cmd" name="command" rows="3" class="mono" spellcheck="false" required></textarea>
                    </div>
                    <div class="field wide">
                        <label for="op-out">"Output"</label>
                        <textarea id="op-out" name="output" rows="5" class="mono" spellcheck="false"></textarea>
                    </div>
                    <div class="field wide">
                        <label for="op-note">"Note"</label>
                        <textarea id="op-note" name="note" rows="2" placeholder="Why you ran it, or what it showed…"></textarea>
                    </div>
                </div>
                {form_status(action.value(), None)}
                <div class="oplog-form-actions">
                    <button
                        class="btn primary"
                        type="submit"
                        disabled=move || action.pending().get()
                        aria-busy=move || action.pending().get().to_string()
                    >
                        {move || if action.pending().get() { "Adding…" } else { "Add to log" }}
                    </button>
                    {cancellable
                        .then(|| {
                            view! {
                                <button
                                    type="button"
                                    class="btn"
                                    on:click=move |_| {
                                        adding.set(false);
                                        request_animation_frame(|| focus_id("oplog-add-toggle"));
                                    }
                                >
                                    "Cancel"
                                </button>
                            }
                        })}
                </div>
            </ActionForm>
        </section>
    }
}
