use leptos::prelude::*;
use leptos_meta::Title;

use leptos_router::hooks::use_query_map;

use super::{
    Loading, SeverityTag, err_text, error_view,
    findings::{AddEvidence, EvidenceBlock},
    form_status, use_id, with_id,
};
use crate::{
    api::*,
    model::{
        ChecklistEntry, CurrentUser, EvidenceOwner, FindingSummary, ItemStatus, Role, item_count,
    },
};

/// A category heading and its items.
type Category = (String, Vec<ChecklistEntry>);
/// A checklist (source) and its categories.
type Source = (String, Vec<Category>);

/// Items grouped as checklist (source), then category, in checklist order.
fn grouped(items: &[ChecklistEntry]) -> Vec<Source> {
    let mut out: Vec<Source> = Vec::new();
    for item in items {
        let source = match out.iter_mut().find(|(s, _)| *s == item.source) {
            Some(s) => s,
            None => {
                out.push((item.source.clone(), Vec::new()));
                out.last_mut().expect("just pushed")
            }
        };
        match source.1.iter_mut().find(|(c, _)| *c == item.category) {
            Some((_, list)) => list.push(item.clone()),
            None => source.1.push((item.category.clone(), vec![item.clone()])),
        }
    }
    out
}

fn plural(n: i64, one: &str, many: &str) -> String {
    if n == 1 {
        format!("1 {one}")
    } else {
        format!("{n} {many}")
    }
}

#[component]
pub fn ChecklistPage() -> impl IntoView {
    let id = use_id("id");
    let set_status = ServerAction::<SetChecklistStatus>::new();
    let set_note = ServerAction::<SetChecklistNote>::new();
    let add_comment = ServerAction::<AddChecklistComment>::new();
    let delete_comment = ServerAction::<DeleteChecklistComment>::new();
    let add_checklist = ServerAction::<AddChecklistToEngagement>::new();
    let add_evidence = ServerAction::<AddTextEvidence>::new();
    let remove_evidence = ServerAction::<DeleteEvidence>::new();
    // The expanded row survives refreshes after each save. `?item=` (set after
    // a screenshot upload) reopens that row.
    let query = use_query_map();
    let open =
        RwSignal::new(query.with_untracked(|q| q.get("item").and_then(|v| v.parse::<i64>().ok())));

    let engagement = Resource::new(move || id.get(), |id| with_id(id, get_engagement));
    let items = Resource::new(
        move || {
            (
                id.get(),
                set_status.version().get(),
                set_note.version().get(),
                add_comment.version().get(),
                delete_comment.version().get(),
                add_checklist.version().get(),
                add_evidence.version().get(),
                remove_evidence.version().get(),
            )
        },
        |(id, ..)| with_id(id, get_checklist),
    );
    let findings = Resource::new(move || id.get(), |id| with_id(id, list_findings));

    view! {
        // Transition, not Suspense: keep the page on screen while it refreshes.
        <Transition fallback=Loading>
            {move || Suspend::new(async move {
                let (e, items, findings) = match (engagement.await, items.await, findings.await) {
                    (Ok(e), Ok(i), Ok(f)) => (e, i, f),
                    (Err(err), _, _) | (_, Err(err), _) | (_, _, Err(err)) => return error_view(err),
                };
                let eid = e.id;
                let role = e.role;
                let tested = items.iter().filter(|i| i.status != ItemStatus::NotStarted).count();
                let with_findings = items.iter().filter(|i| i.status == ItemStatus::Finding).count();
                let total = items.len();

                view! {
                    <Title text=format!("Checklist | {} | RFWT", e.name)/>
                    <header class="page-header page-header-actions">
                        <div>
                            <h1>"Checklist"</h1>
                            <p class="muted">{e.name.clone()}</p>
                        </div>
                        {(total > 0)
                            .then(|| {
                                view! {
                                    <a class="btn" href=format!("/engagements/{eid}/checklist/csv") download="">
                                        "Export CSV"
                                    </a>
                                }
                            })}
                    </header>
                    {if total == 0 {
                        view! {
                            <div class="empty">
                                <h2>"No checklist on this engagement"</h2>
                                <p class="muted">
                                    {if role.can_manage() {
                                        "Add a checklist below to start tracking what has been tested."
                                    } else {
                                        "A PM on this engagement can add one."
                                    }}
                                </p>
                            </div>
                        }
                            .into_any()
                    } else {
                        view! {
                            <p class="summary mono">
                                {format!("{tested} of {total} tested, {with_findings} with findings")}
                            </p>
                            {form_status(set_status.value(), None)}
                            {grouped(&items)
                                .into_iter()
                                .map(|(source, categories)| {
                                    view! {
                                        <section class="check-source">
                                            <h2>{source}</h2>
                                            {categories
                                                .into_iter()
                                                .map(|(category, rows)| {
                                                    view! {
                                                        <div class="check-group">
                                                            <h3>{category}</h3>
                                                            <ul class="plain">
                                                                {rows
                                                                    .into_iter()
                                                                    .map(|item| {
                                                                        let linked: Vec<FindingSummary> = findings
                                                                            .iter()
                                                                            .filter(|f| f.checklist_ref.as_deref() == Some(item.item_ref.as_str()))
                                                                            .cloned()
                                                                            .collect();
                                                                        view! {
                                                                            <CheckRow
                                                                                engagement=eid
                                                                                role=role
                                                                                item=item
                                                                                linked=linked
                                                                                open=open
                                                                                set_status=set_status
                                                                                set_note=set_note
                                                                                add_comment=add_comment
                                                                                delete_comment=delete_comment
                                                                                add_evidence=add_evidence
                                                                                remove_evidence=remove_evidence
                                                                            />
                                                                        }
                                                                    })
                                                                    .collect_view()}
                                                            </ul>
                                                        </div>
                                                    }
                                                })
                                                .collect_view()}
                                        </section>
                                    }
                                })
                                .collect_view()}
                        }
                            .into_any()
                    }}
                    {role.can_manage().then(|| view! { <AddChecklist engagement=eid action=add_checklist/> })}
                }
                    .into_any()
            })}
        </Transition>
    }
}

#[component]
fn CheckRow(
    engagement: i64,
    role: Role,
    item: ChecklistEntry,
    linked: Vec<FindingSummary>,
    open: RwSignal<Option<i64>>,
    set_status: ServerAction<SetChecklistStatus>,
    set_note: ServerAction<SetChecklistNote>,
    add_comment: ServerAction<AddChecklistComment>,
    delete_comment: ServerAction<DeleteChecklistComment>,
    add_evidence: ServerAction<AddTextEvidence>,
    remove_evidence: ServerAction<DeleteEvidence>,
) -> impl IntoView {
    let eid = engagement;
    let item_id = item.id;
    let status = item.status;
    let detail_id = format!("check-detail-{item_id}");
    let select_id = format!("status-{item_id}");
    let is_open = move || open.get() == Some(item_id);
    let toggle = move |_| {
        open.update(|o| {
            *o = if *o == Some(item_id) {
                None
            } else {
                Some(item_id)
            }
        })
    };

    let markers = {
        let mut m = Vec::new();
        if item.finding_count > 0 {
            m.push(plural(item.finding_count, "finding", "findings"));
        }
        if item.evidence_count > 0 {
            m.push(plural(item.evidence_count, "evidence", "evidence"));
        }
        if !item.note.is_empty() {
            m.push("note".to_owned());
        }
        if item.comment_count > 0 {
            m.push(plural(item.comment_count, "comment", "comments"));
        }
        m.join(", ")
    };

    view! {
        <li class="check-item" class:open=is_open>
            <div class="check-row">
                <span class="mono check-id">{item.item_ref.clone()}</span>
                <button
                    type="button"
                    class="check-title"
                    aria-expanded=move || is_open().to_string()
                    aria-controls=detail_id.clone()
                    on:click=toggle
                >
                    <span class="check-caret" aria-hidden="true"></span>
                    {item.title.clone()}
                </button>
                <span class="muted check-evidence">{markers}</span>
                {if role.can_contribute() {
                    view! {
                        <label class="visually-hidden" for=select_id.clone()>
                            "Status for " {item.item_ref.clone()}
                        </label>
                        <select
                            id=select_id
                            class="status-select"
                            data-status=status.key()
                            on:change=move |ev| {
                                set_status.dispatch(SetChecklistStatus {
                                    id: eid,
                                    item_id,
                                    status: event_target_value(&ev),
                                });
                            }
                        >
                            {ItemStatus::ALL
                                .iter()
                                .map(|s| view! { <option value=s.key() selected=*s == status>{s.label()}</option> })
                                .collect_view()}
                        </select>
                    }
                        .into_any()
                } else {
                    view! { <span class="status-text" data-status=status.key()>{status.label()}</span> }.into_any()
                }}
            </div>
            <Show when=is_open>
                <CheckDetail
                    id=detail_id.clone()
                    engagement=eid
                    role=role
                    item=item.clone()
                    linked=linked.clone()
                    set_note=set_note
                    add_comment=add_comment
                    delete_comment=delete_comment
                    add_evidence=add_evidence
                    remove_evidence=remove_evidence
                />
            </Show>
        </li>
    }
}

#[component]
fn CheckDetail(
    id: String,
    engagement: i64,
    role: Role,
    item: ChecklistEntry,
    linked: Vec<FindingSummary>,
    set_note: ServerAction<SetChecklistNote>,
    add_comment: ServerAction<AddChecklistComment>,
    delete_comment: ServerAction<DeleteChecklistComment>,
    add_evidence: ServerAction<AddTextEvidence>,
    remove_evidence: ServerAction<DeleteEvidence>,
) -> impl IntoView {
    let eid = engagement;
    let item_id = item.id;
    let me = expect_context::<CurrentUser>();
    let evidence = Resource::new(
        move || {
            (
                add_evidence.version().get(),
                remove_evidence.version().get(),
            )
        },
        move |_| list_checklist_evidence(eid, item_id),
    );
    let evidence_heading = format!("evidence-{item_id}-h");
    // The add form stays tucked away until asked for, except right after an
    // upload, when it shows the result.
    let adding = RwSignal::new(use_query_map().with_untracked(|q| q.get("upload").is_some()));
    let comments = Resource::new(
        move || (add_comment.version().get(), delete_comment.version().get()),
        move |_| list_checklist_comments(eid, item_id),
    );
    let note_id = format!("note-{item_id}");
    let note_heading = format!("note-{item_id}-h");
    let comment_id = format!("comment-{item_id}");
    let comment_heading = format!("comment-{item_id}-h");

    view! {
        <div class="check-detail" id=id>
            <div class="check-detail-main">
                <section aria-labelledby=note_heading.clone()>
                    <h4 id=note_heading.clone()>"Testing note"</h4>
                    {if role.can_contribute() {
                        view! {
                            <ActionForm action=set_note attr:class="note-form">
                                <input type="hidden" name="id" value=eid/>
                                <input type="hidden" name="item_id" value=item_id/>
                                <label class="visually-hidden" for=note_id.clone()>"Testing note"</label>
                                <textarea
                                    id=note_id.clone()
                                    name="note"
                                    rows="4"
                                    placeholder="What you tested and how, for example: tried 40 invoice IDs across two accounts, all returned 403"
                                >
                                    {item.note.clone()}
                                </textarea>
                                <div class="form-actions">
                                    <button class="btn" type="submit" disabled=move || set_note.pending().get()>
                                        "Save note"
                                    </button>
                                    {form_status(set_note.value(), Some("Note saved."))}
                                </div>
                            </ActionForm>
                        }
                            .into_any()
                    } else if item.note.is_empty() {
                        view! { <p class="muted">"No note yet."</p> }.into_any()
                    } else {
                        view! { <p class="description">{item.note.clone()}</p> }.into_any()
                    }}
                    {item
                        .updated_at
                        .clone()
                        .map(|at| {
                            view! {
                                <p class="help">
                                    "Last updated by " {item.updated_by.clone().unwrap_or_default()} " on "
                                    <span class="mono">{at}</span>
                                </p>
                            }
                        })}
                </section>

                <section aria-labelledby=evidence_heading.clone()>
                    <h4 id=evidence_heading.clone()>"Evidence"</h4>
                    <Suspense fallback=Loading>
                        {move || Suspend::new(async move {
                            match evidence.await {
                                Err(e) => view! { <p class="form-error" role="alert">{err_text(&e)}</p> }.into_any(),
                                Ok(list) if list.is_empty() => {
                                    view! {
                                        <p class="muted">
                                            "No evidence yet. Add a request and response, tool output or a screenshot that shows how this was tested."
                                        </p>
                                    }
                                        .into_any()
                                }
                                Ok(list) => {
                                    view! {
                                        <ul class="plain item-evidence">
                                            {list
                                                .into_iter()
                                                .map(|e| {
                                                    let from = e.finding.clone();
                                                    // Evidence that belongs to a finding is managed on that finding.
                                                    let removable = from.is_none() && role.can_manage();
                                                    view! {
                                                        <li>
                                                            <details class="evidence-row">
                                                                <summary>
                                                                    <span class="tag">{e.evidence.kind.label()}</span>
                                                                    <span class="evidence-row-title">{e.evidence.title.clone()}</span>
                                                                    <span class="muted evidence-row-origin">
                                                                        {match &from {
                                                                            Some((_, title)) => format!("From finding: {title}"),
                                                                            None => "On this item".to_owned(),
                                                                        }}
                                                                    </span>
                                                                </summary>
                                                                {from
                                                                    .map(|(fid, _)| {
                                                                        view! {
                                                                            <a class="evidence-row-link" href=format!("/engagements/{eid}/findings/{fid}")>
                                                                                "Open the finding"
                                                                            </a>
                                                                        }
                                                                    })}
                                                                <EvidenceBlock
                                                                    evidence=e.evidence
                                                                    engagement=eid
                                                                    removable=removable
                                                                    remove=remove_evidence
                                                                />
                                                            </details>
                                                        </li>
                                                    }
                                                })
                                                .collect_view()}
                                        </ul>
                                    }
                                        .into_any()
                                }
                            }
                        })}
                    </Suspense>
                    {form_status(remove_evidence.value(), None)}
                    {role
                        .can_contribute()
                        .then(|| {
                            view! {
                                <Show
                                    when=move || adding.get()
                                    fallback=move || {
                                        view! {
                                            <button type="button" class="btn add-evidence-toggle" on:click=move |_| adding.set(true)>
                                                "Add evidence"
                                            </button>
                                        }
                                    }
                                >
                                    <AddEvidence
                                        engagement=eid
                                        owner=EvidenceOwner::ChecklistItem(item_id)
                                        action=add_evidence
                                    />
                                    <button type="button" class="btn small add-evidence-toggle" on:click=move |_| adding.set(false)>
                                        "Close"
                                    </button>
                                </Show>
                            }
                        })}
                </section>

                <section aria-labelledby=comment_heading.clone()>
                    <h4 id=comment_heading.clone()>"Comments"</h4>
                    <Suspense fallback=Loading>
                        {move || {
                            let me = me.clone();
                            Suspend::new(async move {
                                match comments.await {
                                    Err(e) => view! { <p class="form-error" role="alert">{err_text(&e)}</p> }.into_any(),
                                    Ok(list) if list.is_empty() => view! { <p class="muted">"No comments yet."</p> }.into_any(),
                                    Ok(list) => view! {
                                        <ul class="plain comments">
                                            {list
                                                .into_iter()
                                                .map(|c| {
                                                    let removable = role.can_manage() || (role.can_contribute() && c.author_id == me.id);
                                                    view! {
                                                        <li class="comment">
                                                            <div class="comment-head">
                                                                <strong>{c.author}</strong>
                                                                <span class="muted mono">{c.created_at}</span>
                                                                {removable
                                                                    .then(|| {
                                                                        view! {
                                                                            <ActionForm action=delete_comment attr:class="comment-delete">
                                                                                <input type="hidden" name="id" value=eid/>
                                                                                <input type="hidden" name="comment_id" value=c.id/>
                                                                                <button class="btn small" type="submit">"Delete"</button>
                                                                            </ActionForm>
                                                                        }
                                                                    })}
                                                            </div>
                                                            <p class="description">{c.body}</p>
                                                        </li>
                                                    }
                                                })
                                                .collect_view()}
                                        </ul>
                                    }
                                    .into_any(),
                                }
                            })
                        }}
                    </Suspense>
                    {form_status(delete_comment.value(), None)}
                    {role
                        .can_contribute()
                        .then(|| {
                            view! {
                                <ActionForm action=add_comment attr:class="note-form">
                                    <input type="hidden" name="id" value=eid/>
                                    <input type="hidden" name="item_id" value=item_id/>
                                    <label class="visually-hidden" for=comment_id.clone()>"New comment"</label>
                                    <textarea id=comment_id.clone() name="body" rows="2" required placeholder="Add a comment"></textarea>
                                    <div class="form-actions">
                                        <button class="btn" type="submit" disabled=move || add_comment.pending().get()>
                                            "Comment"
                                        </button>
                                        {form_status(add_comment.value(), None)}
                                    </div>
                                </ActionForm>
                            }
                        })}
                </section>
            </div>

            <aside class="check-detail-side" aria-label="Linked findings">
                <h4>"Linked findings"</h4>
                {if linked.is_empty() {
                    view! {
                        <p class="muted">"None. Link a finding to this item from the finding's checklist field."</p>
                    }
                        .into_any()
                } else {
                    view! {
                        <ul class="plain linked-findings">
                            {linked
                                .into_iter()
                                .map(|f| {
                                    view! {
                                        <li>
                                            <SeverityTag severity=f.severity/>
                                            <a href=format!("/engagements/{eid}/findings/{}", f.id)>{f.title}</a>
                                        </li>
                                    }
                                })
                                .collect_view()}
                        </ul>
                    }
                        .into_any()
                }}
            </aside>
        </div>
    }
}

/// PM-only: copy another checklist template onto this engagement.
#[component]
fn AddChecklist(engagement: i64, action: ServerAction<AddChecklistToEngagement>) -> impl IntoView {
    let templates = Resource::new(|| (), |_| list_checklist_templates());
    let result = move || {
        match action.value().get()? {
        Ok(0) => Some(view! { <p class="form-ok" role="status">"Every item in that checklist is already here."</p> }.into_any()),
        Ok(n) => Some(view! { <p class="form-ok" role="status">{format!("Added {}.", item_count(n))}</p> }.into_any()),
        Err(e) => Some(view! { <p class="form-error" role="alert">{err_text(&e)}</p> }.into_any()),
    }
    };

    view! {
        <details class="panel">
            <summary class="btn">"Add a checklist"</summary>
            <ActionForm action=action>
                <input type="hidden" name="id" value=engagement/>
                <div class="field">
                    <label for="add-template">"Checklist"</label>
                    <select id="add-template" name="template_id" aria-describedby="add-template-help">
                        <Suspense>
                            {move || Suspend::new(async move {
                                templates
                                    .await
                                    .unwrap_or_default()
                                    .into_iter()
                                    .map(|t| {
                                        view! {
                                            <option value=t.id>
                                                {format!("{} ({}, {})", t.name, t.engagement_type, item_count(t.item_count))}
                                            </option>
                                        }
                                    })
                                    .collect_view()
                            })}
                        </Suspense>
                    </select>
                    <p id="add-template-help" class="help">"Items already on this engagement are skipped."</p>
                </div>
                {result}
                <button class="btn primary" type="submit" disabled=move || action.pending().get()>
                    "Add checklist"
                </button>
            </ActionForm>
        </details>
    }
}
