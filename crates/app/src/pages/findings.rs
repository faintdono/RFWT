use leptos::prelude::*;
use leptos_meta::Title;
use leptos_router::hooks::use_query_map;

use super::{ConfirmDelete, Loading, SeverityTag, error_view, form_status, use_id, with_id};
use crate::{
    api::*,
    model::{Evidence, EvidenceKind, EvidenceOwner, Finding, Severity},
};

#[component]
pub fn FindingsPage() -> impl IntoView {
    let id = use_id("id");
    let create = ServerAction::<CreateFinding>::new();
    let engagement = Resource::new(move || id.get(), |id| with_id(id, get_engagement));
    let findings = Resource::new(
        move || (id.get(), create.version().get()),
        |(id, _)| with_id(id, list_findings),
    );

    view! {
        <Suspense fallback=Loading>
            {move || Suspend::new(async move {
                let (e, items) = match (engagement.await, findings.await) {
                    (Ok(e), Ok(f)) => (e, f),
                    (Err(err), _) | (_, Err(err)) => return error_view(err),
                };
                let eid = e.id;
                view! {
                    <Title text=format!("Findings | {} | RFWT", e.name)/>
                    <header class="page-header">
                        <h1>"Findings"</h1>
                        <p class="muted">{e.name.clone()}</p>
                    </header>
                    {if items.is_empty() {
                        view! {
                            <div class="empty">
                                <h2>"No findings yet"</h2>
                                <p class="muted">
                                    {if e.role.can_contribute() {
                                        "Record the first finding below, then attach HTTP requests, tool output or screenshots to it."
                                    } else {
                                        "Findings recorded by the team appear here."
                                    }}
                                </p>
                            </div>
                        }
                            .into_any()
                    } else {
                        view! {
                            <div class="table-wrap">
                                <table class="data-table">
                                    <thead>
                                        <tr>
                                            <th scope="col">"Severity"</th>
                                            <th scope="col">"Finding"</th>
                                            <th scope="col">"Target"</th>
                                            <th scope="col" class="num">"Evidence"</th>
                                            <th scope="col">"Updated"</th>
                                        </tr>
                                    </thead>
                                    <tbody>
                                        {items
                                            .into_iter()
                                            .map(|f| {
                                                view! {
                                                    <tr>
                                                        <td>
                                                            <SeverityTag severity=f.severity/>
                                                        </td>
                                                        <th scope="row">
                                                            <a href=format!(
                                                                "/engagements/{eid}/findings/{}",
                                                                f.id,
                                                            )>{f.title}</a>
                                                        </th>
                                                        <td class="mono muted cell-clip">{f.target}</td>
                                                        <td class="mono num">{f.evidence_count}</td>
                                                        <td class="mono muted">{f.updated_at}</td>
                                                    </tr>
                                                }
                                            })
                                            .collect_view()}
                                    </tbody>
                                </table>
                            </div>
                        }
                            .into_any()
                    }}
                    {e
                        .role
                        .can_contribute()
                        .then(|| {
                            view! {
                                <details class="panel">
                                    <summary class="btn primary">"New finding"</summary>
                                    <ActionForm action=create>
                                        <input type="hidden" name="id" value=eid/>
                                        <FindingFields engagement=eid finding=None/>
                                        {form_status(create.value(), None)}
                                        <button
                                            class="btn primary"
                                            type="submit"
                                            disabled=move || create.pending().get()
                                        >
                                            "Create finding"
                                        </button>
                                    </ActionForm>
                                </details>
                            }
                        })}
                }
                    .into_any()
            })}
        </Suspense>
    }
}

/// Inputs shared by the new-finding and edit-finding forms.
#[component]
fn FindingFields(engagement: i64, finding: Option<Finding>) -> impl IntoView {
    let checklist = Resource::new(move || engagement, get_checklist);
    let title = finding
        .as_ref()
        .map(|f| f.title.clone())
        .unwrap_or_default();
    let severity = finding.as_ref().map_or(Severity::Medium, |f| f.severity);
    let target = finding
        .as_ref()
        .map(|f| f.target.clone())
        .unwrap_or_default();
    let description = finding
        .as_ref()
        .map(|f| f.description.clone())
        .unwrap_or_default();
    let checklist_ref = finding.as_ref().and_then(|f| f.checklist_ref.clone());

    view! {
        <div class="form-grid">
            <div class="field wide">
                <label for="f-title">"Title"</label>
                <input id="f-title" name="title" required maxlength="300" value=title/>
            </div>
            <div class="field">
                <label for="f-severity">"Severity"</label>
                <select id="f-severity" name="severity">
                    {Severity::ALL
                        .iter()
                        .map(|s| {
                            view! {
                                <option value=s.key() selected=*s == severity>
                                    {s.label()}
                                </option>
                            }
                        })
                        .collect_view()}
                </select>
            </div>
            <div class="field">
                <label for="f-checklist">"Checklist item"</label>
                <select id="f-checklist" name="checklist_ref">
                    <option value="" selected=checklist_ref.is_none()>
                        "Not linked"
                    </option>
                    <Suspense>
                        {move || {
                            let checklist_ref = checklist_ref.clone();
                            Suspend::new(async move {
                                let items = checklist.await.unwrap_or_default();
                                // One group per category, in checklist order.
                                let mut categories: Vec<String> = Vec::new();
                                for i in &items {
                                    if !categories.contains(&i.category) {
                                        categories.push(i.category.clone());
                                    }
                                }
                                categories
                                    .into_iter()
                                    .map(|category| {
                                        let options = items
                                            .iter()
                                            .filter(|i| i.category == category)
                                            .map(|i| {
                                                let selected = checklist_ref.as_deref() == Some(i.item_ref.as_str());
                                                view! {
                                                    <option value=i.item_ref.clone() selected=selected>
                                                        {format!("{} {}", i.item_ref, i.title)}
                                                    </option>
                                                }
                                            })
                                            .collect_view();
                                        view! { <optgroup label=category>{options}</optgroup> }
                                    })
                                    .collect_view()
                            })
                        }}
                    </Suspense>
                </select>
            </div>
            <div class="field wide">
                <label for="f-target">"Affected target"</label>
                <input
                    id="f-target"
                    name="target"
                    maxlength="2000"
                    value=target
                    aria-describedby="f-target-help"
                />
                <p id="f-target-help" class="help">"URL, endpoint or host, for example GET /api/v2/invoices/{id}"</p>
            </div>
            <div class="field wide">
                <label for="f-description">"Description"</label>
                <textarea id="f-description" name="description" rows="6">
                    {description}
                </textarea>
            </div>
        </div>
    }
}

#[component]
pub fn FindingPage() -> impl IntoView {
    let id = use_id("id");
    let fid = use_id("fid");
    let update = ServerAction::<UpdateFinding>::new();
    let remove = ServerAction::<DeleteFinding>::new();
    let add_text = ServerAction::<AddTextEvidence>::new();
    let remove_evidence = ServerAction::<DeleteEvidence>::new();

    let engagement = Resource::new(move || id.get(), |id| with_id(id, get_engagement));
    let finding = Resource::new(
        move || {
            (
                id.get(),
                fid.get(),
                update.version().get(),
                add_text.version().get(),
                remove_evidence.version().get(),
            )
        },
        |(id, fid, ..)| async move {
            with_id(id, |id| with_id(fid, move |fid| get_finding(id, fid))).await
        },
    );

    view! {
        <Suspense fallback=Loading>
            {move || Suspend::new(async move {
                let (e, f) = match (engagement.await, finding.await) {
                    (Ok(e), Ok(f)) => (e, f),
                    (Err(err), _) | (_, Err(err)) => return error_view(err),
                };
                let eid = e.id;
                let role = e.role;
                // Copies for the form closures below, which take ownership of what they use.
                let finding_id = f.id;
                let editable = f.clone();
                let checklist = match (&f.checklist_ref, &f.checklist_title) {
                    (Some(r), Some(t)) => format!("{r} {t}"),
                    (Some(r), None) => r.clone(),
                    (None, _) => "Not linked".to_owned(),
                };
                view! {
                    <Title text=format!("{} | RFWT", f.title)/>
                    <nav class="breadcrumb" aria-label="Breadcrumb">
                        <a href=format!("/engagements/{eid}/findings")>"Findings"</a>
                    </nav>
                    <header class="page-header finding-header">
                        <div class="title-row">
                            <h1>{f.title.clone()}</h1>
                            <SeverityTag severity=f.severity/>
                        </div>
                        <p class="mono muted target">
                            {if f.target.is_empty() { "No target recorded".to_owned() } else { f.target.clone() }}
                        </p>
                    </header>
                    <dl class="facts inline">
                        <div>
                            <dt>"Checklist"</dt>
                            <dd>{checklist}</dd>
                        </div>
                        <div>
                            <dt>"Reported by"</dt>
                            <dd>{f.created_by.clone()}</dd>
                        </div>
                        <div>
                            <dt>"Updated"</dt>
                            <dd class="mono">{f.updated_at.clone()}</dd>
                        </div>
                    </dl>
                    <section class="section" aria-labelledby="desc-h">
                        <h2 id="desc-h">"Description"</h2>
                        {if f.description.trim().is_empty() {
                            view! { <p class="muted">"No description yet."</p> }.into_any()
                        } else {
                            view! { <div class="description">{f.description.clone()}</div> }.into_any()
                        }}
                    </section>
                    {role
                        .can_contribute()
                        .then(|| {
                            view! {
                                <details class="panel">
                                    <summary class="btn">"Edit finding"</summary>
                                    <ActionForm action=update>
                                        <input type="hidden" name="id" value=eid/>
                                        <input type="hidden" name="finding_id" value=finding_id/>
                                        <FindingFields engagement=eid finding=Some(editable)/>
                                        {form_status(update.value(), Some("Saved."))}
                                        <button
                                            class="btn primary"
                                            type="submit"
                                            disabled=move || update.pending().get()
                                        >
                                            "Save finding"
                                        </button>
                                    </ActionForm>
                                </details>
                            }
                        })}
                    <section class="section" aria-labelledby="evidence-h">
                        <h2 id="evidence-h">"Evidence"</h2>
                        {form_status(remove_evidence.value(), None)}
                        {if f.evidence.is_empty() {
                            view! {
                                <p class="muted">
                                    "No evidence attached. Add an HTTP request and response, tool output or a screenshot."
                                </p>
                            }
                                .into_any()
                        } else {
                            f.evidence
                                .iter()
                                .cloned()
                                .map(|ev| {
                                    view! {
                                        <EvidenceBlock
                                            evidence=ev
                                            engagement=eid
                                            removable=role.can_manage()
                                            remove=remove_evidence
                                        />
                                    }
                                })
                                .collect_view()
                                .into_any()
                        }}
                    </section>
                    {role
                        .can_contribute()
                        .then(|| view! { <AddEvidence engagement=eid owner=EvidenceOwner::Finding(finding_id) action=add_text/> })}
                    {role
                        .can_manage()
                        .then(|| {
                            view! {
                                <section class="section danger-zone" aria-labelledby="danger-h">
                                    <h2 id="danger-h">"Delete finding"</h2>
                                    <p class="muted">"Removes the finding and all of its evidence, including uploaded files."</p>
                                    <ConfirmDelete label="Delete finding">
                                        <ActionForm action=remove>
                                            <input type="hidden" name="id" value=eid/>
                                            <input type="hidden" name="finding_id" value=finding_id/>
                                            {form_status(remove.value(), None)}
                                            <button class="btn danger" type="submit">
                                                "Delete permanently"
                                            </button>
                                        </ActionForm>
                                    </ConfirmDelete>
                                </section>
                            }
                        })}
                }
                    .into_any()
            })}
        </Suspense>
    }
}

#[component]
pub(super) fn EvidenceBlock(
    evidence: Evidence,
    engagement: i64,
    /// Show Delete (PMs, and only where the evidence is owned by this page).
    removable: bool,
    remove: ServerAction<DeleteEvidence>,
) -> impl IntoView {
    let ev = evidence;
    // Captured content is only ever rendered as text nodes, so HTML in a
    // response or tool output stays inert.
    let body = match ev.kind {
        EvidenceKind::Http => view! {
            <h4>"Request"</h4>
            <pre class="code">{ev.body.clone()}</pre>
            <h4>"Response"</h4>
            <pre class="code">{ev.body2.clone()}</pre>
        }
        .into_any(),
        EvidenceKind::Output => view! { <pre class="code">{ev.body.clone()}</pre> }.into_any(),
        EvidenceKind::Screenshot => view! {
            <figure class="screenshot">
                <a href=format!("/files/{}", ev.id) target="_blank" rel="noopener">
                    <img src=format!("/files/{}", ev.id) alt=ev.title.clone() loading="lazy"/>
                </a>
                <figcaption class="mono muted">{ev.original_name.clone().unwrap_or_default()}</figcaption>
            </figure>
        }
        .into_any(),
    };

    view! {
        <article class="evidence-block">
            <header class="evidence-head">
                <div>
                    <h3>{ev.title.clone()}</h3>
                    <p class="muted evidence-meta">
                        {ev.kind.label()} ", added by " {ev.created_by.clone()} " on "
                        <span class="mono">{ev.created_at.clone()}</span>
                    </p>
                </div>
                <div class="evidence-actions">
                    {(ev.kind == EvidenceKind::Screenshot)
                        .then(|| {
                            view! {
                                <a
                                    class="btn"
                                    href=format!("/files/{}/download", ev.id)
                                    download=ev.original_name.clone().unwrap_or_default()
                                >
                                    "Download"
                                </a>
                            }
                        })}
                    {removable
                        .then(|| {
                            view! {
                                <ConfirmDelete label="Delete">
                                    <ActionForm action=remove>
                                        <input type="hidden" name="id" value=engagement/>
                                        <input type="hidden" name="evidence_id" value=ev.id/>
                                        <button class="btn danger small" type="submit">
                                            "Delete evidence"
                                        </button>
                                    </ActionForm>
                                </ConfirmDelete>
                            }
                        })}
                </div>
            </header>
            {body}
            <p class="hash mono muted" title="SHA-256 recorded when the evidence was added">
                "sha256 " {ev.sha256.clone()}
            </p>
        </article>
    }
}

const UPLOAD_MESSAGES: &[(&str, &str)] = &[
    ("ok", "Screenshot uploaded."),
    ("type", "Only PNG, JPEG, GIF and WebP images are accepted."),
    ("size", "File is larger than 10 MB."),
    ("empty", "Choose a file to upload."),
    (
        "title",
        "Give the screenshot a title (up to 300 characters).",
    ),
    (
        "denied",
        "Your role on this engagement does not allow uploads.",
    ),
    ("error", "Upload failed. The server log has details."),
];

#[component]
pub(super) fn AddEvidence(
    engagement: i64,
    owner: EvidenceOwner,
    action: ServerAction<AddTextEvidence>,
) -> impl IntoView {
    let query = use_query_map();
    // Coming back from an upload: stay on the Screenshot tab.
    let kind = RwSignal::new(if query.with_untracked(|q| q.get("upload").is_some()) {
        EvidenceKind::Screenshot
    } else {
        EvidenceKind::Http
    });
    let upload = move || {
        query
            .with(|q| q.get("upload"))
            .and_then(|code| UPLOAD_MESSAGES.iter().find(|(c, _)| *c == code))
            .map(|(code, msg)| {
                let class = if *code == "ok" {
                    "form-ok"
                } else {
                    "form-error"
                };
                let role = if *code == "ok" { "status" } else { "alert" };
                view! { <p class=class role=role>{*msg}</p> }
            })
    };
    // Reset the inputs after a successful save.
    let form = NodeRef::<leptos::html::Form>::new();
    Effect::new(move |_| {
        if let (Some(Ok(())), Some(form)) = (action.value().get(), form.get()) {
            form.reset();
        }
    });

    view! {
        <section class="section panel-static" aria-labelledby="add-h">
            <h2 id="add-h">"Add evidence"</h2>
            {upload}
            <fieldset class="segmented">
                <legend class="visually-hidden">"Evidence type"</legend>
                {EvidenceKind::ALL
                    .iter()
                    .map(|k| {
                        let k = *k;
                        view! {
                            <label>
                                <input
                                    type="radio"
                                    name="evidence-kind"
                                    value=k.key()
                                    checked=move || kind.get() == k
                                    on:change=move |_| kind.set(k)
                                />
                                {k.label()}
                            </label>
                        }
                    })
                    .collect_view()}
            </fieldset>
            <div hidden=move || kind.get() == EvidenceKind::Screenshot>
                <ActionForm action=action node_ref=form>
                    <input type="hidden" name="id" value=engagement/>
                    <input type="hidden" name=owner.field() value=owner.id()/>
                    <input type="hidden" name="kind" value=move || kind.get().key()/>
                    <div class="form-grid">
                        <div class="field wide">
                            <label for="ev-title">"Title"</label>
                            <input id="ev-title" name="title" required maxlength="300"/>
                        </div>
                        <div class="field wide">
                            <label for="ev-body">
                                {move || if kind.get() == EvidenceKind::Http { "Request" } else { "Output" }}
                            </label>
                            <textarea id="ev-body" name="body" rows="8" class="mono" spellcheck="false" required></textarea>
                        </div>
                        <div class="field wide" hidden=move || kind.get() != EvidenceKind::Http>
                            <label for="ev-body2">"Response"</label>
                            <textarea id="ev-body2" name="body2" rows="8" class="mono" spellcheck="false"></textarea>
                        </div>
                    </div>
                    {form_status(action.value(), Some("Evidence added."))}
                    <button class="btn primary" type="submit" disabled=move || action.pending().get()>
                        "Add evidence"
                    </button>
                </ActionForm>
            </div>
            // Multipart upload handled by the server's /upload route, which
            // applies the same role check and validates the file contents.
            <form
                hidden=move || kind.get() != EvidenceKind::Screenshot
                method="post"
                action="/upload"
                enctype="multipart/form-data"
            >
                <input type="hidden" name="id" value=engagement/>
                <input type="hidden" name=owner.field() value=owner.id()/>
                <div class="form-grid">
                    <div class="field wide">
                        <label for="up-title">"Title"</label>
                        <input id="up-title" name="title" required maxlength="300"/>
                    </div>
                    <div class="field wide">
                        <label for="up-file">"Screenshot"</label>
                        <input
                            id="up-file"
                            name="file"
                            type="file"
                            accept="image/png,image/jpeg,image/gif,image/webp"
                            required
                            aria-describedby="up-file-help"
                        />
                        <p id="up-file-help" class="help">"PNG, JPEG, GIF or WebP, up to 10 MB."</p>
                    </div>
                </div>
                <button class="btn primary" type="submit">
                    "Upload screenshot"
                </button>
            </form>
        </section>
    }
}
