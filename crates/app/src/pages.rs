use leptos::prelude::*;
use leptos_meta::Title;
use leptos_router::hooks::use_params_map;

use crate::sample::{
    self, CHECKLIST, Engagement, EngagementStatus, Evidence, EvidenceBody, EvidenceKind,
    ItemStatus, Severity,
};

/// The engagement named by the `:id` route parameter.
fn use_engagement() -> Memo<Option<&'static Engagement>> {
    let params = use_params_map();
    Memo::new(move |_| {
        params
            .with(|p| p.get("id"))
            .and_then(|id| sample::engagement(&id))
    })
}

#[component]
fn StatusTag(status: EngagementStatus) -> impl IntoView {
    view! { <span class="tag" data-status=status.key()>{status.label()}</span> }
}

#[component]
fn SeverityTag(severity: Severity) -> impl IntoView {
    view! { <span class="tag" data-severity=severity.key()>{severity.label()}</span> }
}

#[component]
pub fn NotFound() -> impl IntoView {
    #[cfg(feature = "ssr")]
    if let Some(response) = use_context::<leptos_axum::ResponseOptions>() {
        response.set_status(http::StatusCode::NOT_FOUND);
    }

    view! {
        <Title text="Not found | RFWT"/>
        <div class="empty">
            <h1>"Page not found"</h1>
            <p class="muted">"This engagement or page doesn't exist."</p>
            <a href="/">"Back to engagements"</a>
        </div>
    }
}

#[component]
pub fn EngagementsPage() -> impl IntoView {
    view! {
        <Title text="Engagements | RFWT"/>
        <header class="page-header">
            <h1>"Engagements"</h1>
        </header>
        <div class="table-wrap">
            <table class="data-table">
                <thead>
                    <tr>
                        <th scope="col">"Engagement"</th>
                        <th scope="col">"Client"</th>
                        <th scope="col">"Type"</th>
                        <th scope="col">"Window"</th>
                        <th scope="col">"Status"</th>
                        <th scope="col" class="num">"Evidence"</th>
                    </tr>
                </thead>
                <tbody>
                    {sample::ENGAGEMENTS
                        .iter()
                        .map(|e| {
                            let evidence = sample::evidence_for(e.id).count();
                            view! {
                                <tr>
                                    <th scope="row">
                                        <a href=format!("/engagements/{}", e.id)>{e.name}</a>
                                    </th>
                                    <td>{e.client}</td>
                                    <td class="muted">{e.kind}</td>
                                    <td class="mono muted">{e.window}</td>
                                    <td>
                                        <StatusTag status=e.status/>
                                    </td>
                                    <td class="mono num">{evidence}</td>
                                </tr>
                            }
                        })
                        .collect_view()}
                </tbody>
            </table>
        </div>
    }
}

#[component]
pub fn OverviewPage() -> impl IntoView {
    let engagement = use_engagement();
    move || match engagement.get() {
        Some(e) => view! { <Overview engagement=e/> }.into_any(),
        None => view! { <NotFound/> }.into_any(),
    }
}

#[component]
fn Overview(engagement: &'static Engagement) -> impl IntoView {
    let e = engagement;
    let statuses = sample::checklist_status(e.id);
    let count = |s: ItemStatus| statuses.iter().filter(|x| **x == s).count();
    let tested = statuses.len() - count(ItemStatus::NotStarted);
    let recent: Vec<&Evidence> = {
        let mut v: Vec<_> = sample::evidence_for(e.id).collect();
        v.sort_by(|a, b| b.added.cmp(a.added));
        v.truncate(3);
        v
    };

    view! {
        <Title text=format!("{} | RFWT", e.name)/>
        <header class="page-header">
            <h1>{e.name}</h1>
            <p class="muted">{e.client} " · " {e.kind}</p>
        </header>
        <div class="overview">
            <div class="overview-main">
                <section aria-labelledby="scope-h">
                    <h2 id="scope-h">"Scope"</h2>
                    <ul class="plain mono">
                        {e.scope.iter().map(|t| view! { <li>{*t}</li> }).collect_view()}
                    </ul>
                </section>

                <section aria-labelledby="progress-h">
                    <h2 id="progress-h">"Checklist"</h2>
                    <p>
                        <span class="stat mono">{tested}</span>
                        " of "
                        {statuses.len()}
                        " items tested"
                    </p>
                    <dl class="counts">
                        {[ItemStatus::Finding, ItemStatus::NoIssue, ItemStatus::NotApplicable, ItemStatus::NotStarted]
                            .into_iter()
                            .map(|s| {
                                view! {
                                    <div>
                                        <dt>{s.label()}</dt>
                                        <dd class="mono">{count(s)}</dd>
                                    </div>
                                }
                            })
                            .collect_view()}
                    </dl>
                    <a href=format!("/engagements/{}/checklist", e.id)>"Open checklist"</a>
                </section>

                <section aria-labelledby="recent-h">
                    <h2 id="recent-h">"Recent evidence"</h2>
                    {if recent.is_empty() {
                        view! {
                            <p class="muted">
                                "No evidence yet. Screenshots, HTTP pairs and tool output added by the team appear here."
                            </p>
                        }
                            .into_any()
                    } else {
                        view! {
                            <ul class="plain recent">
                                {recent
                                    .into_iter()
                                    .map(|ev| {
                                        view! {
                                            <li>
                                                <span>{ev.title}</span>
                                                <span class="muted mono">
                                                    {ev.body.kind().label()} " · " {ev.added}
                                                </span>
                                            </li>
                                        }
                                    })
                                    .collect_view()}
                            </ul>
                            <a href=format!("/engagements/{}/evidence", e.id)>"All evidence"</a>
                        }
                            .into_any()
                    }}
                </section>
            </div>

            <aside class="overview-side" aria-label="Engagement details">
                <dl class="facts">
                    <div>
                        <dt>"Status"</dt>
                        <dd>
                            <StatusTag status=e.status/>
                        </dd>
                    </div>
                    <div>
                        <dt>"Window"</dt>
                        <dd class="mono">{e.window}</dd>
                    </div>
                </dl>
                <h2>"Team"</h2>
                <ul class="plain team">
                    {e
                        .team
                        .iter()
                        .map(|m| {
                            view! {
                                <li>
                                    <span>{m.name}</span>
                                    <span class="muted">{m.role.label()}</span>
                                </li>
                            }
                        })
                        .collect_view()}
                </ul>
            </aside>
        </div>
    }
}

#[component]
pub fn EvidencePage() -> impl IntoView {
    let engagement = use_engagement();
    move || match engagement.get() {
        Some(e) => view! { <EvidenceView engagement=e/> }.into_any(),
        None => view! { <NotFound/> }.into_any(),
    }
}

const FILTERS: [(Option<EvidenceKind>, &str); 4] = [
    (None, "All"),
    (Some(EvidenceKind::Http), "HTTP"),
    (Some(EvidenceKind::Screenshot), "Screenshots"),
    (Some(EvidenceKind::Output), "Tool output"),
];

#[component]
fn EvidenceView(engagement: &'static Engagement) -> impl IntoView {
    let e = engagement;
    let filter = RwSignal::new(None::<EvidenceKind>);
    let selected = RwSignal::new(None::<u32>);
    let has_any = sample::evidence_for(e.id).next().is_some();

    let items = Memo::new(move |_| {
        let kind = filter.get();
        sample::evidence_for(e.id)
            .filter(|ev| kind.is_none_or(|k| ev.body.kind() == k))
            .collect::<Vec<&'static Evidence>>()
    });
    // The explicitly selected item, or the first one that matches the filter.
    let current = Memo::new(move |_| {
        items.with(|list| {
            selected
                .get()
                .and_then(|id| list.iter().find(|ev| ev.id == id))
                .or(list.first())
                .copied()
        })
    });

    view! {
        <Title text=format!("Evidence | {} | RFWT", e.name)/>
        <header class="page-header">
            <h1>"Evidence"</h1>
            <p class="muted">{e.name}</p>
        </header>
        <Show
            when=move || has_any
            fallback=|| {
                view! {
                    <div class="empty">
                        <h2>"No evidence yet"</h2>
                        <p class="muted">
                            "Screenshots, HTTP request/response pairs and tool output added by the team appear here, linked to checklist items."
                        </p>
                    </div>
                }
            }
        >
            <div class="filters" role="group" aria-label="Filter by type">
                {FILTERS
                    .into_iter()
                    .map(|(kind, label)| {
                        view! {
                            <button
                                type="button"
                                class="chip"
                                aria-pressed=move || (filter.get() == kind).to_string()
                                on:click=move |_| filter.set(kind)
                            >
                                {label}
                            </button>
                        }
                    })
                    .collect_view()}
            </div>
            <div class="evidence-layout">
                <ul class="evidence-list" aria-label="Evidence items">
                    {move || {
                        let list = items.get();
                        if list.is_empty() {
                            return view! {
                                <li class="muted list-empty">"Nothing of this type yet."</li>
                            }
                                .into_any();
                        }
                        list.into_iter()
                            .map(|ev| {
                                let is_current = move || {
                                    current.get().map(|c| c.id) == Some(ev.id)
                                };
                                view! {
                                    <li>
                                        <button
                                            type="button"
                                            class="evidence-item"
                                            aria-current=move || is_current().then_some("true")
                                            on:click=move |_| selected.set(Some(ev.id))
                                        >
                                            <span class="evidence-title">{ev.title}</span>
                                            <span class="muted mono evidence-meta">
                                                {ev.body.kind().label()} " · " {ev.author}
                                            </span>
                                        </button>
                                    </li>
                                }
                            })
                            .collect_view()
                            .into_any()
                    }}
                </ul>
                <section class="evidence-detail" aria-live="polite">
                    {move || current.get().map(|ev| view! { <EvidenceDetail evidence=ev/> })}
                </section>
            </div>
        </Show>
    }
}

#[component]
fn EvidenceDetail(evidence: &'static Evidence) -> impl IntoView {
    let ev = evidence;
    let checklist = ev
        .checklist_ref
        .and_then(|id| CHECKLIST.iter().find(|c| c.id == id))
        .map(|c| format!("{} {}", c.id, c.title));

    // Captured data is rendered as text nodes only, so HTML in a response stays inert.
    let body = match ev.body {
        EvidenceBody::Http { request, response } => view! {
            <h3>"Request"</h3>
            <pre class="code">{request}</pre>
            <h3>"Response"</h3>
            <pre class="code">{response}</pre>
        }
        .into_any(),
        EvidenceBody::Screenshot { file } => view! {
            <div class="file-slot">
                <p class="mono">{file}</p>
                <p class="muted">"Image preview appears here once file storage is in place."</p>
            </div>
        }
        .into_any(),
        EvidenceBody::Output { tool, text } => view! {
            <h3>{tool}</h3>
            <pre class="code">{text}</pre>
        }
        .into_any(),
    };

    view! {
        <article>
            <header class="detail-header">
                <h2>{ev.title}</h2>
                {ev.severity.map(|s| view! { <SeverityTag severity=s/> })}
            </header>
            <p class="mono muted target">{ev.target}</p>
            <dl class="facts inline">
                <div>
                    <dt>"Added by"</dt>
                    <dd>{ev.author}</dd>
                </div>
                <div>
                    <dt>"Added"</dt>
                    <dd class="mono">{ev.added}</dd>
                </div>
                <div>
                    <dt>"Checklist"</dt>
                    <dd>{checklist.unwrap_or_else(|| "Not linked".to_owned())}</dd>
                </div>
            </dl>
            {body}
        </article>
    }
}

#[component]
pub fn ChecklistPage() -> impl IntoView {
    let engagement = use_engagement();
    move || match engagement.get() {
        Some(e) => view! { <ChecklistView engagement=e/> }.into_any(),
        None => view! { <NotFound/> }.into_any(),
    }
}

#[component]
fn ChecklistView(engagement: &'static Engagement) -> impl IntoView {
    let e = engagement;
    let statuses = RwSignal::new(sample::checklist_status(e.id));
    let summary = move || {
        statuses.with(|s| {
            let tested = s.iter().filter(|x| **x != ItemStatus::NotStarted).count();
            let findings = s.iter().filter(|x| **x == ItemStatus::Finding).count();
            let noun = if findings == 1 { "finding" } else { "findings" };
            format!("{tested} of {} tested, {findings} {noun}", s.len())
        })
    };

    let mut categories: Vec<&str> = Vec::new();
    for item in CHECKLIST {
        if !categories.contains(&item.category) {
            categories.push(item.category);
        }
    }

    view! {
        <Title text=format!("Checklist | {} | RFWT", e.name)/>
        <header class="page-header">
            <h1>"Checklist"</h1>
            <p class="muted">"OWASP WSTG · " {e.name}</p>
        </header>
        <p class="summary mono" aria-live="polite">{summary}</p>
        {categories
            .into_iter()
            .map(|category| {
                view! {
                    <section class="check-group">
                        <h2>{category}</h2>
                        <ul class="plain">
                            {CHECKLIST
                                .iter()
                                .enumerate()
                                .filter(|(_, item)| item.category == category)
                                .map(|(i, item)| {
                                    let select_id = format!("status-{}", item.id);
                                    let linked = sample::evidence_for(e.id)
                                        .filter(|ev| ev.checklist_ref == Some(item.id))
                                        .count();
                                    let status = move || statuses.with(|s| s[i]);
                                    view! {
                                        <li class="check-row">
                                            <span class="mono check-id">{item.id}</span>
                                            <span class="check-title">{item.title}</span>
                                            <span class="muted mono check-evidence">
                                                {(linked > 0)
                                                    .then(|| {
                                                        if linked == 1 {
                                                            "1 evidence item".to_owned()
                                                        } else {
                                                            format!("{linked} evidence items")
                                                        }
                                                    })}
                                            </span>
                                            <label class="visually-hidden" for=select_id.clone()>
                                                "Status for " {item.id}
                                            </label>
                                            <select
                                                id=select_id
                                                class="status-select"
                                                data-status=move || status().key()
                                                on:change=move |ev| {
                                                    if let Some(s) = ItemStatus::from_key(&event_target_value(&ev)) {
                                                        statuses.update(|v| v[i] = s);
                                                    }
                                                }
                                            >
                                                {ItemStatus::ALL
                                                    .into_iter()
                                                    .map(|s| {
                                                        view! {
                                                            <option value=s.key() selected=move || status() == s>
                                                                {s.label()}
                                                            </option>
                                                        }
                                                    })
                                                    .collect_view()}
                                            </select>
                                        </li>
                                    }
                                })
                                .collect_view()}
                        </ul>
                    </section>
                }
            })
            .collect_view()}
    }
}

#[component]
pub fn AiAccessPage() -> impl IntoView {
    view! {
        <Title text="AI access | RFWT"/>
        <header class="page-header">
            <h1>"AI access"</h1>
        </header>
        <div class="prose">
            <p>
                "Local AI tools such as Ollama or LM Studio read engagement evidence through a read-only API. Each token is scoped to one engagement, expires, and can be revoked. Evidence never leaves your infrastructure."
            </p>
            <h2>"Planned endpoint"</h2>
            <pre class="code">
                "GET /api/v1/engagements/{id}/evidence?q=idor\nAuthorization: Bearer <token>"
            </pre>
        </div>
        <div class="empty">
            <h2>"No API tokens"</h2>
            <p class="muted">"Token management arrives with the API. Tokens you create will be listed here."</p>
        </div>
    }
}

#[cfg(all(test, feature = "ssr"))]
mod tests {
    use super::*;

    #[test]
    fn captured_html_is_rendered_as_inert_text() {
        let xss = sample::EVIDENCE
            .iter()
            .find(|e| matches!(e.body, EvidenceBody::Http { response, .. } if response.contains("<script>")))
            .expect("sample contains a reflected script payload");

        let html = Owner::new().with(|| view! { <EvidenceDetail evidence=xss/> }.to_html());

        assert!(!html.contains("<script>"), "{html}");
        assert!(html.contains("&lt;script&gt;"), "{html}");
    }
}
