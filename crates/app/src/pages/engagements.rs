use leptos::prelude::*;
use leptos_meta::Title;

use super::{Loading, RoleTag, SeverityTag, StatusTag, error_view, form_status, use_id, with_id};
use crate::{
    api::*,
    model::{CurrentUser, Engagement, EngagementStatus, ItemStatus, Severity, item_count},
};

#[component]
pub fn EngagementsPage() -> impl IntoView {
    let user = expect_context::<CurrentUser>();
    let create = ServerAction::<CreateEngagement>::new();
    let list = Resource::new(move || create.version().get(), |_| list_engagements());
    let is_admin = user.is_admin;

    view! {
        <Title text="Engagements | RFWT"/>
        <header class="page-header">
            <h1>"Engagements"</h1>
        </header>
        <Suspense fallback=Loading>
            {move || Suspend::new(async move {
                match list.await {
                    Err(e) => error_view(e),
                    Ok(items) if items.is_empty() => {
                        view! {
                            <div class="empty">
                                <h2>"No engagements yet"</h2>
                                <p class="muted">
                                    {if is_admin {
                                        "Create the first engagement below. You become its PM."
                                    } else {
                                        "Engagements you are added to appear here. Ask your PM or an administrator."
                                    }}
                                </p>
                            </div>
                        }
                            .into_any()
                    }
                    Ok(items) => {
                        view! {
                            <div class="table-wrap">
                                <table class="data-table">
                                    <thead>
                                        <tr>
                                            <th scope="col">"Engagement"</th>
                                            <th scope="col">"Client"</th>
                                            <th scope="col">"Window"</th>
                                            <th scope="col">"Status"</th>
                                            <th scope="col">"Your role"</th>
                                            <th scope="col" class="num">"Findings"</th>
                                        </tr>
                                    </thead>
                                    <tbody>
                                        {items
                                            .into_iter()
                                            .map(|e| {
                                                view! {
                                                    <tr>
                                                        <th scope="row">
                                                            <a href=format!("/engagements/{}", e.id)>{e.name}</a>
                                                            <span class="row-sub muted">{e.kind}</span>
                                                        </th>
                                                        <td>{e.client}</td>
                                                        <td class="mono muted">{e.starts_on} " to " {e.ends_on}</td>
                                                        <td>
                                                            <StatusTag status=e.status/>
                                                        </td>
                                                        <td>
                                                            <RoleTag role=e.role/>
                                                        </td>
                                                        <td class="mono num">{e.finding_count}</td>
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
                }
            })}
        </Suspense>
        {is_admin.then(|| view! { <NewEngagement action=create/> })}
    }
}

#[component]
fn NewEngagement(action: ServerAction<CreateEngagement>) -> impl IntoView {
    let templates = Resource::new(|| (), |_| list_checklist_templates());
    let chosen = RwSignal::new(Vec::<i64>::new());
    let toggle = move |id: i64| {
        chosen.update(|ids| {
            if let Some(i) = ids.iter().position(|x| *x == id) {
                ids.remove(i);
            } else {
                ids.push(id);
            }
        })
    };

    view! {
        <details class="panel">
            <summary class="btn primary">"New engagement"</summary>
            <ActionForm action=action>
                <div class="form-grid">
                    <div class="field">
                        <label for="ne-name">"Name"</label>
                        <input id="ne-name" name="name" required maxlength="200"/>
                    </div>
                    <div class="field">
                        <label for="ne-client">"Client"</label>
                        <input id="ne-client" name="client" required maxlength="200"/>
                    </div>
                    <div class="field">
                        <label for="ne-kind">"Type"</label>
                        <input
                            id="ne-kind"
                            name="kind"
                            required
                            maxlength="100"
                            list="ne-kinds"
                            placeholder="Web application"
                            aria-describedby="ne-kind-help"
                            on:change=move |ev| {
                                let kind = event_target_value(&ev);
                                let Some(Ok(list)) = templates.get_untracked() else { return };
                                chosen.update(|ids| {
                                    let matching = list
                                        .iter()
                                        .filter(|t| t.engagement_type.eq_ignore_ascii_case(kind.trim()));
                                    for t in matching {
                                        if !ids.contains(&t.id) {
                                            ids.push(t.id);
                                        }
                                    }
                                });
                            }
                        />
                        <p id="ne-kind-help" class="help">"Picking a type ticks its checklists below."</p>
                    </div>
                    <div class="field-row">
                        <div class="field">
                            <label for="ne-start">"Start date"</label>
                            <input id="ne-start" name="starts_on" type="date" required/>
                        </div>
                        <div class="field">
                            <label for="ne-end">"End date"</label>
                            <input id="ne-end" name="ends_on" type="date" required/>
                        </div>
                    </div>
                    <div class="field wide">
                        <label for="ne-scope">"Scope"</label>
                        <textarea id="ne-scope" name="scope" rows="4" aria-describedby="ne-scope-help"></textarea>
                        <p id="ne-scope-help" class="help">"One target per line: URLs, hosts or IP ranges."</p>
                    </div>
                </div>
                <input
                    type="hidden"
                    name="checklists"
                    prop:value=move || {
                        chosen.get().iter().map(i64::to_string).collect::<Vec<_>>().join(",")
                    }
                />
                <fieldset class="template-picker">
                    <legend>"Checklists"</legend>
                    <Suspense fallback=Loading>
                        {move || Suspend::new(async move {
                            let list = match templates.await {
                                Ok(list) => list,
                                Err(e) => return error_view(e),
                            };
                            let types = {
                                let mut t: Vec<String> = list.iter().map(|t| t.engagement_type.clone()).collect();
                                t.dedup();
                                t
                            };
                            view! {
                                <datalist id="ne-kinds">
                                    {types.into_iter().map(|t| view! { <option value=t></option> }).collect_view()}
                                </datalist>
                                {if list.is_empty() {
                                    view! { <p class="muted">"No checklists yet. Add them on the Checklists page."</p> }.into_any()
                                } else {
                                    view! {
                                        <div class="template-grid">
                                            {list
                                                .into_iter()
                                                .map(|t| {
                                                    let id = t.id;
                                                    let input_id = format!("ne-cl-{id}");
                                                    let label_for = input_id.clone();
                                                    view! {
                                                        <label class="template-option" for=label_for>
                                                            <input
                                                                id=input_id
                                                                type="checkbox"
                                                                prop:checked=move || chosen.get().contains(&id)
                                                                on:change=move |_| toggle(id)
                                                            />
                                                            <span class="template-text">
                                                                <span class="template-name">{t.name}</span>
                                                                <span class="muted">
                                                                    {t.engagement_type} ", " {item_count(t.item_count)}
                                                                </span>
                                                            </span>
                                                        </label>
                                                    }
                                                })
                                                .collect_view()}
                                        </div>
                                    }
                                        .into_any()
                                }}
                            }
                                .into_any()
                        })}
                    </Suspense>
                </fieldset>
                {form_status(action.value(), None)}
                <button class="btn primary" type="submit" disabled=move || action.pending().get()>
                    "Create engagement"
                </button>
            </ActionForm>
        </details>
    }
}

#[component]
pub fn OverviewPage() -> impl IntoView {
    let id = use_id("id");
    let update = ServerAction::<UpdateEngagement>::new();
    let engagement = Resource::new(
        move || (id.get(), update.version().get()),
        |(id, _)| with_id(id, get_engagement),
    );
    let findings = Resource::new(move || id.get(), |id| with_id(id, list_findings));
    let checklist = Resource::new(move || id.get(), |id| with_id(id, get_checklist));

    view! {
        <Suspense fallback=Loading>
            {move || Suspend::new(async move {
                let (e, findings, checklist) = match (engagement.await, findings.await, checklist.await) {
                    (Ok(e), Ok(f), Ok(c)) => (e, f, c),
                    (Err(err), _, _) | (_, Err(err), _) | (_, _, Err(err)) => return error_view(err),
                };
                let by_severity = |s: Severity| findings.iter().filter(|f| f.severity == s).count();
                let tested = checklist.iter().filter(|i| i.status != ItemStatus::NotStarted).count();
                let total = checklist.len();
                let can_manage = e.role.can_manage();
                let id = e.id;
                view! {
                    <Title text=format!("{} | RFWT", e.name)/>
                    <header class="page-header">
                        <h1>{e.name.clone()}</h1>
                        <p class="muted">{e.client.clone()} " · " {e.kind.clone()}</p>
                    </header>
                    <div class="overview">
                        <div class="overview-main">
                            <section aria-labelledby="scope-h">
                                <h2 id="scope-h">"Scope"</h2>
                                {if e.scope.trim().is_empty() {
                                    view! { <p class="muted">"No scope recorded yet."</p> }.into_any()
                                } else {
                                    view! {
                                        <ul class="plain mono">
                                            {e
                                                .scope
                                                .lines()
                                                .filter(|l| !l.trim().is_empty())
                                                .map(|l| view! { <li>{l.trim().to_owned()}</li> })
                                                .collect_view()}
                                        </ul>
                                    }
                                        .into_any()
                                }}
                            </section>
                            <section aria-labelledby="findings-h">
                                <h2 id="findings-h">"Findings"</h2>
                                <dl class="counts">
                                    {Severity::ALL
                                        .iter()
                                        .map(|s| {
                                            view! {
                                                <div>
                                                    <dt>
                                                        <SeverityTag severity=*s/>
                                                    </dt>
                                                    <dd class="mono">{by_severity(*s)}</dd>
                                                </div>
                                            }
                                        })
                                        .collect_view()}
                                </dl>
                                <a href=format!("/engagements/{id}/findings")>"Open findings"</a>
                            </section>
                            <section aria-labelledby="checklist-h">
                                <h2 id="checklist-h">"Checklist"</h2>
                                {if total == 0 {
                                    view! { <p class="muted">"No checklist yet."</p> }.into_any()
                                } else {
                                    view! {
                                        <p>
                                            <span class="stat mono">{tested}</span>
                                            " of "
                                            {total}
                                            " items tested"
                                        </p>
                                    }
                                        .into_any()
                                }}
                                <a href=format!("/engagements/{id}/checklist")>"Open checklist"</a>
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
                                    <dd class="mono">{e.starts_on.clone()} " to " {e.ends_on.clone()}</dd>
                                </div>
                                <div>
                                    <dt>"Your role"</dt>
                                    <dd>
                                        <RoleTag role=e.role/>
                                    </dd>
                                </div>
                            </dl>
                            <a href=format!("/engagements/{id}/members")>"Team and roles"</a>
                        </aside>
                    </div>
                    {can_manage.then(|| view! { <EditEngagement engagement=e.clone() action=update/> })}
                }
                    .into_any()
            })}
        </Suspense>
    }
}

#[component]
fn EditEngagement(engagement: Engagement, action: ServerAction<UpdateEngagement>) -> impl IntoView {
    let e = engagement;
    view! {
        <details class="panel">
            <summary class="btn">"Edit details"</summary>
            <ActionForm action=action>
                <input type="hidden" name="id" value=e.id/>
                <div class="form-grid">
                    <div class="field">
                        <label for="ee-name">"Name"</label>
                        <input id="ee-name" name="name" required maxlength="200" value=e.name/>
                    </div>
                    <div class="field">
                        <label for="ee-client">"Client"</label>
                        <input id="ee-client" name="client" required maxlength="200" value=e.client/>
                    </div>
                    <div class="field">
                        <label for="ee-kind">"Type"</label>
                        <input id="ee-kind" name="kind" required maxlength="100" value=e.kind/>
                    </div>
                    <div class="field">
                        <label for="ee-status">"Status"</label>
                        <select id="ee-status" name="status">
                            {EngagementStatus::ALL
                                .iter()
                                .map(|s| {
                                    view! {
                                        <option value=s.key() selected=*s == e.status>
                                            {s.label()}
                                        </option>
                                    }
                                })
                                .collect_view()}
                        </select>
                    </div>
                    <div class="field-row">
                        <div class="field">
                            <label for="ee-start">"Start date"</label>
                            <input id="ee-start" name="starts_on" type="date" required value=e.starts_on/>
                        </div>
                        <div class="field">
                            <label for="ee-end">"End date"</label>
                            <input id="ee-end" name="ends_on" type="date" required value=e.ends_on/>
                        </div>
                    </div>
                    <div class="field wide">
                        <label for="ee-scope">"Scope"</label>
                        <textarea id="ee-scope" name="scope" rows="4">{e.scope}</textarea>
                    </div>
                </div>
                {form_status(action.value(), Some("Saved."))}
                <button class="btn primary" type="submit" disabled=move || action.pending().get()>
                    "Save changes"
                </button>
            </ActionForm>
        </details>
    }
}
