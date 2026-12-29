use std::f64::consts::{FRAC_PI_2, TAU};

use leptos::prelude::*;
use leptos_meta::Title;

use super::{
    Avatar, EngagementContext, Loading, ProgressMeter, RoleTag, SeverityStrip, SeverityTag,
    StatusTag, error_view, form_status, modal::Modal, ok_version, use_id, with_id,
};
use super::{PAGE_ACTIONS, PAGE_HEADER, PAGE_META, PAGE_TITLE};
use crate::{
    api::*,
    model::{
        ActivityEntry, ChecklistEntry, CurrentUser, Engagement, EngagementFieldType,
        EngagementFieldValue, EngagementStatus, FindingSummary, ItemStatus, Member, Role, Severity,
        item_count, people_count,
    },
    today_api::{
        PentesterToday, PmToday, Today, TodayFinding, TodayList, TodayLists, ViewerToday, get_today,
    },
};

// Layout of these pages, as Tailwind utilities.

/// A column of boxes on the overview: the main one and the side one.
const COLUMN: &str = "flex min-w-0 flex-col gap-6";
/// A titled box on the overview.
const CARD: &str = "panel-static flex min-w-0 flex-col gap-4";
/// The top line of a box: its title, then a link or a tag at the far end.
const CARD_HEAD: &str = "flex flex-wrap items-center justify-between gap-x-3 gap-y-2";
/// The title of a box.
const CARD_TITLE: &str = "m-0 text-lg font-[600]";
/// A warning chip that is a link; the chip's edge takes its text colour on hover.
const GAP_LINK: &str = "inline-flex min-h-6 items-center py-[0.1875rem] [text-decoration:none] pointer-coarse:min-h-[44px] [&:hover_.chip]:border-current";
/// The lists of Today: two columns of boxes, one column when narrow.
const TODAY_GRID: &str = "grid grid-cols-[repeat(2,minmax(0,1fr))] [align-items:start] gap-6 max-[1081px]:grid-cols-[minmax(0,1fr)]";
/// One row of a list on Today: a pill or a figure, then a link to the thing.
const TODAY_ROW: &str = "flex min-h-(--row-h) flex-wrap items-center gap-x-3 gap-y-1 py-1 text-sm not-first:border-t not-first:border-t-rule";
/// The heading of a list on Today, one step under the "Today" heading.
const TODAY_TITLE: &str = "m-0 text-md font-[600]";
/// The link in a row of Today: the name of the thing it opens.
const TODAY_LINK: &str = "min-w-0 flex-1 font-[500] wrap-anywhere";
/// One line of a breakdown, above its bar: a name, then figures at the far end.
const BAR_LINE: &str = "flex flex-wrap items-center gap-2 text-sm";
/// The track of a small progress bar.
const BAR: &str = "h-1.5 overflow-hidden rounded-pill bg-raised";
/// The filled part of a bar; its width is set inline.
const BAR_FILL: &str = "block h-full rounded-pill bg-action";
/// The filled part of a bar that counts finished work.
const BAR_FILL_OK: &str = "block h-full rounded-pill bg-ok";
/// A date, which never breaks inside.
const DATE: &str = "mono whitespace-nowrap";
/// A checklist to attach, as a tile holding a checkbox. Ticked tiles take the
/// action colour, the tile shows the checkbox's focus, and hover only marks
/// tiles that are not ticked.
const TEMPLATE_TILE: &str = "flex cursor-pointer items-start gap-3 rounded-base border border-rule bg-panel p-3 [transition:border-color_120ms_ease-out,background-color_120ms_ease-out] pointer-coarse:min-h-[2.75rem] motion-reduce:[transition:none] has-[:checked]:border-action has-[:checked]:bg-action-soft has-[:focus-visible]:[outline:2px_solid_var(--color-focus)] has-[:focus-visible]:outline-offset-2 [&:hover:not(:has(:checked))]:border-control-edge [&:hover:not(:has(:checked))]:bg-raised";

#[component]
pub fn EngagementsPage() -> impl IntoView {
    let user = expect_context::<CurrentUser>();
    let create = ServerAction::<CreateEngagement>::new();
    let refresh = RwSignal::new(0usize);
    let c_ok = ok_version(create);
    Effect::new(move |prev: Option<usize>| {
        let cur = c_ok.get();
        if prev.is_some_and(|p| cur > p) {
            refresh.update(|n| *n += 1);
        }
        cur
    });
    let list = Resource::new(move || refresh.get(), |_| list_engagements());
    let is_admin = user.is_admin;
    let new_open = RwSignal::new(false);

    view! {
        <Title text="Engagements | RFWT"/>
        <header class=PAGE_HEADER>
            <div class=PAGE_TITLE>
                <h1>"Engagements"</h1>
                // Counts arrive with the list; the title shows at once.
                <Suspense fallback=|| ()>
                    {move || Suspend::new(async move {
                        list.await
                            .ok()
                            .filter(|items| !items.is_empty())
                            .map(|items| {
                                let total = items.len();
                                let active = items
                                    .iter()
                                    .filter(|e| e.status == EngagementStatus::Active)
                                    .count();
                                view! {
                                    <p class=PAGE_META>
                                        <span class="num">{total}</span>
                                        {if total == 1 { " engagement" } else { " engagements" }}
                                        " · "
                                        <span class="num">{active}</span>
                                        " active"
                                    </p>
                                }
                                    .into_any()
                            })
                    })}
                </Suspense>
            </div>
            {is_admin.then(|| {
                view! {
                    <div class=PAGE_ACTIONS>
                        <button
                            type="button"
                            class="btn primary"
                            aria-haspopup="dialog"
                            on:click=move |_| new_open.set(true)
                        >
                            "New engagement"
                        </button>
                    </div>
                }
            })}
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
                                        "Create the first engagement to start tracking findings and evidence. You become its PM."
                                    } else {
                                        "Engagements you are added to appear here. Ask your PM or an administrator."
                                    }}
                                </p>
                                {is_admin.then(|| {
                                    view! {
                                        <button
                                            type="button"
                                            class="btn"
                                            aria-haspopup="dialog"
                                            on:click=move |_| new_open.set(true)
                                        >
                                            "New engagement"
                                        </button>
                                    }
                                })}
                            </div>
                        }
                            .into_any()
                    }
                    Ok(items) => {
                        view! {
                            <div class="table-wrap" tabindex="0" role="region" aria-label="Engagements">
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
                                                            <span class="muted block text-sm font-[400]">{e.kind}</span>
                                                        </th>
                                                        <td data-label="Client">{e.client}</td>
                                                        <td class="muted" data-label="Window">
                                                            <span class=DATE>{e.starts_on}</span>
                                                            " to "
                                                            <span class=DATE>{e.ends_on}</span>
                                                        </td>
                                                        <td data-label="Status">
                                                            <StatusTag status=e.status/>
                                                        </td>
                                                        <td data-label="Your role">
                                                            <RoleTag role=e.role/>
                                                        </td>
                                                        <td class="mono num" data-label="Findings">{e.finding_count}</td>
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
        {is_admin.then(|| view! { <NewEngagement action=create open=new_open/> })}
    }
}

#[component]
fn NewEngagement(action: ServerAction<CreateEngagement>, open: RwSignal<bool>) -> impl IntoView {
    let templates = Resource::new(|| (), |_| list_checklist_templates());
    let field_defs = Resource::new(|| (), |_| list_engagement_field_defs());
    let custom_values = RwSignal::new(std::collections::HashMap::<i64, String>::new());
    let chosen = RwSignal::new(Vec::<i64>::new());
    let form = NodeRef::<leptos::html::Form>::new();
    let show_status = RwSignal::new(false);
    let reset_form = move || {
        if let Some(f) = form.get_untracked() {
            f.reset();
        }
        chosen.set(Vec::new());
        custom_values.set(std::collections::HashMap::new());
        show_status.set(false);
    };
    let done = ok_version(action);
    Effect::new(move |prev: Option<usize>| {
        let v = done.get();
        if prev.is_some_and(|p| v > p) {
            open.set(false);
            reset_form();
        }
        v
    });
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
        <Modal open=open title="New engagement" wide=true>
            <ActionForm
                action=action
                node_ref=form
                on:submit=move |_| show_status.set(true)
            >
                <div class="form-grid">
                    <div class="field">
                        <label for="ne-name">"Name"</label>
                        <input id="ne-name" name="name" autofocus required maxlength="200" autocomplete="off"/>
                    </div>
                    <div class="field">
                        <label for="ne-client">"Client"</label>
                        <input id="ne-client" name="client" required maxlength="200" autocomplete="off"/>
                    </div>
                    <div class="field">
                        <label for="ne-kind">"Type"</label>
                        <input
                            id="ne-kind"
                            name="kind"
                            required
                            maxlength="100"
                            list="ne-kinds"
                            autocomplete="off"
                            placeholder="e.g. Web application…"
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
                    <Suspense>
                        {move || Suspend::new(async move {
                            let Ok(defs) = field_defs.await else {
                                return None;
                            };
                            if defs.is_empty() {
                                return None;
                            }
                            Some(
                                defs.into_iter()
                                    .map(|f| {
                                        let val = EngagementFieldValue {
                                            field_id: f.id,
                                            key: f.key,
                                            label: f.label,
                                            field_type: f.field_type,
                                            required: f.required,
                                            placeholder: f.placeholder,
                                            help_text: f.help_text,
                                            value: String::new(),
                                        };
                                        render_custom_field_input("ne-cf", val, custom_values)
                                    })
                                    .collect_view(),
                            )
                        })}
                    </Suspense>
                </div>
                <input
                    type="hidden"
                    name="custom_fields_json"
                    prop:value=move || encode_custom_fields_json(&custom_values.get())
                />
                <input
                    type="hidden"
                    name="checklists"
                    prop:value=move || {
                        chosen.get().iter().map(i64::to_string).collect::<Vec<_>>().join(",")
                    }
                />
                <fieldset class="m-0 mt-5 mb-4 w-full min-w-0 [border:0] p-0">
                    <legend class="mb-2 p-0 text-sm font-[500] text-ink">"Checklists"</legend>
                    <Suspense fallback=Loading>
                        {move || Suspend::new(async move {
                            let list = match templates.await {
                                Ok(list) => list,
                                Err(e) => return error_view(e),
                            };
                            let types = {
                                let mut t: Vec<String> = list.iter().map(|t| t.engagement_type.clone()).collect();
                                t.sort_unstable();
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
                                        <div class="grid grid-cols-[repeat(auto-fill,minmax(15rem,1fr))] gap-2 max-md:grid-cols-[minmax(0,1fr)]">
                                            {list
                                                .into_iter()
                                                .map(|t| {
                                                    let id = t.id;
                                                    let input_id = format!("ne-cl-{id}");
                                                    let label_for = input_id.clone();
                                                    view! {
                                                        <label class=TEMPLATE_TILE for=label_for>
                                                            <input
                                                                id=input_id
                                                                type="checkbox"
                                                                class="m-0 mt-[0.125rem] h-[1rem] w-[1rem] shrink-0 accent-action focus-visible:[outline:none]"
                                                                prop:checked=move || chosen.get().contains(&id)
                                                                on:change=move |_| toggle(id)
                                                            />
                                                            <span class="flex min-w-0 flex-col gap-[0.125rem] text-sm">
                                                                <span class="font-[500] text-ink">{t.name}</span>
                                                                <span class="muted text-xs tabular-nums">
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
                {move || show_status.get().then(|| form_status(action.value(), None))}
                <div class="modal-actions">
                    <button
                        type="button"
                        class="btn"
                        on:click=move |_| {
                            reset_form();
                            open.set(false);
                        }
                    >
                        "Cancel"
                    </button>
                    <button
                        class="btn primary"
                        type="submit"
                        disabled=move || action.pending().get()
                        aria-busy=move || action.pending().get().to_string()
                    >
                        {move || if action.pending().get() { "Creating…" } else { "Create engagement" }}
                    </button>
                </div>
            </ActionForm>
        </Modal>
    }
}

/// Percent-encodes a checklist name for `?list=` deep links.
fn encode_query(value: &str) -> String {
    value
        .bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.') {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

/// One axis on the Overview spider (radar) chart.
#[derive(Clone)]
struct RadarAxis {
    label: String,
    short: String,
    pct: f64,
    detail: String,
    findings: i64,
}

fn short_axis_label(label: &str) -> String {
    // Long enough for the built-in category names ("Information gathering",
    // "Session management"); the legend beside the chart has every name in full.
    if label.chars().count() <= 22 {
        label.to_owned()
    } else {
        let mut s: String = label.chars().take(21).collect();
        s.push('…');
        s
    }
}

/// Builds category coverage axes (up to 8 categories; overflow grouped into "Other").
fn build_category_axes(checklist: &[ChecklistEntry]) -> Vec<RadarAxis> {
    let mut groups: Vec<(String, usize, usize, i64)> = Vec::new();
    for item in checklist {
        let tested = usize::from(item.status != ItemStatus::NotStarted);
        if let Some(g) = groups.iter_mut().find(|(c, ..)| *c == item.category) {
            g.1 += tested;
            g.2 += 1;
            g.3 += item.finding_count;
        } else {
            groups.push((item.category.clone(), tested, 1, item.finding_count));
        }
    }
    if groups.len() > 8 {
        let rest = groups.split_off(7);
        let (t, all, f) = rest
            .into_iter()
            .fold((0, 0, 0), |(t, a, f), (_, ti, ai, fi)| {
                (t + ti, a + ai, f + fi)
            });
        groups.push(("Other".to_owned(), t, all, f));
    }
    groups
        .into_iter()
        .map(|(cat, tested, total, findings)| {
            let pct = if total == 0 {
                0.0
            } else {
                tested as f64 * 100.0 / total as f64
            };
            RadarAxis {
                short: short_axis_label(&cat),
                label: cat,
                pct,
                detail: format!("{tested}/{total}"),
                findings,
            }
        })
        .collect()
}

/// Builds the 5-axis operational posture pentagon (`0..=100%` per axis).
fn build_posture_axes(
    findings: &[FindingSummary],
    checklist: &[ChecklistEntry],
    scope_count: usize,
) -> Vec<RadarAxis> {
    let cl_total = checklist.len();
    let cl_tested = checklist
        .iter()
        .filter(|i| i.status != ItemStatus::NotStarted)
        .count();
    let cl_pct = if cl_total == 0 {
        0.0
    } else {
        cl_tested as f64 * 100.0 / cl_total as f64
    };

    let f_total = findings.len();
    let f_with_ev = findings.iter().filter(|f| f.evidence_count > 0).count();
    let cl_need_ev = checklist
        .iter()
        .filter(|i| matches!(i.status, ItemStatus::NoIssue | ItemStatus::Finding))
        .count();
    let cl_have_ev = checklist
        .iter()
        .filter(|i| {
            matches!(i.status, ItemStatus::NoIssue | ItemStatus::Finding) && i.evidence_count > 0
        })
        .count();
    let ev_denom = f_total + cl_need_ev;
    let ev_num = f_with_ev + cl_have_ev;
    let ev_pct = if ev_denom == 0 {
        0.0
    } else {
        ev_num as f64 * 100.0 / ev_denom as f64
    };

    let f_scored = findings
        .iter()
        .filter(|f| crate::cvss::parse(&f.cvss_vector).is_ok())
        .count();
    let score_pct = if f_total == 0 {
        if cl_tested > 0 { 100.0 } else { 0.0 }
    } else {
        f_scored as f64 * 100.0 / f_total as f64
    };

    let f_linked = findings
        .iter()
        .filter(|f| f.checklist_ref.is_some())
        .count();
    let trace_pct = if f_total == 0 {
        if cl_tested > 0 { 100.0 } else { 0.0 }
    } else {
        f_linked as f64 * 100.0 / f_total as f64
    };

    let f_targeted = findings
        .iter()
        .filter(|f| !f.target.trim().is_empty())
        .count();
    let scope_pct = if scope_count == 0 && f_total == 0 {
        0.0
    } else if f_total == 0 {
        100.0
    } else {
        f_targeted as f64 * 100.0 / f_total as f64
    };

    let high_crit = findings
        .iter()
        .filter(|f| matches!(f.severity, Severity::Critical | Severity::High))
        .count() as i64;

    vec![
        RadarAxis {
            label: "Checklist tested".to_owned(),
            short: "Checklist".to_owned(),
            pct: cl_pct,
            detail: format!("{cl_tested}/{cl_total}"),
            findings: 0,
        },
        RadarAxis {
            label: "Evidence attached".to_owned(),
            short: "Evidence".to_owned(),
            pct: ev_pct,
            detail: format!("{ev_num}/{ev_denom}"),
            findings: 0,
        },
        RadarAxis {
            label: "Findings scored".to_owned(),
            short: "Scored".to_owned(),
            pct: score_pct,
            detail: if f_total == 0 {
                "No findings".to_owned()
            } else {
                format!("{f_scored}/{f_total}")
            },
            findings: high_crit,
        },
        RadarAxis {
            label: "Checklist linked".to_owned(),
            short: "Linked".to_owned(),
            pct: trace_pct,
            detail: if f_total == 0 {
                "No findings".to_owned()
            } else {
                format!("{f_linked}/{f_total}")
            },
            findings: 0,
        },
        RadarAxis {
            label: "Targets recorded".to_owned(),
            short: "Targets".to_owned(),
            pct: scope_pct,
            detail: if f_total == 0 {
                format!("{scope_count} in scope")
            } else {
                format!("{f_targeted}/{f_total}")
            },
            findings: 0,
        },
    ]
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RadarMode {
    Categories,
    Posture,
}

#[component]
fn EngagementRadar(categories: Vec<RadarAxis>, posture: Vec<RadarAxis>) -> impl IntoView {
    let has_category_polygon = categories.len() >= 3;
    let mode = RwSignal::new(if has_category_polygon {
        RadarMode::Categories
    } else {
        RadarMode::Posture
    });
    let categories = StoredValue::new(categories);
    let posture = StoredValue::new(posture);

    let active_axes = move || match mode.get() {
        RadarMode::Categories if has_category_polygon => categories.get_value(),
        _ => posture.get_value(),
    };

    view! {
        <section class=CARD aria-labelledby="radar-h">
            <div class="flex flex-wrap items-start justify-between gap-3">
                <div>
                    <h2 id="radar-h" class="m-0 text-lg">"Engagement radar"</h2>
                    <p class="muted mt-0.5 max-w-[56ch] text-sm">
                        {move || match mode.get() {
                            RadarMode::Categories if has_category_polygon => {
                                "Testing completion (%) across checklist categories; coral rings mark categories with findings."
                            }
                            _ => {
                                "Readiness across checklist coverage, proof, risk scoring, traceability and target attribution."
                            }
                        }}
                    </p>
                </div>
                {has_category_polygon
                    .then(|| {
                        view! {
                            <fieldset class="segmented">
                                <legend class="sr-only">"Radar metric mode"</legend>
                                <label>
                                    <input
                                        type="radio"
                                        name="radar-mode"
                                        value="categories"
                                        checked=move || mode.get() == RadarMode::Categories
                                        on:change=move |_| mode.set(RadarMode::Categories)
                                    />
                                    "Categories"
                                </label>
                                <label>
                                    <input
                                        type="radio"
                                        name="radar-mode"
                                        value="posture"
                                        checked=move || mode.get() == RadarMode::Posture
                                        on:change=move |_| mode.set(RadarMode::Posture)
                                    />
                                    "Posture"
                                </label>
                            </fieldset>
                        }
                    })}
            </div>
            {move || {
                let axes = active_axes();
                let n = axes.len();
                let (cx, cy, radius) = (210.0_f64, 150.0_f64, 86.0_f64);
                let angle = |i: usize| -> f64 { (i as f64 * TAU / n as f64) - FRAC_PI_2 };
                let pt = |i: usize, r: f64| -> (f64, f64) {
                    let a = angle(i);
                    (cx + r * a.cos(), cy + r * a.sin())
                };
                let ring_points = |frac: f64| -> String {
                    (0..n)
                        .map(|i| {
                            let (x, y) = pt(i, radius * frac);
                            format!("{x:.1},{y:.1}")
                        })
                        .collect::<Vec<_>>()
                        .join(" ")
                };
                let value_points: String = axes
                    .iter()
                    .enumerate()
                    .map(|(i, ax)| {
                        let r = radius * (ax.pct.clamp(0.0, 100.0) / 100.0);
                        let (x, y) = pt(i, r);
                        format!("{x:.1},{y:.1}")
                    })
                    .collect::<Vec<_>>()
                    .join(" ");
                let aria_summary = axes
                    .iter()
                    .map(|ax| format!("{} {:.0}% ({})", ax.label, ax.pct, ax.detail))
                    .collect::<Vec<_>>()
                    .join(", ");

                view! {
                    // The chart beside its legend; the legend drops below when the
                    // column is narrow, which happens twice as the page narrows.
                    // `max-[1181px]:` is "1180px wide or less".
                    <div class="grid grid-cols-[minmax(240px,340px)_minmax(0,1fr)] items-center gap-5 min-[2200px]:grid-cols-[minmax(300px,420px)_minmax(0,1fr)] min-[2200px]:gap-8 max-[1181px]:grid-cols-[minmax(0,1fr)] max-[1081px]:grid-cols-[minmax(220px,300px)_minmax(0,1fr)] max-[821px]:grid-cols-[minmax(0,1fr)]">
                        <div class="mx-auto w-full max-w-[360px] min-[2200px]:max-w-[420px]">
                            <svg
                                class="block h-auto w-full overflow-visible"
                                viewBox="0 0 420 300"
                                role="img"
                                aria-label=format!("Spider chart: {aria_summary}")
                            >
                                {[0.25_f64, 0.5, 0.75, 1.0]
                                    .into_iter()
                                    .map(|frac| {
                                        view! {
                                            <polygon
                                                class=if (frac - 1.0_f64).abs() < f64::EPSILON {
                                                    "radar-ring outer"
                                                } else {
                                                    "radar-ring"
                                                }
                                                points=ring_points(frac)
                                            />
                                        }
                                    })
                                    .collect_view()}
                                {(0..n)
                                    .map(|i| {
                                        let (x2, y2) = pt(i, radius);
                                        view! {
                                            <line
                                                class="radar-spoke"
                                                x1=format!("{cx:.1}")
                                                y1=format!("{cy:.1}")
                                                x2=format!("{x2:.1}")
                                                y2=format!("{y2:.1}")
                                            />
                                        }
                                    })
                                    .collect_view()}
                                <polygon class="fill-action-soft stroke-action stroke-2 [stroke-linejoin:round]" points=value_points/>
                                {axes
                                    .iter()
                                    .enumerate()
                                    .map(|(i, ax)| {
                                        let r = radius * (ax.pct.clamp(0.0, 100.0) / 100.0);
                                        let (vx, vy) = pt(i, r);
                                        let (lx, ly) = pt(i, radius + 22.0);
                                        let a = angle(i);
                                        let cos = a.cos();
                                        let anchor = if cos > 0.28 {
                                            "start"
                                        } else if cos < -0.28 {
                                            "end"
                                        } else {
                                            "middle"
                                        };
                                        let has_findings = ax.findings > 0;
                                        let pct_text = format!("{:.0}%", ax.pct);
                                        let short = ax.short.clone();
                                        view! {
                                            <g>
                                                {has_findings
                                                    .then(|| {
                                                        view! {
                                                            <circle
                                                                class="fill-none stroke-danger [stroke-width:1.5]"
                                                                cx=format!("{vx:.1}")
                                                                cy=format!("{vy:.1}")
                                                                r="7"
                                                            />
                                                        }
                                                    })}
                                                <circle
                                                    class="fill-action stroke-panel [stroke-width:1.5]"
                                                    cx=format!("{vx:.1}")
                                                    cy=format!("{vy:.1}")
                                                    r="3.5"
                                                />
                                                <text
                                                    class="fill-ink [font:500_11px_var(--font-ui)]"
                                                    x=format!("{lx:.1}")
                                                    y=format!("{:.1}", ly - 3.0)
                                                    text-anchor=anchor
                                                >
                                                    {short}
                                                </text>
                                                <text
                                                    class="fill-ink-muted [font:600_10.5px_var(--font-data)]"
                                                    x=format!("{lx:.1}")
                                                    y=format!("{:.1}", ly + 11.0)
                                                    text-anchor=anchor
                                                >
                                                    {pct_text}
                                                </text>
                                            </g>
                                        }
                                    })
                                    .collect_view()}
                            </svg>
                        </div>
                        <ul class="plain flex min-w-0 flex-col gap-3">
                            {axes
                                .into_iter()
                                .map(|ax| {
                                    let pct_round = ax.pct.round() as i64;
                                    let width = format!("width: {:.1}%", ax.pct.clamp(0.0, 100.0));
                                    view! {
                                        <li class="@container flex min-w-0 flex-col gap-[5px]">
                                            // One line where the list has room. Beside the
                                            // chart at laptop widths it does not: there the
                                            // name and percentage keep the first line and
                                            // the findings and count go under them, so every
                                            // row breaks the same way.
                                            <div class="grid grid-cols-[minmax(0,1fr)_auto] items-center gap-x-2 gap-y-1 text-sm @[22rem]:grid-cols-[minmax(0,1fr)_auto_auto]">
                                                <span class="min-w-0 font-[500] text-ink wrap-anywhere">{ax.label}</span>
                                                <span class="mono num min-w-[2.75rem] text-right text-sm font-[600] @[22rem]:col-start-3 @[22rem]:row-start-1">{format!("{pct_round}%")}</span>
                                                <span class="col-span-2 flex flex-wrap items-center gap-2 @[22rem]:col-span-1 @[22rem]:col-start-2 @[22rem]:row-start-1">
                                                    {(ax.findings > 0)
                                                        .then(|| {
                                                            view! {
                                                                <span class="chip danger">
                                                                    <span class="num">{ax.findings}</span>
                                                                    {if ax.findings == 1 { " finding" } else { " findings" }}
                                                                </span>
                                                            }
                                                        })}
                                                    <span class="mono muted text-xs">{ax.detail}</span>
                                                </span>
                                            </div>
                                            <div class=BAR aria-hidden="true">
                                                <span class=BAR_FILL style=width></span>
                                            </div>
                                        </li>
                                    }
                                })
                                .collect_view()}
                        </ul>
                    </div>
                }
                    .into_any()
            }}
        </section>
    }
        .into_any()
}

/// A time as the lists show it: the date and the minute, in UTC.
fn short_time(at: &str) -> String {
    at.get(..16).unwrap_or(at).replace('T', " ")
}

/// The words for where an offline handoff stands.
fn handoff_label(handoff: &str, field_copy: bool) -> &'static str {
    match (handoff, field_copy) {
        ("issued", true) => "Field copy",
        ("issued", false) => "Handed off",
        ("in_review", _) => "Return in review",
        ("returned", true) => "Final return sent",
        ("returned", false) => "Final return received",
        _ => "Handoff",
    }
}

/// A box on Today: a heading with the full count, the first rows, and a
/// link to the full page when there are more rows than fit.
fn today_card(
    heading_id: &'static str,
    title: &'static str,
    total: i64,
    shown: usize,
    more: (String, &'static str),
    rows: AnyView,
) -> AnyView {
    let (more_href, more_label) = more;
    view! {
        <section class=CARD aria-labelledby=heading_id>
            <h3 id=heading_id class=TODAY_TITLE>
                {title}
                " "
                <span class="muted num font-[400]">{total}</span>
            </h3>
            <ul class="plain m-0 flex flex-col">{rows}</ul>
            {(total > shown as i64)
                .then(|| {
                    view! {
                        <p class="m-0 text-sm">
                            <a href=more_href>{more_label}</a>
                        </p>
                    }
                })}
        </section>
    }
    .into_any()
}

/// The rows of a finding list: severity, the title as a link to the finding,
/// and the PM's note under it where there is one.
fn today_finding_rows(engagement_id: i64, rows: Vec<TodayFinding>) -> AnyView {
    rows.into_iter()
        .map(|f| {
            view! {
                <li class=TODAY_ROW>
                    <SeverityTag severity=f.severity/>
                    <a class=TODAY_LINK href=format!("/engagements/{engagement_id}/findings/{}", f.id)>
                        {f.title}
                    </a>
                    {(!f.note.is_empty())
                        .then(|| {
                            view! {
                                <span class="muted basis-full whitespace-pre-wrap wrap-anywhere">
                                    "PM's note: "
                                    {f.note}
                                </span>
                            }
                        })}
                </li>
            }
        })
        .collect_view()
        .into_any()
}

/// A finding list as a box, or nothing when the list is empty.
fn today_findings(
    engagement_id: i64,
    heading_id: &'static str,
    title: &'static str,
    list: TodayList<TodayFinding>,
    more: (String, &'static str),
) -> Option<AnyView> {
    (!list.is_empty()).then(|| {
        today_card(
            heading_id,
            title,
            list.total,
            list.rows.len(),
            more,
            today_finding_rows(engagement_id, list.rows),
        )
    })
}

/// The top of the Overview: what needs the signed-in person, as short lists
/// that each link to where the thing is done. The server chose the lists
/// from the person's role (`today_api::get_today`).
#[component]
fn TodaySection(engagement_id: i64, today: Today) -> impl IntoView {
    let id = engagement_id;
    let state = today.state;
    let field_copy = state.field_copy;
    let handoff = state
        .handoff
        .as_deref()
        .map(|h| handoff_label(h, field_copy));
    // Viewers have no actions, so nothing can be waiting for them.
    let (lists, calm): (Vec<AnyView>, bool) = match today.lists {
        TodayLists::Pentester(p) => today_pentester(id, p),
        TodayLists::Pm(pm) => today_pm(id, pm),
        TodayLists::Viewer(v) => (today_viewer(id, v), false),
    };

    view! {
        <section class="mb-6 flex min-w-0 flex-col gap-4" aria-labelledby="today-h">
            <div class="flex flex-col gap-2">
                <h2 id="today-h" class=CARD_TITLE>"Today"</h2>
                <p class="m-0 flex flex-wrap items-center gap-2 text-sm">
                    <StatusTag status=state.status/>
                    {handoff.map(|label| view! { <span class="chip neutral">{label}</span> })}
                    <span class="measure">{state.next_step}</span>
                </p>
            </div>
            {calm.then(|| view! { <p class="muted m-0">"Nothing is waiting for you."</p> })}
            {(!lists.is_empty()).then(|| view! { <div class=TODAY_GRID>{lists}</div> })}
        </section>
    }
}

/// The pentester's lists, and whether all of them are empty.
fn today_pentester(id: i64, p: PentesterToday) -> (Vec<AnyView>, bool) {
    let findings_href = format!("/engagements/{id}/findings");
    let mut lists: Vec<AnyView> = Vec::new();
    lists.extend(today_findings(
        id,
        "today-assigned-h",
        "Assigned to you",
        p.assigned,
        (
            format!("/engagements/{id}/findings?assignee=me"),
            "All findings assigned to you",
        ),
    ));
    lists.extend(today_findings(
        id,
        "today-changes-h",
        "Changes the PM requested",
        p.changes_requested,
        (findings_href.clone(), "Open findings"),
    ));
    lists.extend(today_findings(
        id,
        "today-evidence-h",
        "Your findings without evidence",
        p.no_evidence,
        (findings_href, "Open findings"),
    ));
    if !p.checklist.is_empty() {
        let rows = p
            .checklist
            .rows
            .iter()
            .map(|item| {
                view! {
                    <li class=TODAY_ROW>
                        <span class="mono muted text-xs">{item.item_ref.clone()}</span>
                        <a class=TODAY_LINK href=format!("/engagements/{id}/checklist?item={}", item.id)>
                            {item.title.clone()}
                        </a>
                    </li>
                }
            })
            .collect_view()
            .into_any();
        lists.push(today_card(
            "today-checklist-h",
            "Checklist items you started",
            p.checklist.total,
            p.checklist.rows.len(),
            (format!("/engagements/{id}/checklist"), "Open checklist"),
            rows,
        ));
    }
    let calm = lists.is_empty();
    // The end-of-day step on a field copy.
    if p.can_send {
        let last = p.last_return;
        lists.push(
            view! {
                <section class=CARD aria-labelledby="today-send-h">
                    <h3 id="today-send-h" class=TODAY_TITLE>"Return to the PM"</h3>
                    <p class="muted m-0 text-sm">
                        {match last {
                            Some(at) => {
                                view! {
                                    "Last return sent "
                                    <time class="mono whitespace-nowrap" datetime=at.clone()>
                                        {short_time(&at)}
                                    </time>
                                    " UTC."
                                }
                                    .into_any()
                            }
                            None => "No return has been sent yet.".into_any(),
                        }}
                    </p>
                    <p class="m-0">
                        <a class="btn" href=format!("/engagements/{id}/handoff")>"Send to the PM"</a>
                    </p>
                </section>
            }
                .into_any(),
        );
    }
    (lists, calm)
}

/// The PM's lists, and whether nothing waits for a decision.
fn today_pm(id: i64, pm: PmToday) -> (Vec<AnyView>, bool) {
    let mut lists: Vec<AnyView> = Vec::new();
    let calm = pm.review.is_empty() && pm.unassigned.is_empty();
    if !pm.review.is_empty() {
        let total: i64 = pm.review.iter().map(|g| g.findings.total).sum();
        let shown: usize = pm.review.iter().map(|g| g.findings.rows.len()).sum();
        let groups = pm
            .review
            .into_iter()
            .map(|g| {
                view! {
                    <div class="flex flex-col">
                        <h4 class="m-0 text-sm font-[600]">
                            "From "
                            {g.from}
                            " "
                            <span class="muted num font-[400]">{g.findings.total}</span>
                        </h4>
                        <ul class="plain m-0 flex flex-col">
                            {today_finding_rows(id, g.findings.rows)}
                        </ul>
                    </div>
                }
            })
            .collect_view();
        lists.push(
            view! {
                <section class=CARD aria-labelledby="today-review-h">
                    <h3 id="today-review-h" class=TODAY_TITLE>
                        "Awaiting your review "
                        <span class="muted num font-[400]">{total}</span>
                    </h3>
                    {groups}
                    {(total > shown as i64)
                        .then(|| {
                            view! {
                                <p class="m-0 text-sm">
                                    <a href=format!("/engagements/{id}/findings")>"Open findings"</a>
                                </p>
                            }
                        })}
                </section>
            }
                .into_any(),
        );
    }
    lists.extend(today_findings(
        id,
        "today-unassigned-h",
        "Unassigned findings",
        pm.unassigned,
        (
            format!("/engagements/{id}/findings?assignee=none"),
            "All unassigned findings",
        ),
    ));
    if !pm.progress.is_empty() {
        let rows = pm
            .progress
            .into_iter()
            .map(|m| {
                view! {
                    <li class=TODAY_ROW>
                        <span class="min-w-0 flex-1 font-[500] wrap-anywhere">{m.name}</span>
                        <RoleTag role=m.role/>
                        <span class="muted">
                            <span class="num">{m.findings}</span>
                            {if m.findings == 1 { " finding · " } else { " findings · " }}
                            <span class="num">{m.checklist_items}</span>
                            {if m.checklist_items == 1 {
                                " checklist item"
                            } else {
                                " checklist items"
                            }}
                        </span>
                    </li>
                }
            })
            .collect_view();
        lists.push(
            view! {
                <section class=CARD aria-labelledby="today-progress-h">
                    <div class=CARD_HEAD>
                        <h3 id="today-progress-h" class=TODAY_TITLE>"Progress by person"</h3>
                        {pm
                            .can_import
                            .then(|| {
                                view! {
                                    <a class="btn small" href=format!("/engagements/{id}/handoff")>
                                        "Import a return"
                                    </a>
                                }
                            })}
                    </div>
                    <ul class="plain m-0 flex flex-col">{rows}</ul>
                    <p class="help m-0">"Findings created and checklist items last updated by each person."</p>
                </section>
            }
                .into_any(),
        );
    }
    (lists, calm)
}

/// The viewer's boxes: counts and recent changes, with nothing to act on.
fn today_viewer(id: i64, v: ViewerToday) -> Vec<AnyView> {
    let mut lists: Vec<AnyView> = Vec::new();
    let total: i64 = v.severity.iter().map(|(_, n)| n).sum();
    if total > 0 {
        let rows = v
            .severity
            .into_iter()
            .filter(|(_, n)| *n > 0)
            .map(|(severity, n)| {
                view! {
                    <li class=TODAY_ROW>
                        <SeverityTag severity=severity/>
                        <span class="num ml-auto font-[600]">{n}</span>
                    </li>
                }
            })
            .collect_view();
        lists.push(
            view! {
                <section class=CARD aria-labelledby="today-severity-h">
                    <h3 id="today-severity-h" class=TODAY_TITLE>
                        "Findings by severity "
                        <span class="muted num font-[400]">{total}</span>
                    </h3>
                    <ul class="plain m-0 flex flex-col">{rows}</ul>
                    <p class="m-0 text-sm">
                        <a href=format!("/engagements/{id}/findings")>"Open findings"</a>
                    </p>
                </section>
            }
            .into_any(),
        );
    }
    if !v.recent.is_empty() {
        let rows = v
            .recent
            .into_iter()
            .map(|a| {
                view! {
                    <li class=TODAY_ROW>
                        <time class="mono muted text-xs whitespace-nowrap" datetime=a.at.clone()>
                            {short_time(&a.at)}
                        </time>
                        <span class="min-w-0 flex-1 wrap-anywhere">
                            <span class="font-[600] text-ink">{a.actor}</span>
                            " "
                            {a.summary.lines().next().unwrap_or_default().to_owned()}
                        </span>
                    </li>
                }
            })
            .collect_view();
        lists.push(
            view! {
                <section class=CARD aria-labelledby="today-recent-h">
                    <h3 id="today-recent-h" class=TODAY_TITLE>"What changed recently"</h3>
                    <ul class="plain m-0 flex flex-col">{rows}</ul>
                    <p class="m-0 text-sm">
                        <a href=format!("/engagements/{id}/activity")>"Open activity"</a>
                    </p>
                </section>
            }
            .into_any(),
        );
    }
    lists
}

#[component]
pub fn OverviewPage() -> impl IntoView {
    let me = expect_context::<CurrentUser>();
    let id = use_id("id");
    let ctx = expect_context::<EngagementContext>();
    let engagement = ctx.engagement;
    let findings = Resource::new(move || id.get(), |id| with_id(id, list_findings));
    let checklist = Resource::new(move || id.get(), |id| with_id(id, get_checklist));
    let members = Resource::new(move || id.get(), |id| with_id(id, list_members));
    // Newest first; the overview shows the last few and links to the full log.
    let activity = Resource::new(
        move || id.get(),
        |id| with_id(id, |id| list_activity(id, None)),
    );
    // What needs the signed-in person. Created here, not inside the
    // Suspense below, so the server and the browser give it the same id.
    let today = Resource::new(move || id.get(), |id| with_id(id, get_today));

    view! {
        <Suspense fallback=Loading>
            {move || {
                let me_id = me.id;
                Suspend::new(async move {
                    let (e, findings, checklist, members) =
                        match (engagement.await, findings.await, checklist.await, members.await) {
                            (Ok(e), Ok(f), Ok(c), Ok(m)) => (e, f, c, m),
                            (Err(err), _, _, _)
                            | (_, Err(err), _, _)
                            | (_, _, Err(err), _)
                            | (_, _, _, Err(err)) => return error_view(err),
                        };
                    // Recent changes are a convenience: a failed load hides the list, not the page.
                    let recent: Vec<ActivityEntry> = activity
                        .await
                        .unwrap_or_default()
                        .into_iter()
                        .take(6)
                        .collect();
                    // Today is a convenience too: without it the summary still shows.
                    let today = today.await.ok();
                    let no_evidence = findings.iter().filter(|f| f.evidence_count == 0).count();
                    let unscored = findings
                        .iter()
                        .filter(|f| crate::cvss::parse(&f.cvss_vector).is_err())
                        .count();
                    let counts: Vec<(Severity, i64)> = Severity::ALL
                        .iter()
                        .map(|s| (*s, findings.iter().filter(|f| f.severity == *s).count() as i64))
                        .collect();
                    let finding_total = findings.len();
                    let total = checklist.len();
                    let tested = checklist
                        .iter()
                        .filter(|i| i.status != ItemStatus::NotStarted)
                        .count();
                    let member_total = members.len();
                    let scope_lines: Vec<String> = e
                        .scope
                        .lines()
                        .map(str::trim)
                        .filter(|l| !l.is_empty())
                        .map(str::to_owned)
                        .collect();
                    let category_axes = build_category_axes(&checklist);
                    let posture_axes = build_posture_axes(&findings, &checklist, scope_lines.len());

                    // Per-checklist breakdown when one or more checklists are attached.
                    let mut by_source: Vec<(String, usize, usize, i64)> = Vec::new();
                    for item in &checklist {
                        let t = usize::from(item.status != ItemStatus::NotStarted);
                        if let Some(s) = by_source.iter_mut().find(|(name, ..)| *name == item.source)
                        {
                            s.1 += t;
                            s.2 += 1;
                            s.3 += item.finding_count;
                        } else {
                            by_source.push((item.source.clone(), t, 1, item.finding_count));
                        }
                    }

                    let can_manage = e.role.can_manage();
                    let id = e.id;
                    // The end-of-day step, one click from the overview: a field
                    // copy sends to the PM; the PM's RFWT takes returns in.
                    let handoff_link = if e.managed_by.is_some() && e.role.can_contribute() {
                        Some("Send to the PM")
                    } else if e.handoff.is_some() && can_manage {
                        Some("Import a return")
                    } else {
                        None
                    };
                    view! {
                        <Title text=format!("{} | RFWT", e.name)/>
                        <header class=PAGE_HEADER>
                            <div class=PAGE_TITLE>
                                <h1>"Overview"</h1>
                                <p class=PAGE_META>
                                    <span class="num">{finding_total}</span>
                                    {if finding_total == 1 { " finding" } else { " findings" }}
                                    " · "
                                    <span class="num">{tested}</span>
                                    "/"
                                    <span class="num">{total}</span>
                                    " checklist items tested · "
                                    <span class="num">{member_total}</span>
                                    {if member_total == 1 { " team member" } else { " team members" }}
                                </p>
                            </div>
                            <div class=PAGE_ACTIONS>
                                {handoff_link
                                    .map(|label| {
                                        view! {
                                            <a class="btn" href=format!("/engagements/{id}/handoff")>
                                                {label}
                                            </a>
                                        }
                                    })}
                                <a class="btn primary" href=format!("/engagements/{id}/findings")>
                                    "View findings"
                                </a>
                            </div>
                        </header>

                        {today.map(|today| view! { <TodaySection engagement_id=id today=today/> })}

                        <SeverityStrip counts=counts show_total=true/>

                        {(no_evidence > 0 || (finding_total > 0 && unscored > 0))
                            .then(|| {
                                view! {
                                    <div class="mx-0 -mt-3 mb-5 flex flex-wrap gap-2">
                                        {(no_evidence > 0)
                                            .then(|| {
                                                view! {
                                                    <a class=GAP_LINK href=format!("/engagements/{id}/findings")>
                                                        <span class="chip warn">
                                                            <span class="num">{no_evidence}</span>
                                                            {if no_evidence == 1 {
                                                                " finding has no evidence yet"
                                                            } else {
                                                                " findings have no evidence yet"
                                                            }}
                                                        </span>
                                                    </a>
                                                }
                                            })}
                                        {(finding_total > 0 && unscored > 0)
                                            .then(|| {
                                                view! {
                                                    <a class=GAP_LINK href=format!("/engagements/{id}/findings")>
                                                        <span class="chip neutral">
                                                            <span class="num">{unscored}</span>
                                                            {if unscored == 1 {
                                                                " finding has no risk score yet"
                                                            } else {
                                                                " findings have no risk score yet"
                                                            }}
                                                        </span>
                                                    </a>
                                                }
                                            })}
                                    </div>
                                }
                            })}

                        // Main column and side column; one column when narrow.
                        <div class="grid grid-cols-[minmax(0,1.55fr)_minmax(300px,1fr)] [align-items:start] gap-6 min-[2200px]:grid-cols-[minmax(0,1.65fr)_minmax(380px,1fr)] min-[2200px]:gap-8 max-[1081px]:grid-cols-[minmax(0,1fr)]">
                            <div class=COLUMN>
                                <EngagementRadar categories=category_axes posture=posture_axes/>

                                // The meter fills the box here.
                                <section class=format!("{CARD} [&_.meter-block]:mb-0 [&_.meter-block]:max-w-none") aria-labelledby="checklist-h">
                                    <div class=CARD_HEAD>
                                        <h2 id="checklist-h" class=CARD_TITLE>"Checklist progress"</h2>
                                        <a class="btn small" href=format!("/engagements/{id}/checklist")>
                                            "Open checklist"
                                        </a>
                                    </div>
                                    {if total == 0 {
                                        view! {
                                            <p class="muted">
                                                {if can_manage {
                                                    "No checklist attached yet. Open the Checklist tab to add a template."
                                                } else {
                                                    "No checklist attached yet."
                                                }}
                                            </p>
                                        }
                                            .into_any()
                                    } else {
                                        view! {
                                            <ProgressMeter statuses=checklist.iter().map(|i| i.status).collect()/>
                                            <ul class="plain flex flex-col gap-3 border-t border-t-rule pt-3">
                                                {by_source
                                                    .into_iter()
                                                    .map(|(source, src_tested, src_total, src_findings)| {
                                                        let pct = if src_total == 0 {
                                                            0.0
                                                        } else {
                                                            src_tested as f64 * 100.0 / src_total as f64
                                                        };
                                                        let pct_round = pct.round() as i64;
                                                        let href = format!(
                                                            "/engagements/{id}/checklist?list={}",
                                                            encode_query(&source)
                                                        );
                                                        view! {
                                                            <li class="flex flex-col gap-[5px]">
                                                                <div class=BAR_LINE>
                                                                    <a class="mr-auto inline-flex min-h-6 items-center py-[3px] font-[500] text-ink [text-decoration:none] wrap-anywhere pointer-coarse:min-h-[44px] [&:hover]:text-action [&:hover]:[text-decoration:underline]" href=href>
                                                                        {source}
                                                                    </a>
                                                                    {(src_findings > 0)
                                                                        .then(|| {
                                                                            view! {
                                                                                <span class="chip danger">
                                                                                    <span class="num">{src_findings}</span>
                                                                                    {if src_findings == 1 { " finding" } else { " findings" }}
                                                                                </span>
                                                                            }
                                                                        })}
                                                                    <span class="mono muted text-xs">
                                                                        {format!("{src_tested}/{src_total} ({pct_round}%)")}
                                                                    </span>
                                                                </div>
                                                                <div class=BAR aria-hidden="true">
                                                                    <span
                                                                        class=BAR_FILL_OK
                                                                        style=format!("width: {pct:.1}%")
                                                                    ></span>
                                                                </div>
                                                            </li>
                                                        }
                                                    })
                                                    .collect_view()}
                                            </ul>
                                        }
                                            .into_any()
                                    }}
                                </section>

                                <section class=CARD aria-labelledby="recent-h">
                                    <div class=CARD_HEAD>
                                        <h2 id="recent-h" class=CARD_TITLE>"Recent changes"</h2>
                                        <a class="btn small" href=format!("/engagements/{id}/activity")>
                                            "Open activity"
                                        </a>
                                    </div>
                                    {if recent.is_empty() {
                                        view! { <p class="muted">"Nothing recorded yet."</p> }.into_any()
                                    } else {
                                        view! {
                                            <ul class="plain m-0 flex flex-col self-stretch">
                                                {recent
                                                    .into_iter()
                                                    .map(|a| {
                                                        let when = a.at.get(..16).unwrap_or_default().replace('T', " ");
                                                        view! {
                                                            <li class="grid min-h-(--row-h) grid-cols-[9.5rem_minmax(0,1fr)] items-center gap-3 text-sm not-first:border-t not-first:border-t-rule max-md:grid-cols-[minmax(0,1fr)] max-md:gap-[2px] max-md:py-2">
                                                                <time class="mono muted text-xs whitespace-nowrap" datetime=a.at.clone()>{when}</time>
                                                                <span class="wrap-anywhere">
                                                                    <span class="font-[600] text-ink">{a.actor}</span>
                                                                    " "
                                                                    {a.summary.lines().next().unwrap_or_default().to_owned()}
                                                                </span>
                                                            </li>
                                                        }
                                                    })
                                                    .collect_view()}
                                            </ul>
                                        }
                                            .into_any()
                                    }}
                                </section>
                            </div>

                            <aside class=COLUMN aria-label="Team, scope and reporting">
                                <OverviewTeam
                                    engagement_id=id
                                    members=members
                                    me_id=me_id
                                    can_manage=can_manage
                                />

                                <section class=CARD aria-labelledby="scope-h">
                                    <div class=CARD_HEAD>
                                        <h2 id="scope-h" class=CARD_TITLE>"Details and scope"</h2>
                                        <StatusTag status=e.status/>
                                    </div>
                                    <dl class="meta-list">
                                        <div>
                                            <dt>"Client and type"</dt>
                                            <dd>{format!("{} · {}", e.client, e.kind)}</dd>
                                        </div>
                                        <div>
                                            <dt>"Window"</dt>
                                            <dd>
                                                <span class=DATE>{e.starts_on.clone()}</span>
                                                " to "
                                                <span class=DATE>{e.ends_on.clone()}</span>
                                            </dd>
                                        </div>
                                        <div>
                                            <dt>"In-scope targets"</dt>
                                            <dd>
                                                {if scope_lines.is_empty() {
                                                    view! { <span class="muted">"No scope recorded yet."</span> }.into_any()
                                                } else {
                                                    view! {
                                                        <ul class="plain mono flex max-h-[14rem] flex-col gap-1 overflow-y-auto rounded-base border border-rule bg-ground px-3 py-2 text-sm wrap-anywhere">
                                                            {scope_lines
                                                                .into_iter()
                                                                .map(|l| view! { <li>{l}</li> })
                                                                .collect_view()}
                                                        </ul>
                                                    }
                                                        .into_any()
                                                }}
                                            </dd>
                                        </div>
                                        {e.custom_fields
                                            .into_iter()
                                            .filter(|f| !f.value.is_empty())
                                            .map(|f| {
                                                let is_url = f.field_type == EngagementFieldType::Url;
                                                let is_date = f.field_type == EngagementFieldType::Date;
                                                view! {
                                                    <div>
                                                        <dt>{f.label}</dt>
                                                        <dd class:mono=is_date>
                                                            {if is_url {
                                                                let href = f.value.clone();
                                                                view! {
                                                                    <a href=href target="_blank" rel="noopener noreferrer">
                                                                        {f.value}
                                                                    </a>
                                                                }
                                                                    .into_any()
                                                            } else {
                                                                view! { <span class="whitespace-pre-wrap wrap-anywhere">{f.value}</span> }.into_any()
                                                            }}
                                                        </dd>
                                                    </div>
                                                }
                                            })
                                            .collect_view()}
                                    </dl>
                                </section>

                                <section class=CARD aria-labelledby="report-h">
                                    <div class=CARD_HEAD>
                                        <h2 id="report-h" class=CARD_TITLE>"Reporting"</h2>
                                    </div>
                                    <p class="muted measure">
                                        {match unscored {
                                            _ if findings.is_empty() => {
                                                "Exports include findings, evidence, checklist results and the operation log.".to_owned()
                                            }
                                            0 => "Every finding has a risk or CVSS score. Exports include evidence, checklist results and the operation log.".to_owned(),
                                            1 => "1 finding has no risk or CVSS score yet.".to_owned(),
                                            n => format!("{n} findings have no risk or CVSS score yet."),
                                        }}
                                    </p>
                                    <div class="flex flex-wrap gap-2">
                                        <a class="btn" href=format!("/engagements/{id}/report.md") download="">
                                            "Report draft (Markdown)"
                                        </a>
                                        <a class="btn" href=format!("/engagements/{id}/export.json") download="">
                                            "Full export (JSON)"
                                        </a>
                                    </div>
                                    <p class="help">"Downloads are recorded in the activity log."</p>
                                </section>
                            </aside>
                        </div>
                    }
                        .into_any()
                })
            }}
        </Suspense>
    }
}

#[component]
fn OverviewTeam(
    engagement_id: i64,
    members: Vec<Member>,
    me_id: i64,
    can_manage: bool,
) -> impl IntoView {
    let pms = members.iter().filter(|m| m.role == Role::Pm).count();
    let testers = members.iter().filter(|m| m.role == Role::Pentester).count();
    let viewers = members.iter().filter(|m| m.role == Role::Viewer).count();
    let total = members.len() as i64;
    let mut role_parts = Vec::new();
    if pms > 0 {
        role_parts.push(format!("{pms} PM"));
    }
    if testers > 0 {
        role_parts.push(if testers == 1 {
            "1 pentester".to_owned()
        } else {
            format!("{testers} pentesters")
        });
    }
    if viewers > 0 {
        role_parts.push(if viewers == 1 {
            "1 viewer".to_owned()
        } else {
            format!("{viewers} viewers")
        });
    }
    let summary = if role_parts.is_empty() {
        people_count(total)
    } else {
        format!("{} · {}", people_count(total), role_parts.join(" · "))
    };

    view! {
        <section class=CARD aria-labelledby="overview-team-h">
            <div class=CARD_HEAD>
                <div>
                    <h2 id="overview-team-h" class=CARD_TITLE>"Team and roles"</h2>
                    <p class="muted mt-0.5 text-sm">{summary}</p>
                </div>
                <a class="btn small" href=format!("/engagements/{engagement_id}/members")>
                    {if can_manage { "Manage team" } else { "Team details" }}
                </a>
            </div>
            <ul class="plain flex flex-col">
                {members
                    .into_iter()
                    .map(|m| {
                        let is_you = m.user_id == me_id;
                        view! {
                            <li class="flex min-h-(--row-h) items-center gap-3 py-1 not-first:border-t not-first:border-t-rule">
                                <Avatar name=m.display_name.clone()/>
                                <div class="flex min-w-0 flex-auto flex-col">
                                    <span class="text-base font-[500] wrap-anywhere">
                                        {m.display_name}
                                        {is_you.then(|| view! { <span class="muted">" (you)"</span> })}
                                    </span>
                                    <span class="mono muted truncate text-xs">{m.username}</span>
                                </div>
                                <RoleTag role=m.role/>
                            </li>
                        }
                })
                .collect_view()}
            </ul>
        </section>
    }
        .into_any()
}

/// Encodes `{ field_id: value }` as a JSON object without requiring `serde_json` in WASM.
fn encode_custom_fields_json(values: &std::collections::HashMap<i64, String>) -> String {
    let mut out = String::from("{");
    for (i, (id, val)) in values.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push('"');
        out.push_str(&id.to_string());
        out.push_str("\":\"");
        for ch in val.chars() {
            match ch {
                '"' => out.push_str("\\\""),
                '\\' => out.push_str("\\\\"),
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                '\t' => out.push_str("\\t"),
                c if c.is_control() => {
                    let _ =
                        std::fmt::Write::write_fmt(&mut out, format_args!("\\u{:04x}", c as u32));
                }
                c => out.push(c),
            }
        }
        out.push('"');
    }
    out.push('}');
    out
}

/// Renders a single admin-defined custom engagement field input inside `.form-grid`.
fn render_custom_field_input(
    prefix: &str,
    field: EngagementFieldValue,
    values: RwSignal<std::collections::HashMap<i64, String>>,
) -> impl IntoView {
    let fid = field.field_id;
    let input_id = format!("{prefix}-{fid}");
    let help_id = format!("{prefix}-help-{fid}");
    let has_help = !field.help_text.is_empty();
    let on_change = move |ev| {
        let v = event_target_value(&ev);
        values.update(|m| {
            m.insert(fid, v);
        });
    };

    match field.field_type {
        EngagementFieldType::Textarea => view! {
            <div class="field wide">
                <label for=input_id.clone()>{field.label}</label>
                <textarea
                    id=input_id
                    rows="3"
                    required=field.required
                    placeholder=field.placeholder
                    aria-describedby=has_help.then_some(help_id.clone())
                    on:input=on_change
                >{field.value}</textarea>
                {has_help.then(|| view! { <p id=help_id class="help">{field.help_text}</p> })}
            </div>
        }
        .into_any(),
        EngagementFieldType::Date | EngagementFieldType::Url | EngagementFieldType::Text => {
            let input_type = match field.field_type {
                EngagementFieldType::Date => "date",
                EngagementFieldType::Url => "url",
                EngagementFieldType::Text | EngagementFieldType::Textarea => "text",
            };
            view! {
                <div class="field">
                    <label for=input_id.clone()>{field.label}</label>
                    <input
                        id=input_id
                        type=input_type
                        required=field.required
                        placeholder=field.placeholder
                        value=field.value
                        aria-describedby=has_help.then_some(help_id.clone())
                        on:input=on_change
                    />
                    {has_help.then(|| view! { <p id=help_id class="help">{field.help_text}</p> })}
                </div>
            }
            .into_any()
        }
    }
}

/// The engagement details form, opened from the engagement bar's menu.
#[component]
pub(super) fn EngagementForm(
    engagement: Engagement,
    action: ServerAction<UpdateEngagement>,
    /// Name gets focus when the dialog holding the form opens.
    #[prop(optional)]
    autofocus: bool,
    #[prop(optional)] cancel: Option<RwSignal<bool>>,
) -> impl IntoView {
    let e = engagement;
    let initial: std::collections::HashMap<i64, String> = e
        .custom_fields
        .iter()
        .map(|f| (f.field_id, f.value.clone()))
        .collect();
    let initial_stored = StoredValue::new(initial.clone());
    let custom_values = RwSignal::new(initial);
    let form = NodeRef::<leptos::html::Form>::new();
    let show_status = RwSignal::new(false);
    // Items still on targets, looked up when "Closed" is chosen.
    let left_behind = RwSignal::new(0_usize);
    let engagement_id = e.id;
    if let Some(cancel) = cancel {
        Effect::new(move |prev: Option<bool>| {
            let is_open = cancel.get();
            if prev == Some(true) && !is_open {
                if let Some(f) = form.get_untracked() {
                    f.reset();
                }
                custom_values.set(initial_stored.get_value());
                show_status.set(false);
                left_behind.set(0);
            }
            is_open
        });
    }
    view! {
            <ActionForm action=action node_ref=form on:submit=move |_| show_status.set(true)>
                <input type="hidden" name="id" value=e.id/>
                <input
                    type="hidden"
                    name="custom_fields_json"
                    prop:value=move || encode_custom_fields_json(&custom_values.get())
                />
                <div class="form-grid">
                    <div class="field">
                        <label for="ee-name">"Name"</label>
                        <input id="ee-name" name="name" autofocus=autofocus required maxlength="200" autocomplete="off" value=e.name/>
                    </div>
                    <div class="field">
                        <label for="ee-client">"Client"</label>
                        <input id="ee-client" name="client" required maxlength="200" autocomplete="off" value=e.client/>
                    </div>
                    <div class="field">
                        <label for="ee-kind">"Type"</label>
                        <input id="ee-kind" name="kind" required maxlength="100" autocomplete="off" value=e.kind/>
                    </div>
                    <div class="field">
                        <label for="ee-status">"Status"</label>
                        <select
                            id="ee-status"
                            name="status"
                            on:change=move |ev| {
                                left_behind.set(0);
                                if event_target_value(&ev) == EngagementStatus::Closed.key() {
                                    leptos::task::spawn_local(async move {
                                        if let Ok(items) = crate::api::list_cleanup(engagement_id).await {
                                            left_behind.set(
                                                items.iter().filter(|i| i.status == crate::model::CleanupStatus::Present).count(),
                                            );
                                        }
                                    });
                                }
                            }
                        >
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
                        {move || (left_behind.get() > 0).then(|| view! {
                            <p class="form-error" role="alert">
                                {format!("{} item(s) on the Cleanup page are still on targets. Closing makes the list read-only.", left_behind.get())}
                            </p>
                        })}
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
                    {e.custom_fields
                        .into_iter()
                        .map(|f| render_custom_field_input("ee-cf", f, custom_values))
                        .collect_view()}
                </div>
                {move || show_status.get().then(|| form_status(action.value(), None))}
                <div class="modal-actions">
                    {cancel.map(|cancel| {
                        view! {
                            <button type="button" class="btn" on:click=move |_| cancel.set(false)>
                                "Cancel"
                            </button>
                        }
                    })}
                    <button
                        class="btn primary"
                        type="submit"
                        disabled=move || action.pending().get()
                        aria-busy=move || action.pending().get().to_string()
                    >
                        {move || if action.pending().get() { "Saving…" } else { "Save changes" }}
                    </button>
                </div>
            </ActionForm>
    }
}
