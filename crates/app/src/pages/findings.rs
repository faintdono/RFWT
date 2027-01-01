use std::cmp::Ordering;

use leptos::prelude::*;
use leptos_meta::Title;
use leptos_router::hooks::{use_navigate, use_query_map};

use super::scan::ImportScan;
use super::{
    ConfirmDelete, Loading, SeverityStrip, SeverityTag, action_error, error_view, form_status,
    modal::Modal, ok_version, title_text, use_engagement, use_id, with_id,
};
use super::{PAGE_ACTIONS, PAGE_HEADER, PAGE_META, PAGE_TITLE};
use crate::finding_preview_api::{FindingPreview, get_finding_preview};
use crate::scope_api::get_scope;
use crate::{
    api::*,
    model::{
        ChecklistEntry, CurrentUser, Evidence, EvidenceKind, EvidenceOwner, Finding,
        FindingSummary, FindingTemplate, FixStatus, ReviewState, Severity,
    },
};

// Layout of these pages, as Tailwind utilities. Some classes stay because
// main.css still styles them: the `detail-*` layout of the finding page, the
// `col-*` widths of the findings table and its `cell-updated`,
// `finding-title-cell`, `evidence-layout` and `evidence-types` in the "Add
// evidence" dialog, and in the score calculator `cvss-score`, `calc-pill`,
// `risk-cell`, `calc-range`, `calc-sync-line` and the `owasp-*` parts.

/// The target cell of the findings table: one line cut short with an
/// ellipsis, wider on large screens; once rows become cards it takes the
/// card's full width and wraps.
const TARGET_CELL: &str = "sm:@max-[60rem]/list:hidden mono muted max-w-[22rem] overflow-hidden text-ellipsis whitespace-nowrap max-2xl:max-w-[12rem] max-sm:col-span-full max-sm:max-w-none max-sm:overflow-visible max-sm:text-clip max-sm:whitespace-normal 3xl:max-w-[34rem] 4xl:max-w-[48rem] sm:@max-[60rem]/list:hidden";
/// The findings list with the preview open: one column on narrow screens
/// (filters, then the preview, then the list), and the preview beside the
/// filters and the list from 1280px.
const LIST_WITH_PREVIEW: &str = "flex flex-col min-[80rem]:grid min-[80rem]:grid-cols-[minmax(0,1fr)_22rem] min-[80rem]:items-start min-[80rem]:gap-x-4 3xl:grid-cols-[minmax(0,1fr)_28rem]";
/// "No findings match" while the preview is open: where the list would be.
const NO_MATCH_BESIDE_PREVIEW: &str = "empty order-2 min-w-0 min-[80rem]:col-start-1";
/// The list while the preview is open: below the preview on narrow screens.
/// It is a size container, so the columns the preview repeats (target, last
/// change) give way when the list is narrow.
const LIST_BESIDE_PREVIEW: &str =
    "table-wrap @container/list order-2 min-w-0 min-[80rem]:col-start-1";
/// The preview pane. On narrow screens it sits between the filters and the
/// list as part of the same panel; from 1280px it is a panel of its own that
/// stays in view while the list scrolls.
const PREVIEW_PANE: &str = "order-1 flex min-w-0 flex-col gap-3 border border-t-0 border-rule bg-panel p-4 min-[80rem]:sticky min-[80rem]:top-4 min-[80rem]:col-start-2 min-[80rem]:row-span-2 min-[80rem]:row-start-1 min-[80rem]:max-h-[calc(100dvh-2rem)] min-[80rem]:overflow-y-auto min-[80rem]:rounded-base min-[80rem]:border-t";
/// The preview pane when no row matches the filters: no list to join, so it
/// is a panel of its own on every screen.
const PREVIEW_PANE_ALONE: &str = "order-1 mb-3 flex min-w-0 flex-col gap-3 rounded-base border border-rule bg-panel p-4 min-[80rem]:sticky min-[80rem]:top-4 min-[80rem]:col-start-2 min-[80rem]:row-span-2 min-[80rem]:row-start-1 min-[80rem]:mb-0 min-[80rem]:max-h-[calc(100dvh-2rem)] min-[80rem]:overflow-y-auto";
/// A row of the findings table: it can be focused and selected to preview the
/// finding. The selected row has the action wash.
// The wash goes on the cells only. On the row as well it was laid twice, and
// in the light theme a warning chip on the selected row fell to 4.09:1.
const FINDING_ROW: &str = "cursor-pointer -outline-offset-2 aria-[current=true]:*:bg-action-soft";
/// A small heading inside the preview pane, in small capitals.
const PREVIEW_LABEL: &str =
    "m-0 text-xs leading-[16px] font-[600] tracking-[0.06em] text-ink-muted uppercase";
/// The first lines of a description or of captured text in the preview.
const PREVIEW_TEXT: &str =
    "m-0 max-h-[12rem] overflow-hidden text-sm wrap-anywhere whitespace-pre-wrap";
/// A link in the section bar of the finding page. `tab` draws the pill; the
/// section you are on has the action wash.
const SECTION_TAB: &str = "tab group/tab [text-decoration:none] aria-[current=page]:border-action aria-[current=page]:bg-action-soft aria-[current=page]:text-ink";
/// The count on a section link; filled on the section you are on.
const SECTION_TAB_COUNT: &str = "tab-count mono group-aria-[current=page]/tab:bg-action group-aria-[current=page]/tab:text-on-action";
/// A reviewer's or retester's note under a status chip, line breaks kept.
const REVIEW_NOTE: &str = "mt-2 mb-0 whitespace-pre-wrap";
/// One labelled part of HTTP evidence: a small heading over its well.
const PART: &str = "flex flex-col gap-2 bg-panel px-4 py-3";
/// A part that follows another: set off by a rule.
const PART_NEXT: &str = "mt-3 flex flex-col gap-2 border-t border-t-rule bg-panel px-4 py-3";
/// The heading of a part, in small capitals.
const PART_LABEL: &str =
    "mb-1 text-xs leading-[16px] font-[600] tracking-[0.06em] text-ink-muted uppercase";
/// Where a file is dropped, pasted or picked: a dashed box, lit while the
/// pointer or a dragged file is over it, outlined while its hidden file input
/// has keyboard focus. `field` gives it the column layout of a form field.
const DROPZONE: &str = "field wide min-h-[14rem] cursor-pointer items-center justify-center gap-2 rounded-base border border-dashed border-control-edge bg-ground p-4 text-center has-[input:focus-visible]:[outline:2px_solid_var(--color-focus)] has-[input:focus-visible]:outline-offset-2 [&.dragging]:border-action [&.dragging]:bg-action-soft [&:hover]:border-action [&:hover]:bg-action-soft";
/// A column of parts in the score calculator: one scheme's controls, or a
/// group of metrics.
const CALC_STACK: &str = "flex min-w-0 flex-col gap-3";
/// Groups of metrics side by side; one column on narrow screens.
const CALC_COLUMNS: &str = "grid grid-cols-[repeat(2,minmax(0,1fr))] gap-x-6 gap-y-4 [align-items:start] max-lg:grid-cols-[minmax(0,1fr)]";
/// The title of a group of metrics, in small capitals.
const CALC_GROUP_TITLE: &str = "m-0 text-xs font-[600] tracking-[0.06em] text-ink-muted uppercase";
/// One metric: its name over its choices.
const CALC_METRIC: &str = "flex min-w-0 flex-col gap-1.5";
/// The name of a metric.
const CALC_METRIC_LABEL: &str = "text-sm font-[500] text-ink";
/// The choices of a metric, as a wrapping row of buttons.
const CALC_PILLS: &str = "flex flex-wrap gap-1.5";
/// The vector a scheme produces, shown small under its controls.
const CALC_VECTOR: &str = "mono muted text-xs wrap-anywhere";
/// A boxed group of OWASP factors.
const FACTOR_CARD: &str =
    "flex min-w-0 flex-col gap-3 rounded-base border border-rule bg-panel px-4 py-3";
/// The title of a group of OWASP factors with its average at the far end,
/// over a rule.
const FACTOR_HEAD: &str = "m-0 flex items-baseline justify-between gap-2 border-b border-b-rule pb-2 text-xs font-[600] tracking-[0.06em] text-ink-muted uppercase";

/// Monotonic trigger that only advances when `action` completes with `Ok(_)`.
/// Unlike [`ok_version`], this never drops back to `0` on `Err`, `None`, or
/// `action.clear()`, preventing `Resource`s from refetching on errors or clears.
pub(super) fn ok_trigger<I, T>(action: ServerAction<I>) -> Memo<usize>
where
    I: server_fn::ServerFn<Output = T> + Clone + Send + Sync + 'static,
    T: Send + Sync + 'static,
{
    Memo::new(move |prev: Option<&usize>| {
        let p = prev.copied().unwrap_or(0);
        let v = action.version().get();
        if v > p && action.value().with(|val| matches!(val, Some(Ok(_)))) {
            v
        } else {
            p
        }
    })
}

/// How the findings table is ordered. Every order puts the most serious or
/// most recent rows first by default.
#[derive(Clone, Copy, PartialEq, Eq)]
enum SortKey {
    Severity,
    Updated,
    Cvss,
}

impl SortKey {
    const ALL: [SortKey; 3] = [SortKey::Severity, SortKey::Updated, SortKey::Cvss];

    fn key(self) -> &'static str {
        match self {
            SortKey::Severity => "severity",
            SortKey::Updated => "updated",
            SortKey::Cvss => "cvss",
        }
    }

    fn label(self) -> &'static str {
        match self {
            SortKey::Severity => "Sort: Severity",
            SortKey::Updated => "Sort: Updated",
            SortKey::Cvss => "Sort: Score",
        }
    }

    fn from_key(key: &str) -> Self {
        Self::ALL
            .into_iter()
            .find(|k| k.key() == key)
            .unwrap_or(SortKey::Severity)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SortDir {
    Desc,
    Asc,
}

impl SortDir {
    fn toggle(self) -> Self {
        match self {
            Self::Desc => Self::Asc,
            Self::Asc => Self::Desc,
        }
    }

    fn aria(self) -> &'static str {
        match self {
            Self::Desc => "descending",
            Self::Asc => "ascending",
        }
    }
}

/// Position in `Severity::ALL`: critical is 0.
fn severity_rank(s: Severity) -> usize {
    Severity::ALL
        .iter()
        .position(|x| *x == s)
        .unwrap_or(Severity::ALL.len())
}

/// Empty score cell: a dash on screen, words for screen readers.
pub(super) fn not_scored() -> impl IntoView {
    view! {
        <span aria-hidden="true">"\u{2014}"</span>
        <span class="sr-only">"Not scored"</span>
    }
}

/// Score cell in tables: numeric score plus a compact calculator scheme label.
pub(super) fn score_cell(vector: &str) -> AnyView {
    match crate::cvss::parse(vector) {
        Ok(c) if !vector.trim().is_empty() => view! {
            // The number, then the scheme in small letters; at the row's far
            // end in a table, at its start once rows become cards.
            <span class="inline-flex items-baseline justify-end gap-[5px] whitespace-nowrap max-sm:justify-start">
                <span class="mono num font-[600]">{format!("{:.1}", c.score)}</span>
                <span class="[font:500_var(--text-xs)/1_var(--font-ui)] tracking-[0.03em] text-ink-muted">{c.short_label()}</span>
            </span>
        }
        .into_any(),
        _ => not_scored().into_any(),
    }
}

/// The loaded rows that match the toolbar, in the chosen order. Search looks
/// at the title and the target, ignoring case.
fn shown_findings(
    items: &[FindingSummary],
    query: &str,
    severity: Option<Severity>,
    fix_status: Option<FixStatus>,
    sort: SortKey,
    dir: SortDir,
) -> Vec<FindingSummary> {
    let q = query.trim().to_lowercase();
    let mut rows: Vec<FindingSummary> = items
        .iter()
        .filter(|f| severity.is_none_or(|s| f.severity == s))
        .filter(|f| fix_status.is_none_or(|s| f.fix_status == s))
        .filter(|f| {
            q.is_empty()
                || f.title.to_lowercase().contains(&q)
                || f.target.to_lowercase().contains(&q)
        })
        .cloned()
        .collect();
    let by_severity = |a: &FindingSummary, b: &FindingSummary| {
        severity_rank(a.severity).cmp(&severity_rank(b.severity))
    };
    // Scored rows first, highest score first.
    let by_score = |a: &FindingSummary, b: &FindingSummary| match (
        cvss_score(&a.cvss_vector),
        cvss_score(&b.cvss_vector),
    ) {
        (Some(x), Some(y)) => y.partial_cmp(&x).unwrap_or(Ordering::Equal),
        (Some(_), None) => Ordering::Less,
        (None, Some(_)) => Ordering::Greater,
        (None, None) => Ordering::Equal,
    };
    // Timestamps are ISO 8601, so text order is time order.
    let by_updated = |a: &FindingSummary, b: &FindingSummary| b.updated_at.cmp(&a.updated_at);
    rows.sort_by(|a, b| match (sort, dir) {
        (SortKey::Severity, SortDir::Desc) => by_severity(a, b)
            .then_with(|| by_score(a, b))
            .then_with(|| by_updated(a, b)),
        (SortKey::Severity, SortDir::Asc) => by_severity(b, a)
            .then_with(|| by_score(a, b))
            .then_with(|| by_updated(a, b)),
        (SortKey::Updated, SortDir::Desc) => by_updated(a, b),
        (SortKey::Updated, SortDir::Asc) => by_updated(b, a),
        (SortKey::Cvss, SortDir::Desc) => by_score(a, b)
            .then_with(|| by_severity(a, b))
            .then_with(|| by_updated(a, b)),
        (SortKey::Cvss, SortDir::Asc) => {
            let asc_score = match (cvss_score(&a.cvss_vector), cvss_score(&b.cvss_vector)) {
                (Some(x), Some(y)) => x.partial_cmp(&y).unwrap_or(Ordering::Equal),
                (Some(_), None) => Ordering::Less,
                (None, Some(_)) => Ordering::Greater,
                (None, None) => Ordering::Equal,
            };
            asc_score
                .then_with(|| by_severity(a, b))
                .then_with(|| by_updated(a, b))
        }
    });
    rows
}

/// The chip class for a fix status.
fn fix_chip(status: FixStatus) -> &'static str {
    match status {
        FixStatus::PendingFix | FixStatus::PartiallyFixed => "chip warn",
        FixStatus::NotFixed => "chip danger",
        FixStatus::Fixed => "chip ok",
        FixStatus::RiskAccepted => "chip neutral",
    }
}

/// The chip class for a review state.
fn review_chip(review: ReviewState) -> &'static str {
    match review {
        ReviewState::Approved => "chip ok",
        ReviewState::ChangesRequested => "chip warn",
        ReviewState::Pending => "chip neutral",
    }
}

/// The finding a table row stands for, from its `data-finding` attribute.
fn row_finding(row: &leptos::web_sys::Element) -> Option<i64> {
    row.get_attribute("data-finding")?.parse().ok()
}

/// Moves keyboard focus to an element, when it can take it.
fn focus(el: leptos::web_sys::Element) {
    if let Ok(el) = leptos::wasm_bindgen::JsCast::dyn_into::<leptos::web_sys::HtmlElement>(el) {
        let _ = el.focus();
    }
}

/// A click in the findings table selects the row for the preview. Clicks on
/// the title link and other controls keep their own meaning.
fn row_clicked(ev: &leptos::ev::MouseEvent, preview: RwSignal<Option<i64>>) {
    let target = event_target::<leptos::web_sys::Element>(ev);
    if target.closest("a, button").ok().flatten().is_some() {
        return;
    }
    if let Some(id) = target
        .closest("tr[data-finding]")
        .ok()
        .flatten()
        .as_ref()
        .and_then(row_finding)
    {
        preview.set(Some(id));
    }
}

/// Keys on a focused row of the findings table: Enter or Space selects it for
/// the preview; Up and Down go to the next row, and take the preview along
/// when it is open. Keys pressed on the title link inside a row are left alone.
fn row_key(ev: &leptos::ev::KeyboardEvent, preview: RwSignal<Option<i64>>) {
    let row = event_target::<leptos::web_sys::Element>(ev);
    if !row.matches("tr[data-finding]").unwrap_or(false) {
        return;
    }
    match ev.key().as_str() {
        "Enter" | " " => {
            ev.prevent_default();
            preview.set(row_finding(&row));
        }
        key @ ("ArrowDown" | "ArrowUp") => {
            ev.prevent_default();
            let next = if key == "ArrowDown" {
                row.next_element_sibling()
            } else {
                row.previous_element_sibling()
            };
            if let Some(next) = next {
                if preview.with_untracked(Option::is_some) {
                    preview.set(row_finding(&next));
                }
                focus(next);
            }
        }
        _ => {}
    }
}

/// Closes the preview and puts keyboard focus back on the row it showed, or
/// on the list when that row is filtered out, so focus is never left on the
/// removed pane.
fn close_preview(preview: RwSignal<Option<i64>>) {
    let Some(was) = preview.get_untracked() else {
        return;
    };
    preview.set(None);
    let found = document()
        .get_element_by_id(&format!("finding-row-{was}"))
        .or_else(|| document().get_element_by_id("findings-list"));
    if let Some(el) = found {
        focus(el);
    }
}

/// The preview of the selected finding beside the list: enough to decide
/// whether to open it. `data` is made by the page, outside its `Suspend`.
#[component]
fn PreviewPane(
    engagement: i64,
    selected: RwSignal<Option<i64>>,
    data: Resource<Result<Option<FindingPreview>, ServerFnError>>,
    /// No row matches the filters, so there is no list to sit against.
    #[prop(into)]
    alone: Signal<bool>,
) -> impl IntoView {
    view! {
        <section
            class=move || if alone.get() { PREVIEW_PANE_ALONE } else { PREVIEW_PANE }
            id="finding-preview"
            aria-label="Finding preview"
        >
            <div class="flex items-center justify-between gap-2">
                <p class=PREVIEW_LABEL>"Preview"</p>
                <button
                    type="button"
                    class="btn small"
                    aria-label="Close preview"
                    on:click=move |_| close_preview(selected)
                >
                    "Close"
                </button>
            </div>
            <Transition fallback=|| view! { <p class="muted" role="status">"Loading…"</p> }>
                {move || Suspend::new(async move {
                    match data.await {
                        Ok(Some(p)) => preview_body(engagement, p).into_any(),
                        Ok(None) => ().into_any(),
                        Err(_) => view! {
                            <p class="muted" role="status">
                                "This finding cannot be shown. It may have been deleted."
                            </p>
                        }
                            .into_any(),
                    }
                })}
            </Transition>
        </section>
    }
}

/// What the preview pane says about one finding. Captured text is a text
/// node inside `<pre>`, so it stays inert.
fn preview_body(engagement: i64, p: FindingPreview) -> impl IntoView {
    let href = format!("/engagements/{engagement}/findings/{}", p.id);
    let evidence_href = format!("{href}?tab=evidence");
    let cut = |is_cut: bool| is_cut.then_some("\n…");
    view! {
        // Read out when another finding is selected; the pane itself is not
        // a live region, so its details are not read on every change.
        <p class="sr-only" role="status">{format!("Preview of {}", p.title)}</p>
        <div class="flex min-w-0 flex-wrap items-center gap-x-3 gap-y-2">
            <h2 class="m-0 text-md font-[600] text-balance wrap-anywhere">{p.title.clone()}</h2>
            <SeverityTag severity=p.severity/>
        </div>
        <div class="flex flex-wrap items-center gap-2">
            <span class=fix_chip(p.fix_status)>{p.fix_status.label()}</span>
            {p.review.map(|r| view! { <span class=review_chip(r)>"Review: " {r.label()}</span> })}
            <span class="muted text-sm">
                {match p.assignee {
                    Some(name) => format!("Assigned to {name}"),
                    None => "Not assigned".to_owned(),
                }}
            </span>
        </div>
        <div>
            <h3 class=PREVIEW_LABEL>"Target"</h3>
            {if p.target.is_empty() {
                view! { <p class="muted text-sm">"No target recorded"</p> }.into_any()
            } else {
                view! { <p class="mono text-sm wrap-anywhere">{p.target}</p> }.into_any()
            }}
        </div>
        <div>
            <h3 class=PREVIEW_LABEL>"Description"</h3>
            {if p.description.is_empty() {
                view! { <p class="muted text-sm">"No description yet."</p> }.into_any()
            } else {
                view! { <p class=PREVIEW_TEXT>{p.description} {cut(p.description_cut)}</p> }.into_any()
            }}
        </div>
        <div class="flex min-w-0 flex-col gap-1">
            <h3 class=PREVIEW_LABEL>"Evidence"</h3>
            {if p.evidence_count == 0 {
                view! { <p><span class="chip warn">"No evidence yet"</span></p> }.into_any()
            } else {
                view! {
                    <p class="text-sm">
                        <a href=evidence_href>
                            <span class="num">{p.evidence_count}</span>
                            {if p.evidence_count == 1 { " item" } else { " items" }}
                        </a>
                        {(p.evidence_count > 1).then_some(", the first:")}
                    </p>
                }
                    .into_any()
            }}
            {p.first_evidence.map(|ev| {
                let shown = match ev.kind {
                    EvidenceKind::Screenshot => view! {
                        <img
                            class="max-h-[12rem] max-w-full self-start rounded-base border border-rule object-contain"
                            src=format!("/files/{}", ev.id)
                            alt=ev.title.clone()
                            loading="lazy"
                        />
                    }
                        .into_any(),
                    EvidenceKind::File => view! {
                        <p class="mono text-sm wrap-anywhere">
                            {ev.text}
                            <span class="muted">" · download to open"</span>
                        </p>
                    }
                        .into_any(),
                    EvidenceKind::Http | EvidenceKind::Output => view! {
                        <pre class="code max-h-[12rem] overflow-hidden text-xs">{ev.text} {cut(ev.text_cut)}</pre>
                    }
                        .into_any(),
                };
                view! {
                    <p class="flex min-w-0 flex-wrap items-center gap-2 text-sm">
                        <span class="font-[500] wrap-anywhere">{ev.title}</span>
                        <span class="chip neutral">{ev.kind.label()}</span>
                    </p>
                    {shown}
                }
            })}
        </div>
        <div>
            <h3 class=PREVIEW_LABEL>"Last change"</h3>
            <p class="mono text-sm">
                <time datetime=p.updated_at.clone()>{p.updated_at.clone()}</time>
            </p>
        </div>
        <p>
            <a class="btn primary" href=href>"Open finding"</a>
        </p>
    }
}

#[component]
pub fn FindingsPage() -> impl IntoView {
    let id = use_id("id");
    let live = super::live::use_live(id);
    let create = ServerAction::<CreateFinding>::new();
    let ok_create = ok_trigger(create);
    let engagement = use_engagement();
    let importing = RwSignal::new(false);
    let imported = RwSignal::new(0_usize);
    let findings = Resource::new(
        move || (id.get(), ok_create.get(), imported.get(), live.tick()),
        |(id, ..)| with_id(id, list_findings),
    );
    let library = Resource::new(|| (), |_| list_finding_templates());
    let roe = Resource::new(
        move || (id.get(), ok_create.get(), imported.get(), live.tick()),
        |(id, ..)| with_id(id, get_scope),
    );
    let assigned = super::live::use_assignments(id, live);
    let assignee_filter = super::live::use_assignee_filter();
    let checklist = Resource::new(move || id.get(), |id| with_id(id, get_checklist));
    // The new-finding form remounts with these values when a library entry is picked.
    let seed = RwSignal::new((0_i64, Draft::default()));
    // `?from_item=` (from a checklist item): open the modal linked to that
    // item; the item's evidence is linked to the new finding on create.
    let query_map = use_query_map();
    let active_from_item = RwSignal::new(
        query_map.with_untracked(|q| q.get("from_item").and_then(|v| v.parse::<i64>().ok())),
    );
    let had_from_item = RwSignal::new(active_from_item.get_untracked().is_some());
    // The new-finding modal, opened from the page header or empty state.
    let creating = RwSignal::new(active_from_item.get_untracked().is_some());
    let create_gen = RwSignal::new(0_usize);
    // Toolbar state. It filters and orders the rows already loaded; no server calls.
    let query = RwSignal::new(String::new());
    // CWE, ATT&CK or OWASP id (or name) of the findings, matched in the browser.
    let tax_filter = RwSignal::new(String::new());
    super::url_filter("tax", move || tax_filter.get(), move |v| tax_filter.set(v));
    let taxonomy = Resource::new(
        move || (id.get(), ok_create.get(), imported.get()),
        |(id, ..)| with_id(id, crate::taxonomy_api::get_taxonomy),
    );
    let severity_filter = RwSignal::new(None::<Severity>);
    let fix_filter = RwSignal::new(None::<FixStatus>);
    let sort = RwSignal::new(SortKey::Severity);
    let sort_dir = RwSignal::new(SortDir::Desc);
    super::url_filter("q", move || query.get(), move |v| query.set(v));
    super::url_filter(
        "severity",
        move || {
            severity_filter
                .get()
                .map_or_else(String::new, |s| s.key().to_owned())
        },
        move |v| severity_filter.set(Severity::from_key(&v)),
    );
    super::url_filter(
        "fix",
        move || {
            fix_filter
                .get()
                .map_or_else(String::new, |s| s.key().to_owned())
        },
        move |v| fix_filter.set(FixStatus::from_key(&v)),
    );
    // Saved views of this page's filters. Created here, at the top of the
    // page, so the server and the browser make its resource in the same order.
    let saved_views = super::filter_bar::SavedViews::new("findings");
    let current_filters = Signal::derive(move || {
        crate::views_api::build_query([
            ("q", query.get().trim()),
            ("tax", tax_filter.get().trim()),
            ("severity", severity_filter.get().map_or("", Severity::key)),
            ("fix", fix_filter.get().map_or("", FixStatus::key)),
            ("assignee", assignee_filter.get().trim()),
        ])
    });
    let findings_path =
        Signal::derive(move || format!("/engagements/{}/findings", id.get().unwrap_or_default()));
    // The finding shown in the preview pane beside the list, kept in the
    // address as `?preview=<id>`. `url_filter` applies it before the first
    // render on the server and in the browser, and the resource is made here,
    // not inside the `Suspend` below, so both make it in the same order.
    let preview = RwSignal::new(None::<i64>);
    super::url_filter(
        "preview",
        move || preview.get().map_or_else(String::new, |p| p.to_string()),
        move |v| preview.set(v.parse().ok()),
    );
    // A memo, so the pane is built once when a finding is first selected and
    // kept while the selection moves from row to row.
    let preview_open = Memo::new(move |_| preview.with(Option::is_some));
    let preview_data = Resource::new(
        move || {
            (
                id.get(),
                preview.get(),
                ok_create.get(),
                imported.get(),
                live.tick(),
            )
        },
        |(id, finding, ..)| async move {
            match (id, finding) {
                (Some(id), Some(finding)) => get_finding_preview(id, finding).await.map(Some),
                _ => Ok(None),
            }
        },
    );
    let navigate = use_navigate();

    Effect::new(move |_| {
        if let Some(Ok(ref e)) = engagement.get()
            && !e.role.can_contribute()
        {
            creating.set(false);
        }
    });
    Effect::new(move |prev: Option<Option<i64>>| {
        let cur = id.get();
        if prev.is_some_and(|p| p != cur) {
            query.set(String::new());
            tax_filter.set(String::new());
            severity_filter.set(None);
            fix_filter.set(None);
            assignee_filter.set(String::new());
            preview.set(None);
            sort.set(SortKey::Severity);
            sort_dir.set(SortDir::Desc);
            let next_from = query_map
                .with_untracked(|q| q.get("from_item").and_then(|v| v.parse::<i64>().ok()));
            active_from_item.set(next_from);
            had_from_item.set(next_from.is_some());
            creating.set(next_from.is_some());
            seed.set((0, Draft::default()));
            create_gen.update(|g| *g += 1);
            create.clear();
        }
        cur
    });
    Effect::new(move |prev: Option<usize>| {
        let v = create.version().get();
        if prev.is_some_and(|p| p != v) && matches!(create.value().get_untracked(), Some(Ok(()))) {
            seed.set((0, Draft::default()));
            active_from_item.set(None);
            create_gen.update(|g| *g += 1);
            creating.set(false);
        }
        v
    });
    Effect::new(move |prev: Option<bool>| {
        let now = creating.get();
        if prev == Some(true) && !now {
            seed.set((0, Draft::default()));
            active_from_item.set(None);
            create_gen.update(|g| *g += 1);
            create.clear();
            if had_from_item.get_untracked() {
                had_from_item.set(false);
                if let Some(eid) = id.get_untracked() {
                    navigate(
                        &format!("/engagements/{eid}/findings"),
                        leptos_router::NavigateOptions {
                            replace: true,
                            scroll: false,
                            ..Default::default()
                        },
                    );
                }
            }
        }
        now
    });

    let toggle_sort = move |k: SortKey| {
        if sort.get_untracked() == k {
            sort_dir.update(|d| *d = d.toggle());
        } else {
            sort.set(k);
            sort_dir.set(SortDir::Desc);
        }
    };
    let aria_sort = move |k: SortKey| (sort.get() == k).then(|| sort_dir.get().aria());

    view! {
        <super::live::LiveNote live=live/>
        <Transition fallback=Loading>
            {move || Suspend::new(async move {
                let (e, items) = match (engagement.await, findings.await) {
                    (Ok(e), Ok(f)) => (e, f),
                    (Err(err), _) | (_, Err(err)) => return error_view(err),
                };
                let eid = e.id;
                let can_contribute = e.role.can_contribute();
                let total = items.len();
                let open = items
                    .iter()
                    .filter(|f| f.fix_status.is_open())
                    .count();
                let evidence_total: i64 = items.iter().map(|f| f.evidence_count).sum();
                let latest = items.iter().map(|f| f.updated_at.clone()).max();
                let counts: Vec<(Severity, i64)> = Severity::ALL
                    .iter()
                    .map(|s| {
                        let n = items.iter().filter(|f| f.severity == *s).count();
                        (*s, i64::try_from(n).unwrap_or(i64::MAX))
                    })
                    .collect();
                let rows = StoredValue::new(items);
                let scope_flags = StoredValue::new(roe.await.unwrap_or_default().findings);
                let assignments = StoredValue::new(super::live::Assignments::new(
                    assigned.await.unwrap_or_default(),
                ));
                let tags = StoredValue::new(
                    taxonomy.await.map(|t| t.findings).unwrap_or_default(),
                );
                let shown = Memo::new(move |_| {
                    let tax = tax_filter.get();
                    let list = rows.with_value(|list| {
                        let mut found = shown_findings(
                            list,
                            &query.get(),
                            severity_filter.get(),
                            fix_filter.get(),
                            sort.get(),
                            sort_dir.get(),
                        );
                        found.retain(|f| {
                            tags.with_value(|t| {
                                super::taxonomy::tags_match(
                                    t.iter().find(|(id, _)| *id == f.id).map(|(_, x)| x),
                                    &tax,
                                )
                            })
                        });
                        found
                    });
                    assignments.with_value(|a| a.retain(list, &assignee_filter.get()))
                });
                view! {
                    <Title text=crate::pages::title_text(format!("Findings | {} | RFWT", e.name))/>
                    <header class=PAGE_HEADER>
                        <div class=PAGE_TITLE>
                            <h1>"Findings"</h1>
                            <p class=PAGE_META>
                                <span class="num">{total}</span>
                                {if total == 1 { " finding" } else { " findings" }}
                                " · "
                                <span class="num">{open}</span>
                                " open"
                                " · "
                                <span class="num">{evidence_total}</span>
                                {if evidence_total == 1 { " evidence item" } else { " evidence items" }}
                                {latest
                                    .map(|t| {
                                        view! {
                                            " · updated "
                                            <span class="num mono">{t}</span>
                                        }
                                    })}
                            </p>
                        </div>
                        {can_contribute
                            .then(|| {
                                view! {
                                    <div class=PAGE_ACTIONS>
                                        <button type="button" class="btn" aria-haspopup="dialog" on:click=move |_| importing.set(true)>
                                            "Import scan"
                                        </button>
                                        <button
                                            type="button"
                                            class="btn primary"
                                            id="new-finding-toggle"
                                            aria-haspopup="dialog"
                                            on:click=move |_| {
                                                create.clear();
                                                create_gen.update(|g| *g += 1);
                                                creating.set(true);
                                            }
                                        >
                                            "New finding"
                                        </button>
                                    </div>
                                }
                            })}
                    </header>
                    {if total == 0 {
                        view! {
                            <div class="empty">
                                <h2>"No findings yet"</h2>
                                <p class="muted">
                                    {if can_contribute {
                                        "Choose New finding to record the first one, then attach HTTP requests, tool output or screenshots to it."
                                    } else {
                                        "Findings recorded by the team appear here."
                                    }}
                                </p>
                                {can_contribute
                                    .then(|| {
                                        view! {
                                            <button
                                                type="button"
                                                class="btn primary"
                                                aria-haspopup="dialog"
                                                on:click=move |_| {
                                                    create.clear();
                                                    create_gen.update(|g| *g += 1);
                                                    creating.set(true);
                                                }
                                            >
                                                "New finding"
                                            </button>
                                        }
                                    })}
                            </div>
                        }
                            .into_any()
                    } else {
                        view! {
                            <SeverityStrip counts=counts show_total=true/>
                            // Filters, list and preview. Escape anywhere in the
                            // list or the preview closes the preview.
                            <div
                                class=move || if preview_open.get() { LIST_WITH_PREVIEW } else { "" }
                                on:keydown=move |ev| {
                                    if ev.key() == "Escape" && preview.with_untracked(Option::is_some) {
                                        let in_filters = event_target::<leptos::web_sys::Element>(&ev)
                                            .closest(".toolbar")
                                            .ok()
                                            .flatten()
                                            .is_some();
                                        if !in_filters {
                                            close_preview(preview);
                                        }
                                    }
                                }
                            >
                            // Erased to AnyView, like the parts of the finding page:
                            // it keeps the type of this page shallow for rustc.
                            {view! {
                            <super::filter_bar::FilterBar
                                views=saved_views
                                path=findings_path
                                current=current_filters
                                label="Filter findings"
                                count=Signal::derive(move || format!("Showing {} of {total}", shown.with(Vec::len)))
                            >
                                <input
                                    class="toolbar-search"
                                    type="search"
                                    aria-label="Search findings by title or target"
                                    placeholder="Search findings, targets…"
                                    autocomplete="off"
                                    spellcheck="false"
                                    prop:value=move || query.get()
                                    on:input=move |ev| query.set(event_target_value(&ev))
                                />
                                <super::taxonomy::TaxonomyFilter value=tax_filter label="CWE, ATT&CK or OWASP id…"/>
                                <select
                                    class="toolbar-select"
                                    aria-label="Filter by severity"
                                    prop:value=move || severity_filter.get().map_or("", Severity::key)
                                    on:change=move |ev| {
                                        severity_filter.set(Severity::from_key(&event_target_value(&ev)));
                                    }
                                >
                                    <option value="">"Severity: All"</option>
                                    {Severity::ALL
                                        .iter()
                                        .map(|s| {
                                            view! {
                                                <option value=s.key()>{format!("Severity: {}", s.label())}</option>
                                            }
                                        })
                                        .collect_view()}
                                </select>
                                <select
                                    class="toolbar-select"
                                    aria-label="Filter by fix status"
                                    prop:value=move || fix_filter.get().map_or("", FixStatus::key)
                                    on:change=move |ev| {
                                        fix_filter.set(FixStatus::from_key(&event_target_value(&ev)));
                                    }
                                >
                                    <option value="">"Fix status: All"</option>
                                    {FixStatus::ALL
                                        .iter()
                                        .map(|s| {
                                            view! {
                                                <option value=s.key()>{format!("Fix status: {}", s.label())}</option>
                                            }
                                        })
                                        .collect_view()}
                                </select>
                                {assignments.with_value(|a| a.filter_select(assignee_filter))}
                                <select
                                    class="toolbar-select"
                                    aria-label="Sort findings"
                                    prop:value=move || sort.get().key()
                                    on:change=move |ev| {
                                        sort.set(SortKey::from_key(&event_target_value(&ev)));
                                        sort_dir.set(SortDir::Desc);
                                    }
                                >
                                    {SortKey::ALL
                                        .into_iter()
                                        .map(|k| view! { <option value=k.key()>{k.label()}</option> })
                                        .collect_view()}
                                </select>
                            </super::filter_bar::FilterBar>
                            }.into_any()}
                            {move || {
                                if shown.with(Vec::is_empty) {
                                    view! {
                                        <div class=move || if preview_open.get() { NO_MATCH_BESIDE_PREVIEW } else { "empty" }>
                                            <h2>"No findings match"</h2>
                                            <p class="muted">
                                                "Nothing matches the current search and filters."
                                            </p>
                                            <button
                                                type="button"
                                                class="btn mt-3"
                                                on:click=move |_| {
                                                    query.set(String::new());
                                                    tax_filter.set(String::new());
                                                    severity_filter.set(None);
                                                    fix_filter.set(None);
                                                    assignee_filter.set(String::new());
                                                }
                                            >
                                                "Clear filters"
                                            </button>
                                        </div>
                                    }
                                        .into_any()
                                } else {
                                    view! {
                                        <div
                                            class=move || if preview_open.get() { LIST_BESIDE_PREVIEW } else { "table-wrap" }
                                            id="findings-list"
                                            tabindex="0"
                                            role="region"
                                            aria-label="Findings"
                                            aria-describedby="findings-list-help"
                                        >
                                            <p id="findings-list-help" class="sr-only">
                                                "Select a row, or press Enter on it, to preview the finding beside the list. \
                                                 With the preview open, the Up and Down arrow keys move to the next finding \
                                                 and Escape closes it. The title opens the full finding."
                                            </p>
                                            <table class="data-table findings-table">
                                                <thead>
                                                    <tr>
                                                        <th scope="col" class="col-severity" aria-sort=move || aria_sort(SortKey::Severity)>
                                                            <button type="button" on:click=move |_| toggle_sort(SortKey::Severity)>
                                                                "Severity"
                                                            </button>
                                                        </th>
                                                        <th scope="col" class="num col-cvss sm:@max-[44rem]/list:hidden" aria-sort=move || aria_sort(SortKey::Cvss)>
                                                            <button type="button" on:click=move |_| toggle_sort(SortKey::Cvss)>
                                                                "Score"
                                                            </button>
                                                        </th>
                                                        <th scope="col" class="col-title">"Finding"</th>
                                                        <th scope="col" class="col-fix">"Status"</th>
                                                        <th scope="col" class="col-target sm:@max-[60rem]/list:hidden">"Target"</th>
                                                        <th scope="col" class="num col-evidence">"Evidence"</th>
                                                        <th scope="col" class="col-updated sm:@max-[60rem]/list:hidden" aria-sort=move || aria_sort(SortKey::Updated)>
                                                            <button type="button" on:click=move |_| toggle_sort(SortKey::Updated)>
                                                                "Updated"
                                                            </button>
                                                        </th>
                                                    </tr>
                                                </thead>
                                                // One handler for all rows: a click on a row, or Enter
                                                // on a focused row, selects it for the preview.
                                                <tbody
                                                    on:click=move |ev| row_clicked(&ev, preview)
                                                    on:keydown=move |ev| row_key(&ev, preview)
                                                >
                                                    {move || {
                                                        shown
                                                            .get()
                                                            .into_iter()
                                                            .map(|f| {
                                                                let href = format!("/engagements/{eid}/findings/{}", f.id);
                                                                let score = score_cell(&f.cvss_vector);
                                                                let target = f.target.clone();
                                                                let evidence = if f.evidence_count == 0 {
                                                                    view! { <span class="chip warn">"No evidence yet"</span> }.into_any()
                                                                } else {
                                                                    view! { <span class="mono">{f.evidence_count}</span> }.into_any()
                                                                };
                                                                let fix_chip = fix_chip(f.fix_status);
                                                                let row_id = f.id;
                                                                view! {
                                                                    <tr
                                                                        class=FINDING_ROW
                                                                        id=format!("finding-row-{row_id}")
                                                                        data-finding=row_id
                                                                        tabindex="0"
                                                                        aria-current=move || (preview.get() == Some(row_id)).then_some("true")
                                                                    >
                                                                        <td class="cell-severity" data-label="Severity">
                                                                            <SeverityTag severity=f.severity/>
                                                                        </td>
                                                                        <td class="mono num cell-cvss sm:@max-[44rem]/list:hidden" data-label="Score">{score}</td>
                                                                        <th scope="row" class="finding-title-cell">
                                                                            <a class="font-[500] [&:hover]:underline-offset-2" href=href>{f.title}</a>
                                                                            {scope_flags.with_value(|s| super::scope::chip_for(s, f.id))}
                                                                            {assignments.with_value(|a| a.chip(f.id))}
                                                                        </th>
                                                                        <td class="cell-fix" data-label="Status">
                                                                            <span class=fix_chip>{f.fix_status.label()}</span>
                                                                        </td>
                                                                        <td class=TARGET_CELL data-label="Target" title=target>
                                                                            {f.target}
                                                                        </td>
                                                                        <td class="num cell-evidence" data-label="Evidence">{evidence}</td>
                                                                        <td class="mono muted cell-updated sm:@max-[60rem]/list:hidden" data-label="Updated">{f.updated_at}</td>
                                                                    </tr>
                                                                }
                                                            })
                                                            .collect_view()
                                                    }}
                                                </tbody>
                                            </table>
                                        </div>
                                    }
                                        .into_any()
                                }
                            }}
                            {move || {
                                preview_open
                                    .get()
                                    .then(|| {
                                        view! {
                                            <PreviewPane
                                                engagement=eid
                                                selected=preview
                                                data=preview_data
                                                alone=Signal::derive(move || shown.with(Vec::is_empty))
                                            />
                                        }
                                            .into_any()
                                    })
                            }}
                            </div>
                        }
                            .into_any()
                    }}
                }
                    .into_any()
            })}
        </Transition>
        <ImportScan engagement=Signal::derive(move || id.get()) open=importing imported=imported/>
        <Modal open=creating title="New finding" xl=true>
            {move || {
                creating.get().then(|| {
                    view! {
                        <Suspense fallback=Loading>
                            {move || Suspend::new(async move {
                                let (e, entries, checklist_items) = match (
                                    engagement.await,
                                    library.await,
                                    checklist.await,
                                ) {
                                    (Ok(e), lib, chk) => (e, lib.unwrap_or_default(), chk.unwrap_or_default()),
                                    (Err(err), _, _) => return error_view(err),
                                };
                                if !e.role.can_contribute() {
                                    return ().into_any();
                                }
                                let eid = e.id;
                                let entries = StoredValue::new(entries);
                                let checklist_items = StoredValue::new(checklist_items);
                                let source_item = active_from_item.get().and_then(|i| {
                                    checklist_items.with_value(|l| l.iter().find(|c| c.id == i).cloned())
                                });
                                view! {
                                    <ActionForm action=create>
                                        <input type="hidden" name="id" value=eid/>
                                        {source_item.clone().map(|item| {
                                            view! {
                                                <input type="hidden" name="from_item" value=item.id/>
                                                <p class="m-0 rounded-base bg-action-soft px-3 py-2 text-sm" role="status">
                                                    "From checklist item "
                                                    <span class="mono">{item.item_ref.clone()}</span>
                                                    " " {item.title.clone()}
                                                    ". Its evidence is linked to the new finding."
                                                </p>
                                            }
                                        })}
                                        {entries
                                            .with_value(|list| !list.is_empty())
                                            .then(|| {
                                                view! {
                                                    // No name: picking an entry fills the form and is not submitted.
                                                    <div class="field mb-2 w-full border-b border-b-rule pb-4">
                                                        <label for="f-library">"Start from"</label>
                                                        <select
                                                            class="max-w-[32rem] max-md:max-w-full"
                                                            id="f-library"
                                                            aria-describedby="f-library-help"
                                                            prop:value=move || {
                                                                let s = seed.get().0;
                                                                if s == 0 { String::new() } else { s.to_string() }
                                                            }
                                                            on:change=move |ev| {
                                                                let chosen = event_target_value(&ev).parse::<i64>().ok();
                                                                let draft = chosen
                                                                    .and_then(|tid| {
                                                                        entries.with_value(|l| l.iter().find(|t| t.id == tid).cloned())
                                                                    })
                                                                    .map(Draft::from)
                                                                    .unwrap_or_default();
                                                                seed.set((chosen.unwrap_or(0), draft));
                                                            }
                                                        >
                                                            <option value="">"A blank finding"</option>
                                                            <optgroup label="Finding library">
                                                                {entries
                                                                    .get_value()
                                                                    .into_iter()
                                                                    .map(|t| {
                                                                        view! {
                                                                            <option value=t.id selected=move || seed.with(|(sid, _)| *sid == t.id)>
                                                                                {t.title}
                                                                            </option>
                                                                        }
                                                                    })
                                                                    .collect_view()}
                                                            </optgroup>
                                                        </select>
                                                        <p id="f-library-help" class="help">
                                                            "Copies an approved write-up into the form. Editing it here never changes the library."
                                                        </p>
                                                    </div>
                                                }
                                            })}
                                        {move || {
                                            let _g = create_gen.get();
                                            let mut draft = seed.get().1;
                                            if let Some(ref item) = source_item {
                                                draft.checklist_ref.get_or_insert_with(|| item.item_ref.clone());
                                                if draft.title.is_empty() {
                                                    draft.title = item.title.clone();
                                                }
                                            }
                                            view! {
                                                <FindingFields checklist=Some(checklist_items.get_value()) draft=draft/>
                                                <super::taxonomy::FindingTaxonomyFields/>
                                            }
                                        }}
                                        {form_status(create.value(), None)}
                                        <div class="modal-actions">
                                            <button
                                                type="button"
                                                class="btn"
                                                on:click=move |_| creating.set(false)
                                            >
                                                "Cancel"
                                            </button>
                                            <button
                                                class="btn primary"
                                                type="submit"
                                                disabled=move || create.pending().get()
                                                aria-busy=move || create.pending().get().to_string()
                                            >
                                                {move || if create.pending().get() { "Creating…" } else { "Create finding" }}
                                            </button>
                                        </div>
                                    </ActionForm>
                                }
                                .into_any()
                            })}
                        </Suspense>
                    }
                })
            }}
        </Modal>
    }
}

/// Starting values for [`FindingFields`]: an existing finding, a library
/// entry, or blank.
#[derive(Clone, Default)]
pub(super) struct Draft {
    title: String,
    severity: Option<Severity>,
    target: String,
    description: String,
    impact: String,
    remediation: String,
    refs: String,
    cvss_vector: String,
    checklist_ref: Option<String>,
}

impl From<Finding> for Draft {
    fn from(f: Finding) -> Self {
        Self {
            title: f.title,
            severity: Some(f.severity),
            target: f.target,
            description: f.description,
            impact: f.impact,
            remediation: f.remediation,
            refs: f.refs,
            cvss_vector: f.cvss_vector,
            checklist_ref: f.checklist_ref,
        }
    }
}

impl From<FindingTemplate> for Draft {
    fn from(t: FindingTemplate) -> Self {
        Self {
            title: t.title,
            severity: Some(t.severity),
            description: t.description,
            impact: t.impact,
            remediation: t.remediation,
            refs: t.refs,
            cvss_vector: t.cvss_vector,
            ..Self::default()
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CalcMode {
    None,
    Cvss31,
    Cvss40,
    RiskMatrix,
    Owasp,
    Dread,
}

impl CalcMode {
    const ALL: [CalcMode; 6] = [
        CalcMode::None,
        CalcMode::Cvss31,
        CalcMode::Cvss40,
        CalcMode::RiskMatrix,
        CalcMode::Owasp,
        CalcMode::Dread,
    ];

    fn label(self) -> &'static str {
        match self {
            Self::None => "Unscored",
            Self::Cvss31 => "CVSS 3.1",
            Self::Cvss40 => "CVSS 4.0",
            Self::RiskMatrix => "Risk Matrix",
            Self::Owasp => "OWASP Risk",
            Self::Dread => "DREAD",
        }
    }
}

/// Interactive multi-scheme score calculator (CVSS 3.1 and 4.0, 5x5 Risk Matrix,
/// OWASP Risk Assessment in 3 Levels & 5 Levels, and DREAD) bound to a hidden
/// `cvss_vector` input.
#[component]
fn ScoreCalculator(initial_vector: String, severity: RwSignal<Severity>) -> impl IntoView {
    use crate::cvss::{
        CalcKind, Cvss4Metrics, CvssMetrics, DreadMetrics, OwaspMetrics, OwaspScale,
        RiskMatrixMetrics,
    };

    let trimmed = initial_vector.trim().to_owned();
    let initial_mode = if trimmed.is_empty() {
        CalcMode::None
    } else {
        match crate::cvss::parse(&trimmed).map(|p| p.kind) {
            Ok(CalcKind::Cvss40) => CalcMode::Cvss40,
            // A stored 4.0 vector that no longer parses stays in its own box.
            Err(_) if trimmed.starts_with("CVSS:4") => CalcMode::Cvss40,
            Ok(CalcKind::RiskMatrix) => CalcMode::RiskMatrix,
            Ok(CalcKind::Owasp) => CalcMode::Owasp,
            Ok(CalcKind::Dread) => CalcMode::Dread,
            _ => CalcMode::Cvss31,
        }
    };

    let initial_owasp = OwaspMetrics::from_vector(&trimmed).unwrap_or_default();
    let mode = RwSignal::new(initial_mode);
    let cvss_m = RwSignal::new(CvssMetrics::from_vector(&trimmed).unwrap_or_default());
    let cvss4_m = RwSignal::new(Cvss4Metrics::from_vector(&trimmed).unwrap_or_default());
    let risk_m = RwSignal::new(RiskMatrixMetrics::from_vector(&trimmed).unwrap_or_default());
    let owasp_m = RwSignal::new(initial_owasp);
    let owasp_vec_text = RwSignal::new(initial_owasp.to_bare_vector());
    let owasp_copied = RwSignal::new(false);
    let dread_m = RwSignal::new(DreadMetrics::from_vector(&trimmed).unwrap_or_default());
    let vector = RwSignal::new(if initial_mode == CalcMode::Owasp {
        initial_owasp.to_vector()
    } else {
        trimmed.clone()
    });

    let switch_mode = move |next: CalcMode| {
        mode.set(next);
        owasp_copied.set(false);
        let next_vec = match next {
            CalcMode::None => String::new(),
            CalcMode::Cvss31 => cvss_m.get_untracked().to_vector(),
            CalcMode::Cvss40 => cvss4_m.get_untracked().to_vector(),
            CalcMode::RiskMatrix => risk_m.get_untracked().to_vector(),
            CalcMode::Owasp => {
                let cur = owasp_m.get_untracked();
                owasp_vec_text.set(cur.to_bare_vector());
                cur.to_vector()
            }
            CalcMode::Dread => dread_m.get_untracked().to_vector(),
        };
        vector.set(next_vec);
    };

    let sync_owasp = move |next: OwaspMetrics| {
        owasp_m.set(next);
        owasp_vec_text.set(next.to_bare_vector());
        vector.set(next.to_vector());
        owasp_copied.set(false);
    };

    let pick_owasp_factor = Callback::new(move |(idx, val): (usize, u8)| {
        let mut next = owasp_m.get_untracked();
        next.set(idx, val);
        sync_owasp(next);
    });

    let scored = Memo::new(move |_| {
        let v = vector.get();
        (!v.trim().is_empty()).then(|| crate::cvss::parse(&v))
    });

    let score_display = move || match scored.get() {
        Some(Ok(c)) => format!("{:.1}", c.score),
        Some(Err(_)) => "?".to_owned(),
        None => "\u{2014}".to_owned(),
    };
    let score_severity = move || match scored.get() {
        Some(Ok(c)) => c.rating.map(Severity::key),
        _ => None,
    };
    let score_owasp_risk = move || match scored.get() {
        Some(Ok(c)) => c.owasp.map(|o| o.overall.key()),
        _ => None,
    };
    let score_status = move || match scored.get() {
        None => view! {
            <p id="f-cvss-help" class="help">
                "Optional. Pick a calculator above to compute a CVSS or risk score."
            </p>
        }
        .into_any(),
        Some(Err(e)) => view! { <p id="f-cvss-help" class="help is-error">{e}</p> }.into_any(),
        Some(Ok(c)) => match (c.owasp, c.rating) {
            (Some(o), Some(r)) if r == severity.get() => {
                let msg = if o.overall.label() == r.label() {
                    format!(
                        "{} rates {}, matching the finding severity.",
                        c.label(),
                        o.overall.label()
                    )
                } else {
                    format!(
                        "{} rates {} (maps to {} severity, matching the finding).",
                        c.label(),
                        o.overall.label(),
                        r.label()
                    )
                };
                view! { <p id="f-cvss-help" class="help">{msg}</p> }.into_any()
            }
            (Some(o), Some(r)) => view! {
                <p id="f-cvss-help" class="help calc-sync-line">
                    <span>
                        {format!(
                            "{} rates {} (L {:.3} {}, I {:.3} {}). ",
                            c.label(),
                            o.overall.label(),
                            o.likelihood,
                            o.likelihood_band.label(),
                            o.impact,
                            o.impact_band.label()
                        )}
                    </span>
                    <button
                        type="button"
                        class="btn small"
                        on:click=move |_| severity.set(r)
                    >
                        {format!("Set severity to {}", r.label())}
                    </button>
                </p>
            }
            .into_any(),
            (_, None) => view! {
                <p id="f-cvss-help" class="help">
                    {format!("{} scores 0.0 (informational).", c.label())}
                </p>
            }
            .into_any(),
            (_, Some(r)) if r == severity.get() => view! {
                <p id="f-cvss-help" class="help">
                    {format!("{} rates {}, matching the finding severity.", c.label(), r.label())}
                </p>
            }
            .into_any(),
            (_, Some(r)) => view! {
                <p id="f-cvss-help" class="help calc-sync-line">
                    <span>{format!("{} rates {}. ", c.label(), r.label())}</span>
                    <button
                        type="button"
                        class="btn small"
                        on:click=move |_| severity.set(r)
                    >
                        {format!("Set severity to {}", r.label())}
                    </button>
                </p>
            }
            .into_any(),
        },
    };

    let set_cvss = move |f: fn(&mut CvssMetrics, char), ch: char| {
        cvss_m.update(|m| f(m, ch));
        vector.set(cvss_m.get_untracked().to_vector());
    };

    let owasp_vec_input = NodeRef::<leptos::html::Input>::new();
    let copy_owasp_vector = move |_| {
        let bare = owasp_m.get_untracked().to_bare_vector();
        owasp_vec_text.set(bare.clone());
        if let Some(el) = owasp_vec_input.get() {
            el.select();
        }
        #[cfg(feature = "hydrate")]
        {
            let _ = window().navigator().clipboard().write_text(&bare);
        }
        #[cfg(not(feature = "hydrate"))]
        let _ = &bare;
        owasp_copied.set(true);
    };

    const LIKELIHOOD_LABELS: [(u8, &str); 5] = [
        (1, "1 · Rare"),
        (2, "2 · Unlikely"),
        (3, "3 · Possible"),
        (4, "4 · Likely"),
        (5, "5 · Certain"),
    ];
    const IMPACT_LABELS: [(u8, &str); 5] = [
        (1, "1 · Negligible"),
        (2, "2 · Minor"),
        (3, "3 · Moderate"),
        (4, "4 · Major"),
        (5, "5 · Critical"),
    ];

    view! {
        <div class="field wide">
            <div class="flex flex-col gap-4 rounded-base border border-rule bg-ground p-4 max-sm:p-3">
                <div class="flex flex-wrap items-center justify-between gap-3 border-b border-b-rule pb-3">
                    <div class="flex min-w-0 flex-wrap items-center gap-x-3 gap-y-2">
                        <span class="text-base font-[600] text-ink">"Risk & score calculator"</span>
                        <fieldset class="segmented calc-tabs">
                            <legend class="sr-only">"Scoring calculator"</legend>
                            {CalcMode::ALL
                                .into_iter()
                                .map(|m| {
                                    view! {
                                        <label>
                                            <input
                                                type="radio"
                                                name="score-calc-mode"
                                                value=m.label()
                                                checked=move || mode.get() == m
                                                on:change=move |_| switch_mode(m)
                                            />
                                            {m.label()}
                                        </label>
                                    }
                                })
                                .collect_view()}
                        </fieldset>
                    </div>
                    <div class="flex items-center gap-2">
                        <output
                            class="cvss-score mono"
                            data-severity=score_severity
                            data-owasp-risk=score_owasp_risk
                            aria-live="polite"
                        >
                            <span class="calc-score-num">{score_display}</span>
                            {move || match scored.get() {
                                Some(Ok(c)) => match c.owasp {
                                    Some(o) => Some(
                                        view! { <span class="calc-score-sev">{o.overall.label()}</span> },
                                    ),
                                    None => c
                                        .rating
                                        .map(|r| view! { <span class="calc-score-sev">{r.label()}</span> }),
                                },
                                _ => None,
                            }}
                        </output>
                    </div>
                </div>

                <input
                    type="hidden"
                    name="cvss_vector"
                    value=initial_vector
                    prop:value=move || vector.get()
                />

                // 1. Interactive CVSS 3.1 calculator + two-way vector box
                <div class=CALC_STACK hidden=move || mode.get() != CalcMode::Cvss31>
                    <div class=CALC_COLUMNS>
                        <div class=CALC_STACK>
                            <h4 class=CALC_GROUP_TITLE>"Exploitability"</h4>
                            <CvssMetricRow
                                label="Attack Vector (AV)"
                                options=&[('N', "Network"), ('A', "Adjacent"), ('L', "Local"), ('P', "Physical")]
                                current=Signal::derive(move || cvss_m.get().av)
                                on_pick=Callback::new(move |c| set_cvss(|m, v| m.av = v, c))
                            />
                            <CvssMetricRow
                                label="Attack Complexity (AC)"
                                options=&[('L', "Low"), ('H', "High")]
                                current=Signal::derive(move || cvss_m.get().ac)
                                on_pick=Callback::new(move |c| set_cvss(|m, v| m.ac = v, c))
                            />
                            <CvssMetricRow
                                label="Privileges Required (PR)"
                                options=&[('N', "None"), ('L', "Low"), ('H', "High")]
                                current=Signal::derive(move || cvss_m.get().pr)
                                on_pick=Callback::new(move |c| set_cvss(|m, v| m.pr = v, c))
                            />
                            <CvssMetricRow
                                label="User Interaction (UI)"
                                options=&[('N', "None"), ('R', "Required")]
                                current=Signal::derive(move || cvss_m.get().ui)
                                on_pick=Callback::new(move |c| set_cvss(|m, v| m.ui = v, c))
                            />
                            <CvssMetricRow
                                label="Scope (S)"
                                options=&[('U', "Unchanged"), ('C', "Changed")]
                                current=Signal::derive(move || cvss_m.get().s)
                                on_pick=Callback::new(move |c| set_cvss(|m, v| m.s = v, c))
                            />
                        </div>
                        <div class=CALC_STACK>
                            <h4 class=CALC_GROUP_TITLE>"Impact"</h4>
                            <CvssMetricRow
                                label="Confidentiality (C)"
                                options=&[('N', "None"), ('L', "Low"), ('H', "High")]
                                current=Signal::derive(move || cvss_m.get().c)
                                on_pick=Callback::new(move |c| set_cvss(|m, v| m.c = v, c))
                            />
                            <CvssMetricRow
                                label="Integrity (I)"
                                options=&[('N', "None"), ('L', "Low"), ('H', "High")]
                                current=Signal::derive(move || cvss_m.get().i)
                                on_pick=Callback::new(move |c| set_cvss(|m, v| m.i = v, c))
                            />
                            <CvssMetricRow
                                label="Availability (A)"
                                options=&[('N', "None"), ('L', "Low"), ('H', "High")]
                                current=Signal::derive(move || cvss_m.get().a)
                                on_pick=Callback::new(move |c| set_cvss(|m, v| m.a = v, c))
                            />
                            <div class="field mt-1">
                                <label for="f-cvss">"CVSS 3.1 vector (click metrics or paste)"</label>
                                <input
                                    id="f-cvss"
                                    class="mono"
                                    maxlength="200"
                                    spellcheck="false"
                                    autocomplete="off"
                                    placeholder="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
                                    aria-describedby="f-cvss-help"
                                    aria-invalid=move || matches!(scored.get(), Some(Err(_))).then_some("true")
                                    prop:value=move || vector.get()
                                    on:input=move |ev| {
                                        let val = event_target_value(&ev);
                                        if let Some(parsed) = CvssMetrics::from_vector(&val) {
                                            cvss_m.set(parsed);
                                        } else if let Some(parsed) = Cvss4Metrics::from_vector(&val) {
                                            cvss4_m.set(parsed);
                                            mode.set(CalcMode::Cvss40);
                                        }
                                        vector.set(val);
                                    }
                                />
                            </div>
                        </div>
                    </div>
                </div>

                // CVSS 4.0 calculator + two-way vector box
                <div class=CALC_STACK hidden=move || mode.get() != CalcMode::Cvss40>
                    <Cvss4Calculator metrics=cvss4_m vector=vector scored=scored/>
                </div>

                // 2. 5x5 Risk Matrix (Likelihood x Impact)
                <div class=CALC_STACK hidden=move || mode.get() != CalcMode::RiskMatrix>
                    <div class=CALC_COLUMNS>
                        <div class=CALC_STACK>
                            <div class=CALC_METRIC>
                                <span class=CALC_METRIC_LABEL>"Likelihood"</span>
                                <div class=CALC_PILLS role="group" aria-label="Likelihood">
                                    {LIKELIHOOD_LABELS
                                        .into_iter()
                                        .map(|(lvl, text)| {
                                            view! {
                                                <button
                                                    type="button"
                                                    class="calc-pill"
                                                    aria-pressed=move || (risk_m.get().likelihood == lvl).to_string()
                                                    on:click=move |_| {
                                                        risk_m.update(|m| m.likelihood = lvl);
                                                        vector.set(risk_m.get_untracked().to_vector());
                                                    }
                                                >
                                                    {text}
                                                </button>
                                            }
                                        })
                                        .collect_view()}
                                </div>
                            </div>
                            <div class=CALC_METRIC>
                                <span class=CALC_METRIC_LABEL>"Impact"</span>
                                <div class=CALC_PILLS role="group" aria-label="Impact">
                                    {IMPACT_LABELS
                                        .into_iter()
                                        .map(|(lvl, text)| {
                                            view! {
                                                <button
                                                    type="button"
                                                    class="calc-pill"
                                                    aria-pressed=move || (risk_m.get().impact == lvl).to_string()
                                                    on:click=move |_| {
                                                        risk_m.update(|m| m.impact = lvl);
                                                        vector.set(risk_m.get_untracked().to_vector());
                                                    }
                                                >
                                                    {text}
                                                </button>
                                            }
                                        })
                                        .collect_view()}
                                </div>
                            </div>
                            <p class=CALC_VECTOR>{move || vector.get()}</p>
                        </div>
                        <div class=CALC_METRIC>
                            <span class=CALC_METRIC_LABEL>"5×5 matrix (click a cell)"</span>
                            <div class="grid max-w-[22rem] grid-cols-[repeat(5,minmax(0,1fr))] gap-1 max-sm:max-w-full" role="group" aria-label="5 by 5 risk matrix">
                                {(1..=5_u8)
                                    .rev()
                                    .flat_map(|l| (1..=5_u8).map(move |i| (l, i)))
                                    .map(|(l, i)| {
                                        let prod = u16::from(l) * u16::from(i);
                                        let cell_sev = match prod {
                                            20..=25 => "critical",
                                            12..=19 => "high",
                                            6..=11 => "medium",
                                            _ => "low",
                                        };
                                        let val = f64::from(prod * 4) / 10.0;
                                        view! {
                                            <button
                                                type="button"
                                                class="risk-cell mono num"
                                                data-severity=cell_sev
                                                aria-label=format!("Likelihood {l}, Impact {i}, score {val:.1}")
                                                aria-pressed=move || {
                                                    let cur = risk_m.get();
                                                    (cur.likelihood == l && cur.impact == i).to_string()
                                                }
                                                on:click=move |_| {
                                                    risk_m.set(RiskMatrixMetrics { likelihood: l, impact: i });
                                                    vector.set(risk_m.get_untracked().to_vector());
                                                }
                                            >
                                                {format!("{val:.1}")}
                                            </button>
                                        }
                                    })
                                    .collect_view()}
                            </div>
                            <div class="muted flex max-w-[22rem] justify-between gap-2 text-xs max-sm:max-w-full">
                                <span>"Impact → (1 to 5)"</span>
                                <span>"↑ Likelihood (1 to 5)"</span>
                            </div>
                        </div>
                    </div>
                </div>

                // 3. OWASP Risk Assessment Calculator (3 Levels & 5 Levels, all 16 factors)
                <div class="flex min-w-0 flex-col gap-4" hidden=move || mode.get() != CalcMode::Owasp>
                    <div class="owasp-toolbar">
                        <div class="owasp-level-switch">
                            <span class=CALC_METRIC_LABEL>"Select risk levels"</span>
                            <fieldset class="segmented">
                                <legend class="sr-only">"OWASP risk level scale"</legend>
                                {OwaspScale::ALL
                                    .into_iter()
                                    .map(|sc| {
                                        view! {
                                            <label>
                                                <input
                                                    type="radio"
                                                    name="owasp-level-scale"
                                                    value=sc.label()
                                                    checked=move || owasp_m.get().scale == sc
                                                    on:change=move |_| {
                                                        let mut next = owasp_m.get_untracked();
                                                        next.scale = sc;
                                                        sync_owasp(next);
                                                    }
                                                />
                                                {sc.label()}
                                            </label>
                                        }
                                    })
                                    .collect_view()}
                            </fieldset>
                        </div>
                        <button
                            type="button"
                            class="btn small"
                            on:click=move |_| {
                                let scale = owasp_m.get_untracked().scale;
                                sync_owasp(OwaspMetrics {
                                    scale,
                                    ..OwaspMetrics::default()
                                });
                            }
                        >
                            "Reset factors"
                        </button>
                    </div>

                    {move || {
                        let s = owasp_m.get().summary();
                        view! {
                            <div class="owasp-score-strip" role="region" aria-label="OWASP calculated scores">
                                <div class="owasp-score-card overall" data-owasp-risk=s.overall.key()>
                                    <span class="owasp-score-label">"Overall risk score"</span>
                                    <span class="owasp-overall-badge" data-owasp-risk=s.overall.key()>
                                        <span class="owasp-risk-dot" aria-hidden="true"></span>
                                        {s.overall.label()}
                                    </span>
                                </div>
                                <div class="owasp-score-card" data-owasp-risk=s.likelihood_band.key()>
                                    <span class="owasp-score-label">"Likelihood score"</span>
                                    <div class="owasp-score-val-row">
                                        <span class="mono num owasp-score-num">{format!("{:.3}", s.likelihood)}</span>
                                        <span class="owasp-band-pill" data-owasp-risk=s.likelihood_band.key()>
                                            <span class="owasp-risk-dot" aria-hidden="true"></span>
                                            {s.likelihood_band.label()}
                                        </span>
                                    </div>
                                </div>
                                <div class="owasp-score-card" data-owasp-risk=s.impact_band.key()>
                                    <span class="owasp-score-label">"Impact score"</span>
                                    <div class="owasp-score-val-row">
                                        <span class="mono num owasp-score-num">{format!("{:.3}", s.impact)}</span>
                                        <span class="owasp-band-pill" data-owasp-risk=s.impact_band.key()>
                                            <span class="owasp-risk-dot" aria-hidden="true"></span>
                                            {s.impact_band.label()}
                                        </span>
                                    </div>
                                </div>
                            </div>
                        }
                    }}

                    <div class="field owasp-vector-field">
                        <label for="f-owasp-vec">
                            "VECTOR (paste 16-factor vector or riskcalculator.pages.dev URL)"
                        </label>
                        <div class="owasp-vector-row">
                            <input
                                id="f-owasp-vec"
                                node_ref=owasp_vec_input
                                class="mono"
                                maxlength="300"
                                spellcheck="false"
                                autocomplete="off"
                                placeholder="SL:1/M:1/O:0/S:0/ED:1/EE:1/A:1/ID:1/LC:0/LI:0/LAV:0/LAC:1/FD:0/RD:0/NC:0/PV:0"
                                aria-describedby="f-cvss-help"
                                aria-invalid=move || matches!(scored.get(), Some(Err(_))).then_some("true")
                                prop:value=move || owasp_vec_text.get()
                                on:input=move |ev| {
                                    let val = event_target_value(&ev);
                                    owasp_copied.set(false);
                                    let cur_scale = owasp_m.get_untracked().scale;
                                    match OwaspMetrics::from_input(&val, cur_scale) {
                                        Ok(parsed) => {
                                            owasp_m.set(parsed);
                                            owasp_vec_text.set(val);
                                            vector.set(parsed.to_vector());
                                        }
                                        Err(_) => {
                                            owasp_vec_text.set(val.clone());
                                            let trimmed_val = val.trim();
                                            let candidate = if trimmed_val.is_empty() {
                                                String::new()
                                            } else if trimmed_val.starts_with("OWASP:")
                                                || trimmed_val.starts_with("SL:")
                                                || trimmed_val.starts_with("(SL:")
                                                || trimmed_val.contains("vector=SL:")
                                            {
                                                trimmed_val.to_owned()
                                            } else {
                                                format!("{}{trimmed_val}", cur_scale.prefix())
                                            };
                                            vector.set(candidate);
                                        }
                                    }
                                }
                                on:blur=move |_| {
                                    if matches!(scored.get_untracked(), Some(Ok(_))) {
                                        owasp_vec_text.set(owasp_m.get_untracked().to_bare_vector());
                                    }
                                }
                            />
                            <button
                                type="button"
                                class="btn owasp-copy-btn"
                                on:click=copy_owasp_vector
                            >
                                {move || if owasp_copied.get() { "Copied" } else { "Copy vector" }}
                            </button>
                        </div>
                    </div>

                    <div class="owasp-visuals">
                        <OwaspRadarChart metrics=Signal::derive(move || owasp_m.get())/>
                        <OwaspMatrixPreview summary=Signal::derive(move || owasp_m.get().summary())/>
                    </div>

                    <div class="grid grid-cols-[repeat(2,minmax(0,1fr))] gap-4 [align-items:start] max-lg:grid-cols-[minmax(0,1fr)]">
                        <div class=FACTOR_CARD>
                            <h4
                                class=FACTOR_HEAD
                                title="The first set of factors are related to the threat agent involved. The goal here is to estimate the likelihood of a successful attack by this group of threat agents."
                            >
                                <span>"Threat agent factors"</span>
                                <span class="mono num">{move || format!("{:.2}/9", owasp_m.get().threat_agent_avg())}</span>
                            </h4>
                            {(0..4_usize)
                                .map(|idx| view! { <OwaspFactorSelect index=idx metrics=owasp_m on_pick=pick_owasp_factor/> })
                                .collect_view()}
                        </div>

                        <div class=FACTOR_CARD>
                            <h4
                                class=FACTOR_HEAD
                                title="Technical impact can be broken down into factors aligned with traditional security areas of concern: confidentiality, integrity, availability, and accountability."
                            >
                                <span>"Technical impact factors"</span>
                                <span class="mono num">{move || format!("{:.2}/9", owasp_m.get().technical_impact_avg())}</span>
                            </h4>
                            {(8..12_usize)
                                .map(|idx| view! { <OwaspFactorSelect index=idx metrics=owasp_m on_pick=pick_owasp_factor/> })
                                .collect_view()}
                        </div>

                        <div class=FACTOR_CARD>
                            <h4
                                class=FACTOR_HEAD
                                title="The next set of factors are related to the vulnerability involved. The goal here is to estimate the likelihood of the particular vulnerability involved being discovered and exploited."
                            >
                                <span>"Vulnerability factors"</span>
                                <span class="mono num">{move || format!("{:.2}/9", owasp_m.get().vulnerability_avg())}</span>
                            </h4>
                            {(4..8_usize)
                                .map(|idx| view! { <OwaspFactorSelect index=idx metrics=owasp_m on_pick=pick_owasp_factor/> })
                                .collect_view()}
                        </div>

                        <div class=FACTOR_CARD>
                            <h4
                                class=FACTOR_HEAD
                                title="The business impact stems from the technical impact, but requires a deep understanding of what is important to the company running the application."
                            >
                                <span>"Business impact factors"</span>
                                <span class="mono num">{move || format!("{:.2}/9", owasp_m.get().business_impact_avg())}</span>
                            </h4>
                            {(12..16_usize)
                                .map(|idx| view! { <OwaspFactorSelect index=idx metrics=owasp_m on_pick=pick_owasp_factor/> })
                                .collect_view()}
                        </div>
                    </div>
                </div>

                // 4. DREAD calculator
                <div class=CALC_STACK hidden=move || mode.get() != CalcMode::Dread>
                    <div class=CALC_COLUMNS>
                        <div class=CALC_STACK>
                            <SliderRow
                                id="dread-d"
                                label="Damage potential"
                                help="How bad is an exploit if triggered?"
                                max=10
                                value=Signal::derive(move || dread_m.get().damage)
                                on_change=Callback::new(move |v| {
                                    dread_m.update(|m| m.damage = v);
                                    vector.set(dread_m.get_untracked().to_vector());
                                })
                            />
                            <SliderRow
                                id="dread-r"
                                label="Reproducibility"
                                help="How reliably can the attack be reproduced?"
                                max=10
                                value=Signal::derive(move || dread_m.get().reproducibility)
                                on_change=Callback::new(move |v| {
                                    dread_m.update(|m| m.reproducibility = v);
                                    vector.set(dread_m.get_untracked().to_vector());
                                })
                            />
                            <SliderRow
                                id="dread-e"
                                label="Exploitability"
                                help="How much effort, tooling or privilege is needed?"
                                max=10
                                value=Signal::derive(move || dread_m.get().exploitability)
                                on_change=Callback::new(move |v| {
                                    dread_m.update(|m| m.exploitability = v);
                                    vector.set(dread_m.get_untracked().to_vector());
                                })
                            />
                        </div>
                        <div class=CALC_STACK>
                            <SliderRow
                                id="dread-a"
                                label="Affected users"
                                help="Proportion of users, tenants or systems impacted"
                                max=10
                                value=Signal::derive(move || dread_m.get().affected_users)
                                on_change=Callback::new(move |v| {
                                    dread_m.update(|m| m.affected_users = v);
                                    vector.set(dread_m.get_untracked().to_vector());
                                })
                            />
                            <SliderRow
                                id="dread-dv"
                                label="Discoverability"
                                help="How easily an attacker locates the weakness"
                                max=10
                                value=Signal::derive(move || dread_m.get().discoverability)
                                on_change=Callback::new(move |v| {
                                    dread_m.update(|m| m.discoverability = v);
                                    vector.set(dread_m.get_untracked().to_vector());
                                })
                            />
                            <p class=CALC_VECTOR>{move || vector.get()}</p>
                        </div>
                    </div>
                </div>

                <div class="border-t border-t-rule pt-2" aria-live="polite">{score_status}</div>
            </div>
        </div>
    }
        .into_any()
}

#[component]
fn OwaspFactorSelect(
    index: usize,
    metrics: RwSignal<crate::cvss::OwaspMetrics>,
    on_pick: Callback<(usize, u8)>,
) -> impl IntoView {
    let spec = &crate::cvss::OWASP_FACTORS[index];
    let select_id = format!("owasp-f-{}", spec.key.to_ascii_lowercase());
    let initial_val = metrics.get_untracked().get(index);

    view! {
        <div class="owasp-factor-row">
            <div class="owasp-factor-label-row">
                <label for=select_id.clone() title=spec.description>
                    {spec.label}
                    " "
                    <span class="mono muted owasp-factor-key">{format!("({})", spec.key)}</span>
                </label>
                <span class="mono num owasp-factor-val">
                    {move || metrics.get().get(index)}
                </span>
            </div>
            <select
                id=select_id
                title=spec.description
                prop:value=move || metrics.get().get(index).to_string()
                on:change=move |ev| {
                    if let Ok(v) = event_target_value(&ev).parse::<u8>() {
                        on_pick.run((index, v));
                    }
                }
            >
                {spec
                    .options
                    .iter()
                    .copied()
                    .map(|(num, text)| {
                        view! {
                            <option value=num.to_string() selected=num == initial_val>
                                {text}
                            </option>
                        }
                    })
                    .collect_view()}
            </select>
        </div>
    }
}

#[component]
fn OwaspRadarChart(metrics: Signal<crate::cvss::OwaspMetrics>) -> impl IntoView {
    use crate::cvss::OWASP_FACTORS;
    use std::f64::consts::{FRAC_PI_2, TAU};

    view! {
        <div class="owasp-radar-wrap">
            <span class=CALC_METRIC_LABEL>"16-factor profile (0–10)"</span>
            {move || {
                let m = metrics.get();
                let vals = m.values();
                let risk_key = m.summary().overall.key();
                let n = OWASP_FACTORS.len();
                let (cx, cy, radius) = (170.0_f64, 146.0_f64, 96.0_f64);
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
                let poly_points: String = vals
                    .iter()
                    .enumerate()
                    .map(|(i, &v)| {
                        let r = radius * (f64::from(v) / 10.0);
                        let (x, y) = pt(i, r);
                        format!("{x:.1},{y:.1}")
                    })
                    .collect::<Vec<_>>()
                    .join(" ");
                let aria_summary = OWASP_FACTORS
                    .iter()
                    .zip(vals.iter())
                    .map(|(spec, v)| format!("{} {v}", spec.radar_label))
                    .collect::<Vec<_>>()
                    .join(", ");

                view! {
                    <svg
                        class="owasp-radar-svg"
                        data-owasp-risk=risk_key
                        viewBox="0 0 340 292"
                        role="img"
                        aria-label=format!("OWASP 16-factor radar chart: {aria_summary}")
                    >
                        {[0.2_f64, 0.4, 0.6, 0.8, 1.0]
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
                        <polygon class="owasp-radar-area" points=poly_points/>
                        {OWASP_FACTORS
                            .iter()
                            .enumerate()
                            .map(|(i, spec)| {
                                let v = vals[i];
                                let (vx, vy) = pt(i, radius * (f64::from(v) / 10.0));
                                let (lx, ly) = pt(i, radius + 18.0);
                                let cos = angle(i).cos();
                                let anchor = if cos > 0.25 {
                                    "start"
                                } else if cos < -0.25 {
                                    "end"
                                } else {
                                    "middle"
                                };
                                view! {
                                    <g>
                                        <title>{format!("{}: {v}/9", spec.radar_label)}</title>
                                        <circle
                                            class="owasp-radar-dot"
                                            cx=format!("{vx:.1}")
                                            cy=format!("{vy:.1}")
                                            r="3"
                                        />
                                        <text
                                            class="owasp-radar-label"
                                            x=format!("{lx:.1}")
                                            y=format!("{:.1}", ly + 3.5)
                                            text-anchor=anchor
                                        >
                                            {format!("{} {v}", spec.key)}
                                        </text>
                                    </g>
                                }
                            })
                            .collect_view()}
                    </svg>
                }
            }}
        </div>
    }
}

#[component]
fn OwaspMatrixPreview(summary: Signal<crate::cvss::OwaspSummary>) -> impl IntoView {
    use crate::cvss::{OwaspRisk, OwaspScale};

    view! {
        <div class="owasp-matrix-wrap">
            {move || {
                let s = summary.get();
                let bands = s.scale.bands();
                let cols = bands.len();
                let scale_note = match s.scale {
                    OwaspScale::Three => "<3 Low · 3–5.999 Medium · ≥6 High",
                    OwaspScale::Five => {
                        "≤1.8 Low · ≤3.6 Rather Low · ≤5.4 Medium · ≤7.2 Rather High · >7.2 High"
                    }
                };
                view! {
                    <div class="owasp-matrix-head">
                        <span class=CALC_METRIC_LABEL>
                            {format!("{} criticality matrix", s.scale.label())}
                        </span>
                        <span class="muted owasp-matrix-note">{scale_note}</span>
                    </div>
                    <div
                        class="owasp-matrix-grid"
                        data-cols=cols.to_string()
                        role="table"
                        aria-label=format!("OWASP {} likelihood by impact matrix", s.scale.label())
                    >
                        <div class="owasp-matrix-corner muted" role="columnheader">"L \\ I"</div>
                        {bands
                            .iter()
                            .copied()
                            .map(|ib| {
                                view! {
                                    <div class="owasp-matrix-axis muted" role="columnheader" title=ib.label()>
                                        {ib.short_label()}
                                    </div>
                                }
                            })
                            .collect_view()}
                        {bands
                            .iter()
                            .copied()
                            .rev()
                            .map(|lb| {
                                view! {
                                    <div class="owasp-matrix-axis muted" role="rowheader" title=lb.label()>
                                        {lb.short_label()}
                                    </div>
                                    {bands
                                        .iter()
                                        .copied()
                                        .map(|ib| {
                                            let cell_risk = OwaspRisk::from_bands(lb, ib, s.scale);
                                            let active = lb == s.likelihood_band && ib == s.impact_band;
                                            let text = if cols == 5 {
                                                cell_risk.short_label()
                                            } else {
                                                cell_risk.label()
                                            };
                                            view! {
                                                <div
                                                    class="owasp-matrix-cell"
                                                    role="cell"
                                                    data-owasp-risk=cell_risk.key()
                                                    data-active=active.then_some("true")
                                                    title=format!(
                                                        "Likelihood: {} × Impact: {} → {}",
                                                        lb.label(),
                                                        ib.label(),
                                                        cell_risk.label()
                                                    )
                                                >
                                                    {text}
                                                </div>
                                            }
                                        })
                                        .collect_view()}
                                }
                            })
                            .collect_view()}
                    </div>
                    <div class="muted flex max-w-none justify-between gap-2 text-xs max-sm:max-w-full">
                        <span>"Impact →"</span>
                        <span>"↑ Likelihood"</span>
                    </div>
                }
            }}
        </div>
    }
}

#[component]
fn CvssMetricRow(
    label: &'static str,
    options: &'static [(char, &'static str)],
    current: Signal<char>,
    on_pick: Callback<char>,
) -> impl IntoView {
    view! {
        <div class=CALC_METRIC>
            <span class=CALC_METRIC_LABEL>{label}</span>
            <div class=CALC_PILLS role="group" aria-label=label>
                {options
                    .iter()
                    .copied()
                    .map(|(code, name)| {
                        view! {
                            <button
                                type="button"
                                class="calc-pill"
                                aria-pressed=move || (current.get() == code).to_string()
                                on:click=move |_| on_pick.run(code)
                            >
                                <span>{name}</span>
                                <span class="mono muted calc-pill-code">{code.to_string()}</span>
                            </button>
                        }
                    })
                    .collect_view()}
            </div>
        </div>
    }
}

/// The CVSS 4.0 metric buttons and vector box, driven by the metric table.
#[component]
fn Cvss4Calculator(
    metrics: RwSignal<crate::cvss::Cvss4Metrics>,
    vector: RwSignal<String>,
    scored: Memo<Option<Result<crate::cvss::Cvss, String>>>,
) -> impl IntoView {
    use crate::cvss::{CVSS4_BASE, CVSS4_METRICS, Cvss4Metrics};

    let group = move |title: &'static str, range: std::ops::Range<usize>| {
        view! {
            <div class=CALC_STACK>
                <h4 class=CALC_GROUP_TITLE>{title}</h4>
                {range
                    .map(|index| view! { <Cvss4MetricRow index metrics vector/> })
                    .collect_view()}
            </div>
        }
    };
    // Open the optional metrics when the stored vector already uses them.
    let initial = metrics.get_untracked();
    let uses_optional = (CVSS4_BASE..CVSS4_METRICS.len()).any(|i| initial.code(i) != "X");

    view! {
        <div class=CALC_COLUMNS>
            {group("Exploitability", 0..5)}
            <div class=CALC_STACK>
                {group("Vulnerable system impact", 5..8)}
                {group("Subsequent system impact", 8..CVSS4_BASE)}
            </div>
        </div>
        <details open=uses_optional>
            <summary class="min-h-(--control-h) cursor-pointer px-0 py-2 text-sm font-[500] text-ink [[open]>&]:mb-3">"Threat, environmental and supplemental metrics"</summary>
            <div class=CALC_COLUMNS>
                <div class=CALC_STACK>
                    {group("Threat", 11..12)}
                    {group("Security requirements", 12..15)}
                    {group("Supplemental (no effect on the score)", 26..32)}
                </div>
                {group("Modified base metrics", 15..26)}
            </div>
        </details>
        <div class="field mt-1">
            <label for="f-cvss4">"CVSS 4.0 vector (click metrics or paste)"</label>
            <input
                id="f-cvss4"
                class="mono"
                maxlength="300"
                spellcheck="false"
                autocomplete="off"
                placeholder="CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
                aria-describedby="f-cvss-help"
                aria-invalid=move || matches!(scored.get(), Some(Err(_))).then_some("true")
                prop:value=move || vector.get()
                on:input=move |ev| {
                    let val = event_target_value(&ev);
                    if let Some(parsed) = Cvss4Metrics::from_vector(&val) {
                        metrics.set(parsed);
                    }
                    vector.set(val);
                }
            />
        </div>
    }
}

#[component]
fn Cvss4MetricRow(
    index: usize,
    metrics: RwSignal<crate::cvss::Cvss4Metrics>,
    vector: RwSignal<String>,
) -> impl IntoView {
    let spec = &crate::cvss::CVSS4_METRICS[index];
    let label = format!("{} ({})", spec.label, spec.key);
    view! {
        <div class=CALC_METRIC>
            <span class=CALC_METRIC_LABEL>{label.clone()}</span>
            <div class=CALC_PILLS role="group" aria-label=label>
                {spec
                    .values
                    .iter()
                    .map(|&(code, name)| {
                        view! {
                            <button
                                type="button"
                                class="calc-pill"
                                aria-pressed=move || (metrics.get().code(index) == code).to_string()
                                on:click=move |_| {
                                    metrics.update(|m| m.set(index, code));
                                    vector.set(metrics.get_untracked().to_vector());
                                }
                            >
                                <span>{name}</span>
                                <span class="mono muted calc-pill-code">{code}</span>
                            </button>
                        }
                    })
                    .collect_view()}
            </div>
        </div>
    }
}

#[component]
fn SliderRow(
    id: &'static str,
    label: &'static str,
    help: &'static str,
    max: u8,
    value: Signal<u8>,
    on_change: Callback<u8>,
) -> impl IntoView {
    view! {
        <div class="flex min-w-0 flex-col gap-1">
            <div class="flex items-baseline justify-between gap-2 text-sm font-[500]">
                <label for=id>{label}</label>
                <span class="mono num text-xs font-[600] text-action">
                    {move || format!("{}/{max}", value.get())}
                </span>
            </div>
            <input
                id=id
                type="range"
                class="calc-range"
                min="0"
                max=max.to_string()
                step="1"
                prop:value=move || value.get().to_string()
                on:input=move |ev| {
                    if let Ok(v) = event_target_value(&ev).parse::<u8>() {
                        on_change.run(v.min(max));
                    }
                }
            />
            <p class="help">{help}</p>
        </div>
    }
}

/// Inputs shared by the finding forms and the library editor. Textareas get
/// `prop:value` too: their text children only render on the server, and the
/// form remounts in the browser when a library entry is picked.
#[component]
pub(super) fn FindingFields(checklist: Option<Vec<ChecklistEntry>>, draft: Draft) -> impl IntoView {
    let on_engagement = checklist.is_some();
    let severity = RwSignal::new(draft.severity.unwrap_or(Severity::Medium));
    let initial_severity = severity.get_untracked();

    view! {
        <div class="form-grid">
            <div class="field wide">
                <label for="f-title">"Title"</label>
                <input id="f-title" name="title" required maxlength="300" autocomplete="off" value=draft.title/>
            </div>
            <div class="field">
                <label for="f-severity">"Severity"</label>
                <select
                    id="f-severity"
                    name="severity"
                    prop:value=move || severity.get().key()
                    on:change=move |ev| {
                        if let Some(s) = Severity::from_key(&event_target_value(&ev)) {
                            severity.set(s);
                        }
                    }
                >
                    {Severity::ALL
                        .iter()
                        .map(|s| {
                            view! {
                                <option value=s.key() selected=*s == initial_severity>
                                    {s.label()}
                                </option>
                            }
                        })
                        .collect_view()}
                </select>
            </div>
            {checklist
                .map(|items| view! { <ChecklistSelect items=items selected=draft.checklist_ref.clone()/> })}
            <ScoreCalculator initial_vector=draft.cvss_vector severity=severity/>
            {on_engagement
                .then(|| {
                    view! {
                        <div class="field wide">
                            <label for="f-target">"Affected target"</label>
                            <input
                                id="f-target"
                                name="target"
                                autocomplete="off"
                                spellcheck="false"
                                maxlength="2000"
                                value=draft.target.clone()
                                aria-describedby="f-target-help"
                            />
                            <p id="f-target-help" class="help">
                                "URL, endpoint or host, for example GET /api/v2/invoices/{id}"
                            </p>
                        </div>
                    }
                })}
            <div class="field wide">
                <label for="f-description">"Description"</label>
                <textarea id="f-description" name="description" prop:value=draft.description rows="6">
                    {draft.description.clone()}
                </textarea>
            </div>
            <div class="field wide">
                <label for="f-impact">"Impact"</label>
                <textarea id="f-impact" name="impact" prop:value=draft.impact rows="3" aria-describedby="f-impact-help">
                    {draft.impact.clone()}
                </textarea>
                <p id="f-impact-help" class="help">"What an attacker gains, and who is affected."</p>
            </div>
            <div class="field wide">
                <label for="f-remediation">"Remediation"</label>
                <textarea id="f-remediation" name="remediation" prop:value=draft.remediation rows="3">
                    {draft.remediation.clone()}
                </textarea>
            </div>
            <div class="field wide">
                <label for="f-refs">"References"</label>
                <textarea
                    id="f-refs"
                    name="refs" prop:value=draft.refs
                    rows="3"
                    class="mono"
                    spellcheck="false"
                    aria-describedby="f-refs-help"
                >
                    {draft.refs.clone()}
                </textarea>
                <p id="f-refs-help" class="help">"One per line: URLs, CWE or CVE IDs."</p>
            </div>
        </div>
    }
        .into_any()
}

/// The checklist item a finding is linked to, grouped by category.
#[component]
fn ChecklistSelect(items: Vec<ChecklistEntry>, selected: Option<String>) -> impl IntoView {
    // One group per category, in checklist order.
    let mut categories: Vec<String> = Vec::new();
    for i in &items {
        if !categories.contains(&i.category) {
            categories.push(i.category.clone());
        }
    }
    let groups = categories
        .into_iter()
        .map(|category| {
            let options = items
                .iter()
                .filter(|i| i.category == category)
                .map(|i| {
                    let is = selected.as_deref() == Some(i.item_ref.as_str());
                    view! {
                        <option value=i.item_ref.clone() selected=is>
                            {format!("{} {}", i.item_ref, i.title)}
                        </option>
                    }
                })
                .collect_view();
            view! { <optgroup label=category>{options}</optgroup> }
        })
        .collect_view();
    view! {
        <div class="field">
            <label for="f-checklist">"Checklist item"</label>
            <select id="f-checklist" name="checklist_ref">
                <option value="" selected=selected.is_none()>
                    "Not linked"
                </option>
                {groups}
            </select>
        </div>
    }
}

/// A write-up section on the finding page. Empty sections prompt the people
/// who can fill them in and are left out for everyone else.
#[component]
fn WriteUp(heading: &'static str, id: &'static str, text: String, editable: bool) -> impl IntoView {
    let empty = text.trim().is_empty();
    (!empty || editable).then(|| {
        view! {
            <section class="section" aria-labelledby=id>
                <h2 id=id>{heading}</h2>
                {if empty {
                    view! { <p class="muted">"Not written yet."</p> }.into_any()
                } else {
                    view! { <div class="description">{text}</div> }.into_any()
                }}
            </section>
        }
    })
}

/// References, one per line; web links open in a new tab.
#[component]
fn References(refs: String) -> impl IntoView {
    let lines: Vec<String> = refs
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(str::to_owned)
        .collect();
    (!lines.is_empty()).then(|| {
        view! {
            <section class="section" aria-labelledby="refs-h">
                <h2 id="refs-h">"References"</h2>
                <ul class="m-0 grid gap-1 pl-5">
                    {lines
                        .into_iter()
                        .map(|l| {
                            if l.starts_with("https://") || l.starts_with("http://") {
                                let href = l.clone();
                                view! {
                                    <li class="text-sm wrap-anywhere">
                                        <a class="mono" href=href target="_blank" rel="noopener noreferrer">
                                            {l}
                                        </a>
                                    </li>
                                }
                                    .into_any()
                            } else {
                                view! { <li class="mono text-sm wrap-anywhere">{l}</li> }.into_any()
                            }
                        })
                        .collect_view()}
                </ul>
            </section>
        }
    })
}

/// The score for a stored vector, for lists and the finding page.
pub(super) fn cvss_score(vector: &str) -> Option<f64> {
    (!vector.is_empty())
        .then(|| crate::cvss::parse(vector).ok().map(|c| c.score))
        .flatten()
}

/// The sections of the finding page. One shows at a time; which one is in
/// the address as `?tab=<key>`, and the write-up is the default.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Section {
    WriteUp,
    Evidence,
    Review,
    History,
}

impl Section {
    const ALL: [Section; 4] = [
        Section::WriteUp,
        Section::Evidence,
        Section::Review,
        Section::History,
    ];

    fn key(self) -> &'static str {
        match self {
            Section::WriteUp => "writeup",
            Section::Evidence => "evidence",
            Section::Review => "review",
            Section::History => "history",
        }
    }

    fn label(self) -> &'static str {
        match self {
            Section::WriteUp => "Write-up",
            Section::Evidence => "Evidence",
            Section::Review => "Review and retest",
            Section::History => "History",
        }
    }

    /// The section for `?tab=`. An unknown or missing key is the write-up,
    /// or the evidence on the way back from an upload.
    fn from_address(tab: Option<&str>, after_upload: bool) -> Self {
        tab.and_then(|key| Self::ALL.into_iter().find(|s| s.key() == key))
            .unwrap_or(if after_upload {
                Section::Evidence
            } else {
                Section::WriteUp
            })
    }

    /// The address of this section of a finding.
    fn href(self, engagement: i64, finding: i64) -> String {
        let page = format!("/engagements/{engagement}/findings/{finding}");
        match self {
            Section::WriteUp => page,
            other => format!("{page}?tab={}", other.key()),
        }
    }
}

#[component]
pub fn FindingPage() -> impl IntoView {
    let id = use_id("id");
    let fid = use_id("fid");
    let live = super::live::use_live(id);
    let update = ServerAction::<UpdateFinding>::new();
    let remove = ServerAction::<DeleteFinding>::new();
    let add_text = ServerAction::<AddTextEvidence>::new();
    let remove_evidence = ServerAction::<DeleteEvidence>::new();
    let links = super::evidence::LinkActions::provide();
    let to_library = ServerAction::<AddFindingToLibrary>::new();
    let fix = ServerAction::<SetFixStatus>::new();
    let review = ServerAction::<ReviewFinding>::new();
    let is_admin = expect_context::<CurrentUser>().is_admin;

    let query_map = use_query_map();
    let navigate = use_navigate();
    let had_upload = RwSignal::new(query_map.with_untracked(|q| q.get("upload").is_some()));
    // The section shown, from `?tab=` in the address. Read from the router on
    // the server and in the browser, so the first render is the same on both.
    // Back from an upload (`?upload=`) the page opens on the evidence.
    let section = Memo::new(move |_| {
        query_map
            .with(|q| Section::from_address(q.get("tab").as_deref(), q.get("upload").is_some()))
    });
    let adding = RwSignal::new(had_upload.get_untracked());
    let link_open = RwSignal::new(false);
    let editing = RwSignal::new(false);
    let edit_seed = RwSignal::new(None::<(i64, i64, String, Draft, Vec<ChecklistEntry>)>);
    let edit_gen = RwSignal::new(0_usize);

    let ok_add_text = ok_trigger(add_text);
    let ok_remove_evidence = ok_trigger(remove_evidence);
    let ok_fix = ok_trigger(fix);
    let ok_review = ok_trigger(review);

    let engagement = use_engagement();
    // The panels inside the `Suspend` below load their own data. Their
    // resources are made here, where the server and the browser make them in
    // the same order.
    let saved = move || (update.version().get(), live.tick());
    let tags = super::taxonomy::use_finding_tags(id, fid, saved);
    let assets = super::assets::use_finding_assets(id, fid, saved);
    // The assets each piece of evidence is linked to, for the evidence blocks.
    let asset_links = Resource::new(
        move || (id.get(), live.tick()),
        |(id, _)| with_id(id, crate::assets_api::get_asset_matches),
    );
    let assignee = super::live::use_assignee(id, live);
    let checklist = Resource::new(move || id.get(), |id| with_id(id, get_checklist));
    let roe = Resource::new(
        move || (id.get(), fid.get(), update.version().get(), live.tick()),
        |(id, ..)| with_id(id, get_scope),
    );
    let finding = Resource::new(
        move || {
            (
                id.get(),
                fid.get(),
                // Any outcome: a save refused as stale must load the newer version.
                update.version().get(),
                ok_add_text.get(),
                ok_remove_evidence.get(),
                links.version(),
                ok_fix.get(),
                ok_review.get(),
                live.tick(),
            )
        },
        |(id, fid, ..)| async move {
            with_id(id, |id| with_id(fid, move |fid| get_finding(id, fid))).await
        },
    );

    // The evidence form is built on first open and then kept, so a closed dialog
    // still holds what was typed. Set from an effect, never during server
    // rendering: building the form while hydrating crashes the page, which
    // happened on the way back from an upload.
    let evidence_opened = RwSignal::new(false);
    Effect::new(move |_| {
        if adding.get() && !evidence_opened.get_untracked() {
            evidence_opened.set(true);
        }
    });
    let modal_target = Memo::new(move |_| match (engagement.get(), finding.get()) {
        (Some(Ok(ref e)), Some(Ok(ref f)))
            if e.role.can_contribute() && !f.handoff.as_ref().is_some_and(|h| h.foreign) =>
        {
            Some((e.id, EvidenceOwner::Finding(f.id)))
        }
        _ => None,
    });

    Effect::new(move |_| {
        if let (Some(Ok(ref e)), Some(Ok(ref f))) = (engagement.get(), finding.get()) {
            let can_edit =
                e.role.can_contribute() && !f.handoff.as_ref().is_some_and(|h| h.foreign);
            if !can_edit {
                editing.set(false);
                adding.set(false);
                link_open.set(false);
            }
        }
    });

    Effect::new(move |prev: Option<(Option<i64>, Option<i64>)>| {
        let cur = (id.get(), fid.get());
        if prev.is_some_and(|p| p != cur) {
            editing.set(false);
            edit_seed.set(None);
            edit_gen.update(|g| *g += 1);
            let next_upload = query_map.with_untracked(|q| q.get("upload").is_some());
            had_upload.set(next_upload);
            adding.set(next_upload);
            link_open.set(false);
            update.clear();
            to_library.clear();
            review.clear();
            add_text.clear();
            remove_evidence.clear();
            links.unlink.clear();
            links.clear_modal_status();
        }
        cur
    });

    Effect::new(move |prev: Option<usize>| {
        let v = update.version().get();
        if prev.is_some_and(|p| p != v) && matches!(update.value().get_untracked(), Some(Ok(_))) {
            editing.set(false);
            edit_seed.set(None);
            edit_gen.update(|g| *g += 1);
        }
        v
    });
    Effect::new(move |prev: Option<bool>| {
        let now = editing.get();
        if prev == Some(true) && !now {
            edit_seed.set(None);
            edit_gen.update(|g| *g += 1);
            if matches!(update.value().get_untracked(), Some(Err(_))) {
                update.clear();
            }
        }
        now
    });

    Effect::new(move |prev: Option<usize>| {
        let v = add_text.version().get();
        if prev.is_some_and(|p| p != v) && matches!(add_text.value().get_untracked(), Some(Ok(())))
        {
            adding.set(false);
        }
        v
    });
    Effect::new(move |prev: Option<bool>| {
        let now = adding.get();
        if prev == Some(true) && !now {
            if had_upload.get_untracked() {
                had_upload.set(false);
                if let (Some(eid), Some(finding_id)) = (id.get_untracked(), fid.get_untracked()) {
                    navigate(
                        &Section::Evidence.href(eid, finding_id),
                        leptos_router::NavigateOptions {
                            replace: true,
                            scroll: false,
                            ..Default::default()
                        },
                    );
                }
            }
            add_text.clear();
        }
        now
    });

    view! {
        <super::live::LiveNote live=live/>
        <Transition fallback=Loading>
            {move || Suspend::new(async move {
                let (e, f) = match (engagement.await, finding.await) {
                    (Ok(e), Ok(f)) => (e, f),
                    (Err(err), _) | (_, Err(err)) => return error_view(err),
                };
                let checklist_items = StoredValue::new(checklist.await.unwrap_or_default());
                let scope_flags = roe.await.unwrap_or_default().findings;
                let eid = e.id;
                let role = e.role;
                // Offline handoff: a finding written on the other RFWT is
                // read-only here; its author changes it there.
                let field = e.managed_by.is_some();
                let foreign = f.handoff.as_ref().is_some_and(|h| h.foreign);
                let can_edit = role.can_contribute() && !foreign;
                let linked = asset_links.await.unwrap_or_default();
                provide_context(super::assets::EvidenceAssets {
                    links: linked.evidence_links,
                    all: linked.all,
                    editable: role.can_contribute(),
                });
                let handoff = f.handoff.clone();
                // Copies for the form closures below, which take ownership of what they use.
                let finding_id = f.id;
                let editable = StoredValue::new(f.clone());
                let evidence_count = f.evidence.len();
                let delete_label = format!("Delete finding {}", f.title);
                let checklist = match (&f.checklist_ref, &f.checklist_title) {
                    (Some(r), Some(t)) => format!("{r} {t}"),
                    (Some(r), None) => r.clone(),
                    (None, _) => "Not linked".to_owned(),
                };
                view! {
                    <Title text=title_text(format!("{} | RFWT", f.title))/>
                    <nav class="mb-2 text-base" aria-label="Breadcrumb">
                        <a
                            class="inline-block py-1 text-ink-muted pointer-coarse:inline-flex pointer-coarse:min-h-[44px] pointer-coarse:items-center [&:hover]:text-ink"
                            href=format!("/engagements/{eid}/findings")
                        >
                            "Findings"
                        </a>
                    </nav>
                    // The header, main column and aside are each erased to AnyView:
                    // as one static type this page overflows rustc's query depth
                    // limit in the release build of rfwt-server.
                    {view! {
                    <header class=PAGE_HEADER>
                        <div class=PAGE_TITLE>
                            <div class="flex min-w-0 flex-wrap items-center gap-x-3 gap-y-2">
                                <h1 class="text-balance wrap-anywhere">{f.title.clone()}</h1>
                                <SeverityTag severity=f.severity/>
                            </div>
                            <p class=PAGE_META>
                                {if f.target.is_empty() {
                                    view! { <span>"No target recorded"</span> }.into_any()
                                } else {
                                    view! { <span class="mono wrap-anywhere">{f.target.clone()}</span> }.into_any()
                                }}
                                {super::scope::chip_for(&scope_flags, f.id)}
                            </p>
                            <super::taxonomy::FindingChips tags=tags/>
                        </div>
                        {(can_edit || is_admin)
                                            .then(|| {
                                view! {
                                    <div class=PAGE_ACTIONS>
                                        {can_edit
                                            .then(|| {
                                                view! {
                                                    <button
                                                        type="button"
                                                        class="btn primary"
                                                        id="edit-finding-toggle"
                                                        aria-haspopup="dialog"
                                                        on:click=move |_| {
                                                            update.clear();
                                                            edit_seed.set(Some((
                                                                eid,
                                                                finding_id,
                                                                editable.get_value().revision,
                                                                Draft::from(editable.get_value()),
                                                                checklist_items.get_value(),
                                                            )));
                                                            edit_gen.update(|g| *g += 1);
                                                            editing.set(true);
                                                        }
                                                    >
                                                        "Edit finding"
                                                    </button>
                                                }
                                            })}
                                        {is_admin
                                            .then(|| {
                                                view! {
                                                    <ActionForm action=to_library attr:class="flex flex-col items-end gap-1 max-md:items-start">
                                                        <input type="hidden" name="id" value=eid/>
                                                        <input type="hidden" name="finding_id" value=finding_id/>
                                                        <button
                                                            class="btn"
                                                            type="submit"
                                                            disabled=move || to_library.pending().get()
                                                            aria-busy=move || to_library.pending().get().to_string()
                                                        >
                                                            {move || if to_library.pending().get() { "Saving…" } else { "Save to library" }}
                                                        </button>
                                                    </ActionForm>
                                                }
                                            })}
                                    </div>
                                }
                            })}
                    </header>
                    }.into_any()}
                    {is_admin.then(|| form_status(to_library.value(), Some("Saved to the finding library.")))}
                    {foreign
                        .then(|| {
                            view! {
                                <p class="handoff-note handoff-state" role="status">
                                    {if field {
                                        "Written on the PM's RFWT, so it is read-only here."
                                    } else {
                                        "Reported from a field copy. The pentester changes it there; \
                                         review it here and the note goes back with the next issue package."
                                    }}
                                </p>
                            }
                        })}
                    {move || {
                        matches!(update.value().get(), Some(Ok(_)))
                            .then(|| view! { <p class="form-ok mb-5" role="status">"Finding saved."</p> })
                    }}
                    // The four sections of the page. Real links, so the bar works
                    // before the WASM loads; the section is in the address.
                    {view! {
                    <nav class="tabbar" aria-label="Finding sections">
                        <div class="flex min-w-0 flex-wrap gap-2">
                            {Section::ALL
                                .into_iter()
                                .map(|s| {
                                    view! {
                                        <a
                                            class=SECTION_TAB
                                            href=s.href(eid, finding_id)
                                            aria-current=move || (section.get() == s).then_some("page")
                                        >
                                            {s.label()}
                                            {(s == Section::Evidence)
                                                .then(|| {
                                                    view! {
                                                        <span class=SECTION_TAB_COUNT>
                                                            {evidence_count}
                                                            <span class="sr-only">
                                                                {if evidence_count == 1 { " item" } else { " items" }}
                                                            </span>
                                                        </span>
                                                    }
                                                })}
                                        </a>
                                    }
                                })
                                .collect_view()}
                        </div>
                    </nav>
                    }.into_any()}
                    // Every section stays in the page and the ones not chosen are
                    // hidden, so a half-filled form survives a look at another section.
                    <div class="detail-layout" id="section-writeup" hidden=move || section.get() != Section::WriteUp>
                        {view! {
                        <div class="detail-main">
                            <section class="section" aria-labelledby="desc-h">
                                <h2 id="desc-h">"Description"</h2>
                                {if f.description.trim().is_empty() {
                                    view! { <p class="muted">"No description yet."</p> }.into_any()
                                } else {
                                    view! { <div class="description">{f.description.clone()}</div> }.into_any()
                                }}
                            </section>
                            <WriteUp heading="Impact" id="impact-h" text=f.impact.clone() editable=can_edit/>
                            <WriteUp
                                heading="Remediation"
                                id="remediation-h"
                                text=f.remediation.clone()
                                editable=can_edit
                            />
                            <References refs=f.refs.clone()/>
                        </div>
                        }.into_any()}
                        {view! {
                        <aside class="detail-aside" aria-label="Finding details">
                            <dl class="meta-list">
                                <div>
                                    <dt>"Severity"</dt>
                                    <dd>
                                        <SeverityTag severity=f.severity/>
                                    </dd>
                                </div>
                                <div>
                                    <dt>"Risk score"</dt>
                                    <dd>
                                        {match crate::cvss::parse(&f.cvss_vector) {
                                            Ok(c) if !f.cvss_vector.trim().is_empty() => view! {
                                                <div class="flex flex-wrap items-center gap-2">
                                                    <span class="mono num font-[600]">{format!("{:.1}", c.score)}</span>
                                                    <span class="chip neutral">{c.label()}</span>
                                                </div>
                                                {c.owasp.map(|o| {
                                                    view! {
                                                        <span class="mono muted mt-0.5 block text-xs">
                                                            {format!(
                                                                "{} · L {:.3} ({}) · I {:.3} ({})",
                                                                o.overall.label(),
                                                                o.likelihood,
                                                                o.likelihood_band.label(),
                                                                o.impact,
                                                                o.impact_band.label()
                                                            )}
                                                        </span>
                                                    }
                                                })}
                                                <span class="mono muted mt-0.5 block text-xs wrap-anywhere">{f.cvss_vector.clone()}</span>
                                            }
                                                .into_any(),
                                            _ => view! { <span class="muted">"Not scored"</span> }.into_any(),
                                        }}
                                    </dd>
                                </div>
                                <div>
                                    <dt>"Checklist"</dt>
                                    <dd>{checklist}</dd>
                                </div>
                                <div>
                                    <dt>"Evidence"</dt>
                                    <dd>
                                        {if evidence_count == 0 {
                                            view! { <span class="chip warn">"No evidence yet"</span> }.into_any()
                                        } else {
                                            view! {
                                                <a href=Section::Evidence.href(eid, finding_id)>
                                                    <span class="num">{evidence_count}</span>
                                                    {if evidence_count == 1 { " item" } else { " items" }}
                                                </a>
                                            }
                                                .into_any()
                                        }}
                                    </dd>
                                </div>
                                <div>
                                    <dt>"Fix status"</dt>
                                    <dd>
                                        <span class=fix_chip(f.fix_status)>{f.fix_status.label()}</span>
                                        {f.retested_on.clone().map(|d| {
                                            view! {
                                                " "
                                                <span class="mono muted">{d}</span>
                                            }
                                        })}
                                    </dd>
                                </div>
                                {handoff
                                    .clone()
                                    .map(|h| {
                                        view! {
                                            <div>
                                                <dt>"Review"</dt>
                                                <dd>
                                                    <span class=review_chip(h.review)>{h.review.label()}</span>
                                                </dd>
                                            </div>
                                        }
                                    })}
                                <div>
                                    <dt>"Updated"</dt>
                                    <dd class="mono">{f.updated_at.clone()}</dd>
                                </div>
                            </dl>
                            {view! { <super::assets::FindingAssetsPanel engagement=eid finding=finding_id can=can_edit state=assets/> }.into_any()}

                            {(role.can_manage() && !foreign)
                                .then(|| {
                                    view! {
                                        // Small text throughout, down to the confirmation dialog's title and messages.
                                        <section
                                            class="danger-zone mt-6 max-xl:mt-3 [&_h2]:text-md [&_p]:mt-1 [&_p]:mb-3 [&_p]:text-sm"
                                            aria-labelledby="danger-h"
                                        >
                                            <h2 id="danger-h">"Delete finding"</h2>
                                            <p class="muted">"Removes the finding and the evidence only on it. A PM can restore them from the Activity page."</p>
                                            <ConfirmDelete
                                                label="Delete finding"
                                                aria_label=delete_label.clone()
                                                close_on=ok_version(remove)
                                                error=action_error(remove)
                                            >
                                                <ActionForm action=remove>
                                                    <input type="hidden" name="id" value=eid/>
                                                    <input type="hidden" name="finding_id" value=finding_id/>
                                                    <button
                                                        class="btn danger"
                                                        type="submit"
                                                        disabled=move || remove.pending().get()
                                                        aria-busy=move || remove.pending().get().to_string()
                                                    >
                                                        {move || if remove.pending().get() { "Deleting…" } else { "Delete finding" }}
                                                    </button>
                                                </ActionForm>
                                            </ConfirmDelete>
                                        </section>
                                    }
                                })}
                        </aside>
                        }.into_any()}
                    </div>
                    {view! {
                    <div id="section-evidence" hidden=move || section.get() != Section::Evidence>
                        <div class="detail-main">
                            <section class="section finding-evidence" aria-labelledby="evidence-h">
                                <div>
                                    <h2 id="evidence-h" class="flex items-baseline gap-2">
                                        // The count, as a small pill after the heading.
                                        "Evidence" <span class="num min-w-[1.5rem] rounded-pill bg-raised px-2 py-0 text-center text-xs leading-[1.5rem] font-[600] text-ink-muted">{evidence_count}</span>
                                    </h2>
                                </div>
                                {form_status(links.unlink.value(), None)}
                                {if f.evidence.is_empty() {
                                    view! {
                                        <p class="muted">
                                            {if can_edit {
                                                "No evidence attached. Add an HTTP request and response, tool output or a screenshot."
                                            } else {
                                                "No evidence attached."
                                            }}
                                        </p>
                                    }
                                        .into_any()
                                } else {
                                    view! {
                                        <div class="mt-3 grid gap-4">
                                            {f
                                                .evidence
                                                .iter()
                                                .cloned()
                                                .map(|ev| {
                                                    view! {
                                                        <EvidenceBlock
                                                            evidence=ev
                                                            engagement=eid
                                                            removable=role.can_manage() && !foreign
                                                            remove=remove_evidence
                                                            owner=EvidenceOwner::Finding(finding_id)
                                                            unlinkable=can_edit
                                                            redactable=can_edit
                                                            pm=role.can_manage()
                                                        />
                                                    }
                                                })
                                                .collect_view()}
                                        </div>
                                    }
                                        .into_any()
                                }}
                            </section>
                            {can_edit
                                .then(|| {
                                    view! {
                                        <div class="evidence-add-row">
                                            <button
                                                type="button"
                                                class="btn add-evidence-toggle"
                                                aria-haspopup="dialog"
                                                on:click=move |_| {
                                                    add_text.clear();
                                                    adding.set(true);
                                                }
                                            >
                                                "Add evidence"
                                            </button>
                                            <button
                                                type="button"
                                                class="btn add-evidence-toggle"
                                                aria-haspopup="dialog"
                                                on:click=move |_| {
                                                    links.clear_modal_status();
                                                    link_open.set(true);
                                                }
                                            >
                                                "Link existing"
                                            </button>
                                        </div>
                                    }
                                })}
                        </div>
                    </div>
                    }.into_any()}
                    {view! {
                    <div class="detail-layout" id="section-review" hidden=move || section.get() != Section::Review>
                        <div class="detail-main">
                            <section class="section" aria-labelledby="state-h">
                                <h2 id="state-h">"Review and retest"</h2>
                                <dl class="meta-list">
                                    <div>
                                        <dt>"Fix status"</dt>
                                        <dd>
                                            <span class=fix_chip(f.fix_status)>{f.fix_status.label()}</span>
                                            {f.retested_on.clone().map(|d| {
                                                view! {
                                                    " retested on "
                                                    <span class="mono muted">{d}</span>
                                                }
                                            })}
                                            {(!f.retest_note.is_empty())
                                                .then(|| view! { <p class=REVIEW_NOTE>{f.retest_note.clone()}</p> })}
                                        </dd>
                                    </div>
                                    {handoff
                                        .clone()
                                        .map(|h| {
                                            view! {
                                                <div>
                                                    <dt>"Review"</dt>
                                                    <dd>
                                                        <span class=review_chip(h.review)>{h.review.label()}</span>
                                                        {(!h.review_note.is_empty())
                                                            .then(|| view! { <p class=REVIEW_NOTE>{h.review_note.clone()}</p> })}
                                                    </dd>
                                                </div>
                                            }
                                        })}
                                </dl>
                            </section>
                            {can_edit.then(|| {
                                let current_status = f.fix_status;
                                let current_date = f.retested_on.clone().unwrap_or_default();
                                let current_note = f.retest_note.clone();
                                view! {
                                    <section class="section panel-static max-w-[44rem]" aria-labelledby="fix-h">
                                        <h2 id="fix-h">"Retest"</h2>
                                        <ActionForm action=fix>
                                            <input type="hidden" name="id" value=eid/>
                                            <input type="hidden" name="finding_id" value=finding_id/>
                                            <div class="field mb-3">
                                                <label for="fix-status">"Fix status"</label>
                                                <select id="fix-status" name="status" prop:value=current_status.key()>
                                                    {FixStatus::ALL
                                                        .iter()
                                                        .map(|s| {
                                                            view! {
                                                                <option value=s.key() selected=*s == current_status>
                                                                    {s.label()}
                                                                </option>
                                                            }
                                                        })
                                                        .collect_view()}
                                                </select>
                                            </div>
                                            <div class="field mb-3">
                                                <label for="retested-on">"Retest date"</label>
                                                <input
                                                    id="retested-on"
                                                    type="date"
                                                    name="retested_on"
                                                    value=current_date.clone()
                                                    prop:value=current_date
                                                />
                                            </div>
                                            <div class="field mb-3">
                                                <label for="retest-note">"Retest note"</label>
                                                <textarea
                                                    id="retest-note"
                                                    name="note"
                                                    rows="4"
                                                    prop:value=current_note.clone()
                                                >
                                                    {current_note.clone()}
                                                </textarea>
                                            </div>
                                            {form_status(fix.value(), Some("Fix status saved."))}
                                            <button
                                                class="btn"
                                                type="submit"
                                                disabled=move || fix.pending().get()
                                                aria-busy=move || fix.pending().get().to_string()
                                            >
                                                {move || if fix.pending().get() { "Saving…" } else { "Save fix status" }}
                                            </button>
                                        </ActionForm>
                                    </section>
                                }
                            })}
                            {(role.can_manage() && !field)
                                .then(|| handoff.clone())
                                .flatten()
                                .map(|h| {
                                    view! {
                                        <section class="section panel-static max-w-[44rem]" aria-labelledby="review-h">
                                            <h2 id="review-h">"Review"</h2>
                                            <ActionForm action=review>
                                                <input type="hidden" name="id" value=eid/>
                                                <input type="hidden" name="finding_id" value=finding_id/>
                                                <div class="field mb-3">
                                                    <label for="review-state">"Decision"</label>
                                                    <select id="review-state" name="state" prop:value=h.review.key()>
                                                        {ReviewState::ALL
                                                            .iter()
                                                            .map(|r| {
                                                                view! {
                                                                    <option value=r.key() selected=*r == h.review>
                                                                        {r.label()}
                                                                    </option>
                                                                }
                                                            })
                                                            .collect_view()}
                                                    </select>
                                                </div>
                                                <div class="field mb-3">
                                                    <label for="review-note">"Note for the pentester"</label>
                                                    <textarea
                                                        id="review-note"
                                                        name="note"
                                                        rows="4"
                                                        prop:value=h.review_note.clone()
                                                    >
                                                        {h.review_note.clone()}
                                                    </textarea>
                                                </div>
                                                {form_status(review.value(), Some("Review saved."))}
                                                <button
                                                    class="btn"
                                                    type="submit"
                                                    disabled=move || review.pending().get()
                                                    aria-busy=move || review.pending().get().to_string()
                                                >
                                                    {move || if review.pending().get() { "Saving…" } else { "Save review" }}
                                                </button>
                                            </ActionForm>
                                        </section>
                                    }
                                })}
                        </div>
                        <aside class="detail-aside" aria-label="Assignee">
                            {view! {
                                <super::live::AssigneeField
                                    engagement=eid
                                    finding=finding_id
                                    can_set=role.can_manage() && !field
                                    state=assignee
                                />
                            }.into_any()}
                        </aside>
                    </div>
                    }.into_any()}
                    {view! {
                    <div id="section-history" hidden=move || section.get() != Section::History>
                        <section class="section" aria-labelledby="history-h">
                            <h2 id="history-h">"History"</h2>
                            <dl class="meta-list max-w-[44rem]">
                                <div>
                                    <dt>"Reported by"</dt>
                                    <dd>{f.created_by.clone()}</dd>
                                </div>
                                <div>
                                    <dt>"Created"</dt>
                                    <dd class="mono">
                                        <time datetime=f.created_at.clone()>{f.created_at.clone()}</time>
                                    </dd>
                                </div>
                                <div>
                                    <dt>"Last change"</dt>
                                    <dd class="mono">
                                        <time datetime=f.updated_at.clone()>{f.updated_at.clone()}</time>
                                    </dd>
                                </div>
                                {f.retested_on.clone().map(|d| {
                                    view! {
                                        <div>
                                            <dt>"Retested on"</dt>
                                            <dd class="mono">{d}</dd>
                                        </div>
                                    }
                                })}
                                {handoff
                                    .as_ref()
                                    .map(|h| {
                                        view! {
                                            <div>
                                                <dt>"Written on"</dt>
                                                <dd>
                                                    {if h.foreign { "Another RFWT; it came here in a handoff file." } else { "This RFWT" }}
                                                </dd>
                                            </div>
                                        }
                                    })}
                            </dl>
                            <p class="muted mt-4 text-sm">
                                "Each change to this finding, with who made it and when, is on the "
                                <a href=format!("/engagements/{eid}/activity")>"Activity page"</a>
                                " of the engagement."
                            </p>
                        </section>
                    </div>
                    }.into_any()}
                }
                    .into_any()
            })}
        </Transition>
        <Modal open=editing title="Edit finding" xl=true>
            {move || {
                editing.get().then(|| {
                    let _g = edit_gen.get();
                    edit_seed.get().map(|(eid, finding_id, revision, draft, chk)| {
                        view! {
                            <ActionForm action=update>
                                <input type="hidden" name="id" value=eid/>
                                <input type="hidden" name="finding_id" value=finding_id/>
                                <input type="hidden" name="revision" value=revision/>
                                <FindingFields checklist=Some(chk) draft=draft/>
                                <super::taxonomy::FindingTaxonomyFields finding_id=finding_id/>
                                {form_status(update.value(), None)}
                                <div class="modal-actions">
                                    <button
                                        type="button"
                                        class="btn"
                                        on:click=move |_| editing.set(false)
                                    >
                                        "Cancel"
                                    </button>
                                    <button
                                        class="btn primary"
                                        type="submit"
                                        disabled=move || update.pending().get()
                                        aria-busy=move || update.pending().get().to_string()
                                    >
                                        {move || if update.pending().get() { "Saving…" } else { "Save finding" }}
                                    </button>
                                </div>
                            </ActionForm>
                        }
                    })
                })
            }}
        </Modal>
        <Modal open=adding title="Add evidence" wide=true>
            {move || {
                    evidence_opened.get().then(|| modal_target.get()).flatten().map(|(eid, owner)| {
                        view! {
                            <AddEvidence
                                engagement=eid
                                owner=owner
                                action=add_text
                                in_modal=true
                                open=adding
                            />
                        }
                    })
            }}
        </Modal>
        <super::evidence::LinkModal
            engagement=Signal::derive(move || modal_target.get().map(|(eid, _)| eid))
            owner=Signal::derive(move || modal_target.get().map(|(_, o)| o))
            open=link_open
        />
    }
}

/// One evidence item as a `.viewer`. Captured content is only ever rendered
/// as text nodes inside `<pre>`, so HTML in a request, response or tool output
/// stays inert.
#[component]
pub(super) fn EvidenceBlock(
    evidence: Evidence,
    engagement: i64,
    /// Show Delete (PMs). Deleting removes the evidence everywhere it is linked.
    removable: bool,
    remove: ServerAction<DeleteEvidence>,
    /// Where the evidence is shown. With `unlinkable`, evidence that is also
    /// linked elsewhere gets an Unlink button for this place.
    #[prop(optional)]
    owner: Option<EvidenceOwner>,
    #[prop(optional)] unlinkable: bool,
    /// Show Redact (anyone who can add evidence here) and, with `pm`, the original.
    #[prop(optional)]
    redactable: bool,
    #[prop(optional)] pm: bool,
) -> impl IntoView {
    let ev = evidence;
    let elsewhere: Vec<String> = owner
        .map(|o| {
            ev.links_besides(o)
                .into_iter()
                .map(|l| l.label.clone())
                .collect()
        })
        .unwrap_or_default();
    let unlink_from = owner.filter(|_| unlinkable && !elsewhere.is_empty());
    let unlink = use_context::<super::evidence::LinkActions>().map(|a| a.unlink);
    let unlink_label = format!("Unlink evidence {} from here", ev.title);
    let delete_note = (!elsewhere.is_empty()).then(|| {
        format!(
            "This removes it everywhere, including {}.",
            super::evidence::join_labels(&elsewhere)
        )
    });
    let heading_id = format!("evidence-{}-h", ev.id);
    let labelled_by = heading_id.clone();
    let delete_label = format!("Delete evidence {}", ev.title);
    // A redacted copy gets an address of its own, so a browser that still
    // holds the original under the plain address does not show it.
    let shown = match &ev.redaction {
        Some(r) => format!(
            "/files/{}?v={}",
            ev.id,
            r.redacted_sha256.get(..12).unwrap_or_default()
        ),
        None => format!("/files/{}", ev.id),
    };
    let body = match ev.kind {
        EvidenceKind::Http => view! {
            <div class=PART>
                <h4 class=PART_LABEL>"Request"</h4>
                <super::CopyButton text=ev.body.clone() label="request"/>
                <pre class="code">{ev.body.clone()}</pre>
            </div>
            <div class=PART_NEXT>
                <h4 class=PART_LABEL>"Response"</h4>
                <super::CopyButton text=ev.body2.clone() label="response"/>
                {if ev.body2.is_empty() {
                    view! { <p class="muted text-sm">"No response captured."</p> }.into_any()
                } else {
                    view! { <pre class="code">{ev.body2.clone()}</pre> }.into_any()
                }}
            </div>
        }
        .into_any(),
        EvidenceKind::Output => view! {
            <super::CopyButton text=ev.body.clone() label="output"/>
            <pre class="code">{ev.body.clone()}</pre>
        }
        .into_any(),
        EvidenceKind::Screenshot => view! {
            <figure class="screenshot">
                <a href=shown.clone() target="_blank" rel="noopener">
                    <img class="max-md:max-h-[24rem]" src=shown.clone() alt=ev.title.clone() loading="lazy"/>
                </a>
                {ev.original_name
                    .as_deref()
                    .map(str::trim)
                    .filter(|n| !n.is_empty())
                    .map(|name| view! { <figcaption class="mono muted">{name.to_owned()}</figcaption> })}
            </figure>
        }
        .into_any(),
        EvidenceKind::File => view! {
            <p class="mono text-sm">
                {ev.original_name.clone().unwrap_or_default()}
                <span class="muted">" · download to open"</span>
            </p>
        }
        .into_any(),
    };

    view! {
        <section class="viewer" data-kind=ev.kind.key() aria-labelledby=labelled_by>
            // `evidence-head` stays for the checklist page, which hides the title in its rows.
            <header class="viewer-head evidence-head">
                <div class="viewer-title items-center gap-x-2 gap-y-1">
                    <h3 id=heading_id class="text-md font-[600] wrap-anywhere">{ev.title.clone()}</h3>
                    <span class="chip neutral">{ev.kind.label()}</span>
                    // Who added it and when, on a line of its own.
                    <span class="muted basis-full text-xs">
                        {ev.created_by.clone()} " · "
                        <time class="mono" datetime=ev.created_at.clone()>{ev.created_at.clone()}</time>
                    </span>
                </div>
                <div class="flex shrink-0 flex-wrap items-start gap-2">
                    {ev.kind.has_file()
                        .then(|| {
                            view! {
                                <a
                                    class="btn small"
                                    href=format!("/files/{}/download", ev.id)
                                    download=ev.original_name.clone().unwrap_or_default()
                                >
                                    "Download"
                                </a>
                            }
                        })}
                    {unlink_from
                        .zip(unlink)
                        .map(|(o, action)| {
                            view! {
                                <ActionForm action=action>
                                    <input type="hidden" name="id" value=engagement/>
                                    <input type="hidden" name="evidence_id" value=ev.id/>
                                    <input type="hidden" name=o.field() value=o.id()/>
                                    <button
                                        class="btn small"
                                        type="submit"
                                        aria-label=unlink_label.clone()
                                        disabled=move || action.pending().get()
                                        aria-busy=move || action.pending().get().to_string()
                                    >
                                        {move || if action.pending().get() { "Unlinking…" } else { "Unlink" }}
                                    </button>
                                </ActionForm>
                            }
                        })}
                    {removable
                        .then(|| {
                            view! {
                                <ConfirmDelete
                                    label="Delete"
                                    aria_label=delete_label.clone()
                                    close_on=ok_version(remove)
                                    error=action_error(remove)
                                >
                                    <ActionForm action=remove>
                                        <input type="hidden" name="id" value=engagement/>
                                        <input type="hidden" name="evidence_id" value=ev.id/>
                                        {delete_note.clone().map(|n| view! { <p class="muted">{n}</p> })}
                                        <button
                                            class="btn danger small"
                                            type="submit"
                                            disabled=move || remove.pending().get()
                                            aria-busy=move || remove.pending().get().to_string()
                                        >
                                            {move || if remove.pending().get() { "Deleting…" } else { "Delete evidence" }}
                                        </button>
                                    </ActionForm>
                                </ConfirmDelete>
                            }
                        })}
                </div>
            </header>
            {(!elsewhere.is_empty())
                .then(|| {
                    view! {
                        <p class="muted m-0 border-b border-b-rule bg-raised px-4 py-2 text-sm wrap-anywhere">"Also on " {super::evidence::join_labels(&elsewhere)}</p>
                    }
                })}
            {body}
            {use_context::<super::assets::EvidenceAssets>()
                .filter(|a| !a.all.is_empty())
                .map(|a| {
                    let linked = a
                        .links
                        .iter()
                        .find(|(id, _)| *id == ev.id)
                        .map(|(_, r)| r.clone())
                        .unwrap_or_default();
                    view! {
                        <div class="flex flex-wrap items-center gap-2 border-t border-t-rule px-4 py-2 text-sm">
                            <span class="muted">"Assets"</span>
                            <super::assets::AssetLinker
                                engagement=engagement
                                kind="evidence"
                                row_id=ev.id
                                linked=linked
                                all=a.all
                                editable=a.editable
                            />
                        </div>
                    }
                })}
            <super::redaction::RedactionPanel
                evidence=ev.clone()
                engagement=engagement
                can_redact=redactable
                pm=pm
            />
            <footer
                class="mono border-t border-t-rule px-4 py-2 text-sm wrap-anywhere text-ink-muted"
                title="SHA-256 recorded when the evidence was added"
            >
                "sha256 " {ev.sha256.clone()}
                {ev.redaction
                    .as_ref()
                    .map(|r| view! { <span class="muted">" · redacted copy sha256 " {r.redacted_sha256.clone()}</span> })}
            </footer>
        </section>
    }
}

const UPLOAD_MESSAGES: &[(&str, &str)] = &[
    ("ok", "Upload saved."),
    (
        "linked",
        "This file is already on the engagement, so it was linked here instead of stored again.",
    ),
    ("size", "File is larger than this server accepts."),
    ("empty", "Choose a file to upload."),
    ("title", "Give the upload a title (up to 300 characters)."),
    (
        "denied",
        "Your role on this engagement does not allow uploads.",
    ),
    (
        "closed",
        "This engagement is closed. A PM can reopen it to make changes.",
    ),
    (
        "error",
        "The file was not saved. Try the upload again. If it fails again, RFWT could not write to its files folder: tell whoever runs this RFWT.",
    ),
];

#[component]
pub(super) fn AddEvidence(
    engagement: i64,
    owner: EvidenceOwner,
    action: ServerAction<AddTextEvidence>,
    /// Inside a `<Modal>`: omit the outer card and duplicate heading, since
    /// the modal already provides both.
    #[prop(optional)]
    in_modal: bool,
    /// Optional modal open signal for Cancel button and close resets.
    #[prop(optional)]
    open: Option<RwSignal<bool>>,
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
                let is_ok = *code == "ok" || *code == "linked";
                let class = if is_ok { "form-ok" } else { "form-error" };
                let role = if is_ok { "status" } else { "alert" };
                view! { <p class=class role=role>{*msg}</p> }
            })
    };
    // The upload is a full-page form post; lock the button once it is sent.
    let uploading = RwSignal::new(false);
    let submitted_here = RwSignal::new(false);
    let scoped_status = Signal::derive(move || {
        if submitted_here.get() {
            action.value().get()
        } else {
            None
        }
    });
    // What was typed survives closing the dialog (Escape, a click outside), so
    // it is cleared only by a successful save or by Cancel.
    let form = NodeRef::<leptos::html::Form>::new();
    let upload_form = NodeRef::<leptos::html::Form>::new();
    // Name of the file waiting to be uploaded, shown in the drop zone.
    let chosen = RwSignal::new(None::<String>);
    let dragging = RwSignal::new(false);
    let discard = move || {
        chosen.set(None);
        if let Some(f) = form.get_untracked() {
            f.reset();
        }
        if let Some(f) = upload_form.get_untracked() {
            f.reset();
        }
        kind.set(EvidenceKind::Http);
    };
    Effect::new(move |_| {
        if matches!(action.value().get(), Some(Ok(()))) && submitted_here.get_untracked() {
            discard();
            submitted_here.set(false);
        }
    });
    if let Some(open_sig) = open {
        Effect::new(move |prev: Option<bool>| {
            let now = open_sig.get();
            if prev == Some(true) && !now {
                uploading.set(false);
            }
            now
        });
    }

    // A pasted or dropped file fills the upload form; pasting text still works.
    let file_input = NodeRef::<leptos::html::Input>::new();
    let title_input = NodeRef::<leptos::html::Input>::new();
    #[cfg(feature = "hydrate")]
    let take_image = move |data: Option<leptos::web_sys::DataTransfer>| -> bool {
        let Some(files) = data.and_then(|d| d.files()) else {
            return false;
        };
        let Some(file) = files.get(0) else {
            return false;
        };
        let Some(input) = file_input.get_untracked() else {
            return false;
        };
        input.set_files(Some(&files));
        chosen.set(Some(file.name()));
        if let Some(title) = title_input.get_untracked()
            && title.value().is_empty()
        {
            title.set_value(&file.name());
        }
        // The server decides from the content; this only picks the matching form.
        kind.set(if file.type_().starts_with("image/") {
            EvidenceKind::Screenshot
        } else {
            EvidenceKind::File
        });
        true
    };
    let on_paste = move |ev: leptos::ev::ClipboardEvent| {
        #[cfg(feature = "hydrate")]
        {
            // Spreadsheets and word processors put a picture next to the text they
            // copy: pasted into a text field, that is text.
            let data = ev.clipboard_data();
            let tag = event_target::<leptos::web_sys::Element>(&ev).tag_name();
            let into_text = matches!(tag.as_str(), "INPUT" | "TEXTAREA")
                && data
                    .as_ref()
                    .and_then(|d| d.get_data("text/plain").ok())
                    .is_some_and(|t| !t.is_empty());
            if !into_text && take_image(data) {
                ev.prevent_default();
            }
        }
        #[cfg(not(feature = "hydrate"))]
        let _ = ev;
    };
    let on_drop = move |ev: leptos::ev::DragEvent| {
        // Without this the browser would navigate away to a dropped file.
        ev.prevent_default();
        dragging.set(false);
        #[cfg(feature = "hydrate")]
        take_image(ev.data_transfer());
    };

    let body = view! {
        <div on:paste=on_paste on:drop=on_drop on:dragover=move |ev: leptos::ev::DragEvent| ev.prevent_default()>
        <div class="evidence-layout">
            <fieldset class="segmented evidence-types">
                <legend class="sr-only">"Evidence type"</legend>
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
            <div class="min-w-0">
            {upload}
            <div hidden=move || kind.get().has_file()>
                <ActionForm
                    action=action
                    node_ref=form
                    on:submit=move |_| submitted_here.set(true)
                >
                    <input type="hidden" name="id" value=engagement/>
                    <input type="hidden" name=owner.field() value=owner.id()/>
                    <input type="hidden" name="kind" value=move || kind.get().key()/>
                    <div class="form-grid">
                        <div class="field wide">
                            <label for="ev-title">"Title"</label>
                            <input id="ev-title" name="title" required maxlength="300" autocomplete="off"/>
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
                    {form_status(scoped_status, Some("Evidence added."))}
                    {if in_modal {
                        view! {
                            <div class="modal-actions">
                                <button
                                    type="button"
                                    class="btn"
                                    on:click=move |_| {
                                        discard();
                                        if let Some(o) = open {
                                            o.set(false);
                                        }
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
                                    {move || if action.pending().get() { "Adding…" } else { "Add evidence" }}
                                </button>
                            </div>
                        }
                        .into_any()
                    } else {
                        view! {
                            <button
                                class="btn primary"
                                type="submit"
                                disabled=move || action.pending().get()
                                aria-busy=move || action.pending().get().to_string()
                            >
                                {move || if action.pending().get() { "Adding…" } else { "Add evidence" }}
                            </button>
                        }
                        .into_any()
                    }}
                </ActionForm>
            </div>
            // Multipart upload handled by the server's /upload route, which
            // applies the same role check and validates the file contents.
            <form
                node_ref=upload_form
                hidden=move || !kind.get().has_file()
                method="post"
                action="/upload"
                enctype="multipart/form-data"
                on:submit=move |_| uploading.set(true)
            >
                <input type="hidden" name="id" value=engagement/>
                <input type="hidden" name=owner.field() value=owner.id()/>
                <div class="form-grid">
                    <div class="field wide">
                        <label for="up-title">"Title"</label>
                        <input node_ref=title_input id="up-title" name="title" required maxlength="300" autocomplete="off"/>
                    </div>
                    <label
                        class=DROPZONE
                        class:dragging=move || dragging.get()
                        on:dragover=move |_| dragging.set(true)
                        on:dragleave=move |_| dragging.set(false)
                    >
                        <input
                            node_ref=file_input
                            id="up-file"
                            class="sr-only"
                            name="file"
                            type="file"
                            accept=move || (kind.get() != EvidenceKind::File).then_some("image/png,image/jpeg,image/gif,image/webp")
                            required
                            aria-describedby="up-file-help"
                            on:change=move |_| {
                                // The browser's value is a fake path ending in the file name.
                                let value = file_input.get_untracked().map(|i| i.value()).unwrap_or_default();
                                let name = value.rsplit(['\\', '/']).next().unwrap_or_default();
                                chosen.set((!name.is_empty()).then(|| name.to_owned()));
                            }
                        />
                        <span class="dropzone-text">
                            {move || if kind.get() == EvidenceKind::File { "Drop or paste your file here. " } else { "Drop or paste your image here. " }}
                            <span class="text-action [text-decoration:underline]">"Select a file"</span>
                            " from your computer."
                        </span>
                        {move || chosen.get().map(|name| view! { <span class="mono max-w-full font-[600] wrap-anywhere">{name}</span> })}
                        <span id="up-file-help" class="help">
                            {move || if kind.get() == EvidenceKind::File { "Any file. It is hashed and only offered as a download." } else { "PNG, JPEG, GIF or WebP." }}
                        </span>
                    </label>
                </div>
                {if in_modal {
                    view! {
                        <div class="modal-actions">
                            <button
                                type="button"
                                class="btn"
                                on:click=move |_| {
                                    discard();
                                    if let Some(o) = open {
                                        o.set(false);
                                    }
                                }
                            >
                                "Cancel"
                            </button>
                            <button
                                class="btn primary"
                                type="submit"
                                disabled=move || uploading.get() || chosen.with(Option::is_none)
                                aria-busy=move || uploading.get().to_string()
                            >
                                {move || if uploading.get() { "Uploading…" } else { "Upload" }}
                            </button>
                        </div>
                    }
                    .into_any()
                } else {
                    view! {
                        <button
                            class="btn primary"
                            type="submit"
                            disabled=move || uploading.get() || chosen.with(Option::is_none)
                            aria-busy=move || uploading.get().to_string()
                        >
                            {move || if uploading.get() { "Uploading…" } else { "Upload" }}
                        </button>
                    }
                    .into_any()
                }}
            </form>
            </div>
        </div>
        </div>
    };

    if in_modal {
        body.into_any()
    } else {
        view! {
            <section class="section panel-static mt-6" aria-labelledby="add-h">
                <h2 id="add-h">"Add evidence"</h2>
                {body}
            </section>
        }
        .into_any()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_finding(id: i64, fix_status: FixStatus) -> FindingSummary {
        FindingSummary {
            id,
            title: format!("Finding {id}"),
            severity: Severity::High,
            fix_status,
            target: "app.example.test".into(),
            checklist_ref: None,
            evidence_count: 1,
            updated_at: "2026-12-05 10:00".into(),
            cvss_vector: String::new(),
        }
    }

    #[test]
    fn shown_findings_filters_by_fix_status() {
        let items = vec![
            sample_finding(1, FixStatus::PendingFix),
            sample_finding(2, FixStatus::Fixed),
        ];
        let all = shown_findings(&items, "", None, None, SortKey::Severity, SortDir::Desc);
        assert_eq!(all.len(), 2);
        let pending = shown_findings(
            &items,
            "",
            None,
            Some(FixStatus::PendingFix),
            SortKey::Severity,
            SortDir::Desc,
        );
        assert_eq!(pending.iter().map(|f| f.id).collect::<Vec<_>>(), vec![1]);
        let fixed = shown_findings(
            &items,
            "",
            None,
            Some(FixStatus::Fixed),
            SortKey::Severity,
            SortDir::Desc,
        );
        assert_eq!(fixed.iter().map(|f| f.id).collect::<Vec<_>>(), vec![2]);
    }
}
