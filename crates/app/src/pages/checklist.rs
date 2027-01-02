use leptos::prelude::*;
use leptos_meta::Title;

use leptos_router::hooks::{use_navigate, use_query_map};

use super::{
    ConfirmDelete, Loading, ProgressMeter, SeverityTag, action_error, err_text, error_view,
    findings::{AddEvidence, EvidenceBlock, ok_trigger},
    form_status,
    modal::Modal,
    ok_version, use_engagement, use_id, with_id,
};
use super::{PAGE_ACTIONS, PAGE_HEADER, PAGE_META, PAGE_TITLE};
use crate::{
    api::*,
    model::{
        ChecklistComment, ChecklistEntry, ChecklistTemplate, CurrentUser, EvidenceOwner,
        FindingSummary, ItemEvidence, ItemStatus, Role, TemplateItem, item_count,
    },
    preview_api::{TemplatePreview, preview_checklist_template},
};

// Layout of this page, as Tailwind utilities. A few classes stay because
// main.css still styles them: `check-title`, `note-form`, `tab-count` and
// `status-select` whole, and `check-detail` and `evidence-row` for what they
// change inside the shared evidence viewer.

type ItemEvidenceResource = Resource<Result<Vec<ItemEvidence>, ServerFnError>>;
type ItemCommentsResource = Resource<Result<Vec<ChecklistComment>, ServerFnError>>;
/// What the template picked in the "Add a checklist" dialog would add;
/// `None` while no template is picked.
type TemplatePreviewResource = Resource<Result<Option<TemplatePreview>, ServerFnError>>;

/// A rule above every row of a list but the first.
const RULE_ABOVE: &str = "not-first:border-t not-first:border-t-rule";
/// One item's row. Columns: ref, title (the expand toggle), count chips,
/// status. Narrower, the ref, title and chips stack beside the status; on a
/// phone the title and chips take the full width under the ref and status.
/// The row is lit while hovered and while its item is open.
const ROW: &str = "grid min-h-(--row-h) grid-cols-[8.5rem_minmax(0,1fr)_auto_9rem] items-center gap-4 px-4 py-1 max-xl:grid-cols-[minmax(0,1fr)_9rem] max-xl:gap-x-3 max-xl:gap-y-1 max-xl:px-3 max-xl:py-2 max-xs:grid-cols-[minmax(0,1fr)_minmax(8.5rem,9.5rem)] xl:pointer-coarse:gap-y-2 motion-safe:[transition:background-color_120ms_ease] [&:hover]:bg-raised group-[.open]/item:bg-raised";
/// The toggle's arrowhead: two edges of a small square, turned to point right,
/// and down while the item is open.
const CARET: &str = "mx-1 my-0 h-[0.4rem] w-[0.4rem] shrink-0 border-r-[1.5px] border-b-[1.5px] border-r-current border-b-current text-ink-muted [transform:rotate(-45deg)] motion-safe:[transition:transform_140ms_cubic-bezier(0.16,1,0.3,1)] group-[.open]/item:[transform:rotate(45deg)]";
/// Where the status sits once the row stacks: beside all three lines, and on
/// a phone beside the ref only.
const STATUS_CELL: &str = "max-xl:[grid-area:1/2/4/3] max-xl:self-center max-xs:[grid-area:1/2]";
/// The status as text, for people who cannot change it, in its status colour.
const STATUS_TEXT: &str = "text-right text-sm data-[status=finding]:text-danger data-[status=n-a]:text-ink-muted data-[status=no-issue]:text-ok data-[status=not-started]:text-ink-muted";
/// A titled part of an open item: a heading over its content.
const SECTION: &str = "flex min-w-0 flex-col gap-2";
/// A bordered list of rows on the panel colour.
const BOXED_LIST: &str = "plain flex flex-col rounded-base border border-rule bg-panel";
/// The line that opens a piece of evidence: kind, title, then where it comes
/// from at the far end. Open, it spans the box with a rule under it.
const EVIDENCE_SUMMARY: &str = "group/summary flex min-h-(--row-h) cursor-pointer items-center gap-3 px-3 py-1 text-sm [list-style:none] max-md:flex-wrap pointer-coarse:min-h-[44px] motion-safe:[transition:background-color_120ms_ease] focus-visible:[outline:2px_solid_var(--color-focus)] focus-visible:-outline-offset-2 [&::-webkit-details-marker]:hidden [&:hover]:bg-raised [[open]>&]:-mx-3 [[open]>&]:mt-0 [[open]>&]:mb-3 [[open]>&]:border-b [[open]>&]:border-b-rule";
/// Free text as it was typed, kept to a readable width.
const TYPED_TEXT: &str = "description max-w-[72ch] whitespace-pre-wrap";
/// One item in the preview of a template: its ref, then its title.
const PREVIEW_ITEM: &str = "grid grid-cols-[7rem_minmax(0,1fr)] gap-3 px-3 py-1.5 text-sm max-xs:grid-cols-[minmax(0,1fr)] max-xs:gap-0";
/// How many items the preview shows before "Show all".
const PREVIEW_FIRST: usize = 6;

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
    // For the "Add a checklist" dialog. Made here, outside the `Suspend` below.
    let templates = Resource::new(|| (), |_| list_checklist_templates());
    let remove_checklist = ServerAction::<RemoveChecklistFromEngagement>::new();
    let add_evidence = ServerAction::<AddTextEvidence>::new();
    let remove_evidence = ServerAction::<DeleteEvidence>::new();
    let links = super::evidence::LinkActions::provide();

    let ok_status = ok_trigger(set_status);
    let ok_note = ok_trigger(set_note);
    let ok_add_comment = ok_trigger(add_comment);
    let ok_delete_comment = ok_trigger(delete_comment);
    let ok_add_checklist = ok_trigger(add_checklist);
    let ok_remove_checklist = ok_trigger(remove_checklist);
    let ok_add_evidence = ok_trigger(add_evidence);
    let ok_remove_evidence = ok_trigger(remove_evidence);

    // The expanded row survives refreshes after each save. `?item=` (set after
    // a screenshot upload) reopens that row; `?list=` picks the tab.
    let query = use_query_map();
    let open =
        RwSignal::new(query.with_untracked(|q| q.get("item").and_then(|v| v.parse::<i64>().ok())));
    let chosen = RwSignal::new(query.with_untracked(|q| q.get("list")));
    let upload_item = RwSignal::new(query.with_untracked(|q| {
        q.get("upload")
            .and_then(|_| q.get("item")?.parse::<i64>().ok())
    }));
    let note_item = RwSignal::new(None::<i64>);
    let comment_item = RwSignal::new(None::<i64>);
    let adding = RwSignal::new(false);
    // The template picked in the "Add a checklist" dialog, and what adding it
    // would add. Both made here, outside the `Suspend` below, like `templates`.
    let picked = RwSignal::new(None::<i64>);
    let template_preview: TemplatePreviewResource = Resource::new(
        move || (id.get(), picked.get(), ok_add_checklist.get()),
        |(id, picked, _)| async move {
            match (id, picked) {
                (Some(id), Some(template_id)) => {
                    preview_checklist_template(id, template_id).await.map(Some)
                }
                _ => Ok(None),
            }
        },
    );

    Effect::new(move |prev: Option<Option<i64>>| {
        let cur = open.get();
        if prev.is_some_and(|p| p != cur) {
            if note_item.get_untracked() != cur {
                note_item.set(None);
            }
            if comment_item.get_untracked() != cur {
                comment_item.set(None);
            }
        }
        cur
    });
    Effect::new(move |prev: Option<Option<i64>>| {
        let cur = id.get();
        if prev.is_some_and(|p| p != cur) {
            open.set(query.with_untracked(|q| q.get("item").and_then(|v| v.parse::<i64>().ok())));
            chosen.set(query.with_untracked(|q| q.get("list")));
            upload_item.set(query.with_untracked(|q| {
                q.get("upload")
                    .and_then(|_| q.get("item")?.parse::<i64>().ok())
            }));
            adding.set(false);
            picked.set(None);
            note_item.set(None);
            comment_item.set(None);
            set_status.clear();
            set_note.clear();
            add_comment.clear();
            delete_comment.clear();
            add_checklist.clear();
            remove_checklist.clear();
            add_evidence.clear();
            remove_evidence.clear();
            links.unlink.clear();
            links.clear_modal_status();
        }
        cur
    });
    // A successful non-empty add opens the new tab, so the add dialog closes.
    Effect::new(move |prev: Option<usize>| {
        let v = add_checklist.version().get();
        if prev.is_some_and(|p| p != v)
            && matches!(add_checklist.value().get_untracked(), Some(Ok(n)) if n > 0)
        {
            adding.set(false);
        }
        v
    });
    // Keep the open tab in the URL (click, keyboard or a newly added checklist),
    // so links and reloads land on the same tab.
    let navigate = use_navigate();
    Effect::new(move |prev: Option<Option<String>>| {
        let now = chosen.get();
        if prev.is_some_and(|p| p != now)
            && let Some(name) = &now
        {
            navigate(
                &format!("?list={}", encode_query(name)),
                leptos_router::NavigateOptions {
                    replace: true,
                    scroll: false,
                    ..Default::default()
                },
            );
        }
        now
    });

    let engagement = use_engagement();
    let live = super::live::use_live(id);
    let items = Resource::new(
        move || {
            (
                id.get(),
                ok_status.get(),
                ok_note.get(),
                ok_add_comment.get(),
                ok_delete_comment.get(),
                ok_add_checklist.get(),
                ok_remove_checklist.get(),
                ok_add_evidence.get(),
                ok_remove_evidence.get(),
                links.page_version(),
                live.tick(),
            )
        },
        |(id, ..)| with_id(id, get_checklist),
    );
    // Removing a checklist unlinks findings, so they refresh too.
    let findings = Resource::new(
        move || (id.get(), ok_remove_checklist.get()),
        |(id, _)| with_id(id, list_findings),
    );

    // Evidence and comments of the open item. Made here, outside the `Suspend`
    // below: a resource made inside it gets a different id on the server and
    // in the browser, and the page then fails to hydrate with a row open.
    let evidence: ItemEvidenceResource = Resource::new(
        move || {
            (
                id.get(),
                open.get(),
                ok_add_evidence.get(),
                ok_remove_evidence.get(),
                links.version(),
            )
        },
        |(id, open, ..)| async move {
            match (id, open) {
                (Some(id), Some(item_id)) => list_checklist_evidence(id, item_id).await,
                _ => Ok(Vec::new()),
            }
        },
    );
    let comments: ItemCommentsResource = Resource::new(
        move || {
            (
                id.get(),
                open.get(),
                ok_add_comment.get(),
                ok_delete_comment.get(),
            )
        },
        |(id, open, ..)| async move {
            match (id, open) {
                (Some(id), Some(item_id)) => list_checklist_comments(id, item_id).await,
                _ => Ok(Vec::new()),
            }
        },
    );

    view! {
        <super::live::LiveNote live=live/>
        // Outer Transition awaits engagement; AddChecklist Modal sits outside the inner
        // items Transition so errors/Ok(0) never remount or close the dialog.
        <Transition fallback=Loading>
            {move || Suspend::new(async move {
                let e = match engagement.await {
                    Ok(e) => e,
                    Err(err) => return error_view(err),
                };
                let eid = e.id;
                let role = e.role;
                let ename = e.name.clone();
                view! {
                    <Transition fallback=Loading>
                        {move || {
                            let ename = ename.clone();
                            Suspend::new(async move {
                                let (items, findings) = match (items.await, findings.await) {
                                    (Ok(i), Ok(f)) => (i, f),
                                    (Err(err), _) | (_, Err(err)) => return error_view(err),
                                };
                                let lists = grouped(&items);
                                let names: Vec<String> = lists.iter().map(|(s, _)| s.clone()).collect();
                                // The tab to show: the chosen one if it still exists, else the
                                // one holding the reopened item, else the first.
                                let fallback = open
                                    .get_untracked()
                                    .and_then(|o| items.iter().find(|i| i.id == o))
                                    .map(|i| i.source.clone())
                                    .or_else(|| names.first().cloned());
                                let current = {
                                    let names = names.clone();
                                    let fallback = fallback.clone();
                                    move || chosen.get().filter(|c| names.contains(c)).or_else(|| fallback.clone())
                                };
                                let list_total = lists.len();
                                let item_total_all = items.len();
                                let tested_all = items
                                    .iter()
                                    .filter(|i| i.status != ItemStatus::NotStarted)
                                    .count();
                                let findings = StoredValue::new(findings);
                                let lists = StoredValue::new(lists);

                                view! {
                                    <Title text=crate::pages::title_text(format!("Checklist | {ename} | RFWT"))/>
                                    <header class=PAGE_HEADER>
                                        <div class=PAGE_TITLE>
                                            <h1>"Checklist"</h1>
                                            {(!items.is_empty())
                                                .then(|| {
                                                    view! {
                                                        <p class=PAGE_META>
                                                            {(list_total > 1)
                                                                .then(|| {
                                                                    view! {
                                                                        <span class="num">{list_total}</span>
                                                                        " checklists · "
                                                                    }
                                                                })}
                                                            <span class="num">{item_total_all}</span>
                                                            {if item_total_all == 1 { " item · " } else { " items · " }}
                                                            <span class="num">{tested_all}</span>
                                                            " tested"
                                                        </p>
                                                    }
                                                })}
                                        </div>
                                        {(!items.is_empty() || role.can_manage())
                                            .then(|| {
                                                view! {
                                                    <div class=PAGE_ACTIONS>
                                                        {(!items.is_empty())
                                                            .then(|| {
                                                                view! {
                                                                    <a class="btn" href=format!("/engagements/{eid}/checklist/csv") download="">
                                                                        "Export CSV"
                                                                    </a>
                                                                }
                                                            })}
                                                        {role
                                                            .can_manage()
                                                            .then(|| {
                                                                view! {
                                                                    <button
                                                                        type="button"
                                                                        class=if items.is_empty() { "btn primary" } else { "btn" }
                                                                        id="add-checklist-toggle"
                                                                        aria-haspopup="dialog"
                                                                        on:click=move |_| adding.set(true)
                                                                    >
                                                                        "Add checklist"
                                                                    </button>
                                                                }
                                                            })}
                                                    </div>
                                                }
                                            })}
                                    </header>
                                    {form_status(set_status.value(), None)}
                                    {matches!(remove_checklist.value().get(), Some(Ok(_)))
                                        .then(|| view! { <p class="form-ok" role="status">"Checklist removed."</p> })}
                                    {if items.is_empty() {
                                        view! {
                                            <div class="empty">
                                                <h2>"No checklist on this engagement"</h2>
                                                <p class="muted">
                                                    {if role.can_manage() {
                                                        "Add a checklist to start tracking what has been tested."
                                                    } else {
                                                        "A PM on this engagement can add one."
                                                    }}
                                                </p>
                                                {role
                                                    .can_manage()
                                                    .then(|| {
                                                        view! {
                                                            <button
                                                                type="button"
                                                                class="btn primary"
                                                                aria-haspopup="dialog"
                                                                on:click=move |_| adding.set(true)
                                                            >
                                                                "Add checklist"
                                                            </button>
                                                        }
                                                    })}
                                            </div>
                                        }
                                            .into_any()
                                    } else {
                                        view! {
                                            <ChecklistTabs lists=lists current=current.clone() chosen=chosen/>
                                            {move || {
                                                let name = current()?;
                                                let (source, categories) = lists
                                                    .with_value(|l| l.iter().find(|(s, _)| *s == name).cloned())?;
                                                let index = lists.with_value(|l| l.iter().position(|(s, _)| *s == source))?;
                                                let statuses: Vec<ItemStatus> = categories
                                                    .iter()
                                                    .flat_map(|(_, rows)| rows.iter().map(|i| i.status))
                                                    .collect();
                                                let item_total = statuses.len();
                                                Some(view! {
                                                    <section
                                                        class="flex flex-col gap-6"
                                                        role="tabpanel"
                                                        id="checklist-panel"
                                                        aria-labelledby=format!("checklist-tab-{index}")
                                                    >
                                                        <ProgressMeter statuses=statuses/>
                                                        {categories
                                                            .into_iter()
                                                            .map(|(category, rows)| {
                                                                let group_total = rows.len();
                                                                let group_tested = rows
                                                                    .iter()
                                                                    .filter(|i| i.status != ItemStatus::NotStarted)
                                                                    .count();
                                                                view! {
                                                                    <div class="flex flex-col gap-2">
                                                                        // A small heading in capitals with the tested count.
                                                                        <h2 class="m-0 flex items-baseline gap-2 text-xs leading-[1.4] font-[600] tracking-[0.06em] text-ink-muted uppercase">
                                                                            <span class="min-w-0 wrap-anywhere">{category}</span>
                                                                            <span class="num font-data font-[400] tracking-[0] [font-variant-numeric:tabular-nums]">
                                                                                {format!("{group_tested}/{group_total}")}
                                                                                <span class="sr-only">" tested"</span>
                                                                            </span>
                                                                        </h2>
                                                                        <ul class="plain overflow-hidden rounded-base border border-rule bg-panel">
                                                                            {rows
                                                                                .into_iter()
                                                                                .map(|item| {
                                                                                    let linked: Vec<FindingSummary> = findings.with_value(|f| {
                                                                                        f.iter()
                                                                                            .filter(|f| f.checklist_ref.as_deref() == Some(item.item_ref.as_str()))
                                                                                            .cloned()
                                                                                            .collect()
                                                                                    });
                                                                                    view! {
                                                                                        <CheckRow
                                                                                            engagement=eid
                                                                                            role=role
                                                                                            item=item
                                                                                            linked=linked
                                                                                            open=open
                                                                                            chosen=chosen
                                                                                            upload_item=upload_item
                                                                                            note_item=note_item
                                                                                            comment_item=comment_item
                                                                                            set_status=set_status
                                                                                            set_note=set_note
                                                                                            add_comment=add_comment
                                                                                            delete_comment=delete_comment
                                                                                            add_evidence=add_evidence
                                                                                            remove_evidence=remove_evidence
                                                                                            evidence=evidence
                                                                                            comments=comments
                                                                                        />
                                                                                    }
                                                                                })
                                                                                .collect_view()}
                                                                        </ul>
                                                                    </div>
                                                                }
                                                            })
                                                            .collect_view()}
                                                        {role
                                                            .can_manage()
                                                            .then(|| {
                                                                view! {
                                                                    <RemoveChecklist
                                                                        engagement=eid
                                                                        source=source.clone()
                                                                        item_total=item_total
                                                                        action=remove_checklist
                                                                    />
                                                                }
                                                            })}
                                                    </section>
                                                })
                                            }}
                                        }
                                            .into_any()
                                    }}
                                }
                                    .into_any()
                            })
                        }}
                    </Transition>
                    {role
                        .can_manage()
                        .then(|| {
                            view! {
                                <Modal open=adding title="Add a checklist" wide=true>
                                    <AddChecklist
                                        engagement=eid
                                        action=add_checklist
                                        chosen=chosen
                                        open=adding
                                        templates=templates
                                        picked=picked
                                        preview=template_preview
                                    />
                                </Modal>
                            }
                        })}
                }
                    .into_any()
            })}
        </Transition>
    }
}

/// Percent-encodes a checklist name for the `?list=` query.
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

/// One tab per checklist on the engagement (WAI-ARIA tabs: arrow keys, Home
/// and End move between tabs). The open tab is kept in the URL.
#[component]
fn ChecklistTabs(
    lists: StoredValue<Vec<Source>>,
    current: impl Fn() -> Option<String> + Clone + Send + Sync + 'static,
    chosen: RwSignal<Option<String>>,
) -> impl IntoView {
    let tabs: Vec<(String, usize, usize)> = lists.with_value(|l| {
        l.iter()
            .map(|(name, cats)| {
                let all: Vec<&ChecklistEntry> = cats.iter().flat_map(|(_, r)| r.iter()).collect();
                let tested = all
                    .iter()
                    .filter(|i| i.status != ItemStatus::NotStarted)
                    .count();
                (name.clone(), tested, all.len())
            })
            .collect()
    });
    let names: Vec<String> = tabs.iter().map(|(n, ..)| n.clone()).collect();
    let select = move |name: String| chosen.set(Some(name));
    let on_keydown = {
        let names = names.clone();
        let current = current.clone();

        move |ev: leptos::ev::KeyboardEvent| {
            let Some(at) = current().and_then(|c| names.iter().position(|n| *n == c)) else {
                return;
            };
            let last = names.len() - 1;
            let next = match ev.key().as_str() {
                "ArrowRight" => {
                    if at == last {
                        0
                    } else {
                        at + 1
                    }
                }
                "ArrowLeft" => {
                    if at == 0 {
                        last
                    } else {
                        at - 1
                    }
                }
                "Home" => 0,
                "End" => last,
                _ => return,
            };
            ev.prevent_default();
            select(names[next].clone());
            if let Some(el) = document().get_element_by_id(&format!("checklist-tab-{next}")) {
                use leptos::wasm_bindgen::JsCast;
                if let Ok(el) = el.dyn_into::<leptos::web_sys::HtmlElement>() {
                    let _ = el.focus();
                }
            }
        }
    };

    view! {
        <div class="tabbar">
            <div class="flex min-w-0 flex-wrap gap-2" role="tablist" aria-label="Checklists" on:keydown=on_keydown>
                {tabs
                    .into_iter()
                    .enumerate()
                    .map(|(i, (name, tested, total))| {
                        let is_current = {
                            let current = current.clone();
                            let name = name.clone();
                            move || current().as_deref() == Some(name.as_str())
                        };

                        let pick = name.clone();
                        view! {
                            <button
                                type="button"
                                role="tab"
                                class="tab"
                                id=format!("checklist-tab-{i}")
                                aria-controls="checklist-panel"
                                aria-selected={
                                    let is_current = is_current.clone();
                                    move || is_current().to_string()
                                }
                                tabindex=move || if is_current() { "0" } else { "-1" }
                                on:click=move |_| select(pick.clone())
                            >
                                // One line, cut with an ellipsis; on a phone the name wraps.
                                <span class="min-w-0 overflow-hidden text-ellipsis whitespace-nowrap wrap-anywhere max-md:overflow-visible max-md:text-clip max-md:whitespace-normal">
                                    {name}
                                </span>
                                <span class="tab-count mono">
                                    {format!("{tested}/{total}")}
                                    <span class="sr-only">" tested"</span>
                                </span>
                            </button>
                        }
                    })
                    .collect_view()}
            </div>
        </div>
    }
}

/// PM-only, at the bottom of a checklist's tab.
#[component]
fn RemoveChecklist(
    engagement: i64,
    source: String,
    item_total: usize,
    action: ServerAction<RemoveChecklistFromEngagement>,
) -> impl IntoView {
    view! {
        <section class="section danger-zone mt-2" aria-labelledby="remove-checklist-h">
            <h2 id="remove-checklist-h">"Remove this checklist"</h2>
            <p class="muted">
                {format!(
                    "Deletes its {} from this engagement, with their notes, comments and evidence. Findings linked to them stay but are unlinked. The checklist template is not affected.",
                    item_count(item_total as i64),
                )}
            </p>
            <ConfirmDelete
                label="Remove checklist"
                close_on=ok_version(action)
                error=action_error(action)
            >
                <ActionForm action=action>
                    <input type="hidden" name="id" value=engagement/>
                    <input type="hidden" name="source" value=source.clone()/>
                    <button
                        class="btn danger"
                        type="submit"
                        disabled=move || action.pending().get()
                        aria-busy=move || action.pending().get().to_string()
                    >
                        {move || {
                            if action.pending().get() {
                                "Removing…".to_owned()
                            } else {
                                format!("Remove {source}")
                            }
                        }}
                    </button>
                </ActionForm>
            </ConfirmDelete>
        </section>
    }
}

#[component]
fn CheckRow(
    engagement: i64,
    role: Role,
    item: ChecklistEntry,
    linked: Vec<FindingSummary>,
    open: RwSignal<Option<i64>>,
    chosen: RwSignal<Option<String>>,
    upload_item: RwSignal<Option<i64>>,
    note_item: RwSignal<Option<i64>>,
    comment_item: RwSignal<Option<i64>>,
    set_status: ServerAction<SetChecklistStatus>,
    set_note: ServerAction<SetChecklistNote>,
    add_comment: ServerAction<AddChecklistComment>,
    delete_comment: ServerAction<DeleteChecklistComment>,
    add_evidence: ServerAction<AddTextEvidence>,
    remove_evidence: ServerAction<DeleteEvidence>,
    evidence: ItemEvidenceResource,
    comments: ItemCommentsResource,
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
    let status_select = NodeRef::<leptos::html::Select>::new();
    let dispatched_here = RwSignal::new(false);
    Effect::new(move |prev: Option<usize>| {
        let v = set_status.version().get();
        if prev.is_some_and(|p| p != v) {
            if dispatched_here.get_untracked()
                && matches!(set_status.value().get_untracked(), Some(Err(_)))
                && let Some(el) = status_select.get_untracked()
            {
                el.set_value(status.key());
            }
            dispatched_here.set(false);
        }
        v
    });

    // Counts as chips. A tested item with no proof gets the same warning chip
    // as a finding without evidence.
    let markers: Vec<(&'static str, String)> = {
        let mut m = Vec::new();
        if item.finding_count > 0 {
            m.push((
                "chip danger",
                plural(item.finding_count, "finding", "findings"),
            ));
        }
        if item.evidence_count > 0 {
            m.push((
                "chip neutral",
                plural(item.evidence_count, "evidence", "evidence"),
            ));
        } else if matches!(status, ItemStatus::NoIssue | ItemStatus::Finding) {
            m.push(("chip warn", "No evidence yet".to_owned()));
        }
        if !item.note.is_empty() {
            m.push(("chip neutral", "Note".to_owned()));
        }
        if item.comment_count > 0 {
            m.push((
                "chip neutral",
                plural(item.comment_count, "comment", "comments"),
            ));
        }
        m
    };

    view! {
        // `open` is set while the item is expanded; the row and the arrowhead
        // read it through the `item` group.
        <li class=format!("group/item {RULE_ABOVE}") class:open=is_open>
            <div class=ROW>
                <span class="mono truncate font-data text-sm text-ink-muted [font-variant-numeric:tabular-nums] max-xl:[grid-area:1/1]">
                    {item.item_ref.clone()}
                </span>
                <button
                    type="button"
                    class="check-title"
                    aria-expanded=move || is_open().to_string()
                    aria-controls={
                        let detail_id = detail_id.clone();
                        move || is_open().then(|| detail_id.clone())
                    }
                    on:click=toggle
                >
                    <span class=CARET aria-hidden="true"></span>
                    {item.title.clone()}
                </button>
                <span class="flex flex-wrap justify-end gap-1 whitespace-nowrap max-xl:[grid-area:3/1] max-xl:justify-start max-xl:whitespace-normal max-xs:[grid-area:3/1/4/-1]">
                    {markers
                        .into_iter()
                        .map(|(class, text)| view! { <span class=class>{text}</span> })
                        .collect_view()}
                </span>
                {if role.can_contribute() {
                    view! {
                        <label class="sr-only" for=select_id.clone()>
                            "Status for " {item.item_ref.clone()}
                        </label>
                        <select
                            id=select_id
                            node_ref=status_select
                            class=format!("status-select {STATUS_CELL}")
                            data-status=status.key()
                            on:change=move |ev| {
                                dispatched_here.set(true);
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
                    view! { <span class=format!("{STATUS_TEXT} {STATUS_CELL}") data-status=status.key()>{status.label()}</span> }.into_any()
                }}
            </div>
            <Show when=is_open>
                <CheckDetail
                    id=detail_id.clone()
                    engagement=eid
                    role=role
                    item=item.clone()
                    linked=linked.clone()
                    chosen=chosen
                    upload_item=upload_item
                    note_item=note_item
                    comment_item=comment_item
                    set_note=set_note
                    add_comment=add_comment
                    delete_comment=delete_comment
                    add_evidence=add_evidence
                    remove_evidence=remove_evidence
                    evidence=evidence
                    comments=comments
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
    chosen: RwSignal<Option<String>>,
    upload_item: RwSignal<Option<i64>>,
    note_item: RwSignal<Option<i64>>,
    comment_item: RwSignal<Option<i64>>,
    set_note: ServerAction<SetChecklistNote>,
    add_comment: ServerAction<AddChecklistComment>,
    delete_comment: ServerAction<DeleteChecklistComment>,
    add_evidence: ServerAction<AddTextEvidence>,
    remove_evidence: ServerAction<DeleteEvidence>,
    evidence: ItemEvidenceResource,
    comments: ItemCommentsResource,
) -> impl IntoView {
    let eid = engagement;
    let item_id = item.id;
    let me = expect_context::<CurrentUser>();
    let links = expect_context::<super::evidence::LinkActions>();
    let evidence_heading = format!("evidence-{item_id}-h");
    // The add form stays tucked away in a modal until asked for, except right
    // after an upload for this item, when it opens once and clears `?upload=`.
    let auto_upload = upload_item.with_untracked(|u| *u == Some(item_id));
    if auto_upload {
        upload_item.set(None);
    }
    let adding = RwSignal::new(auto_upload);
    let clear_upload_query = RwSignal::new(auto_upload);
    let navigate = use_navigate();
    Effect::new(move |prev: Option<bool>| {
        let now = adding.get();
        if prev == Some(true) && !now && clear_upload_query.get_untracked() {
            clear_upload_query.set(false);
            let qs = match chosen.get_untracked() {
                Some(name) => format!("?list={}", encode_query(&name)),
                None => format!("?item={item_id}"),
            };
            navigate(
                &qs,
                leptos_router::NavigateOptions {
                    replace: true,
                    scroll: false,
                    ..Default::default()
                },
            );
        }
        now
    });
    Effect::new(move |prev: Option<usize>| {
        let v = add_evidence.version().get();
        if prev.is_some_and(|p| p != v)
            && matches!(add_evidence.value().get_untracked(), Some(Ok(())))
        {
            adding.set(false);
        }
        v
    });
    let comment_form = NodeRef::<leptos::html::Form>::new();
    Effect::new(move |prev: Option<usize>| {
        let v = add_comment.version().get();
        if prev.is_some_and(|p| p != v)
            && comment_item.get_untracked() == Some(item_id)
            && matches!(add_comment.value().get_untracked(), Some(Ok(())))
            && let Some(f) = comment_form.get_untracked()
        {
            f.reset();
        }
        v
    });
    let note_status = Signal::derive(move || {
        if note_item.get() == Some(item_id) {
            set_note.value().get()
        } else {
            None
        }
    });
    let comment_status = Signal::derive(move || {
        if comment_item.get() == Some(item_id) {
            add_comment.value().get()
        } else {
            None
        }
    });
    let initial_unlink_v = links.unlink.version().get_untracked();
    let unlink_status = Signal::derive(move || {
        if links.unlink.version().get() > initial_unlink_v {
            links.unlink.value().get()
        } else {
            None
        }
    });
    let note_id = format!("note-{item_id}");
    let note_help = format!("note-{item_id}-help");
    let note_heading = format!("note-{item_id}-h");
    let comment_id = format!("comment-{item_id}");
    let comment_heading = format!("comment-{item_id}-h");

    view! {
        // Note, evidence and comments beside the linked findings, indented to
        // line up with the title column; one column on narrower screens.
        <div
            class="check-detail grid grid-cols-[minmax(0,2fr)_minmax(14rem,1fr)] gap-x-8 gap-y-6 border-t border-t-rule bg-ground pt-5 pr-4 pb-6 pl-[calc(8.5rem+var(--space-4)*2)] max-xl:grid-cols-[minmax(0,1fr)] max-xl:pl-4 max-md:px-3 max-md:pt-4 max-md:pb-5"
            id=id
        >
            <div class="flex min-w-0 flex-col gap-6">
                <section class=SECTION aria-labelledby=note_heading.clone()>
                    <h3 id=note_heading.clone()>"Testing note"</h3>
                    {if role.can_contribute() {
                        view! {
                            <ActionForm
                                action=set_note
                                attr:class="note-form"
                                on:submit=move |_| note_item.set(Some(item_id))
                            >
                                <input type="hidden" name="id" value=eid/>
                                <input type="hidden" name="item_id" value=item_id/>
                                <label class="sr-only" for=note_id.clone()>"Testing note"</label>
                                <textarea
                                    id=note_id.clone()
                                    name="note"
                                    rows="4"
                                    prop:value=item.note.clone()
                                    aria-describedby=note_help.clone()
                                    placeholder="Tried 40 invoice IDs across two accounts, all returned 403…"
                                >
                                    {item.note.clone()}
                                </textarea>
                                <p id=note_help.clone() class="help">
                                    "What you tested and how: inputs, accounts and what came back."
                                </p>
                                <div class="form-actions">
                                    <button
                                        class="btn"
                                        type="submit"
                                        disabled=move || set_note.pending().get()
                                        aria-busy=move || set_note.pending().get().to_string()
                                    >
                                        {move || if set_note.pending().get() { "Saving…" } else { "Save note" }}
                                    </button>
                                    {form_status(note_status, Some("Note saved."))}
                                </div>
                            </ActionForm>
                        }
                            .into_any()
                    } else if item.note.is_empty() {
                        view! { <p class="muted">"No note yet."</p> }.into_any()
                    } else {
                        view! { <p class=TYPED_TEXT>{item.note.clone()}</p> }.into_any()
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

                <section class=SECTION aria-labelledby=evidence_heading.clone()>
                    <h3 id=evidence_heading.clone()>"Evidence"</h3>
                    <Suspense fallback=Loading>
                        {move || Suspend::new(async move {
                            match evidence.await {
                                Err(e) => view! { <p class="form-error" role="alert">{err_text(&e)}</p> }.into_any(),
                                Ok(list) if list.is_empty() => {
                                    view! {
                                        <p class="muted">
                                            {if role.can_contribute() {
                                                "No evidence yet. Add a request and response, tool output or a screenshot that shows how this was tested."
                                            } else {
                                                "No evidence yet."
                                            }}
                                        </p>
                                    }
                                        .into_any()
                                }
                                Ok(list) => {
                                    view! {
                                        <ul class=BOXED_LIST>
                                            {list
                                                .into_iter()
                                                .map(|e| {
                                                    let from = e.finding.clone();
                                                    // Evidence that belongs to a finding is managed on that finding.
                                                    let removable = from.is_none() && role.can_manage();
                                                    let unlinkable = from.is_none() && role.can_contribute();
                                                    let others: Vec<String> = e
                                                        .evidence
                                                        .links_besides(EvidenceOwner::ChecklistItem(item_id))
                                                        .into_iter()
                                                        .map(|l| l.label.clone())
                                                        .collect();
                                                    view! {
                                                        <li class=RULE_ABOVE>
                                                            <details class="evidence-row open:px-3 open:pt-0 open:pb-3">
                                                                <summary class=EVIDENCE_SUMMARY>
                                                                    <span class="chip neutral">{e.evidence.kind.label()}</span>
                                                                    // Takes the action colour while the line is hovered.
                                                                    <span class="min-w-0 overflow-hidden font-[500] text-ellipsis whitespace-nowrap max-md:flex-[1_1_10rem] max-md:wrap-anywhere max-md:whitespace-normal group-[:hover]/summary:text-action">
                                                                        {e.evidence.title.clone()}
                                                                    </span>
                                                                    <span class="muted ml-auto max-w-[45%] min-w-0 overflow-hidden text-xs text-ellipsis whitespace-nowrap max-md:ml-0 max-md:basis-full max-md:whitespace-normal">
                                                                        {match (&from, others.as_slice()) {
                                                                            (Some((_, title)), _) => format!("From finding: {title}"),
                                                                            (None, []) => "On this item".to_owned(),
                                                                            (None, [one]) => format!("Also on {one}"),
                                                                            (None, many) => format!("Also on {} other places", many.len()),
                                                                        }}
                                                                    </span>
                                                                </summary>
                                                                {from
                                                                    .map(|(fid, _)| {
                                                                        view! {
                                                                            <a
                                                                                class="mb-2 inline-flex min-h-[24px] items-center py-[3px] text-sm pointer-coarse:min-h-[44px]"
                                                                                href=format!("/engagements/{eid}/findings/{fid}")>
                                                                                "Open the finding"
                                                                            </a>
                                                                        }
                                                                    })}
                                                                <EvidenceBlock
                                                                    evidence=e.evidence
                                                                    engagement=eid
                                                                    removable=removable
                                                                    remove=remove_evidence
                                                                    owner=EvidenceOwner::ChecklistItem(item_id)
                                                                    unlinkable=unlinkable
                                                                    redactable=role.can_contribute()
                                                                    pm=role.can_manage()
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
                    {form_status(unlink_status, None)}
                    {role
                        .can_contribute()
                        .then(|| {
                            view! {
                                <div class="evidence-add-row">
                                    <button
                                        type="button"
                                        class="btn add-evidence-toggle"
                                        aria-haspopup="dialog"
                                        on:click=move |_| {
                                            add_evidence.clear();
                                            adding.set(true);
                                        }
                                    >
                                        "Add evidence"
                                    </button>
                                    <Modal open=adding title="Add evidence" wide=true>
                                        <AddEvidence
                                            engagement=eid
                                            owner=EvidenceOwner::ChecklistItem(item_id)
                                            action=add_evidence
                                            in_modal=true
                                            open=adding
                                        />
                                    </Modal>
                                    <super::evidence::LinkExisting engagement=eid owner=EvidenceOwner::ChecklistItem(item_id)/>
                                </div>
                            }
                        })}
                </section>

                <section class=SECTION aria-labelledby=comment_heading.clone()>
                    <h3 id=comment_heading.clone()>"Comments"</h3>
                    <Suspense fallback=Loading>
                        {move || {
                            let me = me.clone();
                            Suspend::new(async move {
                                match comments.await {
                                    Err(e) => view! { <p class="form-error" role="alert">{err_text(&e)}</p> }.into_any(),
                                    Ok(list) if list.is_empty() => view! { <p class="muted">"No comments yet."</p> }.into_any(),
                                    Ok(list) => view! {
                                        <ul class="plain flex flex-col">
                                            {list
                                                .into_iter()
                                                .map(|c| {
                                                    let removable = role.can_manage() || (role.can_contribute() && c.author_id == me.id);
                                                    let delete_label = format!("Delete comment by {}", c.author);
                                                    view! {
                                                        <li class=format!("flex flex-col gap-1 px-0 py-3 first:pt-0 {RULE_ABOVE}")>
                                                            <div class="flex flex-wrap items-center gap-2 text-sm">
                                                                <strong>{c.author}</strong>
                                                                <span class="muted mono text-xs [font-variant-numeric:tabular-nums]">{c.created_at}</span>
                                                                {removable
                                                                    .then(|| {
                                                                        view! {
                                                                            <div class="comment-delete">
                                                                                <ConfirmDelete
                                                                                    label="Delete"
                                                                                    aria_label=delete_label
                                                                                    close_on=ok_version(delete_comment)
                                                                                    error=action_error(delete_comment)
                                                                                >
                                                                                    <ActionForm action=delete_comment>
                                                                                        <input type="hidden" name="id" value=eid/>
                                                                                        <input type="hidden" name="comment_id" value=c.id/>
                                                                                        <button
                                                                                            class="btn danger small"
                                                                                            type="submit"
                                                                                            disabled=move || delete_comment.pending().get()
                                                                                            aria-busy=move || delete_comment.pending().get().to_string()
                                                                                        >
                                                                                            {move || if delete_comment.pending().get() { "Deleting…" } else { "Delete comment" }}
                                                                                        </button>
                                                                                    </ActionForm>
                                                                                </ConfirmDelete>
                                                                            </div>
                                                                        }
                                                                    })}
                                                            </div>
                                                            <p class=TYPED_TEXT>{c.body}</p>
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
                    {role
                        .can_contribute()
                        .then(|| {
                            view! {
                                <ActionForm
                                    action=add_comment
                                    attr:class="note-form"
                                    node_ref=comment_form
                                    on:submit=move |_| comment_item.set(Some(item_id))
                                >
                                    <input type="hidden" name="id" value=eid/>
                                    <input type="hidden" name="item_id" value=item_id/>
                                    <label class="sr-only" for=comment_id.clone()>"New comment"</label>
                                    <textarea
                                        id=comment_id.clone()
                                        name="body"
                                        rows="2"
                                        required
                                        placeholder="Retested after the patch, still reproduces…"
                                    ></textarea>
                                    <div class="form-actions">
                                        <button
                                            class="btn"
                                            type="submit"
                                            disabled=move || add_comment.pending().get()
                                            aria-busy=move || add_comment.pending().get().to_string()
                                        >
                                            {move || if add_comment.pending().get() { "Posting…" } else { "Comment" }}
                                        </button>
                                        {form_status(comment_status, None)}
                                    </div>
                                </ActionForm>
                            }
                        })}
                </section>
            </div>

            <aside
                class=format!("{SECTION} rounded-base border border-rule bg-panel px-4 py-3 [align-self:start]")
                aria-label="Linked findings"
            >
                <h3>"Linked findings"</h3>
                {if linked.is_empty() {
                    view! {
                        <p class="muted">
                            {if role.can_contribute() {
                                "None. Link a finding to this item from the finding's checklist field."
                            } else {
                                "None."
                            }}
                        </p>
                    }
                        .into_any()
                } else {
                    view! {
                        <ul class="plain flex flex-col gap-2">
                            {linked
                                .into_iter()
                                .map(|f| {
                                    let evidence = f.evidence_count;
                                    view! {
                                        <li class="flex min-w-0 flex-wrap items-baseline gap-2 text-sm">
                                            <SeverityTag severity=f.severity/>
                                            <a class="min-w-0 wrap-anywhere" href=format!("/engagements/{eid}/findings/{}", f.id)>
                                                {f.title}
                                            </a>
                                            {if evidence > 0 {
                                                view! {
                                                    <span class="chip neutral ml-auto">{plural(evidence, "evidence", "evidence")}</span>
                                                }
                                                    .into_any()
                                            } else {
                                                view! { <span class="chip warn ml-auto">"No evidence yet"</span> }.into_any()
                                            }}
                                        </li>
                                    }
                                })
                                .collect_view()}
                        </ul>
                    }
                        .into_any()
                }}
                {role
                    .can_contribute()
                    .then(|| {
                        view! {
                            // A long label wraps and centres in the narrow column.
                            <a
                                class="btn small mt-2 self-start text-center wrap-anywhere whitespace-normal"
                                href=format!("/engagements/{eid}/findings?from_item={item_id}")
                            >
                                "New finding from this item"
                            </a>
                            <p class="help m-0">"Links the item and its evidence to the new finding."</p>
                        }
                    })}
            </aside>
        </div>
    }
}

/// PM-only: copy another checklist template onto this engagement, then show
/// its tab. Picking a template shows what it would add; only then can it be
/// added.
#[component]
fn AddChecklist(
    engagement: i64,
    action: ServerAction<AddChecklistToEngagement>,
    chosen: RwSignal<Option<String>>,
    open: RwSignal<bool>,
    /// Created by the page, not here: a resource made inside the page's
    /// `Suspend` gets a different id on the server and in the browser, and
    /// hydration fails.
    templates: Resource<Result<Vec<ChecklistTemplate>, ServerFnError>>,
    /// The template picked in the list, kept by the page for `preview`.
    picked: RwSignal<Option<i64>>,
    /// Created by the page too, for the same reason as `templates`.
    preview: TemplatePreviewResource,
) -> impl IntoView {
    let submitted_here = RwSignal::new(false);
    // How many items the picked template would add, once that is known.
    let to_add = Signal::derive(move || {
        picked.get()?;
        match preview.get() {
            Some(Ok(Some(p))) => Some(p.items.len()),
            _ => None,
        }
    });

    Effect::new(move |prev: Option<bool>| {
        let now = open.get();
        if prev == Some(true) && !now {
            submitted_here.set(false);
            picked.set(None);
            action.clear();
        }
        now
    });
    // Once an add succeeds, open the tab of the template that was picked.
    Effect::new(move |prev: Option<usize>| {
        let v = action.version().get();
        if prev.is_some_and(|p| p != v)
            && matches!(action.value().get_untracked(), Some(Ok(n)) if n > 0)
        {
            let picked = picked.get_untracked();
            let name = templates
                .get_untracked()
                .and_then(Result::ok)
                .and_then(|list| {
                    list.into_iter()
                        .find(|t| Some(t.id) == picked)
                        .map(|t| t.name)
                });
            if name.is_some() {
                chosen.set(name);
            }
        }
        v
    });
    let result = move || {
        if !submitted_here.get() {
            return None;
        }
        match action.value().get()? {
            Ok(0) => Some(
                view! { <p class="form-ok" role="status">"Every item in that checklist is already here."</p> }
                    .into_any(),
            ),
            Ok(n) => Some(
                view! { <p class="form-ok" role="status">{format!("Added {}.", item_count(n))}</p> }
                    .into_any(),
            ),
            Err(e) => Some(view! { <p class="form-error" role="alert">{err_text(&e)}</p> }.into_any()),
        }
    };
    let pick = move |ev: leptos::ev::Event| {
        submitted_here.set(false);
        picked.set(event_target_value(&ev).parse::<i64>().ok());
    };

    view! {
        <ActionForm action=action on:submit=move |_| submitted_here.set(true)>
            <input type="hidden" name="id" value=engagement/>
            <div class="field">
                <label for="add-template">"Checklist"</label>
                <Suspense fallback=|| {
                    view! {
                        <select id="add-template" name="template_id" disabled aria-describedby="add-template-help">
                            <option value="">"Loading…"</option>
                        </select>
                    }
                }>
                    {move || Suspend::new(async move {
                        match templates.await {
                            Err(e) => view! {
                                <select id="add-template" name="template_id" disabled aria-describedby="add-template-help">
                                    <option value="">"Could not load templates"</option>
                                </select>
                                <p class="form-error" role="alert">{err_text(&e)}</p>
                            }
                            .into_any(),
                            Ok(list) if list.is_empty() => view! {
                                <select id="add-template" name="template_id" disabled aria-describedby="add-template-help">
                                    <option value="">"No checklist templates available"</option>
                                </select>
                                <p class="help">"Ask an administrator to create a checklist template first."</p>
                            }
                            .into_any(),
                            Ok(list) => view! {
                                <select
                                    id="add-template"
                                    name="template_id"
                                    required
                                    aria-describedby="add-template-help"
                                    prop:value=move || picked.get().map(|t| t.to_string()).unwrap_or_default()
                                    on:change=pick
                                >
                                    <option value="">"Choose a checklist…"</option>
                                    {list
                                        .into_iter()
                                        .map(|t| {
                                            view! {
                                                <option value=t.id>
                                                    {format!("{} ({}, {})", t.name, t.engagement_type, item_count(t.item_count))}
                                                </option>
                                            }
                                        })
                                        .collect_view()}
                                </select>
                            }
                            .into_any(),
                        }
                    })}
                </Suspense>
                <p id="add-template-help" class="help">
                    "Pick one to see its items before anything is added. Items already on this engagement are skipped."
                </p>
            </div>
            <Transition fallback=|| view! { <p class="muted" role="status">"Loading the items…"</p> }>
                {move || Suspend::new(async move {
                    match preview.await {
                        Err(e) => view! { <p class="form-error" role="alert">{err_text(&e)}</p> }.into_any(),
                        Ok(None) => ().into_any(),
                        Ok(Some(p)) => view! { <TemplatePreviewList preview=p/> }.into_any(),
                    }
                })}
            </Transition>
            {result}
            <div class="modal-actions">
                <button type="button" class="btn" on:click=move |_| open.set(false)>
                    "Cancel"
                </button>
                <button
                    class="btn primary"
                    type="submit"
                    disabled=move || action.pending().get() || to_add.get().is_none_or(|n| n == 0)
                    aria-busy=move || action.pending().get().to_string()
                >
                    {move || {
                        if action.pending().get() {
                            "Adding…".to_owned()
                        } else {
                            match to_add.get() {
                                Some(n) if n > 0 => format!("Add {}", item_count(n as i64)),
                                _ => "Add checklist".to_owned(),
                            }
                        }
                    }}
                </button>
            </div>
        </ActionForm>
    }
}

/// The preview's items in their categories, in checklist order.
fn by_category(items: &[TemplateItem]) -> Vec<(String, Vec<TemplateItem>)> {
    let mut out: Vec<(String, Vec<TemplateItem>)> = Vec::new();
    for item in items {
        match out.iter_mut().find(|(c, _)| *c == item.category) {
            Some((_, list)) => list.push(item.clone()),
            None => out.push((item.category.clone(), vec![item.clone()])),
        }
    }
    out
}

/// One previewed item: ref, then title.
fn preview_item(item: TemplateItem) -> impl IntoView {
    view! {
        <li class=format!("{PREVIEW_ITEM} {RULE_ABOVE}")>
            <span class="mono min-w-0 wrap-anywhere text-ink-muted">{item.item_ref}</span>
            <span class="min-w-0 wrap-anywhere">{item.title}</span>
        </li>
    }
}

/// What a template would add, shown before it is added: how many items, in
/// which categories, the first few, and all of them on request.
#[component]
fn TemplatePreviewList(preview: TemplatePreview) -> impl IntoView {
    let total = preview.items.len();
    let skipped = preview.skipped;
    if total == 0 {
        return view! {
            <p class="form-ok" role="status">
                {if skipped == 0 {
                    "This checklist has no items, so there is nothing to add.".to_owned()
                } else {
                    format!(
                        "Nothing to add: all {} of this checklist are already on this engagement.",
                        item_count(skipped),
                    )
                }}
            </p>
        }
        .into_any();
    }
    let categories = by_category(&preview.items);
    let first: Vec<TemplateItem> = preview.items.iter().take(PREVIEW_FIRST).cloned().collect();
    let more = total > PREVIEW_FIRST;
    view! {
        <section class=SECTION aria-labelledby="add-preview-h">
            <h3 id="add-preview-h">"What will be added"</h3>
            <p class="m-0" role="status">
                <span class="num">{item_count(total as i64)}</span>
                " in "
                <span class="num">{plural(categories.len() as i64, "category", "categories")}</span>
                "."
                {(skipped > 0)
                    .then(|| format!(" {} already here will be skipped.", item_count(skipped)))}
            </p>
            <ul class="plain flex flex-wrap gap-1" aria-label="Categories">
                {categories
                    .iter()
                    .map(|(name, items)| {
                        view! {
                            <li class="chip neutral">
                                {name.clone()} " "
                                <span class="num">{items.len()}</span>
                            </li>
                        }
                    })
                    .collect_view()}
            </ul>
            <ul class=BOXED_LIST aria-label=if more { "First items" } else { "Items" }>
                {first.into_iter().map(preview_item).collect_view()}
            </ul>
            {more
                .then(|| {
                    view! {
                        <details>
                            <summary class="cursor-pointer py-1 text-sm">
                                {format!("Show all {}", item_count(total as i64))}
                            </summary>
                            <div class="mt-2 flex flex-col gap-3">
                                {categories
                                    .into_iter()
                                    .map(|(name, items)| {
                                        view! {
                                            <div class="flex flex-col gap-1">
                                                <h4 class="m-0 text-sm">{name}</h4>
                                                <ul class=BOXED_LIST>
                                                    {items.into_iter().map(preview_item).collect_view()}
                                                </ul>
                                            </div>
                                        }
                                    })
                                    .collect_view()}
                            </div>
                        </details>
                    }
                })}
        </section>
    }
    .into_any()
}
