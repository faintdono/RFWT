//! Engagement activity log: the chain-of-custody record, newest first.

use leptos::prelude::*;
use leptos_meta::Title;

use super::{
    Avatar, ConfirmDelete, Loading, action_error, err_text, error_view, form_status, ok_version,
    use_engagement, use_id, with_id,
};
use super::{PAGE_ACTIONS, PAGE_HEADER, PAGE_META, PAGE_TITLE};
use crate::{
    api::{PurgeDeleted, RestoreDeleted, list_activity, list_deleted},
    model::{ActivityEntry, DeletedItem},
};

/// Filter chips: label and the action prefixes it covers.
const FILTERS: [(&str, &[&str]); 8] = [
    ("All", &[]),
    ("Evidence", &["evidence."]),
    ("Findings", &["finding."]),
    ("Checklist", &["checklist."]),
    ("Operation log", &["oplog."]),
    ("Cleanup", &["cleanup."]),
    ("Team", &["member.", "engagement."]),
    ("Exports", &["export."]),
];

/// Short category label shown beside each entry (text, not color alone).
fn category(action: &str) -> &'static str {
    match action.split('.').next().unwrap_or_default() {
        "evidence" => "Evidence",
        "finding" => "Finding",
        "checklist" => "Checklist",
        "member" => "Team",
        "engagement" => "Engagement",
        "export" => "Export",
        "oplog" => "Operation log",
        "cleanup" => "Cleanup",
        "scope" => "Scope",
        "asset" => "Asset",
        "import" => "Import",
        _ => "Other",
    }
}

const PAGE: usize = 100;

#[component]
pub fn ActivityPage() -> impl IntoView {
    let id = use_id("id");
    let engagement = use_engagement();
    let restore = ServerAction::<RestoreDeleted>::new();
    let purge = ServerAction::<PurgeDeleted>::new();
    let first = Resource::new(
        move || (id.get(), restore.version().get(), purge.version().get()),
        |(id, ..)| with_id(id, |id| list_activity(id, None)),
    );
    let deleted = Resource::new(
        move || (id.get(), restore.version().get(), purge.version().get()),
        |(id, ..)| with_id(id, list_deleted),
    );
    // Older pages appended by "Load older".
    let older = RwSignal::new(Vec::<ActivityEntry>::new());
    let more = RwSignal::new(true);
    let loading_more = RwSignal::new(false);
    let load_error = RwSignal::new(None::<String>);
    let filter = RwSignal::new(0usize);
    super::url_filter(
        "show",
        move || match filter.get() {
            0 => String::new(),
            i => FILTERS[i].0.to_owned(),
        },
        move |v| filter.set(FILTERS.iter().position(|f| f.0 == v).unwrap_or(0)),
    );
    let load_seq = RwSignal::new(0usize);
    Effect::new(move |prev: Option<Option<i64>>| {
        let now = id.get();
        if prev.is_some_and(|p| p != now) {
            load_seq.update(|s| *s = s.wrapping_add(1));
            older.set(Vec::new());
            more.set(true);
            loading_more.set(false);
            load_error.set(None);
            filter.set(0);
        }
        now
    });

    view! {
        <Suspense fallback=Loading>
            {move || Suspend::new(async move {
                let (e, first) = match (engagement.await, first.await) {
                    (Ok(e), Ok(f)) => (e, f),
                    (Err(err), _) | (_, Err(err)) => return error_view(err),
                };
                let eid = e.id;
                more.set(first.len() >= PAGE);
                let first = StoredValue::new(first);
                let total_loaded = move || first.with_value(Vec::len) + older.with(Vec::len);
                let all = move || {
                    let mut v = first.get_value();
                    v.extend(older.get());
                    v
                };
                let load_older = move |_| {
                    let Some(oldest) = all().last().map(|e| e.id) else { return };
                    let seq = load_seq.get_untracked();
                    loading_more.set(true);
                    leptos::task::spawn_local(async move {
                        let res = list_activity(eid, Some(oldest)).await;
                        if load_seq.get_untracked() != seq {
                            return;
                        }
                        match res {
                            Ok(page) => {
                                if page.len() < PAGE {
                                    more.set(false);
                                }
                                older.update(|o| o.extend(page));
                                load_error.set(None);
                            }
                            Err(err) => load_error.set(Some(err_text(&err))),
                        }
                        loading_more.set(false);
                    });
                };
                view! {
                    <Title text=format!("Activity | {} | RFWT", e.name)/>
                    <header class=PAGE_HEADER>
                        <div class=PAGE_TITLE>
                            <h1>"Activity"</h1>
                            <p class=PAGE_META>
                                <span class="num">{total_loaded}</span>
                                {move || if total_loaded() == 1 { " entry" } else { " entries" }}
                                {move || if more.get() { " loaded" } else { "" }}
                                " · times in UTC · append-only: entries can't be edited or deleted"
                            </p>
                        </div>
                        <div class=PAGE_ACTIONS>
                            <a class="btn" href=format!("/engagements/{eid}/activity/csv") download="">
                                "Download CSV"
                            </a>
                        </div>
                    </header>
                    <DeletedItems items=deleted restore=restore purge=purge/>
                    <div class="mb-6 flex flex-wrap gap-2" role="group" aria-label="Filter activity">
                        {FILTERS
                            .iter()
                            .enumerate()
                            .map(|(i, (label, _))| {
                                view! {
                                    <button
                                        type="button"
                                        class="chip"
                                        aria-pressed=move || (filter.get() == i).to_string()
                                        on:click=move |_| filter.set(i)
                                    >
                                        {*label}
                                    </button>
                                }
                            })
                            .collect_view()}
                    </div>
                    {move || {
                        let active_filter = filter.get();
                        let prefixes = FILTERS[active_filter].1;
                        let shown: Vec<ActivityEntry> = all()
                            .into_iter()
                            .filter(|e| prefixes.is_empty() || prefixes.iter().any(|p| e.action.starts_with(p)))
                            .collect();
                        if shown.is_empty() {
                            if active_filter != 0 && total_loaded() > 0 {
                                return view! {
                                    <div class="empty">
                                        <h2>"No matching activity"</h2>
                                        <p class="muted">"None of the loaded entries match this filter."</p>
                                        <button type="button" class="btn" on:click=move |_| filter.set(0)>
                                            "Show all"
                                        </button>
                                    </div>
                                }
                                    .into_any();
                            }
                            return view! {
                                <div class="empty">
                                    <h2>"Nothing here yet"</h2>
                                    <p class="muted">"Changes to this engagement appear here as people work."</p>
                                </div>
                            }
                                .into_any();
                        }
                        // Group by UTC day (the first 10 characters of an ISO timestamp).
                        let mut days: Vec<(String, Vec<ActivityEntry>)> = Vec::new();
                        for entry in shown {
                            let day = entry.at.get(..10).unwrap_or_default().to_owned();
                            match days.last_mut() {
                                Some((d, list)) if *d == day => list.push(entry),
                                _ => days.push((day, vec![entry])),
                            }
                        }
                        days.into_iter()
                            .map(|(day, entries)| {
                                view! {
                                    <section class="mb-6" aria-labelledby=format!("activity-day-{day}")>
                                        <h2 class="mono mb-2 text-md font-medium text-ink-muted tabular-nums" id=format!("activity-day-{day}")>
                                            {day.clone()}
                                            <span class="sr-only">" UTC"</span>
                                        </h2>
                                        <ol class="plain rounded-base border border-rule bg-panel">
                                            {entries
                                                .into_iter()
                                                .map(|e| {
                                                    let time = e.at.get(11..19).unwrap_or_default().to_owned();
                                                    // Lines after the first are the kept record of a removed item.
                                                    let (sentence, record) = match e.summary.split_once('\n') {
                                                        Some((s, r)) => (s.to_owned(), Some(r.to_owned())),
                                                        None => (e.summary, None),
                                                    };
                                                    view! {
                                                        // Time, category and sentence in one row with a rule between rows.
                                                        // On narrow screens the sentence goes under the other two.
                                                        <li class="grid min-h-(--row-h) grid-cols-[4.5rem_7.5rem_minmax(0,1fr)] items-center gap-x-4 gap-y-1 px-4 py-2 not-first:border-t not-first:border-t-rule max-md:grid-cols-[auto_auto] max-md:[justify-content:start] max-md:gap-x-3 max-md:gap-y-2 max-md:px-3">
                                                            <time class="mono muted text-sm tabular-nums" datetime=e.at.clone()>{time}</time>
                                                            <span class="chip neutral [justify-self:start] whitespace-nowrap" data-kind=category(&e.action)>
                                                                {category(&e.action)}
                                                            </span>
                                                            <p class="flex max-w-[80ch] min-w-0 items-center gap-2 wrap-anywhere max-md:col-span-full [&_.avatar]:flex-none">
                                                                <Avatar name=e.actor.clone()/>
                                                                <span>
                                                                    <strong class="font-semibold">{e.actor}</strong>
                                                                    " "
                                                                    {sentence}
                                                                </span>
                                                            </p>
                                                            {record.map(|r| {
                                                                view! {
                                                                    <details class="oplog-output col-3 min-w-0 max-md:col-span-full">
                                                                        <summary>"Removed entry"</summary>
                                                                        <pre class="code">{r}</pre>
                                                                    </details>
                                                                }
                                                            })}
                                                        </li>
                                                    }
                                                })
                                                .collect_view()}
                                        </ol>
                                    </section>
                                }
                            })
                            .collect_view()
                            .into_any()
                    }}
                    {move || load_error.get().map(|e| view! { <p class="form-error" role="alert">{e}</p> })}
                    <Show when=move || more.get()>
                        <button
                            type="button"
                            class="btn self-start"
                            on:click=load_older
                            disabled=move || loading_more.get()
                            aria-busy=move || loading_more.get().to_string()
                        >
                            {move || if loading_more.get() { "Loading older entries…" } else { "Load older" }}
                        </button>
                    </Show>
                }
                    .into_any()
            })}
        </Suspense>
    }
}

/// Deleted findings and evidence, for PMs. Absent when there is nothing to restore.
#[component]
fn DeletedItems(
    items: Resource<Result<Vec<DeletedItem>, ServerFnError>>,
    restore: ServerAction<RestoreDeleted>,
    purge: ServerAction<PurgeDeleted>,
) -> impl IntoView {
    let id = use_id("id");
    view! {
        <Transition>
            {move || Suspend::new(async move {
                let (Ok(list), Some(eid)) = (items.await, id.get_untracked()) else {
                    return None;
                };
                (!list.is_empty())
                    .then(|| {
                        view! {
                            <section class="section panel-static" aria-labelledby="deleted-h">
                                <h2 id="deleted-h">"Recently deleted"</h2>
                                {form_status(restore.value(), None)}
                                <ul class="plain">
                                    {list
                                        .into_iter()
                                        .map(|item| {
                                            let label = format!("{} {}", item.kind, item.title);
                                            let restore_label = format!("Restore {label}");
                                            let purge_label = format!("Remove {label} for good");
                                            view! {
                                                <li class="flex flex-wrap items-center gap-x-3 gap-y-2 py-2">
                                                    <span class="chip neutral">{item.kind}</span>
                                                    <span class="min-w-[12rem] flex-1 wrap-anywhere">{item.title}</span>
                                                    <time class="mono muted" datetime=item.deleted_at.clone()>
                                                        {item.deleted_at.get(..16).unwrap_or_default().replace('T', " ")}
                                                    </time>
                                                    <ActionForm action=restore>
                                                        <input type="hidden" name="id" value=eid/>
                                                        <input type="hidden" name="item_id" value=item.id/>
                                                        <button class="btn small" type="submit" aria-label=restore_label>
                                                            "Restore"
                                                        </button>
                                                    </ActionForm>
                                                    <ConfirmDelete
                                                        label="Remove for good"
                                                        aria_label=purge_label
                                                        close_on=ok_version(purge)
                                                        error=action_error(purge)
                                                    >
                                                        <ActionForm action=purge>
                                                            <input type="hidden" name="id" value=eid/>
                                                            <input type="hidden" name="item_id" value=item.id/>
                                                            <p class="help">"This cannot be undone."</p>
                                                            <button class="btn danger small" type="submit">"Remove for good"</button>
                                                        </ActionForm>
                                                    </ConfirmDelete>
                                                </li>
                                            }
                                        })
                                        .collect_view()}
                                </ul>
                            </section>
                        }
                    })
            })}
        </Transition>
    }
}
