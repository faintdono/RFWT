//! Time line: operation log entries, evidence added and changes to findings
//! in one sequence, newest first, for the engagement or for one asset.
//!
//! The filters and the position in the list live in the address only
//! (`?asset=3&person=Ann&kind=log&from=…&to=…&before=…`), so the page is
//! the same on the server and in the browser, every state can be linked to,
//! and "Load older" is a plain link.
//!
//! The page has two more views, also chosen in the address: `?view=technique`
//! groups the activity by ATT&CK tactic and technique, and `?view=path`
//! orders the assets by when they were first touched (`attack_views`). They
//! cover the whole engagement unless they are narrowed to a person or to a
//! range of days, with the same `person`, `from` and `to` in the address
//! (`?view=technique&person=Ann&from=…`); kind and asset are filters of the
//! sequence only. The two views keep their filters when you go from one to
//! the other.

use leptos::prelude::*;
use leptos_meta::Title;
use leptos_router::{components::Form, hooks::use_query_map};

use super::attack_views::{Narrowed, path_view, technique_view};
use super::filter_bar::{FilterBar, SavedViews};
use super::{Avatar, Loading, error_view, use_engagement, use_id, with_id};
use super::{PAGE_HEADER, PAGE_META, PAGE_TITLE};
use crate::{
    timeline_api::{
        TimelineEntry, TimelineKind, TimelinePage as Page, get_attack_views, get_timeline,
        get_timeline_options,
    },
    views_api::{build_query, with_query},
};

/// What the address asks for. Empty means "not set".
#[derive(Clone, Default, PartialEq)]
struct Asked {
    asset: String,
    person: String,
    kind: String,
    from: String,
    to: String,
    /// Where this page starts; not a filter, so never part of a saved view.
    before: String,
}

impl Asked {
    /// The filters as a query string, without the position.
    fn filters(&self) -> String {
        build_query([
            ("asset", self.asset.as_str()),
            ("person", self.person.as_str()),
            ("kind", self.kind.as_str()),
            ("from", self.from.as_str()),
            ("to", self.to.as_str()),
        ])
    }

    /// What the two views by technique and by asset are narrowed to.
    fn narrowed(&self) -> Narrowed {
        Narrowed {
            person: self.person.clone(),
            from: self.from.clone(),
            to: self.to.clone(),
        }
    }

    /// The same filters, starting at `before`.
    fn older(&self, before: &str) -> String {
        build_query([
            ("asset", self.asset.as_str()),
            ("person", self.person.as_str()),
            ("kind", self.kind.as_str()),
            ("from", self.from.as_str()),
            ("to", self.to.as_str()),
            ("before", before),
        ])
    }
}

/// Which view of the time line the address asks for.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum View {
    /// Everything in one sequence, newest first, with the filters.
    Sequence,
    /// By ATT&CK tactic and technique.
    Technique,
    /// The assets in the order they were first touched.
    Path,
}

impl View {
    const ALL: [View; 3] = [Self::Sequence, Self::Technique, Self::Path];

    /// Value of `view` in the address; the sequence has none.
    fn key(self) -> &'static str {
        match self {
            Self::Sequence => "",
            Self::Technique => "technique",
            Self::Path => "path",
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Sequence => "Sequence",
            Self::Technique => "By technique",
            Self::Path => "Attack path",
        }
    }

    /// The line under the page title.
    fn meta(self) -> &'static str {
        match self {
            Self::Sequence => {
                "Log entries, evidence and changes to findings in one sequence · newest first · times in UTC"
            }
            Self::Technique => {
                "Log entries, evidence and findings by ATT&CK tactic and technique · oldest first · times in UTC"
            }
            Self::Path => "The assets in the order they were first touched · times in UTC",
        }
    }

    /// An unknown value shows the sequence.
    fn from_key(key: &str) -> Self {
        Self::ALL
            .into_iter()
            .find(|v| v.key() == key)
            .unwrap_or(Self::Sequence)
    }
}

/// A link of the view bar; the view you are on is filled.
const VIEW_TAB: &str = "tab [text-decoration:none] aria-[current=page]:border-action aria-[current=page]:bg-action-soft aria-[current=page]:text-ink";

/// A labelled control in the filter bar.
const CONTROL_LABEL: &str =
    "inline-flex items-center gap-1.5 text-sm whitespace-nowrap text-ink-muted";
/// One entry: time, kind, then what happened. On narrow screens the text
/// goes under the other two.
const ENTRY: &str = "grid min-h-(--row-h) grid-cols-[4.5rem_6.5rem_minmax(0,1fr)] items-start gap-x-4 gap-y-1 px-4 py-2 not-first:border-t not-first:border-t-rule max-md:grid-cols-[auto_auto] max-md:[justify-content:start] max-md:gap-x-3 max-md:gap-y-2 max-md:px-3";
/// An entry that shows its day as well: the first column is wider.
const ENTRY_DATED: &str = "grid min-h-(--row-h) grid-cols-[9.5rem_6.5rem_minmax(0,1fr)] items-start gap-x-4 gap-y-1 px-4 py-2 not-first:border-t not-first:border-t-rule max-md:grid-cols-[auto_auto] max-md:[justify-content:start] max-md:gap-x-3 max-md:gap-y-2 max-md:px-3";
/// Who did what, on one wrapping line.
const ENTRY_TEXT: &str = "flex min-w-0 flex-wrap items-center gap-x-2 gap-y-1 wrap-anywhere max-md:col-span-full [&_.avatar]:flex-none";
/// The marks and links under the text.
const ENTRY_NOTES: &str = "col-3 flex min-w-0 flex-wrap items-center gap-x-3 gap-y-1 text-sm text-ink-muted max-md:col-span-full";

/// Where an entry's item lives, and what to call the link.
fn item_link(engagement: i64, e: &TimelineEntry) -> (String, &'static str) {
    let base = format!("/engagements/{engagement}");
    match (e.kind, e.finding) {
        (TimelineKind::Log, _) => (
            with_query(
                &format!("{base}/oplog"),
                &build_query([("entry", e.id.to_string().as_str())]),
            ),
            "Log entry",
        ),
        (_, Some(finding)) => (format!("{base}/findings/{finding}"), "Finding"),
        (TimelineKind::Evidence, None) if e.loose => (format!("{base}/unsorted"), "Unsorted"),
        (TimelineKind::Evidence, None) => (format!("{base}/checklist"), "Checklist"),
        // The finding was deleted or renamed since; the list is the nearest place.
        (TimelineKind::Finding, None) => (format!("{base}/findings"), "Findings"),
    }
}

/// One entry of the time line. `dated` shows the day before the time, for
/// lists that are not under a day heading; `note` is one more mark under
/// the text.
#[component]
pub(super) fn Entry(
    engagement: i64,
    entry: TimelineEntry,
    #[prop(optional)] dated: bool,
    #[prop(optional_no_strip)] note: Option<&'static str>,
) -> impl IntoView {
    let e = entry;
    let time = e.at.get(11..19).unwrap_or_default().to_owned();
    let time = if dated {
        format!("{} {time}", e.at.get(..10).unwrap_or_default())
    } else {
        time
    };
    let (href, link_text) = item_link(engagement, &e);
    let link_label = format!("{link_text}: {} at {time}", e.kind.label().to_lowercase());
    // A log entry linked to a finding gets that link as well.
    let finding = (e.kind == TimelineKind::Log)
        .then_some(e.finding)
        .flatten()
        .map(|f| format!("/engagements/{engagement}/findings/{f}"));
    let source = e.source.clone();
    let clock_note = e.clock_note.then(|| match &e.source {
        Some(name) => format!("Recorded out of order: the clock of {name} may have differed."),
        None => "Recorded out of order: the clock of this RFWT may have differed.".to_owned(),
    });
    view! {
        <li class=if dated { ENTRY_DATED } else { ENTRY }>
            <time class="mono muted pt-0.5 text-sm whitespace-nowrap tabular-nums" datetime=e.at.clone()>{time}</time>
            <span class="chip neutral [justify-self:start] whitespace-nowrap" data-kind=e.kind.key()>
                {e.kind.label()}
            </span>
            <p class=ENTRY_TEXT>
                <Avatar name=e.who.clone()/>
                <strong class="font-semibold">{e.who.clone()}</strong>
                {match e.kind {
                    TimelineKind::Log => {
                        view! {
                            <span class="muted">"ran"</span>
                            <code class="mono min-w-0 wrap-anywhere">{e.what.clone()}</code>
                            {(!e.detail.is_empty()).then(|| view! { <span class="muted wrap-anywhere">{e.detail.clone()}</span> })}
                        }
                            .into_any()
                    }
                    TimelineKind::Evidence => {
                        view! {
                            <span class="muted">"added evidence"</span>
                            <span class="min-w-0 wrap-anywhere">{e.what.clone()}</span>
                            <span class="muted">{e.detail.clone()}</span>
                        }
                            .into_any()
                    }
                    TimelineKind::Finding => view! { <span class="min-w-0 wrap-anywhere">{e.what.clone()}</span> }.into_any(),
                }}
            </p>
            <p class=ENTRY_NOTES>
                <a href=href aria-label=link_label>{link_text}</a>
                {finding.map(|href| view! { <a href=href>"Linked finding"</a> })}
                {source
                    .map(|name| {
                        view! {
                            <span class="tag" title="This entry came through a handoff from another RFWT">
                                "from "
                                {name}
                            </span>
                        }
                    })}
                {clock_note.map(|note| view! { <span>{note}</span> })}
                {note.map(|note| view! { <span class="tag">{note}</span> })}
            </p>
        </li>
    }
}

#[component]
pub fn TimelinePage() -> impl IntoView {
    let id = use_id("id");
    let engagement = use_engagement();
    let query = use_query_map();
    let asked = Memo::new(move |_| {
        let get = |name: &str| {
            query
                .with(|q| q.get(name))
                .map(|v| v.trim().to_owned())
                .unwrap_or_default()
        };
        Asked {
            // An asset is an id; anything else is ignored.
            asset: get("asset")
                .parse::<i64>()
                .map(|a| a.to_string())
                .unwrap_or_default(),
            person: get("person"),
            kind: get("kind"),
            from: get("from"),
            to: get("to"),
            before: get("before"),
        }
    });
    let shown = Memo::new(move |_| {
        View::from_key(query.with(|q| q.get("view")).unwrap_or_default().trim())
    });
    // Each view loads only what it shows; the other resource answers at once.
    let page = Resource::new(
        move || (id.get(), asked.get(), shown.get()),
        |(id, a, shown)| async move {
            if shown != View::Sequence {
                return Ok(Page::default());
            }
            with_id(id, move |id| {
                get_timeline(
                    id,
                    a.asset.parse().ok(),
                    a.person,
                    a.kind,
                    a.from,
                    a.to,
                    a.before,
                )
            })
            .await
        },
    );
    let attack = Resource::new(
        move || (id.get(), shown.get(), asked.with(Asked::narrowed)),
        |(id, shown, n)| async move {
            if shown == View::Sequence {
                return Ok(None);
            }
            with_id(id, move |id| get_attack_views(id, n.person, n.from, n.to))
                .await
                .map(Some)
        },
    );
    let options = Resource::new(move || id.get(), |id| with_id(id, get_timeline_options));
    let views = SavedViews::new("timeline");
    let current = Signal::derive(move || asked.with(Asked::filters));

    view! {
        <Suspense fallback=Loading>
            {move || Suspend::new(async move {
                let e = match engagement.await {
                    Ok(e) => e,
                    Err(err) => return error_view(err),
                };
                // Without the options the filters still work from a link.
                let options = options.await.unwrap_or_default();
                let eid = e.id;
                let path = format!("/engagements/{eid}/timeline");
                let path = StoredValue::new(path);
                let assets = StoredValue::new(options.assets.clone());
                // For the bar of the two other views.
                let people = options.people.clone();
                let asset_name = move || {
                    let asked = asked.with(|a| a.asset.clone());
                    assets.with_value(|list| {
                        list.iter()
                            .find(|(id, _)| id.to_string() == asked)
                            .map(|(_, name)| name.clone())
                    })
                };
                view! {
                    <Title text=crate::pages::title_text(format!("Time line | {} | RFWT", e.name))/>
                    <header class=PAGE_HEADER>
                        <div class=PAGE_TITLE>
                            <h1>"Time line"</h1>
                            <p class=PAGE_META>
                                {move || {
                                    asset_name()
                                        .map(|name| view! { "For the asset " <strong class="font-semibold text-ink">{name}</strong> " · " })
                                }}
                                {move || shown.get().meta()}
                            </p>
                        </div>
                    </header>
                    // Real links, so the bar works before the WASM loads.
                    <nav class="tabbar" aria-label="Views of the time line">
                        <div class="flex min-w-0 flex-wrap gap-2">
                            {View::ALL
                                .into_iter()
                                .map(|v| {
                                    // The two views by technique and by
                                    // asset share their filters, so going
                                    // from one to the other keeps them.
                                    let href = move || {
                                        let keep = v != View::Sequence && shown.get() != View::Sequence;
                                        let query = if keep {
                                            asked.with(|a| a.narrowed().query(v.key()))
                                        } else {
                                            build_query([("view", v.key())])
                                        };
                                        with_query(&path.get_value(), &query)
                                    };
                                    view! {
                                        <a
                                            class=VIEW_TAB
                                            href=href
                                            aria-current=move || (shown.get() == v).then_some("page")
                                        >
                                            {v.label()}
                                        </a>
                                    }
                                })
                                .collect_view()}
                        </div>
                    </nav>
                    // Kind and asset are filters of the sequence; the other
                    // two views have their own bar, with person and days.
                    <div hidden=move || shown.get() != View::Sequence>
                    <FilterBar views=views path=path.get_value() current=current label="Filter the time line">
                        <Form method="GET" action=path.get_value() attr:class="contents">
                            <select class="toolbar-select" name="kind" aria-label="Filter by kind">
                                <option value="">"Kind: All"</option>
                                {TimelineKind::ALL
                                    .into_iter()
                                    .map(|k| {
                                        view! {
                                            <option value=k.key() selected=move || asked.with(|a| a.kind == k.key())>
                                                {format!("Kind: {}", k.label())}
                                            </option>
                                        }
                                    })
                                    .collect_view()}
                            </select>
                            <select class="toolbar-select" name="person" aria-label="Filter by person">
                                <option value="">"Person: Anyone"</option>
                                {options
                                    .people
                                    .into_iter()
                                    .map(|name| {
                                        let this = name.clone();
                                        view! {
                                            <option value=name.clone() selected=move || asked.with(|a| a.person == this)>
                                                {name.clone()}
                                            </option>
                                        }
                                    })
                                    .collect_view()}
                            </select>
                            <select class="toolbar-select max-w-[16rem]" name="asset" aria-label="Filter by asset">
                                <option value="">"Asset: Any"</option>
                                {options
                                    .assets
                                    .into_iter()
                                    .map(|(asset, name)| {
                                        let this = asset.to_string();
                                        view! {
                                            <option value=asset selected=move || asked.with(|a| a.asset == this)>
                                                {name}
                                            </option>
                                        }
                                    })
                                    .collect_view()}
                            </select>
                            <label class=CONTROL_LABEL>
                                "From"
                                <input
                                    class="toolbar-select"
                                    type="date"
                                    name="from"
                                    value=move || asked.with(|a| a.from.clone())
                                    prop:value=move || asked.with(|a| a.from.clone())
                                />
                            </label>
                            <label class=CONTROL_LABEL>
                                "To"
                                <input
                                    class="toolbar-select"
                                    type="date"
                                    name="to"
                                    value=move || asked.with(|a| a.to.clone())
                                    prop:value=move || asked.with(|a| a.to.clone())
                                />
                            </label>
                            <button class="btn small" type="submit">"Apply"</button>
                        </Form>
                    </FilterBar>
                    </div>
                    <div hidden=move || shown.get() == View::Sequence>
                        <div class="toolbar" role="search" aria-label="Filter this view">
                            <Form method="GET" action=path.get_value() attr:class="contents">
                                <input type="hidden" name="view" value=move || shown.get().key()/>
                                <select class="toolbar-select" name="person" aria-label="Filter by person">
                                    <option value="">"Person: Anyone"</option>
                                    {people
                                        .into_iter()
                                        .map(|name| {
                                            let this = name.clone();
                                            view! {
                                                <option value=name.clone() selected=move || asked.with(|a| a.person == this)>
                                                    {name.clone()}
                                                </option>
                                            }
                                        })
                                        .collect_view()}
                                </select>
                                <label class=CONTROL_LABEL>
                                    "From"
                                    <input
                                        class="toolbar-select"
                                        type="date"
                                        name="from"
                                        value=move || asked.with(|a| a.from.clone())
                                        prop:value=move || asked.with(|a| a.from.clone())
                                    />
                                </label>
                                <label class=CONTROL_LABEL>
                                    "To"
                                    <input
                                        class="toolbar-select"
                                        type="date"
                                        name="to"
                                        value=move || asked.with(|a| a.to.clone())
                                        prop:value=move || asked.with(|a| a.to.clone())
                                    />
                                </label>
                                <button class="btn small" type="submit">"Apply"</button>
                            </Form>
                            <div class="ml-auto flex flex-wrap items-center gap-2">
                                <Show when=move || asked.with(|a| a.narrowed().is_on())>
                                    <a
                                        class="btn small"
                                        href=move || {
                                            with_query(&path.get_value(), &build_query([("view", shown.get().key())]))
                                        }
                                        rel="external"
                                    >
                                        "Clear"
                                        <span class="sr-only">" all filters"</span>
                                    </a>
                                </Show>
                            </div>
                        </div>
                    </div>
                    <Transition fallback=Loading>
                        {move || Suspend::new(async move {
                            // Both are awaited so that either one changing
                            // draws this part again.
                            let (page, attack) = (page.await, attack.await);
                            let narrowed = asked.with_untracked(Asked::narrowed);
                            match (shown.get_untracked(), attack) {
                                (View::Sequence, _) => {}
                                (_, Err(err)) => return error_view(err),
                                (View::Technique, Ok(Some(views))) => {
                                    return technique_view(eid, views.by_technique, narrowed);
                                }
                                (_, Ok(Some(views))) => return path_view(eid, views.path, narrowed),
                                // The address changed while this was drawn;
                                // the resources follow and draw it again.
                                (_, Ok(None)) => return ().into_any(),
                            }
                            let page = match page {
                                Ok(p) => p,
                                Err(err) => return error_view(err),
                            };
                            let asked = asked.get_untracked();
                            let path = path.get_value();
                            let filtered = !asked.filters().is_empty();
                            let paged = !asked.before.is_empty();
                            let newest = with_query(&path, &asked.filters());
                            if page.entries.is_empty() {
                                return view! {
                                    <div class="empty">
                                        {if paged {
                                            view! {
                                                <h2>"Nothing older"</h2>
                                                <p class="muted">"This is the start of the time line."</p>
                                                <a class="btn" href=newest>"Back to the newest"</a>
                                            }
                                                .into_any()
                                        } else if filtered {
                                            view! {
                                                <h2>"Nothing matches"</h2>
                                                <p class="muted">"No log entry, evidence or finding change matches these filters."</p>
                                                <a class="btn" href=path.clone() rel="external">"Show everything"</a>
                                            }
                                                .into_any()
                                        } else {
                                            view! {
                                                <h2>"Nothing on the time line yet"</h2>
                                                <p class="muted">
                                                    "Actions logged, evidence added and changes to findings appear here in the order they happened."
                                                </p>
                                            }
                                                .into_any()
                                        }}
                                    </div>
                                }
                                    .into_any();
                            }
                            let count = page.entries.len();
                            // Group by UTC day (the first 10 characters of an ISO timestamp).
                            let mut days: Vec<(String, Vec<TimelineEntry>)> = Vec::new();
                            for entry in page.entries {
                                let day = entry.at.get(..10).unwrap_or_default().to_owned();
                                match days.last_mut() {
                                    Some((d, list)) if *d == day => list.push(entry),
                                    _ => days.push((day, vec![entry])),
                                }
                            }
                            let older = page.older.map(|before| with_query(&path, &asked.older(&before)));
                            view! {
                                <p class="mb-3 flex flex-wrap items-center gap-x-3 gap-y-1 text-sm text-ink-muted tabular-nums" role="status">
                                    <span>
                                        <span class="num">{count}</span>
                                        {if count == 1 { " entry" } else { " entries" }}
                                        {if paged { ", older than the page before" } else { ", newest first" }}
                                    </span>
                                    {paged.then(|| view! { <a href=newest.clone()>"Back to the newest"</a> })}
                                </p>
                                {days
                                    .into_iter()
                                    .map(|(day, entries)| {
                                        let heading = format!("timeline-day-{day}");
                                        view! {
                                            <section class="mb-6" aria-labelledby=heading.clone()>
                                                <h2 class="mono mb-2 text-md font-medium text-ink-muted tabular-nums" id=heading.clone()>
                                                    {day.clone()}
                                                    <span class="sr-only">" UTC"</span>
                                                </h2>
                                                <ol class="plain rounded-base border border-rule bg-panel">
                                                    {entries
                                                        .into_iter()
                                                        .map(|entry| view! { <Entry engagement=eid entry=entry/> })
                                                        .collect_view()}
                                                </ol>
                                            </section>
                                        }
                                    })
                                    .collect_view()}
                                {older.map(|href| view! { <a class="btn self-start" href=href>"Load older"</a> })}
                            }
                                .into_any()
                        })}
                    </Transition>
                }
                    .into_any()
            })}
        </Suspense>
    }
}
