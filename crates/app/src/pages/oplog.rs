//! Operation log: one entry per action taken against the target.

use leptos::prelude::*;
use leptos_meta::Title;

use super::c2::ImportC2;
use super::filter_bar::{FilterBar, SavedViews};
use super::scan::ImportScan;
use super::{
    Avatar, ConfirmDelete, Loading, action_error, error_view, findings::ok_trigger, form_status,
    modal::Modal, ok_version, use_engagement, use_id, with_id,
};
use super::{PAGE_ACTIONS, PAGE_HEADER, PAGE_META, PAGE_TITLE};
use crate::assets_api::get_asset_matches;
use crate::scope_api::get_scope;
use crate::views_api::build_query;
use crate::{
    api::*,
    model::{CurrentUser, FindingSummary, OplogEntry, Role, ScopeVerdict, Taxonomy},
};

/// Entries rendered at once; a long engagement has thousands.
const PAGE: usize = 100;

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

/// The filters beside the text search: one operator, a range of days (UTC,
/// both included) and, from a link on the time line, one entry.
#[derive(Clone, Default, PartialEq)]
struct Narrow {
    person: String,
    from: String,
    to: String,
    entry: String,
}

impl Narrow {
    fn shows(&self, e: &OplogEntry) -> bool {
        // The first ten characters of an ISO time are its day.
        let day = e.at.get(..10).unwrap_or_default();
        (self.person.is_empty() || e.operator == self.person)
            && (self.from.is_empty() || day >= self.from.as_str())
            && (self.to.is_empty() || day <= self.to.as_str())
            && (self.entry.is_empty() || e.id.to_string() == self.entry)
    }
}

/// A day picker in the filter bar, with its label in front.
const DATE_LABEL: &str =
    "inline-flex items-center gap-1.5 text-sm whitespace-nowrap text-ink-muted";

#[component]
pub fn OplogPage() -> impl IntoView {
    let id = use_id("id");
    let live = super::live::use_live(id);
    let engagement = use_engagement();
    let add = ServerAction::<AddOplogEntry>::new();
    let remove = ServerAction::<DeleteOplogEntry>::new();
    let ok_add = ok_trigger(add);
    let ok_remove = ok_trigger(remove);
    let importing = RwSignal::new(false);
    let importing_c2 = RwSignal::new(false);
    let imported = RwSignal::new(0_usize);
    let entries = Resource::new(
        move || {
            (
                id.get(),
                ok_add.get(),
                ok_remove.get(),
                imported.get(),
                live.tick(),
            )
        },
        |(id, ..)| with_id(id, list_oplog),
    );
    let findings = Resource::new(move || id.get(), |id| with_id(id, list_findings));
    let roe = Resource::new(
        move || {
            (
                id.get(),
                ok_add.get(),
                ok_remove.get(),
                imported.get(),
                live.tick(),
            )
        },
        |(id, ..)| with_id(id, get_scope),
    );
    // Also on every change someone made (the live tick): the rows are drawn
    // again then, and must show the asset links as they now are.
    let asset_matches = Resource::new(
        move || {
            (
                id.get(),
                ok_add.get(),
                ok_remove.get(),
                imported.get(),
                live.tick(),
            )
        },
        |(id, ..)| with_id(id, get_asset_matches),
    );
    let query = RwSignal::new(String::new());
    super::url_filter("q", move || query.get(), move |v| query.set(v));
    // ATT&CK technique id (or name) of the entries, matched in the browser.
    let tax_filter = RwSignal::new(String::new());
    super::url_filter("tax", move || tax_filter.get(), move |v| tax_filter.set(v));
    let person = RwSignal::new(String::new());
    super::url_filter("person", move || person.get(), move |v| person.set(v));
    let from = RwSignal::new(String::new());
    super::url_filter("from", move || from.get(), move |v| from.set(v));
    let to = RwSignal::new(String::new());
    super::url_filter("to", move || to.get(), move |v| to.set(v));
    // One entry by id: where a link from the time line lands.
    let entry = RwSignal::new(String::new());
    super::url_filter("entry", move || entry.get(), move |v| entry.set(v));
    let narrow = Memo::new(move |_| Narrow {
        person: person.get(),
        from: from.get(),
        to: to.get(),
        entry: entry.get(),
    });
    // Saved views and the filters as they stand in the address.
    let views = SavedViews::new("oplog");
    let current = Signal::derive(move || {
        build_query([
            ("q", query.get().trim()),
            ("tax", tax_filter.get().trim()),
            ("person", person.get().as_str()),
            ("from", from.get().as_str()),
            ("to", to.get().as_str()),
            ("entry", entry.get().as_str()),
        ])
    });
    let taxonomy = Resource::new(
        move || (id.get(), ok_add.get(), ok_remove.get(), imported.get()),
        |(id, ..)| with_id(id, crate::taxonomy_api::get_taxonomy),
    );
    // Newest entries first on screen; older ones on request.
    let shown_limit = RwSignal::new(PAGE);
    let adding = RwSignal::new(false);
    Effect::new(move |prev: Option<Option<i64>>| {
        let cur = id.get();
        if prev.is_some_and(|p| p != cur) {
            query.set(String::new());
            tax_filter.set(String::new());
            person.set(String::new());
            from.set(String::new());
            to.set(String::new());
            entry.set(String::new());
            adding.set(false);
            add.clear();
            remove.clear();
        }
        cur
    });
    // A logged entry closes the modal; the new row shows the result.
    Effect::new(move |prev: Option<usize>| {
        let v = add.version().get();
        if prev.is_some_and(|p| p != v) && matches!(add.value().get_untracked(), Some(Ok(()))) {
            adding.set(false);
        }
        v
    });

    view! {
        <super::live::LiveNote live=live/>
        // Outer Transition awaits engagement & findings; the OplogForm modal sits
        // outside the inner entries Transition so errors never wipe form inputs.
        <Transition fallback=Loading>
            {move || Suspend::new(async move {
                let (e, findings) = match (engagement.await, findings.await) {
                    (Ok(e), Ok(f)) => (e, f),
                    (Err(err), _) | (_, Err(err)) => return error_view(err),
                };
                let eid = e.id;
                let role = e.role;
                let ename = e.name.clone();
                let can_log = role.can_contribute();
                // Evidence counts of the findings entries can link to (already loaded for the form).
                let evidence_counts = StoredValue::new(
                    findings
                        .iter()
                        .map(|f| (f.id, f.evidence_count))
                        .collect::<Vec<(i64, i64)>>(),
                );
                let findings_for_modal = StoredValue::new(findings);
                view! {
                    <Transition fallback=Loading>
                        {move || {
                            let ename = ename.clone();
                            Suspend::new(async move {
                                let list = match entries.await {
                                    Ok(l) => l,
                                    Err(err) => return error_view(err),
                                };
                                let scope_flags = StoredValue::new(roe.await.unwrap_or_default().oplog);
                                let asset_matches = asset_matches.await.unwrap_or_default();
                                let asset_links = StoredValue::new(asset_matches.oplog_links);
                                let all_assets = StoredValue::new(asset_matches.all);
                                let asset_chips = StoredValue::new(asset_matches.oplog);
                                // None when the lookup failed: the rows then show no ids and offer no editor.
                                let tags = StoredValue::new(taxonomy.await.map(|t| t.oplog).ok());
                                let tags_of = move |entry: i64| {
                                    tags.with_value(|t| {
                                        t.as_ref().map(|t| {
                                            t.iter()
                                                .find(|(id, _)| *id == entry)
                                                .map(|(_, x)| x.clone())
                                                .unwrap_or_default()
                                        })
                                    })
                                };
                                let shows = move |e: &OplogEntry, q: &str, tax: &str, narrow: &Narrow| {
                                    narrow.shows(e)
                                        && matches(e, q)
                                        && super::taxonomy::tags_match(tags_of(e.id).as_ref(), tax)
                                };
                                // Everyone who logged an entry, for the person filter.
                                let mut operators: Vec<String> = list.iter().map(|e| e.operator.clone()).collect();
                                operators.sort_by_key(|o| o.to_lowercase());
                                operators.dedup();
                                let empty = list.is_empty();
                                let total = list.len();
                                let list = StoredValue::new(list);
                                view! {
                                    <Title text=crate::pages::title_text(format!("Operation log | {ename} | RFWT"))/>
                                    <header class=PAGE_HEADER>
                                        <div class=PAGE_TITLE>
                                            <h1>"Operation log"</h1>
                                            <p class=PAGE_META>
                                                <span class="num">{total}</span>
                                                {if total == 1 { " entry" } else { " entries" }}
                                                " · times in UTC"
                                            </p>
                                        </div>
                                        {(!empty || can_log)
                                            .then(|| {
                                                view! {
                                                    <div class=PAGE_ACTIONS>
                                                        {(!empty)
                                                            .then(|| {
                                                                view! {
                                                                    <a class="btn" href=format!("/engagements/{eid}/oplog/csv") download="">
                                                                        "Download CSV"
                                                                    </a>
                                                                }
                                                            })}
                                                        {can_log.then(|| view! {
                                                            <button type="button" class="btn" aria-haspopup="dialog" on:click=move |_| importing.set(true)>
                                                                "Import scan"
                                                            </button>
                                                        })}
                                                        {can_log.then(|| view! {
                                                            <button type="button" class="btn" aria-haspopup="dialog" on:click=move |_| importing_c2.set(true)>
                                                                "Import C2 log"
                                                            </button>
                                                        })}
                                                        {can_log
                                                            .then(|| {
                                                                view! {
                                                                    <button
                                                                        type="button"
                                                                        id="oplog-add-toggle"
                                                                        class="btn primary"
                                                                        aria-haspopup="dialog"
                                                                        on:click=move |_| adding.set(true)
                                                                    >
                                                                        "Log an action"
                                                                    </button>
                                                                }
                                                            })}
                                                    </div>
                                                }
                                            })}
                                    </header>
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
                                                {can_log
                                                    .then(|| {
                                                        view! {
                                                            <button
                                                                type="button"
                                                                class="btn primary"
                                                                aria-haspopup="dialog"
                                                                on:click=move |_| adding.set(true)
                                                            >
                                                                "Log an action"
                                                            </button>
                                                        }
                                                    })}
                                            </div>
                                        }
                                            .into_any()
                                    } else {
                                        view! {
                                            <FilterBar
                                                views=views
                                                path=format!("/engagements/{eid}/oplog")
                                                current=current
                                                label="Filter operation log"
                                                count=Signal::derive(move || {
                                                    let (q, tax, narrow) = (query.get(), tax_filter.get(), narrow.get());
                                                    let n = list.with_value(|l| l.iter().filter(|e| shows(e, &q, &tax, &narrow)).count());
                                                    format!("Showing {n} of {total}")
                                                })
                                            >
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
                                                <super::taxonomy::TaxonomyFilter value=tax_filter label="ATT&CK technique…"/>
                                                <select
                                                    class="toolbar-select"
                                                    aria-label="Filter by person"
                                                    prop:value=move || person.get()
                                                    on:change=move |ev| person.set(event_target_value(&ev))
                                                >
                                                    <option value="">"Person: Anyone"</option>
                                                    {operators
                                                        .into_iter()
                                                        .map(|o| {
                                                            let name = o.clone();
                                                            view! {
                                                                <option value=o.clone() selected=move || person.with(|p| *p == name)>
                                                                    {o.clone()}
                                                                </option>
                                                            }
                                                        })
                                                        .collect_view()}
                                                </select>
                                                <label class=DATE_LABEL>
                                                    "From"
                                                    <input
                                                        class="toolbar-select"
                                                        type="date"
                                                        value=move || from.get()
                                                        prop:value=move || from.get()
                                                        on:change=move |ev| from.set(event_target_value(&ev))
                                                    />
                                                </label>
                                                <label class=DATE_LABEL>
                                                    "To"
                                                    <input
                                                        class="toolbar-select"
                                                        type="date"
                                                        value=move || to.get()
                                                        prop:value=move || to.get()
                                                        on:change=move |ev| to.set(event_target_value(&ev))
                                                    />
                                                </label>
                                                <Show when=move || !entry.with(String::is_empty)>
                                                    <span class="chip action">"One entry, from a link"</span>
                                                </Show>
                                            </FilterBar>
                                            {move || {
                                                let (q, tax, narrow) = (query.get(), tax_filter.get(), narrow.get());
                                                let shown: Vec<OplogEntry> = list.with_value(|l| l.iter().filter(|e| shows(e, &q, &tax, &narrow)).cloned().collect());
                                                if shown.is_empty() {
                                                    return view! {
                                                        <div class="empty">
                                                            <h2>"No entries match"</h2>
                                                            <p class="muted">"Try a host name, tool, operator or part of the command, or clear the person and dates."</p>
                                                        </div>
                                                    }
                                                        .into_any();
                                                }
                                                let older = shown.len().saturating_sub(shown_limit.get());
                                                view! {
                                                    {(older > 0).then(|| view! {
                                                        <button type="button" class="btn" on:click=move |_| shown_limit.update(|n| *n += PAGE)>
                                                            {format!("Show older ({older} hidden)")}
                                                        </button>
                                                    })}
                                                    <ol class="plain flex flex-col rounded-base border border-rule bg-panel">
                                                        {shown
                                                            .into_iter()
                                                            .skip(older)
                                                            .map(|entry| {
                                                                let evidence = entry.finding.as_ref().and_then(|(fid, _)| {
                                                                    evidence_counts
                                                                        .with_value(|c| c.iter().find(|(id, _)| id == fid).map(|(_, n)| *n))
                                                                });
                                                                let flag = scope_flags.with_value(|f| f.iter().find(|f| f.id == entry.id).map(|f| f.verdict));
                                                                let assets = asset_chips.with_value(|a| a.iter().find(|(id, _)| *id == entry.id).map(|(_, r)| r.clone()).unwrap_or_default());
                                                                let linked_assets = asset_links.with_value(|a| a.iter().find(|(id, _)| *id == entry.id).map(|(_, r)| r.clone()).unwrap_or_default());
                                                                // A linked asset is not also shown as a mention.
                                                                let assets: Vec<_> = assets.into_iter().filter(|a| !linked_assets.iter().any(|l| l.id == a.id)).collect();
                                                                let all_assets = all_assets.get_value();
                                                                let tags = tags_of(entry.id);
                                                                view! { <OplogRow engagement=eid role=role entry=entry evidence=evidence flag=flag assets=assets linked_assets=linked_assets all_assets=all_assets remove=remove tags=tags/> }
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
                            })
                        }}
                    </Transition>
                    <ImportScan engagement=Signal::derive(move || id.get()) open=importing imported=imported/>
                    <ImportC2 engagement=Signal::derive(move || id.get()) open=importing_c2 imported=imported/>
                    {can_log
                        .then(|| {
                            view! {
                                <Modal open=adding title="Log an action" wide=true>
                                    <OplogForm
                                        engagement=eid
                                        findings=findings_for_modal.get_value()
                                        action=add
                                        open=adding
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

#[component]
fn OplogRow(
    engagement: i64,
    role: Role,
    entry: OplogEntry,
    /// Evidence count of the linked finding, when the finding is loaded.
    evidence: Option<i64>,
    /// Set when the destination is outside the scope.
    flag: Option<ScopeVerdict>,
    /// Assets whose addresses the destination names.
    assets: Vec<crate::model::AssetRef>,
    /// Assets a person linked the entry to, and every asset to choose from.
    linked_assets: Vec<crate::model::AssetRef>,
    all_assets: Vec<crate::model::AssetRef>,
    remove: ServerAction<DeleteOplogEntry>,
    /// ATT&CK techniques of the entry; `None` when they could not be loaded.
    tags: Option<Taxonomy>,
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
        <li class="flex min-w-0 flex-col gap-2 px-4 py-3 not-first:border-t not-first:border-t-rule max-md:p-3">
            <div class="flex min-h-7 flex-wrap items-center gap-x-4 gap-y-1 text-md text-ink max-md:gap-x-3">
                <time class="mono text-sm whitespace-nowrap tabular-nums" datetime=e.at.clone()>
                    <span class="muted">{date}</span>
                    " "
                    {time}
                </time>
                <span class="inline-flex items-center gap-2 font-[600]">
                    <Avatar name=e.operator.clone()/>
                    <span>{e.operator.clone()}</span>
                </span>
                {route.map(|r| view! { <span class="mono min-w-0 text-sm wrap-anywhere">{r}</span> })}
                {flag.map(super::scope::chip)}
                {(!assets.is_empty()).then(|| view! { <super::assets::AssetChips engagement=engagement assets=assets/> })}
                {(!e.user_context.is_empty())
                    .then(|| {
                        view! {
                            <span class="muted min-w-0 wrap-anywhere">
                                "as " <span class="mono">{e.user_context.clone()}</span>
                            </span>
                        }
                    })}
                {(!e.tool.is_empty()).then(|| view! { <span class="chip neutral mono">{e.tool.clone()}</span> })}
                {removable
                    .then(|| {
                        view! {
                            // At the end of the line; on a phone it wraps with the rest.
                            // `oplog-delete` keeps the button quiet until hovered.
                            <div class="oplog-delete ml-auto max-md:ml-0">
                                <ConfirmDelete
                                    label="Delete"
                                    aria_label=delete_label.clone()
                                    close_on=ok_version(remove)
                                    error=action_error(remove)
                                >
                                    <ActionForm action=remove>
                                        <input type="hidden" name="id" value=engagement/>
                                        <input type="hidden" name="entry_id" value=e.id/>
                                        <p class="help">"The whole entry, with its output, stays in the activity log and can't be removed from it."</p>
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
            <span class="sr-only">"Command"</span>
            // The copy button sits beside the command, not on a row of its own.
            <div class="flex min-w-0 items-start gap-2 [&>.copy-button]:m-0 [&>.copy-button]:flex-none">
                <pre class="code m-0 max-h-[12rem] min-w-0 flex-auto overflow-auto whitespace-pre-wrap wrap-anywhere">{e.command.clone()}</pre>
                <super::CopyButton text=e.command.clone() label="command"/>
            </div>
            {(!e.output.is_empty())
                .then(|| {
                    view! {
                        <details class="oplog-output">
                            <summary>"Output " <span class="muted num">{output_label}</span></summary>
                            <section class="viewer">
                                <header class="viewer-head">
                                    <div class="viewer-title">"Output"</div>
                                    <super::CopyButton text=e.output.clone() label="output"/>
                                </header>
                                <pre class="code">{e.output.clone()}</pre>
                            </section>
                        </details>
                    }
                })}
            {(!e.note.is_empty()).then(|| view! { <p class="max-w-[75ch] text-ink wrap-anywhere">{e.note.clone()}</p> })}
            <super::taxonomy::TaxonomyChips
                attack=tags.clone().unwrap_or_default().attack
                href=format!("/engagements/{engagement}/oplog")
            />
            // The two small editors share a line; each opens under its own label.
            <div class="flex flex-wrap items-start gap-x-6 gap-y-2 empty:hidden">
                {tags
                    .filter(|_| removable)
                    .map(|t| view! { <super::taxonomy::TechniqueEditor engagement=engagement entry_id=e.id current=t.attack/> })}
                {(!all_assets.is_empty())
                    .then(|| {
                        view! {
                            <super::assets::AssetLinker
                                engagement=engagement
                                kind="oplog"
                                row_id=e.id
                                linked=linked_assets
                                all=all_assets
                                editable=removable
                            />
                        }
                    })}
            </div>
            {e
                .finding
                .clone()
                .map(|(fid, title)| {
                    view! {
                        <p class="flex flex-wrap items-center gap-2 text-md">
                            <span class="muted">"Finding "</span>
                            <a href=format!("/engagements/{engagement}/findings/{fid}")>{title}</a>
                            {match evidence {
                                Some(0) => Some(view! { <span class="chip warn">"No evidence yet"</span> }.into_any()),
                                Some(n) => Some(
                                    view! {
                                        <span class="muted text-sm text-ink-muted tabular-nums">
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
    open: RwSignal<bool>,
) -> impl IntoView {
    let form = NodeRef::<leptos::html::Form>::new();
    let submitted_here = RwSignal::new(false);
    let ok_add = ok_trigger(action);
    let techniques = RwSignal::new(Vec::<String>::new());
    Effect::new(move |prev: Option<usize>| {
        let v = ok_add.get();
        if prev.is_some_and(|p| v > p)
            && let Some(f) = form.get_untracked()
        {
            f.reset();
            techniques.set(Vec::new());
        }
        v
    });
    Effect::new(move |prev: Option<bool>| {
        let now = open.get();
        if prev == Some(true) && !now {
            submitted_here.set(false);
            if matches!(action.value().get_untracked(), Some(Err(_))) {
                action.clear();
            }
        }
        now
    });
    let scoped_status = Signal::derive(move || {
        if submitted_here.get() {
            action.value().get()
        } else {
            None
        }
    });

    view! {
        <p class="muted measure">
            "What ran, from where, against what and as whom. The log rebuilds the timeline and answers the client's \"was that you?\" questions."
        </p>
        <ActionForm
            action=action
            node_ref=form
            on:submit=move |_| submitted_here.set(true)
        >
            <input type="hidden" name="id" value=engagement/>
            <div class="form-grid">
                <div class="field">
                    <label for="op-at">"When (UTC)"</label>
                    <input id="op-at" name="at" placeholder="2026-11-28 09:14" autocomplete="off" autofocus aria-describedby="op-at-help"/>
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
                <div class="field wide">
                    <super::taxonomy::TaxonomyPicker
                        kind=crate::taxonomy_data::Kind::Attack
                        name="attack"
                        input_id="op-attack"
                        label="ATT&CK techniques"
                        selected=techniques
                    />
                </div>
            </div>
            {form_status(scoped_status, None)}
            <div class="modal-actions">
                <button
                    type="button"
                    class="btn"
                    on:click=move |_| {
                        if let Some(f) = form.get_untracked() {
                            f.reset();
                        }
                        techniques.set(Vec::new());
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
                    {move || if action.pending().get() { "Adding…" } else { "Add to log" }}
                </button>
            </div>
        </ActionForm>
    }
}
