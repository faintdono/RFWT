//! The two red team views of the Time line page: the engagement's activity
//! by ATT&CK tactic and technique, and the path through the assets. Both are
//! worked out on the server from what is already stored (see
//! `backend::attack`); this file only lays them out, and says which
//! filters the server applied.

use leptos::prelude::*;

use super::timeline::Entry;
use crate::{
    model::AssetKind,
    timeline_api::{
        AttackPath, ByTechnique, PathStep, TechniqueGroup, TimelineEntry, TimelineKind, Untagged,
    },
    views_api::{build_query, with_query},
};

/// The short explanation over a view.
const RULE: &str = "help mb-4 max-w-[65ch]";
/// The count line under the explanation.
const COUNTS: &str =
    "mb-3 flex flex-wrap items-center gap-x-3 gap-y-1 text-sm text-ink-muted tabular-nums";
/// The heading of a tactic.
const GROUP_HEADING: &str = "mb-2 text-md font-medium text-ink-muted";
/// One technique, or one step of the path: a bordered block.
const BLOCK: &str = "mb-3 rounded-base border border-rule bg-panel";
/// The top of a block: its name, then its dates and count, wrapping.
const BLOCK_HEAD: &str =
    "flex min-w-0 flex-wrap items-baseline gap-x-3 gap-y-1 px-4 py-3 max-md:px-3";
/// The name in a block head.
const BLOCK_NAME: &str = "m-0 min-w-0 text-base font-semibold wrap-anywhere";
/// Dates and counts beside a name.
const BLOCK_META: &str = "m-0 text-sm text-ink-muted tabular-nums";
/// A line of a block under its head.
const BLOCK_LINE: &str =
    "m-0 min-w-0 border-t border-t-rule px-4 py-2 text-sm wrap-anywhere max-md:px-3";
/// The entries of a block, opened from their summary.
const ENTRIES: &str = "border-t border-t-rule";
const ENTRIES_SUMMARY: &str = "cursor-pointer px-4 py-2 text-sm text-ink-muted max-md:px-3";
/// Groups this small are open from the start.
const OPEN_UP_TO: usize = 5;

/// What a view was narrowed to: a person and a range of days, as they are
/// in the address. Empty means "not set".
#[derive(Clone, Default, PartialEq, Eq, Debug)]
pub struct Narrowed {
    pub person: String,
    pub from: String,
    pub to: String,
}

impl Narrowed {
    pub fn is_on(&self) -> bool {
        !(self.person.is_empty() && self.from.is_empty() && self.to.is_empty())
    }

    /// The query of the Time line's `view` with these filters; an empty
    /// `view` is the sequence.
    pub fn query(&self, view: &str) -> String {
        build_query([
            ("view", view),
            ("person", self.person.as_str()),
            ("from", self.from.as_str()),
            ("to", self.to.as_str()),
        ])
    }

    /// "by Ann, from 2026-01-05 to 2026-01-07"; empty when nothing is set.
    fn text(&self) -> String {
        let mut parts = Vec::new();
        if !self.person.is_empty() {
            parts.push(format!("by {}", self.person));
        }
        match (self.from.is_empty(), self.to.is_empty()) {
            (false, false) => parts.push(format!("from {} to {}", self.from, self.to)),
            (false, true) => parts.push(format!("from {} on", self.from)),
            (true, false) => parts.push(format!("up to {}", self.to)),
            (true, true) => {}
        }
        parts.join(", ")
    }
}

/// The address of the Time line's `view` without filters.
fn whole(engagement: i64, view: &str) -> String {
    with_query(
        &format!("/engagements/{engagement}/timeline"),
        &build_query([("view", view)]),
    )
}

/// The part of a count line that says a filter is on, with the way back.
fn narrowed_note(
    engagement: i64,
    view: &'static str,
    narrowed: &Narrowed,
) -> Option<impl IntoView + use<>> {
    narrowed.is_on().then(|| {
        let text = format!(
            "Filtered: {}. Counts and times are of the matching entries only.",
            narrowed.text()
        );
        view! {
            <span class="min-w-0 wrap-anywhere">{text}</span>
            <a href=whole(engagement, view) rel="external">"Show the whole engagement"</a>
        }
    })
}

/// Shown when the filters leave nothing.
fn nothing_matches(
    engagement: i64,
    view: &'static str,
    narrowed: &Narrowed,
    what: &'static str,
) -> AnyView {
    let text = format!("{what} ({}).", narrowed.text());
    view! {
        <div class="empty">
            <h2>"Nothing matches"</h2>
            <p class="muted wrap-anywhere">{text}</p>
            <a class="btn" href=whole(engagement, view) rel="external">"Show the whole engagement"</a>
        </div>
    }
    .into_any()
}

/// A time as the Time line writes it, with its day: `2026-01-05 09:00:00`.
fn stamp(at: &str) -> String {
    format!(
        "{} {}",
        at.get(..10).unwrap_or_default(),
        at.get(11..19).unwrap_or_default()
    )
}

#[component]
fn Stamp(at: String) -> impl IntoView {
    let text = stamp(&at);
    view! { <time class="mono whitespace-nowrap" datetime=at>{text}</time> }
}

/// "3 entries", "1 entry".
fn entries_text(count: usize) -> &'static str {
    if count == 1 { " entry" } else { " entries" }
}

/// First and last time and the count of a group.
fn span_view(first: String, last: String, count: usize) -> impl IntoView {
    let once = first == last;
    view! {
        <p class=BLOCK_META>
            {if once { "At " } else { "First " }}
            <Stamp at=first/>
            {(!once).then(|| view! { " · last " <Stamp at=last/> })}
            " · "
            <span class="num">{count}</span>
            {entries_text(count)}
        </p>
    }
}

fn technique_block(engagement: i64, tactic: &str, group: TechniqueGroup) -> impl IntoView {
    let heading = format!("technique-{tactic}-{}", group.id);
    let also = (!group.also_under.is_empty()).then(|| {
        format!(
            "ATT&CK also lists this technique under {}; it is shown there too.",
            group.also_under.join(", ")
        )
    });
    let count = group.count;
    view! {
        <section class=BLOCK aria-labelledby=heading.clone()>
            <div class=BLOCK_HEAD>
                <h3 class=BLOCK_NAME id=heading.clone()>
                    <span class="mono">{group.id.clone()}</span>
                    " "
                    {if group.name.is_empty() { "(no name in the bundled list)".to_owned() } else { group.name.clone() }}
                </h3>
                {span_view(group.first.clone(), group.last.clone(), count)}
            </div>
            {also.map(|text| view! { <p class=BLOCK_LINE><span class="muted">{text}</span></p> })}
            <details class=ENTRIES open=count <= OPEN_UP_TO>
                <summary class=ENTRIES_SUMMARY>
                    {format!("Entries under {}, oldest first", group.id)}
                </summary>
                <ol class="plain border-t border-t-rule">
                    {group
                        .entries
                        .into_iter()
                        .map(|e| {
                            let note = e.through_finding.then_some("Technique from its finding");
                            view! { <Entry engagement=engagement entry=e.entry dated=true note=note/> }
                        })
                        .collect_view()}
                </ol>
            </details>
        </section>
    }
}

fn untagged_block(engagement: i64, untagged: Untagged, narrowed: &Narrowed) -> impl IntoView {
    let shown = untagged.entries.len();
    let count = untagged.count;
    // The sequence, with the same person and days.
    let all = with_query(
        &format!("/engagements/{engagement}/timeline"),
        &narrowed.query(""),
    );
    view! {
        <section class="mb-6" aria-labelledby="technique-none">
            <h2 class=GROUP_HEADING id="technique-none">"No technique recorded"</h2>
            <div class=BLOCK>
                <div class=BLOCK_HEAD>
                    <p class=BLOCK_NAME>"Entries without a technique"</p>
                    {span_view(untagged.first.clone(), untagged.last.clone(), count)}
                </div>
                <p class=BLOCK_LINE>
                    <span class="muted">
                        "Put a technique on a log entry or on a finding and what belongs to it moves under that technique. "
                        {(shown < count)
                            .then(|| format!("The oldest {shown} are listed here; the sequence has all {count}. "))}
                    </span>
                    <a href=all rel="external">"Open the sequence"</a>
                </p>
                <details class=ENTRIES open=count <= OPEN_UP_TO>
                    <summary class=ENTRIES_SUMMARY>"Entries without a technique, oldest first"</summary>
                    <ol class="plain border-t border-t-rule">
                        {untagged
                            .entries
                            .into_iter()
                            .map(|e| view! { <Entry engagement=engagement entry=e dated=true/> })
                            .collect_view()}
                    </ol>
                </details>
            </div>
        </section>
    }
}

/// The engagement's activity by tactic, then technique. `narrowed` is what
/// the server filtered by.
pub fn technique_view(engagement: i64, view: ByTechnique, narrowed: Narrowed) -> AnyView {
    if view.tactics.is_empty() && view.untagged.count == 0 {
        if narrowed.is_on() {
            return nothing_matches(
                engagement,
                "technique",
                &narrowed,
                "No log entry, evidence or finding matches these filters",
            );
        }
        return view! {
            <div class="empty">
                <h2>"Nothing to group yet"</h2>
                <p class="muted">
                    "Log entries, evidence and findings appear here under the ATT&CK technique recorded on them."
                </p>
            </div>
        }
        .into_any();
    }
    let techniques: usize = {
        let mut ids: Vec<&str> = view
            .tactics
            .iter()
            .flat_map(|t| t.techniques.iter().map(|g| g.id.as_str()))
            .collect();
        ids.sort_unstable();
        ids.dedup();
        ids.len()
    };
    let (tagged, untagged) = (view.tagged, view.untagged.count);
    view! {
        <p class=RULE>
            "Log entries, evidence and findings under the ATT&CK technique recorded on them, by tactic in the order of the ATT&CK matrix. An entry with no technique of its own takes those of the finding it is linked to. RFWT records the technique, not the tactic it served, so a technique that ATT&CK lists under several tactics is shown under each. Changes to findings are left out. Times in UTC."
        </p>
        <p class=COUNTS role="status">
            <span>
                <span class="num">{tagged}</span>
                {entries_text(tagged)}
                " under "
                <span class="num">{techniques}</span>
                {if techniques == 1 { " technique" } else { " techniques" }}
                " · "
                <span class="num">{untagged}</span>
                " without a technique"
            </span>
            {narrowed_note(engagement, "technique", &narrowed)}
        </p>
        {view
            .tactics
            .into_iter()
            .map(|tactic| {
                let key = if tactic.key.is_empty() { "unlisted".to_owned() } else { tactic.key.clone() };
                let heading = format!("tactic-{key}");
                view! {
                    <section class="mb-6" aria-labelledby=heading.clone()>
                        <h2 class=GROUP_HEADING id=heading.clone()>{tactic.label.clone()}</h2>
                        {tactic
                            .techniques
                            .into_iter()
                            .map(|group| technique_block(engagement, &key, group))
                            .collect_view()}
                    </section>
                }
            })
            .collect_view()}
        {(untagged > 0).then(|| untagged_block(engagement, view.untagged, &narrowed))}
    }
    .into_any()
}

/// What the earliest entry about an asset is, in words.
fn known_from_text(entry: &TimelineEntry) -> &'static str {
    match entry.kind {
        TimelineKind::Log => "the log entry below",
        TimelineKind::Evidence => "the evidence below",
        TimelineKind::Finding => "the finding below",
    }
}

fn step_block(engagement: i64, number: usize, step: PathStep) -> impl IntoView {
    let heading = format!("path-step-{}", step.asset);
    let timeline = with_query(
        &format!("/engagements/{engagement}/timeline"),
        &build_query([("asset", step.asset.to_string().as_str())]),
    );
    let kind = AssetKind::from_key(&step.kind).map_or("Asset", |k| k.label());
    let known = format!(
        "First touch known from {}: {}.",
        known_from_text(&step.known_from),
        step.basis.sentence(step.known_from.kind)
    );
    let timeline_label = format!("Time line of {}", step.name);
    view! {
        <li class=BLOCK>
            <div class=BLOCK_HEAD>
                <h2 class=BLOCK_NAME id=heading.clone()>
                    <span class="num muted">{number}". "</span>
                    {step.name.clone()}
                </h2>
                <span class="chip neutral">{kind}</span>
                {span_view(step.first.clone(), step.last.clone(), step.count)}
                <a class="text-sm" href=timeline aria-label=timeline_label>"Its time line"</a>
            </div>
            <p class=BLOCK_LINE><span class="muted">{known}</span></p>
            <ol class="plain border-t border-t-rule">
                <Entry engagement=engagement entry=step.known_from dated=true/>
            </ol>
            <div class=BLOCK_LINE>
                {if step.techniques.is_empty() {
                    view! { <span class="muted">"No technique is recorded on the entries about this asset."</span> }.into_any()
                } else {
                    view! {
                        <span class="muted">"Techniques, by first use on this asset:"</span>
                        <ul class="plain mt-1 flex flex-col gap-1">
                            {step
                                .techniques
                                .into_iter()
                                .map(|t| {
                                    view! {
                                        <li class="min-w-0 wrap-anywhere">
                                            <span class="mono">{t.id}</span>
                                            " "
                                            {t.name}
                                            <span class="muted">" · from "</span>
                                            <Stamp at=t.first/>
                                        </li>
                                    }
                                })
                                .collect_view()}
                        </ul>
                    }
                        .into_any()
                }}
            </div>
            {step
                .from
                .into_iter()
                .map(|from| {
                    let log = with_query(
                        &format!("/engagements/{engagement}/oplog"),
                        &build_query([("entry", from.log.to_string().as_str())]),
                    );
                    let label = format!("Log entry at {} that ran from {}", stamp(&from.at), from.name);
                    view! {
                        <p class=BLOCK_LINE>
                            <span class="chip warn">"Inferred"</span>
                            " An action against this asset ran from "
                            <strong class="font-semibold">{from.name}</strong>
                            ": the log entry at "
                            <Stamp at=from.at/>
                            " has the source "
                            <code class="mono wrap-anywhere">{from.source}</code>
                            ", an address of that asset. "
                            <a href=log aria-label=label>"Log entry"</a>
                        </p>
                    }
                })
                .collect_view()}
        </li>
    }
}

/// The assets in the order they were first touched. `narrowed` is what the
/// server filtered by.
pub fn path_view(engagement: i64, path: AttackPath, narrowed: Narrowed) -> AnyView {
    let assets = format!("/engagements/{engagement}/assets");
    if path.steps.is_empty() {
        if narrowed.is_on() {
            return nothing_matches(
                engagement,
                "path",
                &narrowed,
                "No log entry, evidence or finding that matches these filters is about an asset",
            );
        }
        return view! {
            <div class="empty">
                <h2>"No path yet"</h2>
                <p class="muted">
                    {if path.untouched.is_empty() {
                        "The path runs through the engagement's assets, and there are none yet."
                    } else {
                        "No log entry, evidence or finding is about one of the assets yet. Link them on the Assets page, or give the assets their addresses."
                    }}
                </p>
                <a class="btn" href=assets>"Open the assets"</a>
            </div>
        }
        .into_any();
    }
    let count = path.steps.len();
    let untouched = path.untouched;
    view! {
        <p class=RULE>
            "The assets in the order they were first touched, with the earliest log entry, evidence or finding about each. An entry is about an asset when a person linked it to the asset, when its destination or target names one of the asset's addresses, or when it is linked to a finding on the asset. This is an order in time: RFWT does not record that one asset was used to reach another. Where a logged action against an asset has a source that is an address of another asset, that is shown and marked as inferred. Times in UTC."
        </p>
        <p class=COUNTS role="status">
            <span>
                <span class="num">{count}</span>
                {if count == 1 { " asset touched" } else { " assets touched" }}
                ", oldest first"
            </span>
            {narrowed_note(engagement, "path", &narrowed)}
        </p>
        <ol class="plain">
            {path
                .steps
                .into_iter()
                .enumerate()
                .map(|(n, step)| step_block(engagement, n + 1, step))
                .collect_view()}
        </ol>
        {(!untouched.is_empty())
            .then(|| {
                let names: Vec<String> = untouched.into_iter().map(|(_, name)| name).collect();
                view! {
                    <p class="help max-w-[65ch] wrap-anywhere">
                        {if narrowed.is_on() {
                            "Not on the path, because no matching entry is about them: "
                        } else {
                            "Not on the path, because no dated entry is about them: "
                        }}
                        {names.join(", ")}
                        ". "
                        <a href=assets>"Assets"</a>
                    </p>
                }
            })}
    }
    .into_any()
}
