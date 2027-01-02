//! Checks: lists to work through before an engagement is handed off or
//! reported. Each list has a count and links to the items; a list empties as
//! the work is done. Any member can read it.

use leptos::prelude::*;
use leptos_meta::Title;

use super::{Loading, SeverityTag, error_view, use_engagement, use_id, with_id};
use super::{PAGE_HEADER, PAGE_META, PAGE_TITLE};
use crate::{
    checks_api::{
        CheckEvidence, CheckFinding, CheckOldCopy, CheckScopeFinding, CheckScopeLog, get_checks,
    },
    views_api::{build_query, with_query},
};

/// The links at the top: one per list, with its count.
const JUMP_LIST: &str = "plain mb-2 flex flex-wrap gap-2";
/// A count beside a heading or a link.
const COUNT: &str = "num font-data tabular-nums";
/// The line under a heading that says what the list is and what to do.
const HELP: &str = "max-w-[80ch] text-ink-muted";
/// A list with nothing in it.
const DONE: &str = "text-sm text-ink-muted";

/// One list: heading with its count, what it means, then the items or a
/// line saying there is nothing to do.
fn check_section(
    key: &'static str,
    title: &'static str,
    count: i64,
    shown: usize,
    help: &'static str,
    body: AnyView,
) -> impl IntoView {
    let heading = format!("check-{key}-h");
    view! {
        <section class="section" id=format!("check-{key}") aria-labelledby=heading.clone()>
            <div>
                <h2 id=heading.clone() class="flex flex-wrap items-center gap-2">
                    {title}
                    " "
                    {if count == 0 {
                        view! { <span class="chip ok"><span class=COUNT>"0"</span><span class="sr-only">" to do"</span></span> }.into_any()
                    } else {
                        view! { <span class="chip warn"><span class=COUNT>{count}</span><span class="sr-only">" to do"</span></span> }.into_any()
                    }}
                </h2>
                <p class=HELP>{help}</p>
            </div>
            {if count == 0 {
                view! { <p class=DONE>"Nothing to do here."</p> }.into_any()
            } else {
                body
            }}
            {(count > shown as i64 && shown > 0)
                .then(|| view! { <p class=DONE>{format!("Showing the first {shown}. The rest appear as these are dealt with.")}</p> })}
        </section>
    }
}

fn finding_link(engagement: i64, f: &CheckFinding) -> impl IntoView + use<> {
    view! { <a href=format!("/engagements/{engagement}/findings/{}", f.id)>{f.title.clone()}</a> }
}

/// Findings as a table: title (the link), severity and target.
fn findings_table(engagement: i64, label: &'static str, findings: Vec<CheckFinding>) -> AnyView {
    view! {
        <div class="table-wrap" tabindex="0" role="region" aria-label=label>
            <table class="data-table">
                <thead>
                    <tr>
                        <th scope="col">"Finding"</th>
                        <th scope="col">"Severity"</th>
                        <th scope="col">"Target"</th>
                    </tr>
                </thead>
                <tbody>
                    {findings
                        .into_iter()
                        .map(|f| {
                            view! {
                                <tr>
                                    <th scope="row">{finding_link(engagement, &f)}</th>
                                    <td><SeverityTag severity=f.severity/></td>
                                    <td class="mono wrap-anywhere">{f.target}</td>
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

/// Screenshots whose redacted copy an older version made: each links to the
/// page that shows it, where it can be redacted again.
fn old_copies_list(items: Vec<CheckOldCopy>, unchecked: i64) -> AnyView {
    view! {
        <ul class="plain">
            {items
                .into_iter()
                .map(|c| view! {
                    <li class="flex flex-wrap items-baseline gap-2 border-t border-t-rule py-2">
                        <a class="min-w-0 wrap-anywhere" href=c.href>{c.title}</a>
                        <span class="muted">
                            "copy made by " {c.made_by} " on " <time class="mono">{c.made_at}</time>
                        </span>
                    </li>
                })
                .collect_view()}
        </ul>
        {(unchecked > 0).then(|| view! {
            <p class=DONE>
                <span class=COUNT>{unchecked}</span>
                {if unchecked == 1 { " more copy was" } else { " more copies were" }}
                " not checked yet. Some are checked each time this page loads; a copy whose file cannot be read stays unchecked, and "
                <code class="mono">"rfwt-server verify"</code>
                " says why."
            </p>
        })}
    }
    .into_any()
}

fn evidence_table(items: Vec<CheckEvidence>) -> AnyView {
    view! {
        <div class="table-wrap" tabindex="0" role="region" aria-label="Evidence linked to nothing">
            <table class="data-table">
                <thead>
                    <tr>
                        <th scope="col">"Evidence"</th>
                        <th scope="col">"Kind"</th>
                        <th scope="col">"Added by"</th>
                        <th scope="col">"Added (UTC)"</th>
                    </tr>
                </thead>
                <tbody>
                    {items
                        .into_iter()
                        .map(|e| {
                            view! {
                                <tr>
                                    <th scope="row">
                                        {if e.is_file {
                                            // Stored files open by id; the server checks membership again.
                                            view! { <a href=format!("/files/{}", e.id) rel="external">{e.title}</a> }.into_any()
                                        } else {
                                            view! { <span>{e.title}</span> }.into_any()
                                        }}
                                    </th>
                                    <td>{e.kind}</td>
                                    <td>{e.added_by}</td>
                                    <td class="mono">{e.added_at}</td>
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

fn duplicates_list(engagement: i64, groups: Vec<Vec<CheckFinding>>) -> AnyView {
    view! {
        <ol class="plain flex flex-col gap-3">
            {groups
                .into_iter()
                .map(|group| {
                    let target = group.first().map(|f| f.target.clone()).unwrap_or_default();
                    view! {
                        <li class="rounded-base border border-rule bg-panel px-4 py-3">
                            <p class="mb-1 text-sm text-ink-muted">
                                {if target.trim().is_empty() {
                                    view! { "No target" }.into_any()
                                } else {
                                    view! { "Target " <span class="mono wrap-anywhere text-ink">{target}</span> }.into_any()
                                }}
                            </p>
                            <ul class="plain flex flex-col gap-1">
                                {group
                                    .into_iter()
                                    .map(|f| {
                                        view! {
                                            <li class="flex flex-wrap items-center gap-2">
                                                {finding_link(engagement, &f)}
                                                <SeverityTag severity=f.severity/>
                                            </li>
                                        }
                                    })
                                    .collect_view()}
                            </ul>
                        </li>
                    }
                })
                .collect_view()}
        </ol>
    }
    .into_any()
}

fn scope_findings_table(engagement: i64, items: Vec<CheckScopeFinding>) -> AnyView {
    view! {
        <div class="table-wrap" tabindex="0" role="region" aria-label="Findings outside the scope">
            <table class="data-table">
                <thead>
                    <tr>
                        <th scope="col">"Finding"</th>
                        <th scope="col">"Scope"</th>
                        <th scope="col">"Target"</th>
                    </tr>
                </thead>
                <tbody>
                    {items
                        .into_iter()
                        .map(|item| {
                            view! {
                                <tr>
                                    <th scope="row">{finding_link(engagement, &item.finding)}</th>
                                    <td>{super::scope::chip(item.verdict)}</td>
                                    <td class="mono wrap-anywhere">{item.finding.target}</td>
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

fn scope_log_table(engagement: i64, items: Vec<CheckScopeLog>) -> AnyView {
    let oplog = format!("/engagements/{engagement}/oplog");
    view! {
        <div class="table-wrap" tabindex="0" role="region" aria-label="Log entries outside the scope">
            <table class="data-table">
                <thead>
                    <tr>
                        <th scope="col">"Destination"</th>
                        <th scope="col">"Scope"</th>
                        <th scope="col">"Entries"</th>
                        <th scope="col">"Latest (UTC)"</th>
                    </tr>
                </thead>
                <tbody>
                    {items
                        .into_iter()
                        .map(|item| {
                            // The log filtered to this destination; the text is only a query value.
                            let href = with_query(&oplog, &build_query([("q", item.destination.as_str())]));
                            view! {
                                <tr>
                                    <th scope="row">
                                        <a class="mono wrap-anywhere" href=href>{item.destination}</a>
                                    </th>
                                    <td>{super::scope::chip(item.verdict)}</td>
                                    <td class="num">{item.entries}</td>
                                    <td class="mono">{item.last_at.replace('T', " ").trim_end_matches('Z').to_owned()}</td>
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

#[component]
pub fn ChecksPage() -> impl IntoView {
    let id = use_id("id");
    let engagement = use_engagement();
    let checks = Resource::new(move || id.get(), |id| with_id(id, get_checks));

    view! {
        <Suspense fallback=Loading>
            {move || Suspend::new(async move {
                let (e, c) = match (engagement.await, checks.await) {
                    (Ok(e), Ok(c)) => (e, c),
                    (Err(err), _) | (_, Err(err)) => return error_view(err),
                };
                let eid = e.id;
                let total = c.total();
                let jump = [
                    ("evidence", "Evidence linked to nothing", c.unlinked_evidence.count),
                    ("no-evidence", "Findings without evidence", c.no_evidence.count),
                    ("no-score", "Findings without a CVSS score", c.no_cvss.count),
                    ("duplicates", "Possible duplicates", c.duplicates.count),
                    ("scope-findings", "Findings outside the scope", c.scope_findings.count),
                    ("scope-log", "Log entries outside the scope", c.scope_log.count),
                    ("old-copies", "Redacted copies made by an older version", c.old_copies.count),
                ];
                view! {
                    <Title text=crate::pages::title_text(format!("Checks | {} | RFWT", e.name))/>
                    <header class=PAGE_HEADER>
                        <div class=PAGE_TITLE>
                            <h1>"Checks"</h1>
                            <p class=PAGE_META>
                                {if total == 0 {
                                    view! { "Nothing to work through" }.into_any()
                                } else {
                                    view! { <span class="num">{total}</span> " to work through" }.into_any()
                                }}
                                " · worked out from the engagement as it is now"
                            </p>
                        </div>
                    </header>
                    <nav aria-label="Checks on this page">
                        <ul class=JUMP_LIST>
                            {jump
                                .into_iter()
                                .map(|(key, title, count)| {
                                    view! {
                                        <li>
                                            <a class="chip" class:neutral=(count == 0) class:warn=(count > 0) href=format!("#check-{key}")>
                                                {title}
                                                " "
                                                <span class=COUNT>{count}</span>
                                            </a>
                                        </li>
                                    }
                                })
                                .collect_view()}
                        </ul>
                    </nav>
                    {check_section(
                        "evidence",
                        "Evidence linked to nothing",
                        c.unlinked_evidence.count,
                        c.unlinked_evidence.items.len(),
                        "Captured, but not attached to a finding or a checklist item. Attach each one or delete it, so nothing captured is lost.",
                        view! {
                            <p class="mb-3">
                                <a href=format!("/engagements/{eid}/unsorted")>"Attach or delete them on the Unsorted page"</a>
                            </p>
                            {evidence_table(c.unlinked_evidence.items)}
                        }
                            .into_any(),
                    )}
                    {check_section(
                        "no-evidence",
                        "Findings without evidence",
                        c.no_evidence.count,
                        c.no_evidence.items.len(),
                        "A finding the client can't verify. Open it and add the request, output or screenshot that shows it.",
                        findings_table(eid, "Findings without evidence", c.no_evidence.items),
                    )}
                    {check_section(
                        "no-score",
                        "Findings without a CVSS score",
                        c.no_cvss.count,
                        c.no_cvss.items.len(),
                        "No CVSS vector is set. Open the finding and score it, so its severity can be defended.",
                        findings_table(eid, "Findings without a CVSS score", c.no_cvss.items),
                    )}
                    {check_section(
                        "duplicates",
                        "Possible duplicates",
                        c.duplicates.count,
                        c.duplicates.items.len(),
                        "Findings with the same target whose titles are the same, or one inside the other, ignoring case and punctuation. Keep one and move the evidence of the others to it, or leave them if they really differ.",
                        duplicates_list(eid, c.duplicates.items),
                    )}
                    {check_section(
                        "scope-findings",
                        "Findings outside the scope",
                        c.scope_findings.count,
                        c.scope_findings.items.len(),
                        "The target is excluded by the scope, or is not on the in-scope list. Check the target, or agree the scope with the PM.",
                        scope_findings_table(eid, c.scope_findings.items),
                    )}
                    {check_section(
                        "scope-log",
                        "Log entries outside the scope",
                        c.scope_log.count,
                        c.scope_log.items.len(),
                        "Actions logged against a destination that is excluded or not on the in-scope list, one row per destination. Open the entries to see what was run.",
                        scope_log_table(eid, c.scope_log.items),
                    )}
                    {check_section(
                        "old-copies",
                        "Redacted copies made by an older version",
                        c.old_copies.count,
                        c.old_copies.items.len(),
                        "Redacted copies of screenshots that a browser drew, before the server made them itself: they are not the original with only the boxes painted. Open each one and use \"Redact again\" to replace it with a copy the server makes.",
                        old_copies_list(c.old_copies.items, c.unchecked_copies),
                    )}
                    {(c.old_copies.count == 0 && c.unchecked_copies > 0).then(|| view! {
                        <p class=DONE>
                            <span class=COUNT>{c.unchecked_copies}</span>
                            " redacted "
                            {if c.unchecked_copies == 1 { "copy was" } else { "copies were" }}
                            " not checked yet. Load this page again to check more."
                        </p>
                    })}
                    <p class="mt-6 text-sm text-ink-muted">
                        <a href=format!("/engagements/{eid}/scope")>"Scope and rules"</a>
                        " decide what counts as outside. With no scope entries, nothing is flagged."
                    </p>
                }
                    .into_any()
            })}
        </Suspense>
    }
}
