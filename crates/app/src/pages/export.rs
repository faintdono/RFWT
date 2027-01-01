//! Export page: each download with who it is for and what it holds. The
//! downloads are plain links to the export routes in the server crate, which
//! check the session and the role and record the export in the activity log.

use leptos::prelude::*;
use leptos_meta::Title;

use super::{Loading, error_view, use_engagement};
use super::{PAGE_HEADER, PAGE_META, PAGE_TITLE};

/// One export: who it is for, what it holds, and its download buttons.
const CARD: &str = "section panel-static measure";
/// The download buttons of an export, side by side.
const DOWNLOADS: &str = "flex flex-wrap gap-2";

#[component]
pub fn ExportPage() -> impl IntoView {
    let engagement = use_engagement();

    view! {
        <Transition fallback=Loading>
            {move || Suspend::new(async move {
                let e = match engagement.await {
                    Ok(e) => e,
                    Err(err) => return error_view(err),
                };
                let id = e.id;
                view! {
                    <Title text=crate::pages::title_text(format!("Export | {} | RFWT", e.name))/>
                    <header class=PAGE_HEADER>
                        <div class=PAGE_TITLE>
                            <h1>"Export"</h1>
                            <p class=PAGE_META>
                                "Pick the export by who will read it. Every download is recorded in the activity log."
                            </p>
                        </div>
                    </header>

                    <section class=CARD aria-labelledby="export-full-h">
                        <h2 id="export-full-h">"Full technical record"</h2>
                        <p>
                            "For whoever writes the report, and for other tools. Everything on the engagement: findings with their write-ups and evidence, checklist results, the operation log, cleanup, assets and scope. The JSON also has the time line by ATT&CK technique and the path through the assets. The team's own infrastructure is in the full JSON export only: not in the Markdown draft, the SysReptor file, the summary or the defenders' list. The stored credentials are listed in the full JSON export only, and there without their secret values; a secret is read on the Credentials page, one at a time."
                        </p>
                        <div class=DOWNLOADS>
                            <a class="btn" href=format!("/engagements/{id}/report.md") download="">
                                "Report draft (Markdown)"
                            </a>
                            <a class="btn" href=format!("/engagements/{id}/export.json") download="">
                                "Full export (JSON)"
                            </a>
                            <a class="btn" href=format!("/engagements/{id}/sysreptor.json") download="">
                                "Findings for SysReptor (JSON)"
                            </a>
                        </div>
                        <p class="help">
                            "The Markdown is a draft to paste into a report template and edit. Evidence with a redacted copy is exported as that copy. Screenshots and files are named with their SHA-256, not embedded. The SysReptor file is read by its reptor finding command; docs/sysreptor.md lists which field goes where."
                        </p>
                    </section>

                    <section class=CARD aria-labelledby="export-summary-h">
                        <h2 id="export-summary-h">"Summary of findings"</h2>
                        <p>
                            "For a status update, or a first call with the client. The engagement, its dates and scope, the findings counted by severity and by fix status, then one line per finding: severity, title, target and fix status."
                        </p>
                        <div class=DOWNLOADS>
                            <a class="btn" href=format!("/engagements/{id}/summary.md") download="">
                                "Summary (Markdown)"
                            </a>
                        </div>
                        <p class="help">"No descriptions, notes or evidence."</p>
                    </section>

                    <section class=CARD aria-labelledby="export-defenders-h">
                        <h2 id="export-defenders-h">"For the client's defenders"</h2>
                        <p>
                            "For the client's security team, to match their alerts to the test. The time line of the operation log (time in UTC, source, destination, tool and command), then every target and address touched, from the assets, the log and the findings' targets. After that the activity counted by ATT&CK tactic and technique, and the assets in the order they were first touched."
                        </p>
                        <div class=DOWNLOADS>
                            <a class="btn" href=format!("/engagements/{id}/defenders.md") download="">
                                "Defenders' list (Markdown)"
                            </a>
                            <a class="btn" href=format!("/engagements/{id}/defenders.csv") download="">
                                "Defenders' list (CSV)"
                            </a>
                        </div>
                        <p class="help">
                            "Leaves out who ran each command, its output and note, and everything written on findings and evidence. The order of the assets is an order in time; where it says an action ran from another asset, that is inferred from the source of a log entry. Commands are exported as they were logged: read them for passwords and tokens before you send the file."
                        </p>
                    </section>

                    <section class=CARD aria-labelledby="export-lists-h">
                        <h2 id="export-lists-h">"Single lists"</h2>
                        <p>"One list as a spreadsheet, as the team sees it."</p>
                        <div class=DOWNLOADS>
                            <a class="btn" href=format!("/engagements/{id}/checklist/csv") download="">
                                "Checklist results (CSV)"
                            </a>
                            <a class="btn" href=format!("/engagements/{id}/oplog/csv") download="">
                                "Operation log (CSV)"
                            </a>
                            <a class="btn" href=format!("/engagements/{id}/activity/csv") download="">
                                "Activity log (CSV)"
                            </a>
                        </div>
                        <p class="help">
                            "These carry internal notes, command output and names. They are for the team, not for the client."
                        </p>
                    </section>
                }
                    .into_any()
            })}
        </Transition>
    }
}
