//! Help inside the application, at `/help`: short sections for a pentester in
//! the middle of work. The text is in this file and ships in the binary;
//! nothing is fetched. Every section has an id, so other pages can link to
//! `/help#handoff` and so on. The handoff section is condensed from
//! `docs/field-mode.md`: change both together.

use leptos::prelude::*;
use leptos_meta::Title;

use super::{PAGE_HEADER, PAGE_META, PAGE_TITLE};

/// One help section: a heading over text kept to a readable width.
const TOPIC: &str = "section measure scroll-mt-4";
/// A list whose items are sentences: room between them.
const STEPS: &str = "m-0 flex flex-col gap-2 pl-5";
/// A term and what it means, one pair under another.
const TERMS: &str = "m-0 grid grid-cols-[6.5rem_minmax(0,1fr)] gap-x-4 gap-y-2 max-xs:grid-cols-[minmax(0,1fr)] max-xs:gap-y-0 [&_dd]:m-0 max-xs:[&_dd]:mb-2 [&_dt]:font-[600]";
/// A key as it is printed on the keyboard.
const KEY: &str = "mono rounded-base border border-control-edge bg-raised px-1.5 py-0.5 text-sm";

/// The sections, in page order: id, then title. The contents list and the
/// headings are both written from this, so they cannot drift apart.
const TOPICS: [(&str, &str); 7] = [
    ("start", "First steps in an empty engagement"),
    ("loop", "The working loop"),
    ("menu", "The four menu areas"),
    ("capture", "Capturing evidence"),
    ("handoff", "Handing off without a shared server"),
    ("keys", "Keys"),
    ("roles", "Roles"),
];

/// The title of a section, for its heading.
fn title(id: &str) -> &'static str {
    TOPICS
        .iter()
        .find(|(topic, _)| *topic == id)
        .map_or("", |(_, title)| title)
}

/// A key cap.
fn key(label: &'static str) -> impl IntoView {
    view! { <kbd class=KEY>{label}</kbd> }
}

/// Help for any signed-in user. No data is loaded: the page is the same for
/// everyone and works offline.
#[component]
pub fn HelpPage() -> impl IntoView {
    view! {
        <Title text="Help | RFWT"/>
        <header class=PAGE_HEADER>
            <div class=PAGE_TITLE>
                <h1>"Help"</h1>
                <p class=PAGE_META>"How to work in RFWT, in the order you will need it."</p>
            </div>
        </header>
        <nav class="measure" aria-label="On this page">
            <ul class=STEPS>
                {TOPICS
                    .iter()
                    .map(|(id, title)| view! { <li><a href=format!("#{id}")>{*title}</a></li> })
                    .collect_view()}
            </ul>
        </nav>

        <section id="start" class=TOPIC aria-labelledby="start-h">
            <h2 id="start-h">{title("start")}</h2>
            <ol class=STEPS>
                <li>"Read Scope: what is in, what is out, when you may test and who to call."</li>
                <li>"Open the Checklist. If it is empty, ask the PM to add one."</li>
                <li>
                    "Write your first action in the Operation log when you run it: where you test from, the target and the tool."
                </li>
                <li>
                    "Capture the first thing worth keeping, even if it is not a finding yet. It waits in Unsorted."
                </li>
                <li>
                    "Working on your own machine? Send the PM a return at the end of the day. See "
                    <a href="#handoff">"Handing off"</a> "."
                </li>
            </ol>
        </section>

        <section id="loop" class=TOPIC aria-labelledby="loop-h">
            <h2 id="loop-h">{title("loop")}</h2>
            <dl class=TERMS>
                <dt>"Capture"</dt>
                <dd>
                    "Press " {key("c")}
                    " or use the capture box. Paste output, a request and response, or a screenshot. Sorting comes later."
                </dd>
                <dt>"Organise"</dt>
                <dd>
                    "Unsorted holds captures that belong to nothing yet. Attach each to a finding or a checklist item, or make a finding from it. Findings holds the write-ups."
                </dd>
                <dt>"Review"</dt>
                <dd>
                    "The PM reads each finding and approves it or asks for changes with a note. A finding changed afterwards waits for review again. Checks lists what is still missing."
                </dd>
                <dt>"Hand off"</dt>
                <dd>
                    "Handoff moves work between your RFWT and the PM's as files. Export makes what leaves the team."
                </dd>
            </dl>
        </section>

        <section id="menu" class=TOPIC aria-labelledby="menu-h">
            <h2 id="menu-h">{title("menu")}</h2>
            <dl class=TERMS>
                <dt>"Work"</dt>
                <dd>
                    "Findings: the write-ups, with severity and evidence. Unsorted: captures not attached yet. Checklist: what was tested and the result. Operation log: what ran, from where, against what."
                </dd>
                <dt>"Context"</dt>
                <dd>
                    "Scope: targets, testing windows, contacts and rules. Assets: hosts and applications with their addresses. Infrastructure: the team's own redirectors, domains, C2 servers and implants, each with its status; it is in the JSON export and in handoff files, and in nothing written for the client. Credentials: passwords, hashes, tokens and keys found during the work; the secret values are stored sealed, are shown one at a time and each time is logged; the page is there only where whoever runs this RFWT has turned on sealing of its secrets (docs/deployment.md, \"Sealing RFWT's secrets\"). Team: who is on the engagement, and as what."
                </dd>
                <dt>"Deliver"</dt>
                <dd>
                    "Handoff: files to and from the PM. Checks: what is missing before delivery. Export: the report draft, a summary and the list for the client's defenders. Cleanup: what testing left on targets."
                </dd>
                <dt>"Record"</dt>
                <dd>
                    "Activity: who changed what; it cannot be edited. Time line: everything on the engagement in time order, by ATT&CK technique, or as the path through the assets."
                </dd>
            </dl>
        </section>

        <section id="capture" class=TOPIC aria-labelledby="capture-h">
            <h2 id="capture-h">{title("capture")}</h2>
            <p>
                "The capture box takes text, a file or a pasted screenshot, and a short title. It saves at once with the time, your name and the SHA-256 of what you captured."
            </p>
            <ul class=STEPS>
                <li>"Opened on a finding or a checklist item, it attaches the capture there."</li>
                <li>
                    "Opened anywhere else, the capture goes to Unsorted. Nothing in Unsorted is in a report until you attach it."
                </li>
                <li>
                    "A password or token in evidence: redact it on the evidence. Exports then carry the redacted copy; the original stays in RFWT."
                </li>
            </ul>
        </section>

        <section id="handoff" class=TOPIC aria-labelledby="handoff-h">
            <h2 id="handoff-h">{title("handoff")}</h2>
            <p>
                "When client data may not sit on a server, the PM and each pentester run RFWT on their own machine and exchange encrypted files. Everything below is on the Handoff page."
            </p>
            <ol class=STEPS>
                <li>
                    <strong>"One code, once."</strong>
                    " The PM sends you a handoff file and tells you a code by voice or in person. Start RFWT, choose Open a handoff file, type the code and set your password. Nobody types a code after that: later files are encrypted to the RFWT they are for."
                </li>
                <li>
                    <strong>"Daily return."</strong>
                    " Press Download my return and send the file any way you like. Only the PM's RFWT can open it. Each return holds everything so far, so the next one replaces a lost one."
                </li>
                <li>
                    <strong>"Feedback."</strong>
                    " Drop the PM's file on the handoff box. The PM's notes appear on your findings. Nothing you wrote is overwritten."
                </li>
                <li>
                    <strong>"Final return."</strong>
                    " On the last day tick Final return before downloading. Your copy then locks. Keep it until the PM confirms the import, then remove it with "
                    <code class="mono">"rfwt-server wipe"</code> "."
                </li>
            </ol>
            <p>
                <strong>"Include every file."</strong>
                " Files leave out evidence the other side already has, to stay small. If an import says an evidence file is missing, nothing was imported: ask the sender to tick Include every file and send again."
            </p>
            <p>"A handoff file is not a backup. Back up the workspace folder."</p>
        </section>

        <section id="keys" class=TOPIC aria-labelledby="keys-h">
            <h2 id="keys-h">{title("keys")}</h2>
            <table class="data-table">
                <thead>
                    <tr>
                        <th scope="col">"Key"</th>
                        <th scope="col">"What it does"</th>
                    </tr>
                </thead>
                <tbody>
                    <tr>
                        <td>{key("c")}</td>
                        <td>"Capture"</td>
                    </tr>
                    <tr>
                        <td>{key("Ctrl")} " + " {key("K")} ", " {key("Cmd")} " + " {key("K")} " or " {key("/")}</td>
                        <td>"Command box: go to a page or start an action by name"</td>
                    </tr>
                    <tr>
                        <td>{key("?")}</td>
                        <td>"Key sheet"</td>
                    </tr>
                    <tr>
                        <td>{key("g")} " then " {key("f")}</td>
                        <td>"Go to Findings"</td>
                    </tr>
                    <tr>
                        <td>{key("g")} " then " {key("c")}</td>
                        <td>"Go to Checklist"</td>
                    </tr>
                    <tr>
                        <td>{key("g")} " then " {key("l")}</td>
                        <td>"Go to Operation log"</td>
                    </tr>
                    <tr>
                        <td>{key("g")} " then " {key("o")}</td>
                        <td>"Go to Overview"</td>
                    </tr>
                    <tr>
                        <td>{key("g")} " then " {key("h")}</td>
                        <td>"Go to Handoff"</td>
                    </tr>
                    <tr>
                        <td>{key("g")} " then " {key("u")}</td>
                        <td>"Go to Unsorted"</td>
                    </tr>
                </tbody>
            </table>
            <p class="help">"Single keys do nothing while you type in a field."</p>
        </section>

        <section id="roles" class=TOPIC aria-labelledby="roles-h">
            <h2 id="roles-h">{title("roles")}</h2>
            <dl class=TERMS>
                <dt>"PM"</dt>
                <dd>
                    "Manages the engagement: details, scope, team, checklists, review, handoff files and deleting findings."
                </dd>
                <dt>"Pentester"</dt>
                <dd>"Adds findings, evidence, checklist results, log entries and cleanup items."</dd>
                <dt>"Viewer"</dt>
                <dd>"Reads and downloads everything. Changes nothing."</dd>
            </dl>
            <p>
                "Your role is in the bar at the top of every engagement page, and the server checks it on every action. A closed engagement is read-only for everyone. On a copy made from a handoff file, the engagement details and the team come from the PM and are read-only."
            </p>
            <p>
                "Administrators manage users, groups, checklist templates, the finding library and API tokens. Being an administrator gives no role on an engagement."
            </p>
        </section>
    }
}
