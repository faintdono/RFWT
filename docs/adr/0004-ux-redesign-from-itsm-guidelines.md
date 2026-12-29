# ADR-0004: Restructure the interface around the working loop

**Status:** Accepted; steps 1 to 6 built (see "As built" at the end)
**Date:** 2026-12-30
**Deciders:** project maintainers

## Context

RFWT's screens grew feature by feature. Each engagement has nine pages of
equal weight (Overview, Findings, Checklist, Team, Operation log, Cleanup,
Scope, Assets, Activity), one layout for every role, and the handoff lives
inside the Team page. The visual system (DESIGN.md: a dense dark
security-tool workspace) was redone recently and is sound. What has not been
designed as a whole is the structure: what a person sees first, how they get
from an overview to a detail, and how the tool fits a day of testing.

This record reviews the interface against a published framework and proposes
a restructuring. It changes structure and interaction, not the visual system.

### The framework

P. Jaferian, D. Botta, F. Raja, K. Hawkey, K. Beznosov, *Guidelines for
Designing IT Security Management Tools*, CHIMIT 2008
(doi:10.1145/1477973.1477983). The authors collected 164 recommendations
from the literature and from interviews with security practitioners and
merged them into 19 guidelines in four layers. Lower layers apply to almost
every security tool; upper layers depend on the organisation and the task.

1. **General usability.** Ordinary usability rules, with help and
   documentation singled out.
2. **Technological complexity.** Make tools combinable; support knowledge
   sharing; offer different presentations and ways to interact; show
   information at several levels of abstraction; be customisable; help with
   prioritising tasks.
3. **Organisational complexity.** Integrate communication and keep an
   archive; give each kind of stakeholder a suitable interface and flexible
   reports; fit into a larger workflow and support collaboration.
4. **Task specific.** For configuration: manageable, rehearsable, easy to
   change, with meaningful errors. For analysis: customisable alerting,
   automatic detection, correlation and filtering.

The paper is about tools for defenders (intrusion detection, patching,
access control). RFWT is used by testers. The lower two layers and the
organisational layer transfer directly; the task layer transfers in part:
RFWT has little configuration, and its "analysis" is correlating evidence,
log entries and findings, not detecting attacks.

### Review of RFWT against the 19 guidelines

Based on the code and on the screens checked during the recent work, not on
a usability test with pentesters. "Gap" is what the guideline asks for that
RFWT does not do.

| # | Guideline | RFWT today | Gap |
|---|---|---|---|
| 1 | Help and documentation | Field hints; docs are Markdown files in the repository | No help inside the application, which matters on an isolated network; no hint of what to do first on an empty engagement |
| 2 | Combinable tools | REST API, MCP, JSON and Markdown export, importers for Nmap, Burp, Nessus and Nuclei, `rfwt-run` for shell commands | Capturing from the tools in use (proxy, terminal) still means switching to RFWT and filling a form |
| 3 | Knowledge sharing | Finding library, checklist templates | Nothing learned in one engagement flows back: a good finding cannot be promoted to the library from where it is written; no notes page |
| 4 | Different presentations and interaction | Tables, a severity strip, a progress radar | One way to do each thing, almost all by pointer: no keyboard path for capture or navigation, no timeline or board view |
| 5 | Levels of abstraction | Overview page, then full pages | Two extremes: counts, or everything. No preview of a finding from the list, no summary of one person's or one asset's state |
| 6 | Customisability | Custom engagement fields, templates, branding | Filters live in the address only: no saved views, no choice of columns |
| 7 | Task prioritisation | Severity, fix status, an assignee | No "what should I do next": nothing ranks unassigned findings, findings without evidence, checklist items not started, changes requested |
| 8 | Communication integration | Comments on checklist items; a review note on findings | No conversation on a finding; no notice inside the application that something needs me |
| 9 | Archiving | Hash-chained activity log, kept deletions, CSV export | Strong. Hard to read as a story: no filter by person and day in one step |
| 10 | Interface suited to each stakeholder | Roles decide what may be done (ADR-0001) | Roles do not decide what is shown: a viewer and a pentester land on the same page with the same weight on everything |
| 11 | Flexible reporting | One JSON export, one Markdown draft | One audience. No short summary for a manager, no list for the client's defenders |
| 12 | Fit a larger workflow | Engagement status; handoff with review states | The steps of the workflow are not visible as steps: nothing shows where an engagement stands or what the next step is |
| 13 | Collaboration | Live refresh, assignee | No sign of who else is here or editing; nothing brings a person who joins late up to date |
| 14 | Manageable configuration | Plug-and-play start, first-run page | Good after the recent work |
| 15 | Rehearsal and planning | Preview before a scan import | No preview of what a handoff file will change before importing it; no preview of a checklist template before adding it |
| 16 | Easy to change | Settings are few | Fine |
| 17 | Meaningful errors | Handoff messages say what happened and what to do | Several messages still end in "the server log has details", which a pentester on a laptop will not read |
| 18 | Customisable alerting, automatic detection | Out-of-scope warnings on findings and log entries | No other checks: duplicate findings, evidence with no finding, findings with no evidence are counted on the overview but not offered as a list to work through |
| 19 | Correlation and filtering | Search across engagements; filters per page | No view that puts log entries, evidence and findings on one time line or under one asset. Clocks of field copies differ and nothing shows it |

Three gaps recur: no view shaped by role and by "what needs me" (7, 10, 12,
13), only two levels of detail (5, 19), and capture that interrupts the work
(2, 4). The product principle "capture during the work, not after it" depends
on the third.

## Decision

Restructure the interface around the loop a person actually runs, **capture,
organise, review, hand off**, in six steps that can each ship alone. Keep
the visual system, the routes that exist, server rendering, and the size and
speed budgets.

### 1. Four areas instead of nine equal pages

| Area | Pages | Who uses it most |
|---|---|---|
| **Work** | Findings, Checklist, Operation log | Pentester |
| **Context** | Scope and rules, Assets, Team | Everyone, read mostly |
| **Deliver** | Handoff and review (moved out of Team), Export, Cleanup | PM; pentester at the end of the day |
| **Record** | Activity | PM, reviewer |

The engagement menu shows the four groups with their pages under them, and a
count beside a page only when something there waits for the person signed in
(changes requested, awaiting review, out of scope). Existing addresses keep
working; Handoff gets its own page and the Team page links to it.

### 2. A home shaped by role: "Today"

The Overview becomes what needs this person, in this order, each a list that
links to the place where it is done:

- **Pentester:** findings assigned to me; changes the PM requested; my
  findings without evidence; checklist items I started; then *Send to the
  PM* with the time of the last return.
- **PM:** returns to import; findings awaiting review, by person; progress by
  person and by checklist; unassigned findings; engagement state and the
  next step in it.
- **Viewer:** state of the engagement, severity counts, what changed since
  the last visit. No actions.

The numbers that fill today's Overview move below this, as the summary.

### 3. Capture without leaving the work

- **Capture box** on every engagement page, opened with one key: paste a
  screenshot, a request and response, or command output; choose a finding or
  leave it in **Unsorted**. Unsorted is a list under Work that has to be
  emptied, so nothing is lost and nothing has to be classified in the moment.
- **Command box** (one key): go to a page, open a finding by name, start a
  capture, search. Everything in it is also reachable by pointer.
- **Keys** for the frequent actions, listed on a help sheet opened with `?`.
- Outside the application: the proxy extension from the roadmap and
  `rfwt-run` post into Unsorted through the existing API.

### 4. Three levels of detail, everywhere the same

List, then preview, then full page. Selecting a row opens a preview beside
the list (title, severity, state, first evidence, last change) without
leaving it; the full page opens from there. The finding page is divided into
*Write-up*, *Evidence*, *Review and retest*, *History*, so a long finding is
not one scroll. The same pattern serves assets and log entries.

### 5. One filter bar, saved views, and a time line

- The same filter bar on Findings, Log, Evidence and Activity: text,
  person, asset, severity or kind, time. A filter can be saved under a name
  per person; the address still carries it, so a view can be sent to a
  colleague.
- **Time line** for an engagement or one asset: log entries, evidence and
  finding changes in one sequence, with the source RFWT marked on entries
  that came through a handoff and a note where its clock disagrees with the
  order of the record.
- **Checks to work through** instead of counts: evidence with no finding,
  findings with no evidence, findings with no score, possible duplicates
  (same target and similar title).

### 6. Help, messages and reports for the person in front of it

- **Help inside the application**, served from the binary: a short page per
  area, the handoff runbooks, the key sheet. An empty engagement says what
  to do first.
- **Messages** say what happened and what to do next; none points to a log
  the reader cannot see.
- **Preview before change:** importing a handoff file first shows what it
  will add, change and remove, then asks; adding a checklist template shows
  its items first.
- **Export for an audience:** the existing export gets presets (full
  technical record; short summary of findings by severity and state;
  indicators and time line for the client's defenders). Formats stay JSON
  and Markdown; rendering a report stays out of scope.
- **Conversation on a finding:** the review note becomes a short thread that
  travels in handoff files like checklist comments do.
- **Who is here** (shared server only): the people viewing an engagement, and
  a mark on a finding someone else has open for editing, with a refusal
  instead of a silent overwrite when both save.

## Options Considered

### Option A: Keep the structure, fix the gaps one by one

| Dimension | Assessment |
|-----------|------------|
| Complexity | Low |
| Cost | Days per item |
| Scalability | Each new feature adds another equal page or panel |
| Team familiarity | High |

**Pros:** nothing moves; no relearning; each fix is small.
**Cons:** the three recurring gaps are structural. A capture box without an
Unsorted list, or a review list inside the Team page, repeats what exists
today: features that work and are hard to find.

### Option B: Restructure around the working loop (chosen)

| Dimension | Assessment |
|-----------|------------|
| Complexity | Medium; six steps, each shippable alone |
| Cost | About two to three months of work in total; step 1 and 2 in two weeks |
| Scalability | New features have a place: an area, a list on Today, a kind in the capture box |
| Team familiarity | Same stack and visual system; new component: a preview pane |

**Pros:** answers the role, level-of-detail and capture gaps together;
follows the product's first principle; keeps every address and the visual
system.
**Cons:** people who know the current menu must relearn it once; more
client-side behaviour (keys, preview pane) raises the hydration risk that
caused faults before.

### Option C: A command-first interface

Most work through the command box and keys, pages as secondary.

| Dimension | Assessment |
|-----------|------------|
| Complexity | High |
| Cost | A rewrite of interaction on every page |
| Scalability | Good for experts |
| Team familiarity | Low |

**Pros:** fastest for a practised pentester.
**Cons:** fails PMs and viewers, who use RFWT a few times a day; hides what
exists from a new team member; most code runs in the browser, against the
size budget and server rendering.

## Trade-off Analysis

- **Structure against stability.** B moves things people have learned. The
  cost is paid once and is small while few people use RFWT; it grows with
  every release that keeps nine equal pages.
- **Speed of capture against weight in the browser.** Keys, the capture box
  and the preview pane are browser code. The budget stays 7 MB of WASM, and
  each step is measured with `tools/measure-load.mjs`; a step that breaks the
  budget is redesigned as server-rendered forms with small enhancements.
- **Role-shaped views against one truth.** Showing different things to
  different roles must never hide data a role may read. Today lists are
  shortcuts into the same pages, not separate data.
- **Offline against collaboration features.** Presence and edit marks exist
  only on a shared server. On a local RFWT the same space shows the handoff
  state. Threads on findings must go through packages, which makes that item
  larger than it looks.
- **What the paper cannot tell us.** Its evidence is interviews with
  defenders in 2008, and the authors call the set preliminary. It tells us
  which questions to ask; it does not tell us that pentesters want a time
  line. Steps 1 to 3 rest on RFWT's own principle and on observed friction;
  steps 5 and 6 should be confirmed with two or three users before building.

## Consequences

- **Easier:** finding what needs attention; capturing in the moment; adding
  features without adding menu entries; explaining the tool as a loop.
- **Harder:** more interaction states to test for hydration faults; a second
  place (Today) that must stay consistent with the lists it summarises;
  handoff packages gain a row type if threads on findings are built.
- **To revisit:** whether Unsorted fills up and is ignored; whether the
  preview pane is used or people open the full page anyway; the key
  bindings, after real use; the time line, once the red-team items of the
  roadmap (ATT&CK time line, attack path) are designed, since they overlap.

## Action Items

Each step ends with: tests, a hydration check on the changed pages, a load
measurement, and screenshots at laptop width in both themes.

1. [ ] **Areas and Handoff page.** Group the engagement menu into Work,
   Context, Deliver, Record; move the handoff box to its own page; counts
   beside pages. (About one week.)
2. [ ] **Today.** Role-shaped lists above the summary on the Overview.
   (About one week.)
3. [ ] **Capture.** Capture box, Unsorted list, command box, key sheet.
   (Two to three weeks; the most new browser code.)
4. [ ] **Preview pane and finding sections.** On Findings first, then
   Assets and Log. (Two weeks.)
5. [ ] **Filter bar, saved views, checks, time line.** Confirm the time line
   with users first. (Three weeks.)
6. [ ] **Help in the application, messages, preview before import, export
   presets.** Small items, any order. (Two weeks.) Threads on findings and
   presence are separate items after these.
7. [ ] Before step 3: watch two or three people use RFWT for an hour of real
   work and adjust steps 3 to 5 to what is seen.
8. [ ] Update DESIGN.md with the new components (area menu, preview pane,
   capture box, command box) as each ships.

## As built

Steps 1 to 6 were built together, each by its own agent on its own files,
then merged and checked as a whole. Action item 7 (watching people use RFWT
before step 3) was skipped by decision; the time line, capture box and keys
are therefore unconfirmed with real users.

What exists:

- **Menu** in four areas with thirteen entries; counts beside Findings,
  Unsorted and Handoff only when something waits for the person signed in.
- **Handoff page** at `/engagements/:id/handoff`, moved out of the Team page,
  with a **preview** of what a file would change before it is imported.
- **Today** at the top of the Overview, by role.
- **Capture box** (`c`), **command box** (`/` or Ctrl/Cmd+K), **key sheet**
  (`?`), `g` then a letter to go to a page; **Unsorted** evidence with a page
  to attach or delete it; `POST /capture`.
- **Preview pane** beside the Findings list (`?preview=<id>`); the finding
  page in four sections (`?tab=`).
- **Filter bar with saved views** on Findings, Operation log, Activity and
  the Time line; **Checks**; **Time line**.
- **Help** at `/help`; **Export** page with a short summary and a list for
  the client's defenders; a preview of a checklist template before adding it;
  messages no longer point to a server log.

Differences from the plan, and things to know:

- Deleting a finding used to delete every piece of evidence with no link on
  the engagement. With Unsorted that would have emptied it, so pruning now
  removes only what was linked to the deleted item. Restoring deleted
  evidence whose finding is gone brings it back as unsorted.
- "Since the last visit" for viewers is not possible: nothing records a
  visit. Today shows the latest changes instead.
- The Today lists for review state, missing evidence and creator link to the
  plain Findings page: it has no filter for those yet.
- Time line entries for finding changes are matched to findings by title,
  because the activity log holds no finding id.
- Saved views are personal and local to one RFWT (migration 0030); they do
  not travel in handoff files.
- Not built, as planned: threads on findings, presence, the proxy extension.
- **Size:** the WASM grew from 6.40 MB to 7.87 MB (1.52 MB to 1.82 MB on the
  wire), above the 7 MB budget set in phase 1. Measured load cost on the
  release build: pages paint at about 0.1 s and settle within 0.14 to 0.18 s
  (0.12 to 0.16 s before), 0.55 s with the CPU slowed four times (0.47 to
  0.49 s before). The budget has to be raised or the size brought down; that
  decision is open.

Checked on the merged result: formatting; clippy for server and browser
builds; 201 application tests, 16 server unit tests and 26 server integration
tests; a release build; no hydration error in three loads of each of twenty
pages; the capture box, command box, key sheet and go-to keys driven with
real key presses in Chrome, which found and fixed one fault (a box closed the
moment it was first opened); screenshots of the main pages.

Not checked: Firefox and Safari; phone widths; drag and drop of files; the
saved-views menu by keyboard; every new page in the light theme; Windows.
