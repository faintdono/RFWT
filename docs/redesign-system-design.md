# RFWT UI redesign: system design

Status: in progress (2026-11-29). Decisions: [ADR-0002](adr/0002-visual-redesign-architecture.md). Direction contract: `.impeccable/surfaces/style-main-css.md`. Chosen sketch: `.impeccable/mocks/decision/r1-canon.html`.

> **Update, 2026-12-28.** The redesign shipped, and its styling has since moved to Tailwind CSS v4 (see the update under Option D in ADR-0002). The page anatomy, the design rules and the shared Leptos components in this document still hold. What no longer matches the code:
>
> - **Stylesheets.** There are two sources: `style/tailwind.css` (the theme tokens and the shared parts: button, field, tag, chip, code, empty state, help and form messages) and `style/main.css` (rules that depend on declaration order, on pseudo-elements or on state set by script). cargo-leptos builds both into `pkg/rfwt.css`.
> - **Class names.** Page layout is written as Tailwind utilities in the view code. Many classes in the tables of section 4 no longer exist as CSS rules, among them `.context-bar` (now only a marker that keeps the bar out of the page's width limit), `.engagement-bar`, `.skeleton` and the per-page classes.
> - **Sections 5 to 7** (file ownership between agents, partials merged by hand, the trade-offs of one stylesheet) record how the redesign was carried out and are kept as history.

## 1. Requirements

**Functional:** every signed-in page and the sign-in page take on one shared anatomy and component set. Behavior stays the same: the same server functions, routes, forms, field names, authorization checks and confirm steps. One addition: the findings list gets search, a severity filter and sorting, all done in the browser over rows that are already loaded.

**Non-functional:**
- WCAG AA contrast in both themes: 4.5:1 for text, 3:1 for control edges.
- Visible focus on every control, and 44px touch targets on coarse pointers.
- Works from 375px to 1440px and wider with no sideways page scroll.
- No external assets. The strict CSP stays.
- Captured HTTP and tool output stay inert text.
- `prefers-reduced-motion` is respected.

**Constraints:**
- Leptos 0.8 with SSR and hydration.
- One stylesheet, `style/main.css`, compiled by cargo-leptos. (No longer true; see the update at the top.)
- The code can't be compiled right now (the MSVC linker is missing). Rust has to be written conservatively, using only APIs already used in this codebase.
- Several agents work at once, divided by file ownership (section 5).

**Quality bar:** Linear, GitHub (Primer), Sentry, SysReptor/PlexTrac.

## 2. Page anatomy (every signed-in page)

```
┌ sidebar 232px ┐┌ context bar (engagement pages only): name · client · type · window · role pill ┐
│ RFWT          ││                                                                                   │
│ Engagements   │├───────────────────────────────────────────────────────────────────────────────────┤
│ THIS ENGAGEMNT││ page-header:  Title                                          [secondary] [Primary] │
│  Overview     ││               meta line: 6 findings · 11 evidence items · updated 2026-11-28 07:58 │
│  Findings ◀   ││ summary-strip (when the page has counts): Critical 1 │ High 1 │ … │ Total 6         │
│  …            ││ toolbar (when a list is filterable): [search] [filter] [sort]       Showing 6 of 6 │
│ AI access     ││ table-wrap > data-table                                                            │
│ ADMINISTRATION││   rows 40px: pill · num · title link · mono target · count · mono time             │
│  …            ││ empty / loading / error states in the same slot as the table                      │
│ (DA) devadmin ││                                                                                    │
│ [Account][Out]│└───────────────────────────────────────────────────────────────────────────────────┘
└───────────────┘
```

**Detail pages** (finding, checklist item): the page header, then
`.detail-layout`. That is a main column (description, impact, remediation,
evidence viewers) and a 280px `.detail-aside` holding a `.meta-list` (severity,
CVSS, checklist ref, reporter, updated, actions), the GitHub issue-sidebar
pattern. Below 1024px the aside stacks above the main column.

**Under 768px:** the sidebar collapses to a top bar with the existing Menu
toggle. The context bar wraps. The summary strip becomes a 3-column grid.
Tables scroll inside `.table-wrap` only.

## 3. Token roles (ADR-0002 §1)

`@layer world, roles, base, components, pages;`

World tokens for each theme are the existing values (see DESIGN.md): slate
`#0b1120` / `#111a2c` / `#1a2438`, hairline `#233049`, control edge `#5f708c`,
ink `#e6ebf2`, muted `#94a3b8`, blue `#6aa2ff`, plus the severity set and
their light-theme counterparts.

The role tokens are the only names components may use:

| Role token | Meaning |
|---|---|
| `--color-ground` | page background, input wells, code wells |
| `--color-panel` | sidebar, tables, panels, context bar |
| `--color-raised` | default buttons, row hover, count badges |
| `--color-rule` | hairlines, dividers, container borders |
| `--color-control-edge` | borders of interactive controls (3:1) |
| `--color-ink` / `--color-ink-muted` | text / secondary text |
| `--color-action`, `--color-on-action`, `--color-action-soft` | primary buttons, links, selection, current nav |
| `--color-focus` | focus outline |
| `--color-danger`, `--color-danger-soft` | destructive actions, errors |
| `--color-ok`, `--color-ok-soft` | success, "no issue" |
| `--color-warn`, `--color-warn-soft` | "No evidence yet" and other attention states (new; amber, AA in both themes) |
| `--color-sev-{critical,high,medium,low,info}`, `--color-on-critical` | severity |
| `--font-ui`, `--font-data` | system sans / system mono |
| `--radius` (4px), `--radius-pill` | shape |
| `--space-1…8` (4, 8, 12, 16, 20, 24, 32, 48px) | spacing |
| `--text-xs…xl` (11, 12, 13, 14, 16, 22px) | type ramp |
| `--row-h` (40px) | table row height |

Legacy aliases (`--bg`, `--surface`, `--accent` and the rest) stay defined, pointing at role tokens, until every page partial has moved over. They are removed in the integration pass.

## 4. Component contract (class names everyone codes against)

The design-system owner implements these in `@layer components`. Page owners only use them and never restyle them. A page that needs something different gets a page-scoped class in its own partial.

| Class / component | Markup contract |
|---|---|
| `.page-header` | `<header class="page-header"><div class="page-title"><h1>…</h1><p class="page-meta">…</p></div><div class="page-actions">…buttons…</div></header>`. `.page-meta` and `.page-actions` are optional. Replaces the old `.page-header-actions` modifier, which stays as an alias until integration. |
| `.page-meta` | muted 13px line. Parts separated by ` · ` text. Numbers use `<span class="num">`. |
| `.summary-strip` | `<ul class="plain summary-strip"><li class="summary-cell" data-severity="critical|…|total" class:is-zero=…><span class="summary-label"><span class="dot"></span>Critical</span><span class="summary-value num">1</span></li>…</ul>`. One bordered strip with dividers between cells. Use the `SeverityStrip` component. |
| `.toolbar` | `<div class="toolbar" role="search"><input class="toolbar-search" type="search" aria-label="…"><select class="toolbar-select" aria-label="…">…</select><span class="toolbar-count">Showing n of m</span></div>` |
| `.table-wrap > .data-table` | unchanged structure. Row height `--row-h`. Header cells uppercase 11px muted. `th[aria-sort]` shows an arrow. Hidden row actions stay as they are now. |
| `.sev-pill[data-severity]` | `<span class="sev-pill" data-severity="high"><span class="dot"></span>High</span>`. Critical is filled. Rendered only by `SeverityTag`. |
| `.chip` + modifier | `<span class="chip warn">No evidence yet</span>`. Modifiers: `neutral`, `warn`, `ok`, `danger`, `action`. Replaces ad-hoc `.tag` uses for states. `.tag` stays for status and role. |
| `.btn` family | unchanged API: `.btn`, `.btn.primary`, `.btn.danger`, `.btn.danger-quiet`, `.btn.small`, `summary.btn`. Restyled only. |
| `.field`, `.form-grid`, `.help`, `.form-error`, `.form-ok` | unchanged API. |
| `.panel`, `.panel-static`, `.danger-zone`, `.empty`, `.skeleton`, `.section` | unchanged API. |
| `.detail-layout`, `.detail-main`, `.detail-aside`, `.meta-list` | `.meta-list` is a `<dl>` of `<div><dt>…</dt><dd>…</dd></div>` pairs. |
| `.viewer` | evidence and code viewer: `<section class="viewer"><header class="viewer-head"><div class="viewer-title">…</div><div class="viewer-actions">…</div></header><pre class="code">…</pre><footer class="viewer-foot hash mono">sha256 …</footer></section>`. Screenshots use `<figure class="screenshot">` inside `.viewer` in place of the `<pre>`. |
| `.context-bar` | engagement context across the top of content (layouts.rs). `.engagement-bar` stays as an alias. |
| `.avatar` | `<span class="avatar" aria-hidden="true">DA</span>`. Circle for people, `.avatar.group` square for groups. Use the `Avatar` component. |
| `.segmented`, `.tabbar`, `.tab`, `.tab-count` | unchanged API, restyled. |

**Shared Leptos components** (`crates/app/src/pages/mod.rs`, owned by the design-system owner):

```rust
#[component] pub fn SeverityTag(severity: Severity) -> impl IntoView        // existing signature; new markup .sev-pill
#[component] pub fn SeverityStrip(counts: Vec<(Severity, i64)>, #[prop(optional)] show_total: bool) -> impl IntoView
#[component] pub fn Avatar(name: String, #[prop(optional)] group: bool) -> impl IntoView   // initials from the first two words
#[component] pub fn ConfirmDelete(label: &'static str, children: Children) -> impl IntoView  // unchanged
#[component] pub fn ProgressMeter(statuses: Vec<ItemStatus>) -> impl IntoView              // unchanged signature
```

`SeverityStrip` takes counts in `Severity::ALL` order (critical to info) and
renders `.summary-strip`. With `show_total`, it adds a Total cell.

## 5. Work split (parallel, by file ownership)

| Role | Owns (edits only these) | Page CSS output |
|---|---|---|
| **Design-system engineer** | `style/main.css` (world, roles, base and components layers; deletes the page-specific sections listed below once their owners have rewritten them into partials), `pages/mod.rs` (shared components, `LoginPage`, `AiAccessPage`, `NotFound`), `pages/layouts.rs` (sidebar, context bar) | in `main.css` |
| **Engagements engineer** | `pages/engagements.rs` (list, overview, new engagement), `pages/members.rs`, `pages/picker.rs` | `style/pages/engagements.css` |
| **Findings engineer** | `pages/findings.rs`, `pages/library.rs` | `style/pages/findings.css` |
| **Checklist engineer** | `pages/checklist.rs`, `pages/templates.rs` | `style/pages/checklist.css` |
| **Admin and logs engineer** | `pages/oplog.rs`, `pages/activity.rs`, `pages/admin.rs`, `pages/account.rs` | `style/pages/admin.css` |
| **Guidelines reviewer** (read-only) | reviews every changed file against the Web Interface Guidelines | report only |
| **Integrator** (main session) | concatenates partials into `@layer pages` in `main.css`, removes legacy aliases, resolves conflicts | — |
| **Finish reviewer** and **documenter** (impeccable agents) | review against the direction contract, then regenerate DESIGN.md | — |

Baseline copies of the original files, for reading old rules and markup while
`main.css` changes: the session scratchpad's `baseline/` folder (paths are
given in each agent's brief).

**Page-specific sections of the old `main.css` and who rewrites them:**
- Engagements owner:
  - Overview, severity tiles and overview side (lines ~506–552 and ~640–696 of the baseline)
  - Team (~876)
  - Groups and adding members, and the combobox (~895–1093)
  - New-engagement checklist tiles (~1667–1724)
- Findings owner:
  - Findings and evidence, and the segmented control (~697–875)
  - Finding write-up and CVSS (~2342–2456)
- Checklist owner:
  - Checklist (~1291–1666)
  - Checklists page (~1725–1835)
- Admin and logs owner:
  - Operation log (~1094–1198)
  - Activity (~1199–1290)
  - Accounts (~2457–end)
- Design-system owner keeps:
  - tokens, base, layout and sidebar, context bar, tags, tables, progress meter (~553–639)
  - shared blocks, buttons, forms, sign-in, skeleton, motion
  - the global responsive rules
- Responsive rules inside the two `@media` blocks move with the selectors they style.

## 6. Data flow

No change. The pages still call the same server functions through the same
resources and `ActionForm`s. The only new client state is three signals on the
findings list (`query: String`, `severity: Option<Severity>`,
`sort: SortKey`), derived over the loaded `Vec<FindingSummary>` with a
`Memo`/closure. No new server calls.

## 7. Trade-offs and what to revisit

- **One stylesheet with partials merged by hand** rather than `@import`
  bundling, which can't be checked without a build (ADR-0002 Option C).
  Revisit once builds work.
- **Uncompiled delivery:** each engineer restricts itself to Leptos patterns
  already in the file it edits. The integrator lists every place that needs
  a compile check.
- **Legacy class aliases** cost a little CSS for one pass, in exchange for
  being able to land page by page. They are removed at integration.
- **Client-side findings filter:** fine for engagement-sized lists (tens to
  low hundreds of rows). Revisit with server-side filtering if an engagement
  goes past about 1,000 findings.
