---
version: 1
slug: "style-main-css"
primary_target: "style/main.css"
related_targets: ["crates/app/src/pages"]
---

# Surface brief: RFWT workspace (all signed-in pages and sign-in)

Scope: the whole RFWT web app: shell, engagement pages, admin, account, sign-in. Mode: Operate.
Audience and job: consultancy testers, PMs and viewers capturing and reviewing evidence during live engagements, for hours at a time, beside Burp and terminals.
Constraints: no assets fetched from outside the server; WCAG AA in both themes; captured HTTP stays inert text; no change to server functions, routes, authorization or form semantics (ADR-0002). Built uncompiled; must compile cleanly once the MSVC toolchain returns.
Quality bar: Linear, GitHub (Primer), Sentry, SysReptor/PlexTrac.
Chosen sketch: .impeccable/mocks/decision/r1-canon.html (the category-standard card).

## Direction contract

THESIS: The category standard, played straight at Linear/GitHub craft: a dense dark security workspace whose every page shares one anatomy (context bar, title with a meta line, summary strip, toolbar, table). It refuses world costume and refuses the half-finished dashboard: inconsistent headers, card soup, colour used for decoration.

OWN-WORLD: Slate ground #0b1120, panels #111a2c, raised #1a2438, hairlines #233049, ink #e6ebf2, muted #94a3b8, one blue #6aa2ff for action, focus and selection only. Severity is a pill with a dot (critical filled red). 4px radius, 1px hairlines, flat surfaces, a full light theme. System sans for the interface, system mono for records, tabular figures throughout.

STORY: Testers land on an engagement and see where it stands: counts, recent changes and what is missing evidence. They file findings and evidence without hunting. PMs see coverage and gaps and export. Viewers read without dead controls.

FIRST VIEWPORT: A 232px sidebar (wordmark, engagement links, admin group, user block with initials and role at the bottom). A full-width engagement context bar across the top of content: name, client and type, dates, role pill. Below it: page title with a meta line (for example "6 findings · 11 evidence items · updated 2026-11-28 07:58") and the primary action at right. A single segmented summary strip (Critical/High/Medium/Low/Info/Total). A table toolbar (search, severity filter, sort, "Showing n of m"). Then the table with 36–40px rows, severity pills, mono targets, evidence counts, and a "No evidence yet" warning chip.

FORM: The category standard (canon), taken by the user over the roll. seed:ea91b49e94bae7bc (reroll 1, canon chosen).

SIGNATURE: The "No evidence yet" chip and evidence counts inline on every finding row, so missing proof is visible everywhere a finding is listed.

FINISH: unreviewed and undocumented is unfinished; this build ends with the finish review, the verdict, DESIGN.md, and every shipping raster carrying its provenance

## Unresolved
- Findings search, filter and sort are client-side over loaded rows; the server stays unchanged.
- Build verification waits for the MSVC toolchain.
