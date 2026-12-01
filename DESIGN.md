---
name: RFWT
description: Self-hosted evidence workspace for pentest and red team engagements.
colors:
  ground: "#0b1120"
  panel: "#111a2c"
  raised: "#1a2438"
  rule: "#233049"
  control-edge: "#5f708c"
  ink: "#e6ebf2"
  ink-muted: "#94a3b8"
  action: "#6aa2ff"
  on-action: "#0b1120"
  action-soft: "rgb(106 162 255 / 0.14)"
  danger: "#f07a6e"
  danger-soft: "rgb(240 122 110 / 0.14)"
  ok: "#6fcf97"
  ok-soft: "rgb(111 207 151 / 0.14)"
  warn: "#e3b341"
  warn-soft: "rgb(227 179 65 / 0.12)"
  sev-critical: "#f0507b"
  on-critical: "#1a0b0a"
  sev-high: "#f85149"
  sev-medium: "#e8915c"
  sev-low: "#4fd1c5"
  ground-light: "#f5f7fa"
  panel-light: "#ffffff"
  raised-light: "#eef2f7"
  rule-light: "#dde3ec"
  control-edge-light: "#6b7a90"
  ink-light: "#0f172a"
  ink-muted-light: "#475569"
  action-light: "#1d4ed8"
  on-action-light: "#ffffff"
  action-soft-light: "rgb(29 78 216 / 0.08)"
  danger-light: "#991b1b"
  danger-soft-light: "rgb(153 27 27 / 0.07)"
  ok-light: "#2f6b45"
  ok-soft-light: "rgb(47 107 69 / 0.08)"
  warn-light: "#8a5a00"
  warn-soft-light: "rgb(138 90 0 / 0.1)"
  sev-critical-light: "#9f1239"
  on-critical-light: "#ffffff"
  sev-high-light: "#b3261e"
  sev-medium-light: "#a64b00"
  sev-low-light: "#0f766e"
typography:
  headline:
    fontFamily: "ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, sans-serif"
    fontSize: "22px"
    fontWeight: 600
    lineHeight: "28px"
    letterSpacing: "-0.01em"
  title:
    fontFamily: "ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, sans-serif"
    fontSize: "16px"
    fontWeight: 600
    lineHeight: 1.25
  body:
    fontFamily: "ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, sans-serif"
    fontSize: "14px"
    fontWeight: 400
    lineHeight: 1.5
  control:
    fontFamily: "ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, sans-serif"
    fontSize: "13px"
    fontWeight: 500
    lineHeight: 1.25
  meta:
    fontFamily: "ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, sans-serif"
    fontSize: "13px"
    fontWeight: 400
    lineHeight: "20px"
  small:
    fontFamily: "ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, sans-serif"
    fontSize: "12px"
    fontWeight: 500
    lineHeight: "18px"
  label:
    fontFamily: "ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, sans-serif"
    fontSize: "11px"
    fontWeight: 600
    lineHeight: "16px"
    letterSpacing: "0.06em"
  mono:
    fontFamily: "ui-monospace, Cascadia Mono, JetBrains Mono, Menlo, Consolas, monospace"
    fontSize: "13px"
    fontWeight: 400
    lineHeight: 1.6
    fontFeature: "tnum"
  stat:
    fontFamily: "ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, sans-serif"
    fontSize: "24px"
    fontWeight: 600
    lineHeight: "32px"
    fontFeature: "tnum"
  wordmark:
    fontFamily: "ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, sans-serif"
    fontSize: "15px"
    fontWeight: 700
    lineHeight: 1
    letterSpacing: "0.12em"
rounded:
  mark: "2px"
  base: "4px"
  pill: "999px"
spacing:
  "1": "4px"
  "2": "8px"
  "3": "12px"
  "4": "16px"
  "5": "20px"
  "6": "24px"
  "7": "32px"
  "8": "48px"
components:
  button:
    backgroundColor: "{colors.raised}"
    textColor: "{colors.ink}"
    typography: "{typography.control}"
    rounded: "{rounded.base}"
    padding: "0 12px"
    height: "32px"
  button-primary:
    backgroundColor: "{colors.action}"
    textColor: "{colors.on-action}"
    rounded: "{rounded.base}"
    padding: "0 12px"
    height: "32px"
  button-pressed:
    backgroundColor: "{colors.action-soft}"
    textColor: "{colors.ink}"
    rounded: "{rounded.base}"
    padding: "0 12px"
    height: "32px"
  button-danger:
    backgroundColor: "{colors.danger}"
    textColor: "{colors.ground}"
    rounded: "{rounded.base}"
    padding: "0 12px"
    height: "32px"
  button-danger-quiet:
    textColor: "{colors.danger}"
    rounded: "{rounded.base}"
    padding: "0 12px"
    height: "32px"
  button-small:
    typography: "{typography.small}"
    rounded: "{rounded.base}"
    padding: "0 10px"
    height: "26px"
  input:
    backgroundColor: "{colors.ground}"
    textColor: "{colors.ink}"
    rounded: "{rounded.base}"
    padding: "5px 10px"
    height: "32px"
  toolbar:
    backgroundColor: "{colors.panel}"
    rounded: "{rounded.base}"
    padding: "10px 16px"
  summary-cell:
    backgroundColor: "{colors.panel}"
    typography: "{typography.stat}"
    padding: "14px 18px"
  table-header:
    textColor: "{colors.ink-muted}"
    typography: "{typography.label}"
    padding: "10px 16px"
  table-row:
    backgroundColor: "{colors.panel}"
    textColor: "{colors.ink}"
    padding: "6px 16px"
    height: "40px"
  sev-pill:
    typography: "{typography.small}"
    rounded: "{rounded.base}"
    padding: "1px 8px"
  sev-pill-critical:
    backgroundColor: "{colors.sev-critical}"
    textColor: "{colors.on-critical}"
    rounded: "{rounded.base}"
    padding: "1px 8px"
  chip:
    textColor: "{colors.ink-muted}"
    typography: "{typography.small}"
    rounded: "{rounded.base}"
    padding: "1px 8px"
  chip-warn:
    backgroundColor: "{colors.warn-soft}"
    textColor: "{colors.warn}"
    rounded: "{rounded.base}"
    padding: "1px 8px"
  chip-ok:
    backgroundColor: "{colors.ok-soft}"
    textColor: "{colors.ok}"
    rounded: "{rounded.base}"
    padding: "1px 8px"
  chip-danger:
    backgroundColor: "{colors.danger-soft}"
    textColor: "{colors.danger}"
    rounded: "{rounded.base}"
    padding: "1px 8px"
  chip-action:
    backgroundColor: "{colors.action-soft}"
    textColor: "{colors.action}"
    rounded: "{rounded.base}"
    padding: "1px 8px"
  filter-chip:
    textColor: "{colors.ink-muted}"
    typography: "{typography.control}"
    rounded: "{rounded.pill}"
    padding: "4px 12px"
    height: "32px"
  tab:
    textColor: "{colors.ink-muted}"
    typography: "{typography.control}"
    rounded: "{rounded.pill}"
    padding: "4px 12px"
    height: "32px"
  tab-selected:
    backgroundColor: "{colors.action-soft}"
    textColor: "{colors.ink}"
    rounded: "{rounded.pill}"
    padding: "4px 12px"
    height: "32px"
  nav-link:
    textColor: "{colors.ink-muted}"
    typography: "{typography.body}"
    rounded: "{rounded.base}"
    padding: "6px 10px"
  nav-link-current:
    backgroundColor: "{colors.action-soft}"
    textColor: "{colors.ink}"
    rounded: "{rounded.base}"
    padding: "6px 10px"
  context-bar:
    backgroundColor: "{colors.panel}"
    textColor: "{colors.ink}"
    padding: "12px 32px"
    height: "56px"
  viewer:
    backgroundColor: "{colors.panel}"
    rounded: "{rounded.base}"
    padding: "10px 16px"
  code-well:
    backgroundColor: "{colors.ground}"
    textColor: "{colors.ink}"
    typography: "{typography.mono}"
    rounded: "{rounded.base}"
    padding: "14px 16px"
  avatar:
    backgroundColor: "{colors.raised}"
    textColor: "{colors.ink-muted}"
    typography: "{typography.label}"
    size: "28px"
  detail-aside:
    width: "280px"
---

# Design System: RFWT

## Overview

**Creative North Star: "The Evidence Locker"**

RFWT looks like a well-kept evidence room. Everything is ordered, labelled and sealed, and nothing is there for decoration. This is the category standard for security work, played straight at Linear and GitHub craft: a dense dark workspace in cool slate, one blue for interaction, one 4px corner, system fonts only. The interface stays quiet so the captured material (requests, responses, tool output, screenshots, hashes) can be read and trusted. Wherever color appears it has a meaning. Blue is something you can act on. Rose, red, orange and teal are severity. Amber means "needs attention" (missing evidence). Green means "no issue." Nothing else gets color.

Every signed-in page uses the same anatomy, top to bottom: a 232px sidebar, then on engagement pages a context bar across the full content column, a page header with a title and a meta line, a summary strip when the page has counts, a toolbar when the list can be filtered, and then the table. Detail pages swap the table for a main column with a 280px aside. Because the order is always the same, the pages read as one tool.

The default theme is dark, built for long operator shifts beside terminals and Burp. A full light theme follows `prefers-color-scheme`. Every text pair passes WCAG AA in both themes (4.5:1 for text, 3:1 for control edges). Components are utilitarian and exact: tool-like and literal, with form following the data. Tables are the main layout, numbers sit in tabular figures, and destructive controls stay quiet until hovered.

**Key Characteristics:**
- One page anatomy everywhere: context bar, title with meta line, summary strip, toolbar, table.
- Dark first, in cool slate neutrals, with a light theme that is a full equal.
- One accent (Signal Blue) reserved for actions, links, focus, selection and the current location.
- One 4px corner on every box. Pills are only for tabs, filter chips, counts and meters, and circles only for avatars.
- Flat. Depth comes from three tonal steps and 1px hairlines, never from shadows at rest.
- System sans for the interface and system mono for anything captured, typed into a target or counted.
- Dense: a 13 and 14px working size, 40px table rows, 32px controls.

## Colors

A cool slate palette with one blue signal, an amber attention state and a severity ladder that is never reused for anything else. Colors are defined in two layers. The world layer holds the raw value for each theme (`--w-*`), and the role layer (`--color-*`) says what each value is for. Components use only role tokens. Dark values are the defaults, and the `-light` keys replace them under `prefers-color-scheme: light`.

### Primary
- **Signal Blue** (`action` / `action-light`, role `--color-action`, also `--color-focus`): primary buttons, links, the focus outline, the checked segmented option, the selected tab and its count, pressed toggle buttons and filter chips, the current nav item, the caret, text selection, native `accent-color`, and the square in the wordmark (the home link). Text on a solid blue fill uses `on-action`. The soft wash (`action-soft`, 14% dark, 8% light) marks selection and the current place without shouting.

### Attention
- **Evidence Amber** (`warn` / `warn-light`, role `--color-warn`): only for attention states, chiefly the "No evidence yet" chip that sits on every finding row that has no proof. It is yellower than medium severity so the two read apart, and the warn chip also carries a dashed edge and words.

### Severity and status
- **Critical Rose** (`sev-critical`): the only severity shown as a solid fill, with `on-critical` text on top.
- **High Red** (`sev-high`): tinted pill with an edge in its hue.
- **Medium Orange** (`sev-medium`) and **Low Teal** (`sev-low`): tinted pills with an edge in their hue.
- **Info:** no hue. Muted text, with the control edge for its dot and border.
- **Danger Coral** (`danger` / `danger-light`): destructive actions, form errors, invalid fields, and the "finding" checklist status. In both themes it stays a separate value from High Red (coral in dark, a deeper oxblood red in light), so "destructive" never borrows a severity hex.
- **No-issue Green** (`ok`): the checklist "no issue" status and success messages only.

### Neutral
- **Vault Night** (`ground`): the page background, and the well behind inputs, toolbar controls, code blocks and screenshots.
- **Shelf Slate** (`panel`): sidebar, context bar, tables, toolbar, summary strip, viewers and panels.
- **Raised Slate** (`raised`): default buttons, row hover (at 60%), nav hover, count badges, avatars, meter track, skeleton bars.
- **Hairline** (`rule`): dividers and the border on every container.
- **Control Edge** (`control-edge`): the edges of interactive controls (buttons, inputs, selects, segmented controls, tabs, filter chips, avatars), kept at 3:1 against every surface. Also the Info severity mark.
- **Ink** (`ink`) and **Muted Slate** (`ink-muted`): main text, and secondary text such as meta lines, labels, table headers, inactive navigation and placeholders.

### Named Rules
**The Roles Never Overlap Rule.** Blue means "you can act here or you are here." Rose, red, orange and teal mean severity. Amber means "needs attention." Green means "no issue." Coral means "destructive or wrong." A color never takes a second meaning, and decoration gets no color at all.

**The Not Color Alone Rule.** Every colored state also has a non-color cue and words. Critical is filled, other severities are tinted with a dot, info is neutral. The warn chip is dashed, the danger chip is bold, a neutral chip has no fill, and the viewer role pill is dashed.

**The Two Layers Rule.** Raw values live only in the world layer. Components and page partials name role tokens (`--color-*`, `--space-*`, `--text-*`) and never a hex.

**The Both Themes Rule.** Every new color pair ships with dark and light values that each pass WCAG AA (4.5:1 for text, 3:1 for control edges).

## Typography

**Interface Font:** the system UI sans (`ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto`)
**Data Font:** the system monospace (`ui-monospace, Cascadia Mono, JetBrains Mono, Menlo, Consolas`)

**Character:** Platform-native and neutral, so text looks like the operator's own OS. Mono carries anything that is a record rather than prose: captured HTTP, commands, output, hashes, targets, dates, CVSS vectors. The type ramp is a short, fixed set (`--text-xs` to `--text-xl`: 11, 12, 13, 14, 16 and 22px).

### Hierarchy
- **Headline** (600, 22px, 28px line, -0.01em): the page title (h1), one per page, balanced wrapping.
- **Title** (600, 16px, 1.25): section headings (h2).
- **Body** (400, 14px, 1.5): base interface text, nav links and table cells. Explanatory paragraphs cap at 65ch.
- **Control / Meta** (13px; 500 for buttons, tabs and field labels, 400 for meta lines, context, breadcrumbs and help): the working size of the chrome.
- **Small** (500, 12px, 18px line): severity pills, chips, tags, help text, captions, hashes, role lines.
- **Label** (600, 11px, 0.06em, uppercase, muted): table column headers, sidebar group labels, the role pill, and the labels on data parts (Request, Response, checklist category and detail sub-headings). Labels name data. They never sit above a page or section heading as decoration.
- **Mono** (13px, 1.6 in wells): captured content and identifiers, pre-wrapped and breaking anywhere so nothing overflows.
- **Stat** (600, 24px, 32px line, tabular; 20px on phones): the summary strip values and the checklist progress headline.
- **Wordmark** (700, 15px, 0.12em tracking, sans) with an 8px blue square before it.

### Named Rules
**The Records Are Mono Rule.** If a value was captured, typed into a target or calculated (a request, a command, a hash, a host, a date, a vector), it is set in mono. Prose and interface text are set in sans.

**The Tabular Figures Rule.** Counts, dates, toolbar counts and numeric columns use `tabular-nums`, right-aligned in tables, so columns line up and values don't shift as they change.

**The Fixed Ramp Rule.** Font sizes come from `--text-xs` to `--text-xl`. The only fixed sizes outside it are the stat (24px) and the wordmark (15px).

## Layout

The app is a two-column grid: a sticky 232px sidebar and a fluid content column (padding 28px 32px 48px). Page content scales responsively via `--content-max` (`1680px` up to `2280px` on 4K displays). The context bar alone runs edge to edge across the top of the content column, with a 56px minimum height, showing the engagement name, then client and type, then the date window in mono, separated by thin vertical rules, and your role pill pushed to the right.

The page header sets the title and a muted meta line ("1 finding · 3 evidence items · updated 2026-11-28 07:58", with the parts separated by ` · ` and numbers in tabular figures) on the left, and the actions on the right, aligned to the bottom edge. Below it, in this order and only when the page needs them: the summary strip (24px below), the toolbar, and the table. A toolbar directly above a table fuses with it into one bordered block.

Detail pages use a main column plus a 280px aside (gap 32px). The aside holds a meta list of label-over-value pairs separated by hairlines, then actions, then the danger zone.

Spacing uses a fixed 4px-based scale (`--space-1` to `--space-8`: 4, 8, 12, 16, 20, 24, 32, 48px). Sections are 32px apart, and items within a section 12px apart. Tables use 40px rows (`--row-h`). Controls are 32px tall (`--control-h`) and small row actions are 26px (`--control-h-small`). Forms put the label above the input and help or errors below, in a two-column grid where wide fields span both columns.

Responsive behavior:
- **≤1100px:** table cells tighten to 10px side padding and clipped cells narrow, so tables fit without sideways scrolling. The role sentence in the context bar becomes screen-reader-only, and the pill carries it.
- **≤1024px:** the detail aside stacks above the main column.
- **≤767px:** the sidebar becomes a top bar with a Menu toggle. The context bar wraps and drops its separators. The summary strip becomes a 3-column grid. The toolbar search takes a full row. Form grids, page headers, viewer heads and row actions stack. Inputs go to 16px.
- **≤640px:** data tables reflow into stacked rows. The header row becomes screen-reader-only, and each row turns into a two-column grid (8px 12px gaps, 12px padding) led by its name at 14px and 600 weight across the full width. Rows stay divided by hairlines, codes and numbers may wrap, and numbers align left. They are still rows in one bordered table, not separate cards.
- **Coarse pointers:** every control grows to a 44px target.

## Elevation & Depth

The system is flat. Depth comes from three tonal steps (Vault Night, then Shelf Slate, then Raised Slate) and 1px hairlines. Inputs, toolbar controls and code wells drop back to Vault Night so they read as wells set into their containers.

### Shadow Vocabulary
- **Float** (`--shadow-float`: `0 8px 24px rgb(0 0 0 / 0.35)` dark, `0 8px 24px rgb(15 23 42 / 0.12)` light): only on the live people and group search list that opens over content (z-index 20).
- **Drawn rules** (`-1px 0 0` and `0 -1px 0` in `rule`): the dividers between summary cells. These are lines, not depth.
- **Inset rings** (`inset 0 0 0 1px`): the current nav item's ring (Signal Blue at 45%) and hollow zero-count keys. These mark state, not depth.

### Named Rules
**The Flat Locker Rule.** Nothing at rest casts a shadow. A shadow means "this is floating over content right now" and nothing else.

## Shapes

There is one radius: a 4px corner on every button, input, select, chip, severity pill, tag, toolbar, summary strip, table wrapper, viewer, code well, panel and screenshot. Elements nested inside a control use `radius - 1px`. Pills (999px) are only for checklist tabs, filter chips, tab count badges and the progress meter. The 2px corner is for small marks: the summary key squares, meter keys and the wordmark square. Severity and chip dots are 6px circles, and avatars are 28px circles for people and squares for groups.

Borders are always 1px. They are solid hairlines on containers and solid Control Edge on controls. The exceptions carry meaning: dashed for the warn chip, the viewer role pill and empty states, and a 45%-coral edge for danger zones. Sort direction is a small triangle drawn in CSS borders on the sorted column header.

## Components

Every component is utilitarian and exact: one shape for each job, with color carrying intent.

### Buttons
- **Shape:** 4px corner, 32px minimum height, 0 12px padding, 13px at 500 weight, never wrapping.
- **Default:** Raised Slate fill, a Control Edge border, Ink text.
- **Primary:** solid Signal Blue with `on-action` text at 600 weight. One primary per header or form.
- **Danger:** solid coral with Vault Night text, used only for the final destructive confirmation.
- **Danger-quiet:** transparent fill with coral text and border, and a coral wash on hover. This is the first step of a destructive action.
- **Small:** 26px, 0 10px, 12px text, for row actions and viewer actions.
- **Pressed toggle** (`aria-pressed="true"`): Signal Blue border, soft blue wash, Ink text.
- **Busy** (`aria-busy="true"`): the label already says what is happening ("Saving…"), and the cursor shows progress.
- **Hover / Active / Disabled:** on hover the border lifts to Muted Slate, and filled buttons mix in 14% Ink. Pressing scales to 0.98. Disabled is 55% opacity with a not-allowed cursor.
- **Confirm dialogs:** destructive actions use a `danger-quiet` button that opens a two-step `<dialog>` confirmation modal (`ConfirmDelete`, `role="alertdialog"`, with focus starting on `Cancel`). Nothing is deleted on one click. In table rows, comments, and operation-log headers the trigger is borderless and muted until hovered or focused.
- **Link button:** an action inside a sentence looks like a link: Signal Blue, underlined, with a 2px underline on hover.

### Chips and Pills
- **Severity pill:** a dot plus the severity word, 12px at 600 weight, with a 1px edge at 45% of the hue over an 8% wash. Critical is solid Critical Rose with `on-critical` text. Info is neutral with a Control Edge border and muted text. The severity hue is set once through `data-severity`, so the pill, summary key and other marks all match.
- **State chips:** 12px at 500 weight, with a 4px corner. `neutral` has a Control Edge border and no fill (for evidence kinds and counts). `warn` is amber, dashed, on an amber wash. `ok` is green on a green wash. `danger` is coral at 600 weight on a coral wash. `action` is blue on a blue wash. Counts inside chips are mono and bold.
- **Filter chips:** chip buttons with a pill shape at 32px, a Control Edge border and 13px text. Pressed takes the blue border and wash.
- **Tags:** status and role only. An `active` tag lifts to Ink with a Control Edge border. The role pill in the context bar is an 11px uppercase label with a Control Edge border, and it is dashed for read-only viewers.

### Summary Strip (signature)
One bordered Shelf Slate strip of equal cells (Critical, High, Medium, Low, Info, Total), with hairline dividers drawn between them. Each cell has a 12px muted label with an 8px square key in its severity hue, then the tabular count. Zero counts mute the number and hollow the key, so the non-zero ones stand out. Total has no key and a muted value.

### Toolbar
A bordered Shelf Slate bar (10px 16px padding) holding search, filter selects and sort, with "Showing n of m" on the right in 12px muted tabular figures. The search and selects are 32px Vault Night wells with a Control Edge border. Directly above a table, the toolbar becomes its header: the inner corners square off and the two share one border.

### Data Table (signature)
The main surface of the app. It sits in a bordered Shelf Slate wrapper that scrolls sideways only as a last resort. Header cells use the uppercase Label style over a hairline. Sortable headers are plain buttons, and the sorted column turns Ink and shows a drawn caret. Rows are 40px with 6px 16px cells, divided by hairlines, with a 60% Raised Slate wash on hover. The row's name is the link: Ink at 500 weight, turning Signal Blue and underlined on hover, with an optional 12px second line. Codes, dates, counts and headers never wrap, while names do. Numbers are right-aligned. Every finding row shows its evidence count, or the amber "No evidence yet" chip, so missing proof is visible wherever a finding is listed.

### Inputs / Fields
- **Style:** a Vault Night well with a Control Edge border, a 4px corner, 32px minimum height and 5px 10px padding. Mono inputs and textareas are used for captured content. The file picker button matches the default button.
- **Hover / Focus:** the border lifts to Muted Slate. Focus is the global 2px Signal Blue outline at a 2px offset, with no glow.
- **Error / Success:** invalid fields take a coral border, and help turns coral. Form-level messages are a bordered block in `currentColor`: errors on a coral wash, success outlined in green.
- **Segmented control:** radios inside one Control Edge frame. The checked option is filled Signal Blue.
- **Status select:** a compact 26px select in rows that colors its text for "finding" (coral), "no issue" (green) and "n/a" (muted).

### Viewer (evidence and code)
A bordered Shelf Slate block. The head holds the title (13px, 600) with its kind chip and muted meta, and small actions on the right. The body is an inert mono well running edge to edge, or labelled Request and Response parts (each an 11px uppercase label over its own well), or a screenshot on Vault Night capped at 36rem tall that links to the full image. The SHA-256 hash sits in a hairline foot in 12px mono.

### Detail Layout and Meta List
The main column (24px between blocks) carries description, impact, remediation and evidence viewers. The 280px aside carries a meta list: 12px 600-weight muted labels over 13px values, separated by hairlines, with 12px vertical padding.

### Navigation
- **Sidebar:** Shelf Slate with a hairline on the right edge. The wordmark sits at the top. Links are 14px muted (6px 10px, 4px corner). Hover fills Raised Slate. The current page takes the soft blue wash with a 1px blue ring at 45%. Group labels ("This engagement", "Administration") use the uppercase Label style. The user block sits at the foot above a hairline: a 28px avatar, the name, a 12px muted role line, then Account and Sign out as two equal buttons.
- **Context bar:** see Layout. The engagement name turns Signal Blue and underlined on hover.
- **Avatar:** initials in 11px at 600 weight, on Raised Slate with a Control Edge ring. People get a circle and groups a square. It is decorative, so the name is always printed beside it.
- **Checklist tabs:** pill tabs with a Control Edge border and pill count badges. The selected tab gets a Signal Blue border and wash, and its count turns solid blue. Tabs wrap so every tab stays visible.
- **Breadcrumb:** 13px muted links that turn Ink on hover.

### Containers and States
- **Panels:** Shelf Slate, 1px hairline, 4px corner, 20px padding, no shadow. A `<details>` panel opens its form in a box below its summary button.
- **Danger zone:** 20px padding inside a 45%-coral edge.
- **Empty state:** a dashed hairline box with 32px padding, a short explanation (≤60ch) and a full-size link as the way out.
- **Loading:** skeleton bars in Raised Slate that pulse at 1.4s when motion is allowed.

### Motion
Transitions run only under `prefers-reduced-motion: no-preference`, at 120ms ease, on background, border, color and transform. Nothing moves on its own except the skeleton pulse.

## Do's and Don'ts

### Do:
- **Do** build every page from the shared anatomy, in order: context bar, page header with meta line, summary strip, toolbar, table (or detail layout).
- **Do** name role tokens only (`--color-*`, `--space-*`, `--text-*`, `--radius`, `--row-h`, `--control-h`) in components and page partials. Raw values live in the world layer.
- **Do** give every new color a light-theme value and check both against WCAG AA (4.5:1 for text, 3:1 for control edges).
- **Do** set captured content, identifiers, dates and counts in mono with tabular figures.
- **Do** show severity with the pill (dot plus word), and give every other state a non-color cue (dashed, bold, filled or hollow) as well as words.
- **Do** show evidence counts, or the "No evidence yet" warn chip, on every finding row.
- **Do** keep destructive actions quiet (`danger-quiet`, or a muted row toggle) behind a confirm step.
- **Do** theme the surfaces the browser draws: text selection is a 35% Signal Blue wash under Ink, scrollbars use Control Edge on Vault Night, the caret is Signal Blue, and placeholders use Muted Slate.
- **Do** wrap transitions in `prefers-reduced-motion: no-preference`, at 120ms ease on color, border, background and transform only.

### Don't:
- **Don't** fetch fonts, icons, scripts or any other asset from a third party. RFWT runs on isolated networks and holds client data.
- **Don't** use Signal Blue for decoration or emphasis, amber for anything but attention, or severity hues for anything but severity.
- **Don't** add shadows to resting surfaces or introduce a second corner radius for boxes.
- **Don't** render captured HTTP or tool output as HTML. It is always inert, pre-wrapped mono text.
- **Don't** replace tables with card grids for lists of records, or scatter counts into separate tiles when one summary strip will do.
- **Don't** put uppercase labels above page or section headings. The uppercase Label style names data (columns, groups, request and response), not headings.
