# ADR-0002: How the UI redesign is structured and delivered

**Status:** Proposed
**Date:** 2026-11-29
**Deciders:** RFWT maintainer

## Context

The maintainer has asked to replace RFWT's visual world: the "Evidence Locker"
system recorded in `DESIGN.md` (dark slate, one blue accent, 4px corners,
system fonts). The new world is chosen through a separate direction round and
is not decided by this ADR. This ADR decides how any new world is put into the
code, so that the redesign is safe to land and easy to change later.

How the UI is built today:

- **One stylesheet.** `style/main.css` is about 2,460 lines. cargo-leptos
  compiles it to `pkg/rfwt.css`.
- **Flat tokens.** Values live as custom properties on `:root` (`--bg`,
  `--surface`, `--accent`, `--sev-*`). A `prefers-color-scheme: light` block
  overrides them.
- **Shared components with fixed class names.** `crates/app/src/pages/mod.rs`
  holds `SeverityTag`, `StatusTag`, `RoleTag`, `ConfirmDelete`, `ProgressMeter`
  and `Loading`. The page modules (`findings.rs` 941 lines, `checklist.rs` 887,
  `engagements.rs` 427 and so on) write the rest of their markup inline with
  class names that `main.css` owns.
- **Hard constraints:**
  - No asset may come from outside the server (PRODUCT.md: isolated networks,
    client data).
  - A strict CSP, so no inline styles from third parties.
  - WCAG AA contrast in both themes.
  - Captured HTTP is always shown as inert text.
  - Server-side authorization and behavior must not change.
- **Delivery constraint:** the redesign is written by several agents working in
  parallel, and right now it cannot be compiled on this machine, because the
  MSVC linker is missing. Everything lands unverified and must be easy to
  review and build later.

## Decision

1. **Two layers of tokens.**
   - *World tokens* are the new world's raw values: palette, type stacks, line
     weights, radii. They are defined once for each theme.
   - *Role tokens* say what a value is for: `--color-ground`, `--color-panel`,
     `--color-ink`, `--color-ink-muted`, `--color-rule`, `--color-control-edge`,
     `--color-action`, `--color-focus`, `--color-sev-*`, `--color-state-*`,
     `--font-ui`, `--font-label`, `--font-data`.
   - Each role token points at a world token.
   - Components use **only** role tokens. Swapping the world later means editing
     the world-token block, not 2,400 lines of rules.
2. **Cascade layers in one stylesheet.** Keep the single `style/main.css`,
   which is the file cargo-leptos expects. Order it as
   `@layer world, roles, base, components, pages;`, so the order the rules win
   in is set on purpose rather than by where they sit in the file.
3. **Themes stay driven by the OS setting.** The dark and light world-token
   blocks keep switching on `prefers-color-scheme`. There is no theme switch
   (nobody asked for one).
4. **State shown in more ways than colour.** Every state token comes with a
   non-colour cue (line style, fill or word), set in one component class per
   state. Pages never invent their own state styling.
5. **New world vocabulary becomes Leptos components in `pages/mod.rs`, not
   repeated markup.** This covers the world's signature element and its state
   marks. Pages call those components; class names for the world's patterns are
   owned there.
6. **Markup changes stay narrow.** Page modules change only class names and
   wrapper structure. They don't change signals, server functions, forms,
   routes or authorization checks. A diff reviewer can confirm "no behavior
   change" file by file.
7. **Fonts.** Use system stacks. If the chosen world needs a particular face,
   it is self-hosted under `public/` with an OFL licence, never fetched from a
   CDN.
8. **Parallel delivery by file ownership.**
   - One *design-system* owner writes the world, roles, base and components
     layers of `main.css` and the shared components in `mod.rs` first.
   - *Page* owners then work in parallel. Each owns a disjoint set of
     `pages/*.rs` files and writes page CSS in its own partial,
     `style/pages/<area>.css`.
   - The integrator concatenates the partials into the `pages` layer of
     `main.css`, so two agents never edit the same file.

## Options Considered

### Option A: Re-skin in place (replace values in today's flat tokens)
| Dimension | Assessment |
|-----------|------------|
| Complexity | Low |
| Cost | Low now, high at the next change |
| Scalability | Poor: values and roles stay tangled |
| Team familiarity | High |

**Pros:** smallest diff. No markup changes.
**Cons:** the token names describe the old world (`--accent`, `--surface-2`), and a new world's signature cannot be expressed as colour swaps. It ends up polishing the old look, which the redesign brief rules out.

### Option B: Layered tokens and components in one stylesheet (chosen)
| Dimension | Assessment |
|-----------|------------|
| Complexity | Medium |
| Cost | One pass over the stylesheet and light class changes in pages |
| Scalability | Good: the next world change is a token-block edit |
| Team familiarity | High (plain CSS, existing component pattern) |

**Pros:** keeps one build input. `@layer` makes rule order explicit. Components own the world's vocabulary. Parallel work is safe through file ownership.
**Cons:** one large file to integrate. Partials have to be merged by hand.

### Option C: Split into many CSS files bundled through `@import`
| Dimension | Assessment |
|-----------|------------|
| Complexity | Medium |
| Cost | Depends on cargo-leptos bundling `@import`, which can't be checked here without a working build |
| Scalability | Good |
| Team familiarity | Medium |

**Pros:** natural ownership per file.
**Cons:** unverified build behavior, and a broken stylesheet would ship blank pages. Revisit once builds work again.

### Option D: Utility CSS framework (Tailwind or similar)
**Cons:** a new build dependency and a Node toolchain in a Rust-only, audit-gated workspace. It conflicts with the dependency-hygiene principle in the README. Rejected.

**Update, 2026-12-27:** the maintainer reversed this, to make the UI easier to
edit. Tailwind CSS v4 is built by `cargo-leptos` from `style/tailwind.css` with
its standalone binary, so no Node toolchain is added; the build downloads one
more tool, the same way it already fetches `wasm-bindgen` and `wasm-opt`. The
output is plain CSS in `pkg/rfwt.css`, so nothing is fetched at runtime. The
role tokens of decision 1 moved into Tailwind's `@theme`, and markup moves from
the `components` and `pages` layers to utilities one page at a time.

**Update, 2026-12-28:** the move is complete. Every page and the app shell use
utilities, and the shared parts (button, field, tag, chip and similar) are
classes defined with `@apply` in `style/tailwind.css`. `style/main.css` went
from about 7,200 lines to about 2,950 and keeps only what utilities express
badly: rules that depend on declaration order, on pseudo-elements, or on state
set by script. Tailwind's default palette and scale are not used; the theme
holds the project's own tokens only.

## Trade-off Analysis

B costs more up front than A, but it is the only option where the new world is
more than a recolour, and where the following world change is cheap. C would
give cleaner ownership, but it depends on build behavior nobody can verify
right now. B gets the same ownership by merging partials into one file. D adds
a supply-chain surface the project explicitly avoids.

## Consequences

- Easier: changing the world later, auditing contrast (only role tokens to
  check), and reviewing page diffs for behavior changes.
- Harder: integration is a manual merge step. `main.css` stays large.
- To revisit: Option C once the MSVC toolchain is restored and cargo-leptos
  `@import` bundling can be tested. A theme switch, if users ask for one.
- Risk: everything lands uncompiled. The first successful
  `cargo leptos build` and a page-by-page check in both themes are a
  precondition for merging.

## Action Items
1. [ ] Choose the visual world (direction round) and record its contract in a surface brief.
2. [ ] Design-system owner: world and role tokens for both themes, base layer, component layer, shared Leptos components.
3. [ ] Page owners, in parallel: engagement pages; findings and evidence; checklist; admin, account and sign-in.
4. [ ] Integrate the partials, run a guidelines review against the Web Interface Guidelines, then the finish review.
5. [ ] Restore the MSVC build tools, run `cargo leptos build` and `cargo clippy`, and check every page and button in both themes and at mobile width.
6. [ ] Regenerate `DESIGN.md` and `.impeccable/design.json` from the built world.
