# ADR-0001: Role-aware route layouts for engagement and admin pages

**Status:** Accepted
**Date:** 2026-11-28
**Deciders:** RFWT maintainer

## Context

RFWT has four kinds of user: administrators (manage users, groups and checklist
templates, create engagements) and, per engagement, PMs, pentesters and viewers.
Role semantics live in one place, `Role::can_contribute` / `Role::can_manage` in
`crates/app/src/model.rs`, and every server function enforces them (38 calls to
`require_user` / `require_admin`). The server is authoritative and that part is
sound.

A walk-through of every page as each role (2026-11-28) found three problems in
how roles reach the UI:

1. **Admin pages have no page-level gate.** The sidebar hides admin links from
   non-admins, but the routes themselves render for anyone. A pentester opening
   `/admin/checklists` gets the full template builder with Edit, Delete and
   Import buttons that only fail when clicked; `/admin/groups` shows its
   "New group" form under the error.
2. **Every engagement page fetches the engagement on its own** (Overview,
   Findings, Finding, Checklist, Team), only to learn the user's role and the
   name. Five copies of the same resource, error handling and not-found logic.
3. **Nothing tells users what their role is.** Controls simply vanish for
   viewers and pentesters; "Your role" appears only in the Overview side panel.
   A viewer can't tell "read-only" from "broken".

## Decision

Introduce two parent routes that own role context for their subtree:

- `engagements/:id` → `EngagementLayout`: fetches the engagement once, provides
  it to child pages through `EngagementContext`, and renders a context bar with
  the engagement name, client and the user's role with a one-line description
  of what that role can do. Child pages read the context instead of fetching.
  If the engagement can't be loaded (not a member, not found), the bar is left
  out and the page shows the not-found or error view from the same resource.
  The page outlet sits outside the layout's async block: inside it, Leptos
  hydration rendered the page twice.
- `admin` → `AdminLayout`: renders child pages only for administrators; anyone
  else gets an "Administrators only" page with HTTP 403.

Pages keep deciding *which controls* to show with `Role::can_*`; the server
keeps enforcing every action. The layouts only own "who is this user here".

## Options considered

### Option A: Patch each page

Add an `is_admin` check to each admin page and a role caption to each
engagement page.

| Dimension | Assessment |
|-----------|------------|
| Complexity | Low per page, but repeated |
| Consistency | Depends on remembering it on every new page |
| Change size | Small |

**Pros:** smallest diff. **Cons:** the duplication that caused problem 1 stays;
each new admin page must remember its own gate.

### Option B: Role-aware parent route layouts (chosen)

| Dimension | Assessment |
|-----------|------------|
| Complexity | Medium: two layout components, pages read a context |
| Consistency | Gate and role display defined once per subtree |
| Change size | Moderate; each engagement page loses its own engagement fetch |

**Pros:** one gate for all admin pages; one engagement fetch; role shown the same
way everywhere; new pages inherit both. **Cons:** child pages depend on the
context being present (only under these routes); an engagement edit refreshes
the layout and remounts the open page.

### Option C: Server sends a capabilities object

`get_engagement` returns `{ can_edit, can_manage_team, ... }` and pages read
flags instead of the role.

| Dimension | Assessment |
|-----------|------------|
| Complexity | Medium |
| Consistency | Splits role rules between `Role` and a DTO |

**Pros:** finer-grained flags later. **Cons:** duplicates the rules already in
`Role`, which both sides share today; no current need for per-user exceptions.

## Trade-off analysis

The rules are already shared code, so the problem is not *where rules live* but
*where the UI asks*. Option B moves the asking to the route boundary, which is
where Leptos already scopes context, at the cost of a moderate refactor. Option
A would fix today's symptoms but not stop the next admin page from repeating
problem 1. Option C solves a problem RFWT doesn't have.

## Consequences

- Easier: adding an admin page (gated automatically); adding an engagement page
  (role and engagement come from context); explaining permissions to users.
- Harder: an engagement page can no longer be mounted outside
  `/engagements/:id` without providing the context.
- Revisit: if per-user exceptions appear (e.g. a pentester allowed to delete),
  reconsider Option C.

## Action items

1. [x] `AdminLayout` with 403 for non-admins; admin routes nested under it.
2. [x] `EngagementLayout` + `EngagementContext`; pages read the context.
3. [x] Context bar with role and role description; page titles name the section.
4. [x] Re-run the per-role page walk-through to confirm.
