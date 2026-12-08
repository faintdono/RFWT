# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

## Users

Penetration testing and red team consultancies running engagements for external clients. Within each engagement, people hold one of three roles:

- **PM:** runs the engagement, manages its team and scope, owns delivery.
- **Pentester / operator:** does the testing; records findings, evidence, checklist progress and oplog entries as the work happens.
- **Viewer:** read-only reviewer inside the firm (for example QA before delivery).

Separately, **administrators** manage user accounts, groups, checklist templates and the finding library, and create engagements.

Clients do not use RFWT directly. They receive whatever the report tool produces from RFWT's export.

## Product Purpose

RFWT is a self-hosted, collaborative workspace where an engagement team collects evidence and tracks methodology while testing is happening. It replaces evidence scattered across laptops, Burp project files and chat threads with one place per engagement, where every screenshot, HTTP request/response, tool output and oplog entry is tied to its finding, target and checklist item.

Success means a team ends an engagement with complete, structured, verifiable evidence that a report tool or a local AI model can turn into a report without anyone hunting for material.

## Positioning

RFWT covers the phase before the report: gathering and organising evidence during the engagement. It is not a report writer. Final report rendering belongs to a dedicated tool such as SysReptor, which RFWT feeds through a structured JSON export (plus a Markdown draft). RFWT borrows SysReptor's project-based organisation, reusable templates and structured findings data, and applies them to live testing work.

Evidence integrity is part of the product: SHA-256 hashes recorded at upload, and an append-only activity log enforced by the database as the chain-of-custody record.

## Operating Context

- Used in desktop browsers on operator laptops and workstations, alongside Burp Suite, ZAP, terminals and C2 consoles.
- Self-hosted on the firm's own infrastructure, often on segregated or air-gapped networks with no internet access. The application must not depend on external CDNs, web fonts, telemetry or third-party services at runtime.
- Used for hours at a time during live operations, including night shifts on red team engagements.
- Deployed as one server binary, static files, a SQLite database and a files folder, behind a TLS reverse proxy (see `docs/deployment.md`).
- Engagement work follows established methodology: OWASP WSTG, OWASP API Security Top 10 (2023), OWASP MASVS v2, internal-network and Active Directory checklists ship as built-in templates, alongside an optional `OSCP-A (Example)` sample engagement.

## Capabilities and Constraints

Current capabilities:

- Engagements with client, type, dates, status (`active`, `reporting`, `closed`) and scope (one target per line).
- Per-engagement roles (PM, pentester, viewer) enforced on the server for every request (ADR-0001). User groups only copy their members into an engagement; they never grant access themselves.
- Findings with severity (`info` to `critical`), target, description, impact, remediation, references and a CVSS 3.x vector. The score is computed from the vector, never stored.
- Findings carry a fix status (`pending_fix`, `partially_fixed`, `not_fixed`, `fixed`, `risk_accepted`) with an optional retest note and date, used to scope retests.
- Evidence of four kinds: HTTP request/response pairs, command or tool output, screenshots and other files. Every item gets a SHA-256 hash. Captured HTTP is always rendered as inert text.
- Per-engagement checklist instances copied from templates, with status per item (`not-started`, `no-issue`, `finding`, `n-a`), notes and comments. Editing a template never changes an engagement that already copied it.
- Finding library of approved write-ups, copied into findings when used.
- Operation log (oplog): UTC time, operator, source, destination, user context, tool, command, output, note, optional linked finding. Used to rebuild timelines and deconflict with the client's defenders.
- Append-only activity log per engagement.
- Read-only, token-scoped API for local AI tools (Ollama, LM Studio and similar), plus JSON and Markdown export.
- Account controls: Argon2id passwords, hashed session tokens, sign-in lockout that doesn't reveal which accounts exist, disabled accounts instead of deletion.

Constraints:

- Rust workspace: Axum server, Leptos UI with SSR and WASM hydration, SQLite via SQLx. Strict CSP and nonce-based scripts; `unsafe_code` is forbidden.
- No evidence is ever sent to third-party AI or other external services by the application.
- Out of scope: final report rendering and PDF generation, and any scanning or exploitation features.

## Brand Commitments

- Name: RFWT.
- Voice in existing copy and docs: plain, precise and factual, written for security professionals. It explains the why behind security decisions and avoids hype.
- Visual direction (chosen 2026-11-29 in the redesign round): the category standard, a conventional dense dark security-tool workspace executed at full craft, rather than a themed or novel visual world.
- Quality bar: Linear, GitHub (Primer), Sentry, and the pentest reporting tools SysReptor and PlexTrac.

## Evidence on Hand

- Built-in checklist templates and three seeded finding-library entries in `crates/app/migrations/`.
- Deployment guide in `docs/deployment.md` and ADR-0001 in `docs/adr/`.
- No customers, testimonials, case studies, benchmarks, pricing or license terms exist (license is "to be decided"). Future work must not invent them.

## Product Principles

1. **Capture during the work, not after it.** Logging a finding, a piece of evidence or an oplog entry has to be fast enough that operators do it in the moment, beside their other tools.
2. **Evidence is a record, not a draft.** Integrity, provenance and chain of custody take priority over convenience. Nothing silently rewrites what was captured.
3. **Structured for the next tool.** Data stays machine-readable and exportable; RFWT hands off to report tools and local AI instead of competing with them.
4. **Sensitive by default.** The app holds client data and must be at least as careful as the engagements it supports: server-side authorization, no external calls, inert rendering of captured content.
5. **Self-contained.** Everything works on an isolated network with nothing fetched from the internet.

## Accessibility & Inclusion

No product-specific standard has been set. Long sessions, including at night, make legibility and low eye strain practical requirements.
