# RFWT

A self-hosted, collaborative workspace for red team and penetration testing engagements, written in Rust.

RFWT is where an engagement team collects evidence and tracks checklists while the work is happening. It is not a report writer. Instead, it keeps evidence structured and machine-readable so that a report tool, or a local AI model, can turn it into a report later.

> **Status:** early planning. No application code yet. This README describes the intended scope.

## Why

During a web pentest or red team operation, evidence ends up scattered: screenshots on one laptop, Burp request/response pairs in another project file, notes in a chat thread. RFWT gives the whole team one place to put it, tied to the engagement, the target and the checklist item it proves.

Report tools such as [SysReptor](https://github.com/Syslifters/sysreptor) are strong at producing the final document. RFWT borrows some of SysReptor's ideas (project-based organisation, reusable templates, structured findings data) and applies them to the earlier phase: gathering and organising evidence.

## Planned features

### Engagements and collaboration
- Engagements (projects) with scope, targets, timeline and team members
- Role-based access per engagement (lead, tester, read-only reviewer)
- Activity log showing who added or changed what, and when

### Evidence collection
- Screenshot and figure upload with captions, linked to a target and a finding
- HTTP request/response capture: paste raw pairs or import them from Burp Suite / ZAP exports, stored verbatim and searchable
- Command output and tool logs (for example nmap or nuclei output) as text evidence
- Tags, severity and status on every evidence item
- Integrity hashes (SHA-256) recorded at upload time

### Checklists
- Reusable checklist templates, such as OWASP WSTG, API Top 10 and internal methodologies
- Per-engagement checklist instances, where each item can be marked done, N/A or finding and linked to its evidence
- Progress view across the team

### AI and tooling access
- A read-only, token-scoped API that local AI tools (Ollama, LM Studio, etc.) can query to grep and retrieve engagement evidence
- Export of an engagement as structured JSON/Markdown for report generation, including import into SysReptor-style templates
- Data stays on your infrastructure. No evidence is sent to third-party AI services by the application.

### Out of scope (for now)
- Final report rendering and PDF generation
- Scanning or exploitation features

## Security principles

RFWT will hold sensitive client data, so the application has to be at least as careful as the engagements it supports.

- **Dependency hygiene:** `cargo audit` (RustSec advisory database) and `cargo deny` run in CI. A build fails on known vulnerabilities, unmaintained crates or disallowed licenses. Dependencies are kept to a minimum and pinned through `Cargo.lock`.
- **Memory safety:** `#![forbid(unsafe_code)]` in application crates.
- **Authentication:** Argon2id password hashing, secure session cookies (`HttpOnly`, `Secure`, `SameSite`), optional OIDC/SSO and MFA.
- **Authorization:** checked on the server for every request, scoped to the engagement. Users never see engagements they aren't assigned to.
- **Input handling:** parameterised SQL only. Uploaded files are validated by content rather than extension, stored outside the web root and served with safe `Content-Type` and `Content-Disposition` headers. Captured HTTP evidence is always rendered as inert text, never as HTML.
- **Transport and headers:** TLS only, strict CSP, HSTS and CSRF protection.
- **Data at rest:** support for encrypted storage of evidence files, plus per-engagement retention and secure deletion when an engagement closes.
- **API tokens for AI tools:** read-only by default, scoped to one engagement, with an expiry and revocable at any time.

Please report security issues privately to the maintainer rather than opening a public issue.

## Tech stack (proposed)

| Layer | Choice |
|---|---|
| Language | Rust (stable) |
| Web framework | Axum + Tokio |
| Database | PostgreSQL via SQLx (compile-time checked queries) |
| File storage | Local filesystem or S3-compatible object storage |
| Auth | Argon2id, tower-sessions, optional OIDC |
| Frontend | Leptos (server-side rendering + WASM hydration) |

## Development

The workspace has three crates:

| Crate | Purpose |
|---|---|
| `crates/app` | Leptos UI components, shared by server and browser |
| `crates/frontend` | WASM entry point that hydrates the page in the browser |
| `crates/server` | Axum server that renders pages and serves the WASM bundle |

Prerequisites: Rust stable, the `wasm32-unknown-unknown` target and `cargo-leptos`. On Windows you also need the Visual Studio C++ build tools.

```sh
rustup target add wasm32-unknown-unknown
cargo install --locked cargo-leptos
cargo leptos watch          # dev server on http://127.0.0.1:3000 with live reload
cargo leptos build --release
```

Dependency checks (these also run in CI):

```sh
cargo audit --deny warnings
cargo deny check
```

## License

To be decided.
