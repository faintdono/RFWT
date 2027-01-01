# RFWT

A self-hosted, collaborative workspace for red team and penetration testing engagements, written in Rust.

RFWT is where an engagement team collects evidence and tracks methodology while the work is happening. It is not a report writer. It keeps evidence structured and machine-readable, so that a report tool such as [SysReptor](https://github.com/Syslifters/sysreptor), or a local AI model, can turn it into a report later.

> **Status:** in active development. The features below are implemented.

## Why

During a web pentest or red team operation, evidence ends up scattered: screenshots on one laptop, Burp request/response pairs in another project file, notes in a chat thread. RFWT gives the whole team one place to put it, tied to the engagement, the target and the checklist item it proves.

## Features

### Engagements and access
- Engagements with client, type, testing window, status (active, reporting, closed) and scope.
- Per-engagement roles: **PM** (manages the engagement and team), **pentester** (adds findings, evidence and checklist progress) and **viewer** (read-only). Authorization is checked on the server for every request.
- Administrators manage user accounts, user groups (a shortcut for adding several people at once), checklist templates and the finding library. Accounts are disabled rather than deleted, so records keep pointing at real users.

### Findings and evidence
- Findings with severity, target, description, impact, remediation and references, scored with CVSS 4.0 or 3.1, a risk matrix, OWASP risk rating or DREAD. Scores are computed from the stored vector, never stored themselves.
- Findings track a fix status (`Pending fix`, `Partially fixed`, `Not fixed`, `Fixed` or `Risk accepted`) with an optional retest note and date, so retests can filter directly to open findings.
- Evidence of four kinds: HTTP request/response pairs, command or tool output, screenshots and other files (captures, archives, recordings), which are only offered as downloads. Files can also be uploaded through the API (`POST /api/v1/engagements/{id}/findings/{finding_id}/files`) and downloaded with any token for that engagement (`GET /api/v1/engagements/{id}/evidence/{evidence_id}/file`); the API export gives that path for each file. Every item gets a SHA-256 hash at upload. Captured HTTP is always shown as inert text.
- A finding library of approved write-ups that new findings start from.
- The findings list shows which findings have no evidence yet, with search, a severity filter and sorting.

### Methodology and records
- Checklists copied from templates (OWASP WSTG, OWASP API Security Top 10 2023, OWASP MASVS v2, internal network and others), with a status per item (not started, no issue, finding, N/A), notes and comments. Editing a template never changes an engagement that already copied it.
- Import Nmap XML (hosts become operation log entries), and Burp, Nessus (`.nessus`) and Nuclei results (findings with their output or requests), with a preview first. CVSS 4.0 scoring is a port of FIRST's reference calculator (BSD-2-Clause).
- `tools/rfwt-run`: run a command and record it, with its output, in the operation log.
- `rfwt-server backup` and `restore` copy the database and evidence files.
- Scope and rules of engagement: in-scope and out-of-scope targets, testing windows, emergency contacts and rules. Findings and log entries outside the scope are flagged as warnings, never refused.
- Search across every engagement you are a member of.
- Cleanup list: accounts, files and persistence left on targets, each marked still there, removed or left for the client.
- Operation log (oplog): UTC time, operator, source, destination, user context, tool, command, output and a linked finding, to rebuild the timeline and deconflict with the client's defenders.
- Append-only activity log per engagement, enforced by the database and hash-chained (`rfwt-server verify` recomputes the chains), as the chain-of-custody record. Exportable as CSV.

### Reporting and AI tooling
- Export an engagement as structured JSON or as a Markdown report draft.
- **REST API** at `/api/v1` and an **MCP server** at `/mcp` (Streamable HTTP, JSON-RPC 2.0) for report tools and local AI assistants. Both use administrator-issued bearer tokens (`rfwt_` + 64 hex characters) that are read-only or read-write, can be scoped to one engagement, can expire and can be revoked. Only a SHA-256 hash of each token is stored.
- No evidence is sent to third-party services by the application.

### Out of scope
- Final report rendering and PDF generation (export to a report tool instead).
- Scanning or exploitation features.

## Security principles

RFWT holds sensitive client data, so the application has to be at least as careful as the engagements it supports.

- **Dependency hygiene:** `cargo deny` runs in CI on every PR and daily; it checks RustSec advisories, licenses, banned crates and sources. Dependencies are kept to a minimum and pinned through `Cargo.lock`.
- **Memory safety:** `unsafe_code` is forbidden across the workspace.
- **Authentication:** Argon2id password hashing; optional two-step sign-in with authenticator app codes and recovery codes; session and API tokens are stored only as SHA-256 hashes; cookies are `HttpOnly`, `Secure` and `SameSite=Strict`; repeated failed sign-ins are locked out without revealing which accounts exist.
- **Authorization:** checked on the server for every request and scoped to the engagement. Users never see engagements they are not assigned to.
- **Input handling:** parameterised SQL only. Uploaded files are stored outside the web root under server-generated names and served with safe `Content-Type` and `Content-Disposition` headers.
- **Transport and headers:** TLS through a reverse proxy, a strict per-request CSP with nonces, and HSTS.
- **No external assets:** the UI uses system fonts and fetches nothing from the internet, so it works on isolated networks.

Please report security issues privately to the maintainer rather than opening a public issue.

## Quick start

On your own machine, with Docker:

```sh
docker compose -f compose.local.yaml up --build
```

Browse to `http://127.0.0.1:3000` and enter the one-time setup code the command printed. Stop it with Ctrl+C; start it again with the same command without `--build`. Running from a folder or a USB stick without Docker, and running a shared server, are in [docs/getting-started.md](docs/getting-started.md).

## Tech stack

| Layer | Choice |
|---|---|
| Language | Rust (stable, MSRV 1.99, edition 2024) |
| Web framework | Axum + Tokio |
| UI | Leptos 0.8 (server-side rendering + WASM hydration) |
| Styling | Tailwind CSS v4, built by `cargo-leptos` with its standalone binary (no Node toolchain); the theme is the project's own design tokens |
| Database | SQLite via SQLx, migrations run on start |
| File storage | Local filesystem |

## Development

The workspace has three crates:

| Crate | Purpose |
|---|---|
| `crates/app` | Leptos UI, server functions and backend (database, auth, API, MCP), shared by server and browser |
| `crates/frontend` | WASM entry point that hydrates the page in the browser |
| `crates/server` | Axum server that renders pages, serves the WASM bundle and the REST/MCP endpoints |

Prerequisites: Rust stable, the `wasm32-unknown-unknown` target and `cargo-leptos` (0.3.14, the version CI uses). On Windows you also need the Visual Studio C++ build tools.

```sh
rustup target add wasm32-unknown-unknown
cargo install --locked cargo-leptos --version 0.3.14
cargo leptos watch          # dev server on http://127.0.0.1:3000 with live reload
cargo leptos build --release
```

The first build needs network access beyond crates.io: `cargo-leptos` downloads three tools, about 120 MB in total, and keeps them in its cache folder (`~/.cache/cargo-leptos` on Linux, `~/Library/Caches/cargo-leptos` on macOS): the Tailwind CSS binary (4.2.1), `wasm-bindgen` and `wasm-opt`. Later builds reuse them. A first build with no network fails.

Styles come from two files. `style/tailwind.css` holds the theme tokens and the shared parts (button, field, tag, chip); page layout is written as Tailwind utilities in the Rust view code, which is the only place Tailwind looks for class names, so every class must appear whole in a string literal. `style/main.css` keeps the rules that depend on declaration order, pseudo-elements or state set by script.

The first administrator is created from `RFWT_ADMIN_USERNAME` and `RFWT_ADMIN_PASSWORD` when the database has no users. See [docs/deployment.md](docs/deployment.md) for every setting, TLS and backups.

### Sample engagement (OSCP-A)

To populate an example engagement (`OSCP-A (Example)`) with targets, checklists, findings, shared evidence and an operation log on first run or when initializing the project:

- **On startup:** set `RFWT_SEED_EXAMPLE=1` (idempotent; skips if already present).
- **One-off CLI:** run `rfwt-server --seed-example` (or `cargo run -p rfwt-server --no-default-features -- --seed-example`).

To run on one machine with no server (a Kali laptop, a Windows PC, a Mac, a USB stick, or Docker), put an empty folder named `rfwt-data` next to the program and start it, or run `rfwt-server local <dir>`; setup finishes in the browser. See [docs/deployment.md](docs/deployment.md#plug-and-play-your-own-machine-no-server). The terminal commands `rfwt-server init <dir>` and `rfwt-server open <dir>` do the same ([details](docs/deployment.md#local-workspace-no-server)). A PM can hand an engagement to a pentester who works on their own machine: the Handoff page gives a handoff file and a one-time code, and the pentester opens the file on the first-run page. After that, the pentester's daily returns and the PM's updates are files encrypted to the receiving RFWT, with nothing to type; the PM imports and reviews returns on the same page ([details](docs/deployment.md#field-workspace-pentester)).

Checks that CI runs on every pull request:

```sh
cargo fmt --all --check
cargo clippy -p rfwt-server --all-targets --locked -- -D warnings
cargo clippy -p rfwt-frontend --target wasm32-unknown-unknown --locked -- -D warnings
cargo test -p rfwt-app --features ssr --locked
cargo test -p rfwt-server --locked
cargo leptos build --release
cargo deny --locked check
```

Run the tests per package, as above. A bare `cargo test` over the whole workspace turns on the browser (`hydrate`) and server (`ssr`) features together and hangs.

## Documentation

- [docs/getting-started.md](docs/getting-started.md): install, start and stop, on your own machine or on a shared server.
- [docs/deployment.md](docs/deployment.md): building, settings, TLS, backups, and running as a local workspace with no server.
- [docs/hardening.md](docs/hardening.md): optional hardening, as numbered recommendations with a check and a fix for each. RFWT runs without any of it.
- [docs/c2-import.md](docs/c2-import.md): importing Cobalt Strike, Sliver and Mythic logs into the operation log.
- [docs/sysreptor.md](docs/sysreptor.md): taking findings into SysReptor with `reptor finding`.
- [docs/templates.md](docs/templates.md): sharing checklists and the finding library between RFWTs as one text file, with no network.
- [docs/field-mode.md](docs/field-mode.md): PM and pentester runbooks for engagements with no server, threat model and guarantees.
- [docs/offline-field-mode-design.md](docs/offline-field-mode-design.md): design for engagements that forbid servers (PM and pentesters on local machines).
- [docs/adr/](docs/adr/): architecture decision records.
- [docs/redesign-system-design.md](docs/redesign-system-design.md): UI page anatomy and component contract.
- [PRODUCT.md](PRODUCT.md) and [DESIGN.md](DESIGN.md): product context and the visual design system.

## License

Apache License 2.0. See [LICENSE](LICENSE).
