# Roadmap: wider use by penetration testers and red teams

Status: proposal. Based on a code review on 2026-12-08. The application was not run and other tools were not compared.

Phases are ordered by dependency, not by date. Effort: **S** is days, **M** is one to two weeks, **L** is longer.

## Rules for every item

- **Field mode.** A new table or column must also go through engagement packages (`backend/package/collect.rs`, `import.rs`, `origin_instance`, golden fixtures). Include this in the estimate; it can push an M to an L.
- **Parity.** New data should reach the REST API, MCP and the JSON export.
- **Integrity.** Nothing silently rewrites what was captured.
- **Air gap.** Reference data (CWE, ATT&CK, CVSS) ships with the application. Nothing is fetched at runtime.

## Decisions needed first

| Decision | Why now |
|---|---|
| License | There is no `LICENSE` file. Firms cannot adopt the tool, and others cannot contribute, until this is settled. |

## Phase 1: installable and trustworthy

Done and removed from the table: deleted oplog entries are kept whole in the activity log, screenshots can be pasted or dropped, and there is a Dockerfile, compose file and draft-release job (the image build and the release job have not been run yet).

| Item | Today | Done when | Effort | Needs |
|---|---|---|---|---|
| License | No `LICENSE` file; README says "To be decided" | File added, README updated | S | Owner decision |

## Phase 2: capture during the work

Done and removed from the table: any file can be attached as evidence (50 MB by default, download only), and the API accepts file uploads.

| Item | Today | Done when | Effort | Needs |
|---|---|---|---|---|
| Tool import | None | Burp, Nmap, Nessus and Nuclei files import after a preview; the original file is kept as evidence | L | General attachments |
| Capture helpers | No clients; API tokens can upload files but cannot download them | A Burp or Caido extension sends evidence; a shell hook writes oplog entries | M | API file upload |
| Cleanup list | None | Accounts, files and persistence left on targets are listed with removal status | S–M | |

## Phase 3: accounts and data protection

Each of the first three items needs an architecture decision record in `docs/adr/`.

| Item | Today | Done when | Effort | Needs |
|---|---|---|---|---|
| Multi-factor sign-in | Password only, with lockout | TOTP works offline, with recovery codes | M | |
| OIDC or LDAP | None | A firm's directory can sign users in; engagement roles stay in RFWT | L | |
| Encryption at rest | Field packages are encrypted and signed; the server database and files folder are not encrypted by the application | Database and files are unreadable without the key | M | |
| Redaction | None | A redacted copy can be made; the original and its hash are kept | M | |

## Phase 4: team and structure

| Item | Today | Done when | Effort | Needs |
|---|---|---|---|---|
| Structured scope and rules of engagement | Scope is free text, one target per line | In-scope and out-of-scope targets, test hours, emergency contacts and the authorization document are recorded; out-of-scope targets are flagged | M | General attachments |
| Asset inventory | `target` is a string | Findings, evidence and oplog entries link to assets | L | Structured scope |
| CVSS 4.0 | 3.0 and 3.1 (`cvss.rs:1016`) | 4.0 vectors can be entered and scored | M | |
| CWE, OWASP and ATT&CK fields | Free-text references | Structured fields on findings, and ATT&CK techniques on oplog entries | M | |
| Assignee and live updates | Neither | Findings have an owner; others' changes appear without a reload and do not get overwritten | M | |
| Search | Per-page filters | One search covers the user's engagements, including oplog and evidence text, respecting roles | M | |
| SysReptor compatibility | JSON export exists; compatibility not checked, and API tokens cannot download evidence files | A documented, tested import path | S–M | |

## Phase 5: red team

| Item | Today | Done when | Effort | Needs |
|---|---|---|---|---|
| Credential and loot store | None | Entries are encrypted, access is logged, and API tokens cannot read them by default | M | Encryption at rest |
| Infrastructure tracking | None | Redirectors, domains and implants are recorded with their status | M | Asset inventory |
| C2 log import | None | Cobalt Strike, Sliver and Mythic logs become oplog entries | L | Tool import |
| ATT&CK timeline, attack path and IOC export | Oplog CSV only | Timeline by technique, the path through compromised hosts, and an indicator list for the client's defenders | M | ATT&CK fields |

## Later

- Webhooks.
- Retention and automatic purge. Engagements can already be deleted by hand.
- Sharing checklist and finding templates as offline bundles.

## Out of scope

Following [PRODUCT.md](../PRODUCT.md):

- PDF and DOCX report rendering.
- Scanning and exploitation.
- A client portal; clients do not use RFWT directly.
