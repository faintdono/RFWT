# Roadmap: wider use by penetration testers and red teams

Status: proposal, first written from a code review on 2026-12-08. Updated on 2026-12-30 against the code on `main`: items marked done were found in the migrations and the code, not tested again one by one. Other tools were not compared.

Phases are ordered by dependency, not by date. Effort: **S** is days, **M** is one to two weeks, **L** is longer.

Speed, size and running without a shared server have their own plan and results in [system-design.md](system-design.md).

## Rules for every item

- **Field mode.** A new table or column must also go through engagement packages (`backend/package/collect.rs`, `import.rs`, `origin_instance`, golden fixtures). Include this in the estimate; it can push an M to an L.
- **Parity.** New data should reach the REST API, MCP and the JSON export.
- **Integrity.** Nothing silently rewrites what was captured.
- **Air gap.** Reference data (CWE, ATT&CK, CVSS) ships with the application. Nothing is fetched at runtime.

## Phase 1: installable and trustworthy

Done: licensed under Apache 2.0, deleted oplog entries are kept whole in the activity log, screenshots can be pasted or dropped, and there is a Dockerfile, a compose file and a draft-release job. The Linux (musl, x86_64 and arm64), Windows, macOS and image jobs passed in one manual run on 2026-12-30; the draft release itself runs on a version tag only and has not run. A portable copy (the program next to a folder `rfwt-data`), a first-run page in the browser and a local Docker start need no terminal and no installation.

| Item | Today | Done when | Effort | Needs |
|---|---|---|---|---|
| Signed macOS binaries | Unsigned; a downloaded copy is quarantined | Signed and notarised, or the manual step stays documented | S–M | A developer account |
| Smaller image | The server is about 37 MB on Linux. The image is 78 MB unpacked with this version's features (68 MB before them; the first target is 60). Two static images on an empty base were measured against it on 2027-01-02, on the findings page with four requests at a time: musl alone, 37.7 MB, 90 requests a second against 225; musl with the mimalloc allocator, 40.7 MB, 150 against 218, and twice the memory. Both start faster and both are slower where it counts, so the image stays as it is | Another way to a smaller image that is not slower, or the target of 60 MB is dropped | S | |

## Phase 2: capture during the work

Done: any file can be attached as evidence (50 MB by default, download only), the API accepts file uploads, each engagement has a cleanup list, and scanner output is imported from Nmap, Burp, Nessus and Nuclei. A capture box on every engagement page takes text, a request and response, or a file with one key, and what belongs to nothing yet waits on the Unsorted page.

| Item | Today | Done when | Effort | Needs |
|---|---|---|---|---|
| Capture from the proxy | `tools/rfwt-run` logs shell commands and the capture box takes pasted requests; no proxy extension | A Burp or Caido extension sends evidence | M | |

## Phase 3: accounts and data protection

Done: two-step sign-in with time-based codes ([ADR-0003](adr/0003-two-step-sign-in.md)); redacted copies of text evidence and of screenshots (boxes drawn over the image in the browser), with the original and its hash kept and the original shown only to a PM, on request and logged. Encryption at rest is decided ([ADR-0005](adr/0005-encryption-at-rest.md)): RFWT does not encrypt the database or the files, an encrypted disk is recommended and never required, and RFWT seals its own secrets (two-step sign-in, its signing key, handoff codes) when the operator supplies a key. The optional hardening is written up as numbered recommendations in [hardening.md](hardening.md). The redacted copy of a screenshot is made by the server from the boxes alone (PNG, JPEG, WebP and GIF originals; animated images are refused), and a copy that arrives in a handoff file is accepted only if it is its original with the boxes painted. This RFWT keeps a log of its own, append-only and hash-chained like an engagement's: accounts, groups, API tokens, sealing, and engagements created and deleted; `rfwt-server verify` checks it. A screenshot whose copy was drawn by a browser of an older version is marked for renewal, and listed on the Checks page; a person who still has short recovery codes is told on their Account page, and administrators see who. Deleted evidence keeps its redaction, so a restore shows the redacted copy again.

OIDC or LDAP needs an architecture decision record in `docs/adr/`.

| Item | Today | Done when | Effort | Needs |
|---|---|---|---|---|
| OIDC or LDAP | None | A firm's directory can sign users in; engagement roles stay in RFWT | L | |
| Redaction, what is left | Titles and attached files are not redacted. A handoff file from an older RFWT that carries a copy drawn by a browser is refused until the screenshot is redacted again there | Decided whether titles need redaction | S | |

## Phase 4: team and structure

Done: structured scope and rules of engagement, CVSS 4.0, search across engagements, CWE ids and OWASP categories (Top 10 of 2021 and 2025, API Security Top 10 of 2023) on findings, ATT&CK techniques on findings and log entries, an asset inventory with findings, evidence and log entries linked to assets by a person, in the pages, the REST API, MCP, the export and handoff files (other mentions are still worked out from the text), and an assignee on each finding. Other people's changes appear without a reload. Saving a finding that someone else changed meanwhile is refused: always in the form, and through the REST API and MCP when the caller sends the revision it read. A change to the CWE, ATT&CK or OWASP ids counts as a change.

| Item | Today | Done when | Effort | Needs |
|---|---|---|---|---|
| SysReptor, sent for real | The Export page gives the findings as `reptor finding` reads them ([sysreptor.md](sysreptor.md)); checked against reptor's own model, not against a running SysReptor. Screenshots do not travel | One import into a test project passes; screenshots are uploaded with the findings | S | |

## Phase 5: red team

Done: the team's own infrastructure (redirectors, domains, C2 servers, implants) is recorded with a status of planned, active, burned or retired, each change kept in the activity log; it travels in handoff files and is in the REST API, MCP and the full JSON export, and in nothing written for the client. The Time line has two more views: activity by ATT&CK tactic and technique, and the path through the assets in the order they were first touched, with the entry that shows it; both are also in the JSON export and the list for the client's defenders. RFWT does not record that one host was used to reach another; the one link it infers (a logged action whose source is another asset's address) is marked as inferred. Both views filter by person and date, are MCP tools and are in the report draft; the order of the tactics was compared with MITRE's Enterprise matrix for version 20. On 20,000 log entries, 2,000 evidence items, 500 findings and 200 assets both views take 0.14 s in a release build (0.05 s filtered to one person and 16 days), measured on 2026-12-31. Logs of Cobalt Strike (beacon logs), Sliver (audit log) and Mythic (a saved task query) are imported as operation log entries, with a preview first and without duplicates when a log is imported again ([c2-import.md](c2-import.md)). Credentials and other loot found during the work are kept in a store whose secret values are stored only sealed, so it is offered only where the operator turned sealing on; showing a secret is deliberate and logged; an API token reads secrets only if it was made with that permission; entries travel in handoff files and are sealed again by the receiver, and are never in anything written for the client. A secret can have several lines, an entry can name the evidence or log entry it was found in, a refused attempt to show a secret is logged, and entries are in the workspace search by everything except the secret.

| Item | Today | Done when | Effort | Needs |
|---|---|---|---|---|
| Credential store, what is left | The link from an entry to the evidence or log entry it was found in is kept on the RFWT that made it and does not travel in handoff files. A line ending other than a plain line feed in a multi-line secret goes in through the API only | The link travels with the entry | S | |
| C2 import, tried on real logs | The three formats were written from the tools' public source and a third-party parser, and in part from memory; no real log was read. Cobalt Strike logs must be in UTC. Output is placed under the last command by position. MCP takes about 2 MB, the page and REST 20 MB | One real log of each tool imports as its operator expects; a time zone other than UTC can be given | S | Real logs |

## Working without a shared server

Done (see [system-design.md](system-design.md) and [field-mode.md](field-mode.md)): each person runs their own RFWT from a binary or Docker; a PM hands an engagement to a pentester with one generated code, and after that files go back and forth encrypted to the receiving RFWT with nothing to type; files carry only new evidence; the handoff box lists what waits for review. Two independent security reviews were done and their findings fixed. Packages are written and read in pieces (file version 3, up to 64 GiB): a 2 GiB package peaks at 14 MiB of memory on each side where 448 MiB held whole peaked at 2.2 GiB; an RFWT says which versions it reads, so pieces are used only when the other side reads them, and older files still open. A sender is trusted only for the engagement it was confirmed or paired for, and a return can only add rows of its own RFWT. A new handoff file for a person retires that person's earlier field copy: its files are refused from then on. After a return that carried files, the PM is offered a receipt for the sender, so later returns leave out what the PM holds.

| Item | Today | Done when | Effort | Needs |
|---|---|---|---|---|
| Field copies a new handoff does not retire | A copy accepted by its fingerprint (passphrase package) is tied to no person. A handoff file that was opened but never answered stays open, so a lost laptop that had not sent a first return can still answer it. The command line cannot retire a copy | Decided whether a PM needs a control to retire any copy by hand | S | |
| Packages in pieces, tried for real | Not tried in the pages with a file of several GB, against a binary of an older version, behind a reverse proxy, on Linux or on a slow disk. On Windows free disk space is not asked before an upload. A download that breaks off midway is not shown on the Handoff page | One multi-GB handoff through the pages in each direction, one of them with an older RFWT on the other side | S | |
| Tried on more systems | Chrome on macOS and Linux containers | Windows, Firefox and Safari, and a workspace on a FAT or exFAT stick | S | |

## Later

Done from this list: checklists and the finding library are exported and imported as one readable file ([templates.md](templates.md)), with a preview and a choice when an item differs; an import never changes an engagement.

- Webhooks.
- Retention and automatic purge. Engagements can already be deleted by hand.

## Out of scope

Following [PRODUCT.md](../PRODUCT.md):

- PDF and DOCX report rendering.
- Scanning and exploitation.
- A client portal; clients do not use RFWT directly.
