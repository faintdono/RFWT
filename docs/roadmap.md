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

Done: licensed under Apache 2.0, deleted oplog entries are kept whole in the activity log, screenshots can be pasted or dropped, and there is a Dockerfile, a compose file and a draft-release job. A portable copy (the program next to a folder `rfwt-data`), a first-run page in the browser and a local Docker start need no terminal and no installation.

| Item | Today | Done when | Effort | Needs |
|---|---|---|---|---|
| Release jobs proven | The Linux (musl), Windows, macOS and image jobs run on tags or by hand only, and have never run on GitHub since they were last changed | One manual run of the workflow passes, before the first version tag | S | |
| Signed macOS binaries | Unsigned; a downloaded copy is quarantined | Signed and notarised, or the manual step stays documented | S–M | A developer account |
| Smaller binary and image | Server 63 MB, image 140 MB (first targets 40 and 60) | A static musl binary on an empty base image, and `opt-level = "s"`, each compared for speed before adopting | S–M | |

## Phase 2: capture during the work

Done: any file can be attached as evidence (50 MB by default, download only), the API accepts file uploads, each engagement has a cleanup list, and scanner output is imported from Nmap, Burp, Nessus and Nuclei.

| Item | Today | Done when | Effort | Needs |
|---|---|---|---|---|
| Capture helpers | `tools/rfwt-run` logs shell commands; no proxy extension | A Burp or Caido extension sends evidence | M | |

## Phase 3: accounts and data protection

Done: two-step sign-in with time-based codes ([ADR-0003](adr/0003-two-step-sign-in.md)); redacted copies of text evidence, with the original and its hash kept.

Each of the first two items needs an architecture decision record in `docs/adr/`.

| Item | Today | Done when | Effort | Needs |
|---|---|---|---|---|
| OIDC or LDAP | None | A firm's directory can sign users in; engagement roles stay in RFWT | L | |
| Encryption at rest | Handoff files are encrypted and signed; the database and files folder are not encrypted by the application. A local workspace on a laptop or a USB stick relies on an encrypted disk, and its first-run page says so | Decided: require an encrypted volume, or encrypt in the application. If the second: database and files are unreadable without the key | M | |
| Redaction of images | Text evidence only | A screenshot can be redacted the same way | M | |

## Phase 4: team and structure

Done: structured scope and rules of engagement, CVSS 4.0, search across engagements, CWE ids on findings and ATT&CK techniques on findings and log entries, an asset inventory with findings linked to assets, and an assignee on each finding. Other people's changes appear without a reload.

| Item | Today | Done when | Effort | Needs |
|---|---|---|---|---|
| Assets on evidence and log entries | Findings are linked to assets by a person; for evidence and log entries the mention of an asset is worked out from their text | Evidence and log entries can be linked to an asset explicitly | S–M | |
| OWASP category on findings | CWE and ATT&CK are structured; the OWASP category is free text (the OWASP risk rating calculator is a different thing and exists) | A structured OWASP Top 10 or API Top 10 category | S | |
| No silent overwrite | Changing an assignee refuses when someone else changed it first; editing a finding's text does not | Saving a finding that someone else changed meanwhile says so instead of overwriting | M | |
| SysReptor compatibility | JSON export exists; compatibility not checked | A documented, tested import path | S–M | |

## Phase 5: red team

| Item | Today | Done when | Effort | Needs |
|---|---|---|---|---|
| Credential and loot store | None | Entries are encrypted, access is logged, and API tokens cannot read them by default | M | Encryption at rest |
| Infrastructure tracking | None; the asset inventory it builds on exists | Redirectors, domains and implants are recorded with their status | M | |
| C2 log import | None | Cobalt Strike, Sliver and Mythic logs become oplog entries | L | |
| ATT&CK timeline, attack path and IOC export | Oplog CSV only; the ATT&CK fields it builds on exist | Timeline by technique, the path through compromised hosts, and an indicator list for the client's defenders | M | |

## Working without a shared server

Done (see [system-design.md](system-design.md) and [field-mode.md](field-mode.md)): each person runs their own RFWT from a binary or Docker; a PM hands an engagement to a pentester with one generated code, and after that files go back and forth encrypted to the receiving RFWT with nothing to type; files carry only new evidence; the handoff box lists what waits for review. Two independent security reviews were done and their findings fixed.

| Item | Today | Done when | Effort | Needs |
|---|---|---|---|---|
| A pinned sender is trusted across engagements | An RFWT confirmed for one engagement is accepted without a fingerprint step when its file is imported into another | A sender is trusted only for the engagement it was confirmed or paired for | S | |
| A package can name another RFWT as owner of a new row | An import inserts a new row with whatever owner the package claims | A new row can only be owned by the package's signer | S | |
| Large packages | A package is held in memory (512 MB); with files left out this covers one day's new evidence | Packages are written and read in pieces | M–L | A new file format |
| Acknowledgement without an update | A side learns what the other holds only from a file that comes back, so before the PM's first update a pentester's earlier files travel again | The first import produces a small receipt the PM can send back, or the same effect by another means | S–M | |
| Tried on more systems | Chrome on macOS and Linux containers | Windows, Firefox and Safari, and a workspace on a FAT or exFAT stick | S | |

## Later

- Webhooks.
- Retention and automatic purge. Engagements can already be deleted by hand.
- Sharing checklist and finding templates as offline bundles.

## Out of scope

Following [PRODUCT.md](../PRODUCT.md):

- PDF and DOCX report rendering.
- Scanning and exploitation.
- A client portal; clients do not use RFWT directly.
