# Offline field mode: PM → pentester → PM handoff

Status: Phases 0–5 implemented (branches `feat/field-mode-phase0` … `feat/field-mode-phase4`) · 2026-12-02. Runbooks: [field-mode.md](field-mode.md)

> Update, 2026-12-29: handoffs now use one generated code per person and are
> then encrypted to the receiving RFWT's key, with no passphrase or
> fingerprint step. See [system-design.md](system-design.md), sections 4.5
> and 6.2, and `backend/package/pairing.rs`. Sections 5.2 and 5.3 below
> describe the passphrase and fingerprint flow, which still works.

## 1. Problem

Some engagements forbid hosting RFWT on any server. Each person runs it
locally on Kali Linux and data moves between people by hand-carried files:

1. The PM sets up the engagement (client, scope, window, team, checklists).
2. The PM gives the pentester something they can run.
3. The pentester records findings, evidence, checklist results and the oplog
   throughout the day.
4. At the end of each day the pentester sends their work back to the PM, who
   reviews it. Steps 3–4 repeat every day until the engagement ends.

RFWT today assumes one long-lived shared server behind a TLS proxy. This
document assesses what breaks under the offline constraint and proposes a
design.

## 2. Requirements

Functional

- F1. Run on Kali (x86_64; arm64 for Apple-silicon VMs) with no install step,
  no internet, no reverse proxy.
- F2. PM issues an engagement to one or more pentesters.
- F3. Pentester works fully offline; data survives restarts and crashes.
- F4. Pentester returns work daily; PM imports and sees what changed since the
  last return.
- F5. PM review feedback (approve / request changes / comments) reaches the
  pentester on the next issue, without overwriting their work.
- F6. Several pentesters on one engagement, merged on the PM side.
- F7. Existing export (JSON / Markdown) still works from the PM's merged copy.

Non-functional

- N1. Confidentiality: packages travel over USB / email / file share. They
  must be encrypted; a lost USB stick must not leak client data.
- N2. Integrity and provenance: the PM can tell whether a package was altered
  after it was made, and who made it.
- N3. Tamper evidence over time: rewriting evidence or history that was
  already sent in an earlier package must be detectable.
- N4. Exposure: the app on a pentester laptop sits on the client's network.
  It must never listen on anything but loopback.
- N5. Least data: the pentester's copy holds only their engagement, no other
  clients, no PM password hashes, no admin capability.

- N6. **Server deployment stays first-class.** Everything below is additive.
  A shared server or cloud deployment (today's setup, `docs/deployment.md`)
  must keep working with the same binary, settings, URLs, REST/MCP API and
  database, with no new required configuration. See section 5.0.

Out of scope: live sync, real-time collaboration, any network transport
between instances.

## 3. Assessment of the current app

What already fits

- Single binary + SQLite + a files folder: easy to carry, no external services.
- No external assets; works air-gapped.
- Evidence hashed with SHA-256 at upload; screenshots stored under
  server-generated names.
- Per-engagement roles (PM / pentester / viewer) match the workflow.
- JSON export (`backend/report.rs`) is a good starting point for a package
  format.
- Pre-migration DB backup already exists (`backend/mod.rs::backup_before_migrating`).

Gaps and risks (code review)

| # | Finding | Where | Impact in offline mode |
|---|---|---|---|
| R1 | Activity log is append-only by **SQLite triggers** only. Whoever holds the `.db` can `DROP TRIGGER` and rewrite rows. | `migrations/0006_activity.sql` | On a server this is fine (users never touch the file). In field mode the pentester owns the file, so the log gives **no** tamper evidence to the PM. |
| R2 | All primary keys are local `INTEGER` autoincrement. | `migrations/0001_init.sql` and later | IDs from two instances collide. Nothing can be merged or re-imported. |
| R3 | No import path. Export references screenshots by an authenticated download URL instead of embedding them. | `backend/report.rs` (`Evidence::download`) | Export is not a self-contained, round-trippable package. |
| R4 | Engagement `status` (`active`/`reporting`/`closed`) is never checked by `authorize`; closed engagements stay writable. | `backend/auth.rs::authorize` | No way to freeze an engagement after final return; pentester can keep editing a "closed" one. |
| R5 | Listen address is free-form (`LEPTOS_SITE_ADDR`). Setting `0.0.0.0` exposes UI, `/api/v1` and `/mcp` to the client network. | `crates/server/src/main.rs` | Pentester laptop on a hostile network. Must be impossible to misconfigure in field mode. |
| R6 | DB and files paths default to paths **relative to the working directory** (`rfwt.db`, `data/files`). | `crates/server/src/main.rs` | Starting from another folder silently creates a fresh empty DB; looks like lost work. |
| R7 | Static site (`target/site`) is a separate folder that must sit next to the binary. | build output | Two things to carry; easy to mismatch versions. |
| R8 | Session cookie is `Secure` and HSTS is sent; the design assumes a TLS proxy. | `backend/auth.rs::create_session`, `security_headers` | Chromium and current Firefox accept `Secure` cookies on `http://127.0.0.1`/`localhost`, so this likely works, but it must be verified on Kali's Firefox ESR. HSTS over plain HTTP is ignored by browsers (harmless). |
| R9 | First admin comes from `RFWT_ADMIN_PASSWORD` env var. | `main.rs` | Ends up in shell history on Kali. Field mode needs an interactive first-run prompt. |
| R10 | Timestamps come from the local wall clock. | activity, evidence | Tester laptop clocks drift or are changed for testing (Kerberos skew, etc.). Ordering must not depend on wall time alone. |
| R11 | Copying a live WAL database can miss writes. | `docs/deployment.md` | Package creation must use `VACUUM INTO` / online backup, not a file copy. |

R1, R2 and R3 are the blockers. R4–R6 are cheap and should ship with them.

## 4. Options considered

**A. Hand over the whole folder** (binary + `rfwt.db` + `files/`), zipped.

- Zero new code.
- Pentester receives every engagement and every user's password hash in that
  DB (fails N5). No integrity (fails N2/N3). Two pentesters produce two DBs
  that cannot be merged (fails F6). PM review and tester work cannot run in
  parallel: whoever holds the DB holds the engagement.
- Acceptable only as a stop-gap for a single tester with a dedicated, fresh DB.

**B. Engagement packages between local instances (recommended).**

- Each person runs their own local instance. PM's instance is the master copy.
- Data moves as an encrypted, signed **engagement package** file. PM issues;
  pentester returns; PM imports and reviews; PM re-issues with feedback.
- Costs: stable IDs, an import/merge path, a signing key per instance.

**C. Sync over a shared folder / git.**

- Implies a shared location that the restriction most likely forbids, and
  still needs everything in B. Rejected.

Decision: **B**, with A documented as the emergency fallback.

## 5. High-level design

```
           PM laptop (Kali)                               Pentester laptop (Kali)
  ┌──────────────────────────────┐                  ┌──────────────────────────────┐
  │ rfwt (hub mode)              │                  │ rfwt (field mode)            │
  │  127.0.0.1 only              │   issue pkg      │  127.0.0.1 only              │
  │  master DB, all engagements ─┼──────────────────▶  one engagement only         │
  │  review queue, diff view     │  (USB / email)   │  findings, evidence, oplog   │
  │                              ◀──────────────────┼─ daily return pkg            │
  │  merge by UUID, verify sig   │   return pkg     │  hash-chained activity log   │
  └──────────────────────────────┘                  └──────────────────────────────┘
```

### 5.0 Three modes, one binary; server mode is the default

| | **Server** (today) | **Hub** (PM, local) | **Field** (pentester, local) |
|---|---|---|---|
| Started by | `rfwt-server` (no args), env vars as today | `rfwt open <dir>` with `mode = "hub"` | `rfwt open <dir>` with `mode = "field"` |
| Listen address | `LEPTOS_SITE_ADDR`, any address, behind TLS proxy | loopback only, enforced | loopback only, enforced |
| Paths | `RFWT_DATABASE_URL`, `RFWT_FILES_DIR` as today | resolved from `<dir>` | resolved from `<dir>` |
| First admin | `RFWT_ADMIN_*` env as today | TTY prompt | created from issue package, TTY prompt for password |
| Cookie / HSTS | `Secure` + HSTS, unchanged | loopback variant only if Firefox ESR needs it | same as hub |
| Users, admin, REST, MCP | unchanged | unchanged | admin pages off; REST/MCP off by default |
| Engagement packages | **available** (a server can also issue to / import from field laptops) | available | issue import, return export |

Rules that keep server mode intact:

1. **No mode configured means server mode.** `rfwt-server` with no `open`
   subcommand and no `workspace.toml` behaves exactly as today. Every
   field/hub restriction is gated on an explicit mode, never on defaults.
2. **Migrations are additive only.** New tables and nullable/defaulted
   columns (UUIDs, hash chain, review state, handoff state). No column is
   renamed, no `CHECK` constraint is narrowed, existing `status` values
   (`active`/`reporting`/`closed`) keep their meaning. Existing servers
   upgrade with the automatic pre-migration backup as today.
3. **Integer IDs and URLs stay.** UUIDs are an extra column used only by
   packages; `/engagements/{id}/…`, `/api/v1` and `/mcp` payloads are
   unchanged (UUIDs may be added as extra fields, never replace ids).
4. **Static assets: embedded by default, overridable.** If `LEPTOS_SITE_ROOT`
   is set (or `target/site` exists in dev), it is served from disk as today;
   otherwise the embedded copy is used. Existing systemd units keep working.
5. **Security headers unchanged in server mode.** Any relaxation (cookie
   `Secure` flag) applies only when the mode is hub/field *and* the bound
   address is loopback.
6. **Packages work on a server too.** A team with a shared server can still
   issue to an offline pentester and import the return into the server, so
   mixed setups (server hub + offline field laptops) are supported.
7. **Hash-chained activity is mode-independent.** The server gets it too;
   the CSV export keeps its columns and adds hash columns at the end.

Compatibility is enforced in CI, not by review alone (see Phase 0 step 0).

One binary, local modes chosen at first run of a workspace:

- **Hub** (PM): today's app plus "Issue package", "Import return", review queue.
- **Field** (pentester): created by importing an issue package. Holds one
  engagement. No admin pages, no user management, library and checklist
  templates are read-only copies from the package.

### 5.1 Workspace layout and runtime

```
~/rfwt/<engagement-slug>/          # one folder per workspace, chmod 700
  rfwt                            # optional copy of the binary
  workspace.toml                  # mode, instance id, listen port
  rfwt.db                         # SQLite (WAL)
  files/<sha256>                  # evidence blobs, content-addressed
  keys/instance.ed25519           # signing key, 0600
  outbox/                         # packages produced here
  inbox/                          # packages received
```

- `rfwt open <dir>`: resolves every path from `<dir>` (fixes R6), binds
  `127.0.0.1:<port>` and **refuses any non-loopback address** in this mode
  (fixes R5), prints the URL and runs `xdg-open`.
- Static site is embedded in the binary (`rust-embed` or `include_dir`), so
  the deliverable is one static `musl` executable (fixes R7).
- First run asks for the local password on the TTY (no env var; fixes R9).
- Release targets: `x86_64-unknown-linux-musl`, `aarch64-unknown-linux-musl`.
  Ship SHA-256 sums next to them.

### 5.2 Engagement package (`.rfwtpkg`)

*(Built in Phase 2: `crates/app/src/backend/package/`. Differs from the
first draft, which proposed `age` over a tar; see 6.)*

Outer layer, `package/crypto.rs`:

```
"RFWTPKG\0"   magic
u16 BE 1      format version
u8     1      KDF: Argon2id v1.3
u32 BE ×3     m_cost (KiB), t_cost, p_cost   (written: 64 MiB, 3, 1)
[16] salt, [24] nonce
...           XChaCha20-Poly1305 ciphertext + 16-byte tag
```

The whole 63-byte header is the AEAD's associated data, so changing any
parameter fails decryption. A wrong passphrase and a damaged file give the
same error. Readers refuse KDF settings above 1 GiB, 16 passes or 8 lanes
before hashing, so a crafted header cannot exhaust memory. Passphrases must
be at least 12 characters.

Plaintext, `package/archive.rs`: `"RFWTARC1"`, u32 entry count, then for each
entry a u16 name length, the name, a u64 data length and the data. Names are
`[a-z0-9._-/]`, no `..`, no leading `/`; readers reject duplicates, unknown
or missing entries, truncation and trailing bytes. Nothing is ever written
to disk from a package name.

```
manifest.json      format "rfwt-package/1", kind (issue|return|final),
                   engagement_uuid + name, signer {instance_id, public_key},
                   seq, parent_id, app_version, schema_version, created_at,
                   sha256 of every other entry, activity chain heads
manifest.sig       Ed25519 signature over the manifest.json bytes
engagement.json    engagement, scope, custom fields, members, and the people
                   referenced anywhere (uuid, username, display name only:
                   never password hashes, tokens or sessions)
findings.json      findings, by UUID
checklist.json     items, status, notes, comments
oplog.json
evidence.json      metadata and links; screenshots referenced by sha256
activity.json      every chained activity entry of the engagement (see 5.4)
library.json       finding templates (issue packages only, else empty)
blobs/<sha256>     screenshot bytes
```

The package id is the SHA-256 of `manifest.json`, so it names the signed
content, not the encryption.

Opening (`package::open`) checks, in order: header and decryption; archive
structure; signature, and that the signer id is the fingerprint of the
included key; exactly the listed entries, each matching its hash; engagement
UUID matches the manifest; blobs match their names and every screenshot has
one; every activity chain is complete from entry 1 and every hash
recomputes; chain heads equal the signed ones. Any failure is an error;
there is no partial open.

Checking against local state (`package::history::check`, read-only):
packages made by this instance are refused; a pinned signer must use the
same key; `seq` must be newer than the last package accepted from that
signer, and `seq = last + 1` must name the last one as parent (a gap is a
warning: snapshots replace what was skipped); every activity entry already
held here must be present unchanged; and the signer's chains must extend the
heads of its previous package. Unknown signers are reported as new, for
fingerprint confirmation.

- **Snapshot, not delta**: each return carries the tester's full state for
  that engagement. Imports become idempotent upserts, a lost package is
  replaced by the next one, and there is no ordering problem. Size is
  dominated by screenshots; a later optimisation can omit blobs whose hash
  the hub already acknowledged. The whole package is held in memory.
- Contents are read in one SQLite read transaction, a consistent snapshot
  of a running instance (R11) without `VACUUM INTO`'s temporary copy.
  Packaging refuses an engagement with unsealed activity or a screenshot
  missing from, or different on, disk.
- Making a package records it (`packages`, direction `out`) and appends a
  `package.created` activity entry, so the next package proves the previous
  one was made. The output file is claimed before anything is recorded.

### 5.3 Identity and keys

- Every database (server, hub or field) creates an Ed25519 key pair on first
  start; `instance_id` is the first 128 bits of SHA-256 of the public key,
  hex. *(Built in Phase 1.)*
- The key pair is stored in the database (`instance` table), not in a
  separate file. A server keeps its "database + files folder" backup model,
  and a restored backup keeps its identity. Anyone who can read the database
  can already read and change everything the key would sign, so a separate
  file adds no protection there.
- Issue packages carry the hub's public key; the field instance pins it.
- The first return from a field instance shows its fingerprint to the PM,
  who confirms it with the pentester out of band (read it over the phone,
  compare a short code). After that the hub pins it; a return signed by any
  other key is rejected.
- Signature answers "made by that laptop and not altered since". It does not
  stop the tester editing their own local data before signing; 5.4 covers
  history that was already sent.

### 5.4 Tamper-evident activity log (fixes R1, R10)

*(Chain built in Phase 1; anchoring in packages is Phase 2+.)*

`activity` gains `uuid`, `instance_id`, `lseq`, `prev_hash`, `hash`. Each
instance keeps **one chain per engagement**: `lseq` counts 1, 2, 3… for that
(engagement, instance) pair, so a package carries only its engagement's
chains, and a hub that merges several pentesters holds one chain per tester.

```
hash = SHA-256("rfwt-activity-v1\0" ||
               for each of [engagement uuid, entry uuid, instance id, lseq,
                            at, actor, action, summary, prev_hash]:
                   u64 big-endian length || UTF-8 bytes)
```

- Genesis `prev_hash` is the empty string.
- New entries take the write lock first (`BEGIN IMMEDIATE`), so concurrent
  writers can never fork a chain; a unique index on
  (engagement, instance, lseq) backs this up.
- Entries written before the upgrade are **sealed** on the next start, in
  their original order. The append-only trigger allows exactly that one
  update (chain columns filled while `hash` is still empty) and nothing else.
  Pre-upgrade history is therefore only covered from the moment of sealing.
- `rfwt-server verify [<dir>]` recomputes every chain read-only and exits 1
  on any edit, deletion, reorder or unsealed entry.
- A chain on its own only proves internal consistency: someone with the
  database file can rewrite and rehash it. It becomes tamper-evident once
  its head is recorded elsewhere, which packages do (below).
- Evidence rows record their blob `sha256` in the activity entry that added
  them, so evidence is covered by the same chain.
- Every return package includes the chain head (`lseq`, `hash`) in its signed
  manifest.
- On import the hub verifies: chain is intact, and the prefix up to the last
  accepted head is byte-identical to what it already holds. Any edit, deletion
  or reorder of previously returned history fails import with a precise
  message ("entry 412 changed since package #3").
- Ordering uses `lseq`, not wall time; wall time is kept for display and the
  hub flags clock jumps (time going backwards, >24 h gaps) in the review view.

Honest limit: a tester can still alter data **before** it is first returned.
Daily returns keep that window to one day; that is the guarantee to state to
clients.

### 5.5 Stable IDs (fixes R2)

*(Built in Phase 1, migration `0014_identity.sql`.)* A `uuid` column with a
unique index on users, engagements, findings, evidence, evidence_links,
checklist_items, checklist_comments, oplog_entries, finding_templates,
engagement_field_defs and activity. Random version-4 UUIDs: existing rows are
backfilled in the migration, and an `AFTER INSERT` trigger fills new rows, so
no existing insert statement changed. (UUIDv7 was dropped: ordering comes
from `lseq`, and v4 can be generated in SQL.) Integer IDs stay as local
primary keys, so queries, URLs and foreign keys keep working; packages and
imports use UUIDs only.

### 5.6 Merge rules (field-level ownership)

Conflicts are avoided by giving each field one owner:

| Data | Owner | Rule on import |
|---|---|---|
| Engagement metadata, scope, window, members, checklist selection | PM (hub) | Hub → field only. Field copy is read-only. |
| Findings, evidence, checklist status/notes, oplog | Creating instance | Field → hub upsert by UUID. Hub never edits tester content; PM edits happen after final acceptance or through "request changes". |
| Review state (`pending` / `approved` / `changes_requested`) and PM comments on findings | PM | Hub → field only; shown to the tester as read-only feedback. |
| Activity log | Each instance, append-only | Union by UUID, verified per chain. |
| Deletions | Creating instance | Field records a tombstone (`deleted_at`) instead of a hard delete so the hub can apply it; evidence blobs are kept on the hub until the PM confirms. |

Several pentesters: each field instance owns its own rows, so merging two
returns never conflicts. A finding moved between testers is out of scope for
v1 (PM can re-create it).

### 5.7 Lifecycle and status (fixes R4)

The existing `status` column and its three values stay as they are. Handoff
progress is a **separate nullable column** `handoff_state`, so server-only
engagements never see it:

```
status:         active ─────────────────────────────▶ reporting ──▶ closed
handoff_state:  NULL (server use) | issued ⇄ in_review ──final accepted──▶ returned
```

- `authorize(Need::Contribute)` checks status: `closed` is read-only
  everywhere (server included; this is the R4 fix and a deliberate behaviour
  change to call out in release notes). `reporting` stays writable for PMs on
  a server as today.
- When `handoff_state` is set: field instances may write only while
  `issued`; after the final return is accepted the hub blocks tester-owned
  writes.
- "Final return" is a flag on the return package; after the hub accepts it,
  the field instance shows the engagement as locked and offers
  "Wipe local workspace" (deletes DB, files, keys; reminds the user that
  full-disk encryption is what protects deleted blocks).

### 5.8 PM review UX (hub)

- **Inbox**: drop a `.rfwtpkg`, enter passphrase → verification report
  (signature, pinned key, package seq, chain continuity, blob hashes) before
  anything is written.
- **Changes since last return**: new / edited / deleted findings, new
  evidence, checklist status changes, oplog entries, clock anomalies.
- Per finding: Approve, Request changes (comment). Feedback flows down in the
  next issue package.
- Imports and verification results are themselves activity entries on the
  hub.

### 5.9 New tables (hub and field)

```sql
-- Built in Phase 1 (0014_identity.sql). Mode lives in workspace.toml,
-- not here: a server has no workspace and the same database can move.
CREATE TABLE instance (
  singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
  id TEXT NOT NULL,                -- key fingerprint
  public_key BLOB NOT NULL,
  private_key BLOB NOT NULL,
  created_at TEXT NOT NULL
);
-- Built in Phase 2 (0015_packages.sql):
CREATE TABLE peers (               -- pinned keys
  instance_id TEXT PRIMARY KEY,
  public_key BLOB NOT NULL,
  label TEXT NOT NULL DEFAULT '',
  confirmed_at TEXT,               -- null until fingerprint confirmed
  created_at TEXT NOT NULL
);
CREATE TABLE packages (
  id TEXT PRIMARY KEY,             -- sha256 of manifest.json
  engagement_id INTEGER NOT NULL REFERENCES engagements(id),
  direction TEXT NOT NULL CHECK (direction IN ('out','in')),
  kind TEXT NOT NULL CHECK (kind IN ('issue','return','final')),
  signer_instance_id TEXT NOT NULL,
  seq INTEGER NOT NULL CHECK (seq >= 1),
  parent_id TEXT,
  note TEXT NOT NULL DEFAULT '',
  at TEXT NOT NULL,
  UNIQUE (engagement_id, signer_instance_id, seq)
);
CREATE TABLE package_chain_heads ( -- what the signer's next package must extend
  package_id TEXT NOT NULL REFERENCES packages(id) ON DELETE CASCADE,
  instance_id TEXT NOT NULL,
  lseq INTEGER NOT NULL,
  hash TEXT NOT NULL,
  PRIMARY KEY (package_id, instance_id)
);
-- Built in Phase 3 (0016_handoff.sql). Both NULL unless packages are used:
ALTER TABLE engagements ADD COLUMN managed_by TEXT;  -- field copy: the PM's instance id
ALTER TABLE engagements ADD COLUMN handoff_state TEXT
  CHECK (handoff_state IN ('issued','in_review','returned'));
-- Phase 4+:
ALTER TABLE findings ADD COLUMN review_state TEXT NOT NULL DEFAULT 'pending';
ALTER TABLE findings ADD COLUMN origin_instance TEXT;
```

## 6. Trade-offs

| Decision | Chosen | Alternative | Why |
|---|---|---|---|
| Transport | Snapshot packages | Deltas | Idempotent, survives lost packages, much simpler; costs size. |
| Integrity | Ed25519 + hash chain | HMAC with a shared secret | Shared secret lets either side forge the other's packages and must itself be transported. |
| Encryption | XChaCha20-Poly1305 + Argon2id, own 63-byte header | `age` over tar | Chosen in Phase 2. Both primitives are RustCrypto crates (Argon2 already used for passwords); one new dependency instead of `age`'s tree, no tar extraction paths, and Argon2id is stronger than `age`'s scrypt for passphrases. Cost: no external tool opens packages, so `package inspect` and the golden fixture document the format. Per-recipient X25519 keys can be added as a second KDF id later. |
| Archive | Own length-prefixed format | tar | A few dozen lines, nothing written to disk by name, exact-entry checks. |
| Conflicts | Field ownership | Generic 3-way merge / CRDT | Workflow already separates who edits what; ownership removes conflicts instead of resolving them. |
| IDs | Add UUID column | Replace integer PKs | Keeps every existing query, URL and FK working. |
| Packaging | One embedded static binary | Binary + site folder | One file to hash, carry and verify. |

## 7. Implementation plan

Each phase is one PR, shippable on its own, with tests in `crates/app`.

**Every phase – server compatibility gate.** A phase is not done unless:
- the existing CI checks pass unchanged (fmt, clippy, tests, `cargo leptos
  build --release`, audit, deny);
- a server-mode smoke test passes: start `rfwt-server` with only today's env
  vars on a DB migrated from the previous release, sign in, create a finding,
  upload a screenshot, export JSON/Markdown, call `/api/v1` and `/mcp` with a
  token;
- `docs/deployment.md` still describes a working deployment (updated only
  where something was added, e.g. optional embedded assets).

**Phase 0 – Local runtime hardening** (small; useful even with option A)
0. Add the server-mode smoke test above to CI first (`crates/server/tests/`
   or a CI job), plus a migration test that upgrades a fixture DB from the
   current schema. This locks in today's behaviour before anything changes.
1. `rfwt open <dir>` / `rfwt init <dir> --mode hub|field`; all paths
   resolved from the workspace dir; refuse non-loopback bind in local modes.
2. Interactive first-run password prompt; keep env bootstrap for server mode.
3. Embed `target/site` into the binary as a fallback; `LEPTOS_SITE_ROOT`
   on disk still wins (rule 4 in 5.0). Add musl x86_64/aarch64 release
   builds and checksums to CI alongside the existing build.
4. Verify `Secure` cookie on Kali Firefox ESR and Chromium over
   `http://127.0.0.1`; if Firefox ESR rejects it, drop `Secure` only in
   loopback local modes.
5. Enforce `closed` as read-only in `authorize` (R4). Only intended
   server-visible behaviour change in the whole plan; note it in release notes.

**Phase 1 – Stable identity** *(done)*
6. Migration `0014_identity.sql`: UUID columns, backfill and insert triggers;
   `instance` table; activity chain columns and the sealing-aware trigger.
7. Key pair created on first start of any database (`backend::identity`).
   `peers` and `packages` tables moved to Phase 2, where they are used.
8. Activity hash chain in `activity::record`/`append`, legacy sealing on
   start, `rfwt-server verify [<dir>]`. Activity CSV gains Instance, Sequence
   and Hash columns at the end.
   Not done: writing the activity entry in the *same* transaction as the
   change it records (today they are separate statements, as before). Worth
   doing before packages rely on the log being complete.

**Phase 2 – Package format** *(done)*
9. `backend/package/`: `collect` (snapshot in one read transaction), `build`
   (sign, archive, encrypt), `open` (decrypt, verify signature, entries,
   blobs, chains), `history::check` (pinned key, seq/parent, no rewritten or
   rolled-back activity). Migration `0015_packages.sql`. Tests cover the
   round trip, a wrong passphrase, hostile KDF settings, edited entries with
   and without re-signing, removed or edited activity, missing, swapped and
   extra files, forged chain heads, replays, wrong parents, rollbacks and
   rewritten history.
10. Golden fixture `crates/app/tests/fixtures/golden-v1.rfwtpkg`: must keep
    opening, and this build must reproduce it byte for byte (regenerate with
    `RFWT_REGENERATE_GOLDEN=1` only for a deliberate format change).
    CLI: `rfwt-server package make|inspect` (nothing is imported yet).
    Not done: importing (Phase 3/4) and the UI.

**Phase 3 – Issue (PM → pentester)** *(done)*
11. Team page, PMs only: "Offline handoff" shows this RFWT's fingerprint and
    a passphrase form; `POST /engagements/{id}/package` answers with the
    issue package as a download (works on a server too, as rule 6 asks).
    The package carries every member; the pentester picks themselves when
    opening it, so the PM does not choose one. `package make` stays
    available on the command line. Issuing sets `handoff_state = 'issued'`
    and is logged (`package.created`, `package.issued`).
12. `rfwt-server init <dir> --from <file> [--as <username>]`
    (`backend::package::import`): opens the package, shows the signer
    fingerprint and asks the tester to confirm it with the PM (declining
    creates nothing), creates the field workspace and imports in one
    transaction with UUIDs kept: engagement (`managed_by` = PM's instance),
    team, custom fields, checklist, findings, evidence and screenshots,
    oplog, the PM's activity chain as signed, and the library (templates
    matched by UUID, then title). Every person becomes an account without a
    password; only the chosen pentester's is enabled, and its password is
    set on the terminal (now, or on the first `open`). The PM is pinned as a
    peer, the package recorded as received, and the import logged.
    Only pentesters can be chosen; only an empty workspace accepts it.
    Read-only PM-owned fields: `authorize` refuses `Manage` and
    `ManageEngagement` while `managed_by` is set, whatever the local role;
    the UI hides those controls and shows a field-copy note with the PM's
    fingerprint. The tester is not an administrator, so admin pages (users,
    library, checklists, customization) are closed too.
    Not done: re-issuing to an existing field copy (Phase 4, with review
    feedback), per-recipient keys.

**Phase 4 – Return and review (pentester → PM)** *(done)*
13. Migration `0017_review.sql`: `origin_instance` on findings, evidence,
    evidence links, checklist comments and oplog entries (NULL = owned
    here), and `review_state` / `review_note` on findings. Package format
    stays `rfwt-package/1`: the new fields have serde defaults, and the
    old golden fixture (`golden-v1-no-owners.rfwtpkg`) must keep opening.
14. Field: the Team page sends a return package (daily) or the final
    return (checkbox); `package make --kind return|final` on the command
    line. Returns are made only on a field copy, issues only on the PM's
    RFWT. Packages are full snapshots, so no tombstones: a row the signer
    owns that is missing from its newer package is deleted on import.
15. Import (`backend::package::import::apply`, Team page form
    `POST /engagements/{id}/package/import`, `rfwt-server package import`):
    verification as before, then the first package from an unknown signer
    stops with its fingerprint until the user confirms it. Rows are matched
    by UUID and applied only if the signer owns them; rows this RFWT owns
    are never touched by a package. PM-owned data (engagement details,
    team, custom fields, library, checklist structure, review state and
    note) travel only from the managing RFWT. Checklist results and notes:
    last writer by `updated_at` wins, the return on a tie. A finding a
    return changes goes back to "Awaiting review". The import's summary
    (`findings +1 ~0 -0, …`) is stored on the package row and listed on the
    Team page.
16. Review: PMs set "Approved" / "Changes requested" and a note on the
    finding page (`review_finding`); a re-issue to the existing field copy
    carries them down, where they are shown read-only. Findings from the
    other side are read-only on both sides (`auth::ensure_local`).
17. Final return: the PM's RFWT sets `handoff_state = 'returned'`, takes
    ownership of the returned rows and refuses later returns; the field
    copy refuses `Contribute` until the PM re-issues (MSG_FINAL).
    Not done: a "changes since last return" diff view (the per-import
    summary stands in for it); key derivation runs on the request task.

**Phase 5 – Wrap-up** *(done)*
18. Locked state: after the final return the field copy refuses changes
    (Phase 4) and its engagement banner says so; the PM's Team page points
    to closing the engagement. `rfwt-server wipe <dir> [--force]`
    (`workspace::Workspace::wipe`) refuses while the workspace's port is in
    use, and without `--force` for a hub or while an engagement has no final
    return; it asks for the folder name on a terminal, zero-fills and removes
    the files RFWT wrote (settings last, links never followed), and leaves
    anything else in place. The signing key is in the database, so it goes
    with it. A UI button was left out: the running server would be deleting
    its own database.
19. `docs/field-mode.md`: PM and pentester runbooks, threat model and the
    guarantee from 5.4, and the folder handover fallback (option A).

Suggested order of value: Phase 0 + 1 make option A safer immediately;
Phases 2–4 deliver the real workflow; Phase 5 is polish.

## 8. Revisit later

- Blob dedupe in returns (send only unacknowledged screenshots).
- Hardware-backed keys (YubiKey / OpenPGP card) for signing.
- Reassigning findings between testers.
- Whether REST/MCP should be enabled in field mode at all (local AI tooling is
  useful, but it is more attack surface on a client network; default off).
