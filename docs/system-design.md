# System design: fast, small, online and offline

Status: proposal, 2026-12-29. Phases 1, 2 and 3
(section 8) are built, and phases 4 and 5 were measured and found unnecessary;
results are in sections 6 and 6.1 to 6.4. Nothing else in this document is built unless it says "exists". It reviews the current system against five goals and proposes
what to change, in order.

Related: [PRODUCT.md](../PRODUCT.md), [roadmap.md](roadmap.md),
[offline-field-mode-design.md](offline-field-mode-design.md),
[field-mode.md](field-mode.md), [deployment.md](deployment.md).

## 1. Goals, in priority order

1. **Speed.** Capturing evidence and moving between pages must feel instant,
   on a laptop and on a shared server.
2. **Size.** A small download, a small image, low memory.
3. **Two states.**
   - *Online:* the team deploys RFWT on a server and shares one workspace.
   - *Offline:* the team is not allowed to deploy it on any server. Each
     person runs their own local RFWT, from the binary or with Docker, on
     their own machine. "Offline" means "no shared deployment", not "no
     program running": every local RFWT is still a small server, reached only
     from that machine. Work moves by handoff: the coordinator (PM) gives the
     engagement out, and gets it back for review at the end of each day.
4. **Plug and play.** `docker run`, or one file started from a USB stick. No
   install step, no internet, no other service.
5. **Stack.** Rust, Leptos, Tailwind. SQLite unless another database is
   clearly faster and smaller.

Unchanged from PRODUCT.md: evidence integrity, server-side authorization, no
external calls, no report rendering, no scanning.

## 2. What exists today

The two states and the handoff are already built. This is the main finding of
the review: goal 3 needs polish, not a new design.

| Goal | Exists | Gap |
|---|---|---|
| Online shared workspace | Server mode: one binary, SQLite, files folder, behind a TLS proxy | None structural |
| Offline workspace | `rfwt-server init <dir>` / `open <dir>`; loopback only; site embedded in the binary | Setup is command line and terminal prompts only |
| Handoff and daily review | Encrypted, signed packages (`.rfwtpkg`); issue, daily return, review states, final return, wipe | Every return is a full snapshot held in memory (since then written in pieces, section 6.7); no "what changed" view |
| Docker | Dockerfile, compose file, image job | Image is 313 MB |
| USB | Static Linux (musl) and Windows binaries | No macOS binary; no portable layout; no protection if the stick is lost |
| Speed | Server-rendered pages, in-process database | Assets are sent uncompressed and never cached |
| Size | WASM built with `opt-level = "z"` and LTO | Server binary has no release tuning |

### Measurements

Taken on 2026-12-29 from the release image `rfwt:ci` (arm64, built
2026-12-27, before the last Tailwind commits) on an idle laptop. One run each;
treat them as orders of magnitude.

| What | Value |
|---|---|
| Docker image | 313 MB: 110 MB Debian base + 136 MB binary |
| Server binary (site embedded) | 136 MB |
| `rfwt.wasm` as served | 6.33 MB (gzip 2.23 MB, brotli 1.51 MB) |
| `rfwt.css` as served | 105 kB (gzip 17 kB) |
| `rfwt.js` as served | 29 kB (gzip 8 kB) |
| Sign-in page, time to first byte | 9 ms |
| Memory, idle after start | 14 MiB |

Read from the code, not measured:

- Embedded assets are served with `Cache-Control: no-cache` and no
  `Content-Encoding` (`crates/server/src/lib.rs`). Every cold load transfers
  6.3 MB of WASM.
- There is no `[profile.release]` section in `Cargo.toml`, so the server is
  built with Cargo's defaults: no LTO, 16 codegen units, symbols kept.
- SQLite runs in WAL mode with foreign keys on and a pool of 8 connections.
  No other setting is changed (`backend/mod.rs`).
- Search uses `LIKE` over several tables (`backend/search.rs`). Stored
  credentials are among them, by system, account, where found and notes;
  the secret column is not searched. Assets and the team's infrastructure
  are not searched.
- Other people's changes arrive by polling a marker computed from
  `MAX(id)` and `COUNT(*)` over the engagement's activity (`backend/pulse.rs`).
- Package key derivation (Argon2id, 64 MiB) runs on the request task, and a
  whole package is built in memory (limit 512 MB).

**Conclusion.** The server is already fast (9 ms, 14 MiB). The slow and bulky
parts are the artefacts: a 136 MB binary, a 313 MB image, and 6.3 MB sent to
the browser on each cold load. These are build and delivery problems. None of
them is caused by the database or the framework.

## 3. Decisions

### 3.1 Keep SQLite

| Option | Speed | Size | Plug and play | Verdict |
|---|---|---|---|---|
| **SQLite (today)** | In-process; reads take microseconds; one writer at a time | About 1 to 2 MB of the binary | One file; copies to USB; consistent snapshot in one read transaction | **Keep** |
| PostgreSQL | Better with many concurrent writers | A second service, hundreds of MB | Breaks one-file and USB use | Reject |
| Pure-Rust key-value store (redb, fjall) | Fast point reads | Removes the C library, saves about 1 MB | Same as SQLite | Reject: no SQL, no full-text search, and 27 migrations, the append-only triggers and the package code would be rewritten |
| libSQL | Same engine | Larger | Adds replication we do not use | Reject |
| DuckDB | Built for analytics, not many small writes | Much larger | One file | Reject |

SQLite is not where the time or the size goes. A team of up to about 50
people writing findings and log entries is far below what one writer handles.
Changing database would cost months and would put the evidence-integrity code
(append-only triggers, hash chains, packages, golden fixtures) at risk for no
measurable gain.

Tune it instead (section 4.3). Revisit only if a shared server shows write
waits in real use.

### 3.2 Keep one binary and three modes; present two states

Server, hub and field modes stay as they are in the code. In the product and
the documentation they become two states:

```
            ONLINE: shared workspace                    OFFLINE: own workspace
   ┌──────────────────────────────────┐          ┌──────────────────────────────┐
   │ rfwt-server (Docker or binary)   │          │ binary or Docker, per person │
   │ team signs in over TLS           │          │ 127.0.0.1 only               │
   │ SQLite + files folder            │          │ SQLite + files folder        │
   └──────────────┬───────────────────┘          └──────────────┬───────────────┘
                  │        issue package (.rfwtpkg)             │
                  ├────────────────────────────────────────────▶│  work all day
                  │        daily return package                 │
   review, approve│◀────────────────────────────────────────────┤
   request changes│        issue again with feedback            │
                  ├────────────────────────────────────────────▶│
                  │        final return, then wipe              │
                  │◀────────────────────────────────────────────┤
```

The coordinator can be a shared server or a PM's own laptop; the package flow
is the same. No live sync between instances is added: ownership per row
already removes merge conflicts, and a network link between a client's
network and the team server is what offline engagements forbid.

### 3.3 Keep Leptos with server rendering and hydration

Pages are rendered on the server, so content shows before the WASM arrives.
The cost is the WASM size. First deliver it properly (section 4.1), then
measure, and only then consider splitting it (section 4.5).

## 4. Changes

### 4.1 Asset delivery (speed; small effort, largest gain)

1. **Compress at build time.** `build.rs` compresses each embedded file once
   with brotli and embeds only the compressed bytes. The handler sends them
   with `Content-Encoding: br` when the browser accepts it. For a browser
   that does not, the server decompresses once and keeps the result in
   memory. WASM transfer: 6.33 MB to about 1.5 MB.
   To check first: which encodings each browser offers over plain
   `http://127.0.0.1`. If brotli is not offered there, embed gzip instead
   (2.2 MB), which every browser accepts.
2. **Cache for good.** Turn on hashed file names in cargo-leptos
   (`hash-files`) and send `Cache-Control: public, max-age=31536000,
   immutable` for `/pkg/*`. A second visit then transfers nothing. To check:
   that the server reads the hashed names in both the embedded and the
   on-disk path.
3. **Compile WASM while it downloads.** Confirm the WASM is served as
   `application/wasm` so the browser uses streaming compilation.

### 4.2 Binary and image size (size; small effort)

1. Add a release profile for the server:

   ```toml
   [profile.release]
   lto = "fat"
   codegen-units = 1
   strip = true
   ```

   `opt-level` stays at 3 because speed ranks above size; also build once
   with `opt-level = "s"` and keep it only if page render time does not get
   worse. `panic` stays `unwind`, so one failing request cannot stop the
   server. The result is not predicted here; measure it and write it into the
   table in section 6.
2. Embedding compressed assets (4.1) removes about 5 MB more.
3. Docker: replace `debian:trixie-slim` (110 MB) with a distroless base that
   has only the C library, or with an empty base and the static musl binary.
   The image then weighs little more than the binary. Speed check before
   choosing musl: its memory allocator is slower under many threads, so
   compare page render times of the two builds.
4. CI fails when the binary or the WASM grows past a budget (section 6), so
   size does not creep back.

### 4.3 Database tuning (speed; small effort)

Set on every connection:

| Setting | Value | Why |
|---|---|---|
| `synchronous` | `NORMAL` | Safe in WAL mode against application crashes; far fewer disk syncs per write. A power cut can lose the last few transactions but cannot corrupt the file |
| `busy_timeout` | 5 s | A second writer waits instead of failing |
| `cache_size` | 16 MiB | Fewer disk reads on large engagements |
| `mmap_size` | 256 MiB | Reads without copying |
| `temp_store` | memory | Sorting and search without temporary files |

Exception: when the workspace is on removable media (4.4), keep
`synchronous = FULL`. A USB stick can be pulled out at any moment.

Further:

- **One writer.** A separate pool with one connection for writes, and the
  existing pool for reads. Writes queue in the application instead of
  retrying inside SQLite, and the activity entry can then be written in the
  same transaction as the change it records (still open from the field-mode
  design, phase 1).
- **Search.** Replace `LIKE` scans with an FTS5 index over findings,
  evidence, checklist notes and log entries. To check: that the SQLite build
  bundled by SQLx includes FTS5. The index is derived data and stays out of
  packages.
- **Live marker.** Keep a per-engagement change counter updated by the
  activity insert, so the poll reads one row instead of aggregating the log.

### 4.4 Plug and play (USB and first run; medium effort)

1. **Portable layout.** When a folder named `rfwt-data` sits next to the
   binary, starting the binary with no arguments opens it as a local
   workspace on loopback. Without that folder and without arguments the
   binary behaves as a server, as today (rule 1 of the field-mode design).

   ```
   USB stick/
     rfwt-server            Linux
     rfwt-server.exe        Windows
     rfwt-server-macos      macOS (new release target)
     rfwt-data/             workspace: settings, database, files
   ```

   The same workspace folder works with Docker, for people who prefer it to
   a binary:

   ```sh
   docker run --rm -p 127.0.0.1:3000:3000 -v "$PWD/rfwt-data:/data" rfwt local /data --container
   ```

   `local /data --container` starts the image as a local workspace instead
   of a team server.
   Inside a container the program cannot tell who is connecting, so the
   loopback rule is kept by the port mapping: the documented command and the
   compose file publish the port on `127.0.0.1` only, and the first-run page
   needs a one-time setup code printed where RFWT was started. A terminal is not
   available in this case, which is one more reason for the first-run page
   below.

2. **First run in the browser.** Today a workspace is created with terminal
   commands and prompts. Add a first-run page, shown only on loopback and
   only while the workspace is empty: "Start a new workspace" or "Open a
   handoff file". The fingerprint check and password are entered there.
3. **macOS binaries** (arm64 and x86-64) in the release job.
4. **Lost stick.** A workspace on a stick is unencrypted today. Decision
   needed (section 7): require an encrypted volume and say so on the
   first-run page, or encrypt the database and files in the application.
5. `wipe` cannot reliably erase flash storage. The first-run page and the
   documentation say so; encryption is the real protection.

### 4.5 Handoff: simple on both sides (medium effort)

Rule: **one code, once, per person per engagement. After that a handoff is one
click to send and one drop to receive.** Nobody chooses a passphrase, reads
out a fingerprint or types a command.

What makes today's flow heavy: a new passphrase for every package, sent by a
second channel every day; a fingerprint compared by voice on both sides; the
first return chosen twice; a terminal command to create the field copy; forms
on the Team page.

**New flow**

```
 Coordinator (PM)                                   Pentester
 ────────────────                                   ─────────
 1. "Hand off" → pick person                        
    gets a file + a one-time code  ── file ───────▶ 2. Start RFWT, drop the file,
                                   ── code (call) ▶    type the code, set password
                                                    3. Work
 5. Drop the file. Review opens.   ◀── file ──────  4. "Send to PM" (end of day)
 6. Approve / request changes
    "Send feedback"                ── file ───────▶ 7. Drop the file
                 ... steps 3 to 7 repeat daily, no codes ...
 9. Drop the file. Handoff closed. ◀── file ──────  8. "Send final", then wipe
```

Daily cost: one click and one file on each side.

**How it stays safe for confidential data**

1. **The code is made by RFWT, not chosen.** Sixteen random characters
   (about 79 bits; first planned as six words), shown to the coordinator,
   given to the pentester by voice or in person. It is the only secret a
   person handles, and it is used once.
2. **The code does three jobs.** It decrypts the first file (Argon2id, then
   XChaCha20-Poly1305, as today). It proves the file came from the
   coordinator, because only the coordinator knew the code; this replaces
   the fingerprint read-out. And the first file carries a one-time pairing
   secret inside the encrypted part.
3. **Pairing happens by itself.** Opening the first file pins the
   coordinator's key on the field copy. The first return carries the field
   copy's key together with a proof made from the pairing secret, so the
   coordinator pins it without asking anyone. This replaces the second
   fingerprint check and the "choose the file again" step.
4. **After pairing, files are encrypted to the receiver's key.** Returns are
   encrypted to the coordinator's public key, feedback to the pentester's.
   No passphrase exists to choose, send, reuse or leak. A file found on a
   lost stick or in a mailbox is unreadable without the receiver's
   workspace.
5. **Everything else stays as built:** each file is signed, numbered and
   names the previous one; replays, rollbacks, altered files and rewritten
   history are refused; each row has one owner, so nothing is overwritten.

Kept for people who want them: the fingerprint is still shown on the Team
page, a passphrase-protected file can still be made (for a new laptop or a
lost workspace, which needs a new code), and the command line still works.

**Screens**

- Coordinator, engagement overview: one **Hand off** button, and a line per
  person: "Dara: last return today 17:42, 2 findings awaiting review".
- Pentester, engagement overview: one **Send to PM** button, and a line:
  "Last sent today 17:42. PM has return 3." The second part comes with the
  next feedback file.
- Both: a file dropped anywhere on the page is recognised, checked and
  imported. A refusal says why in one sentence ("This file is older than one
  already imported").
- File names say what they are: `acme-return-3-dara.rfwtpkg`.
- After an import the coordinator lands on **Changes since the last return**:
  new, changed and deleted findings, new evidence, checklist changes, log
  entries, clock jumps. Today only a one-line summary exists.

**Speed of the handoff itself**

1. **Send only new files.** Each feedback file lists the evidence hashes the
   coordinator holds; the next return leaves those out. Returns shrink from
   "everything so far" to "today". Row data stays a full snapshot, so a lost
   file is still replaced by the next one.
2. **Stream packages** instead of holding up to 512 MB in memory, and run key
   derivation on a blocking thread.

**Cost**

- Package format version 2 (receiver-key encryption, pairing proof, file
  list). Version 1 files and the golden fixtures keep opening.
- One new dependency for key agreement (X25519), from the same family as the
  signing library already used.
- The receiver's private key now protects incoming files, and it lives in
  the workspace. A stolen workspace can read files sent to it. This is the
  same exposure as the workspace itself, and it makes the lost-device
  question in section 7 matter more.
- A person who loses their workspace needs a new code from the coordinator.

### 4.6 WASM size (medium to large effort; only after 4.1)

After 4.1 a cold load is about 1.5 MB once per release, then cached. If that
is still too slow on a first visit:

1. Measure what is in the WASM (`twiggy`), and remove the largest avoidable
   parts (formatting code, duplicated generic views, unused `web-sys`
   features).
2. Split by route so each page loads only its own code. To check: support
   for lazy routes in the Leptos and cargo-leptos versions in use.
3. Islands (only interactive components hydrate) cut the most but touch every
   page. Do this only if steps 1 and 2 are not enough.

## 5. Scale and reliability

| | Assumption |
|---|---|
| Team on one server | 3 to 50 people, up to about 20 active at once |
| One engagement | Hundreds of findings, thousands of evidence items, tens of thousands of log entries |
| Evidence file | 50 MB by default, 200 MB at most |
| Database | Below 1 GB; files folder up to tens of GB |

- One node. No horizontal scaling: it would need a network database and
  shared file storage, against goals 2 and 4. Grow by giving the one node a
  faster disk.
- Durability is the backup: the database and the files folder, as
  `deployment.md` describes. `rfwt-server verify` checks the activity chains
  after a restore.
- Offline, each daily return is also a second copy of that day's work.
- No telemetry. Add a local `/healthz` answer for Docker health checks and a
  log line for requests slower than 200 ms.

## 6. Budgets and results

Phase 1 is built. "After" was measured on 2026-12-29 on the same laptop (8
cores, arm64), one run each. The budget is what CI now enforces
(`WASM_BUDGET_BYTES`, `BINARY_BUDGET_BYTES`, `IMAGE_BUDGET_BYTES` in
`.github/workflows/ci.yml`).

| What | Before | After phase 1 | Budget in CI | First target |
|---|---|---|---|---|
| Server binary, Linux, site embedded | 136 MB | 63 MB | 75 MB | 40 MB: not met |
| Docker image | 313 MB | 140 MB | 160 MB | 60 MB: not met |
| `rfwt.wasm` as built | 6.33 MB | 6.40 MB | 7 MB | |
| Cold load, bytes transferred | about 6.5 MB | 1.54 MB | | 2 MB: met |
| Warm load, bytes transferred | about 6.5 MB | 494 bytes per file (Chrome) | | met |
| Sign-in page, time to first byte | 9 ms (one sample) | 1.3 ms warm, 4.7 ms first | | |
| Memory after start | 14 MiB (empty database) | 22 MiB (example engagement loaded) | | 30 MiB: met |
| Release build of the server | not measured | 6 min, 3.4 GB peak | | |

The two memory figures are not comparable: the second run had the example
engagement seeded. Server render time under load is still not measured.

The redesign in ADR-0004 passed both size budgets; section 6.5 says what
was done about it.

What phase 1 did differently from the plan in section 4, and why:

- **`ETag` instead of hashed file names (4.1).** Each embedded file is sent
  with a tag made from its SHA-256, and `Cache-Control: no-cache`. A browser
  that has the file asks, gets `304`, and transfers nothing. This needs no
  change to how pages name their files and old tabs never point at a file
  that is gone. Cost: one small request per file on each page load.
- **Brotli works on plain `http://localhost`.** Checked in Chrome. A client
  that does not offer brotli gets the original bytes, decompressed once.
- **Thin LTO instead of fat (4.2).** Fat LTO with one codegen unit gave a
  42 MB binary but its link step needs more than 8 GB of memory and was
  killed inside a default-size Docker VM. Thin LTO gives 63 MB, builds in
  6 minutes and peaks at 3.4 GB, so `docker compose up --build` works on an
  ordinary laptop. The 40 MB target needs fat LTO on a machine with more
  memory, or `opt-level = "s"`; neither is done.
- **Distroless base with the C library (4.2).** The image is the 63 MB
  binary plus about 43 MB of base, which includes libraries the server does
  not use. A static musl binary on an empty base would bring the image to
  about the size of the binary; it is not done because the speed of musl's
  allocator has not been compared yet. The image has no shell.
- **`synchronous` stays at `FULL` (4.3).** Packages sign the activity chain
  heads. With `NORMAL`, a power cut can lose the last commits; if a package
  had already left the machine, the next one would contradict it and the
  coordinator would refuse it. Writes here are typed by people, so the
  saving would not be noticed.
- **No memory-mapped reads (4.3).** If the file goes away under a mapping
  (a pulled USB stick), the process is killed instead of getting an error.
  `cache_size` (16 MiB) and `temp_store` (memory) are set.
- **Release jobs build the site only before the embedding build**
  (`cargo leptos build --release --frontend-only`), so the server is linked
  once, not twice.

Not checked: Firefox and Safari; the Windows and musl release jobs and the
image job on GitHub (they run on tags only); the on-disk site path with
`cargo leptos build --precompress` (the server side of it was checked with
hand-made `.br` files).

### 6.1 Phase 2 as built

- `rfwt-server local [<dir>]` opens a workspace and creates it if needed;
  a bare `rfwt-server` does the same when a folder `rfwt-data` sits next to
  the program. Without that folder a bare start is a server, as before.
- A workspace with no account shows a first-run page: *Open a handoff file*
  or *Start a new workspace*. The pages are plain HTML with no scripts, need
  the one-time setup code, and close for good once an account exists.
  `init` and `open` keep their terminal prompts.
- The handoff on that page is still today's: passphrase and fingerprint
  check. The one-code flow of section 4.5 is phase 3.
- Docker: `local /data --container`, and `compose.local.yaml`.
- macOS: a release job builds both processor types. It has not run on
  GitHub yet, and the binaries are unsigned.
- Checked: unit and integration tests for the whole first-run flow; a real
  run from a portable folder in Chrome (first-run page, account, sign-in);
  the image started as a local workspace.
- Not checked: FAT and exFAT sticks; Firefox and Safari; Windows; the macOS
  job; the lost-device decision in section 7 is still open, and the page
  only tells the person to use an encrypted disk.

### 6.2 Phase 3 as built (core)

Built: the simple handoff of section 4.5.

- **One code.** The PM's Team page lists each pentester with a generated
  code and one button. The code is 16 characters from a 31-letter alphabet
  (about 79 bits) instead of six words: no word list in the binary. It locks
  the first file with the existing passphrase format, so that file needs no
  new format.
- **Pairing.** The first file carries a one-time secret and the person it is
  for. Opening it with the code pins the PM's key without a fingerprint
  check. Each return carries a proof (a hash of the secret, the signer's key
  and the engagement); the first valid one binds the handoff to that field
  copy and pins its key.
- **Keys after that.** Returns are encrypted to the PM's key and updates to
  the field copy's key: file format version 2, X25519 with the instance's
  Ed25519 key converted to X25519, so the pinned signing key is also the
  encryption key and no second key needs trusting. Nothing is typed on
  either side.
- **Screens.** PM: *Download handoff file* then *Download update for them*;
  import is a file and a button. Pentester: first-run page takes the file
  and the code and asks only for a password; *Download my return* daily.
  File names say what they are (`acme-handoff-1-dara`, `acme-return-3-dara`).
- **Still works:** passphrase packages, fingerprint confirmation for an
  unknown sender, the command line, and every package made before this
  change (the golden fixtures open and rebuild byte for byte).

Checked: unit tests for the encryption, the code and the proof; a full loop
between two databases (handoff, return, update, second return) and its
refusals (wrong person, no secret, made-up proof, secret reused by a second
copy); the same loop through the web routes; and a run between two real
instances with nothing typed after the code.

An independent security review of this change found no critical or high
issue and two medium ones, both fixed before merge: a file opened with a
chosen passphrase could claim to be a code handoff and skip the fingerprint
check (now only a generated code counts, and a chosen passphrase may not
have a code's shape), and a field copy with an unconfirmed PM key encrypted
its returns to that key (now refused; a passphrase is used instead). Lower
findings fixed with them: code-shaped passphrases of older packages open as
typed, acceptance by proof is written to the activity log, a handoff file
for another person does not rebind a copy, and downloading a handoff file
twice keeps the first one valid.

The rest of section 4.5, built afterwards:

- **Only new files travel.** Each RFWT records which evidence files the
  other one listed in a package it imported; a package can only list
  evidence whose file its maker has. Files the receiver is known to hold,
  and files the receiver wrote itself, are left out of what is made for it
  and named in the signed manifest. The first file for a person, and any
  passphrase package, still carries everything. Measured between two real
  instances with two 3 MB evidence files: the second day's return was
  3.07 MB instead of 6.07 MB, and the PM's update 68 kB.
- **Nothing on trust.** A left-out file is taken from the receiver's own
  copy and checked against its hash. If that copy is missing or changed, the
  whole import is refused with a message naming the evidence, and the
  sender ticks *Include every file*. A manifest cannot list a file as left
  out while including it, or leave one out without saying so.
- **One limit.** A side only learns what the other holds from a file that
  comes back. Until the PM sends an update, the pentester's own files from
  earlier returns travel again. Every return can still be imported on its
  own, so a lost return is still replaced by the next.
- **A receipt, without a new step.** After the PM imports a return that
  carried evidence files, the page offers a receipt for the person whose
  copy sent it. The receipt is an ordinary update package for that person,
  in the same format, signed and encrypted to their copy: importing it
  records what the PM holds, and later returns leave those files out. It is
  optional, and not offered after a final return, where an update would
  hand the engagement back.
- **A replaced copy is retired.** Trust was per engagement and never ended:
  a copy whose file was accepted once needed no proof again, also after a
  new handoff replaced it. Now a new handoff file for a person retires the
  copy of theirs that had answered (`handoff_pairings.retired_at`), when
  the file is made and not when the new copy first returns, so a lost
  laptop has no days left in which to send a return or the final return.
  Its files are refused with a message of their own, a fingerprint
  confirmed again does not bring it back, and no update is encrypted to
  it. It is accepted again only by answering a newer handoff. The rule is
  per person, so another pentester's copy is untouched. Not covered: a copy
  accepted by fingerprint answered no handoff and belongs to no person, and
  a handoff that was opened but never answered stays open.
- **What came back.** The handoff box lists findings from field copies that
  wait for the PM's review, with severity and whose copy they came from; on
  a field copy it lists findings the PM asked to change, with the note.
- **Drop to import.** A file dropped anywhere on the handoff box is chosen
  and imported. The overview has a button to the handoff box: *Send to the
  PM* on a field copy, *Import a return* for the PM.
- **Not holding up other requests.** Deriving a key and building or opening
  a package run without stalling the server's other requests.

An independent security review of this part found no critical or high
issue and two medium ones, both fixed before merge: a file dropped on the
box could confirm a new sender's fingerprint without the click that says so
(a drop now never submits while a fingerprint waits), and the sender no
longer read the files it left out, so a lost file could go unnoticed until
the field copy was wiped (every evidence file is again read and checked
against its hash when a package is made; only the bytes stay out). Lower
findings fixed with them: a package that leaves files out has its own format
name (`rfwt-package/2`), so an older RFWT calls it newer instead of
tampered; a refused final return can be made again from the page; the
missing-file refusal has its own error.

Two things to know: a package file is no longer a complete copy of the
evidence, so do not keep `.rfwtpkg` files as an archive; and two points the
review noted in code from before this change are open follow-ups (a pinned
sender is trusted across engagements, and a package may name another RFWT
as the owner of a new row).

Not built in this phase: streaming packages in pieces. A package was still
held in memory (limit 512 MB). With files left out, daily returns are small,
and the limit applied to one day's new files instead of the whole
engagement. It was built later, with a new file version: section 6.7.

Not checked: Windows; a second pentester on the same engagement through the
web pages (covered only by the per-person design and the database tests).

### 6.3 Phase 4: measured, not built

Phase 4 proposed a single writer connection, an FTS5 search index and a
stored counter for the live marker (section 4.3). Before building any of it,
the three were timed on one engagement far larger than section 5 assumes:
2,000 findings, 20,000 evidence items of 2 kB, 50,000 log entries, 3,000
checklist items and 2,000 activity entries, a 48 MB database on disk.

| What | Time |
|---|---|
| Search that must read everything (one hit, or none) | 56 to 62 ms |
| Search with many hits (stops after 25 of each kind) | 4 ms |
| Live marker | 0.3 ms |
| One save, synced to disk | 0.2 ms |
| 400 saves from 8 writers at once, each with its activity entry | 0.6 ms each, none failed |

One laptop (arm64, macOS), one run, SQLite compiled with optimisation.

Decision: **build none of the three.**

- **Search.** 60 ms in the worst case, on ten times a large engagement, is
  not a wait. An FTS5 index would also change what search finds: today any
  part of a word matches (a piece of a host name, a path, a hash), and a word
  index does not do that. The index that keeps it (trigrams) is about three
  times the size of the text, against the size goal.
- **Live marker.** A third of a millisecond per poll needs no counter.
- **Single writer.** Eight people saving at the same moment wait less than a
  millisecond and nothing fails: SQLite's own queue (`busy_timeout`) is
  enough. Writing the activity entry in the same transaction as the change
  it records is still worth doing, but for completeness of the record, not
  for speed; it is tracked in the field-mode design.

The timing check stays in the code so the question can be asked again:
`timings_on_a_large_engagement` in `crates/app/src/backend/search.rs`, run by
hand with the command in its comment. Revisit if it shows search above
200 ms on a real engagement.

### 6.4 Phase 5: measured, not built

Phase 5 proposed shrinking the WASM by splitting it per page or hydrating
only interactive parts (section 4.6), "if still needed" after phase 1. So the
question was measured: what does a page load cost now?

Release build with the site embedded, Chrome on the same machine, signed in,
example engagement. Times in milliseconds from the start of navigation.

| Page | Cache | CPU | First paint | WASM ready | All work done |
|---|---|---|---|---|---|
| Overview | cold | normal | 116 | 123 | 155 |
| Overview | warm | normal | 88 to 92 | 100 to 102 | 120 to 129 |
| Overview | cold | 4x slower | 144 | 308 | 477 |
| Overview | warm | 4x slower | 140 to 148 | 307 to 323 | 469 to 486 |
| Findings | cold | normal | 108 | 113 | 158 |
| Findings | warm | normal | 84 to 96 | 94 to 110 | 118 to 140 |
| Findings | cold | 4x slower | 224 | 294 | 471 |
| Findings | warm | 4x slower | 140 to 228 | 288 to 302 | 469 to 474 |

At normal speed no task on the page ran longer than 50 ms. A cold load
transfers 1.52 MB of WASM and a warm one 300 bytes (the `304` answer).

Decision: **do not split the WASM.**

- The page is drawn by the server, so it is readable at about 0.1 s whatever
  the WASM does; the WASM is ready about 10 ms later and everything is
  settled within 0.16 s. On a machine four times slower it is 0.5 s.
- On one machine (the offline case) transfer is free. Over a network the
  cold transfer happens once per release: 1.5 MB is about one second at
  12 Mbit/s, then nothing.
- In the binary the WASM is 1.5 MB of 63 MB. It is not what makes RFWT large.
- Splitting per page or moving to islands touches every page and the
  hydration rules that already caused faults once, for a gain nobody would
  see.

Revisit if the WASM passes its CI budget (7 MB) or a real user reports a
slow first load. The measurement is repeatable: `tools/measure-load.mjs`.

Not measured: Firefox and Safari, a slow network, and what the WASM is made
of (no size profiler was run, because nothing called for one).

What is still large is the server binary (63 MB against a first target of
40) and the image (140 MB against 60); section 6 lists the two options not
tried yet: a static musl binary on an empty base image, and `opt-level = "s"`.

### 6.5 After the redesign: view types erased in release builds

The redesign (ADR-0004) added about 11,600 lines of view code and no
dependency. CI then built the server at 76.9 MB (65.0 MB before, budget
75 MB) and the WASM at 7.82 MB (6.45 MB before, budget 7 MB).

The cause: in a release build Leptos compiled every nested view type in full.
Development builds already avoided this with `--cfg erase_components`. Since
2026-12-30 release builds use the flag too. Measured on the same laptop
(macOS, arm64), same code, example engagement:

| What | Full types | Erased |
|---|---|---|
| Server binary, stripped, site not embedded | 74.1 MB | 31.7 MB |
| `rfwt.wasm` | 7.87 MB | 4.47 MB |
| `rfwt.wasm`, brotli | 1.82 MB | 0.91 MB |
| Server render, median of 60, Overview | 9.0 ms | 9.1 to 9.4 ms |
| Server render, median of 60, Findings | 8.0 ms | 8.5 ms |
| Page settled in Chrome, cold | 136 to 179 ms | 112 to 153 ms |
| Same with the CPU slowed 4x | 540 to 563 ms | 447 to 505 ms |

The server renders a page up to half a millisecond slower and the HTML is
about 2% larger; the browser gets half the WASM and finishes sooner. No
hydration error in 3 loads each of 8 pages.

The server and the browser code must both be built with the flag or both
without it: it changes the HTML markers hydration walks. The flag is set in
`.cargo/config.toml`, in the Dockerfile, and in every CI release step.

Not measured: the Linux binary with the site embedded (CI reports it), the
Docker image, Windows, Firefox and Safari.

### 6.6 Image decoders for redacted screenshots

The server makes the redacted copy of a screenshot and checks copies that
arrive in handoff files (`backend/redact_image.rs`), so it now decodes PNG,
JPEG, WebP and GIF and writes PNG. The four decoders are used one by one,
behind the `ssr` feature, so none of it is in the WASM.

Measured on 2026-12-31 on the laptop (macOS, arm64) with a small program
built like the server (release, thin LTO, stripped) that decodes each format
and writes a PNG; the server binary itself was not rebuilt:

| Added | Program size | Step |
|---|---|---|
| nothing | 340 kB | |
| `png` | 508 kB | +168 kB |
| and `zune-jpeg` (no processor-specific code) | 807 kB | +299 kB |
| and `image-webp` | 1,008 kB | +200 kB |
| and `gif` | 1,058 kB | +50 kB |
| the `image` crate with the same four formats instead | 1,499 kB | +1,158 kB |

About 0.72 MB for the four, 1.1% of the 63 MB binary. Time for a 3840 by 2160
screenshot in the same program: decode 34 ms, write the PNG 637 ms at the
default compression (77 ms at the fast setting, for a file 2.2 times the
size; the copy is written once and read on every view and in every handoff
file, so the smaller file was chosen), compare two decoded pictures 2 ms. A
1920 by 1080 one: 8 ms, 163 ms and under 1 ms. A JPEG decodes to the same
pixels with and without the processor-specific code (0 samples differ in a
1080p and a 4K file) and 11% slower without it.

Not measured: the server binary and the Docker image with the decoders in
(CI reports both), and real screenshots, which compress better than the
noisy test picture used here.

### 6.7 Packages written in pieces

Until this, a package was built, encrypted, signed, uploaded, opened and
imported as one block of memory, at most 512 MB, so the evidence files of one
package had to fit in memory together (about 480 MB). A package is now
written and read in pieces. One package carries up to 64 GB of evidence
files, and every step needs a fixed buffer.

**The file (version 3).** The manifest, its signature and the JSON entries
are what they were; only where the evidence files go changed.

```text
prelude, not encrypted (54 bytes with a passphrase, 94 with a key)
  "RFWTPKG\0"   u16 3   u8 lock (1 passphrase, 2 key)
  lock 1: Argon2id costs (3 x u32), salt [16]
  lock 2: sender's one-time X25519 key [32], recipient's X25519 key [32]
  nonce prefix [11], random for each package
  u32 length of the head
head, one encrypted piece; the prelude is its associated data
  archive of manifest.json, manifest.sig and every JSON entry
  (the manifest lists each evidence file: SHA-256 and length, in order)
file 1: piece, tag, piece, tag, ... last piece, tag
file 2: ...
  a piece is 1 MiB of the file, the last one what is left;
  a tag is 16 bytes
```

Each piece is encrypted on its own with XChaCha20-Poly1305 under a key that
belongs to this one package: `SHA-256("rfwt-package-v3 key\0" || master key
|| prelude)`, where the master key comes from the passphrase (Argon2id) or
from the key agreement (X25519), as in the older versions. The nonce of a
piece says where it belongs: the package's prefix, the number of its file
(0 is the head), its number within the file, and a mark on the last piece of
a file. There are no lengths between the pieces. How long each file is, and
so how many pieces it has and how long the whole package file must be, is in
the signed manifest. The piece size is fixed and not read from the file.

**What is checked when**, on the receiving side, in this order:

1. The prelude is read and its numbers bounded (Argon2id costs, head
   length, and the head must fit in the file) before any memory is set aside
   or any key derived.
2. The head is decrypted. This proves the key: a wrong code, a file for
   another RFWT and a changed prelude or head all fail here.
3. The manifest's Ed25519 signature is checked, then that the JSON entries
   are exactly the ones it lists, unchanged, and known; that every evidence
   file is either listed or named as left out, none twice and no other;
   and the activity chains. This is everything the older versions check,
   and it happens before one piece of an evidence file is read.
4. The length of the package file is compared with the length the manifest
   makes it. A file that is shorter or longer is refused here.
5. Each evidence file is decrypted piece by piece into a folder of its own
   (`incoming`, inside the files folder), and its SHA-256 compared with the
   signed manifest when its last piece is in. Then the file must end.
6. Only then does the import run, with the checks it always had (who signed
   it and whether this engagement accepts them, the pairing proof, retired
   copies, sequence and history, who owns each row). It links the unpacked
   files into the files folder under new random names and commits. The
   commit is the one step that makes them evidence: until then no row names
   them. A redacted copy is compared with its original from the unpacked
   files.

So someone who cuts the file short, at any point, gets a refusal at step 2,
4 or 5. Someone who moves, repeats, drops or swaps pieces, within a file or
between files, gets a refusal at step 5: the piece does not decrypt in its
new place. Pieces from another package do not decrypt at all, because every
package has its own key. A changed bit fails the tag of its piece (or step 2
or 3 in the prelude and head). Someone who can open the package (the
receiver, or anyone with the passphrase) can write a new one around the
signed head with other file contents; each piece of that decrypts, and step 5
refuses it because the file is not the one the signer's manifest names. In
every case nothing was imported, and the folder with what was unpacked so far
is removed.

What a crash leaves: the `incoming` folder (uploads, unpacked files) and, if
it stopped inside the import itself, evidence files under random names that
no row names. Each import first notes the names it uses in a small list in
`incoming`. At the next start RFWT removes the files on such a list that no
row names, then empties `incoming`.

**Which version is written** needs no choice. Every package says in its
manifest which version its maker reads (`reads`, ignored by older versions),
and importing one records it for that RFWT. A package is written in pieces
when the RFWT it is for is known to read them, or when its evidence files
would not fit the older version (no RFWT could take it then). Otherwise it is
written in the older version. A mixed team keeps working through an upgrade
in both directions; see "Versions" in [field-mode.md](field-mode.md).

**Through the pages.** The upload route has no fixed body limit. The handler
settles who asks and what they may do before it reads anything, then writes
the file to `incoming` as it arrives, up to `RFWT_MAX_PACKAGE_GB` (8 unless
set) and only while 512 MB of disk stay free; one upload runs for an
engagement at a time. On the first-run page, where nobody is signed in, the
setup code must arrive before the file. A download is produced on its own
thread while it is sent, with its exact length announced first.

**Cost.** One new dependency (`rustix`, to ask how much disk is free; safe
calls, since our crates forbid `unsafe`), one migration (one column), and a
second way to write a package that both sides must keep reading. An evidence
file is now read once when a package is made, not twice, so one that changed
since its upload is found while the file is written: that package is
recorded as made, stops part way, and does not open. The limits of the older
version stay for files in that version.

**Measured.** One laptop (arm64, macOS, SSD), one run each, release build of
the app crate, synthetic evidence files of 64 MiB, package locked with a
passphrase (cheap key derivation, so the figures are the package work).
Memory is the most the process held during the step (resident size sampled
every 50 ms); the process held 11 MiB before.

| Step | 448 MiB, held in memory (before) | 448 MiB, in pieces | 2,048 MiB, in pieces |
|---|---|---|---|
| Make: collect, sign (and, before, encrypt) | 6.5 s, 2,253 MiB | 0.0 s, 12 MiB | 0.0 s, 13 MiB |
| Write the file: read, hash, encrypt | 0.2 s, 2,253 MiB | 2.8 s, 13 MiB | 13.2 s, 14 MiB |
| Open: decrypt, verify (and unpack to disk) | 4.9 s, 2,253 MiB | 3.0 s, 14 MiB | 13.1 s, 10 MiB |
| Import into an empty workspace | 0.2 s, 1,354 MiB | 0.04 s, 15 MiB | 0.16 s, 12 MiB |

Held in memory, 448 MiB of evidence cost five times its size in memory and
11.8 s in all. In pieces the same package takes 5.9 s and 15 MiB, and memory
does not grow with the package: 2 GiB peaks at 14 MiB. Throughput is about
155 MiB/s each way. The import is quick because the unpacked files are
linked into place, not copied. A debug build holds the same memory (18 MiB at
most for 2 GiB) and is far slower, because the ciphers are not optimised
there: 626 s to write 2 GiB; its open step (1,117 s) ran while other builds
used the machine and is not a fair figure.

The harness stays in the code: `large_package_memory_and_time` in
`crates/app/src/backend/package/tests_pieces.rs`, run by hand with the
command in its comment. Not measured: the pages end to end with a file of
gigabytes (the routes are tested with a package of three pieces), a slow
disk, Linux, and a 64 GB package.

**Not done.** Packages in the older version are still held in memory, on
both sides, whenever one is written or read. Hashing (SHA-256, in software
on this machine) and encryption run on one thread. The upload limit is one
setting for the whole RFWT, not one per engagement. Windows is not checked:
free disk space is not asked there, so only a full disk stops an upload. The
construction has had no independent cryptographic review.

## 7. Trade-offs and open questions

| Decision | Chosen | Cost |
|---|---|---|
| Keep SQLite | No rewrite, one file, smallest engine | One writer at a time |
| Fat LTO, one codegen unit | Smaller and faster binary | Release builds take longer; CI already skips them on pull requests |
| Brotli embedded only | Smallest binary and transfer | A decoder in the binary; first uncompressed request pays once |
| Hashed, immutable assets | Zero bytes on repeat visits | Old tabs must reload after an upgrade |
| `synchronous = NORMAL` on fixed disks | Faster writes | Last transactions can be lost in a power cut |
| Files left out of returns once acknowledged | Small daily packages | New package format version |
| One code per person, then keys | One click per handoff, no passphrases to leak | Incoming files are only as safe as the receiving workspace |
| No live sync between instances | No conflicts, no link to the client network | Offline work reaches the team once a day |

Decided, 2026-12-29: **a local RFWT serves its own machine only.** Teammates
do not connect to each other's local RFWT over a network; work moves between
people as handoff files. Local mode keeps refusing every address except
loopback, and no TLS setup is needed on a client's network.

Open, for the maintainers:

1. **Lost USB stick.** Require an encrypted volume (no code, relies on the
   user), or encrypt in the application (SQLCipher adds a C dependency and
   size; a new ADR). This is the "Encryption at rest" item on the roadmap.
2. **musl or glibc for the Docker image.** Decide by measurement.
3. **Default with no arguments.** The portable rule in 4.4 changes what a
   bare `rfwt-server` does when `rfwt-data` is present. Confirm this is
   acceptable for server operators.

## 8. Order of work

| Phase | Content | Effort | Goal served |
|---|---|---|---|
| 1 (built) | 4.1 asset delivery, 4.2 release profile and image, 4.3 settings table, budgets in CI | Days | Speed, size |
| 2 (built) | 4.4 portable layout, first run in the browser, local Docker, macOS binaries | 1 to 2 weeks | Plug and play |
| 3 (built) | 4.5 handoff: one code then keys, nothing typed, only new files, review list, drop to import. Not built: streaming | 1 to 2 weeks | Offline handoff |
| 4 (not needed) | 4.3 single writer, FTS5 search, live marker: measured, nothing slow (section 6.3) | Done | Speed |
| 5 (not needed) | 4.6 WASM size: measured, pages interactive in 0.16 s (section 6.4) | Done | Speed |

Phase 1 changes no behaviour and no data, and gives most of the gain. Each
later phase follows the roadmap rules: packages, API parity, integrity, air
gap.

## 9. Revisit as the system grows

- Write waits on a busy shared server: first the single writer (4.3), then
  reconsider the database.
- Engagements with tens of GB of evidence: packages need resumable transfer.
- Server-sent events instead of polling, if polling shows up in measurements.
- Per-recipient package keys instead of passphrases (already noted in the
  field-mode design).
