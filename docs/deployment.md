# Deploying RFWT

For the short version (install, start, stop) see
[getting-started.md](getting-started.md).

RFWT is one server binary, a folder of static files, a SQLite database and a
folder of uploaded screenshots. It holds client evidence, so treat the host
like any other system that stores engagement data: encrypted disk, restricted
logins, and backups that are as protected as the live copy.

## Build

```sh
cargo leptos build --release --precompress
```

`--precompress` writes a brotli and a gzip copy next to each static file. The
server sends the compressed copy to browsers that accept it: `rfwt.wasm` is
about 4.4 MB as built and about 0.9 MB compressed.

The release profile optimises across crates and leaves out the symbol table
(`lto = "thin"` and `strip` in `Cargo.toml`), and Leptos view types are erased
(`--cfg erase_components` in `.cargo/config.toml`). The server is about 35 MB
on Linux; building it takes about 6 minutes on an 8-core laptop.

This produces:

| Output | What it is |
|---|---|
| `target/release/rfwt-server` | The server |
| `target/site/` | Static files: `pkg/rfwt.js`, `pkg/rfwt.wasm`, `pkg/rfwt.css` |

Copy both to the host. The server serves `target/site` itself; no separate web
server is needed for static files.

The first build on a machine needs network access beyond crates.io.
`cargo-leptos` downloads the Tailwind CSS binary, `wasm-bindgen` and `wasm-opt`
(about 120 MB in total) into its cache folder: `~/.cache/cargo-leptos` on
Linux, `~/Library/Caches/cargo-leptos` on macOS. Later builds reuse them; a
first build with no network fails. Nothing is downloaded when the server runs:
the result is plain CSS in `pkg/rfwt.css`.

## Container

```sh
RFWT_ADMIN_USERNAME=admin RFWT_ADMIN_PASSWORD='choose-a-long-one' docker compose up -d
```

This pulls the image published for the latest release
(`ghcr.io/faintdono/rfwt`) and starts it in seconds. Set `RFWT_VERSION` to a
release tag such as `v0.1.0` to pin a version. To build the image from this
checkout instead, add `--build`; the first build compiles everything and takes
a long time, later builds on the same machine reuse the compiled dependencies.

The image holds the server, the C library and nothing else: no shell and no
package manager, so `docker exec … sh` does not work. Copy files out with
`docker cp`, for example `docker cp <container>:/data/rfwt.db .` (stop the
container first, or copy `rfwt.db-wal` as well, so the copy is complete).

The database and screenshots live in the `rfwt-data` volume; back it up as
described under Backups. The port is published on loopback only, so the TLS
proxy below is still required. The server runs as uid 10001, so a bind mount
used instead of the volume must be owned by that user. Pulling or building
needs network access; running does not. For an isolated network, move the
image with `docker save` and `docker load`.

## Releases

Pushing a `v*` tag builds the Linux and Windows binaries with checksums and
attaches them to a draft release. It also publishes the server image to
`ghcr.io/faintdono/rfwt` under that tag and `latest`, for x86-64.

## Settings

All settings are environment variables.

| Variable | Default | Purpose |
|---|---|---|
| `RFWT_DATABASE_URL` | `sqlite://rfwt.db` | SQLite database. Created on first start; migrations run on every start. |
| `RFWT_FILES_DIR` | `data/files` | Uploaded screenshots. Must be on the same backup schedule as the database. |
| `RFWT_ADMIN_USERNAME` | (none) | First administrator, created only when the database has no users. |
| `RFWT_ADMIN_PASSWORD` | (none) | Password for that administrator, at least 12 characters. Remove it from the environment after the first start. |
| `RFWT_SEED_EXAMPLE` | (unset) | Set to `1` (`true`/`yes`) to idempotently seed the `OSCP-A (Example)` sample engagement on startup (or run `rfwt-server --seed-example`). |
| `RFWT_MAX_ATTACHMENT_MB` | `50` | Largest evidence file (1 to 200). Raise the proxy limit with it. Files also travel inside engagement packages, which are limited to 512 MB in total. |
| `LEPTOS_SITE_ADDR` | `127.0.0.1:3000` | Address the server listens on. Keep it on loopback behind the proxy. |
| `LEPTOS_SITE_ROOT` | `target/site` | Folder with the static files. |

## TLS is required

The session cookie is marked `Secure` and the server sends
`Strict-Transport-Security`, so browsers only work with RFWT over HTTPS. The
server itself speaks plain HTTP on loopback; put a TLS reverse proxy in front.

Caddy (gets and renews a certificate on its own):

```caddyfile
rfwt.example.internal {
    reverse_proxy 127.0.0.1:3000
    request_body {
        max_size 52MB
    }
}
```

nginx:

```nginx
server {
    listen 443 ssl;
    server_name rfwt.example.internal;
    ssl_certificate     /etc/ssl/rfwt/fullchain.pem;
    ssl_certificate_key /etc/ssl/rfwt/privkey.pem;

    # Attachments are limited to 50 MB by default (RFWT_MAX_ATTACHMENT_MB); allow for form overhead.
    client_max_body_size 52m;

    location / {
        proxy_pass http://127.0.0.1:3000;
        proxy_set_header Host $host;
    }
}
```

Do not add security headers in the proxy. The server already sets
Content-Security-Policy (with a per-request nonce), HSTS, `X-Frame-Options`,
`X-Content-Type-Options`, `Referrer-Policy`, `Cross-Origin-Opener-Policy` and
`Permissions-Policy`; a second copy from the proxy can conflict with them.

## Running as a service (systemd)

```ini
[Unit]
Description=RFWT
After=network.target

[Service]
User=rfwt
WorkingDirectory=/opt/rfwt
Environment=RFWT_DATABASE_URL=sqlite:///var/lib/rfwt/rfwt.db
Environment=RFWT_FILES_DIR=/var/lib/rfwt/files
Environment=LEPTOS_SITE_ROOT=/opt/rfwt/site
Environment=LEPTOS_SITE_ADDR=127.0.0.1:3000
ExecStart=/opt/rfwt/rfwt-server
Restart=on-failure
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths=/var/lib/rfwt
PrivateTmp=true

[Install]
WantedBy=multi-user.target
```

For the first start, set the two `RFWT_ADMIN_*` variables (for example with
`systemctl edit rfwt`), start the service, sign in, then remove them.

## Backups

Back up the database and the files folder together; evidence rows in the
database point at files by name, and each carries the file's SHA-256.

The database runs in WAL mode, so copying `rfwt.db` alone while the server is
running can miss recent writes. Use SQLite's online backup instead:

```sh
sqlite3 /var/lib/rfwt/rfwt.db ".backup '/backup/rfwt-$(date +%F).db'"
rsync -a /var/lib/rfwt/files/ /backup/files/
```

Encrypt backups at rest, and delete them on the same schedule as the
engagement data retention you agreed with clients.

The server can make the copy for you, also while running:

```sh
rfwt-server backup /backups/rfwt-2026-12-08
rfwt-server restore /backups/rfwt-2026-12-08   # only where no database exists
```

Both read `RFWT_DATABASE_URL` and `RFWT_FILES_DIR`, or take `--workspace <dir>`.

### Restore

1. Stop the service.
2. Copy the backed-up database over `rfwt.db` and delete any `rfwt.db-wal`
   and `rfwt.db-shm` next to it.
3. Restore the files folder.
4. Start the service.

## Upgrades

Migrations run automatically when the server starts and are not reversible.
Before running any pending migration, the server saves a consistent copy of
the existing database next to it, named `rfwt.db.before-<version>.bak` (for
example `rfwt.db.before-0011.bak`), and logs its path. The files folder is not
copied: migrations never change stored files.

If an upgrade fails, stop the service, restore that copy as described under
Restore, and start the previous binary. Delete old `.bak` files once the new
version has run well; they hold the same client data as the database and need
the same protection.

## Accounts

- Administrators create users, reset passwords and disable accounts on
  **Administration > Users**. Disabling an account signs it out everywhere and
  keeps its findings and evidence.
- Each person changes their own password from **Account** in the sidebar.
  Doing so signs out their other sessions.
- After 5 wrong passwords in 15 minutes an account is locked for 15 minutes.
  An administrator's password reset clears the lock.

## Two-step sign-in

Each user can turn it on under Account. Keep the server clock correct (codes
allow 30 seconds of drift). Administrators reset it for others from Users.
Keep at least two administrator accounts, or the recovery codes of the only
one somewhere safe: there is no other way back in. The database holds the
shared secrets, so protect it and its backups.

## Plug and play (your own machine, no server)

When the team may not deploy RFWT on a server, each person runs their own
copy on their own machine. There is nothing to install and no terminal
questions to answer: start it, and finish the setup in the browser.

**From a folder or a USB stick.** Put the program in a folder and make an
empty folder named `rfwt-data` next to it:

```
anywhere/
  rfwt-server        (rfwt-server.exe on Windows)
  rfwt-data/         your workspace: settings, database, evidence files
```

Start the program (double-click it, or run it with no arguments). It opens
the workspace in `rfwt-data` and your browser. To keep the data somewhere
else, name the folder: `rfwt-server local ~/rfwt/acme`.

**With Docker.**

```sh
docker compose -f compose.local.yaml up
```

or, with the data in a folder you can see (run it as yourself so the folder
stays yours):

```sh
docker run --rm --user "$(id -u):$(id -g)" -p 127.0.0.1:3000:3000 \
  -v "$PWD/rfwt-data:/data" ghcr.io/faintdono/rfwt local /data --container
```

Then browse to `http://127.0.0.1:3000`.

**First run.** RFWT prints a one-time setup code where it was started (the
terminal, or `docker logs`). The first-run page asks for it and offers two
ways to start:

- *Open a handoff file*: your PM sent you an engagement. Choose the file,
  type the code the PM told you, and set your password. The workspace becomes your field copy of that engagement.
- *Start a new workspace*: you run engagements here and hand them to
  others. Choose a username and password.

After that the first-run page is gone and the code is worth nothing.

Things to know:

- **It serves this machine only.** The program listens on `127.0.0.1`.
  Inside a container it cannot, so there the port mapping does it: always
  publish as `127.0.0.1:3000:3000`, never as `3000:3000`. Work moves between
  people as handoff files, not over the network.
- **Why a code.** Other users of the same machine, and anyone who can reach
  a wrongly published container port, could otherwise set up the workspace
  before you do.
- **RFWT does not encrypt the folder.** Keep it on an encrypted disk or
  volume (LUKS, BitLocker, FileVault, or an encrypted container on a USB
  stick). `wipe` cannot reliably erase flash storage.
- **Port taken?** `rfwt-server local --port 3001`; the port is remembered.
- **macOS.** The release binaries are not signed. A copy downloaded with a
  browser is quarantined: run `xattr -d com.apple.quarantine rfwt-server-*`
  once, after checking the SHA-256 sum, and `chmod +x` it.
- Not tried yet: a workspace on a FAT or exFAT stick, and Firefox or Safari
  for the first-run page.

`init` and `open` below do the same from the terminal and remain available.

## Local workspace (no server)

Some engagements forbid hosting client data on any server. The same binary
can then run on one person's machine, for example a Kali laptop:

```sh
rfwt-server init ~/rfwt/acme-2026 --port 3000   # once; creates the folder (mode 700)
rfwt-server open ~/rfwt/acme-2026                # every day; opens the browser
```

- Everything lives in that folder: `workspace.toml`, `rfwt.db` and `files/`.
  The folder can be started from anywhere; paths never depend on the current
  directory.
- It listens on `127.0.0.1` only. A non-loopback `LEPTOS_SITE_ADDR` is
  refused, so the workspace is never reachable from the client network.
- On first start it asks for your account on the terminal (password hidden);
  no `RFWT_ADMIN_*` variables are needed.
- Keep the folder on an encrypted disk (LUKS on Kali). Back it up with the
  `.backup` command above while it runs, or copy the folder while it is stopped.
- Two workspaces on the same machine share the browser's cookies for
  `127.0.0.1` (cookies ignore the port): signing in to one signs you out of
  the other. Run one at a time, or use separate browser profiles.
- Chromium accepts the `Secure` session cookie over `http://127.0.0.1`. Check
  that Kali's Firefox ESR does too before relying on it on an engagement.

### Field workspace (pentester)

When the PM's RFWT cannot be reached from where the testing happens, the PM
presses **Download handoff file** for that pentester on the engagement's
**Handoff** page ("Offline handoff"), sends the file, and tells them the code
shown beside the button, by voice or in person. The pentester creates their
workspace from it on the first-run page (see "Plug and play" above), or on
the terminal:

```sh
rfwt-server init ~/rfwt/acme-field --from acme-handoff-1-dara.rfwtpkg
rfwt-server open ~/rfwt/acme-field
```

`init` asks for the code, then for the pentester's password. The code tells
their RFWT that the file comes from the PM, so no fingerprint is compared.
The field copy has the engagement, team, checklist, findings, evidence and
finding library; its details and team can only be changed by the PM.

Each day the pentester presses **Download my return** on the Handoff page
and sends the file; it is encrypted to the PM's RFWT, and every return holds
everything so far, so a lost one is replaced by the next. The PM chooses the
file under "Import a return" (or runs `rfwt-server package import <file>`);
nothing is typed. The PM reviews each finding on its page (approved or
changes requested, with a note) and presses **Download update for them**;
that file, imported on the field copy the same way, carries the review,
scope and team changes down without touching the pentester's work. Ticking
**Final return** makes the field copy read-only and closes the handoff on
the PM's side; a new handoff file reopens it. Findings and evidence stay
editable only on the RFWT where they were written. Packages locked with a
chosen passphrase, and fingerprint confirmation for an unknown sender, still
work (see field-mode.md). When the work is with the PM, the pentester
stops RFWT and runs `rfwt-server wipe ~/rfwt/acme-field`. Step-by-step
runbooks for both sides are in [field-mode.md](field-mode.md).

### Single-file Linux binary

A local workspace needs the site files; a binary can carry them itself:

```sh
cargo leptos build --release
LEPTOS_OUTPUT_NAME=rfwt RFWT_EMBED_SITE=target/site \
  cargo build -p rfwt-server --release --target x86_64-unknown-linux-musl
```

CI builds these for `x86_64` and `aarch64` (`local-binaries` job, with SHA-256
files) on every push to `main`. If `LEPTOS_SITE_ROOT` points at a site folder
on disk, that folder is served instead, so server deployments are unaffected.

### Windows

The same commands work on Windows 10 and 11 with `rfwt-server.exe`, for a PM
or a pentester whose machine runs Windows. CI builds a standalone
`rfwt-server-x86_64-pc-windows-msvc.exe` (site embedded, no Visual C++
runtime needed; `windows` job, with a SHA-256 file) on every push to `main`.
To build it yourself on Windows:

```powershell
cargo leptos build --release
$env:LEPTOS_OUTPUT_NAME = "rfwt"; $env:RFWT_EMBED_SITE = "target/site"
$env:RUSTFLAGS = "-C target-feature=+crt-static --cfg erase_components"
cargo build -p rfwt-server --release --target x86_64-pc-windows-msvc
```

Then, in PowerShell or Windows Terminal:

```powershell
.\rfwt-server.exe init $HOME\rfwt\acme
.\rfwt-server.exe open $HOME\rfwt\acme
```

- Passwords and passphrases are hidden as you type in the console.
- `chmod 700` has no Windows equivalent here: keep workspaces under your
  user folder (`$HOME`), whose permissions already exclude other users, and
  turn on BitLocker for the disk.
- It listens on `127.0.0.1` only, so Windows Firewall does not ask to open a
  port. Edge and Chrome keep you signed in over `http://127.0.0.1`.
- `wipe` works the same way; stop `open` first, because Windows cannot delete
  a database that is still open.

## Closed engagements

Setting an engagement to **closed** makes its findings, evidence, checklists
and operation log read-only for everyone, in the UI and through the REST API
and MCP. A PM can still edit the engagement's settings and team, and reopen
it by changing the status back.

## Audit trail

Every engagement keeps an append-only activity log (database triggers reject
updates and deletes), downloadable as CSV from the engagement's Activity page.
Entries are also hash-chained: each entry's hash covers its content and the
previous entry's hash. Check every chain without changing anything:

```sh
RFWT_DATABASE_URL=sqlite:///var/lib/rfwt/rfwt.db rfwt-server verify
rfwt-server verify ~/rfwt/acme-2026      # a local workspace
```

It exits with status 1 if any entry was edited, deleted, reordered or never
chained. Entries from before the upgrade that added chaining are chained on
the first start after it, so they are only covered from that point. The CSV
export has Instance, Sequence and Hash columns after the original four.

The database also holds this installation's identity: an Ed25519 key pair
created on first start (table `instance`), which engagement packages are
signed with. It is part of the normal database backup; restoring a backup
restores the same identity.
Exports, evidence downloads and evidence changes are recorded there.
Account changes on the Users page are not yet recorded in it.

## Engagement packages

A package is one engagement in a single encrypted, signed file
(`.rfwtpkg`), for moving work between machines that cannot reach each
other. PMs make issue packages from the Handoff page or the command line, and
pentesters open them with `init --from` (see above) and send return packages
back; either side imports the other's packages on the Handoff page or with
`package import` (see `docs/offline-field-mode-design.md`).

```sh
# Server mode: same RFWT_DATABASE_URL / RFWT_FILES_DIR as the service
rfwt-server package make 3 --kind issue --for dara -o acme-handoff.rfwtpkg
# Local workspace
rfwt-server package make 3 --kind return --workspace ~/rfwt/acme-2026
# Check a package (signature, contents, activity chains); with --workspace,
# also whether that workspace could accept it. Nothing is imported.
rfwt-server package inspect acme-handoff.rfwtpkg --workspace ~/rfwt/field
# Import a return (PM) or an update from the PM (field copy)
rfwt-server package import acme-return-4.rfwtpkg --workspace ~/rfwt/acme-2026
```

The engagement is given by number or UUID. A return is encrypted to the
PM's RFWT. `make --kind issue --for <username>` prints a handoff code the
first time and encrypts to that person's RFWT afterwards. `--passphrase`
asks for a passphrase (12+ characters) on the terminal instead, or reads it
as one line from standard input when that is not a terminal. `import` asks
before trusting a sender it has not seen and that has no handoff behind it,
so that case needs a terminal. Files are created with mode 0600 and never
overwritten.

- Give a handoff code or a passphrase by a different channel than the file.
- With a passphrase package, the first time a receiver sees a signer,
  compare the signer fingerprint printed by `make` and `inspect` by phone or
  in person.
- Packages contain findings, evidence including screenshots, checklists, the
  operation log, the activity log and the names of the people involved. They
  never contain password hashes, API tokens or sessions.
- Making a package is recorded in the activity log, and each package lists
  the previous one, so a missing or replayed package is visible. Importing
  refuses replays, older packages and rewritten activity history.
- The import form accepts files up to 512 MiB; behind a reverse proxy, raise
  its body limit for `/engagements/*/package/import` too.

## Deleted findings and evidence

Deleting a finding or evidence keeps a copy, with its file, that a PM can
restore or remove for good from the engagement's Activity page. Back it up
like the rest of the database. The copies stay on this RFWT: they are not part
of engagement packages. Deleting the engagement removes them.
