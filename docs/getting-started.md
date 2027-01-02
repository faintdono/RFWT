# Using RFWT: install, start, stop

RFWT is one program, `rfwt-server`, with the web pages inside it. You use it
in a browser. There are two ways to run it:

| | Who uses it | Where the data is |
|---|---|---|
| **Your own machine** | You alone. Work moves to and from other people as handoff files. | One folder on your machine or USB stick |
| **Shared server** | The whole team, each in their browser | The server |

Pick "your own machine" when the team may not put client data on a server.
Everything else about settings, TLS and backups is in
[deployment.md](deployment.md).

## Get the program

No release has been published yet, so today you build it once, or build the
Docker image. When releases exist, the ready-made binaries and the image
`ghcr.io/faintdono/rfwt` replace this step.

**Binary** (Linux, macOS, Windows). You need Rust, the `wasm32-unknown-unknown`
target and `cargo-leptos` 0.3.14 (see the README, "Development"):

```sh
cargo leptos build --release
LEPTOS_OUTPUT_NAME=rfwt RFWT_EMBED_SITE=target/site \
  cargo build -p rfwt-server --release --locked
```

The result is `target/release/rfwt-server`, about 35 MB, with the pages
inside: copy that one file wherever you want it. The first build takes ten to
fifteen minutes and downloads its tools; later ones are shorter. On Windows
the same two steps are written for PowerShell in
[deployment.md](deployment.md#windows).

**Docker image.** With Docker installed, nothing else is needed: the commands
below build the image when you add `--build`. The first build takes a long
time; later builds reuse it.

## Your own machine

### From a folder or a USB stick

Install: make a folder, put the program in it, and make an empty folder named
`rfwt-data` beside it.

```
anywhere/
  rfwt-server        (rfwt-server.exe on Windows)
  rfwt-data/         your workspace: settings, database, evidence files
```

Start: run the program with no arguments (in a terminal, or double-click it).
It opens your browser at `http://127.0.0.1:3000`.

```sh
./rfwt-server
```

To keep the data somewhere else, name the folder instead:
`rfwt-server local ~/rfwt/acme`.

First start only: the terminal shows a one-time setup code. The page in the
browser asks for it, then either opens a handoff file your PM sent you, or
starts a new workspace with a username and password you choose.

Stop: press Ctrl+C in the terminal where it runs, or close that window.
Nothing else keeps running. What you saved is in `rfwt-data`.

Start again: run the program again. It opens the same workspace; sign in with
your password. There is no setup code after the first time.

### With Docker

Install: get this repository (for `compose.local.yaml` and, until an image is
published, the build).

Start:

```sh
docker compose -f compose.local.yaml up --build
```

Leave out `--build` once an image is published. Then browse to
`http://127.0.0.1:3000`. On the first start the setup code is in the output of
that command (or in `docker compose -f compose.local.yaml logs`).

Stop: press Ctrl+C in that terminal, or from another one:

```sh
docker compose -f compose.local.yaml stop
```

Start again: `docker compose -f compose.local.yaml up`. Your data is in the
Docker volume `rfwt-local` and is still there.

Remove everything, data included (this cannot be undone):

```sh
docker compose -f compose.local.yaml down --volumes
```

### Things to know on your own machine

- It answers on this machine only (`127.0.0.1`). With Docker, keep the port
  published as `127.0.0.1:3000:3000`.
- RFWT does not encrypt the folder. Keep it on an encrypted disk or volume
  (FileVault, BitLocker, LUKS). This is a recommendation; RFWT runs without
  it. The rest of the optional hardening is in [hardening.md](hardening.md).
- Port 3000 taken: `rfwt-server local --port 3001`. The port is remembered.
- macOS: a binary downloaded with a browser is quarantined. After checking
  its SHA-256 sum, run `xattr -d com.apple.quarantine rfwt-server` once and
  `chmod +x rfwt-server`.
- When an engagement is over and its work is with the PM, stop RFWT and run
  `rfwt-server wipe <folder>`. On a USB stick or SSD a wipe cannot be relied
  on to erase the data; the encrypted volume is what protects it.

How a PM hands an engagement to a pentester, and how work comes back, is in
[field-mode.md](field-mode.md).

## Shared server

The server must sit behind a TLS proxy; it answers on `127.0.0.1:3000` and
sign-in needs HTTPS. See [deployment.md](deployment.md#tls-is-required).

### With Docker

Install and first start: choose the first administrator's name and password.
They are used only while the database has no users.

```sh
RFWT_ADMIN_USERNAME=admin RFWT_ADMIN_PASSWORD='choose-a-long-one' \
  docker compose up -d --build
```

Leave out `--build` once an image is published.

Stop: `docker compose stop`. Start again: `docker compose up -d`. The
container also starts again by itself after a reboot.

Look at the output: `docker compose logs -f`.

Update: get the new version (pull the image, or pull this repository and add
`--build`), then `docker compose up -d`. The database is upgraded on start,
and a copy of the old one is saved first
([details](deployment.md#upgrades)).

The data is in the Docker volume `rfwt-data`. `docker compose down` removes
the container and keeps the data; `docker compose down --volumes` deletes the
data.

### As a service on Linux (systemd)

Install: copy the program and its site folder to the host as
[deployment.md](deployment.md#build) describes, create the user and the data
folder, and add the unit file from
[the same page](deployment.md#running-as-a-service-systemd).

```sh
sudo systemctl enable --now rfwt     # start now and at every boot
sudo systemctl stop rfwt             # stop
sudo systemctl start rfwt            # start again
sudo systemctl status rfwt           # is it running?
journalctl -u rfwt -f                # its output
```

For the first start, set `RFWT_ADMIN_USERNAME` and `RFWT_ADMIN_PASSWORD`
(`sudo systemctl edit rfwt`), start the service, sign in, then remove them.

Update: stop the service, replace the program and the site folder, start the
service.

## After you are in

- The **Help** link at the bottom of the menu explains the working order,
  the keys and the roles. It is inside the program and needs no network.
- Back up before anything risky: `rfwt-server backup <new-folder>`
  ([details](deployment.md#backups)).
- Forgot a password: an administrator resets it under Administration, Users.
  On your own machine yours is the only account, so nobody can: keep the
  password somewhere safe.

## Not tried

A workspace on a FAT or exFAT stick, the first-run page in Firefox and
Safari, and the Windows binary on a real Windows machine since the last
change to how it is built.
