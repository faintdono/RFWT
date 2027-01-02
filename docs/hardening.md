# Hardening RFWT

RFWT runs without any of this. Nothing here is required to install it, start
it or hand work over, and RFWT never refuses to start because a recommendation
was skipped. This guide is for whoever wants an installation that is harder
to attack and easier to defend in front of a client.

It is written like a benchmark: numbered recommendations, each with a level,
the reason, a way to check it and a way to apply it. It is RFWT's own list,
not a published standard. The decision behind sections 1 and 4 is
[ADR-0005](adr/0005-encryption-at-rest.md).

## How to read it

**Levels**

- **Level 1**: sensible everywhere, little effort, no loss of function.
- **Level 2**: for client data under contract or regulation. More effort, or
  something to keep safe (a key, a second device).

**Applies to**

- **Server**: a shared RFWT that a team signs in to.
- **Local**: one person's RFWT on their own machine or a stick.

**What RFWT already does on its own** (nothing to set): passwords stored as
Argon2 hashes; lockout after 5 wrong passwords in 15 minutes; session cookie
marked `Secure`; Content-Security-Policy with a per-request nonce, HSTS and
the other security headers; an append-only, hash-chained activity log; handoff
files encrypted to the receiving RFWT and signed; a local workspace that
listens on `127.0.0.1` only; a container image with no shell that runs as an
unprivileged user.

## Summary

| No. | Recommendation | Level | Applies to |
|---|---|---|---|
| 1.1 | Keep the data on an encrypted volume | 1 | Both |
| 1.2 | Run RFWT as its own unprivileged user | 1 | Server |
| 1.3 | Let only that user read the data folder | 1 | Both |
| 1.4 | Keep the service sandbox | 1 | Server |
| 1.5 | Keep the data out of synced and shared folders | 1 | Both |
| 2.1 | Listen on loopback only | 1 | Both |
| 2.2 | Put a TLS proxy in front | 1 | Server |
| 2.3 | Limit who can reach the proxy | 2 | Server |
| 3.1 | Remove the first administrator's password from the environment | 1 | Server |
| 3.2 | Keep two administrators | 1 | Server |
| 3.3 | Turn on two-step sign-in | 1 administrators, 2 everyone | Both |
| 3.4 | Disable accounts of people who left | 1 | Server |
| 3.5 | Keep the clock correct | 1 | Both |
| 4.1 | Seal RFWT's own secrets | 2 | Both |
| 4.2 | Keep the key away from the database and its backups | 2 | Both |
| 5.1 | Give each API token the narrowest reach that works | 1 | Both |
| 5.2 | Revoke tokens that are no longer used | 1 | Both |
| 6.1 | Back up the database and the files together, with the server's own copy | 1 | Both |
| 6.2 | Encrypt backups and delete them on schedule | 1 | Both |
| 6.3 | Delete the copies an upgrade leaves behind | 1 | Both |
| 6.4 | Restore a backup once before you need to | 2 | Server |
| 7.1 | Close an engagement when the work ends | 1 | Both |
| 7.2 | Check the activity log's chain | 2 | Both |
| 7.3 | Redact what a report must not show | 1 | Both |
| 7.4 | Give the handoff code by voice, and replace a lost copy at once | 1 | Both |
| 7.5 | Wipe a field copy after the final return | 1 | Local |
| 7.6 | Delete engagements when the agreed retention ends | 2 | Both |
| 8.1 | Check the checksum of what you download | 1 | Both |
| 8.2 | Pin the version you run, and upgrade on purpose | 1 | Server |

---

## 1. Host and storage

### 1.1 Keep the data on an encrypted volume

**Level 1 · Both**

RFWT does not encrypt its database or the evidence files. Whoever reads the
disk reads the evidence. An encrypted volume is the protection against a lost
laptop, a lost stick, a retired disk and a copied disk image.

*Check.*

```sh
fdesetup status                      # macOS: "FileVault is On."
manage-bde -status C:                # Windows: "Protection On"
lsblk -o NAME,TYPE,FSTYPE,MOUNTPOINT # Linux: the data sits on a "crypt" device
```

*Apply.* Turn on FileVault, BitLocker or LUKS for the disk that holds
`RFWT_DATABASE_URL` and `RFWT_FILES_DIR`, or the `rfwt-data` folder of a
portable copy. For a container, encrypt the disk under Docker's volumes.

*Note.* A stick formatted so that Windows, macOS and Linux all read it has no
built-in encrypted volume. This is the case that is hardest to protect: either
use the stick on one system and encrypt it with that system's tool, or keep
the workspace on the encrypted laptop and carry only handoff files, which are
already encrypted, on the stick.

### 1.2 Run RFWT as its own unprivileged user

**Level 1 · Server**

A fault in RFWT should reach RFWT's data and nothing else.

*Check.* `ps -o user= -C rfwt-server` names a user that is not `root` and
does not sign in.

*Apply.* The unit in [deployment.md](deployment.md) sets `User=rfwt`. The
container already runs as uid 10001; do not override it with `--user 0`.

### 1.3 Let only that user read the data folder

**Level 1 · Both**

Other accounts on the machine should not be able to read the database, the
files or the copies an upgrade makes.

*Check.* `ls -ld` on the data folder shows mode `700` and RFWT's user as the
owner.

*Apply.*

```sh
chown -R rfwt:rfwt /var/lib/rfwt && chmod 700 /var/lib/rfwt
chmod 700 ~/rfwt/acme                # a local workspace
```

### 1.4 Keep the service sandbox

**Level 1 · Server**

The documented unit sets `NoNewPrivileges`, `ProtectSystem=strict`, a single
writable path and `PrivateTmp`. They cost nothing and narrow what a fault can
touch.

*Check.* `systemctl show rfwt -p NoNewPrivileges -p ProtectSystem -p PrivateTmp`

*Apply.* Use the unit from [deployment.md](deployment.md) unchanged. For the
container, keep the volume as the only writable mount.

### 1.5 Keep the data out of synced and shared folders

**Level 1 · Both**

A cloud-synced folder sends client evidence to a third party and keeps old
versions there. A network share lets another machine write the database while
RFWT has it open.

*Check.* The data folder is not inside iCloud Drive, OneDrive, Dropbox or
Google Drive, and is not on a network share.

*Apply.* Move the workspace to a local folder. Send work with handoff files
instead.

---

## 2. Network

### 2.1 Listen on loopback only

**Level 1 · Both**

RFWT speaks plain HTTP. Anything that listens beyond the machine itself sends
sessions and evidence in the clear.

*Check.* `LEPTOS_SITE_ADDR` is unset or starts with `127.0.0.1`. A container
publishes `127.0.0.1:3000`, not `0.0.0.0:3000`.

*Apply.* Leave the default. A local workspace refuses any other address by
itself.

### 2.2 Put a TLS proxy in front

**Level 1 · Server**

Browsers only work with RFWT over HTTPS, because the session cookie is marked
`Secure`.

*Check.* The address people use starts with `https://` and shows a
certificate their browser trusts.

*Apply.* Caddy or nginx as in [deployment.md](deployment.md). Do not add
security headers in the proxy; RFWT sets them and a second copy can conflict.

### 2.3 Limit who can reach the proxy

**Level 2 · Server**

RFWT is for a team, not for the internet. Fewer networks that reach the
sign-in page means fewer places a password can be tried from.

*Check.* From a network outside the team's, the address does not answer.

*Apply.* Put it behind the team's VPN, or allow only the team's addresses in
the proxy or the firewall.

---

## 3. Accounts

### 3.1 Remove the first administrator's password from the environment

**Level 1 · Server**

`RFWT_ADMIN_PASSWORD` is read once, when the database has no users. Left in a
unit file or a compose file, it is a password in plain text.

*Check.* `systemctl show rfwt -p Environment` and the compose file do not
contain `RFWT_ADMIN_PASSWORD`.

*Apply.* Remove both `RFWT_ADMIN_*` settings after the first sign-in, then
change that password under Account.

### 3.2 Keep two administrators

**Level 1 · Server**

An only administrator who loses their device and recovery codes has no way
back in.

*Check.* **Administration > Users** lists at least two enabled
administrators.

*Apply.* Create a second one, held by another person.

### 3.3 Turn on two-step sign-in

**Level 1 for administrators, Level 2 for everyone · Both**

A password alone is the most likely way in.

*Check.* Each person's Account page shows two-step sign-in as on.

*Apply.* Each person turns it on under **Account** and keeps the recovery
codes somewhere other than the device. RFWT does not force it; make it a team
rule.

*Note.* Recovery codes made before 2026-12-31 are short enough to be found
from a copy of the database. Whoever turned two-step sign-in on before then
should turn it off and on again under **Account** to get new ones. RFWT
marks the codes it makes now, so it knows which are from before: the person
is told on their **Account** page, and **Administration > Users** says how
many accounts still have such codes and which.

### 3.4 Disable accounts of people who left

**Level 1 · Server**

*Check.* **Administration > Users** has no enabled account of someone no
longer on the team.

*Apply.* Disable the account. It is signed out everywhere and its findings
and evidence stay.

### 3.5 Keep the clock correct

**Level 1 · Both**

Sign-in codes allow 30 seconds of drift, and every log entry and handoff
carries the machine's time.

*Check.* `timedatectl` shows "System clock synchronized: yes", or the
equivalent on your system.

*Apply.* Turn on time synchronisation. On an isolated network, point it at an
internal time source.

---

## 4. RFWT's own secrets

### 4.1 Seal RFWT's own secrets

**Level 2 · Both**

By default the database holds a few values that work as they stand: the
shared secrets of two-step sign-in, this RFWT's signing key and the codes of
open handoffs. With sealing on they are stored encrypted, and a copy of the
database alone no longer yields them.

Sealing does **not** encrypt evidence. 1.1 does that.

*Check.* The line at the bottom of **Administration > Users** says the
secrets are sealed, or:

```sh
rfwt-server secrets status
```

*Apply.* Make a key with `rfwt-server secrets keygen <file>` and name it in
`RFWT_SECRETS_KEY_FILE` (a server or a container), or set
`RFWT_SECRETS_PASSPHRASE` (a local workspace). The steps for each are in
[deployment.md](deployment.md#sealing-rfwts-secrets-optional). Once a
database is sealed, RFWT needs that key at every start; `rfwt-server secrets
unseal` goes back.

*Cost of losing the key.* `rfwt-server secrets discard` lets RFWT start
again without it: two-step sign-in is reset, this RFWT gets a new identity
and engagements are handed off again. Evidence and findings are not affected.

### 4.2 Keep the key away from the database and its backups

**Level 2 · Both**

A key stored beside the database protects nothing: whoever copies one copies
the other.

*Check.* The key file is not inside the data folder and is not part of the
backup of the database.

*Apply.* Keep it in the service manager's or the container platform's secret
store, readable by RFWT's user only (`chmod 400`). Keep one copy offline for
recovery.

---

## 5. API and MCP

### 5.1 Give each API token the narrowest reach that works

**Level 1 · Both**

A token is a password for a program. One that reads a single engagement
cannot leak or change the others.

*Check.* **Administration > API** lists no token with write access or with
every engagement unless the tool using it needs that.

*Apply.* Create tokens read-only and for one engagement where the tool allows
it, with an expiry date.

### 5.2 Revoke tokens that are no longer used

**Level 1 · Both**

*Check.* Every token on **Administration > API** belongs to a tool still in
use.

*Apply.* Revoke the rest, and any token that was pasted into a chat, a ticket
or a script kept in a repository.

---

## 6. Backups and upgrades

### 6.1 Back up the database and the files together, with the server's own copy

**Level 1 · Both**

The database points at evidence files by name. Copying the database file
while RFWT runs can miss recent writes.

*Check.* The backup job uses `rfwt-server backup <folder>` or SQLite's
`.backup`, and takes the files folder in the same run.

*Apply.* See Backups in [deployment.md](deployment.md).

### 6.2 Encrypt backups and delete them on schedule

**Level 1 · Both**

A backup is a full copy of the evidence, often kept somewhere less guarded
than the server.

*Check.* Backups sit on encrypted storage, and none is older than the
retention agreed with clients.

*Apply.* Write them to an encrypted volume or encrypt the archive, and remove
old ones in the same job.

### 6.3 Delete the copies an upgrade leaves behind

**Level 1 · Both**

Before a migration RFWT saves `rfwt.db.before-<version>.bak` next to the
database. Each holds the same client data.

*Check.* `ls <data folder>/*.bak` shows none from versions that have run
well.

*Apply.* Delete them once the new version has been in use.

### 6.4 Restore a backup once before you need to

**Level 2 · Server**

*Check.* Someone has restored a backup onto another machine and signed in.

*Apply.* `rfwt-server restore <folder>` where no database exists, then
`rfwt-server verify`.

---

## 7. Engagement data

### 7.1 Close an engagement when the work ends

**Level 1 · Both**

A closed engagement is read-only for everyone, in the pages, the REST API and
MCP.

*Check.* The engagement list shows no finished engagement as active.

*Apply.* A PM sets the status to closed.

### 7.2 Check the activity log's chain

**Level 2 · Both**

Each entry's hash covers the entry before it, so an edit, a removal or a
reordering is detectable. The same command checks the server log, which
records account, API token and sealing changes.

*Check.* `rfwt-server verify` exits with status 0.

*Apply.* Run it before delivering a report and after restoring a backup.

### 7.3 Redact what a report must not show

**Level 1 · Both**

Passwords, tokens and personal data in evidence should not travel into a
report.

*Check.* Evidence that shows a live secret has a redacted copy.

*Apply.* Use **Redact** on the evidence. The original and its hash are kept;
everyone else is sent the copy.

For a screenshot you drag boxes over what must not be seen and the server
makes the copy: it decodes the stored original, paints those boxes black and
changes nothing else, so the copy cannot show less than the boxes hide or
anything the original does not show. The browser only says where the boxes
are. A copy that arrives in a handoff file was made on another RFWT, and is
held against the same rule before it is stored: every pixel inside a box
black, every pixel outside the boxes the original's. For a PNG, GIF or
lossless WebP original that is exact. For a JPEG or lossy WebP original a
channel may differ by 2 out of 255 outside the boxes, because two decoders may
round the last step differently; inside a box nothing is allowed. A file whose
copy fails is refused whole, with the reason.

What this does not do: it cannot tell whether the boxes cover everything they
should, so look at the copy after saving. The title of evidence is not
redacted, and attached files other than screenshots cannot be. Animated
images, a PNG or WebP stored rotated, and pictures over 36 million pixels are
refused rather than redacted in part.

*Check, copies made by an earlier version.* Those were drawn by the browser
and never checked. `rfwt-server verify` now also holds every stored copy
against its original and lists the ones that do not match, without changing
them or its exit status; many of those differ by the browser's colour handling
alone. Open a listed screenshot, look at the copy, and redact it again to
replace it with one the server makes. The pages point at the same copies
without the command: such a screenshot says "This copy was made by an older
version" beside **Redact again**, for those who can redact it, and the
engagement's **Checks** page counts them and links to each.

### 7.4 Give the handoff code by voice, and replace a lost copy at once

**Level 1 · Both**

Someone with both the first handoff file and its code can open it. A field
copy on a lost machine can otherwise keep sending returns.

*Check.* The code was not sent by the same route as the file.

*Apply.* Say the code on a call or in person. When a machine is lost, use
**They lost their copy or changed machine** on the Handoff page: the new
handoff file retires the old copy.

### 7.5 Wipe a field copy after the final return

**Level 1 · Local**

*Check.* The workspace folder is gone from the pentester's machine.

*Apply.* `rfwt-server wipe <folder>` once the PM confirms the final return
arrived. On a stick or an SSD a wipe cannot be relied on, which is one more
reason for 1.1.

### 7.6 Delete engagements when the agreed retention ends

**Level 2 · Both**

Evidence that no longer exists cannot leak.

*Check.* No engagement is older than the retention in its contract.

*Apply.* A PM deletes the engagement; then delete the backups that still hold
it (6.2).

---

## 8. Software

### 8.1 Check the checksum of what you download

**Level 1 · Both**

*Check.* The SHA-256 of the downloaded file equals the one published with the
release.

*Apply.*

```sh
shasum -a 256 rfwt-server-*          # macOS, Linux
Get-FileHash rfwt-server.exe         # Windows
```

### 8.2 Pin the version you run, and upgrade on purpose

**Level 1 · Server**

Migrations are not reversible, so an upgrade should be a decision, with a
backup before it.

*Check.* `RFWT_VERSION` in the compose file names a release tag, not
`latest`.

*Apply.* Set it, read the release notes, back up, then change the tag.

---

## What this guide does not cover

- The operating system, the proxy and Docker themselves. Use their own
  benchmarks.
- Memory: while RFWT runs, whoever controls the machine can read the data.
- The machines of the people who sign in.
