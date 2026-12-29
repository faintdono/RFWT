# Field mode: running an engagement with no server

This guide is for engagements where client data may not be hosted on any
server. The PM and each pentester run RFWT on their own machine (Kali or
another Linux, macOS, or Windows), and work moves between them as encrypted, signed package files.
The design and its reasoning are in
[offline-field-mode-design.md](offline-field-mode-design.md); installation and
server deployment are in [deployment.md](deployment.md).

```
 PM (hub workspace or server)                        Pentester (field workspace)
 ───────────────────────────                         ───────────────────────────
 set up engagement, team ── issue package ─────────▶ init --from, work all day
 import, review findings ◀── return package (daily) ─ "Send to the PM"
 approve / request changes ─ issue package ────────▶ import update, fix findings
 import final, close     ◀── final return ────────── copy locks, then wipe
```

## Before the engagement

Both sides:

- Use a disk with full-disk encryption (LUKS on Kali, BitLocker on Windows,
  FileVault on macOS). Wiping a workspace
  cannot remove every copy of deleted data from an SSD; encryption can.
- Use the same RFWT release, or a newer one on the PM's side. A package from
  a newer RFWT may not open in an older one.
- Check the binary against its published SHA-256 sum.
- Agree how files travel (USB stick, the client's file share, email) and how
  passphrases travel. **Never send a passphrase by the same channel as the
  package.** A phone call or a message app works; so does a passphrase agreed
  in person for the whole engagement.
- Check that the browser you will use keeps you signed in over
  `http://127.0.0.1` (Chromium, Chrome and Edge do; check Firefox ESR on your
  Kali build). On Windows, use `rfwt-server.exe` with the same commands; see
  [deployment.md](deployment.md#windows).

## PM runbook

1. **Workspace.** Either use the team's RFWT server, or create a local one:

   ```sh
   rfwt-server init ~/rfwt/pm --port 3000
   rfwt-server open ~/rfwt/pm
   ```

2. **Set up the engagement** as usual: details, scope, checklists, and the
   team. Every pentester who works offline must be on the team with the
   Pentester role; they will sign in as that account on their machine.
3. **Issue.** On the engagement's **Team** page, under *Offline handoff →
   Issue to a pentester*, choose a passphrase (12 characters or more) and
   download the issue package. Send the file, then the passphrase by the other
   channel.
4. **Read out your fingerprint.** The Team page shows this RFWT's fingerprint
   (`b6dc caf1 09ed …`). When the pentester opens the package, their terminal
   shows the signer's fingerprint; they must compare it with you by voice or
   in person before going on.
5. **Daily: import the return.** Under *Import a return*, choose the file and
   enter its passphrase. The first time, RFWT shows the field copy's
   fingerprint and asks you to confirm it with the pentester (they see it on
   their Team page). Choose the file again and confirm. The package history
   below the forms shows what each import changed
   (`findings +2 ~1 -0, evidence +4 …`). Imports are refused if the package was
   altered, replayed, older than one already imported, or rewrites activity
   that an earlier return already carried.
6. **Review.** Findings from the field copy are read-only for you and marked
   so. On each finding page, set the review to *Approved* or *Changes
   requested*, with a note. A finding the pentester changes afterwards goes
   back to *Awaiting review*.
7. **Send feedback and changes down.** Issue a new package the same way as in
   step 3. It updates the existing field copy: your review notes, scope,
   checklist changes and team changes arrive, and the pentester's work is not
   touched.
8. **End.** When the pentester sends their final return and you import it,
   the handoff is closed on your side: later returns are refused, and the
   findings and evidence now belong to your RFWT, so you can edit them.
   Tell the pentester it arrived so they can wipe their copy. Set the
   engagement to *closed* when reporting is done to make it read-only. To
   hand it back for more testing, issue a new package.

## Pentester runbook

1. **Create the field workspace** from the issue package. In the browser:
   start RFWT ([plug and play](deployment.md#plug-and-play-your-own-machine-no-server)),
   choose *Open a handoff file* on the first-run page, and follow it. Or on
   the terminal:

   ```sh
   rfwt-server init ~/rfwt/acme --from acme-issue-1.rfwtpkg
   ```

   Enter the passphrase. Compare the fingerprint shown with the one the PM
   reads out; answer `n` if it differs and tell the PM. Then set your
   password. If several pentesters are on the team, add `--as <username>`.

2. **Work.** Start it each day with `rfwt-server open ~/rfwt/acme`. It only
   listens on `127.0.0.1`. Engagement details and the team come from the PM
   and are read-only; everything else works as on a server. Findings the PM
   wrote are read-only for you.
3. **Daily: send to the PM.** On the **Team** page, under *Send to the PM*,
   choose a passphrase and download the return package. Each return holds
   everything so far, so if one is lost, the next one replaces it. Send it,
   then the passphrase by the other channel.
4. **Feedback.** When the PM sends an update, import it under *Import an
   update from the PM*. Review notes appear on each finding (*Changes
   requested* with the PM's note). Nothing you wrote is overwritten.
5. **Final return.** On the last day tick **Final return** before
   downloading. The copy then locks: nothing can be changed until the PM
   issues the engagement again. Keep the workspace until the PM confirms the
   final return imported cleanly.
6. **Wipe.** Stop RFWT (Ctrl-C), then:

   ```sh
   rfwt-server wipe ~/rfwt/acme
   ```

   It refuses while RFWT is running, and refuses without `--force` if an
   engagement in the workspace has no final return. It asks you to type the
   folder name, overwrites the database, its backups and every evidence file
   with zeros, and deletes them. Files RFWT did not create are left and
   listed. Delete package files (`.rfwtpkg`) you made or received yourself,
   from the USB stick too.

The command line can do the same as the Team page:
`rfwt-server package make <engagement> --kind return|final --workspace <dir>`,
`rfwt-server package import <file> --workspace <dir>`, and
`rfwt-server package inspect <file>` to check a file without importing it.

## Threat model and guarantees

What packages protect against:

- **A lost or intercepted package.** The contents are encrypted with
  XChaCha20-Poly1305 under a key derived from the passphrase with Argon2id
  (64 MiB, 3 passes). Without the passphrase the file reveals its size and
  nothing else.
- **A package altered in transit.** Every package is signed with the Ed25519
  key of the RFWT that made it, and each file inside is listed by SHA-256 in
  the signed manifest. Any change fails the import.
- **A package from someone else.** Each side pins the other's key the first
  time, after the fingerprint is compared out of band. Later packages must
  carry the same key. A field copy only accepts updates from the RFWT that
  issued it.
- **Replays and rollbacks.** Packages are numbered per sender and name the
  previous one; an old or repeated package is refused.
- **Rewriting history after it was sent.** Every RFWT keeps a hash-chained
  activity log per engagement, and each package carries the chain heads in
  its signed manifest. An import is refused if any entry that an earlier
  package already carried was changed, removed or reordered.
- **One side overwriting the other's work.** Each finding, evidence item,
  log entry and comment belongs to the RFWT that created it; only packages
  from that RFWT change or delete it. PM-owned data (details, team,
  checklists, reviews) only travels from the PM.

The guarantee to state to a client: **work is tamper-evident from the moment
it is first returned to the PM.** Someone who controls a pentester's laptop
can still change their own findings before they are first sent; daily
returns keep that window to one day.

What packages do not protect against:

- A weak or leaked passphrase. Anyone with the file and the passphrase can
  read it.
- A compromised machine on either side, or someone with the PM's database
  and signing key, which live in the workspace folder.
- Deleted data recovered from disk. Use full-disk encryption; `wipe` is a
  best effort on SSDs and journaling or copy-on-write file systems.
- Clock changes. Ordering uses sequence numbers, not wall time; timestamps
  are shown as the machine recorded them.

Packages never contain password hashes, API tokens or sessions. They do
contain the names and usernames of the team.

## Emergency fallback: hand over the whole folder

If packages cannot be used (for example an RFWT version mismatch that cannot
be fixed on site), a PM can give one pentester a whole workspace instead.
This loses the guarantees above: no encryption in transit, no signatures, no
merge with other testers, and the PM cannot work on the engagement while the
pentester holds it. Use it only for a single pentester and a fresh workspace:

1. The PM creates a **new** workspace with only this engagement in it
   (`rfwt-server init`, set up the engagement and the pentester's account).
   Never hand over a workspace with other clients' engagements or other
   people's accounts in it.
2. Stop RFWT, then archive the folder and encrypt it, for example
   `tar -C ~/rfwt -cz acme-handover | gpg --symmetric -o acme-handover.tgz.gpg`.
   Send the passphrase by the other channel.
3. The pentester decrypts, extracts it to `~/rfwt/acme-handover`, runs
   `chmod 700` on it (on Windows, keeps it under their user folder) and
   starts it with `rfwt-server open`.
4. To hand back, the pentester stops RFWT and sends the folder the same way.
   The PM runs `rfwt-server verify <dir>` on it before use; this checks the
   activity chains, but without packages it cannot show what changed before
   the handover.

## Versions

The PM and the field copies must run the same RFWT version once files are attached as evidence or anything is on the cleanup list: an older version cannot import them. All evidence files together must fit in one package (about 480 MB).
