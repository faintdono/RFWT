# Field mode: running an engagement with no server

This guide is for engagements where client data may not be hosted on any
server. The PM and each pentester run RFWT on their own machine (Kali or
another Linux, macOS, or Windows), and work moves between them as encrypted, signed package files.
The design and its reasoning are in
[offline-field-mode-design.md](offline-field-mode-design.md); installation and
server deployment are in [deployment.md](deployment.md).

```
 PM (own RFWT or team server)                        Pentester (own RFWT)
 ────────────────────────────                        ────────────────────
 "Hand off": a file + a code ── file ──────────────▶ start RFWT, open the file,
                             ── code, by voice ────▶ type the code, set a password
 drop the file; review       ◀── file ─────────────── "Download my return" (daily)
 approve / request changes
 "Download update for them" ─── file ──────────────▶ drop the file
 drop the final return       ◀── file ─────────────── final return, then wipe
```

One code, once, per person per engagement. After that nobody types a
passphrase or compares a fingerprint: each file is encrypted to the RFWT it is
for.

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
3. **Hand off.** On the engagement's **Handoff** page, under *Offline handoff →
   Hand off to a pentester*, each pentester has a code and a button. Press
   **Download handoff file**, send the file any way you like, and tell the
   person the code by voice or in person. The code is made by RFWT; you do
   not choose it.
4. **Nothing to read out.** The code tells the pentester's RFWT that the file
   is yours, and their first return proves it comes from the person who
   opened your file. The fingerprint stays on the Handoff page for the cases in
   "Passphrases and fingerprints" below.
5. **Daily: import the return.** Under *Import a return*, choose the file.
   There is nothing to type. The package history below the forms shows what
   each import changed (`findings +2 ~1 -0, evidence +4 …`). Imports are
   refused if the file was altered, replayed, older than one already
   imported, made for another RFWT, or rewrites activity that an earlier
   return already carried.
6. **Review.** Findings from the field copy are read-only for you and marked
   so. On each finding page, set the review to *Approved* or *Changes
   requested*, with a note. A finding the pentester changes afterwards goes
   back to *Awaiting review*.
7. **Send feedback and changes down.** Once a person's first return is in,
   their row shows **Download update for them**. That file is encrypted to
   their RFWT; there is no code. Your review notes, scope, checklist changes
   and team changes arrive, and their work is not touched. After you import
   a return that carried evidence files, the page also offers **Download
   receipt for** that person: the same update file, offered so that their
   next returns stay small (see "Smaller files"). Sending it is optional.
   If they lost their copy or changed machine, open *They lost their copy
   or changed machine* for a new handoff file and a new code. That retires
   their old copy at once: files it sends afterwards are refused and say
   why. Another pentester's copy of the same engagement is not affected. If
   the old copy is in fact still in use, its owner imports the new handoff
   file into it with the code, and it is accepted again.
8. **End.** When the pentester sends their final return and you import it,
   the handoff is closed on your side: later returns are refused, and the
   findings and evidence now belong to your RFWT, so you can edit them.
   Tell the pentester it arrived so they can wipe their copy. Set the
   engagement to *closed* when reporting is done to make it read-only. To
   hand it back for more testing, issue a new package.

## Pentester runbook

1. **Create your copy** from the PM's handoff file. Start RFWT
   ([plug and play](deployment.md#plug-and-play-your-own-machine-no-server)),
   choose *Open a handoff file* on the first-run page, choose the file, type
   the code the PM told you, and set your password. Or on the terminal:

   ```sh
   rfwt-server init ~/rfwt/acme --from acme-handoff-1-dara.rfwtpkg
   ```

   Enter the code, then set your password.

2. **Work.** Start it each day with `rfwt-server open ~/rfwt/acme`. It only
   listens on `127.0.0.1`. Engagement details and the team come from the PM
   and are read-only; everything else works as on a server. Findings the PM
   wrote are read-only for you.
3. **Daily: send to the PM.** On the **Handoff** page, under *Send to the PM*,
   press **Download my return** and send the file any way you like. Only the
   PM's RFWT can open it. Each return holds everything so far, so if one is
   lost, the next one replaces it.
4. **Feedback.** When the PM sends a file back, choose it under *Import a
   file from the PM*. Review notes appear on each finding (*Changes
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

The command line can do the same as the Handoff page. A return is encrypted to
the PM's RFWT; `package make <engagement> --kind issue --for <username>`
prints a handoff code the first time and encrypts to that person's RFWT
afterwards:
`rfwt-server package make <engagement> --kind return|final --workspace <dir>`,
`rfwt-server package import <file> --workspace <dir>`, and
`rfwt-server package inspect <file>` to check a file without importing it.

## Smaller files

Evidence files (screenshots, attachments) that the other side already has
are left out of the files you exchange, so a daily return carries about that
day's new evidence, not the whole engagement.

- RFWT knows what the other side has from the files that came back from it.
  Until the PM sends a file back, the pentester's own earlier evidence
  files travel again in each return. After importing a return that carried
  evidence files, the PM's Handoff page offers a receipt for that person:
  an ordinary update file, which the pentester imports like any file from
  the PM. From then on their returns leave out what the PM already holds.
  The receipt is optional; without it nothing is lost, the returns are only
  larger.
- Nothing is taken on trust: on import, a left-out file is read from this
  RFWT's own copy and checked against its hash.
- If an import says an evidence file is missing (for example after
  restoring an older backup), nothing was imported. Ask the sender to tick
  **Include every file** and send again.
- The first file for a person, and any file locked with a passphrase,
  always carries everything.
- Every evidence file is still read and checked against its hash each time
  a file is made, also the ones left out: a lost or damaged evidence file
  stops the handoff with a message instead of going unnoticed. In a large
  package (next section) the files that travel are checked while the file is
  written, so a damaged one can stop it part way: the download breaks off, or
  the command removes what it wrote, and the RFWT log names the evidence.
  What arrived is not a package and does not open. Repair or remove that
  evidence and make the file again; the next one has the next number, and the
  receiver is told that the number before it never arrived.
- A handoff file is therefore not a complete copy of the evidence. Do not
  keep `.rfwtpkg` files as a backup; back up the workspace folder.
- If the PM's RFWT reports a missing file for a final return, the locked
  copy offers **Download the final return again**, with every file.

After an import, the handoff box lists what needs attention: for the PM,
findings from field copies waiting for review; for the pentester, findings
the PM asked to change, with the note. Dropping a file anywhere on the
handoff box imports it.

## Large packages

A package can carry up to 64 GB of evidence files (packet captures, disk
artefacts, many screenshots). Nothing changes in how you hand off: the same
button, the same file, nothing to choose.

- Such a package is written and read in pieces. Making it, downloading it,
  uploading it and importing it each need a few tens of megabytes of memory,
  whatever its size. What still has to fit in memory is everything that is
  not an evidence file (findings, notes, logs, the checklist): at most
  128 MB in one package.
- The limit on one evidence file is unchanged (`RFWT_MAX_ATTACHMENT_MB`, 50
  MB unless raised, at most 200): a large package is many files, not one
  huge file.
- An uploaded package goes to disk as it arrives, into the folder `incoming`
  inside the files folder, and its evidence files are unpacked and checked
  there. Nothing in that folder is part of the engagement. Only a package
  that passed every check is imported, in one step; a file that was cut
  short, damaged or changed on the way leaves nothing behind, however far
  into it the fault is. The folder is emptied when the import ends and again
  whenever RFWT starts.
- The disk needs room: while a package is imported, about twice its size
  (the upload and the unpacked files; the upload is removed before the
  import itself, and the unpacked files are moved into place, not copied).
  RFWT refuses a package, and says so, when that would leave less than
  512 MB free.
- The pages take a package of up to 8 GB. Whoever runs the RFWT can raise
  that to at most 64 with `RFWT_MAX_PACKAGE_GB` (see
  [deployment.md](deployment.md)). The command line has no such limit below
  the 64 GB of the format. One package is uploaded for an engagement at a
  time; a second one is asked to wait.
- A download of a large package starts at once and is produced while it is
  sent. The browser knows its length from the start, so a download that
  broke off shows as failed.

## Passphrases and fingerprints

The one-code handoff replaces both, but they still work. Only a code that
RFWT generated stands in for a fingerprint check: a file opened with a chosen
passphrase is never trusted that way, whatever it contains, and RFWT refuses
to lock a file with a passphrase that has the shape of a code.

- A field copy created without confirming the PM (for example with
  `init --from` and no terminal) does not encrypt returns to the PM's key.
  Its Handoff page says so; use *Use a passphrase instead* and compare
  fingerprints with the PM.
- When the PM's RFWT accepts a field copy by its handoff proof, the
  activity log records it, and records when a person's field copy is
  retired because a new handoff file was made for them.

- A file from an RFWT that this engagement has not accepted a file from, with
  no handoff behind it, is not imported until you confirm its fingerprint.
  The Handoff page shows the sender's fingerprint and asks you to choose the
  file again. This holds for each engagement on its own: an RFWT you
  confirmed for one engagement is asked for again on another.
- `rfwt-server package make … --passphrase` locks a file with a passphrase
  you choose, for example to hand an engagement to someone outside the team
  list. The receiver types it under *The file has a code or passphrase*, and
  compares your fingerprint.

## Threat model and guarantees

What packages protect against:

- **A lost or intercepted file.** The first file for a person is encrypted
  with XChaCha20-Poly1305 under a key derived from its handoff code with
  Argon2id (64 MiB, 3 passes); the code is 16 random characters, about 79
  bits. Every later file is encrypted to the receiving RFWT's key (X25519,
  then XChaCha20-Poly1305), and there is no code or passphrase that could
  leak. Without the code, or outside the receiving workspace, a file reveals
  its size and nothing else.
- **A handoff answered by the wrong person.** The first file carries a
  one-time secret. A return is accepted without a fingerprint check only if
  it proves its maker holds that secret, and the first copy that does so is
  the only one the secret ever admits.
- **A lost or replaced field copy.** Making a new handoff file for a person
  retires the copy of theirs that had answered: its later files, a final
  return included, are refused, and no update is encrypted to it any more.
  It is accepted again only by answering a newer handoff, which takes the
  new file and its code.
- **A package altered in transit.** Every package is signed with the Ed25519
  key of the RFWT that made it, and each file inside is listed by SHA-256 in
  the signed manifest. Any change fails the import.
- **A package from someone else.** Each side pins the other's key the first
  time, after the fingerprint is compared out of band. Later packages must
  carry the same key. A field copy only accepts updates from the RFWT that
  issued it. A sender is trusted for the engagement it was confirmed or
  paired for and no other.
- **Replays and rollbacks.** Packages are numbered per sender and name the
  previous one; an old or repeated package is refused.
- **Rewriting history after it was sent.** Every RFWT keeps a hash-chained
  activity log per engagement, and each package carries the chain heads in
  its signed manifest. An import is refused if any entry that an earlier
  package already carried was changed, removed or reordered.
- **One side overwriting the other's work.** Each finding, evidence item,
  log entry and comment belongs to the RFWT that created it; only packages
  from that RFWT change or delete it. PM-owned data (details, team,
  checklists, reviews) only travels from the PM. A return can only add rows
  of its own RFWT: rows named as another RFWT's are left out with a warning.
  Only the PM's RFWT passes on other people's work.

The guarantee to state to a client: **work is tamper-evident from the moment
it is first returned to the PM.** Someone who controls a pentester's laptop
can still change their own findings before they are first sent; daily
returns keep that window to one day.

What packages do not protect against:

- A leaked handoff code together with the first file. Anyone with both can
  read that file and can answer in the pentester's place, until the real
  pentester's return arrives first. Give the code by voice or in person,
  never in the same message as the file.
- A lost copy nobody told the PM about. A field copy is retired when the PM
  makes a new handoff file for that person, not before. A copy that was
  accepted by comparing fingerprints (a passphrase package) answered no
  handoff, is tied to no person, and is not retired this way. A handoff
  file that was opened but never answered stays open: a new file for the
  same person does not close it.
- A stolen workspace. Files sent to an RFWT are only as safe as its
  workspace folder, which holds the key that opens them, including every
  file sent to it earlier (there is no forward secrecy). Keep it on an
  encrypted disk.
- Who sends a key-encrypted file. Encryption to a key hides the content and
  nothing more: anyone who knows an RFWT's public key can make a file that
  opens there. Who made it is proved by its signature, the pinned key and
  the handoff proof, which are checked after opening.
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

## Stored credentials

Credentials stored on the Credentials page travel in handoff files and
returns with their secret values. The file itself is encrypted, to the
receiving RFWT or with its passphrase or code, and the receiving RFWT seals
each secret again with its own secrets key. An RFWT stores credentials only
where it seals its secrets (see "Sealing RFWT's secrets" in
[deployment.md](deployment.md)), so:

- A field copy that does not seal its secrets has no Credentials store. What a
  pentester finds there goes into a finding, evidence or the operation log as
  before.
- When a file with credentials is imported into an RFWT that does not seal its
  secrets, the rest of the file is imported and the credentials are left out.
  The preview, the result in the list of files and the activity log say so
  with the count: "2 stored credentials NOT imported (this RFWT does not seal
  its secrets)". Nothing of them is stored. After sealing is turned on there,
  the sender's next file brings them.

The rules for everything else in a file hold for credentials too: a return
adds and changes only the entries of the RFWT that made it, and the PM's RFWT
passes on the others.

One thing does not travel yet: the link from a credential to the evidence or
the log entry it was found in. It is kept on the RFWT where it was set; the
free text of "Where it was found" travels as before.

## Versions

The PM and the field copies must run the same RFWT version: an older version
cannot import files made by a newer one (attached evidence files, the cleanup
list, files encrypted to a key, files that leave evidence out, OWASP
categories on findings, redacted copies of screenshots, the team's own
infrastructure, stored credentials: a file that carries any of it is refused whole by a version
from before the list existed, and nothing of it is imported). The redacted copy of a screenshot is also checked on
import against the original and its boxes, so a copy drawn by the browser of an
older version can be refused, with the file it is in; redact that screenshot
again on the sending RFWT once it runs this version, and send a new file. An older version also drops what it does not know
without saying so: asset links on evidence and log entries do not arrive.

Files written in pieces (see "Large packages") are the one thing that does
not need both sides on the same version, and nobody has to choose:

- This version reads every package an older version made, as before.
- It writes a file in pieces only when the RFWT it is for has said that it
  reads them. Every file this version makes says so, and importing one
  records it. Until then, and for a file locked with a passphrase for nobody
  in particular, it writes the older form, which every version reads.
- So during an upgrade both directions keep working. A PM who upgrades first
  still sends the older form to a field copy that has not upgraded, and
  reads its returns. Once that copy upgrades and sends a return, the PM's
  next file for it is in pieces, and so are its returns from then on.
- The exception is size. The older form holds at most about 480 MB of
  evidence files in one package, in memory. A package with more is written
  in pieces whoever it is for, because no version could take it in the older
  form. A receiver that has not upgraded refuses it whole and says the file
  comes from a newer RFWT; nothing of it is imported. Upgrade that RFWT and
  import the same file again.
