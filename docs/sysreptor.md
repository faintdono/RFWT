# Taking findings into SysReptor

RFWT keeps the evidence; a report tool writes the report. For
[SysReptor](https://github.com/Syslifters/sysreptor), RFWT exports the
findings in the form its command line tool `reptor` reads.

## Steps

1. In RFWT, open the engagement's **Export** page and press **Findings for
   SysReptor (JSON)**. With an API token:
   `GET /api/v1/engagements/{id}/sysreptor.json`.
2. Point `reptor` at the SysReptor project (`reptor conf`, or `--server`,
   `--token` and `--project-id`).
3. Send the file:

   ```sh
   reptor finding < acme-sysreptor.json
   ```

   Each finding in the file becomes a new finding in the project. Run it
   once: a second run adds every finding again.

The download is recorded in RFWT's activity log, like every export.

## What goes where

The file is a JSON list. Each entry has `"status": "in-progress"` and a
`data` object with SysReptor's predefined finding fields:

| SysReptor field | From RFWT |
|---|---|
| `title` | Title |
| `cvss` | CVSS vector (3.1 or 4.0), or `n/a` when the finding has none |
| `severity` | Severity |
| `summary` | Description |
| `description` | The finding's text evidence, each piece under its title in a fenced block. A redacted copy is used when there is one |
| `impact` | Impact |
| `recommendation` | Remediation |
| `references` | References, one per entry |
| `affected_components` | Target, split at line breaks and commas |
| `owasp_top10_2021` | The finding's OWASP Top 10:2021 category, as `A03_2021`; left out when it has none |
| `retest_notes` | Retest note |
| `retest_status` | Fix status: fixed is `resolved`, partially fixed is `partial`, risk accepted is `accepted`, everything else is `open` |

SysReptor has a summary and a technical description where RFWT has one
description and the evidence; that is why the description goes to `summary`.

## What does not travel

- **Screenshots and files.** The `description` names each one with its file
  name and SHA-256. Download them from RFWT and add them in SysReptor.
- CWE ids, ATT&CK techniques, OWASP 2025 and API categories, the assignee,
  review notes, the checklist, the operation log and the assets. They are in
  the full export (JSON) and the report draft (Markdown).
- Anything about the project itself (client, dates, scope).

## Fields your design does not have

A SysReptor design chooses its finding fields. If yours lacks one of the
fields above, or names it differently, edit the file before sending it: it is
plain JSON. Check a design's fields with `reptor` or in SysReptor's design
editor first.

## How this was checked

- All twelve findings of the example engagement were read by `reptor`'s own
  finding model (the check `reptor finding` runs before it uploads), in its
  strict mode too, and every field is one of its predefined fields.
- Not done: sending the file to a running SysReptor. Do it once against a
  test project before relying on it.
