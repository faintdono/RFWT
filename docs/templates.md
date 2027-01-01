# Template bundles

A team builds up two kinds of reusable content under Administration: checklists and the finding library. A template bundle is one text file that holds some or all of them. It is how people who each run their own RFWT share them, and how a firm keeps a reviewed set under version control. Making and reading a bundle needs no network.

An example made from what a new RFWT ships with is in [examples/rfwt-templates.json](examples/rfwt-templates.json).

## Who, and where

Administrators only, as for editing checklists and the library.

- **Checklists page and Finding library page.** Tick items and choose "Export selected", or choose "Export all". A box adds everything of the other kind to the same file. "Import bundle" reads a file; it imports everything the file holds, checklists and library entries, from either page.
- **Command line**, for scripts:

  ```
  rfwt-server templates export <file> [--checklists] [--library] [--workspace <dir>]
  rfwt-server templates import <file> [--take-file | --keep-both] [--preview] [--workspace <dir>]
  ```

  `export` writes everything and replaces `<file>`; `--checklists` or `--library` alone writes only those. `import` prints the preview and then imports; `--preview` stops after the preview. Without `--workspace`, both use `RFWT_DATABASE_URL` like the server does.
- **REST API and MCP, export only.** `GET /api/v1/templates/export` (with `?only=checklists` or `?only=library`) and the MCP tool `export_templates` return the text of a bundle of everything, for any token, as listing checklists and the library is. The API cannot edit checklists or the library, so it cannot import a bundle either.

Every export and import is written to the server log with who did it and the counts, for example "Imported a template bundle. Checklists: 1 added, 2 unchanged. Library entries: 1 different and left as it is." No name or text of an item is written there. A preview writes nothing.

## The file

JSON in UTF-8, written so that a person can read it and `git diff` shows what changed: two spaces of indent, `\n` line ends, keys always in the same order, checklists by name and library entries by title, one checklist item per line and one field of a library entry per line. Two exports of the same content differ only in the `created_at` line.

```json
{
  "format": "rfwt-templates",
  "version": 1,
  "created_at": "2027-01-01T11:35:22Z",
  "rfwt_version": "0.1.0",
  "checklists": [
    {
      "name": "Active Directory",
      "engagement_type": "Active Directory",
      "items": [
        { "ref": "AD-01", "category": "Enumeration", "title": "Domain enumeration as a standard user (users, groups, GPOs, trusts)" },
        { "ref": "AD-02", "category": "Credentials", "title": "Password policy review and password spraying" }
      ]
    }
  ],
  "library": [
    {
      "title": "Reflected cross-site scripting",
      "severity": "medium",
      "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
      "description": "User input is included in the response without ...",
      "impact": "An attacker who gets a user to open a crafted link ...",
      "remediation": "Encode output for its context ...",
      "references": [
        "https://owasp.org/www-community/attacks/xss/",
        "https://cwe.mitre.org/data/definitions/79.html"
      ]
    }
  ]
}
```

| Field | Meaning |
|---|---|
| `format` | Always `rfwt-templates`. A file with anything else is refused. |
| `version` | The format version, `1`. A file with a higher version was made by a newer RFWT and is refused with a message that says so; nothing of it is read. |
| `created_at`, `rfwt_version` | When the file was made (UTC) and by which RFWT version. Shown in the preview, never used. May be left out of a file written by hand. |
| `checklists` | Each with `name`, `engagement_type` and `items` in the checklist's order; each item with `ref`, `category` and `title`. |
| `library` | Each with `title` and `severity` (`info`, `low`, `medium`, `high` or `critical`), and optionally `cvss_vector`, `description`, `impact`, `remediation` and `references` (a list, one reference each). |

A bundle holds no user name, no engagement data and no id of any database. A library entry has exactly the fields above: it carries no CWE, ATT&CK or OWASP ids, because the library does not store them (they are set on findings).

**What identifies an item.** A checklist is known by its name, an item by its ref within its checklist, a library entry by its title, without regard to ASCII capitals. These are the keys RFWT already keeps unique. There is no other id in the file, so an item that was renamed is a new item to an import.

**Unknown fields are refused**, in every object, and so are fields of the wrong type. RFWT does not drop a field without saying so: the sender would believe it was imported.

## Import

An import starts with a preview and changes nothing until you confirm. For each checklist and library entry in the file the preview says one of:

- **new**: nothing here has its name;
- **the same here**: every field is equal;
- **different**, and in which fields. For a checklist: `name (capitals)`, `engagement type`, how many items are only in the file, only here, or have other text, and whether the order of the items differs. For a library entry: `title (capitals)`, `severity`, `score vector`, `description`, `impact`, `remediation`, `references`.

New items are always added. For the items that differ you choose once per import:

| Choice | What happens to an item that differs |
|---|---|
| **Keep mine** (the default) | Nothing. What is here stays as it is. |
| **Take the file's** | Its text here becomes the file's. A checklist gets the file's name, type and list of items, so items that are only here leave that checklist; the preview counts them first. |
| **Keep both** | What is here stays, and the file's is added next to it as "Name (imported)". If that name is taken, "Name (imported 2)", and so on. |

What an import never does:

- It never deletes a checklist or a library entry. What the file does not mention is left alone.
- It never changes an engagement. See below.
- It never does anything twice. Importing the same file again changes nothing, whichever choice is made: after "Take the file's" everything is the same here, and "Keep both" finds the copy it made before and adds no second one.

The whole import is one transaction: it is applied completely or not at all.

### Engagements

An engagement's checklist is its own copy of the items, made when the checklist was added to it, with the name the checklist had then. A finding started from a library entry is its own copy of the text. Neither points back at the template. An import writes only the checklist templates and the library, so no import can change the items, results, notes or comments of an engagement's checklist, or the text of a finding.

When an import updates a checklist that engagements already use, those engagements keep what they have. A PM who wants the new items chooses "Add checklist" on the engagement's Checklist page: it adds the items whose refs the engagement does not have yet, and leaves the existing ones, their text and their results as they are.

## A bundle is untrusted input

A bundle comes from outside, so it is read with limits and with the rules the forms apply. A file that breaks one is refused as a whole, with a message that names the item.

- **Size:** 4 MB.
- **Counts:** 200 checklists, 500 items in a checklist, 2,000 library entries.
- **Checklists:** name up to 120 bytes and type up to 100, both required; at least one item; ref up to 40 characters, category up to 100, title up to 300, none empty; a ref once per checklist; a name once per bundle.
- **Library entries:** title required, up to 300 bytes, once per bundle; a known severity; a score vector that is empty or valid (CVSS 3.x or 4.0, or one of the other vectors the finding form takes), stored in its canonical form; description up to 100,000 bytes, impact and remediation up to 50,000 each, references up to 10,000 in all, each on one line.
- Names, types, refs, categories, titles and references are trimmed, as the forms trim them.
- **Text stays text.** RFWT shows checklist and library text as plain text everywhere; it renders no HTML or Markdown from them. Text from a bundle that looks like markup is shown as typed.
