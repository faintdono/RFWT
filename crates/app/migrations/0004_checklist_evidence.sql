-- Evidence can now prove a checklist item directly (for example a "No issue"
-- result) as well as a finding. Each row belongs to exactly one of them.
-- SQLite cannot change a column's constraints in place, so the table is rebuilt.

CREATE TABLE evidence_new (
    id                INTEGER PRIMARY KEY,
    finding_id        INTEGER REFERENCES findings (id) ON DELETE CASCADE,
    checklist_item_id INTEGER REFERENCES checklist_items (id) ON DELETE CASCADE,
    kind              TEXT    NOT NULL CHECK (kind IN ('http', 'output', 'screenshot')),
    title             TEXT    NOT NULL,
    body              TEXT    NOT NULL DEFAULT '', -- request, or tool output
    body2             TEXT    NOT NULL DEFAULT '', -- response
    file_name         TEXT,                        -- server-generated name in the files directory
    original_name     TEXT,                        -- shown to users only, never used as a path
    mime              TEXT,
    sha256            TEXT    NOT NULL,
    created_by        INTEGER NOT NULL REFERENCES users (id),
    created_at        TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%d %H:%M', 'now')),
    CHECK ((finding_id IS NULL) <> (checklist_item_id IS NULL))
);

INSERT INTO evidence_new (id, finding_id, kind, title, body, body2, file_name, original_name, mime,
                          sha256, created_by, created_at)
SELECT id, finding_id, kind, title, body, body2, file_name, original_name, mime,
       sha256, created_by, created_at
FROM evidence;

DROP TABLE evidence;
ALTER TABLE evidence_new RENAME TO evidence;

CREATE INDEX evidence_by_finding ON evidence (finding_id);
CREATE INDEX evidence_by_checklist_item ON evidence (checklist_item_id);
