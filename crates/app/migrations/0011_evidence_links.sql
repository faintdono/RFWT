-- Evidence belongs to the engagement and is linked to the findings and
-- checklist items it proves. One tool output can now back a checklist result
-- and the finding it produced without being stored twice.
--
-- Evidence always keeps at least one link: the application deletes a piece
-- of evidence when its last link goes (see backend::evidence::prune).

CREATE TABLE evidence_new (
    id            INTEGER PRIMARY KEY,
    engagement_id INTEGER NOT NULL REFERENCES engagements (id) ON DELETE CASCADE,
    kind          TEXT    NOT NULL CHECK (kind IN ('http', 'output', 'screenshot')),
    title         TEXT    NOT NULL,
    body          TEXT    NOT NULL DEFAULT '', -- request, or tool output
    body2         TEXT    NOT NULL DEFAULT '', -- response
    file_name     TEXT,                        -- server-generated name in the files directory
    original_name TEXT,                        -- shown to users only, never used as a path
    mime          TEXT,
    sha256        TEXT    NOT NULL,
    created_by    INTEGER NOT NULL REFERENCES users (id),
    created_at    TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%d %H:%M', 'now'))
);

INSERT INTO evidence_new (id, engagement_id, kind, title, body, body2, file_name, original_name,
                          mime, sha256, created_by, created_at)
SELECT v.id,
       COALESCE((SELECT engagement_id FROM findings WHERE id = v.finding_id),
                (SELECT engagement_id FROM checklist_items WHERE id = v.checklist_item_id)),
       v.kind, v.title, v.body, v.body2, v.file_name, v.original_name, v.mime, v.sha256,
       v.created_by, v.created_at
FROM evidence v;

-- The old owner columns become links. Staged without foreign keys, so that
-- dropping the old table cannot cascade into them.
CREATE TABLE evidence_links_stage AS
SELECT id AS evidence_id, finding_id, checklist_item_id, created_by, created_at FROM evidence;

DROP TABLE evidence;
ALTER TABLE evidence_new RENAME TO evidence;
CREATE INDEX evidence_by_engagement ON evidence (engagement_id);
CREATE INDEX evidence_by_hash ON evidence (engagement_id, sha256);

CREATE TABLE evidence_links (
    id                INTEGER PRIMARY KEY,
    evidence_id       INTEGER NOT NULL REFERENCES evidence (id) ON DELETE CASCADE,
    finding_id        INTEGER REFERENCES findings (id) ON DELETE CASCADE,
    checklist_item_id INTEGER REFERENCES checklist_items (id) ON DELETE CASCADE,
    created_by        INTEGER REFERENCES users (id) ON DELETE SET NULL,
    created_at        TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%d %H:%M', 'now')),
    CHECK ((finding_id IS NULL) <> (checklist_item_id IS NULL)),
    UNIQUE (evidence_id, finding_id),
    UNIQUE (evidence_id, checklist_item_id)
);
CREATE INDEX evidence_links_by_finding ON evidence_links (finding_id);
CREATE INDEX evidence_links_by_checklist_item ON evidence_links (checklist_item_id);

INSERT INTO evidence_links (evidence_id, finding_id, checklist_item_id, created_by, created_at)
SELECT evidence_id, finding_id, checklist_item_id, created_by, created_at FROM evidence_links_stage;
DROP TABLE evidence_links_stage;

-- Before this migration the same output was often saved twice (once on the
-- checklist item, once on the finding). Identical text evidence is merged
-- into its oldest copy, which takes over every link. Screenshots are left
-- alone so no stored file is orphaned.
CREATE TABLE evidence_keep AS
SELECT v.id AS id, (SELECT MIN(o.id) FROM evidence o
                    WHERE o.engagement_id = v.engagement_id AND o.kind = v.kind
                      AND o.sha256 = v.sha256) AS keep_id
FROM evidence v
WHERE v.kind <> 'screenshot';

INSERT OR IGNORE INTO evidence_links (evidence_id, finding_id, checklist_item_id, created_by, created_at)
SELECT k.keep_id, l.finding_id, l.checklist_item_id, l.created_by, l.created_at
FROM evidence_links l JOIN evidence_keep k ON k.id = l.evidence_id
WHERE k.id <> k.keep_id;

DELETE FROM evidence WHERE id IN (SELECT id FROM evidence_keep WHERE id <> keep_id);
DROP TABLE evidence_keep;
