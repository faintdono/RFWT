-- Evidence can be any file (pcap, HAR, Burp XML, zip, recording), not only a
-- screenshot. SQLite cannot widen a CHECK in place, so the table is rebuilt.
-- Dropping it would cascade into evidence_links, so those are staged first.
CREATE TABLE evidence_links_stage AS SELECT * FROM evidence_links;

CREATE TABLE evidence_new (
    id            INTEGER PRIMARY KEY,
    engagement_id INTEGER NOT NULL REFERENCES engagements (id) ON DELETE CASCADE,
    kind          TEXT    NOT NULL CHECK (kind IN ('http', 'output', 'screenshot', 'file')),
    title         TEXT    NOT NULL,
    body          TEXT    NOT NULL DEFAULT '', -- request, or tool output
    body2         TEXT    NOT NULL DEFAULT '', -- response
    file_name     TEXT,                        -- server-generated name in the files directory
    original_name TEXT,                        -- shown to users only, never used as a path
    mime          TEXT,
    sha256        TEXT    NOT NULL,
    created_by    INTEGER NOT NULL REFERENCES users (id),
    created_at    TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%d %H:%M', 'now')),
    uuid          TEXT,
    origin_instance TEXT
);

INSERT INTO evidence_new
SELECT id, engagement_id, kind, title, body, body2, file_name, original_name, mime, sha256,
       created_by, created_at, uuid, origin_instance
FROM evidence;

DROP TABLE evidence;
ALTER TABLE evidence_new RENAME TO evidence;

CREATE INDEX evidence_by_engagement ON evidence (engagement_id);
CREATE INDEX evidence_by_hash ON evidence (engagement_id, sha256);
CREATE UNIQUE INDEX evidence_by_uuid ON evidence (uuid);
CREATE TRIGGER evidence_uuid AFTER INSERT ON evidence WHEN NEW.uuid IS NULL
BEGIN
    UPDATE evidence SET uuid = lower(hex(randomblob(4))) || '-' || lower(hex(randomblob(2))) || '-4' || substr(lower(hex(randomblob(2))), 2) || '-' || substr('89ab', 1 + (abs(random()) % 4), 1) || substr(lower(hex(randomblob(2))), 2) || '-' || lower(hex(randomblob(6))) WHERE rowid = NEW.rowid;
END;

INSERT OR IGNORE INTO evidence_links
    (id, evidence_id, finding_id, checklist_item_id, created_by, created_at, uuid, origin_instance)
SELECT id, evidence_id, finding_id, checklist_item_id, created_by, created_at, uuid, origin_instance
FROM evidence_links_stage;
DROP TABLE evidence_links_stage;
