-- Redacted copies of text evidence. The evidence row and its SHA-256 are never
-- changed: a redaction is a derived copy with the redacted text, the hash of
-- the original it was made from, who made it and when, and which regions were
-- removed (offsets into the original, never the removed text itself).
-- One redaction per piece of evidence; making it again replaces it.
CREATE TABLE evidence_redactions (
    id              INTEGER PRIMARY KEY,
    evidence_id     INTEGER NOT NULL UNIQUE REFERENCES evidence (id) ON DELETE CASCADE,
    uuid            TEXT,
    body            TEXT    NOT NULL,            -- redacted request, or tool output
    body2           TEXT    NOT NULL DEFAULT '', -- redacted response
    original_sha256 TEXT    NOT NULL,            -- evidence.sha256 when this was made
    redacted_sha256 TEXT    NOT NULL,
    spans           TEXT    NOT NULL DEFAULT '[]', -- JSON: [{part, start, end, rule}]
    created_by      INTEGER NOT NULL REFERENCES users (id),
    created_at      TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    origin_instance TEXT
);
CREATE UNIQUE INDEX evidence_redactions_by_uuid ON evidence_redactions (uuid);
CREATE TRIGGER evidence_redactions_uuid AFTER INSERT ON evidence_redactions WHEN NEW.uuid IS NULL
BEGIN
    UPDATE evidence_redactions SET uuid = lower(hex(randomblob(4))) || '-' || lower(hex(randomblob(2))) || '-4' || substr(lower(hex(randomblob(2))), 2) || '-' || substr('89ab', 1 + (abs(random()) % 4), 1) || substr(lower(hex(randomblob(2))), 2) || '-' || lower(hex(randomblob(6))) WHERE rowid = NEW.rowid;
END;
