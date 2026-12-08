-- What testing left on targets (accounts, files, persistence), so it can all be
-- removed, or handed to the client, before the engagement ends.
CREATE TABLE cleanup_items (
    id            INTEGER PRIMARY KEY,
    engagement_id INTEGER NOT NULL REFERENCES engagements (id) ON DELETE CASCADE,
    uuid          TEXT,
    kind          TEXT    NOT NULL CHECK (kind IN ('account', 'file', 'persistence', 'other')),
    location      TEXT    NOT NULL, -- host or system it is on
    detail        TEXT    NOT NULL, -- what it is: user name, path, task name
    status        TEXT    NOT NULL DEFAULT 'present'
                          CHECK (status IN ('present', 'removed', 'left')),
    note          TEXT    NOT NULL DEFAULT '',
    added_by      TEXT    NOT NULL, -- display name at the time
    created_at    TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    updated_at    TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    origin_instance TEXT
);
CREATE INDEX cleanup_by_engagement ON cleanup_items (engagement_id);
CREATE UNIQUE INDEX cleanup_by_uuid ON cleanup_items (uuid);
CREATE TRIGGER cleanup_uuid AFTER INSERT ON cleanup_items WHEN NEW.uuid IS NULL
BEGIN
    UPDATE cleanup_items SET uuid = lower(hex(randomblob(4))) || '-' || lower(hex(randomblob(2))) || '-4' || substr(lower(hex(randomblob(2))), 2) || '-' || substr('89ab', 1 + (abs(random()) % 4), 1) || substr(lower(hex(randomblob(2))), 2) || '-' || lower(hex(randomblob(6))) WHERE rowid = NEW.rowid;
END;
