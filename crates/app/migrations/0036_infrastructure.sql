-- The red team's own infrastructure for an engagement (docs/roadmap.md,
-- phase 5): redirectors, domains, C2 servers and implants, each with a
-- status. Same shape as the asset inventory (0027): one row per item, owned
-- by the RFWT that made it (origin_instance NULL: this one).
--
-- One small set of statuses fits every kind:
--   planned  set up or built, not in use yet
--   active   in use
--   burned   found or blocked by the defenders; must not be used again
--   retired  taken down or no longer used, without having been found
--
-- Only the current status is kept here. Every change of it is written to
-- the engagement's activity log with the old and the new value.
--
-- An implant can name the asset it runs on. The asset going away leaves the
-- implant in the list without it.
CREATE TABLE infrastructure (
    id            INTEGER PRIMARY KEY,
    engagement_id INTEGER NOT NULL REFERENCES engagements (id) ON DELETE CASCADE,
    uuid          TEXT,
    kind          TEXT    NOT NULL
                          CHECK (kind IN ('redirector', 'domain', 'c2_server', 'implant', 'other')),
    name          TEXT    NOT NULL,
    address       TEXT    NOT NULL DEFAULT '', -- host, IP, domain or implant id
    status        TEXT    NOT NULL DEFAULT 'planned'
                          CHECK (status IN ('planned', 'active', 'burned', 'retired')),
    notes         TEXT    NOT NULL DEFAULT '',
    asset_id      INTEGER REFERENCES assets (id) ON DELETE SET NULL,
    added_by      TEXT    NOT NULL, -- display name at the time
    created_at    TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    updated_at    TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    origin_instance TEXT
);
CREATE INDEX infrastructure_by_engagement ON infrastructure (engagement_id);
CREATE INDEX infrastructure_by_asset ON infrastructure (asset_id);
CREATE UNIQUE INDEX infrastructure_by_uuid ON infrastructure (uuid);
CREATE TRIGGER infrastructure_uuid AFTER INSERT ON infrastructure WHEN NEW.uuid IS NULL
BEGIN
    UPDATE infrastructure SET uuid = lower(hex(randomblob(4))) || '-' || lower(hex(randomblob(2))) || '-4' || substr(lower(hex(randomblob(2))), 2) || '-' || substr('89ab', 1 + (abs(random()) % 4), 1) || substr(lower(hex(randomblob(2))), 2) || '-' || lower(hex(randomblob(6))) WHERE rowid = NEW.rowid;
END;
