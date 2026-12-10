-- Hosts, services and applications the team touches. Which findings and log
-- entries mention an asset is worked out from their text when read; only the
-- links a person made between findings and assets are stored.
CREATE TABLE assets (
    id            INTEGER PRIMARY KEY,
    engagement_id INTEGER NOT NULL REFERENCES engagements (id) ON DELETE CASCADE,
    uuid          TEXT,
    name          TEXT    NOT NULL,
    kind          TEXT    NOT NULL
                          CHECK (kind IN ('host', 'web_app', 'service', 'account_domain', 'other')),
    addresses     TEXT    NOT NULL DEFAULT '', -- IPs, host names, URLs: one per line
    notes         TEXT    NOT NULL DEFAULT '',
    added_by      TEXT    NOT NULL, -- display name at the time
    created_at    TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    updated_at    TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    origin_instance TEXT
);
CREATE INDEX assets_by_engagement ON assets (engagement_id);
CREATE UNIQUE INDEX assets_by_uuid ON assets (uuid);
CREATE TRIGGER assets_uuid AFTER INSERT ON assets WHEN NEW.uuid IS NULL
BEGIN
    UPDATE assets SET uuid = lower(hex(randomblob(4))) || '-' || lower(hex(randomblob(2))) || '-4' || substr(lower(hex(randomblob(2))), 2) || '-' || substr('89ab', 1 + (abs(random()) % 4), 1) || substr(lower(hex(randomblob(2))), 2) || '-' || lower(hex(randomblob(6))) WHERE rowid = NEW.rowid;
END;

CREATE TABLE finding_assets (
    finding_id    INTEGER NOT NULL REFERENCES findings (id) ON DELETE CASCADE,
    asset_id      INTEGER NOT NULL REFERENCES assets (id) ON DELETE CASCADE,
    origin_instance TEXT, -- NULL: made on this RFWT
    PRIMARY KEY (finding_id, asset_id)
);
CREATE INDEX finding_assets_by_asset ON finding_assets (asset_id);

-- A deleted finding keeps the assets it was linked to (by uuid) in its saved
-- copy, so restoring it can link them again while they still exist. This
-- runs inside the finding_kept trigger of migration 0020, which fires before
-- the finding and its links are removed.
CREATE TRIGGER finding_assets_kept AFTER INSERT ON deleted_items WHEN NEW.kind = 'finding'
BEGIN
    UPDATE deleted_items
    SET data = json_set(data, '$.assets', json((
        SELECT json_group_array(a.uuid)
        FROM findings f
        JOIN finding_assets l ON l.finding_id = f.id
        JOIN assets a ON a.id = l.asset_id
        WHERE f.uuid = NEW.uuid AND f.engagement_id = NEW.engagement_id)))
    WHERE id = NEW.id;
END;
