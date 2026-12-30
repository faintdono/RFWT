-- Evidence and operation log entries linked to an asset by a person
-- (docs/roadmap.md, phase 4). Until now only findings could be linked; for
-- evidence and log entries the mention of an asset was worked out from their
-- text. Same shape as finding_assets (0027): one row per link, owned by the
-- RFWT that made it (NULL: this one), removed with either side.
CREATE TABLE evidence_assets (
    evidence_id     INTEGER NOT NULL REFERENCES evidence (id) ON DELETE CASCADE,
    asset_id        INTEGER NOT NULL REFERENCES assets (id) ON DELETE CASCADE,
    origin_instance TEXT,
    PRIMARY KEY (evidence_id, asset_id)
);
CREATE INDEX evidence_assets_by_asset ON evidence_assets (asset_id);

CREATE TABLE oplog_assets (
    oplog_id        INTEGER NOT NULL REFERENCES oplog_entries (id) ON DELETE CASCADE,
    asset_id        INTEGER NOT NULL REFERENCES assets (id) ON DELETE CASCADE,
    origin_instance TEXT,
    PRIMARY KEY (oplog_id, asset_id)
);
CREATE INDEX oplog_assets_by_asset ON oplog_assets (asset_id);
