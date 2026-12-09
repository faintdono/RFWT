-- Structured weakness and technique ids. Findings carry CWE ids and MITRE
-- ATT&CK technique ids, operation log entries carry ATT&CK technique ids. The
-- free-text findings.refs column stays as it is. New tables only: nothing is
-- added to findings or oplog_entries.
--
-- The ids are checked against the lists bundled with the application (see
-- crates/app/data) when they are written; the tables keep them as text so a
-- later list that drops an id does not break rows already saved.
-- origin_instance is the RFWT that owns the row (NULL: this one), as on the
-- other rows that travel in packages.
CREATE TABLE finding_weaknesses (
    id              INTEGER PRIMARY KEY,
    finding_id      INTEGER NOT NULL REFERENCES findings (id) ON DELETE CASCADE,
    kind            TEXT    NOT NULL CHECK (kind IN ('cwe', 'attack')),
    ref_id          TEXT    NOT NULL, -- 'CWE-79' or 'T1059.001'
    origin_instance TEXT,
    UNIQUE (finding_id, kind, ref_id)
);
CREATE INDEX finding_weaknesses_by_ref ON finding_weaknesses (kind, ref_id);

CREATE TABLE oplog_techniques (
    id              INTEGER PRIMARY KEY,
    oplog_id        INTEGER NOT NULL REFERENCES oplog_entries (id) ON DELETE CASCADE,
    technique       TEXT    NOT NULL, -- 'T1059.001'
    origin_instance TEXT,
    UNIQUE (oplog_id, technique)
);
CREATE INDEX oplog_techniques_by_technique ON oplog_techniques (technique);

-- The ids a deleted finding had, kept beside its deleted_items copy (0020) so
-- restoring the finding brings them back. Keyed by the finding's uuid, which a
-- restored finding keeps. Triggers fill it and empty it; nothing else writes it.
CREATE TABLE deleted_finding_weaknesses (
    id              INTEGER PRIMARY KEY,
    engagement_id   INTEGER NOT NULL REFERENCES engagements (id) ON DELETE CASCADE,
    finding_uuid    TEXT    NOT NULL,
    kind            TEXT    NOT NULL,
    ref_id          TEXT    NOT NULL,
    origin_instance TEXT,
    UNIQUE (finding_uuid, kind, ref_id)
);

-- Same rule as finding_kept: only findings this RFWT owns are kept.
CREATE TRIGGER finding_weaknesses_kept BEFORE DELETE ON findings WHEN OLD.origin_instance IS NULL
BEGIN
    INSERT OR REPLACE INTO deleted_finding_weaknesses
        (engagement_id, finding_uuid, kind, ref_id, origin_instance)
    SELECT OLD.engagement_id, OLD.uuid, kind, ref_id, origin_instance
    FROM finding_weaknesses WHERE finding_id = OLD.id;
END;

-- Restoring or removing the kept finding for good (or deleting its
-- engagement's kept items) also drops the saved ids.
CREATE TRIGGER finding_weaknesses_forgotten AFTER DELETE ON deleted_items WHEN OLD.kind = 'finding'
BEGIN
    DELETE FROM deleted_finding_weaknesses
    WHERE engagement_id = OLD.engagement_id AND finding_uuid = OLD.uuid;
END;
