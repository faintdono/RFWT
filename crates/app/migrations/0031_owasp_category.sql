-- OWASP categories on findings (docs/roadmap.md, phase 4): the Top 10 of
-- 2021 and 2025 and the API Security Top 10 of 2023, as a third kind beside
-- CWE and ATT&CK in finding_weaknesses. SQLite cannot change a CHECK, so the
-- table is made again with the wider one and its rows are copied over.
-- Nothing else changes: same columns, same ids, same index.
--
-- The trigger that keeps a deleted finding's ids reads this table, and SQLite
-- refuses the rename while a trigger names a table that is missing. It is
-- dropped first and made again, word for word, at the end.
DROP TRIGGER finding_weaknesses_kept;

CREATE TABLE finding_weaknesses_new (
    id              INTEGER PRIMARY KEY,
    finding_id      INTEGER NOT NULL REFERENCES findings (id) ON DELETE CASCADE,
    kind            TEXT    NOT NULL CHECK (kind IN ('cwe', 'attack', 'owasp')),
    ref_id          TEXT    NOT NULL, -- 'CWE-79', 'T1059.001' or 'A01:2021'
    origin_instance TEXT,
    UNIQUE (finding_id, kind, ref_id)
);
INSERT INTO finding_weaknesses_new (id, finding_id, kind, ref_id, origin_instance)
SELECT id, finding_id, kind, ref_id, origin_instance FROM finding_weaknesses;
DROP TABLE finding_weaknesses;
ALTER TABLE finding_weaknesses_new RENAME TO finding_weaknesses;
CREATE INDEX finding_weaknesses_by_ref ON finding_weaknesses (kind, ref_id);

CREATE TRIGGER finding_weaknesses_kept BEFORE DELETE ON findings WHEN OLD.origin_instance IS NULL
BEGIN
    INSERT OR REPLACE INTO deleted_finding_weaknesses
        (engagement_id, finding_uuid, kind, ref_id, origin_instance)
    SELECT OLD.engagement_id, OLD.uuid, kind, ref_id, origin_instance
    FROM finding_weaknesses WHERE finding_id = OLD.id;
END;
