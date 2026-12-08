-- Deleted findings and evidence are kept so a PM can restore them. Triggers
-- take the copy, so every delete path is covered. Rows owned by another RFWT
-- (arrived in a package) are not kept: their owner decides what exists.
CREATE TABLE deleted_items (
    id            INTEGER PRIMARY KEY,
    engagement_id INTEGER NOT NULL REFERENCES engagements (id) ON DELETE CASCADE,
    kind          TEXT    NOT NULL CHECK (kind IN ('finding', 'evidence')),
    uuid          TEXT    NOT NULL,
    title         TEXT    NOT NULL,
    data          TEXT    NOT NULL, -- JSON copy of the row and its links
    file_name     TEXT,             -- stays in the files directory
    deleted_at    TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);
CREATE INDEX deleted_items_by_engagement ON deleted_items (engagement_id);

CREATE TRIGGER evidence_kept BEFORE DELETE ON evidence WHEN OLD.origin_instance IS NULL
BEGIN
    INSERT INTO deleted_items (engagement_id, kind, uuid, title, data, file_name)
    VALUES (OLD.engagement_id, 'evidence', OLD.uuid, OLD.title,
        json_object(
            'kind', OLD.kind, 'title', OLD.title, 'body', OLD.body, 'body2', OLD.body2,
            'file_name', OLD.file_name, 'original_name', OLD.original_name, 'mime', OLD.mime,
            'sha256', OLD.sha256, 'created_by', OLD.created_by, 'created_at', OLD.created_at,
            'links', json((SELECT json_group_array(json_object(
                          'finding', (SELECT uuid FROM findings WHERE id = l.finding_id),
                          'item', (SELECT uuid FROM checklist_items WHERE id = l.checklist_item_id)))
                      FROM evidence_links l WHERE l.evidence_id = OLD.id))),
        OLD.file_name);
END;

CREATE TRIGGER finding_kept BEFORE DELETE ON findings WHEN OLD.origin_instance IS NULL
BEGIN
    INSERT INTO deleted_items (engagement_id, kind, uuid, title, data)
    VALUES (OLD.engagement_id, 'finding', OLD.uuid, OLD.title,
        json_object(
            'title', OLD.title, 'severity', OLD.severity, 'target', OLD.target,
            'description', OLD.description, 'checklist_ref', OLD.checklist_ref,
            'created_by', OLD.created_by, 'created_at', OLD.created_at,
            'updated_at', OLD.updated_at, 'impact', OLD.impact, 'remediation', OLD.remediation,
            'refs', OLD.refs, 'cvss_vector', OLD.cvss_vector,
            'review_state', OLD.review_state, 'review_note', OLD.review_note,
            'fix_status', OLD.fix_status, 'retest_note', OLD.retest_note,
            'retested_on', OLD.retested_on,
            'evidence', json((SELECT json_group_array(v.uuid) FROM evidence_links l
                         JOIN evidence v ON v.id = l.evidence_id WHERE l.finding_id = OLD.id))));
END;
