-- A deleted piece of evidence keeps its redaction in the copy migration 0020
-- takes, so a restore puts the redacted copy back in front of the original
-- (docs/roadmap.md, "Redaction survives the trash"). Until now the redaction
-- went with the evidence and a restore showed the original to everyone.
--
-- The copy is made while the evidence and its redaction still exist (the
-- evidence_kept trigger runs before the delete), and this trigger adds the
-- redaction to it, as finding_assignee_kept (0026) does for the assignee.
-- A redaction written on another RFWT is kept with its origin_instance.
CREATE TRIGGER evidence_redaction_kept AFTER INSERT ON deleted_items WHEN NEW.kind = 'evidence'
BEGIN
    UPDATE deleted_items
    SET data = json_set(data, '$.redaction',
        json((SELECT json_object(
                  'uuid', r.uuid, 'body', r.body, 'body2', r.body2,
                  'original_sha256', r.original_sha256,
                  'redacted_sha256', r.redacted_sha256, 'spans', r.spans,
                  'created_by', r.created_by, 'created_at', r.created_at,
                  'origin_instance', r.origin_instance, 'file_name', r.file_name,
                  'mime', r.mime, 'regions', r.regions)
              FROM evidence_redactions r JOIN evidence v ON v.id = r.evidence_id
              WHERE v.uuid = NEW.uuid AND v.engagement_id = NEW.engagement_id)))
    WHERE id = NEW.id
      AND EXISTS (SELECT 1 FROM evidence_redactions r JOIN evidence v ON v.id = r.evidence_id
                  WHERE v.uuid = NEW.uuid AND v.engagement_id = NEW.engagement_id);
END;

-- The redacted copy of a screenshot is a file. Deleting the evidence notes it
-- in redaction_files_to_remove (0033), and the application leaves a noted
-- file alone while a deleted item still names it. When the deleted item goes
-- (restored, removed for good, or with its engagement) the file is noted
-- again; it is removed unless a restored redaction uses it.
CREATE TRIGGER kept_redaction_file_dropped AFTER DELETE ON deleted_items
WHEN OLD.kind = 'evidence' AND OLD.data ->> '$.redaction.file_name' IS NOT NULL
BEGIN
    INSERT OR IGNORE INTO redaction_files_to_remove (file_name)
    VALUES (OLD.data ->> '$.redaction.file_name');
END;
