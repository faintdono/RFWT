-- Noting the file of a redacted copy for removal must never fail.
--
-- The three triggers that write redaction_files_to_remove used INSERT OR
-- IGNORE. SQLite lets the statement that fires a trigger override the
-- trigger's own conflict handling, and the statement that replaces a copy is
-- an upsert, so a file that was already noted made the whole save fail with a
-- UNIQUE error. That happened to a screenshot restored from the deleted items
-- and then redacted again: the restore notes the copy's file (0034), the note
-- stays until the next sweep, and replacing the copy tried to note it again.
--
-- The same rows are written as before, by a form no outer statement can turn
-- into an error.
DROP TRIGGER redaction_file_dropped;
DROP TRIGGER redaction_file_replaced;
DROP TRIGGER kept_redaction_file_dropped;

CREATE TRIGGER redaction_file_dropped AFTER DELETE ON evidence_redactions
WHEN OLD.file_name IS NOT NULL
BEGIN
    INSERT INTO redaction_files_to_remove (file_name)
    SELECT OLD.file_name
    WHERE NOT EXISTS (SELECT 1 FROM redaction_files_to_remove WHERE file_name = OLD.file_name);
END;

CREATE TRIGGER redaction_file_replaced AFTER UPDATE OF file_name ON evidence_redactions
WHEN OLD.file_name IS NOT NULL AND OLD.file_name IS NOT NEW.file_name
BEGIN
    INSERT INTO redaction_files_to_remove (file_name)
    SELECT OLD.file_name
    WHERE NOT EXISTS (SELECT 1 FROM redaction_files_to_remove WHERE file_name = OLD.file_name);
END;

CREATE TRIGGER kept_redaction_file_dropped AFTER DELETE ON deleted_items
WHEN OLD.kind = 'evidence' AND OLD.data ->> '$.redaction.file_name' IS NOT NULL
BEGIN
    INSERT INTO redaction_files_to_remove (file_name)
    SELECT OLD.data ->> '$.redaction.file_name'
    WHERE NOT EXISTS (SELECT 1 FROM redaction_files_to_remove
                      WHERE file_name = OLD.data ->> '$.redaction.file_name');
END;
