-- Redacted copies of screenshots (docs/roadmap.md, phase 3). Text evidence
-- already has them (0025). For a screenshot the copy is a second image file
-- with boxes drawn over what must not be seen: the original file and its
-- SHA-256 stay as they are, and `redacted_sha256` is the hash of the copy.
-- `regions` lists the boxes in the original's pixels (JSON: [{x, y, w, h}]);
-- `body` and `spans` stay empty for these rows.
ALTER TABLE evidence_redactions ADD COLUMN file_name TEXT;
ALTER TABLE evidence_redactions ADD COLUMN mime TEXT;
ALTER TABLE evidence_redactions ADD COLUMN regions TEXT NOT NULL DEFAULT '[]';

-- A redaction goes away in many ways: removed by hand, replaced, deleted
-- with its evidence or engagement, or taken away by a handoff file. Each way
-- ends in a row leaving this table or changing its file, so the file's name
-- is noted here and the application removes the file afterwards.
CREATE TABLE redaction_files_to_remove (
    file_name TEXT PRIMARY KEY
) WITHOUT ROWID;
CREATE TRIGGER redaction_file_dropped AFTER DELETE ON evidence_redactions
WHEN OLD.file_name IS NOT NULL
BEGIN
    INSERT OR IGNORE INTO redaction_files_to_remove (file_name) VALUES (OLD.file_name);
END;
CREATE TRIGGER redaction_file_replaced AFTER UPDATE OF file_name ON evidence_redactions
WHEN OLD.file_name IS NOT NULL AND OLD.file_name IS NOT NEW.file_name
BEGIN
    INSERT OR IGNORE INTO redaction_files_to_remove (file_name) VALUES (OLD.file_name);
END;
