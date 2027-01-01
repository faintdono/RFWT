-- Loose ends of the credential store, of image redaction and of two-step
-- sign-in (docs/roadmap.md).

-- A credential can name the one piece of evidence or the one operation log
-- entry it was found in, beside the free text. At most one of the two is
-- set. The evidence or the entry going away leaves the credential in the
-- list without the link.
ALTER TABLE credentials ADD COLUMN found_evidence_id INTEGER
    REFERENCES evidence (id) ON DELETE SET NULL;
ALTER TABLE credentials ADD COLUMN found_oplog_id INTEGER
    REFERENCES oplog_entries (id) ON DELETE SET NULL
    CHECK (found_oplog_id IS NULL OR found_evidence_id IS NULL);
CREATE INDEX credentials_by_found_evidence ON credentials (found_evidence_id);
CREATE INDEX credentials_by_found_oplog ON credentials (found_oplog_id);

-- Whether the redacted copy of a screenshot is its original with the boxes
-- painted. Checking costs decoding both images, so the answer is kept:
--   NULL  not checked yet
--   ok    the copy is the original with the boxes painted
--   old   it is not: the copy was drawn by a browser, before the server made
--         the copies itself
-- The answer is for the copy whose hash is in copy_check_sha256. A copy that
-- was replaced since (redacted_sha256 differs) counts as not checked.
ALTER TABLE evidence_redactions ADD COLUMN copy_check TEXT
    CHECK (copy_check IS NULL OR copy_check IN ('ok', 'old'));
ALTER TABLE evidence_redactions ADD COLUMN copy_check_sha256 TEXT;

-- Recovery codes for two-step sign-in were 40 bits at first and are 80 bits
-- now. Only a hash is stored, so the length cannot be read from a row: the
-- code that makes 80-bit codes sets this to 1, and every row from before
-- keeps 0.
ALTER TABLE recovery_codes ADD COLUMN strong INTEGER NOT NULL DEFAULT 0;
