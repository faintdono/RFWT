-- Deleting an engagement removes its findings, evidence, files, checklists,
-- operation log and members, but keeps the engagement row as a tombstone.
-- The append-only activity log references it and must keep its rows: they
-- are the record that the engagement existed and who deleted it, and when.
ALTER TABLE engagements ADD COLUMN deleted_at TEXT;
ALTER TABLE engagements ADD COLUMN deleted_by INTEGER REFERENCES users (id) ON DELETE SET NULL;
