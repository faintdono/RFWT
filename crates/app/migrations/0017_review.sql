-- Returns and review (docs/offline-field-mode-design.md, Phase 4). Additive
-- only: every new column is NULL or defaulted, and nothing reads them on an
-- engagement that is never handed off.

-- The instance that owns a row, when it is not this one: set when the row
-- arrives in a package. Only the owner changes or deletes it; a package from
-- the owner replaces it, and the owner leaving it out deletes it.
ALTER TABLE findings ADD COLUMN origin_instance TEXT;
ALTER TABLE evidence ADD COLUMN origin_instance TEXT;
ALTER TABLE evidence_links ADD COLUMN origin_instance TEXT;
ALTER TABLE checklist_comments ADD COLUMN origin_instance TEXT;
ALTER TABLE oplog_entries ADD COLUMN origin_instance TEXT;

-- The PM's review of a finding. Owned by the PM's RFWT and sent to the field
-- in the next issue package; a returned change puts it back to pending.
ALTER TABLE findings ADD COLUMN review_state TEXT NOT NULL DEFAULT 'pending'
    CHECK (review_state IN ('pending', 'approved', 'changes_requested'));
ALTER TABLE findings ADD COLUMN review_note TEXT NOT NULL DEFAULT '';
