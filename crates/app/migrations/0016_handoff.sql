-- Offline handoff of an engagement (docs/offline-field-mode-design.md,
-- Phase 3). Both columns stay NULL for engagements that are never handed
-- off, which is every engagement on a server that does not use packages.

-- On a field copy: the instance id of the PM's RFWT that issued it. Its
-- settings and team are owned there, so they cannot be changed here.
ALTER TABLE engagements ADD COLUMN managed_by TEXT;

-- Where the handoff stands. Set to 'issued' on both sides when an issue
-- package is made or imported.
ALTER TABLE engagements ADD COLUMN handoff_state TEXT
    CHECK (handoff_state IN ('issued', 'in_review', 'returned'));
