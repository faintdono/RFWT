-- Stable identity for moving engagements between RFWT instances
-- (docs/offline-field-mode-design.md, Phase 1). Additive only: integer ids,
-- URLs and the REST/MCP API are unchanged; UUIDs are an extra column that
-- engagement packages will use.

-- 1. UUIDs (random, version 4) on everything an engagement package carries.
--    New rows get one from a trigger, so no insert statement has to change.

ALTER TABLE users ADD COLUMN uuid TEXT;
UPDATE users SET uuid = lower(hex(randomblob(4))) || '-' || lower(hex(randomblob(2))) || '-4' || substr(lower(hex(randomblob(2))), 2) || '-' || substr('89ab', 1 + (abs(random()) % 4), 1) || substr(lower(hex(randomblob(2))), 2) || '-' || lower(hex(randomblob(6)));
CREATE UNIQUE INDEX users_by_uuid ON users (uuid);
CREATE TRIGGER users_uuid AFTER INSERT ON users WHEN NEW.uuid IS NULL
BEGIN
    UPDATE users SET uuid = lower(hex(randomblob(4))) || '-' || lower(hex(randomblob(2))) || '-4' || substr(lower(hex(randomblob(2))), 2) || '-' || substr('89ab', 1 + (abs(random()) % 4), 1) || substr(lower(hex(randomblob(2))), 2) || '-' || lower(hex(randomblob(6))) WHERE rowid = NEW.rowid;
END;

ALTER TABLE engagements ADD COLUMN uuid TEXT;
UPDATE engagements SET uuid = lower(hex(randomblob(4))) || '-' || lower(hex(randomblob(2))) || '-4' || substr(lower(hex(randomblob(2))), 2) || '-' || substr('89ab', 1 + (abs(random()) % 4), 1) || substr(lower(hex(randomblob(2))), 2) || '-' || lower(hex(randomblob(6)));
CREATE UNIQUE INDEX engagements_by_uuid ON engagements (uuid);
CREATE TRIGGER engagements_uuid AFTER INSERT ON engagements WHEN NEW.uuid IS NULL
BEGIN
    UPDATE engagements SET uuid = lower(hex(randomblob(4))) || '-' || lower(hex(randomblob(2))) || '-4' || substr(lower(hex(randomblob(2))), 2) || '-' || substr('89ab', 1 + (abs(random()) % 4), 1) || substr(lower(hex(randomblob(2))), 2) || '-' || lower(hex(randomblob(6))) WHERE rowid = NEW.rowid;
END;

ALTER TABLE findings ADD COLUMN uuid TEXT;
UPDATE findings SET uuid = lower(hex(randomblob(4))) || '-' || lower(hex(randomblob(2))) || '-4' || substr(lower(hex(randomblob(2))), 2) || '-' || substr('89ab', 1 + (abs(random()) % 4), 1) || substr(lower(hex(randomblob(2))), 2) || '-' || lower(hex(randomblob(6)));
CREATE UNIQUE INDEX findings_by_uuid ON findings (uuid);
CREATE TRIGGER findings_uuid AFTER INSERT ON findings WHEN NEW.uuid IS NULL
BEGIN
    UPDATE findings SET uuid = lower(hex(randomblob(4))) || '-' || lower(hex(randomblob(2))) || '-4' || substr(lower(hex(randomblob(2))), 2) || '-' || substr('89ab', 1 + (abs(random()) % 4), 1) || substr(lower(hex(randomblob(2))), 2) || '-' || lower(hex(randomblob(6))) WHERE rowid = NEW.rowid;
END;

ALTER TABLE evidence ADD COLUMN uuid TEXT;
UPDATE evidence SET uuid = lower(hex(randomblob(4))) || '-' || lower(hex(randomblob(2))) || '-4' || substr(lower(hex(randomblob(2))), 2) || '-' || substr('89ab', 1 + (abs(random()) % 4), 1) || substr(lower(hex(randomblob(2))), 2) || '-' || lower(hex(randomblob(6)));
CREATE UNIQUE INDEX evidence_by_uuid ON evidence (uuid);
CREATE TRIGGER evidence_uuid AFTER INSERT ON evidence WHEN NEW.uuid IS NULL
BEGIN
    UPDATE evidence SET uuid = lower(hex(randomblob(4))) || '-' || lower(hex(randomblob(2))) || '-4' || substr(lower(hex(randomblob(2))), 2) || '-' || substr('89ab', 1 + (abs(random()) % 4), 1) || substr(lower(hex(randomblob(2))), 2) || '-' || lower(hex(randomblob(6))) WHERE rowid = NEW.rowid;
END;

ALTER TABLE evidence_links ADD COLUMN uuid TEXT;
UPDATE evidence_links SET uuid = lower(hex(randomblob(4))) || '-' || lower(hex(randomblob(2))) || '-4' || substr(lower(hex(randomblob(2))), 2) || '-' || substr('89ab', 1 + (abs(random()) % 4), 1) || substr(lower(hex(randomblob(2))), 2) || '-' || lower(hex(randomblob(6)));
CREATE UNIQUE INDEX evidence_links_by_uuid ON evidence_links (uuid);
CREATE TRIGGER evidence_links_uuid AFTER INSERT ON evidence_links WHEN NEW.uuid IS NULL
BEGIN
    UPDATE evidence_links SET uuid = lower(hex(randomblob(4))) || '-' || lower(hex(randomblob(2))) || '-4' || substr(lower(hex(randomblob(2))), 2) || '-' || substr('89ab', 1 + (abs(random()) % 4), 1) || substr(lower(hex(randomblob(2))), 2) || '-' || lower(hex(randomblob(6))) WHERE rowid = NEW.rowid;
END;

ALTER TABLE checklist_items ADD COLUMN uuid TEXT;
UPDATE checklist_items SET uuid = lower(hex(randomblob(4))) || '-' || lower(hex(randomblob(2))) || '-4' || substr(lower(hex(randomblob(2))), 2) || '-' || substr('89ab', 1 + (abs(random()) % 4), 1) || substr(lower(hex(randomblob(2))), 2) || '-' || lower(hex(randomblob(6)));
CREATE UNIQUE INDEX checklist_items_by_uuid ON checklist_items (uuid);
CREATE TRIGGER checklist_items_uuid AFTER INSERT ON checklist_items WHEN NEW.uuid IS NULL
BEGIN
    UPDATE checklist_items SET uuid = lower(hex(randomblob(4))) || '-' || lower(hex(randomblob(2))) || '-4' || substr(lower(hex(randomblob(2))), 2) || '-' || substr('89ab', 1 + (abs(random()) % 4), 1) || substr(lower(hex(randomblob(2))), 2) || '-' || lower(hex(randomblob(6))) WHERE rowid = NEW.rowid;
END;

ALTER TABLE checklist_comments ADD COLUMN uuid TEXT;
UPDATE checklist_comments SET uuid = lower(hex(randomblob(4))) || '-' || lower(hex(randomblob(2))) || '-4' || substr(lower(hex(randomblob(2))), 2) || '-' || substr('89ab', 1 + (abs(random()) % 4), 1) || substr(lower(hex(randomblob(2))), 2) || '-' || lower(hex(randomblob(6)));
CREATE UNIQUE INDEX checklist_comments_by_uuid ON checklist_comments (uuid);
CREATE TRIGGER checklist_comments_uuid AFTER INSERT ON checklist_comments WHEN NEW.uuid IS NULL
BEGIN
    UPDATE checklist_comments SET uuid = lower(hex(randomblob(4))) || '-' || lower(hex(randomblob(2))) || '-4' || substr(lower(hex(randomblob(2))), 2) || '-' || substr('89ab', 1 + (abs(random()) % 4), 1) || substr(lower(hex(randomblob(2))), 2) || '-' || lower(hex(randomblob(6))) WHERE rowid = NEW.rowid;
END;

ALTER TABLE oplog_entries ADD COLUMN uuid TEXT;
UPDATE oplog_entries SET uuid = lower(hex(randomblob(4))) || '-' || lower(hex(randomblob(2))) || '-4' || substr(lower(hex(randomblob(2))), 2) || '-' || substr('89ab', 1 + (abs(random()) % 4), 1) || substr(lower(hex(randomblob(2))), 2) || '-' || lower(hex(randomblob(6)));
CREATE UNIQUE INDEX oplog_entries_by_uuid ON oplog_entries (uuid);
CREATE TRIGGER oplog_entries_uuid AFTER INSERT ON oplog_entries WHEN NEW.uuid IS NULL
BEGIN
    UPDATE oplog_entries SET uuid = lower(hex(randomblob(4))) || '-' || lower(hex(randomblob(2))) || '-4' || substr(lower(hex(randomblob(2))), 2) || '-' || substr('89ab', 1 + (abs(random()) % 4), 1) || substr(lower(hex(randomblob(2))), 2) || '-' || lower(hex(randomblob(6))) WHERE rowid = NEW.rowid;
END;

ALTER TABLE finding_templates ADD COLUMN uuid TEXT;
UPDATE finding_templates SET uuid = lower(hex(randomblob(4))) || '-' || lower(hex(randomblob(2))) || '-4' || substr(lower(hex(randomblob(2))), 2) || '-' || substr('89ab', 1 + (abs(random()) % 4), 1) || substr(lower(hex(randomblob(2))), 2) || '-' || lower(hex(randomblob(6)));
CREATE UNIQUE INDEX finding_templates_by_uuid ON finding_templates (uuid);
CREATE TRIGGER finding_templates_uuid AFTER INSERT ON finding_templates WHEN NEW.uuid IS NULL
BEGIN
    UPDATE finding_templates SET uuid = lower(hex(randomblob(4))) || '-' || lower(hex(randomblob(2))) || '-4' || substr(lower(hex(randomblob(2))), 2) || '-' || substr('89ab', 1 + (abs(random()) % 4), 1) || substr(lower(hex(randomblob(2))), 2) || '-' || lower(hex(randomblob(6))) WHERE rowid = NEW.rowid;
END;

ALTER TABLE engagement_field_defs ADD COLUMN uuid TEXT;
UPDATE engagement_field_defs SET uuid = lower(hex(randomblob(4))) || '-' || lower(hex(randomblob(2))) || '-4' || substr(lower(hex(randomblob(2))), 2) || '-' || substr('89ab', 1 + (abs(random()) % 4), 1) || substr(lower(hex(randomblob(2))), 2) || '-' || lower(hex(randomblob(6)));
CREATE UNIQUE INDEX engagement_field_defs_by_uuid ON engagement_field_defs (uuid);
CREATE TRIGGER engagement_field_defs_uuid AFTER INSERT ON engagement_field_defs WHEN NEW.uuid IS NULL
BEGIN
    UPDATE engagement_field_defs SET uuid = lower(hex(randomblob(4))) || '-' || lower(hex(randomblob(2))) || '-4' || substr(lower(hex(randomblob(2))), 2) || '-' || substr('89ab', 1 + (abs(random()) % 4), 1) || substr(lower(hex(randomblob(2))), 2) || '-' || lower(hex(randomblob(6))) WHERE rowid = NEW.rowid;
END;

-- 2. This instance's identity: an Ed25519 key pair, created by the
--    application on first start. `id` is derived from the public key. The
--    private key lives in the database, so a server keeps the single
--    "database + files folder" backup model; whoever can read the database
--    can already read and change everything the key signs.
CREATE TABLE instance (
    singleton   INTEGER PRIMARY KEY CHECK (singleton = 1),
    id          TEXT    NOT NULL,
    public_key  BLOB    NOT NULL,
    private_key BLOB    NOT NULL,
    created_at  TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);

-- 3. Hash-chained activity log. Each instance keeps one chain per
--    engagement: `lseq` counts 1, 2, 3...; `hash` covers the entry and the
--    previous entry's hash. Rows written before this migration are sealed
--    into the chain by the application on its next start.
ALTER TABLE activity ADD COLUMN uuid        TEXT;
ALTER TABLE activity ADD COLUMN instance_id TEXT;
ALTER TABLE activity ADD COLUMN lseq        INTEGER;
ALTER TABLE activity ADD COLUMN prev_hash   TEXT;
ALTER TABLE activity ADD COLUMN hash        TEXT;

DROP TRIGGER activity_is_append_only_update;
UPDATE activity SET uuid = lower(hex(randomblob(4))) || '-' || lower(hex(randomblob(2))) || '-4' || substr(lower(hex(randomblob(2))), 2) || '-' || substr('89ab', 1 + (abs(random()) % 4), 1) || substr(lower(hex(randomblob(2))), 2) || '-' || lower(hex(randomblob(6)));

CREATE UNIQUE INDEX activity_by_uuid ON activity (uuid);
CREATE UNIQUE INDEX activity_chain ON activity (engagement_id, instance_id, lseq)
    WHERE lseq IS NOT NULL;

-- Still append-only. The one permitted update seals a legacy row: filling
-- its chain columns once, while it has no hash yet, without touching anything
-- else.
CREATE TRIGGER activity_is_append_only_update BEFORE UPDATE ON activity
WHEN OLD.hash IS NOT NULL
  OR NEW.id IS NOT OLD.id
  OR NEW.engagement_id IS NOT OLD.engagement_id
  OR NEW.user_id IS NOT OLD.user_id
  OR NEW.actor IS NOT OLD.actor
  OR NEW.action IS NOT OLD.action
  OR NEW.summary IS NOT OLD.summary
  OR NEW.at IS NOT OLD.at
  OR NEW.uuid IS NOT OLD.uuid
BEGIN
    SELECT RAISE(ABORT, 'activity log is append-only');
END;
