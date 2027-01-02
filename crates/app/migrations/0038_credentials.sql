-- Credentials and other loot found during an engagement (docs/roadmap.md,
-- phase 5): account names with passwords, hashes, tokens, keys, cookies.
-- Same shape as the team's infrastructure (0036): one row per entry, owned
-- by the RFWT that made it (origin_instance NULL: this one).
--
-- The secret value is stored only sealed with the secrets key
-- (0037_secrets_sealing.sql, backend/seal.rs), so the store is offered only
-- where sealing is on. The CHECK below makes the database itself refuse a
-- plain value. A sealed value is bound to its row id, so a row is inserted
-- without its secret and gets it in the same transaction; no row is ever
-- committed without one. Everything else is plain, so lists work without
-- the key being used: what the entry is for, the account name, where it was
-- found, the status and the notes.
--
-- Statuses:
--   unknown  not tried yet, or not known to work
--   valid    worked when it was last tried
--   invalid  did not work
--   changed  the client changed or disabled it after it was found
--
-- Only the current state is kept here. Every add, change, removal and every
-- time a secret is shown or read is written to the engagement's activity
-- log, never with the secret.
--
-- An entry can name the asset it is for. The asset going away leaves the
-- entry in the list without it.
CREATE TABLE credentials (
    id            INTEGER PRIMARY KEY,
    engagement_id INTEGER NOT NULL REFERENCES engagements (id) ON DELETE CASCADE,
    uuid          TEXT,
    kind          TEXT    NOT NULL
                          CHECK (kind IN ('password', 'hash', 'token', 'key', 'other')),
    system        TEXT    NOT NULL,            -- the system or service it is for
    account       TEXT    NOT NULL DEFAULT '', -- account name; empty for a bare token or key
    secret        TEXT    CHECK (secret IS NULL OR substr(secret, 1, 10) = 'sealed:v1:'),
    found         TEXT    NOT NULL DEFAULT '', -- where it was found
    status        TEXT    NOT NULL DEFAULT 'unknown'
                          CHECK (status IN ('unknown', 'valid', 'invalid', 'changed')),
    notes         TEXT    NOT NULL DEFAULT '',
    asset_id      INTEGER REFERENCES assets (id) ON DELETE SET NULL,
    added_by      TEXT    NOT NULL, -- display name at the time
    created_at    TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    updated_at    TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    origin_instance TEXT
);
CREATE INDEX credentials_by_engagement ON credentials (engagement_id);
CREATE INDEX credentials_by_asset ON credentials (asset_id);
CREATE UNIQUE INDEX credentials_by_uuid ON credentials (uuid);
CREATE TRIGGER credentials_uuid AFTER INSERT ON credentials WHEN NEW.uuid IS NULL
BEGIN
    UPDATE credentials SET uuid = lower(hex(randomblob(4))) || '-' || lower(hex(randomblob(2))) || '-4' || substr(lower(hex(randomblob(2))), 2) || '-' || substr('89ab', 1 + (abs(random()) % 4), 1) || substr(lower(hex(randomblob(2))), 2) || '-' || lower(hex(randomblob(6))) WHERE rowid = NEW.rowid;
END;

-- An API token reads the secret of a credential only with this permission.
-- It is off for every existing token and is chosen when a token is made.
ALTER TABLE api_tokens ADD COLUMN read_secrets INTEGER NOT NULL DEFAULT 0;
