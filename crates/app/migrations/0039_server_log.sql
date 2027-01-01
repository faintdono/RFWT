-- The server log: what happens to this RFWT itself, above the engagements.
-- Accounts, groups, API tokens, the sealing of RFWT's secrets, and the
-- creation and deletion of engagements (docs/deployment.md, "Audit trail").
--
-- It has the shape of the engagement activity log (0006, 0014): append-only,
-- which the triggers below enforce, and hash-chained. There is one chain for
-- the whole log: `lseq` counts 1, 2, 3... and `hash` covers the entry and the
-- previous entry's hash. `rfwt-server verify` recomputes it.
--
-- Local to each RFWT: this table never travels in a package or an export.
--
-- The log starts empty. The application writes its first entry at the next
-- start, which says whether this RFWT was already in use, so nobody takes the
-- start of the log for the start of the RFWT.
CREATE TABLE server_log (
    id          INTEGER PRIMARY KEY,
    -- The account that did it; NULL when RFWT or the command line did. Not a
    -- foreign key: nothing that happens to an account may change this log.
    user_id     INTEGER,
    actor       TEXT    NOT NULL, -- display name at the time, "RFWT" or "Command line"
    action      TEXT    NOT NULL, -- machine-readable, e.g. account.created
    summary     TEXT    NOT NULL, -- human-readable sentence
    at          TEXT    NOT NULL, -- UTC, ISO 8601
    uuid        TEXT    NOT NULL UNIQUE,
    -- This RFWT's id when the entry was written; empty while it had none.
    instance_id TEXT    NOT NULL,
    lseq        INTEGER NOT NULL UNIQUE,
    prev_hash   TEXT    NOT NULL,
    hash        TEXT    NOT NULL
);

CREATE INDEX server_log_by_action ON server_log (action, id);

CREATE TRIGGER server_log_is_append_only_update BEFORE UPDATE ON server_log
BEGIN
    SELECT RAISE(ABORT, 'server log is append-only');
END;

CREATE TRIGGER server_log_is_append_only_delete BEFORE DELETE ON server_log
BEGIN
    SELECT RAISE(ABORT, 'server log is append-only');
END;
