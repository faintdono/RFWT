-- Append-only activity log: who added, changed, deleted or exported what on an
-- engagement, and when (UTC, ISO 8601). It is the chain-of-custody record for
-- evidence, so the database refuses to update or delete its rows.
CREATE TABLE activity (
    id            INTEGER PRIMARY KEY,
    engagement_id INTEGER NOT NULL REFERENCES engagements (id),
    user_id       INTEGER REFERENCES users (id) ON DELETE SET NULL,
    actor         TEXT    NOT NULL, -- display name at the time of the action
    action        TEXT    NOT NULL, -- machine-readable, e.g. evidence.added
    summary       TEXT    NOT NULL, -- human-readable sentence
    at            TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);

CREATE INDEX activity_by_engagement ON activity (engagement_id, id);

CREATE TRIGGER activity_is_append_only_update BEFORE UPDATE ON activity
BEGIN
    SELECT RAISE(ABORT, 'activity log is append-only');
END;

CREATE TRIGGER activity_is_append_only_delete BEFORE DELETE ON activity
BEGIN
    SELECT RAISE(ABORT, 'activity log is append-only');
END;
