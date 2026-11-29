-- Operation log: one row per action taken against the target (red team and
-- pentest), so the team can rebuild the timeline, deconflict with the client's
-- defenders and back findings with what was actually run. Field set follows
-- common oplog practice (time in UTC, operator, source, destination, user
-- context, tool, command, output).
CREATE TABLE oplog_entries (
    id            INTEGER PRIMARY KEY,
    engagement_id INTEGER NOT NULL REFERENCES engagements (id) ON DELETE CASCADE,
    at            TEXT    NOT NULL, -- when the action happened, UTC ISO 8601
    operator_id   INTEGER REFERENCES users (id) ON DELETE SET NULL,
    operator      TEXT    NOT NULL, -- display name at the time
    source        TEXT    NOT NULL DEFAULT '', -- host or IP the action ran from
    destination   TEXT    NOT NULL DEFAULT '', -- host, IP or URL it targeted
    user_context  TEXT    NOT NULL DEFAULT '', -- account it ran as
    tool          TEXT    NOT NULL DEFAULT '',
    command       TEXT    NOT NULL,
    output        TEXT    NOT NULL DEFAULT '',
    note          TEXT    NOT NULL DEFAULT '',
    finding_id    INTEGER REFERENCES findings (id) ON DELETE SET NULL,
    created_at    TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);

CREATE INDEX oplog_by_engagement ON oplog_entries (engagement_id, at);
