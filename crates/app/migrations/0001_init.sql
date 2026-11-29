CREATE TABLE users (
    id            INTEGER PRIMARY KEY,
    username      TEXT    NOT NULL UNIQUE COLLATE NOCASE,
    display_name  TEXT    NOT NULL,
    password_hash TEXT    NOT NULL,
    is_admin      INTEGER NOT NULL DEFAULT 0 CHECK (is_admin IN (0, 1)),
    created_at    TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%d %H:%M', 'now'))
);

-- Only a SHA-256 of the session token is stored, so a leaked database
-- does not hand out live sessions.
CREATE TABLE sessions (
    token_hash BLOB    PRIMARY KEY,
    user_id    INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    expires_at INTEGER NOT NULL -- unix seconds
);

CREATE TABLE engagements (
    id         INTEGER PRIMARY KEY,
    name       TEXT NOT NULL,
    client     TEXT NOT NULL,
    kind       TEXT NOT NULL,
    starts_on  TEXT NOT NULL,
    ends_on    TEXT NOT NULL,
    status     TEXT NOT NULL CHECK (status IN ('active', 'reporting', 'closed')),
    scope      TEXT NOT NULL DEFAULT '', -- one target per line
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%d %H:%M', 'now'))
);

CREATE TABLE members (
    engagement_id INTEGER NOT NULL REFERENCES engagements (id) ON DELETE CASCADE,
    user_id       INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    role          TEXT    NOT NULL CHECK (role IN ('pm', 'pentester', 'viewer')),
    PRIMARY KEY (engagement_id, user_id)
);

CREATE TABLE findings (
    id            INTEGER PRIMARY KEY,
    engagement_id INTEGER NOT NULL REFERENCES engagements (id) ON DELETE CASCADE,
    title         TEXT    NOT NULL,
    severity      TEXT    NOT NULL CHECK (severity IN ('info', 'low', 'medium', 'high', 'critical')),
    target        TEXT    NOT NULL DEFAULT '',
    description   TEXT    NOT NULL DEFAULT '',
    checklist_ref TEXT,
    created_by    INTEGER NOT NULL REFERENCES users (id),
    created_at    TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%d %H:%M', 'now')),
    updated_at    TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%d %H:%M', 'now'))
);

CREATE INDEX findings_by_engagement ON findings (engagement_id);

CREATE TABLE evidence (
    id            INTEGER PRIMARY KEY,
    finding_id    INTEGER NOT NULL REFERENCES findings (id) ON DELETE CASCADE,
    kind          TEXT    NOT NULL CHECK (kind IN ('http', 'output', 'screenshot')),
    title         TEXT    NOT NULL,
    body          TEXT    NOT NULL DEFAULT '', -- request, or tool output
    body2         TEXT    NOT NULL DEFAULT '', -- response
    file_name     TEXT,                        -- server-generated name in the files directory
    original_name TEXT,                        -- shown to users only, never used as a path
    mime          TEXT,
    sha256        TEXT    NOT NULL,
    created_by    INTEGER NOT NULL REFERENCES users (id),
    created_at    TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%d %H:%M', 'now'))
);

CREATE INDEX evidence_by_finding ON evidence (finding_id);

CREATE TABLE checklist_status (
    engagement_id INTEGER NOT NULL REFERENCES engagements (id) ON DELETE CASCADE,
    item_id       TEXT    NOT NULL,
    status        TEXT    NOT NULL CHECK (status IN ('not-started', 'no-issue', 'finding', 'n-a')),
    updated_by    INTEGER NOT NULL REFERENCES users (id),
    updated_at    TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%d %H:%M', 'now')),
    PRIMARY KEY (engagement_id, item_id)
);
