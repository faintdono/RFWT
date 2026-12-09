-- Structured scope and rules of engagement. The PM writes them; the free-text
-- engagements.scope column stays as it is.
CREATE TABLE scope_entries (
    id            INTEGER PRIMARY KEY,
    engagement_id INTEGER NOT NULL REFERENCES engagements (id) ON DELETE CASCADE,
    section       TEXT    NOT NULL CHECK (section IN ('in', 'out', 'window', 'contact')),
    value         TEXT    NOT NULL, -- target, days or contact name
    detail        TEXT    NOT NULL DEFAULT '', -- hours, or phone and email
    note          TEXT    NOT NULL DEFAULT '',
    added_by      TEXT    NOT NULL, -- display name at the time
    created_at    TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);
CREATE INDEX scope_by_engagement ON scope_entries (engagement_id);

CREATE TABLE scope_rules (
    engagement_id INTEGER PRIMARY KEY REFERENCES engagements (id) ON DELETE CASCADE,
    rules         TEXT    NOT NULL
);
