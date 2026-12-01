-- Workspace customization: company CI (logo + name) and admin-defined
-- custom engagement fields alongside the locked standard engagement fields.

CREATE TABLE workspace_settings (
    id              INTEGER PRIMARY KEY CHECK (id = 1),
    company_name    TEXT    NOT NULL DEFAULT '',
    logo_file_name  TEXT,
    logo_mime       TEXT,
    logo_updated_at TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);

INSERT INTO workspace_settings (id) VALUES (1);

CREATE TABLE engagement_field_defs (
    id          INTEGER PRIMARY KEY,
    key         TEXT    NOT NULL UNIQUE,
    label       TEXT    NOT NULL,
    field_type  TEXT    NOT NULL CHECK (field_type IN ('text', 'textarea', 'date', 'url')),
    required    INTEGER NOT NULL DEFAULT 0 CHECK (required IN (0, 1)),
    placeholder TEXT    NOT NULL DEFAULT '',
    help_text   TEXT    NOT NULL DEFAULT '',
    sort_order  INTEGER NOT NULL DEFAULT 0,
    created_at  TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%d %H:%M', 'now'))
);

CREATE TABLE engagement_field_values (
    engagement_id INTEGER NOT NULL REFERENCES engagements (id) ON DELETE CASCADE,
    field_id      INTEGER NOT NULL REFERENCES engagement_field_defs (id) ON DELETE CASCADE,
    value         TEXT    NOT NULL DEFAULT '',
    PRIMARY KEY (engagement_id, field_id)
);
