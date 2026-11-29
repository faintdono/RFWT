-- Administrator-managed API tokens for REST API (/api/v1) and MCP (/mcp).
-- Only a SHA-256 hash of the bearer token is stored, matching the session model:
-- a leaked database never hands out live credentials.
CREATE TABLE api_tokens (
    id            INTEGER PRIMARY KEY,
    name          TEXT    NOT NULL,
    token_prefix  TEXT    NOT NULL,
    token_hash    BLOB    NOT NULL UNIQUE,
    scope         TEXT    NOT NULL DEFAULT 'read' CHECK (scope IN ('read', 'read-write')),
    engagement_id INTEGER REFERENCES engagements (id) ON DELETE CASCADE,
    created_by    INTEGER NOT NULL REFERENCES users (id),
    created_at    TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    expires_at    INTEGER, -- unix seconds, NULL = never expires
    last_used_at  TEXT,
    revoked_at    TEXT
);

CREATE INDEX api_tokens_by_engagement ON api_tokens (engagement_id);
