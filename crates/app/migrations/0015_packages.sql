-- Engagement packages (docs/offline-field-mode-design.md, Phase 2): signed,
-- encrypted files that carry one engagement between RFWT instances. Additive
-- only; nothing here changes how a server behaves until packages are used.

-- Other instances whose keys this instance trusts. A package from an
-- instance listed here must be signed by the same key; `confirmed_at` is set
-- once a person compared the fingerprint out of band.
CREATE TABLE peers (
    instance_id  TEXT PRIMARY KEY,
    public_key   BLOB NOT NULL,
    label        TEXT NOT NULL DEFAULT '',
    confirmed_at TEXT,
    created_at   TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);

-- Every package this instance made ('out') or accepted ('in'). `id` is the
-- SHA-256 of the package's signed manifest, so it does not depend on the
-- encryption. `seq` counts packages per signer and engagement; `parent_id`
-- is the signer's previous package, so a skipped or replayed one shows.
CREATE TABLE packages (
    id                 TEXT    PRIMARY KEY,
    engagement_id      INTEGER NOT NULL REFERENCES engagements (id),
    direction          TEXT    NOT NULL CHECK (direction IN ('out', 'in')),
    kind               TEXT    NOT NULL CHECK (kind IN ('issue', 'return', 'final')),
    signer_instance_id TEXT    NOT NULL,
    seq                INTEGER NOT NULL CHECK (seq >= 1),
    parent_id          TEXT,
    note               TEXT    NOT NULL DEFAULT '',
    at                 TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    UNIQUE (engagement_id, signer_instance_id, seq)
);

-- The activity chain heads each package carried: what a later package from
-- the same signer must extend without changing.
CREATE TABLE package_chain_heads (
    package_id  TEXT    NOT NULL REFERENCES packages (id) ON DELETE CASCADE,
    instance_id TEXT    NOT NULL,
    lseq        INTEGER NOT NULL,
    hash        TEXT    NOT NULL,
    PRIMARY KEY (package_id, instance_id)
);
