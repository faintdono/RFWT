-- Saved views: the filters of a page, kept under a name by one person, so
-- they can get the same list back later. `page` is the key of the page the
-- filters belong to and `query` is the query part of that page's address
-- (for example `q=dc01&from=2026-01-05`). It is only ever put after the `?`
-- of a link to that same page; it is never used as a whole address.
--
-- Views are personal and local to this RFWT: they are not part of an
-- engagement, so they do not travel in handoff packages and no export
-- contains them. Additive only.
CREATE TABLE saved_views (
    id         INTEGER PRIMARY KEY,
    user_id    INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    page       TEXT    NOT NULL CHECK (page IN ('findings', 'oplog', 'activity', 'timeline')),
    name       TEXT    NOT NULL COLLATE NOCASE,
    query      TEXT    NOT NULL,
    created_at TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    UNIQUE (user_id, page, name)
);

-- The time line and the Activity page's date filter read the activity log by
-- time. The existing index orders it by id only.
CREATE INDEX activity_by_engagement_at ON activity (engagement_id, at);
