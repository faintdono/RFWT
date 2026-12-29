-- One-code handoff (docs/system-design.md, 4.5). A handoff file made for one
-- person carries a one-time secret. The first return from that person's field
-- copy proves it holds the secret, so the PM's RFWT pins the field copy's key
-- without a fingerprint check.
--
-- On the PM's RFWT: one row per person a handoff was made for; `user_id` is
-- that person and `peer_instance_id` their field copy once it has returned.
-- On a field copy: one row, with `user_id` NULL and `peer_instance_id` the
-- PM's RFWT.
--
-- Local to each RFWT: this table never travels in a package.
CREATE TABLE handoff_pairings (
    id               INTEGER PRIMARY KEY,
    engagement_id    INTEGER NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
    user_id          INTEGER REFERENCES users(id) ON DELETE CASCADE,
    secret           TEXT NOT NULL,
    peer_instance_id TEXT,
    created_at       TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);
CREATE INDEX handoff_pairings_engagement ON handoff_pairings (engagement_id);
