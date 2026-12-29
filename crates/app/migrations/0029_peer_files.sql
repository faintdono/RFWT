-- Smaller handoff files (docs/system-design.md, 4.5): evidence files the other
-- RFWT has shown it holds are left out of packages made for it.
--
-- One row per evidence file (by SHA-256) that `peer_instance_id` listed in a
-- package this RFWT imported for the engagement. A package can only list
-- evidence whose file its maker has, so the peer holds each of these.
--
-- Local to each RFWT: this table never travels in a package.
CREATE TABLE peer_files (
    engagement_id    INTEGER NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
    peer_instance_id TEXT NOT NULL,
    sha256           TEXT NOT NULL,
    PRIMARY KEY (engagement_id, peer_instance_id, sha256)
) WITHOUT ROWID;
