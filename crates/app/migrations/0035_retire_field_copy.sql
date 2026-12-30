-- Retiring a field copy (docs/system-design.md, 4.5). When the PM makes a new
-- handoff file for a person whose field copy has already answered, that copy
-- is retired for the engagement: the handoff it answered gets `retired_at`,
-- and files from the copy are refused from then on. The copy is accepted
-- again only by answering a newer handoff, which takes the new file and its
-- code.
--
-- Only handoffs that a copy has answered are retired; unanswered ones stay
-- open, so downloading a handoff file twice does not invalidate the first.
ALTER TABLE handoff_pairings ADD COLUMN retired_at TEXT;
