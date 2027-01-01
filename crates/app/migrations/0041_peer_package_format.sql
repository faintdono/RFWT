-- Packages written in pieces (docs/system-design.md, 6.7). Every package says
-- in its manifest which file version its maker reads; importing one records
-- that here, for the RFWT that signed it. A package made for that RFWT
-- afterwards is written in pieces when this is 3 or more, and in the older
-- version, which every RFWT reads, while it is 0: nothing is known yet, or
-- the other side still runs a version from before.
--
-- Local to each RFWT, like the rest of this table.
ALTER TABLE peers ADD COLUMN package_format INTEGER NOT NULL DEFAULT 0;
