-- Retest support: where the client's fix stands for each finding.
-- Every existing and new finding starts as pending_fix.
ALTER TABLE findings ADD COLUMN fix_status TEXT NOT NULL DEFAULT 'pending_fix'
    CHECK (fix_status IN
        ('pending_fix', 'partially_fixed', 'not_fixed', 'fixed', 'risk_accepted'));
-- Optional note from the retest (what was checked, how).
ALTER TABLE findings ADD COLUMN retest_note TEXT NOT NULL DEFAULT '';
-- Optional retest date, YYYY-MM-DD; NULL when never retested.
ALTER TABLE findings ADD COLUMN retested_on TEXT;
