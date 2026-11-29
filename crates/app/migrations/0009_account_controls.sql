-- Administrators can disable an account instead of deleting it, so findings,
-- evidence and the activity log keep pointing at a real user. A disabled
-- account cannot sign in and its sessions stop working.
ALTER TABLE users ADD COLUMN disabled INTEGER NOT NULL DEFAULT 0 CHECK (disabled IN (0, 1));
