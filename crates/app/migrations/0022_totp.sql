-- Time-based one-time codes (RFC 6238) as a second factor.
-- The secret must be readable to check codes, so it is stored as it is; protect
-- the database like the credential store it is (docs/adr/0003).
ALTER TABLE users ADD COLUMN totp_secret BLOB;      -- set once confirmed
ALTER TABLE users ADD COLUMN totp_pending BLOB;     -- during enrollment
ALTER TABLE users ADD COLUMN totp_last_step INTEGER NOT NULL DEFAULT 0; -- no reuse

CREATE TABLE recovery_codes (
    user_id   INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    code_hash BLOB    NOT NULL,
    PRIMARY KEY (user_id, code_hash)
);
