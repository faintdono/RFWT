-- Optional sealing of RFWT's own secrets (docs/deployment.md, "Sealing RFWT's
-- secrets"). With no row here, which is the default, nothing is sealed and
-- RFWT stores its secrets as before. With a row, the two-step sign-in
-- secrets, this RFWT's private key and the handoff secrets are stored
-- encrypted with a key the operator supplies at start; the key is never
-- stored in the database.
--
-- Local to each RFWT: this table never travels in a package.
CREATE TABLE secrets_sealing (
    singleton   INTEGER PRIMARY KEY CHECK (singleton = 1),
    -- Names the key in every sealed value; random, tells nothing about the key.
    key_id      TEXT    NOT NULL,
    -- Set when the key is stretched from a passphrase (Argon2id); NULL when
    -- the key comes from a key file.
    kdf_salt    BLOB,
    kdf_m_kib   INTEGER,
    kdf_t       INTEGER,
    kdf_p       INTEGER,
    -- A fixed text sealed with the key, to tell a wrong key before serving.
    check_value TEXT    NOT NULL,
    sealed_at   TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);
