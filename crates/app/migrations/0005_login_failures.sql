-- Failed sign-ins, for locking out password guessing. Recorded for unknown
-- usernames too, so the response does not reveal which accounts exist.
CREATE TABLE login_failures (
    username TEXT    NOT NULL COLLATE NOCASE,
    at       INTEGER NOT NULL -- unix seconds
);

CREATE INDEX login_failures_by_user ON login_failures (username, at);
