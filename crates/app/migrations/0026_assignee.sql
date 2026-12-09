-- Who a finding is assigned to: one engagement member per finding. The PM's
-- RFWT owns assignments; they reach field copies in issue packages.
CREATE TABLE finding_assignees (
    id               INTEGER PRIMARY KEY,
    finding_id       INTEGER NOT NULL UNIQUE REFERENCES findings (id) ON DELETE CASCADE,
    assignee_user_id INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    assigned_by      INTEGER REFERENCES users (id) ON DELETE SET NULL,
    assigned_at      TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);
CREATE INDEX finding_assignees_by_user ON finding_assignees (assignee_user_id);

-- A deleted finding keeps its assignee in the copy migration 0020 takes, so a
-- restore can give it back. The copy is made while the finding and its
-- assignment still exist (the finding_kept trigger runs before the delete),
-- and this trigger adds the assignee's user uuid to it.
CREATE TRIGGER finding_assignee_kept AFTER INSERT ON deleted_items WHEN NEW.kind = 'finding'
BEGIN
    UPDATE deleted_items
    SET data = json_set(data, '$.assignee',
        (SELECT u.uuid FROM finding_assignees a
         JOIN findings f ON f.id = a.finding_id
         JOIN users u ON u.id = a.assignee_user_id
         WHERE f.uuid = NEW.uuid AND f.engagement_id = NEW.engagement_id))
    WHERE id = NEW.id
      AND EXISTS (SELECT 1 FROM finding_assignees a
                  JOIN findings f ON f.id = a.finding_id
                  WHERE f.uuid = NEW.uuid AND f.engagement_id = NEW.engagement_id);
END;
