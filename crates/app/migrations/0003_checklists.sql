-- Checklists move from a built-in list into the database.
--
-- checklist_templates / checklist_template_items: reusable checklists that
-- administrators manage (built-in ones are seeded below).
-- checklist_items: each engagement's own copy of the items it uses, with the
-- status, note and comments for that engagement. Editing or deleting a
-- template never changes an engagement that already copied it.

CREATE TABLE checklist_templates (
    id              INTEGER PRIMARY KEY,
    name            TEXT NOT NULL UNIQUE COLLATE NOCASE,
    engagement_type TEXT NOT NULL,
    created_at      TEXT NOT NULL DEFAULT (strftime('%Y-%m-%d %H:%M', 'now'))
);

CREATE TABLE checklist_template_items (
    id          INTEGER PRIMARY KEY,
    template_id INTEGER NOT NULL REFERENCES checklist_templates (id) ON DELETE CASCADE,
    position    INTEGER NOT NULL,
    ref         TEXT    NOT NULL,
    category    TEXT    NOT NULL,
    title       TEXT    NOT NULL,
    UNIQUE (template_id, ref)
);

CREATE TABLE checklist_items (
    id            INTEGER PRIMARY KEY,
    engagement_id INTEGER NOT NULL REFERENCES engagements (id) ON DELETE CASCADE,
    position      INTEGER NOT NULL,
    source        TEXT    NOT NULL, -- template name when it was copied
    ref           TEXT    NOT NULL,
    category      TEXT    NOT NULL,
    title         TEXT    NOT NULL,
    status        TEXT    NOT NULL DEFAULT 'not-started'
                  CHECK (status IN ('not-started', 'no-issue', 'finding', 'n-a')),
    note          TEXT    NOT NULL DEFAULT '',
    updated_by    INTEGER REFERENCES users (id) ON DELETE SET NULL,
    updated_at    TEXT,
    UNIQUE (engagement_id, ref)
);

CREATE TABLE checklist_comments (
    id         INTEGER PRIMARY KEY,
    item_id    INTEGER NOT NULL REFERENCES checklist_items (id) ON DELETE CASCADE,
    user_id    INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    body       TEXT    NOT NULL,
    created_at TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%d %H:%M', 'now'))
);

CREATE INDEX checklist_comments_item ON checklist_comments (item_id);

-- Built-in templates -------------------------------------------------------

INSERT INTO checklist_templates (id, name, engagement_type) VALUES
    (1, 'OWASP WSTG', 'Web application'),
    (2, 'OWASP API Security Top 10 (2023)', 'API'),
    (3, 'OWASP MASVS v2', 'Mobile application'),
    (4, 'Internal network', 'Internal network'),
    (5, 'Active Directory', 'Active Directory');

INSERT INTO checklist_template_items (template_id, position, ref, category, title) VALUES
    (1, 1,  'WSTG-INFO-02', 'Information gathering', 'Fingerprint web server'),
    (1, 2,  'WSTG-INFO-05', 'Information gathering', 'Review web page content for information leakage'),
    (1, 3,  'WSTG-CONF-05', 'Configuration', 'Enumerate infrastructure and application admin interfaces'),
    (1, 4,  'WSTG-ATHN-02', 'Authentication', 'Testing for default credentials'),
    (1, 5,  'WSTG-ATHN-04', 'Authentication', 'Testing for bypassing authentication schema'),
    (1, 6,  'WSTG-ATHZ-02', 'Authorization', 'Testing for bypassing authorization schema'),
    (1, 7,  'WSTG-ATHZ-04', 'Authorization', 'Testing for insecure direct object references'),
    (1, 8,  'WSTG-SESS-02', 'Session management', 'Testing for cookies attributes'),
    (1, 9,  'WSTG-SESS-05', 'Session management', 'Testing for cross site request forgery'),
    (1, 10, 'WSTG-INPV-01', 'Input validation', 'Testing for reflected cross site scripting'),
    (1, 11, 'WSTG-INPV-02', 'Input validation', 'Testing for stored cross site scripting'),
    (1, 12, 'WSTG-INPV-05', 'Input validation', 'Testing for SQL injection'),

    (2, 1,  'API1:2023',  'Authorization', 'Broken object level authorization'),
    (2, 2,  'API2:2023',  'Authentication', 'Broken authentication'),
    (2, 3,  'API3:2023',  'Authorization', 'Broken object property level authorization'),
    (2, 4,  'API4:2023',  'Availability', 'Unrestricted resource consumption'),
    (2, 5,  'API5:2023',  'Authorization', 'Broken function level authorization'),
    (2, 6,  'API6:2023',  'Business logic', 'Unrestricted access to sensitive business flows'),
    (2, 7,  'API7:2023',  'Input validation', 'Server side request forgery'),
    (2, 8,  'API8:2023',  'Configuration', 'Security misconfiguration'),
    (2, 9,  'API9:2023',  'Inventory', 'Improper inventory management'),
    (2, 10, 'API10:2023', 'Integrations', 'Unsafe consumption of APIs'),

    (3, 1,  'MASVS-STORAGE-1',    'Storage', 'The app securely stores sensitive data'),
    (3, 2,  'MASVS-STORAGE-2',    'Storage', 'The app prevents leakage of sensitive data'),
    (3, 3,  'MASVS-CRYPTO-1',     'Cryptography', 'The app employs current strong cryptography and uses it according to industry best practices'),
    (3, 4,  'MASVS-CRYPTO-2',     'Cryptography', 'The app performs key management according to industry best practices'),
    (3, 5,  'MASVS-AUTH-1',       'Authentication and authorization', 'The app uses secure authentication and authorization protocols and follows the relevant best practices'),
    (3, 6,  'MASVS-AUTH-2',       'Authentication and authorization', 'The app performs local authentication securely according to the platform best practices'),
    (3, 7,  'MASVS-AUTH-3',       'Authentication and authorization', 'The app secures sensitive operations with additional authentication'),
    (3, 8,  'MASVS-NETWORK-1',    'Network communication', 'The app secures all network traffic according to the current best practices'),
    (3, 9,  'MASVS-NETWORK-2',    'Network communication', 'The app performs identity pinning for all remote endpoints under the developer''s control'),
    (3, 10, 'MASVS-PLATFORM-1',   'Platform interaction', 'The app uses IPC mechanisms securely'),
    (3, 11, 'MASVS-PLATFORM-2',   'Platform interaction', 'The app uses WebViews securely'),
    (3, 12, 'MASVS-PLATFORM-3',   'Platform interaction', 'The app uses the user interface securely'),
    (3, 13, 'MASVS-CODE-1',       'Code quality', 'The app requires an up-to-date platform version'),
    (3, 14, 'MASVS-CODE-2',       'Code quality', 'The app has a mechanism for enforcing app updates'),
    (3, 15, 'MASVS-CODE-3',       'Code quality', 'The app only uses software components without known vulnerabilities'),
    (3, 16, 'MASVS-CODE-4',       'Code quality', 'The app validates and sanitizes all untrusted inputs'),
    (3, 17, 'MASVS-RESILIENCE-1', 'Resilience', 'The app validates the integrity of the platform'),
    (3, 18, 'MASVS-RESILIENCE-2', 'Resilience', 'The app implements anti-tampering mechanisms'),
    (3, 19, 'MASVS-RESILIENCE-3', 'Resilience', 'The app implements anti-static analysis mechanisms'),
    (3, 20, 'MASVS-RESILIENCE-4', 'Resilience', 'The app implements anti-dynamic analysis techniques'),

    (4, 1,  'NET-01', 'Discovery', 'Host discovery and port scanning of in-scope ranges'),
    (4, 2,  'NET-02', 'Discovery', 'Service and version enumeration'),
    (4, 3,  'NET-03', 'Services', 'Default or weak credentials on exposed services'),
    (4, 4,  'NET-04', 'Services', 'Cleartext management protocols (Telnet, FTP, SNMP v1 and v2c)'),
    (4, 5,  'NET-05', 'Services', 'TLS configuration of exposed services'),
    (4, 6,  'NET-06', 'Services', 'Missing security patches on exposed services'),
    (4, 7,  'NET-07', 'Windows networking', 'SMB signing and anonymous or null sessions'),
    (4, 8,  'NET-08', 'Segmentation', 'Segmentation between network zones'),
    (4, 9,  'NET-09', 'Segmentation', 'Egress filtering from internal hosts'),

    (5, 1,  'AD-01', 'Enumeration', 'Domain enumeration as a standard user (users, groups, GPOs, trusts)'),
    (5, 2,  'AD-02', 'Credentials', 'Password policy review and password spraying'),
    (5, 3,  'AD-03', 'Credentials', 'Kerberoasting of service accounts'),
    (5, 4,  'AD-04', 'Credentials', 'AS-REP roasting of accounts without preauthentication'),
    (5, 5,  'AD-05', 'Network attacks', 'LLMNR and NBT-NS poisoning'),
    (5, 6,  'AD-06', 'Network attacks', 'NTLM relay (SMB and LDAP signing, channel binding)'),
    (5, 7,  'AD-07', 'Privilege escalation', 'ACL abuse paths to privileged groups'),
    (5, 8,  'AD-08', 'Privilege escalation', 'Kerberos delegation (unconstrained, constrained, resource-based)'),
    (5, 9,  'AD-09', 'Privilege escalation', 'AD CS certificate template and enrollment abuse'),
    (5, 10, 'AD-10', 'Hardening', 'Local administrator password management (LAPS)'),
    (5, 11, 'AD-11', 'Hardening', 'Membership of privileged groups');

-- Existing engagements keep their statuses on a copy of the WSTG items.
INSERT INTO checklist_items (engagement_id, position, source, ref, category, title, status, updated_by, updated_at)
SELECT e.id, t.position, 'OWASP WSTG', t.ref, t.category, t.title,
       COALESCE(s.status, 'not-started'), s.updated_by, s.updated_at
FROM engagements e
CROSS JOIN checklist_template_items t
LEFT JOIN checklist_status s ON s.engagement_id = e.id AND s.item_id = t.ref
WHERE t.template_id = 1;

DROP TABLE checklist_status;
