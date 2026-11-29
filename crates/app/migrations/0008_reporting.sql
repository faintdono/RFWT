-- Report-ready findings and a reusable finding library.
--
-- Findings gain the sections most report templates expect (impact,
-- remediation, references) and a CVSS 3.x base vector; the score is computed
-- from the vector, never stored, so it can't drift.
ALTER TABLE findings ADD COLUMN impact      TEXT NOT NULL DEFAULT '';
ALTER TABLE findings ADD COLUMN remediation TEXT NOT NULL DEFAULT '';
ALTER TABLE findings ADD COLUMN refs        TEXT NOT NULL DEFAULT ''; -- one reference per line
ALTER TABLE findings ADD COLUMN cvss_vector TEXT NOT NULL DEFAULT '';

-- Approved write-ups that findings start from. Copied into a finding when
-- used, so editing the library never changes a delivered report.
CREATE TABLE finding_templates (
    id          INTEGER PRIMARY KEY,
    title       TEXT NOT NULL UNIQUE COLLATE NOCASE,
    severity    TEXT NOT NULL CHECK (severity IN ('info', 'low', 'medium', 'high', 'critical')),
    cvss_vector TEXT NOT NULL DEFAULT '',
    description TEXT NOT NULL DEFAULT '',
    impact      TEXT NOT NULL DEFAULT '',
    remediation TEXT NOT NULL DEFAULT '',
    refs        TEXT NOT NULL DEFAULT '',
    updated_at  TEXT NOT NULL DEFAULT (strftime('%Y-%m-%d %H:%M', 'now'))
);

INSERT INTO finding_templates (title, severity, cvss_vector, description, impact, remediation, refs) VALUES
(
    'Insecure direct object reference',
    'high',
    'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N',
    'The application uses an identifier supplied by the client to look up an object, without checking that the signed-in user is allowed to access it. Changing the identifier returns or changes another user''s data.',
    'An authenticated user can read other users'' records by changing an identifier in the request.',
    'Check ownership or permission on the server for every object access, based on the session, not on identifiers sent by the client. Prefer indirect references scoped to the user.',
    'https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/05-Authorization_Testing/04-Testing_for_Insecure_Direct_Object_References
https://cwe.mitre.org/data/definitions/639.html'
),
(
    'Reflected cross-site scripting',
    'medium',
    'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N',
    'User input is included in the response without context-appropriate encoding, so a crafted link runs script in the victim''s browser in the context of the application.',
    'An attacker who gets a user to open a crafted link can act as that user in the application, read data shown to them, or change what they see.',
    'Encode output for its context (HTML, attribute, JavaScript, URL), validate input on the server, and add a Content Security Policy that blocks inline script.',
    'https://owasp.org/www-community/attacks/xss/
https://cwe.mitre.org/data/definitions/79.html'
),
(
    'Kerberoastable service account with a weak password',
    'high',
    'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H',
    'A service account with a service principal name (SPN) uses a password that could be cracked offline from a Kerberos service ticket that any domain user can request.',
    'Any domain user can obtain the account''s password and act with its privileges, which often include administrative access to servers.',
    'Use group managed service accounts, or long random passwords (25+ characters) for accounts with SPNs; enforce AES-only Kerberos encryption and remove unneeded SPNs.',
    'https://attack.mitre.org/techniques/T1558/003/'
);
