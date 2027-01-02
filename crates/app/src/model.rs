//! Types shared by the server and the browser, and the role rules both sides apply.
//! The server is authoritative: the browser only uses [`Role`] to decide what to show.

use serde::{Deserialize, Serialize};

/// Error texts the UI reacts to (redirect to sign-in, show "not found").
pub const MSG_UNAUTHORIZED: &str = "Sign in to continue.";
pub const MSG_NOT_FOUND: &str = "Not found.";

/// Declares a string-keyed enum with a stable storage key and a display label.
macro_rules! keyed_enum {
    ($(#[$meta:meta])* $name:ident { $($variant:ident => $key:literal, $label:literal;)+ }) => {
        $(#[$meta])*
        #[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
        pub enum $name { $(#[serde(rename = $key)] $variant),+ }

        impl $name {
            pub const ALL: &'static [$name] = &[$($name::$variant),+];

            /// Value stored in the database and sent in forms.
            pub fn key(self) -> &'static str {
                match self { $($name::$variant => $key),+ }
            }

            pub fn label(self) -> &'static str {
                match self { $($name::$variant => $label),+ }
            }

            pub fn from_key(key: &str) -> Option<Self> {
                Self::ALL.iter().copied().find(|v| v.key() == key)
            }
        }
    };
}

keyed_enum! {
    /// A user's role within one engagement.
    Role {
        Pm => "pm", "PM";
        Pentester => "pentester", "Pentester";
        Viewer => "viewer", "Viewer";
    }
}

impl Role {
    /// Add and edit findings and evidence, upload files, update the checklist.
    pub fn can_contribute(self) -> bool {
        matches!(self, Role::Pm | Role::Pentester)
    }

    /// Edit engagement details, manage members, delete findings and evidence.
    pub fn can_manage(self) -> bool {
        self == Role::Pm
    }
}

keyed_enum! {
    EngagementStatus {
        Active => "active", "Active";
        Reporting => "reporting", "Reporting";
        Closed => "closed", "Closed";
    }
}

keyed_enum! {
    Severity {
        Critical => "critical", "Critical";
        High => "high", "High";
        Medium => "medium", "Medium";
        Low => "low", "Low";
        Info => "info", "Info";
    }
}

impl FixStatus {
    /// The weakness is still there and nobody has signed it off.
    pub fn is_open(self) -> bool {
        matches!(
            self,
            Self::PendingFix | Self::PartiallyFixed | Self::NotFixed
        )
    }
}

keyed_enum! {
    /// Where the client's fix for a finding stands (retest).
    FixStatus {
        PendingFix => "pending_fix", "Pending fix";
        PartiallyFixed => "partially_fixed", "Partially fixed";
        NotFixed => "not_fixed", "Not fixed";
        Fixed => "fixed", "Fixed";
        RiskAccepted => "risk_accepted", "Risk accepted";
    }
}

keyed_enum! {
    /// Something testing left on a target.
    CleanupKind {
        Account => "account", "Account";
        File => "file", "File";
        Persistence => "persistence", "Persistence";
        Other => "other", "Other";
    }
}

keyed_enum! {
    CleanupStatus {
        Present => "present", "Still there";
        Removed => "removed", "Removed";
        Left => "left", "Left for client";
    }
}

#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct CleanupItem {
    pub id: i64,
    pub kind: CleanupKind,
    pub location: String,
    pub detail: String,
    pub status: CleanupStatus,
    pub note: String,
    pub added_by: String,
    pub created_at: String,
    /// Owned by another RFWT (arrived in a package), so read-only here.
    pub foreign: bool,
}

keyed_enum! {
    EvidenceKind {
        Http => "http", "HTTP";
        Output => "output", "Tool output";
        Screenshot => "screenshot", "Screenshot";
        File => "file", "File";
    }
}

impl EvidenceKind {
    /// Backed by a stored file rather than text in the database.
    pub fn has_file(self) -> bool {
        matches!(self, Self::Screenshot | Self::File)
    }
}

keyed_enum! {
    ItemStatus {
        NotStarted => "not-started", "Not started";
        NoIssue => "no-issue", "No issue";
        Finding => "finding", "Finding";
        NotApplicable => "n-a", "N/A";
    }
}

keyed_enum! {
    /// Permission level of an API / MCP bearer token.
    TokenScope {
        Read => "read", "Read only";
        ReadWrite => "read-write", "Read & write";
    }
}

impl TokenScope {
    pub fn can_write(self) -> bool {
        self == TokenScope::ReadWrite
    }
}

/// Summary of an API token shown on the administrator API page.
/// The raw secret is never stored or returned here.
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct ApiTokenSummary {
    pub id: i64,
    pub name: String,
    pub prefix: String,
    pub scope: TokenScope,
    pub engagement_id: Option<i64>,
    pub engagement_name: Option<String>,
    pub created_by: String,
    pub created_at: String,
    /// UTC ISO 8601 expiry date/time, or `None` when the token does not expire.
    pub expires_at: Option<String>,
    pub last_used_at: Option<String>,
    pub revoked_at: Option<String>,
    pub is_expired: bool,
    /// May read the secrets of stored credentials. Off unless it was chosen
    /// when the token was made.
    #[serde(default)]
    pub read_secrets: bool,
}

/// Returned once when an administrator creates a new API token.
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct CreatedApiToken {
    pub id: i64,
    pub name: String,
    pub token: String,
    pub prefix: String,
    pub scope: TokenScope,
    pub engagement_name: Option<String>,
    pub expires_at: Option<String>,
    /// May read the secrets of stored credentials.
    #[serde(default)]
    pub read_secrets: bool,
}

/// Lightweight engagement choice for administrator dropdowns (e.g. API token scope).
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct EngagementOption {
    pub id: i64,
    pub name: String,
    pub client: String,
}

#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct CurrentUser {
    pub id: i64,
    pub username: String,
    pub display_name: String,
    pub is_admin: bool,
}

#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct UserSummary {
    pub id: i64,
    pub username: String,
    pub display_name: String,
    pub is_admin: bool,
    pub disabled: bool,
    pub created_at: String,
    /// Two-step sign-in is on.
    pub mfa: bool,
    /// How many of the account's recovery codes are the short ones made
    /// before they became 80 bits.
    #[serde(default)]
    pub old_recovery_codes: i64,
}

/// Two-step sign-in of the person who asks, when it is on.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct TwoStepStatus {
    /// Recovery codes left.
    pub left: i64,
    /// How many of them are the short ones made before they became 80 bits.
    pub old: i64,
}

/// What an authenticator app needs, shown once during setup.
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct TotpEnrollment {
    /// Base32, for typing in by hand.
    pub secret: String,
    pub qr_size: i32,
    /// SVG path of the QR code's dark squares.
    pub qr_path: String,
}

/// A user as listed inside a group.
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct GroupMember {
    pub user_id: i64,
    pub username: String,
    pub display_name: String,
}

/// A user group with its members, for the administrators' Groups page.
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct Group {
    pub id: i64,
    pub name: String,
    pub members: Vec<GroupMember>,
}

/// A live-search suggestion when adding people.
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub enum SearchHit {
    User {
        id: i64,
        username: String,
        display_name: String,
        /// Already a member of the engagement or group being added to.
        already: bool,
    },
    Group {
        id: i64,
        name: String,
        member_count: i64,
        /// Every person in the group is already on the engagement.
        already: bool,
    },
}

impl SearchHit {
    pub fn already(&self) -> bool {
        match self {
            Self::User { already, .. } | Self::Group { already, .. } => *already,
        }
    }

    pub fn name(&self) -> &str {
        match self {
            Self::User { display_name, .. } => display_name,
            Self::Group { name, .. } => name,
        }
    }
}

/// "1 item", "12 items".
pub fn item_count(n: i64) -> String {
    if n == 1 {
        "1 item".to_owned()
    } else {
        format!("{n} items")
    }
}

/// "1 person", "3 people".
pub fn people_count(n: i64) -> String {
    if n == 1 {
        "1 person".to_owned()
    } else {
        format!("{n} people")
    }
}

/// Outcome of adding a group to an engagement.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct GroupAdded {
    pub added: i64,
    /// Group members who were already on the engagement; their roles are unchanged.
    pub already_members: i64,
}

#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct EngagementSummary {
    pub id: i64,
    pub name: String,
    pub client: String,
    pub kind: String,
    pub starts_on: String,
    pub ends_on: String,
    pub status: EngagementStatus,
    pub role: Role,
    pub finding_count: i64,
}

#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct Engagement {
    pub id: i64,
    pub name: String,
    pub client: String,
    pub kind: String,
    pub starts_on: String,
    pub ends_on: String,
    pub status: EngagementStatus,
    pub scope: String,
    /// The signed-in user's role here.
    pub role: Role,
    /// Admin-defined custom fields and their values for this engagement.
    pub custom_fields: Vec<EngagementFieldValue>,
    /// On a field copy (offline handoff), the fingerprint of the PM's RFWT
    /// that owns its settings and team. Absent everywhere else.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub managed_by: Option<String>,
    /// Where an offline handoff stands ("issued", "in_review", "returned").
    /// Absent for engagements that were never handed off.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handoff: Option<String>,
}

/// One package made or imported for an engagement (offline handoff).
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct PackageRecord {
    /// "out" (made here) or "in" (imported here).
    pub direction: String,
    /// "issue", "return" or "final".
    pub kind: String,
    pub seq: i64,
    pub signer: String,
    pub at: String,
    /// What an import changed, in one line.
    pub note: String,
}

/// A finding that waits for someone after a handoff file came in: on the
/// PM's RFWT, one from a field copy that the PM has not reviewed; on a
/// field copy, one of its own that the PM asked to change.
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct ReviewItem {
    pub finding_id: i64,
    pub title: String,
    pub severity: String,
    /// PM's RFWT: whose field copy it came from. Field copy: the PM's note.
    pub detail: String,
    pub updated_at: String,
}

/// A pentester an engagement can be handed to, on the PM's RFWT.
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct HandoffPerson {
    pub user_id: i64,
    pub name: String,
    pub username: String,
    /// Their field copy has sent a return, so files for them need no code.
    pub paired: bool,
    /// A new handoff file was made for them after their copy had answered,
    /// which retired that copy, and the new copy has not sent a return yet.
    pub replaced: bool,
    /// When their last return was imported.
    pub last_return: Option<String>,
    /// A fresh handoff code for a first (or repeated) handoff to them. It
    /// locks the file made with it and is not stored.
    pub code: String,
}

/// Company CI / workspace branding shown in the sidebar and sign-in hero.
#[derive(Clone, PartialEq, Eq, Debug, Default, Serialize, Deserialize)]
pub struct BrandConfig {
    pub company_name: String,
    pub has_logo: bool,
    pub logo_version: String,
}

keyed_enum! {
    /// Input type for an admin-defined custom engagement field.
    EngagementFieldType {
        Text => "text", "Single-line text";
        Textarea => "textarea", "Multi-line text";
        Date => "date", "Date";
        Url => "url", "URL";
    }
}

/// Definition of a custom engagement field managed by administrators.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct EngagementFieldDef {
    pub id: i64,
    pub key: String,
    pub label: String,
    pub field_type: EngagementFieldType,
    pub required: bool,
    pub placeholder: String,
    pub help_text: String,
    pub sort_order: i64,
}

/// A custom engagement field together with its stored value on one engagement.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct EngagementFieldValue {
    pub field_id: i64,
    pub key: String,
    pub label: String,
    pub field_type: EngagementFieldType,
    pub required: bool,
    pub placeholder: String,
    pub help_text: String,
    pub value: String,
}

#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct Member {
    pub user_id: i64,
    pub username: String,
    pub display_name: String,
    pub role: Role,
}

#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct FindingSummary {
    pub id: i64,
    pub title: String,
    pub severity: Severity,
    pub fix_status: FixStatus,
    pub target: String,
    pub checklist_ref: Option<String>,
    pub evidence_count: i64,
    pub updated_at: String,
    /// CVSS 3.x base vector, empty when not scored.
    pub cvss_vector: String,
}

#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct Finding {
    pub id: i64,
    pub title: String,
    pub severity: Severity,
    pub fix_status: FixStatus,
    pub retest_note: String,
    pub retested_on: Option<String>,
    pub target: String,
    pub description: String,
    pub impact: String,
    pub remediation: String,
    /// One reference per line (URLs, CWE, CVE).
    pub refs: String,
    /// CVSS 3.x base vector, empty when not scored.
    pub cvss_vector: String,
    pub checklist_ref: Option<String>,
    /// Title of the linked checklist item on this engagement.
    pub checklist_title: Option<String>,
    pub created_by: String,
    pub created_at: String,
    /// Sent back by the edit form so a stale save is refused.
    pub revision: String,
    pub updated_at: String,
    pub evidence: Vec<Evidence>,
    /// Review and ownership, only on engagements handed off with packages.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handoff: Option<FindingHandoff>,
}

/// The PM's review of a finding.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum ReviewState {
    Pending,
    Approved,
    ChangesRequested,
}

impl ReviewState {
    pub const ALL: [ReviewState; 3] = [
        ReviewState::Pending,
        ReviewState::Approved,
        ReviewState::ChangesRequested,
    ];

    pub fn key(self) -> &'static str {
        match self {
            ReviewState::Pending => "pending",
            ReviewState::Approved => "approved",
            ReviewState::ChangesRequested => "changes_requested",
        }
    }

    pub fn from_key(key: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|s| s.key() == key)
    }

    pub fn label(self) -> &'static str {
        match self {
            ReviewState::Pending => "Awaiting review",
            ReviewState::Approved => "Approved",
            ReviewState::ChangesRequested => "Changes requested",
        }
    }
}

/// A finding on an engagement handed off with packages.
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct FindingHandoff {
    pub review: ReviewState,
    pub review_note: String,
    /// Written on another RFWT: read-only here, changed by its author there.
    pub foreign: bool,
}

/// A reusable finding write-up from the library.
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct FindingTemplate {
    pub id: i64,
    pub title: String,
    pub severity: Severity,
    pub cvss_vector: String,
    pub description: String,
    pub impact: String,
    pub remediation: String,
    pub refs: String,
}

/// What a piece of evidence proves: a finding, or a checklist item directly.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum EvidenceOwner {
    Finding(i64),
    ChecklistItem(i64),
}

impl EvidenceOwner {
    /// Form field that carries the owner's ID.
    pub fn field(self) -> &'static str {
        match self {
            Self::Finding(_) => "finding_id",
            Self::ChecklistItem(_) => "checklist_item_id",
        }
    }

    pub fn id(self) -> i64 {
        match self {
            Self::Finding(id) | Self::ChecklistItem(id) => id,
        }
    }
}

/// Evidence listed on a checklist item, with the finding it came from, if any.
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct ItemEvidence {
    pub evidence: Evidence,
    /// (finding id, finding title) when the evidence belongs to a linked finding.
    pub finding: Option<(i64, String)>,
}

#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct Evidence {
    pub id: i64,
    pub kind: EvidenceKind,
    pub title: String,
    /// HTTP request, or tool output.
    pub body: String,
    /// HTTP response.
    pub body2: String,
    /// Uploaded file name as given by the uploader (display only).
    pub original_name: Option<String>,
    pub sha256: String,
    pub created_by: String,
    pub created_at: String,
    /// Every finding and checklist item this evidence is linked to.
    #[serde(default)]
    pub links: Vec<EvidenceLink>,
    /// A redacted copy exists: `body` and `body2` above are then the redacted
    /// text, and `sha256` still is the hash of the original.
    #[serde(default, skip_serializing_if = "is_false")]
    pub redacted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redaction: Option<RedactionInfo>,
}

impl Evidence {
    /// Links other than `owner`, for "Also on" notes.
    pub fn links_besides(&self, owner: EvidenceOwner) -> Vec<&EvidenceLink> {
        self.links.iter().filter(|l| !l.is(owner)).collect()
    }
}

/// One place a piece of evidence is linked to.
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct EvidenceLink {
    pub owner_finding: Option<i64>,
    pub owner_item: Option<i64>,
    /// `finding "Title"` or `AD-03 Title`.
    pub label: String,
}

impl EvidenceLink {
    pub fn is(&self, owner: EvidenceOwner) -> bool {
        match owner {
            EvidenceOwner::Finding(id) => self.owner_finding == Some(id),
            EvidenceOwner::ChecklistItem(id) => self.owner_item == Some(id),
        }
    }
}

/// One action in an engagement's operation log.
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct OplogEntry {
    pub id: i64,
    /// When the action happened, UTC ISO 8601.
    pub at: String,
    pub operator_id: Option<i64>,
    pub operator: String,
    pub source: String,
    pub destination: String,
    pub user_context: String,
    pub tool: String,
    pub command: String,
    pub output: String,
    pub note: String,
    /// (finding id, title) when linked.
    pub finding: Option<(i64, String)>,
}

/// One line of an engagement's activity log.
/// What importing a scan file would add (preview) or did add.
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct ScanSummary {
    /// `Nmap` or `Burp`.
    pub tool: String,
    /// `findings` or `log entries`.
    pub kind: String,
    /// One line per new item.
    pub new: Vec<String>,
    /// Already on the engagement, so left alone.
    pub skipped: usize,
}

/// What importing a C2 log would add (preview) or did add.
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct C2Summary {
    /// `Cobalt Strike`, `Sliver` or `Mythic`.
    pub tool: String,
    /// The file's name, as each entry's note gives it.
    pub file: String,
    /// Commands that are not on the engagement yet.
    pub new: usize,
    /// Already imported, so left alone.
    pub skipped: usize,
    /// The earliest and latest command in the file, UTC. Empty without one.
    pub first: String,
    pub last: String,
    /// Operators and hosts named in the file, the first fifty of each.
    pub operators: Vec<String>,
    pub hosts: Vec<String>,
    /// Lines or records that could not be read, with a few of them.
    pub unreadable: usize,
    pub examples: Vec<String>,
    /// Read, but not a command to an implant (check-ins and the like).
    pub ignored: usize,
    /// One line per new entry, the first fifty.
    pub sample: Vec<String>,
    /// The year given to a Cobalt Strike log, whose lines carry none.
    pub year: Option<i32>,
    /// False for a preview.
    pub applied: bool,
}

/// A deleted finding or piece of evidence that can still be restored.
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct DeletedItem {
    pub id: i64,
    /// `finding` or `evidence`.
    pub kind: String,
    pub title: String,
    pub deleted_at: String,
}

#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct ActivityEntry {
    pub id: i64,
    /// UTC, ISO 8601 (e.g. 2026-11-28T09:14:03Z).
    pub at: String,
    pub actor: String,
    /// Machine-readable, e.g. `evidence.added`.
    pub action: String,
    pub summary: String,
}

/// One item on an engagement's checklist, with its testing state.
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct ChecklistEntry {
    pub id: i64,
    /// Name of the checklist template it was copied from.
    pub source: String,
    pub item_ref: String,
    pub category: String,
    pub title: String,
    pub status: ItemStatus,
    /// How the item was tested; free text.
    pub note: String,
    pub updated_by: Option<String>,
    pub updated_at: Option<String>,
    pub finding_count: i64,
    pub comment_count: i64,
    /// Evidence on the item plus evidence on findings linked to it.
    pub evidence_count: i64,
}

#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct ChecklistComment {
    pub id: i64,
    pub author_id: i64,
    pub author: String,
    pub body: String,
    pub created_at: String,
}

/// A reusable checklist, as listed for picking or managing.
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct ChecklistTemplate {
    pub id: i64,
    pub name: String,
    pub engagement_type: String,
    pub item_count: i64,
}

/// One row of a checklist template, and of its CSV form.
#[derive(Clone, PartialEq, Eq, Hash, Debug, Default, Serialize, Deserialize)]
pub struct TemplateItem {
    pub item_ref: String,
    pub category: String,
    pub title: String,
}

/// Checklist CSV columns, in export order. Import accepts them in any order,
/// matched by name ignoring case; other columns are ignored.
pub const CHECKLIST_CSV_COLUMNS: [&str; 3] = ["ref", "category", "title"];
/// Largest checklist accepted from a CSV or the builder.
pub const MAX_CHECKLIST_ITEMS: usize = 500;

/// Reads checklist rows from CSV text (RFC 4180: quoted fields, doubled
/// quotes, CRLF or LF). Errors name the line so the user can fix the file.
pub fn parse_checklist_csv(text: &str) -> Result<Vec<TemplateItem>, String> {
    let records = parse_csv(text.trim_start_matches('\u{feff}'))?;
    let mut records = records
        .into_iter()
        .filter(|(_, r)| r.iter().any(|f| !f.trim().is_empty()));
    let (_, header) = records
        .next()
        .ok_or("The file is empty. Add a header row: ref,category,title")?;
    let column = |name: &str| {
        header
            .iter()
            .position(|h| h.trim().eq_ignore_ascii_case(name))
            .ok_or_else(|| {
                format!(
                    "Missing the \"{name}\" column. The header row needs ref, category and title."
                )
            })
    };
    let (r, c, t) = (column("ref")?, column("category")?, column("title")?);

    let mut items = Vec::new();
    for (line, record) in records {
        let field = |i: usize| {
            record
                .get(i)
                .map(|f| f.trim().to_owned())
                .unwrap_or_default()
        };
        items.push(TemplateItem {
            item_ref: field(r),
            category: field(c),
            title: field(t),
        });
        if let Err(e) = validate_item(items.last().expect("just pushed")) {
            return Err(format!("Line {line}: {e}"));
        }
    }
    validate_checklist(&items)?;
    Ok(items)
}

/// Rules for one row; shared by CSV import and the builder.
pub fn validate_item(item: &TemplateItem) -> Result<(), String> {
    let check = |name: &str, value: &str, max: usize| {
        if value.is_empty() {
            Err(format!("{name} is empty."))
        } else if value.chars().count() > max {
            Err(format!("{name} is longer than {max} characters."))
        } else {
            Ok(())
        }
    };
    check("Ref", &item.item_ref, 40)?;
    check("Category", &item.category, 100)?;
    check("Title", &item.title, 300)
}

/// Rules for a whole checklist: size and unique refs.
pub fn validate_checklist(items: &[TemplateItem]) -> Result<(), String> {
    if items.is_empty() {
        return Err("Add at least one item.".to_owned());
    }
    if items.len() > MAX_CHECKLIST_ITEMS {
        return Err(format!(
            "A checklist can have up to {MAX_CHECKLIST_ITEMS} items."
        ));
    }
    for (i, item) in items.iter().enumerate() {
        validate_item(item).map_err(|e| format!("Item {}: {e}", i + 1))?;
        if items[..i]
            .iter()
            .any(|o| o.item_ref.eq_ignore_ascii_case(&item.item_ref))
        {
            return Err(format!("Ref {} appears more than once.", item.item_ref));
        }
    }
    Ok(())
}

/// The checklist as CSV, readable by [`parse_checklist_csv`].
pub fn checklist_to_csv(items: &[TemplateItem]) -> String {
    let mut out = csv_row(CHECKLIST_CSV_COLUMNS);
    for i in items {
        out.push_str(&csv_row([&i.item_ref, &i.category, &i.title]));
    }
    out
}

/// One CSV line with CRLF. Fields are quoted when needed, and a field that a
/// spreadsheet would run as a formula (leading =, +, -, @, tab or CR) is
/// prefixed with an apostrophe so it stays text.
pub fn csv_row<S: AsRef<str>>(fields: impl IntoIterator<Item = S>) -> String {
    let cells: Vec<String> = fields
        .into_iter()
        .map(|f| {
            let f = f.as_ref();
            let f = if f.starts_with(['=', '+', '-', '@', '\t', '\r']) {
                format!("'{f}")
            } else {
                f.to_owned()
            };
            if f.contains([',', '"', '\n', '\r']) {
                format!("\"{}\"", f.replace('"', "\"\""))
            } else {
                f
            }
        })
        .collect();
    cells.join(",") + "\r\n"
}

/// Splits CSV text into records, each with its 1-based starting line.
fn parse_csv(text: &str) -> Result<Vec<(usize, Vec<String>)>, String> {
    let mut records = Vec::new();
    let mut record = Vec::new();
    let mut field = String::new();
    let (mut line, mut start, mut quoted) = (1, 1, false);
    let mut chars = text.chars().peekable();
    while let Some(ch) = chars.next() {
        match (quoted, ch) {
            (true, '"') if chars.peek() == Some(&'"') => {
                chars.next();
                field.push('"');
            }
            (true, '"') => quoted = false,
            (true, c) => {
                if c == '\n' {
                    line += 1;
                }
                field.push(c);
            }
            (false, '"') if field.is_empty() => quoted = true,
            (false, ',') => record.push(std::mem::take(&mut field)),
            (false, '\r') if chars.peek() == Some(&'\n') => {}
            (false, '\n' | '\r') => {
                record.push(std::mem::take(&mut field));
                records.push((start, std::mem::take(&mut record)));
                line += 1;
                start = line;
            }
            (false, c) => field.push(c),
        }
    }
    if quoted {
        return Err(format!("Line {start}: a quoted field is never closed."));
    }
    if !field.is_empty() || !record.is_empty() {
        record.push(field);
        records.push((start, record));
    }
    Ok(records)
}

// Scope ----------------------------------------------------------------

keyed_enum! {
    /// Which list a rules-of-engagement entry is on.
    ScopeSection {
        In => "in", "In scope";
        Out => "out", "Out of scope";
        Window => "window", "Testing windows";
        Contact => "contact", "Emergency contacts";
    }
}

impl ScopeSection {
    pub fn value_label(self) -> &'static str {
        match self {
            Self::In | Self::Out => "Target",
            Self::Window => "Days or dates",
            Self::Contact => "Name",
        }
    }

    /// The second field, which targets do not have.
    pub fn detail_label(self) -> Option<&'static str> {
        match self {
            Self::In | Self::Out => None,
            Self::Window => Some("Hours and time zone"),
            Self::Contact => Some("Phone or email"),
        }
    }

    pub fn note_label(self) -> &'static str {
        match self {
            Self::Contact => "Role",
            _ => "Note",
        }
    }
}

keyed_enum! {
    /// Why a target is flagged. A warning only: nothing is refused.
    ScopeVerdict {
        Out => "out", "Out of scope";
        Unlisted => "unlisted", "Not in scope list";
    }
}

#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct ScopeEntry {
    pub id: i64,
    pub section: ScopeSection,
    pub value: String,
    pub detail: String,
    pub note: String,
    pub added_by: String,
}

/// A finding or log entry whose target is outside the scope.
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct ScopeFlag {
    /// Of the finding or log entry.
    pub id: i64,
    /// Finding title, or when the logged action happened.
    pub label: String,
    pub target: String,
    pub verdict: ScopeVerdict,
}

#[derive(Clone, PartialEq, Debug, Default, Serialize, Deserialize)]
pub struct RulesOfEngagement {
    pub rules: String,
    pub entries: Vec<ScopeEntry>,
    pub findings: Vec<ScopeFlag>,
    pub oplog: Vec<ScopeFlag>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn role_permissions() {
        assert!(Role::Pm.can_manage() && Role::Pm.can_contribute());
        assert!(!Role::Pentester.can_manage() && Role::Pentester.can_contribute());
        assert!(!Role::Viewer.can_manage() && !Role::Viewer.can_contribute());
    }

    #[test]
    fn keys_round_trip() {
        for r in Role::ALL {
            assert_eq!(Role::from_key(r.key()), Some(*r));
        }
        for s in ItemStatus::ALL {
            assert_eq!(ItemStatus::from_key(s.key()), Some(*s));
        }
        for s in FixStatus::ALL {
            assert_eq!(FixStatus::from_key(s.key()), Some(*s));
        }
        assert_eq!(FixStatus::from_key("nope"), None);
        assert_eq!(Severity::from_key("nope"), None);
    }

    #[test]
    fn checklist_csv_round_trips() {
        let items = vec![
            TemplateItem {
                item_ref: "WEB-01".into(),
                category: "Auth, session".into(),
                title: "Cookie has \"Secure\" flag\nand HttpOnly".into(),
            },
            TemplateItem {
                item_ref: "WEB-02".into(),
                category: "Input".into(),
                title: "=HYPERLINK(\"http://x\")".into(),
            },
        ];
        let csv = checklist_to_csv(&items);
        assert!(csv.contains("\"'=HYPERLINK(\"\"http://x\"\")\""), "{csv}");
        let back = parse_checklist_csv(&csv).unwrap();
        assert_eq!(back[0], items[0]);
        // The formula guard survives as text, so the cell can't execute.
        assert_eq!(back[1].title, "'=HYPERLINK(\"http://x\")");
    }

    #[test]
    fn checklist_csv_import_rules() {
        // BOM, any column order and case, extra columns, CRLF, blank lines.
        let ok = "\u{feff}Title,Notes,REF,Category\r\nFirst,x,A-1,Cat\r\n\r\nSecond,,A-2,Cat\r\n";
        let items = parse_checklist_csv(ok).unwrap();
        assert_eq!(items.len(), 2);
        assert_eq!(items[1].item_ref, "A-2");

        let err = |t: &str| parse_checklist_csv(t).unwrap_err();
        assert!(err("").contains("empty"));
        assert!(err("ref,title\nA,B\n").contains("\"category\""));
        assert!(err("ref,category,title\nA,C,T\na,C,T2\n").contains("more than once"));
        assert!(err("ref,category,title\nA,C,T\n,C,T2\n").starts_with("Line 3: Ref is empty"));
        assert!(err("ref,category,title\n\"A,C,T\n").contains("never closed"));
        assert!(err("ref,category,title\n").contains("at least one"));
    }
}

// Search ----------------------------------------------------------------------

/// Shortest and longest text that can be searched for.
pub const SEARCH_MIN_CHARS: usize = 2;
pub const SEARCH_MAX_CHARS: usize = 200;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SearchKind {
    Finding,
    Evidence,
    Oplog,
    Checklist,
    Cleanup,
    Credential,
}

impl SearchKind {
    pub const ALL: [Self; 6] = [
        Self::Finding,
        Self::Evidence,
        Self::Oplog,
        Self::Checklist,
        Self::Cleanup,
        Self::Credential,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::Finding => "Findings",
            Self::Evidence => "Evidence",
            Self::Oplog => "Operation log",
            Self::Checklist => "Checklist notes",
            Self::Cleanup => "Cleanup",
            Self::Credential => "Credentials",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WorkspaceHit {
    pub kind: SearchKind,
    pub engagement_id: i64,
    pub engagement_name: String,
    /// The matching finding, evidence, log entry, checklist item, cleanup
    /// item or credential.
    pub id: i64,
    pub title: String,
    /// The first field that matched, and the text around the match.
    pub field: String,
    pub snippet: String,
    /// Page in the workspace that shows it.
    pub href: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SearchResults {
    pub query: String,
    pub hits: Vec<WorkspaceHit>,
    /// Kinds with more matches than were returned.
    pub truncated: Vec<SearchKind>,
}

// Assets ----------------------------------------------------------------------

keyed_enum! {
    /// What an asset is.
    AssetKind {
        Host => "host", "Host";
        WebApp => "web_app", "Web application";
        Service => "service", "Service";
        AccountDomain => "account_domain", "Account domain";
        Other => "other", "Other";
    }
}

keyed_enum! {
    /// Where an asset's addresses stand against the scope rules.
    AssetScope {
        InScope => "in", "In scope";
        Out => "out", "Out of scope";
        Unlisted => "unlisted", "Not in the scope list";
        Unknown => "unknown", "No scope to compare";
    }
}

/// An asset by name, for chips and pickers.
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct AssetRef {
    pub id: i64,
    pub name: String,
}

/// A finding shown under an asset.
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct AssetFinding {
    pub id: i64,
    pub title: String,
    pub severity: Severity,
}

#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct Asset {
    pub id: i64,
    pub kind: AssetKind,
    pub name: String,
    pub addresses: Vec<String>,
    pub notes: String,
    pub added_by: String,
    pub created_at: String,
    pub updated_at: String,
    /// Owned by another RFWT (arrived in a package), so read-only here.
    pub foreign: bool,
    pub scope: AssetScope,
    /// Findings a person linked to this asset.
    pub findings: Vec<AssetFinding>,
    /// Other findings whose target names one of its addresses.
    pub mentions: Vec<AssetFinding>,
    /// Log entries whose destination names one of its addresses.
    pub log_entries: i64,
    /// Evidence a person linked to this asset.
    #[serde(default)]
    pub evidence: Vec<AssetEvidence>,
    /// Log entries a person linked to this asset.
    #[serde(default)]
    pub linked_log: i64,
}

/// Evidence shown under an asset.
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct AssetEvidence {
    pub id: i64,
    pub title: String,
    /// A finding it is attached to, to link to; none while it is unsorted or
    /// only on a checklist item.
    pub finding_id: Option<i64>,
}

/// What the findings and log entries of an engagement mention, found by
/// comparing their targets with the assets' addresses. Entries without a
/// match are left out.
#[derive(Clone, PartialEq, Debug, Default, Serialize, Deserialize)]
pub struct AssetMatches {
    pub findings: Vec<(i64, Vec<AssetRef>)>,
    pub oplog: Vec<(i64, Vec<AssetRef>)>,
    /// The assets a person linked each log entry to, by entry id.
    #[serde(default)]
    pub oplog_links: Vec<(i64, Vec<AssetRef>)>,
    /// The assets a person linked each piece of evidence to, by evidence id.
    #[serde(default)]
    pub evidence_links: Vec<(i64, Vec<AssetRef>)>,
    /// Every asset, for the pickers.
    #[serde(default)]
    pub all: Vec<AssetRef>,
}

/// The assets on one finding's page.
#[derive(Clone, PartialEq, Debug, Default, Serialize, Deserialize)]
pub struct FindingAssets {
    pub linked: Vec<AssetRef>,
    /// Named by the finding's target but not linked.
    pub matched: Vec<AssetRef>,
    /// Not linked yet, for the picker.
    pub available: Vec<AssetRef>,
}

/// A target or destination that no asset covers yet.
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct AssetCandidate {
    pub text: String,
    pub kind: AssetKind,
    pub addresses: Vec<String>,
    /// Findings and log entries that name it.
    pub uses: i64,
}

// Infrastructure --------------------------------------------------------------

keyed_enum! {
    /// What a piece of the red team's own infrastructure is.
    InfraKind {
        Redirector => "redirector", "Redirector";
        Domain => "domain", "Domain";
        C2Server => "c2_server", "C2 server";
        Implant => "implant", "Implant";
        Other => "other", "Other";
    }
}

impl InfraKind {
    /// The heading over the items of this kind.
    pub fn plural(self) -> &'static str {
        match self {
            Self::Redirector => "Redirectors",
            Self::Domain => "Domains",
            Self::C2Server => "C2 servers",
            Self::Implant => "Implants",
            Self::Other => "Other",
        }
    }
}

keyed_enum! {
    /// Where a piece of infrastructure stands. One set for every kind:
    /// planned (set up or built, not in use yet), active (in use), burned
    /// (found or blocked by the defenders, not to be used again) and retired
    /// (taken down or no longer used, without having been found).
    InfraStatus {
        Planned => "planned", "Planned";
        Active => "active", "Active";
        Burned => "burned", "Burned";
        Retired => "retired", "Retired";
    }
}

/// A redirector, domain, C2 server, implant or other piece of the team's own
/// infrastructure.
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct InfraItem {
    pub id: i64,
    pub kind: InfraKind,
    pub name: String,
    /// Host, IP address, domain or implant id; may be empty.
    pub address: String,
    pub status: InfraStatus,
    pub notes: String,
    /// The asset an implant runs on.
    pub asset: Option<AssetRef>,
    pub added_by: String,
    pub created_at: String,
    pub updated_at: String,
    /// Owned by another RFWT (arrived in a package), so read-only here.
    pub foreign: bool,
}

// Credentials -----------------------------------------------------------------

keyed_enum! {
    /// What a stored credential is.
    CredentialKind {
        Password => "password", "Password";
        Hash => "hash", "Hash";
        Token => "token", "Token";
        Key => "key", "Key";
        Other => "other", "Other";
    }
}

impl CredentialKind {
    /// The heading over the entries of this kind.
    pub fn plural(self) -> &'static str {
        match self {
            Self::Password => "Passwords",
            Self::Hash => "Hashes",
            Self::Token => "Tokens and cookies",
            Self::Key => "Keys",
            Self::Other => "Other",
        }
    }
}

keyed_enum! {
    /// Whether a credential works: unknown (not tried yet), valid (worked
    /// when it was last tried), invalid (did not work) and changed (the
    /// client changed or disabled it after it was found).
    CredentialStatus {
        Unknown => "unknown", "Not tried";
        Valid => "valid", "Valid";
        Invalid => "invalid", "Invalid";
        Changed => "changed", "Changed by client";
    }
}

/// A credential or other loot found during the engagement, as lists show
/// it. The secret value is not part of this: it is read one entry at a
/// time, on request.
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct Credential {
    pub id: i64,
    pub kind: CredentialKind,
    /// The system or service it is for.
    pub system: String,
    /// The account name; empty for a bare token or key.
    pub account: String,
    /// The asset it is for.
    pub asset: Option<AssetRef>,
    /// Where it was found.
    pub found: String,
    /// The evidence or the log entry it was found in, when one is linked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<CredentialSource>,
    pub status: CredentialStatus,
    pub notes: String,
    pub added_by: String,
    pub created_at: String,
    pub updated_at: String,
    /// Owned by another RFWT (arrived in a package), so read-only here.
    pub foreign: bool,
}

/// What a credential can be linked to as the place it was found.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CredentialSourceKind {
    Evidence,
    Oplog,
}

impl CredentialSourceKind {
    /// The word a person types before the number, and that the list offers.
    pub fn word(self) -> &'static str {
        match self {
            Self::Evidence => "evidence",
            Self::Oplog => "log",
        }
    }
}

/// The piece of evidence or the operation log entry a credential was found
/// in.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct CredentialSource {
    pub kind: CredentialSourceKind,
    pub id: i64,
    /// The title of the evidence, or the time and command of the log entry.
    pub label: String,
    /// The page that shows it.
    pub href: String,
}

impl CredentialSource {
    /// How the form names it: the word and number that are read back, then
    /// the label for the person.
    pub fn choice(&self) -> String {
        format!("{} {} \u{00b7} {}", self.kind.word(), self.id, self.label)
    }
}

/// What the Credentials page shows.
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct CredentialStore {
    /// Whether this RFWT seals its secrets. Without that there is no store:
    /// `entries` is empty and nothing can be added.
    pub sealed: bool,
    pub entries: Vec<Credential>,
    /// The engagement's assets, to choose the one an entry is for.
    pub assets: Vec<AssetRef>,
    /// The newest evidence and log entries, to choose where an entry was
    /// found. Older ones are named by their number.
    #[serde(default)]
    pub sources: Vec<CredentialSource>,
}

// Live ----------------------------------------------------------------

/// A member a finding can be assigned to (or is assigned to).
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct Assignee {
    pub user_id: i64,
    pub username: String,
    pub display_name: String,
}

/// One finding's assignment, as the findings list and finding page show it.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct FindingAssignment {
    pub finding_id: i64,
    pub assignee: Assignee,
    pub assigned_at: String,
}

// Redaction ----------------------------------------------------------------

fn is_false(v: &bool) -> bool {
    !*v
}

/// What is known about the redacted copy of a piece of evidence. Never holds
/// the text that was removed.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct RedactionInfo {
    /// SHA-256 of the original text (the evidence's own hash).
    pub original_sha256: String,
    /// SHA-256 of the redacted text, computed like the original's.
    pub redacted_sha256: String,
    /// How many regions were replaced.
    pub spans: usize,
    pub made_by: String,
    pub made_at: String,
    /// The evidence changed after the redaction was made (an update arrived
    /// in a package), so the redaction may no longer fit it.
    #[serde(default, skip_serializing_if = "is_false")]
    pub stale: bool,
    /// The redacted copy of a screenshot is known not to be its original
    /// with the boxes painted: a browser drew it, before the server made the
    /// copies itself.
    #[serde(default, skip_serializing_if = "is_false")]
    pub old_copy: bool,
}

/// One box drawn over a screenshot, in the pixels of the original image.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct Region {
    pub x: u32,
    pub y: u32,
    pub w: u32,
    pub h: u32,
}

/// The original text of redacted evidence, shown to PMs on request.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct OriginalText {
    pub body: String,
    pub body2: String,
}

// Taxonomy --------------------------------------------------------------------

/// CWE, MITRE ATT&CK and OWASP ids on one finding or operation log entry, in
/// the canonical form (`CWE-79`, `T1059.001`, `A01:2021`). Log entries only
/// use `attack`.
#[derive(Clone, Default, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct Taxonomy {
    #[serde(default)]
    pub cwe: Vec<String>,
    #[serde(default)]
    pub attack: Vec<String>,
    /// OWASP categories; absent in data written before they existed.
    #[serde(default)]
    pub owasp: Vec<String>,
}

impl Taxonomy {
    pub fn is_empty(&self) -> bool {
        self.cwe.is_empty() && self.attack.is_empty() && self.owasp.is_empty()
    }
}

/// The ids of every finding and log entry on an engagement, by row id. Rows
/// without any are left out.
#[derive(Clone, Default, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct EngagementTaxonomy {
    pub findings: Vec<(i64, Taxonomy)>,
    pub oplog: Vec<(i64, Taxonomy)>,
}
