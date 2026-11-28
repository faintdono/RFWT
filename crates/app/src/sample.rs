//! Sample engagement data used by the UI until persistence exists.
//! Everything here is fictional; hostnames use the reserved `.example` TLD.

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum EngagementStatus {
    Active,
    Reporting,
    Closed,
}

impl EngagementStatus {
    pub fn label(self) -> &'static str {
        match self {
            Self::Active => "Active",
            Self::Reporting => "Reporting",
            Self::Closed => "Closed",
        }
    }

    pub fn key(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Reporting => "reporting",
            Self::Closed => "closed",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Role {
    Lead,
    Tester,
    Reviewer,
}

impl Role {
    pub fn label(self) -> &'static str {
        match self {
            Self::Lead => "Lead",
            Self::Tester => "Tester",
            Self::Reviewer => "Reviewer",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Member {
    pub name: &'static str,
    pub role: Role,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Engagement {
    pub id: &'static str,
    pub name: &'static str,
    pub client: &'static str,
    pub kind: &'static str,
    pub window: &'static str,
    pub status: EngagementStatus,
    pub scope: &'static [&'static str],
    pub team: &'static [Member],
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn label(self) -> &'static str {
        match self {
            Self::Info => "Info",
            Self::Low => "Low",
            Self::Medium => "Medium",
            Self::High => "High",
            Self::Critical => "Critical",
        }
    }

    pub fn key(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum EvidenceKind {
    Http,
    Screenshot,
    Output,
}

impl EvidenceKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Http => "HTTP",
            Self::Screenshot => "Screenshot",
            Self::Output => "Tool output",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum EvidenceBody {
    Http {
        request: &'static str,
        response: &'static str,
    },
    Screenshot {
        file: &'static str,
    },
    Output {
        tool: &'static str,
        text: &'static str,
    },
}

impl EvidenceBody {
    pub fn kind(&self) -> EvidenceKind {
        match self {
            Self::Http { .. } => EvidenceKind::Http,
            Self::Screenshot { .. } => EvidenceKind::Screenshot,
            Self::Output { .. } => EvidenceKind::Output,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Evidence {
    pub id: u32,
    pub engagement: &'static str,
    pub title: &'static str,
    pub target: &'static str,
    pub checklist_ref: Option<&'static str>,
    pub severity: Option<Severity>,
    pub author: &'static str,
    pub added: &'static str,
    pub body: EvidenceBody,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ItemStatus {
    NotStarted,
    NoIssue,
    Finding,
    NotApplicable,
}

impl ItemStatus {
    pub const ALL: [ItemStatus; 4] = [
        Self::NotStarted,
        Self::NoIssue,
        Self::Finding,
        Self::NotApplicable,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::NotStarted => "Not started",
            Self::NoIssue => "No issue",
            Self::Finding => "Finding",
            Self::NotApplicable => "N/A",
        }
    }

    pub fn key(self) -> &'static str {
        match self {
            Self::NotStarted => "not-started",
            Self::NoIssue => "no-issue",
            Self::Finding => "finding",
            Self::NotApplicable => "n-a",
        }
    }

    pub fn from_key(key: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|s| s.key() == key)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ChecklistItem {
    pub id: &'static str,
    pub category: &'static str,
    pub title: &'static str,
}

/// A subset of the OWASP Web Security Testing Guide (v4.2).
pub static CHECKLIST: &[ChecklistItem] = &[
    ChecklistItem {
        id: "WSTG-INFO-02",
        category: "Information gathering",
        title: "Fingerprint web server",
    },
    ChecklistItem {
        id: "WSTG-INFO-05",
        category: "Information gathering",
        title: "Review web page content for information leakage",
    },
    ChecklistItem {
        id: "WSTG-ATHN-02",
        category: "Authentication",
        title: "Testing for default credentials",
    },
    ChecklistItem {
        id: "WSTG-ATHN-04",
        category: "Authentication",
        title: "Testing for bypassing authentication schema",
    },
    ChecklistItem {
        id: "WSTG-ATHZ-02",
        category: "Authorization",
        title: "Testing for bypassing authorization schema",
    },
    ChecklistItem {
        id: "WSTG-ATHZ-04",
        category: "Authorization",
        title: "Testing for insecure direct object references",
    },
    ChecklistItem {
        id: "WSTG-SESS-02",
        category: "Session management",
        title: "Testing for cookies attributes",
    },
    ChecklistItem {
        id: "WSTG-INPV-01",
        category: "Input validation",
        title: "Testing for reflected cross-site scripting",
    },
    ChecklistItem {
        id: "WSTG-INPV-05",
        category: "Input validation",
        title: "Testing for SQL injection",
    },
];

pub static ENGAGEMENTS: &[Engagement] = &[
    Engagement {
        id: "harbourline-portal",
        name: "Harbourline customer portal",
        client: "Harbourline Logistics",
        kind: "Web application pentest",
        window: "2026-11-16 to 2026-12-04",
        status: EngagementStatus::Active,
        scope: &[
            "https://portal.harbourline.example",
            "https://api.harbourline.example/v2",
        ],
        team: &[
            Member {
                name: "Nok Siriwan",
                role: Role::Lead,
            },
            Member {
                name: "Mateo Varga",
                role: Role::Tester,
            },
            Member {
                name: "Priya Raman",
                role: Role::Reviewer,
            },
        ],
    },
    Engagement {
        id: "kestrel-internal",
        name: "Kestrel internal red team",
        client: "Kestrel Mutual",
        kind: "Red team operation",
        window: "2026-10-05 to 2026-11-13",
        status: EngagementStatus::Reporting,
        scope: &["corp.kestrel.example", "VPN gateway vpn.kestrel.example"],
        team: &[
            Member {
                name: "Mateo Varga",
                role: Role::Lead,
            },
            Member {
                name: "Ines Okafor",
                role: Role::Tester,
            },
        ],
    },
    Engagement {
        id: "orchard-api",
        name: "Orchard patient API review",
        client: "Orchard Health",
        kind: "API pentest",
        window: "2026-08-03 to 2026-08-14",
        status: EngagementStatus::Closed,
        scope: &["https://api.orchard.example"],
        team: &[Member {
            name: "Priya Raman",
            role: Role::Lead,
        }],
    },
];

pub static EVIDENCE: &[Evidence] = &[
    Evidence {
        id: 1,
        engagement: "harbourline-portal",
        title: "Invoice of another tenant readable by ID",
        target: "GET /api/v2/invoices/{id}",
        checklist_ref: Some("WSTG-ATHZ-04"),
        severity: Some(Severity::High),
        author: "Mateo Varga",
        added: "2026-11-24 14:12",
        body: EvidenceBody::Http {
            request: "GET /api/v2/invoices/48213 HTTP/1.1\n\
                      Host: api.harbourline.example\n\
                      Authorization: Bearer [redacted, tenant c_1022]\n\
                      Accept: application/json",
            response: "HTTP/1.1 200 OK\n\
                       Content-Type: application/json\n\
                       \n\
                       {\"id\":48213,\"customer_id\":\"c_7781\",\"total\":\"1240.00\",\"status\":\"paid\"}",
        },
    },
    Evidence {
        id: 2,
        engagement: "harbourline-portal",
        title: "Search term reflected without encoding",
        target: "GET /search?q=",
        checklist_ref: Some("WSTG-INPV-01"),
        severity: Some(Severity::Medium),
        author: "Nok Siriwan",
        added: "2026-11-25 09:40",
        body: EvidenceBody::Http {
            request: "GET /search?q=%3Cscript%3Ealert(document.domain)%3C%2Fscript%3E HTTP/1.1\n\
                      Host: portal.harbourline.example",
            response: "HTTP/1.1 200 OK\n\
                       Content-Type: text/html; charset=utf-8\n\
                       \n\
                       <p>No results for <script>alert(document.domain)</script></p>",
        },
    },
    Evidence {
        id: 3,
        engagement: "harbourline-portal",
        title: "Admin panel reachable after header bypass",
        target: "https://portal.harbourline.example/admin",
        checklist_ref: Some("WSTG-ATHN-04"),
        severity: Some(Severity::Critical),
        author: "Mateo Varga",
        added: "2026-11-26 16:05",
        body: EvidenceBody::Screenshot {
            file: "admin-panel-x-original-url.png",
        },
    },
    Evidence {
        id: 4,
        engagement: "harbourline-portal",
        title: "Service versions on exposed ports",
        target: "portal.harbourline.example",
        checklist_ref: Some("WSTG-INFO-02"),
        severity: Some(Severity::Info),
        author: "Nok Siriwan",
        added: "2026-11-17 10:21",
        body: EvidenceBody::Output {
            tool: "nmap",
            text: "$ nmap -sV -p 443,8443 portal.harbourline.example\n\
                   PORT     STATE SERVICE  VERSION\n\
                   443/tcp  open  ssl/http nginx 1.24.0\n\
                   8443/tcp open  ssl/http Apache Tomcat 9.0.80",
        },
    },
    Evidence {
        id: 5,
        engagement: "kestrel-internal",
        title: "Kerberoastable service account",
        target: "corp.kestrel.example",
        checklist_ref: None,
        severity: Some(Severity::High),
        author: "Ines Okafor",
        added: "2026-10-21 11:48",
        body: EvidenceBody::Output {
            tool: "impacket GetUserSPNs",
            text: "ServicePrincipalName           Name        MemberOf\n\
                   MSSQLSvc/sql02.corp.kestrel.example  svc_sql02   CN=SQL Admins",
        },
    },
];

pub fn engagement(id: &str) -> Option<&'static Engagement> {
    ENGAGEMENTS.iter().find(|e| e.id == id)
}

pub fn evidence_for(engagement: &str) -> impl Iterator<Item = &'static Evidence> + '_ {
    EVIDENCE.iter().filter(move |e| e.engagement == engagement)
}

/// Starting checklist status for each item in [`CHECKLIST`], in the same order.
pub fn checklist_status(engagement: &str) -> Vec<ItemStatus> {
    use ItemStatus::*;
    match engagement {
        "harbourline-portal" => vec![
            NoIssue, NoIssue, NoIssue, Finding, NotStarted, Finding, NotStarted, Finding,
            NotStarted,
        ],
        "orchard-api" => vec![
            NoIssue,
            NoIssue,
            NoIssue,
            NoIssue,
            NoIssue,
            NoIssue,
            NotApplicable,
            NotApplicable,
            NoIssue,
        ],
        _ => vec![NotStarted; CHECKLIST.len()],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evidence_ids_are_unique_and_reference_known_records() {
        let mut ids: Vec<u32> = EVIDENCE.iter().map(|e| e.id).collect();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), EVIDENCE.len());

        for e in EVIDENCE {
            assert!(engagement(e.engagement).is_some(), "{}", e.engagement);
            if let Some(r) = e.checklist_ref {
                assert!(CHECKLIST.iter().any(|c| c.id == r), "{r}");
            }
        }
    }

    #[test]
    fn checklist_status_matches_checklist_length() {
        for e in ENGAGEMENTS {
            assert_eq!(checklist_status(e.id).len(), CHECKLIST.len(), "{}", e.id);
        }
    }

    #[test]
    fn item_status_keys_round_trip() {
        for s in ItemStatus::ALL {
            assert_eq!(ItemStatus::from_key(s.key()), Some(s));
        }
    }
}
