//! Importing scanner output. Nmap results are observations, so each host
//! becomes an operation log entry; Burp issues become findings with their
//! requests and responses. The input is untrusted XML.

use std::{collections::BTreeMap, path::Path};

use roxmltree::{Document, Node, ParsingOptions};
use sqlx::SqlitePool;

use super::{AppError, activity, evidence, files};
use crate::model::{CurrentUser, EvidenceKind, EvidenceOwner, ScanSummary, Severity};

pub const MAX_SCAN_BYTES: usize = 20 * 1024 * 1024;
const MAX_ITEMS: usize = 2_000;
/// Requests and responses kept per finding.
const MAX_INSTANCES: usize = 20;
const MAX_BODY: usize = 200_000;

#[derive(Debug)]
struct Host {
    address: String,
    command: String,
    at: Option<String>,
    output: String,
}

#[derive(Debug)]
struct Issue {
    title: String,
    severity: Severity,
    target: String,
    description: String,
    remediation: String,
    /// (label, request, response)
    instances: Vec<(String, String, String)>,
}

#[derive(Debug)]
enum Scan {
    Nmap(Vec<Host>),
    Burp(Vec<Issue>),
}

fn child<'a>(node: Node<'a, 'a>, name: &str) -> Option<Node<'a, 'a>> {
    node.children().find(|c| c.has_tag_name(name))
}

fn text(node: Node<'_, '_>, name: &str) -> String {
    child(node, name)
        .and_then(|c| c.text())
        .unwrap_or_default()
        .trim()
        .to_owned()
}

fn clip(s: &str, max: usize) -> String {
    s.chars().take(max).collect()
}

/// Burp writes HTML fragments; keep their text only.
fn plain(html: &str) -> String {
    let mut out = String::new();
    let mut tag = None::<String>;
    for c in html.chars() {
        match (c, tag.as_mut()) {
            ('<', _) => tag = Some(String::new()),
            ('>', Some(t)) => {
                let name = t.trim_start_matches('/');
                if ["p", "br", "li", "ul", "ol"]
                    .iter()
                    .any(|n| name.starts_with(n))
                    && !out.ends_with('\n')
                {
                    out.push('\n');
                }
                tag = None;
            }
            (c, Some(t)) => t.push(c),
            (c, None) => out.push(c),
        }
    }
    out.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&nbsp;", " ")
        .replace("&amp;", "&")
        .trim()
        .to_owned()
}

fn base64(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let (mut buffer, mut bits) = (0u32, 0);
    for c in s.bytes().filter(|b| !b.is_ascii_whitespace() && *b != b'=') {
        let value = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        buffer = (buffer << 6) | u32::from(value);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buffer >> bits) as u8);
        }
    }
    Some(out)
}

fn message(node: Node<'_, '_>, name: &str) -> String {
    let Some(el) = child(node, name) else {
        return String::new();
    };
    let raw = el.text().unwrap_or_default();
    let decoded = if el.attribute("base64") == Some("true") {
        base64(raw).map(|b| String::from_utf8_lossy(&b).into_owned())
    } else {
        Some(raw.to_owned())
    };
    clip(&decoded.unwrap_or_default(), MAX_BODY)
}

fn nmap(root: Node<'_, '_>) -> Vec<Host> {
    let command = root.attribute("args").unwrap_or("nmap").to_owned();
    let mut hosts = Vec::new();
    for host in root.children().filter(|c| c.has_tag_name("host")) {
        let Some(ip) = child(host, "address").and_then(|a| a.attribute("addr")) else {
            continue;
        };
        let mut lines = Vec::new();
        for port in child(host, "ports")
            .into_iter()
            .flat_map(|p| p.children())
            .filter(|p| p.has_tag_name("port"))
        {
            let open = child(port, "state").and_then(|s| s.attribute("state")) == Some("open");
            if !open {
                continue;
            }
            let service = child(port, "service");
            let get = |a| service.and_then(|s| s.attribute(a)).unwrap_or_default();
            let version = [get("product"), get("version")].join(" ");
            lines.push(
                format!(
                    "{}/{}  {}  {}",
                    port.attribute("portid").unwrap_or("?"),
                    port.attribute("protocol").unwrap_or("?"),
                    get("name"),
                    version.trim()
                )
                .trim_end()
                .to_owned(),
            );
        }
        if lines.is_empty() {
            continue;
        }
        let at = host
            .attribute("starttime")
            .or_else(|| root.attribute("start"))
            .and_then(|t| t.parse::<i64>().ok())
            .map(|t| t.to_string());
        hosts.push(Host {
            address: ip.to_owned(),
            command: command.clone(),
            at,
            output: lines.join("\n"),
        });
    }
    hosts
}

fn burp(root: Node<'_, '_>) -> Vec<Issue> {
    let mut issues: BTreeMap<(String, String), Issue> = BTreeMap::new();
    for node in root.children().filter(|c| c.has_tag_name("issue")) {
        let title = clip(&text(node, "name"), 300);
        let target = clip(&text(node, "host"), 2_000);
        if title.is_empty() {
            continue;
        }
        let path = text(node, "path");
        let severity = match text(node, "severity").as_str() {
            "High" => Severity::High,
            "Medium" => Severity::Medium,
            "Low" => Severity::Low,
            _ => Severity::Info,
        };
        let issue = issues
            .entry((title.clone(), target.clone()))
            .or_insert_with(|| {
                let background = plain(&text(node, "issueBackground"));
                let detail = plain(&text(node, "issueDetail"));
                let fix = [
                    plain(&text(node, "remediationBackground")),
                    plain(&text(node, "remediationDetail")),
                ];
                Issue {
                    title,
                    severity,
                    target,
                    description: clip(
                        format!(
                            "{detail}\n\n{background}\n\nImported from Burp (confidence: {}).",
                            text(node, "confidence")
                        )
                        .trim(),
                        100_000,
                    ),
                    remediation: clip(fix.join("\n\n").trim(), 50_000),
                    instances: Vec::new(),
                }
            });
        for pair in node
            .children()
            .filter(|c| c.has_tag_name("requestresponse"))
        {
            let (request, response) = (message(pair, "request"), message(pair, "response"));
            if !request.trim().is_empty() && issue.instances.len() < MAX_INSTANCES {
                issue.instances.push((path.clone(), request, response));
            }
        }
    }
    issues.into_values().collect()
}

fn parse(xml: &str) -> Result<Scan, AppError> {
    if xml.len() > MAX_SCAN_BYTES {
        return Err(AppError::invalid("The scan file is larger than 20 MB."));
    }
    // Both tools write a DOCTYPE. The parser never fetches anything and
    // limits entity expansion.
    let options = ParsingOptions {
        allow_dtd: true,
        ..ParsingOptions::default()
    };
    let doc = Document::parse_with_options(xml, options)
        .map_err(|_| AppError::invalid("That is not a readable XML file."))?;
    let root = doc.root_element();
    let scan = match root.tag_name().name() {
        "nmaprun" => Scan::Nmap(nmap(root)),
        "issues" => Scan::Burp(burp(root)),
        _ => {
            return Err(AppError::invalid(
                "Use Nmap XML (-oX) or a Burp XML issue report.",
            ));
        }
    };
    let count = match &scan {
        Scan::Nmap(h) => h.len(),
        Scan::Burp(i) => i.len(),
    };
    match count {
        0 => Err(AppError::invalid(
            "Nothing to import: no open ports or issues in that file.",
        )),
        n if n > MAX_ITEMS => Err(AppError::invalid(
            "More than 2000 items. Narrow the scan and export again.",
        )),
        _ => Ok(scan),
    }
}

/// Reads the file and, with `apply`, adds what is not on the engagement yet.
/// The caller must already have authorized the user to contribute.
pub async fn import(
    pool: &SqlitePool,
    files_dir: &Path,
    engagement_id: i64,
    user: &CurrentUser,
    xml: &str,
    apply: bool,
) -> Result<ScanSummary, AppError> {
    let scan = parse(xml)?;
    let digest = files::sha256_hex(xml.as_bytes());
    let summary = match scan {
        Scan::Nmap(hosts) => {
            let mut new = Vec::new();
            let mut skipped = 0;
            for host in hosts {
                let (known,): (bool,) = sqlx::query_as(
                    "SELECT EXISTS (SELECT 1 FROM oplog_entries WHERE engagement_id = ?
                        AND tool = 'nmap' AND destination = ? AND command = ? AND output = ?)",
                )
                .bind(engagement_id)
                .bind(&host.address)
                .bind(&host.command)
                .bind(&host.output)
                .fetch_one(pool)
                .await?;
                if known {
                    skipped += 1;
                    continue;
                }
                new.push(format!(
                    "{}: {} open port(s)",
                    host.address,
                    host.output.lines().count()
                ));
                if apply {
                    sqlx::query(
                        "INSERT INTO oplog_entries (engagement_id, at, operator_id, operator,
                             destination, tool, command, output, note)
                         VALUES (?, COALESCE(strftime('%Y-%m-%dT%H:%M:%SZ', ?, 'unixepoch'),
                                             strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
                             ?, ?, ?, 'nmap', ?, ?, ?)",
                    )
                    .bind(engagement_id)
                    .bind(&host.at)
                    .bind(user.id)
                    .bind(&user.display_name)
                    .bind(&host.address)
                    .bind(clip(&host.command, 20_000))
                    .bind(clip(&host.output, 500_000))
                    .bind(format!("Imported from Nmap XML, sha256 {digest}"))
                    .execute(pool)
                    .await?;
                }
            }
            ScanSummary {
                tool: "Nmap".into(),
                kind: "log entries".into(),
                new,
                skipped,
            }
        }
        Scan::Burp(issues) => {
            let mut new = Vec::new();
            let mut skipped = 0;
            for issue in issues {
                let (known,): (bool,) = sqlx::query_as(
                    "SELECT EXISTS (SELECT 1 FROM findings
                     WHERE engagement_id = ? AND title = ? AND target = ?)",
                )
                .bind(engagement_id)
                .bind(&issue.title)
                .bind(&issue.target)
                .fetch_one(pool)
                .await?;
                if known {
                    skipped += 1;
                    continue;
                }
                new.push(format!(
                    "{} · {} · {}",
                    issue.severity.label(),
                    issue.title,
                    issue.target
                ));
                if apply {
                    add_finding(pool, files_dir, engagement_id, user, issue, xml).await?;
                }
            }
            ScanSummary {
                tool: "Burp".into(),
                kind: "findings".into(),
                new,
                skipped,
            }
        }
    };
    if apply && !summary.new.is_empty() {
        activity::record(
            pool,
            engagement_id,
            user,
            "import.applied",
            format!(
                "Imported {} {} from {} XML, sha256 {digest}",
                summary.new.len(),
                summary.kind,
                summary.tool
            ),
        )
        .await?;
    }
    Ok(summary)
}

async fn add_finding(
    pool: &SqlitePool,
    files_dir: &Path,
    engagement_id: i64,
    user: &CurrentUser,
    issue: Issue,
    xml: &str,
) -> Result<(), AppError> {
    let (finding,): (i64,) = sqlx::query_as(
        "INSERT INTO findings (engagement_id, title, severity, target, description,
             remediation, created_by)
         VALUES (?, ?, ?, ?, ?, ?, ?) RETURNING id",
    )
    .bind(engagement_id)
    .bind(&issue.title)
    .bind(issue.severity.key())
    .bind(&issue.target)
    .bind(&issue.description)
    .bind(&issue.remediation)
    .bind(user.id)
    .fetch_one(pool)
    .await?;
    let owner = EvidenceOwner::Finding(finding);
    for (path, request, response) in &issue.instances {
        let title = clip(&format!("Burp: {path}"), 300);
        evidence::add_text(
            pool,
            engagement_id,
            owner,
            EvidenceKind::Http,
            &title,
            request,
            response,
            user.id,
        )
        .await?;
    }
    // The report itself, stored once and linked to every finding it produced.
    files::store_upload(
        pool,
        files_dir,
        engagement_id,
        owner,
        user.id,
        "Burp issue report",
        "burp-issues.xml",
        xml.as_bytes(),
    )
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const NMAP: &str = r#"<?xml version="1.0"?><!DOCTYPE nmaprun>
<nmaprun args="nmap -sV 10.0.0.5" start="1767225600">
 <host starttime="1767225600"><address addr="10.0.0.5" addrtype="ipv4"/><ports>
  <port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="8.2"/></port>
  <port protocol="tcp" portid="23"><state state="closed"/></port>
 </ports></host>
 <host><address addr="10.0.0.6"/><ports/></host>
</nmaprun>"#;

    const BURP: &str = r#"<?xml version="1.0"?>
<!DOCTYPE issues [<!ELEMENT issues (issue*)>]>
<issues>
 <issue><name>SQL injection</name><host ip="10.0.0.5">https://app.test</host><path>/a</path>
  <severity>High</severity><confidence>Certain</confidence>
  <issueBackground><![CDATA[<p>Bad &amp; unsafe.</p>]]></issueBackground>
  <requestresponse><request base64="true">R0VUIC9hIEhUVFAvMS4x</request><response base64="false">HTTP/1.1 500</response></requestresponse>
 </issue>
 <issue><name>SQL injection</name><host>https://app.test</host><path>/b</path><severity>High</severity>
  <requestresponse><request base64="true">R0VUIC9iIEhUVFAvMS4x</request></requestresponse>
 </issue>
</issues>"#;

    #[test]
    fn reads_nmap_and_burp() {
        let Scan::Nmap(hosts) = parse(NMAP).unwrap() else {
            panic!("nmap")
        };
        assert_eq!(hosts.len(), 1);
        assert_eq!(hosts[0].output, "22/tcp  ssh  OpenSSH 8.2");

        let Scan::Burp(issues) = parse(BURP).unwrap() else {
            panic!("burp")
        };
        assert_eq!(issues.len(), 1, "same issue on one host is one finding");
        assert!(issues[0].description.contains("Bad & unsafe."));
        assert_eq!(issues[0].instances.len(), 2);
        assert_eq!(issues[0].instances[0].1, "GET /a HTTP/1.1");
    }

    #[test]
    fn refuses_other_and_hostile_input() {
        assert!(parse("<html/>").is_err());
        assert!(parse("not xml").is_err());
        // External entities are never fetched; expansion bombs are refused.
        assert!(
            parse(r#"<!DOCTYPE issues [<!ENTITY x SYSTEM "file:///etc/passwd">]><issues><issue><name>&x;</name></issue></issues>"#)
                .is_err()
        );
        let mut bomb = String::from("<!DOCTYPE issues [<!ENTITY a0 \"aaaaaaaaaa\">");
        for i in 1..12 {
            let prev = format!("&a{};", i - 1);
            bomb.push_str(&format!("<!ENTITY a{i} \"{}\">", prev.repeat(10)));
        }
        bomb.push_str("]><issues><issue><name>&a11;</name></issue></issues>");
        assert!(parse(&bomb).is_err());
    }

    #[tokio::test]
    async fn imports_once() {
        let pool = SqlitePool::connect("sqlite::memory:").await.unwrap();
        sqlx::migrate!("./migrations").run(&pool).await.unwrap();
        for sql in [
            "INSERT INTO users (username, display_name, password_hash) VALUES ('a', 'Ann', 'x')",
            "INSERT INTO engagements (name, client, kind, starts_on, ends_on, status)
             VALUES ('E', 'C', 'K', '2026-01-01', '2026-01-02', 'active')",
        ] {
            sqlx::query(sql).execute(&pool).await.unwrap();
        }
        let user = CurrentUser {
            id: 1,
            username: "a".into(),
            display_name: "Ann".into(),
            is_admin: false,
        };
        let dir = std::env::temp_dir().join(format!("rfwt-scan-{}", std::process::id()));
        let preview = import(&pool, &dir, 1, &user, BURP, false).await.unwrap();
        assert_eq!((preview.new.len(), preview.skipped), (1, 0));
        for xml in [NMAP, BURP] {
            assert_eq!(
                import(&pool, &dir, 1, &user, xml, true)
                    .await
                    .unwrap()
                    .new
                    .len(),
                1
            );
            let again = import(&pool, &dir, 1, &user, xml, true).await.unwrap();
            assert_eq!((again.new.len(), again.skipped), (0, 1));
        }
        let (at,): (String,) = sqlx::query_as("SELECT at FROM oplog_entries")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(at, "2026-01-01T00:00:00Z");
        let (n,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM evidence_links")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(n, 3, "two requests and the report");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
