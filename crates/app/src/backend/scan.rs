//! Importing scanner output. Nmap results are observations, so each host
//! becomes an operation log entry. Burp issues, Nessus plugin results and
//! Nuclei matches become findings with their requests, responses or output.
//! The input is untrusted XML or JSON Lines.

use std::{
    collections::{BTreeMap, HashMap},
    path::Path,
};

use roxmltree::{Document, Node, ParsingOptions};
use serde_json::Value;
use sqlx::SqlitePool;

use super::{AppError, activity, evidence, files};
use crate::model::{CurrentUser, EvidenceKind, EvidenceOwner, ScanSummary, Severity};

pub const MAX_SCAN_BYTES: usize = 20 * 1024 * 1024;
const MAX_ITEMS: usize = 2_000;
/// Requests, responses or outputs kept per finding.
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
    /// One reference per line.
    refs: String,
    instances: Vec<Instance>,
}

/// One piece of text evidence for a finding.
#[derive(Debug, PartialEq)]
struct Instance {
    title: String,
    kind: EvidenceKind,
    body: String,
    /// The response, for HTTP evidence.
    body2: String,
}

#[derive(Debug)]
enum Scan {
    Nmap(Vec<Host>),
    Burp(Vec<Issue>),
    Nessus(Vec<Issue>),
    Nuclei(Vec<Issue>),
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

/// At most `max` bytes, the unit the finding forms limit their fields in.
fn clip_bytes(s: &str, max: usize) -> String {
    let mut end = s.len().min(max);
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_owned()
}

/// Joins the parts that have something in them.
fn paragraphs(parts: &[&str]) -> String {
    parts
        .iter()
        .map(|p| p.trim())
        .filter(|p| !p.is_empty())
        .collect::<Vec<_>>()
        .join("\n\n")
}

fn push_unique(list: &mut Vec<String>, value: &str) {
    let value = value.trim();
    if !value.is_empty() && list.len() < 100 && !list.iter().any(|v| v == value) {
        list.push(value.to_owned());
    }
}

/// Findings are recognised by title and target, so two plugins or templates
/// with the same name on one host need their identifier in the title.
fn distinct_titles(found: Vec<(String, Issue)>) -> Vec<Issue> {
    let mut seen: HashMap<(String, String), usize> = HashMap::new();
    for (_, issue) in &found {
        *seen
            .entry((issue.title.clone(), issue.target.clone()))
            .or_default() += 1;
    }
    found
        .into_iter()
        .map(|(id, mut issue)| {
            if seen[&(issue.title.clone(), issue.target.clone())] > 1 {
                let suffix = format!(" ({})", clip_bytes(&id, 100));
                issue.title = clip_bytes(&issue.title, 300 - suffix.len()) + &suffix;
            }
            issue
        })
        .collect()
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
                    refs: String::new(),
                    instances: Vec::new(),
                }
            });
        for pair in node
            .children()
            .filter(|c| c.has_tag_name("requestresponse"))
        {
            let (request, response) = (message(pair, "request"), message(pair, "response"));
            if !request.trim().is_empty() && issue.instances.len() < MAX_INSTANCES {
                issue.instances.push(Instance {
                    title: clip(&format!("Burp: {path}"), 300),
                    kind: EvidenceKind::Http,
                    body: request,
                    body2: response,
                });
            }
        }
    }
    issues.into_values().collect()
}

/// What a Nessus plugin reported on one host, over all its ports.
struct Plugin {
    name: String,
    rank: u8,
    synopsis: String,
    description: String,
    solution: String,
    ports: Vec<String>,
    refs: Vec<String>,
    instances: Vec<Instance>,
}

fn nessus(root: Node<'_, '_>) -> Vec<Issue> {
    let mut plugins: BTreeMap<(String, String), Plugin> = BTreeMap::new();
    let hosts = root
        .children()
        .filter(|c| c.has_tag_name("Report"))
        .flat_map(|r| r.children())
        .filter(|c| c.has_tag_name("ReportHost"));
    for host in hosts {
        let target = clip_bytes(host.attribute("name").unwrap_or_default().trim(), 2_000);
        if target.is_empty() {
            continue;
        }
        for item in host.children().filter(|c| c.has_tag_name("ReportItem")) {
            let attr = |a| item.attribute(a).unwrap_or_default().trim();
            let id = clip_bytes(attr("pluginID"), 40);
            let name = clip_bytes(attr("pluginName"), 300);
            if id.is_empty() || name.is_empty() {
                continue;
            }
            let port = clip_bytes(&format!("{}/{}", attr("port"), attr("protocol")), 40);
            let plugin = plugins
                .entry((target.clone(), id.clone()))
                .or_insert_with(|| Plugin {
                    name,
                    rank: 0,
                    synopsis: text(item, "synopsis"),
                    description: text(item, "description"),
                    solution: text(item, "solution"),
                    ports: Vec::new(),
                    refs: Vec::new(),
                    instances: Vec::new(),
                });
            let rank = attr("severity").parse().ok().filter(|r| *r <= 4);
            plugin.rank = plugin.rank.max(rank.unwrap_or(0));
            push_unique(&mut plugin.ports, &port);
            for node in item.children() {
                let value = node.text().unwrap_or_default();
                match node.tag_name().name() {
                    "cve" => push_unique(&mut plugin.refs, value),
                    "see_also" => {
                        for line in value.lines() {
                            push_unique(&mut plugin.refs, line);
                        }
                    }
                    _ => {}
                }
            }
            let output = clip(&text(item, "plugin_output"), MAX_BODY);
            if !output.is_empty() && plugin.instances.len() < MAX_INSTANCES {
                plugin.instances.push(Instance {
                    title: format!("Nessus plugin {id} output, port {port}"),
                    kind: EvidenceKind::Output,
                    body: output,
                    body2: String::new(),
                });
            }
        }
    }
    let found = plugins
        .into_iter()
        .map(|((target, id), p)| {
            let note = format!(
                "Imported from Nessus (plugin {id}). Ports: {}.",
                p.ports.join(", ")
            );
            let severity = match p.rank {
                4 => Severity::Critical,
                3 => Severity::High,
                2 => Severity::Medium,
                1 => Severity::Low,
                _ => Severity::Info,
            };
            let issue = Issue {
                title: p.name,
                severity,
                target,
                description: clip_bytes(
                    &paragraphs(&[&p.synopsis, &p.description, &note]),
                    100_000,
                ),
                remediation: clip_bytes(&p.solution, 50_000),
                refs: clip_bytes(&p.refs.join("\n"), 10_000),
                instances: p.instances,
            };
            (format!("plugin {id}"), issue)
        })
        .collect();
    distinct_titles(found)
}

/// What one Nuclei template matched on one host.
struct Template {
    name: String,
    severity: Severity,
    description: String,
    remediation: String,
    refs: Vec<String>,
    matches: Vec<String>,
    instances: Vec<Instance>,
}

fn field<'a>(value: &'a Value, key: &str) -> &'a str {
    value.get(key).and_then(Value::as_str).unwrap_or_default()
}

/// A field Nuclei writes as one string or as a list of them.
fn strings(value: Option<&Value>) -> Vec<&str> {
    match value {
        Some(Value::String(s)) => vec![s],
        Some(Value::Array(a)) => a.iter().filter_map(Value::as_str).collect(),
        _ => Vec::new(),
    }
}

/// One result per line (`-jsonl`), or the single array of `-json-export`.
fn results(text: &str) -> Result<Vec<Value>, AppError> {
    let bad = |line: usize| {
        AppError::invalid(format!(
            "Line {line} is not a Nuclei result. Use the JSON Lines output (-jsonl)."
        ))
    };
    if text.starts_with('[') {
        let list: Vec<Value> = serde_json::from_str(text).map_err(|e| bad(e.line()))?;
        return if list.iter().all(Value::is_object) {
            Ok(list)
        } else {
            Err(bad(1))
        };
    }
    text.lines()
        .enumerate()
        .filter(|(_, line)| !line.trim().is_empty())
        .map(|(n, line)| {
            serde_json::from_str::<Value>(line)
                .ok()
                .filter(Value::is_object)
                .ok_or_else(|| bad(n + 1))
        })
        .collect()
}

fn nuclei(text: &str) -> Result<Vec<Issue>, AppError> {
    let mut templates: BTreeMap<(String, String), Template> = BTreeMap::new();
    for result in results(text)? {
        // With -matcher-status, templates that did not match are listed too.
        if result.get("matcher-status") == Some(&Value::Bool(false)) {
            continue;
        }
        let id = clip_bytes(field(&result, "template-id").trim(), 300);
        let matched = field(&result, "matched-at").trim();
        let host = match field(&result, "host").trim() {
            "" => matched,
            host => host,
        };
        let target = clip_bytes(host, 2_000);
        if id.is_empty() || target.is_empty() {
            continue;
        }
        let info = result.get("info").unwrap_or(&Value::Null);
        let severity = Severity::from_key(&field(info, "severity").to_ascii_lowercase())
            .unwrap_or(Severity::Info);
        let template = templates.entry((target, id.clone())).or_insert_with(|| {
            let name = match field(info, "name").trim() {
                "" => &id,
                name => name,
            };
            let mut refs = Vec::new();
            let cves = info.get("classification").and_then(|c| c.get("cve-id"));
            for cve in strings(cves) {
                push_unique(&mut refs, &cve.to_ascii_uppercase());
            }
            for link in strings(info.get("reference")) {
                push_unique(&mut refs, link);
            }
            Template {
                name: clip_bytes(name, 300),
                severity,
                description: field(info, "description").to_owned(),
                remediation: field(info, "remediation").to_owned(),
                refs,
                matches: Vec::new(),
                instances: Vec::new(),
            }
        });

        let mut line = clip(matched, 2_000);
        let matcher = field(&result, "matcher-name");
        if !matcher.is_empty() {
            line = format!("{line} [{}]", clip(matcher, 200));
        }
        let extracted = strings(result.get("extracted-results")).join(", ");
        if !extracted.is_empty() {
            line = format!("{line}: {}", clip(&extracted, 1_000));
        }
        if template.matches.len() < MAX_INSTANCES {
            push_unique(&mut template.matches, &line);
        }

        let request = clip(field(&result, "request"), MAX_BODY);
        let response = clip(field(&result, "response"), MAX_BODY);
        let empty = request.trim().is_empty() && response.trim().is_empty();
        if !empty && template.instances.len() < MAX_INSTANCES {
            // DNS, TCP and other protocols are not HTTP exchanges.
            let http = matches!(field(&result, "type"), "" | "http" | "headless");
            let (kind, body, body2) = if http {
                (EvidenceKind::Http, request, response)
            } else {
                let both = paragraphs(&[&request, &response]);
                (EvidenceKind::Output, both, String::new())
            };
            let instance = Instance {
                title: clip(&format!("Nuclei: {matched}"), 300),
                kind,
                body,
                body2,
            };
            if !template.instances.contains(&instance) {
                template.instances.push(instance);
            }
        }
    }
    let found = templates
        .into_iter()
        .map(|((target, id), t)| {
            let note = format!("Imported from Nuclei (template {id}).");
            let matched = if t.matches.is_empty() {
                String::new()
            } else {
                format!("Matched:\n{}", t.matches.join("\n"))
            };
            let issue = Issue {
                title: t.name,
                severity: t.severity,
                target,
                description: clip_bytes(&paragraphs(&[&t.description, &matched, &note]), 100_000),
                remediation: clip_bytes(t.remediation.trim(), 50_000),
                refs: clip_bytes(&t.refs.join("\n"), 10_000),
                instances: t.instances,
            };
            (id, issue)
        })
        .collect();
    Ok(distinct_titles(found))
}

fn xml(content: &str) -> Result<Scan, AppError> {
    // These tools may write a DOCTYPE. The parser never fetches anything and
    // limits entity expansion.
    let options = ParsingOptions {
        allow_dtd: true,
        ..ParsingOptions::default()
    };
    let doc = Document::parse_with_options(content, options)
        .map_err(|_| AppError::invalid("That is not a readable XML file."))?;
    let root = doc.root_element();
    match root.tag_name().name() {
        "nmaprun" => Ok(Scan::Nmap(nmap(root))),
        "issues" => Ok(Scan::Burp(burp(root))),
        "NessusClientData_v2" => Ok(Scan::Nessus(nessus(root))),
        _ => Err(AppError::invalid(
            "Use Nmap XML (-oX), a Burp XML issue report, a .nessus file or Nuclei JSON Lines.",
        )),
    }
}

fn parse(content: &str) -> Result<Scan, AppError> {
    if content.len() > MAX_SCAN_BYTES {
        return Err(AppError::invalid("The scan file is larger than 20 MB."));
    }
    let content = content.trim_start_matches('\u{feff}').trim_start();
    let scan = if content.starts_with(['{', '[']) {
        Scan::Nuclei(nuclei(content)?)
    } else {
        xml(content)?
    };
    let count = match &scan {
        Scan::Nmap(h) => h.len(),
        Scan::Burp(i) | Scan::Nessus(i) | Scan::Nuclei(i) => i.len(),
    };
    match count {
        0 => Err(AppError::invalid(
            "Nothing to import: no open ports, issues or matches in that file.",
        )),
        n if n > MAX_ITEMS => Err(AppError::invalid(
            "More than 2000 items. Narrow the scan and export again.",
        )),
        _ => Ok(scan),
    }
}

/// Where imported findings came from, for their labels.
#[derive(Clone, Copy)]
struct Source {
    tool: &'static str,
    format: &'static str,
    report_title: &'static str,
    file_name: &'static str,
}

const BURP_SOURCE: Source = Source {
    tool: "Burp",
    format: "XML",
    report_title: "Burp issue report",
    file_name: "burp-issues.xml",
};
const NESSUS_SOURCE: Source = Source {
    tool: "Nessus",
    format: "XML",
    report_title: "Nessus report",
    file_name: "report.nessus",
};
const NUCLEI_SOURCE: Source = Source {
    tool: "Nuclei",
    format: "JSON Lines",
    report_title: "Nuclei results",
    file_name: "nuclei-results.jsonl",
};

/// Reads the file and, with `apply`, adds what is not on the engagement yet.
/// The caller must already have authorized the user to contribute.
pub async fn import(
    pool: &SqlitePool,
    files_dir: &Path,
    engagement_id: i64,
    user: &CurrentUser,
    content: &str,
    apply: bool,
) -> Result<ScanSummary, AppError> {
    let scan = parse(content)?;
    let digest = files::sha256_hex(content.as_bytes());
    let source = match &scan {
        Scan::Nessus(_) => NESSUS_SOURCE,
        Scan::Nuclei(_) => NUCLEI_SOURCE,
        Scan::Nmap(_) | Scan::Burp(_) => BURP_SOURCE,
    };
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
        Scan::Burp(issues) | Scan::Nessus(issues) | Scan::Nuclei(issues) => {
            let target = Target {
                pool,
                files_dir,
                engagement_id,
                user,
            };
            target.findings(source, issues, content, apply).await?
        }
    };
    if apply && !summary.new.is_empty() {
        activity::record(
            pool,
            engagement_id,
            user,
            "import.applied",
            format!(
                "Imported {} {} from {} {}, sha256 {digest}",
                summary.new.len(),
                summary.kind,
                summary.tool,
                source.format
            ),
        )
        .await?;
    }
    Ok(summary)
}

/// The engagement findings are imported into, and who is importing.
struct Target<'a> {
    pool: &'a SqlitePool,
    files_dir: &'a Path,
    engagement_id: i64,
    user: &'a CurrentUser,
}

impl Target<'_> {
    /// Adds the issues that are not on the engagement yet, matched by title
    /// and target.
    async fn findings(
        &self,
        source: Source,
        issues: Vec<Issue>,
        content: &str,
        apply: bool,
    ) -> Result<ScanSummary, AppError> {
        // Checked first, so that no finding is added without its report.
        if apply && content.len() > files::max_attachment_bytes() {
            return Err(AppError::invalid(
                "The report is larger than this server's attachment limit.",
            ));
        }
        let mut new = Vec::new();
        let mut skipped = 0;
        for issue in issues {
            let (known,): (bool,) = sqlx::query_as(
                "SELECT EXISTS (SELECT 1 FROM findings
                 WHERE engagement_id = ? AND title = ? AND target = ?)",
            )
            .bind(self.engagement_id)
            .bind(&issue.title)
            .bind(&issue.target)
            .fetch_one(self.pool)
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
                self.add(source, &issue, content).await?;
            }
        }
        Ok(ScanSummary {
            tool: source.tool.into(),
            kind: "findings".into(),
            new,
            skipped,
        })
    }

    async fn add(&self, source: Source, issue: &Issue, content: &str) -> Result<(), AppError> {
        let (finding,): (i64,) = sqlx::query_as(
            "INSERT INTO findings (engagement_id, title, severity, target, description,
                 remediation, refs, created_by)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?) RETURNING id",
        )
        .bind(self.engagement_id)
        .bind(&issue.title)
        .bind(issue.severity.key())
        .bind(&issue.target)
        .bind(&issue.description)
        .bind(&issue.remediation)
        .bind(&issue.refs)
        .bind(self.user.id)
        .fetch_one(self.pool)
        .await?;
        let owner = EvidenceOwner::Finding(finding);
        for instance in &issue.instances {
            evidence::add_text(
                self.pool,
                self.engagement_id,
                owner,
                instance.kind,
                &instance.title,
                &instance.body,
                &instance.body2,
                self.user.id,
            )
            .await?;
        }
        // The report itself, stored once and linked to every finding it produced.
        files::store_upload(
            self.pool,
            self.files_dir,
            self.engagement_id,
            owner,
            self.user.id,
            source.report_title,
            source.file_name,
            content.as_bytes(),
        )
        .await?;
        Ok(())
    }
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
        assert_eq!(issues[0].instances[0].body, "GET /a HTTP/1.1");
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

    // Synthetic samples written from the formats' layout, not scanner exports.
    const NESSUS: &str = r#"<?xml version="1.0" ?>
<NessusClientData_v2><Policy><policyName>p</policyName></Policy>
<Report name="r">
 <ReportHost name="10.0.0.5"><HostProperties><tag name="host-ip">10.0.0.5</tag></HostProperties>
  <ReportItem port="443" protocol="tcp" severity="2" pluginID="100" pluginName="Weak TLS">
   <synopsis>Old protocol.</synopsis><description>TLS 1.0 is on.</description><solution>Turn it off.</solution>
   <cve>CVE-2000-0001</cve><see_also>https://a.test
https://b.test</see_also><plugin_output>TLSv1.0 on 443</plugin_output>
  </ReportItem>
  <ReportItem port="8443" protocol="tcp" severity="2" pluginID="100" pluginName="Weak TLS">
   <plugin_output>TLSv1.0 on 8443</plugin_output>
  </ReportItem>
  <ReportItem port="0" protocol="tcp" severity="0" pluginID="200" pluginName="Zero"/>
  <ReportItem port="0" protocol="tcp" severity="1" pluginID="201" pluginName="One"/>
  <ReportItem port="0" protocol="tcp" severity="3" pluginID="203" pluginName="Three"/>
  <ReportItem port="0" protocol="tcp" severity="4" pluginID="204" pluginName="Four"/>
  <ReportItem port="0" protocol="tcp" severity="99" pluginID="205" pluginName="Twin"/>
  <ReportItem port="0" protocol="tcp" severity="x" pluginID="206" pluginName="Twin"/>
  <ReportItem port="0" protocol="tcp" severity="4" pluginID="207"/>
 </ReportHost>
 <ReportHost><ReportItem pluginID="1" pluginName="No host" severity="4"/></ReportHost>
</Report></NessusClientData_v2>"#;

    const NUCLEI: &str = concat!(
        "\u{feff}",
        r#"{"template-id":"git-config","info":{"name":"Git config","severity":"medium","reference":["https://a.test"],"classification":{"cve-id":["cve-2000-0002"]}},"type":"http","host":"https://app.test","matched-at":"https://app.test/.git/config","request":"GET /.git/config HTTP/1.1","response":"HTTP/1.1 200 OK"}"#,
        "\n\n",
        r#"{"template-id":"git-config","host":"https://app.test","matched-at":"https://app.test/b","matcher-name":"b","extracted-results":["main"]}"#,
        "\r\n",
        r#"{"template-id":"dns-x","info":{"severity":"unknown","reference":null},"type":"dns","host":"app.test","request":";; query","response":";; answer"}"#,
        "\n",
        r#"{"template-id":"miss","info":{"severity":"critical"},"host":"app.test","matcher-status":false}"#,
        "\n",
        r#"{"info":{"name":"No template"},"host":"app.test"}"#,
        "\n",
    );

    #[test]
    fn reads_nessus() {
        let Scan::Nessus(issues) = parse(NESSUS).unwrap() else {
            panic!("nessus")
        };
        let titles: Vec<_> = issues
            .iter()
            .map(|i| (i.title.as_str(), i.severity.key()))
            .collect();
        assert_eq!(
            titles,
            [
                ("Weak TLS", "medium"),
                ("Zero", "info"),
                ("One", "low"),
                ("Three", "high"),
                ("Four", "critical"),
                ("Twin (plugin 205)", "info"),
                ("Twin (plugin 206)", "info"),
            ]
        );
        let tls = &issues[0];
        assert_eq!(tls.target, "10.0.0.5");
        assert!(tls.description.contains("Ports: 443/tcp, 8443/tcp."));
        assert_eq!(tls.remediation, "Turn it off.");
        assert_eq!(tls.refs, "CVE-2000-0001\nhttps://a.test\nhttps://b.test");
        assert_eq!(tls.instances.len(), 2);
        assert_eq!(tls.instances[0].kind, EvidenceKind::Output);
        assert_eq!(tls.instances[0].body, "TLSv1.0 on 443");
    }

    #[test]
    fn reads_nuclei() {
        let Scan::Nuclei(issues) = parse(NUCLEI).unwrap() else {
            panic!("nuclei")
        };
        assert_eq!(issues.len(), 2, "one per template and host");
        let (dns, git) = (&issues[0], &issues[1]);
        assert_eq!((dns.title.as_str(), dns.severity.key()), ("dns-x", "info"));
        assert_eq!(dns.instances[0].kind, EvidenceKind::Output);
        assert_eq!(git.severity.key(), "medium");
        assert!(git.description.contains("https://app.test/b [b]: main"));
        assert_eq!(git.refs, "CVE-2000-0002\nhttps://a.test");
        assert_eq!(git.instances.len(), 1);
        assert_eq!(git.instances[0].kind, EvidenceKind::Http);
        assert_eq!(git.instances[0].body2, "HTTP/1.1 200 OK");

        let array = r#"[{"template-id":"a","host":"h"}]"#;
        assert!(matches!(parse(array), Ok(Scan::Nuclei(i)) if i.len() == 1));
    }

    #[test]
    fn refuses_malformed_nessus_and_nuclei() {
        let message = |input: &str| parse(input).unwrap_err().to_string();
        assert!(parse(&NESSUS[..NESSUS.len() / 2]).is_err());
        assert!(parse("<NessusClientData_v2><Report/></NessusClientData_v2>").is_err());
        let good = r#"{"template-id":"a","host":"h"}"#;
        for bad in [r#"{"template-id":"#, "7", "[]", "plain text"] {
            let said = message(&format!("{good}\n{bad}"));
            assert!(said.contains("Line 2"), "{bad}: {said}");
        }
        assert!(parse("[1,2]").is_err());
        assert!(parse("{}").is_err(), "nothing to import");
        let deep = format!(r#"{{"a":{}{}}}"#, "[".repeat(100_000), "]".repeat(100_000));
        assert!(parse(&deep).is_err());
        let many: String = (0..=MAX_ITEMS)
            .map(|i| format!("{{\"template-id\":\"t{i}\",\"host\":\"h\"}}\n"))
            .collect();
        assert!(message(&many).contains("2000"));
        assert!(parse(&" ".repeat(MAX_SCAN_BYTES + 1)).is_err());
    }

    #[test]
    fn clips_long_fields_to_what_the_forms_accept() {
        let long = "é".repeat(60_000);
        let input = serde_json::json!({
            "template-id": "a", "host": long,
            "info": {"name": long, "description": long, "remediation": long},
        });
        let Scan::Nuclei(issues) = parse(&input.to_string()).unwrap() else {
            panic!("nuclei")
        };
        assert!(issues[0].title.len() <= 300);
        assert!(issues[0].target.len() <= 2_000);
        assert!(issues[0].description.len() <= 100_000);
        assert!(issues[0].remediation.len() <= 50_000);
    }

    async fn workspace() -> (SqlitePool, CurrentUser) {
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
        (pool, user)
    }

    #[tokio::test]
    async fn imports_nessus_and_nuclei_once() {
        let (pool, user) = workspace().await;
        let dir = std::env::temp_dir().join(format!("rfwt-scan-more-{}", std::process::id()));
        for (input, tool, found) in [(NESSUS, "Nessus", 7), (NUCLEI, "Nuclei", 2)] {
            let preview = import(&pool, &dir, 1, &user, input, false).await.unwrap();
            assert_eq!((preview.tool.as_str(), preview.new.len()), (tool, found));
            let done = import(&pool, &dir, 1, &user, input, true).await.unwrap();
            assert_eq!(done.new, preview.new);
            let again = import(&pool, &dir, 1, &user, input, true).await.unwrap();
            assert_eq!((again.new.len(), again.skipped), (0, found));
        }
        for (sql, expected) in [
            ("SELECT COUNT(*) FROM findings", 9),
            // Each report is stored once and linked to every finding.
            ("SELECT COUNT(*) FROM evidence WHERE kind = 'file'", 2),
            (
                "SELECT COUNT(*) FROM evidence_links l JOIN evidence e ON e.id = l.evidence_id
                 WHERE e.kind = 'file'",
                9,
            ),
            ("SELECT COUNT(*) FROM evidence WHERE kind = 'output'", 3),
            ("SELECT COUNT(*) FROM evidence WHERE kind = 'http'", 1),
        ] {
            let (n,): (i64,) = sqlx::query_as(sql).fetch_one(&pool).await.unwrap();
            assert_eq!(n, expected, "{sql}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn imports_once() {
        let (pool, user) = workspace().await;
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
