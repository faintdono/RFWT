//! Model Context Protocol (MCP) Streamable HTTP handler (`POST /mcp`).
//!
//! Speaks JSON-RPC 2.0 over HTTP with `Authorization: Bearer <token>` using
//! the same administrator-issued API tokens as `/api/v1`. Exposes RFWT
//! engagements, findings, evidence, checklists, operation logs, activity logs,
//! exports, and finding library templates as MCP tools and resources.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::SqlitePool;

use super::{
    AppError,
    rest_api::{
        self, AddEvidenceInput, AddOplogInput, CreateFindingInput, UpdateChecklistItemInput,
        UpdateFindingInput,
    },
    tokens::AuthenticatedToken,
};
use crate::model::EvidenceOwner;

const SUPPORTED_VERSIONS: &[&str] = &["2025-03-26", "2024-11-05"];
const DEFAULT_PROTOCOL_VERSION: &str = "2025-03-26";

#[derive(Deserialize)]
pub struct JsonRpcRequest {
    pub jsonrpc: String,
    pub id: Option<Value>,
    pub method: String,
    #[serde(default)]
    pub params: Value,
}

#[derive(Serialize)]
pub struct JsonRpcResponse {
    pub jsonrpc: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<JsonRpcError>,
}

#[derive(Serialize)]
pub struct JsonRpcError {
    pub code: i64,
    pub message: String,
}

impl JsonRpcResponse {
    fn ok(id: Option<Value>, result: Value) -> Self {
        Self {
            jsonrpc: "2.0",
            id,
            result: Some(result),
            error: None,
        }
    }

    fn err(id: Option<Value>, code: i64, message: impl Into<String>) -> Self {
        Self {
            jsonrpc: "2.0",
            id,
            result: None,
            error: Some(JsonRpcError {
                code,
                message: message.into(),
            }),
        }
    }
}

/// Outcome of handling one MCP JSON-RPC message.
/// Notifications (messages without an `id`) return `None` → HTTP `202 Accepted`.
pub async fn handle_message(
    pool: &SqlitePool,
    token: &AuthenticatedToken,
    raw_body: &str,
) -> Option<JsonRpcResponse> {
    let req: JsonRpcRequest = match serde_json::from_str(raw_body) {
        Ok(r) => r,
        Err(e) => {
            return Some(JsonRpcResponse::err(
                None,
                -32700,
                format!("Parse error: {e}"),
            ));
        }
    };
    if req.jsonrpc != "2.0" {
        return Some(JsonRpcResponse::err(
            req.id,
            -32600,
            "Invalid Request: jsonrpc must be \"2.0\".",
        ));
    }

    // Notifications carry no `id` and expect no JSON-RPC response body.
    if req.id.is_none() || req.method.starts_with("notifications/") {
        return None;
    }

    let id = req.id;
    let resp = match req.method.as_str() {
        "initialize" => handle_initialize(id, &req.params, token),
        "ping" => JsonRpcResponse::ok(id, json!({})),
        "tools/list" => JsonRpcResponse::ok(id, json!({ "tools": tool_definitions(token) })),
        "tools/call" => handle_tool_call(pool, token, id, &req.params).await,
        "resources/list" => handle_resources_list(pool, token, id).await,
        "resources/read" => handle_resources_read(pool, token, id, &req.params).await,
        other => JsonRpcResponse::err(id, -32601, format!("Method not found: {other}")),
    };
    Some(resp)
}

fn handle_initialize(
    id: Option<Value>,
    params: &Value,
    token: &AuthenticatedToken,
) -> JsonRpcResponse {
    let requested = params
        .get("protocolVersion")
        .and_then(Value::as_str)
        .unwrap_or(DEFAULT_PROTOCOL_VERSION);
    let version = if SUPPORTED_VERSIONS.contains(&requested) {
        requested
    } else {
        DEFAULT_PROTOCOL_VERSION
    };
    let scope_note = if token.scope.can_write() {
        "This token has read-write access."
    } else {
        "This token is read-only."
    };
    JsonRpcResponse::ok(
        id,
        json!({
            "protocolVersion": version,
            "capabilities": {
                "tools": { "listChanged": false },
                "resources": { "subscribe": false, "listChanged": false }
            },
            "serverInfo": {
                "name": "rfwt",
                "version": env!("CARGO_PKG_VERSION")
            },
            "instructions": format!(
                "RFWT penetration testing engagement workspace. Use the tools to inspect engagements, findings, evidence, checklists, operation logs, and exports. {scope_note}"
            )
        }),
    )
}

fn tool_definitions(token: &AuthenticatedToken) -> Vec<Value> {
    let mut tools = vec![
        json!({
            "name": "list_engagements",
            "description": "List all engagements accessible to this API token, including client, type, dates, status, and finding count.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true }
        }),
        json!({
            "name": "get_engagement",
            "description": "Get details of a single engagement including scope targets, finding count, and checklist progress.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "engagement_id": { "type": "integer", "description": "Engagement ID" }
                },
                "required": ["engagement_id"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true }
        }),
        json!({
            "name": "search_findings",
            "description": "List or search findings in an engagement, optionally filtered by keyword query and/or severity.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "engagement_id": { "type": "integer", "description": "Engagement ID" },
                    "query": { "type": "string", "description": "Optional substring filter matching title, target, description, or checklist ref" },
                    "severity": { "type": "string", "enum": ["critical", "high", "medium", "low", "info"] }
                },
                "required": ["engagement_id"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true }
        }),
        json!({
            "name": "get_finding",
            "description": "Get full details of a finding including description, impact, remediation, CVSS vector, references, assignee, CWE and MITRE ATT&CK ids, and all attached evidence.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "engagement_id": { "type": "integer" },
                    "finding_id": { "type": "integer" }
                },
                "required": ["engagement_id", "finding_id"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true }
        }),
        json!({
            "name": "get_checklist",
            "description": "Get an engagement's methodology checklist items, testing statuses, notes, and finding/evidence counts.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "engagement_id": { "type": "integer" }
                },
                "required": ["engagement_id"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true }
        }),
        json!({
            "name": "get_cleanup",
            "description": "Get what testing left on targets and whether it has been removed.",
            "inputSchema": {
                "type": "object",
                "properties": { "engagement_id": { "type": "integer" } },
                "required": ["engagement_id"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true }
        }),
        json!({
            "name": "get_assets",
            "description": "Get the asset inventory (hosts, web applications, services, account domains) with addresses, scope status, the findings, evidence and log entries a person linked to each asset, and the findings and log entries that mention its addresses.",
            "inputSchema": {
                "type": "object",
                "properties": { "engagement_id": { "type": "integer" } },
                "required": ["engagement_id"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true }
        }),
        json!({
            "name": "get_infrastructure",
            "description": "Get the red team's own infrastructure for the engagement: redirectors, domains, C2 servers and implants, each with its address, its status (planned, active, burned or retired) and, for an implant, the asset it runs on. This is the team's own; keep it out of anything written for the client.",
            "inputSchema": {
                "type": "object",
                "properties": { "engagement_id": { "type": "integer" } },
                "required": ["engagement_id"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true }
        }),
        json!({
            "name": "get_credentials",
            "description": "List the credentials and other loot stored for the engagement (passwords, hashes, tokens, keys), each with the system and account it is for, where it was found and whether it works. The secret values are not in the list; reveal_credential reads one. Refused where this RFWT does not seal its secrets, since there is no store then. This is the team's own; keep it out of anything written for the client.",
            "inputSchema": {
                "type": "object",
                "properties": { "engagement_id": { "type": "integer" } },
                "required": ["engagement_id"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true }
        }),
        json!({
            "name": "reveal_credential",
            "description": "Read the secret value of one stored credential. Only for a token that was given the permission to read secrets when it was made; every other token is refused. Each read is written to the engagement's activity log under the token's name.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "engagement_id": { "type": "integer" },
                    "credential_id": { "type": "integer" }
                },
                "required": ["engagement_id", "credential_id"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": true, "destructiveHint": false, "idempotentHint": false }
        }),
        json!({
            "name": "get_scope",
            "description": "Get the rules of engagement (in-scope and out-of-scope targets, testing windows, emergency contacts, rules) and the findings and log entries outside the scope. Check it before acting on a target.",
            "inputSchema": {
                "type": "object",
                "properties": { "engagement_id": { "type": "integer" } },
                "required": ["engagement_id"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true }
        }),
        json!({
            "name": "get_oplog",
            "description": "Get an engagement's operation log (timeline of operator commands, tools, targets, outputs, notes, and MITRE ATT&CK techniques).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "engagement_id": { "type": "integer" }
                },
                "required": ["engagement_id"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true }
        }),
        json!({
            "name": "get_activity",
            "description": "Get recent append-only chain-of-custody activity entries for an engagement.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "engagement_id": { "type": "integer" },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 500 }
                },
                "required": ["engagement_id"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true }
        }),
        // The two views of the Time line page (`backend::attack`).
        json!({
            "name": "get_activity_by_technique",
            "description": "Get an engagement's log entries, evidence and findings grouped by MITRE ATT&CK tactic (in matrix order) and technique, with first and last time and a count for each technique, and the entries that carry no technique. Each technique lists its oldest 50 entries; the count covers all. Evidence appears by title and kind only. Optionally only one person's entries, or only a range of days.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "engagement_id": { "type": "integer" },
                    "person": { "type": "string", "description": "Only this person's entries: the name, exactly." },
                    "from": { "type": "string", "description": "First day included, YYYY-MM-DD (UTC)." },
                    "to": { "type": "string", "description": "Last day included, YYYY-MM-DD (UTC)." }
                },
                "required": ["engagement_id"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true }
        }),
        json!({
            "name": "get_attack_path",
            "description": "Get the engagement's assets in the order they were first touched, with the earliest entry about each, how that is known, the techniques used on it and, marked as inferred, the assets that logged actions against it ran from. This is an order in time; RFWT does not record that one asset was used to reach another. Optionally only one person's entries, or only a range of days.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "engagement_id": { "type": "integer" },
                    "person": { "type": "string", "description": "Only this person's entries: the name, exactly." },
                    "from": { "type": "string", "description": "First day included, YYYY-MM-DD (UTC)." },
                    "to": { "type": "string", "description": "Last day included, YYYY-MM-DD (UTC)." }
                },
                "required": ["engagement_id"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true }
        }),
        json!({
            "name": "export_engagement",
            "description": "Export a complete engagement bundle as structured JSON or a Markdown report draft.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "engagement_id": { "type": "integer" },
                    "format": { "type": "string", "enum": ["json", "markdown"], "default": "json" }
                },
                "required": ["engagement_id"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true }
        }),
        json!({
            "name": "list_finding_library",
            "description": "List reusable finding write-up templates from the organization's finding library.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true }
        }),
        json!({
            "name": "export_templates",
            "description": "Export the organization's checklist templates and finding library as one template bundle: a JSON text file that another RFWT imports with no network. Read-only; bundles are imported in the pages or with the rfwt-server command.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "only": { "type": "string", "enum": ["checklists", "library"], "description": "Export only the checklists or only the library. Both when left out." }
                },
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true }
        }),
    ];

    if token.scope.can_write() {
        tools.extend([
            json!({
                "name": "create_finding",
                "description": "Create a new finding in an engagement (requires read-write token).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "engagement_id": { "type": "integer" },
                        "title": { "type": "string" },
                        "severity": { "type": "string", "enum": ["critical", "high", "medium", "low", "info"] },
                        "target": { "type": "string" },
                        "description": { "type": "string" },
                        "impact": { "type": "string" },
                        "remediation": { "type": "string" },
                        "refs": { "type": "string", "description": "One URL, CWE, or CVE per line" },
                        "cvss_vector": { "type": "string", "description": "Optional score vector (CVSS:4.0/..., CVSS:3.1/..., RISK:1.0/..., OWASP:5L/SL:..., OWASP:3L/SL:..., bare SL:..., or DREAD:1.0/...)" },
                        "checklist_ref": { "type": "string", "description": "Optional checklist item ref on this engagement" },
                        "cwe": { "type": "array", "items": { "type": "string" }, "description": "CWE ids from the bundled CWE list, for example CWE-79" },
                        "attack": { "type": "array", "items": { "type": "string" }, "description": "MITRE ATT&CK technique ids, for example T1059.001" },
                        "owasp": { "type": "array", "items": { "type": "string" }, "description": "OWASP categories: Top 10 2021 or 2025 (A01:2021) or API Security Top 10 2023 (API1:2023)" }
                    },
                    "required": ["engagement_id", "title", "severity"],
                    "additionalProperties": false
                },
                "annotations": { "readOnlyHint": false, "destructiveHint": false, "idempotentHint": false }
            }),
            json!({
                "name": "update_finding",
                "description": "Update fields on an existing finding (requires read-write token).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "engagement_id": { "type": "integer" },
                        "finding_id": { "type": "integer" },
                        "title": { "type": "string" },
                        "severity": { "type": "string", "enum": ["critical", "high", "medium", "low", "info"] },
                        "target": { "type": "string" },
                        "description": { "type": "string" },
                        "impact": { "type": "string" },
                        "remediation": { "type": "string" },
                        "refs": { "type": "string" },
                        "cvss_vector": { "type": "string" },
                        "checklist_ref": { "type": "string" },
                        "cwe": { "type": "array", "items": { "type": "string" }, "description": "Replaces the CWE ids when given" },
                        "attack": { "type": "array", "items": { "type": "string" }, "description": "Replaces the ATT&CK technique ids when given" },
                        "owasp": { "type": "array", "items": { "type": "string" }, "description": "Replaces the OWASP categories when given, e.g. A01:2021 or API1:2023" },
                        "revision": { "type": "string", "description": "The revision from get_finding. When given, the update is refused if the finding's text or its CWE, ATT&CK or OWASP ids changed since" }
                    },
                    "required": ["engagement_id", "finding_id"],
                    "additionalProperties": false
                },
                "annotations": { "readOnlyHint": false, "destructiveHint": false, "idempotentHint": true }
            }),
            json!({
                "name": "add_evidence",
                "description": "Attach HTTP request/response or tool output evidence to a finding or checklist item (computes SHA-256 and logs activity; requires read-write token).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "engagement_id": { "type": "integer" },
                        "finding_id": { "type": "integer", "description": "Set either finding_id or checklist_item_id" },
                        "checklist_item_id": { "type": "integer", "description": "Set either finding_id or checklist_item_id" },
                        "kind": { "type": "string", "enum": ["http", "output"] },
                        "title": { "type": "string" },
                        "body": { "type": "string", "description": "HTTP request or tool output" },
                        "body2": { "type": "string", "description": "HTTP response (for kind=http)" }
                    },
                    "required": ["engagement_id", "kind", "title", "body"],
                    "additionalProperties": false
                },
                "annotations": { "readOnlyHint": false, "destructiveHint": false, "idempotentHint": false }
            }),
            json!({
                "name": "update_checklist_item",
                "description": "Update the testing status and/or note of a checklist item (requires read-write token).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "engagement_id": { "type": "integer" },
                        "item_id": { "type": "integer" },
                        "status": { "type": "string", "enum": ["not-started", "no-issue", "finding", "n-a"] },
                        "note": { "type": "string" }
                    },
                    "required": ["engagement_id", "item_id"],
                    "additionalProperties": false
                },
                "annotations": { "readOnlyHint": false, "destructiveHint": false, "idempotentHint": true }
            }),
            json!({
                "name": "add_asset",
                "description": "Add a host, web application, service or account domain to the asset inventory (requires read-write token).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "engagement_id": { "type": "integer" },
                        "name": { "type": "string" },
                        "kind": { "type": "string", "enum": ["host", "web_app", "service", "account_domain", "other"] },
                        "addresses": { "type": "array", "items": { "type": "string" }, "description": "IPs, host names and URLs" },
                        "notes": { "type": "string" }
                    },
                    "required": ["engagement_id", "name"],
                    "additionalProperties": false
                },
                "annotations": { "readOnlyHint": false, "destructiveHint": false, "idempotentHint": false }
            }),
            json!({
                "name": "link_asset",
                "description": "Link an asset to a finding, a piece of evidence or an operation log entry, or take the link away (requires read-write token). Give exactly one of finding_id, evidence_id and oplog_id.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "engagement_id": { "type": "integer" },
                        "asset_id": { "type": "integer" },
                        "finding_id": { "type": "integer" },
                        "evidence_id": { "type": "integer" },
                        "oplog_id": { "type": "integer" },
                        "linked": { "type": "boolean", "description": "false removes the link; true (the default) makes it" }
                    },
                    "required": ["engagement_id", "asset_id"],
                    "additionalProperties": false
                },
                "annotations": { "readOnlyHint": false, "destructiveHint": false, "idempotentHint": true }
            }),
            json!({
                "name": "add_infrastructure",
                "description": "Record a redirector, domain, C2 server, implant or other piece of the red team's own infrastructure (requires read-write token).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "engagement_id": { "type": "integer" },
                        "kind": { "type": "string", "enum": ["redirector", "domain", "c2_server", "implant", "other"] },
                        "name": { "type": "string" },
                        "address": { "type": "string", "description": "Host, IP address, domain or implant id" },
                        "status": { "type": "string", "enum": ["planned", "active", "burned", "retired"], "description": "planned when left out" },
                        "notes": { "type": "string" },
                        "asset_id": { "type": "integer", "description": "The asset an implant runs on" }
                    },
                    "required": ["engagement_id", "kind", "name"],
                    "additionalProperties": false
                },
                "annotations": { "readOnlyHint": false, "destructiveHint": false, "idempotentHint": false }
            }),
            json!({
                "name": "update_infrastructure",
                "description": "Change a piece of the red team's own infrastructure, most often its status: planned, active, burned (found or blocked by the defenders) or retired (taken down without having been found). Fields left out stay as they are; every change is written to the activity log (requires read-write token).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "engagement_id": { "type": "integer" },
                        "item_id": { "type": "integer" },
                        "status": { "type": "string", "enum": ["planned", "active", "burned", "retired"] },
                        "kind": { "type": "string", "enum": ["redirector", "domain", "c2_server", "implant", "other"] },
                        "name": { "type": "string" },
                        "address": { "type": "string" },
                        "notes": { "type": "string" },
                        "asset_id": { "type": "integer", "description": "The asset an implant runs on; 0 takes it off" }
                    },
                    "required": ["engagement_id", "item_id"],
                    "additionalProperties": false
                },
                "annotations": { "readOnlyHint": false, "destructiveHint": false, "idempotentHint": true }
            }),
            json!({
                "name": "add_credential",
                "description": "Store a credential or other loot found during the engagement: a password, hash, token, key or cookie (requires read-write token). The secret is stored sealed and is never shown in lists. Refused where this RFWT does not seal its secrets.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "engagement_id": { "type": "integer" },
                        "kind": { "type": "string", "enum": ["password", "hash", "token", "key", "other"] },
                        "system": { "type": "string", "description": "The system or service it is for" },
                        "account": { "type": "string", "description": "The account name, if there is one" },
                        "secret": { "type": "string", "description": "The secret value, exactly as found" },
                        "found": { "type": "string", "description": "Where it was found" },
                        "status": { "type": "string", "enum": ["unknown", "valid", "invalid", "changed"], "description": "unknown when left out" },
                        "notes": { "type": "string" },
                        "asset_id": { "type": "integer", "description": "The asset it is for" },
                        "found_evidence_id": { "type": "integer", "description": "The piece of evidence it was found in" },
                        "found_log_id": { "type": "integer", "description": "The operation log entry it was found in; one of the two at most" }
                    },
                    "required": ["engagement_id", "kind", "system", "secret"],
                    "additionalProperties": false
                },
                "annotations": { "readOnlyHint": false, "destructiveHint": false, "idempotentHint": false }
            }),
            json!({
                "name": "update_credential",
                "description": "Change a stored credential, most often its status: unknown (not tried), valid (worked when last tried), invalid (did not work) or changed (the client changed or disabled it). Fields left out stay as they are; every change is written to the activity log, never with the secret (requires read-write token).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "engagement_id": { "type": "integer" },
                        "credential_id": { "type": "integer" },
                        "status": { "type": "string", "enum": ["unknown", "valid", "invalid", "changed"] },
                        "kind": { "type": "string", "enum": ["password", "hash", "token", "key", "other"] },
                        "system": { "type": "string" },
                        "account": { "type": "string" },
                        "secret": { "type": "string", "description": "A new secret value" },
                        "found": { "type": "string" },
                        "notes": { "type": "string" },
                        "asset_id": { "type": "integer", "description": "The asset it is for; 0 takes it off" },
                        "found_evidence_id": { "type": "integer", "description": "The piece of evidence it was found in; 0 takes the link off" },
                        "found_log_id": { "type": "integer", "description": "The operation log entry it was found in; 0 takes the link off" }
                    },
                    "required": ["engagement_id", "credential_id"],
                    "additionalProperties": false
                },
                "annotations": { "readOnlyHint": false, "destructiveHint": false, "idempotentHint": true }
            }),
            json!({
                "name": "add_cleanup_item",
                "description": "Record something testing left on a target (account, file, persistence) so it gets removed (requires read-write token).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "engagement_id": { "type": "integer" },
                        "kind": { "type": "string", "enum": ["account", "file", "persistence", "other"] },
                        "location": { "type": "string", "description": "Host or system" },
                        "detail": { "type": "string", "description": "User name, path, task name" },
                        "note": { "type": "string" }
                    },
                    "required": ["engagement_id", "kind", "location", "detail"],
                    "additionalProperties": false
                },
                "annotations": { "readOnlyHint": false, "destructiveHint": false, "idempotentHint": false }
            }),
            json!({
                "name": "update_cleanup_item",
                "description": "Mark a cleanup item still there, removed, or left for the client (requires read-write token).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "engagement_id": { "type": "integer" },
                        "item_id": { "type": "integer" },
                        "status": { "type": "string", "enum": ["present", "removed", "left"] },
                        "note": { "type": "string" }
                    },
                    "required": ["engagement_id", "item_id", "status"],
                    "additionalProperties": false
                },
                "annotations": { "readOnlyHint": false, "destructiveHint": false, "idempotentHint": true }
            }),
            json!({
                "name": "add_oplog_entry",
                "description": "Record a command/action in an engagement's operation log (requires read-write token).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "engagement_id": { "type": "integer" },
                        "command": { "type": "string" },
                        "at": { "type": "string", "description": "UTC timestamp (YYYY-MM-DD HH:MM), blank for now" },
                        "source": { "type": "string" },
                        "destination": { "type": "string" },
                        "user_context": { "type": "string" },
                        "tool": { "type": "string" },
                        "output": { "type": "string" },
                        "note": { "type": "string" },
                        "finding_id": { "type": "integer" },
                        "attack": { "type": "array", "items": { "type": "string" }, "description": "MITRE ATT&CK technique ids, for example T1059.001" }
                    },
                    "required": ["engagement_id", "command"],
                    "additionalProperties": false
                },
                "annotations": { "readOnlyHint": false, "destructiveHint": false, "idempotentHint": false }
            }),
            json!({
                "name": "import_c2_log",
                "description": "Read a Cobalt Strike beacon log, a Sliver audit.json or a Mythic task export into the operation log, one entry per command given to an implant (requires read-write token). Without apply it only says what would be added. Importing the same log again adds nothing twice, and existing entries are never changed.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "engagement_id": { "type": "integer" },
                        "tool": { "type": "string", "enum": ["cobalt-strike", "sliver", "mythic"] },
                        "file_name": { "type": "string", "description": "Shown in each entry's note" },
                        "content": { "type": "string", "description": "The log file's text" },
                        "year": { "type": "integer", "description": "The year of a Cobalt Strike log, whose lines carry none; without it, the year the engagement starts in" },
                        "apply": { "type": "boolean", "description": "False (the default) previews; true imports" }
                    },
                    "required": ["engagement_id", "tool", "content"],
                    "additionalProperties": false
                },
                "annotations": { "readOnlyHint": false, "destructiveHint": false, "idempotentHint": true }
            }),
        ]);
    }

    tools
}

async fn handle_tool_call(
    pool: &SqlitePool,
    token: &AuthenticatedToken,
    id: Option<Value>,
    params: &Value,
) -> JsonRpcResponse {
    let Some(name) = params.get("name").and_then(Value::as_str) else {
        return JsonRpcResponse::err(id, -32602, "Missing tool name.");
    };
    let args = params
        .get("arguments")
        .cloned()
        .unwrap_or_else(|| json!({}));

    let result = dispatch_tool(pool, token, name, &args).await;
    match result {
        Ok(text) => JsonRpcResponse::ok(
            id,
            json!({
                "content": [{ "type": "text", "text": text }],
                "isError": false
            }),
        ),
        Err(e) => JsonRpcResponse::ok(
            id,
            json!({
                "content": [{ "type": "text", "text": e.to_string() }],
                "isError": true
            }),
        ),
    }
}

async fn dispatch_tool(
    pool: &SqlitePool,
    token: &AuthenticatedToken,
    name: &str,
    args: &Value,
) -> Result<String, AppError> {
    let req_i64 = |key: &str| -> Result<i64, AppError> {
        args.get(key)
            .and_then(Value::as_i64)
            .ok_or_else(|| AppError::invalid(format!("Missing integer argument: {key}")))
    };
    fn to_json(v: &impl Serialize) -> Result<String, AppError> {
        serde_json::to_string_pretty(v).map_err(|_| AppError::Internal)
    }

    match name {
        "list_engagements" => {
            let list = rest_api::list_engagements(pool, token).await?;
            to_json(&list)
        }
        "get_engagement" => {
            let eid = req_i64("engagement_id")?;
            let detail = rest_api::get_engagement(pool, token, eid).await?;
            to_json(&detail)
        }
        "search_findings" => {
            let eid = req_i64("engagement_id")?;
            let q = args.get("query").and_then(Value::as_str);
            let sev = args.get("severity").and_then(Value::as_str);
            let findings = super::assignee::api_findings(pool, token, eid, q, sev).await?;
            to_json(&findings)
        }
        "get_finding" => {
            let eid = req_i64("engagement_id")?;
            let fid = req_i64("finding_id")?;
            let finding = super::assignee::api_finding(pool, token, eid, fid).await?;
            to_json(&finding)
        }
        "get_checklist" => {
            let eid = req_i64("engagement_id")?;
            let items = rest_api::get_checklist(pool, token, eid).await?;
            to_json(&items)
        }
        "get_cleanup" => {
            let eid = req_i64("engagement_id")?;
            to_json(&rest_api::list_cleanup(pool, token, eid).await?)
        }
        "get_assets" => {
            let eid = req_i64("engagement_id")?;
            to_json(&rest_api::list_assets(pool, token, eid).await?)
        }
        "get_infrastructure" => {
            let eid = req_i64("engagement_id")?;
            to_json(&rest_api::list_infrastructure(pool, token, eid).await?)
        }
        "add_infrastructure" => {
            let eid = req_i64("engagement_id")?;
            let input: rest_api::AddInfrastructureInput = serde_json::from_value(args.clone())
                .map_err(|e| AppError::invalid(format!("Invalid arguments: {e}")))?;
            let item = rest_api::add_infrastructure(pool, token, eid, input).await?;
            to_json(&json!({ "ok": true, "id": item }))
        }
        "update_infrastructure" => {
            let eid = req_i64("engagement_id")?;
            let item = req_i64("item_id")?;
            let input: rest_api::UpdateInfrastructureInput =
                serde_json::from_value(args.clone())
                    .map_err(|e| AppError::invalid(format!("Invalid arguments: {e}")))?;
            rest_api::update_infrastructure(pool, token, eid, item, input).await?;
            to_json(&json!({ "ok": true, "item_id": item }))
        }
        "get_credentials" => {
            let eid = req_i64("engagement_id")?;
            to_json(&rest_api::list_credentials(pool, token, eid).await?)
        }
        // The arguments of the next two hold a secret, so a refusal never
        // quotes them.
        "add_credential" => {
            let eid = req_i64("engagement_id")?;
            let input: rest_api::AddCredentialInput = rest_api::credential_input(args.clone())?;
            let entry = rest_api::add_credential(pool, token, eid, input).await?;
            to_json(&json!({ "ok": true, "id": entry }))
        }
        "update_credential" => {
            let eid = req_i64("engagement_id")?;
            let entry = req_i64("credential_id")?;
            let input: rest_api::UpdateCredentialInput = rest_api::credential_input(args.clone())?;
            rest_api::update_credential(pool, token, eid, entry, input).await?;
            to_json(&json!({ "ok": true, "credential_id": entry }))
        }
        "reveal_credential" => {
            let eid = req_i64("engagement_id")?;
            let entry = req_i64("credential_id")?;
            let secret = rest_api::reveal_credential(pool, token, eid, entry)
                .await
                .map_err(|e| match e {
                    // Say which permission is missing, not that a role is.
                    AppError::Forbidden => AppError::invalid(rest_api::MSG_TOKEN_SECRETS),
                    other => other,
                })?;
            to_json(&json!({ "credential_id": entry, "secret": secret.as_str() }))
        }
        "get_scope" => {
            let eid = req_i64("engagement_id")?;
            to_json(&rest_api::get_scope(pool, token, eid).await?)
        }
        "get_oplog" => {
            let eid = req_i64("engagement_id")?;
            let entries = rest_api::list_oplog(pool, token, eid).await?;
            to_json(&entries)
        }
        "get_activity" => {
            let eid = req_i64("engagement_id")?;
            let limit = args.get("limit").and_then(Value::as_i64);
            let entries = rest_api::list_activity(pool, token, eid, limit).await?;
            to_json(&entries)
        }
        // The two views of the Time line page, with its person and day filters.
        "get_activity_by_technique" | "get_attack_path" => {
            let eid = req_i64("engagement_id")?;
            let text = |key: &str| args.get(key).and_then(Value::as_str).unwrap_or_default();
            let (person, from, to) = (text("person"), text("from"), text("to"));
            let view = if name == "get_attack_path" {
                super::attack::api_path(pool, token, eid, person, from, to).await?
            } else {
                super::attack::api_by_technique(pool, token, eid, person, from, to).await?
            };
            to_json(&view)
        }
        "export_engagement" => {
            let eid = req_i64("engagement_id")?;
            let fmt = args.get("format").and_then(Value::as_str).unwrap_or("json");
            match fmt {
                "markdown" => rest_api::export_engagement_markdown(pool, token, eid).await,
                "json" => {
                    let data = rest_api::export_engagement_json(pool, token, eid).await?;
                    to_json(&data)
                }
                _ => Err(AppError::invalid(
                    "Format must be \"json\" or \"markdown\".",
                )),
            }
        }
        "list_finding_library" => {
            let lib = rest_api::list_finding_library(pool).await?;
            to_json(&lib)
        }
        "export_templates" => {
            let only = args.get("only").and_then(Value::as_str);
            rest_api::export_templates(pool, token, only).await
        }
        "create_finding" => {
            let eid = req_i64("engagement_id")?;
            let input: CreateFindingInput = serde_json::from_value(args.clone())
                .map_err(|e| AppError::invalid(format!("Invalid arguments: {e}")))?;
            let created = rest_api::create_finding(pool, token, eid, input).await?;
            to_json(&created)
        }
        "update_finding" => {
            let eid = req_i64("engagement_id")?;
            let fid = req_i64("finding_id")?;
            let input: UpdateFindingInput = serde_json::from_value(args.clone())
                .map_err(|e| AppError::invalid(format!("Invalid arguments: {e}")))?;
            let updated = rest_api::update_finding(pool, token, eid, fid, input).await?;
            to_json(&updated)
        }
        "add_evidence" => {
            let eid = req_i64("engagement_id")?;
            let owner = match (
                args.get("finding_id").and_then(Value::as_i64),
                args.get("checklist_item_id").and_then(Value::as_i64),
            ) {
                (Some(f), None) => EvidenceOwner::Finding(f),
                (None, Some(c)) => EvidenceOwner::ChecklistItem(c),
                _ => {
                    return Err(AppError::invalid(
                        "Provide exactly one of finding_id or checklist_item_id.",
                    ));
                }
            };
            let input: AddEvidenceInput = serde_json::from_value(args.clone())
                .map_err(|e| AppError::invalid(format!("Invalid arguments: {e}")))?;
            let added = rest_api::add_text_evidence(pool, token, eid, owner, input).await?;
            to_json(&added)
        }
        "update_checklist_item" => {
            let eid = req_i64("engagement_id")?;
            let iid = req_i64("item_id")?;
            let input: UpdateChecklistItemInput = serde_json::from_value(args.clone())
                .map_err(|e| AppError::invalid(format!("Invalid arguments: {e}")))?;
            rest_api::update_checklist_item(pool, token, eid, iid, input).await?;
            Ok(json!({ "ok": true, "item_id": iid }).to_string())
        }
        "add_asset" => {
            let eid = req_i64("engagement_id")?;
            let input: rest_api::AddAssetInput = serde_json::from_value(args.clone())
                .map_err(|e| AppError::invalid(format!("Invalid arguments: {e}")))?;
            let asset = rest_api::add_asset(pool, token, eid, input).await?;
            to_json(&json!({ "ok": true, "id": asset }))
        }
        "link_asset" => {
            let eid = req_i64("engagement_id")?;
            let asset = req_i64("asset_id")?;
            let linked = args.get("linked").and_then(Value::as_bool).unwrap_or(true);
            let input: rest_api::AssetLinkInput = serde_json::from_value(args.clone())
                .map_err(|e| AppError::invalid(format!("Invalid arguments: {e}")))?;
            rest_api::set_asset_link(pool, token, eid, asset, input, linked).await?;
            to_json(&json!({ "ok": true, "linked": linked }))
        }
        "add_cleanup_item" => {
            let eid = req_i64("engagement_id")?;
            let input: rest_api::AddCleanupInput = serde_json::from_value(args.clone())
                .map_err(|e| AppError::invalid(format!("Invalid arguments: {e}")))?;
            let item = rest_api::add_cleanup(pool, token, eid, input).await?;
            Ok(json!({ "ok": true, "id": item }).to_string())
        }
        "update_cleanup_item" => {
            let eid = req_i64("engagement_id")?;
            let item = req_i64("item_id")?;
            let input: rest_api::UpdateCleanupInput = serde_json::from_value(args.clone())
                .map_err(|e| AppError::invalid(format!("Invalid arguments: {e}")))?;
            rest_api::update_cleanup(pool, token, eid, item, input).await?;
            Ok(json!({ "ok": true }).to_string())
        }
        "add_oplog_entry" => {
            let eid = req_i64("engagement_id")?;
            let input: AddOplogInput = serde_json::from_value(args.clone())
                .map_err(|e| AppError::invalid(format!("Invalid arguments: {e}")))?;
            let entry_id = rest_api::add_oplog_entry(pool, token, eid, input).await?;
            Ok(json!({ "ok": true, "id": entry_id }).to_string())
        }
        "import_c2_log" => {
            let eid = req_i64("engagement_id")?;
            let input: rest_api::ImportC2Input = serde_json::from_value(args.clone())
                .map_err(|e| AppError::invalid(format!("Invalid arguments: {e}")))?;
            let summary = rest_api::import_c2(pool, token, eid, input).await?;
            Ok(serde_json::to_string(&summary).unwrap_or_default())
        }
        other => Err(AppError::invalid(format!("Unknown tool: {other}"))),
    }
}

async fn handle_resources_list(
    pool: &SqlitePool,
    token: &AuthenticatedToken,
    id: Option<Value>,
) -> JsonRpcResponse {
    match rest_api::list_engagements(pool, token).await {
        Ok(engagements) => {
            let mut resources = Vec::with_capacity(engagements.len() * 2);
            for e in engagements {
                resources.push(json!({
                    "uri": format!("rfwt://engagements/{}", e.id),
                    "name": format!("{} (JSON export)", e.name),
                    "description": format!("{} · {} · {}", e.client, e.kind, e.status),
                    "mimeType": "application/json"
                }));
                resources.push(json!({
                    "uri": format!("rfwt://engagements/{}/report.md", e.id),
                    "name": format!("{} (Markdown report draft)", e.name),
                    "description": format!("Markdown report draft for {}", e.name),
                    "mimeType": "text/markdown"
                }));
            }
            JsonRpcResponse::ok(id, json!({ "resources": resources }))
        }
        Err(e) => JsonRpcResponse::err(id, -32603, e.to_string()),
    }
}

async fn handle_resources_read(
    pool: &SqlitePool,
    token: &AuthenticatedToken,
    id: Option<Value>,
    params: &Value,
) -> JsonRpcResponse {
    let Some(uri) = params.get("uri").and_then(Value::as_str) else {
        return JsonRpcResponse::err(id, -32602, "Missing resource uri.");
    };
    let Some(rest) = uri.strip_prefix("rfwt://engagements/") else {
        return JsonRpcResponse::err(id, -32602, "Unknown resource URI.");
    };

    if let Some(id_str) = rest.strip_suffix("/report.md")
        && let Ok(eid) = id_str.parse::<i64>()
    {
        return match rest_api::export_engagement_markdown(pool, token, eid).await {
            Ok(md) => JsonRpcResponse::ok(
                id,
                json!({
                    "contents": [{
                        "uri": uri,
                        "mimeType": "text/markdown",
                        "text": md
                    }]
                }),
            ),
            Err(e) => JsonRpcResponse::err(id, -32002, e.to_string()),
        };
    }

    if let Ok(eid) = rest.parse::<i64>() {
        return match rest_api::export_engagement_json(pool, token, eid).await {
            Ok(data) => match serde_json::to_string_pretty(&data) {
                Ok(text) => JsonRpcResponse::ok(
                    id,
                    json!({
                        "contents": [{
                            "uri": uri,
                            "mimeType": "application/json",
                            "text": text
                        }]
                    }),
                ),
                Err(_) => JsonRpcResponse::err(id, -32603, "Failed to serialize export."),
            },
            Err(e) => JsonRpcResponse::err(id, -32002, e.to_string()),
        };
    }

    JsonRpcResponse::err(id, -32602, "Unknown resource URI.")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::TokenScope;

    async fn setup() -> (SqlitePool, AuthenticatedToken, AuthenticatedToken) {
        let pool = SqlitePool::connect("sqlite::memory:").await.unwrap();
        sqlx::migrate!("./migrations").run(&pool).await.unwrap();
        sqlx::query(
            "INSERT INTO users (username, display_name, password_hash, is_admin) VALUES ('admin', 'Admin', 'x', 1)",
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO engagements (name, client, kind, starts_on, ends_on, status)
             VALUES ('Portal Pentest', 'Acme', 'Web', '2026-01-01', '2026-01-31', 'active')",
        )
        .execute(&pool)
        .await
        .unwrap();

        let ro = AuthenticatedToken {
            id: 1,
            name: "RO".into(),
            scope: TokenScope::Read,
            engagement_id: None,
            creator_user_id: 1,
        };
        let rw = AuthenticatedToken {
            id: 2,
            name: "RW".into(),
            scope: TokenScope::ReadWrite,
            engagement_id: Some(1),
            creator_user_id: 1,
        };
        (pool, ro, rw)
    }

    #[tokio::test]
    async fn mcp_initialize_tools_and_resources() {
        let (pool, ro, rw) = setup().await;

        // Initialize handshake
        let init = handle_message(
            &pool,
            &ro,
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}"#,
        )
        .await
        .unwrap();
        assert!(init.error.is_none());
        let res = init.result.unwrap();
        assert_eq!(res["protocolVersion"], "2025-03-26");
        assert_eq!(res["serverInfo"]["name"], "rfwt");

        // Notification returns None (202 Accepted)
        assert!(
            handle_message(
                &pool,
                &ro,
                r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#
            )
            .await
            .is_none()
        );

        // Read-only token only sees read tools; read-write sees write tools too
        let ro_tools = handle_message(
            &pool,
            &ro,
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
        )
        .await
        .unwrap()
        .result
        .unwrap();
        let rw_tools = handle_message(
            &pool,
            &rw,
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/list"}"#,
        )
        .await
        .unwrap()
        .result
        .unwrap();
        assert!(
            rw_tools["tools"].as_array().unwrap().len()
                > ro_tools["tools"].as_array().unwrap().len()
        );

        // Read-only token is rejected when calling create_finding
        let denied = handle_message(
            &pool,
            &ro,
            r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"create_finding","arguments":{"engagement_id":1,"title":"IDOR","severity":"high"}}}"#,
        )
        .await
        .unwrap()
        .result
        .unwrap();
        assert_eq!(denied["isError"], true);

        // Read-write token creates a finding, attaches evidence, and reads it back
        let created = handle_message(
            &pool,
            &rw,
            r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"create_finding","arguments":{"engagement_id":1,"title":"Invoice IDOR","severity":"high","target":"/api/invoices/42"}}}"#,
        )
        .await
        .unwrap()
        .result
        .unwrap();
        assert_eq!(created["isError"], false);
        assert!(
            created["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("Invoice IDOR")
        );

        // Resources list and read
        let res_list = handle_message(
            &pool,
            &rw,
            r#"{"jsonrpc":"2.0","id":6,"method":"resources/list"}"#,
        )
        .await
        .unwrap()
        .result
        .unwrap();
        assert_eq!(res_list["resources"].as_array().unwrap().len(), 2);

        let res_read = handle_message(
            &pool,
            &rw,
            r#"{"jsonrpc":"2.0","id":7,"method":"resources/read","params":{"uri":"rfwt://engagements/1/report.md"}}"#,
        )
        .await
        .unwrap()
        .result
        .unwrap();
        assert!(
            res_read["contents"][0]["text"]
                .as_str()
                .unwrap()
                .contains("# Portal Pentest")
        );
    }

    /// The link to where a credential was found is set, changed and taken
    /// off through the tools, and a token that may not read a secret is
    /// refused on the record.
    #[tokio::test]
    async fn credential_tools_link_where_found_and_log_refused_reads() {
        const SECRET: &str = "Zz-mcp-canary";
        let (pool, ro, rw) = setup().await;
        crate::backend::credentials::tests::seal_on(&pool, 9).await;
        for sql in [
            "INSERT INTO evidence (id, engagement_id, kind, title, body, sha256, created_by)
             VALUES (11, 1, 'output', 'secretsdump', 'x', 'x', 1)",
            "INSERT INTO oplog_entries (id, engagement_id, at, operator, command)
             VALUES (12, 1, '2026-03-04T05:06:07Z', 'A', 'cat backup.conf')",
            "INSERT INTO engagements (name, client, kind, starts_on, ends_on, status)
             VALUES ('Other', 'Acme', 'Web', '2026-01-01', '2026-01-31', 'active')",
            "INSERT INTO evidence (id, engagement_id, kind, title, body, sha256, created_by)
             VALUES (21, 2, 'output', 'elsewhere', 'x', 'x', 1)",
        ] {
            sqlx::query(sql).execute(&pool).await.unwrap();
        }
        let call = async |token: &AuthenticatedToken, name: &str, args: Value| {
            dispatch_tool(&pool, token, name, &args).await
        };
        let added = call(
            &rw,
            "add_credential",
            json!({"engagement_id": 1, "kind": "password", "system": "dc01", "account": "svc",
                   "secret": SECRET, "found_evidence_id": 11}),
        )
        .await
        .unwrap();
        let id = serde_json::from_str::<Value>(&added).unwrap()["id"]
            .as_i64()
            .unwrap();
        let source = async || {
            let listed = call(&ro, "get_credentials", json!({"engagement_id": 1}))
                .await
                .unwrap();
            assert!(!listed.contains(SECRET) && !listed.contains("sealed:v1"));
            serde_json::from_str::<Value>(&listed).unwrap()[0]["source"].clone()
        };
        let found = source().await;
        assert_eq!(found["kind"], "evidence");
        assert_eq!(found["id"], 11);
        assert_eq!(found["label"], "secretsdump");
        let update = async |args: Value| {
            let mut all = json!({"engagement_id": 1, "credential_id": id});
            all.as_object_mut()
                .unwrap()
                .extend(args.as_object().unwrap().clone());
            call(&rw, "update_credential", all).await
        };
        // Evidence of another engagement, both at once, and a body of the
        // wrong shape are refused and change nothing; no refusal repeats
        // what was sent.
        for bad in [
            json!({"found_evidence_id": 21}),
            json!({"found_evidence_id": 11, "found_log_id": 12}),
            json!({"found_log_id": "twelve", "secret": SECRET}),
        ] {
            let refused = update(bad).await.unwrap_err().to_string();
            assert!(!refused.contains(SECRET), "{refused}");
        }
        assert_eq!(source().await["id"], 11);
        // A change that does not name the link leaves it.
        update(json!({"status": "valid"})).await.unwrap();
        assert_eq!(source().await["id"], 11);
        update(json!({"found_log_id": 12})).await.unwrap();
        let found = source().await;
        assert_eq!(found["kind"], "oplog");
        assert_eq!(found["id"], 12);
        assert_eq!(found["href"], "/engagements/1/oplog?entry=12");
        update(json!({"found_log_id": 0})).await.unwrap();
        assert!(source().await.is_null());

        // Neither token was given the permission to read secrets. The one
        // for engagement 2 asks through engagement 1.
        let elsewhere = AuthenticatedToken {
            id: 3,
            name: "Elsewhere".into(),
            scope: TokenScope::ReadWrite,
            engagement_id: Some(2),
            creator_user_id: 1,
        };
        let read = json!({"engagement_id": 1, "credential_id": id});
        for token in [&ro, &rw, &elsewhere] {
            for _ in 0..3 {
                let refused = call(token, "reveal_credential", read.clone())
                    .await
                    .unwrap_err()
                    .to_string();
                assert!(!refused.contains(SECRET), "{refused}");
            }
        }
        // The answer for an entry that is not there is the same, and that
        // one is not written down.
        let missing = json!({"engagement_id": 1, "credential_id": 999});
        assert_eq!(
            call(&elsewhere, "reveal_credential", missing.clone())
                .await
                .unwrap_err(),
            call(&elsewhere, "reveal_credential", read.clone())
                .await
                .unwrap_err()
        );
        assert_eq!(
            call(&ro, "reveal_credential", missing).await.unwrap_err(),
            call(&ro, "reveal_credential", read).await.unwrap_err()
        );
        let logged: Vec<(i64, String, String)> = sqlx::query_as(
            "SELECT engagement_id, actor, summary FROM activity
             WHERE action = 'credential.refused' ORDER BY id",
        )
        .fetch_all(&pool)
        .await
        .unwrap();
        let entry = "Was refused the secret value of the password of \"svc\" for \"dc01\"";
        let no_permission =
            format!("{entry}: this API token was not given the permission to read secrets");
        assert_eq!(
            logged,
            [
                (1, "RO (API)".to_owned(), no_permission.clone()),
                (1, "RW (API)".to_owned(), no_permission),
                (
                    1,
                    "Elsewhere (API)".to_owned(),
                    format!("{entry}: this API token is for another engagement")
                ),
            ]
        );
        let (revealed,): (i64,) =
            sqlx::query_as("SELECT COUNT(*) FROM activity WHERE action = 'credential.revealed'")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(revealed, 0);
    }
}
