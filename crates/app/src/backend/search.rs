//! One search across engagements, for signed-in users and API tokens.
//!
//! Every query goes through [`SCOPE`], so a row is only returned when its
//! engagement exists and the reader may see it. `deleted_items` (the trash)
//! is never queried.
//!
//! Stored credentials are found by what the list of them shows: the system,
//! the account, where it was found and the notes. The secret column is not
//! named in any query here, so a secret is neither searched nor returned.
//! Seeing that an entry exists needs what the Credentials page needs:
//! membership, or a token of the engagement. Where this RFWT does not seal
//! its secrets there is no store and nothing of it is searched.

use sqlx::{AssertSqlSafe, SqlitePool};

use super::{AppError, tokens::AuthenticatedToken};
use crate::model::{SEARCH_MAX_CHARS, SEARCH_MIN_CHARS, SearchKind, SearchResults, WorkspaceHit};

/// Most results returned for each kind.
pub const PER_KIND: usize = 25;

/// Who is searching.
#[derive(Clone, Copy)]
enum Reader {
    /// A signed-in user: engagements they are a member of, as in
    /// [`super::auth::authorize`]. Being an administrator adds nothing.
    User(i64),
    /// An API token: its engagement, or every engagement if it has none.
    Token(Option<i64>),
}

/// Limits rows to engagements the reader may see. `?2` says whether a token
/// is reading, `?3` is the user and `?4` the token's engagement.
const SCOPE: &str = "e.deleted_at IS NULL AND CASE WHEN ?2 THEN (?4 IS NULL OR e.id = ?4)
    ELSE EXISTS (SELECT 1 FROM members m WHERE m.engagement_id = e.id AND m.user_id = ?3) END";

/// Where one kind of result is read from. Everything here is fixed SQL.
struct Source {
    kind: SearchKind,
    from: &'static str,
    title: &'static str,
    /// The finding to link to, then the checklist item and its checklist.
    finding: &'static str,
    item: &'static str,
    list: &'static str,
    /// Names shown to users, with the columns searched.
    fields: &'static [(&'static str, &'static str)],
}

/// The first checklist item that a piece of evidence proves.
macro_rules! first_item {
    ($column:literal) => {
        concat!(
            "(SELECT ",
            $column,
            " FROM evidence_links l JOIN checklist_items c ON c.id = l.checklist_item_id
             WHERE l.evidence_id = x.id AND c.engagement_id = x.engagement_id
             ORDER BY l.id LIMIT 1)"
        )
    };
}

const SOURCES: [Source; 6] = [
    Source {
        kind: SearchKind::Finding,
        from: "findings x JOIN engagements e ON e.id = x.engagement_id",
        title: "x.title",
        finding: "x.id",
        item: "NULL",
        list: "NULL",
        fields: &[
            ("Title", "x.title"),
            ("Target", "x.target"),
            ("Description", "x.description"),
            ("Impact", "x.impact"),
            ("Remediation", "x.remediation"),
            ("References", "x.refs"),
        ],
    },
    Source {
        kind: SearchKind::Evidence,
        from: "evidence x JOIN engagements e ON e.id = x.engagement_id",
        title: "x.title",
        finding: "(SELECT l.finding_id FROM evidence_links l JOIN findings f ON f.id = l.finding_id
             WHERE l.evidence_id = x.id AND f.engagement_id = x.engagement_id
             ORDER BY l.id LIMIT 1)",
        item: first_item!("c.id"),
        list: first_item!("c.source"),
        fields: &[
            ("Title", "x.title"),
            // Redacted evidence is searched, and shown, as its redacted copy.
            (
                "Text",
                "COALESCE((SELECT r.body FROM evidence_redactions r WHERE r.evidence_id = x.id), x.body)",
            ),
            (
                "Response",
                "COALESCE((SELECT r.body2 FROM evidence_redactions r WHERE r.evidence_id = x.id), x.body2)",
            ),
        ],
    },
    Source {
        kind: SearchKind::Oplog,
        from: "oplog_entries x JOIN engagements e ON e.id = x.engagement_id",
        title: "x.command",
        finding: "NULL",
        item: "NULL",
        list: "NULL",
        fields: &[
            ("Destination", "x.destination"),
            ("Tool", "x.tool"),
            ("Command", "x.command"),
            ("Output", "x.output"),
            ("Note", "x.note"),
        ],
    },
    Source {
        kind: SearchKind::Checklist,
        from: "checklist_items x JOIN engagements e ON e.id = x.engagement_id",
        title: "x.ref || ' ' || x.title",
        finding: "NULL",
        item: "x.id",
        list: "x.source",
        fields: &[
            ("Note", "x.note"),
            (
                "Comment",
                "(SELECT c.body FROM checklist_comments c
                   WHERE c.item_id = x.id AND c.body LIKE ?1 ESCAPE '\\' ORDER BY c.id LIMIT 1)",
            ),
        ],
    },
    Source {
        kind: SearchKind::Cleanup,
        from: "cleanup_items x JOIN engagements e ON e.id = x.engagement_id",
        title: "x.detail",
        finding: "NULL",
        item: "NULL",
        list: "NULL",
        fields: &[
            ("Location", "x.location"),
            ("Detail", "x.detail"),
            ("Note", "x.note"),
        ],
    },
    // Never `x.secret`: see the top of this file.
    Source {
        kind: SearchKind::Credential,
        from: "credentials x JOIN engagements e ON e.id = x.engagement_id",
        title: "CASE WHEN x.account = '' THEN x.system ELSE x.account || ' on ' || x.system END",
        finding: "NULL",
        item: "NULL",
        list: "NULL",
        fields: &[
            ("System", "x.system"),
            ("Account", "x.account"),
            ("Where it was found", "x.found"),
            ("Notes", "x.notes"),
        ],
    },
];

impl Source {
    /// The snippet is cut in SQL, so large evidence bodies are not loaded.
    /// `?5` is the text searched for. SQLite's `lower` and `LIKE` both fold
    /// ASCII case only, so the position found by `instr` agrees with the match.
    fn sql(&self) -> String {
        let like = |column: &str| format!("{column} LIKE ?1 ESCAPE '\\'");
        let any: Vec<String> = self.fields.iter().map(|(_, c)| like(c)).collect();
        let which: String = self
            .fields
            .iter()
            .enumerate()
            .map(|(i, (_, c))| format!(" WHEN {} THEN {i}", like(c)))
            .collect();
        let snippet: String = self
            .fields
            .iter()
            .map(|(_, c)| {
                format!(
                    " WHEN {} THEN substr({c}, max(instr(lower({c}), lower(?5)) - 60, 1), \
                     160 + length(?5))",
                    like(c)
                )
            })
            .collect();
        format!(
            "SELECT e.id, e.name, x.id, substr({title}, 1, 200), CASE{which} END,
                    CASE{snippet} END, {finding}, {item}, {list}
             FROM {from}
             WHERE ({any}) AND {SCOPE}
             ORDER BY x.id DESC LIMIT ?6",
            title = self.title,
            finding = self.finding,
            item = self.item,
            list = self.list,
            from = self.from,
            any = any.join(" OR "),
        )
    }
}

/// `%`, `_` and the escape character itself match only themselves.
fn like_pattern(query: &str) -> String {
    let mut out = String::from("%");
    for c in query.chars() {
        if matches!(c, '\\' | '%' | '_') {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('%');
    out
}

/// Percent-encodes a value for a query string.
pub(super) fn encode(value: &str) -> String {
    value
        .bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.') {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

type Row = (
    i64,
    String,
    i64,
    String,
    i64,
    String,
    Option<i64>,
    Option<i64>,
    Option<String>,
);

async fn search(pool: &SqlitePool, reader: Reader, query: &str) -> Result<SearchResults, AppError> {
    let query = query.trim();
    if !(SEARCH_MIN_CHARS..=SEARCH_MAX_CHARS).contains(&query.chars().count()) {
        return Err(AppError::invalid(format!(
            "Search for {SEARCH_MIN_CHARS} to {SEARCH_MAX_CHARS} characters."
        )));
    }
    let pattern = like_pattern(query);
    let (is_token, user, engagement) = match reader {
        Reader::User(id) => (false, Some(id), None),
        Reader::Token(engagement) => (true, None, engagement),
    };
    let mut results = SearchResults {
        query: query.to_owned(),
        hits: Vec::new(),
        truncated: Vec::new(),
    };
    let store = super::credentials::available(pool).await?;
    for source in &SOURCES {
        if source.kind == SearchKind::Credential && !store {
            continue;
        }
        // Only the fixed text in `SOURCES` is formatted in; values are bound.
        let mut rows: Vec<Row> = sqlx::query_as(AssertSqlSafe(source.sql()))
            .bind(&pattern)
            .bind(is_token)
            .bind(user)
            .bind(engagement)
            .bind(query)
            .bind(PER_KIND as i64 + 1)
            .fetch_all(pool)
            .await?;
        if rows.len() > PER_KIND {
            rows.truncate(PER_KIND);
            results.truncated.push(source.kind);
        }
        for (engagement_id, engagement_name, id, title, field, snippet, finding, item, list) in rows
        {
            let field = usize::try_from(field)
                .ok()
                .and_then(|i| source.fields.get(i))
                .ok_or(AppError::Internal)?
                .0;
            let base = format!("/engagements/{engagement_id}");
            let checklist = || match (item, &list) {
                (Some(item), Some(list)) => {
                    format!("{base}/checklist?list={}&item={item}", encode(list))
                }
                _ => format!("{base}/checklist"),
            };
            let href = match source.kind {
                SearchKind::Finding | SearchKind::Evidence => match finding {
                    Some(finding) => format!("{base}/findings/{finding}"),
                    None => checklist(),
                },
                SearchKind::Checklist => checklist(),
                // The log's own filter does not look at command output.
                SearchKind::Oplog if field == "Output" => format!("{base}/oplog"),
                SearchKind::Oplog => format!("{base}/oplog?q={}", encode(query)),
                SearchKind::Cleanup => format!("{base}/cleanup"),
                SearchKind::Credential => format!("{base}/credentials"),
            };
            results.hits.push(WorkspaceHit {
                kind: source.kind,
                engagement_id,
                engagement_name,
                id,
                title,
                field: field.to_owned(),
                snippet,
                href,
            });
        }
    }
    Ok(results)
}

/// Searches the engagements `user_id` is a member of.
pub async fn for_user(
    pool: &SqlitePool,
    user_id: i64,
    query: &str,
) -> Result<SearchResults, AppError> {
    search(pool, Reader::User(user_id), query).await
}

/// Searches what an API token may read.
pub async fn for_token(
    pool: &SqlitePool,
    token: &AuthenticatedToken,
    query: &str,
) -> Result<SearchResults, AppError> {
    search(pool, Reader::Token(token.engagement_id), query).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{backend::activity, model::TokenScope};

    async fn run(pool: &SqlitePool, sql: &str) {
        sqlx::raw_sql(AssertSqlSafe(sql.to_owned()))
            .execute(pool)
            .await
            .unwrap();
    }

    /// Engagement `n` with a row of every searchable kind, all containing
    /// `needle` and `marker{n}`.
    async fn seed(pool: &SqlitePool, n: i64) {
        run(
            pool,
            &format!(
                "INSERT INTO engagements (id, name, client, kind, starts_on, ends_on, status)
                   VALUES ({n}, 'E{n}', 'C', 'Web', '2026-01-01', '2026-01-31', 'active');
                 INSERT INTO findings (id, engagement_id, title, severity, description, created_by)
                   VALUES ({n}, {n}, 'needle marker{n}', 'low', 'plain', 1);
                 INSERT INTO evidence (id, engagement_id, kind, title, body, sha256, created_by)
                   VALUES ({n}, {n}, 'output', 'scan', 'needle marker{n}', 'x', 1);
                 INSERT INTO evidence_links (evidence_id, finding_id) VALUES ({n}, {n});
                 INSERT INTO oplog_entries (engagement_id, at, operator, command, output)
                   VALUES ({n}, '2026-01-02T00:00:00Z', 'op', 'whoami', 'needle marker{n}');
                 INSERT INTO checklist_items
                   (id, engagement_id, position, source, ref, category, title, note)
                   VALUES ({n}, {n}, 1, 'My list', 'A-1', 'c', 't', 'needle marker{n}'),
                          (100 + {n}, {n}, 2, 'My list', 'A-2', 'c', 't', '');
                 INSERT INTO checklist_comments (item_id, user_id, body)
                   VALUES (100 + {n}, 1, 'comment needle marker{n}');
                 INSERT INTO cleanup_items (engagement_id, kind, location, detail, added_by)
                   VALUES ({n}, 'file', 'host', 'needle marker{n}', 'op');"
            ),
        )
        .await;
    }

    /// User 1 is an administrator on no engagement, 2 reads E1, 3 reads E2.
    async fn pool() -> SqlitePool {
        let pool = SqlitePool::connect("sqlite::memory:").await.unwrap();
        sqlx::migrate!("./migrations").run(&pool).await.unwrap();
        run(
            &pool,
            "INSERT INTO users (id, username, display_name, password_hash, is_admin)
               VALUES (1, 'admin', 'A', 'x', 1), (2, 'ann', 'Ann', 'x', 0),
                      (3, 'bob', 'Bob', 'x', 0)",
        )
        .await;
        seed(&pool, 1).await;
        seed(&pool, 2).await;
        run(
            &pool,
            "INSERT INTO members (engagement_id, user_id, role)
               VALUES (1, 2, 'viewer'), (2, 3, 'pm')",
        )
        .await;
        pool
    }

    fn token(engagement_id: Option<i64>) -> AuthenticatedToken {
        AuthenticatedToken {
            id: 1,
            name: "t".into(),
            scope: TokenScope::Read,
            engagement_id,
            creator_user_id: 1,
        }
    }

    fn engagements(r: &SearchResults) -> Vec<i64> {
        let mut ids: Vec<i64> = r.hits.iter().map(|h| h.engagement_id).collect();
        ids.sort_unstable();
        ids.dedup();
        ids
    }

    #[tokio::test]
    async fn only_the_readers_engagements_appear() {
        let pool = pool().await;
        let ann = for_user(&pool, 2, "needle").await.unwrap();
        assert_eq!(engagements(&ann), [1]);
        // Finding, evidence, oplog, two checklist items and cleanup.
        assert_eq!(ann.hits.len(), 6);
        // Stored credentials have a test of their own: they need sealing.
        for kind in SearchKind::ALL {
            if kind != SearchKind::Credential {
                assert!(ann.hits.iter().any(|h| h.kind == kind), "{kind:?}");
            }
        }
        assert!(for_user(&pool, 2, "marker2").await.unwrap().hits.is_empty());
        let bob = for_user(&pool, 3, "needle").await.unwrap();
        assert_eq!(engagements(&bob), [2]);
        // Administrators see only what they are members of.
        assert!(for_user(&pool, 1, "needle").await.unwrap().hits.is_empty());
        assert!(for_user(&pool, 99, "needle").await.unwrap().hits.is_empty());

        let scoped = for_token(&pool, &token(Some(2)), "needle").await.unwrap();
        assert_eq!(engagements(&scoped), [2]);
        let all = for_token(&pool, &token(None), "needle").await.unwrap();
        assert_eq!(engagements(&all), [1, 2]);
    }

    #[tokio::test]
    async fn redacted_evidence_is_found_by_its_redacted_text_only() {
        let pool = pool().await;
        run(
            &pool,
            "UPDATE evidence SET body = 'token hunter2 needle' WHERE id = 1;
             INSERT INTO evidence_redactions
               (evidence_id, body, original_sha256, redacted_sha256, created_by)
               VALUES (1, 'token [REDACTED] needle', 'x', 'y', 1);",
        )
        .await;
        assert!(
            for_user(&pool, 2, "hunter2")
                .await
                .unwrap()
                .hits
                .iter()
                .all(|h| h.kind != SearchKind::Evidence)
        );
        let hits = for_user(&pool, 2, "REDACTED").await.unwrap().hits;
        assert!(hits.iter().any(|h| h.kind == SearchKind::Evidence));
    }

    #[tokio::test]
    async fn deleted_engagements_and_items_are_excluded() {
        let pool = pool().await;
        run(&pool, "DELETE FROM findings WHERE id = 1").await;
        run(&pool, "DELETE FROM evidence WHERE id = 1").await;
        let (kept,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM deleted_items")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(kept, 2);
        let ann = for_user(&pool, 2, "needle").await.unwrap();
        assert!(
            ann.hits
                .iter()
                .all(|h| !matches!(h.kind, SearchKind::Finding | SearchKind::Evidence))
        );

        // A tombstone is hidden even if rows or members were left behind.
        run(
            &pool,
            "UPDATE engagements SET deleted_at = '2026-01-03' WHERE id = 1",
        )
        .await;
        assert!(for_user(&pool, 2, "needle").await.unwrap().hits.is_empty());
        for t in [token(None), token(Some(1))] {
            let r = for_token(&pool, &t, "needle").await.unwrap();
            assert!(r.hits.iter().all(|h| h.engagement_id != 1));
        }
    }

    #[tokio::test]
    async fn wildcards_are_literal_and_length_is_checked() {
        let pool = pool().await;
        for q in ["%%", "__", "need%", "n_edle", "\\\\"] {
            let r = for_user(&pool, 2, q).await.unwrap();
            assert!(r.hits.is_empty(), "{q}");
        }
        run(
            &pool,
            "UPDATE findings SET description = 'got 100%_\\ done' WHERE id = 1",
        )
        .await;
        let r = for_user(&pool, 2, "0%_\\ d").await.unwrap();
        assert_eq!(r.hits.len(), 1);
        assert_eq!(r.hits[0].field, "Description");
        assert!(for_user(&pool, 2, " a ").await.is_err());
        assert!(for_user(&pool, 2, &"a".repeat(201)).await.is_err());
    }

    #[tokio::test]
    async fn snippets_links_and_limits() {
        let pool = pool().await;
        let long = format!(
            "{}<script>Needle</script>{}",
            "é".repeat(5000),
            "z".repeat(5000)
        );
        sqlx::query("UPDATE findings SET impact = ?, title = 't' WHERE id = 1")
            .bind(&long)
            .execute(&pool)
            .await
            .unwrap();
        let r = for_user(&pool, 2, "needle").await.unwrap();
        let hit = |kind| r.hits.iter().find(|h| h.kind == kind).unwrap();
        let finding = hit(SearchKind::Finding);
        assert_eq!(finding.field, "Impact");
        assert!(finding.snippet.contains("<script>Needle</script>"));
        assert!(finding.snippet.chars().count() <= 166);
        assert_eq!(finding.href, "/engagements/1/findings/1");
        assert_eq!(hit(SearchKind::Evidence).href, "/engagements/1/findings/1");
        assert_eq!(hit(SearchKind::Oplog).href, "/engagements/1/oplog");
        assert_eq!(hit(SearchKind::Cleanup).href, "/engagements/1/cleanup");
        assert!(
            hit(SearchKind::Checklist)
                .href
                .starts_with("/engagements/1/checklist?list=My%20list&item=")
        );
        assert!(r.truncated.is_empty());

        // Evidence proving only a checklist item links there.
        run(
            &pool,
            "UPDATE evidence_links SET finding_id = NULL, checklist_item_id = 1
             WHERE evidence_id = 1",
        )
        .await;
        for _ in 0..PER_KIND {
            run(
                &pool,
                "INSERT INTO cleanup_items (engagement_id, kind, location, detail, added_by)
                   VALUES (1, 'file', 'needle', 'd', 'op')",
            )
            .await;
        }
        let r = for_user(&pool, 2, "needle").await.unwrap();
        let evidence = r.hits.iter().find(|h| h.kind == SearchKind::Evidence);
        assert_eq!(
            evidence.unwrap().href,
            "/engagements/1/checklist?list=My%20list&item=1"
        );
        let cleanup = r.hits.iter().filter(|h| h.kind == SearchKind::Cleanup);
        assert_eq!(cleanup.count(), PER_KIND);
        assert_eq!(r.truncated, [SearchKind::Cleanup]);
    }

    #[tokio::test]
    async fn credentials_are_found_by_what_their_list_shows_and_never_by_the_secret() {
        use crate::backend::credentials::{self, NewEntry};
        const SECRET: &str = "Zz-needle-hunter2";
        let pool = pool().await;
        let admin = crate::model::CurrentUser {
            id: 1,
            username: "admin".into(),
            display_name: "A".into(),
            is_admin: true,
        };
        let credential_hits = |r: &SearchResults| {
            r.hits
                .iter()
                .filter(|h| h.kind == SearchKind::Credential)
                .cloned()
                .collect::<Vec<_>>()
        };
        // Without sealing there is no store: a row that is there is not found.
        run(
            &pool,
            "INSERT INTO credentials (engagement_id, kind, system, account, added_by)
               VALUES (1, 'password', 'leftover needle', 'x', 'A')",
        )
        .await;
        assert!(credential_hits(&for_user(&pool, 2, "needle").await.unwrap()).is_empty());
        run(&pool, "DELETE FROM credentials").await;

        credentials::tests::seal_on(&pool, 7).await;
        for engagement in [1, 2] {
            let system = format!("dc0{engagement}.corp.test");
            credentials::add(
                &pool,
                engagement,
                &admin,
                NewEntry {
                    kind: "password",
                    system: &system,
                    account: "svc_backup",
                    secret: SECRET,
                    found: "in a script on the share \\\\files\\it",
                    notes: "domain admin, careful",
                    ..NewEntry::default()
                },
            )
            .await
            .unwrap();
        }
        // By system, account, where it was found and notes; the first field
        // that matches is named.
        for (query, field) in [
            ("dc01.corp", "System"),
            ("SVC_BACK", "Account"),
            ("script on the share", "Where it was found"),
            ("careful", "Notes"),
        ] {
            let r = for_user(&pool, 2, query).await.unwrap();
            let hits = credential_hits(&r);
            assert_eq!(hits.len(), 1, "{query}");
            let hit = &hits[0];
            assert_eq!(hit.field, field);
            assert_eq!(hit.engagement_id, 1);
            assert_eq!(hit.title, "svc_backup on dc01.corp.test");
            assert_eq!(hit.href, "/engagements/1/credentials");
        }
        // Never by the secret, plain or sealed, and no answer carries it.
        for query in [SECRET, "hunter2", "sealed:v1", "needle"] {
            for r in [
                for_user(&pool, 2, query).await.unwrap(),
                for_token(&pool, &token(None), query).await.unwrap(),
            ] {
                assert!(credential_hits(&r).is_empty(), "{query}");
            }
        }
        for r in [
            for_user(&pool, 2, "svc_backup").await.unwrap(),
            for_token(&pool, &token(None), "svc_backup").await.unwrap(),
        ] {
            let text = serde_json::to_string(&r).unwrap();
            assert!(text.contains("svc_backup"));
            assert!(
                !text.contains("hunter2") && !text.contains("sealed:v1"),
                "{text}"
            );
        }
        // The same people and tokens as the Credentials page: a member of
        // the engagement (a viewer too), not an administrator who is none.
        let engagements_of = |r: &SearchResults| {
            credential_hits(r)
                .iter()
                .map(|h| h.engagement_id)
                .collect::<Vec<_>>()
        };
        assert_eq!(
            engagements_of(&for_user(&pool, 2, "svc_backup").await.unwrap()),
            [1]
        );
        assert_eq!(
            engagements_of(&for_user(&pool, 3, "svc_backup").await.unwrap()),
            [2]
        );
        assert!(engagements_of(&for_user(&pool, 1, "svc_backup").await.unwrap()).is_empty());
        let scoped = for_token(&pool, &token(Some(2)), "svc_backup")
            .await
            .unwrap();
        assert_eq!(engagements_of(&scoped), [2]);
        let mut all = engagements_of(&for_token(&pool, &token(None), "svc_backup").await.unwrap());
        all.sort_unstable();
        assert_eq!(all, [1, 2]);
        // No query names the secret column.
        for source in &SOURCES {
            assert!(!source.sql().contains("secret"), "{:?}", source.kind);
        }
    }

    /// Not a test: prints how long search, the live marker and a write take
    /// on a large engagement. Run it when changing how these read or write:
    ///
    /// ```sh
    /// cargo test -p rfwt-app --features ssr --locked \
    ///   --config 'profile.dev.package.libsqlite3-sys.opt-level=3' \
    ///   -- --ignored --nocapture timings_on_a_large_engagement
    /// ```
    #[tokio::test]
    #[ignore = "prints timings; run by hand"]
    async fn timings_on_a_large_engagement() {
        use std::time::Instant;
        let dir = std::env::temp_dir().join(format!("rfwt-timings-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let pool = crate::backend::connect_file(&dir.join("rfwt.db"))
            .await
            .unwrap();
        run(
            &pool,
            "INSERT INTO users (id, username, display_name, password_hash) VALUES (1, 'u', 'U', 'x');
             INSERT INTO engagements (id, name, client, kind, starts_on, ends_on, status)
               VALUES (1, 'Big', 'C', 'Web', '2026-01-01', '2026-01-31', 'active');
             INSERT INTO members (engagement_id, user_id, role) VALUES (1, 1, 'pentester');",
        )
        .await;
        // About 1 kB per finding, 2 kB per evidence body, 300 bytes per log output.
        let filler = "lorem ipsum dolor sit amet consectetur adipiscing elit sed do eiusmod ";
        let seed = Instant::now();
        run(
            &pool,
            &format!(
                "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 2000)
                 INSERT INTO findings (engagement_id, title, severity, description, created_by)
                 SELECT 1, 'Finding ' || i, 'low', replace(hex(zeroblob(7)), '00', '{filler}') || i, 1 FROM n;
                 WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 20000)
                 INSERT INTO evidence (engagement_id, kind, title, body, sha256, created_by)
                 SELECT 1, 'output', 'Scan ' || i, replace(hex(zeroblob(14)), '00', '{filler}') || i, 'x', 1 FROM n;
                 WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 50000)
                 INSERT INTO oplog_entries (engagement_id, at, operator, command, output)
                 SELECT 1, '2026-01-02T00:00:00Z', 'op', 'cmd ' || i, replace(hex(zeroblob(2)), '00', '{filler}') || i FROM n;
                 WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 3000)
                 INSERT INTO checklist_items (engagement_id, position, source, ref, category, title, note)
                 SELECT 1, i, 'L', 'A-' || i, 'c', 't', '{filler}' || i FROM n;
                 UPDATE evidence SET body = body || ' needle-in-haystack' WHERE id = 19999;"
            ),
        )
        .await;
        let mut tx = pool.begin().await.unwrap();
        for i in 0..2000 {
            activity::append(
                &mut tx,
                1,
                Some(1),
                "u",
                "finding.updated",
                &format!("Edit {i}"),
            )
            .await
            .unwrap();
        }
        tx.commit().await.unwrap();
        let size = std::fs::metadata(dir.join("rfwt.db")).unwrap().len();
        println!(
            "seeded in {:?}: 2000 findings, 20000 evidence, 50000 log entries, 3000 items, \
             2000 activity entries; database {} MB",
            seed.elapsed(),
            size / 1_000_000
        );

        for query in ["needle-in-haystack", "no-such-text-anywhere", "lorem"] {
            let mut best = std::time::Duration::MAX;
            let mut hits = 0;
            for _ in 0..3 {
                let t = Instant::now();
                hits = for_user(&pool, 1, query).await.unwrap().hits.len();
                best = best.min(t.elapsed());
            }
            println!("search {query:24} {hits:3} hits  {best:?}");
        }
        let user = crate::model::CurrentUser {
            id: 1,
            username: "u".into(),
            display_name: "U".into(),
            is_admin: false,
        };
        let t = Instant::now();
        for _ in 0..100 {
            crate::backend::pulse::pulse(&pool, &user, 1).await.unwrap();
        }
        println!(
            "live marker                              {:?} each",
            t.elapsed() / 100
        );
        let t = Instant::now();
        for i in 0..50 {
            run(
                &pool,
                &format!(
                    "INSERT INTO findings (engagement_id, title, severity, created_by)
                     VALUES (1, 'timed {i}', 'low', 1)"
                ),
            )
            .await;
        }
        println!(
            "one write (insert a finding, FULL sync)  {:?} each",
            t.elapsed() / 50
        );
        // Eight people saving at the same moment, each save a change plus its
        // activity entry in one write transaction, as the application does.
        let t = Instant::now();
        let mut tasks = Vec::new();
        for worker in 0..8 {
            let pool = pool.clone();
            tasks.push(tokio::spawn(async move {
                let mut failed = 0;
                for i in 0..50 {
                    let result: Result<(), AppError> = async {
                        let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
                        sqlx::query(
                            "INSERT INTO findings (engagement_id, title, severity, created_by)
                             VALUES (1, ?, 'low', 1)",
                        )
                        .bind(format!("worker {worker} save {i}"))
                        .execute(&mut *tx)
                        .await?;
                        activity::append(&mut tx, 1, Some(1), "u", "finding.created", "Save")
                            .await?;
                        tx.commit().await?;
                        Ok(())
                    }
                    .await;
                    failed += usize::from(result.is_err());
                }
                failed
            }));
        }
        let mut failed = 0;
        for task in tasks {
            failed += task.await.unwrap();
        }
        println!(
            "400 saves from 8 writers at once         {:?} each, {failed} failed",
            t.elapsed() / 400
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
