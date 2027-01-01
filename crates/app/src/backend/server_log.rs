//! The server log: what happens to this RFWT itself, above the engagements.
//!
//! Accounts, groups, API tokens, the sealing of RFWT's secrets, and the
//! creation and deletion of engagements. Each entry says who did it (or
//! "RFWT" or "Command line" when no account did), when (UTC) and what, as a
//! sentence. No entry ever holds a password, a code, a key or a token.
//!
//! It is built like the engagement activity log ([`super::activity`]) and
//! shares its code: rows are append-only (database triggers), and every
//! entry's hash covers its content and the previous entry's hash, with the
//! same encoding ([`activity::entry_hash`]). There is one chain for the whole
//! log, because nothing is ever merged into it from another RFWT. [`verify`]
//! recomputes it.
//!
//! The log belongs to this RFWT: it is not in engagement exports or handoff
//! packages, and the REST API and MCP do not read it.
//!
//! A log that starts empty on an RFWT that is already in use would read as if
//! nothing had happened before. So the first entry of every log says where it
//! starts ([`ensure_started`]); it is written at start, or before the first
//! entry whoever writes that.

use sqlx::{QueryBuilder, Sqlite, SqliteConnection, SqlitePool};

use super::{
    AppError,
    activity::{self, ChainFields, entry_hash},
    identity,
    timeline::ActivityFilter,
};
use crate::model::{ActivityEntry, CurrentUser};

/// Stands where an engagement's id stands in the hash of an engagement
/// entry, so an entry of this log can never pass for one of an engagement.
const SCOPE: &str = "rfwt-server-log";

/// Who an entry is attributed to.
#[derive(Clone, Copy)]
pub enum Actor<'a> {
    /// Someone signed in.
    Person(&'a CurrentUser),
    /// RFWT itself: at start, while importing a file, or on a failed sign-in.
    Rfwt,
    /// A `rfwt-server` command, run by whoever has a shell on the machine.
    CommandLine,
}

impl Actor<'_> {
    fn user_id(self) -> Option<i64> {
        match self {
            Self::Person(user) => Some(user.id),
            Self::Rfwt | Self::CommandLine => None,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Person(_) => "",
            Self::Rfwt => "RFWT",
            Self::CommandLine => "Command line",
        }
    }
}

/// The last (lseq, hash) of the chain, if the log has any entry.
async fn head(conn: &mut SqliteConnection) -> Result<Option<(i64, String)>, AppError> {
    Ok(
        sqlx::query_as("SELECT lseq, hash FROM server_log ORDER BY lseq DESC LIMIT 1")
            .fetch_optional(&mut *conn)
            .await?,
    )
}

/// Writes the entry after `head` and returns the new head.
async fn insert(
    conn: &mut SqliteConnection,
    head: Option<(i64, String)>,
    actor: Actor<'_>,
    action: &str,
    summary: &str,
) -> Result<(i64, String), AppError> {
    // The id this RFWT has now. It is not created here: this also runs while
    // the secrets are being sealed or discarded, before RFWT has its key or
    // just after a sealed key was removed. Empty then.
    let instance_id: String = sqlx::query_as::<_, (String,)>("SELECT id FROM instance")
        .fetch_optional(&mut *conn)
        .await?
        .map(|(id,)| id)
        .unwrap_or_default();
    let (at,): (String,) = sqlx::query_as("SELECT strftime('%Y-%m-%dT%H:%M:%SZ', 'now')")
        .fetch_one(&mut *conn)
        .await?;
    let uuid = identity::new_uuid()?;
    let (last, prev_hash) = head.unwrap_or_default();
    let lseq = last + 1;
    let name = match actor {
        Actor::Person(user) => user.display_name.as_str(),
        other => other.name(),
    };
    let hash = entry_hash(&ChainFields {
        engagement_uuid: SCOPE,
        uuid: &uuid,
        instance_id: &instance_id,
        lseq,
        at: &at,
        actor: name,
        action,
        summary,
        prev_hash: &prev_hash,
    });
    sqlx::query(
        "INSERT INTO server_log
           (user_id, actor, action, summary, at, uuid, instance_id, lseq, prev_hash, hash)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(actor.user_id())
    .bind(name)
    .bind(action)
    .bind(summary)
    .bind(&at)
    .bind(&uuid)
    .bind(&instance_id)
    .bind(lseq)
    .bind(&prev_hash)
    .bind(&hash)
    .execute(&mut *conn)
    .await?;
    Ok((lseq, hash))
}

/// The first entry of a log: where it starts. An RFWT that already has
/// accounts or engagements was in use before the log existed.
async fn start(conn: &mut SqliteConnection) -> Result<(i64, String), AppError> {
    let (in_use,): (bool,) =
        sqlx::query_as("SELECT EXISTS (SELECT 1 FROM users) OR EXISTS (SELECT 1 FROM engagements)")
            .fetch_one(&mut *conn)
            .await?;
    let summary = if in_use {
        "Started this log with the upgrade that added it. This RFWT was already in use: what \
         happened to its accounts, groups, API tokens, secrets and engagements before this entry \
         was not recorded."
    } else {
        "Started this log on a new RFWT that has no accounts and no engagements yet."
    };
    insert(conn, None, Actor::Rfwt, "log.started", summary).await
}

/// Appends one entry. Must run inside a write transaction, the one that
/// makes the change the entry is about where there is one.
pub async fn append(
    conn: &mut SqliteConnection,
    actor: Actor<'_>,
    action: &str,
    summary: &str,
) -> Result<(), AppError> {
    let head = match head(conn).await? {
        Some(head) => head,
        None => start(conn).await?,
    };
    insert(conn, Some(head), actor, action, summary).await?;
    Ok(())
}

/// Records one event in a transaction of its own.
pub async fn record(
    pool: &SqlitePool,
    actor: Actor<'_>,
    action: &str,
    summary: impl Into<String>,
) -> Result<(), AppError> {
    // IMMEDIATE: take the write lock before reading the chain head, so two
    // concurrent entries can never both claim the same `lseq`.
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    append(&mut tx, actor, action, &summary.into()).await?;
    tx.commit().await?;
    Ok(())
}

/// Writes the first entry if the log has none. Runs on every start; usually
/// reads one row and writes nothing. Returns whether it wrote the entry.
pub async fn ensure_started(pool: &SqlitePool) -> Result<bool, AppError> {
    let any: Option<(i64,)> = sqlx::query_as("SELECT 1 FROM server_log LIMIT 1")
        .fetch_optional(pool)
        .await?;
    if any.is_some() {
        return Ok(false);
    }
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    // Checked again under the write lock.
    let wrote = head(&mut tx).await?.is_none();
    if wrote {
        start(&mut tx).await?;
    }
    tx.commit().await?;
    Ok(wrote)
}

/// The result of checking the server log's chain.
#[derive(Debug, PartialEq, Eq)]
pub struct LogReport {
    pub entries: i64,
    /// Last (lseq, hash) checked.
    pub head: Option<(i64, String)>,
    /// The first problem found, if any.
    pub problem: Option<String>,
}

/// Recomputes the chain. Reads only.
///
/// As with the engagement chains, entries cut off the end leave a shorter
/// chain that is still whole: that shows only against a head noted somewhere
/// else. An empty log is reported, because every start writes a first entry.
pub async fn verify(pool: &SqlitePool) -> Result<LogReport, AppError> {
    type Row = (
        String,
        String,
        i64,
        String,
        String,
        String,
        String,
        String,
        String,
    );
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT uuid, instance_id, lseq, at, actor, action, summary, prev_hash, hash
         FROM server_log ORDER BY lseq, id",
    )
    .fetch_all(pool)
    .await?;
    let mut report = LogReport {
        entries: rows.len() as i64,
        head: None,
        problem: None,
    };
    if rows.is_empty() {
        report.problem = Some(
            "it has no entries, and RFWT writes the first one when it starts: entries were \
             removed"
                .into(),
        );
    }
    for (uuid, instance_id, lseq, at, actor, action, summary, prev_hash, hash) in rows {
        report.problem = activity::link_problem(
            report.head.as_ref(),
            &ChainFields {
                engagement_uuid: SCOPE,
                uuid: &uuid,
                instance_id: &instance_id,
                lseq,
                at: &at,
                actor: &actor,
                action: &action,
                summary: &summary,
                prev_hash: &prev_hash,
            },
            &hash,
        );
        if report.problem.is_some() {
            break;
        }
        report.head = Some((lseq, hash));
    }
    Ok(report)
}

/// Newest first, filtered in the database; `before` pages to older entries.
pub async fn list(
    pool: &SqlitePool,
    filter: &ActivityFilter,
    before: Option<i64>,
    rows: i64,
) -> Result<Vec<ActivityEntry>, AppError> {
    let q = QueryBuilder::<Sqlite>::new(
        "SELECT id, at, actor, action, summary FROM server_log WHERE 1 = 1",
    );
    filter.entries(q, pool, before, rows).await
}

/// Everyone and everything named as the actor of an entry.
pub async fn people(pool: &SqlitePool) -> Result<Vec<String>, AppError> {
    let rows: Vec<(String,)> =
        sqlx::query_as("SELECT DISTINCT actor FROM server_log ORDER BY actor COLLATE NOCASE")
            .fetch_all(pool)
            .await?;
    Ok(rows.into_iter().map(|(n,)| n).collect())
}

/// The whole log as CSV, oldest first, with the columns of the engagement
/// log's CSV.
pub async fn csv(pool: &SqlitePool) -> Result<String, AppError> {
    let rows: Vec<activity::CsvRow> = sqlx::query_as(
        "SELECT at, actor, action, summary, instance_id, lseq, hash FROM server_log ORDER BY id",
    )
    .fetch_all(pool)
    .await?;
    Ok(activity::chain_csv(rows))
}

/// "alice (Alice Tan)", or the username alone when the display name says
/// nothing more. `#id` for an account that is not there.
pub async fn account_label(conn: &mut SqliteConnection, user_id: i64) -> Result<String, AppError> {
    let row: Option<(String, String)> =
        sqlx::query_as("SELECT username, display_name FROM users WHERE id = ?")
            .bind(user_id)
            .fetch_optional(&mut *conn)
            .await?;
    Ok(match row {
        Some((username, display_name)) => label(&username, &display_name),
        None => format!("#{user_id}"),
    })
}

/// See [`account_label`].
pub fn label(username: &str, display_name: &str) -> String {
    if display_name.is_empty() || display_name.eq_ignore_ascii_case(username) {
        username.to_owned()
    } else {
        format!("{username} ({display_name})")
    }
}

/// [`record`] with the account `user_id` named in the sentence: `sentence`
/// gets its label.
pub async fn record_account(
    pool: &SqlitePool,
    actor: Actor<'_>,
    action: &str,
    user_id: i64,
    sentence: impl FnOnce(&str) -> String,
) -> Result<(), AppError> {
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    let who = account_label(&mut tx, user_id).await?;
    append(&mut tx, actor, action, &sentence(&who)).await?;
    tx.commit().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::{seal, security, totp};

    async fn pool() -> SqlitePool {
        let pool = SqlitePool::connect("sqlite::memory:").await.unwrap();
        sqlx::migrate!("./migrations").run(&pool).await.unwrap();
        pool
    }

    fn ann() -> CurrentUser {
        CurrentUser {
            id: 1,
            username: "ann".into(),
            display_name: "Ann".into(),
            is_admin: true,
        }
    }

    async fn entries(pool: &SqlitePool) -> Vec<ActivityEntry> {
        let mut all = list(pool, &ActivityFilter::default(), None, 1000)
            .await
            .unwrap();
        all.reverse();
        all
    }

    /// Stands in for someone editing the database file directly.
    async fn tamper(pool: &SqlitePool, sql: &'static str) {
        for trigger in [
            "DROP TRIGGER server_log_is_append_only_update",
            "DROP TRIGGER server_log_is_append_only_delete",
        ] {
            sqlx::query(trigger).execute(pool).await.unwrap();
        }
        sqlx::query(sql).execute(pool).await.unwrap();
    }

    #[tokio::test]
    async fn an_entry_cannot_be_changed_or_removed() {
        let pool = pool().await;
        record(&pool, Actor::Person(&ann()), "group.created", "Created X")
            .await
            .unwrap();
        for sql in [
            "UPDATE server_log SET summary = 'edited'",
            "UPDATE server_log SET actor = 'Bob' WHERE lseq = 2",
            "UPDATE server_log SET hash = 'x' WHERE lseq = 1",
            "DELETE FROM server_log",
            "DELETE FROM server_log WHERE lseq = 2",
        ] {
            let refused = sqlx::query(sql).execute(&pool).await.unwrap_err();
            assert!(refused.to_string().contains("append-only"), "{sql}");
        }
        let all = entries(&pool).await;
        assert_eq!(all.len(), 2);
        assert_eq!(all[1].summary, "Created X");
        assert_eq!(all[1].actor, "Ann");
        assert!(all[1].at.ends_with('Z'), "UTC ISO 8601: {}", all[1].at);
        assert_eq!(verify(&pool).await.unwrap().problem, None);
    }

    #[tokio::test]
    async fn the_first_entry_says_where_the_log_starts() {
        // A new RFWT.
        let new = pool().await;
        assert!(ensure_started(&new).await.unwrap());
        assert!(!ensure_started(&new).await.unwrap());
        let all = entries(&new).await;
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].action, "log.started");
        assert_eq!(all[0].actor, "RFWT");
        assert!(all[0].summary.contains("a new RFWT"), "{}", all[0].summary);

        // One that was in use before the log existed.
        let used = pool().await;
        sqlx::query(
            "INSERT INTO users (username, display_name, password_hash) VALUES ('a', 'A', 'x')",
        )
        .execute(&used)
        .await
        .unwrap();
        assert!(ensure_started(&used).await.unwrap());
        let first = &entries(&used).await[0];
        assert!(
            first.summary.contains("already in use") && first.summary.contains("not recorded"),
            "{}",
            first.summary
        );

        // Whoever writes first, the start comes before it.
        let other = pool().await;
        record(&other, Actor::CommandLine, "secrets.unsealed", "Unsealed")
            .await
            .unwrap();
        let all = entries(&other).await;
        assert_eq!(
            all.iter().map(|e| e.action.as_str()).collect::<Vec<_>>(),
            ["log.started", "secrets.unsealed"]
        );
        assert_eq!(all[1].actor, "Command line");
        assert!(!ensure_started(&other).await.unwrap());
    }

    #[tokio::test]
    async fn a_tampered_chain_fails_verify() {
        for (sql, expect) in [
            (
                "UPDATE server_log SET summary = 'nothing happened' WHERE lseq = 3",
                "entry 3 was changed",
            ),
            (
                "UPDATE server_log SET actor = 'Someone else' WHERE lseq = 2",
                "entry 2 was changed",
            ),
            (
                "UPDATE server_log SET at = '2020-01-01T00:00:00Z' WHERE lseq = 2",
                "entry 2 was changed",
            ),
            (
                "DELETE FROM server_log WHERE lseq = 2",
                "entry 3 found where 2",
            ),
            (
                "DELETE FROM server_log WHERE lseq = 1",
                "entry 2 found where 1",
            ),
            (
                "UPDATE server_log SET prev_hash = 'x' WHERE lseq = 3",
                "entry 3 does not link",
            ),
            ("DELETE FROM server_log", "no entries"),
        ] {
            let pool = pool().await;
            for i in 0..3 {
                record(&pool, Actor::Person(&ann()), "x.y", format!("{i}"))
                    .await
                    .unwrap();
            }
            let whole = verify(&pool).await.unwrap();
            assert_eq!(whole.problem, None);
            assert_eq!(whole.entries, 4);
            assert_eq!(whole.head.as_ref().unwrap().0, 4);
            tamper(&pool, sql).await;
            let problem = verify(&pool).await.unwrap().problem.unwrap_or_default();
            assert!(problem.contains(expect), "{sql}: {problem}");
        }
    }

    #[tokio::test]
    async fn an_entry_of_this_log_is_not_an_engagement_entry() {
        // The same fields hash differently under an engagement's id.
        let fields = |scope| {
            entry_hash(&ChainFields {
                engagement_uuid: scope,
                uuid: "u",
                instance_id: "i",
                lseq: 1,
                at: "t",
                actor: "a",
                action: "b",
                summary: "c",
                prev_hash: "",
            })
        };
        assert_ne!(
            fields(SCOPE),
            fields("0b0e3c0e-0000-4000-8000-000000000000")
        );
    }

    #[tokio::test]
    async fn concurrent_entries_get_distinct_sequence_numbers() {
        let pool = pool().await;
        let mut tasks = Vec::new();
        for i in 0..20 {
            let pool = pool.clone();
            tasks.push(tokio::spawn(async move {
                record(&pool, Actor::Rfwt, "x.y", format!("{i}"))
                    .await
                    .unwrap();
            }));
        }
        for t in tasks {
            t.await.unwrap();
        }
        let report = verify(&pool).await.unwrap();
        assert_eq!(report.problem, None);
        assert_eq!(report.head.unwrap().0, 21);
    }

    #[tokio::test]
    async fn filters_by_person_and_kind_and_pages() {
        let pool = pool().await;
        let ann = ann();
        for (actor, action) in [
            (Actor::Person(&ann), "account.created"),
            (Actor::Rfwt, "account.locked"),
            (Actor::Person(&ann), "token.created"),
            (Actor::CommandLine, "secrets.unsealed"),
        ] {
            record(&pool, actor, action, action).await.unwrap();
        }
        const KINDS: &[(&str, &[&str])] = &crate::server_log_api::SERVER_LOG_KINDS;
        let show = |kind: &'static str, person: &'static str| {
            let pool = pool.clone();
            async move {
                let filter = ActivityFilter::parse_kinds(KINDS, kind, person, "", "").unwrap();
                list(&pool, &filter, None, 100)
                    .await
                    .unwrap()
                    .into_iter()
                    .map(|e| e.action)
                    .collect::<Vec<_>>()
            }
        };
        assert_eq!(
            show("Accounts", "").await,
            ["account.locked", "account.created"]
        );
        assert_eq!(show("Accounts", "Ann").await, ["account.created"]);
        assert_eq!(show("", "Ann").await, ["token.created", "account.created"]);
        assert_eq!(show("Secrets", "Command line").await, ["secrets.unsealed"]);
        assert_eq!(show("API tokens", "RFWT").await, Vec::<String>::new());
        assert_eq!(
            people(&pool).await.unwrap(),
            ["Ann", "Command line", "RFWT"]
        );
        // Every action written anywhere belongs to one of the kinds.
        for action in [
            "log.",
            "account.",
            "group.",
            "token.",
            "secrets.",
            "engagement.",
        ] {
            assert!(
                KINDS.iter().any(|(_, p)| p.contains(&action)),
                "{action} has no filter"
            );
        }
        // Paging: older than the newest two.
        let all = list(&pool, &ActivityFilter::default(), None, 2)
            .await
            .unwrap();
        assert_eq!(all.len(), 2);
        let older = list(&pool, &ActivityFilter::default(), Some(all[1].id), 100)
            .await
            .unwrap();
        assert_eq!(older.len(), 3);
        assert_eq!(older.last().unwrap().action, "log.started");
        let csv = csv(&pool).await.unwrap();
        assert!(csv.starts_with("Time (UTC),Actor,Action,Summary,Instance,Sequence,Hash\r\n"));
        assert_eq!(csv.lines().count(), 6);
    }

    /// Sealing is turned on, changed, turned off and discarded with the
    /// server stopped: `seal` writes the entry in the transaction that makes
    /// the change. Two-step sign-in and a lockout happen on the way. Then no
    /// entry may hold any of the secrets that were in play.
    #[tokio::test]
    async fn sealing_and_lockouts_are_recorded_without_any_secret() {
        let pool = pool().await;
        let password_hash = "$argon2id$v=19$m=19456,t=2,p=1$c2FsdHNhbHQ$aGFzaGhhc2hoYXNo";
        sqlx::query(
            "INSERT INTO users (username, display_name, password_hash, is_admin)
             VALUES ('ann', 'Ann', ?, 1), ('ben', 'Ben Lee', ?, 0)",
        )
        .bind(password_hash)
        .bind(password_hash)
        .execute(&pool)
        .await
        .unwrap();
        let mut secrets: Vec<String> = vec![password_hash.to_owned()];

        // Two-step sign-in for Ben, while nothing is sealed.
        let enrollment = totp::start(&pool, 2, "ben").await.unwrap();
        secrets.push(enrollment.secret.clone());
        let (pending,): (Vec<u8>,) = sqlx::query_as("SELECT totp_pending FROM users WHERE id = 2")
            .fetch_one(&pool)
            .await
            .unwrap();
        let code = totp::code_for_tests(&pending, 0);
        let codes = totp::confirm(&pool, 2, &code).await.unwrap();
        secrets.push(code);
        secrets.extend(codes.iter().cloned());
        secrets.extend(codes.iter().map(|c| c.replace('-', "")));

        // Sealed at start, with a passphrase.
        let first = "correct horse battery staple";
        let second = "another long passphrase here";
        secrets.extend([first.to_owned(), second.to_owned()]);
        let key = seal::KeySource::passphrase(first.into());
        assert!(matches!(
            seal::start(&pool, Some(&key)).await.unwrap(),
            seal::Started::Sealed {
                turned_on: true,
                ..
            }
        ));
        // A start with the right key and nothing left to seal says nothing.
        let before = entries(&pool).await.len();
        seal::start(&pool, Some(&key)).await.unwrap();
        assert_eq!(entries(&pool).await.len(), before);
        // A wrong key changes nothing and writes nothing.
        let wrong = seal::KeySource::passphrase("not the passphrase at all".into());
        assert!(seal::start(&pool, Some(&wrong)).await.is_err());
        assert!(seal::unseal(&pool, &wrong).await.is_err());
        assert_eq!(entries(&pool).await.len(), before);

        let new_key = seal::KeySource::passphrase(second.into());
        seal::change_key(&pool, &key, &new_key).await.unwrap();
        seal::unseal(&pool, &new_key).await.unwrap();
        seal::start(&pool, Some(&key)).await.unwrap();
        let (sealed_secret,): (String,) =
            sqlx::query_as("SELECT CAST(totp_secret AS TEXT) FROM users WHERE id = 2")
                .fetch_one(&pool)
                .await
                .unwrap();
        let (key_id, check_value): (String, String) =
            sqlx::query_as("SELECT key_id, check_value FROM secrets_sealing")
                .fetch_one(&pool)
                .await
                .unwrap();
        secrets.extend([sealed_secret, key_id, check_value]);
        let discarded = seal::discard(&pool).await.unwrap();
        assert_eq!(discarded.two_step, 1);

        // Five wrong passwords lock Ben's account: one entry, at the fifth.
        for _ in 0..security::MAX_FAILURES {
            security::record_failure(&pool, "BEN").await.unwrap();
        }
        // A name that is no account is not written down: it is whatever was
        // typed into the form, which can be a password.
        let typed = "hunter2-typed-into-the-wrong-box";
        secrets.push(typed.to_owned());
        for _ in 0..security::MAX_FAILURES {
            security::record_failure(&pool, typed).await.unwrap();
        }

        let all = entries(&pool).await;
        let actions: Vec<&str> = all.iter().map(|e| e.action.as_str()).collect();
        assert_eq!(
            actions,
            [
                "log.started",
                "secrets.sealed",
                "secrets.key_changed",
                "secrets.unsealed",
                "secrets.sealed",
                "secrets.discarded",
                "account.locked",
            ]
        );
        let by = |action: &str| all.iter().rfind(|e| e.action == action).unwrap();
        assert_eq!(by("secrets.sealed").actor, "RFWT");
        assert!(
            by("secrets.sealed")
                .summary
                .contains(seal::PASSPHRASE_SETTING),
            "{}",
            by("secrets.sealed").summary
        );
        for action in [
            "secrets.key_changed",
            "secrets.unsealed",
            "secrets.discarded",
        ] {
            assert_eq!(by(action).actor, "Command line", "{action}");
        }
        assert!(
            by("secrets.discarded").summary.contains("1 account"),
            "{}",
            by("secrets.discarded").summary
        );
        assert_eq!(by("account.locked").actor, "RFWT");
        assert!(
            by("account.locked").summary.contains("ben (Ben Lee)"),
            "{}",
            by("account.locked").summary
        );

        // No secret in what an entry says. The uuid and the hashes are left
        // out of the search: they are random by construction, and a six-digit
        // code can turn up in one by chance.
        let mut text = String::new();
        let said: Vec<(String, String, String)> =
            sqlx::query_as("SELECT actor, action, summary FROM server_log")
                .fetch_all(&pool)
                .await
                .unwrap();
        for (actor, action, summary) in said {
            text.push_str(&format!("{actor}\n{action}\n{summary}\n"));
        }
        assert!(secrets.len() >= 20);
        for secret in &secrets {
            assert!(secret.len() >= 6, "too short to search for: {secret}");
            assert!(!text.contains(secret.as_str()), "{secret} is in the log");
        }
        assert!(!text.contains("sealed:v1:"), "a sealed value is in the log");
        assert_eq!(verify(&pool).await.unwrap().problem, None);
    }

    #[tokio::test]
    async fn account_labels() {
        assert_eq!(label("ann", "Ann"), "ann");
        assert_eq!(label("ann", ""), "ann");
        assert_eq!(label("ann", "Ann Tan"), "ann (Ann Tan)");
        let pool = pool().await;
        let mut conn = pool.acquire().await.unwrap();
        assert_eq!(account_label(&mut conn, 7).await.unwrap(), "#7");
    }
}
