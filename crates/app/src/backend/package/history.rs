//! Checking an opened package against what this instance already holds:
//! whose key signed it, whether it is the signer's next package, and whether
//! it rewrites activity history this instance has already seen.
//!
//! Nothing here writes engagement data; importing is a later phase.

use sqlx::SqliteConnection;

use super::{Opened, PackageError};
use crate::backend::identity;

/// What this instance knows about the package's signer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignerStatus {
    /// Never seen: the fingerprint must be confirmed out of band first.
    New,
    /// Pinned; `confirmed` once a person compared the fingerprint.
    Known { label: String, confirmed: bool },
}

/// The outcome of a successful check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    /// This instance's id for the engagement, if it already has it.
    pub engagement_id: Option<i64>,
    pub signer: SignerStatus,
    /// The signer's previous package on this engagement that was accepted here.
    pub last_seq: Option<i64>,
    /// Things a reviewer should know that do not make the package invalid.
    pub warnings: Vec<String>,
}

/// Checks `pkg` against local state. `Err(Rejected)` means accepting it would
/// replay, roll back or rewrite history.
pub async fn check(conn: &mut SqliteConnection, pkg: &Opened) -> Result<Report, PackageError> {
    let m = &pkg.manifest;
    let me = identity::ensure(conn).await?;
    if m.signer.instance_id == me {
        return Err(PackageError::Rejected(
            "this package was made by this instance".into(),
        ));
    }

    let signer = match sqlx::query_as::<_, (Vec<u8>, String, Option<String>)>(
        "SELECT public_key, label, confirmed_at FROM peers WHERE instance_id = ?",
    )
    .bind(&m.signer.instance_id)
    .fetch_optional(&mut *conn)
    .await?
    {
        None => SignerStatus::New,
        Some((key, label, confirmed_at)) => {
            if super::hex(&key) != m.signer.public_key {
                return Err(PackageError::Rejected(format!(
                    "instance {} is pinned to a different key",
                    m.signer.instance_id
                )));
            }
            SignerStatus::Known {
                label,
                confirmed: confirmed_at.is_some(),
            }
        }
    };

    let engagement_id: Option<(i64,)> = sqlx::query_as("SELECT id FROM engagements WHERE uuid = ?")
        .bind(&m.engagement_uuid)
        .fetch_optional(&mut *conn)
        .await?;
    let engagement_id = engagement_id.map(|(id,)| id);
    let mut warnings = Vec::new();

    // Sequence: the signer's packages arrive in order, each naming the last.
    let last: Option<(i64, String)> = match engagement_id {
        None => None,
        Some(eid) => {
            sqlx::query_as(
                "SELECT seq, id FROM packages
                 WHERE engagement_id = ? AND signer_instance_id = ? AND direction = 'in'
                 ORDER BY seq DESC LIMIT 1",
            )
            .bind(eid)
            .bind(&m.signer.instance_id)
            .fetch_optional(&mut *conn)
            .await?
        }
    };
    if let Some((last_seq, last_id)) = &last {
        if m.seq <= *last_seq {
            return Err(PackageError::Rejected(format!(
                "package #{} is not newer than #{last_seq}, already received from this signer",
                m.seq
            )));
        }
        if m.seq == last_seq + 1 && m.parent_id.as_deref() != Some(last_id) {
            return Err(PackageError::Rejected(format!(
                "package #{} does not follow package #{last_seq} received earlier",
                m.seq
            )));
        }
        if m.seq > last_seq + 1 {
            warnings.push(format!(
                "packages #{}–#{} from this signer were never received here; this one replaces them",
                last_seq + 1,
                m.seq - 1
            ));
        }
    } else if m.seq > 1 && engagement_id.is_some() {
        warnings.push(format!(
            "first package received from this signer, but it is #{}",
            m.seq
        ));
    }

    let Some(eid) = engagement_id else {
        return Ok(Report {
            engagement_id: None,
            signer,
            last_seq: None,
            warnings,
        });
    };

    // History already held here must appear unchanged in the package.
    for head in &m.chains {
        let local: Vec<(i64, String)> = sqlx::query_as(
            "SELECT lseq, hash FROM activity
             WHERE engagement_id = ? AND instance_id = ? AND lseq <= ?
             ORDER BY lseq",
        )
        .bind(eid)
        .bind(&head.instance_id)
        .bind(head.lseq)
        .fetch_all(&mut *conn)
        .await?;
        for (lseq, hash) in local {
            let theirs = pkg
                .contents
                .activity
                .iter()
                .find(|a| a.instance_id == head.instance_id && a.lseq == lseq);
            if theirs.map(|a| &a.hash) != Some(&hash) {
                return Err(PackageError::Rejected(format!(
                    "activity entry {lseq} of instance {} differs from the copy already held here",
                    head.instance_id
                )));
            }
        }
    }

    // The signer's own chain may only grow: compare with its last package here.
    if let Some((_, last_id)) = &last {
        let heads: Vec<(String, i64, String)> = sqlx::query_as(
            "SELECT instance_id, lseq, hash FROM package_chain_heads WHERE package_id = ?",
        )
        .bind(last_id)
        .fetch_all(&mut *conn)
        .await?;
        for (instance_id, lseq, hash) in heads {
            let now = pkg
                .contents
                .activity
                .iter()
                .find(|a| a.instance_id == instance_id && a.lseq == lseq);
            match now {
                None => {
                    return Err(PackageError::Rejected(format!(
                        "activity of instance {instance_id} ends before entry {lseq}, which an \
                         earlier package already contained"
                    )));
                }
                Some(a) if a.hash != hash => {
                    return Err(PackageError::Rejected(format!(
                        "activity entry {lseq} of instance {instance_id} changed since an earlier package"
                    )));
                }
                Some(_) => {}
            }
        }
    }

    Ok(Report {
        engagement_id: Some(eid),
        signer,
        last_seq: last.map(|(s, _)| s),
        warnings,
    })
}

/// Pins a signer's key, optionally as confirmed by a person.
pub async fn pin(
    conn: &mut SqliteConnection,
    pkg: &Opened,
    label: &str,
    confirmed: bool,
) -> Result<(), PackageError> {
    let key = super::unhex(&pkg.manifest.signer.public_key).ok_or(PackageError::Internal)?;
    sqlx::query(
        "INSERT INTO peers (instance_id, public_key, label, confirmed_at)
         VALUES (?, ?, ?, CASE WHEN ? THEN strftime('%Y-%m-%dT%H:%M:%SZ', 'now') END)
         ON CONFLICT (instance_id) DO UPDATE SET
           label = excluded.label,
           confirmed_at = COALESCE(peers.confirmed_at, excluded.confirmed_at)",
    )
    .bind(&pkg.manifest.signer.instance_id)
    .bind(key)
    .bind(label)
    .bind(confirmed)
    .execute(&mut *conn)
    .await?;
    Ok(())
}

/// Records that `pkg` was accepted for local engagement `engagement_id`, with
/// its chain heads, so the next package from the signer is checked against it.
pub async fn record_incoming(
    conn: &mut SqliteConnection,
    pkg: &Opened,
    engagement_id: i64,
) -> Result<(), PackageError> {
    let m = &pkg.manifest;
    sqlx::query(
        "INSERT INTO packages (id, engagement_id, direction, kind, signer_instance_id, seq,
                               parent_id)
         VALUES (?, ?, 'in', ?, ?, ?, ?)",
    )
    .bind(&pkg.id)
    .bind(engagement_id)
    .bind(m.kind.key())
    .bind(&m.signer.instance_id)
    .bind(m.seq)
    .bind(&m.parent_id)
    .execute(&mut *conn)
    .await?;
    // What the signer's RFWT reads, as its newest accepted package says: the
    // next package made for it is written to suit.
    sqlx::query("UPDATE peers SET package_format = ? WHERE instance_id = ?")
        .bind(i64::from(m.reads.unwrap_or(0)))
        .bind(&m.signer.instance_id)
        .execute(&mut *conn)
        .await?;
    for head in &m.chains {
        sqlx::query(
            "INSERT INTO package_chain_heads (package_id, instance_id, lseq, hash)
             VALUES (?, ?, ?, ?)",
        )
        .bind(&pkg.id)
        .bind(&head.instance_id)
        .bind(head.lseq)
        .bind(&head.hash)
        .execute(&mut *conn)
        .await?;
    }
    Ok(())
}
