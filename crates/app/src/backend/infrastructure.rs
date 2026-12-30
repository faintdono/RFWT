//! The red team's own infrastructure for an engagement: redirectors,
//! domains, C2 servers and implants, each with a status.
//!
//! Only the current state of an item is stored. Every add, change and
//! removal is written to the engagement's activity log in the same
//! transaction, a change of status with the old and the new value, so what
//! an item was before stays on record.
//!
//! The list is the team's own: it is part of the full JSON export and of
//! handoff files, and is left out of everything written for the client (the
//! Markdown report, the list for the client's defenders, the SysReptor
//! export).
//! Callers authorize the user or token for the engagement first.

use sqlx::{SqliteConnection, SqlitePool};

use super::{AppError, activity, auth, limit, required};
use crate::model::{AssetRef, CurrentUser, InfraItem, InfraKind, InfraStatus};

const MAX_ITEMS: i64 = 2_000;

const MSG_KIND: &str = "Kind is redirector, domain, c2_server, implant or other.";
const MSG_STATUS: &str = "Status is planned, active, burned or retired.";
const MSG_ASSET: &str = "Only an implant can name the asset it runs on.";

/// Every item, by kind in the order of [`InfraKind::ALL`], then by name.
pub async fn list(pool: &SqlitePool, engagement_id: i64) -> Result<Vec<InfraItem>, AppError> {
    type Row = (
        i64,
        String,
        String,
        String,
        String,
        String,
        Option<i64>,
        Option<String>,
        String,
        String,
        String,
        bool,
    );
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT i.id, i.kind, i.name, i.address, i.status, i.notes, a.id, a.name,
                i.added_by, i.created_at, i.updated_at, i.origin_instance IS NOT NULL
         FROM infrastructure i LEFT JOIN assets a ON a.id = i.asset_id
         WHERE i.engagement_id = ? ORDER BY i.name COLLATE NOCASE, i.id",
    )
    .bind(engagement_id)
    .fetch_all(pool)
    .await?;
    let mut items = rows
        .into_iter()
        .map(|r| {
            Ok(InfraItem {
                id: r.0,
                kind: InfraKind::from_key(&r.1).ok_or(AppError::Internal)?,
                name: r.2,
                address: r.3,
                status: InfraStatus::from_key(&r.4).ok_or(AppError::Internal)?,
                notes: r.5,
                asset: r.6.zip(r.7).map(|(id, name)| AssetRef { id, name }),
                added_by: r.8,
                created_at: r.9,
                updated_at: r.10,
                foreign: r.11,
            })
        })
        .collect::<Result<Vec<_>, AppError>>()?;
    // Stable, so the names stay in order within a kind.
    items.sort_by_key(|i| InfraKind::ALL.iter().position(|k| *k == i.kind));
    Ok(items)
}

/// The engagement's assets by name, to choose the one an implant runs on.
pub async fn asset_choices(
    pool: &SqlitePool,
    engagement_id: i64,
) -> Result<Vec<AssetRef>, AppError> {
    let rows: Vec<(i64, String)> = sqlx::query_as(
        "SELECT id, name FROM assets WHERE engagement_id = ? ORDER BY name COLLATE NOCASE, id",
    )
    .bind(engagement_id)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(id, name)| AssetRef { id, name })
        .collect())
}

/// What a person or a tool sends to add an item.
#[derive(Debug, Clone, Default)]
pub struct NewItem<'a> {
    pub kind: &'a str,
    pub name: &'a str,
    pub address: &'a str,
    /// Empty: planned.
    pub status: &'a str,
    pub notes: &'a str,
    /// The asset an implant runs on.
    pub asset_id: Option<i64>,
}

/// What to change on an item; `None` leaves a field as it is.
#[derive(Debug, Clone, Default)]
pub struct Change<'a> {
    pub kind: Option<&'a str>,
    pub name: Option<&'a str>,
    pub address: Option<&'a str>,
    pub status: Option<&'a str>,
    pub notes: Option<&'a str>,
    /// `Some(None)` takes the asset off.
    pub asset_id: Option<Option<i64>>,
}

fn kind(key: &str) -> Result<InfraKind, AppError> {
    InfraKind::from_key(key.trim()).ok_or_else(|| AppError::invalid(MSG_KIND))
}

fn status(key: &str) -> Result<InfraStatus, AppError> {
    InfraStatus::from_key(key.trim()).ok_or_else(|| AppError::invalid(MSG_STATUS))
}

fn name(text: &str) -> Result<String, AppError> {
    required("Name", text, 200)
}

/// One line: a host, an IP address, a domain or an implant id.
fn address(text: &str) -> Result<String, AppError> {
    let text = text.trim();
    if text.contains(['\n', '\r']) {
        return Err(AppError::invalid("Address is one line."));
    }
    limit("Address", text, 500)
}

fn notes(text: &str) -> Result<String, AppError> {
    limit("Notes", text.replace("\r\n", "\n").trim(), 5_000)
}

/// The name of an asset of this engagement.
async fn asset_name(
    conn: &mut SqliteConnection,
    engagement_id: i64,
    asset_id: i64,
) -> Result<String, AppError> {
    let row: Option<(String,)> =
        sqlx::query_as("SELECT name FROM assets WHERE id = ? AND engagement_id = ?")
            .bind(asset_id)
            .bind(engagement_id)
            .fetch_optional(conn)
            .await?;
    row.map(|(n,)| n)
        .ok_or_else(|| AppError::invalid("That asset is not on this engagement."))
}

pub async fn add(
    pool: &SqlitePool,
    engagement_id: i64,
    user: &CurrentUser,
    new: NewItem<'_>,
) -> Result<i64, AppError> {
    let kind = kind(new.kind)?;
    let status = if new.status.trim().is_empty() {
        InfraStatus::Planned
    } else {
        status(new.status)?
    };
    let name = name(new.name)?;
    let address = address(new.address)?;
    let notes = notes(new.notes)?;
    if new.asset_id.is_some() && kind != InfraKind::Implant {
        return Err(AppError::invalid(MSG_ASSET));
    }

    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    let (count,): (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM infrastructure WHERE engagement_id = ?")
            .bind(engagement_id)
            .fetch_one(&mut *tx)
            .await?;
    if count >= MAX_ITEMS {
        return Err(AppError::invalid("The infrastructure list is full."));
    }
    let on = match new.asset_id {
        Some(asset_id) => Some(asset_name(&mut tx, engagement_id, asset_id).await?),
        None => None,
    };
    let (id,): (i64,) = sqlx::query_as(
        "INSERT INTO infrastructure (engagement_id, kind, name, address, status, notes,
                                     asset_id, added_by)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?) RETURNING id",
    )
    .bind(engagement_id)
    .bind(kind.key())
    .bind(&name)
    .bind(&address)
    .bind(status.key())
    .bind(&notes)
    .bind(new.asset_id)
    .bind(&user.display_name)
    .fetch_one(&mut *tx)
    .await?;
    let mut summary = format!(
        "Added the {} \"{name}\" to the infrastructure, {}",
        kind.label(),
        status.label()
    );
    if !address.is_empty() {
        summary.push_str(&format!(", at {address}"));
    }
    if let Some(on) = on {
        summary.push_str(&format!(", on the asset \"{on}\""));
    }
    activity::append(
        &mut tx,
        engagement_id,
        Some(user.id),
        &user.display_name,
        "infrastructure.added",
        &summary,
    )
    .await?;
    tx.commit().await?;
    Ok(id)
}

/// An item as stored.
struct Stored {
    kind: InfraKind,
    name: String,
    address: String,
    status: InfraStatus,
    notes: String,
    asset_id: Option<i64>,
}

/// The item, when it is on this engagement and this RFWT owns it.
async fn own(
    conn: &mut SqliteConnection,
    engagement_id: i64,
    item_id: i64,
) -> Result<Stored, AppError> {
    type Row = (String, String, String, String, String, Option<i64>, bool);
    let row: Option<Row> = sqlx::query_as(
        "SELECT kind, name, address, status, notes, asset_id, origin_instance IS NOT NULL
         FROM infrastructure WHERE id = ? AND engagement_id = ?",
    )
    .bind(item_id)
    .bind(engagement_id)
    .fetch_optional(conn)
    .await?;
    match row {
        None => Err(AppError::NotFound),
        Some((.., true)) => Err(AppError::invalid(auth::MSG_FOREIGN)),
        Some((k, name, address, s, notes, asset_id, false)) => Ok(Stored {
            kind: InfraKind::from_key(&k).ok_or(AppError::Internal)?,
            name,
            address,
            status: InfraStatus::from_key(&s).ok_or(AppError::Internal)?,
            notes,
            asset_id,
        }),
    }
}

/// Changes an item. A new status is logged on its own, with the old one;
/// the other changes are logged together, naming what changed. Sending what
/// is already stored changes nothing and logs nothing.
pub async fn update(
    pool: &SqlitePool,
    engagement_id: i64,
    user: &CurrentUser,
    item_id: i64,
    change: Change<'_>,
) -> Result<(), AppError> {
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    let old = own(&mut tx, engagement_id, item_id).await?;
    let new = Stored {
        kind: change.kind.map(kind).transpose()?.unwrap_or(old.kind),
        name: match change.name {
            Some(n) => name(n)?,
            None => old.name.clone(),
        },
        address: match change.address {
            Some(a) => address(a)?,
            None => old.address.clone(),
        },
        status: change.status.map(status).transpose()?.unwrap_or(old.status),
        notes: match change.notes {
            Some(n) => notes(n)?,
            None => old.notes.clone(),
        },
        asset_id: change.asset_id.unwrap_or(old.asset_id),
    };
    if new.asset_id.is_some() && new.kind != InfraKind::Implant {
        return Err(AppError::invalid(MSG_ASSET));
    }

    let mut parts = Vec::new();
    if new.kind != old.kind {
        parts.push(format!("kind {} to {}", old.kind.label(), new.kind.label()));
    }
    if new.name != old.name {
        parts.push(format!("renamed from \"{}\"", old.name));
    }
    if new.address != old.address {
        parts.push(format!(
            "address \"{}\" to \"{}\"",
            old.address, new.address
        ));
    }
    if new.asset_id != old.asset_id {
        parts.push(match new.asset_id {
            Some(asset_id) => format!(
                "now on the asset \"{}\"",
                asset_name(&mut tx, engagement_id, asset_id).await?
            ),
            None => "no longer on an asset".to_owned(),
        });
    }
    if new.notes != old.notes {
        parts.push("notes".to_owned());
    }
    let status_changed = new.status != old.status;
    if parts.is_empty() && !status_changed {
        return Ok(());
    }

    sqlx::query(
        "UPDATE infrastructure SET kind = ?, name = ?, address = ?, status = ?, notes = ?,
                asset_id = ?, updated_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now')
         WHERE id = ?",
    )
    .bind(new.kind.key())
    .bind(&new.name)
    .bind(&new.address)
    .bind(new.status.key())
    .bind(&new.notes)
    .bind(new.asset_id)
    .bind(item_id)
    .execute(&mut *tx)
    .await?;
    if status_changed {
        activity::append(
            &mut tx,
            engagement_id,
            Some(user.id),
            &user.display_name,
            "infrastructure.status",
            &format!(
                "Marked the {} \"{}\" {}, was {}",
                new.kind.label(),
                new.name,
                new.status.label(),
                old.status.label()
            ),
        )
        .await?;
    }
    if !parts.is_empty() {
        activity::append(
            &mut tx,
            engagement_id,
            Some(user.id),
            &user.display_name,
            "infrastructure.updated",
            &format!(
                "Changed the {} \"{}\": {}",
                new.kind.label(),
                new.name,
                parts.join(", ")
            ),
        )
        .await?;
    }
    tx.commit().await?;
    Ok(())
}

/// Removes the item. It does not go to the trash; the activity log keeps
/// what it was.
pub async fn delete(
    pool: &SqlitePool,
    engagement_id: i64,
    user: &CurrentUser,
    item_id: i64,
) -> Result<(), AppError> {
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    let old = own(&mut tx, engagement_id, item_id).await?;
    sqlx::query("DELETE FROM infrastructure WHERE id = ? AND engagement_id = ?")
        .bind(item_id)
        .bind(engagement_id)
        .execute(&mut *tx)
        .await?;
    let mut summary = format!(
        "Removed the {} \"{}\" from the infrastructure, last {}",
        old.kind.label(),
        old.name,
        old.status.label()
    );
    if !old.address.is_empty() {
        summary.push_str(&format!(", at {}", old.address));
    }
    activity::append(
        &mut tx,
        engagement_id,
        Some(user.id),
        &user.display_name,
        "infrastructure.deleted",
        &summary,
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn setup() -> (SqlitePool, CurrentUser) {
        let pool = SqlitePool::connect("sqlite::memory:").await.unwrap();
        sqlx::migrate!("./migrations").run(&pool).await.unwrap();
        for sql in [
            "INSERT INTO users (username, display_name, password_hash) VALUES ('a', 'A', 'x')",
            "INSERT INTO engagements (name, client, kind, starts_on, ends_on, status)
             VALUES ('E', 'C', 'K', '2026-01-01', '2026-01-02', 'active')",
            "INSERT INTO engagements (name, client, kind, starts_on, ends_on, status)
             VALUES ('Other', 'C', 'K', '2026-01-01', '2026-01-02', 'active')",
            "INSERT INTO assets (engagement_id, name, kind, added_by) VALUES (1, 'WS-07', 'host', 'A')",
            "INSERT INTO assets (engagement_id, name, kind, added_by) VALUES (2, 'Elsewhere', 'host', 'A')",
        ] {
            sqlx::query(sql).execute(&pool).await.unwrap();
        }
        let user = CurrentUser {
            id: 1,
            username: "a".into(),
            display_name: "A".into(),
            is_admin: true,
        };
        (pool, user)
    }

    async fn log(pool: &SqlitePool) -> Vec<(String, String)> {
        sqlx::query_as("SELECT action, summary FROM activity WHERE engagement_id = 1 ORDER BY id")
            .fetch_all(pool)
            .await
            .unwrap()
    }

    fn item<'a>(kind: &'a str, name: &'a str, address: &'a str) -> NewItem<'a> {
        NewItem {
            kind,
            name,
            address,
            ..NewItem::default()
        }
    }

    #[tokio::test]
    async fn items_are_listed_by_kind_and_start_planned() {
        let (pool, user) = setup().await;
        add(&pool, 1, &user, item("implant", "beacon-2", "a1b2"))
            .await
            .unwrap();
        add(&pool, 1, &user, item("domain", "cdn", "cdn.example.test"))
            .await
            .unwrap();
        add(&pool, 1, &user, item("redirector", "edge", "203.0.113.7"))
            .await
            .unwrap();
        add(&pool, 1, &user, item("implant", "Beacon-1", ""))
            .await
            .unwrap();
        let list = list(&pool, 1).await.unwrap();
        let names: Vec<&str> = list.iter().map(|i| i.name.as_str()).collect();
        assert_eq!(names, ["edge", "cdn", "Beacon-1", "beacon-2"]);
        assert!(list.iter().all(|i| i.status == InfraStatus::Planned));
        assert!(list.iter().all(|i| !i.foreign && i.added_by == "A"));
        // Another engagement sees none of it.
        assert!(super::list(&pool, 2).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn every_change_is_in_the_activity_log_with_what_it_was() {
        let (pool, user) = setup().await;
        let id = add(
            &pool,
            1,
            &user,
            NewItem {
                status: "active",
                ..item("redirector", "edge", "203.0.113.7")
            },
        )
        .await
        .unwrap();
        update(
            &pool,
            1,
            &user,
            id,
            Change {
                status: Some("burned"),
                ..Change::default()
            },
        )
        .await
        .unwrap();
        update(
            &pool,
            1,
            &user,
            id,
            Change {
                address: Some("203.0.113.8"),
                notes: Some("moved"),
                ..Change::default()
            },
        )
        .await
        .unwrap();
        // The same again changes nothing and logs nothing.
        update(
            &pool,
            1,
            &user,
            id,
            Change {
                status: Some("burned"),
                address: Some(" 203.0.113.8 "),
                ..Change::default()
            },
        )
        .await
        .unwrap();
        delete(&pool, 1, &user, id).await.unwrap();

        let log = log(&pool).await;
        let pairs: Vec<(&str, &str)> = log.iter().map(|(a, s)| (a.as_str(), s.as_str())).collect();
        assert_eq!(
            pairs,
            [
                (
                    "infrastructure.added",
                    "Added the Redirector \"edge\" to the infrastructure, Active, at 203.0.113.7"
                ),
                (
                    "infrastructure.status",
                    "Marked the Redirector \"edge\" Burned, was Active"
                ),
                (
                    "infrastructure.updated",
                    "Changed the Redirector \"edge\": address \"203.0.113.7\" to \"203.0.113.8\", notes"
                ),
                (
                    "infrastructure.deleted",
                    "Removed the Redirector \"edge\" from the infrastructure, last Burned, at 203.0.113.8"
                ),
            ]
        );
        assert!(list(&pool, 1).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn only_an_implant_names_an_asset_of_the_same_engagement() {
        let (pool, user) = setup().await;
        let on = |asset_id| NewItem {
            asset_id: Some(asset_id),
            ..item("implant", "beacon", "a1b2")
        };
        // An asset of another engagement, and one that does not exist.
        assert!(add(&pool, 1, &user, on(2)).await.is_err());
        assert!(add(&pool, 1, &user, on(99)).await.is_err());
        // A redirector runs on the team's own host, not on a target.
        assert!(
            add(
                &pool,
                1,
                &user,
                NewItem {
                    asset_id: Some(1),
                    ..item("redirector", "edge", "")
                }
            )
            .await
            .is_err()
        );
        let id = add(&pool, 1, &user, on(1)).await.unwrap();
        let listed = list(&pool, 1).await.unwrap();
        assert_eq!(
            listed[0].asset,
            Some(AssetRef {
                id: 1,
                name: "WS-07".into()
            })
        );
        // It cannot stop being an implant while it names an asset, and the
        // asset cannot be swapped for one of another engagement.
        let to_domain = Change {
            kind: Some("domain"),
            ..Change::default()
        };
        assert!(update(&pool, 1, &user, id, to_domain).await.is_err());
        let elsewhere = Change {
            asset_id: Some(Some(2)),
            ..Change::default()
        };
        assert!(update(&pool, 1, &user, id, elsewhere).await.is_err());
        assert_eq!(list(&pool, 1).await.unwrap(), listed);

        // The asset going away leaves the implant, without it.
        sqlx::query("DELETE FROM assets WHERE id = 1")
            .execute(&pool)
            .await
            .unwrap();
        let after = list(&pool, 1).await.unwrap();
        assert_eq!(after.len(), 1);
        assert_eq!(after[0].asset, None);
    }

    #[tokio::test]
    async fn bad_input_and_other_engagements_are_refused() {
        let (pool, user) = setup().await;
        assert!(
            add(&pool, 1, &user, item("satellite", "x", ""))
                .await
                .is_err()
        );
        assert!(
            add(&pool, 1, &user, item("domain", "  ", ""))
                .await
                .is_err()
        );
        assert!(
            add(&pool, 1, &user, item("domain", "x", "a\nb"))
                .await
                .is_err()
        );
        assert!(
            add(
                &pool,
                1,
                &user,
                NewItem {
                    status: "on fire",
                    ..item("domain", "x", "")
                }
            )
            .await
            .is_err()
        );
        let id = add(&pool, 1, &user, item("domain", "cdn", ""))
            .await
            .unwrap();
        let burn = || Change {
            status: Some("burned"),
            ..Change::default()
        };
        // Through another engagement the item is not there.
        assert!(matches!(
            update(&pool, 2, &user, id, burn()).await,
            Err(AppError::NotFound)
        ));
        assert!(matches!(
            delete(&pool, 2, &user, id).await,
            Err(AppError::NotFound)
        ));
        assert_eq!(
            list(&pool, 1).await.unwrap()[0].status,
            InfraStatus::Planned
        );
    }

    #[tokio::test]
    async fn an_item_of_another_rfwt_is_read_only_here() {
        let (pool, user) = setup().await;
        let id = add(
            &pool,
            1,
            &user,
            item("c2_server", "team server", "10.9.0.1"),
        )
        .await
        .unwrap();
        sqlx::query("UPDATE infrastructure SET origin_instance = 'another' WHERE id = ?")
            .bind(id)
            .execute(&pool)
            .await
            .unwrap();
        let burn = Change {
            status: Some("burned"),
            ..Change::default()
        };
        assert!(update(&pool, 1, &user, id, burn).await.is_err());
        assert!(delete(&pool, 1, &user, id).await.is_err());
        let listed = list(&pool, 1).await.unwrap();
        assert!(listed[0].foreign);
        assert_eq!(listed[0].status, InfraStatus::Planned);
    }
}
