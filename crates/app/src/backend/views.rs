//! Saved views: a person's named filters for a page. Each row belongs to one
//! user, and every function here takes that user's id, so nobody reads,
//! changes or deletes another person's views.
//!
//! Views are personal and local to this RFWT. They are not part of an
//! engagement and do not travel in handoff packages.

use sqlx::SqlitePool;

use super::{AppError, is_unique_violation, required};
use crate::views_api::{MAX_VIEW_NAME, MAX_VIEW_QUERY, SavedView, VIEW_PAGES, clean_query};

/// Views one person can keep per page.
const MAX_VIEWS: i64 = 50;

fn page_key(page: &str) -> Result<&'static str, AppError> {
    VIEW_PAGES
        .iter()
        .copied()
        .find(|p| *p == page)
        .ok_or_else(|| AppError::invalid("This page has no saved views."))
}

/// The user's views for a page, by name.
pub async fn list(pool: &SqlitePool, user_id: i64, page: &str) -> Result<Vec<SavedView>, AppError> {
    let page = page_key(page)?;
    let rows: Vec<(i64, String, String)> = sqlx::query_as(
        "SELECT id, name, query FROM saved_views WHERE user_id = ? AND page = ?
         ORDER BY name COLLATE NOCASE, id",
    )
    .bind(user_id)
    .bind(page)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(id, name, query)| SavedView { id, name, query })
        .collect())
}

/// Saves `query` under `name`. The query is stored as cleaned `name=value`
/// pairs (see [`clean_query`]); a name can be used once per person and page.
pub async fn save(
    pool: &SqlitePool,
    user_id: i64,
    page: &str,
    name: &str,
    query: &str,
) -> Result<i64, AppError> {
    let page = page_key(page)?;
    let name = required("Name", name, MAX_VIEW_NAME)?;
    if name.chars().any(char::is_control) {
        return Err(AppError::invalid("Name can't contain line breaks."));
    }
    // Checked before cleaning too, so a huge value is never worked on.
    if query.len() > MAX_VIEW_QUERY {
        return Err(AppError::invalid("These filters are too long to save."));
    }
    let query = clean_query(query);
    if query.is_empty() {
        return Err(AppError::invalid(
            "There is nothing to save: no filter is set.",
        ));
    }
    if query.len() > MAX_VIEW_QUERY {
        return Err(AppError::invalid("These filters are too long to save."));
    }
    let (count,): (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM saved_views WHERE user_id = ? AND page = ?")
            .bind(user_id)
            .bind(page)
            .fetch_one(pool)
            .await?;
    if count >= MAX_VIEWS {
        return Err(AppError::invalid(format!(
            "You can keep up to {MAX_VIEWS} views per page. Delete one first."
        )));
    }
    let saved: Result<(i64,), sqlx::Error> = sqlx::query_as(
        "INSERT INTO saved_views (user_id, page, name, query) VALUES (?, ?, ?, ?) RETURNING id",
    )
    .bind(user_id)
    .bind(page)
    .bind(&name)
    .bind(&query)
    .fetch_one(pool)
    .await;
    match saved {
        Ok((id,)) => Ok(id),
        Err(e) if is_unique_violation(&e) => Err(AppError::invalid(
            "You already have a view with this name on this page. Delete it or pick another name.",
        )),
        Err(e) => Err(e.into()),
    }
}

/// Deletes one of the user's views. Someone else's view is "not found".
pub async fn delete(pool: &SqlitePool, user_id: i64, view_id: i64) -> Result<(), AppError> {
    let done = sqlx::query("DELETE FROM saved_views WHERE id = ? AND user_id = ?")
        .bind(view_id)
        .bind(user_id)
        .execute(pool)
        .await?;
    if done.rows_affected() == 0 {
        return Err(AppError::NotFound);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn pool() -> SqlitePool {
        let pool = SqlitePool::connect("sqlite::memory:").await.unwrap();
        sqlx::migrate!("./migrations").run(&pool).await.unwrap();
        for name in ["ann", "bob"] {
            sqlx::query(
                "INSERT INTO users (username, display_name, password_hash) VALUES (?, ?, 'x')",
            )
            .bind(name)
            .bind(name)
            .execute(&pool)
            .await
            .unwrap();
        }
        pool
    }

    #[tokio::test]
    async fn views_belong_to_the_person_who_saved_them() {
        let pool = pool().await;
        let mine = save(&pool, 1, "oplog", "Domain controller", "q=dc01")
            .await
            .unwrap();
        save(&pool, 2, "oplog", "Bob's", "q=web").await.unwrap();
        save(&pool, 1, "activity", "Findings", "show=Findings")
            .await
            .unwrap();

        let list = list(&pool, 1, "oplog").await.unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(
            (list[0].name.as_str(), list[0].query.as_str()),
            ("Domain controller", "q=dc01")
        );
        // Bob can't delete Ann's view, and is not told it exists.
        assert_eq!(delete(&pool, 2, mine).await, Err(AppError::NotFound));
        assert_eq!(super::list(&pool, 1, "oplog").await.unwrap().len(), 1);
        delete(&pool, 1, mine).await.unwrap();
        assert!(super::list(&pool, 1, "oplog").await.unwrap().is_empty());
        assert_eq!(delete(&pool, 1, mine).await, Err(AppError::NotFound));
        // Bob's own view was never touched.
        assert_eq!(super::list(&pool, 2, "oplog").await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn names_are_unique_per_person_and_page() {
        let pool = pool().await;
        save(&pool, 1, "oplog", "Mine", "q=a").await.unwrap();
        // Same name, other case: refused, and the first one is kept.
        assert!(matches!(
            save(&pool, 1, "oplog", " mine ", "q=b").await,
            Err(AppError::Invalid(_))
        ));
        assert_eq!(list(&pool, 1, "oplog").await.unwrap()[0].query, "q=a");
        // Another page or another person can use the name.
        save(&pool, 1, "timeline", "Mine", "kind=log")
            .await
            .unwrap();
        save(&pool, 2, "oplog", "Mine", "q=c").await.unwrap();
    }

    #[tokio::test]
    async fn names_and_queries_have_limits() {
        let pool = pool().await;
        for (page, name, query) in [
            ("oplog", "", "q=a"),
            ("oplog", "   ", "q=a"),
            ("oplog", "two\nlines", "q=a"),
            ("oplog", "No filter", ""),
            ("oplog", "No filter", "q="),
            ("members", "Unknown page", "q=a"),
            ("", "Unknown page", "q=a"),
        ] {
            assert!(
                matches!(
                    save(&pool, 1, page, name, query).await,
                    Err(AppError::Invalid(_))
                ),
                "{page:?} {name:?} {query:?}"
            );
        }
        let long_name = "n".repeat(MAX_VIEW_NAME + 1);
        assert!(save(&pool, 1, "oplog", &long_name, "q=a").await.is_err());
        save(&pool, 1, "oplog", &"n".repeat(MAX_VIEW_NAME), "q=a")
            .await
            .unwrap();
        let long_query = format!("q={}", "a".repeat(MAX_VIEW_QUERY));
        assert!(save(&pool, 1, "oplog", "Long", &long_query).await.is_err());
        // Short as typed, too long once encoded.
        let grows = format!("q={}", "/".repeat(MAX_VIEW_QUERY / 2));
        assert!(save(&pool, 1, "oplog", "Grows", &grows).await.is_err());
        assert!(list(&pool, 1, "members").await.is_err());
    }

    #[tokio::test]
    async fn a_stored_query_is_only_pairs() {
        let pool = pool().await;
        save(
            &pool,
            1,
            "findings",
            "Odd",
            "?q=a b#frag&next=https://evil.example/",
        )
        .await
        .unwrap();
        assert_eq!(
            list(&pool, 1, "findings").await.unwrap()[0].query,
            "q=a%20b%23frag&next=https%3A%2F%2Fevil.example%2F"
        );
    }

    #[tokio::test]
    async fn the_number_of_views_is_limited() {
        let pool = pool().await;
        for n in 0..MAX_VIEWS {
            save(&pool, 1, "oplog", &format!("View {n}"), "q=a")
                .await
                .unwrap();
        }
        assert!(save(&pool, 1, "oplog", "One more", "q=a").await.is_err());
        // The limit is per page and per person.
        save(&pool, 1, "activity", "One more", "q=a").await.unwrap();
        save(&pool, 2, "oplog", "One more", "q=a").await.unwrap();
    }
}
