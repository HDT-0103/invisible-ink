//! Background auto-purge task for expired share links (Owner: Person 2).
//!
//! Periodically scans `share_links` and deletes rows whose `expires_at <= now`
//! so expired temporary links are automatically cleaned up without manual intervention.

use std::time::Duration;

use chrono::Utc;
use sqlx::SqlitePool;
use tokio::task::JoinHandle;

/// Deletes all expired share links (`expires_at <= now`) and returns the number of rows removed.
pub async fn purge_expired_share_links(pool: &SqlitePool) -> Result<u64, sqlx::Error> {
    let now = Utc::now().timestamp();
    let result = sqlx::query("DELETE FROM share_links WHERE expires_at <= ?")
        .bind(now)
        .execute(pool)
        .await?;
    Ok(result.rows_affected())
}

/// Spawns an independent Tokio background task that periodically purges expired share links.
pub fn spawn_purge_task(pool: SqlitePool, interval: Duration) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(interval);
        // Skip the immediate first tick so startup remains fast; first sweep runs after `interval`.
        ticker.tick().await;

        loop {
            ticker.tick().await;
            match purge_expired_share_links(&pool).await {
                Ok(deleted) if deleted > 0 => {
                    tracing::info!(
                        deleted_links = deleted,
                        "Auto-purge removed expired share link(s)"
                    );
                }
                Ok(_) => {
                    tracing::debug!("Auto-purge sweep completed: no expired share links");
                }
                Err(err) => {
                    tracing::error!(error = %err, "Auto-purge failed to clean expired share links");
                }
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use sqlx::sqlite::SqlitePoolOptions;

    async fn setup_test_db() -> SqlitePool {
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .expect("connect in-memory sqlite");

        sqlx::migrate!("../../migrations")
            .run(&pool)
            .await
            .expect("run migrations");

        pool
    }

    #[tokio::test]
    async fn test_purge_expired_share_links_removes_only_expired() {
        let pool = setup_test_db().await;
        let now = Utc::now().timestamp();

        // Seed user & note
        sqlx::query(
            "INSERT INTO users (id, username, password_hash, x25519_pubkey, created_at)
             VALUES ('u1', 'alice', 'hash', 'pub', ?)",
        )
        .bind(now)
        .execute(&pool)
        .await
        .unwrap();

        sqlx::query(
            "INSERT INTO notes (id, owner_id, filename, ciphertext, nonce, created_at)
             VALUES ('n1', 'u1', 'secret.txt', X'0102', X'0102030405060708090A0B0C', ?)",
        )
        .bind(now)
        .execute(&pool)
        .await
        .unwrap();

        // Insert 2 expired links and 1 active link
        sqlx::query(
            "INSERT INTO share_links (token, note_id, expires_at, max_views, current_views, require_auth, revoked)
             VALUES ('expired_1', 'n1', ?, 5, 0, 0, 0),
                    ('expired_2', 'n1', ?, 5, 0, 0, 0),
                    ('active_1',  'n1', ?, 5, 0, 0, 0)",
        )
        .bind(now - 120)
        .bind(now - 1)
        .bind(now + 3600)
        .execute(&pool)
        .await
        .unwrap();

        let deleted = purge_expired_share_links(&pool).await.unwrap();
        assert_eq!(deleted, 2);

        let remaining: Vec<(String,)> =
            sqlx::query_as("SELECT token FROM share_links ORDER BY token")
                .fetch_all(&pool)
                .await
                .unwrap();
        assert_eq!(remaining, vec![("active_1".to_string(),)]);
    }
}
