//! This instance's identity: an Ed25519 key pair created on first use.
//!
//! Every RFWT database (a server, a PM's hub, a pentester's field workspace)
//! is one instance. Its id is derived from the public key, so later phases
//! can sign engagement packages and other instances can pin the key.

use ed25519_dalek::SigningKey;
use sha2::{Digest, Sha256};
use sqlx::SqliteConnection;

use super::{AppError, hex, seal};

/// The instance id for a public key: the first 128 bits of its SHA-256, hex.
pub fn fingerprint(public_key: &[u8; 32]) -> String {
    hex(&Sha256::digest(public_key)[..16])
}

fn random<const N: usize>() -> Result<[u8; N], AppError> {
    let mut bytes = [0u8; N];
    getrandom::fill(&mut bytes).map_err(|e| {
        eprintln!("random source failed: {e}");
        AppError::Internal
    })?;
    Ok(bytes)
}

/// A random (version 4) UUID, the same format the database triggers create.
pub fn new_uuid() -> Result<String, AppError> {
    let mut b = random::<16>()?;
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h = hex(&b);
    Ok(format!(
        "{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    ))
}

/// This instance's private key, opened if it is stored sealed.
pub async fn signing_key(conn: &mut SqliteConnection) -> Result<SigningKey, AppError> {
    ensure(conn).await?;
    let (stored,): (Vec<u8>,) = sqlx::query_as("SELECT private_key FROM instance")
        .fetch_one(&mut *conn)
        .await?;
    let private = seal::open(seal::INSTANCE_KEY.row(1), &stored)?;
    let bytes: &[u8; 32] = private.as_slice().try_into().map_err(|_| {
        eprintln!("the instance private key has the wrong length");
        AppError::Internal
    })?;
    Ok(SigningKey::from_bytes(bytes))
}

/// This instance's id, creating the key pair if the database has none yet.
/// Call inside the caller's write transaction.
pub async fn ensure(conn: &mut SqliteConnection) -> Result<String, AppError> {
    if let Some((id,)) = sqlx::query_as::<_, (String,)>("SELECT id FROM instance")
        .fetch_optional(&mut *conn)
        .await?
    {
        return Ok(id);
    }
    let key = SigningKey::from_bytes(&random::<32>()?);
    let public = key.verifying_key().to_bytes();
    let id = fingerprint(&public);
    let private = seal::seal(&mut *conn, seal::INSTANCE_KEY.row(1), &key.to_bytes()).await?;
    // OR IGNORE: if another connection won the race, use its key.
    sqlx::query(
        "INSERT OR IGNORE INTO instance (singleton, id, public_key, private_key)
         VALUES (1, ?, ?, ?)",
    )
    .bind(&id)
    .bind(public.as_slice())
    .bind(private)
    .execute(&mut *conn)
    .await?;
    let (id,): (String,) = sqlx::query_as("SELECT id FROM instance")
        .fetch_one(&mut *conn)
        .await?;
    Ok(id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sqlx::SqlitePool;

    #[test]
    fn uuids_are_version_4() {
        let u = new_uuid().unwrap();
        assert_eq!(u.len(), 36);
        assert_eq!(&u[14..15], "4");
        assert!(matches!(&u[19..20], "8" | "9" | "a" | "b"));
        assert_ne!(u, new_uuid().unwrap());
    }

    #[tokio::test]
    async fn instance_is_created_once_and_matches_its_key() {
        let pool = SqlitePool::connect("sqlite::memory:").await.unwrap();
        sqlx::migrate!("./migrations").run(&pool).await.unwrap();
        let mut conn = pool.acquire().await.unwrap();
        let first = ensure(&mut conn).await.unwrap();
        assert_eq!(ensure(&mut conn).await.unwrap(), first);
        assert_eq!(first.len(), 32);
        let (public, private): (Vec<u8>, Vec<u8>) =
            sqlx::query_as("SELECT public_key, private_key FROM instance")
                .fetch_one(&mut *conn)
                .await
                .unwrap();
        let key = SigningKey::from_bytes(&private.try_into().unwrap());
        assert_eq!(key.verifying_key().to_bytes().as_slice(), public.as_slice());
        assert_eq!(fingerprint(&public.try_into().unwrap()), first);
    }
}
