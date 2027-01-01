//! Second sign-in factor: RFC 6238 codes from an authenticator app, plus
//! single-use recovery codes. Works with no network.

use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use sqlx::SqlitePool;

use super::{AppError, hex, seal};
use crate::model::TotpEnrollment;

const STEP_SECS: i64 = 30;
const RECOVERY_CODES: usize = 10;

fn code_at(secret: &[u8], step: i64) -> String {
    let mut mac = Hmac::<Sha1>::new_from_slice(secret).expect("HMAC takes any key length");
    mac.update(&step.to_be_bytes());
    let digest = mac.finalize().into_bytes();
    let offset = usize::from(digest[19] & 0x0f);
    let word = u32::from_be_bytes([
        digest[offset] & 0x7f,
        digest[offset + 1],
        digest[offset + 2],
        digest[offset + 3],
    ]);
    format!("{:06}", word % 1_000_000)
}

/// The time step `code` belongs to, allowing one step of clock drift each way.
fn matching_step(secret: &[u8], code: &str, now: i64) -> Option<i64> {
    let current = now / STEP_SECS;
    (current - 1..=current + 1).find(|step| code_at(secret, *step) == code)
}

fn base32(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out = String::new();
    let (mut buffer, mut bits) = (0u32, 0);
    for b in bytes {
        buffer = (buffer << 8) | u32::from(*b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(char::from(ALPHABET[((buffer >> bits) & 31) as usize]));
        }
    }
    if bits > 0 {
        out.push(char::from(ALPHABET[((buffer << (5 - bits)) & 31) as usize]));
    }
    out
}

fn random<const N: usize>() -> Result<[u8; N], AppError> {
    let mut raw = [0u8; N];
    getrandom::fill(&mut raw).map_err(|e| {
        eprintln!("random source failed: {e}");
        AppError::Internal
    })?;
    Ok(raw)
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

/// Spaces and dashes are how people type codes, not part of them.
fn tidy(code: &str) -> String {
    code.chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .collect::<String>()
        .to_ascii_lowercase()
}

pub async fn enabled(pool: &SqlitePool, user_id: i64) -> Result<bool, AppError> {
    let (on,): (bool,) = sqlx::query_as("SELECT totp_secret IS NOT NULL FROM users WHERE id = ?")
        .bind(user_id)
        .fetch_one(pool)
        .await?;
    Ok(on)
}

pub async fn recovery_left(pool: &SqlitePool, user_id: i64) -> Result<i64, AppError> {
    let (n,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM recovery_codes WHERE user_id = ?")
        .bind(user_id)
        .fetch_one(pool)
        .await?;
    Ok(n)
}

/// How many of the person's recovery codes are old ones: 40 bits, made
/// before the codes became 80 bits. Only a hash of a code is stored, so this
/// is not read from the code: [`confirm`] marks each code it makes, and a
/// code without the mark was made before it did.
pub async fn old_recovery_codes(pool: &SqlitePool, user_id: i64) -> Result<i64, AppError> {
    let (n,): (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM recovery_codes WHERE user_id = ? AND strong = 0")
            .bind(user_id)
            .fetch_one(pool)
            .await?;
    Ok(n)
}

/// A new secret to add to an authenticator app. Nothing changes until
/// [`confirm`] sees a code made from it.
pub async fn start(
    pool: &SqlitePool,
    user_id: i64,
    username: &str,
) -> Result<TotpEnrollment, AppError> {
    if enabled(pool, user_id).await? {
        return Err(AppError::invalid("Two-step sign-in is already on."));
    }
    let secret = random::<20>()?;
    let mut conn = pool.acquire().await?;
    let stored = seal::seal(&mut conn, seal::TOTP_PENDING.row(user_id), &secret).await?;
    sqlx::query("UPDATE users SET totp_pending = ? WHERE id = ?")
        .bind(stored)
        .bind(user_id)
        .execute(&mut *conn)
        .await?;
    drop(conn);
    let secret = base32(&secret);
    // Usernames are limited to characters that need no escaping in a URI.
    let uri = format!("otpauth://totp/RFWT:{username}?secret={secret}&issuer=RFWT");
    let qr = qrcodegen::QrCode::encode_text(&uri, qrcodegen::QrCodeEcc::Medium)
        .map_err(|_| AppError::Internal)?;
    let mut path = String::new();
    for y in 0..qr.size() {
        for x in 0..qr.size() {
            if qr.get_module(x, y) {
                path.push_str(&format!("M{x},{y}h1v1h-1z"));
            }
        }
    }
    Ok(TotpEnrollment {
        secret,
        qr_size: qr.size(),
        qr_path: path,
    })
}

/// Turns the second factor on and returns the recovery codes, shown once.
pub async fn confirm(pool: &SqlitePool, user_id: i64, code: &str) -> Result<Vec<String>, AppError> {
    let (pending,): (Option<Vec<u8>>,) =
        sqlx::query_as("SELECT totp_pending FROM users WHERE id = ?")
            .bind(user_id)
            .fetch_one(pool)
            .await?;
    let pending = pending.ok_or_else(|| AppError::invalid("Start the setup again."))?;
    let pending = seal::open(seal::TOTP_PENDING.row(user_id), &pending)?;
    let step = matching_step(&pending, &tidy(code), now()).ok_or_else(|| {
        AppError::invalid("That code does not match. Check the clock on both devices.")
    })?;
    // 80 random bits each. They are stored as plain SHA-256, so a code must be
    // too long to find by trying every value against a copy of the database:
    // the 40 bits used at first could be found in minutes and then stand in
    // for the authenticator. Codes made before this stay short until the
    // person sets two-step sign-in up again; each code made here is marked
    // `strong`, so the ones from before can be told apart and their owner
    // told. Shown in groups; `tidy` drops the hyphens.
    let codes = (0..RECOVERY_CODES)
        .map(|_| Ok(hex(&random::<10>()?)))
        .collect::<Result<Vec<_>, AppError>>()?;
    let mut tx = pool.begin().await?;
    // The confirmed secret is another column, so it is sealed again for it.
    let secret = seal::seal(&mut tx, seal::TOTP_SECRET.row(user_id), &pending).await?;
    sqlx::query(
        "UPDATE users SET totp_secret = ?, totp_pending = NULL, totp_last_step = ?
         WHERE id = ?",
    )
    .bind(secret)
    .bind(step)
    .bind(user_id)
    .execute(&mut *tx)
    .await?;
    sqlx::query("DELETE FROM recovery_codes WHERE user_id = ?")
        .bind(user_id)
        .execute(&mut *tx)
        .await?;
    for c in &codes {
        sqlx::query("INSERT INTO recovery_codes (user_id, code_hash, strong) VALUES (?, ?, 1)")
            .bind(user_id)
            .bind(Sha256::digest(c.as_bytes()).to_vec())
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    Ok(codes
        .iter()
        .map(|c| format!("{}-{}-{}-{}", &c[..5], &c[5..10], &c[10..15], &c[15..]))
        .collect())
}

/// True when the user needs no second factor, or `code` is a fresh app code or
/// an unused recovery code. A code works once.
pub async fn check(pool: &SqlitePool, user_id: i64, code: &str) -> Result<bool, AppError> {
    let (secret,): (Option<Vec<u8>>,) =
        sqlx::query_as("SELECT totp_secret FROM users WHERE id = ?")
            .bind(user_id)
            .fetch_one(pool)
            .await?;
    let Some(secret) = secret else {
        return Ok(true);
    };
    let secret = seal::open(seal::TOTP_SECRET.row(user_id), &secret)?;
    let code = tidy(code);
    if let Some(step) = matching_step(&secret, &code, now()) {
        let used = sqlx::query(
            "UPDATE users SET totp_last_step = ?1 WHERE id = ?2 AND totp_last_step < ?1",
        )
        .bind(step)
        .bind(user_id)
        .execute(pool)
        .await?;
        return Ok(used.rows_affected() == 1);
    }
    let spent = sqlx::query("DELETE FROM recovery_codes WHERE user_id = ? AND code_hash = ?")
        .bind(user_id)
        .bind(Sha256::digest(code.as_bytes()).to_vec())
        .execute(pool)
        .await?;
    Ok(spent.rows_affected() == 1)
}

/// Turns the second factor off. Callers check who may.
pub async fn disable(pool: &SqlitePool, user_id: i64) -> Result<(), AppError> {
    let mut tx = pool.begin().await?;
    sqlx::query(
        "UPDATE users SET totp_secret = NULL, totp_pending = NULL, totp_last_step = 0
         WHERE id = ?",
    )
    .bind(user_id)
    .execute(&mut *tx)
    .await?;
    sqlx::query("DELETE FROM recovery_codes WHERE user_id = ?")
        .bind(user_id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(())
}

/// The code an authenticator app shows `steps_ahead` time steps from now.
#[cfg(test)]
pub(crate) fn code_for_tests(secret: &[u8], steps_ahead: i64) -> String {
    code_at(secret, now() / STEP_SECS + steps_ahead)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_the_rfc_6238_vectors() {
        let secret = b"12345678901234567890";
        // RFC 6238 appendix B, SHA-1, last six digits.
        for (time, code) in [
            (59, "287082"),
            (1_111_111_109, "081804"),
            (2_000_000_000, "279037"),
        ] {
            assert_eq!(code_at(secret, time / STEP_SECS), code);
            assert_eq!(matching_step(secret, code, time + 30), Some(time / 30));
            assert_eq!(matching_step(secret, code, time + 90), None);
        }
        assert_eq!(base32(secret), "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
    }

    #[tokio::test]
    async fn codes_work_once() {
        let pool = SqlitePool::connect("sqlite::memory:").await.unwrap();
        sqlx::migrate!("./migrations").run(&pool).await.unwrap();
        sqlx::query(
            "INSERT INTO users (username, display_name, password_hash) VALUES ('a', 'A', 'x')",
        )
        .execute(&pool)
        .await
        .unwrap();
        assert!(check(&pool, 1, "").await.unwrap(), "off by default");
        start(&pool, 1, "a").await.unwrap();
        assert!(check(&pool, 1, "").await.unwrap(), "not on until confirmed");
        let (secret,): (Vec<u8>,) = sqlx::query_as("SELECT totp_pending FROM users")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert!(confirm(&pool, 1, "abc").await.is_err());
        let current = code_at(&secret, now() / STEP_SECS);
        let recovery = confirm(&pool, 1, &current).await.unwrap();
        assert!(!check(&pool, 1, "").await.unwrap());
        assert!(
            !check(&pool, 1, &current).await.unwrap(),
            "used at enrollment"
        );
        let next = code_at(&secret, now() / STEP_SECS + 1);
        assert!(check(&pool, 1, &next).await.unwrap());
        assert!(!check(&pool, 1, &next).await.unwrap());
        assert!(check(&pool, 1, &recovery[0].to_uppercase()).await.unwrap());
        assert!(!check(&pool, 1, &recovery[0]).await.unwrap());
        assert_eq!(recovery_left(&pool, 1).await.unwrap(), 9);
        // 80 bits, in groups; typed with or without the hyphens.
        assert_eq!(recovery[1].len(), 23);
        assert_eq!(tidy(&recovery[1]).len(), 20);
        assert!(check(&pool, 1, &tidy(&recovery[1])).await.unwrap());
        assert_eq!(recovery_left(&pool, 1).await.unwrap(), 8);
        disable(&pool, 1).await.unwrap();
        assert!(check(&pool, 1, "").await.unwrap());
    }

    #[tokio::test]
    async fn recovery_codes_from_before_are_told_apart_from_new_ones() {
        let pool = SqlitePool::connect("sqlite::memory:").await.unwrap();
        sqlx::migrate!("./migrations").run(&pool).await.unwrap();
        for name in ["a", "b"] {
            sqlx::query(
                "INSERT INTO users (username, display_name, password_hash) VALUES (?, ?, 'x')",
            )
            .bind(name)
            .bind(name)
            .execute(&pool)
            .await
            .unwrap();
        }
        let turn_on = async |user: i64| {
            start(&pool, user, "a").await.unwrap();
            let (secret,): (Vec<u8>,) =
                sqlx::query_as("SELECT totp_pending FROM users WHERE id = ?")
                    .bind(user)
                    .fetch_one(&pool)
                    .await
                    .unwrap();
            confirm(&pool, user, &code_at(&secret, now() / STEP_SECS))
                .await
                .unwrap()
        };
        assert_eq!(old_recovery_codes(&pool, 1).await.unwrap(), 0, "off");
        // Codes made now are marked, so none of them counts as old.
        turn_on(1).await;
        assert_eq!(
            recovery_left(&pool, 1).await.unwrap(),
            RECOVERY_CODES as i64
        );
        assert_eq!(old_recovery_codes(&pool, 1).await.unwrap(), 0);
        // Codes as the version before stored them: a hash and nothing else.
        turn_on(2).await;
        sqlx::query("DELETE FROM recovery_codes WHERE user_id = 2")
            .execute(&pool)
            .await
            .unwrap();
        for code in ["0123456789", "abcdef0123", "00000fffff"] {
            sqlx::query("INSERT INTO recovery_codes (user_id, code_hash) VALUES (2, ?)")
                .bind(Sha256::digest(code.as_bytes()).to_vec())
                .execute(&pool)
                .await
                .unwrap();
        }
        assert_eq!(old_recovery_codes(&pool, 2).await.unwrap(), 3);
        assert_eq!(old_recovery_codes(&pool, 1).await.unwrap(), 0);
        // An old code still works, once, and then no longer counts.
        assert!(check(&pool, 2, "01234-56789").await.unwrap());
        assert_eq!(old_recovery_codes(&pool, 2).await.unwrap(), 2);
        // Off and on again: the old ones are gone and the new ones are not old.
        disable(&pool, 2).await.unwrap();
        assert_eq!(old_recovery_codes(&pool, 2).await.unwrap(), 0);
        turn_on(2).await;
        assert_eq!(old_recovery_codes(&pool, 2).await.unwrap(), 0);
        assert_eq!(
            recovery_left(&pool, 2).await.unwrap(),
            RECOVERY_CODES as i64
        );
    }
}
