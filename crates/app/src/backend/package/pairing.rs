//! One-code handoff: a person types one generated code, once, and after that
//! files between the PM and that person need no passphrase and no fingerprint
//! check.
//!
//! 1. The PM's RFWT makes a handoff file for one person. It is locked with a
//!    generated **code** and carries a random **secret** in its signed
//!    manifest. The PM gives the code to the person by voice or in person.
//! 2. Opening the file with the code proves it came from someone who knew the
//!    code, so the field copy pins the PM's key without a fingerprint check.
//!    It keeps the secret.
//! 3. Every return is encrypted to the PM's key and carries a **proof**: a
//!    hash of the secret, the field copy's public key and the engagement. The
//!    PM's RFWT recomputes it and pins the field copy's key.
//! 4. From then on each side encrypts to the other's pinned key.
//! 5. A new handoff file for a person whose copy has answered **retires**
//!    that copy: the PM made the new file because the copy was lost or its
//!    machine changed, so files from the old copy are refused from then on
//!    (see [`start`] and [`retired`]). Other people's copies are not touched.
//!
//! What the code protects: the first file in transit, and the claim "this
//! file is from your PM". Someone who has both the file and the code can read
//! it and could answer in the person's place, exactly as with a passphrase.

use sha2::{Digest, Sha256};
use sqlx::SqliteConnection;

use super::{Opened, PackageError, Pairing};
use crate::backend::{hex, seal};

/// Letters and digits that are hard to confuse when read aloud.
const ALPHABET: &[u8] = b"ABCDEFGHJKMNPQRSTUVWXYZ23456789";
/// 16 characters of a 31-letter alphabet: about 79 bits.
const CODE_LEN: usize = 16;
const GROUP: usize = 4;

fn random_bytes<const N: usize>() -> Result<[u8; N], PackageError> {
    let mut bytes = [0u8; N];
    getrandom::fill(&mut bytes).map_err(|_| PackageError::Internal)?;
    Ok(bytes)
}

fn grouped(code: &str) -> String {
    code.as_bytes()
        .chunks(GROUP)
        .map(|c| String::from_utf8_lossy(c).into_owned())
        .collect::<Vec<_>>()
        .join("-")
}

/// A fresh handoff code, as shown to the PM: `XXXX-XXXX-XXXX-XXXX`.
pub fn new_code() -> Result<String, PackageError> {
    let limit = (u8::MAX as usize / ALPHABET.len() * ALPHABET.len()) as u8;
    let mut code = String::with_capacity(CODE_LEN);
    while code.len() < CODE_LEN {
        // Bytes past the last whole multiple of the alphabet are skipped, so
        // every character is equally likely.
        for byte in random_bytes::<32>()? {
            if byte < limit && code.len() < CODE_LEN {
                code.push(ALPHABET[byte as usize % ALPHABET.len()] as char);
            }
        }
    }
    Ok(grouped(&code))
}

/// The code as it locks a file, from what a person typed: case, spaces and
/// dashes do not matter. `None` if it is not a handoff code at all (then it
/// may be an ordinary passphrase).
pub fn canonical_code(typed: &str) -> Option<String> {
    let code: String = typed
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .map(|c| c.to_ascii_uppercase())
        .collect();
    (code.len() == CODE_LEN && code.bytes().all(|b| ALPHABET.contains(&b))).then(|| grouped(&code))
}

/// A fresh one-time secret, hex.
pub fn new_secret() -> Result<String, PackageError> {
    Ok(hex(&random_bytes::<32>()?))
}

/// The proof a return carries: only someone who opened the PM's file knows
/// `secret`, and the proof is bound to the key that signs the return and to
/// the engagement, so it cannot be moved to another key or engagement.
pub fn proof(secret: &str, signer_public_key: &str, engagement_uuid: &str) -> String {
    let mut h = Sha256::new();
    h.update(b"rfwt-pairing-v1\0");
    for part in [secret, signer_public_key, engagement_uuid] {
        h.update((part.len() as u64).to_be_bytes());
        h.update(part.as_bytes());
    }
    hex(&h.finalize())
}

/// The same time whatever the first differing character is.
fn same(a: &str, b: &str) -> bool {
    a.len() == b.len()
        && a.bytes()
            .zip(b.bytes())
            .fold(0u8, |diff, (x, y)| diff | (x ^ y))
            == 0
}

/// Stores the secret of the handoff row `id`, sealed if this RFWT seals its
/// secrets. A sealed secret is bound to its row, so the row is made first;
/// callers run inside a transaction, so the row is never seen without it.
async fn store_secret(
    conn: &mut SqliteConnection,
    id: i64,
    secret: &str,
) -> Result<(), PackageError> {
    let stored = seal::seal_text(conn, seal::HANDOFF_SECRET.row(id), secret).await?;
    sqlx::query("UPDATE handoff_pairings SET secret = ? WHERE id = ?")
        .bind(stored)
        .bind(id)
        .execute(&mut *conn)
        .await?;
    Ok(())
}

/// Unanswered handoff files kept open per person. Downloading again (a
/// double click, a retry) must not invalidate a file already sent.
const OPEN_HANDOFFS: i64 = 5;

/// PM's RFWT: starts a handoff to `user_id` and returns what the handoff
/// file's manifest must carry. Earlier unanswered handoffs to the same
/// person stay valid, up to the newest few.
///
/// A field copy of that person that has already answered is retired here,
/// not when the new copy first returns: a lost laptop must not be able to
/// send a return, or the final return that closes the handoff, in the days
/// between. A copy that is still in use comes back by importing the new
/// handoff file with its code; its next return then answers the new handoff.
pub async fn start(
    conn: &mut SqliteConnection,
    engagement_id: i64,
    user_id: i64,
    username: &str,
) -> Result<Pairing, PackageError> {
    let secret = new_secret()?;
    let retired: Vec<(String,)> = sqlx::query_as(
        "UPDATE handoff_pairings SET retired_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now')
         WHERE engagement_id = ? AND user_id = ? AND peer_instance_id IS NOT NULL
           AND retired_at IS NULL
         RETURNING peer_instance_id",
    )
    .bind(engagement_id)
    .bind(user_id)
    .fetch_all(&mut *conn)
    .await?;
    let retired: std::collections::BTreeSet<String> = retired.into_iter().map(|(p,)| p).collect();
    for old in retired {
        crate::backend::activity::append(
            conn,
            engagement_id,
            None,
            "RFWT",
            "handoff.retired",
            &format!(
                "Retired RFWT {old} as {username}'s field copy: a new handoff file was made \
                 for {username}. Files from the old copy are refused from now on"
            ),
        )
        .await?;
    }
    let id = sqlx::query(
        "INSERT INTO handoff_pairings (engagement_id, user_id, secret) VALUES (?, ?, '')",
    )
    .bind(engagement_id)
    .bind(user_id)
    .execute(&mut *conn)
    .await?
    .last_insert_rowid();
    store_secret(conn, id, &secret).await?;
    sqlx::query(
        "DELETE FROM handoff_pairings
         WHERE engagement_id = ?1 AND user_id = ?2 AND peer_instance_id IS NULL
           AND id NOT IN (SELECT id FROM handoff_pairings
                          WHERE engagement_id = ?1 AND user_id = ?2 AND peer_instance_id IS NULL
                          ORDER BY id DESC LIMIT ?3)",
    )
    .bind(engagement_id)
    .bind(user_id)
    .bind(OPEN_HANDOFFS)
    .execute(&mut *conn)
    .await?;
    Ok(Pairing {
        secret: Some(secret),
        for_user: Some(username.to_owned()),
        proof: None,
    })
}

/// Field copy: keeps the secret from the PM's handoff file, for the proofs
/// its returns carry. Does nothing unless the file is a one-code handoff
/// (see [`Opened::handoff`]).
pub async fn remember(
    conn: &mut SqliteConnection,
    engagement_id: i64,
    pkg: &Opened,
) -> Result<(), PackageError> {
    let Some((secret, _)) = pkg.handoff() else {
        return Ok(());
    };
    sqlx::query("DELETE FROM handoff_pairings WHERE engagement_id = ? AND user_id IS NULL")
        .bind(engagement_id)
        .execute(&mut *conn)
        .await?;
    let id = sqlx::query(
        "INSERT INTO handoff_pairings (engagement_id, secret, peer_instance_id) VALUES (?, '', ?)",
    )
    .bind(engagement_id)
    .bind(&pkg.manifest.signer.instance_id)
    .execute(&mut *conn)
    .await?
    .last_insert_rowid();
    store_secret(conn, id, secret).await
}

/// Field copy: what a return's manifest must carry, if this copy was created
/// from a one-code handoff.
pub async fn for_return(
    conn: &mut SqliteConnection,
    engagement_id: i64,
    engagement_uuid: &str,
    signer_public_key: &str,
) -> Result<Option<Pairing>, PackageError> {
    let secret: Option<(i64, String)> = sqlx::query_as(
        "SELECT id, secret FROM handoff_pairings
         WHERE engagement_id = ? AND user_id IS NULL ORDER BY id DESC LIMIT 1",
    )
    .bind(engagement_id)
    .fetch_optional(&mut *conn)
    .await?;
    let Some((id, secret)) = secret else {
        return Ok(None);
    };
    let secret = seal::open_text(seal::HANDOFF_SECRET.row(id), &secret)?;
    Ok(Some(Pairing {
        secret: None,
        for_user: None,
        proof: Some(proof(&secret, signer_public_key, engagement_uuid)),
    }))
}

/// PM's RFWT: whether `pkg` (a return) proves it comes from a field copy
/// that opened one of this engagement's handoff files. On the first valid
/// proof the handoff is bound to that field copy; afterwards only that copy
/// matches it. A retired handoff matches nothing.
pub async fn accept(
    conn: &mut SqliteConnection,
    engagement_id: i64,
    pkg: &Opened,
) -> Result<bool, PackageError> {
    let Some(given) = pkg.manifest.pairing.as_ref().and_then(|p| p.proof.as_ref()) else {
        return Ok(false);
    };
    let signer = &pkg.manifest.signer;
    let open: Vec<(i64, String, Option<String>)> = sqlx::query_as(
        "SELECT id, secret, peer_instance_id FROM handoff_pairings
         WHERE engagement_id = ? AND user_id IS NOT NULL AND retired_at IS NULL
           AND (peer_instance_id IS NULL OR peer_instance_id = ?)",
    )
    .bind(engagement_id)
    .bind(&signer.instance_id)
    .fetch_all(&mut *conn)
    .await?;
    for (id, secret, peer) in open {
        let secret = seal::open_text(seal::HANDOFF_SECRET.row(id), &secret)?;
        let expected = proof(&secret, &signer.public_key, &pkg.manifest.engagement_uuid);
        if !same(&expected, given) {
            continue;
        }
        if peer.is_none() {
            // First answer to this handoff: bind it, and say so in the
            // record, because no person compared a fingerprint.
            let (username, earlier): (String, Option<String>) = sqlx::query_as(
                "SELECT u.username,
                        (SELECT o.peer_instance_id FROM handoff_pairings o
                         WHERE o.engagement_id = h.engagement_id AND o.user_id = h.user_id
                           AND o.peer_instance_id IS NOT NULL AND o.peer_instance_id <> ?1
                         ORDER BY o.id DESC LIMIT 1)
                 FROM handoff_pairings h JOIN users u ON u.id = h.user_id WHERE h.id = ?2",
            )
            .bind(&signer.instance_id)
            .bind(id)
            .fetch_one(&mut *conn)
            .await?;
            sqlx::query("UPDATE handoff_pairings SET peer_instance_id = ? WHERE id = ?")
                .bind(&signer.instance_id)
                .bind(id)
                .execute(&mut *conn)
                .await?;
            let summary = match earlier {
                Some(old) => format!(
                    "Accepted RFWT {} as {username}'s field copy by its handoff proof (no \
                     fingerprint check). It replaces {old}: updates for {username} now go to \
                     the new copy",
                    signer.instance_id
                ),
                None => format!(
                    "Accepted RFWT {} as {username}'s field copy by its handoff proof (no \
                     fingerprint check)",
                    signer.instance_id
                ),
            };
            crate::backend::activity::append(
                conn,
                engagement_id,
                None,
                "RFWT",
                "handoff.paired",
                &summary,
            )
            .await?;
        }
        return Ok(true);
    }
    Ok(false)
}

/// PM's RFWT: whether the field copy `instance_id` was retired for this
/// engagement: every handoff it answered has been replaced by a newer one to
/// the same person. A copy that never answered a handoff (it was accepted by
/// its fingerprint) is not tied to a person and is never retired this way.
pub async fn retired(
    conn: &mut SqliteConnection,
    engagement_id: i64,
    instance_id: &str,
) -> Result<bool, PackageError> {
    let (retired, live): (i64, i64) = sqlx::query_as(
        "SELECT COALESCE(SUM(retired_at IS NOT NULL), 0), COALESCE(SUM(retired_at IS NULL), 0)
         FROM handoff_pairings
         WHERE engagement_id = ? AND user_id IS NOT NULL AND peer_instance_id = ?",
    )
    .bind(engagement_id)
    .bind(instance_id)
    .fetch_one(&mut *conn)
    .await?;
    Ok(retired > 0 && live == 0)
}

/// PM's RFWT: the person whose field copy `instance_id` is, if it answered a
/// handoff that still stands.
pub async fn person(
    conn: &mut SqliteConnection,
    engagement_id: i64,
    instance_id: &str,
) -> Result<Option<i64>, PackageError> {
    let row: Option<(i64,)> = sqlx::query_as(
        "SELECT user_id FROM handoff_pairings
         WHERE engagement_id = ? AND peer_instance_id = ? AND user_id IS NOT NULL
           AND retired_at IS NULL
         ORDER BY id DESC LIMIT 1",
    )
    .bind(engagement_id)
    .bind(instance_id)
    .fetch_optional(&mut *conn)
    .await?;
    Ok(row.map(|(id,)| id))
}

/// PM's RFWT: the public key of the field copy that answered the handoff to
/// `user_id`, to encrypt the next file for that person to. A retired copy
/// gets no more files.
pub async fn peer_key(
    conn: &mut SqliteConnection,
    engagement_id: i64,
    user_id: i64,
) -> Result<Option<[u8; 32]>, PackageError> {
    let key: Option<(Vec<u8>,)> = sqlx::query_as(
        "SELECT p.public_key FROM handoff_pairings h
         JOIN peers p ON p.instance_id = h.peer_instance_id
         WHERE h.engagement_id = ? AND h.user_id = ? AND h.retired_at IS NULL
         ORDER BY h.id DESC LIMIT 1",
    )
    .bind(engagement_id)
    .bind(user_id)
    .fetch_optional(&mut *conn)
    .await?;
    Ok(key.and_then(|(k,)| k.try_into().ok()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_are_random_readable_and_forgiving_to_type() {
        let (a, b) = (new_code().unwrap(), new_code().unwrap());
        assert_ne!(a, b);
        assert_eq!(a.len(), CODE_LEN + 3);
        assert!(a.bytes().all(|c| c == b'-' || ALPHABET.contains(&c)));
        assert!(a.chars().count() >= super::super::crypto::MIN_PASSPHRASE);
        assert_eq!(canonical_code(&a).as_deref(), Some(a.as_str()));
        let typed = format!("  {} ", a.to_lowercase().replace('-', " "));
        assert_eq!(canonical_code(&typed).as_deref(), Some(a.as_str()));
        // Not a code: an ordinary passphrase, a short code, a look-alike letter.
        assert_eq!(canonical_code("offline handoff 1"), None);
        assert_eq!(canonical_code(&a[..a.len() - 1]), None);
        assert_eq!(canonical_code(&a.replacen(|_: char| true, "O", 1)), None);
    }

    #[test]
    fn a_proof_is_bound_to_secret_key_and_engagement() {
        let p = proof("secret", "key", "engagement");
        assert_eq!(p.len(), 64);
        assert_eq!(p, proof("secret", "key", "engagement"));
        assert_ne!(p, proof("other", "key", "engagement"));
        assert_ne!(p, proof("secret", "other", "engagement"));
        assert_ne!(p, proof("secret", "key", "other"));
        // Field boundaries are part of the hash.
        assert_ne!(proof("ab", "c", "d"), proof("a", "bc", "d"));
        assert!(same(&p, &p.clone()));
        assert!(!same(&p, &p[1..]));
    }
}
