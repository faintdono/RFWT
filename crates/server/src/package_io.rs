//! Receiving and sending package files without holding them in memory.
//!
//! An uploaded package goes, piece by piece as it arrives, into a file of
//! its own in the `incoming` folder inside the files folder (see
//! `rfwt_app::backend::package::disk`), never into memory and never into a
//! system temporary folder. The caller decides who may upload before it
//! calls [`receive`]; [`receive`] stops at the package limit and when the
//! disk runs low, and the file is removed when the [`Upload`] is dropped,
//! whatever the outcome. What a crash leaves is removed at the next start.
//!
//! A package that is written in pieces is sent the same way: [`body`]
//! produces it on a thread of its own and hands the pieces to the response
//! through a short queue, so only a few megabytes exist at a time however
//! large the package is.

use std::{
    collections::HashSet,
    io::Write,
    path::{Path, PathBuf},
    pin::Pin,
    sync::Mutex,
    task::{Context, Poll},
};

use axum::{
    body::{Body, Bytes},
    extract::multipart::Field,
    http::{HeaderMap, header},
};
use rfwt_app::backend::package::{self, collect::Prepared, disk};
use tokio::{io::AsyncWriteExt, sync::mpsc};

/// An uploaded package file on disk. Dropping it removes the file.
pub(crate) struct Upload {
    scratch: disk::Scratch,
    pub(crate) len: u64,
}

impl Upload {
    pub(crate) fn path(&self) -> PathBuf {
        self.scratch.path().join(UPLOAD_NAME)
    }
}

const UPLOAD_NAME: &str = "upload";

/// Why an upload was not taken.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Refused {
    /// Larger than the package limit of this RFWT.
    TooLarge,
    /// Not enough free disk space to take it and unpack it.
    DiskFull,
    /// The upload broke off, or the file could not be written.
    Failed,
}

/// How often the free disk space is looked at while a file arrives.
const CHECK_EVERY: u64 = 64 * 1024 * 1024;

/// What the request says its body is long, if it says so.
pub(crate) fn declared_len(headers: &HeaderMap) -> Option<u64> {
    headers
        .get(header::CONTENT_LENGTH)?
        .to_str()
        .ok()?
        .trim()
        .parse()
        .ok()
}

/// Refuses an upload by what the request says about its length, before any
/// of it is read: larger than `limit`, or larger than the free disk space
/// can take. A request that does not say is judged as it arrives.
pub(crate) fn admit(files_dir: &Path, declared: Option<u64>, limit: u64) -> Result<(), Refused> {
    let Some(declared) = declared else {
        return Ok(());
    };
    // The form's other fields and the multipart framing are in that length.
    if declared > limit.saturating_add(64 * 1024) {
        return Err(Refused::TooLarge);
    }
    disk::require_free(&disk::incoming(files_dir), declared).map_err(|_| Refused::DiskFull)
}

/// Writes the upload field `field` to a file of its own under `files_dir`,
/// as it arrives. Stops, and removes what was written, when it grows past
/// `limit` bytes or the free disk space falls to the reserve.
pub(crate) async fn receive(
    mut field: Field<'_>,
    files_dir: &Path,
    limit: u64,
) -> Result<Upload, Refused> {
    let scratch = disk::Scratch::new(files_dir).map_err(|_| Refused::Failed)?;
    let mut upload = Upload { scratch, len: 0 };
    let mut options = tokio::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(0o600);
    let mut file = options.open(upload.path()).await.map_err(|e| {
        eprintln!("package upload: {e}");
        Refused::Failed
    })?;
    let mut next_check = 0u64;
    loop {
        let piece = match field.chunk().await {
            Ok(Some(piece)) => piece,
            Ok(None) => break,
            Err(_) => return Err(Refused::Failed),
        };
        upload.len += piece.len() as u64;
        if upload.len > limit {
            return Err(Refused::TooLarge);
        }
        if upload.len >= next_check {
            next_check = upload.len + CHECK_EVERY;
            if disk::require_free(upload.scratch.path(), 0).is_err() {
                return Err(Refused::DiskFull);
            }
        }
        file.write_all(&piece).await.map_err(|e| {
            eprintln!("package upload: {e}");
            if e.kind() == std::io::ErrorKind::StorageFull {
                Refused::DiskFull
            } else {
                Refused::Failed
            }
        })?;
    }
    file.flush().await.map_err(|_| Refused::Failed)?;
    Ok(upload)
}

/// Engagements that have a package upload in progress. One at a time for
/// each: the limit on one upload is then also the most that uploads for one
/// engagement can hold on disk at a time.
static IN_PROGRESS: Mutex<Option<HashSet<i64>>> = Mutex::new(None);

/// Held while a package is uploaded and imported for one engagement.
pub(crate) struct Turn(i64);

impl Turn {
    /// `None` while another upload for the same engagement is in progress.
    pub(crate) fn take(engagement: i64) -> Option<Self> {
        let mut held = IN_PROGRESS.lock().unwrap_or_else(|e| e.into_inner());
        // Made only when the turn is free: dropping one gives the turn up.
        held.get_or_insert_with(HashSet::new)
            .insert(engagement)
            .then(|| Self(engagement))
    }
}

impl Drop for Turn {
    fn drop(&mut self) {
        let mut held = IN_PROGRESS.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(held) = held.as_mut() {
            held.remove(&self.0);
        }
    }
}

/// Pieces of a response body, from the thread that writes the package.
struct Queue(mpsc::Receiver<Result<Bytes, std::io::Error>>);

impl futures_core::Stream for Queue {
    type Item = Result<Bytes, std::io::Error>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.0.poll_recv(cx)
    }
}

/// The writing end: gathers what is written into pieces and queues them,
/// waiting while the queue is full, so the writer never runs far ahead of
/// the download.
struct QueueWriter {
    queue: mpsc::Sender<Result<Bytes, std::io::Error>>,
    piece: Vec<u8>,
}

/// Bytes gathered before a piece is queued.
const PIECE: usize = 256 * 1024;
/// Pieces that may wait in the queue.
const QUEUED: usize = 8;

impl QueueWriter {
    fn send(&mut self) -> std::io::Result<()> {
        if self.piece.is_empty() {
            return Ok(());
        }
        let piece = Bytes::from(std::mem::replace(
            &mut self.piece,
            Vec::with_capacity(PIECE),
        ));
        self.queue.blocking_send(Ok(piece)).map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::BrokenPipe, "the download was stopped")
        })
    }
}

impl Write for QueueWriter {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.piece.extend_from_slice(bytes);
        if self.piece.len() >= PIECE {
            self.send()?;
        }
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.send()
    }
}

/// The response body of a package download. A package held in memory is
/// sent as it is. One written in pieces is produced while it is sent: if an
/// evidence file turns out to be gone or changed, the body breaks off, the
/// browser reports a failed download, and what arrived is not a package (it
/// is shorter than the response said, and does not open).
pub(crate) fn body(prepared: Prepared, what: String) -> Body {
    let pieces = match prepared {
        Prepared::Whole(built) => return Body::from(built.file),
        pieces @ Prepared::Pieces(_) => pieces,
    };
    let (queue, rest) = mpsc::channel(QUEUED);
    tokio::task::spawn_blocking(move || {
        let mut writer = QueueWriter {
            queue,
            piece: Vec::with_capacity(PIECE),
        };
        if let Err(e) = pieces.write_to(&mut writer) {
            eprintln!("{what} was not sent whole: {e}");
            let _ = writer
                .queue
                .blocking_send(Err(std::io::Error::other(e.to_string())));
        }
    });
    Body::from_stream(Queue(rest))
}

/// The length of the file [`body`] sends, for the response's
/// `Content-Length`.
pub(crate) fn body_len(prepared: &Prepared) -> u64 {
    prepared.file_len()
}

/// The largest package upload this RFWT takes (`RFWT_MAX_PACKAGE_GB`).
pub(crate) fn upload_limit() -> u64 {
    package::max_upload_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_upload_at_a_time_for_an_engagement() {
        let first = Turn::take(9_000_001).expect("free");
        assert!(Turn::take(9_000_001).is_none(), "taken");
        let other = Turn::take(9_000_002).expect("another engagement is not held up");
        drop(first);
        let again = Turn::take(9_000_001).expect("free again");
        drop((other, again));
    }

    #[test]
    fn an_upload_is_judged_by_what_it_says_before_it_is_read() {
        let dir = std::env::temp_dir().join(format!("rfwt-admit-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let limit = 8 * 1024 * 1024 * 1024;
        assert_eq!(admit(&dir, None, limit), Ok(()));
        assert_eq!(
            admit(&dir, Some(limit + 1024 * 1024), limit),
            Err(Refused::TooLarge)
        );
        assert_eq!(
            admit(&dir, Some(u64::MAX), u64::MAX),
            Err(Refused::DiskFull)
        );
        assert_eq!(admit(&dir, Some(1024), limit), Ok(()));
        assert!(!dir.exists(), "judging an upload writes nothing");
        // More than the disk can take, though within the limit.
        if let Some(free) = disk::free_bytes(&disk::incoming(&dir)) {
            assert_eq!(
                admit(&dir, Some(free), free.saturating_add(1)),
                Err(Refused::DiskFull),
                "the reserve is kept free"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
