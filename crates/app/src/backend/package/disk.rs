//! Disk space and the folder where large packages are received and
//! unpacked before anything of them becomes part of the workspace.
//!
//! The folder is `incoming` inside the files folder: the same file system as
//! the evidence files, so a verified file moves into place without being
//! copied, and never a system temporary folder on another volume. Everything
//! in it is temporary. Each upload or unpacked package has its own folder
//! there, removed when the request ends, and [`clear`] empties it when RFWT
//! starts, which removes what a crash left behind.

use std::path::{Path, PathBuf};

use super::PackageError;
use crate::backend::files;

/// Name of the folder inside the files folder. Evidence file names are
/// hexadecimal, so this can never be one.
const INCOMING: &str = "incoming";

/// Kept free on the disk beyond what a package needs, so the database and
/// other people's uploads keep working while a large package arrives.
pub const RESERVE_BYTES: u64 = 512 * 1024 * 1024;

pub const MSG_DISK_FULL: &str = "There is not enough free disk space on this RFWT for that \
    package. Nothing was imported. Free some space, or ask whoever runs this RFWT to, then try \
    again.";

/// The folder for uploads and unpacked packages of the workspace whose
/// evidence files are in `files_dir`.
pub fn incoming(files_dir: &Path) -> PathBuf {
    files_dir.join(INCOMING)
}

/// Free bytes on the file system that holds `dir`, for a user without
/// special rights. A folder that does not exist yet is judged by the nearest
/// one above it that does. `None` where it cannot be asked (not a Unix
/// system); writing then still stops cleanly when the disk is full.
pub fn free_bytes(dir: &Path) -> Option<u64> {
    #[cfg(unix)]
    {
        let mut at = dir;
        let stat = loop {
            match rustix::fs::statvfs(at) {
                Ok(stat) => break stat,
                Err(_) => at = at.parent().filter(|p| !p.as_os_str().is_empty())?,
            }
        };
        Some(stat.f_bavail.saturating_mul(stat.f_frsize))
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
        None
    }
}

/// Refuses when fewer than `needed` bytes plus the reserve are free where
/// `dir` is, or will be.
pub fn require_free(dir: &Path, needed: u64) -> Result<(), PackageError> {
    match free_bytes(dir) {
        Some(free) if free < needed.saturating_add(RESERVE_BYTES) => {
            eprintln!(
                "package refused: {needed} bytes needed plus a reserve of {RESERVE_BYTES}, \
                 {free} free in {}",
                dir.display()
            );
            Err(PackageError::Invalid(MSG_DISK_FULL.into()))
        }
        _ => Ok(()),
    }
}

/// A folder of its own inside `incoming`, removed with everything in it
/// when this is dropped.
#[derive(Debug)]
pub struct Scratch {
    dir: PathBuf,
}

impl Scratch {
    /// Creates the folder, readable by the owner only.
    pub fn new(files_dir: &Path) -> Result<Self, PackageError> {
        let root = incoming(files_dir);
        let dir = root.join(files::random_name().map_err(|_| PackageError::Internal)?);
        let made = std::fs::create_dir_all(&root).and_then(|()| {
            let mut builder = std::fs::DirBuilder::new();
            #[cfg(unix)]
            std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
            builder.create(&dir)
        });
        made.map_err(|e| {
            eprintln!("files folder {}: {e}", files_dir.display());
            PackageError::Invalid(format!(
                "Could not write to the files folder {}.",
                files_dir.display()
            ))
        })?;
        Ok(Self { dir })
    }

    pub fn path(&self) -> &Path {
        &self.dir
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        if let Err(e) = std::fs::remove_dir_all(&self.dir)
            && e.kind() != std::io::ErrorKind::NotFound
        {
            eprintln!("could not remove {}: {e}", self.dir.display());
        }
        if let Some(root) = self.dir.parent() {
            tidy(root);
        }
    }
}

/// Removes the `incoming` folder `root` when nothing is in it any more, so
/// the files folder holds only evidence files between packages. Fails
/// without harm while another package is being received.
pub(super) fn tidy(root: &Path) {
    let _ = std::fs::remove_dir(root);
}

/// Removes everything a stopped or crashed RFWT left in `incoming`. Call it
/// once at start, before requests are served.
pub fn clear(files_dir: &Path) {
    let root = incoming(files_dir);
    let Ok(entries) = std::fs::read_dir(&root) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        // Never follow a link out of the folder.
        let removed = match entry.file_type() {
            Ok(kind) if kind.is_dir() => std::fs::remove_dir_all(&path),
            _ => std::fs::remove_file(&path),
        };
        if let Err(e) = removed {
            eprintln!("could not remove {}: {e}", path.display());
        }
    }
    tidy(&root);
}
