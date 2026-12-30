//! Local workspaces: RFWT running on one person's machine (for example a
//! Kali laptop on an engagement that forbids servers), with everything in one
//! folder and the listener locked to loopback.
//!
//! Server mode is untouched by this module: it only applies when the binary
//! is started with `init` or `open`. See `docs/offline-field-mode-design.md`.

use std::{
    fmt,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
};

/// Name of the settings file inside a workspace folder.
pub const CONFIG_FILE: &str = "workspace.toml";
/// Port used when `init` is not given one.
pub const DEFAULT_PORT: u16 = 3000;

/// What a local workspace is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// The PM's master copy: engagements are set up and reviewed here.
    Hub,
    /// A pentester's copy of one engagement, created from an issue package.
    Field,
}

impl Mode {
    pub fn key(self) -> &'static str {
        match self {
            Mode::Hub => "hub",
            Mode::Field => "field",
        }
    }

    pub fn from_key(key: &str) -> Option<Self> {
        match key {
            "hub" => Some(Mode::Hub),
            "field" => Some(Mode::Field),
            _ => None,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct WorkspaceError(pub String);

impl fmt::Display for WorkspaceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for WorkspaceError {}

fn err<T>(msg: impl Into<String>) -> Result<T, WorkspaceError> {
    Err(WorkspaceError(msg.into()))
}

/// An opened local workspace. All paths are absolute, so where the binary is
/// started from never matters.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Workspace {
    pub dir: PathBuf,
    pub mode: Mode,
    pub port: u16,
}

impl Workspace {
    pub fn database_file(&self) -> PathBuf {
        self.dir.join("rfwt.db")
    }

    pub fn files_dir(&self) -> PathBuf {
        self.dir.join("files")
    }

    /// Always loopback: a local workspace is never reachable from the network.
    pub fn listen_addr(&self) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), self.port)
    }

    /// Creates a new workspace folder (or adopts an empty existing one).
    /// Creates the folder and its settings. A field workspace also needs its
    /// engagement imported from an issue package (see `init --from`).
    pub fn init(dir: &Path, mode: Mode, port: u16) -> Result<Self, WorkspaceError> {
        if port == 0 {
            return err("Choose a fixed port (1-65535).");
        }
        if dir.exists() {
            let mut entries = std::fs::read_dir(dir)
                .map_err(|e| WorkspaceError(format!("Cannot read {}: {e}", dir.display())))?;
            if entries.next().is_some() {
                return err(format!(
                    "{} is not empty. Choose a new folder for the workspace.",
                    dir.display()
                ));
            }
        }
        std::fs::create_dir_all(dir)
            .map_err(|e| WorkspaceError(format!("Cannot create {}: {e}", dir.display())))?;
        restrict_permissions(dir)?;
        let dir = canonical(dir)?;
        let ws = Workspace { dir, mode, port };
        std::fs::write(ws.dir.join(CONFIG_FILE), render_config(&ws))
            .map_err(|e| WorkspaceError(format!("Cannot write {CONFIG_FILE}: {e}")))?;
        Ok(ws)
    }

    /// Opens an existing workspace folder.
    pub fn load(dir: &Path) -> Result<Self, WorkspaceError> {
        let config = dir.join(CONFIG_FILE);
        let text = std::fs::read_to_string(&config).map_err(|_| {
            WorkspaceError(format!(
                "{} is not an RFWT workspace (no {CONFIG_FILE}). Create one with `rfwt-server init {}`.",
                dir.display(),
                dir.display()
            ))
        })?;
        let (mode, port) = parse_config(&text)?;
        Ok(Workspace {
            dir: canonical(dir)?,
            mode,
            port,
        })
    }

    /// Records a new mode in the settings file: a workspace started empty
    /// becomes a field copy when a handoff file is opened in it.
    pub fn set_mode(&self, mode: Mode) -> Result<(), WorkspaceError> {
        let changed = Workspace {
            mode,
            ..self.clone()
        };
        std::fs::write(self.dir.join(CONFIG_FILE), render_config(&changed))
            .map_err(|e| WorkspaceError(format!("Cannot write {CONFIG_FILE}: {e}")))
    }

    /// Records another port in the settings file and returns the workspace
    /// with it, for a machine where the first one is taken.
    pub fn with_port(&self, port: u16) -> Result<Self, WorkspaceError> {
        if port == 0 {
            return err("Choose a fixed port (1-65535).");
        }
        let changed = Workspace {
            port,
            ..self.clone()
        };
        std::fs::write(self.dir.join(CONFIG_FILE), render_config(&changed))
            .map_err(|e| WorkspaceError(format!("Cannot write {CONFIG_FILE}: {e}")))?;
        Ok(changed)
    }

    /// The same workspace reachable from outside its network namespace: for a
    /// container, whose port mapping is what keeps it on the host's loopback.
    pub fn container_listen_addr(&self) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), self.port)
    }

    /// A warning if other users on this machine can read the workspace.
    pub fn permission_warning(&self) -> Option<String> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&self.dir).ok()?.permissions().mode();
            (mode & 0o077 != 0).then(|| {
                format!(
                    "warning: {} is readable by other users (mode {:o}). Run: chmod 700 {}",
                    self.dir.display(),
                    mode & 0o777,
                    self.dir.display()
                )
            })
        }
        #[cfg(not(unix))]
        {
            None
        }
    }
}

fn canonical(dir: &Path) -> Result<PathBuf, WorkspaceError> {
    dir.canonicalize()
        .map(plain)
        .map_err(|e| WorkspaceError(format!("Cannot open {}: {e}", dir.display())))
}

/// On Windows, `canonicalize` returns verbatim paths (`\\?\C:\...`). They work,
/// but read badly in messages and some tools reject them, so a drive-letter
/// path drops the prefix. UNC shares and long paths keep it.
fn plain(path: PathBuf) -> PathBuf {
    if cfg!(windows)
        && let Some(rest) = path.to_str().and_then(|p| p.strip_prefix(r"\\?\"))
        && rest.as_bytes().get(1) == Some(&b':')
        && rest.len() < 260
    {
        return PathBuf::from(rest);
    }
    path
}

fn restrict_permissions(dir: &Path) -> Result<(), WorkspaceError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| WorkspaceError(format!("Cannot restrict {}: {e}", dir.display())))?;
    }
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

fn render_config(ws: &Workspace) -> String {
    format!(
        "# RFWT local workspace. Keep this folder on an encrypted disk.\n\
         mode = \"{}\"\n\
         port = {}\n",
        ws.mode.key(),
        ws.port
    )
}

/// Reads the small `key = value` subset of TOML that [`render_config`] writes.
fn parse_config(text: &str) -> Result<(Mode, u16), WorkspaceError> {
    let (mut mode, mut port) = (None, None);
    for (n, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            return err(format!(
                "{CONFIG_FILE} line {}: expected key = value",
                n + 1
            ));
        };
        let value = value.trim();
        match key.trim() {
            "mode" => {
                let v = value.trim_matches('"');
                mode = Some(Mode::from_key(v).ok_or_else(|| {
                    WorkspaceError(format!("{CONFIG_FILE}: unknown mode \"{v}\""))
                })?);
            }
            "port" => {
                port = Some(
                    value
                        .parse::<u16>()
                        .ok()
                        .filter(|p| *p != 0)
                        .ok_or_else(|| {
                            WorkspaceError(format!("{CONFIG_FILE}: invalid port {value}"))
                        })?,
                );
            }
            other => return err(format!("{CONFIG_FILE}: unknown setting \"{other}\"")),
        }
    }
    match (mode, port) {
        (Some(m), Some(p)) => Ok((m, p)),
        _ => err(format!("{CONFIG_FILE}: mode and port are required")),
    }
}

/// Refuses to start a local workspace when `LEPTOS_SITE_ADDR` asks for a
/// non-loopback address, so nobody believes they exposed it on purpose (or
/// does so by accident on a client network). The workspace always listens on
/// loopback regardless.
pub fn check_listen_override(value: Option<&str>) -> Result<(), WorkspaceError> {
    let Some(value) = value.map(str::trim).filter(|v| !v.is_empty()) else {
        return Ok(());
    };
    match value.parse::<SocketAddr>() {
        Ok(addr) if addr.ip().is_loopback() => Ok(()),
        _ => err(format!(
            "LEPTOS_SITE_ADDR={value} is not allowed for a local workspace: it only listens on \
             127.0.0.1. Unset it, or set the port with `init --port`."
        )),
    }
}

/// What `wipe` did: the paths it overwrote and removed, and anything left in
/// the folder because RFWT did not put it there.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct WipeReport {
    pub removed: Vec<PathBuf>,
    pub kept: Vec<PathBuf>,
}

impl Workspace {
    /// Whether this entry of the workspace folder is one RFWT writes: the
    /// settings, the database with its WAL, journal and pre-migration
    /// backups, and the evidence files.
    fn owns(name: &str) -> bool {
        name == CONFIG_FILE || name == "files" || name.starts_with("rfwt.db")
    }

    /// True while something (normally `rfwt-server open`) listens on this
    /// workspace's port, so its database must not be removed underneath it.
    pub fn in_use(&self) -> bool {
        std::net::TcpListener::bind(self.listen_addr()).is_err()
    }

    /// Overwrites every file RFWT put in the workspace with zeros, removes
    /// them, and removes the folder if nothing else is left in it. Files
    /// RFWT did not create are left alone and listed in the report.
    ///
    /// Overwriting is best effort: on SSDs and journaling or copy-on-write
    /// file systems old blocks can survive it. Full-disk encryption is what
    /// protects them.
    pub fn wipe(self) -> Result<WipeReport, WorkspaceError> {
        let io = |what: &str, path: &Path, e: std::io::Error| {
            WorkspaceError(format!("Cannot {what} {}: {e}", path.display()))
        };
        let mut report = WipeReport::default();
        let entries = std::fs::read_dir(&self.dir).map_err(|e| io("read", &self.dir, e))?;
        let mut owned = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|e| io("read", &self.dir, e))?;
            let path = entry.path();
            if entry.file_name().to_str().is_some_and(Self::owns) {
                owned.push(path);
            } else {
                report.kept.push(path);
            }
        }
        // The settings last: until they are gone the folder is still
        // recognisable as a workspace, so an interrupted wipe can be rerun.
        owned.sort_by_key(|p| p.file_name().is_some_and(|n| n == CONFIG_FILE));
        for path in owned {
            shred(&path, &mut report.removed).map_err(|e| io("wipe", &path, e))?;
        }
        report.kept.sort();
        if report.kept.is_empty() {
            std::fs::remove_dir(&self.dir).map_err(|e| io("remove", &self.dir, e))?;
            report.removed.push(self.dir);
        }
        Ok(report)
    }
}

/// Zero-fills and removes a file, or a folder's files depth first. Links
/// are removed, never followed.
fn shred(path: &Path, removed: &mut Vec<PathBuf>) -> std::io::Result<()> {
    use std::io::Write;

    let meta = std::fs::symlink_metadata(path)?;
    if meta.is_dir() {
        for entry in std::fs::read_dir(path)? {
            shred(&entry?.path(), removed)?;
        }
        std::fs::remove_dir(path)?;
    } else {
        if meta.is_file() && meta.len() > 0 {
            let mut file = std::fs::OpenOptions::new().write(true).open(path)?;
            let zeros = vec![0u8; 1 << 20];
            let mut left = meta.len();
            while left > 0 {
                let n = left.min(zeros.len() as u64) as usize;
                file.write_all(&zeros[..n])?;
                left -= n as u64;
            }
            file.sync_all()?;
        }
        std::fs::remove_file(path)?;
    }
    removed.push(path.to_owned());
    Ok(())
}

/// Reasons not to wipe this workspace yet, in plain words; empty when it is
/// safe. A field workspace is safe once every engagement in it sent its
/// final return. A hub holds the PM's master copy and is never "safe".
pub async fn wipe_blockers(
    pool: &sqlx::SqlitePool,
    mode: Mode,
) -> Result<Vec<String>, sqlx::Error> {
    if mode == Mode::Hub {
        return Ok(vec![
            "This is a PM workspace (hub): it holds the master copy of its engagements. \
             Export what you need to keep first."
                .to_owned(),
        ]);
    }
    let open: Vec<(String, Option<String>)> = sqlx::query_as(
        "SELECT name, handoff_state FROM engagements
         WHERE deleted_at IS NULL AND handoff_state IS NOT 'returned'
         ORDER BY id",
    )
    .fetch_all(pool)
    .await?;
    Ok(open
        .into_iter()
        .map(|(name, _)| {
            format!(
                "\"{name}\" has no final return yet. Make one (Handoff page, \"Final return\") \
                 and check that the PM imported it."
            )
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "rfwt-ws-{label}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn a_workspace_can_become_a_field_copy() {
        let dir = std::env::temp_dir().join(format!("rfwt-ws-mode-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let ws = Workspace::init(&dir, Mode::Hub, 3105).unwrap();
        ws.set_mode(Mode::Field).unwrap();
        let again = Workspace::load(&dir).unwrap();
        assert_eq!((again.mode, again.port), (Mode::Field, 3105));
        let moved = again.with_port(3106).unwrap();
        assert_eq!(Workspace::load(&dir).unwrap(), moved);
        assert_eq!((moved.mode, moved.port), (Mode::Field, 3106));
        assert!(moved.with_port(0).is_err());
        assert!(again.listen_addr().ip().is_loopback());
        assert!(!again.container_listen_addr().ip().is_loopback());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn init_then_load_round_trips_with_absolute_paths() {
        let dir = temp("roundtrip");
        let ws = Workspace::init(&dir, Mode::Hub, 3100).unwrap();
        assert!(ws.dir.is_absolute());
        assert_eq!(Workspace::load(&dir).unwrap(), ws);
        assert_eq!(ws.database_file(), ws.dir.join("rfwt.db"));
        assert!(ws.listen_addr().ip().is_loopback());
        assert_eq!(ws.listen_addr().port(), 3100);
        #[cfg(unix)]
        assert_eq!(ws.permission_warning(), None);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn init_refuses_non_empty_folders() {
        let dir = temp("refuse");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("rfwt.db"), b"x").unwrap();
        assert!(Workspace::init(&dir, Mode::Hub, 3000).is_err());
        assert!(Workspace::init(&dir, Mode::Field, 3000).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn field_mode_round_trips() {
        let dir = temp("field");
        let ws = Workspace::init(&dir, Mode::Field, 3001).unwrap();
        assert_eq!(Workspace::load(&dir).unwrap(), ws);
        assert_eq!(ws.mode, Mode::Field);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn load_rejects_folders_that_are_not_workspaces() {
        let dir = temp("notws");
        std::fs::create_dir_all(&dir).unwrap();
        assert!(
            Workspace::load(&dir)
                .unwrap_err()
                .0
                .contains("not an RFWT workspace")
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn wipe_removes_only_what_rfwt_wrote() {
        let dir = temp("wipe");
        let ws = Workspace::init(&dir, Mode::Field, 3002).unwrap();
        std::fs::write(ws.database_file(), b"client secrets").unwrap();
        std::fs::write(ws.dir.join("rfwt.db-wal"), b"wal").unwrap();
        std::fs::write(ws.dir.join("rfwt.db.before-0017.bak"), b"old").unwrap();
        std::fs::create_dir_all(ws.files_dir().join("ab")).unwrap();
        std::fs::write(ws.files_dir().join("ab").join("shot"), vec![7u8; 3 << 20]).unwrap();
        std::fs::write(ws.dir.join("notes.txt"), b"mine").unwrap();

        let report = ws.clone().wipe().unwrap();
        assert_eq!(report.kept, vec![ws.dir.join("notes.txt")]);
        assert!(report.removed.contains(&ws.database_file()));
        assert!(report.removed.contains(&ws.files_dir()));
        assert_eq!(
            report.removed.last(),
            Some(&ws.dir.join(CONFIG_FILE)),
            "settings go last"
        );
        let left: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(left, vec![std::ffi::OsString::from("notes.txt")]);

        // Nothing foreign left: the folder goes too.
        std::fs::remove_file(dir.join("notes.txt")).unwrap();
        let ws = Workspace::init(&dir, Mode::Field, 3002).unwrap();
        std::fs::write(ws.database_file(), b"x").unwrap();
        let report = ws.wipe().unwrap();
        assert!(report.kept.is_empty());
        assert!(!dir.exists());
    }

    #[cfg(unix)]
    #[test]
    fn wipe_does_not_follow_links() {
        let dir = temp("wipe-link");
        let outside = temp("wipe-outside");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("keep"), b"untouched").unwrap();
        let ws = Workspace::init(&dir, Mode::Field, 3003).unwrap();
        std::fs::create_dir_all(ws.files_dir()).unwrap();
        std::os::unix::fs::symlink(outside.join("keep"), ws.files_dir().join("link")).unwrap();
        std::os::unix::fs::symlink(&outside, ws.files_dir().join("dirlink")).unwrap();
        ws.wipe().unwrap();
        assert_eq!(std::fs::read(outside.join("keep")).unwrap(), b"untouched");
        assert!(!dir.exists());
        std::fs::remove_dir_all(&outside).unwrap();
    }

    #[tokio::test]
    async fn wipe_waits_for_the_final_return() {
        let dir = temp("wipe-check");
        std::fs::create_dir_all(&dir).unwrap();
        let pool = rfwt_app::backend::connect_file(&dir.join("rfwt.db"))
            .await
            .unwrap();
        assert_eq!(
            wipe_blockers(&pool, Mode::Field).await.unwrap(),
            Vec::<String>::new()
        );
        assert_eq!(wipe_blockers(&pool, Mode::Hub).await.unwrap().len(), 1);
        sqlx::query(
            "INSERT INTO engagements (name, client, kind, starts_on, ends_on, status, managed_by,
                                      handoff_state)
             VALUES ('Acme', 'Acme', 'web', '2026-01-01', '2026-01-02', 'active', 'pm',
                     'issued')",
        )
        .execute(&pool)
        .await
        .unwrap();
        let blockers = wipe_blockers(&pool, Mode::Field).await.unwrap();
        assert_eq!(blockers.len(), 1);
        assert!(blockers[0].contains("\"Acme\" has no final return"));
        sqlx::query("UPDATE engagements SET handoff_state = 'returned'")
            .execute(&pool)
            .await
            .unwrap();
        assert!(wipe_blockers(&pool, Mode::Field).await.unwrap().is_empty());
        pool.close().await;
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn config_parsing() {
        assert_eq!(
            parse_config("# c\nmode = \"hub\"\nport = 3000\n"),
            Ok((Mode::Hub, 3000))
        );
        assert!(parse_config("mode = \"hub\"\n").is_err());
        assert!(parse_config("mode = \"cloud\"\nport = 1\n").is_err());
        assert!(parse_config("mode = \"hub\"\nport = 0\n").is_err());
        assert!(parse_config("mode = \"hub\"\nport = 1\nbind = \"0.0.0.0\"\n").is_err());
    }

    #[test]
    fn only_loopback_listen_overrides_are_accepted() {
        assert!(check_listen_override(None).is_ok());
        assert!(check_listen_override(Some("")).is_ok());
        assert!(check_listen_override(Some("127.0.0.1:3000")).is_ok());
        assert!(check_listen_override(Some("[::1]:3000")).is_ok());
        assert!(check_listen_override(Some("0.0.0.0:3000")).is_err());
        assert!(check_listen_override(Some("192.168.1.5:3000")).is_err());
        assert!(check_listen_override(Some("[::]:3000")).is_err());
        assert!(check_listen_override(Some("garbage")).is_err());
    }
}
