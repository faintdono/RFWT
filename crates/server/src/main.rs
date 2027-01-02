// The router's page views are monomorphized here too (see lib.rs).
#![recursion_limit = "256"]

use std::{
    io::{BufRead, IsTerminal, Write},
    path::{Path, PathBuf},
};

use leptos::prelude::get_configuration;
use rfwt_app::backend::{AppState, auth::bootstrap_admin, connect, connect_file};
use rfwt_server::workspace::{self, DEFAULT_PORT, Mode, Workspace};

const USAGE: &str = "\
RFWT

Server (shared or cloud deployment; settings from environment variables,
see docs/deployment.md):
    rfwt-server                    start the server
    rfwt-server --seed-example     add the example engagement and exit
    rfwt-server backup <new-dir> [--workspace <dir>]
                                   copy the database and evidence files
    rfwt-server restore <backup-dir> [--workspace <dir>]
                                   put a backup where no database exists yet

Plug and play (one machine, everything in one folder, set up in the browser):
    rfwt-server local [<dir>] [--port N] [--no-browser]
                                   open the workspace in <dir>, creating it
                                   first if needed. Without <dir>: the folder
                                   rfwt-data next to this program. Shows a
                                   one-time setup code for the first-run page.
                                   --port is remembered for the next start.
    rfwt-server local /data --container
                                   the same inside a container; publish the
                                   port on 127.0.0.1 only (docs/deployment.md)
    rfwt-server                    with a folder rfwt-data next to this
                                   program: the same as `local`

Local workspace (one machine, loopback only, everything in one folder):
    rfwt-server init <dir> [--port N]     create a workspace (PM hub)
    rfwt-server init <dir> --from <issue.rfwtpkg> [--as <username>] [--port N]
                                          create a pentester's field workspace
                                          from the PM's issue package
    rfwt-server open <dir> [--no-browser] start it and open the browser
    rfwt-server wipe <dir> [--force]      overwrite and delete a workspace's
                                          database and evidence when the
                                          engagement is over (stop it first)

Checks:
    rfwt-server verify [<dir>]     recompute the hash chains of the activity logs
                                   and of the server log of a workspace, or of
                                   RFWT_DATABASE_URL, and check every redacted
                                   copy of a screenshot against its original
                                   (read-only)

Sealing RFWT's own secrets (optional hardening; docs/deployment.md):
    rfwt-server secrets keygen <file>
                                   write a new random key file that only its
                                   owner can read, for RFWT_SECRETS_KEY_FILE
    rfwt-server secrets status [--workspace <dir>]
                                   say whether the stored secrets are sealed
    rfwt-server secrets rekey --new-key-file <file> [--workspace <dir>]
    rfwt-server secrets rekey --new-passphrase [--workspace <dir>]
                                   seal them with a new key or passphrase
    rfwt-server secrets unseal [--delete-credentials] [--workspace <dir>]
                                   store them plain again. Stored credentials
                                   are kept only sealed: with any stored this
                                   stops, unless --delete-credentials says to
                                   delete them
    rfwt-server secrets discard [--workspace <dir>]
                                   the key is lost: delete the sealed secrets
                                   so RFWT starts again (asks to confirm)
        Sealing is turned on by starting RFWT with RFWT_SECRETS_KEY_FILE or
        RFWT_SECRETS_PASSPHRASE set. rekey and unseal take the current key
        from the same two settings; stop RFWT first. A new passphrase is
        asked on the terminal, or read as one line from standard input.
        Without --workspace, uses RFWT_DATABASE_URL like the server does.

Packages (encrypted, signed engagement snapshots to carry between machines):
    rfwt-server package make <engagement> --kind issue|return|final
                             [--for <username>] [--passphrase] [--all-files]
                             [--workspace <dir>] [-o <file>]
        A return is encrypted to the PM's RFWT. An issue --for a person gets a
        generated handoff code the first time, and is encrypted to that
        person's field copy afterwards. --passphrase asks for one instead.
        Evidence files the receiver already has are left out; --all-files
        includes them (after the receiver reported one missing).
        <engagement> is its number or UUID. Without --workspace, uses
        RFWT_DATABASE_URL and RFWT_FILES_DIR like the server does.
        The file is written in pieces, through a fixed buffer, when the RFWT
        it is for reads that (it says so in every file it sends) or when the
        evidence files come to more than about 480 MB; otherwise in the older
        form that every RFWT reads. Nobody chooses. One package carries up
        to 64 GB of evidence files.
    rfwt-server package inspect <file> [--workspace <dir>]
        check a package's signature and contents, every evidence file
        included, without unpacking anything; with --workspace, also whether
        that workspace could accept it (nothing is imported)
    rfwt-server package import <file> [--workspace <dir>]
        import a return (on the PM's RFWT) or a newer issue package (on a
        field workspace); the first package from another RFWT asks you to
        confirm its fingerprint. A package written in pieces is read through
        a fixed buffer: its evidence files are unpacked into the workspace's
        files folder (folder `incoming`), checked, and only then imported;
        the disk needs room for them

    A code or passphrase, when a file has one, is asked on the terminal, or
    read as one line from standard input when that is not a terminal.

Templates (checklists and the finding library as one text file; docs/templates.md):
    rfwt-server templates export <file> [--checklists] [--library] [--workspace <dir>]
        write every checklist and library entry to <file>, replacing it;
        --checklists or --library alone writes only those
    rfwt-server templates import <file> [--take-file | --keep-both] [--preview]
                                 [--workspace <dir>]
        say for each item whether it is new, the same or different here,
        then add what is new. Items that differ are left as they are, unless
        --take-file replaces them with the file's or --keep-both adds the
        file's next to them. --preview stops before changing anything.
        Without --workspace, uses RFWT_DATABASE_URL like the server does.
";

fn env_or(name: &str, default: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| default.to_owned())
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("-h" | "--help" | "help") => {
            print!("{USAGE}");
            Ok(())
        }
        Some("local") => exit_on_error(local(&args[1..]).await),
        // A portable copy: the program with its data folder beside it.
        None if portable_dir().is_some_and(|dir| dir.is_dir()) => exit_on_error(local(&[]).await),
        Some("init") => exit_on_error(init(&args[1..]).await),
        Some("open") => exit_on_error(open(&args[1..]).await),
        Some("verify") => exit_on_error(verify(&args[1..]).await),
        Some("backup") => exit_on_error(backup(&args[1..]).await),
        Some("restore") => exit_on_error(restore(&args[1..])),
        Some("wipe") => exit_on_error(wipe(&args[1..]).await),
        Some("package") => exit_on_error(package(&args[1..]).await),
        Some("secrets") => exit_on_error(secrets(&args[1..]).await),
        Some("templates") => exit_on_error(templates(&args[1..]).await),
        // Also through exit_on_error: a server that refuses to start (a sealed
        // database without its key, for one) says why in a sentence.
        _ => exit_on_error(serve(&args).await),
    }
}

/// Local commands print a plain message instead of `main`'s debug output.
fn exit_on_error(
    result: Result<(), Box<dyn std::error::Error>>,
) -> Result<(), Box<dyn std::error::Error>> {
    if let Err(e) = result {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
    Ok(())
}

/// Server mode: unchanged from before local workspaces existed.
async fn serve(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    // Reads [[workspace.metadata.leptos]] from Cargo.toml (or LEPTOS_* env vars in production).
    let conf = get_configuration(None)?;
    let leptos_options = conf.leptos_options;
    let addr = leptos_options.site_addr;

    let pool = connect(&env_or("RFWT_DATABASE_URL", "sqlite://rfwt.db")).await?;
    if let (Ok(username), Ok(password)) = (
        std::env::var("RFWT_ADMIN_USERNAME"),
        std::env::var("RFWT_ADMIN_PASSWORD"),
    ) && bootstrap_admin(&pool, &username, password)
        .await
        .map_err(|e| format!("could not create the first administrator: {e}"))?
    {
        println!("created administrator {username}");
    }

    print_sealing(&pool).await;

    let seed_only = args.iter().any(|a| a == "--seed-example");
    let seed_on_start = matches!(
        std::env::var("RFWT_SEED_EXAMPLE").ok().as_deref(),
        Some("1" | "true" | "yes")
    );
    if seed_only || seed_on_start {
        match rfwt_app::backend::example::seed_example_for_first_admin(&pool).await {
            Ok(Some(id)) => println!(
                "seeded example engagement '{}' (id {id})",
                rfwt_app::backend::example::EXAMPLE_ENGAGEMENT_NAME
            ),
            Ok(None) => println!(
                "example engagement '{}' already exists",
                rfwt_app::backend::example::EXAMPLE_ENGAGEMENT_NAME
            ),
            Err(e) => return Err(format!("could not seed example engagement: {e:?}").into()),
        }
        if seed_only {
            return Ok(());
        }
    }

    let app = AppState {
        pool,
        files_dir: PathBuf::from(env_or("RFWT_FILES_DIR", "data/files")),
    };
    clear_incoming(&app).await;
    let router = rfwt_server::router(leptos_options, app);

    let listener = tokio::net::TcpListener::bind(&addr).await?;
    println!("listening on http://{addr}");
    axum::serve(listener, router.into_make_service()).await?;
    Ok(())
}

/// Removes what an RFWT that stopped in the middle of a package left behind:
/// uploads, unpacked files, and evidence files of an import that was never
/// committed. A problem here is reported and does not stop the start.
async fn clear_incoming(app: &AppState) {
    if let Err(e) = rfwt_app::backend::package::import::recover(&app.pool, &app.files_dir).await {
        eprintln!("could not clean up after an unfinished package import: {e}");
    }
}

/// The workspace folder: the first argument that is not a flag (or a flag's value).
fn dir_arg(args: &[String]) -> Result<&Path, Box<dyn std::error::Error>> {
    let mut skip_next = false;
    for a in args {
        if skip_next {
            skip_next = false;
        } else if a == "--port" {
            skip_next = true;
        } else if !a.starts_with("--") {
            return Ok(Path::new(a));
        }
    }
    Err(format!("missing workspace folder\n\n{USAGE}").into())
}

fn flag_value<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1))
        .map(String::as_str)
}

/// `init <dir> [--port N] [--mode hub]`, or
/// `init <dir> --from <issue package> [--as <username>] [--port N]`.
async fn init(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let dir = dir_arg(args)?;
    let port = match flag_value(args, "--port") {
        Some(p) => p.parse().map_err(|_| format!("invalid port {p}"))?,
        None => DEFAULT_PORT,
    };
    if let Some(file) = flag_value(args, "--from") {
        return init_field(dir, port, file, flag_value(args, "--as")).await;
    }
    let mode = match flag_value(args, "--mode") {
        Some(m) => Mode::from_key(m).ok_or_else(|| format!("unknown mode {m}"))?,
        None => Mode::Hub,
    };
    if mode == Mode::Field {
        return Err("a field workspace is created from the PM's issue package: \
                    rfwt-server init <dir> --from <file>"
            .into());
    }
    let ws = Workspace::init(dir, mode, port)?;
    println!(
        "created {} workspace in {}\nstart it with: rfwt-server open {}",
        ws.mode.key(),
        ws.dir.display(),
        ws.dir.display()
    );
    Ok(())
}

/// A pentester's workspace from an issue package: checks the package, asks
/// the tester to confirm the PM's fingerprint, imports it and sets the
/// account password. The folder is removed again if anything fails.
async fn init_field(
    dir: &Path,
    port: u16,
    file: &str,
    username: Option<&str>,
) -> Result<(), Box<dyn std::error::Error>> {
    // The folder is made first: the evidence files of a package written in
    // pieces are unpacked inside it, on the disk they will stay on. It is
    // removed again if the file is refused or the person says no.
    let typed = read_passphrase(false)?;
    let ws = Workspace::init(dir, Mode::Field, port)?;
    let result = init_field_in(&ws, file, &typed, username).await;
    if let Err(e) = result {
        let _ = std::fs::remove_dir_all(&ws.dir);
        return Err(e);
    }
    println!(
        "created field workspace in {}\nstart it with: rfwt-server open {}",
        ws.dir.display(),
        ws.dir.display()
    );
    Ok(())
}

/// The work of [`init_field`] inside the new, still empty workspace folder.
async fn init_field_in(
    ws: &Workspace,
    file: &str,
    typed: &str,
    username: Option<&str>,
) -> Result<(), Box<dyn std::error::Error>> {
    use rfwt_app::backend::package;

    std::fs::metadata(file).map_err(|e| format!("{file}: {e}"))?;
    // A handoff code is accepted however it was typed.
    let pkg = package::open_file_typed(Path::new(file), typed, &ws.files_dir())?;
    print_manifest(&pkg.id, &pkg.manifest);
    // Opened with the PM's generated code: the code says who sent the file
    // and who it is for, so there is no fingerprint to compare.
    let handed_to = pkg.handoff().map(|(_, for_user)| for_user.to_owned());
    let choices = package::import::pentesters(&pkg);
    let username = match (username, choices.as_slice()) {
        (Some(u), _) => u.to_owned(),
        (None, _) if handed_to.is_some() => handed_to.clone().unwrap_or_default(),
        (None, [only]) => only.clone(),
        (None, []) => {
            return Err(
                "this engagement has no pentester; ask the PM to add you and issue \
                        it again"
                    .into(),
            );
        }
        (None, _) => {
            return Err(format!(
                "several pentesters are on this engagement; choose with --as ({})",
                choices.join(", ")
            )
            .into());
        }
    };

    let interactive = std::io::stdin().is_terminal();
    let confirmed = if handed_to.is_some() {
        println!("\nThe handoff code matched: this file comes from the PM who gave it to you.");
        false
    } else if interactive {
        println!(
            "\nAsk the PM to read you the fingerprint of their RFWT (shown on the engagement's \
             Handoff page). It must be:\n\n    {}\n",
            group4(&pkg.manifest.signer.instance_id)
        );
        let answer = prompt("Does it match? [y/N] ")?;
        if !matches!(answer.trim(), "y" | "Y" | "yes") {
            return Err("not created: the package may not come from your PM".into());
        }
        true
    } else {
        eprintln!(
            "warning: fingerprint not confirmed (no terminal); compare {} with the PM",
            pkg.manifest.signer.instance_id
        );
        false
    };

    let pool = connect_file(&ws.database_file()).await?;
    let done =
        package::import::import_issue(&pool, &ws.files_dir(), &pkg, &username, confirmed).await?;
    println!(
        "Imported \"{}\" for {}.",
        pkg.manifest.engagement_name, done.username
    );
    if interactive {
        set_field_password(&pool, done.user_id, &done.username).await?;
    }
    pool.close().await;
    Ok(())
}

/// Asks for the field account's password until a valid one is given.
async fn set_field_password(
    pool: &sqlx::SqlitePool,
    user_id: i64,
    username: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    println!("Choose the password for {username} on this machine.");
    loop {
        let password = prompt_hidden("Password (12+ characters): ")?;
        if prompt_hidden("Repeat password: ")? != password {
            eprintln!("Passwords do not match.");
            continue;
        }
        match rfwt_app::backend::auth::activate_local_account(pool, user_id, password).await {
            Ok(()) => return Ok(()),
            Err(rfwt_app::backend::AppError::Invalid(msg)) => eprintln!("{msg}"),
            Err(e) => return Err(e.to_string().into()),
        }
    }
}

/// The data folder of a portable copy: `rfwt-data` next to the program.
fn portable_dir() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let exe = exe.canonicalize().unwrap_or(exe);
    Some(exe.parent()?.join("rfwt-data"))
}

/// `local [<dir>] [--port N] [--container] [--no-browser]`: opens a
/// workspace, creating it first if the folder is new or empty. A workspace
/// with no account yet is set up in the browser (see `rfwt_server::setup`).
async fn local(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let container = args.iter().any(|a| a == "--container");
    let dir = match dir_arg(args) {
        Ok(dir) => dir.to_path_buf(),
        Err(_) => portable_dir().ok_or("cannot tell which folder this program is in")?,
    };
    let port: Option<u16> = match flag_value(args, "--port") {
        Some(p) => Some(p.parse().map_err(|_| format!("invalid port {p}"))?),
        None => None,
    };
    let ws = if dir.join(workspace::CONFIG_FILE).is_file() {
        let ws = Workspace::load(&dir)?;
        // `--port` on an existing workspace moves it, and it stays moved.
        match port {
            Some(port) if port != ws.port => ws.with_port(port)?,
            _ => ws,
        }
    } else {
        let ws = Workspace::init(&dir, Mode::Hub, port.unwrap_or(DEFAULT_PORT))?;
        println!("created a workspace in {}", ws.dir.display());
        ws
    };
    run_workspace(
        ws,
        Run {
            browser: !container && !args.iter().any(|a| a == "--no-browser"),
            container,
            setup_in_browser: true,
        },
    )
    .await
}

/// `open <dir> [--no-browser]`
async fn open(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let ws = Workspace::load(dir_arg(args)?)?;
    run_workspace(
        ws,
        Run {
            browser: !args.iter().any(|a| a == "--no-browser"),
            container: false,
            setup_in_browser: false,
        },
    )
    .await
}

/// How a local workspace is started.
struct Run {
    /// Open the default browser on the workspace.
    browser: bool,
    /// Inside a container: listen on every address of the container, because
    /// its loopback is not reachable from the host. The port mapping keeps
    /// the workspace on the host's loopback.
    container: bool,
    /// A workspace with no account is set up on a page, not on the terminal.
    setup_in_browser: bool,
}

async fn run_workspace(ws: Workspace, run: Run) -> Result<(), Box<dyn std::error::Error>> {
    // The server image sets LEPTOS_SITE_ADDR for server mode; a local
    // workspace in a container ignores it and uses its own port.
    if !run.container {
        workspace::check_listen_override(std::env::var("LEPTOS_SITE_ADDR").ok().as_deref())?;
    }
    if let Some(warning) = ws.permission_warning() {
        eprintln!("{warning}");
    }

    let mut leptos_options = get_configuration(None)?.leptos_options;
    let listen = if run.container {
        ws.container_listen_addr()
    } else {
        ws.listen_addr()
    };
    leptos_options.site_addr = listen;
    let pkg = Path::new(&*leptos_options.site_root).join(&*leptos_options.site_pkg_dir);
    if !pkg.is_dir() && !rfwt_server::has_embedded_site() {
        return Err(format!(
            "site files not found at {}. Use a release binary that embeds them, \
             or set LEPTOS_SITE_ROOT to the built site folder.",
            pkg.display()
        )
        .into());
    }

    let pool = connect_file(&ws.database_file()).await?;
    print_sealing(&pool).await;
    let (users,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM users")
        .fetch_one(&pool)
        .await?;
    let mut setup = None;
    if users == 0 {
        if run.setup_in_browser {
            setup = Some(rfwt_server::setup::Setup::new(ws.clone())?);
        } else {
            create_first_user(&pool).await?;
        }
    } else if let Some((id, username)) = rfwt_app::backend::auth::account_without_password(&pool)
        .await
        .map_err(|e| e.to_string())?
    {
        if !std::io::stdin().is_terminal() {
            return Err(format!(
                "{username} has no password yet: run `open` in a terminal once to set it"
            )
            .into());
        }
        set_field_password(&pool, id, &username).await?;
    }

    let app = AppState {
        pool,
        files_dir: ws.files_dir(),
    };
    clear_incoming(&app).await;
    let router = rfwt_server::router_with_setup(leptos_options, app, setup.clone());
    let listener = tokio::net::TcpListener::bind(listen).await.map_err(|e| {
        if e.kind() == std::io::ErrorKind::AddrInUse {
            format!(
                "port {} is in use by another program. Stop it, or use another port: \
                 rfwt-server local {} --port {}",
                ws.port,
                ws.dir.display(),
                ws.port.saturating_add(1)
            )
        } else {
            format!("cannot listen on {listen}: {e}")
        }
    })?;
    let addr = listener.local_addr()?;
    // Belt and braces: never serve a local workspace off loopback, except
    // inside a container, where only the port mapping can keep it there.
    if !run.container && !addr.ip().is_loopback() {
        return Err(format!("refusing to serve a local workspace on {addr}").into());
    }
    // In a container the address inside it is not the one to browse to.
    let url = format!("http://127.0.0.1:{}/", addr.port());
    println!("{} workspace {}", ws.mode.key(), ws.dir.display());
    if run.container {
        println!(
            "listening inside the container on {addr}. Publish the port on this machine only \
             (-p 127.0.0.1:{port}:{port}), then browse to {url}",
            port = addr.port()
        );
    } else {
        println!("listening on {url} (this machine only); stop with Ctrl-C");
    }
    let first_page = match &setup {
        Some(setup) => {
            let code = setup.code();
            println!("\nFirst run. Setup code: {code}\nOpen {url}setup and enter it.\n");
            format!("{url}setup?code={code}")
        }
        None => url,
    };
    if run.browser {
        open_browser(&first_page);
    }
    axum::serve(listener, router.into_make_service()).await?;
    Ok(())
}

/// `wipe <dir> [--force]`: overwrite and delete a local workspace once its
/// work is with the PM. Refuses while the workspace is running, and without
/// `--force` while an engagement in it has no final return (or for a hub).
/// Always asks for the folder name on the terminal.
async fn wipe(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let ws = Workspace::load(dir_arg(args)?)?;
    let force = args.iter().any(|a| a == "--force");
    if ws.in_use() {
        return Err(format!(
            "port {} is in use: stop `rfwt-server open` for this workspace first",
            ws.port
        )
        .into());
    }
    // Wiping reads no secret, so a sealed workspace is wiped without its key.
    let pool = rfwt_app::backend::connect_with(
        sqlx::sqlite::SqliteConnectOptions::new().filename(ws.database_file()),
        rfwt_app::backend::SecretsKey::Maintenance,
    )
    .await?;
    let blockers = workspace::wipe_blockers(&pool, ws.mode).await?;
    let summary: Vec<(String, i64, i64)> = sqlx::query_as(
        "SELECT e.name,
                (SELECT COUNT(*) FROM findings f WHERE f.engagement_id = e.id),
                (SELECT COUNT(*) FROM evidence v WHERE v.engagement_id = e.id)
         FROM engagements e WHERE e.deleted_at IS NULL ORDER BY e.id",
    )
    .fetch_all(&pool)
    .await?;
    pool.close().await;

    println!("{} workspace {}", ws.mode.key(), ws.dir.display());
    for (name, findings, evidence) in &summary {
        println!("  \"{name}\": {findings} findings, {evidence} evidence items");
    }
    if !blockers.is_empty() {
        for b in &blockers {
            eprintln!("  - {b}");
        }
        if !force {
            return Err(
                "not wiped. Add --force to wipe anyway; the data cannot be recovered".into(),
            );
        }
        eprintln!("--force: wiping anyway.");
    }
    if !std::io::stdin().is_terminal() {
        return Err("wipe asks for confirmation, so run it in a terminal".into());
    }
    let name = ws
        .dir
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    println!(
        "This overwrites and deletes the database, its backups and every evidence file \
         in this folder. It cannot be undone."
    );
    if prompt(&format!("Type the folder name ({name}) to wipe it: "))?.trim() != name {
        return Err("not wiped".into());
    }
    let dir = ws.dir.clone();
    let report = ws.wipe()?;
    println!(
        "Wiped {} ({} paths removed).",
        dir.display(),
        report.removed.len()
    );
    if !report.kept.is_empty() {
        println!("Left in place (not created by RFWT):");
        for path in &report.kept {
            println!("  {}", path.display());
        }
    }
    println!(
        "Overwriting cannot reach every copy on SSDs or journaling file systems; \
         full-disk encryption is what protects the deleted data. Delete package \
         files (.rfwtpkg) you made or received separately."
    );
    Ok(())
}

/// `verify [<dir>]`: read-only check of every activity hash chain, of the
/// server log's chain, and of every redacted copy of a screenshot against its
/// original and its boxes. Exits with status 1 if any chain is broken. A copy
/// that does not hold is listed and does not change the status: copies made
/// before the server made them itself were drawn by a browser, and many of
/// those differ from the original by colour handling alone.
/// The database file and files folder that `backup` and `restore` work on.
fn data_paths(args: &[String]) -> Result<(PathBuf, PathBuf), Box<dyn std::error::Error>> {
    if let Some(dir) = flag_value(args, "--workspace") {
        let ws = Workspace::load(Path::new(dir))?;
        return Ok((ws.database_file(), ws.files_dir()));
    }
    let url = env_or("RFWT_DATABASE_URL", "sqlite://rfwt.db");
    let path = url
        .strip_prefix("sqlite://")
        .or_else(|| url.strip_prefix("sqlite:"))
        .unwrap_or(&url);
    let path = path.split('?').next().unwrap_or(path);
    Ok((
        PathBuf::from(path),
        PathBuf::from(env_or("RFWT_FILES_DIR", "data/files")),
    ))
}

/// The folder named on the command line, skipping `--workspace <dir>`.
fn backup_dir(args: &[String]) -> Result<PathBuf, Box<dyn std::error::Error>> {
    let mut rest = args.iter();
    while let Some(a) = rest.next() {
        if a == "--workspace" {
            rest.next();
        } else if !a.starts_with("--") {
            return Ok(PathBuf::from(a));
        }
    }
    Err(format!("missing backup folder\n\n{USAGE}").into())
}

/// Creates `dir` for this user only: a backup holds everything the server does.
fn private_dir(dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new().mode(0o700).create(dir)
    }
    // Windows has no mode bits: the folder takes its parent's permissions.
    #[cfg(not(unix))]
    std::fs::create_dir(dir)
}

fn copy_files(from: &Path, to: &Path) -> Result<usize, Box<dyn std::error::Error>> {
    private_dir(to)?;
    if !from.is_dir() {
        return Ok(0);
    }
    let mut copied = 0;
    for entry in std::fs::read_dir(from)? {
        let entry = entry?;
        if entry.file_type()?.is_file() {
            std::fs::copy(entry.path(), to.join(entry.file_name()))?;
            copied += 1;
        }
    }
    Ok(copied)
}

/// `backup <new-dir>`: safe while the server runs. The database is copied first,
/// so every file it refers to is already on disk when the files are copied.
async fn backup(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    use sqlx::sqlite::SqliteConnectOptions;

    let (database, files) = data_paths(args)?;
    let dir = backup_dir(args)?;
    if !database.is_file() {
        return Err(format!("no database at {}", database.display()).into());
    }
    private_dir(&dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    let target = dir.join("rfwt.db");
    let target = target
        .to_str()
        .ok_or("the folder name is not valid UTF-8")?;
    let pool =
        sqlx::SqlitePool::connect_with(SqliteConnectOptions::new().filename(&database)).await?;
    sqlx::query("VACUUM INTO ?")
        .bind(target)
        .execute(&pool)
        .await?;
    pool.close().await;
    let copied = copy_files(&files, &dir.join("files"))?;
    println!(
        "backed up the database and {copied} files to {}\nIt is not encrypted: protect it like the server.",
        dir.display()
    );
    Ok(())
}

/// `restore <backup-dir>`: never overwrites. Move the old data away first.
fn restore(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let (database, files) = data_paths(args)?;
    let dir = backup_dir(args)?;
    let source = dir.join("rfwt.db");
    if !source.is_file() {
        return Err(format!("{} is not a backup folder", dir.display()).into());
    }
    let occupied = |p: &Path| p.is_dir() && p.read_dir().is_ok_and(|mut d| d.next().is_some());
    let sidecar = |suffix: &str| PathBuf::from(format!("{}{suffix}", database.display()));
    if database.exists() || sidecar("-wal").exists() || occupied(&files) {
        return Err(format!(
            "{} or {} already holds data. Stop the server and move them away first.",
            database.display(),
            files.display()
        )
        .into());
    }
    std::fs::copy(&source, &database)?;
    if files.is_dir() {
        std::fs::remove_dir(&files)?;
    }
    let copied = copy_files(&dir.join("files"), &files)?;
    println!("restored the database and {copied} files. Check with: rfwt-server verify");
    Ok(())
}

async fn verify(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    use sqlx::sqlite::SqliteConnectOptions;
    use std::str::FromStr;

    let (options, files_dir) = match args.iter().find(|a| !a.starts_with("--")) {
        Some(dir) => {
            let ws = Workspace::load(Path::new(dir))?;
            (
                SqliteConnectOptions::new().filename(ws.database_file()),
                ws.files_dir(),
            )
        }
        None => (
            SqliteConnectOptions::from_str(&env_or("RFWT_DATABASE_URL", "sqlite://rfwt.db"))?,
            PathBuf::from(env_or("RFWT_FILES_DIR", "data/files")),
        ),
    };
    let options = options.read_only(true);
    let pool = sqlx::SqlitePool::connect_with(options).await?;
    let instance: Option<(String,)> = sqlx::query_as("SELECT id FROM instance")
        .fetch_optional(&pool)
        .await
        .map_err(|_| "this database predates hash chains: start RFWT once to upgrade it")?;
    if let Some((id,)) = instance {
        println!("this instance: {id}");
    }
    let reports = rfwt_app::backend::activity::verify(&pool)
        .await
        .map_err(|e| e.to_string())?;
    let mut broken = 0;
    for r in &reports {
        let head = r
            .head
            .as_ref()
            .map(|(l, h)| format!("head #{l} {}", &h[..16.min(h.len())]))
            .unwrap_or_default();
        let instance = if r.instance_id.is_empty() {
            "(unsealed)"
        } else {
            &r.instance_id
        };
        match &r.problem {
            None => println!(
                "ok      engagement {} \"{}\", instance {instance}: {} entries, {head}",
                r.engagement_id, r.engagement_name, r.entries
            ),
            Some(p) => {
                broken += 1;
                println!(
                    "BROKEN  engagement {} \"{}\", instance {instance}: {p}",
                    r.engagement_id, r.engagement_name
                );
            }
        }
    }
    // The server log: one chain for this RFWT itself.
    let has_server_log: Option<(i64,)> =
        sqlx::query_as("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'server_log'")
            .fetch_optional(&pool)
            .await?;
    let mut checked = reports.len();
    if has_server_log.is_some() {
        checked += 1;
        let log = rfwt_app::backend::server_log::verify(&pool)
            .await
            .map_err(|e| e.to_string())?;
        match &log.problem {
            None => println!(
                "ok      server log: {} entries, {}",
                log.entries,
                log.head
                    .as_ref()
                    .map(|(l, h)| format!("head #{l} {}", &h[..16.min(h.len())]))
                    .unwrap_or_default()
            ),
            Some(p) => {
                broken += 1;
                println!("BROKEN  server log (accounts, API tokens, secrets): {p}");
            }
        }
    } else {
        println!("        server log: this database predates it; start RFWT once to upgrade it");
    }
    println!("{checked} chains checked, {broken} broken");
    // A database from before redacted copies has nothing to check.
    if let Ok(copies) = rfwt_app::backend::redaction::verify_copies(&pool, &files_dir).await {
        let mut failed = 0;
        for c in &copies {
            if let Some(p) = &c.problem {
                failed += 1;
                println!(
                    "CHECK   engagement {}, redacted copy of screenshot {} \"{}\": {p}",
                    c.engagement_id, c.evidence_id, c.title
                );
            }
        }
        println!(
            "{} redacted copies of screenshots checked, {failed} are not their original with the boxes painted",
            copies.len()
        );
        if failed > 0 {
            println!(
                "A listed copy is still shown in place of its original. Open the screenshot, \
                 look at the copy, and redact it again to replace it with one the server makes."
            );
        }
    }
    if broken > 0 {
        std::process::exit(1);
    }
    Ok(())
}

/// One line at start when the stored secrets are sealed; nothing otherwise.
async fn print_sealing(pool: &sqlx::SqlitePool) {
    if let Ok(Some(sealing)) = rfwt_app::backend::seal::status(pool).await {
        println!(
            "secrets: sealed since {} (key from {})",
            sealing.since, sealing.setting
        );
    }
}

/// `secrets keygen|status|rekey|unseal`: optional sealing of RFWT's own
/// secrets (see `rfwt_app::backend::seal`).
async fn secrets(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    use rfwt_app::backend::{SecretsKey, connect_with, seal};
    use sqlx::sqlite::SqliteConnectOptions;

    const USE: &str = "usage: secrets keygen <file> | status | rekey --new-key-file <file> | \
                       rekey --new-passphrase | unseal [--delete-credentials] | discard \
                       (see rfwt-server help)";
    let command = args.first().map(String::as_str);
    if command == Some("keygen") {
        let [_, file] = args else {
            return Err("usage: secrets keygen <file>".into());
        };
        let path = Path::new(file);
        let key = seal::new_key_text()?;
        // Never overwrites: replacing a key in use would lock the secrets.
        let mut out = create_private(path)?;
        out.write_all(key.as_bytes())?;
        out.write_all(b"\n")?;
        out.sync_all()?;
        println!(
            "Wrote a new key to {}. Only your account can read it.\n\
             Keep a copy somewhere safe and apart from the database and its backups: without \
             it RFWT will not start once the secrets are sealed.\n\
             To seal the secrets, start RFWT with {}={}",
            path.display(),
            seal::KEY_FILE_SETTING,
            path.display()
        );
        return Ok(());
    }
    if !matches!(command, Some("status" | "rekey" | "unseal" | "discard")) {
        return Err(USE.into());
    }

    let (database, _) = data_paths(args)?;
    if !database.is_file() {
        return Err(format!("no database at {}", database.display()).into());
    }
    if command == Some("status") {
        let pool = sqlx::SqlitePool::connect_with(
            SqliteConnectOptions::new()
                .filename(&database)
                .read_only(true),
        )
        .await?;
        // A database from before sealing existed has no such table.
        match seal::status(&pool).await {
            Ok(Some(sealing)) => println!(
                "sealed since {} (key from {})",
                sealing.since, sealing.setting
            ),
            _ => println!("not sealed"),
        }
        return Ok(());
    }

    if command == Some("discard") {
        if !std::io::stdin().is_terminal() {
            return Err("discard asks for confirmation, so run it in a terminal".into());
        }
        println!(
            "This is for a lost secrets key. It deletes the sealed secrets, which cannot be \
             opened without the key:\n  \
             - two-step sign-in is turned off for everyone who had it; they set it up again\n  \
             - this RFWT gets a new identity, so field copies must be handed off again\n  \
             - handoff codes that were not used yet stop working\n  \
             - the credentials stored on the Credentials pages are deleted\n\
             Evidence, findings, accounts and passwords are not touched. It cannot be undone. \
             Stop RFWT first, and if you still have the key, use it instead."
        );
        if prompt("Type discard to go on: ")?.trim() != "discard" {
            return Err("nothing was changed".into());
        }
        let pool = connect_with(
            SqliteConnectOptions::new().filename(&database),
            SecretsKey::Maintenance,
        )
        .await?;
        match seal::discard(&pool).await {
            Ok(d) => println!(
                "Discarded the sealed secrets: two-step sign-in turned off for {} people, {} \
                 handoffs forgotten, {} stored credentials deleted{}. The secrets are not \
                 sealed now; start RFWT without {} and {}, or with a new key to seal again.",
                d.two_step,
                d.handoffs,
                d.credentials,
                if d.identity {
                    ", and this RFWT gets a new identity at its next start"
                } else {
                    ""
                },
                seal::KEY_FILE_SETTING,
                seal::PASSPHRASE_SETTING
            ),
            Err(seal::SealError::NotSealed) => println!("Not sealed: nothing to do."),
            Err(e) => return Err(e.into()),
        }
        pool.close().await;
        return Ok(());
    }

    let missing = || {
        format!(
            "set {} or {} to the current key",
            seal::KEY_FILE_SETTING,
            seal::PASSPHRASE_SETTING
        )
    };
    let current = seal::KeySource::from_env()?.ok_or_else(missing)?;
    // Opened without the start-up check: these commands check the key
    // themselves and must not seal a plain database on the way.
    let pool = connect_with(
        SqliteConnectOptions::new().filename(&database),
        SecretsKey::Maintenance,
    )
    .await?;
    let done = match command {
        // Stored credentials are never written plain. Without the flag,
        // unseal stops when there are any and says how many.
        Some("unseal") => {
            let unsealed = if args.iter().any(|a| a == "--delete-credentials") {
                seal::unseal_deleting_credentials(&pool, &current).await
            } else {
                seal::unseal(&pool, &current).await.map(|n| (n, 0))
            };
            match unsealed {
                Ok((n, deleted)) => format!(
                    "Unsealed {n} stored secrets: they are stored plain again.{} Start RFWT \
                     without {} and {}.",
                    if deleted > 0 {
                        format!(
                            " Deleted {deleted} stored credentials, which are kept only \
                             sealed; each engagement's activity log says so."
                        )
                    } else {
                        String::new()
                    },
                    seal::KEY_FILE_SETTING,
                    seal::PASSPHRASE_SETTING
                ),
                Err(seal::SealError::NotSealed) => "Not sealed: nothing to do.".to_owned(),
                Err(e) => return Err(e.into()),
            }
        }
        _ => {
            let (new, setting) = match flag_value(args, "--new-key-file") {
                Some(file) => (
                    seal::KeySource::from_key_file(Path::new(file))?,
                    seal::KEY_FILE_SETTING,
                ),
                None if args.iter().any(|a| a == "--new-passphrase") => (
                    seal::KeySource::passphrase(read_passphrase(true)?),
                    seal::PASSPHRASE_SETTING,
                ),
                None => return Err(USE.into()),
            };
            let n = seal::change_key(&pool, &current, &new).await?;
            format!(
                "Sealed {n} stored secrets with the new key. Start RFWT with {setting} set to \
                 it; the old key no longer opens them."
            )
        }
    };
    pool.close().await;
    println!("{done}");
    Ok(())
}

/// `package make|inspect`.
async fn package(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    use rfwt_app::backend::package::{self, KdfParams, Kind, collect, history};

    let workspace = flag_value(args, "--workspace")
        .map(|d| Workspace::load(Path::new(d)))
        .transpose()?;
    let positional: Vec<&String> = {
        let mut out = Vec::new();
        let mut it = args.iter().skip(1);
        while let Some(a) = it.next() {
            if matches!(a.as_str(), "--workspace" | "--kind" | "-o" | "--for") {
                it.next();
            } else if !a.starts_with('-') {
                out.push(a);
            }
        }
        out
    };

    match args.first().map(String::as_str) {
        Some("make") => {
            let [engagement] = positional[..] else {
                return Err("usage: package make <engagement> --kind issue|return|final".into());
            };
            let kind = match flag_value(args, "--kind") {
                Some("issue") => Kind::Issue,
                Some("return") => Kind::Return,
                Some("final") => Kind::Final,
                _ => return Err("--kind must be issue, return or final".into()),
            };
            let (pool, files_dir) = match &workspace {
                Some(ws) => (connect_file(&ws.database_file()).await?, ws.files_dir()),
                None => (
                    connect(&env_or("RFWT_DATABASE_URL", "sqlite://rfwt.db")).await?,
                    PathBuf::from(env_or("RFWT_FILES_DIR", "data/files")),
                ),
            };
            let found: Option<(i64, String)> = sqlx::query_as(
                "SELECT id, name FROM engagements WHERE CAST(id AS TEXT) = ? OR uuid = ?",
            )
            .bind(engagement)
            .bind(engagement)
            .fetch_optional(&pool)
            .await?;
            let Some((engagement_id, name)) = found else {
                return Err(format!("no engagement {engagement}").into());
            };
            println!(
                "Engagement {engagement_id} \"{name}\", {} package.",
                kind.key()
            );
            let out = match flag_value(args, "-o") {
                Some(path) => PathBuf::from(path),
                None => {
                    let (stamp,): (String,) =
                        sqlx::query_as("SELECT strftime('%Y%m%d-%H%M%S', 'now')")
                            .fetch_one(&pool)
                            .await?;
                    PathBuf::from(format!(
                        "rfwt-{engagement_id}-{}-{stamp}.{}",
                        kind.key(),
                        package::EXTENSION
                    ))
                }
            };
            // Claimed before the package is recorded, so a bad path costs nothing.
            let mut file = create_private(&out)?;
            // How the file is locked. A return goes to the PM's key. An issue
            // `--for` a person uses a generated code the first time and that
            // person's key afterwards. `--passphrase` asks for one instead.
            let ask = args.iter().any(|a| a == "--passphrase");
            let for_user: Option<(i64, bool)> = match flag_value(args, "--for") {
                Some(username) if kind == Kind::Issue => {
                    let (id,): (i64,) =
                        sqlx::query_as("SELECT id FROM users WHERE username = ? COLLATE NOCASE")
                            .bind(username)
                            .fetch_optional(&pool)
                            .await?
                            .ok_or_else(|| format!("no user {username}"))?;
                    let mut conn = pool.acquire().await?;
                    let answered = package::pairing::peer_key(&mut conn, engagement_id, id)
                        .await?
                        .is_some();
                    Some((id, answered))
                }
                Some(_) => return Err("--for is for issue packages".into()),
                None => None,
            };
            let (passphrase, code);
            let (lock, advice) = match (kind, for_user) {
                (Kind::Issue, Some((user_id, true))) if !ask => (
                    collect::Lock::Person { user_id },
                    "Only that person's field copy can open this file.".to_owned(),
                ),
                (Kind::Issue, Some((user_id, _))) if !ask => {
                    code = package::pairing::new_code()?;
                    (
                        collect::Lock::Handoff {
                            code: &code,
                            params: KdfParams::RECOMMENDED,
                            user_id,
                        },
                        format!(
                            "Handoff code: {code}\nTell them this code by voice or in person; \
                             they type it once."
                        ),
                    )
                }
                (Kind::Return | Kind::Final, _) if !ask => (
                    collect::Lock::Manager,
                    "Only the PM's RFWT can open this file.".to_owned(),
                ),
                _ => {
                    passphrase = read_passphrase(true)?;
                    (
                        collect::Lock::Passphrase {
                            passphrase: &passphrase,
                            params: KdfParams::RECOMMENDED,
                        },
                        "Send the passphrase separately from the file, and have the receiver \
                         compare the signer fingerprint with you by phone or in person."
                            .to_owned(),
                    )
                }
            };
            // The evidence files of a package written in pieces are read,
            // checked and encrypted as the file is written, through one
            // buffer. A file that fails leaves no package file behind.
            let (id, manifest, len) = async {
                let all_files = args.iter().any(|a| a == "--all-files");
                let prepared =
                    collect::prepare(&pool, &files_dir, engagement_id, kind, lock, all_files)
                        .await?;
                let made = (
                    prepared.id().to_owned(),
                    prepared.manifest().clone(),
                    prepared.file_len(),
                );
                let mut writer = std::io::BufWriter::with_capacity(1024 * 1024, &mut file);
                prepared.write_to(&mut writer)?;
                writer.flush()?;
                drop(writer);
                file.sync_all()?;
                Ok::<_, Box<dyn std::error::Error>>(made)
            }
            .await
            .inspect_err(|_| {
                let _ = std::fs::remove_file(&out);
            })?;
            println!("Wrote {} ({len} bytes).", out.display());
            print_manifest(&id, &manifest);
            println!("{advice}");
            Ok(())
        }
        Some("inspect") => {
            let [file] = positional[..] else {
                return Err("usage: package inspect <file> [--workspace <dir>]".into());
            };
            let key_pool = match &workspace {
                Some(ws) => Some(connect_file(&ws.database_file()).await?),
                None => None,
            };
            // Every evidence file is read and checked, and none is kept.
            let opened = open_package(Path::new(file), key_pool.as_ref(), None).await?;
            print_manifest(&opened.id, &opened.manifest);
            let c = &opened.contents;
            let carried = c
                .evidence
                .iter()
                .filter(|v| matches!(v.kind.as_str(), "screenshot" | "file"))
                .map(|v| v.sha256.as_str())
                .chain(
                    c.redactions
                        .iter()
                        .filter(|r| r.image.is_some())
                        .map(|r| r.redacted_sha256.as_str()),
                )
                .filter(|sha| !opened.manifest.omitted.iter().any(|o| o == sha))
                .collect::<std::collections::BTreeSet<_>>()
                .len();
            println!(
                "contents:     {} findings, {} evidence ({} files), {} checklist items, \
                 {} log entries, {} activity entries, {} templates",
                c.findings.len(),
                c.evidence.len(),
                carried,
                c.checklist.len(),
                c.oplog.len(),
                c.activity.len(),
                c.library.len()
            );
            if let Some(ws) = &workspace {
                // Opened as `open` does (a new workspace gets its database and
                // identity); the check itself only reads.
                let pool = connect_file(&ws.database_file()).await?;
                let mut conn = pool.acquire().await?;
                let report = history::check(&mut conn, &opened).await?;
                match &report.signer {
                    history::SignerStatus::New => println!(
                        "signer:       NEW to this workspace; confirm the fingerprint with the sender"
                    ),
                    history::SignerStatus::Known { label, confirmed } => println!(
                        "signer:       known as \"{label}\"{}",
                        if *confirmed {
                            ", confirmed"
                        } else {
                            ", NOT confirmed"
                        }
                    ),
                }
                match report.engagement_id {
                    Some(id) => println!("engagement:   {id} in this workspace"),
                    None => println!("engagement:   not in this workspace yet"),
                }
                for w in &report.warnings {
                    println!("warning:      {w}");
                }
                println!("history:      consistent with this workspace");
            }
            Ok(())
        }
        Some("import") => {
            let [file] = positional[..] else {
                return Err("usage: package import <file> [--workspace <dir>]".into());
            };
            let (pool, files_dir) = match &workspace {
                Some(ws) => (connect_file(&ws.database_file()).await?, ws.files_dir()),
                None => (
                    connect(&env_or("RFWT_DATABASE_URL", "sqlite://rfwt.db")).await?,
                    PathBuf::from(env_or("RFWT_FILES_DIR", "data/files")),
                ),
            };
            let opened = open_package(Path::new(file), Some(&pool), Some(&files_dir)).await?;
            print_manifest(&opened.id, &opened.manifest);
            let applied = match package::import::apply(&pool, &files_dir, &opened, false).await {
                Err(package::PackageError::Unconfirmed(id)) => {
                    if !std::io::stdin().is_terminal() {
                        return Err(format!(
                            "first package from {id}: run this in a terminal to confirm its \
                             fingerprint"
                        )
                        .into());
                    }
                    println!(
                        "\nFirst package from this RFWT. Ask the sender to read you their \
                         fingerprint (shown on the engagement's Handoff page). It must be:\n\n    {}\n",
                        group4(&id)
                    );
                    let answer = prompt("Does it match? [y/N] ")?;
                    if !matches!(answer.trim(), "y" | "Y" | "yes") {
                        return Err("not imported".into());
                    }
                    package::import::apply(&pool, &files_dir, &opened, true).await?
                }
                other => other?,
            };
            println!(
                "Imported {} package #{} into engagement {}: {}",
                applied.kind.key(),
                applied.seq,
                applied.engagement_id,
                applied.changes
            );
            for w in &applied.changes.warnings {
                println!("warning: {w}");
            }
            Ok(())
        }
        _ => Err("usage: package make|inspect|import (see rfwt-server help)".into()),
    }
}

/// `templates export|import`: checklists and the finding library as one
/// text file (docs/templates.md).
async fn templates(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    use rfwt_app::{
        backend::{
            server_log::Actor,
            template_bundle::{self, Choice, Pick},
        },
        templates_api::{ItemState, PreviewItem},
    };

    const USAGE_EXPORT: &str =
        "usage: templates export <file> [--checklists] [--library] [--workspace <dir>]";
    const USAGE_IMPORT: &str = "usage: templates import <file> [--take-file | --keep-both] \
                                [--preview] [--workspace <dir>]";
    let command = args.first().map(String::as_str);
    let usage = match command {
        Some("export") => USAGE_EXPORT,
        Some("import") => USAGE_IMPORT,
        _ => return Err("usage: templates export|import (see rfwt-server help)".into()),
    };
    let mut flags = Vec::new();
    let mut positional = Vec::new();
    let mut rest = args.iter().skip(1);
    while let Some(a) = rest.next() {
        if a == "--workspace" {
            rest.next();
        } else if a.starts_with("--") {
            flags.push(a.as_str());
        } else {
            positional.push(a);
        }
    }
    let [file] = positional[..] else {
        return Err(usage.into());
    };
    let known: &[&str] = if command == Some("export") {
        &["--checklists", "--library"]
    } else {
        &["--take-file", "--keep-both", "--preview"]
    };
    if let Some(unknown) = flags.iter().find(|f| !known.contains(f)) {
        return Err(format!("unknown option {unknown}\n{usage}").into());
    }
    let has = |flag: &str| flags.contains(&flag);
    let pool = match flag_value(args, "--workspace") {
        Some(dir) => connect_file(&Workspace::load(Path::new(dir))?.database_file()).await?,
        None => connect(&env_or("RFWT_DATABASE_URL", "sqlite://rfwt.db")).await?,
    };

    if command == Some("export") {
        // Neither option means both.
        let both = !has("--checklists") && !has("--library");
        let pick = |wanted: bool| {
            if wanted || both {
                Pick::All
            } else {
                Pick::None
            }
        };
        let text = template_bundle::export(
            &pool,
            &pick(has("--checklists")),
            &pick(has("--library")),
            Actor::CommandLine,
        )
        .await
        .map_err(|e| e.to_string())?;
        pool.close().await;
        std::fs::write(file, &text).map_err(|e| format!("{file}: {e}"))?;
        let bundle = template_bundle::parse(&text).map_err(|e| e.to_string())?;
        println!(
            "Wrote {file}: {} checklists, {} library entries.",
            bundle.checklists.len(),
            bundle.library.len()
        );
        return Ok(());
    }

    let choice = match (has("--take-file"), has("--keep-both")) {
        (true, true) => return Err("choose one of --take-file and --keep-both".into()),
        (true, false) => Choice::TakeFile,
        (false, true) => Choice::KeepBoth,
        (false, false) => Choice::KeepMine,
    };
    // Read no more than a bundle may be, whatever the file is.
    let size = std::fs::metadata(file)
        .map_err(|e| format!("{file}: {e}"))?
        .len();
    if size > template_bundle::MAX_BUNDLE_BYTES as u64 {
        return Err(format!(
            "{file} is larger than {} MB, the most a template bundle can be",
            template_bundle::MAX_BUNDLE_BYTES / (1024 * 1024)
        )
        .into());
    }
    let bytes = std::fs::read(file).map_err(|e| format!("{file}: {e}"))?;
    let text = String::from_utf8(bytes).map_err(|_| format!("{file} is not UTF-8 text"))?;
    let bundle = template_bundle::parse(&text).map_err(|e| format!("{file}: {e}"))?;
    let preview = template_bundle::preview(&pool, &bundle)
        .await
        .map_err(|e| e.to_string())?;
    println!(
        "Bundle made {} by RFWT {}.",
        printable(&preview.created_at),
        printable(&preview.rfwt_version)
    );
    let list = |heading: &str, items: &[PreviewItem]| {
        println!("{heading}: {}", items.len());
        for item in items {
            let state = match item.state {
                ItemState::New => "new".to_owned(),
                ItemState::Identical => "the same here".to_owned(),
                ItemState::Different => format!("different: {}", item.differs.join(", ")),
            };
            println!("  {}: {state}", printable(&item.name));
        }
    };
    list("Checklists", &preview.checklists);
    list("Library entries", &preview.library);
    if has("--preview") {
        pool.close().await;
        println!("Nothing was changed (--preview).");
        return Ok(());
    }
    let done = template_bundle::apply(&pool, &bundle, choice, Actor::CommandLine)
        .await
        .map_err(|e| e.to_string())?;
    pool.close().await;
    println!("Imported. Checklists: {}.", done.checklists.sentence());
    println!("Library entries: {}.", done.library.sentence());
    if done.checklists.kept + done.library.kept > 0 && choice == Choice::KeepMine {
        println!(
            "Items that differ were left as they are. Run again with --take-file to replace \
             them with the file's, or --keep-both to add the file's next to them."
        );
    }
    Ok(())
}

/// Text from a file, safe to print: control characters (a terminal's escape
/// sequences among them) become "?".
fn printable(text: &str) -> String {
    text.chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
}

fn print_manifest(id: &str, m: &rfwt_app::backend::package::Manifest) {
    println!("package:      {id}");
    println!(
        "engagement:   \"{}\" ({})",
        m.engagement_name, m.engagement_uuid
    );
    println!("kind:         {}, #{}", m.kind.key(), m.seq);
    if let Some(parent) = &m.parent_id {
        println!("follows:      {parent}");
    }
    println!("signer:       {}", group4(&m.signer.instance_id));
    println!("created:      {} by RFWT {}", m.created_at, m.app_version);
}

/// "0a1b2c3d..." as "0a1b 2c3d ...", easier to read aloud.
fn group4(s: &str) -> String {
    s.as_bytes()
        .chunks(4)
        .map(|c| String::from_utf8_lossy(c).into_owned())
        .collect::<Vec<_>>()
        .join(" ")
}

/// Terminal: hidden prompt (twice when choosing one). Otherwise one line of stdin.
/// Opens a package file: with this RFWT's key when the file is encrypted to
/// it, otherwise with the code or passphrase asked on the terminal.
///
/// With `files_dir` the evidence files of a package written in pieces are
/// unpacked into that workspace's files folder and checked, ready to import;
/// without it every file is checked and none is kept. Either way the package
/// is read through a fixed buffer.
async fn open_package(
    file: &Path,
    pool: Option<&sqlx::SqlitePool>,
    files_dir: Option<&Path>,
) -> Result<rfwt_app::backend::package::Opened, Box<dyn std::error::Error>> {
    use rfwt_app::backend::package::{self, Unlock, crypto::Mode};
    std::fs::metadata(file).map_err(|e| format!("{}: {e}", file.display()))?;
    match package::file_mode(file)? {
        Mode::Key => {
            let pool = pool.ok_or(
                "this file is encrypted to an RFWT's key: name that RFWT with --workspace <dir>",
            )?;
            let mut conn = pool.acquire().await?;
            let key = package::collect::signing_key(&mut conn).await?;
            Ok(match files_dir {
                Some(dir) => package::open_file(file, Unlock::Key(&key), dir)?,
                None => package::check_file(file, Unlock::Key(&key))?,
            })
        }
        Mode::Passphrase => {
            // A handoff code is accepted however it was typed.
            let typed = read_passphrase(false)?;
            Ok(match files_dir {
                Some(dir) => package::open_file_typed(file, &typed, dir)?,
                None => package::check_file_typed(file, &typed)?,
            })
        }
    }
}

fn read_passphrase(choose: bool) -> Result<String, Box<dyn std::error::Error>> {
    if !std::io::stdin().is_terminal() {
        let mut line = String::new();
        std::io::stdin().lock().read_line(&mut line)?;
        return Ok(line.trim_end_matches(['\r', '\n']).to_owned());
    }
    if !choose {
        return Ok(prompt_hidden("Passphrase: ")?);
    }
    loop {
        let p = prompt_hidden("Choose a passphrase (12+ characters): ")?;
        if p.chars().count() < rfwt_app::backend::package::crypto::MIN_PASSPHRASE {
            eprintln!("Too short.");
            continue;
        }
        if prompt_hidden("Repeat passphrase: ")? == p {
            return Ok(p);
        }
        eprintln!("Passphrases do not match.");
    }
}

/// Refuses to overwrite; readable by the owner only.
fn create_private(path: &Path) -> Result<std::fs::File, Box<dyn std::error::Error>> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    Ok(options
        .open(path)
        .map_err(|e| format!("{}: {e}", path.display()))?)
}

/// First start of a workspace: ask for the account on the terminal, so the
/// password never lands in an environment variable or shell history.
async fn create_first_user(pool: &sqlx::SqlitePool) -> Result<(), Box<dyn std::error::Error>> {
    if !std::io::stdin().is_terminal() {
        return Err(
            "this workspace has no account yet: run `open` in a terminal once to create it".into(),
        );
    }
    println!("New workspace: create your account.");
    let username = prompt("Username: ")?;
    loop {
        let password = prompt_hidden("Password (12+ characters): ")?;
        if prompt_hidden("Repeat password: ")? != password {
            eprintln!("Passwords do not match.");
            continue;
        }
        match bootstrap_admin(pool, &username, password).await {
            Ok(_) => {
                println!("Account {username} created.");
                return Ok(());
            }
            // Bad username or weak password: say why and ask again.
            Err(rfwt_app::backend::AppError::Invalid(msg)) => eprintln!("{msg}"),
            Err(e) => return Err(e.to_string().into()),
        }
    }
}

fn prompt(label: &str) -> std::io::Result<String> {
    print!("{label}");
    std::io::stdout().flush()?;
    let mut line = String::new();
    std::io::stdin().lock().read_line(&mut line)?;
    Ok(line.trim_end_matches(['\r', '\n']).to_owned())
}

/// Reads a line with echo off on a terminal (Linux, macOS and the Windows
/// console), or a plain line when input is piped.
fn prompt_hidden(label: &str) -> std::io::Result<String> {
    if !std::io::stdin().is_terminal() {
        return prompt(label);
    }
    rpassword::prompt_password(label)
}

/// Best effort; the URL is printed either way.
fn open_browser(url: &str) {
    // Windows: `explorer <url>` opens the default browser without a console
    // window and without `cmd`'s quoting rules.
    let opener = if cfg!(target_os = "macos") {
        "open"
    } else if cfg!(windows) {
        "explorer.exe"
    } else {
        "xdg-open"
    };
    let _ = std::process::Command::new(opener)
        .arg(url)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn();
}
