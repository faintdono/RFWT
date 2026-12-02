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

Local workspace (one machine, loopback only, everything in one folder):
    rfwt-server init <dir> [--port N]     create a workspace (PM hub)
    rfwt-server open <dir> [--no-browser] start it and open the browser

Checks:
    rfwt-server verify [<dir>]     recompute the activity log hash chains of a
                                   workspace, or of RFWT_DATABASE_URL (read-only)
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
        Some("init") => exit_on_error(init(&args[1..])),
        Some("open") => exit_on_error(open(&args[1..]).await),
        Some("verify") => exit_on_error(verify(&args[1..]).await),
        _ => serve(&args).await,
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
    let router = rfwt_server::router(leptos_options, app);

    let listener = tokio::net::TcpListener::bind(&addr).await?;
    println!("listening on http://{addr}");
    axum::serve(listener, router.into_make_service()).await?;
    Ok(())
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

/// `init <dir> [--port N] [--mode hub]`
fn init(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let dir = dir_arg(args)?;
    let port = match flag_value(args, "--port") {
        Some(p) => p.parse().map_err(|_| format!("invalid port {p}"))?,
        None => DEFAULT_PORT,
    };
    let mode = match flag_value(args, "--mode") {
        Some(m) => Mode::from_key(m).ok_or_else(|| format!("unknown mode {m}"))?,
        None => Mode::Hub,
    };
    let ws = Workspace::init(dir, mode, port)?;
    println!(
        "created {} workspace in {}\nstart it with: rfwt-server open {}",
        ws.mode.key(),
        ws.dir.display(),
        ws.dir.display()
    );
    Ok(())
}

/// `open <dir> [--no-browser]`
async fn open(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let ws = Workspace::load(dir_arg(args)?)?;
    workspace::check_listen_override(std::env::var("LEPTOS_SITE_ADDR").ok().as_deref())?;
    if let Some(warning) = ws.permission_warning() {
        eprintln!("{warning}");
    }

    let mut leptos_options = get_configuration(None)?.leptos_options;
    leptos_options.site_addr = ws.listen_addr();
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
    let (users,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM users")
        .fetch_one(&pool)
        .await?;
    if users == 0 {
        create_first_user(&pool).await?;
    }

    let app = AppState {
        pool,
        files_dir: ws.files_dir(),
    };
    let router = rfwt_server::router(leptos_options, app);
    let listener = tokio::net::TcpListener::bind(ws.listen_addr()).await?;
    let addr = listener.local_addr()?;
    // Belt and braces: never serve a local workspace off loopback.
    if !addr.ip().is_loopback() {
        return Err(format!("refusing to serve a local workspace on {addr}").into());
    }
    let url = format!("http://{addr}/");
    println!(
        "{} workspace {}\nlistening on {url} (this machine only); stop with Ctrl-C",
        ws.mode.key(),
        ws.dir.display()
    );
    if !args.iter().any(|a| a == "--no-browser") {
        open_browser(&url);
    }
    axum::serve(listener, router.into_make_service()).await?;
    Ok(())
}

/// `verify [<dir>]`: read-only check of every activity hash chain.
/// Exits with status 1 if any chain is broken.
async fn verify(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    use sqlx::sqlite::SqliteConnectOptions;
    use std::str::FromStr;

    let options = match args.iter().find(|a| !a.starts_with("--")) {
        Some(dir) => {
            SqliteConnectOptions::new().filename(Workspace::load(Path::new(dir))?.database_file())
        }
        None => SqliteConnectOptions::from_str(&env_or("RFWT_DATABASE_URL", "sqlite://rfwt.db"))?,
    }
    .read_only(true);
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
    println!("{} chains checked, {broken} broken", reports.len());
    if broken > 0 {
        std::process::exit(1);
    }
    Ok(())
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

/// Reads a line with terminal echo off (via `stty`, present on every Linux
/// and macOS system), restoring echo afterwards.
fn prompt_hidden(label: &str) -> std::io::Result<String> {
    let stty = |arg: &str| {
        std::process::Command::new("stty")
            .arg(arg)
            .stdin(std::process::Stdio::inherit())
            .status()
            .is_ok_and(|s| s.success())
    };
    let hidden = cfg!(unix) && stty("-echo");
    let line = prompt(label);
    if hidden {
        stty("echo");
        println!();
    }
    line
}

/// Best effort; the URL is printed either way.
fn open_browser(url: &str) {
    let opener = if cfg!(target_os = "macos") {
        "open"
    } else if cfg!(windows) {
        "explorer"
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
