use std::path::PathBuf;
use std::sync::Arc;

use clap::{Parser, Subcommand};
use das_hound::collect::fetch_once;
use das_hound::config::{parse_interval, Config};
use das_hound::error::{AppError, Result};
use das_hound::http::build_client;
use das_hound::scheduler::{run_scheduler, stop_channel};
use das_hound::secrets::{read_api_key_from_tty_or_stdin, KeyringSecretStore, SecretStore};
#[cfg(target_os = "macos")]
use das_hound::service::launchd_plist;
#[cfg(any(
    target_os = "linux",
    not(any(target_os = "macos", target_os = "windows"))
))]
use das_hound::service::systemd_unit;
#[cfg(target_os = "windows")]
use das_hound::service::windows_service_example;
use das_hound_store::{default_database_path, Store};
use tracing_subscriber::EnvFilter;

#[derive(Parser, Debug)]
#[command(
    name = "das-hound",
    about = "D.A.S.Hound background collector for AusCert bulletins and MSINs"
)]
struct Cli {
    /// Override the data directory that holds the database and, on some platforms, the config file.
    #[arg(long, global = true)]
    home: Option<PathBuf>,

    /// Override the config file path.
    #[arg(long, global = true)]
    config: Option<PathBuf>,

    /// Override the SQLite database path.
    #[arg(long, global = true)]
    database: Option<PathBuf>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Save the AusCert API key in the operating system secret store.
    Configure,
    /// Fetch bulletins and MSINs once, then exit.
    Fetch,
    /// Run the collector in the foreground on the configured interval.
    Run {
        /// Override the schedule interval, for example 1h or 3600.
        #[arg(long)]
        interval: Option<String>,
        /// Start under the Windows Service Control Manager.
        #[arg(long)]
        windows_service: bool,
    },
    /// Print database freshness and the last fetch results.
    Status,
    /// Print service install examples for this operating system.
    Service {
        #[command(subcommand)]
        command: ServiceCommand,
    },
}

#[derive(Subcommand, Debug)]
enum ServiceCommand {
    /// Print a launchd, systemd, or Windows service example.
    Print,
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env().add_directive(tracing::Level::INFO.into()))
        .with_target(false)
        .init();

    if let Err(err) = run().await {
        eprintln!("{}", err.summary());
        std::process::exit(1);
    }
}

async fn run() -> Result<()> {
    let cli = Cli::parse();
    if let Some(home) = &cli.home {
        std::env::set_var("DAS_HOUND_HOME", home);
    }

    match cli.command {
        Command::Configure => configure(),
        Command::Fetch => fetch(cli.config.as_deref(), cli.database.as_deref()).await,
        Command::Run {
            interval,
            windows_service,
        } => {
            if windows_service {
                #[cfg(windows)]
                {
                    return das_hound::service::run_windows_service();
                }
                #[cfg(not(windows))]
                {
                    return Err(AppError::Message(
                        "--windows-service is only valid on Windows".into(),
                    ));
                }
            }
            run_foreground(cli.config.as_deref(), cli.database.as_deref(), interval).await
        }
        Command::Status => status(cli.config.as_deref(), cli.database.as_deref()),
        Command::Service {
            command: ServiceCommand::Print,
        } => {
            print_service();
            Ok(())
        }
    }
}

fn configure() -> Result<()> {
    let store = KeyringSecretStore;
    let key = read_api_key_from_tty_or_stdin()?;
    store.set_api_key(&key)?;
    println!("AusCert API key stored in the operating system secret store.");
    Ok(())
}

async fn fetch(
    config_path: Option<&std::path::Path>,
    database: Option<&std::path::Path>,
) -> Result<()> {
    let config = Config::load(config_path, database)?;
    let store = Store::open(&config.database_path)?;
    let secrets = KeyringSecretStore;
    let client = build_client()?;
    let report = fetch_once(&config, &store, &secrets, &client).await?;
    print_report(&report, &store)?;
    if report.ok() {
        Ok(())
    } else {
        Err(AppError::Message(
            "one or more collection sources failed; see the fetch_runs table".into(),
        ))
    }
}

async fn run_foreground(
    config_path: Option<&std::path::Path>,
    database: Option<&std::path::Path>,
    interval: Option<String>,
) -> Result<()> {
    let mut config = Config::load(config_path, database)?;
    if let Some(interval) = interval {
        config = config.with_interval(std::time::Duration::from_secs(parse_interval(&interval)?));
    }
    let store = Arc::new(Store::open(&config.database_path)?);
    let secrets: Arc<dyn SecretStore> = Arc::new(KeyringSecretStore);
    let (stop_tx, stop_rx) = stop_channel();

    tokio::spawn(async move {
        wait_for_stop().await;
        let _ = stop_tx.send(true);
    });

    run_scheduler(config, store, secrets, stop_rx).await
}

async fn wait_for_stop() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut term = signal(SignalKind::terminate()).expect("SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = term.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

fn status(config_path: Option<&std::path::Path>, database: Option<&std::path::Path>) -> Result<()> {
    let config = Config::load(config_path, database)?;
    let db_path = if database.is_some() || config.database_path.exists() {
        config.database_path.clone()
    } else {
        default_database_path()
    };
    if !db_path.exists() {
        println!("No database at {}", db_path.display());
        return Ok(());
    }
    let store = Store::open(&db_path)?;
    let freshness = store.freshness()?;
    println!("database: {}", store.path().display());
    println!("bulletins: {}", store.bulletin_count()?);
    println!("msins: {}", store.msin_count()?);
    println!(
        "interval_seconds: {}",
        freshness
            .interval_seconds
            .map(|v| v.to_string())
            .unwrap_or_else(|| "unset".into())
    );
    println!(
        "last_success_bulletins: {}",
        freshness
            .last_success_bulletins
            .unwrap_or_else(|| "never".into())
    );
    println!(
        "last_success_msins: {}",
        freshness
            .last_success_msins
            .unwrap_or_else(|| "never".into())
    );
    println!("service_running: {}", freshness.service_running);
    println!(
        "service_heartbeat_unix: {}",
        freshness
            .service_heartbeat_unix
            .map(|v| v.to_string())
            .unwrap_or_else(|| "never".into())
    );
    if let Some(run) = store.latest_fetch(das_hound_store::SOURCE_BULLETINS)? {
        println!(
            "latest_bulletins: success={} skipped={} items={} error={}",
            run.success,
            run.skipped,
            run.items_upserted,
            run.error_summary.unwrap_or_else(|| "none".into())
        );
    }
    if let Some(run) = store.latest_fetch(das_hound_store::SOURCE_MSINS)? {
        println!(
            "latest_msins: success={} skipped={} items={} error={}",
            run.success,
            run.skipped,
            run.items_upserted,
            run.error_summary.unwrap_or_else(|| "none".into())
        );
    }
    Ok(())
}

fn print_report(report: &das_hound::FetchReport, store: &Store) -> Result<()> {
    println!("database: {}", store.path().display());
    println!(
        "bulletins: success={} items={}",
        report.bulletins.success, report.bulletins.items_upserted
    );
    if let Some(error) = &report.bulletins.error_summary {
        println!("bulletins_error: {error}");
    }
    println!(
        "msins: success={} skipped={} items={}",
        report.msins.success, report.msins.skipped, report.msins.items_upserted
    );
    if let Some(error) = &report.msins.error_summary {
        println!("msins_note: {error}");
    }
    Ok(())
}

fn print_service() {
    let binary = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("das-hound"));
    #[cfg(target_os = "macos")]
    {
        print!("{}", launchd_plist(&binary, None));
    }
    #[cfg(target_os = "linux")]
    {
        print!("{}", systemd_unit(&binary, None));
    }
    #[cfg(target_os = "windows")]
    {
        print!("{}", windows_service_example(&binary));
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        print!("{}", systemd_unit(&binary, None));
    }
}
