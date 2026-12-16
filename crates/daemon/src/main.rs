//! netsecd: the netsec root daemon.
//!
//! Runs capture, analysis and process attribution, and serves the SwiftUI app
//! over a Unix socket. It never executes external commands.

mod alerts;
mod attrib;
mod config;
mod convert;
mod enforce;
mod engine;
mod hub;
// Used by the devices actor (wired in with the Devices IPC handlers).
#[allow(dead_code)]
mod inventory;
mod ipc;
mod logging;
mod rules;

use clap::Parser;
use config::Config;
use std::path::PathBuf;

const DEFAULT_CONFIG: &str = "/usr/local/etc/netsec/netsecd.toml";

#[derive(Parser, Debug)]
#[command(version, about = "netsec capture and analysis daemon")]
struct Args {
    /// Configuration file.
    #[arg(long, default_value = DEFAULT_CONFIG)]
    config: PathBuf,
    /// Validate the configuration and exit.
    #[arg(long)]
    check_config: bool,
    /// Also log to stderr in human-readable form.
    #[arg(long)]
    foreground: bool,
    /// Do not write the log file (development).
    #[arg(long)]
    no_file_log: bool,
    /// Override socket.path (development).
    #[arg(long)]
    socket: Option<PathBuf>,
    /// Replay a pcap file instead of capturing live (no root needed).
    #[arg(long)]
    replay: Option<PathBuf>,
    /// Loop the replay forever.
    #[arg(long, requires = "replay")]
    replay_loop: bool,
    /// Override rules.path (development).
    #[arg(long)]
    rules: Option<PathBuf>,
    /// Never block (block rules only raise alerts).
    #[arg(long)]
    no_enforce: bool,
}

fn load_config(args: &Args) -> anyhow::Result<Config> {
    let mut cfg = if args.config.exists() {
        Config::load(&args.config)?
    } else if args.config.as_os_str() == DEFAULT_CONFIG {
        Config::default()
    } else {
        anyhow::bail!("config file {} not found", args.config.display());
    };
    if let Some(s) = &args.socket {
        cfg.socket.path = s.clone();
    }
    if let Some(r) = &args.rules {
        cfg.rules.path = std::path::absolute(r)?;
    }
    cfg.validate()?;
    Ok(cfg)
}

fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    let cfg = load_config(&args)?;
    if args.check_config {
        println!("configuration OK");
        return Ok(());
    }
    let _log_guard = logging::init(&cfg.log, args.foreground, !args.no_file_log)?;
    tracing::info!(version = env!("CARGO_PKG_VERSION"), config = %args.config.display(), "netsecd starting");

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;
    let result = rt.block_on(run(cfg, args));
    if let Err(e) = &result {
        tracing::error!(error = %e, "netsecd exiting with error");
    }
    result
}

async fn run(cfg: Config, args: Args) -> anyhow::Result<()> {
    let mut server_cfg = ipc::ServerConfig {
        path: cfg.socket.path.clone(),
        allowed_uid: cfg.socket.allowed_uid,
        max_clients: cfg.socket.max_clients,
        own_uid: 0,
    };
    let listener = ipc::bind(&mut server_cfg)?;

    let (delta_tx, delta_rx) = tokio::sync::mpsc::channel(4);
    let replaying = args.replay.is_some();
    let replay = args.replay.map(|path| engine::ReplayOptions {
        path,
        repeat: args.replay_loop,
    });
    let engine = engine::Engine::start(&cfg, delta_tx, replay)?;

    let (attrib_req_tx, attrib_req_rx) = std::sync::mpsc::channel();
    let (attrib_res_tx, attrib_res_rx) = tokio::sync::mpsc::channel(1024);
    std::thread::Builder::new()
        .name("attrib".into())
        .spawn(move || attrib::run(attrib_req_rx, attrib_res_tx))?;

    // Replayed traffic must never change the real firewall.
    let why_disabled = if replaying {
        Some("replay mode never blocks")
    } else if args.no_enforce {
        Some("started with --no-enforce")
    } else {
        None
    };
    let (enforce_tx, enforce_rx) = tokio::sync::mpsc::channel(8);
    let enforcer = enforce::Enforcer::start(&cfg.enforce, why_disabled, enforce_tx)?;

    let rules = rules::RuleSet::load(&cfg.rules.path);
    let (hub, mut handle, hub_reqs) = hub::Hub::new(
        engine.names.clone(),
        engine.registry.clone(),
        engine.mode,
        attrib_req_tx,
        rules,
        cfg.alerts.max,
        enforcer.handle.clone(),
    );
    handle.scan_enabled = cfg.scan.enabled;
    let hub_task = tokio::spawn(hub.run(delta_rx, attrib_res_rx, hub_reqs, enforce_rx));
    let socket_path = server_cfg.path.clone();
    let server = tokio::spawn(ipc::serve(listener, server_cfg, handle));

    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    tokio::select! {
        _ = tokio::signal::ctrl_c() => tracing::info!("SIGINT received"),
        _ = term.recv() => tracing::info!("SIGTERM received"),
    }

    tracing::info!("shutting down");
    server.abort();
    ipc::remove_socket(&socket_path);
    // Remove pf rules and release the pf reference before anything else.
    tokio::task::spawn_blocking(move || enforcer.shutdown()).await?;
    tokio::task::spawn_blocking(move || engine.shutdown()).await?;
    let _ = tokio::time::timeout(std::time::Duration::from_secs(2), hub_task).await;
    tracing::info!("netsecd stopped");
    Ok(())
}
