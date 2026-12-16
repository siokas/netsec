//! netsecd: the netsec root daemon.
//!
//! Runs capture, analysis and process attribution, and serves the SwiftUI app
//! over a Unix socket. It never executes external commands.

mod alerts;
mod attrib;
mod config;
mod convert;
mod devices;
mod enforce;
mod engine;
mod frames;
mod hub;
mod inventory;
mod ipc;
mod logging;
mod rules;

use clap::Parser;
use config::Config;
use std::path::PathBuf;

const DEFAULT_CONFIG: &str = "/usr/local/etc/netsec/netsecd.toml";
/// Resolver and captured DNS events kept in memory.
const DNS_LOG_LEN: usize = 10_000;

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
    /// Refuse device scans (the device inventory stays readable).
    #[arg(long)]
    no_scan: bool,
    /// Override devices.path, the device inventory (development).
    #[arg(long)]
    inventory: Option<PathBuf>,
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
    if let Some(i) = &args.inventory {
        cfg.devices.path = std::path::absolute(i)?;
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
    let (ack_tx, ack_rx) = tokio::sync::mpsc::channel(64);
    // Allow-all until the hub sends the current rules (it does so in `new`).
    let (dns_policy_tx, _dns_policy_rx) =
        tokio::sync::watch::channel::<std::sync::Arc<dyn netsec_dns::Policy>>(std::sync::Arc::new(
            rules::RulePolicy::new(Vec::new(), false),
        ));
    let (hub, mut handle, hub_reqs) = hub::Hub::new(
        engine.names.clone(),
        engine.registry.clone(),
        engine.mode,
        attrib_req_tx,
        rules,
        cfg.alerts.max,
        enforcer.handle.clone(),
        ack_tx,
        dns_policy_tx,
        DNS_LOG_LEN,
    );
    handle.scan_enabled = cfg.scan.enabled;
    let hub_task = tokio::spawn(hub.run(delta_rx, attrib_res_rx, hub_reqs, enforce_rx));

    // Device scans send packets: never from a replay, and only when allowed.
    let scans = if replaying {
        Err("replay mode".to_string())
    } else if args.no_scan {
        Err("started with --no-scan".to_string())
    } else if !cfg.devices.enabled {
        Err("devices.enabled = false".to_string())
    } else {
        Ok(())
    };
    let inventory = inventory::Inventory::load(&cfg.devices.path);
    let (devices, devices_task) =
        devices::start(&cfg.devices, inventory, scans, handle.clone(), ack_rx);

    let socket_path = server_cfg.path.clone();
    let server = tokio::spawn(ipc::serve(listener, server_cfg, handle, devices.clone()));

    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    tokio::select! {
        _ = tokio::signal::ctrl_c() => tracing::info!("SIGINT received"),
        _ = term.recv() => tracing::info!("SIGTERM received"),
    }

    tracing::info!("shutting down");
    server.abort();
    ipc::remove_socket(&socket_path);
    // Stop any scan and save the inventory with the scan marked interrupted.
    if tokio::time::timeout(std::time::Duration::from_secs(3), devices.shutdown())
        .await
        .is_err()
    {
        tracing::warn!("devices actor did not stop in time");
    }
    let _ = tokio::time::timeout(std::time::Duration::from_secs(1), devices_task).await;
    // Remove pf rules and release the pf reference before anything else.
    tokio::task::spawn_blocking(move || enforcer.shutdown()).await?;
    tokio::task::spawn_blocking(move || engine.shutdown()).await?;
    let _ = tokio::time::timeout(std::time::Duration::from_secs(2), hub_task).await;
    tracing::info!("netsecd stopped");
    Ok(())
}
