//! netsecd: the netsec root daemon.
//!
//! Runs capture, analysis and process attribution, and serves the SwiftUI app
//! over a Unix socket. It never executes external commands.

mod aiusage;
mod alerts;
mod assess;
mod attrib;
mod config;
mod convert;
mod devices;
mod dns;
mod enforce;
mod engine;
mod fds;
mod frames;
mod hub;
mod intel;
mod inventory;
mod ipc;
mod logging;
mod rules;
mod tlsi;

use clap::Parser;
use config::Config;
use std::path::PathBuf;

const DEFAULT_CONFIG: &str = "/usr/local/etc/netsec/netsecd.toml";
/// The only address the resolver binds (spec 11: `[::1]` is not advertised).
const RESOLVER_LISTEN: std::net::SocketAddr =
    std::net::SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 53);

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
    /// Never run the local DNS resolver (never bind port 53, never touch configd).
    #[arg(long)]
    no_dns: bool,
    /// Refuse vulnerability assessment runs and CVE updates (engagements stay readable).
    #[arg(long)]
    no_assess: bool,
    /// Override assess.engagements_path (development).
    #[arg(long)]
    engagements: Option<PathBuf>,
    /// Never start TLS inspection (never listen on the proxy port, never set a system proxy).
    #[arg(long)]
    no_tlsi: bool,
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
    if let Some(e) = &args.engagements {
        cfg.assess.engagements_path = std::path::absolute(e)?;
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

/// Raises the open-file limit and lowers the resolver, scan, assessment and
/// proxy limits that do not fit it ([`fds::fit`]); `None` parts cannot run and
/// reserve nothing. If the limit cannot be read, launchd's default (256) is assumed.
fn fit_open_files(
    dns: Option<&mut config::DnsConfig>,
    devices: Option<&mut config::DevicesConfig>,
    assess: Option<&mut config::AssessConfig>,
    tlsi: Option<&mut config::TlsiConfig>,
) {
    let want = fds::Shares {
        dns: dns.as_ref().map(|d| d.max_in_flight),
        devices: devices.as_ref().map(|d| d.max_in_flight),
        assess: assess.as_ref().map(|a| a.max_in_flight),
        tlsi: tlsi.as_ref().map(|t| fds::TlsiShare {
            max_conns: t.max_conns,
            max_tunnels: t.max_tunnels,
        }),
    };
    if want.fds() == 0 {
        return;
    }
    let nofile = match netsec_dns::sysdns::raise_open_files(fds::WANT_NOFILE) {
        Ok(nofile) => nofile,
        Err(e) => {
            tracing::warn!(error = %e, assumed = fds::FALLBACK_NOFILE, "cannot read the open-file limit");
            fds::FALLBACK_NOFILE
        }
    };
    let fit = fds::fit(want, nofile);
    if fit.fds() + fds::FD_RESERVE > nofile {
        tracing::warn!(
            nofile,
            floors = fds::FLOORS_NOFILE,
            "open-file limit below the lowest budget; descriptors may run out"
        );
    }
    let lower = |what: &str, old: usize, new: usize| {
        if new < old {
            tracing::warn!(
                nofile,
                configured = old,
                lowered = new,
                "open-file limit too low; {what} lowered"
            );
        }
    };
    if let (Some(d), Some(n)) = (dns, fit.dns) {
        lower("dns.max_in_flight", d.max_in_flight, n);
        d.max_in_flight = n;
    }
    if let (Some(d), Some(n)) = (devices, fit.devices) {
        lower("devices.max_in_flight", d.max_in_flight, n);
        d.max_in_flight = n;
    }
    if let (Some(a), Some(n)) = (assess, fit.assess) {
        lower("assess.max_in_flight", a.max_in_flight, n);
        a.max_in_flight = n;
    }
    if let (Some(t), Some(n)) = (tlsi, fit.tlsi) {
        lower("tlsi.max_conns", t.max_conns, n.max_conns);
        lower("tlsi.max_tunnels", t.max_tunnels, n.max_tunnels);
        t.max_conns = n.max_conns;
        t.max_tunnels = n.max_tunnels;
    }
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
    let (dns_policy_tx, dns_policy_rx) =
        tokio::sync::watch::channel::<std::sync::Arc<dyn netsec_dns::Policy>>(std::sync::Arc::new(
            rules::RulePolicy::new(Vec::new(), false),
        ));
    let (mut hub, mut handle, hub_reqs) = hub::Hub::new(
        engine.names.clone(),
        engine.registry.clone(),
        engine.mode,
        attrib_req_tx,
        rules,
        cfg.alerts.max,
        enforcer.handle.clone(),
        ack_tx,
        dns_policy_tx,
        cfg.dns.log_len,
    );
    handle.scan_enabled = cfg.scan.enabled;
    // Replayed traffic is not this network: it must not describe its devices.
    let fingerprinting = cfg.fingerprint.enabled && !replaying;
    handle.fingerprint_enabled = fingerprinting;
    let (observed_tx, mut observed_rx) = tokio::sync::mpsc::channel(64);
    if fingerprinting {
        hub.forward_observations(observed_tx);
    }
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
    // The resolver changes the Mac's DNS: never from a replay, and only when allowed.
    let dns_allowed = if replaying {
        Err("replay mode".to_string())
    } else if args.no_dns {
        Err("started with --no-dns".to_string())
    } else if !cfg.dns.allowed {
        Err("dns.allowed = false".to_string())
    } else {
        Ok(())
    };
    // TLS inspection changes the Mac's proxy setting: never from a replay, and only when allowed.
    let tlsi_allowed = if replaying {
        Err("replay mode".to_string())
    } else if args.no_tlsi {
        Err("started with --no-tlsi".to_string())
    } else if !cfg.tlsi.enabled {
        Err("tlsi.enabled = false".to_string())
    } else {
        Ok(())
    };
    // Assessment sends probes: never from a replay, and only when allowed.
    let assess_allowed = if replaying {
        Err("replay mode".to_string())
    } else if args.no_assess {
        Err("started with --no-assess".to_string())
    } else if !cfg.assess.enabled {
        Err("assess.enabled = false".to_string())
    } else {
        Ok(())
    };
    let mut dns_cfg = cfg.dns.clone();
    let mut devices_cfg = cfg.devices.clone();
    let mut assess_cfg = cfg.assess.clone();
    let mut tlsi_cfg = cfg.tlsi.clone();
    fit_open_files(
        dns_allowed.is_ok().then_some(&mut dns_cfg),
        scans.is_ok().then_some(&mut devices_cfg),
        assess_allowed.is_ok().then_some(&mut assess_cfg),
        tlsi_allowed.is_ok().then_some(&mut tlsi_cfg),
    );
    let (dns, dns_task) = dns::start(
        &dns_cfg,
        dns_allowed,
        dns::system_factory(),
        handle.clone(),
        dns_policy_rx,
        RESOLVER_LISTEN,
    );

    let inventory = inventory::Inventory::load(&cfg.devices.path);
    let (devices, devices_task) = devices::start(
        &devices_cfg,
        inventory,
        scans,
        handle.clone(),
        ack_rx,
        dns.servers(),
    );
    // Ends when the hub stops (its sender is dropped) or the actor is gone.
    {
        let devices = devices.clone();
        tokio::spawn(async move {
            while let Some(batch) = observed_rx.recv().await {
                if !devices.observed(batch).await {
                    break;
                }
            }
        });
    }

    let (assess, assess_task) = assess::start(
        &assess_cfg,
        &cfg.external,
        &cfg.import,
        &cfg.nis2,
        assess_allowed,
        devices.clone(),
        handle.clone(),
        std::sync::Arc::new(netsec_scan::SystemEnv),
    );

    // The sample captures live traffic for an engagement: only where assessment is allowed.
    let ai_usage_allowed = if replaying {
        Err("replay mode".to_string())
    } else if !assess.enabled {
        Err("assessment is off".to_string())
    } else if !cfg.ai_usage.enabled {
        Err("ai_usage.enabled = false".to_string())
    } else {
        Ok(())
    };
    let (ai_usage, ai_usage_task) = aiusage::start(
        &cfg.ai_usage,
        ai_usage_allowed,
        assess.clone(),
        devices.clone(),
    );

    let (tlsi, tlsi_task) = tlsi::start(
        &tlsi_cfg,
        tlsi_allowed,
        cfg.socket.allowed_uid,
        handle.clone(),
        tlsi::system_seams(cfg.tlsi.proxy_target),
    );

    // Lists are downloaded only on request, never from a replay; stored lists
    // are still matched in replay mode (the demo).
    let intel_updates = if replaying {
        Err("replay mode".to_string())
    } else {
        Ok(())
    };
    let (intel, intel_task) = intel::start(&cfg.intel, intel_updates, handle.clone());

    let socket_path = server_cfg.path.clone();
    let server = tokio::spawn(ipc::serve(
        listener,
        server_cfg,
        handle,
        ipc::Actors {
            devices: devices.clone(),
            dns: dns.clone(),
            assess: assess.clone(),
            tlsi: tlsi.clone(),
            intel: intel.clone(),
            aiusage: ai_usage.clone(),
        },
    ));

    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    tokio::select! {
        _ = tokio::signal::ctrl_c() => tracing::info!("SIGINT received"),
        _ = term.recv() => tracing::info!("SIGTERM received"),
    }

    tracing::info!("shutting down");
    // The DNS override goes first: macOS must stop sending queries to us
    // before anything else stops (queries in progress are not waited for).
    if tokio::time::timeout(std::time::Duration::from_secs(2), dns.shutdown())
        .await
        .is_err()
    {
        tracing::warn!("DNS actor did not stop in time");
    }
    // The proxy entry is removed before the proxy listener closes.
    if tokio::time::timeout(std::time::Duration::from_secs(5), tlsi.shutdown())
        .await
        .is_err()
    {
        tracing::warn!("tlsi actor did not stop in time");
    }
    let _ = tokio::time::timeout(std::time::Duration::from_secs(1), tlsi_task).await;
    server.abort();
    ipc::remove_socket(&socket_path);
    // A running sample is saved as interrupted; it reads the engagements and device names.
    if tokio::time::timeout(std::time::Duration::from_secs(4), ai_usage.shutdown())
        .await
        .is_err()
    {
        tracing::warn!("AI usage actor did not stop in time");
    }
    let _ = tokio::time::timeout(std::time::Duration::from_secs(1), ai_usage_task).await;
    // A running assessment stops first (it reads the device inventory) and saves its partial result.
    if tokio::time::timeout(std::time::Duration::from_secs(4), assess.shutdown())
        .await
        .is_err()
    {
        tracing::warn!("assess actor did not stop in time");
    }
    let _ = tokio::time::timeout(std::time::Duration::from_secs(1), assess_task).await;
    // A running list update is cancelled; the lists finished so far are saved.
    if tokio::time::timeout(std::time::Duration::from_secs(3), intel.shutdown())
        .await
        .is_err()
    {
        tracing::warn!("intel actor did not stop in time");
    }
    let _ = tokio::time::timeout(std::time::Duration::from_secs(1), intel_task).await;
    // Stop any scan and save the inventory with the scan marked interrupted.
    if tokio::time::timeout(std::time::Duration::from_secs(3), devices.shutdown())
        .await
        .is_err()
    {
        tracing::warn!("devices actor did not stop in time");
    }
    let _ = tokio::time::timeout(std::time::Duration::from_secs(1), devices_task).await;
    let _ = tokio::time::timeout(std::time::Duration::from_secs(1), dns_task).await;
    // Remove pf rules and release the pf reference before anything else.
    tokio::task::spawn_blocking(move || enforcer.shutdown()).await?;
    tokio::task::spawn_blocking(move || engine.shutdown()).await?;
    let _ = tokio::time::timeout(std::time::Duration::from_secs(2), hub_task).await;
    tracing::info!("netsecd stopped");
    Ok(())
}
