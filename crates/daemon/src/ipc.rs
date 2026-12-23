//! Unix-socket IPC server.
//!
//! Security: the socket is created mode 0600 and owned by the configured
//! user; every connection's peer uid is checked again (root or
//! `allowed_uid` only). Frames are capped at 1 MiB, the handshake must
//! complete within 2 s, requests are rate limited, and every request is
//! validated before it reaches the hub.

use crate::aiusage::AiUsageHandle;
use crate::assess::AssessHandle;
use crate::devices::DevicesHandle;
use crate::dns::DnsHandle;
use crate::frames::fit_flows_snapshot;
use crate::hub::{HubHandle, HubReq};
use crate::intel::IntelHandle;
use crate::tlsi::TlsiHandle;
use bytes::Bytes;
use futures::{SinkExt, StreamExt};
use netsec_proto::frame::MAX_FRAME_LEN;
use netsec_proto::v1::{self as p, ClientMessage, ErrorCode, ServerMessage, Topic};
use netsec_proto::{ENCODINGS, PROTOCOL_VERSION};
use std::collections::HashSet;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{Semaphore, broadcast, oneshot};
use tokio_util::codec::{Framed, LengthDelimitedCodec};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(2);
const WRITE_TIMEOUT: Duration = Duration::from_secs(5);
const RATE_PER_SEC: f64 = 20.0;
const RATE_BURST: f64 = 40.0;
const MAX_BAD_REQUESTS: u32 = 10;

/// Connection ids, process-wide, from 1 (0 means "no connection" to the assess actor).
static NEXT_CONN: AtomicU64 = AtomicU64::new(1);

/// Tells the assess actor that a connection ended, however it ended (also on unwind), so
/// an import session it owns is dropped.
struct ConnGuard {
    assess: AssessHandle,
    conn: u64,
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.assess.connection_closed(self.conn);
    }
}

pub struct ServerConfig {
    pub path: PathBuf,
    pub allowed_uid: Option<u32>,
    pub max_clients: usize,
    /// uid this daemon runs as (root in production). Filled in by [`bind`].
    pub own_uid: u32,
}

/// Creates the listening socket with tight permissions. Refuses to replace
/// anything at `path` that is not a stale socket.
pub fn bind(cfg: &mut ServerConfig) -> anyhow::Result<UnixListener> {
    use std::os::unix::fs::FileTypeExt;
    if let Ok(md) = std::fs::symlink_metadata(&cfg.path) {
        anyhow::ensure!(
            md.file_type().is_socket(),
            "{} exists and is not a socket; refusing to replace it",
            cfg.path.display()
        );
        std::fs::remove_file(&cfg.path)?;
    }
    let listener = UnixListener::bind(&cfg.path)?;
    // We just created the file, so its owner is our effective uid.
    cfg.own_uid = std::os::unix::fs::MetadataExt::uid(&std::fs::metadata(&cfg.path)?);
    std::fs::set_permissions(&cfg.path, std::fs::Permissions::from_mode(0o600))?;
    if let Some(uid) = cfg.allowed_uid {
        std::os::unix::fs::chown(&cfg.path, Some(uid), None)?;
    }
    tracing::info!(path = %cfg.path.display(), allowed_uid = ?cfg.allowed_uid, "IPC socket listening");
    Ok(listener)
}

pub fn remove_socket(path: &Path) {
    use std::os::unix::fs::FileTypeExt;
    if std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_socket()) {
        let _ = std::fs::remove_file(path);
    }
}

pub async fn serve(listener: UnixListener, cfg: ServerConfig, hub: HubHandle, actors: Actors) {
    let slots = Arc::new(Semaphore::new(cfg.max_clients));
    loop {
        let (stream, _) = match listener.accept().await {
            Ok(s) => s,
            Err(e) => {
                tracing::warn!(error = %e, "accept failed");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let uid = match stream.peer_cred() {
            Ok(c) => c.uid(),
            Err(e) => {
                tracing::warn!(error = %e, "cannot read peer credentials; closing");
                continue;
            }
        };
        // Root, the configured user, or the daemon's own uid (the developer's
        // uid when running a replay without root).
        if !(uid == 0 || uid == cfg.own_uid || Some(uid) == cfg.allowed_uid) {
            tracing::warn!(uid, "connection from unauthorized uid rejected");
            continue;
        }
        let Ok(permit) = slots.clone().try_acquire_owned() else {
            tracing::warn!(uid, "too many clients; connection rejected");
            continue;
        };
        let hub = hub.clone();
        let actors = actors.clone();
        let conn = NEXT_CONN.fetch_add(1, Ordering::Relaxed);
        tokio::spawn(async move {
            let _closed = ConnGuard {
                assess: actors.assess.clone(),
                conn,
            };
            let started = Instant::now();
            match session(stream, hub, actors, conn).await {
                Ok(()) => tracing::info!(
                    uid,
                    secs = started.elapsed().as_secs(),
                    "client disconnected"
                ),
                Err(e) => tracing::info!(uid, error = %e, "client session ended"),
            }
            drop(permit);
        });
    }
}

type Conn = Framed<UnixStream, LengthDelimitedCodec>;

fn codec() -> LengthDelimitedCodec {
    LengthDelimitedCodec::builder()
        .length_field_length(4)
        .big_endian()
        .max_frame_length(MAX_FRAME_LEN)
        .new_codec()
}

async fn send(conn: &mut Conn, payload: Bytes) -> anyhow::Result<()> {
    tokio::time::timeout(WRITE_TIMEOUT, conn.send(payload))
        .await
        .map_err(|_| anyhow::anyhow!("write timeout"))??;
    Ok(())
}

async fn send_msg(conn: &mut Conn, msg: &ServerMessage) -> anyhow::Result<()> {
    send(conn, Bytes::from(serde_json::to_vec(msg)?)).await
}

fn error(id: Option<u64>, code: ErrorCode, message: impl Into<String>) -> ServerMessage {
    ServerMessage::Error(p::ErrorMsg {
        id,
        code,
        message: message.into(),
    })
}

/// `nis2`: advertise the `nis2` capability (assessment runs and `[nis2] enabled`).
/// `ai_usage`: advertise the `ai_usage` capability.
async fn handshake(conn: &mut Conn, nis2: bool, ai_usage: bool) -> anyhow::Result<()> {
    let frame = tokio::time::timeout(HANDSHAKE_TIMEOUT, conn.next())
        .await
        .map_err(|_| anyhow::anyhow!("handshake timeout"))?
        .ok_or_else(|| anyhow::anyhow!("closed before handshake"))??;
    let hello = match serde_json::from_slice::<ClientMessage>(&frame) {
        Ok(ClientMessage::Hello(h)) => h,
        _ => {
            send_msg(
                conn,
                &error(
                    None,
                    ErrorCode::HandshakeRequired,
                    "first message must be hello",
                ),
            )
            .await?;
            anyhow::bail!("no hello");
        }
    };
    if let Err(e) = ClientMessage::Hello(hello.clone()).validate() {
        send_msg(conn, &error(None, ErrorCode::InvalidRequest, e.to_string())).await?;
        anyhow::bail!("invalid hello");
    }
    if hello.protocol != PROTOCOL_VERSION {
        send_msg(
            conn,
            &error(
                None,
                ErrorCode::UnsupportedProtocol,
                format!("supported protocol versions: [{PROTOCOL_VERSION}]"),
            ),
        )
        .await?;
        anyhow::bail!("unsupported protocol {}", hello.protocol);
    }
    let Some(enc) = hello
        .encodings
        .iter()
        .find(|e| ENCODINGS.contains(&e.as_str()))
    else {
        send_msg(
            conn,
            &error(
                None,
                ErrorCode::UnsupportedEncoding,
                "supported encodings: [\"json\"]",
            ),
        )
        .await?;
        anyhow::bail!("no common encoding");
    };
    tracing::info!(client = %hello.client, "client connected");
    let mut capabilities: Vec<String> = vec![
        "flows".into(),
        "apps".into(),
        "dns".into(),
        "tools".into(),
        "findings".into(),
        "rules".into(),
        "devices".into(),
        "resolver".into(),
        "assess".into(),
        "tlsi".into(),
        "intel".into(),
        "external".into(),
        "import".into(),
    ];
    if nis2 {
        capabilities.push("nis2".into());
    }
    if ai_usage {
        capabilities.push("ai_usage".into());
    }
    let welcome = ServerMessage::Welcome(p::Welcome {
        protocol: PROTOCOL_VERSION,
        encoding: enc.clone(),
        daemon: env!("CARGO_PKG_VERSION").into(),
        capabilities,
    });
    send_msg(conn, &welcome).await
}

struct Bucket {
    tokens: f64,
    last: Instant,
}

impl Bucket {
    fn take(&mut self) -> bool {
        let now = Instant::now();
        self.tokens = (self.tokens + now.duration_since(self.last).as_secs_f64() * RATE_PER_SEC)
            .min(RATE_BURST);
        self.last = now;
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

async fn ask<T>(
    hub: &HubHandle,
    make: impl FnOnce(oneshot::Sender<T>) -> HubReq,
) -> anyhow::Result<T> {
    let (tx, rx) = oneshot::channel();
    hub.req
        .send(make(tx))
        .await
        .map_err(|_| anyhow::anyhow!("hub stopped"))?;
    Ok(rx.await?)
}

/// The actors a session talks to besides the hub.
#[derive(Clone)]
pub struct Actors {
    pub devices: DevicesHandle,
    pub dns: DnsHandle,
    pub assess: AssessHandle,
    pub tlsi: TlsiHandle,
    pub intel: IntelHandle,
    pub aiusage: AiUsageHandle,
}

async fn snapshot(
    conn: &mut Conn,
    hub: &HubHandle,
    a: &Actors,
    topic: Topic,
    id: Option<u64>,
) -> anyhow::Result<()> {
    let (devices, dns, assess) = (&a.devices, &a.dns, &a.assess);
    match topic {
        Topic::Flows => {
            let flows = ask(hub, |reply| HubReq::Flows {
                filter: None,
                limit: p::limits::MAX_FLOWS as usize,
                reply,
            })
            .await?;
            send_msg(
                conn,
                &ServerMessage::FlowsSnapshot(fit_flows_snapshot(p::FlowsSnapshot { id, flows })),
            )
            .await
        }
        Topic::Apps => {
            let apps = ask(hub, |reply| HubReq::Apps {
                window_secs: 3600,
                reply,
            })
            .await?;
            send_msg(
                conn,
                &ServerMessage::AppsSnapshot(p::AppsSnapshot { id, apps }),
            )
            .await
        }
        Topic::Status => {
            let s = ask(hub, |reply| HubReq::Status { reply }).await?;
            send_msg(conn, &ServerMessage::Status(p::Status { id, ..s })).await?;
            let resolver = dns.call(ClientMessage::GetResolver(p::Simple { id })).await;
            send_msg(conn, &resolver).await
        }
        Topic::Dns => {
            let events = ask(hub, |reply| HubReq::Dns {
                limit: 500,
                since_ms: None,
                reply,
            })
            .await?;
            send_msg(conn, &ServerMessage::DnsEvents(p::DnsEvents { id, events })).await
        }
        Topic::Findings => {
            let msg = ClientMessage::GetFindings(p::GetFindings {
                id,
                limit: p::limits::MAX_FINDINGS,
                since_ms: None,
            });
            let reply = ask(hub, |reply| HubReq::Call { msg, reply }).await?;
            send_msg(conn, &reply).await
        }
        Topic::Rules => {
            let msg = ClientMessage::GetRules(p::Simple { id });
            let reply = ask(hub, |reply| HubReq::Call { msg, reply }).await?;
            send_msg(conn, &reply).await
        }
        // Networks and the scan in progress; the app then asks get_devices.
        Topic::Devices => {
            let reply = devices
                .call(ClientMessage::GetNetworks(p::Simple { id }))
                .await;
            send_msg(conn, &reply).await
        }
        // The CVE database status and any run in progress; updates are pushed by the assess actor.
        Topic::Assess => {
            for m in assess.snapshot(id).await {
                send_msg(conn, &m).await?;
            }
            Ok(())
        }
        // The current status; changes are pushed by the tlsi actor.
        Topic::Tlsi => {
            for m in a.tlsi.snapshot(id).await {
                send_msg(conn, &m).await?;
            }
            Ok(())
        }
        // The lists' status; update progress is pushed by the intel actor.
        Topic::Intel => {
            for m in a.intel.snapshot(id).await {
                send_msg(conn, &m).await?;
            }
            Ok(())
        }
        // The external run in progress, if any; later progress is pushed by the assess actor.
        Topic::External => {
            for m in assess.external_snapshot(id).await {
                send_msg(conn, &m).await?;
            }
            Ok(())
        }
    }
}

async fn session(
    stream: UnixStream,
    hub: HubHandle,
    actors: Actors,
    conn_id: u64,
) -> anyhow::Result<()> {
    let mut conn = Framed::new(stream, codec());
    handshake(
        &mut conn,
        actors.assess.nis2_enabled,
        actors.aiusage.enabled,
    )
    .await?;
    // Subscribe to the broadcast before any snapshot so no update is missed
    // (a duplicate upsert is harmless).
    let mut events = hub.events.subscribe();
    let mut topics: HashSet<Topic> = HashSet::new();
    let mut bucket = Bucket {
        tokens: RATE_BURST,
        last: Instant::now(),
    };
    let mut bad = 0u32;
    loop {
        tokio::select! {
            frame = conn.next() => {
                let Some(frame) = frame else { return Ok(()) };
                let frame = frame?; // oversized frames end the session
                if !bucket.take() {
                    send_msg(&mut conn, &error(None, ErrorCode::RateLimited, "too many requests")).await?;
                    continue;
                }
                let msg = match serde_json::from_slice::<ClientMessage>(&frame).map_err(|e| e.to_string())
                    .and_then(|m| m.validate().map(|_| m).map_err(|e| e.to_string()))
                {
                    Ok(m) => m,
                    Err(e) => {
                        bad += 1;
                        send_msg(&mut conn, &error(None, ErrorCode::InvalidRequest, e)).await?;
                        anyhow::ensure!(bad < MAX_BAD_REQUESTS, "too many invalid requests");
                        continue;
                    }
                };
                handle(&mut conn, &hub, &actors, &mut topics, conn_id, msg).await?;
            }
            ev = events.recv() => match ev {
                Ok(ev) => if topics.contains(&ev.topic) { send(&mut conn, ev.payload).await? },
                Err(broadcast::error::RecvError::Lagged(n)) => {
                    tracing::debug!(missed = n, "client lagging; resending snapshots");
                    for t in topics.clone() {
                        snapshot(&mut conn, &hub, &actors, t, None).await?;
                    }
                }
                Err(broadcast::error::RecvError::Closed) => return Ok(()),
            },
        }
    }
}

async fn handle(
    conn: &mut Conn,
    hub: &HubHandle,
    actors: &Actors,
    topics: &mut HashSet<Topic>,
    conn_id: u64,
    msg: ClientMessage,
) -> anyhow::Result<()> {
    let id = msg.id();
    let (devices, dns, assess) = (&actors.devices, &actors.dns, &actors.assess);
    match msg {
        ClientMessage::Hello(_) => {
            send_msg(
                conn,
                &error(id, ErrorCode::InvalidRequest, "already connected"),
            )
            .await
        }
        ClientMessage::Subscribe(s) => {
            for t in s.topics {
                if topics.insert(t) {
                    snapshot(conn, hub, actors, t, id).await?;
                }
            }
            Ok(())
        }
        ClientMessage::Unsubscribe(s) => {
            for t in s.topics {
                topics.remove(&t);
            }
            Ok(())
        }
        ClientMessage::GetFlows(g) => {
            let flows = ask(hub, |reply| HubReq::Flows {
                filter: g.filter,
                limit: g.limit as usize,
                reply,
            })
            .await?;
            send_msg(
                conn,
                &ServerMessage::FlowsSnapshot(fit_flows_snapshot(p::FlowsSnapshot { id, flows })),
            )
            .await
        }
        ClientMessage::GetApps(g) => {
            let apps = ask(hub, |reply| HubReq::Apps {
                window_secs: g.window_secs,
                reply,
            })
            .await?;
            send_msg(
                conn,
                &ServerMessage::AppsSnapshot(p::AppsSnapshot { id, apps }),
            )
            .await
        }
        ClientMessage::GetDns(g) => {
            let events = ask(hub, |reply| HubReq::Dns {
                limit: g.limit as usize,
                since_ms: g.since_ms,
                reply,
            })
            .await?;
            send_msg(conn, &ServerMessage::DnsEvents(p::DnsEvents { id, events })).await
        }
        ClientMessage::GetStatus(_) => snapshot(conn, hub, actors, Topic::Status, id).await,
        ClientMessage::GetTools(_) => {
            let tools = vec![
                p::ToolInfo {
                    id: "tls.hello".into(),
                    name: "TLS hello inspection".into(),
                    enabled: true,
                },
                p::ToolInfo {
                    id: "dns.log".into(),
                    name: "DNS log".into(),
                    enabled: true,
                },
                p::ToolInfo {
                    id: "tls.ja4".into(),
                    name: "JA4 TLS client fingerprint".into(),
                    enabled: true,
                },
                p::ToolInfo {
                    id: "scan.detect".into(),
                    name: "Network scan detection".into(),
                    enabled: hub.scan_enabled,
                },
                p::ToolInfo {
                    id: "fingerprint.passive".into(),
                    name: "Passive device fingerprinting".into(),
                    enabled: hub.fingerprint_enabled,
                },
                p::ToolInfo {
                    id: "rules".into(),
                    name: "Rules (alert and block)".into(),
                    enabled: true,
                },
                p::ToolInfo {
                    id: "devices.scan".into(),
                    name: "Devices (network scan)".into(),
                    enabled: devices.enabled,
                },
                p::ToolInfo {
                    id: "assess".into(),
                    name: "Vulnerability assessment".into(),
                    enabled: assess.enabled,
                },
                p::ToolInfo {
                    id: "assess.external".into(),
                    name: "External posture (DNS, crt.sh, InternetDB)".into(),
                    enabled: assess.external_enabled,
                },
                p::ToolInfo {
                    id: "assess.import".into(),
                    name: "Import (Nmap and Nessus results)".into(),
                    enabled: assess.import_enabled,
                },
                p::ToolInfo {
                    id: crate::intel::TOOL_ID.into(),
                    name: "Threat intel (abuse.ch lists)".into(),
                    enabled: actors.intel.enabled,
                },
            ];
            send_msg(conn, &ServerMessage::Tools(p::Tools { id, tools })).await
        }
        ClientMessage::Ping(s) => send_msg(conn, &ServerMessage::Pong(s)).await,
        m @ (ClientMessage::GetFindings(_)
        | ClientMessage::AckFindings(_)
        | ClientMessage::DeleteFindings(_)
        | ClientMessage::GetRules(_)
        | ClientMessage::SaveRule(_)
        | ClientMessage::DeleteRule(_)) => {
            let reply = ask(hub, |reply| HubReq::Call { msg: m, reply }).await?;
            send_msg(conn, &reply).await
        }
        m @ (ClientMessage::GetNetworks(_)
        | ClientMessage::StartScan(_)
        | ClientMessage::CancelScan(_)
        | ClientMessage::GetDevices(_)
        | ClientMessage::GetDevice(_)
        | ClientMessage::ForgetDevice(_)
        | ClientMessage::RenameNetwork(_)) => send_msg(conn, &devices.call(m).await).await,
        m @ (ClientMessage::SetResolver(_) | ClientMessage::GetResolver(_)) => {
            send_msg(conn, &dns.call(m).await).await
        }
        // Every assessment request is named here, so a new one cannot be silently swallowed.
        m @ (ClientMessage::ListEngagements(_)
        | ClientMessage::CreateEngagement(_)
        | ClientMessage::UpdateEngagement(_)
        | ClientMessage::CloseEngagement(_)
        | ClientMessage::SetIntrusive(_)
        | ClientMessage::StartAssessment(_)
        | ClientMessage::CancelAssessment(_)
        | ClientMessage::GetAssessFindings(_)
        | ClientMessage::AcknowledgeFinding(_)
        | ClientMessage::UpdateCveDb(_)
        | ClientMessage::CancelCveUpdate(_)
        | ClientMessage::GetCveDbStatus(_)
        | ClientMessage::GetReport(_)
        | ClientMessage::StartExternal(_)
        | ClientMessage::CancelExternal(_)
        | ClientMessage::GetExternal(_)
        | ClientMessage::GetNis2(_)
        | ClientMessage::SetNis2Answer(_)
        | ClientMessage::GetNis2Report(_)) => send_msg(conn, &assess.call(m).await).await,
        // AI usage sample. Every request is named so a new one cannot be silently swallowed.
        m @ (ClientMessage::GetAiUsage(_)
        | ClientMessage::ListCaptureInterfaces(_)
        | ClientMessage::StartAiSample(_)
        | ClientMessage::StopAiSample(_)
        | ClientMessage::DeleteAiSample(_)
        | ClientMessage::SetAiApproved(_)
        | ClientMessage::GetAiUsageReport(_)) => {
            send_msg(conn, &actors.aiusage.call(m).await).await
        }
        // Import sessions belong to the connection that began them.
        m @ (ClientMessage::ImportBegin(_)
        | ClientMessage::ImportBatch(_)
        | ClientMessage::ImportFinish(_)
        | ClientMessage::ImportCommit(_)
        | ClientMessage::ImportCancel(_)
        | ClientMessage::RematchImports(_)
        | ClientMessage::RemoveImport(_)
        | ClientMessage::GetImports(_)) => {
            send_msg(conn, &assess.call_from(conn_id, m).await).await
        }
        // Phase 5: TLS inspection. Every request is named so a new one cannot be silently swallowed.
        m @ (ClientMessage::GetTlsiStatus(_)
        | ClientMessage::CreateCa(_)
        | ClientMessage::RemoveCa(_)
        | ClientMessage::ExportCaCert(_)
        | ClientMessage::SetInspectedApps(_)
        | ClientMessage::SetBypassDomains(_)
        | ClientMessage::GetExchanges(_)
        | ClientMessage::RevealHeader(_)
        | ClientMessage::ClearExchanges(_)) => send_msg(conn, &actors.tlsi.call(m).await).await,
        // Threat intel. Every request is named so a new one cannot be silently swallowed.
        m @ (ClientMessage::GetIntelStatus(_)
        | ClientMessage::UpdateIntel(_)
        | ClientMessage::CancelIntelUpdate(_)) => send_msg(conn, &actors.intel.call(m).await).await,
    }
}
