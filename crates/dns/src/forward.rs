use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use hickory_proto::op::{Message, MessageType, Query, ResponseCode};
use hickory_proto::rr::RData;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{Semaphore, mpsc, watch};
use tokio::task::JoinSet;
use tokio::time::timeout;

use crate::policy::{Decision, Policy};

/// Receive buffer for client UDP queries.
const UDP_BUF: usize = 4096;
/// Receive buffer for upstream UDP replies: any datagram fits, so a large
/// EDNS answer is never cut short.
const UPSTREAM_UDP_BUF: usize = 65_535;
/// Largest DNS message over TCP.
const TCP_MAX: usize = 65_535;
/// Idle time before a TCP client connection is closed.
const TCP_IDLE: Duration = Duration::from_secs(10);
/// Pause after an accept error caused by resource exhaustion.
const ACCEPT_BACKOFF: Duration = Duration::from_millis(100);
/// Most answers kept in a record.
const MAX_ANSWERS: usize = 64;

#[derive(Debug, Clone)]
pub struct ForwardConfig {
    pub listen: SocketAddr,
    pub upstream_timeout: Duration,
    pub max_in_flight: usize,
}

/// One handled query, for the log.
#[derive(Debug, Clone)]
pub struct QueryRecord {
    pub ts_ms: i64,
    pub qname: String,
    pub qtype: String,
    pub rcode: String,
    /// Addresses and CNAME targets.
    pub answers: Vec<String>,
    pub upstream: Option<SocketAddr>,
    pub decision: Decision,
    pub duration_ms: u32,
}

pub struct Forwarder {
    pub local_addr: SocketAddr,
    cfg: ForwardConfig,
    udp: Arc<UdpSocket>,
    tcp: TcpListener,
}

#[derive(Clone)]
struct Ctx {
    cfg: ForwardConfig,
    upstreams: watch::Receiver<Vec<SocketAddr>>,
    policy: watch::Receiver<Arc<dyn Policy>>,
    records: mpsc::Sender<QueryRecord>,
}

impl Forwarder {
    /// Binds UDP and TCP on the same port.
    pub async fn bind(cfg: ForwardConfig) -> std::io::Result<Forwarder> {
        let udp = UdpSocket::bind(cfg.listen).await?;
        let local_addr = udp.local_addr()?;
        let tcp = TcpListener::bind(local_addr).await?;
        Ok(Forwarder {
            local_addr,
            cfg,
            udp: Arc::new(udp),
            tcp,
        })
    }

    /// Serves until a fatal socket error.
    pub async fn run(
        self,
        upstreams: watch::Receiver<Vec<SocketAddr>>,
        policy: watch::Receiver<Arc<dyn Policy>>,
        records: mpsc::Sender<QueryRecord>,
    ) -> std::io::Error {
        let limit = Arc::new(Semaphore::new(self.cfg.max_in_flight));
        let conns = Arc::new(Semaphore::new(self.cfg.max_in_flight.max(1)));
        let ctx = Ctx {
            cfg: self.cfg,
            upstreams,
            policy,
            records,
        };
        let mut buf = [0u8; UDP_BUF];
        // Owns every per-query and per-connection task: dropping `run` aborts them all.
        let mut tasks: JoinSet<()> = JoinSet::new();
        loop {
            tokio::select! {
                Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
                r = self.udp.recv_from(&mut buf) => {
                    let (n, peer) = match r {
                        Ok(v) => v,
                        // ICMP errors from earlier replies surface as recv errors on some OSes
                        Err(e) if matches!(e.kind(),
                            std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::Interrupted) => continue,
                        Err(e) => return e,
                    };
                    let Some(q) = parse_query(&buf[..n]) else { continue };
                    let bytes = buf[..n].to_vec();
                    let udp = self.udp.clone();
                    let ctx = ctx.clone();
                    match limit.clone().try_acquire_owned() {
                        Ok(permit) => {
                            tasks.spawn(async move {
                                let _permit = permit;
                                let reply = resolve(&ctx, &bytes, &q, true).await;
                                let _ = udp.send_to(&reply, peer).await;
                            });
                        }
                        Err(_) => {
                            let reply = servfail(&q);
                            let _ = self.udp.send_to(&reply, peer).await;
                            send_record(&ctx, &q, &reply, None, Decision::Allow, Instant::now());
                        }
                    }
                }
                r = self.tcp.accept() => {
                    let (stream, _) = match r {
                        Ok(v) => v,
                        Err(e) if is_transient_accept(&e) => continue,
                        Err(e) if is_exhausted(&e) => {
                            // out of descriptors or buffers: back off instead of spinning
                            tokio::time::sleep(ACCEPT_BACKOFF).await;
                            continue;
                        }
                        Err(e) => return e,
                    };
                    let Ok(conn) = conns.clone().try_acquire_owned() else { continue };
                    let ctx = ctx.clone();
                    let limit = limit.clone();
                    tasks.spawn(async move {
                        let _conn = conn;
                        serve_tcp(stream, ctx, limit).await;
                    });
                }
            }
        }
    }
}

fn is_transient_accept(e: &std::io::Error) -> bool {
    use std::io::ErrorKind::*;
    matches!(
        e.kind(),
        ConnectionAborted | ConnectionReset | Interrupted | WouldBlock
    )
}

/// EMFILE, ENFILE, ENOBUFS, ENOMEM: retry after a pause.
fn is_exhausted(e: &std::io::Error) -> bool {
    matches!(
        e.raw_os_error(),
        Some(libc::EMFILE | libc::ENFILE | libc::ENOBUFS | libc::ENOMEM)
    )
}

/// A parsed client query: only plain queries with a question are served.
fn parse_query(bytes: &[u8]) -> Option<Message> {
    if bytes.len() < 12 {
        return None;
    }
    let m = Message::from_vec(bytes).ok()?;
    (m.metadata.message_type == MessageType::Query && !m.queries.is_empty()).then_some(m)
}

async fn serve_tcp(mut s: TcpStream, ctx: Ctx, limit: Arc<Semaphore>) {
    loop {
        let mut len = [0u8; 2];
        match timeout(TCP_IDLE, s.read_exact(&mut len)).await {
            Ok(Ok(_)) => {}
            _ => return,
        }
        let n = u16::from_be_bytes(len) as usize;
        let mut bytes = vec![0u8; n];
        match timeout(TCP_IDLE, s.read_exact(&mut bytes)).await {
            Ok(Ok(_)) => {}
            _ => return,
        }
        let Some(q) = parse_query(&bytes) else {
            // a malformed message on a stream cannot be skipped reliably
            return;
        };
        let reply = match limit.clone().try_acquire_owned() {
            Ok(_permit) => resolve(&ctx, &bytes, &q, false).await,
            Err(_) => {
                let r = servfail(&q);
                send_record(&ctx, &q, &r, None, Decision::Allow, Instant::now());
                r
            }
        };
        let Ok(l) = u16::try_from(reply.len()) else {
            return;
        };
        let mut out = Vec::with_capacity(reply.len() + 2);
        out.extend_from_slice(&l.to_be_bytes());
        out.extend_from_slice(&reply);
        if s.write_all(&out).await.is_err() {
            return;
        }
    }
}

/// Produces the reply for one query and logs it.
async fn resolve(ctx: &Ctx, bytes: &[u8], q: &Message, udp: bool) -> Vec<u8> {
    let started = Instant::now();
    if q.queries.len() != 1 {
        // a second question could carry a name the policy never saw
        let reply = error_reply(q, ResponseCode::FormErr);
        send_record(ctx, q, &reply, None, Decision::Allow, started);
        return reply;
    }
    let name = qname(&q.queries[0]);
    let policy = ctx.policy.borrow().clone();
    let decision = policy.decide(&name);
    if let Decision::Block { .. } = decision {
        let reply = error_reply(q, ResponseCode::NXDomain);
        send_record(ctx, q, &reply, None, decision, started);
        return reply;
    }
    let upstreams = ctx.upstreams.borrow().clone();
    let mut found = None;
    for up in upstreams {
        if let Some(r) = ask(up, bytes, &q.queries, ctx.cfg.upstream_timeout, !udp).await {
            found = Some((up, r));
            break;
        }
    }
    let Some((up, reply)) = found else {
        let reply = servfail(q);
        send_record(ctx, q, &reply, None, decision, started);
        return reply;
    };
    send_record(ctx, q, &reply, Some(up), decision, started);
    reply
}

/// Asks one upstream: UDP first, TCP when truncated and `tcp_retry` (the client
/// came over TCP; a UDP client gets the truncated reply and retries with us). `None` on timeout or failure.
async fn ask(
    up: SocketAddr,
    bytes: &[u8],
    question: &[Query],
    dur: Duration,
    tcp_retry: bool,
) -> Option<Vec<u8>> {
    let id = u16::from_be_bytes([bytes[0], bytes[1]]);
    let udp = timeout(dur, ask_udp(up, bytes, id, question))
        .await
        .ok()??;
    let truncated = udp.get(2).is_some_and(|b| b & 0x02 != 0);
    if !truncated || !tcp_retry {
        return Some(udp);
    }
    timeout(dur, ask_tcp(up, bytes, id, question)).await.ok()?
}

/// True when `reply` answers this id and question.
fn matches(reply: &[u8], id: u16, question: &[Query]) -> Option<bool> {
    if reply.len() < 12 {
        return None;
    }
    let m = Message::from_vec(reply).ok()?;
    Some(
        m.metadata.id == id
            && m.metadata.message_type == MessageType::Response
            && m.queries == question,
    )
}

async fn ask_udp(up: SocketAddr, bytes: &[u8], id: u16, question: &[Query]) -> Option<Vec<u8>> {
    let bind: SocketAddr = if up.is_ipv4() {
        (std::net::Ipv4Addr::UNSPECIFIED, 0).into()
    } else {
        (std::net::Ipv6Addr::UNSPECIFIED, 0).into()
    };
    let s = UdpSocket::bind(bind).await.ok()?;
    s.connect(up).await.ok()?;
    s.send(bytes).await.ok()?;
    let mut buf = vec![0u8; UPSTREAM_UDP_BUF];
    loop {
        let n = s.recv(&mut buf).await.ok()?;
        if matches(&buf[..n], id, question) == Some(true) {
            return Some(buf[..n].to_vec());
        }
    }
}

async fn ask_tcp(up: SocketAddr, bytes: &[u8], id: u16, question: &[Query]) -> Option<Vec<u8>> {
    let mut s = TcpStream::connect(up).await.ok()?;
    let mut out = Vec::with_capacity(bytes.len() + 2);
    out.extend_from_slice(&u16::try_from(bytes.len()).ok()?.to_be_bytes());
    out.extend_from_slice(bytes);
    s.write_all(&out).await.ok()?;
    let mut len = [0u8; 2];
    s.read_exact(&mut len).await.ok()?;
    let n = u16::from_be_bytes(len) as usize;
    if n > TCP_MAX {
        return None;
    }
    let mut reply = vec![0u8; n];
    s.read_exact(&mut reply).await.ok()?;
    (matches(&reply, id, question) == Some(true)).then_some(reply)
}

fn qname(q: &Query) -> String {
    q.name()
        .to_ascii()
        .to_ascii_lowercase()
        .trim_end_matches('.')
        .to_string()
}

fn error_reply(q: &Message, code: ResponseCode) -> Vec<u8> {
    let mut m = Message::response(q.metadata.id, q.metadata.op_code);
    m.metadata.recursion_desired = q.metadata.recursion_desired;
    m.metadata.recursion_available = true;
    m.metadata.response_code = code;
    m.add_queries(q.queries.iter().cloned());
    m.to_vec().unwrap_or_default()
}

fn servfail(q: &Message) -> Vec<u8> {
    error_reply(q, ResponseCode::ServFail)
}

fn send_record(
    ctx: &Ctx,
    q: &Message,
    reply: &[u8],
    upstream: Option<SocketAddr>,
    decision: Decision,
    started: Instant,
) {
    let (rcode, answers) = match Message::from_vec(reply) {
        Ok(m) => (format!("{:?}", m.metadata.response_code), answers(&m)),
        Err(_) => ("ServFail".to_string(), Vec::new()),
    };
    let rec = QueryRecord {
        ts_ms: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_millis() as i64),
        qname: qname(&q.queries[0]),
        qtype: q.queries[0].query_type().to_string(),
        rcode,
        answers,
        upstream,
        decision,
        duration_ms: u32::try_from(started.elapsed().as_millis()).unwrap_or(u32::MAX),
    };
    // a full channel drops the record, never the answer
    let _ = ctx.records.try_send(rec);
}

fn answers(m: &Message) -> Vec<String> {
    m.answers
        .iter()
        .take(MAX_ANSWERS)
        .filter_map(|r| match &r.data {
            RData::A(a) => Some(IpAddr::V4(a.0).to_string()),
            RData::AAAA(a) => Some(IpAddr::V6(a.0).to_string()),
            RData::CNAME(c) => Some(
                c.0.to_ascii()
                    .to_ascii_lowercase()
                    .trim_end_matches('.')
                    .to_string(),
            ),
            _ => None,
        })
        .collect()
}
