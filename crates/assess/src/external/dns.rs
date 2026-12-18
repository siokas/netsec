//! A small DNS client for TXT and MX lookups: one question per query, UDP
//! with one retry, TCP when the answer is truncated, answers capped.

use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::net::{IpAddr, SocketAddr};
use std::sync::Mutex;
use std::time::Duration;

use futures::future::BoxFuture;
use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::{DNSClass, Name, RData, RecordType};

/// What a lookup found. NXDOMAIN and an empty answer are results, not failures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Lookup {
    Records(Vec<String>),
    NxDomain,
    NoData,
}

/// Why a lookup failed. Carries no text from the network.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum LookupError {
    #[error("no DNS resolver left (loopback addresses are not used)")]
    NoResolver,
    #[error("the DNS query timed out")]
    Timeout,
    #[error("the DNS server answered SERVFAIL")]
    ServFail,
    #[error("the DNS server refused the query")]
    Refused,
    #[error("the DNS answer was malformed")]
    Malformed,
}

/// Queries sent and the servers they went to.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DnsUsage {
    pub queries: u32,
    pub servers: Vec<IpAddr>,
}

impl DnsUsage {
    /// `"14 DNS queries to 192.0.2.53"`, `"1 DNS query to 192.0.2.53, 192.0.2.54"`.
    pub fn sent_text(&self) -> String {
        if self.queries == 0 {
            return "no DNS query".into();
        }
        let servers = self
            .servers
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        let noun = if self.queries == 1 {
            "query"
        } else {
            "queries"
        };
        format!("{} DNS {noun} to {servers}", self.queries)
    }

    fn count(&mut self, server: IpAddr) {
        self.queries = self.queries.saturating_add(1);
        if !self.servers.contains(&server) {
            self.servers.push(server);
        }
    }
}

/// TXT and MX lookups, as the external checks need them.
pub trait Resolver: Send + Sync {
    fn txt<'a>(&'a self, name: &'a str) -> BoxFuture<'a, Result<Lookup, LookupError>>;
    fn mx<'a>(&'a self, name: &'a str) -> BoxFuture<'a, Result<Lookup, LookupError>>;
    /// Queries sent and servers used since the last call.
    fn take_usage(&self) -> DnsUsage;
    fn has_servers(&self) -> bool;
}

/// Sends one DNS message and returns the raw reply.
pub trait DnsTransport: Send + Sync {
    fn udp<'a>(
        &'a self,
        server: SocketAddr,
        query: &'a [u8],
        timeout: Duration,
    ) -> BoxFuture<'a, std::io::Result<Vec<u8>>>;
    /// The reply without its 2-byte length prefix.
    fn tcp<'a>(
        &'a self,
        server: SocketAddr,
        query: &'a [u8],
        timeout: Duration,
    ) -> BoxFuture<'a, std::io::Result<Vec<u8>>>;
}

/// The longest reply read, over UDP or TCP.
pub const MAX_ANSWER: usize = 64 * 1024;
/// Per attempt, UDP and TCP alike.
pub const UDP_TIMEOUT: Duration = Duration::from_secs(3);
/// Most records of the asked type read from one answer.
const MAX_RECORDS: usize = 64;
/// Longest TXT record kept (its strings joined).
const MAX_TXT: usize = 4096;

/// Real sockets: a connected UDP socket, or TCP with the 2-byte length prefix.
pub struct NetTransport;

fn timed_out() -> std::io::Error {
    std::io::Error::from(std::io::ErrorKind::TimedOut)
}

impl DnsTransport for NetTransport {
    fn udp<'a>(
        &'a self,
        server: SocketAddr,
        query: &'a [u8],
        timeout: Duration,
    ) -> BoxFuture<'a, std::io::Result<Vec<u8>>> {
        Box::pin(async move {
            let bind: SocketAddr = if server.is_ipv4() {
                (std::net::Ipv4Addr::UNSPECIFIED, 0).into()
            } else {
                (std::net::Ipv6Addr::UNSPECIFIED, 0).into()
            };
            let work = async {
                let sock = tokio::net::UdpSocket::bind(bind).await?;
                // Connected: the kernel drops datagrams from any other address.
                sock.connect(server).await?;
                sock.send(query).await?;
                let mut buf = vec![0u8; MAX_ANSWER + 1];
                let n = sock.recv(&mut buf).await?;
                buf.truncate(n);
                Ok(buf)
            };
            tokio::time::timeout(timeout, work)
                .await
                .unwrap_or_else(|_| Err(timed_out()))
        })
    }

    fn tcp<'a>(
        &'a self,
        server: SocketAddr,
        query: &'a [u8],
        timeout: Duration,
    ) -> BoxFuture<'a, std::io::Result<Vec<u8>>> {
        Box::pin(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let len = u16::try_from(query.len())
                .map_err(|_| std::io::Error::from(std::io::ErrorKind::InvalidInput))?;
            let work = async {
                let mut s = tokio::net::TcpStream::connect(server).await?;
                let mut out = Vec::with_capacity(query.len() + 2);
                out.extend_from_slice(&len.to_be_bytes());
                out.extend_from_slice(query);
                s.write_all(&out).await?;
                // A u16 length: never more than 64 KiB - 1.
                let n = usize::from(s.read_u16().await?);
                let mut buf = vec![0u8; n];
                s.read_exact(&mut buf).await?;
                Ok(buf)
            };
            tokio::time::timeout(timeout, work)
                .await
                .unwrap_or_else(|_| Err(timed_out()))
        })
    }
}

/// The client: a list of servers, tried in order with one retry.
pub struct DnsClient<T: DnsTransport> {
    servers: Vec<SocketAddr>,
    transport: T,
    usage: Mutex<DnsUsage>,
}

fn usable(addr: &SocketAddr) -> bool {
    let ip = match addr.ip() {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        v4 => v4,
    };
    !ip.is_loopback() && !ip.is_unspecified()
}

fn random_id() -> u16 {
    let mut h = RandomState::new().build_hasher();
    h.write_u8(0);
    // Truncation is the point: any 16 bits of the hash will do.
    #[allow(clippy::cast_possible_truncation)]
    {
        h.finish() as u16
    }
}

fn query_bytes(id: u16, name: &Name, rtype: RecordType) -> Option<Vec<u8>> {
    let mut m = Message::new(id, MessageType::Query, OpCode::Query);
    m.metadata.recursion_desired = true;
    let mut q = Query::query(name.clone(), rtype);
    q.query_class = DNSClass::IN;
    m.add_query(q);
    m.to_vec().ok()
}

fn lower_name(n: &Name) -> String {
    n.to_ascii().trim_end_matches('.').to_ascii_lowercase()
}

/// The reply, if it answers exactly our question.
fn accept(reply: &[u8], id: u16, name: &str, rtype: RecordType) -> Result<Message, LookupError> {
    if reply.len() > MAX_ANSWER {
        return Err(LookupError::Malformed);
    }
    let m = Message::from_vec(reply).map_err(|_| LookupError::Malformed)?;
    let same_question = match m.queries.as_slice() {
        [q] => {
            q.query_type() == rtype
                && q.query_class() == DNSClass::IN
                && lower_name(q.name()) == name
        }
        _ => false,
    };
    if m.metadata.message_type != MessageType::Response || m.metadata.id != id || !same_question {
        return Err(LookupError::Malformed);
    }
    Ok(m)
}

fn classify(m: &Message, rtype: RecordType) -> Result<Lookup, LookupError> {
    match m.metadata.response_code {
        ResponseCode::NoError => {}
        ResponseCode::NXDomain => return Ok(Lookup::NxDomain),
        ResponseCode::ServFail => return Err(LookupError::ServFail),
        _ => return Err(LookupError::Refused),
    }
    let mut out = Vec::new();
    for r in m
        .answers
        .iter()
        .filter(|r| r.record_type() == rtype)
        .take(MAX_RECORDS)
    {
        match &r.data {
            RData::TXT(t) => {
                let mut joined: Vec<u8> = Vec::new();
                for part in t.txt_data.iter() {
                    let room = MAX_TXT - joined.len();
                    joined.extend_from_slice(part.get(..room.min(part.len())).unwrap_or(&[]));
                    if joined.len() >= MAX_TXT {
                        break;
                    }
                }
                out.push(String::from_utf8_lossy(&joined).into_owned());
            }
            RData::MX(mx) => out.push(lower_name(&mx.exchange)),
            _ => {}
        }
    }
    Ok(if out.is_empty() {
        Lookup::NoData
    } else {
        Lookup::Records(out)
    })
}

fn io_error(e: &std::io::Error) -> LookupError {
    match e.kind() {
        std::io::ErrorKind::ConnectionRefused => LookupError::Refused,
        _ => LookupError::Timeout,
    }
}

impl<T: DnsTransport> DnsClient<T> {
    /// Drops loopback and unspecified addresses (also IPv4-mapped ones).
    pub fn new(servers: Vec<SocketAddr>, transport: T) -> Self {
        let mut kept: Vec<SocketAddr> = Vec::new();
        for s in servers.into_iter().filter(usable) {
            if !kept.contains(&s) {
                kept.push(s);
            }
        }
        Self {
            servers: kept,
            transport,
            usage: Mutex::new(DnsUsage::default()),
        }
    }

    pub fn servers(&self) -> &[SocketAddr] {
        &self.servers
    }

    fn count(&self, server: SocketAddr) {
        if let Ok(mut u) = self.usage.lock() {
            u.count(server.ip());
        }
    }

    /// One attempt at `server`: UDP, then TCP when the reply is truncated.
    async fn attempt(
        &self,
        server: SocketAddr,
        query: &[u8],
        id: u16,
        name: &str,
        rtype: RecordType,
    ) -> Result<Lookup, LookupError> {
        self.count(server);
        let raw = self
            .transport
            .udp(server, query, UDP_TIMEOUT)
            .await
            .map_err(|e| io_error(&e))?;
        let mut m = accept(&raw, id, name, rtype)?;
        if m.metadata.truncation {
            self.count(server);
            let raw = self
                .transport
                .tcp(server, query, UDP_TIMEOUT)
                .await
                .map_err(|e| io_error(&e))?;
            m = accept(&raw, id, name, rtype)?;
        }
        classify(&m, rtype)
    }

    async fn lookup(&self, name: &str, rtype: RecordType) -> Result<Lookup, LookupError> {
        let Some(first) = self.servers.first().copied() else {
            return Err(LookupError::NoResolver);
        };
        let wanted = name.trim_end_matches('.').to_ascii_lowercase();
        let qname = Name::from_ascii(format!("{wanted}.")).map_err(|_| LookupError::Malformed)?;
        let retry = self
            .servers
            .get(1 % self.servers.len())
            .copied()
            .unwrap_or(first);
        let mut last = LookupError::Timeout;
        for server in [first, retry] {
            let id = random_id();
            let Some(query) = query_bytes(id, &qname, rtype) else {
                return Err(LookupError::Malformed);
            };
            match self.attempt(server, &query, id, &wanted, rtype).await {
                Ok(l) => return Ok(l),
                Err(e) => last = e,
            }
        }
        Err(last)
    }
}

impl<T: DnsTransport> Resolver for DnsClient<T> {
    fn txt<'a>(&'a self, name: &'a str) -> BoxFuture<'a, Result<Lookup, LookupError>> {
        Box::pin(self.lookup(name, RecordType::TXT))
    }

    fn mx<'a>(&'a self, name: &'a str) -> BoxFuture<'a, Result<Lookup, LookupError>> {
        Box::pin(self.lookup(name, RecordType::MX))
    }

    fn take_usage(&self) -> DnsUsage {
        self.usage
            .lock()
            .map(|mut u| std::mem::take(&mut *u))
            .unwrap_or_default()
    }

    fn has_servers(&self) -> bool {
        !self.servers.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::op::{Message, MessageType, OpCode, ResponseCode};
    use hickory_proto::rr::rdata::{MX, TXT};
    use hickory_proto::rr::{Name, RData, Record};
    use std::io;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    type Handler = Box<dyn Fn(usize, SocketAddr, &[u8]) -> io::Result<Vec<u8>> + Send + Sync>;

    /// Calls `udp`/`tcp` with the attempt number (0-based, per kind).
    struct FakeTransport {
        udp: Handler,
        tcp: Handler,
        udp_calls: AtomicUsize,
        tcp_calls: AtomicUsize,
        seen: Mutex<Vec<SocketAddr>>,
    }

    impl FakeTransport {
        fn new(udp: Handler, tcp: Handler) -> Self {
            Self {
                udp,
                tcp,
                udp_calls: AtomicUsize::new(0),
                tcp_calls: AtomicUsize::new(0),
                seen: Mutex::new(Vec::new()),
            }
        }
        fn udp_only(udp: Handler) -> Self {
            Self::new(udp, Box::new(|_, _, _| panic!("no TCP expected")))
        }
    }

    impl DnsTransport for FakeTransport {
        fn udp<'a>(
            &'a self,
            server: SocketAddr,
            query: &'a [u8],
            _timeout: Duration,
        ) -> BoxFuture<'a, io::Result<Vec<u8>>> {
            let n = self.udp_calls.fetch_add(1, Ordering::SeqCst);
            self.seen.lock().unwrap().push(server);
            let r = (self.udp)(n, server, query);
            Box::pin(async move { r })
        }
        fn tcp<'a>(
            &'a self,
            server: SocketAddr,
            query: &'a [u8],
            _timeout: Duration,
        ) -> BoxFuture<'a, io::Result<Vec<u8>>> {
            let n = self.tcp_calls.fetch_add(1, Ordering::SeqCst);
            self.seen.lock().unwrap().push(server);
            let r = (self.tcp)(n, server, query);
            Box::pin(async move { r })
        }
    }

    fn sa(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    const S1: &str = "192.0.2.53:53";
    const S2: &str = "192.0.2.54:53";

    /// A reply to `query` with the given rcode and answers.
    fn reply(query: &[u8], rcode: ResponseCode, answers: Vec<RData>) -> Message {
        let q = Message::from_vec(query).unwrap();
        let mut m = Message::new(q.metadata.id, MessageType::Response, OpCode::Query);
        m.metadata.response_code = rcode;
        let question = q.queries[0].clone();
        let owner = question.name().clone();
        m.add_query(question);
        for a in answers {
            m.add_answer(Record::from_rdata(owner.clone(), 60, a));
        }
        m
    }

    fn txt(parts: &[&str]) -> RData {
        RData::TXT(TXT::try_new(parts.iter().map(|p| p.as_bytes().to_vec())).unwrap())
    }

    fn ok_txt(query: &[u8], parts: &[&str]) -> Vec<u8> {
        reply(query, ResponseCode::NoError, vec![txt(parts)])
            .to_vec()
            .unwrap()
    }

    fn client(t: FakeTransport) -> DnsClient<FakeTransport> {
        DnsClient::new(vec![sa(S1)], t)
    }

    #[tokio::test]
    async fn nxdomain_and_empty_answer_are_results() {
        let c = client(FakeTransport::udp_only(Box::new(|_, _, q| {
            Ok(reply(q, ResponseCode::NXDomain, vec![]).to_vec().unwrap())
        })));
        assert_eq!(c.txt("example.com").await, Ok(Lookup::NxDomain));
        let c = client(FakeTransport::udp_only(Box::new(|_, _, q| {
            Ok(reply(q, ResponseCode::NoError, vec![]).to_vec().unwrap())
        })));
        assert_eq!(c.txt("example.com").await, Ok(Lookup::NoData));
        // An answer of another type is not read.
        let c = client(FakeTransport::udp_only(Box::new(|_, _, q| {
            Ok(reply(
                q,
                ResponseCode::NoError,
                vec![RData::MX(MX::new(
                    10,
                    Name::from_ascii("mx.example.com.").unwrap(),
                ))],
            )
            .to_vec()
            .unwrap())
        })));
        assert_eq!(c.txt("example.com").await, Ok(Lookup::NoData));
    }

    #[tokio::test]
    async fn mx_yields_exchange_names() {
        let c = client(FakeTransport::udp_only(Box::new(|_, _, q| {
            Ok(reply(
                q,
                ResponseCode::NoError,
                vec![RData::MX(MX::new(
                    10,
                    Name::from_ascii("MX1.Example.com.").unwrap(),
                ))],
            )
            .to_vec()
            .unwrap())
        })));
        assert_eq!(
            c.mx("example.com").await,
            Ok(Lookup::Records(vec!["mx1.example.com".into()]))
        );
    }

    #[tokio::test]
    async fn txt_strings_are_joined_and_capped() {
        let c = client(FakeTransport::udp_only(Box::new(|_, _, q| {
            Ok(ok_txt(q, &["v=spf1 ", "-all"]))
        })));
        assert_eq!(
            c.txt("example.com").await,
            Ok(Lookup::Records(vec!["v=spf1 -all".into()]))
        );
        let big: Vec<String> = (0..20).map(|_| "x".repeat(250)).collect();
        let c = client(FakeTransport::udp_only(Box::new(move |_, _, q| {
            let parts: Vec<&str> = big.iter().map(String::as_str).collect();
            Ok(ok_txt(q, &parts))
        })));
        let Ok(Lookup::Records(r)) = c.txt("example.com").await else {
            panic!()
        };
        assert_eq!(r[0].len(), 4096);
    }

    #[tokio::test]
    async fn servfail_is_a_failure() {
        let c = client(FakeTransport::udp_only(Box::new(|_, _, q| {
            Ok(reply(q, ResponseCode::ServFail, vec![]).to_vec().unwrap())
        })));
        assert_eq!(c.txt("example.com").await, Err(LookupError::ServFail));
        let c = client(FakeTransport::udp_only(Box::new(|_, _, q| {
            Ok(reply(q, ResponseCode::Refused, vec![]).to_vec().unwrap())
        })));
        assert_eq!(c.txt("example.com").await, Err(LookupError::Refused));
    }

    #[tokio::test]
    async fn reply_with_wrong_id_is_a_failed_attempt_and_retried() {
        let c = client(FakeTransport::udp_only(Box::new(|n, _, q| {
            let mut m = reply(q, ResponseCode::NoError, vec![txt(&["v=spf1 -all"])]);
            if n == 0 {
                m.metadata.id = m.metadata.id.wrapping_add(1);
            }
            Ok(m.to_vec().unwrap())
        })));
        assert!(matches!(c.txt("example.com").await, Ok(Lookup::Records(_))));
        assert_eq!(c.take_usage().queries, 2);
        assert_eq!(c.take_usage().queries, 0);
    }

    #[tokio::test]
    async fn reply_for_another_question_is_malformed() {
        let c = client(FakeTransport::udp_only(Box::new(|_, _, q| {
            let mut asked = Message::from_vec(q).unwrap();
            asked.queries[0].name = Name::from_ascii("other.com.").unwrap();
            let other = asked.to_vec().unwrap();
            Ok(ok_txt(&other, &["v=spf1 -all"]))
        })));
        assert_eq!(c.txt("example.com").await, Err(LookupError::Malformed));
        // A query, not a response, is not accepted either.
        let c = client(FakeTransport::udp_only(Box::new(|_, _, q| Ok(q.to_vec()))));
        assert_eq!(c.txt("example.com").await, Err(LookupError::Malformed));
    }

    #[tokio::test]
    async fn question_name_matches_case_insensitively() {
        let c = client(FakeTransport::udp_only(Box::new(|_, _, q| {
            let mut asked = Message::from_vec(q).unwrap();
            asked.queries[0].name = Name::from_ascii("EXAMPLE.com.").unwrap();
            let other = asked.to_vec().unwrap();
            Ok(ok_txt(&other, &["v=spf1 -all"]))
        })));
        assert!(matches!(c.txt("example.com").await, Ok(Lookup::Records(_))));
    }

    #[tokio::test]
    async fn garbage_bytes_do_not_panic() {
        let c = client(FakeTransport::udp_only(Box::new(|_, _, _| {
            Ok(vec![0xff; 7])
        })));
        assert_eq!(c.txt("example.com").await, Err(LookupError::Malformed));
        let c = client(FakeTransport::udp_only(Box::new(|_, _, _| Ok(vec![]))));
        assert_eq!(c.txt("example.com").await, Err(LookupError::Malformed));
    }

    #[tokio::test]
    async fn truncated_udp_reply_is_retried_over_tcp() {
        let t = FakeTransport::new(
            Box::new(|_, _, q| {
                let mut m = reply(q, ResponseCode::NoError, vec![]);
                m.metadata.truncation = true;
                Ok(m.to_vec().unwrap())
            }),
            Box::new(|_, s, q| {
                assert_eq!(s, sa(S1));
                Ok(ok_txt(q, &["v=spf1 -all"]))
            }),
        );
        let c = client(t);
        assert_eq!(
            c.txt("example.com").await,
            Ok(Lookup::Records(vec!["v=spf1 -all".into()]))
        );
        assert_eq!(c.take_usage().queries, 2);
    }

    #[tokio::test]
    async fn tcp_answer_over_64_kib_is_refused() {
        let t = FakeTransport::new(
            Box::new(|_, _, q| {
                let mut m = reply(q, ResponseCode::NoError, vec![]);
                m.metadata.truncation = true;
                Ok(m.to_vec().unwrap())
            }),
            Box::new(|_, _, q| {
                let mut b = ok_txt(q, &["v=spf1 -all"]);
                b.resize(70_000, 0);
                Ok(b)
            }),
        );
        let c = client(t);
        assert_eq!(c.txt("example.com").await, Err(LookupError::Malformed));
        // Bounded: two UDP attempts, each with one TCP query.
        assert!(c.take_usage().queries <= 4);
        // An oversized UDP reply is refused too.
        let c = client(FakeTransport::udp_only(Box::new(|_, _, q| {
            let mut b = ok_txt(q, &["v=spf1 -all"]);
            b.resize(MAX_ANSWER + 1, 0);
            Ok(b)
        })));
        assert_eq!(c.txt("example.com").await, Err(LookupError::Malformed));
    }

    #[tokio::test]
    async fn timeout_retries_once_on_the_next_server() {
        let t = FakeTransport::udp_only(Box::new(|n, _, q| {
            if n == 0 {
                Err(io::Error::from(io::ErrorKind::TimedOut))
            } else {
                Ok(ok_txt(q, &["v=spf1 -all"]))
            }
        }));
        let c = DnsClient::new(vec![sa(S1), sa(S2)], t);
        assert!(matches!(c.txt("example.com").await, Ok(Lookup::Records(_))));
        assert_eq!(*c.transport.seen.lock().unwrap(), [sa(S1), sa(S2)]);
        let u = c.take_usage();
        assert_eq!(u.queries, 2);
        assert_eq!(u.servers, [sa(S1).ip(), sa(S2).ip()]);

        let t = FakeTransport::udp_only(Box::new(|_, _, _| {
            Err(io::Error::from(io::ErrorKind::TimedOut))
        }));
        let c = DnsClient::new(vec![sa(S1), sa(S2)], t);
        assert_eq!(c.txt("example.com").await, Err(LookupError::Timeout));
        assert_eq!(c.transport.udp_calls.load(Ordering::SeqCst), 2);
        // With one server, the retry goes to the same one.
        let t = FakeTransport::udp_only(Box::new(|_, _, _| {
            Err(io::Error::from(io::ErrorKind::TimedOut))
        }));
        let c = client(t);
        assert_eq!(c.txt("example.com").await, Err(LookupError::Timeout));
        assert_eq!(*c.transport.seen.lock().unwrap(), [sa(S1), sa(S1)]);
        assert_eq!(c.take_usage().servers, [sa(S1).ip()]);
    }

    #[tokio::test]
    async fn loopback_servers_are_dropped() {
        let c = DnsClient::new(
            vec![
                sa("127.0.0.1:53"),
                sa("[::1]:53"),
                sa("[::ffff:127.0.0.1]:53"),
                sa("0.0.0.0:53"),
                sa(S1),
            ],
            FakeTransport::udp_only(Box::new(|_, _, q| Ok(ok_txt(q, &["x"])))),
        );
        assert_eq!(c.servers(), [sa(S1)]);
        assert!(c.has_servers());
        let c = DnsClient::new(
            vec![sa("127.0.0.1:53"), sa("[::1]:53")],
            FakeTransport::udp_only(Box::new(|_, _, _| panic!("never sent"))),
        );
        assert!(!c.has_servers());
        assert_eq!(c.txt("example.com").await, Err(LookupError::NoResolver));
        assert_eq!(c.mx("example.com").await, Err(LookupError::NoResolver));
        assert_eq!(c.take_usage(), DnsUsage::default());
    }

    #[tokio::test]
    async fn bad_names_are_not_sent() {
        let c = client(FakeTransport::udp_only(Box::new(|_, _, _| {
            panic!("never sent")
        })));
        let long = format!("{}.com", "a".repeat(300));
        assert_eq!(c.txt(&long).await, Err(LookupError::Malformed));
    }

    #[test]
    fn sent_text() {
        let one = IpAddr::from([192, 0, 2, 53]);
        let two = IpAddr::from([192, 0, 2, 54]);
        assert_eq!(
            DnsUsage {
                queries: 14,
                servers: vec![one]
            }
            .sent_text(),
            "14 DNS queries to 192.0.2.53"
        );
        assert_eq!(
            DnsUsage {
                queries: 1,
                servers: vec![one, two]
            }
            .sent_text(),
            "1 DNS query to 192.0.2.53, 192.0.2.54"
        );
        assert_eq!(DnsUsage::default().sent_text(), "no DNS query");
    }

    #[tokio::test]
    async fn net_transport_talks_to_a_loopback_server() {
        // A loopback UDP server answering one query: exercises the real
        // socket code without leaving the machine.
        let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let mut buf = vec![0u8; 512];
            let (n, from) = sock.recv_from(&mut buf).await.unwrap();
            let r = ok_txt(&buf[..n], &["hello"]);
            sock.send_to(&r, from).await.unwrap();
        });
        let q = query_bytes(
            7,
            &Name::from_ascii("example.com.").unwrap(),
            RecordType::TXT,
        )
        .unwrap();
        let r = NetTransport.udp(addr, &q, UDP_TIMEOUT).await.unwrap();
        assert_eq!(Message::from_vec(&r).unwrap().metadata.id, 7);
        server.await.unwrap();

        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let server = tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let (mut s, _) = l.accept().await.unwrap();
            let len = s.read_u16().await.unwrap();
            let mut q = vec![0u8; usize::from(len)];
            s.read_exact(&mut q).await.unwrap();
            let r = ok_txt(&q, &["hello"]);
            s.write_u16(u16::try_from(r.len()).unwrap()).await.unwrap();
            s.write_all(&r).await.unwrap();
        });
        let r = NetTransport.tcp(addr, &q, UDP_TIMEOUT).await.unwrap();
        assert_eq!(Message::from_vec(&r).unwrap().metadata.id, 7);
        server.await.unwrap();

        // Nobody answers: a timeout, not a hang.
        let quiet = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let e = NetTransport
            .udp(quiet.local_addr().unwrap(), &q, Duration::from_millis(50))
            .await
            .unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::TimedOut);
    }
}
