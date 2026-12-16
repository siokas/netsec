use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::A;
use hickory_proto::rr::{Name, RData, Record, RecordType};
use netsec_dns::{Decision, ForwardConfig, Forwarder, Policy, QueryRecord};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{mpsc, watch};
use tokio::time::timeout;

struct Open;
impl Policy for Open {
    fn decide(&self, _: &str) -> Decision {
        Decision::Allow
    }
}

struct Fixed(&'static str, Decision);
impl Policy for Fixed {
    fn decide(&self, q: &str) -> Decision {
        if q == self.0 { self.1 } else { Decision::Allow }
    }
}

fn query(name: &str, id: u16) -> Vec<u8> {
    let mut m = Message::new(id, MessageType::Query, OpCode::Query);
    m.metadata.recursion_desired = true;
    m.add_query(Query::query(Name::from_ascii(name).unwrap(), RecordType::A));
    m.to_vec().unwrap()
}

fn answer_to(q: &[u8], ip: [u8; 4]) -> Vec<u8> {
    let q = Message::from_vec(q).unwrap();
    let mut m = Message::response(q.metadata.id, OpCode::Query);
    m.metadata.recursion_desired = true;
    m.metadata.recursion_available = true;
    m.add_queries(q.queries.iter().cloned());
    m.add_answer(Record::from_rdata(
        q.queries[0].name().clone(),
        60,
        RData::A(A(Ipv4Addr::from(ip))),
    ));
    m.to_vec().unwrap()
}

fn parse(b: &[u8]) -> Message {
    Message::from_vec(b).unwrap()
}

struct Harness {
    addr: SocketAddr,
    ups: watch::Sender<Vec<SocketAddr>>,
    _policy: watch::Sender<Arc<dyn Policy>>,
    records: mpsc::Receiver<QueryRecord>,
    task: tokio::task::JoinHandle<std::io::Error>,
}

impl Drop for Harness {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn start(
    upstreams: Vec<SocketAddr>,
    policy: Arc<dyn Policy>,
    timeout_ms: u64,
    max_in_flight: usize,
) -> Harness {
    let f = Forwarder::bind(ForwardConfig {
        listen: "127.0.0.1:0".parse().unwrap(),
        upstream_timeout: Duration::from_millis(timeout_ms),
        max_in_flight,
    })
    .await
    .unwrap();
    let addr = f.local_addr;
    let (ups, ups_rx) = watch::channel(upstreams);
    let (ptx, prx) = watch::channel(policy);
    let (rtx, records) = mpsc::channel(64);
    let task = tokio::spawn(f.run(ups_rx, prx, rtx));
    Harness {
        addr,
        ups,
        _policy: ptx,
        records,
        task,
    }
}

/// UDP upstream that answers every query with `ip`, counting queries.
async fn answering(ip: [u8; 4]) -> (SocketAddr, Arc<AtomicUsize>) {
    let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = s.local_addr().unwrap();
    let n = Arc::new(AtomicUsize::new(0));
    let n2 = n.clone();
    tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        loop {
            let (len, peer) = s.recv_from(&mut buf).await.unwrap();
            n2.fetch_add(1, Ordering::SeqCst);
            let _ = s.send_to(&answer_to(&buf[..len], ip), peer).await;
        }
    });
    (addr, n)
}

/// UDP upstream that reads queries and never answers.
async fn silent() -> SocketAddr {
    let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = s.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        while s.recv_from(&mut buf).await.is_ok() {}
    });
    addr
}

async fn ask_udp(to: SocketAddr, q: &[u8]) -> Vec<u8> {
    let c = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    c.send_to(q, to).await.unwrap();
    let mut buf = [0u8; 65535];
    let (n, _) = timeout(Duration::from_secs(3), c.recv_from(&mut buf))
        .await
        .expect("no reply")
        .unwrap();
    buf[..n].to_vec()
}

async fn next_record(h: &mut Harness) -> QueryRecord {
    timeout(Duration::from_secs(2), h.records.recv())
        .await
        .expect("no record")
        .unwrap()
}

#[tokio::test]
async fn forwards_and_preserves_answer() {
    let (up, _) = answering([93, 184, 216, 34]).await;
    let mut h = start(vec![up], Arc::new(Open), 1000, 64).await;
    let q = query("example.com.", 0x1234);
    let reply = ask_udp(h.addr, &q).await;
    assert_eq!(reply, answer_to(&q, [93, 184, 216, 34]));
    let r = next_record(&mut h).await;
    assert_eq!(r.qname, "example.com");
    assert_eq!(r.qtype, "A");
    assert_eq!(r.rcode, "NoError");
    assert_eq!(r.answers, vec!["93.184.216.34"]);
    assert_eq!(r.upstream, Some(up));
    assert_eq!(r.decision, Decision::Allow);
}

#[tokio::test]
async fn ignores_mismatched_and_duplicate_replies() {
    let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let up = s.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        let (n, peer) = s.recv_from(&mut buf).await.unwrap();
        let q = &buf[..n];
        let id = u16::from_be_bytes([q[0], q[1]]);
        let mut wrong_id = answer_to(q, [6, 6, 6, 6]);
        wrong_id[..2].copy_from_slice(&id.wrapping_add(1).to_be_bytes());
        let other_q = query("other.example.", id);
        let wrong_q = answer_to(&other_q, [7, 7, 7, 7]);
        let good = answer_to(q, [1, 2, 3, 4]);
        for p in [wrong_id, wrong_q, good.clone(), good] {
            s.send_to(&p, peer).await.unwrap();
        }
    });
    let h = start(vec![up], Arc::new(Open), 1000, 64).await;
    let q = query("example.com.", 0x4242);
    let c = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    c.send_to(&q, h.addr).await.unwrap();
    let mut buf = [0u8; 4096];
    let (n, _) = timeout(Duration::from_secs(2), c.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[..n], &answer_to(&q, [1, 2, 3, 4])[..]);
    assert!(
        timeout(Duration::from_millis(300), c.recv_from(&mut buf))
            .await
            .is_err(),
        "second reply reached the client"
    );
}

#[tokio::test]
async fn fails_over_to_next_upstream() {
    let dead = silent().await;
    let (good, _) = answering([9, 9, 9, 9]).await;
    let mut h = start(vec![dead, good], Arc::new(Open), 200, 64).await;
    let q = query("example.com.", 1);
    let t = Instant::now();
    let reply = ask_udp(h.addr, &q).await;
    assert!(t.elapsed() < Duration::from_secs(1));
    assert_eq!(reply, answer_to(&q, [9, 9, 9, 9]));
    assert_eq!(next_record(&mut h).await.upstream, Some(good));
}

async fn tc_upstream() -> SocketAddr {
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let up = udp.local_addr().unwrap();
    let tcp = TcpListener::bind(up).await.unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        loop {
            let (n, peer) = udp.recv_from(&mut buf).await.unwrap();
            let mut m = parse(&answer_to(&buf[..n], [1, 1, 1, 1]));
            m.metadata.truncation = true;
            m.answers.clear();
            udp.send_to(&m.to_vec().unwrap(), peer).await.unwrap();
        }
    });
    tokio::spawn(async move {
        loop {
            let (mut s, _) = tcp.accept().await.unwrap();
            let mut len = [0u8; 2];
            s.read_exact(&mut len).await.unwrap();
            let mut q = vec![0u8; u16::from_be_bytes(len) as usize];
            s.read_exact(&mut q).await.unwrap();
            let a = answer_to(&q, [2, 2, 2, 2]);
            s.write_all(&(a.len() as u16).to_be_bytes()).await.unwrap();
            s.write_all(&a).await.unwrap();
        }
    });
    up
}

async fn ask_tcp(to: SocketAddr, q: &[u8]) -> Vec<u8> {
    let mut s = TcpStream::connect(to).await.unwrap();
    s.write_all(&(q.len() as u16).to_be_bytes()).await.unwrap();
    s.write_all(q).await.unwrap();
    let mut len = [0u8; 2];
    timeout(Duration::from_secs(2), s.read_exact(&mut len))
        .await
        .unwrap()
        .unwrap();
    let mut reply = vec![0u8; u16::from_be_bytes(len) as usize];
    s.read_exact(&mut reply).await.unwrap();
    reply
}

/// A reply with `n` A records (EDNS-sized, larger than 4096 bytes for n = 300).
fn big_answer_to(q: &[u8], n: u16) -> Vec<u8> {
    let q = Message::from_vec(q).unwrap();
    let mut m = Message::response(q.metadata.id, OpCode::Query);
    m.metadata.recursion_desired = true;
    m.metadata.recursion_available = true;
    m.add_queries(q.queries.iter().cloned());
    for i in 0..n {
        let [a, b] = i.to_be_bytes();
        m.add_answer(Record::from_rdata(
            q.queries[0].name().clone(),
            60,
            RData::A(A(Ipv4Addr::new(10, 0, a, b))),
        ));
    }
    m.to_vec().unwrap()
}

#[tokio::test]
async fn udp_reply_larger_than_4096_is_relayed() {
    let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let up = s.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        loop {
            let (n, peer) = s.recv_from(&mut buf).await.unwrap();
            s.send_to(&big_answer_to(&buf[..n], 300), peer)
                .await
                .unwrap();
        }
    });
    let mut h = start(vec![up], Arc::new(Open), 1000, 64).await;
    let q = query("many.example.", 0x4242);
    let want = big_answer_to(&q, 300);
    assert!(want.len() > 4096, "{} bytes", want.len());
    assert_eq!(ask_udp(h.addr, &q).await, want);
    let r = next_record(&mut h).await;
    assert_eq!(r.rcode, "NoError");
    assert_eq!(r.upstream, Some(up));
}

#[tokio::test]
async fn truncated_udp_is_relayed_and_tcp_retries_upstream() {
    let up = tc_upstream().await;
    let h = start(vec![up], Arc::new(Open), 1000, 64).await;
    // UDP client: the TC reply is relayed byte for byte
    let q = query("big.example.", 77);
    let reply = ask_udp(h.addr, &q).await;
    let mut tc = parse(&answer_to(&q, [1, 1, 1, 1]));
    tc.metadata.truncation = true;
    tc.answers.clear();
    assert_eq!(reply, tc.to_vec().unwrap());
    assert!(parse(&reply).metadata.truncation);
    // TCP client: the full answer comes from the upstream's TCP side
    let q = query("big.example.", 78);
    assert_eq!(ask_tcp(h.addr, &q).await, answer_to(&q, [2, 2, 2, 2]));
}

#[tokio::test]
async fn multi_question_is_formerr() {
    let (up, seen) = answering([1, 1, 1, 1]).await;
    let mut h = start(vec![up], Arc::new(Open), 1000, 64).await;
    let mut m = parse(&query("fine.example.", 0x0777));
    m.add_query(Query::query(
        Name::from_ascii("ads.example.").unwrap(),
        RecordType::A,
    ));
    let reply = ask_udp(h.addr, &m.to_vec().unwrap()).await;
    let r = parse(&reply);
    assert_eq!(r.metadata.response_code, ResponseCode::FormErr);
    assert_eq!(r.metadata.id, 0x0777);
    assert_eq!(seen.load(Ordering::SeqCst), 0);
    assert_eq!(next_record(&mut h).await.rcode, "FormErr");
}

#[tokio::test]
async fn dropping_run_releases_port() {
    let stuck = silent().await;
    let mut h = start(vec![stuck], Arc::new(Open), 5000, 64).await;
    let addr = h.addr;
    // an idle TCP client and a query in flight
    let mut client = TcpStream::connect(addr).await.unwrap();
    let c = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    c.send_to(&query("example.com.", 1), addr).await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    h.task.abort();
    let _ = (&mut h.task).await;
    // the idle TCP client sees its connection closed
    let mut b = [0u8; 1];
    let r = timeout(Duration::from_secs(1), client.read(&mut b))
        .await
        .expect("connection still open");
    assert!(matches!(r, Ok(0) | Err(_)));
    // both ports can be bound again
    let _u = UdpSocket::bind(addr).await.unwrap();
    let _t = TcpListener::bind(addr).await.unwrap();
}

#[tokio::test]
async fn tcp_clients_are_served() {
    let (up, _) = answering([5, 5, 5, 5]).await;
    let h = start(vec![up], Arc::new(Open), 1000, 64).await;
    let q = query("example.com.", 9);
    let mut s = TcpStream::connect(h.addr).await.unwrap();
    s.write_all(&(q.len() as u16).to_be_bytes()).await.unwrap();
    s.write_all(&q).await.unwrap();
    let mut len = [0u8; 2];
    timeout(Duration::from_secs(2), s.read_exact(&mut len))
        .await
        .unwrap()
        .unwrap();
    let mut reply = vec![0u8; u16::from_be_bytes(len) as usize];
    s.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply, answer_to(&q, [5, 5, 5, 5]));
}

#[tokio::test]
async fn no_upstream_is_servfail_fast() {
    let mut h = start(vec![], Arc::new(Open), 1000, 64).await;
    let q = query("example.com.", 3);
    let t = Instant::now();
    let reply = ask_udp(h.addr, &q).await;
    assert!(t.elapsed() < Duration::from_millis(50), "{:?}", t.elapsed());
    let m = parse(&reply);
    assert_eq!(m.metadata.response_code, ResponseCode::ServFail);
    assert_eq!(m.metadata.id, 3);
    let r = next_record(&mut h).await;
    assert_eq!(r.upstream, None);
    assert_eq!(r.rcode, "ServFail");
}

#[tokio::test]
async fn blocked_is_nxdomain_without_upstream() {
    let (up, seen) = answering([1, 1, 1, 1]).await;
    let policy = Arc::new(Fixed("ads.example", Decision::Block { rule_id: 7 }));
    let mut h = start(vec![up], policy, 1000, 64).await;
    let q = query("ADS.example.", 0x0abc);
    let reply = ask_udp(h.addr, &q).await;
    let m = parse(&reply);
    assert_eq!(m.metadata.response_code, ResponseCode::NXDomain);
    assert_eq!(m.metadata.id, 0x0abc);
    assert_eq!(m.queries, parse(&q).queries);
    assert_eq!(seen.load(Ordering::SeqCst), 0);
    let r = next_record(&mut h).await;
    assert_eq!(r.decision, Decision::Block { rule_id: 7 });
    assert_eq!(r.upstream, None);
}

#[tokio::test]
async fn would_block_still_forwards() {
    let (up, _) = answering([8, 8, 8, 8]).await;
    let policy = Arc::new(Fixed("ads.example", Decision::WouldBlock { rule_id: 7 }));
    let mut h = start(vec![up], policy, 1000, 64).await;
    let q = query("ads.example.", 5);
    assert_eq!(ask_udp(h.addr, &q).await, answer_to(&q, [8, 8, 8, 8]));
    assert_eq!(
        next_record(&mut h).await.decision,
        Decision::WouldBlock { rule_id: 7 }
    );
}

#[tokio::test]
async fn over_limit_is_servfail() {
    let stuck = silent().await;
    let h = start(vec![stuck], Arc::new(Open), 1000, 2).await;
    let c = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    for i in 0..10u16 {
        c.send_to(&query("example.com.", 100 + i), h.addr)
            .await
            .unwrap();
    }
    let mut servfail = 0;
    let deadline = Instant::now() + Duration::from_millis(100);
    let mut buf = [0u8; 4096];
    while let Ok(Ok((n, _))) = tokio::time::timeout_at(deadline.into(), c.recv_from(&mut buf)).await
    {
        if parse(&buf[..n]).metadata.response_code == ResponseCode::ServFail {
            servfail += 1;
        }
    }
    assert!(servfail >= 8, "only {servfail} SERVFAIL");
    // after the stuck ones time out, service resumes
    let (good, _) = answering([4, 4, 4, 4]).await;
    h.ups.send(vec![good]).unwrap();
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let q = query("example.com.", 999);
    assert_eq!(ask_udp(h.addr, &q).await, answer_to(&q, [4, 4, 4, 4]));
}

#[tokio::test]
async fn upstreams_update_live() {
    let (a, na) = answering([1, 1, 1, 1]).await;
    let (b, nb) = answering([2, 2, 2, 2]).await;
    let h = start(vec![a], Arc::new(Open), 1000, 64).await;
    ask_udp(h.addr, &query("example.com.", 1)).await;
    h.ups.send(vec![b]).unwrap();
    let q = query("example.com.", 2);
    assert_eq!(ask_udp(h.addr, &q).await, answer_to(&q, [2, 2, 2, 2]));
    assert_eq!(na.load(Ordering::SeqCst), 1);
    assert_eq!(nb.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn garbage_is_dropped() {
    let (up, _) = answering([3, 3, 3, 3]).await;
    let mut h = start(vec![up], Arc::new(Open), 1000, 64).await;
    let c = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    c.send_to(&[1, 2, 3], h.addr).await.unwrap();
    let mut noq = Message::new(5, MessageType::Query, OpCode::Query);
    noq.metadata.recursion_desired = true;
    c.send_to(&noq.to_vec().unwrap(), h.addr).await.unwrap();
    let mut buf = [0u8; 512];
    assert!(
        timeout(Duration::from_millis(300), c.recv_from(&mut buf))
            .await
            .is_err()
    );
    assert!(h.records.try_recv().is_err());
    let q = query("example.com.", 6);
    assert_eq!(ask_udp(h.addr, &q).await, answer_to(&q, [3, 3, 3, 3]));
}
