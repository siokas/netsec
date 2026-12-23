//! Runs the real daemon binary in replay mode (no root needed) and talks to
//! it over its Unix socket like the app does.

use etherparse::PacketBuilder;
use netsec_proto::v1::{ClientMessage, ServerMessage};
use pcap_file::DataLink;
use pcap_file::pcap::{PcapHeader, PcapPacket, PcapWriter};
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::{Child, Command};
use std::time::{Duration, Instant};

struct Daemon(Child);
impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn client_hello(sni: &str) -> Vec<u8> {
    let n = sni.as_bytes();
    let mut ext = vec![0, 0];
    ext.extend_from_slice(&((n.len() + 5) as u16).to_be_bytes());
    ext.extend_from_slice(&((n.len() + 3) as u16).to_be_bytes());
    ext.push(0);
    ext.extend_from_slice(&(n.len() as u16).to_be_bytes());
    ext.extend_from_slice(n);
    let mut body = vec![3, 3];
    body.extend_from_slice(&[1u8; 32]);
    body.extend_from_slice(&[0, 0, 2, 0x13, 0x01, 1, 0]);
    body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
    body.extend_from_slice(&ext);
    let mut hs = vec![1];
    hs.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    hs.extend_from_slice(&body);
    let mut rec = vec![0x16, 3, 1];
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(&hs);
    rec
}

fn write_pcap(path: &Path) {
    write_pcap_with(path, false)
}

fn write_pcap_with(path: &Path, scan: bool) {
    let me = [192, 168, 1, 20];
    let srv = [93, 184, 215, 14];
    let mut pkts: Vec<Vec<u8>> = Vec::new();
    // DNS answer for www.example.com → 93.184.215.14
    let mut dns = vec![0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0];
    dns.extend_from_slice(b"\x03www\x07example\x03com\x00\x00\x01\x00\x01");
    dns.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0x0e, 0x10, 0, 4]);
    dns.extend_from_slice(&srv);
    let mut b = Vec::new();
    PacketBuilder::ethernet2([4; 6], [2; 6])
        .ipv4([192, 168, 1, 1], me, 64)
        .udp(53, 61000)
        .write(&mut b, &dns)
        .unwrap();
    pkts.push(b);
    let mut syn = Vec::new();
    PacketBuilder::ethernet2([2; 6], [4; 6])
        .ipv4(me, srv, 64)
        .tcp(50123, 443, 100, 65535)
        .syn()
        .write(&mut syn, &[])
        .unwrap();
    pkts.push(syn);
    let mut hello = Vec::new();
    PacketBuilder::ethernet2([2; 6], [4; 6])
        .ipv4(me, srv, 64)
        .tcp(50123, 443, 101, 65535)
        .ack(1)
        .write(&mut hello, &client_hello("www.example.com"))
        .unwrap();
    pkts.push(hello);
    // A second flow to an address only known via DNS.
    let mut other = Vec::new();
    PacketBuilder::ethernet2([2; 6], [4; 6])
        .ipv4(me, srv, 64)
        .udp(55000, 443)
        .write(&mut other, &[0u8; 100])
        .unwrap();
    pkts.push(other);
    if scan {
        // SYN scan of 30 ports from another host on the LAN.
        for port in 1..=30u16 {
            let mut p = Vec::new();
            PacketBuilder::ethernet2([6; 6], [2; 6])
                .ipv4([192, 168, 1, 66], me, 64)
                .tcp(40000, port, 7, 1024)
                .syn()
                .write(&mut p, &[])
                .unwrap();
            pkts.push(p);
        }
    }

    let hdr = PcapHeader {
        datalink: DataLink::ETHERNET,
        ..Default::default()
    };
    let mut w = PcapWriter::with_header(std::fs::File::create(path).unwrap(), hdr).unwrap();
    for (i, p) in pkts.iter().enumerate() {
        let pkt = PcapPacket::new(
            Duration::from_millis(1_700_000_000_000 + i as u64 * 10),
            p.len() as u32,
            p,
        )
        .unwrap();
        w.write_packet(&pkt).unwrap();
    }
}

fn send(s: &mut UnixStream, msg: &ClientMessage) {
    let body = serde_json::to_vec(msg).unwrap();
    s.write_all(&(body.len() as u32).to_be_bytes()).unwrap();
    s.write_all(&body).unwrap();
}

fn send_raw(s: &mut UnixStream, body: &[u8]) {
    s.write_all(&(body.len() as u32).to_be_bytes()).unwrap();
    s.write_all(body).unwrap();
}

fn recv(s: &mut UnixStream) -> Option<ServerMessage> {
    let mut len = [0u8; 4];
    s.read_exact(&mut len).ok()?;
    let mut buf = vec![0u8; u32::from_be_bytes(len) as usize];
    s.read_exact(&mut buf).ok()?;
    Some(serde_json::from_slice(&buf).expect("daemon sends valid protocol messages"))
}

fn hello() -> ClientMessage {
    serde_json::from_str(
        r#"{"type":"hello","protocol":1,"encodings":["json"],"client":"e2e-test"}"#,
    )
    .unwrap()
}

fn connect(sock: &Path) -> UnixStream {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Ok(s) = UnixStream::connect(sock) {
            s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            return s;
        }
        assert!(Instant::now() < deadline, "daemon did not open its socket");
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn replay_end_to_end() {
    let dir = tempfile::tempdir().unwrap();
    let pcap = dir.path().join("t.pcap");
    let sock = dir.path().join("netsecd.sock");
    write_pcap(&pcap);
    std::fs::write(dir.path().join("empty.toml"), "").unwrap();
    let _d = Daemon(
        Command::new(env!("CARGO_BIN_EXE_netsecd"))
            .args(["--config", dir.path().join("empty.toml").to_str().unwrap()])
            .args([
                "--socket",
                sock.to_str().unwrap(),
                "--replay",
                pcap.to_str().unwrap(),
                "--replay-loop",
                "--no-file-log",
                "--rules",
                dir.path().join("rules.json").to_str().unwrap(),
                "--inventory",
                dir.path().join("inventory.json").to_str().unwrap(),
            ])
            .spawn()
            .unwrap(),
    );

    // Socket permissions are owner-only.
    let mut s = connect(&sock);
    let mode =
        std::os::unix::fs::PermissionsExt::mode(&std::fs::metadata(&sock).unwrap().permissions());
    assert_eq!(mode & 0o777, 0o600);

    send(&mut s, &hello());
    assert!(matches!(recv(&mut s), Some(ServerMessage::Welcome(w)) if w.protocol == 1));
    send_raw(
        &mut s,
        br#"{"type":"subscribe","id":1,"topics":["flows","status","apps"]}"#,
    );

    let deadline = Instant::now() + Duration::from_secs(10);
    let (mut saw_sni, mut saw_dns_name, mut saw_status, mut saw_app) = (false, false, false, false);
    while Instant::now() < deadline && !(saw_sni && saw_dns_name && saw_status && saw_app) {
        let Some(m) = recv(&mut s) else { break };
        let flows = match m {
            ServerMessage::FlowsSnapshot(f) => f.flows,
            ServerMessage::FlowsDelta(d) => d.upserts,
            ServerMessage::Status(st) => {
                saw_status = st.capture_mode == netsec_proto::v1::CaptureMode::Replay;
                continue;
            }
            ServerMessage::AppsDelta(_) | ServerMessage::AppsSnapshot(_) => {
                saw_app = true;
                continue;
            }
            _ => continue,
        };
        for f in flows {
            if f.tls.as_ref().and_then(|t| t.sni.as_deref()) == Some("www.example.com") {
                saw_sni = true;
                assert_eq!(f.remote.port, 443);
                assert_eq!(f.iface, "replay");
            }
            if f.proto == netsec_proto::v1::L4Proto::Udp
                && f.remote.port == 443
                && f.remote_name.source == netsec_proto::v1::NameSource::Dns
            {
                assert_eq!(f.remote_name.name.as_deref(), Some("www.example.com"));
                saw_dns_name = true;
            }
        }
    }
    assert!(saw_sni, "flow with SNI received");
    assert!(saw_dns_name, "flow named from DNS received");
    assert!(saw_status, "status received");
    assert!(saw_app, "app stats received");

    // Bad input is rejected without killing the session.
    send_raw(&mut s, br#"{"type":"get_flows","limit":0}"#);
    let mut got_error = false;
    for _ in 0..50 {
        match recv(&mut s) {
            Some(ServerMessage::Error(e)) => {
                assert_eq!(e.code, netsec_proto::v1::ErrorCode::InvalidRequest);
                got_error = true;
                break;
            }
            Some(_) => continue,
            None => break,
        }
    }
    assert!(got_error);
    send_raw(&mut s, br#"{"type":"ping","id":9}"#);
    let mut pong = false;
    for _ in 0..50 {
        if let Some(ServerMessage::Pong(p)) = recv(&mut s) {
            assert_eq!(p.id, Some(9));
            pong = true;
            break;
        }
    }
    assert!(pong, "session still works after an invalid request");

    // A client that skips the handshake is refused.
    let mut s2 = connect(&sock);
    send_raw(&mut s2, br#"{"type":"ping"}"#);
    assert!(
        matches!(recv(&mut s2), Some(ServerMessage::Error(e)) if e.code == netsec_proto::v1::ErrorCode::HandshakeRequired)
    );

    // Oversized frames end the session.
    let mut s3 = connect(&sock);
    s3.write_all(&(2u32 * 1024 * 1024).to_be_bytes()).unwrap();
    assert!(recv(&mut s3).is_none(), "connection closed");
}

/// Reads messages until `f` returns Some, or fails after `secs`.
fn wait_for<T>(s: &mut UnixStream, secs: u64, mut f: impl FnMut(ServerMessage) -> Option<T>) -> T {
    let deadline = Instant::now() + Duration::from_secs(secs);
    while Instant::now() < deadline {
        match recv(s) {
            Some(m) => {
                if let Some(v) = f(m) {
                    return v;
                }
            }
            None => panic!("connection closed or timed out"),
        }
    }
    panic!("expected message not received within {secs} s");
}

#[test]
fn rules_alerts_and_scan_detection() {
    use netsec_proto::v1::{EnforcementState, ErrorCode, RuleAction};
    let dir = tempfile::tempdir().unwrap();
    let pcap = dir.path().join("t.pcap");
    let sock = dir.path().join("netsecd.sock");
    let rules = dir.path().join("rules.json");
    write_pcap_with(&pcap, true);
    std::fs::write(dir.path().join("c.toml"), "[scan]\nwindow_secs = 1\n").unwrap();
    let _d = Daemon(
        Command::new(env!("CARGO_BIN_EXE_netsecd"))
            .args(["--config", dir.path().join("c.toml").to_str().unwrap()])
            .args(["--socket", sock.to_str().unwrap()])
            .args(["--replay", pcap.to_str().unwrap(), "--replay-loop"])
            .args(["--rules", rules.to_str().unwrap(), "--no-file-log"])
            .args([
                "--inventory",
                dir.path().join("inventory.json").to_str().unwrap(),
            ])
            .spawn()
            .unwrap(),
    );
    let mut s = connect(&sock);
    s.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
    send(&mut s, &hello());
    let w = wait_for(&mut s, 5, |m| match m {
        ServerMessage::Welcome(w) => Some(w),
        _ => None,
    });
    assert!(w.capabilities.iter().any(|c| c == "rules"));
    assert!(w.capabilities.iter().any(|c| c == "tlsi"), "{w:?}");
    // Replay never inspects TLS.
    send_raw(&mut s, br#"{"type":"get_tlsi_status","id":90}"#);
    let t = wait_for(&mut s, 5, |m| match m {
        ServerMessage::TlsiStatus(t) if t.id == Some(90) => Some(t),
        _ => None,
    });
    assert!(!t.active);
    assert_eq!(t.inactive_reason.as_deref(), Some("disabled"));

    send_raw(
        &mut s,
        br#"{"type":"subscribe","id":1,"topics":["findings","rules"]}"#,
    );
    let r = wait_for(&mut s, 5, |m| match m {
        ServerMessage::Rules(r) => Some(r),
        _ => None,
    });
    assert!(r.rules.is_empty());
    assert_eq!(
        r.enforcement.state,
        EnforcementState::Disabled,
        "replay never blocks"
    );

    // Dangerous block rules are refused.
    send_raw(
        &mut s,
        br#"{"type":"save_rule","id":2,"rule":{"name":"all","enabled":true,"action":"block","severity":"low","match":{"ip":"0.0.0.0/0"}}}"#,
    );
    let e = wait_for(&mut s, 5, |m| match m {
        ServerMessage::Error(e) => Some(e),
        _ => None,
    });
    assert_eq!(e.code, ErrorCode::InvalidRequest);

    send_raw(
        &mut s,
        br#"{"type":"save_rule","id":3,"rule":{"name":"No example","enabled":true,"action":"block","severity":"medium","match":{"host":"example.com"}}}"#,
    );
    let saved = wait_for(&mut s, 5, |m| match m {
        ServerMessage::RuleSaved(r) if r.id == Some(3) => Some(r.rule),
        _ => None,
    });
    assert_eq!(saved.action, RuleAction::Block);
    let mode =
        std::os::unix::fs::PermissionsExt::mode(&std::fs::metadata(&rules).unwrap().permissions());
    assert_eq!(mode & 0o777, 0o600, "rules file is private");

    // Expect: the scan alert, a rule alert (not enforced in replay), and a
    // rules push with hits and learned addresses.
    let (mut scan, mut blocked, mut counted) = (None, None, false);
    let deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline && !(scan.is_some() && blocked.is_some() && counted) {
        match recv(&mut s).expect("message") {
            ServerMessage::Finding(f) if f.tool_id == "scan.detect" => scan = Some(f),
            ServerMessage::Finding(f) if f.tool_id == "rules" => blocked = Some(f),
            ServerMessage::Rules(r) => {
                counted = r
                    .rules
                    .iter()
                    .any(|x| x.rule_id == saved.rule_id && x.hits > 0 && x.blocked > 0)
            }
            _ => {}
        }
    }
    let scan = scan.expect("port scan alert");
    assert_eq!(scan.data["kind"], "port_scan");
    assert_eq!(scan.data["source_ip"], "192.168.1.66");
    assert_eq!(scan.data["count"], 30);
    let blocked = blocked.expect("rule alert");
    assert_eq!(blocked.rule_id, Some(saved.rule_id));
    assert!(
        blocked.title.contains("www.example.com"),
        "{}",
        blocked.title
    );
    assert_eq!(blocked.data["enforced"], false);
    assert!(counted, "rule counters pushed");

    // Acknowledge everything; the change is pushed and get_findings reflects it.
    send_raw(&mut s, br#"{"type":"ack_findings","id":5,"all":true}"#);
    let changed = wait_for(&mut s, 5, |m| match m {
        ServerMessage::FindingsChanged(c) => Some(c),
        _ => None,
    });
    assert!(changed.acknowledged.contains(&scan.finding_id));

    send_raw(&mut s, br#"{"type":"get_tools","id":6}"#);
    let tools = wait_for(&mut s, 5, |m| match m {
        ServerMessage::Tools(t) => Some(t.tools),
        _ => None,
    });
    assert!(tools.iter().any(|t| t.id == "scan.detect" && t.enabled));

    // Deleting the rule persists.
    let del = format!(
        r#"{{"type":"delete_rule","id":7,"rule_id":{}}}"#,
        saved.rule_id
    );
    send_raw(&mut s, del.as_bytes());
    wait_for(&mut s, 5, |m| match m {
        ServerMessage::Ok(o) if o.id == Some(7) => Some(()),
        _ => None,
    });
    let stored: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&rules).unwrap()).unwrap();
    assert_eq!(stored["rules"].as_array().unwrap().len(), 0);
}

#[test]
fn devices_refused_in_replay() {
    use netsec_proto::v1::ErrorCode;
    let dir = tempfile::tempdir().unwrap();
    let pcap = dir.path().join("t.pcap");
    let sock = dir.path().join("netsecd.sock");
    let inventory = dir.path().join("inventory.json");
    write_pcap(&pcap);
    std::fs::write(dir.path().join("empty.toml"), "").unwrap();
    let _d = Daemon(
        Command::new(env!("CARGO_BIN_EXE_netsecd"))
            .args(["--config", dir.path().join("empty.toml").to_str().unwrap()])
            .args(["--socket", sock.to_str().unwrap()])
            .args(["--replay", pcap.to_str().unwrap(), "--replay-loop"])
            .args(["--rules", dir.path().join("rules.json").to_str().unwrap()])
            .args(["--inventory", inventory.to_str().unwrap(), "--no-file-log"])
            .spawn()
            .unwrap(),
    );
    let mut s = connect(&sock);
    send(&mut s, &hello());
    let w = wait_for(&mut s, 5, |m| match m {
        ServerMessage::Welcome(w) => Some(w),
        _ => None,
    });
    assert!(w.capabilities.iter().any(|c| c == "devices"), "{w:?}");
    assert!(w.capabilities.iter().any(|c| c == "external"), "{w:?}");
    // Replay turns assessment off, and NIS2 with it.
    assert!(!w.capabilities.iter().any(|c| c == "nis2"), "{w:?}");
    assert!(!w.capabilities.iter().any(|c| c == "ai_usage"), "{w:?}");

    // Subscribing to devices sends the networks snapshot, with no scan.
    send_raw(
        &mut s,
        br#"{"type":"subscribe","id":1,"topics":["devices"]}"#,
    );
    let snap = wait_for(&mut s, 5, |m| match m {
        ServerMessage::NetworksSnapshot(n) => Some(n),
        _ => None,
    });
    assert_eq!(snap.id, Some(1));
    assert!(snap.active_scan.is_none());
    assert!(snap.networks.iter().all(|n| n.devices == 0));

    send_raw(&mut s, br#"{"type":"get_networks","id":2}"#);
    wait_for(&mut s, 5, |m| match m {
        ServerMessage::NetworksSnapshot(n) if n.id == Some(2) => Some(()),
        _ => None,
    });

    let mut expect_error = |body: &[u8], id: u64| {
        send_raw(&mut s, body);
        wait_for(&mut s, 5, |m| match m {
            // Validation errors from the proto layer carry no id.
            ServerMessage::Error(e) if e.id == Some(id) || e.id.is_none() => Some(e),
            _ => None,
        })
    };
    // A valid-looking scan is refused: replay mode never sends packets.
    let e = expect_error(
        br#"{"type":"start_scan","id":3,"target":"192.168.1.0/24","interface":"en0","profile":"quick"}"#,
        3,
    );
    assert_eq!(e.code, ErrorCode::Unavailable);
    assert!(e.message.contains("scanning is off"), "{}", e.message);
    // Bad targets are named as such.
    let e = expect_error(
        br#"{"type":"start_scan","id":4,"target":"8.8.8.0/24","interface":"en0","profile":"quick"}"#,
        4,
    );
    assert_eq!(e.code, ErrorCode::InvalidRequest);
    assert!(e.message.contains("private"), "{}", e.message);
    let e = expect_error(
        br#"{"type":"start_scan","id":5,"target":"192.168.1.0/24","interface":"utun3","profile":"quick"}"#,
        5,
    );
    assert_eq!(e.code, ErrorCode::InvalidRequest);
    let e = expect_error(
        br#"{"type":"start_scan","id":6,"target":"192.168.1.0/24","interface":"en0","profile":"full"}"#,
        6,
    );
    assert_eq!(e.code, ErrorCode::InvalidRequest);
    // Unknown network and device.
    let e = expect_error(
        br#"{"type":"get_device","id":7,"network":"192.168.1.0/24@en0","mac":"02:00:00:00:00:01"}"#,
        7,
    );
    assert_eq!(e.code, ErrorCode::NotFound);
    let e = expect_error(
        br#"{"type":"forget_device","id":8,"network":"192.168.1.0/24@en0","mac":"02:00:00:00:00:01"}"#,
        8,
    );
    assert_eq!(e.code, ErrorCode::NotFound);
    let e = expect_error(
        br#"{"type":"rename_network","id":9,"network":"192.168.1.0/24@en0","name":"Office"}"#,
        9,
    );
    assert_eq!(e.code, ErrorCode::NotFound);

    send_raw(&mut s, br#"{"type":"get_tools","id":10}"#);
    let tools = wait_for(&mut s, 5, |m| match m {
        ServerMessage::Tools(t) => Some(t.tools),
        _ => None,
    });
    let dev = tools
        .iter()
        .find(|t| t.id == "devices.scan")
        .expect("devices.scan listed");
    assert!(!dev.enabled, "scans are off in replay mode");
    let ext = tools
        .iter()
        .find(|t| t.id == "assess.external")
        .expect("assess.external listed");
    assert!(!ext.enabled, "external runs are off in replay mode");
    assert!(!inventory.exists(), "nothing written without a change");

    // External runs send lookups to third parties: never from a replay.
    send_raw(
        &mut s,
        br#"{"type":"start_external","id":91,"engagement_id":"e1"}"#,
    );
    let e = wait_for(&mut s, 5, |m| match m {
        ServerMessage::Error(e) => Some(e),
        _ => None,
    });
    assert_eq!(e.id, Some(91));
    assert_eq!(e.code, ErrorCode::Unavailable);
}
