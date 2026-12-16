//! Golden sample messages. They are written to `schema/fixtures/` and decoded
//! by the Swift test suite, so both sides agree on the wire format.

use crate::v1::*;

fn safari() -> AppRef {
    AppRef {
        pid: 412,
        name: "Safari".into(),
        exe_path: Some("/Applications/Safari.app/Contents/MacOS/Safari".into()),
        bundle_path: Some("/Applications/Safari.app".into()),
        signing: Signing {
            status: SigningStatus::Valid,
            team_id: None,
            signing_id: Some("com.apple.Safari".into()),
            platform_binary: true,
        },
    }
}

fn flow() -> Flow {
    Flow {
        id: 812_734,
        proto: L4Proto::Tcp,
        local: Endpoint {
            ip: "192.168.1.20".into(),
            port: 53122,
        },
        remote: Endpoint {
            ip: "2606:4700::6810:84e5".into(),
            port: 443,
        },
        direction: Direction::Outbound,
        iface: "en0".into(),
        first_seen_ms: 1_765_823_000_123,
        last_seen_ms: 1_765_823_004_567,
        bytes_out: 1820,
        bytes_in: 48_211,
        pkts_out: 14,
        pkts_in: 41,
        state: FlowState::Active,
        remote_name: RemoteName {
            name: Some("www.example.com".into()),
            source: NameSource::Sni,
        },
        tls: Some(TlsInfo {
            sni: Some("www.example.com".into()),
            alpn: vec!["h2".into(), "http/1.1".into()],
            version: Some("1.3".into()),
            ja4: Some("t13d1516h2_8daaf6152771_b186095e22b6".into()),
        }),
        app: Some(safari()),
    }
}

fn rule_spec() -> RuleSpec {
    RuleSpec {
        rule_id: None,
        name: "Block tracker".into(),
        enabled: true,
        action: RuleAction::Block,
        severity: Severity::Medium,
        matcher: RuleMatch {
            host: Some("tracker.example".into()),
            proto: Some(L4Proto::Tcp),
            port: Some(443),
            ..Default::default()
        },
    }
}

fn rule() -> Rule {
    let s = rule_spec();
    Rule {
        rule_id: 3,
        name: s.name,
        enabled: s.enabled,
        action: s.action,
        severity: s.severity,
        matcher: s.matcher,
        created_ms: 1_765_820_000_000,
        updated_ms: 1_765_821_000_000,
        hits: 5,
        last_hit_ms: Some(1_765_823_000_900),
        blocked: 2,
    }
}

fn rule_finding() -> Finding {
    Finding {
        finding_id: 2,
        tool_id: "rules".into(),
        severity: Severity::Medium,
        title: "Blocked tracker.example".into(),
        detail: "Rule \"Block tracker\" blocked 203.0.113.9 port 443 for Safari.".into(),
        ts_ms: 1_765_823_000_900,
        last_ts_ms: 1_765_823_000_900,
        count: 1,
        acknowledged: true,
        rule_id: Some(3),
        flow_id: Some(812_734),
        app: Some(safari()),
        data: serde_json::json!({
            "rule_name": "Block tracker",
            "action": "block",
            "enforced": true,
            "remote_ip": "203.0.113.9",
            "remote_port": 443,
            "host": "tracker.example"
        }),
    }
}

/// `(file stem, message)` pairs for client → daemon messages.
pub fn client_messages() -> Vec<(&'static str, ClientMessage)> {
    vec![
        (
            "client_hello",
            ClientMessage::Hello(Hello {
                protocol: 1,
                encodings: vec!["json".into()],
                client: "NetsecApp/0.1.0".into(),
            }),
        ),
        (
            "client_subscribe",
            ClientMessage::Subscribe(Subscribe {
                id: Some(1),
                topics: vec![Topic::Flows, Topic::Apps, Topic::Status],
            }),
        ),
        (
            "client_get_flows",
            ClientMessage::GetFlows(GetFlows {
                id: Some(2),
                filter: Some(FlowFilter {
                    text: Some("safari".into()),
                    proto: Some(L4Proto::Tcp),
                    active_only: true,
                }),
                limit: 500,
            }),
        ),
        (
            "client_get_apps",
            ClientMessage::GetApps(GetApps {
                id: Some(3),
                window_secs: 600,
            }),
        ),
        ("client_ping", ClientMessage::Ping(Simple { id: Some(4) })),
        (
            "client_get_findings",
            ClientMessage::GetFindings(GetFindings {
                id: Some(12),
                limit: 500,
                since_ms: None,
            }),
        ),
        (
            "client_ack_findings",
            ClientMessage::AckFindings(SelectFindings {
                id: Some(16),
                finding_ids: vec![1, 2],
                all: false,
            }),
        ),
        (
            "client_delete_findings",
            ClientMessage::DeleteFindings(SelectFindings {
                id: Some(17),
                finding_ids: Vec::new(),
                all: true,
            }),
        ),
        (
            "client_get_rules",
            ClientMessage::GetRules(Simple { id: Some(13) }),
        ),
        (
            "client_save_rule",
            ClientMessage::SaveRule(SaveRule {
                id: Some(14),
                rule: rule_spec(),
            }),
        ),
        (
            "client_delete_rule",
            ClientMessage::DeleteRule(DeleteRule {
                id: Some(18),
                rule_id: 3,
            }),
        ),
    ]
}

/// `(file stem, message)` pairs for daemon → client messages.
pub fn server_messages() -> Vec<(&'static str, ServerMessage)> {
    let mut closed_flow = flow();
    closed_flow.id = 9;
    closed_flow.proto = L4Proto::Udp;
    closed_flow.state = FlowState::Closed;
    closed_flow.tls = None;
    closed_flow.app = None;
    closed_flow.remote_name = RemoteName {
        name: None,
        source: NameSource::None,
    };

    vec![
        (
            "server_welcome",
            ServerMessage::Welcome(Welcome {
                protocol: 1,
                encoding: "json".into(),
                daemon: "0.1.0".into(),
                capabilities: vec!["flows".into(), "apps".into(), "dns".into(), "tools".into()],
            }),
        ),
        (
            "server_status",
            ServerMessage::Status(Status {
                id: None,
                uptime_ms: 3_600_000,
                capture_mode: CaptureMode::Pktap,
                interfaces: vec![InterfaceInfo {
                    name: "en0".into(),
                    up: true,
                }],
                counters: Counters {
                    pkts: 120_000,
                    bytes: 98_000_000,
                    dropped_ring: 0,
                    dropped_kernel: 3,
                    parse_errors: 1,
                    flows_evicted: 0,
                },
                flows_active: 87,
                enforcement: Enforcement {
                    backend: "pf".into(),
                    state: EnforcementState::Active,
                    message: None,
                    blocked: 2,
                },
                findings_unacknowledged: 1,
            }),
        ),
        (
            "server_flows_snapshot",
            ServerMessage::FlowsSnapshot(FlowsSnapshot {
                id: Some(2),
                flows: vec![flow(), closed_flow],
            }),
        ),
        (
            "server_flows_delta",
            ServerMessage::FlowsDelta(FlowsDelta {
                seq: 42,
                upserts: vec![flow()],
                closed: vec![7, 8],
            }),
        ),
        (
            "server_apps_delta",
            ServerMessage::AppsDelta(AppsDelta {
                seq: 5,
                apps: vec![AppStats {
                    key: "com.apple.Safari".into(),
                    app: safari(),
                    bytes_in: 48_211,
                    bytes_out: 1820,
                    flows_active: 1,
                    flows_total: 12,
                    series: vec![
                        SeriesPoint {
                            t_ms: 1_765_823_000_000,
                            bytes_in: 40_000,
                            bytes_out: 1000,
                        },
                        SeriesPoint {
                            t_ms: 1_765_823_010_000,
                            bytes_in: 8211,
                            bytes_out: 820,
                        },
                    ],
                }],
            }),
        ),
        (
            "server_dns_events",
            ServerMessage::DnsEvents(DnsEvents {
                id: None,
                events: vec![DnsEvent {
                    ts_ms: 1_765_823_000_001,
                    query: "www.example.com".into(),
                    qtype: "A".into(),
                    rcode: "NoError".into(),
                    answers: vec!["93.184.215.14".into()],
                    server: Endpoint {
                        ip: "192.168.1.1".into(),
                        port: 53,
                    },
                    app: None,
                }],
            }),
        ),
        (
            "server_finding",
            ServerMessage::Finding(Finding {
                finding_id: 1,
                tool_id: "scan.detect".into(),
                severity: Severity::Medium,
                title: "Port scan from 192.168.1.66".into(),
                detail: "34 distinct ports probed in 10 s".into(),
                ts_ms: 1_765_823_000_500,
                last_ts_ms: 1_765_823_030_500,
                count: 3,
                acknowledged: false,
                rule_id: None,
                flow_id: None,
                app: None,
                data: serde_json::json!({
                    "kind": "port_scan",
                    "source_ip": "192.168.1.66",
                    "source_mac": "02:00:00:00:00:09",
                    "count": 34,
                    "window_secs": 10,
                    "probe_types": ["syn"],
                    "sample": {"target": "192.168.1.20", "ports": [21, 22, 23, 80, 443]}
                }),
            }),
        ),
        (
            "server_findings_snapshot",
            ServerMessage::FindingsSnapshot(FindingsSnapshot {
                id: Some(12),
                findings: vec![rule_finding()],
            }),
        ),
        (
            "server_findings_changed",
            ServerMessage::FindingsChanged(FindingsChanged {
                acknowledged: vec![1, 2],
                removed: vec![7],
            }),
        ),
        (
            "server_rules",
            ServerMessage::Rules(Rules {
                id: Some(13),
                rules: vec![rule()],
                enforcement: Enforcement {
                    backend: "pf".into(),
                    state: EnforcementState::Active,
                    message: None,
                    blocked: 2,
                },
            }),
        ),
        (
            "server_rule_saved",
            ServerMessage::RuleSaved(RuleSaved {
                id: Some(14),
                rule: rule(),
            }),
        ),
        ("server_ok", ServerMessage::Ok(Simple { id: Some(15) })),
        (
            "server_error",
            ServerMessage::Error(ErrorMsg {
                id: Some(9),
                code: ErrorCode::InvalidRequest,
                message: "invalid limit: must be 1..=5000".into(),
            }),
        ),
        ("server_pong", ServerMessage::Pong(Simple { id: Some(4) })),
    ]
}

/// Every fixture as `(file name, pretty JSON + newline)`.
pub fn rendered() -> Vec<(String, String)> {
    fn pretty<T: serde::Serialize>(v: &T) -> String {
        let mut s = serde_json::to_string_pretty(v).expect("fixture serializes");
        s.push('\n');
        s
    }
    let mut out: Vec<_> = client_messages()
        .iter()
        .map(|(n, m)| (format!("{n}.json"), pretty(m)))
        .collect();
    out.extend(
        server_messages()
            .iter()
            .map(|(n, m)| (format!("{n}.json"), pretty(m))),
    );
    out
}
