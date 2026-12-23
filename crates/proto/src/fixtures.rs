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
        details: Some(ProcessDetails {
            ppid: 1,
            parent_name: Some("launchd".into()),
            uid: 501,
            user: Some("alex".into()),
            start_ms: 1_765_800_000_000,
            args: Some(vec![
                "/Applications/Safari.app/Contents/MacOS/Safari".into(),
            ]),
        }),
    }
}

const ENGAGEMENT_ID: &str = "0b9f3a52-6c1e-4f0e-9a39-2f4f5d6a7c11";

fn engagement() -> ProtoEngagement {
    ProtoEngagement {
        id: ENGAGEMENT_ID.into(),
        client: "Acme Ltd".into(),
        scope: vec!["192.168.1.0/24".into()],
        authorised_by: "J. Papadopoulos, IT Manager".into(),
        authorisation_note: Some("SOW-2026-014".into()),
        starts_ms: 1_765_800_000_000,
        ends_ms: 1_766_400_000_000,
        intrusive: vec!["verify.http.unauth".into()],
        created_ms: 1_765_790_000_000,
        state: EngagementState::Active,
        domains: vec!["example.com".into()],
        public_addresses: vec!["203.0.113.10".into()],
    }
}

const AI_SAMPLE_ID: &str = "7d1e2c90-4a5b-4c3d-8e2f-1a6b9c0d4e55";
const AI_RUNNING_ID: &str = "c4a8f017-92d3-4b6e-a1c5-3f7e8d2b9a04";
const AI_OLDER_ID: &str = "2f6b8d41-0c3a-4e97-b5d2-9a1f4c7e6038";

/// A running sample (newest first), the selected finished one with its rows and an
/// older one without.
fn ai_usage_view() -> AiUsageView {
    let running_totals = AiTotals {
        devices: 3,
        connections_seen: 120,
        connections_matched: 4,
        ..AiTotals::default()
    };
    AiUsageView {
        id: Some(100),
        engagement_id: ENGAGEMENT_ID.into(),
        catalogue_version: "2026.1".into(),
        catalogue_status: "draft".into(),
        services: vec![
            AiService {
                id: "openai.api".into(),
                name: "OpenAI API".into(),
                vendor: "OpenAI".into(),
                kind: "api".into(),
            },
            AiService {
                id: "openai.chat".into(),
                name: "ChatGPT".into(),
                vendor: "OpenAI".into(),
                kind: "chat".into(),
            },
        ],
        approved: [("openai.chat".to_string(), true)].into(),
        samples: vec![
            AiSample {
                id: AI_RUNNING_ID.into(),
                interface: "en7".into(),
                started_ms: 1_765_900_000_000,
                ended_ms: None,
                planned_end_ms: 1_765_914_400_000,
                state: "running".into(),
                by_address_only: false,
                totals: running_totals,
                rows: vec![],
                rows_total: 3,
            },
            AiSample {
                id: AI_SAMPLE_ID.into(),
                interface: "en7".into(),
                started_ms: 1_765_810_000_000,
                ended_ms: Some(1_765_813_600_000),
                planned_end_ms: 1_765_813_600_000,
                state: "done".into(),
                by_address_only: false,
                totals: AiTotals {
                    devices: 12,
                    connections_seen: 4_310,
                    connections_matched: 57,
                    over_limit: 0,
                    ipv6_unattributed: 2,
                    shared_address: 1,
                    capture_dropped: 0,
                },
                rows: vec![
                    AiRow {
                        device: "aa:bb:cc:00:11:22".into(),
                        name: Some("reception-pc".into()),
                        ip: "192.168.1.31".into(),
                        service_id: "openai.chat".into(),
                        connections: 41,
                        lookups: 9,
                        bytes_up: 184_320,
                        bytes_down: 2_457_600,
                        first_ms: 1_765_810_060_000,
                        last_ms: 1_765_813_000_000,
                    },
                    AiRow {
                        device: "192.168.1.44".into(),
                        name: None,
                        ip: "192.168.1.44".into(),
                        service_id: "openai.api".into(),
                        connections: 16,
                        lookups: 2,
                        bytes_up: 5_242_880,
                        bytes_down: 614_400,
                        first_ms: 1_765_810_500_000,
                        last_ms: 1_765_812_900_000,
                    },
                ],
                rows_total: 2,
            },
            AiSample {
                id: AI_OLDER_ID.into(),
                interface: "en7".into(),
                started_ms: 1_765_720_000_000,
                ended_ms: Some(1_765_721_800_000),
                planned_end_ms: 1_765_723_600_000,
                state: "stopped".into(),
                by_address_only: true,
                totals: AiTotals {
                    devices: 8,
                    connections_seen: 960,
                    connections_matched: 22,
                    ..AiTotals::default()
                },
                rows: vec![],
                rows_total: 11,
            },
        ],
        running: Some(AiRunning {
            sample_id: AI_RUNNING_ID.into(),
            engagement_id: ENGAGEMENT_ID.into(),
            interface: "en7".into(),
            started_ms: 1_765_900_000_000,
            planned_end_ms: 1_765_914_400_000,
            totals: running_totals,
        }),
        unavailable: None,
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

const NET_KEY: &str = "192.168.1.0/24@a4:91:b1:0c:22:01";

fn scan_summary() -> ScanSummary {
    ScanSummary {
        scan_id: 7,
        target: "192.168.1.0/24".into(),
        profile: "quick".into(),
        started_ms: 1_765_823_100_000,
        finished_ms: Some(1_765_823_160_000),
        status: "completed".into(),
        message: None,
        hosts_up: 14,
        open_ports: 31,
    }
}

fn scan_network() -> ScanNetwork {
    ScanNetwork {
        key: NET_KEY.into(),
        name: "Office".into(),
        iface: "en0".into(),
        kind: "wifi".into(),
        cidr: "192.168.1.0/24".into(),
        address: "192.168.1.20".into(),
        hosts: 254,
        attached: true,
        devices: 14,
        open_risks: 2,
        last_scan: Some(scan_summary()),
    }
}

fn nas_summary() -> DeviceSummary {
    DeviceSummary {
        mac: "00:11:32:aa:bb:cc".into(),
        ip: "192.168.1.30".into(),
        name: Some("nas.local".into()),
        os_guess: Some("Linux (Synology DSM)".into()),
        open_ports: vec![22, 23, 443, 445],
        top_risk: Some(Severity::High),
        online: true,
        first_seen_ms: 1_765_000_000_000,
        last_seen_ms: 1_765_823_150_000,
        is_self: false,
        answers_all_ports: false,
        vendor: Some("Synology Incorporated".into()),
        private_mac: false,
    }
}

fn nas_detail() -> DeviceDetail {
    DeviceDetail {
        summary: nas_summary(),
        names: DeviceNames {
            mdns: Some("nas.local".into()),
            netbios: Some("NAS".into()),
            workgroup: Some("WORKGROUP".into()),
            rdns: None,
            services: vec!["_smb._tcp".into(), "_http._tcp".into()],
            model: Some("DS920+".into()),
        },
        os_evidence: vec!["mDNS model DS920+".into(), "SSH banner".into()],
        ports: vec![
            PortDetail {
                port: 22,
                service: "ssh".into(),
                version: Some("OpenSSH_8.2p1".into()),
                banner: Some("SSH-2.0-OpenSSH_8.2p1".into()),
                http: None,
                tls: None,
                smb: None,
                rdp: None,
                redis: None,
            },
            PortDetail {
                port: 23,
                service: "telnet".into(),
                version: None,
                banner: None,
                http: None,
                tls: None,
                smb: None,
                rdp: None,
                redis: None,
            },
            PortDetail {
                port: 443,
                service: "https".into(),
                version: None,
                banner: None,
                http: Some(PortHttp {
                    status: 200,
                    server: Some("nginx".into()),
                    title: Some("Synology DiskStation".into()),
                    auth_scheme: None,
                    location: None,
                    password_form: true,
                }),
                tls: Some(PortTls {
                    version: "1.3".into(),
                    cipher: "TLS13_AES_128_GCM_SHA256".into(),
                    subject: "CN=synology".into(),
                    sans: vec!["synology".into(), "nas.local".into()],
                    issuer: "CN=synology".into(),
                    not_before_ms: 1_700_000_000_000,
                    not_after_ms: 1_800_000_000_000,
                    self_signed: true,
                    key: "RSA".into(),
                    rsa_bits: Some(2048),
                    sha256: "3f2a9c0d5e7b81a4c6d9e0f1a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5"
                        .into(),
                }),
                smb: None,
                rdp: None,
                redis: None,
            },
            PortDetail {
                port: 445,
                service: "smb".into(),
                version: None,
                banner: None,
                http: None,
                tls: None,
                smb: Some(PortSmb {
                    dialects: vec![0x0202, 0x0210, 0x0300, 0x0302, 0x0311],
                    smb1: false,
                    signing_required: false,
                    guid: Some("6f1c2d3e-4a5b-6c7d-8e9f-0a1b2c3d4e5f".into()),
                }),
                rdp: None,
                redis: None,
            },
        ],
        risks: vec![
            DeviceRisk {
                check_id: "telnet.open".into(),
                port: Some(23),
                severity: Severity::High,
                title: "Telnet is open".into(),
                evidence: "port 23 accepts connections".into(),
                remediation: "Turn off Telnet and use SSH.".into(),
                state: "open".into(),
                first_seen_ms: 1_765_000_000_000,
                last_seen_ms: 1_765_823_150_000,
            },
            DeviceRisk {
                check_id: "tls.self_signed".into(),
                port: Some(443),
                severity: Severity::Low,
                title: "Self-signed certificate".into(),
                evidence: "issuer equals subject CN=synology".into(),
                remediation: "Install a certificate from a trusted CA.".into(),
                state: "acknowledged".into(),
                first_seen_ms: 1_765_000_000_000,
                last_seen_ms: 1_765_823_150_000,
            },
        ],
        answers_all_ports: false,
        fingerprints: vec![
            FingerprintEvidence {
                source: "tcp".into(),
                text: "SYN+ACK 4:64:0:1460:65160,7:mss,sok,ts,nop,ws:df:0".into(),
                guess: Some("Linux 3.x or newer, or Android".into()),
                seen_ms: 1_765_823_140_000,
            },
            FingerprintEvidence {
                source: "ssdp".into(),
                text: "server \"Linux/4.4.180 UPnP/1.0 MiniUPnPd/2.1\"".into(),
                guess: Some("Linux 4.4.180".into()),
                seen_ms: 1_765_820_000_000,
            },
        ],
    }
}

/// `(file stem, message)` pairs for client → daemon messages.
fn import_counts() -> ImportCounts {
    ImportCounts {
        hosts_kept: 14,
        hosts_out_of_scope: 1,
        hosts_ipv6: 2,
        ports: 61,
        findings_kept: 15,
        findings_below_min: 20,
    }
}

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
        (
            "client_get_networks",
            ClientMessage::GetNetworks(Simple { id: Some(20) }),
        ),
        (
            "client_start_scan",
            ClientMessage::StartScan(StartScan {
                id: Some(21),
                target: "192.168.1.0/24".into(),
                interface: "en0".into(),
                profile: "quick".into(),
                expected_network: None,
            }),
        ),
        (
            "client_start_scan_expected",
            ClientMessage::StartScan(StartScan {
                id: Some(21),
                target: "192.168.1.0/24".into(),
                interface: "en0".into(),
                profile: "quick".into(),
                expected_network: Some(NET_KEY.into()),
            }),
        ),
        (
            "client_cancel_scan",
            ClientMessage::CancelScan(CancelScan {
                id: Some(22),
                scan_id: 7,
            }),
        ),
        (
            "client_get_devices",
            ClientMessage::GetDevices(GetDevices {
                id: Some(23),
                network: NET_KEY.into(),
            }),
        ),
        (
            "client_get_device",
            ClientMessage::GetDevice(DeviceRef {
                id: Some(24),
                network: NET_KEY.into(),
                mac: "00:11:32:aa:bb:cc".into(),
            }),
        ),
        (
            "client_forget_device",
            ClientMessage::ForgetDevice(DeviceRef {
                id: Some(25),
                network: NET_KEY.into(),
                mac: "00:11:32:aa:bb:cc".into(),
            }),
        ),
        (
            "client_set_resolver",
            ClientMessage::SetResolver(SetResolver {
                id: Some(28),
                enabled: true,
            }),
        ),
        (
            "client_get_resolver",
            ClientMessage::GetResolver(Simple { id: Some(29) }),
        ),
        (
            "client_rename_network",
            ClientMessage::RenameNetwork(RenameNetwork {
                id: Some(26),
                network: NET_KEY.into(),
                name: "Office".into(),
            }),
        ),
        (
            "client_create_engagement",
            ClientMessage::CreateEngagement(CreateEngagement {
                id: Some(40),
                client: "Acme Ltd".into(),
                scope: vec!["192.168.1.0/24".into()],
                authorised_by: "J. Papadopoulos, IT Manager".into(),
                note: Some("SOW-2026-014".into()),
                starts_ms: 1_765_800_000_000,
                ends_ms: 1_766_400_000_000,
                intrusive: vec!["verify.http.unauth".into()],
                domains: vec![],
                public_addresses: vec![],
            }),
        ),
        (
            "client_create_engagement_external",
            ClientMessage::CreateEngagement(CreateEngagement {
                id: Some(70),
                client: "Acme Ltd".into(),
                scope: vec![],
                authorised_by: "J. Papadopoulos, IT Manager".into(),
                note: Some("SOW-2026-014".into()),
                starts_ms: 1_765_800_000_000,
                ends_ms: 1_766_400_000_000,
                intrusive: vec![],
                domains: vec!["example.com".into()],
                public_addresses: vec!["203.0.113.10".into()],
            }),
        ),
        (
            "client_update_engagement_external",
            ClientMessage::UpdateEngagement(UpdateEngagement {
                id: Some(71),
                engagement_id: ENGAGEMENT_ID.into(),
                client: None,
                scope: None,
                authorised_by: None,
                note: None,
                starts_ms: None,
                ends_ms: None,
                domains: Some(vec!["example.com".into()]),
                public_addresses: Some(vec!["203.0.113.10".into()]),
            }),
        ),
        (
            "client_start_assessment",
            ClientMessage::StartAssessment(StartAssessment {
                id: Some(41),
                engagement_id: ENGAGEMENT_ID.into(),
                devices: vec!["192.168.1.40".into()],
            }),
        ),
        (
            "client_acknowledge_finding",
            ClientMessage::AcknowledgeFinding(AcknowledgeFinding {
                id: Some(42),
                engagement_id: ENGAGEMENT_ID.into(),
                key: "192.168.1.40|80|cve|CVE-2021-41773".into(),
            }),
        ),
        (
            "client_get_tlsi_status",
            ClientMessage::GetTlsiStatus(Simple { id: Some(50) }),
        ),
        (
            "client_create_ca",
            ClientMessage::CreateCa(Simple { id: Some(51) }),
        ),
        (
            "client_remove_ca",
            ClientMessage::RemoveCa(Simple { id: Some(52) }),
        ),
        (
            "client_export_ca_cert",
            ClientMessage::ExportCaCert(Simple { id: Some(53) }),
        ),
        (
            "client_set_inspected_apps",
            ClientMessage::SetInspectedApps(SetInspectedApps {
                id: Some(54),
                apps: vec!["com.apple.Safari".into()],
            }),
        ),
        (
            "client_set_bypass_domains",
            ClientMessage::SetBypassDomains(SetBypassDomains {
                id: Some(55),
                domains: vec!["bank.example".into(), "*.update.example".into()],
            }),
        ),
        (
            "client_get_exchanges",
            ClientMessage::GetExchanges(GetExchanges {
                id: Some(56),
                app_key: Some("com.apple.Safari".into()),
                host: Some("api.example.com".into()),
                since_id: Some(100),
                limit: 200,
            }),
        ),
        (
            "client_reveal_header",
            ClientMessage::RevealHeader(RevealHeader {
                id: Some(57),
                exchange_id: 101,
                name: "Authorization".into(),
            }),
        ),
        (
            "client_clear_exchanges",
            ClientMessage::ClearExchanges(Simple { id: Some(58) }),
        ),
        (
            "client_get_intel_status",
            ClientMessage::GetIntelStatus(Simple { id: Some(60) }),
        ),
        // Without the key: a fixture never holds a secret.
        (
            "client_update_intel",
            ClientMessage::UpdateIntel(UpdateIntel {
                id: Some(61),
                abuse_ch_key: None,
            }),
        ),
        (
            "client_cancel_intel_update",
            ClientMessage::CancelIntelUpdate(Simple { id: Some(62) }),
        ),
        (
            "client_start_external",
            ClientMessage::StartExternal(StartExternal {
                id: Some(72),
                engagement_id: ENGAGEMENT_ID.into(),
            }),
        ),
        (
            "client_cancel_external",
            ClientMessage::CancelExternal(Simple { id: Some(73) }),
        ),
        (
            "client_get_external",
            ClientMessage::GetExternal(EngagementRef {
                id: Some(74),
                engagement_id: ENGAGEMENT_ID.into(),
            }),
        ),
        (
            "client_get_nis2",
            ClientMessage::GetNis2(EngagementRef {
                id: Some(90),
                engagement_id: ENGAGEMENT_ID.into(),
            }),
        ),
        (
            "client_set_nis2_answer",
            ClientMessage::SetNis2Answer(Box::new(SetNis2Answer {
                id: Some(91),
                engagement_id: ENGAGEMENT_ID.into(),
                control_id: "backup.tested_restore".into(),
                answer: Some(Nis2Answer {
                    status: "partly_met".into(),
                    note: "Backups run nightly; restores are tested once a year.".into(),
                    owner: "IT manager".into(),
                    priority: "high".into(),
                    target_date: Some("2027-03-31".into()),
                    override_reason: None,
                    updated_ms: 1_765_900_000_000,
                }),
            })),
        ),
        (
            "client_set_nis2_answer_clear",
            ClientMessage::SetNis2Answer(Box::new(SetNis2Answer {
                id: Some(92),
                engagement_id: ENGAGEMENT_ID.into(),
                control_id: "backup.tested_restore".into(),
                answer: None,
            })),
        ),
        (
            "client_get_nis2_report",
            ClientMessage::GetNis2Report(EngagementRef {
                id: Some(93),
                engagement_id: ENGAGEMENT_ID.into(),
            }),
        ),
        (
            "client_get_ai_usage",
            ClientMessage::GetAiUsage(GetAiUsage {
                id: Some(100),
                engagement_id: ENGAGEMENT_ID.into(),
                sample_id: Some(AI_SAMPLE_ID.into()),
            }),
        ),
        (
            "client_list_capture_interfaces",
            ClientMessage::ListCaptureInterfaces(Simple { id: Some(101) }),
        ),
        (
            "client_start_ai_sample",
            ClientMessage::StartAiSample(StartAiSample {
                id: Some(102),
                engagement_id: ENGAGEMENT_ID.into(),
                interface: "en7".into(),
                duration_s: 14_400,
            }),
        ),
        (
            "client_stop_ai_sample",
            ClientMessage::StopAiSample(Simple { id: Some(103) }),
        ),
        (
            "client_delete_ai_sample",
            ClientMessage::DeleteAiSample(DeleteAiSample {
                id: Some(104),
                engagement_id: ENGAGEMENT_ID.into(),
                sample_id: AI_SAMPLE_ID.into(),
            }),
        ),
        (
            "client_set_ai_approved",
            ClientMessage::SetAiApproved(SetAiApproved {
                id: Some(105),
                engagement_id: ENGAGEMENT_ID.into(),
                service_id: "openai.api".into(),
                approved: Some(false),
            }),
        ),
        (
            "client_get_ai_usage_report",
            ClientMessage::GetAiUsageReport(GetAiUsageReport {
                id: Some(106),
                engagement_id: ENGAGEMENT_ID.into(),
                sample_id: AI_SAMPLE_ID.into(),
                show_device_names: false,
            }),
        ),
        (
            "client_import_begin",
            ClientMessage::ImportBegin(ImportBegin {
                id: Some(80),
                engagement_id: ENGAGEMENT_ID.into(),
                tool: ImportTool::Nessus,
                file_name: "office-scan.nessus".into(),
                file_sha256: "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
                    .into(),
                min_severity: Severity::Low,
                scanner: Some("Nessus 10.7.0".into()),
                scan_started_ms: Some(1_765_820_000_000),
                scan_ended_ms: Some(1_765_823_000_000),
            }),
        ),
        (
            "client_import_batch",
            ClientMessage::ImportBatch(ImportBatch {
                id: Some(81),
                import_id: 3,
                hosts: vec![ImportHost {
                    ip: "192.168.1.40".into(),
                    mac: Some("aa:bb:cc:00:11:22".into()),
                    names: vec!["nas.local".into()],
                    ports: vec![ImportPort {
                        port: 443,
                        proto: ImportProto::Tcp,
                        service: "https".into(),
                        product: Some("nginx".into()),
                        version: Some("1.24.0".into()),
                        cpes: vec!["cpe:/a:nginx:nginx:1.24.0".into()],
                        banner: None,
                        http_server: Some("nginx/1.24.0".into()),
                        http_title: Some("Welcome".into()),
                    }],
                    findings: vec![ImportFinding {
                        port: Some(443),
                        proto: Some(ImportProto::Tcp),
                        reference: "12345".into(),
                        title: "TLS certificate has expired".into(),
                        severity: Severity::Medium,
                        confidence: Confidence::Confirmed,
                        cvss: Some(5.3),
                        cves: vec!["CVE-2021-41773".into()],
                        synopsis: Some("The certificate is past its end date.".into()),
                        solution: Some("Install a valid certificate.".into()),
                    }],
                }],
            }),
        ),
        (
            "client_import_finish",
            ClientMessage::ImportFinish(ImportFinish {
                id: Some(82),
                import_id: 3,
                hosts_ipv6: 2,
                scanner: Some("Nessus 10.7.0".into()),
                scan_started_ms: Some(1_765_820_000_000),
                scan_ended_ms: Some(1_765_823_000_000),
            }),
        ),
        (
            "client_import_commit",
            ClientMessage::ImportCommit(ImportRef {
                id: Some(83),
                import_id: 3,
            }),
        ),
        (
            "client_remove_import",
            ClientMessage::RemoveImport(ImportToolRef {
                id: Some(84),
                engagement_id: ENGAGEMENT_ID.into(),
                tool: ImportTool::Nmap,
            }),
        ),
        (
            "client_get_imports",
            ClientMessage::GetImports(EngagementRef {
                id: Some(85),
                engagement_id: ENGAGEMENT_ID.into(),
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
                    gateway: Some("192.168.1.1".into()),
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
                events: vec![
                    DnsEvent {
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
                        source: None,
                        seq: None,
                        upstream: None,
                        blocked_by: None,
                        enforced: None,
                        duration_ms: None,
                    },
                    DnsEvent {
                        ts_ms: 1_765_823_000_900,
                        query: "ads.example.net".into(),
                        qtype: "A".into(),
                        rcode: "NXDomain".into(),
                        answers: vec![],
                        server: Endpoint {
                            ip: "127.0.0.1".into(),
                            port: 53,
                        },
                        app: Some(safari()),
                        source: Some(DnsSource::Resolver),
                        seq: Some(17),
                        upstream: Some(Endpoint {
                            ip: "192.168.1.1".into(),
                            port: 53,
                        }),
                        blocked_by: Some(3),
                        enforced: Some(true),
                        duration_ms: Some(2),
                    },
                ],
            }),
        ),
        (
            "server_resolver_status",
            ServerMessage::ResolverStatus(ResolverStatus {
                id: Some(30),
                allowed: true,
                enabled: true,
                active: true,
                upstream: vec![Endpoint {
                    ip: "192.168.1.1".into(),
                    port: 53,
                }],
                message: None,
                since_ms: Some(1_765_823_000_000),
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
        (
            "server_networks_snapshot",
            ServerMessage::NetworksSnapshot(NetworksSnapshot {
                id: Some(20),
                networks: vec![scan_network()],
                active_scan: Some(ScanSummary {
                    scan_id: 8,
                    finished_ms: None,
                    status: "running".into(),
                    hosts_up: 3,
                    open_ports: 5,
                    ..scan_summary()
                }),
            }),
        ),
        (
            "server_scan_started",
            ServerMessage::ScanStarted(ScanStarted {
                id: Some(21),
                scan: ScanSummary {
                    finished_ms: None,
                    status: "running".into(),
                    hosts_up: 0,
                    open_ports: 0,
                    ..scan_summary()
                },
            }),
        ),
        (
            "server_scan_progress",
            ServerMessage::ScanProgress(ScanProgress {
                scan_id: 7,
                phase: "ports".into(),
                done: 600,
                total: 1400,
                hosts_up: 14,
                open_ports: 12,
            }),
        ),
        (
            "server_scan_finished",
            ServerMessage::ScanFinished(ScanFinished {
                scan: ScanSummary {
                    status: "failed".into(),
                    message: Some("network changed".into()),
                    ..scan_summary()
                },
                network: NET_KEY.into(),
            }),
        ),
        (
            "server_devices_snapshot",
            ServerMessage::DevicesSnapshot(DevicesSnapshot {
                id: Some(23),
                network: NET_KEY.into(),
                devices: vec![
                    nas_summary(),
                    DeviceSummary {
                        mac: "ip:192.168.1.20".into(),
                        ip: "192.168.1.20".into(),
                        name: None,
                        os_guess: None,
                        open_ports: Vec::new(),
                        top_risk: None,
                        online: true,
                        first_seen_ms: 1_765_000_000_000,
                        last_seen_ms: 1_765_823_150_000,
                        is_self: true,
                        answers_all_ports: false,
                        vendor: None,
                        private_mac: false,
                    },
                ],
            }),
        ),
        (
            "server_device",
            ServerMessage::Device(DeviceReply {
                id: Some(24),
                network: NET_KEY.into(),
                device: nas_detail(),
            }),
        ),
        (
            "server_device_updated",
            ServerMessage::DeviceUpdated(DeviceUpdated {
                network: NET_KEY.into(),
                device: nas_summary(),
            }),
        ),
        (
            "server_engagements",
            ServerMessage::Engagements(EngagementsReply {
                id: Some(40),
                items: vec![engagement()],
            }),
        ),
        (
            "server_assessment_status",
            ServerMessage::AssessmentStatus(AssessmentStatus {
                id: Some(41),
                engagement_id: ENGAGEMENT_ID.into(),
                state: "running".into(),
                device_done: 3,
                device_total: 12,
                finding_count: 5,
            }),
        ),
        (
            "server_findings",
            ServerMessage::Findings(AssessFindings {
                id: Some(43),
                engagement_id: ENGAGEMENT_ID.into(),
                items: vec![ProtoFinding {
                    check_id: "cve.match".into(),
                    port: Some(80),
                    severity: Severity::High,
                    title: "Apache httpd 2.4.49 path traversal".into(),
                    evidence: "Server: Apache/2.4.49 on port 80".into(),
                    remediation: "Update Apache httpd to 2.4.51 or later.".into(),
                    device_ip: "192.168.1.40".into(),
                    device_mac: "aa:bb:cc:00:11:22".into(),
                    cve_id: Some("CVE-2021-41773".into()),
                    cvss: Some(7.5),
                    kev: true,
                    epss: Some(0.94),
                    epss_percentile: Some(0.99),
                    confidence: Confidence::Likely,
                    state: "open".into(),
                    first_seen_ms: 1_765_823_000_000,
                    last_seen_ms: 1_765_823_900_000,
                    sources: vec!["nvd".into(), "kev".into()],
                    cves: Vec::new(),
                }],
                total: None,
            }),
        ),
        (
            "server_cve_db_status",
            ServerMessage::CveDbStatus(CveDbStatus {
                id: Some(44),
                cves: 241_000,
                kev: 1_180,
                epss: 238_000,
                nvd_last_ms: Some(1_765_700_000_000),
                kev_last_ms: Some(1_765_700_100_000),
                epss_last_ms: Some(1_765_700_200_000),
                epss_error: Some("EPSS file unreachable".into()),
                updating: true,
                progress: Some("NVD 2000/9000".into()),
                progress_done: Some(2000),
                progress_total: Some(9000),
                eta_secs: Some(25),
            }),
        ),
        (
            "server_report",
            ServerMessage::Report(Report {
                id: Some(45),
                html: "<!doctype html><html><body><h1>Acme Ltd</h1></body></html>".into(),
            }),
        ),
        (
            "server_tlsi_status",
            ServerMessage::TlsiStatus(TlsiStatus {
                id: Some(50),
                ca: CaState::Present,
                ca_fingerprint: Some(
                    "AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89"
                        .into(),
                ),
                active: true,
                inactive_reason: None,
                port: Some(49152),
                apps: vec!["com.apple.Safari".into()],
                bypass: vec!["bank.example".into()],
                pinned: vec![PinnedHost {
                    app_key: "com.apple.Safari".into(),
                    host: "pinned.example".into(),
                }],
                tls_failed: vec![PinnedHost {
                    app_key: "com.apple.Safari".into(),
                    host: "legacy.example".into(),
                }],
                cert_errors: vec![CertError {
                    app_key: "com.apple.Safari".into(),
                    host: "expired.example".into(),
                    reason: "certificate expired".into(),
                    at_ms: 1_765_823_500_000,
                }],
                counters: TlsiCounters {
                    intercepted: 12,
                    tunneled: 40,
                    exchanges: 87,
                    dropped_events: 0,
                },
            }),
        ),
        (
            "server_tlsi_status_inactive",
            ServerMessage::TlsiStatus(TlsiStatus {
                id: None,
                ca: CaState::Missing,
                ca_fingerprint: None,
                active: false,
                inactive_reason: Some("no_ca".into()),
                port: None,
                apps: vec![],
                bypass: vec![],
                pinned: vec![],
                tls_failed: vec![],
                cert_errors: vec![],
                counters: TlsiCounters::default(),
            }),
        ),
        (
            "server_ca_cert",
            ServerMessage::CaCert(CaCert {
                id: Some(53),
                pem: "-----BEGIN CERTIFICATE-----\nMIIBexample\n-----END CERTIFICATE-----\n"
                    .into(),
            }),
        ),
        (
            "server_exchanges",
            ServerMessage::Exchanges(Exchanges {
                id: Some(56),
                items: vec![
                    ProtoExchange {
                        id: 101,
                        app_key: "com.apple.Safari".into(),
                        app_name: "Safari".into(),
                        pid: 412,
                        host: "api.example.com".into(),
                        port: 443,
                        method: "POST".into(),
                        target: "/v1/items".into(),
                        status: Some(200),
                        req_headers: vec![
                            ("Host".into(), "api.example.com".into()),
                            ("Authorization".into(), "<masked>".into()),
                            ("Cookie".into(), "<masked>".into()),
                            ("Content-Type".into(), "application/json".into()),
                        ],
                        resp_headers: vec![
                            ("Content-Type".into(), "application/json".into()),
                            ("Content-Encoding".into(), "gzip".into()),
                            ("Set-Cookie".into(), "<masked>".into()),
                        ],
                        req_size: 18,
                        resp_size: 2048,
                        started_ms: 1_765_823_400_000,
                        duration_ms: Some(42),
                        req_preview: ProtoPreview {
                            kind: PreviewKind::Text,
                            text: Some("{\"name\":\"widget\"}".into()),
                            content_type: None,
                            encoding: None,
                            truncated: false,
                        },
                        resp_preview: ProtoPreview {
                            kind: PreviewKind::Text,
                            text: Some("{\"ok\":true}".into()),
                            content_type: None,
                            encoding: None,
                            truncated: true,
                        },
                        state: ExchangeStateWire::Complete,
                    },
                    ProtoExchange {
                        id: 102,
                        app_key: "com.apple.Safari".into(),
                        app_name: "Safari".into(),
                        pid: 412,
                        host: "api.example.com".into(),
                        port: 443,
                        method: "GET".into(),
                        target: "/logo.png".into(),
                        status: None,
                        req_headers: vec![("Host".into(), "api.example.com".into())],
                        resp_headers: vec![],
                        req_size: 0,
                        resp_size: 0,
                        started_ms: 1_765_823_401_000,
                        duration_ms: None,
                        req_preview: ProtoPreview {
                            kind: PreviewKind::None,
                            text: None,
                            content_type: None,
                            encoding: None,
                            truncated: false,
                        },
                        resp_preview: ProtoPreview {
                            kind: PreviewKind::Binary,
                            text: None,
                            content_type: Some("image/png".into()),
                            encoding: None,
                            truncated: false,
                        },
                        state: ExchangeStateWire::Partial,
                    },
                    ProtoExchange {
                        id: 103,
                        app_key: "com.apple.Safari".into(),
                        app_name: "Safari".into(),
                        pid: 412,
                        host: "api.example.com".into(),
                        port: 443,
                        method: "GET".into(),
                        target: "/data".into(),
                        status: Some(200),
                        req_headers: vec![("Host".into(), "api.example.com".into())],
                        resp_headers: vec![("Content-Encoding".into(), "zstd".into())],
                        req_size: 0,
                        resp_size: 512,
                        started_ms: 1_765_823_402_000,
                        duration_ms: Some(9),
                        req_preview: ProtoPreview {
                            kind: PreviewKind::None,
                            text: None,
                            content_type: None,
                            encoding: None,
                            truncated: false,
                        },
                        resp_preview: ProtoPreview {
                            kind: PreviewKind::Compressed,
                            text: None,
                            content_type: None,
                            encoding: Some("zstd".into()),
                            truncated: false,
                        },
                        state: ExchangeStateWire::Unparsed,
                    },
                ],
            }),
        ),
        (
            "server_intel_status",
            ServerMessage::IntelStatus(IntelStatus {
                id: Some(60),
                feeds: vec![
                    IntelFeedStatus {
                        id: "feodo".into(),
                        name: "Feodo Tracker".into(),
                        entries: 5,
                        updated_ms: Some(1_765_823_000_000),
                        state: IntelFeedState::Ok,
                        error: None,
                    },
                    IntelFeedStatus {
                        id: "threatfox".into(),
                        name: "ThreatFox".into(),
                        entries: 0,
                        updated_ms: None,
                        state: IntelFeedState::NeedsKey,
                        error: None,
                    },
                    IntelFeedStatus {
                        id: "urlhaus".into(),
                        name: "URLhaus".into(),
                        entries: 1_200,
                        updated_ms: Some(1_765_700_000_000),
                        state: IntelFeedState::Failed,
                        error: Some(
                            "URLhaus: the server refused the download (HTTP 403); check the abuse.ch Auth-Key"
                                .into(),
                        ),
                    },
                ],
                updating: true,
                total: 1_205,
                progress: Some("Feodo Tracker".into()),
            }),
        ),
        (
            "server_header_value",
            ServerMessage::HeaderValue(HeaderValue {
                id: Some(57),
                exchange_id: 101,
                name: "Authorization".into(),
                value: "Bearer example-test-token".into(),
            }),
        ),
        (
            "server_external_posture",
            ServerMessage::ExternalPosture(ExternalPosture {
                id: Some(72),
                engagement_id: ENGAGEMENT_ID.into(),
                running: false,
                progress: None,
                started_ms: Some(1_765_900_000_000),
                finished_ms: Some(1_765_900_030_000),
                state: Some("done".into()),
                steps: vec![
                    ExternalStep {
                        step: "email".into(),
                        state: ExternalStepState::Ok,
                        message: None,
                        at_ms: 1_765_900_010_000,
                    },
                    ExternalStep {
                        step: "ct".into(),
                        state: ExternalStepState::Failed,
                        message: Some(
                            "1 of 1 lookups failed; example.com: the request timed out".into(),
                        ),
                        at_ms: 1_765_900_030_000,
                    },
                    ExternalStep {
                        step: "exposure".into(),
                        state: ExternalStepState::Skipped,
                        message: Some(
                            "switched off in the daemon's config (external.internetdb = false)"
                                .into(),
                        ),
                        at_ms: 1_765_900_030_000,
                    },
                ],
                hostnames: vec![ExternalHostnames {
                    domain: "example.com".into(),
                    names: vec!["example.com".into(), "www.example.com".into()],
                    truncated: false,
                }],
                findings: vec![ProtoExternalFinding {
                    key: "example.com|ext.dmarc|p_none".into(),
                    check_id: "ext.dmarc".into(),
                    target: "example.com".into(),
                    severity: Severity::Medium,
                    title: "DMARC policy for example.com is p=none".into(),
                    evidence: "_dmarc.example.com: v=DMARC1; p=none; rua=mailto:d@example.com"
                        .into(),
                    remediation: "Review the DMARC reports sent to the rua address.\nMove the policy to p=quarantine, then p=reject.".into(),
                    state: "open".into(),
                    first_seen_ms: 1_765_900_010_000,
                    last_seen_ms: 1_765_900_010_000,
                }],
                crtsh: true,
                internetdb: false,
            }),
        ),
        (
            "server_nis2",
            ServerMessage::Nis2(Nis2Snapshot {
                id: Some(90),
                engagement_id: ENGAGEMENT_ID.into(),
                catalogue_version: "2026.1-draft".into(),
                draft: true,
                measures: vec![
                    Nis2Measure {
                        id: "a".into(),
                        article: "21(2)(a)".into(),
                        title: "Risk analysis and information system security policies".into(),
                    },
                    Nis2Measure {
                        id: "c".into(),
                        article: "21(2)(c)".into(),
                        title: "Business continuity and backup management".into(),
                    },
                ],
                controls: vec![
                    Nis2Control {
                        id: "net.exposure".into(),
                        measure: "a".into(),
                        kind: "auto".into(),
                        title: "Exposed services are known and justified".into(),
                        question: "Are services exposed to the internet known and justified?".into(),
                        guidance: None,
                        auto: Some(Nis2Auto {
                            status: "not_met".into(),
                            evidence: vec![
                                "Device assessment 2026-12-18: 2 high findings open".into(),
                            ],
                            as_of_ms: Some(1_765_900_000_000),
                        }),
                        answer: Some(Nis2Answer {
                            status: "partly_met".into(),
                            note: "Both services are being retired.".into(),
                            owner: "IT manager".into(),
                            priority: "medium".into(),
                            target_date: None,
                            override_reason: Some("Findings are on a lab host.".into()),
                            updated_ms: 1_765_900_100_000,
                        }),
                        effective: "partly_met".into(),
                    },
                    Nis2Control {
                        id: "backup.tested_restore".into(),
                        measure: "c".into(),
                        kind: "manual".into(),
                        title: "Restores are tested".into(),
                        question: "Is a restore from backup tested at least yearly?".into(),
                        guidance: Some("Ask for the date and result of the last test.".into()),
                        auto: None,
                        answer: None,
                        effective: "not_answered".into(),
                    },
                ],
            }),
        ),
        (
            "server_nis2_report",
            ServerMessage::Nis2Report(Report {
                id: Some(93),
                html: "<!doctype html><html lang=\"en\"><body><h1>NIS2 readiness: Acme Ltd</h1></body></html>".into(),
            }),
        ),
        ("server_ai_usage", ServerMessage::AiUsage(ai_usage_view())),
        (
            "server_capture_interfaces",
            ServerMessage::CaptureInterfaces(CaptureInterfaces {
                id: Some(101),
                interfaces: vec![
                    CaptureInterface {
                        name: "en7".into(),
                        description: Some("USB 10/100/1000 LAN".into()),
                        wired: true,
                        has_address: false,
                    },
                    CaptureInterface {
                        name: "en0".into(),
                        description: None,
                        wired: false,
                        has_address: true,
                    },
                ],
            }),
        ),
        (
            "server_ai_usage_report",
            ServerMessage::AiUsageReport(Report {
                id: Some(106),
                html: "<!doctype html><html lang=\"en\"><body><h1>AI usage sample: Acme Ltd</h1></body></html>".into(),
            }),
        ),
        (
            "server_import_session",
            ServerMessage::ImportSession(ImportSession {
                id: Some(80),
                import_id: 3,
            }),
        ),
        (
            "server_import_preview",
            ServerMessage::ImportPreview(ImportPreview {
                id: Some(82),
                import_id: 3,
                counts: import_counts(),
                by_severity: [4, 6, 3, 2, 0],
                dropped_sample: vec!["203.0.113.9".into()],
                warnings: vec!["2 hosts have no IPv4 address and were skipped".into()],
            }),
        ),
        (
            "server_import_result",
            ServerMessage::ImportResult(ImportResult {
                id: Some(83),
                engagement_id: ENGAGEMENT_ID.into(),
                counts: import_counts(),
                added: 12,
                updated: 3,
                resolved: 1,
                removed: 0,
                warnings: vec![],
            }),
        ),
        (
            "server_imports",
            ServerMessage::Imports(Imports {
                id: Some(85),
                engagement_id: ENGAGEMENT_ID.into(),
                records: vec![ImportRecordInfo {
                    tool: ImportTool::Nessus,
                    scanner: Some("Nessus 10.7.0".into()),
                    file_name: "office-scan.nessus".into(),
                    file_sha256: "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08".into(),
                    scan_started_ms: Some(1_765_820_000_000),
                    imported_ms: 1_765_824_000_000,
                    min_severity: Severity::Low,
                    counts: import_counts(),
                }],
                nmap_hosts: 0,
                nessus_hosts: 14,
            }),
        ),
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ai_usage_fixtures_cover_every_message_and_both_sample_kinds() {
        let names: Vec<String> = rendered().into_iter().map(|(n, _)| n).collect();
        for n in [
            "client_get_ai_usage",
            "client_list_capture_interfaces",
            "client_start_ai_sample",
            "client_stop_ai_sample",
            "client_delete_ai_sample",
            "client_set_ai_approved",
            "client_get_ai_usage_report",
            "server_ai_usage",
            "server_capture_interfaces",
            "server_ai_usage_report",
        ] {
            assert!(names.contains(&format!("{n}.json")), "{n}");
        }
        let view = server_messages()
            .into_iter()
            .find_map(|(_, m)| match m {
                ServerMessage::AiUsage(v) => Some(v),
                _ => None,
            })
            .expect("an ai_usage fixture");
        let running = view.running.expect("a running sample");
        assert!(
            view.samples
                .iter()
                .any(|s| s.id == running.sample_id && s.state == "running" && s.ended_ms.is_none())
        );
        // Only the sample the request names carries its rows.
        let selected = client_messages()
            .into_iter()
            .find_map(|(_, m)| match m {
                ClientMessage::GetAiUsage(g) => g.sample_id,
                _ => None,
            })
            .expect("a get_ai_usage fixture naming a sample");
        for s in &view.samples {
            if s.id == selected {
                assert_eq!(s.state, "done");
                assert!(s.ended_ms.is_some() && !s.rows.is_empty());
                assert_eq!(s.rows_total, s.rows.len() as u64);
            } else {
                assert!(s.rows.is_empty(), "{}", s.id);
            }
        }
        assert!(
            view.samples
                .iter()
                .any(|s| s.ended_ms.is_some() && s.rows.is_empty() && s.rows_total > 0)
        );
    }
}
