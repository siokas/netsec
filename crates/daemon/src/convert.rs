//! Core / procmap types → IPC protocol types.

use crate::alerts::NewAlert;
use netsec_aiusage::{Kind, Row, SampleRecord, SampleState, Service, Totals};
use netsec_assess::nis2::Status;
use netsec_assess::nis2::answers::{Answer, Priority};
use netsec_assess::nis2::catalogue::ControlKind;
use netsec_assess::nis2::view::Nis2View;
use netsec_core::analyzer::{self, DnsRecord};
use netsec_core::flow::{Direction, FlowState, FlowView, L4Kind};
use netsec_core::parse::dns::AnswerData;
use netsec_core::parse::tls::version_str;
use netsec_core::source::IfaceNames;
use netsec_procmap::{AppInfo, SignStatus};
use netsec_proto::v1 as p;
use std::net::IpAddr;

pub fn endpoint((ip, port): (IpAddr, u16)) -> p::Endpoint {
    p::Endpoint {
        ip: ip.to_string(),
        port,
    }
}

pub fn flow(v: &FlowView, names: &IfaceNames, app: Option<p::AppRef>) -> p::Flow {
    let remote_name = match (&v.sni, &v.dns_name) {
        (Some(s), _) => p::RemoteName {
            name: Some(s.clone()),
            source: p::NameSource::Sni,
        },
        (None, Some(d)) => p::RemoteName {
            name: Some(d.to_string()),
            source: p::NameSource::Dns,
        },
        _ => p::RemoteName {
            name: None,
            source: p::NameSource::None,
        },
    };
    let tls = (v.sni.is_some() || v.tls_version.is_some() || v.ja4.is_some()).then(|| p::TlsInfo {
        sni: v.sni.clone(),
        alpn: v.alpn.to_vec(),
        version: v.tls_version.and_then(version_str).map(str::to_owned),
        ja4: v.ja4.clone(),
    });
    p::Flow {
        id: v.id,
        proto: match v.kind {
            L4Kind::Tcp => p::L4Proto::Tcp,
            L4Kind::Udp => p::L4Proto::Udp,
            L4Kind::Icmp => p::L4Proto::Icmp,
            L4Kind::Other => p::L4Proto::Other,
        },
        local: endpoint(v.local),
        remote: endpoint(v.remote),
        direction: match v.direction {
            Direction::Outbound => p::Direction::Outbound,
            Direction::Inbound => p::Direction::Inbound,
            Direction::Unknown => p::Direction::Unknown,
        },
        iface: names.name(v.iface),
        first_seen_ms: v.first_seen.as_millis(),
        last_seen_ms: v.last_seen.as_millis(),
        bytes_out: v.bytes_out,
        bytes_in: v.bytes_in,
        pkts_out: v.pkts_out,
        pkts_in: v.pkts_in,
        state: match v.state {
            FlowState::Active => p::FlowState::Active,
            FlowState::Closed => p::FlowState::Closed,
        },
        remote_name,
        tls,
        app,
    }
}

pub fn app(a: &AppInfo) -> p::AppRef {
    p::AppRef {
        pid: a.pid,
        name: a.name.clone(),
        exe_path: a.exe_path.clone(),
        bundle_path: a.bundle_path.clone(),
        signing: p::Signing {
            status: match a.signing.status {
                SignStatus::Valid => p::SigningStatus::Valid,
                SignStatus::Adhoc => p::SigningStatus::Adhoc,
                SignStatus::Unsigned => p::SigningStatus::Unsigned,
                SignStatus::Invalid => p::SigningStatus::Invalid,
                SignStatus::Unknown => p::SigningStatus::Unknown,
            },
            team_id: a.signing.team_id.clone(),
            signing_id: a.signing.signing_id.clone(),
            platform_binary: a.signing.platform_binary,
        },
        details: a.details.as_ref().map(|d| p::ProcessDetails {
            ppid: d.ppid,
            parent_name: d.parent_name.clone(),
            uid: d.uid,
            user: d.user.clone(),
            start_ms: d.start_secs.saturating_mul(1000),
            args: d.args.clone(),
        }),
    }
}

/// Placeholder for traffic no process could be found for.
pub fn unknown_app() -> p::AppRef {
    p::AppRef {
        pid: 0,
        name: "Unknown".into(),
        exe_path: None,
        bundle_path: None,
        signing: p::Signing {
            status: p::SigningStatus::Unknown,
            team_id: None,
            signing_id: None,
            platform_binary: false,
        },
        details: None,
    }
}

/// Grouping key for per-app statistics: a trustworthy signing identifier,
/// else the executable path, else the name.
pub fn app_key(a: &p::AppRef) -> String {
    match (&a.signing.signing_id, a.signing.status) {
        (Some(id), p::SigningStatus::Valid) => id.clone(),
        _ => a.exe_path.clone().unwrap_or_else(|| a.name.clone()),
    }
}

pub fn dns(r: &DnsRecord) -> p::DnsEvent {
    p::DnsEvent {
        ts_ms: r.ts.as_millis(),
        query: r.response.query.clone(),
        qtype: r.response.qtype.clone(),
        rcode: r.response.rcode.clone(),
        answers: r
            .response
            .answers
            .iter()
            .map(|a| match &a.data {
                AnswerData::Addr(ip) => ip.to_string(),
                AnswerData::Cname(c) => c.clone(),
            })
            .collect(),
        server: endpoint(r.server),
        app: None,
        source: Some(p::DnsSource::Capture),
        seq: None,
        upstream: None,
        blocked_by: None,
        enforced: None,
        duration_ms: None,
    }
}

/// A query answered by the local resolver. `server` is the resolver itself.
pub fn resolver_dns(r: &netsec_dns::QueryRecord, seq: u64) -> p::DnsEvent {
    use netsec_dns::Decision;
    let (blocked_by, enforced) = match r.decision {
        Decision::Allow => (None, None),
        Decision::Block { rule_id } => (Some(rule_id), Some(true)),
        Decision::WouldBlock { rule_id } => (Some(rule_id), Some(false)),
    };
    p::DnsEvent {
        ts_ms: r.ts_ms,
        query: r.qname.clone(),
        qtype: r.qtype.clone(),
        rcode: r.rcode.clone(),
        answers: r.answers.clone(),
        server: endpoint((IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 53)),
        app: None,
        source: Some(p::DnsSource::Resolver),
        seq: Some(seq),
        upstream: r.upstream.map(|u| endpoint((u.ip(), u.port()))),
        blocked_by,
        enforced,
        duration_ms: Some(r.duration_ms),
    }
}

pub fn severity(s: analyzer::Severity) -> p::Severity {
    match s {
        analyzer::Severity::Info => p::Severity::Info,
        analyzer::Severity::Low => p::Severity::Low,
        analyzer::Severity::Medium => p::Severity::Medium,
        analyzer::Severity::High => p::Severity::High,
        analyzer::Severity::Critical => p::Severity::Critical,
    }
}

/// An analyzer finding as an alert.
pub fn finding(f: analyzer::Finding) -> NewAlert {
    NewAlert {
        key: f.key,
        tool_id: f.tool_id.into(),
        severity: severity(f.severity),
        title: f.title,
        detail: f.detail,
        ts_ms: f.ts.as_millis(),
        flow_id: f.flow_id,
        app: None,
        rule_id: None,
        data: f.data,
    }
}

/// An engagement as the protocol shows it.
pub fn engagement(e: &netsec_assess::Engagement) -> p::ProtoEngagement {
    p::ProtoEngagement {
        id: e.id.clone(),
        client: e.client.clone(),
        scope: e.scope.iter().map(ToString::to_string).collect(),
        authorised_by: e.authorised_by.clone(),
        authorisation_note: e.authorisation_note.clone(),
        starts_ms: e.starts_ms,
        ends_ms: e.ends_ms,
        intrusive: e.intrusive.clone(),
        created_ms: e.created_ms,
        state: match e.state {
            netsec_assess::EngagementState::Active => p::EngagementState::Active,
            netsec_assess::EngagementState::Closed => p::EngagementState::Closed,
        },
        domains: e.domains.clone(),
        public_addresses: e.public_addresses.iter().map(ToString::to_string).collect(),
    }
}

/// A stored assessment finding as the protocol shows it.
pub fn assess_finding(s: &netsec_assess::StoredFinding) -> p::ProtoFinding {
    use netsec_assess::cvedb::r#match::Confidence as C;
    let f = &s.finding;
    p::ProtoFinding {
        check_id: f.check_id.clone(),
        port: f.port,
        severity: f.severity,
        title: f.title.clone(),
        evidence: f.evidence.clone(),
        remediation: f.remediation.clone(),
        device_ip: f.device_ip.clone(),
        device_mac: f.device_mac.clone(),
        cve_id: f.cve_id.clone(),
        cvss: f.cvss,
        kev: f.kev,
        epss: f.epss,
        epss_percentile: f.epss_percentile,
        confidence: match f.confidence {
            C::Potential => p::Confidence::Potential,
            C::Likely => p::Confidence::Likely,
            C::Confirmed => p::Confidence::Confirmed,
        },
        state: s.state.clone(),
        first_seen_ms: s.first_seen_ms,
        last_seen_ms: s.last_seen_ms,
        sources: f.sources.clone(),
        cves: f.cves.clone(),
    }
}

/// What an import kept and left out, as the protocol sends it.
pub fn import_counts(c: netsec_assess::import::Counts) -> p::ImportCounts {
    c.into()
}

/// One stored import record, as `get_imports` lists it.
pub fn import_record(r: &netsec_assess::import::ImportRecord) -> p::ImportRecordInfo {
    p::ImportRecordInfo {
        tool: r.label.tool.into(),
        scanner: r.label.scanner.clone(),
        file_name: r.label.file_name.clone(),
        file_sha256: r.label.file_sha256.clone(),
        scan_started_ms: r.label.scan_started_ms,
        imported_ms: r.imported_ms,
        min_severity: r.min_severity,
        counts: import_counts(r.counts),
    }
}

/// An engagement's external posture: its stored record (if any) plus the
/// run in progress (`progress` is `Some` while one runs).
pub fn external_posture(
    id: Option<u64>,
    engagement_id: &str,
    rec: Option<&netsec_assess::ExternalRecord>,
    progress: Option<&str>,
    crtsh: bool,
    internetdb: bool,
) -> p::ExternalPosture {
    use netsec_assess::StepState as S;
    use netsec_assess::external::external_key;
    p::ExternalPosture {
        id,
        engagement_id: engagement_id.into(),
        running: progress.is_some(),
        progress: progress.map(str::to_owned),
        started_ms: rec.map(|r| r.started_ms),
        finished_ms: rec.and_then(|r| r.finished_ms),
        state: rec.map(|r| r.state.clone()),
        steps: rec
            .map(|r| {
                r.steps
                    .iter()
                    .map(|s| p::ExternalStep {
                        step: s.step.clone(),
                        state: match s.state {
                            S::Ok => p::ExternalStepState::Ok,
                            S::Failed => p::ExternalStepState::Failed,
                            S::Skipped => p::ExternalStepState::Skipped,
                        },
                        message: s.message.clone(),
                        at_ms: s.at_ms,
                    })
                    .collect()
            })
            .unwrap_or_default(),
        hostnames: rec
            .map(|r| {
                r.hostnames
                    .iter()
                    .map(|h| p::ExternalHostnames {
                        domain: h.domain.clone(),
                        names: h.names.clone(),
                        truncated: h.truncated,
                    })
                    .collect()
            })
            .unwrap_or_default(),
        findings: rec
            .map(|r| {
                r.findings
                    .iter()
                    .map(|f| p::ProtoExternalFinding {
                        key: external_key(f),
                        check_id: f.check_id.clone(),
                        target: f.target.clone(),
                        severity: f.severity,
                        title: f.title.clone(),
                        evidence: f.evidence.clone(),
                        remediation: f.remediation.clone(),
                        state: f.state.clone(),
                        first_seen_ms: f.first_seen_ms,
                        last_seen_ms: f.last_seen_ms,
                    })
                    .collect()
            })
            .unwrap_or_default(),
        crtsh,
        internetdb,
    }
}

// ---- NIS2 ----
// Statuses, kinds and priorities travel as snake_case strings (the proto layer does not check
// them); these are the only places that spell them.

pub fn nis2_status(s: Status) -> String {
    match s {
        Status::Met => "met",
        Status::PartlyMet => "partly_met",
        Status::NotMet => "not_met",
        Status::NotApplicable => "not_applicable",
        Status::NotAssessed => "not_assessed",
        Status::NotAnswered => "not_answered",
    }
    .into()
}

/// Any status string; `answers::validate` decides which ones an answer may carry.
pub fn nis2_status_from(s: &str) -> Option<Status> {
    Some(match s {
        "met" => Status::Met,
        "partly_met" => Status::PartlyMet,
        "not_met" => Status::NotMet,
        "not_applicable" => Status::NotApplicable,
        "not_assessed" => Status::NotAssessed,
        "not_answered" => Status::NotAnswered,
        _ => return None,
    })
}

pub fn nis2_kind(k: ControlKind) -> String {
    match k {
        ControlKind::Auto => "auto",
        ControlKind::Manual => "manual",
    }
    .into()
}

pub fn nis2_priority(p: Priority) -> String {
    match p {
        Priority::High => "high",
        Priority::Medium => "medium",
        Priority::Low => "low",
    }
    .into()
}

pub fn nis2_priority_from(s: &str) -> Option<Priority> {
    Some(match s {
        "high" => Priority::High,
        "medium" => Priority::Medium,
        "low" => Priority::Low,
        _ => return None,
    })
}

pub fn nis2_answer(a: &Answer) -> p::Nis2Answer {
    p::Nis2Answer {
        status: nis2_status(a.status),
        note: a.note.clone(),
        owner: a.owner.clone(),
        priority: nis2_priority(a.priority),
        target_date: a.target_date.clone(),
        override_reason: a.override_reason.clone(),
        updated_ms: a.updated_ms,
    }
}

/// The client's answer with the daemon's `updated_ms`. Only the strings are checked here;
/// the rest is `answers::validate`'s job.
pub fn nis2_answer_from(a: &p::Nis2Answer, updated_ms: i64) -> Result<Answer, String> {
    let status = nis2_status_from(&a.status)
        .ok_or("status must be met, partly_met, not_met or not_applicable")?;
    let priority = nis2_priority_from(&a.priority).ok_or("priority must be high, medium or low")?;
    Ok(Answer {
        status,
        note: a.note.clone(),
        owner: a.owner.clone(),
        priority,
        target_date: a.target_date.clone(),
        override_reason: a.override_reason.clone(),
        updated_ms,
    })
}

pub fn nis2_snapshot(id: Option<u64>, engagement_id: &str, v: &Nis2View) -> p::Nis2Snapshot {
    p::Nis2Snapshot {
        id,
        engagement_id: engagement_id.into(),
        catalogue_version: v.catalogue_version.clone(),
        draft: v.draft,
        measures: v
            .measures
            .iter()
            .map(|m| p::Nis2Measure {
                id: m.id.clone(),
                article: m.article.clone(),
                title: m.title.clone(),
            })
            .collect(),
        controls: v
            .controls
            .iter()
            .map(|c| p::Nis2Control {
                id: c.control.id.clone(),
                measure: c.control.measure.clone(),
                kind: nis2_kind(c.control.kind),
                title: c.control.title.clone(),
                question: c.control.question.clone(),
                guidance: c.control.guidance.clone(),
                auto: c.auto.as_ref().map(|r| p::Nis2Auto {
                    status: nis2_status(r.status),
                    evidence: r.evidence.clone(),
                    as_of_ms: r.as_of_ms,
                }),
                answer: c.answer.as_ref().map(nis2_answer),
                effective: nis2_status(c.effective),
            })
            .collect(),
    }
}

pub fn ai_sample_state(s: SampleState) -> String {
    match s {
        SampleState::Running => "running",
        SampleState::Done => "done",
        SampleState::Stopped => "stopped",
        SampleState::Interrupted => "interrupted",
    }
    .into()
}

pub fn ai_kind(k: Kind) -> String {
    match k {
        Kind::Chat => "chat",
        Kind::Api => "api",
        Kind::Coding => "coding",
        Kind::Other => "other",
    }
    .into()
}

pub fn ai_service(s: &Service) -> p::AiService {
    p::AiService {
        id: s.id.clone(),
        name: s.name.clone(),
        vendor: s.vendor.clone(),
        kind: ai_kind(s.kind),
    }
}

pub fn ai_totals(t: Totals) -> p::AiTotals {
    p::AiTotals {
        devices: t.devices,
        connections_seen: t.connections_seen,
        connections_matched: t.connections_matched,
        over_limit: t.over_limit,
        ipv6_unattributed: t.ipv6_unattributed,
        shared_address: t.shared_address,
        capture_dropped: t.capture_dropped,
    }
}

/// A sample with the given rows of it, which may be none; `rows_total` counts them all.
pub fn ai_sample(r: &SampleRecord, rows: &[&Row]) -> p::AiSample {
    p::AiSample {
        id: r.id.clone(),
        interface: r.interface.clone(),
        started_ms: r.started_ms,
        ended_ms: r.ended_ms,
        planned_end_ms: r.planned_end_ms,
        state: ai_sample_state(r.state),
        by_address_only: r.by_address_only,
        totals: ai_totals(r.totals),
        rows: rows
            .iter()
            .map(|row| p::AiRow {
                device: row.device.clone(),
                name: r.names.get(&row.device).cloned(),
                ip: row.ip.clone(),
                service_id: row.service_id.clone(),
                connections: row.connections,
                lookups: row.lookups,
                bytes_up: row.bytes_up,
                bytes_down: row.bytes_down,
                first_ms: row.first_ms,
                last_ms: row.last_ms,
            })
            .collect(),
        rows_total: r.rows.len() as _,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use netsec_procmap::{ProcDetails, SignInfo};

    fn info(details: Option<ProcDetails>) -> AppInfo {
        AppInfo {
            pid: 812,
            name: "curl".into(),
            exe_path: Some("/usr/bin/curl".into()),
            bundle_path: None,
            signing: SignInfo {
                status: SignStatus::Valid,
                team_id: None,
                signing_id: Some("com.apple.curl".into()),
                platform_binary: true,
            },
            details,
        }
    }

    #[test]
    fn nis2_enums_map_to_exact_proto_strings() {
        use netsec_assess::nis2::Status;
        use netsec_assess::nis2::answers::Priority;
        use netsec_assess::nis2::catalogue::ControlKind;
        let json = |v: serde_json::Value| v.as_str().unwrap().to_string();
        for (s, want) in [
            (Status::Met, "met"),
            (Status::PartlyMet, "partly_met"),
            (Status::NotMet, "not_met"),
            (Status::NotApplicable, "not_applicable"),
            (Status::NotAssessed, "not_assessed"),
            (Status::NotAnswered, "not_answered"),
        ] {
            assert_eq!(nis2_status(s), want);
            assert_eq!(nis2_status(s), json(serde_json::to_value(s).unwrap()));
            assert_eq!(nis2_status_from(want), Some(s));
        }
        for (k, want) in [(ControlKind::Auto, "auto"), (ControlKind::Manual, "manual")] {
            assert_eq!(nis2_kind(k), want);
            assert_eq!(nis2_kind(k), json(serde_json::to_value(k).unwrap()));
        }
        for (pr, want) in [
            (Priority::High, "high"),
            (Priority::Medium, "medium"),
            (Priority::Low, "low"),
        ] {
            assert_eq!(nis2_priority(pr), want);
            assert_eq!(nis2_priority(pr), json(serde_json::to_value(pr).unwrap()));
            assert_eq!(nis2_priority_from(want), Some(pr));
        }
        for bad in ["", "Met", "MET", "partly-met", "great", " met"] {
            assert_eq!(nis2_status_from(bad), None);
        }
        for bad in ["", "High", "urgent", "low "] {
            assert_eq!(nis2_priority_from(bad), None);
        }
    }

    #[test]
    fn ai_usage_enums_map_to_exact_proto_strings() {
        let json = |v: serde_json::Value| v.as_str().unwrap().to_string();
        for (s, want) in [
            (SampleState::Running, "running"),
            (SampleState::Done, "done"),
            (SampleState::Stopped, "stopped"),
            (SampleState::Interrupted, "interrupted"),
        ] {
            assert_eq!(ai_sample_state(s), want);
            assert_eq!(ai_sample_state(s), json(serde_json::to_value(s).unwrap()));
        }
        for (k, want) in [
            (Kind::Chat, "chat"),
            (Kind::Api, "api"),
            (Kind::Coding, "coding"),
            (Kind::Other, "other"),
        ] {
            assert_eq!(ai_kind(k), want);
            assert_eq!(ai_kind(k), json(serde_json::to_value(k).unwrap()));
        }
    }

    #[test]
    fn nis2_answer_round_trips_and_takes_the_daemon_time() {
        let wire = p::Nis2Answer {
            status: "not_applicable".into(),
            note: "n".into(),
            owner: "o".into(),
            priority: "low".into(),
            target_date: Some("2027-01-31".into()),
            override_reason: Some("r".into()),
            updated_ms: 5,
        };
        let a = nis2_answer_from(&wire, 99).unwrap();
        assert_eq!(a.updated_ms, 99);
        assert_eq!(
            nis2_answer(&a),
            p::Nis2Answer {
                updated_ms: 99,
                ..wire.clone()
            }
        );
        let bad = p::Nis2Answer {
            status: "great".into(),
            ..wire.clone()
        };
        assert!(nis2_answer_from(&bad, 1).unwrap_err().contains("status"));
        let bad = p::Nis2Answer {
            priority: "urgent".into(),
            ..wire
        };
        assert!(nis2_answer_from(&bad, 1).unwrap_err().contains("priority"));
    }

    #[test]
    fn app_key_matches_procmap() {
        for (status, id, exe) in [
            (SignStatus::Valid, Some("com.x"), Some("/a/x")),
            (SignStatus::Adhoc, Some("x-1234"), Some("/a/x")),
            (SignStatus::Unsigned, None, Some("/a/x")),
            (SignStatus::Unknown, None, Some("/a/x")),
            (SignStatus::Valid, Some("com.x"), None),
            (SignStatus::Unknown, None, None),
        ] {
            let mut i = info(None);
            i.signing.status = status;
            i.signing.signing_id = id.map(Into::into);
            i.exe_path = exe.map(Into::into);
            assert_eq!(
                app_key(&app(&i)),
                netsec_procmap::app_key(&i),
                "{status:?} {id:?} {exe:?}"
            );
        }
    }

    #[test]
    fn app_converts_details_and_start_time() {
        let r = app(&info(Some(ProcDetails {
            ppid: 400,
            parent_name: Some("zsh".into()),
            uid: 501,
            user: Some("alex".into()),
            start_secs: 1_765_800_000,
            args: Some(vec!["curl".into(), "--token".into(), "•••".into()]),
        })));
        assert_eq!(r.pid, 812);
        assert_eq!(r.signing.status, p::SigningStatus::Valid);
        assert_eq!(
            r.details,
            Some(p::ProcessDetails {
                ppid: 400,
                parent_name: Some("zsh".into()),
                uid: 501,
                user: Some("alex".into()),
                start_ms: 1_765_800_000_000,
                args: Some(vec!["curl".into(), "--token".into(), "•••".into()]),
            })
        );
        assert_eq!(app(&info(None)).details, None);
        // A start time too large for milliseconds saturates instead of wrapping.
        let huge = app(&info(Some(ProcDetails {
            ppid: 1,
            parent_name: None,
            uid: 0,
            user: None,
            start_secs: i64::MAX,
            args: None,
        })));
        assert_eq!(huge.details.unwrap().start_ms, i64::MAX);
    }

    #[test]
    fn assess_finding_carries_epss() {
        use netsec_assess::cvedb::r#match::Confidence as C;
        let mk = |epss, pct| netsec_assess::StoredFinding {
            finding: netsec_assess::AssessFinding {
                check_id: "cve.match".into(),
                port: Some(80),
                severity: p::Severity::High,
                title: "t".into(),
                evidence: "e".into(),
                remediation: "r".into(),
                device_ip: "192.168.1.40".into(),
                device_mac: "aa:bb:cc:00:11:22".into(),
                cve_id: Some("CVE-2021-41773".into()),
                cvss: Some(7.5),
                kev: false,
                confidence: C::Likely,
                sources: vec![],
                epss,
                epss_percentile: pct,
                cves: vec![],
            },
            state: "open".into(),
            first_seen_ms: 1,
            last_seen_ms: 2,
            parts: vec![],
        };
        let f = assess_finding(&mk(Some(0.5), Some(0.9)));
        assert_eq!((f.epss, f.epss_percentile), (Some(0.5), Some(0.9)));
        let f = assess_finding(&mk(None, None));
        assert_eq!((f.epss, f.epss_percentile), (None, None));
    }
}
