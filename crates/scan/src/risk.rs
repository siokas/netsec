//! Risk checks over inspected ports (spec §7.4). `change.*` checks belong to the daemon.

use serde::{Deserialize, Serialize};

use crate::probe::text::sanitize;
use crate::probe::{PortInfo, RdpProto, RedisAuth, Service};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Severity {
    Low,
    Medium,
    High,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Risk {
    pub check_id: &'static str,
    pub port: Option<u16>,
    pub severity: Severity,
    pub title: String,
    pub evidence: String,
    pub remediation: &'static str,
}

const DB_PORTS: [(u16, &str); 5] = [
    (3306, "MySQL"),
    (5432, "PostgreSQL"),
    (1433, "MSSQL"),
    (27017, "MongoDB"),
    (9200, "Elasticsearch"),
];
const EVIDENCE_MAX: usize = 256;
const DAY_MS: i64 = 86_400_000;

fn risk(
    check_id: &'static str,
    port: u16,
    severity: Severity,
    title: &str,
    evidence: &str,
    remediation: &'static str,
) -> Risk {
    Risk {
        check_id,
        port: Some(port),
        severity,
        title: title.to_string(),
        evidence: sanitize(evidence.as_bytes(), EVIDENCE_MAX),
        remediation,
    }
}

/// What was seen on the port, for the evidence line.
fn seen(p: &PortInfo) -> String {
    match (&p.version, &p.banner) {
        (Some(v), _) => format!("port {} answered: {v}", p.port),
        (None, Some(b)) => format!("port {} answered: {b}", p.port),
        (None, None) => format!("port {} is open", p.port),
    }
}

/// Whether something on the port itself, a banner or a recognised service, shows it is
/// really open. On a host that answers every port, an open port number alone proves nothing.
pub fn port_confirmed(p: &PortInfo) -> bool {
    p.service != Service::Unknown || p.banner.is_some()
}

/// Every risk check of spec section 7.4 except `change.*`, which the daemon owns.
///
/// `answers_all_ports`: the host answers every port (see `job::answers_all_ports`). The
/// checks that go by port number alone (`telnet.open`, `db.exposed`) then need
/// [`port_confirmed`]; the others rest on a protocol answer anyway.
pub fn risks(ports: &[PortInfo], now_ms: i64, answers_all_ports: bool) -> Vec<Risk> {
    let mut out = Vec::new();
    for p in ports {
        let n = p.port;
        let by_number = !answers_all_ports || port_confirmed(p);
        if n == 23 && by_number {
            out.push(risk(
                "telnet.open",
                n,
                Severity::High,
                "Telnet is open",
                &seen(p),
                "Turn off Telnet and use SSH instead.",
            ));
        }
        if let Some(smb) = &p.smb {
            if smb.smb1 {
                out.push(risk(
                    "smb.v1",
                    n,
                    Severity::High,
                    "SMB1 is accepted",
                    "the device accepted an SMB1 negotiate",
                    "Disable SMB1 on this device.",
                ));
            }
            if !smb.dialects.is_empty() && !smb.signing_required {
                out.push(risk(
                    "smb.signing_not_required",
                    n,
                    Severity::Medium,
                    "SMB signing is not required",
                    "the SMB2 negotiate response did not require signing",
                    "Require SMB signing on this device.",
                ));
            }
        }
        if p.rdp.is_some() || p.service == Service::Rdp {
            if matches!(p.rdp, Some(RdpProto::Standard | RdpProto::Tls)) {
                let how = if p.rdp == Some(RdpProto::Standard) {
                    "standard RDP security"
                } else {
                    "TLS without NLA"
                };
                out.push(risk(
                    "rdp.no_nla",
                    n,
                    Severity::High,
                    "Remote Desktop does not require NLA",
                    &format!("RDP selected {how}"),
                    "Require Network Level Authentication for Remote Desktop.",
                ));
            }
            out.push(risk(
                "rdp.open",
                n,
                Severity::Low,
                "Remote Desktop is reachable",
                &format!("port {n} accepts RDP connections"),
                "Close Remote Desktop to the network unless it is needed.",
            ));
        }
        if p.redis == Some(RedisAuth::Open) {
            out.push(risk(
                "redis.no_auth",
                n,
                Severity::High,
                "Redis needs no password",
                "PING was answered with +PONG without authentication",
                "Set a Redis password and bind it to localhost.",
            ));
        }
        if let Some((_, db)) = DB_PORTS
            .iter()
            .find(|(dp, _)| *dp == n)
            .filter(|_| by_number)
        {
            out.push(risk(
                "db.exposed",
                n,
                Severity::Medium,
                &format!("{db} is reachable on the network"),
                &format!("port {n} ({db}) is open"),
                "Restrict the database to the hosts that need it.",
            ));
        }
        if p.service == Service::Vnc {
            out.push(risk(
                "vnc.open",
                n,
                Severity::Medium,
                "VNC is open",
                &seen(p),
                "Turn off VNC or tunnel it over SSH.",
            ));
        }
        if p.service == Service::Ftp {
            out.push(risk(
                "ftp.open",
                n,
                Severity::Medium,
                "FTP is open (cleartext)",
                &seen(p),
                "Replace FTP with SFTP or FTPS.",
            ));
        }
        if let (Some(h), None) = (&p.http, &p.tls) {
            let basic = h.status == 401
                && h.auth_scheme
                    .as_deref()
                    .is_some_and(|a| a.eq_ignore_ascii_case("basic"));
            if basic || h.password_form {
                let what = if basic {
                    "HTTP 401 with Basic authentication"
                } else {
                    "a password form"
                };
                out.push(risk(
                    "http.login_cleartext",
                    n,
                    Severity::Medium,
                    "Login over plain HTTP",
                    &format!("port {n} serves {what} without TLS"),
                    "Serve the login page over HTTPS only.",
                ));
            }
        }
        if let Some(t) = &p.tls {
            if t.not_after_ms < now_ms {
                let days = (now_ms - t.not_after_ms) / DAY_MS;
                out.push(risk(
                    "tls.expired",
                    n,
                    Severity::Medium,
                    "TLS certificate has expired",
                    &format!("certificate for {} expired {days} days ago", t.subject),
                    "Renew the certificate.",
                ));
            }
            if t.self_signed {
                out.push(risk(
                    "tls.self_signed",
                    n,
                    Severity::Low,
                    "TLS certificate is self-signed",
                    &format!("certificate {} is signed by itself", t.subject),
                    "Install a certificate from a trusted authority.",
                ));
            }
            if let Some(bits) = t.rsa_bits.filter(|b| *b < 2048) {
                out.push(risk(
                    "tls.weak_key",
                    n,
                    Severity::Medium,
                    "TLS certificate has a weak key",
                    &format!("RSA key of {bits} bits in {}", t.subject),
                    "Replace the certificate with a key of at least 2048 bits.",
                ));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::probe::{HttpInfo, RdpProto, RedisAuth, Service, SmbInfo, TlsInfo};

    const NOW: i64 = 1_800_000_000_000;
    const DAY: i64 = 86_400_000;

    fn port(p: u16, service: Service) -> PortInfo {
        PortInfo {
            port: p,
            service,
            version: None,
            banner: None,
            http: None,
            tls: None,
            smb: None,
            rdp: None,
            redis: None,
        }
    }

    fn tls() -> TlsInfo {
        TlsInfo {
            version: "TLSv1.3".into(),
            cipher: "TLS13_AES_256_GCM_SHA384".into(),
            subject: "CN=host".into(),
            sans: vec![],
            issuer: "CN=Some CA".into(),
            not_before_ms: NOW - 100 * DAY,
            not_after_ms: NOW + 100 * DAY,
            self_signed: false,
            key: "RSA".into(),
            rsa_bits: Some(2048),
            sha256: "00".into(),
        }
    }

    fn http() -> HttpInfo {
        HttpInfo {
            status: 200,
            server: None,
            title: None,
            auth_scheme: None,
            location: None,
            password_form: false,
        }
    }

    fn smb(smb1: bool, signing: bool) -> SmbInfo {
        SmbInfo {
            dialects: vec![0x0311],
            smb1,
            signing_required: signing,
            guid: None,
        }
    }

    /// (check id, port, severity) of every risk, in order.
    fn ids(ports: &[PortInfo]) -> Vec<(&'static str, Option<u16>, Severity)> {
        risks(ports, NOW, false)
            .iter()
            .map(|r| (r.check_id, r.port, r.severity))
            .collect()
    }

    #[test]
    fn telnet_open() {
        assert_eq!(
            ids(&[port(23, Service::Telnet)]),
            [("telnet.open", Some(23), Severity::High)]
        );
        // by port number alone, whatever the banner said
        assert_eq!(
            ids(&[port(23, Service::Unknown)]),
            [("telnet.open", Some(23), Severity::High)]
        );
    }

    #[test]
    fn smb_v1() {
        let mut p = port(445, Service::Smb);
        p.smb = Some(smb(true, true));
        assert_eq!(ids(&[p]), [("smb.v1", Some(445), Severity::High)]);
    }

    #[test]
    fn smb_signing_not_required() {
        let mut p = port(445, Service::Smb);
        p.smb = Some(smb(false, false));
        assert_eq!(
            ids(&[p]),
            [("smb.signing_not_required", Some(445), Severity::Medium)]
        );
    }

    #[test]
    fn smb_without_v2_answer_does_not_claim_signing() {
        let mut p = port(445, Service::Smb);
        p.smb = Some(SmbInfo {
            dialects: vec![],
            smb1: false,
            signing_required: false,
            guid: None,
        });
        assert!(ids(&[p]).is_empty());
    }

    #[test]
    fn rdp_no_nla() {
        for proto in [RdpProto::Standard, RdpProto::Tls] {
            let mut p = port(3389, Service::Rdp);
            p.rdp = Some(proto);
            assert_eq!(
                ids(&[p]),
                [
                    ("rdp.no_nla", Some(3389), Severity::High),
                    ("rdp.open", Some(3389), Severity::Low)
                ]
            );
        }
    }

    #[test]
    fn rdp_open() {
        let mut p = port(3389, Service::Rdp);
        p.rdp = Some(RdpProto::Nla);
        assert_eq!(ids(&[p]), [("rdp.open", Some(3389), Severity::Low)]);
    }

    #[test]
    fn redis_no_auth() {
        let mut p = port(6379, Service::Redis);
        p.redis = Some(RedisAuth::Open);
        assert_eq!(ids(&[p]), [("redis.no_auth", Some(6379), Severity::High)]);
        let mut p = port(6379, Service::Redis);
        p.redis = Some(RedisAuth::Required);
        assert!(ids(&[p]).is_empty());
    }

    #[test]
    fn db_exposed() {
        for n in [3306u16, 5432, 1433, 27017, 9200] {
            assert_eq!(
                ids(&[port(n, Service::Unknown)]),
                [("db.exposed", Some(n), Severity::Medium)],
                "port {n}"
            );
        }
    }

    #[test]
    fn vnc_open() {
        assert_eq!(
            ids(&[port(5900, Service::Vnc)]),
            [("vnc.open", Some(5900), Severity::Medium)]
        );
    }

    #[test]
    fn ftp_open() {
        assert_eq!(
            ids(&[port(21, Service::Ftp)]),
            [("ftp.open", Some(21), Severity::Medium)]
        );
    }

    #[test]
    fn http_login_cleartext() {
        let mut basic = port(80, Service::Http);
        basic.http = Some(HttpInfo {
            status: 401,
            auth_scheme: Some("Basic".into()),
            ..http()
        });
        assert_eq!(
            ids(&[basic]),
            [("http.login_cleartext", Some(80), Severity::Medium)]
        );
        let mut form = port(8080, Service::Http);
        form.http = Some(HttpInfo {
            password_form: true,
            ..http()
        });
        assert_eq!(
            ids(&[form]),
            [("http.login_cleartext", Some(8080), Severity::Medium)]
        );
    }

    #[test]
    fn http_login_cleartext_not_for_https_or_digest() {
        let mut over_tls = port(443, Service::Https);
        over_tls.tls = Some(tls());
        over_tls.http = Some(HttpInfo {
            password_form: true,
            ..http()
        });
        assert!(ids(&[over_tls]).is_empty());
        let mut digest = port(80, Service::Http);
        digest.http = Some(HttpInfo {
            status: 401,
            auth_scheme: Some("Digest".into()),
            ..http()
        });
        assert!(ids(&[digest]).is_empty());
        let mut plain = port(80, Service::Http);
        plain.http = Some(http());
        assert!(ids(&[plain]).is_empty());
    }

    #[test]
    fn tls_expired() {
        let mut p = port(443, Service::Https);
        p.tls = Some(TlsInfo {
            not_after_ms: NOW - 1,
            ..tls()
        });
        assert_eq!(ids(&[p]), [("tls.expired", Some(443), Severity::Medium)]);
        let mut p = port(443, Service::Https);
        p.tls = Some(TlsInfo {
            not_after_ms: NOW,
            ..tls()
        });
        assert!(ids(&[p]).is_empty());
    }

    #[test]
    fn tls_self_signed() {
        let mut p = port(443, Service::Https);
        p.tls = Some(TlsInfo {
            self_signed: true,
            ..tls()
        });
        assert_eq!(ids(&[p]), [("tls.self_signed", Some(443), Severity::Low)]);
    }

    #[test]
    fn tls_weak_key() {
        let mut p = port(443, Service::Https);
        p.tls = Some(TlsInfo {
            rsa_bits: Some(1024),
            ..tls()
        });
        assert_eq!(ids(&[p]), [("tls.weak_key", Some(443), Severity::Medium)]);
        let mut p = port(443, Service::Https);
        p.tls = Some(TlsInfo {
            rsa_bits: None,
            key: "EC".into(),
            ..tls()
        });
        assert!(ids(&[p]).is_empty());
    }

    #[test]
    fn clean_host_has_no_risks() {
        let mut ssh = port(22, Service::Ssh);
        ssh.banner = Some("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13".into());
        let mut https = port(443, Service::Https);
        https.tls = Some(tls());
        https.http = Some(http());
        assert!(risks(&[ssh, https], NOW, false).is_empty());
    }

    #[test]
    fn risks_carry_text_and_sanitised_evidence() {
        let mut p = port(21, Service::Ftp);
        p.banner = Some("220 hi\u{1b}[31m\u{e9}".into());
        let r = &risks(&[p], NOW, false)[0];
        assert!(!r.title.is_empty() && !r.remediation.is_empty());
        assert!(r.evidence.contains("220 hi"));
        assert!(r.evidence.bytes().all(|b| (0x20..=0x7e).contains(&b)));
    }

    #[test]
    fn host_answering_all_ports_needs_confirmation_for_port_only_checks() {
        let bare = [
            port(23, Service::Unknown),
            port(3306, Service::Unknown),
            port(5432, Service::Unknown),
        ];
        // Ports open by number alone prove nothing on a host that answers every port.
        assert!(risks(&bare, NOW, true).is_empty());
        // The same ports on an ordinary host are risks.
        assert_eq!(risks(&bare, NOW, false).len(), 3);
        // A banner or a recognised service confirms them.
        let mut telnet = port(23, Service::Unknown);
        telnet.banner = Some("login:".into());
        let mysql = port(3306, Service::Mysql);
        let got: Vec<_> = risks(&[telnet, mysql], NOW, true)
            .iter()
            .map(|r| (r.check_id, r.port))
            .collect();
        assert_eq!(got, [("telnet.open", Some(23)), ("db.exposed", Some(3306))]);
        // Checks backed by a protocol answer are not affected.
        let mut redis = port(6379, Service::Redis);
        redis.redis = Some(RedisAuth::Open);
        assert_eq!(risks(&[redis], NOW, true).len(), 1);
    }

    #[test]
    fn severity_orders() {
        assert!(Severity::Low < Severity::Medium && Severity::Medium < Severity::High);
    }
}
