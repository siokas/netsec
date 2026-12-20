//! `recognise`: what product and version a port runs, from the evidence already in the
//! inventory. It is the union of the Recog fingerprints and the older alias path (the 16
//! `ALIASES`), so a finding that was produced before Recog still is. It sends nothing.

use super::{Db, RecogMatch, lookup};
use crate::checks::split_product_version;
use crate::cvedb::r#match::normalize;
use netsec_proto::v1::PortDetail;

/// Where the recognised text came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Evidence {
    Alias,
    Banner,
    Server,
    Title,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Recognised {
    /// CPE vendor, e.g. `openbsd`.
    pub vendor: String,
    /// CPE product, e.g. `openssh`.
    pub product: String,
    /// Digits and dots only, e.g. `8.9`.
    pub version: String,
    /// For titles: `OpenBSD OpenSSH`, or the banner's product text on the alias path.
    pub display: String,
    pub evidence: Evidence,
    /// The Recog description; `None` on the alias path.
    pub fingerprint: Option<String>,
    pub db: Option<Db>,
    /// The text as stored (or as received live), not the bracketed form tried for FTP and SMTP.
    pub input: String,
}

/// `("openbsd", "openssh")` from `cpe:/a:openbsd:openssh:8.9p1` or
/// `cpe:2.3:a:openbsd:openssh:8.9p1:*:...`. `None` when vendor or product is missing, empty,
/// `*` or `-`, or still holds an unfilled `{placeholder}`, and for the 2.3 form when the part is
/// not `a`, `o` or `h`.
pub(crate) fn cpe_vendor_product(cpe: &str) -> Option<(String, String)> {
    let mut parts = cpe.split(':');
    if parts.next()? != "cpe" {
        return None;
    }
    let form = parts.next()?;
    // 2.2 URI form: `cpe:/a:vendor:product`; 2.3 formatted string: `cpe:2.3:a:vendor:product`.
    if form == "2.3" {
        if !matches!(parts.next()?, "a" | "o" | "h") {
            return None;
        }
    } else if !form.starts_with('/') {
        return None;
    }
    let vendor = parts.next()?;
    let product = parts.next()?;
    let ok = |s: &str| !s.is_empty() && s != "*" && s != "-" && !s.contains(['{', '}']);
    (ok(vendor) && ok(product)).then(|| (vendor.to_ascii_lowercase(), product.to_ascii_lowercase()))
}

/// The leading digits-and-dots part of `v` (`8.9p1` gives `8.9`), without trailing dots.
pub(crate) fn digits_and_dots(v: &str) -> Option<String> {
    let cut: String = v
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '.')
        .collect();
    let cut = cut.trim_end_matches('.');
    (!cut.is_empty()).then(|| cut.to_string())
}

/// Vendor and product joined by a space, without repeating the vendor when the product already
/// starts with it.
fn display_name(vendor: Option<&str>, product: Option<&str>) -> String {
    let vendor = vendor.map(str::trim).filter(|s| !s.is_empty());
    let product = product.map(str::trim).filter(|s| !s.is_empty());
    match (vendor, product) {
        (Some(v), Some(p)) if p.to_ascii_lowercase().starts_with(&v.to_ascii_lowercase()) => {
            p.to_string()
        }
        (Some(v), Some(p)) => format!("{v} {p}"),
        (Some(s), None) | (None, Some(s)) => s.to_string(),
        (None, None) => String::new(),
    }
}

/// The Recog files a piece of text is tried against, and the exact strings fed to each: the
/// one preparation shared by the stored evidence and by a live reply (`recognise_live`). A
/// banner goes to the file of the port's service (FTP and SMTP greetings also in brackets), a
/// `Server` header to the HTTP servers file. Titles are not handled here.
fn prepared(port: &PortDetail, evidence: Evidence, text: &str) -> Vec<(Db, String)> {
    if text.is_empty() {
        return Vec::new();
    }
    match evidence {
        Evidence::Banner => {
            let (db, wrapped) = match port.service.as_str() {
                "ssh" => (Db::SshBanners, false),
                "ftp" => (Db::FtpBanners, true),
                "smtp" => (Db::SmtpBanners, true),
                "pop3" => (Db::PopBanners, false),
                "imap" => (Db::ImapBanners, false),
                "mysql" => (Db::MysqlBanners, false),
                _ => return Vec::new(),
            };
            let mut out = vec![(db, text.to_string())];
            if wrapped {
                out.push((db, format!("({text})")));
            }
            out
        }
        Evidence::Server => vec![(Db::HttpServers, text.to_string())],
        Evidence::Title => vec![(Db::HtmlTitle, text.to_string())],
        Evidence::Alias => Vec::new(),
    }
}

/// The Recog inputs for a port: file, kind of evidence, text tried, text as stored. Only forms
/// the scanner really stores are fed to Recog (see `.superpowers/sdd/.../task-9-evidence-rows.md`).
fn inputs(port: &PortDetail) -> Vec<(Db, Evidence, String, String)> {
    let mut out = Vec::new();
    let version = port.version.as_deref().filter(|v| !v.is_empty());
    let http = port.http.as_ref();
    let stored = [
        (Evidence::Banner, version),
        (Evidence::Server, http.and_then(|h| h.server.as_deref())),
        (Evidence::Title, http.and_then(|h| h.title.as_deref())),
    ];
    for (ev, text) in stored {
        let text = text.unwrap_or_default();
        for (db, t) in prepared(port, ev, text) {
            out.push((db, ev, t, text.to_string()));
        }
    }
    out
}

/// What a live reply (a `Server` header or a greeting banner) recognises on this port, prepared
/// exactly like the stored evidence. Used by `verify.*` to confirm a recognition. Sends nothing.
pub(crate) fn recognise_live(port: &PortDetail, evidence: Evidence, live: &str) -> Vec<Recognised> {
    prepared(port, evidence, live)
        .into_iter()
        .filter_map(|(db, t)| from_recog(db, evidence, &t, live))
        .collect()
}

/// `tried` is the text fed to Recog, `stored` the text kept as `input` for the evidence.
fn from_recog(db: Db, evidence: Evidence, tried: &str, stored: &str) -> Option<Recognised> {
    from_match(lookup(db, tried)?, evidence, stored)
}

fn from_match(m: RecogMatch, evidence: Evidence, input: &str) -> Option<Recognised> {
    let db = m.db;
    let (vendor, product) = cpe_vendor_product(m.params.get("service.cpe23")?)?;
    let version = digits_and_dots(m.params.get("service.version")?)?;
    let mut display = display_name(
        m.params.get("service.vendor").map(String::as_str),
        m.params.get("service.product").map(String::as_str),
    );
    if display.is_empty() {
        display = product.clone();
    }
    Some(Recognised {
        display,
        vendor,
        product,
        version,
        evidence,
        fingerprint: Some(m.description),
        db: Some(db),
        input: input.to_string(),
    })
}

fn from_alias(port: &PortDetail) -> Option<Recognised> {
    let text = port.version.as_deref()?;
    let (display, version) = split_product_version(text)?;
    let (vendor, product) = normalize(&display)?;
    Some(Recognised {
        vendor,
        product,
        version,
        display,
        evidence: Evidence::Alias,
        fingerprint: None,
        db: None,
        input: text.to_string(),
    })
}

/// Every product the port's evidence identifies: the alias path first, then Recog, one entry
/// per `(vendor, product, version)` (the alias entry wins a duplicate).
pub fn recognise(port: &PortDetail) -> Vec<Recognised> {
    let mut out: Vec<Recognised> = Vec::new();
    let found = from_alias(port).into_iter().chain(
        inputs(port)
            .into_iter()
            .filter_map(|(db, ev, tried, stored)| from_recog(db, ev, &tried, &stored)),
    );
    for r in found {
        let dup = out
            .iter()
            .any(|o| (&o.vendor, &o.product, &o.version) == (&r.vendor, &r.product, &r.version));
        if !dup {
            out.push(r);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checks::testutil::port;
    use netsec_proto::v1::{PortDetail, PortHttp};

    fn with_version(service: &str, text: &str) -> PortDetail {
        let mut p = port(1, service);
        p.version = Some(text.into());
        p
    }

    fn http(server: Option<&str>, title: Option<&str>) -> PortDetail {
        let mut p = port(80, "http");
        p.http = Some(PortHttp {
            status: 200,
            server: server.map(Into::into),
            title: title.map(Into::into),
            auth_scheme: None,
            location: None,
            password_form: false,
        });
        p
    }

    #[test]
    fn cpe_forms() {
        assert_eq!(
            cpe_vendor_product("cpe:/a:openbsd:openssh:8.9p1"),
            Some(("openbsd".into(), "openssh".into()))
        );
        assert_eq!(
            cpe_vendor_product("cpe:2.3:a:nginx:nginx:1.18.0:*:*:*:*:*:*:*"),
            Some(("nginx".into(), "nginx".into()))
        );
        assert_eq!(cpe_vendor_product("cpe:/a:openbsd"), None);
        assert_eq!(cpe_vendor_product("cpe:/a::openssh:1"), None);
        assert_eq!(
            cpe_vendor_product("cpe:/a:openbsd:openssh:{service.version}"),
            Some(("openbsd".into(), "openssh".into()))
        );
        assert_eq!(cpe_vendor_product("garbage"), None);
        assert_eq!(cpe_vendor_product("cpe:/a:{service.vendor}:x:1"), None);
        assert_eq!(cpe_vendor_product(""), None);
        // 2.3 form: the part must be a, o or h.
        assert_eq!(
            cpe_vendor_product("cpe:2.3:o:linux:linux_kernel:5.4"),
            Some(("linux".into(), "linux_kernel".into()))
        );
        assert_eq!(
            cpe_vendor_product("cpe:2.3:h:cisco:rv320:-"),
            Some(("cisco".into(), "rv320".into()))
        );
        assert_eq!(cpe_vendor_product("cpe:2.3:x:nginx:nginx:1"), None);
        assert_eq!(cpe_vendor_product("cpe:2.3:*:nginx:nginx:1"), None);
        // `*` and `-` are not a vendor or product, in either form.
        assert_eq!(cpe_vendor_product("cpe:2.3:a:*:nginx:1"), None);
        assert_eq!(cpe_vendor_product("cpe:2.3:a:nginx:-:1"), None);
        assert_eq!(cpe_vendor_product("cpe:/a:-:openssh:1"), None);
        assert_eq!(cpe_vendor_product("cpe:/a:openbsd:*:1"), None);
    }

    #[test]
    fn empty_display_falls_back_to_the_cpe_product() {
        let m = RecogMatch {
            db: crate::recog::Db::HttpServers,
            description: "Nameless".into(),
            params: [
                (
                    "service.cpe23".to_string(),
                    "cpe:/a:acme:widget:5.6".to_string(),
                ),
                ("service.version".to_string(), "5.6".to_string()),
            ]
            .into_iter()
            .collect(),
        };
        let r = from_match(m, Evidence::Server, "widget 5.6").unwrap();
        assert_eq!(r.display, "widget");
    }

    #[test]
    fn bracket_matched_banner_quotes_the_stored_text() {
        let r = recognise(&with_version("ftp", "vsFTPd 3.0.5"));
        let x = r
            .iter()
            .find(|x| x.db == Some(crate::recog::Db::FtpBanners))
            .unwrap_or_else(|| panic!("{r:?}"));
        assert_eq!(
            (x.vendor.as_str(), x.version.as_str()),
            ("vsftpd_project", "3.0.5")
        );
        assert_eq!(x.input, "vsFTPd 3.0.5");
    }

    /// Anti-goal: nothing recognised today is lost. One port per ALIASES entry.
    #[test]
    fn every_alias_still_recognised() {
        let cases = [
            ("Apache Tomcat 9.0.1", "apache", "tomcat"),
            ("Apache httpd 2.4.49", "apache", "http_server"),
            ("Apache/2.4.49", "apache", "http_server"),
            ("httpd 2.4.49", "apache", "http_server"),
            ("nginx/1.18.0", "nginx", "nginx"),
            ("OpenSSH_8.9p1 Ubuntu", "openbsd", "openssh"),
            ("OpenSSL 1.1.1", "openssl", "openssl"),
            ("lighttpd/1.4.55", "lighttpd", "lighttpd"),
            ("ProFTPD 1.3.5", "proftpd", "proftpd"),
            ("vsFTPd 3.0.5", "beasts", "vsftpd"),
            ("Postfix 3.4.13", "postfix", "postfix"),
            ("Exim 4.94", "exim", "exim"),
            ("Dovecot 2.3.1", "dovecot", "dovecot"),
            ("MariaDB 10.5.8", "mariadb", "mariadb"),
            ("PostgreSQL 13.1", "postgresql", "postgresql"),
            ("Samba 4.13.2", "samba", "samba"),
        ];
        assert_eq!(cases.len(), 16);
        for (text, vendor, product) in cases {
            let r = recognise(&with_version("unknown", text));
            assert!(
                r.iter().any(|x| x.evidence == Evidence::Alias
                    && x.vendor == vendor
                    && x.product == product),
                "{text}"
            );
        }
    }

    #[test]
    fn alias_entry_wins_a_duplicate() {
        let r = recognise(&with_version("ssh", "OpenSSH_8.9p1 Ubuntu-3"));
        let same: Vec<_> = r
            .iter()
            .filter(|x| x.vendor == "openbsd" && x.product == "openssh" && x.version == "8.9")
            .collect();
        assert_eq!(same.len(), 1, "{r:?}");
        assert_eq!(same[0].evidence, Evidence::Alias);
        assert_eq!(same[0].display, "OpenSSH");
        assert_eq!(same[0].fingerprint, None);
        assert_eq!(same[0].db, None);
    }

    #[test]
    fn server_header_outside_aliases_is_recognised() {
        let r = recognise(&http(Some("monit 5.6"), None));
        assert_eq!(r.len(), 1, "{r:?}");
        let x = &r[0];
        assert_eq!(x.evidence, Evidence::Server);
        assert_eq!(x.db, Some(crate::recog::Db::HttpServers));
        assert_eq!(x.fingerprint.as_deref(), Some("Monit"));
        assert_eq!(
            (x.vendor.as_str(), x.product.as_str()),
            ("tildeslash", "monit")
        );
        assert_eq!(x.version, "5.6");
        assert_eq!(x.display, "Tildeslash Monit");
        assert_eq!(x.input, "monit 5.6");
    }

    #[test]
    fn display_does_not_repeat_the_vendor() {
        // product "OpenSSH" under vendor "OpenBSD" differs; Recog "Apache"/"Apache HTTP Server" repeats.
        assert_eq!(
            display_name(Some("Apache"), Some("Apache Tomcat")),
            "Apache Tomcat"
        );
        assert_eq!(
            display_name(Some("OpenBSD"), Some("OpenSSH")),
            "OpenBSD OpenSSH"
        );
        assert_eq!(display_name(None, Some("X")), "X");
        assert_eq!(display_name(Some("V"), None), "V");
        assert_eq!(display_name(None, None), "");
    }

    #[test]
    fn no_cpe_or_no_version_gives_nothing() {
        // fingerprint with a cpe23 but no service.version ("-")
        assert!(recognise(&http(Some("envoy"), None)).is_empty());
        // fingerprint without service.cpe23
        assert!(recognise(&http(Some("Jetty (Bluecat Networks)"), None)).is_empty());
        assert!(recognise(&http(Some(""), Some(""))).is_empty());
    }

    #[test]
    fn version_is_cut_to_digits_and_dots() {
        assert_eq!(digits_and_dots("8.9p1").as_deref(), Some("8.9"));
        assert_eq!(digits_and_dots("5.5.23-55").as_deref(), Some("5.5.23"));
        assert_eq!(digits_and_dots("2.3.STABLE1").as_deref(), Some("2.3"));
        assert_eq!(digits_and_dots("9.4.z-SNAPSHOT").as_deref(), Some("9.4"));
        assert_eq!(digits_and_dots("p1"), None);
        assert_eq!(digits_and_dots(""), None);
        assert_eq!(digits_and_dots("..."), None);
    }

    #[test]
    fn empty_port_gives_nothing() {
        assert!(recognise(&port(22, "unknown")).is_empty());
        assert!(recognise(&with_version("ssh", "")).is_empty());
    }

    #[test]
    fn evidence_routing() {
        // ssh banner
        let r = recognise(&with_version("ssh", "OpenSSH_8.9p1 Ubuntu-3"));
        assert!(r.iter().all(|x| x.evidence == Evidence::Alias));
        // a version text on a service that has no Recog row is not fed to Recog
        let r = recognise(&with_version("telnet", "monit 5.6"));
        assert!(r.is_empty());
        // title
        let r = recognise(&http(None, Some("monit 5.6")));
        assert!(r.iter().all(|x| x.evidence != Evidence::Server));
    }
}
