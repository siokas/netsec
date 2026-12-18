//! Parsers for the three feeds' CSV files.
//!
//! The Feodo Tracker layout was checked against the live file. The URLhaus and
//! ThreatFox layouts are the published ones and have NOT been checked against
//! a live keyed download, so the parsers are tolerant (columns are found by
//! header name, quoted fields are split properly) and fail loudly: a file
//! without the expected header, or one that yields no indicator, is an error
//! naming the feed, never an empty list taken as good.

use crate::{
    Feed, Indicator, IndicatorKind, MAX_DECOMPRESSED, MAX_INDICATORS, MAX_THREAT, MAX_VALUE,
};
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

/// Why a feed's file was not accepted. The text names the feed and never
/// carries a URL.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{feed_name}: {reason}")]
pub struct ParseError {
    pub feed_name: &'static str,
    pub reason: String,
}

fn fail(feed: Feed, reason: impl Into<String>) -> ParseError {
    ParseError {
        feed_name: feed.name(),
        reason: reason.into(),
    }
}

/// Parses a downloaded body: a single-entry ZIP archive is unpacked first,
/// anything else must be UTF-8 text.
pub fn parse_body(feed: Feed, body: &[u8]) -> Result<Vec<Indicator>, ParseError> {
    let unpacked;
    let bytes = if crate::zip::is_zip(body) {
        unpacked = crate::zip::extract_single(body, MAX_DECOMPRESSED)
            .map_err(|e| fail(feed, format!("the archive could not be read ({e})")))?;
        &unpacked[..]
    } else {
        body
    };
    let text = std::str::from_utf8(bytes)
        .map_err(|_| fail(feed, "the file is not text or a ZIP archive"))?;
    match feed {
        Feed::Feodo => parse_feodo(text),
        Feed::Urlhaus => parse_urlhaus(text),
        Feed::Threatfox => parse_threatfox(text),
    }
}

/// Splits one CSV line: fields separated by commas, optionally double-quoted
/// (a doubled quote inside is a literal quote, commas inside quotes are
/// kept). Whitespace around a field outside quotes is dropped, so `", "`
/// separators work too.
pub fn split_csv(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut field = String::new();
    let mut quoted = false;
    let mut was_quoted = false;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        if quoted {
            if c == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    field.push('"');
                } else {
                    quoted = false;
                }
            } else {
                field.push(c);
            }
            continue;
        }
        match c {
            '"' if field.trim().is_empty() && !was_quoted => {
                field.clear();
                quoted = true;
                was_quoted = true;
            }
            ',' => {
                out.push(finish(&mut field, was_quoted));
                was_quoted = false;
            }
            _ => {
                if !(was_quoted && c.is_whitespace()) {
                    field.push(c);
                }
            }
        }
    }
    out.push(finish(&mut field, was_quoted));
    out
}

fn finish(field: &mut String, was_quoted: bool) -> String {
    let f = std::mem::take(field);
    if was_quoted { f } else { f.trim().to_string() }
}

/// Column positions found by name.
struct Columns(Vec<String>);

impl Columns {
    fn get<'a>(&self, row: &'a [String], name: &str) -> Option<&'a str> {
        let i = self.0.iter().position(|c| c == name)?;
        row.get(i).map(String::as_str)
    }
}

/// Walks the file: comment lines (`#`) may hold the header, otherwise the
/// first non-comment line that names every `required` column is the header.
/// Calls `row` for every data line after it.
fn table(
    feed: Feed,
    text: &str,
    required: &[&str],
    mut row: impl FnMut(&Columns, &[String]) -> Result<(), ParseError>,
) -> Result<(), ParseError> {
    let names_all = |fields: &[String]| required.iter().all(|r| fields.iter().any(|f| f == r));
    let mut header: Option<Columns> = None;
    for line in text.lines() {
        let line = line.trim_matches(|c| c == '\r' || c == '\u{feff}');
        if line.trim().is_empty() {
            continue;
        }
        if let Some(comment) = line.trim_start().strip_prefix('#') {
            if header.is_none() {
                let fields: Vec<String> = split_csv(comment.trim())
                    .into_iter()
                    .map(|f| f.to_ascii_lowercase())
                    .collect();
                if names_all(&fields) {
                    header = Some(Columns(fields));
                }
            }
            continue;
        }
        let fields = split_csv(line);
        match &header {
            Some(h) => row(h, &fields)?,
            None => {
                let lower: Vec<String> = fields.iter().map(|f| f.to_ascii_lowercase()).collect();
                if names_all(&lower) {
                    header = Some(Columns(lower));
                } else {
                    break;
                }
            }
        }
    }
    if header.is_none() {
        return Err(fail(
            feed,
            format!(
                "the file did not have the expected columns ({})",
                required.join(", ")
            ),
        ));
    }
    Ok(())
}

/// Collects indicators, dropping duplicates and enforcing the count cap.
struct Sink {
    feed: Feed,
    seen: HashSet<(IndicatorKind, String)>,
    out: Vec<Indicator>,
}

impl Sink {
    fn new(feed: Feed) -> Self {
        Self {
            feed,
            seen: HashSet::new(),
            out: Vec::new(),
        }
    }

    fn push(
        &mut self,
        kind: IndicatorKind,
        value: String,
        threat: String,
        first_seen: Option<&str>,
    ) -> Result<(), ParseError> {
        if value.is_empty() || value.len() > MAX_VALUE {
            return Ok(());
        }
        if !self.seen.insert((kind, value.clone())) {
            return Ok(());
        }
        if self.out.len() >= MAX_INDICATORS {
            return Err(fail(
                self.feed,
                format!("the list has more than {MAX_INDICATORS} entries"),
            ));
        }
        self.out.push(Indicator {
            kind,
            value,
            feed: self.feed,
            threat,
            first_seen: first_seen.map(clean_text).filter(|s| !s.is_empty()),
        });
        Ok(())
    }

    fn finish(self) -> Result<Vec<Indicator>, ParseError> {
        if self.out.is_empty() {
            return Err(fail(self.feed, "the file held no usable entries"));
        }
        Ok(self.out)
    }
}

/// Printable ASCII only, at most [`MAX_THREAT`] characters.
pub fn clean_text(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_ascii_graphic() || *c == ' ')
        .take(MAX_THREAT)
        .collect::<String>()
        .trim()
        .to_string()
}

/// Not a public IPv4 address: private, loopback, link-local, carrier-grade
/// NAT and the other special-purpose ranges.
fn local_v4(a: Ipv4Addr) -> bool {
    let [o0, o1, o2, _] = a.octets();
    a.is_private()
        || a.is_loopback()
        || a.is_link_local()
        || a.is_broadcast()
        || a.is_multicast()
        || o0 == 0 // 0.0.0.0/8, "this network"
        || (o0 == 100 && (o1 & 0xc0) == 64) // 100.64.0.0/10, carrier-grade NAT
        || (o0 == 192 && o1 == 0 && o2 == 0) // 192.0.0.0/24, IETF protocol assignments
        || (o0 == 198 && (o1 & 0xfe) == 18) // 198.18.0.0/15, benchmarking
        || o0 >= 240 // 240.0.0.0/4, reserved (and broadcast)
}

/// A public address: private, loopback, link-local, unspecified (and the
/// like) are dropped so a poisoned list cannot flag the local network.
/// NAT64 (64:ff9b::/96) and 6to4 (2002::/16) addresses count only when the
/// IPv4 address inside them is public.
pub fn public_ip(ip: IpAddr) -> Option<IpAddr> {
    let ip = match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        v4 => v4,
    };
    let local = match ip {
        IpAddr::V4(a) => local_v4(a),
        IpAddr::V6(a) => {
            let s = a.segments();
            let embedded =
                |hi: u16, lo: u16| local_v4(Ipv4Addr::from((u32::from(hi) << 16) | u32::from(lo)));
            a.is_loopback()
                || a.is_unspecified()
                || a.is_multicast()
                || (s[0] & 0xfe00) == 0xfc00 // unique local fc00::/7
                || (s[0] & 0xffc0) == 0xfe80 // link-local fe80::/10
                || (s[0] & 0xffc0) == 0xfec0 // site-local fec0::/10
                || (s[0] == 0x2001 && s[1] == 0x0db8) // documentation 2001:db8::/32
                || (s[..6] == [0x64, 0xff9b, 0, 0, 0, 0] && embedded(s[6], s[7])) // NAT64
                || (s[0] == 0x2002 && embedded(s[1], s[2])) // 6to4
        }
    };
    (!local).then_some(ip)
}

/// Names that only mean something on a local network.
const LOCAL_SUFFIXES: [&str; 8] = [
    "localhost",
    "local",
    "home.arpa",
    "internal",
    "lan",
    "intranet",
    "corp",
    "home",
];

/// A DNS name: lower-cased, trailing dot removed, letters, digits, `-`, `_`
/// and `.` only. At least two labels, none empty, the last not all digits
/// (so no address), and not a local-network name (`localhost`, `*.local`,
/// `*.home.arpa` and the like), so a poisoned list cannot flag the LAN.
pub fn normal_host(h: &str) -> Option<String> {
    let h = h.trim().trim_end_matches('.').to_ascii_lowercase();
    let labels: Vec<&str> = h.split('.').collect();
    let local = LOCAL_SUFFIXES
        .iter()
        .any(|s| h == *s || h.strip_suffix(s).is_some_and(|p| p.ends_with('.')));
    let ok = h.len() <= MAX_VALUE
        && labels.len() >= 2
        && labels.iter().all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && l.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
        && !labels
            .last()
            .is_some_and(|l| l.bytes().all(|b| b.is_ascii_digit()))
        && !local;
    ok.then_some(h)
}

/// The host part of a URL, before any filtering.
#[derive(Debug, PartialEq, Eq)]
enum UrlHost<'a> {
    Ip(IpAddr),
    Name(&'a str),
}

/// The host of a URL (`scheme://[user@]host[:port]/...`). An IPv6 literal
/// must be bracketed (`[2001:db8::1]:8080`); an unbracketed one is refused.
fn url_authority(url: &str) -> Option<UrlHost<'_>> {
    let rest = url.trim();
    let rest = rest.split_once("://").map_or(rest, |(_, r)| r);
    let authority = rest.split(['/', '?', '#']).next()?;
    let hostport = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    if let Some(v6) = hostport.strip_prefix('[') {
        let (addr, after) = v6.split_once(']')?;
        if !(after.is_empty() || after.starts_with(':')) {
            return None;
        }
        return addr.parse::<Ipv6Addr>().ok().map(|a| UrlHost::Ip(a.into()));
    }
    let host = match hostport.split_once(':') {
        // More than one colon: an IPv6 address without brackets.
        Some((_, port)) if port.contains(':') => return None,
        Some((h, _)) => h,
        None => hostport,
    };
    Some(match host.parse::<IpAddr>() {
        Ok(ip) => UrlHost::Ip(ip),
        Err(_) => UrlHost::Name(host),
    })
}

/// The host of a URL as an indicator: an address (public only) or a name.
fn url_host(url: &str) -> Option<(IndicatorKind, String)> {
    match url_authority(url)? {
        UrlHost::Ip(ip) => public_ip(ip).map(|ip| (IndicatorKind::Ip, ip.to_string())),
        UrlHost::Name(h) => host_or_ip(h),
    }
}

/// An IP literal becomes an `Ip` indicator (public only), anything else a `Host`.
fn host_or_ip(host: &str) -> Option<(IndicatorKind, String)> {
    if let Ok(ip) = host.trim().parse::<IpAddr>() {
        return public_ip(ip).map(|ip| (IndicatorKind::Ip, ip.to_string()));
    }
    normal_host(host).map(|h| (IndicatorKind::Host, h))
}

/// `1.2.3.4:443` or `[2001:db8::1]:443`, public addresses only.
fn ip_port(v: &str) -> Option<String> {
    let v = v.trim();
    let sa: SocketAddr = match v.parse() {
        Ok(sa) => sa,
        Err(_) => {
            let (ip, port) = v.rsplit_once(':')?;
            let ip: IpAddr = ip.trim_matches(['[', ']']).parse().ok()?;
            SocketAddr::new(ip, port.parse().ok()?)
        }
    };
    if sa.port() == 0 {
        return None;
    }
    let ip = public_ip(sa.ip())?;
    Some(SocketAddr::new(ip, sa.port()).to_string())
}

/// Feodo Tracker botnet C2 IP blocklist (CSV). Every listed address counts,
/// `offline` ones too (they are recent C2s); the status goes in the threat
/// text with the malware family and the C2 port.
pub fn parse_feodo(text: &str) -> Result<Vec<Indicator>, ParseError> {
    let feed = Feed::Feodo;
    let mut sink = Sink::new(feed);
    table(feed, text, &["dst_ip"], |cols, row| {
        let Some(ip) = cols
            .get(row, "dst_ip")
            .and_then(|v| v.trim().parse::<IpAddr>().ok())
            .and_then(public_ip)
        else {
            return Ok(());
        };
        let malware = cols.get(row, "malware").unwrap_or("").trim();
        let mut notes = Vec::new();
        if let Some(s) = cols
            .get(row, "c2_status")
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            notes.push(s.to_string());
        }
        if let Some(p) = cols
            .get(row, "dst_port")
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            notes.push(format!("port {p}"));
        }
        let threat = match (malware.is_empty(), notes.is_empty()) {
            (false, false) => format!("{malware} ({})", notes.join(", ")),
            (false, true) => malware.to_string(),
            (true, false) => notes.join(", "),
            (true, true) => String::new(),
        };
        sink.push(
            IndicatorKind::Ip,
            ip.to_string(),
            clean_text(&threat),
            cols.get(row, "first_seen_utc"),
        )
    })?;
    sink.finish()
}

/// URLhaus recent URLs (CSV). The host of each URL is the indicator.
pub fn parse_urlhaus(text: &str) -> Result<Vec<Indicator>, ParseError> {
    let feed = Feed::Urlhaus;
    let mut sink = Sink::new(feed);
    table(feed, text, &["url"], |cols, row| {
        let Some((kind, value)) = cols.get(row, "url").and_then(url_host) else {
            return Ok(());
        };
        let threat = clean_text(cols.get(row, "threat").unwrap_or(""));
        sink.push(kind, value, threat, cols.get(row, "dateadded"))
    })?;
    sink.finish()
}

/// ThreatFox IOCs (CSV). `ip:port`, `domain` and `url` (its host) are kept;
/// hashes and other types are ignored. The threat text is
/// `<threat_type>: <malware>`.
pub fn parse_threatfox(text: &str) -> Result<Vec<Indicator>, ParseError> {
    let feed = Feed::Threatfox;
    let mut sink = Sink::new(feed);
    table(feed, text, &["ioc_value", "ioc_type"], |cols, row| {
        let value = cols.get(row, "ioc_value").unwrap_or("");
        let parsed = match cols.get(row, "ioc_type").map(str::trim) {
            Some("ip:port") => ip_port(value).map(|v| (IndicatorKind::IpPort, v)),
            // An address listed as a domain goes through the address filter.
            Some("domain") => host_or_ip(value),
            Some("url") => url_host(value),
            _ => None,
        };
        let Some((kind, value)) = parsed else {
            return Ok(());
        };
        let ttype = cols.get(row, "threat_type").unwrap_or("").trim();
        let malware = cols
            .get(row, "malware_printable")
            .or_else(|| cols.get(row, "fk_malware"))
            .unwrap_or("")
            .trim();
        let threat = match (ttype.is_empty(), malware.is_empty()) {
            (false, false) => format!("{ttype}: {malware}"),
            (false, true) => ttype.to_string(),
            (true, false) => malware.to_string(),
            (true, true) => String::new(),
        };
        sink.push(
            kind,
            value,
            clean_text(&threat),
            cols.get(row, "first_seen_utc"),
        )
    })?;
    sink.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The live file's layout, verbatim (checked 2026-12-18), with entries trimmed.
    const FEODO: &str = r#"################################################################
# abuse.ch Feodo Tracker Botnet C2 IP Blocklist (CSV)          #
# Last updated: 2026-03-04 14:28:39 UTC                        #
#                                                              #
# Terms Of Use: https://feodotracker.abuse.ch/blocklist/       #
################################################################
#
"first_seen_utc","dst_ip","dst_port","c2_status","last_online","malware"
"2022-06-04 21:24:53","162.243.103.246","8080","offline","2026-03-07","Emotet"
"2025-12-30 13:56:31","50.16.16.211","443","online","2026-03-12","QakBot"
"2025-12-30 13:56:31","192.168.1.10","443","online","2026-03-12","Poison"
# END 5 entries
"#;

    const URLHAUS: &str = r#"################################################################
# abuse.ch URLhaus Database Dump (CSV - recent URLs only)      #
################################################################
#
# id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter
"3000001","2026-12-17 10:00:00","http://Evil.Example.COM./payload.exe","online","2026-12-17 10:00:00","malware_download","exe,Emotet","https://urlhaus.abuse.ch/url/3000001/","someone"
"3000002","2026-12-17 10:01:00","http://evil.example.com:8080/other.bin","online","2026-12-17 10:01:00","malware_download","","https://urlhaus.abuse.ch/url/3000002/","someone"
"3000003","2026-12-17 10:02:00","http://203.0.113.9/x.sh","offline","","malware_download","mirai","https://urlhaus.abuse.ch/url/3000003/","someone"
"3000004","2026-12-17 10:03:00","http://10.0.0.5/x.sh","online","","malware_download","","https://urlhaus.abuse.ch/url/3000004/","someone"
"3000005","2026-12-17 10:04:00","https://user:pw@[2001:4860::8888]:443/a","online","","malware_download","a,""b""","https://urlhaus.abuse.ch/url/3000005/","x"
"#;

    const THREATFOX: &str = r#"################################################################
# ThreatFox IOCs: CSV export                                   #
################################################################
#
# "first_seen_utc","ioc_id","ioc_value","ioc_type","threat_type","fk_malware","malware_alias","malware_printable","last_seen_utc","confidence_level","reference","tags","anonymous","reporter"
"2026-12-17 08:00:00", "1500001", "198.51.100.7:4444", "ip:port", "botnet_cc", "win.cobalt_strike", "Agentemis", "Cobalt Strike", "", "100", "", "c2", "0", "abuse_ch"
"2026-12-17 08:01:00", "1500002", "Bad-Domain.example", "domain", "payload_delivery", "win.emotet", "", "Emotet", "", "75", "", "", "0", "abuse_ch"
"2026-12-17 08:02:00", "1500003", "https://drop.example.net/a.php", "url", "payload_delivery", "unknown", "", "Unknown malware", "", "50", "", "", "0", "x"
"2026-12-17 08:03:00", "1500004", "0123456789abcdef0123456789abcdef", "md5_hash", "payload", "win.emotet", "", "Emotet", "", "50", "", "", "0", "x"
"2026-12-17 08:04:00", "1500005", "127.0.0.1:80", "ip:port", "botnet_cc", "x", "", "X", "", "50", "", "", "0", "x"
"#;

    #[test]
    fn csv_splitter_handles_quotes_and_spaces() {
        assert_eq!(split_csv(r#"a,b,,c"#), ["a", "b", "", "c"]);
        assert_eq!(split_csv(r#""a,1", "b""q""" ,c "#), ["a,1", "b\"q\"", "c"]);
        assert_eq!(split_csv(r#""x", "y""#), ["x", "y"]);
        assert_eq!(split_csv(r#""""#), [""]);
        assert_eq!(split_csv(""), [""]);
    }

    #[test]
    fn feodo_live_layout() {
        let v = parse_feodo(FEODO).unwrap();
        assert_eq!(v.len(), 2, "the private address is dropped");
        assert_eq!(v[0].value, "162.243.103.246");
        assert_eq!(v[0].kind, IndicatorKind::Ip);
        assert_eq!(v[0].threat, "Emotet (offline, port 8080)");
        assert_eq!(v[0].first_seen.as_deref(), Some("2022-06-04 21:24:53"));
        assert_eq!(v[1].threat, "QakBot (online, port 443)");
        assert!(v.iter().all(|i| i.feed == Feed::Feodo));
    }

    #[test]
    fn urlhaus_hosts_from_urls() {
        let v = parse_urlhaus(URLHAUS).unwrap();
        let got: Vec<(IndicatorKind, &str)> =
            v.iter().map(|i| (i.kind, i.value.as_str())).collect();
        assert_eq!(
            got,
            [
                (IndicatorKind::Host, "evil.example.com"),
                (IndicatorKind::Ip, "203.0.113.9"),
                (IndicatorKind::Ip, "2001:4860::8888"),
            ]
        );
        assert_eq!(v[0].threat, "malware_download");
    }

    #[test]
    fn threatfox_types() {
        let v = parse_threatfox(THREATFOX).unwrap();
        let got: Vec<(IndicatorKind, &str, &str)> = v
            .iter()
            .map(|i| (i.kind, i.value.as_str(), i.threat.as_str()))
            .collect();
        assert_eq!(
            got,
            [
                (
                    IndicatorKind::IpPort,
                    "198.51.100.7:4444",
                    "botnet_cc: Cobalt Strike"
                ),
                (
                    IndicatorKind::Host,
                    "bad-domain.example",
                    "payload_delivery: Emotet"
                ),
                (
                    IndicatorKind::Host,
                    "drop.example.net",
                    "payload_delivery: Unknown malware"
                ),
            ]
        );
        assert!(v[0].is_c2() && !v[1].is_c2());
    }

    #[test]
    fn plain_header_line_and_reordered_columns_work() {
        let text = "ioc_type,threat_type,ioc_value\nip:port,botnet_cc,\"[2001:4860::1]:443\"\n";
        let v = parse_threatfox(text).unwrap();
        assert_eq!(v[0].value, "[2001:4860::1]:443");
    }

    #[test]
    fn missing_columns_fail_loudly() {
        let e =
            parse_urlhaus("# id,dateadded,link\n\"1\",\"x\",\"http://a.example/\"\n").unwrap_err();
        assert_eq!(
            e.to_string(),
            "URLhaus: the file did not have the expected columns (url)"
        );
        let e = parse_threatfox("<html>Forbidden</html>").unwrap_err();
        assert!(
            e.to_string()
                .starts_with("ThreatFox: the file did not have the expected columns")
        );
    }

    #[test]
    fn empty_result_fails_loudly() {
        let e = parse_feodo("\"first_seen_utc\",\"dst_ip\"\n# END 0 entries\n").unwrap_err();
        assert_eq!(
            e.to_string(),
            "Feodo Tracker: the file held no usable entries"
        );
    }

    #[test]
    fn binary_is_not_text() {
        let e = parse_body(Feed::Feodo, &[0xff, 0xfe, 0x00, 0x81]).unwrap_err();
        assert_eq!(
            e.to_string(),
            "Feodo Tracker: the file is not text or a ZIP archive"
        );
    }

    #[test]
    fn bounds_and_cleaning() {
        assert_eq!(clean_text("Qak\u{7}Bot\u{202e} é"), "QakBot");
        assert_eq!(clean_text(&"x".repeat(100)).len(), MAX_THREAT);
        let long = format!(
            "{}.example",
            ["a", "b", "c", "d", "e"].map(|l| l.repeat(60)).join(".")
        );
        assert!(long.len() > MAX_VALUE);
        assert_eq!(normal_host(&long), None);
        assert_eq!(normal_host("Example.COM."), Some("example.com".into()));
        assert_eq!(normal_host("bad host"), None);
        assert_eq!(normal_host("a..b"), None);
        for local in [
            "10.1.2.3",
            "172.16.0.1",
            "192.168.0.1",
            "127.0.0.1",
            "169.254.1.1",
            "0.0.0.0",
            "100.64.0.1",
            "::1",
            "fe80::1",
            "fd00::1",
            "::",
            "::ffff:192.168.1.1",
        ] {
            assert_eq!(public_ip(local.parse().unwrap()), None, "{local}");
        }
        assert_eq!(
            public_ip("::ffff:8.8.8.8".parse().unwrap()),
            Some("8.8.8.8".parse().unwrap())
        );
    }

    #[test]
    fn lan_names_are_not_hosts() {
        for bad in [
            "example",
            "a..b",
            ".a.example",
            "foo.123",
            "1.2.3.4",
            "999.1.1.1",
            "localhost",
            "printer.localhost",
            "nas.local",
            "router.home.arpa",
            "home.arpa",
            "db.internal",
            "pc.lan",
            "wiki.intranet",
            "mail.corp",
            "tv.home",
            "TV.Home.",
        ] {
            assert_eq!(normal_host(bad), None, "{bad}");
        }
        for good in [
            "evil.example",
            "a.b.example.com",
            "x1.example",
            "local.example",
            "lan.example.net",
            "home.example",
        ] {
            assert_eq!(normal_host(good).as_deref(), Some(good), "{good}");
        }
    }

    #[test]
    fn threatfox_domain_that_is_an_address_goes_through_the_address_path() {
        let text = "ioc_value,ioc_type\n8.8.8.8,domain\n10.0.0.1,domain\nnas.local,domain\n2001:4860::8888,domain\n";
        let v = parse_threatfox(text).unwrap();
        let got: Vec<(IndicatorKind, &str)> =
            v.iter().map(|i| (i.kind, i.value.as_str())).collect();
        assert_eq!(
            got,
            [
                (IndicatorKind::Ip, "8.8.8.8"),
                (IndicatorKind::Ip, "2001:4860::8888"),
            ]
        );
    }

    #[test]
    fn url_hosts_and_ipv6_literals() {
        assert_eq!(
            url_authority("http://[2001:db8::1]:8080/x"),
            Some(UrlHost::Ip("2001:db8::1".parse().unwrap()))
        );
        assert_eq!(
            url_host("http://[2001:4860::1]:8080/x"),
            Some((IndicatorKind::Ip, "2001:4860::1".into()))
        );
        assert_eq!(
            url_host("http://[2001:4860::1]/x"),
            Some((IndicatorKind::Ip, "2001:4860::1".into()))
        );
        // Unbracketed IPv6 is not a URL host: rejected, not cut to "2001".
        assert_eq!(url_authority("http://2001:4860::1/x"), None);
        assert_eq!(url_host("http://2001:4860::1/x"), None);
        // A bracketed value must be an IPv6 address, followed by a port or nothing.
        assert_eq!(url_host("http://[evil.example]/x"), None);
        assert_eq!(url_host("http://[2001:4860::1]junk/x"), None);
        // Addresses use the public filter, never become hosts.
        assert_eq!(url_host("http://10.0.0.5:8080/x"), None);
        assert_eq!(url_host("http://[fd00::1]/x"), None);
        assert_eq!(
            url_host("http://8.8.8.8:80/x"),
            Some((IndicatorKind::Ip, "8.8.8.8".into()))
        );
        // LAN names from a URL are dropped too.
        assert_eq!(url_host("http://nas.local/x"), None);
        assert_eq!(url_host("http://intranet/x"), None);
        assert_eq!(
            url_host("https://user@Evil.Example:443/x"),
            Some((IndicatorKind::Host, "evil.example".into()))
        );
    }

    #[test]
    fn special_purpose_addresses_are_not_public() {
        for local in [
            "0.1.2.3",
            "100.127.255.254",
            "192.0.0.8",
            "198.18.0.1",
            "198.19.255.255",
            "240.0.0.1",
            "255.255.255.255",
            "224.0.0.251",
            "239.255.255.250",
            "fec0::1",
            "fc00::1",
            "fe80::1",
            "ff02::fb",
            "2001:db8::1",
            "2001:db8:ffff::1",
            "64:ff9b::10.0.0.1",
            "64:ff9b::7f00:1",
            "2002:c0a8:0101::1",
            "2002:0a00:0001::",
        ] {
            assert_eq!(public_ip(local.parse().unwrap()), None, "{local}");
        }
        for public in [
            "8.8.8.8",
            "100.128.0.1",
            "198.20.0.1",
            "192.0.1.1",
            "2001:4860::8888",
            "2001:db9::1",
            "64:ff9b::808:808",
            "2002:0808:0808::1",
        ] {
            let ip: IpAddr = public.parse().unwrap();
            assert_eq!(public_ip(ip), Some(ip), "{public}");
        }
    }

    #[test]
    fn duplicates_are_dropped() {
        let text = "url\nhttp://a.example/1\nhttp://a.example/2\nhttp://A.example./3\n";
        assert_eq!(parse_urlhaus(text).unwrap().len(), 1);
    }
}
