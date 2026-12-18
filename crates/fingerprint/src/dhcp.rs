//! What a DHCP client says about itself: the parameter request list
//! (option 55), the vendor class (option 60) and the host name (option 12).

use crate::{Observation, Slot, clean, push_field};

const COOKIE: [u8; 4] = [0x63, 0x82, 0x53, 0x63];
const HOSTNAME_MAX: usize = 64;
const VENDOR_MAX: usize = 96;
/// Option 55 codes listed.
const PARAMS_MAX: usize = 40;

/// Version-like text: digits and dots only.
fn version(s: &str) -> Option<&str> {
    let end = s
        .find(|c: char| !(c.is_ascii_digit() || c == '.'))
        .unwrap_or(s.len());
    (end > 0).then(|| &s[..end])
}

/// The operating system a vendor class names.
fn vendor_guess(vendor: &str) -> Option<String> {
    if vendor.starts_with("MSFT ") {
        return Some("Windows".into());
    }
    if let Some(rest) = vendor.strip_prefix("android-dhcp-") {
        return Some(match version(rest) {
            Some(v) => format!("Android {v}"),
            None => "Android".into(),
        });
    }
    if vendor.starts_with("udhcp") {
        return Some("Linux (BusyBox)".into());
    }
    // dhcpcd sends `dhcpcd-<version>:<OS>-<release>:<machine>:<platform>`.
    if let Some(rest) = vendor.strip_prefix("dhcpcd-") {
        let os = rest.split(':').nth(1)?;
        let (name, release) = os.split_once('-').unwrap_or((os, ""));
        if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return None;
        }
        return Some(match version(release) {
            Some(v) => format!("{name} {v}"),
            None => name.to_string(),
        });
    }
    None
}

/// Apple systems send no vendor class, but their request list starts with
/// 1,121,3,6,15 and asks for 119 and 252. macOS also asks for 95 (LDAP).
fn params_guess(params: &[u8]) -> Option<&'static str> {
    if params.starts_with(&[1, 121, 3, 6, 15]) && params.contains(&119) && params.contains(&252) {
        return Some(if params.contains(&95) {
            "macOS"
        } else {
            "iOS, iPadOS, tvOS or watchOS"
        });
    }
    None
}

/// The observation for the UDP payload of a DHCP message a client sent
/// (DISCOVER, REQUEST or INFORM). The MAC address is the client hardware
/// address in the message. `None` for server replies, relayed messages and
/// anything malformed.
pub fn observe(payload: &[u8]) -> Option<Observation> {
    let head = payload.get(..240)?;
    // op 1 (request), Ethernet, 6-byte address, not relayed.
    if head[0] != 1 || head[1] != 1 || head[2] != 6 || head[24..28] != [0; 4] {
        return None;
    }
    if head[236..240] != COOKIE {
        return None;
    }
    let mut mac = [0u8; 6];
    mac.copy_from_slice(&head[28..34]);
    if mac == [0; 6] || mac[0] & 0x01 != 0 {
        return None;
    }

    let (mut kind, mut params, mut vendor, mut host) = (None, None, None, None);
    let mut opts = &payload[240..];
    while let Some((&code, rest)) = opts.split_first() {
        match code {
            0 => {
                opts = rest;
                continue;
            }
            255 => break,
            _ => {}
        }
        let (&len, rest) = rest.split_first()?;
        let body = rest.get(..usize::from(len))?;
        match code {
            53 => kind = body.first().copied(),
            55 => params = Some(body),
            60 => vendor = Some(clean(body, VENDOR_MAX)),
            12 => host = Some(clean(body, HOSTNAME_MAX)),
            _ => {}
        }
        opts = &rest[usize::from(len)..];
    }
    if !matches!(kind, Some(1 | 3 | 8)) {
        return None;
    }
    let vendor = vendor.filter(|v| !v.is_empty());
    let host = host.filter(|h| !h.is_empty());
    let params = params.filter(|p| !p.is_empty());

    let mut text = String::new();
    if let Some(v) = &vendor {
        push_field(&mut text, "vendor class", v);
    }
    if let Some(p) = params {
        let list: Vec<String> = p.iter().take(PARAMS_MAX).map(u8::to_string).collect();
        push_field(&mut text, "options", &list.join(","));
    }
    if let Some(h) = &host {
        push_field(&mut text, "host name", h);
    }
    if text.is_empty() {
        return None;
    }
    let guess = vendor
        .as_deref()
        .and_then(vendor_guess)
        .or_else(|| params.and_then(params_guess).map(str::to_string));
    Some(Observation {
        mac,
        slot: Slot::Dhcp,
        text,
        guess,
        name: host,
        broad: false,
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use proptest::prelude::*;

    pub const MAC: [u8; 6] = [0x3c, 0x22, 0xfb, 1, 2, 3];

    /// A client message of type `kind` with the given options.
    pub fn message(mac: [u8; 6], kind: u8, opts: &[(u8, &[u8])]) -> Vec<u8> {
        let mut m = vec![0u8; 240];
        m[0] = 1;
        m[1] = 1;
        m[2] = 6;
        m[28..34].copy_from_slice(&mac);
        m[236..240].copy_from_slice(&COOKIE);
        m.extend_from_slice(&[53, 1, kind]);
        for (code, body) in opts {
            m.push(*code);
            m.push(body.len() as u8);
            m.extend_from_slice(body);
        }
        m.push(255);
        m
    }

    #[test]
    fn windows_request() {
        let m = message(
            MAC,
            3,
            &[
                (12, b"DESKTOP-7Q2"),
                (60, b"MSFT 5.0"),
                (
                    55,
                    &[1, 3, 6, 15, 31, 33, 43, 44, 46, 47, 119, 121, 249, 252],
                ),
            ],
        );
        let o = observe(&m).unwrap();
        assert_eq!(o.mac, MAC);
        assert_eq!(o.slot, Slot::Dhcp);
        assert_eq!(
            o.text,
            "vendor class \"MSFT 5.0\"; options \"1,3,6,15,31,33,43,44,46,47,119,121,249,252\"; host name \"DESKTOP-7Q2\""
        );
        assert_eq!(o.guess.as_deref(), Some("Windows"));
        assert_eq!(o.name.as_deref(), Some("DESKTOP-7Q2"));
    }

    #[test]
    fn apple_request_lists() {
        let mac = message(MAC, 1, &[(55, &[1, 121, 3, 6, 15, 119, 252, 95, 44, 46])]);
        assert_eq!(observe(&mac).unwrap().guess.as_deref(), Some("macOS"));
        let ios = message(MAC, 3, &[(55, &[1, 121, 3, 6, 15, 108, 114, 119, 252])]);
        let o = observe(&ios).unwrap();
        assert_eq!(o.guess.as_deref(), Some("iOS, iPadOS, tvOS or watchOS"));
        assert_eq!(o.text, "options \"1,121,3,6,15,108,114,119,252\"");
        assert_eq!(o.name, None);
    }

    #[test]
    fn vendor_class_rules() {
        assert_eq!(
            vendor_guess("android-dhcp-13").as_deref(),
            Some("Android 13")
        );
        assert_eq!(vendor_guess("android-dhcp-x").as_deref(), Some("Android"));
        assert_eq!(
            vendor_guess("udhcp 1.31.1").as_deref(),
            Some("Linux (BusyBox)")
        );
        assert_eq!(
            vendor_guess("dhcpcd-9.4.1:Linux-6.1.21-v8+:aarch64:BCM2835").as_deref(),
            Some("Linux 6.1.21")
        );
        assert_eq!(vendor_guess("dhcpcd-5.5.6"), None);
        assert_eq!(vendor_guess("dhcpcd-9:<b>-1"), None);
        assert_eq!(vendor_guess("Some Printer"), None);
    }

    #[test]
    fn unknown_client_keeps_raw_values_without_a_guess() {
        let m = message(MAC, 1, &[(60, b"ACME\x1b[0m cam"), (55, &[1, 3, 6])]);
        let o = observe(&m).unwrap();
        assert_eq!(o.text, "vendor class \"ACME[0m cam\"; options \"1,3,6\"");
        assert_eq!(o.guess, None);
    }

    #[test]
    fn replies_relays_and_empty_messages_are_ignored() {
        let opts: &[(u8, &[u8])] = &[(60, b"MSFT 5.0")];
        let mut reply = message(MAC, 3, opts);
        reply[0] = 2;
        assert!(observe(&reply).is_none());
        let mut relayed = message(MAC, 3, opts);
        relayed[24..28].copy_from_slice(&[10, 0, 0, 1]);
        assert!(observe(&relayed).is_none());
        // DHCPOFFER type in a request frame, and a release.
        assert!(observe(&message(MAC, 2, opts)).is_none());
        assert!(observe(&message(MAC, 7, opts)).is_none());
        // Nothing to say.
        assert!(observe(&message(MAC, 1, &[])).is_none());
        // Broadcast and zero client addresses.
        assert!(observe(&message([0xff; 6], 1, opts)).is_none());
        assert!(observe(&message([0; 6], 1, opts)).is_none());
        // Truncated inside an option, bad cookie, too short.
        let m = message(MAC, 1, opts);
        assert!(observe(&m[..m.len() - 4]).is_none());
        let mut bad = m.clone();
        bad[236] = 0;
        assert!(observe(&bad).is_none());
        assert!(observe(&m[..100]).is_none());
    }

    proptest! {
        #[test]
        fn dhcp_never_panics(tail in proptest::collection::vec(any::<u8>(), 0..300), cut in 0usize..600) {
            let mut m = message(MAC, 1, &[]);
            m.pop();
            m.extend_from_slice(&tail);
            m.truncate(cut.min(m.len()));
            if let Some(o) = observe(&m) {
                prop_assert!(o.text.len() <= crate::TEXT_MAX);
                prop_assert!(o.text.bytes().all(|b| (0x20..=0x7e).contains(&b)));
            }
        }
    }
}
