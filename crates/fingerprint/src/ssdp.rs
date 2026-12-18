//! SSDP (UPnP discovery): the `SERVER` header of an announcement or search
//! response, and the `USER-AGENT` header of a search. Only what a device
//! sends on its own is read; no search is ever sent from here.

use crate::{Observation, Slot, clean, push_field};

/// Bytes of a datagram that are looked at.
const SCAN_MAX: usize = 2048;
const VALUE_MAX: usize = 160;

fn header<'a>(text: &'a [u8], name: &str) -> Option<&'a [u8]> {
    text.split(|b| *b == b'\n').skip(1).find_map(|line| {
        let colon = line.iter().position(|b| *b == b':')?;
        line[..colon]
            .trim_ascii()
            .eq_ignore_ascii_case(name.as_bytes())
            .then(|| line[colon + 1..].trim_ascii())
    })
}

/// UPnP asks for `OS/version UPnP/x.y product/version`. When the value has
/// that form, the first token is what the device says its system is.
fn guess(value: &str) -> Option<String> {
    let mut tokens = value.split_whitespace();
    let os = tokens.next()?.trim_end_matches(',');
    if !tokens.next()?.starts_with("UPnP/") {
        return None;
    }
    let (name, version) = os.split_once('/')?;
    if name.is_empty()
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return None;
    }
    let name = if name.eq_ignore_ascii_case("Microsoft-Windows") {
        "Windows NT"
    } else {
        name
    };
    Some(format!("{name} {version}"))
}

/// The observation for the UDP payload of an SSDP message sent by `mac`.
pub fn observe(mac: [u8; 6], payload: &[u8]) -> Option<Observation> {
    let text = &payload[..payload.len().min(SCAN_MAX)];
    let (slot, name, label) = if text.starts_with(b"NOTIFY ") || text.starts_with(b"HTTP/1.1 200") {
        (Slot::SsdpServer, "server", "server")
    } else if text.starts_with(b"M-SEARCH ") {
        (Slot::SsdpAgent, "user-agent", "user agent")
    } else {
        return None;
    };
    let value = clean(header(text, name)?, VALUE_MAX);
    let mut out = String::new();
    push_field(&mut out, label, &value);
    if out.is_empty() {
        return None;
    }
    Some(Observation {
        mac,
        slot,
        text: out,
        guess: guess(&value),
        name: None,
        broad: false,
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use proptest::prelude::*;

    const MAC: [u8; 6] = [0x00, 0x11, 0x32, 1, 2, 3];

    pub const NOTIFY: &[u8] = b"NOTIFY * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nCACHE-CONTROL: max-age=1800\r\nLOCATION: http://192.168.1.20:5000/desc.xml\r\nNT: upnp:rootdevice\r\nNTS: ssdp:alive\r\nServer: Linux/4.4.180 UPnP/1.0 MiniUPnPd/2.1\r\nUSN: uuid:x::upnp:rootdevice\r\n\r\n";

    #[test]
    fn notify_server() {
        let o = observe(MAC, NOTIFY).unwrap();
        assert_eq!(o.slot, Slot::SsdpServer);
        assert_eq!(o.text, "server \"Linux/4.4.180 UPnP/1.0 MiniUPnPd/2.1\"");
        assert_eq!(o.guess.as_deref(), Some("Linux 4.4.180"));
    }

    #[test]
    fn search_user_agent() {
        let m = b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: urn:dial-multiscreen-org:service:dial:1\r\nUSER-AGENT: Microsoft-Windows/10.0 UPnP/1.0 Chromium/120\r\n\r\n";
        let o = observe(MAC, m).unwrap();
        assert_eq!(o.slot, Slot::SsdpAgent);
        assert_eq!(
            o.text,
            "user agent \"Microsoft-Windows/10.0 UPnP/1.0 Chromium/120\""
        );
        assert_eq!(o.guess.as_deref(), Some("Windows NT 10.0"));
    }

    #[test]
    fn response_and_free_form_values() {
        let m = b"HTTP/1.1 200 OK\r\nST: upnp:rootdevice\r\nSERVER: FreeRTOS, UPnP/1.0, IpBridge/1.56.0\r\n\r\n";
        let o = observe(MAC, m).unwrap();
        assert_eq!(o.text, "server \"FreeRTOS, UPnP/1.0, IpBridge/1.56.0\"");
        // No OS/version token: the raw value is kept, nothing is guessed.
        assert_eq!(o.guess, None);
        assert_eq!(
            guess("Linux/3.14.0, UPnP/1.0, Portable SDK/1.6").as_deref(),
            Some("Linux 3.14.0")
        );
        assert_eq!(guess("Google Chrome/120 Windows"), None);
        assert_eq!(guess("<x>/1 UPnP/1.0"), None);
        assert_eq!(guess("Linux"), None);
    }

    #[test]
    fn other_datagrams_are_ignored() {
        assert!(observe(MAC, b"").is_none());
        assert!(observe(MAC, b"GET / HTTP/1.1\r\nServer: x\r\n\r\n").is_none());
        assert!(observe(MAC, b"NOTIFY * HTTP/1.1\r\nNT: upnp:rootdevice\r\n\r\n").is_none());
        assert!(observe(MAC, b"NOTIFY * HTTP/1.1\r\nSERVER: \x01\x02\r\n\r\n").is_none());
        // A header named in the request line is not a header.
        assert!(observe(MAC, b"NOTIFY server: x HTTP/1.1\r\n\r\n").is_none());
    }

    proptest! {
        #[test]
        fn ssdp_never_panics(data in proptest::collection::vec(any::<u8>(), 0..300)) {
            let mut m = b"NOTIFY * HTTP/1.1\r\nSERVER:".to_vec();
            m.extend_from_slice(&data);
            for input in [&m[..], &data[..]] {
                if let Some(o) = observe(MAC, input) {
                    prop_assert!(o.text.len() <= crate::TEXT_MAX);
                    prop_assert!(o.text.bytes().all(|b| (0x20..=0x7e).contains(&b)));
                }
            }
        }
    }
}
