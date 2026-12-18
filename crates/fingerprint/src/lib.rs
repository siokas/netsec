//! Passive device fingerprinting. Everything here reads bytes that were
//! already captured: nothing is sent, nothing touches the network or disk.
//!
//! * [`oui`]: the maker of a MAC address, from the bundled IEEE table.
//! * [`tcp`]: p0f-style signatures of SYN and SYN+ACK packets.
//! * [`dhcp`], [`lldp`], [`cdp`], [`ssdp`]: what a device announces about itself.
//! * [`Store`]: the newest [`Observation`] per MAC address and slot.

pub mod cdp;
pub mod dhcp;
pub mod lldp;
mod observe;
pub mod oui;
pub mod ssdp;
pub mod tcp;

pub use observe::{Observation, Slot, Store, best_guess, best_name};

/// Longest text kept from the wire, in bytes.
pub const TEXT_MAX: usize = 256;

/// Printable ASCII only, trimmed, at most `max` bytes. Everything a device
/// says about itself goes through here before it is stored or shown.
pub fn clean(bytes: &[u8], max: usize) -> String {
    let s: String = bytes
        .iter()
        .filter(|b| (0x20..=0x7e).contains(*b))
        .take(max)
        .map(|&b| b as char)
        .collect();
    s.trim().to_string()
}

/// Reads `aa:bb:cc:dd:ee:ff` (either case).
pub fn parse_mac(s: &str) -> Option<[u8; 6]> {
    let mut out = [0u8; 6];
    let mut parts = s.split(':');
    for b in &mut out {
        let p = parts.next()?;
        if p.len() != 2 || !p.bytes().all(|c| c.is_ascii_hexdigit()) {
            return None;
        }
        *b = u8::from_str_radix(p, 16).ok()?;
    }
    parts.next().is_none().then_some(out)
}

/// Lowercase colon-separated hex.
pub fn mac_string(m: [u8; 6]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        m[0], m[1], m[2], m[3], m[4], m[5]
    )
}

/// Appends `; label "value"` (or `label "value"` first) within [`TEXT_MAX`].
pub(crate) fn push_field(out: &mut String, label: &str, value: &str) {
    if value.is_empty() {
        return;
    }
    let sep = if out.is_empty() { "" } else { "; " };
    if out.len() + sep.len() + label.len() + value.len() + 3 > TEXT_MAX {
        return;
    }
    out.push_str(sep);
    out.push_str(label);
    out.push_str(" \"");
    out.push_str(value);
    out.push('"');
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_strips_control_and_caps() {
        assert_eq!(clean(b"  ab\x00\x1b[1mc\xff\r\n", 64), "ab[1mc");
        assert_eq!(clean(b"abcdef", 3), "abc");
    }

    #[test]
    fn mac_text_round_trip() {
        let m = [0x00, 0x1b, 0x54, 0xaa, 0x0b, 0xff];
        assert_eq!(mac_string(m), "00:1b:54:aa:0b:ff");
        assert_eq!(parse_mac("00:1b:54:aa:0b:ff"), Some(m));
        assert_eq!(parse_mac("00:1B:54:AA:0B:FF"), Some(m));
        for bad in [
            "",
            "ip:192.168.1.5",
            "00:1b:54:aa:0b",
            "00:1b:54:aa:0b:ff:00",
            "0:1b:54:aa:0b:ff",
            "zz:1b:54:aa:0b:ff",
            "+1:1b:54:aa:0b:ff",
        ] {
            assert_eq!(parse_mac(bad), None, "{bad}");
        }
    }

    #[test]
    fn push_field_respects_the_cap() {
        let mut s = String::new();
        push_field(&mut s, "a", "x");
        push_field(&mut s, "b", "");
        push_field(&mut s, "c", &"y".repeat(TEXT_MAX));
        push_field(&mut s, "d", "z");
        assert_eq!(s, "a \"x\"; d \"z\"");
    }
}
