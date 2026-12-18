//! LLDP (IEEE 802.1AB): what a switch, access point or phone announces on
//! its own link.

use crate::{Observation, Slot, clean, mac_string, push_field};

const NAME_MAX: usize = 64;
const DESC_MAX: usize = 120;
const PORT_MAX: usize = 48;
/// TLVs read from one frame.
const MAX_TLVS: usize = 64;

const CAPABILITIES: [&str; 8] = [
    "other",
    "repeater",
    "bridge",
    "access point",
    "router",
    "telephone",
    "DOCSIS",
    "station",
];

fn port_id(body: &[u8]) -> Option<String> {
    let (&subtype, id) = body.split_first()?;
    match (subtype, id.len()) {
        // MAC address.
        (3, 6) => {
            let mut m = [0u8; 6];
            m.copy_from_slice(id);
            Some(mac_string(m))
        }
        // Interface alias, interface name, locally assigned: text.
        (1 | 5 | 7, _) => Some(clean(id, PORT_MAX)),
        _ => None,
    }
}

/// The observation for the payload of an LLDP frame sent by `mac`.
pub fn observe(mac: [u8; 6], payload: &[u8]) -> Option<Observation> {
    let (mut name, mut desc, mut port, mut port_desc, mut caps) = (None, None, None, None, None);
    let mut rest = payload;
    for _ in 0..MAX_TLVS {
        let Some(head) = rest.get(..2) else { break };
        let kind = head[0] >> 1;
        let len = (usize::from(head[0] & 1) << 8) | usize::from(head[1]);
        let Some(body) = rest.get(2..2 + len) else {
            break;
        };
        match kind {
            0 => break,
            2 => port = port_id(body),
            4 => port_desc = Some(clean(body, PORT_MAX)),
            5 => name = Some(clean(body, NAME_MAX)),
            6 => desc = Some(clean(body, DESC_MAX)),
            // System capabilities, then the enabled ones.
            7 if len >= 4 => caps = Some(u16::from_be_bytes([body[2], body[3]])),
            _ => {}
        }
        rest = &rest[2 + len..];
    }
    let name = name.filter(|n| !n.is_empty());
    let mut text = String::new();
    push_field(&mut text, "system", name.as_deref().unwrap_or(""));
    push_field(&mut text, "description", desc.as_deref().unwrap_or(""));
    // The port description is the readable one; the port id is the fallback.
    let port = port_desc.filter(|p| !p.is_empty()).or(port);
    push_field(&mut text, "port", port.as_deref().unwrap_or(""));
    if let Some(c) = caps {
        let list: Vec<&str> = CAPABILITIES
            .iter()
            .enumerate()
            .filter(|(i, _)| c & (1 << i) != 0)
            .map(|(_, n)| *n)
            .collect();
        push_field(&mut text, "role", &list.join(", "));
    }
    if text.is_empty() {
        return None;
    }
    Some(Observation {
        mac,
        slot: Slot::Lldp,
        text,
        guess: None,
        name,
        broad: false,
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use proptest::prelude::*;

    const MAC: [u8; 6] = [0x00, 0x1b, 0x54, 1, 2, 3];

    pub fn tlv(kind: u8, body: &[u8]) -> Vec<u8> {
        let mut v = vec![
            (kind << 1) | ((body.len() >> 8) as u8 & 1),
            body.len() as u8,
        ];
        v.extend_from_slice(body);
        v
    }

    pub fn frame() -> Vec<u8> {
        [
            tlv(1, &[4, 0x00, 0x1b, 0x54, 1, 2, 3]),
            tlv(2, b"\x05Gi1/0/7"),
            tlv(3, &[0, 120]),
            tlv(4, b"Uplink to office"),
            tlv(5, b"sw-floor2"),
            tlv(6, b"Managed Switch\r\nfirmware 2.1"),
            tlv(7, &[0, 0x14, 0, 0x04]),
            tlv(127, &[0, 0x12, 0x0f, 1, 0, 0]),
            tlv(0, &[]),
        ]
        .concat()
    }

    #[test]
    fn switch_announcement() {
        let o = observe(MAC, &frame()).unwrap();
        assert_eq!(o.mac, MAC);
        assert_eq!(o.slot, Slot::Lldp);
        assert_eq!(
            o.text,
            "system \"sw-floor2\"; description \"Managed Switchfirmware 2.1\"; port \"Uplink to office\"; role \"bridge\""
        );
        assert_eq!(o.name.as_deref(), Some("sw-floor2"));
        assert_eq!(o.guess, None);
    }

    #[test]
    fn port_id_forms() {
        let f = [tlv(2, &[3, 0xaa, 0xbb, 0xcc, 0, 0, 1]), tlv(0, &[])].concat();
        assert_eq!(observe(MAC, &f).unwrap().text, "port \"aa:bb:cc:00:00:01\"");
        // A network address port id is not shown.
        let f = [tlv(2, &[4, 1, 10, 0, 0, 1]), tlv(0, &[])].concat();
        assert!(observe(MAC, &f).is_none());
    }

    #[test]
    fn empty_and_truncated_frames() {
        assert!(observe(MAC, &[]).is_none());
        assert!(observe(MAC, &tlv(0, &[])).is_none());
        // Truncated in the middle of the description: what came before stays.
        let f = frame();
        let cut = f.len() - 30;
        let o = observe(MAC, &f[..cut]).unwrap();
        assert!(o.text.starts_with("system \"sw-floor2\""));
    }

    proptest! {
        #[test]
        fn lldp_never_panics(data in proptest::collection::vec(any::<u8>(), 0..400)) {
            if let Some(o) = observe(MAC, &data) {
                prop_assert!(o.text.len() <= crate::TEXT_MAX);
                prop_assert!(o.text.bytes().all(|b| (0x20..=0x7e).contains(&b)));
            }
        }
    }
}
