//! Cisco Discovery Protocol: what Cisco (and compatible) switches, routers,
//! access points and phones announce on their own link.

use crate::{Observation, Slot, clean, push_field};

const NAME_MAX: usize = 64;
const PLATFORM_MAX: usize = 64;
const PORT_MAX: usize = 48;
const SOFTWARE_MAX: usize = 96;
const MAX_TLVS: usize = 64;

const CAPABILITIES: [&str; 8] = [
    "router",
    "bridge",
    "source-route bridge",
    "switch",
    "host",
    "IGMP",
    "repeater",
    "phone",
];

/// The observation for a CDP message sent by `mac`. `payload` starts at the
/// CDP version byte (after the LLC/SNAP header).
pub fn observe(mac: [u8; 6], payload: &[u8]) -> Option<Observation> {
    // Version, TTL, checksum.
    let version = *payload.first()?;
    if !(1..=2).contains(&version) {
        return None;
    }
    let mut rest = payload.get(4..)?;
    let (mut device, mut port, mut platform, mut software, mut caps) =
        (None, None, None, None, None);
    for _ in 0..MAX_TLVS {
        let Some(head) = rest.get(..4) else { break };
        let kind = u16::from_be_bytes([head[0], head[1]]);
        let len = usize::from(u16::from_be_bytes([head[2], head[3]]));
        if len < 4 {
            break;
        }
        let Some(body) = rest.get(4..len) else { break };
        match kind {
            1 => device = Some(clean(body, NAME_MAX)),
            3 => port = Some(clean(body, PORT_MAX)),
            4 if body.len() >= 4 => {
                caps = Some(u32::from_be_bytes([body[0], body[1], body[2], body[3]]));
            }
            // The software version is several lines; the first says what it is.
            5 => {
                let line = body.split(|b| *b == b'\n').next().unwrap_or(body);
                software = Some(clean(line, SOFTWARE_MAX));
            }
            6 => platform = Some(clean(body, PLATFORM_MAX)),
            _ => {}
        }
        rest = &rest[len..];
    }
    let device = device.filter(|d| !d.is_empty());
    let platform = platform.filter(|p| !p.is_empty());
    let mut text = String::new();
    push_field(&mut text, "device", device.as_deref().unwrap_or(""));
    push_field(&mut text, "platform", platform.as_deref().unwrap_or(""));
    push_field(&mut text, "port", port.as_deref().unwrap_or(""));
    push_field(&mut text, "software", software.as_deref().unwrap_or(""));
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
        slot: Slot::Cdp,
        text,
        guess: platform,
        name: device,
        broad: false,
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use proptest::prelude::*;

    const MAC: [u8; 6] = [0x00, 0x1b, 0x54, 1, 2, 3];

    fn tlv(kind: u16, body: &[u8]) -> Vec<u8> {
        let mut v = kind.to_be_bytes().to_vec();
        v.extend_from_slice(&((body.len() + 4) as u16).to_be_bytes());
        v.extend_from_slice(body);
        v
    }

    pub fn message() -> Vec<u8> {
        [
            vec![2, 180, 0, 0],
            tlv(1, b"sw-core.example"),
            tlv(
                5,
                b"Cisco IOS Software, C2960X Software, Version 15.2(7)E\nTechnical Support",
            ),
            tlv(6, b"cisco WS-C2960X-24PS-L"),
            tlv(2, &[0, 0, 0, 0]),
            tlv(3, b"GigabitEthernet1/0/7"),
            tlv(4, &[0, 0, 0, 0x28]),
        ]
        .concat()
    }

    #[test]
    fn switch_announcement() {
        let o = observe(MAC, &message()).unwrap();
        assert_eq!(o.slot, Slot::Cdp);
        assert_eq!(
            o.text,
            "device \"sw-core.example\"; platform \"cisco WS-C2960X-24PS-L\"; port \"GigabitEthernet1/0/7\"; software \"Cisco IOS Software, C2960X Software, Version 15.2(7)E\"; role \"switch, IGMP\""
        );
        assert_eq!(o.name.as_deref(), Some("sw-core.example"));
        assert_eq!(o.guess.as_deref(), Some("cisco WS-C2960X-24PS-L"));
    }

    #[test]
    fn bad_messages() {
        assert!(observe(MAC, &[]).is_none());
        assert!(observe(MAC, &[9, 180, 0, 0, 0, 1, 0, 5, b'x']).is_none());
        assert!(observe(MAC, &[2, 180, 0, 0]).is_none());
        // A TLV length below its own header stops the reader.
        assert!(observe(MAC, &[2, 180, 0, 0, 0, 1, 0, 2]).is_none());
        // Truncated: the device id read before the cut stays.
        let m = message();
        let o = observe(MAC, &m[..30]).unwrap();
        assert_eq!(o.text, "device \"sw-core.example\"");
    }

    proptest! {
        #[test]
        fn cdp_never_panics(data in proptest::collection::vec(any::<u8>(), 0..400)) {
            let mut m = vec![2, 180, 0, 0];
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
