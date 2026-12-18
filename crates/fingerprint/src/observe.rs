//! What was heard about one MAC address, and the bounded store of it.

use std::collections::HashMap;

/// The kind of evidence. A device keeps the newest observation of each.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Slot {
    TcpSyn,
    TcpSynAck,
    Dhcp,
    Lldp,
    Cdp,
    SsdpServer,
    SsdpAgent,
}

impl Slot {
    pub const ALL: [Slot; 7] = [
        Slot::Dhcp,
        Slot::TcpSyn,
        Slot::TcpSynAck,
        Slot::SsdpServer,
        Slot::SsdpAgent,
        Slot::Lldp,
        Slot::Cdp,
    ];

    /// Protocol name shown to the user and sent over IPC.
    pub fn source(self) -> &'static str {
        match self {
            Slot::TcpSyn | Slot::TcpSynAck => "tcp",
            Slot::Dhcp => "dhcp",
            Slot::Lldp => "lldp",
            Slot::Cdp => "cdp",
            Slot::SsdpServer | Slot::SsdpAgent => "ssdp",
        }
    }

    /// Stable name of the slot itself (two slots can share a source).
    pub fn id(self) -> &'static str {
        match self {
            Slot::TcpSyn => "tcp.syn",
            Slot::TcpSynAck => "tcp.synack",
            Slot::Dhcp => "dhcp",
            Slot::Lldp => "lldp",
            Slot::Cdp => "cdp",
            Slot::SsdpServer => "ssdp.server",
            Slot::SsdpAgent => "ssdp.agent",
        }
    }

    pub fn from_id(id: &str) -> Option<Slot> {
        Slot::ALL.into_iter().find(|s| s.id() == id)
    }
}

/// One piece of evidence about the device with address `mac`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Observation {
    pub mac: [u8; 6],
    pub slot: Slot,
    /// The raw value, printable ASCII, at most [`crate::TEXT_MAX`] bytes.
    pub text: String,
    /// Operating system or model the value points to, when a rule matched.
    pub guess: Option<String>,
    /// Host or system name the device gave.
    pub name: Option<String>,
    /// The rule that produced `guess` is a broad one ("probably ...").
    pub broad: bool,
}

struct Entry {
    last_ms: i64,
    slots: Vec<(Observation, i64)>,
}

/// Newest observation per MAC address and slot, in memory. When the store
/// is full, the address heard longest ago is dropped.
pub struct Store {
    max_macs: usize,
    macs: HashMap<[u8; 6], Entry>,
}

impl Store {
    pub fn new(max_macs: usize) -> Self {
        Self {
            max_macs: max_macs.max(1),
            macs: HashMap::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.macs.len()
    }

    pub fn is_empty(&self) -> bool {
        self.macs.is_empty()
    }

    pub fn record(&mut self, obs: Observation, now_ms: i64) {
        if !self.macs.contains_key(&obs.mac) && self.macs.len() >= self.max_macs {
            let oldest = self
                .macs
                .iter()
                .min_by_key(|(_, e)| e.last_ms)
                .map(|(m, _)| *m);
            if let Some(m) = oldest {
                self.macs.remove(&m);
            }
        }
        let e = self.macs.entry(obs.mac).or_insert(Entry {
            last_ms: now_ms,
            slots: Vec::new(),
        });
        e.last_ms = now_ms;
        match e.slots.iter_mut().find(|(o, _)| o.slot == obs.slot) {
            Some(slot) => *slot = (obs, now_ms),
            None => e.slots.push((obs, now_ms)),
        }
    }

    /// Everything held for `mac`, with the time each was heard.
    pub fn get(&self, mac: [u8; 6]) -> Vec<(&Observation, i64)> {
        self.macs
            .get(&mac)
            .map(|e| e.slots.iter().map(|(o, t)| (o, *t)).collect())
            .unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn obs(n: u8, slot: Slot, text: &str) -> Observation {
        Observation {
            mac: [2, 0, 0, 0, 0, n],
            slot,
            text: text.into(),
            guess: None,
            name: None,
            broad: false,
        }
    }

    #[test]
    fn store_keeps_newest_per_slot() {
        let mut s = Store::new(8);
        s.record(obs(1, Slot::Dhcp, "a"), 1);
        s.record(obs(1, Slot::TcpSyn, "b"), 2);
        s.record(obs(1, Slot::Dhcp, "c"), 3);
        let got = s.get([2, 0, 0, 0, 0, 1]);
        assert_eq!(got.len(), 2);
        assert_eq!((got[0].0.text.as_str(), got[0].1), ("c", 3));
        assert_eq!((got[1].0.text.as_str(), got[1].1), ("b", 2));
        assert!(s.get([2, 0, 0, 0, 0, 9]).is_empty());
    }

    #[test]
    fn store_is_bounded() {
        let mut s = Store::new(3);
        for n in 1..=3 {
            s.record(obs(n, Slot::Dhcp, "x"), i64::from(n));
        }
        // Address 1 is heard again, so address 2 is now the oldest.
        s.record(obs(1, Slot::Dhcp, "x"), 10);
        s.record(obs(4, Slot::Dhcp, "x"), 11);
        assert_eq!(s.len(), 3);
        assert!(s.get([2, 0, 0, 0, 0, 2]).is_empty());
        assert_eq!(s.get([2, 0, 0, 0, 0, 1]).len(), 1);
        assert_eq!(s.get([2, 0, 0, 0, 0, 4]).len(), 1);
    }

    #[test]
    fn slot_ids_round_trip() {
        for s in Slot::ALL {
            assert_eq!(Slot::from_id(s.id()), Some(s));
        }
        assert_eq!(Slot::from_id("nope"), None);
    }
}
