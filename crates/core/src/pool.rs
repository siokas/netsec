//! Allocation-free hand-off of packets from a capture thread to the analysis
//! thread.
//!
//! Buffers are allocated once and then circulate: the writer takes an empty
//! buffer from the `free` ring, copies a packet into it and pushes it onto the
//! `ready` ring; the reader processes it and pushes it back onto `free`. Both
//! rings are wait-free SPSC queues. When no buffer is free the packet is
//! dropped and counted; the writer never blocks.

use crate::source::PacketMeta;
use rtrb::{Consumer, Producer, RingBuffer};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

/// Counters shared between the writer, the reader and whoever reports stats.
#[derive(Debug, Default)]
pub struct PoolStats {
    pub written: AtomicU64,
    pub dropped_full: AtomicU64,
    pub truncated: AtomicU64,
}

pub struct PacketWriter {
    free: Consumer<Vec<u8>>,
    ready: Producer<(PacketMeta, Vec<u8>)>,
    stats: Arc<PoolStats>,
}

pub struct PacketReader {
    free: Producer<Vec<u8>>,
    ready: Consumer<(PacketMeta, Vec<u8>)>,
    stats: Arc<PoolStats>,
}

/// Creates a pool with `slots` buffers of `slot_size` bytes each.
pub fn channel(slots: usize, slot_size: usize) -> (PacketWriter, PacketReader) {
    let stats = Arc::new(PoolStats::default());
    let (mut free_tx, free_rx) = RingBuffer::new(slots);
    let (ready_tx, ready_rx) = RingBuffer::new(slots);
    for _ in 0..slots {
        free_tx
            .push(Vec::with_capacity(slot_size))
            .expect("ring sized for all slots");
    }
    (
        PacketWriter {
            free: free_rx,
            ready: ready_tx,
            stats: stats.clone(),
        },
        PacketReader {
            free: free_tx,
            ready: ready_rx,
            stats,
        },
    )
}

impl PacketWriter {
    /// Copies `data` into a free slot. Returns `false` if it was dropped.
    #[inline]
    pub fn write(&mut self, mut meta: PacketMeta, data: &[u8]) -> bool {
        let Ok(mut buf) = self.free.pop() else {
            self.stats.dropped_full.fetch_add(1, Ordering::Relaxed);
            return false;
        };
        let n = data.len().min(buf.capacity());
        if n < data.len() {
            self.stats.truncated.fetch_add(1, Ordering::Relaxed);
        }
        buf.clear();
        buf.extend_from_slice(&data[..n]); // within capacity: no allocation
        meta.caplen = n as u32;
        // Cannot fail: there are never more buffers than ring slots.
        if self.ready.push((meta, buf)).is_ok() {
            self.stats.written.fetch_add(1, Ordering::Relaxed);
            true
        } else {
            self.stats.dropped_full.fetch_add(1, Ordering::Relaxed);
            false
        }
    }

    pub fn stats(&self) -> &Arc<PoolStats> {
        &self.stats
    }

    /// Whether a free buffer is available (used by replay to pace itself
    /// instead of dropping).
    pub fn has_space(&self) -> bool {
        !self.free.is_empty()
    }
}

impl PacketReader {
    /// Processes up to `max` packets with `f`, recycling each buffer. Returns
    /// how many were processed.
    #[inline]
    pub fn drain(&mut self, max: usize, mut f: impl FnMut(&PacketMeta, &[u8])) -> usize {
        let mut n = 0;
        while n < max {
            let Ok((meta, buf)) = self.ready.pop() else {
                break;
            };
            f(&meta, &buf);
            let _ = self.free.push(buf);
            n += 1;
        }
        n
    }

    pub fn is_abandoned(&self) -> bool {
        self.ready.is_abandoned() && self.ready.is_empty()
    }

    pub fn stats(&self) -> &Arc<PoolStats> {
        &self.stats
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Timestamp, source::*};

    fn meta() -> PacketMeta {
        PacketMeta {
            ts: Timestamp(1),
            iface: IfaceId(0),
            caplen: 0,
            origlen: 0,
            link: LinkType::Raw,
        }
    }

    #[test]
    fn drops_and_counts_when_full_and_recycles() {
        let (mut w, mut r) = channel(2, 8);
        assert!(w.write(meta(), b"a"));
        assert!(w.write(meta(), b"b"));
        assert!(!w.write(meta(), b"c"));
        assert_eq!(w.stats().dropped_full.load(Ordering::Relaxed), 1);
        let mut seen = Vec::new();
        assert_eq!(r.drain(10, |_, d| seen.push(d.to_vec())), 2);
        assert_eq!(seen, vec![b"a".to_vec(), b"b".to_vec()]);
        assert!(w.write(meta(), b"d"), "buffers are recycled");
    }

    #[test]
    fn truncates_to_slot_size() {
        let (mut w, mut r) = channel(1, 4);
        assert!(w.write(meta(), b"abcdefgh"));
        r.drain(1, |m, d| {
            assert_eq!(d, b"abcd");
            assert_eq!(m.caplen, 4);
        });
        assert_eq!(w.stats().truncated.load(Ordering::Relaxed), 1);
    }
}
