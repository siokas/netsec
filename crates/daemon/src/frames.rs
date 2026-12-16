//! Keeps flow messages within one IPC frame (`MAX_FRAME_LEN`).
//!
//! A frame larger than the limit makes the client drop the connection, which
//! then reconnects and asks for the same snapshot again. Flows carry process
//! details (command lines), so a busy Mac can produce more than 1 MiB of
//! flows: snapshots keep the most recently seen flows, deltas are split into
//! several frames.

use netsec_proto::frame::MAX_FRAME_LEN;
use netsec_proto::v1::{self as p, ServerMessage};
use serde::Serialize;

/// Room left in a frame for the envelope around a payload we size.
pub const FRAME_BUDGET: usize = MAX_FRAME_LEN - 16 * 1024;

pub fn encoded_len(msg: &ServerMessage) -> usize {
    serde_json::to_vec(msg).map_or(usize::MAX, |v| v.len())
}

fn item_len<T: Serialize>(item: &T) -> usize {
    serde_json::to_vec(item).map_or(usize::MAX, |v| v.len())
}

/// Keeps the most recently seen flows of a snapshot that would not fit in
/// one frame (logged at debug).
pub fn fit_flows_snapshot(mut snap: p::FlowsSnapshot) -> p::FlowsSnapshot {
    if encoded_len(&ServerMessage::FlowsSnapshot(snap.clone())) <= FRAME_BUDGET {
        return snap;
    }
    let total = snap.flows.len();
    let empty = p::FlowsSnapshot {
        id: snap.id,
        flows: Vec::new(),
    };
    let mut used = encoded_len(&ServerMessage::FlowsSnapshot(empty));
    snap.flows
        .sort_by_key(|f| std::cmp::Reverse(f.last_seen_ms));
    let mut keep = 0;
    for f in &snap.flows {
        // One comma between array items.
        let len = item_len(f).saturating_add(1);
        if used.saturating_add(len) > FRAME_BUDGET {
            break;
        }
        used += len;
        keep += 1;
    }
    snap.flows.truncate(keep);
    tracing::debug!(
        total,
        sent = keep,
        "flows snapshot too large for one frame; kept the most recent"
    );
    snap
}

/// Splits a flows delta into parts that each fit in one frame. Every upsert
/// and closed id lands in exactly one part, in order. Returns one part, even
/// when empty, so the caller's behavior does not change for small deltas.
pub fn split_flows_delta(
    upserts: Vec<p::Flow>,
    closed: Vec<p::FlowId>,
) -> Vec<(Vec<p::Flow>, Vec<p::FlowId>)> {
    // `seq` is sized at its widest so any seq the caller assigns fits.
    let envelope = encoded_len(&ServerMessage::FlowsDelta(p::FlowsDelta {
        seq: u64::MAX,
        upserts: Vec::new(),
        closed: Vec::new(),
    }));
    let mut parts = Vec::new();
    let mut cur: (Vec<p::Flow>, Vec<p::FlowId>) = (Vec::new(), Vec::new());
    let mut used = envelope;
    for f in upserts {
        let len = item_len(&f).saturating_add(1);
        if used.saturating_add(len) > FRAME_BUDGET && !cur.0.is_empty() {
            parts.push(std::mem::take(&mut cur));
            used = envelope;
        }
        if envelope.saturating_add(len) > FRAME_BUDGET {
            tracing::warn!(flow = f.id, "flow too large for one frame; not sent");
            continue;
        }
        used += len;
        cur.0.push(f);
    }
    for id in closed {
        let len = item_len(&id).saturating_add(1);
        if used.saturating_add(len) > FRAME_BUDGET {
            parts.push(std::mem::take(&mut cur));
            used = envelope;
        }
        used += len;
        cur.1.push(id);
    }
    if !cur.0.is_empty() || !cur.1.is_empty() || parts.is_empty() {
        parts.push(cur);
    }
    parts
}

#[cfg(test)]
mod tests {
    use super::*;
    use netsec_proto::fixtures;

    fn sample_flow() -> p::Flow {
        fixtures::server_messages()
            .into_iter()
            .find_map(|(_, m)| match m {
                ServerMessage::FlowsSnapshot(s) => s.flows.into_iter().next(),
                _ => None,
            })
            .expect("fixtures carry a flow")
    }

    /// `n` flows whose app has a 1 KiB command line.
    fn big_flows(n: u64) -> Vec<p::Flow> {
        let base = sample_flow();
        (0..n)
            .map(|i| {
                let mut f = base.clone();
                f.id = i;
                f.last_seen_ms = i64::try_from(i).unwrap();
                let d = f.app.as_mut().unwrap().details.as_mut().unwrap();
                d.args = Some(vec!["x".repeat(1024)]);
                f
            })
            .collect()
    }

    #[test]
    fn large_snapshot_keeps_most_recent_flows_within_frame() {
        let snap = fit_flows_snapshot(p::FlowsSnapshot {
            id: Some(7),
            flows: big_flows(5000),
        });
        let len = encoded_len(&ServerMessage::FlowsSnapshot(snap.clone()));
        assert!(len <= MAX_FRAME_LEN, "{len} bytes");
        assert!(!snap.flows.is_empty() && snap.flows.len() < 5000);
        // Most recently seen first; the newest flow is kept.
        assert_eq!(snap.flows[0].id, 4999);
        assert!(
            snap.flows
                .windows(2)
                .all(|w| w[0].last_seen_ms >= w[1].last_seen_ms)
        );
    }

    #[test]
    fn small_snapshot_is_unchanged() {
        let flows = big_flows(3);
        let snap = fit_flows_snapshot(p::FlowsSnapshot {
            id: None,
            flows: flows.clone(),
        });
        assert_eq!(snap.flows, flows);
    }

    #[test]
    fn oversized_delta_splits_into_frames_that_fit() {
        let upserts = big_flows(5000);
        let closed: Vec<p::FlowId> = (100_000..300_000).collect();
        let parts = split_flows_delta(upserts.clone(), closed.clone());
        assert!(parts.len() > 1);
        for (i, (u, c)) in parts.iter().enumerate() {
            let msg = ServerMessage::FlowsDelta(p::FlowsDelta {
                seq: u64::MAX - 1,
                upserts: u.clone(),
                closed: c.clone(),
            });
            let len = encoded_len(&msg);
            assert!(len <= MAX_FRAME_LEN, "part {i}: {len} bytes");
        }
        let all_u: Vec<p::Flow> = parts.iter().flat_map(|(u, _)| u.clone()).collect();
        let all_c: Vec<p::FlowId> = parts.iter().flat_map(|(_, c)| c.clone()).collect();
        assert_eq!(all_u, upserts);
        assert_eq!(all_c, closed);
    }

    #[test]
    fn small_delta_is_one_part() {
        let parts = split_flows_delta(big_flows(2), vec![9]);
        assert_eq!(parts.len(), 1);
        assert_eq!(parts[0].0.len(), 2);
        assert_eq!(parts[0].1, vec![9]);
    }
}
