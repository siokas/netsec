//! NIS2 readiness (the actor's side): `nis2.json` answers, the evidence snapshot and the
//! three requests.
//!
//! Nothing here touches client hosts, so the requests work on an engagement in any state and
//! write nothing to the audit log. Answer text (note, owner, override reason) is never logged.
//! A damaged `nis2.json` refuses every request and is never overwritten.

use super::{Actor, error};
use crate::convert;
use crate::frames::{FRAME_BUDGET, encoded_len};
use netsec_assess::nis2::answers::{Nis2Store, validate};
use netsec_assess::nis2::catalogue::catalogue;
use netsec_assess::nis2::evidence::{HostRisk, ScannedNetwork, Snapshot};
use netsec_assess::nis2::view::{Nis2View, build_view};
use netsec_assess::render_nis2_report;
use netsec_assess::{AssessError, Engagement};
use netsec_proto::v1::{self as p, ClientMessage, ErrorCode, ServerMessage};
use std::net::Ipv4Addr;
use std::path::Path;

/// Devices read per network for their risks. The Devices actor's `max_hosts` is not known
/// here; a network with more devices than this is read only in part, marked incomplete
/// (its insecure-protocol result is then never `met`) and a warning logged.
const MAX_DEVICES_PER_NETWORK: usize = 1024;
/// Evidence lines kept per control when a `nis2` reply would not fit in one frame.
const EVIDENCE_LINES_SHORT: usize = 20;
const OFF: &str = "NIS2 readiness is off (nis2.enabled = false)";
const TOO_LARGE: &str = "the NIS2 report is too large to send in one message";

/// `nis2.json`, or why it cannot be used (a damaged file is never overwritten).
pub(super) fn load(path: &Path) -> (Nis2Store, Option<String>) {
    match Nis2Store::load(path) {
        Ok(s) => (s, None),
        Err(e) => {
            // A parse error can quote a value from the file (answer text): never logged.
            let cause = match &e {
                AssessError::Parse(_) => "not valid JSON for nis2.json".to_string(),
                other => other.to_string(),
            };
            tracing::error!(error = %cause, path = %path.display(), "cannot read nis2.json; NIS2 requests are refused");
            (
                Nis2Store::default(),
                Some(format!(
                    "nis2.json is damaged ({e}); move it aside to start again"
                )),
            )
        }
    }
}

/// Cuts every evidence list to its first lines when the reply would not fit in one frame.
fn fit_snapshot(mut s: p::Nis2Snapshot) -> Option<p::Nis2Snapshot> {
    let fits = |s: &p::Nis2Snapshot| encoded_len(&ServerMessage::Nis2(s.clone())) <= FRAME_BUDGET;
    if fits(&s) {
        return Some(s);
    }
    for a in s.controls.iter_mut().filter_map(|c| c.auto.as_mut()) {
        let n = a.evidence.len();
        if n > EVIDENCE_LINES_SHORT {
            a.evidence.truncate(EVIDENCE_LINES_SHORT);
            a.evidence
                .push(format!("{} more lines not shown", n - EVIDENCE_LINES_SHORT));
        }
    }
    tracing::warn!(engagement = %s.engagement_id, "NIS2 reply too large for one frame; evidence shortened");
    fits(&s).then_some(s)
}

impl Actor {
    /// The refusals common to every NIS2 request.
    fn nis2_refused(&self, id: Option<u64>) -> Option<ServerMessage> {
        if let Some(e) = self.refused(id) {
            return Some(e);
        }
        if !self.nis2_cfg.enabled {
            return Some(error(id, ErrorCode::Unavailable, OFF));
        }
        self.nis2_damaged
            .as_ref()
            .map(|m| error(id, ErrorCode::Unavailable, m.clone()))
    }

    /// The engagement's networks: the Devices inventory networks whose key a netsec run of
    /// this engagement recorded (never chosen by CIDR, so another site's same-CIDR network is
    /// not read). Only devices whose address is inside the scope count; this Mac is skipped.
    pub(super) async fn nis2_snapshot(&self, eng: &Engagement) -> Vec<ScannedNetwork> {
        let keys: &[String] = self
            .assessments
            .get(&eng.id)
            .map_or(&[], |a| a.network_keys.as_slice());
        if keys.is_empty() {
            return Vec::new();
        }
        let devices = &self.seams.devices;
        let ServerMessage::NetworksSnapshot(nets) =
            devices(ClientMessage::GetNetworks(p::Simple { id: None })).await
        else {
            tracing::warn!(engagement = %eng.id, "device inventory unavailable for NIS2");
            return Vec::new();
        };
        let in_scope = |ip: &str| {
            ip.parse::<Ipv4Addr>()
                .is_ok_and(|ip| eng.scope.iter().any(|n| n.contains(ip)))
        };
        let mut out = Vec::new();
        for n in nets.networks {
            if !keys.contains(&n.key) {
                continue;
            }
            let Some(last) = &n.last_scan else { continue };
            let scanned_ms = last.finished_ms.unwrap_or(last.started_ms);
            let mut risks = Vec::new();
            let mut count = 0;
            // Any read that fails, or a cut list, leaves the network's risks incomplete.
            let mut complete = false;
            match devices(ClientMessage::GetDevices(p::GetDevices {
                id: None,
                network: n.key.clone(),
            }))
            .await
            {
                ServerMessage::DevicesSnapshot(d) => {
                    let wanted: Vec<_> = d
                        .devices
                        .iter()
                        .filter(|d| !d.is_self && in_scope(&d.ip))
                        .collect();
                    count = wanted.len();
                    complete = wanted.len() <= MAX_DEVICES_PER_NETWORK;
                    if !complete {
                        tracing::warn!(
                            network = %n.cidr,
                            devices = wanted.len(),
                            read = MAX_DEVICES_PER_NETWORK,
                            "too many devices for NIS2 evidence; reading the first ones"
                        );
                    }
                    for dev in wanted.into_iter().take(MAX_DEVICES_PER_NETWORK) {
                        match devices(ClientMessage::GetDevice(p::DeviceRef {
                            id: None,
                            network: n.key.clone(),
                            mac: dev.mac.clone(),
                        }))
                        .await
                        {
                            ServerMessage::Device(r) => {
                                risks.extend(r.device.risks.into_iter().map(|risk| HostRisk {
                                    ip: dev.ip.clone(),
                                    risk,
                                }));
                            }
                            _ => {
                                complete = false;
                                tracing::warn!(device = %dev.ip, "device detail unavailable; skipped")
                            }
                        }
                    }
                }
                _ => tracing::warn!(network = %n.cidr, "device list unavailable for NIS2"),
            }
            out.push(ScannedNetwork {
                cidr: n.cidr,
                scanned_ms,
                scan_status: last.status.clone(),
                devices: u32::try_from(count).unwrap_or(u32::MAX),
                risks,
                risks_complete: complete,
            });
        }
        out
    }

    /// The catalogue merged with what is stored for the engagement and its answers.
    async fn nis2_view(&self, eng: &Engagement) -> Nis2View {
        let networks = self.nis2_snapshot(eng).await;
        // The same counts the CVE status reports: CVE and KEV data both loaded.
        let cve = self.cve_counts();
        let snap = Snapshot {
            now_ms: (self.seams.now)(),
            networks,
            assessment: self.assessments.get(&eng.id),
            cve_data: cve.cves > 0 && cve.kev > 0,
            has_domains: !eng.domains.is_empty(),
            has_public_addresses: !eng.public_addresses.is_empty(),
            external: self.external.get(&eng.id),
            imports: self
                .imports
                .get(&eng.id)
                .map_or(&[], |i| i.records.as_slice()),
        };
        build_view(&snap, self.nis2.answers(&eng.id))
    }

    pub(super) async fn get_nis2(&self, id: Option<u64>, eid: &str) -> ServerMessage {
        if let Some(e) = self.nis2_refused(id) {
            return e;
        }
        let Some(eng) = self.engs.get(eid) else {
            return error(id, ErrorCode::NotFound, "unknown engagement");
        };
        let view = self.nis2_view(eng).await;
        match fit_snapshot(convert::nis2_snapshot(id, eid, &view)) {
            Some(s) => ServerMessage::Nis2(s),
            None => {
                tracing::warn!(engagement = %eid, "NIS2 reply too large for one frame");
                error(
                    id,
                    ErrorCode::Unavailable,
                    "the NIS2 view is too large to send in one message",
                )
            }
        }
    }

    /// Records or (with `null`) clears one answer. The client's `updated_ms` is replaced by the
    /// daemon's time. Memory changes only after the file is written.
    pub(super) async fn set_nis2_answer(
        &mut self,
        id: Option<u64>,
        s: p::SetNis2Answer,
    ) -> ServerMessage {
        if let Some(e) = self.nis2_refused(id) {
            return e;
        }
        if self.engs.get(&s.engagement_id).is_none() {
            return error(id, ErrorCode::NotFound, "unknown engagement");
        }
        if catalogue().control(&s.control_id).is_none() {
            return error(
                id,
                ErrorCode::InvalidRequest,
                format!("unknown control {}", s.control_id),
            );
        }
        let answer = match &s.answer {
            None => None,
            Some(a) => {
                let a = match convert::nis2_answer_from(a, (self.seams.now)()) {
                    Ok(a) => a,
                    Err(m) => return error(id, ErrorCode::InvalidRequest, m),
                };
                if let Err(m) = validate(&s.control_id, &a) {
                    return error(id, ErrorCode::InvalidRequest, m);
                }
                Some(a)
            }
        };
        let mut next = self.nis2.clone();
        next.set(&s.engagement_id, &s.control_id, answer);
        if next != self.nis2 {
            if let Err(e) = next.save(&self.nis2_cfg.path) {
                tracing::error!(error = %e, "cannot save nis2.json");
                return error(id, ErrorCode::Internal, "cannot save the NIS2 answers");
            }
            self.nis2 = next;
        }
        tracing::debug!(engagement = %s.engagement_id, control = %s.control_id, cleared = s.answer.is_none(), "NIS2 answer saved");
        self.get_nis2(id, &s.engagement_id).await
    }

    pub(super) async fn get_nis2_report(&self, id: Option<u64>, eid: &str) -> ServerMessage {
        if let Some(e) = self.nis2_refused(id) {
            return e;
        }
        let Some(eng) = self.engs.get(eid) else {
            return error(id, ErrorCode::NotFound, "unknown engagement");
        };
        let view = self.nis2_view(eng).await;
        let html = render_nis2_report(eng, &view, env!("CARGO_PKG_VERSION"), (self.seams.now)());
        let msg = ServerMessage::Nis2Report(p::Report { id, html });
        if encoded_len(&msg) > FRAME_BUDGET {
            tracing::warn!(engagement = %eid, "NIS2 report too large for one frame");
            return error(id, ErrorCode::Unavailable, TOO_LARGE);
        }
        msg
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn control(evidence: Vec<String>) -> p::Nis2Control {
        p::Nis2Control {
            id: "e.high".into(),
            measure: "e".into(),
            kind: "auto".into(),
            title: "t".into(),
            question: "q".into(),
            guidance: None,
            auto: Some(p::Nis2Auto {
                status: "not_met".into(),
                evidence,
                as_of_ms: Some(1),
            }),
            answer: None,
            effective: "not_met".into(),
        }
    }

    fn snapshot(controls: Vec<p::Nis2Control>) -> p::Nis2Snapshot {
        p::Nis2Snapshot {
            id: Some(1),
            engagement_id: "eng-1".into(),
            catalogue_version: "2026.1".into(),
            draft: true,
            measures: vec![],
            controls,
        }
    }

    #[test]
    fn small_snapshot_is_sent_whole() {
        let s = snapshot(vec![control(vec!["a".into(); 30])]);
        assert_eq!(fit_snapshot(s.clone()), Some(s));
    }

    #[test]
    fn big_snapshot_has_evidence_cut_to_fit() {
        let lines = vec!["x".repeat(1000); 2000];
        let s = fit_snapshot(snapshot(vec![control(lines), control(vec!["a".into(); 3])]))
            .expect("fits after cutting");
        let ev = &s.controls[0].auto.as_ref().unwrap().evidence;
        assert_eq!(ev.len(), EVIDENCE_LINES_SHORT + 1);
        assert_eq!(ev[EVIDENCE_LINES_SHORT], "1980 more lines not shown");
        // Short lists are left alone.
        assert_eq!(s.controls[1].auto.as_ref().unwrap().evidence.len(), 3);
        assert!(encoded_len(&ServerMessage::Nis2(s)) <= FRAME_BUDGET);
    }
}
