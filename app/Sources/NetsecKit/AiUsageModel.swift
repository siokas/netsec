// State and pure logic of the AI Usage page: an engagement's timed samples of which
// devices used which AI services. Only the selected sample's rows are asked for.

import Foundation
import Observation

/// One device's rows of a sample.
public struct AiDeviceGroup: Sendable, Hashable, Identifiable {
    public var device: String
    /// The N of the report's "Device N", when all rows of the sample are here.
    public var number: Int
    public var name: String?
    /// The latest address.
    public var ip: String
    /// Most uploaded first.
    public var rows: [AiRow]
    public var connections: UInt64
    public var lookups: UInt64
    public var bytesUp: UInt64
    public var bytesDown: UInt64
    public var id: String { device }
}

/// One service's rows of a sample.
public struct AiServiceGroup: Sendable, Hashable, Identifiable {
    public var serviceId: String
    /// Nil when the catalogue no longer has the service.
    public var service: AiService?
    /// The client's answer; nil is not set.
    public var approval: Bool?
    /// Most uploaded first.
    public var rows: [AiRow]
    public var devices: Int
    public var connections: UInt64
    public var lookups: UInt64
    public var bytesUp: UInt64
    public var bytesDown: UInt64
    public var id: String { serviceId }
}

@MainActor
@Observable
public final class AiUsageModel {
    /// Whether the daemon has the `ai_usage` capability; nil before the first handshake.
    public var supported: Bool?
    /// The engagement the page shows; replies for other engagements are ignored.
    public private(set) var engagementID: String?
    /// `view.unavailable` says why samples cannot be read or started.
    public private(set) var view: AiUsageView?
    /// The sample whose rows are asked for.
    public private(set) var selectedSampleID: String?
    public private(set) var interfaces: [CaptureInterface] = []
    /// Why the last request failed (the daemon's text); cleared on the next request.
    public private(set) var actionError: String?
    /// The page's requests sent and not answered yet (tokens). Polls are not among them.
    private var inFlight: Set<Int> = []
    private var nextToken = 0
    /// Bumped by `reset`, so replies to earlier requests are dropped.
    @ObservationIgnored private var generation = 0
    @ObservationIgnored private var polling = false
    /// The report request waiting for its reply.
    private var pendingReport: (token: Int, continuation: CheckedContinuation<Result<String, RequestError>, Never>)?
    /// A request is waiting for the daemon.
    public var isBusy: Bool { !inFlight.isEmpty || pendingReport != nil }

    public var selectedSample: AiSample? { view?.samples.first { $0.id == selectedSampleID } }

    /// Sends a request and delivers its reply (the store sets it; tests fake it).
    @ObservationIgnored
    public var send: (@MainActor (_ make: (UInt64) -> ClientMessage,
                                  _ reply: @escaping @MainActor (ServerMessage) -> Void) -> Void)?
    /// The wait between polls (tests fake it).
    @ObservationIgnored
    var sleep: @MainActor (Duration) async -> Void = { try? await Task.sleep(for: $0) }

    public init() {}

    public func reset() {
        generation += 1
        engagementID = nil; view = nil; selectedSampleID = nil; interfaces = []; actionError = nil
        inFlight = []; polling = false
        finishReport(.failure(RequestError(message: "The connection to the daemon was reset.")))
    }

    /// An error the daemon could not tie to a request (a frame it refused before reading its
    /// id, or rate limiting). Every request of the page that is waiting ends with it.
    public func unmatchedError(_ e: ErrorMsg) {
        polling = false
        guard isBusy else { return }
        let message = "The daemon refused the request: \(e.message)"
        if !inFlight.isEmpty { actionError = message }
        inFlight = []
        finishReport(.failure(RequestError(message: message, code: ErrorCode(rawValue: e.code))))
    }

    public func clearError() { actionError = nil }

    // MARK: Requests

    /// Shows `engagement` and asks for its samples.
    public func load(engagement: String) {
        if engagementID != engagement { view = nil; selectedSampleID = nil }
        engagementID = engagement
        actionError = nil
        let sid = selectedSampleID
        perform(asked: sid) { .getAiUsage(id: $0, engagementId: engagement, sampleId: sid) }
    }

    /// Selects a sample and asks for its rows.
    public func select(sampleId: String) {
        guard sampleId != selectedSampleID, let engagementID,
              view?.samples.contains(where: { $0.id == sampleId }) == true else { return }
        selectedSampleID = sampleId
        actionError = nil
        perform(asked: sampleId) { .getAiUsage(id: $0, engagementId: engagementID, sampleId: sampleId) }
    }

    public func loadInterfaces() {
        actionError = nil
        perform { .listCaptureInterfaces(id: $0) }
    }

    public func start(engagement: String, interface: String, durationS: UInt32) {
        actionError = nil
        perform(selectRunning: true) {
            .startAiSample(id: $0, engagementId: engagement, interface: interface, durationS: durationS)
        }
    }

    /// Stops the running sample, which may be another engagement's.
    public func stop() {
        actionError = nil
        perform(reload: true) { .stopAiSample(id: $0) }
    }

    public func delete(engagement: String, sampleId: String) {
        actionError = nil
        perform { .deleteAiSample(id: $0, engagementId: engagement, sampleId: sampleId) }
    }

    /// `approved: nil` sets the service back to not set.
    public func setApproved(engagement: String, serviceId: String, approved: Bool?) {
        actionError = nil
        perform { .setAiApproved(id: $0, engagementId: engagement, serviceId: serviceId, approved: approved) }
    }

    /// The report HTML of a sample. The app saves it; the daemon writes no file.
    /// A failure is returned only, not put in `actionError`.
    public func report(engagement: String, sampleId: String, showDeviceNames: Bool) async -> Result<String, RequestError> {
        guard let send else { return .failure(RequestError(message: "Not connected to the daemon.")) }
        guard pendingReport == nil else { return .failure(RequestError(message: "A report is already being made.")) }
        nextToken += 1
        let token = nextToken
        return await withCheckedContinuation { continuation in
            pendingReport = (token, continuation)
            send({
                .getAiUsageReport(id: $0, engagementId: engagement, sampleId: sampleId, showDeviceNames: showDeviceNames)
            }) { [weak self] reply in
                // A late reply must not end a newer request, which may have asked for no names.
                guard let self, self.pendingReport?.token == token else { return }
                switch reply {
                case .aiUsageReport(let r):
                    self.finishReport(.success(r.html))
                case .error(let e):
                    self.finishReport(.failure(RequestError(message: e.message, code: ErrorCode(rawValue: e.code))))
                default:
                    self.finishReport(.failure(RequestError(message: "Unexpected reply from the daemon.")))
                }
            }
        }
    }

    /// Reloads every 5 s while a sample runs, until the task is cancelled (the page went away).
    public func poll() async {
        while !Task.isCancelled {
            await sleep(.seconds(5))
            if Task.isCancelled { break }
            if view?.running != nil, !polling { refresh(isPoll: true) }
        }
    }

    // MARK: Replies

    /// A reload the user did not ask for: it does not make the page busy. A failed poll is
    /// silent, as the next one retries.
    private func refresh(isPoll: Bool = false) {
        guard let send, let engagementID else { return }
        let sid = selectedSampleID
        let (askedEngagement, askedGeneration) = (engagementID, generation)
        if isPoll { polling = true }
        send({ .getAiUsage(id: $0, engagementId: askedEngagement, sampleId: sid) }) { [weak self] reply in
            guard let self, askedGeneration == self.generation else { return }
            if isPoll { self.polling = false }
            if case .error(let e) = reply {
                if !isPoll, self.engagementID == askedEngagement, self.actionError == nil { self.actionError = e.message }
                return
            }
            self.apply(reply)
            self.fetchRows(unlessAsked: sid)
        }
    }

    /// Asks for the selected sample's rows when the last request did not name it: replies to
    /// changes carry none, and the selection may have moved.
    private func fetchRows(unlessAsked asked: String?) {
        guard let selected = selectedSample, selected.id != asked, selected.rowsTotal > 0 else { return }
        refresh()
    }

    private func perform(asked: String? = nil, selectRunning: Bool = false, reload: Bool = false,
                         _ make: @escaping (UInt64) -> ClientMessage) {
        guard let send else {
            actionError = "Not connected to the daemon."
            return
        }
        let (askedEngagement, askedGeneration) = (engagementID, generation)
        nextToken += 1
        let token = nextToken
        inFlight.insert(token)
        send(make) { [weak self] reply in
            guard let self, askedGeneration == self.generation else { return }
            self.inFlight.remove(token)
            switch reply {
            case .error(let e):
                // An error for an engagement no longer shown is dropped.
                if self.engagementID == askedEngagement { self.actionError = e.message }
            case .aiUsage(let v) where v.engagementId == self.engagementID:
                if selectRunning, let running = v.running, running.engagementId == v.engagementId {
                    self.selectedSampleID = running.sampleId
                }
                self.apply(reply)
                self.fetchRows(unlessAsked: asked)
            case .captureInterfaces(let c):
                self.interfaces = c.interfaces
            default:
                // `ok`, or another engagement's view: nothing was running, or the sample
                // stopped was not this engagement's.
                if reload { self.refresh() }
            }
        }
    }

    /// Takes a view of the engagement shown. Rows already held for the selected sample stay
    /// until new ones arrive; the selection moves to the newest sample when it is gone.
    private func apply(_ msg: ServerMessage) {
        guard case .aiUsage(var new) = msg, new.engagementId == engagementID else { return }
        if let held = selectedSample, !held.rows.isEmpty,
           let i = new.samples.firstIndex(where: { $0.id == held.id }),
           new.samples[i].rows.isEmpty, new.samples[i].rowsTotal > 0 {
            new.samples[i].rows = held.rows
        }
        view = new
        if selectedSample == nil { selectedSampleID = new.samples.first?.id }
    }

    private func finishReport(_ result: Result<String, RequestError>) {
        let waiting = pendingReport
        pendingReport = nil
        waiting?.continuation.resume(returning: result)
    }

    // MARK: Pure helpers

    /// A sample's rows by device, the biggest uploader first, numbered as in the report.
    public nonisolated static func byDevice(_ sample: AiSample) -> [AiDeviceGroup] {
        Dictionary(grouping: sample.rows, by: \.device).map { device, rows in
            let sorted = rows.sorted { ($1.bytesUp, $0.serviceId) < ($0.bytesUp, $1.serviceId) }
            return AiDeviceGroup(
                device: device, number: 0, name: sorted.lazy.compactMap(\.name).first,
                ip: sorted.max { $0.lastMs < $1.lastMs }?.ip ?? "", rows: sorted,
                connections: sum(sorted, \.connections), lookups: sum(sorted, \.lookups),
                bytesUp: sum(sorted, \.bytesUp), bytesDown: sum(sorted, \.bytesDown))
        }
        .sorted { ($1.bytesUp, $0.device) < ($0.bytesUp, $1.device) }
        .enumerated().map { index, group in
            var group = group
            group.number = index + 1
            return group
        }
    }

    /// "Device 2: reception-pc (10.0.0.5)". Without the number while the sample runs or when
    /// rows were left out, as the report's order can then differ.
    public nonisolated static func deviceTitle(_ group: AiDeviceGroup, in sample: AiSample) -> String {
        let name = group.name.map { "\($0) (\(group.ip))" } ?? group.ip
        return numbersNotice(sample) == nil ? "Device \(group.number): \(name)" : name
    }

    /// Why the devices carry no numbers; nil when they do. A number that could differ from the
    /// report's would point at the wrong device.
    public nonisolated static func numbersNotice(_ sample: AiSample) -> String? {
        if sample.state == "running" { return "Device numbers are shown when the sample has ended." }
        if rowsNotice(sample) != nil { return "Device numbers are shown only when all rows are loaded." }
        return nil
    }

    /// What to say in place of an empty table, as in the report. Without any traffic the sample
    /// shows nothing, so it must not read as a clean result.
    public nonisolated static func emptyText(_ sample: AiSample) -> (title: String, description: String) {
        if sample.totals.connectionsSeen == 0 {
            // Devices can be seen without a connection, for example through DNS alone.
            return sample.totals.devices == 0
                ? ("No Traffic Captured",
                   "No traffic from devices in scope was captured, so this sample says nothing about AI use. Check the mirror port.")
                : ("No Connections Captured",
                   "No connections from devices in scope to public addresses on port 443 were captured, so this sample says nothing about AI use.")
        }
        return sample.state == "running"
            ? ("No AI Service Use So Far", "No device used a known AI service so far.")
            : ("No AI Service Use", "No device used a known AI service.")
    }

    /// The report's Limits section, line by line (`crates/aiusage/src/limits.txt`; a test
    /// compares the two).
    public nonisolated static let limits = [
        "Only what the mirror port carries. The switch must mirror both directions of the right ports or VLAN. Behind NAT, every device appears as one. Behind a router, devices are told apart by address only, and IPv6 traffic can't be tied to a device.",
        "Hidden names: encrypted DNS (DoH and DoT), iCloud Private Relay, VPNs, Encrypted ClientHello and QUIC whose DNS lookup was not seen all hide names, so those connections are missed. Counts are a lower bound.",
        "A connection that the client's firewall blocked after it was named can still be counted as one connection with a small upload.",
        "No content: upload volume is a signal of risk, not proof of what was sent.",
        "The catalogue covers known services only. AI features inside other products (for example an office suite's assistant on the suite's own domains) may not be told apart.",
        "A DNS lookup is counted for the device that received the answer. An internal DNS server therefore shows lookups it made for other devices.",
        "Where the mirror shows both sides of a router or firewall, a device's use can in rare cases be credited to that router or firewall.",
        "Byte counts are whole packet sizes and include protocol overhead.",
        "If the mirror delivers each packet twice (for example when a whole VLAN is mirrored), byte counts are doubled.",
    ]

    /// A sample's rows by service: not approved, then not set, then approved; within each,
    /// the most uploaded first (as the report orders them).
    public nonisolated static func byService(_ sample: AiSample, services: [AiService],
                                             approved: [String: Bool]) -> [AiServiceGroup] {
        func rank(_ approval: Bool?) -> Int {
            switch approval {
            case false?: 0
            case nil: 1
            case true?: 2
            }
        }
        return Dictionary(grouping: sample.rows, by: \.serviceId).map { id, rows in
            let sorted = rows.sorted { ($1.bytesUp, $0.device) < ($0.bytesUp, $1.device) }
            return AiServiceGroup(
                serviceId: id, service: services.first { $0.id == id }, approval: approved[id], rows: sorted,
                devices: Set(sorted.map(\.device)).count,
                connections: sum(sorted, \.connections), lookups: sum(sorted, \.lookups),
                bytesUp: sum(sorted, \.bytesUp), bytesDown: sum(sorted, \.bytesDown))
        }
        .sorted { (rank($0.approval), $1.bytesUp, $0.serviceId) < (rank($1.approval), $0.bytesUp, $1.serviceId) }
    }

    /// "showing N of M" when the daemon left rows of a sample out; nil otherwise, also
    /// while its rows have not arrived.
    public nonisolated static func rowsNotice(_ sample: AiSample) -> String? {
        guard !sample.rows.isEmpty, sample.rowsTotal > UInt64(sample.rows.count) else { return nil }
        return "showing \(sample.rows.count) of \(sample.rowsTotal)"
    }

    /// B, KB, MB or GB in steps of 1024, one decimal above bytes, as in the report.
    public nonisolated static func bytes(_ n: UInt64) -> String {
        if n < 1024 { return "\(n) B" }
        var value = Double(n) / 1024
        var unit = "KB"
        for next in ["MB", "GB"] {
            // 1023.95 and up would print as 1024.0.
            if value < 1023.95 { break }
            value /= 1024
            unit = next
        }
        return String(format: "%.1f %@", value, unit)
    }

    /// The sample lengths offered, in seconds.
    public nonisolated static let durations: [UInt32] = [900, 3_600, 14_400, 28_800, 86_400]

    public nonisolated static func durationLabel(_ seconds: UInt32) -> String {
        seconds < 3_600 ? "\(seconds / 60) min" : "\(seconds / 3_600) h"
    }

    /// Elapsed or remaining time: "1 h 5 min", "4 min 7 s", "7 s"; never below zero.
    public nonisolated static func timeText(ms: Int64) -> String {
        let s = max(0, ms) / 1_000
        if s >= 3_600 { return "\(s / 3_600) h \(s % 3_600 / 60) min" }
        if s >= 60 { return "\(s / 60) min \(s % 60) s" }
        return "\(s) s"
    }

    public nonisolated static func stateLabel(_ state: String) -> String {
        switch state {
        case "running": "Running"
        case "done": "Completed"
        case "stopped": "Stopped"
        case "interrupted": "Interrupted"
        default: state
        }
    }

    public nonisolated static func kindLabel(_ kind: String) -> String {
        switch kind {
        case "chat": "Chat"
        case "api": "API"
        case "coding": "Coding"
        case "other": "Other"
        default: kind
        }
    }

    public nonisolated static func approvalLabel(_ approved: Bool?) -> String {
        switch approved {
        case true?: "Approved"
        case false?: "Not approved"
        case nil: "Not set"
        }
    }

    private nonisolated static func sum(_ rows: [AiRow], _ value: KeyPath<AiRow, UInt64>) -> UInt64 {
        rows.reduce(0) { total, row in
            let (s, overflow) = total.addingReportingOverflow(row[keyPath: value])
            return overflow ? .max : s
        }
    }
}
