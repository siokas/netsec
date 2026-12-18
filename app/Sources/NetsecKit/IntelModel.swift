// State and pure logic of the Threat Intel page: the abuse.ch lists the daemon holds
// and their update.
//
// The abuse.ch Auth-Key is never stored here: it is a parameter of `update(key:)` and
// goes out in that one request only.

import Foundation
import Observation

/// Wording the page shows; pure, so it can be tested.
public enum IntelText {
    public static let unsupported = "This version of netsecd has no threat intel."

    /// One line per list, for example "1,200 entries" or "Needs an abuse.ch Auth-Key".
    public static func state(_ f: IntelFeedStatus) -> String {
        switch f.state {
        case .ok: return entries(f.entries)
        case .needsKey: return "Needs an abuse.ch Auth-Key"
        case .never: return "Not downloaded yet"
        case .failed: return f.entries > 0 ? "Update failed · \(entries(f.entries)) kept" : "Update failed"
        case .unknown: return entries(f.entries)
        }
    }

    public static func entries(_ n: UInt64) -> String {
        n == 1 ? "1 entry" : "\(n.formatted()) entries"
    }

    /// The line under the buttons while updating, or the note on the last update.
    public static func progress(_ s: IntelStatus) -> String? {
        guard let p = s.progress, !p.isEmpty else { return nil }
        guard s.updating else { return p.prefix(1).uppercased() + p.dropFirst() }
        return p == "starting" ? "Starting…" : "Downloading \(p)…"
    }
}

@MainActor
@Observable
public final class IntelModel {
    /// Whether the daemon has the `intel` capability; nil before the first handshake.
    public var supported: Bool?
    public private(set) var status: IntelStatus?
    /// Why the last update or cancel failed (the daemon's text).
    public private(set) var actionError: String?

    /// Sends a request and delivers its reply (the store sets it; tests fake it).
    @ObservationIgnored
    public var send: (@MainActor (_ make: (UInt64) -> ClientMessage,
                                  _ reply: @escaping @MainActor (ServerMessage) -> Void) -> Void)?

    public init() {}

    public var isUpdating: Bool { status?.updating == true }

    /// Why "Update" is off, or nil when it can run. Refusals the daemon decides (replay,
    /// the 5-minute limit) come back as `actionError`.
    public var updateBlockedReason: String? {
        if supported == false { return IntelText.unsupported }
        if isUpdating { return "The lists are updating." }
        return nil
    }

    public func reset() {
        status = nil
        actionError = nil
    }

    public func clearError() { actionError = nil }

    /// Applies a reply or a push; other pages' messages are ignored.
    public func apply(_ msg: ServerMessage) {
        if case .intelStatus(let s) = msg { status = s }
    }

    private func perform(_ make: @escaping (UInt64) -> ClientMessage) {
        guard let send else {
            actionError = "Not connected to the daemon."
            return
        }
        send(make) { [weak self] reply in
            if case .error(let e) = reply {
                self?.actionError = e.message
                return
            }
            self?.apply(reply)
        }
    }

    public func refresh() { perform { .getIntelStatus(id: $0) } }

    /// Downloads the lists. `key` is optional (Feodo Tracker needs none) and is sent in
    /// this request only; it is not kept.
    public func update(key: String?) {
        actionError = nil
        let trimmed = key?.trimmingCharacters(in: .whitespacesAndNewlines)
        let k = (trimmed?.isEmpty ?? true) ? nil : trimmed
        perform { .updateIntel(id: $0, abuseChKey: k) }
    }

    public func cancel() { perform { .cancelIntelUpdate(id: $0) } }
}
