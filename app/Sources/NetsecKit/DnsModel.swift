// State and pure logic of the DNS page: the capped query log, the resolver status
// and the filters, counts and wording the page shows.

import Foundation
import Observation

/// What the page shows for a row's Status column; always an icon and a word.
public enum DnsEventStatus: Sendable, Hashable {
    case allowed, blocked, wouldBlock, seenOnNetwork

    public init(_ e: DnsEvent) {
        if e.source == .capture { self = .seenOnNetwork }
        else if e.blockedBy != nil { self = e.enforced == false ? .wouldBlock : .blocked }
        else { self = .allowed }
    }

    public var title: String {
        switch self {
        case .allowed: "Allowed"
        case .blocked: "Blocked"
        case .wouldBlock: "Would Block"
        case .seenOnNetwork: "Seen on Network"
        }
    }

    public var symbol: String {
        switch self {
        case .allowed: "checkmark.circle"
        case .blocked: "hand.raised.fill"
        case .wouldBlock: "exclamationmark.triangle"
        case .seenOnNetwork: "eye"
        }
    }

    public var help: String {
        switch self {
        case .allowed: "The query was answered normally"
        case .blocked: "A block rule matched: the answer was NXDOMAIN"
        case .wouldBlock: "A block rule matched, but enforcement is off: the query was answered normally"
        case .seenOnNetwork: "Seen on the network, not through the netsec resolver"
        }
    }
}

extension DnsEvent {
    /// "NXDOMAIN", the addresses, or the response code.
    public var resultText: String {
        if rcode == "NXDomain" { return "NXDOMAIN" }
        if rcode == "NoError" { return answers.isEmpty ? "No answer" : answers.joined(separator: ", ") }
        return rcode.uppercased()
    }
}

/// Which of the page's views applies.
public enum DnsPageState: Sendable, Equatable {
    /// No status yet.
    case loading
    /// The daemon has no resolver (no `resolver` capability).
    case unsupported
    /// The resolver can never run here; the text says why.
    case notAllowed(String)
    case off
    case on
}

@MainActor
@Observable
public final class DnsModel {
    public static let maxEvents = 10_000

    /// Newest first, at most `maxEvents`.
    public private(set) var events: [DnsEvent] = []
    public var status: ResolverStatus?
    /// Whether the daemon has the `resolver` capability; nil before the first handshake.
    public var supported: Bool?
    /// A `set_resolver` is waiting for its reply.
    public private(set) var isChanging = false
    /// Why the last `set_resolver` failed; cleared on the next try.
    public private(set) var changeError: String?

    /// Sends `set_resolver`; the store sets it. Calls `done` with the reply.
    @ObservationIgnored
    public var sender: (@MainActor (Bool, @escaping @MainActor (Result<ResolverStatus, RequestError>) -> Void) -> Void)?

    public init() {}

    public var pageState: DnsPageState {
        if supported == false { return .unsupported }
        guard let s = status else { return .loading }
        if !s.allowed { return .notAllowed(s.message ?? "The resolver is turned off for this daemon.") }
        return s.enabled ? .on : .off
    }

    /// Why the resolver is not running while it is turned on: the daemon's
    /// message, else a plain fallback. Nil when it runs or is off.
    public var notRunningText: String? {
        guard let s = status, s.allowed, s.enabled, !s.active else { return nil }
        return s.message ?? "Resolver not running"
    }

    public var queryCount: Int { events.count }
    public var blockedCount: Int { events.count { $0.blockedBy != nil } }

    public func reset() { events = [] }

    public func clearChangeError() { changeError = nil }

    /// Replaces the log with a snapshot or reply (newest first, as the daemon sends those).
    public func load(_ newestFirst: [DnsEvent]) {
        events = Array(newestFirst.prefix(Self.maxEvents))
    }

    /// Adds live events (oldest first, as the daemon sends them). An event whose `seq`
    /// is already listed replaces it in place (the app arrives later). One whose `seq`
    /// is not listed but at or below the lowest listed `seq` is dropped: it is an
    /// attribution re-send of an event older than the snapshot.
    public func apply(_ batch: [DnsEvent]) {
        guard !batch.isEmpty else { return }
        var fresh: [DnsEvent] = []
        var freshSeq: [UInt64: Int] = [:]
        var listedSeq: [UInt64: Int]?
        var lowestListed: UInt64?
        for e in batch {
            if let seq = e.seq {
                if let i = freshSeq[seq] { fresh[i] = e; continue }
                if listedSeq == nil {
                    listedSeq = [:]
                    for (i, old) in events.enumerated() {
                        if let s = old.seq {
                            listedSeq?[s] = i
                            lowestListed = min(lowestListed ?? s, s)
                        }
                    }
                }
                if let i = listedSeq?[seq] { events[i] = e; continue }
                if let low = lowestListed, seq <= low { continue }
                freshSeq[seq] = fresh.count
            }
            fresh.append(e)
        }
        if !fresh.isEmpty {
            events = Array((fresh.reversed() + events).prefix(Self.maxEvents))
        }
    }

    /// Events whose name contains `text` (case-insensitive), optionally only those a rule matched.
    public func filtered(text: String, blockedOnly: Bool) -> [DnsEvent] {
        let q = text.trimmingCharacters(in: .whitespaces).lowercased()
        return events.filter { e in
            (!blockedOnly || e.blockedBy != nil) && (q.isEmpty || e.query.lowercased().contains(q))
        }
    }

    /// The most queried names, with how many of those queries a rule matched.
    public func topDomains(limit: Int) -> [(name: String, count: Int, blocked: Int)] {
        var counts: [String: (count: Int, blocked: Int)] = [:]
        for e in events {
            let name = e.query.lowercased()
            var c = counts[name] ?? (0, 0)
            c.count += 1
            if e.blockedBy != nil { c.blocked += 1 }
            counts[name] = c
        }
        return counts
            .map { (name: $0.key, count: $0.value.count, blocked: $0.value.blocked) }
            .sorted { $0.count != $1.count ? $0.count > $1.count : $0.name < $1.name }
            .prefix(limit)
            .map { $0 }
    }

    /// Turns the resolver on or off. The reply updates `status`; a failure lands in `changeError`.
    public func setEnabled(_ on: Bool) {
        guard let sender else { return }
        changeError = nil
        isChanging = true
        sender(on) { [weak self] result in
            guard let self else { return }
            self.isChanging = false
            switch result {
            case .success(let s): self.status = s
            case .failure(let e): self.changeError = e.message
            }
        }
    }
}
