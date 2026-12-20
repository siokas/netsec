// State and pure logic of the NIS2 readiness page: an engagement's Article 21(2)
// measures as controls, filled from netsec's stored results and the workshop answers.

import Foundation
import Observation

/// One Article 21(2) measure.
public struct Nis2Measure: Codable, Sendable, Hashable, Identifiable {
    public var id: String
    public var article: String
    public var title: String

    public init(id: String, article: String, title: String) {
        self.id = id; self.article = article; self.title = title
    }
}

/// What netsec's stored results say about an automatic control. `status` is `met`,
/// `partly_met`, `not_met` or `not_assessed`.
public struct Nis2Auto: Codable, Sendable, Hashable {
    public var status: String
    public var evidence: [String]
    public var asOfMs: Int64?

    public init(status: String, evidence: [String] = [], asOfMs: Int64? = nil) {
        self.status = status; self.evidence = evidence; self.asOfMs = asOfMs
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        status = try c.decode(String.self, forKey: .status)
        evidence = try c.decodeIfPresent([String].self, forKey: .evidence) ?? []
        asOfMs = try c.decodeIfPresent(Int64.self, forKey: .asOfMs)
    }
}

/// A workshop answer. `status` is `met`, `partly_met`, `not_met` or `not_applicable`;
/// `priority` is `high`, `medium` or `low`; `targetDate` is `YYYY-MM-DD`.
public struct Nis2Answer: Codable, Sendable, Hashable {
    public var status: String
    public var note: String
    public var owner: String
    public var priority: String
    public var targetDate: String?
    public var overrideReason: String?
    /// The daemon stamps its own value and ignores this one.
    public var updatedMs: Int64

    public init(status: String, note: String, owner: String, priority: String,
                targetDate: String? = nil, overrideReason: String? = nil, updatedMs: Int64 = 0) {
        self.status = status; self.note = note; self.owner = owner; self.priority = priority
        self.targetDate = targetDate; self.overrideReason = overrideReason; self.updatedMs = updatedMs
    }

    /// The wire object; optional fields are left out when nil.
    var wireObject: [String: Any] {
        var o: [String: Any] = ["status": status, "note": note, "owner": owner,
                                "priority": priority, "updated_ms": updatedMs]
        if let targetDate { o["target_date"] = targetDate }
        if let overrideReason { o["override_reason"] = overrideReason }
        return o
    }
}

/// One control with its computed result, its answer and the status that counts.
/// `kind` is `auto` or `manual`; `effective` is `met`, `partly_met`, `not_met`,
/// `not_applicable`, `not_assessed` or `not_answered`.
public struct Nis2Control: Codable, Sendable, Hashable, Identifiable {
    public var id: String
    public var measure: String
    public var kind: String
    public var title: String
    public var question: String
    public var guidance: String?
    public var auto: Nis2Auto?
    public var answer: Nis2Answer?
    public var effective: String

    public init(id: String, measure: String, kind: String, title: String, question: String,
                guidance: String? = nil, effective: String, auto: Nis2Auto? = nil, answer: Nis2Answer? = nil) {
        self.id = id; self.measure = measure; self.kind = kind; self.title = title
        self.question = question; self.guidance = guidance; self.effective = effective
        self.auto = auto; self.answer = answer
    }
}

/// An engagement's NIS2 readiness: the catalogue merged with automatic results and answers.
public struct Nis2Snapshot: Codable, Sendable, Hashable {
    public var id: UInt64?
    public var engagementId: String
    public var catalogueVersion: String
    /// The catalogue has not been reviewed yet; the page shows it.
    public var draft: Bool
    public var measures: [Nis2Measure]
    public var controls: [Nis2Control]

    public init(id: UInt64? = nil, engagementId: String, catalogueVersion: String, draft: Bool,
                measures: [Nis2Measure], controls: [Nis2Control]) {
        self.id = id; self.engagementId = engagementId; self.catalogueVersion = catalogueVersion
        self.draft = draft; self.measures = measures; self.controls = controls
    }
}

/// Wording the page shows; pure, so it can be tested.
public enum Nis2Text {
    public static func statusLabel(_ status: String) -> String {
        switch status {
        case "met": "Met"
        case "partly_met": "Partly met"
        case "not_met": "Not met"
        case "not_applicable": "Not applicable"
        case "not_assessed": "Not assessed"
        case "not_answered": "Not answered"
        default: status
        }
    }
}

@MainActor
@Observable
public final class Nis2Model {
    /// Whether the daemon has the `nis2` capability; nil before the first handshake.
    public var supported: Bool?
    /// The engagement the page shows; replies for other engagements are ignored.
    public private(set) var engagementID: String?
    public private(set) var snapshot: Nis2Snapshot?
    /// Why the last request failed (the daemon's text); cleared on the next request.
    public private(set) var actionError: String?

    /// Sends a request and delivers its reply (the store sets it; tests fake it).
    @ObservationIgnored
    public var send: (@MainActor (_ make: (UInt64) -> ClientMessage,
                                  _ reply: @escaping @MainActor (ServerMessage) -> Void) -> Void)?

    public init() {}

    public func reset() {
        engagementID = nil; snapshot = nil; actionError = nil
    }

    public func controls(in measureID: String) -> [Nis2Control] {
        (snapshot?.controls ?? []).filter { $0.measure == measureID }
    }

    /// Number of controls per effective status (statuses with none are absent).
    public var counts: [String: Int] {
        (snapshot?.controls ?? []).reduce(into: [:]) { $0[$1.effective, default: 0] += 1 }
    }

    /// Controls that are not met, partly met, not answered or not assessed: by answer priority
    /// (high, medium, low, then unanswered), then target date (none last), then catalogue order.
    public var gaps: [Nis2Control] {
        let open: Set<String> = ["not_met", "partly_met", "not_answered", "not_assessed"]
        func rank(_ c: Nis2Control) -> Int {
            switch c.answer?.priority {
            case "high": 0
            case "medium": 1
            case "low": 2
            default: 3
            }
        }
        let rows = (snapshot?.controls ?? []).enumerated().filter { open.contains($0.element.effective) }
        return rows.sorted { a, b in
            let (ra, rb) = (rank(a.element), rank(b.element))
            if ra != rb { return ra < rb }
            let (da, db) = (a.element.answer?.targetDate, b.element.answer?.targetDate)
            if da != db {
                guard let da else { return false }
                guard let db else { return true }
                return da < db
            }
            return a.offset < b.offset
        }.map(\.element)
    }

    /// Applies a reply for the engagement shown; everything else is ignored.
    public func apply(_ msg: ServerMessage) {
        guard case .nis2(let s) = msg, s.engagementId == engagementID else { return }
        snapshot = s
    }

    private func perform(_ make: @escaping (UInt64) -> ClientMessage) {
        guard let send else {
            actionError = "Not connected to the daemon."
            return
        }
        let asked = engagementID
        send(make) { [weak self] reply in
            if case .error(let e) = reply {
                // An error for an engagement no longer shown is dropped.
                if self?.engagementID == asked { self?.actionError = e.message }
                return
            }
            self?.apply(reply)
        }
    }

    /// Forgets the last error (the page calls it when the selection changes).
    public func clearError() { actionError = nil }

    /// Shows `engagementID` and asks for its readiness.
    public func load(_ engagementID: String) {
        if self.engagementID != engagementID { snapshot = nil }
        self.engagementID = engagementID
        actionError = nil
        perform { .getNis2(id: $0, engagementID: engagementID) }
    }

    /// Records or replaces the answer for a control; the daemon replies with the new snapshot.
    public func save(controlID: String, answer: Nis2Answer) {
        set(controlID: controlID, answer: answer)
    }

    /// Clears the answer: an override returns to its computed status, a manual control to not answered.
    public func clear(controlID: String) {
        set(controlID: controlID, answer: nil)
    }

    /// Fetches the report HTML for the engagement shown. The app saves it; the daemon writes no file.
    /// A failure goes to the completion only, not to `actionError`, which belongs to the answer form.
    public func report(_ completion: @escaping @MainActor (Result<String, RequestError>) -> Void) {
        guard let engagementID else {
            completion(.failure(RequestError(message: "Choose an engagement.")))
            return
        }
        guard let send else {
            completion(.failure(RequestError(message: "Not connected to the daemon.")))
            return
        }
        send({ .getNis2Report(id: $0, engagementID: engagementID) }) { reply in
            switch reply {
            case .nis2Report(let r):
                completion(.success(r.html))
            case .error(let e):
                completion(.failure(RequestError(message: e.message, code: ErrorCode(rawValue: e.code))))
            default:
                completion(.failure(RequestError(message: "Unexpected reply from the daemon.")))
            }
        }
    }

    private func set(controlID: String, answer: Nis2Answer?) {
        actionError = nil
        guard let engagementID else {
            actionError = "Choose an engagement."
            return
        }
        perform { .setNis2Answer(id: $0, engagementID: engagementID, controlID: controlID, answer: answer) }
    }
}
