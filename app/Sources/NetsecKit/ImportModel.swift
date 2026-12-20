// Drives one import of an Nmap or Nessus file with the daemon: begin, batches, finish,
// preview, then commit or cancel. Also the list of imports, Match Again and remove.
//
// The file is parsed on a background thread (the parser is synchronous and streams). Every
// batch is sent on the main actor and the next one waits for the daemon's reply; on top of
// that the requests of a session start at least `requestInterval` (100 ms) apart, well under
// the daemon's limit of 20 requests a second. Should the daemon still answer with an error
// that carries no id (`rate_limited`, a frame it could not read), the import fails with it
// instead of waiting for a reply that will never come. The model keeps only the preview, the
// counts, the file name and the hash, never the file's content.

import Foundation
import Observation

@MainActor
@Observable
public final class ImportModel {
    /// Whether the daemon has the `import` capability; nil before the first handshake.
    public var supported: Bool?

    public enum Phase: Equatable {
        case idle
        /// Hashing and parsing; `sent` hosts have been accepted by the daemon so far.
        case reading(sent: Int)
        case preview(ImportPreview)
        case committing
        case done(ImportResult)
        case failed(String)
    }

    public private(set) var phase: Phase = .idle
    /// The imports of `engagementID` (the list the card shows).
    public private(set) var imports: Imports?
    /// What the parser learned about the file; set when reading ends.
    public private(set) var info: ImportFileInfo?
    /// The engagement whose list `imports` is.
    public private(set) var engagementID: String?
    /// The file being imported (name only) and its SHA-256, for the preview.
    public private(set) var fileName: String?
    public private(set) var fileSha256: String?
    /// Why the last commit was refused while the session stays open (for example the stored-host cap).
    public private(set) var commitError: String?
    /// The result of the last Match Again or remove, with the daemon's warnings.
    public private(set) var actionResult: ImportResult?
    /// Why the last list, Match Again or remove failed.
    public private(set) var actionError: String?

    /// Called with the engagement id when a commit, Match Again or remove changed its findings.
    /// The store points it at the findings reload: the daemon's `assessment_status` push
    /// after those actions does not reload them (it only does after a device run).
    @ObservationIgnored
    public var onFindingsChanged: (@MainActor (String) -> Void)?

    /// Sends a request and delivers its reply (the store sets it; tests fake it).
    @ObservationIgnored
    public var send: (@MainActor (_ make: (UInt64) -> ClientMessage,
                                  _ reply: @escaping @MainActor (ServerMessage) -> Void) -> Void)?

    /// A batch whose JSON is larger than this is split before it is sent (frames are 1 MiB at most).
    @ObservationIgnored
    var batchByteLimit = 512 * 1024
    /// A single host above this cannot be sent at all.
    @ObservationIgnored
    var hostByteLimit = 1_000_000
    /// Hosts per parsed batch (the protocol allows 512); a batch may still be split by size.
    @ObservationIgnored
    var batchHosts = ImportParser.batchHosts
    /// The least time between the starts of two import requests (begin, batches, finish).
    @ObservationIgnored
    var requestInterval: Duration = .milliseconds(100)
    /// The clock and the wait the pacing uses (tests fake both, so they never sleep).
    @ObservationIgnored
    var now: @MainActor () -> ContinuousClock.Instant = { ContinuousClock.now }
    @ObservationIgnored
    var sleep: @MainActor (Duration) async -> Void = { try? await Task.sleep(for: $0) }
    @ObservationIgnored private var lastRequest: ContinuousClock.Instant?

    private var session: UInt64?
    private var nextCall = 0
    private var waiting: [Int: CheckedContinuation<Result<ServerMessage, RequestError>, Never>] = [:]
    @ObservationIgnored private var savedPreview: ImportPreview?
    private var generation = 0
    private var gate = Gate()

    public init() {}

    public var isBusy: Bool {
        switch phase {
        case .reading, .committing: true
        default: false
        }
    }

    // MARK: Texts

    public static func errorText(_ e: ImportParseError) -> String {
        switch e {
        case .unreadable: "The file could not be read."
        case .tooLarge: "The file is larger than 512 MB."
        case .notXML(let line): "The file is not valid XML (line \(line))."
        case .unknownFormat: "This is not an Nmap XML or a .nessus file."
        case .cancelled: ""
        }
    }

    /// The name of a tool as the user reads it.
    public nonisolated static func toolName(_ tool: ImportTool) -> String {
        switch tool {
        case .nmap: "Nmap"
        case .nessus: "Nessus"
        }
    }

    /// Which imported tools reported a finding: "Nessus", "Nmap", "Nmap, Nessus", or nil when
    /// only netsec did.
    public nonisolated static func sourceLabel(_ sources: [String]) -> String? {
        let tools = [("import.nmap", "Nmap"), ("import.nessus", "Nessus")]
            .filter { sources.contains($0.0) }
            .map(\.1)
        return tools.isEmpty ? nil : tools.joined(separator: ", ")
    }

    /// What a commit, Match Again or remove did: `{added} added, {updated} updated, ...`.
    public nonisolated static func resultText(_ r: ImportResult) -> String {
        "\(r.added) added, \(r.updated) updated, \(r.resolved) resolved, \(r.removed) removed"
    }

    /// One line of the card: `{Tool} — {n} hosts — {file name}, imported {date}`, where `n` is
    /// the tool's stored hosts and the file is its newest import (left out when no record is kept).
    public nonisolated static func rowText(tool: ImportTool, hosts n: UInt32, newest r: ImportRecordInfo?) -> String {
        let head = "\(toolName(tool)) — \(n) \(n == 1 ? "host" : "hosts")"
        guard let r else { return head }
        let date = Date(timeIntervalSince1970: TimeInterval(r.importedMs) / 1000)
            .formatted(date: .abbreviated, time: .shortened)
        return "\(head) — \(r.fileName), imported \(date)"
    }

    /// A row of the card: a tool that has stored hosts or a kept record.
    public struct Row: Hashable, Sendable {
        public var tool: ImportTool
        public var text: String
    }

    /// The card's rows, Nmap first: one per tool with stored hosts or a record, naming the
    /// tool's newest record and its stored host total.
    public nonisolated static func rows(_ i: Imports?) -> [Row] {
        guard let i else { return [] }
        return [ImportTool.nmap, .nessus].compactMap { tool in
            let hosts = tool == .nmap ? i.nmapHosts : i.nessusHosts
            let newest = i.records.filter { $0.tool == tool }.max { $0.importedMs < $1.importedMs }
            guard hosts > 0 || newest != nil else { return nil }
            return Row(tool: tool, text: rowText(tool: tool, hosts: hosts, newest: newest))
        }
    }

    /// The file name sent with `import_begin`: control and format characters dropped, cut on a
    /// character boundary to at most `maxBytes` bytes of UTF-8 (the protocol's limit), keeping
    /// the extension when there is room for it.
    public nonisolated static func labelName(_ name: String, maxBytes: Int = 128) -> String {
        var clean = String(String.UnicodeScalarView(name.unicodeScalars.filter {
            let c = $0.properties.generalCategory
            return c != .control && c != .format && c != .lineSeparator && c != .paragraphSeparator
        }))
        if clean.trimmingCharacters(in: .whitespaces).isEmpty { clean = "imported file" }
        if clean.utf8.count <= maxBytes { return clean }
        func cut(_ s: Substring, _ limit: Int) -> String {
            var out = ""
            var used = 0
            for ch in s {
                let n = String(ch).utf8.count
                if used + n > limit { break }
                out.append(ch)
                used += n
            }
            return out
        }
        let ext = (clean as NSString).pathExtension
        let extBytes = ext.utf8.count + 1
        if !ext.isEmpty, extBytes <= maxBytes / 4 {
            let stem = clean.dropLast(ext.count + 1)
            return cut(stem, maxBytes - extBytes) + "." + ext
        }
        return cut(Substring(clean), maxBytes)
    }

    // MARK: State

    /// Back to the start (a new connection, or the sheet closes). Stops a running read; sends nothing.
    public func reset() {
        invalidate()
        phase = .idle; imports = nil; info = nil; engagementID = nil; fileName = nil; fileSha256 = nil
        commitError = nil; actionResult = nil; actionError = nil
    }

    /// The connection ended: the daemon dropped the session, so an import in progress has failed.
    public func connectionLost() {
        let wasActive = session != nil || isBusy
        invalidate()
        if case .preview = phase {} else if !wasActive { return }
        phase = .failed("The connection to the daemon was lost. Start the import again.")
    }

    private func invalidate() {
        generation += 1
        gate.cancel()
        session = nil
        endWaiting("The import was stopped.")
    }

    private func fail(_ message: String) {
        phase = .failed(Self.failureText(message))
    }

    /// A failure is never shown empty.
    public nonisolated static func failureText(_ message: String) -> String {
        message.isEmpty ? "The import was stopped." : message
    }

    /// The tooltip of the source capsule. Neutral: a finding may also have been reported by netsec.
    public nonisolated static func sourceTooltip(_ label: String) -> String {
        "Reported by \(label) in an imported file."
    }

    // MARK: Requests

    /// Waits until `requestInterval` has passed since the last import request started.
    private func pace() async {
        if let last = lastRequest {
            let wait = requestInterval - (now() - last)
            if wait > .zero { await sleep(wait) }
        }
        lastRequest = now()
    }

    /// Sends a request of the session `gen` (paced); the result is the reply, or the daemon's error.
    /// `late` gets a reply that arrives after the call was ended (connection lost, cancel).
    private func call(gen: Int, late: (@MainActor (ServerMessage) -> Void)? = nil,
                      _ make: @escaping (UInt64) -> ClientMessage) async -> Result<ServerMessage, RequestError> {
        await pace()
        guard gen == generation else { return .failure(RequestError(message: "The import was stopped.")) }
        return await withCheckedContinuation { cont in
            guard let send else {
                cont.resume(returning: .failure(RequestError(message: "Not connected to the daemon.")))
                return
            }
            nextCall += 1
            let key = nextCall
            waiting[key] = cont
            send(make) { [weak self] reply in
                // The reply may come after the call was ended (connection lost, cancel): it is dropped.
                guard let cont = self?.waiting.removeValue(forKey: key) else { late?(reply); return }
                if case .error(let e) = reply {
                    cont.resume(returning: .failure(RequestError(message: e.message, code: e.errorCode)))
                } else {
                    cont.resume(returning: .success(reply))
                }
            }
        }
    }

    /// An error the daemon sent without an id (`rate_limited`, a frame it could not read). Which
    /// request it answers is unknown; while an import request is waiting for its reply, it is that
    /// one, so the import fails with the error's text instead of waiting forever. Otherwise ignored.
    public func unmatchedError(_ e: ErrorMsg) {
        guard !waiting.isEmpty || phase == .committing else { return }
        let old = session
        invalidate()
        if let old { send?({ .importCancel(id: $0, importId: old) }, { _ in }) }
        fail(e.message)
    }

    /// Ends every request still waiting for a reply, so the parser's thread never waits for one that
    /// will not come.
    private func endWaiting(_ message: String) {
        let all = waiting
        waiting = [:]
        for (_, cont) in all { cont.resume(returning: .failure(RequestError(message: message))) }
    }

    private func perform(_ make: @escaping (UInt64) -> ClientMessage,
                         onError: @escaping @MainActor (RequestError) -> Void,
                         onReply: @escaping @MainActor (ServerMessage) -> Void) {
        guard let send else {
            onError(RequestError(message: "Not connected to the daemon."))
            return
        }
        send(make) { reply in
            if case .error(let e) = reply {
                onError(RequestError(message: e.message, code: e.errorCode))
            } else {
                onReply(reply)
            }
        }
    }

    /// Asks for the imports of `engagementID`.
    public func load(_ engagementID: String) {
        show(engagementID)
        perform({ .getImports(id: $0, engagementId: engagementID) },
                onError: { [weak self] in self?.actionError = $0.message },
                onReply: { [weak self] in self?.apply($0) })
    }

    /// Makes `engagementID` the one shown; what belongs to another engagement goes.
    private func show(_ engagementID: String) {
        if self.engagementID != engagementID {
            imports = nil
            actionResult = nil
            actionError = nil
        }
        self.engagementID = engagementID
    }

    /// Applies a reply or push; only the list of the engagement shown is taken. The session
    /// replies are handled by the requests that asked for them.
    public func apply(_ msg: ServerMessage) {
        guard case .imports(let i) = msg, i.engagementId == engagementID else { return }
        imports = i
    }

    // MARK: The session

    /// Reads `url` and sends it to the daemon for `engagementID`; ends in `.preview` or `.failed`.
    public func start(url: URL, engagementID: String, minSeverity: Severity) {
        guard !isBusy else { return }
        if let old = session {
            session = nil
            send?({ .importCancel(id: $0, importId: old) }, { _ in })
        }
        generation += 1
        gate.cancel()
        let gen = generation
        let gate = Gate()
        self.gate = gate
        if self.engagementID != engagementID { imports = nil }
        self.engagementID = engagementID
        phase = .reading(sent: 0)
        info = nil
        commitError = nil
        let name = Self.labelName(url.lastPathComponent)
        fileName = name
        fileSha256 = nil
        let batchHosts = self.batchHosts

        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            guard let self else { return }
            func hop(_ work: @escaping @MainActor (ImportModel) -> Void) {
                Task { @MainActor [weak self] in
                    guard let self, gen == self.generation else { return }
                    work(self)
                }
            }
            let hash: String
            let head: ImportFileInfo
            do {
                head = try ImportParser.peek(url: url)
                hash = try ImportParser.sha256(url: url)
            } catch let e as ImportParseError {
                hop { $0.fail(Self.errorText(e)) }
                return
            } catch {
                hop { $0.fail(Self.errorText(.unreadable)) }
                return
            }
            if gate.cancelled { return }
            let importId: UInt64? = Self.blockingMain { [weak self] in
                await self?.begin(gen: gen, engagementID: engagementID, name: name, hash: hash,
                                  head: head, minSeverity: minSeverity)
            }
            guard let importId else { return }
            do {
                let finished = try ImportParser.parse(url: url, batchHosts: batchHosts) { hosts in
                    if gate.cancelled { return false }
                    return Self.blockingMain { [weak self] in
                        await self?.deliver(hosts, gen: gen, importId: importId)
                    } ?? false
                }
                Task { @MainActor [weak self] in
                    await self?.finishReading(gen: gen, importId: importId, info: finished)
                }
            } catch let e as ImportParseError {
                // A cancel, or a failure `deliver` already reported, is not shown again.
                if e == .cancelled { return }
                hop { $0.abandon(importId, Self.errorText(e)) }
            } catch {
                hop { $0.abandon(importId, Self.errorText(.unreadable)) }
            }
        }
    }

    private func begin(gen: Int, engagementID: String, name: String, hash: String, head: ImportFileInfo,
                       minSeverity: Severity) async -> UInt64? {
        guard gen == generation else { return nil }
        fileSha256 = hash
        let r = await call(gen: gen, late: { [weak self] reply in
            // Cancelled while the request was out: the daemon opened a session nobody will use.
            if case .importSession(let s) = reply { self?.send?({ .importCancel(id: $0, importId: s.importId) }, { _ in }) }
        }) {
            .importBegin(id: $0, engagementId: engagementID, tool: head.tool, fileName: name, fileSha256: hash,
                         minSeverity: minSeverity, scanner: head.scanner, scanStartedMs: head.scanStartedMs,
                         scanEndedMs: head.scanEndedMs)
        }
        guard gen == generation else {
            // Cancelled while the request was out: the daemon opened a session nobody will use.
            if case .success(.importSession(let s)) = r {
                send?({ .importCancel(id: $0, importId: s.importId) }, { _ in })
            }
            return nil
        }
        switch r {
        case .success(.importSession(let s)):
            session = s.importId
            return s.importId
        case .success:
            fail("Unexpected reply from the daemon.")
        case .failure(let e):
            fail(e.message)
        }
        return nil
    }

    /// Sends one parsed batch in as many pieces as the frame limit needs; false stops the parser.
    private func deliver(_ hosts: [ImportHost], gen: Int, importId: UInt64) async -> Bool {
        guard gen == generation else { return false }
        let pieces: [[ImportHost]]
        do {
            pieces = try Self.split(hosts, importId: importId, batchLimit: batchByteLimit, hostLimit: hostByteLimit)
        } catch let e as OversizedHost {
            abandon(importId, "The host \(e.ip) has too much data to send. Import a file without it.")
            return false
        } catch {
            abandon(importId, "The hosts could not be encoded for the daemon.")
            return false
        }
        for piece in pieces {
            let r = await call(gen: gen) { .importBatch(id: $0, importId: importId, hosts: piece) }
            guard gen == generation else { return false }
            switch r {
            case .success:
                if case .reading(let n) = phase { phase = .reading(sent: n + piece.count) }
            case .failure(let e):
                // An error from a batch means the session is gone.
                session = nil
                fail(e.message)
                return false
            }
        }
        return true
    }

    private func finishReading(gen: Int, importId: UInt64, info finished: ImportFileInfo) async {
        guard gen == generation else { return }
        info = finished
        let r = await call(gen: gen) { .importFinish(id: $0, importId: importId, hostsIpv6: finished.hostsIPv6, scanner: finished.scanner,
                      scanStartedMs: finished.scanStartedMs, scanEndedMs: finished.scanEndedMs) }
        guard gen == generation else { return }
        switch r {
        case .success(.importPreview(let p)):
            savedPreview = p
            phase = .preview(p)
        case .success:
            abandon(importId, "Unexpected reply from the daemon.")
        case .failure(let e):
            abandon(importId, e.message)
        }
    }

    /// Ends the import with a failure and tells the daemon to drop its session (best effort).
    private func abandon(_ importId: UInt64, _ message: String) {
        gate.cancel()
        if session == importId {
            session = nil
            send?({ .importCancel(id: $0, importId: importId) }, { _ in })
        }
        generation += 1
        fail(message)
    }

    /// Stores what the preview showed. A refusal that keeps the session (another job running, the
    /// stored-host cap) leaves the preview in place with `commitError`.
    public func commit() {
        guard case .preview = phase, let importId = session, let eid = engagementID else { return }
        let gen = generation
        commitError = nil
        phase = .committing
        let shown = savedPreview
        perform({ .importCommit(id: $0, importId: importId) },
                onError: { [weak self] e in
                    guard let self, gen == self.generation else { return }
                    if let shown, e.code == .busy || e.code == .invalidRequest {
                        self.commitError = e.message
                        self.phase = .preview(shown)
                    } else {
                        self.session = nil
                        self.fail(e.message)
                    }
                },
                onReply: { [weak self] reply in
                    guard let self, gen == self.generation else { return }
                    guard case .importResult(let r) = reply else {
                        self.session = nil
                        self.fail("Unexpected reply from the daemon.")
                        return
                    }
                    self.session = nil
                    self.phase = .done(r)
                    self.onFindingsChanged?(eid)
                    self.load(eid)
                })
    }

    /// Stops reading (the parser stops at its next batch) and drops the session at the daemon.
    public func cancel() {
        if case .committing = phase { return }
        let old = session
        invalidate()
        if let old { send?({ .importCancel(id: $0, importId: old) }, { _ in }) }
        phase = .idle
        commitError = nil
    }

    // MARK: Other actions

    /// Matches the stored Nmap services against the CVE database again.
    public func rematch(_ engagementID: String) {
        show(engagementID)
        actionError = nil
        actionResult = nil
        perform({ .rematchImports(id: $0, engagementId: engagementID) },
                onError: { [weak self] in self?.actionError = $0.message },
                onReply: { [weak self] in self?.actionDone($0, engagementID) })
    }

    /// Removes everything imported from `tool`.
    public func remove(_ engagementID: String, tool: ImportTool) {
        show(engagementID)
        actionError = nil
        actionResult = nil
        perform({ .removeImport(id: $0, engagementId: engagementID, tool: tool) },
                onError: { [weak self] in self?.actionError = $0.message },
                onReply: { [weak self] in self?.actionDone($0, engagementID) })
    }

    private func actionDone(_ reply: ServerMessage, _ engagementID: String) {
        guard case .importResult(let r) = reply else {
            actionError = "Unexpected reply from the daemon."
            return
        }
        actionResult = r
        onFindingsChanged?(engagementID)
        load(engagementID)
    }

    // MARK: Splitting

    struct OversizedHost: Error { var ip: String }

    /// The encoded size of a batch message.
    private static func size(_ hosts: [ImportHost], importId: UInt64) throws -> Int {
        try ClientMessage.importBatch(id: 0, importId: importId, hosts: hosts).encoded().count
    }

    /// Halves `hosts` until each piece's message is within `batchLimit`. A single host may use up to
    /// `hostLimit`; above that it throws `OversizedHost`.
    static func split(_ hosts: [ImportHost], importId: UInt64, batchLimit: Int, hostLimit: Int) throws -> [[ImportHost]] {
        if hosts.isEmpty { return [] }
        let n = try size(hosts, importId: importId)
        if n <= batchLimit { return [hosts] }
        if hosts.count == 1 {
            if n <= hostLimit { return [hosts] }
            throw OversizedHost(ip: hosts[0].ip)
        }
        let mid = hosts.count / 2
        return try split(Array(hosts[..<mid]), importId: importId, batchLimit: batchLimit, hostLimit: hostLimit)
            + split(Array(hosts[mid...]), importId: importId, batchLimit: batchLimit, hostLimit: hostLimit)
    }

    // MARK: Thread bridge

    /// Runs `work` on the main actor and waits for it; only for the parser's thread, never the main one.
    private nonisolated static func blockingMain<T: Sendable>(_ work: @escaping @MainActor @Sendable () async -> T?) -> T? {
        let box = Box<T?>(nil)
        let done = DispatchSemaphore(value: 0)
        Task { @MainActor in
            box.set(await work())
            done.signal()
        }
        done.wait()
        return box.get() ?? nil
    }
}

private final class Box<T>: @unchecked Sendable {
    private let lock = NSLock()
    private var value: T
    init(_ v: T) { value = v }
    func set(_ v: T) { lock.lock(); value = v; lock.unlock() }
    func get() -> T { lock.lock(); defer { lock.unlock() }; return value }
}

/// Lets the main actor stop the parser's thread without waiting for a batch.
private final class Gate: @unchecked Sendable {
    private let lock = NSLock()
    private var flag = false
    var cancelled: Bool { lock.lock(); defer { lock.unlock() }; return flag }
    func cancel() { lock.lock(); flag = true; lock.unlock() }
}

extension AssessFinding {
    /// "Nmap", "Nessus" or "Nmap, Nessus" when imported results reported this finding; else nil.
    public var sourceLabel: String? { ImportModel.sourceLabel(sources) }
}
