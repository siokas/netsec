// Streaming readers for Nmap XML and Nessus v2 (`.nessus`) files. They turn a file
// into bounded, tool-neutral `ImportHost` records that the import session sends to
// the daemon in batches.
//
// Safety: the file is read through `XMLParser(stream:)`, so memory does not grow with
// its size; external entities are never resolved and a DOCTYPE that declares entities
// stops the parse; text is collected only for the elements the tables below name, and
// only up to a cap; the per-host limits of the protocol are applied here. Free-form
// output (Nessus `plugin_output`, `description`, `see_also`; Nmap script output other
// than `banner`, `http-server-header`, `http-title` and the vulnerability tables) is
// never collected.
//
// The element and attribute names follow the plan's table; they were not checked
// against real files.

import CryptoKit
import Foundation

public struct ImportFileInfo: Sendable, Equatable {
    public var tool: ImportTool
    /// "Nmap 7.95"; nil for Nessus files.
    public var scanner: String?
    public var scanStartedMs: Int64?
    public var scanEndedMs: Int64?
    /// Hosts skipped because they have no IPv4 address.
    public var hostsIPv6: UInt32
}

public enum ImportParseError: Error, Equatable {
    case unreadable, tooLarge, notXML(line: Int), unknownFormat(root: String), cancelled
}

public enum ImportParser {
    public static let maxFileBytes: UInt64 = 512 * 1024 * 1024
    /// Hosts per batch: the protocol's maximum for `import_batch`.
    public static let batchHosts = 512

    /// Streams the file. `onBatch` gets at most `batchHosts` hosts at a time and returns false to stop.
    public static func parse(url: URL, onBatch: ([ImportHost]) -> Bool) throws -> ImportFileInfo {
        try parse(url: url, batchHosts: batchHosts, onBatch: onBatch)
    }

    /// `parse(url:onBatch:)` with another batch size (tests). Nothing is delivered after an
    /// error: hosts still waiting for a full batch when the parse fails are dropped.
    static func parse(url: URL, batchHosts: Int, onBatch: ([ImportHost]) -> Bool) throws -> ImportFileInfo {
        try run(url: url, batchHosts: batchHosts, stopAtRoot: false, onBatch: onBatch)
    }

    /// Reads only up to the root element: the tool, the scanner and, for Nmap, the start time. The
    /// import session needs these before the first batch; the end time, the Nessus times and the
    /// IPv6 count are only known after a full pass, so they are nil/0 here.
    public static func peek(url: URL) throws -> ImportFileInfo {
        try run(url: url, batchHosts: batchHosts, stopAtRoot: true, onBatch: { _ in true })
    }

    private static func run(url: URL, batchHosts: Int, stopAtRoot: Bool,
                            onBatch: ([ImportHost]) -> Bool) throws -> ImportFileInfo {
        let url = url.resolvingSymlinksInPath()
        guard let values = try? url.resourceValues(forKeys: [.isRegularFileKey, .fileSizeKey]),
              values.isRegularFile == true, let size = values.fileSize, size >= 0 else {
            throw ImportParseError.unreadable
        }
        guard UInt64(size) <= maxFileBytes else { throw ImportParseError.tooLarge }
        guard let stream = InputStream(url: url) else { throw ImportParseError.unreadable }

        return try withoutActuallyEscaping(onBatch) { deliver in
            let reader = Reader(batchHosts: Swift.max(1, batchHosts), deliver: deliver)
            let parser = XMLParser(stream: stream)
            parser.shouldResolveExternalEntities = false
            parser.shouldProcessNamespaces = false
            parser.shouldReportNamespacePrefixes = false
            parser.delegate = reader
            reader.parser = parser
            reader.stopAtRoot = stopAtRoot
            let ok = parser.parse()
            parser.delegate = nil
            if let failure = reader.failure { throw failure }
            if reader.stoppedAtRoot, let tool = reader.tool {
                return ImportFileInfo(tool: tool, scanner: reader.scanner, scanStartedMs: reader.startedMs,
                                      scanEndedMs: nil, hostsIPv6: 0)
            }
            if stream.streamStatus == .error { throw ImportParseError.unreadable }
            guard ok, let tool = reader.tool else { throw ImportParseError.notXML(line: parser.lineNumber) }
            if !reader.pending.isEmpty, !deliver(reader.pending) { throw ImportParseError.cancelled }
            return ImportFileInfo(tool: tool, scanner: reader.scanner, scanStartedMs: reader.startedMs,
                                  scanEndedMs: reader.endedMs, hostsIPv6: reader.ipv6)
        }
    }

    /// SHA-256 of the file, lower-case hex, read in 1 MiB pieces.
    public static func sha256(url: URL) throws -> String {
        guard let handle = try? FileHandle(forReadingFrom: url) else { throw ImportParseError.unreadable }
        defer { try? handle.close() }
        var hash = SHA256()
        while true {
            let chunk: Data?
            do { chunk = try handle.read(upToCount: 1 << 20) } catch { throw ImportParseError.unreadable }
            guard let chunk, !chunk.isEmpty else { break }
            hash.update(data: chunk)
        }
        return hash.finalize().map { String(format: "%02x", $0) }.joined()
    }

    /// Printable ASCII only: tabs and line breaks become one space, runs of spaces one
    /// space, other characters are dropped; trimmed and cut to `max` bytes.
    public static func clean(_ s: String, max: Int) -> String {
        guard max > 0 else { return "" }
        var out: [UInt8] = []
        out.reserveCapacity(Swift.min(max, s.utf8.count))
        var space = false
        for b in s.utf8 {
            if b == 0x20 || b == 0x09 || b == 0x0A || b == 0x0D {
                space = !out.isEmpty
                continue
            }
            guard (0x21...0x7E).contains(b) else { continue }
            if space {
                if out.count + 2 > max { break }
                out.append(0x20)
                space = false
            }
            if out.count + 1 > max { break }
            out.append(b)
        }
        return String(decoding: out, as: UTF8.self)
    }

    // MARK: Field rules shared by both readers (the daemon's validation)

    static func isDottedIPv4(_ s: String) -> Bool {
        let parts = s.split(separator: ".", omittingEmptySubsequences: false)
        return parts.count == 4 && parts.allSatisfy { p in
            !p.isEmpty && p.count <= 3 && p.allSatisfy(\.isASCII) && p.allSatisfy(\.isNumber)
                && (p == "0" || p.first != "0") && (Int(p) ?? 256) <= 255
        }
    }

    static func validMAC(_ s: String) -> Bool {
        let b = Array(s.utf8)
        return b.count == 17 && b.enumerated().allSatisfy { i, c in
            i % 3 == 2 ? c == UInt8(ascii: ":") : ((0x30...0x39).contains(c) || (0x61...0x66).contains(c))
        }
    }

    static func validHostName(_ s: String) -> Bool {
        !s.isEmpty && s.utf8.count <= 253 && !s.hasPrefix(".")
            && s.utf8.allSatisfy { c in
                (0x30...0x39).contains(c) || (0x41...0x5A).contains(c) || (0x61...0x7A).contains(c)
                    || c == UInt8(ascii: "-") || c == UInt8(ascii: ".") || c == UInt8(ascii: "_")
            }
    }

    /// `CVE-` + 4 digits + `-` + 4 to 7 digits.
    static func validCVE(_ s: String) -> Bool {
        let b = Array(s.utf8)
        let digit: (UInt8) -> Bool = { (0x30...0x39).contains($0) }
        return s.hasPrefix("CVE-") && (13...16).contains(b.count)
            && b[4..<8].allSatisfy(digit) && b[8] == UInt8(ascii: "-") && b[9...].allSatisfy(digit)
    }

    /// A finding's `ref`: lower case, `a-z 0-9 -`, at most 64 characters; nil when nothing is left.
    static func ref(_ s: String) -> String? {
        var out: [UInt8] = []
        for c in s.lowercased().utf8 {
            if out.count == 64 { break }
            if (0x30...0x39).contains(c) || (0x61...0x7A).contains(c) || c == UInt8(ascii: "-") {
                out.append(c)
            } else if (0x21...0x7E).contains(c) {
                out.append(UInt8(ascii: "-"))
            }
        }
        let r = String(decoding: out, as: UTF8.self)
        return r.contains(where: { $0 != "-" }) ? r : nil
    }

    /// Seconds since 1970 as text → milliseconds; nil when not a sane number.
    static func millis(_ s: String?) -> Int64? {
        guard let s, let secs = Int64(s.trimmingCharacters(in: .whitespaces)),
              secs >= 0, secs <= Int64.max / 1000 else { return nil }
        return secs * 1000
    }

    /// Per-host and per-finding limits of the protocol.
    static let maxNames = 8
    static let maxPorts = 1024
    static let maxFindings = 2000
    static let maxCPEs = 8
    static let maxCVEs = 100
}

// MARK: - The reader

private enum Target {
    case cpe, vulnTitle, vulnState, vulnId, tag(String), cve, cvss3, cvss2, synopsis, solution

    /// Cap of the cleaned value in bytes.
    var cap: Int {
        switch self {
        case .cpe: 128
        case .vulnTitle, .tag: 256
        case .vulnState, .vulnId, .cve, .cvss3, .cvss2: 64
        case .synopsis, .solution: 1024
        }
    }
}

private final class HostBuilder {
    var up = false
    var ip: String?
    var mac: String?
    var sawIPv6 = false
    var names: [String] = []
    var ports: [ImportPort] = []
    var findings: [ImportFinding] = []

    func addName(_ raw: String) {
        let n = ImportParser.clean(raw, max: 253)
        guard names.count < ImportParser.maxNames, ImportParser.validHostName(n), !names.contains(n) else { return }
        names.append(n)
    }

    func addFinding(_ f: ImportFinding) {
        if findings.count < ImportParser.maxFindings { findings.append(f) }
    }
}

private final class NmapPort {
    var port: UInt16?
    var proto: ImportProto?
    var open = false
    var service = ""
    var product: String?
    var version: String?
    var cpes: [String] = []
    var banner: String?
    var httpServer: String?
    var httpTitle: String?
}

private final class NmapScript {
    let id: String
    let onPort: Bool
    var tableDepth = 0
    var vuln: NmapVuln?
    var inIds = false
    init(id: String, onPort: Bool) { self.id = id; self.onPort = onPort }
}

private final class NmapVuln {
    var title = ""
    var state = ""
    var cves: [String] = []
    init(key: String?) { if let key, ImportParser.validCVE(key) { cves.append(key) } }
}

private final class NessusItem {
    var port: UInt16?
    var proto: ImportProto?
    var ref: String?
    var title: String
    var severity: Severity?
    var skip: Bool
    var cvss3: Float?
    var cvss2: Float?
    var cves: [String] = []
    var synopsis: String?
    var solution: String?

    init(_ a: [String: String]) {
        let proto = a["protocol"].flatMap { ImportProto(rawValue: $0.lowercased()) }
        if let p = a["port"].flatMap({ Int($0) }), (1...65535).contains(p), let proto {
            port = UInt16(p); self.proto = proto
        }
        ref = a["pluginID"].flatMap(ImportParser.ref)
        title = ImportParser.clean(a["pluginName"] ?? "", max: 256)
        severity = switch a["severity"] {
        case "1": .low
        case "2": .medium
        case "3": .high
        case "4": .critical
        default: nil
        }
        skip = a["pluginFamily"]?.contains("Compliance") ?? false
    }
}

/// One `XMLParserDelegate` for both formats: the root element picks the state machine.
/// Used only on the thread that calls `parse`, and only for the length of that call.
private final class Reader: NSObject, XMLParserDelegate {
    let batchHosts: Int
    let deliver: ([ImportHost]) -> Bool
    weak var parser: XMLParser?

    var failure: ImportParseError?
    var tool: ImportTool?
    var scanner: String?
    var startedMs: Int64?
    var endedMs: Int64?
    var ipv6: UInt32 = 0
    var stopAtRoot = false
    var stoppedAtRoot = false
    var pending: [ImportHost] = []

    private var stack: [String] = []
    private var target: Target?
    private var targetDepth = 0
    private var text: [UInt8] = []

    private var host: HostBuilder?
    private var port: NmapPort?
    private var script: NmapScript?
    private var item: NessusItem?
    private var hostStartMs: Int64?
    private var hostEndMs: Int64?

    private static let maxDepth = 256
    private static let nessusTags: Set<String> = [
        "host-ip", "mac-address", "host-fqdn", "netbios-name", "HOST_START_TIMESTAMP", "HOST_END_TIMESTAMP",
    ]

    init(batchHosts: Int, deliver: @escaping ([ImportHost]) -> Bool) {
        self.batchHosts = batchHosts
        self.deliver = deliver
    }

    // MARK: Plumbing

    private func fail(_ e: ImportParseError) {
        if failure == nil { failure = e }
        parser?.abortParsing()
    }

    private func notXML(_ p: XMLParser) { fail(.notXML(line: p.lineNumber)) }

    private func emit(_ h: HostBuilder) {
        guard h.up || tool == .nessus else { return }
        guard let ip = h.ip else {
            if h.sawIPv6, ipv6 < .max { ipv6 += 1 }
            return
        }
        pending.append(ImportHost(ip: ip, mac: h.mac, names: h.names, ports: h.ports, findings: h.findings))
        guard pending.count >= batchHosts else { return }
        let batch = pending
        pending = []
        if !deliver(batch) { fail(.cancelled) }
    }

    private func begin(_ t: Target) {
        target = t
        targetDepth = stack.count
        text.removeAll(keepingCapacity: true)
    }

    /// Room for whitespace and characters `clean` drops, still bounded.
    private func append(_ bytes: some Collection<UInt8>) {
        guard let target, stack.count == targetDepth else { return }
        let room = target.cap * 4 - text.count
        if room > 0 { text.append(contentsOf: bytes.prefix(room)) }
    }

    // MARK: XMLParserDelegate

    func parser(_ parser: XMLParser, didStartElement name: String, namespaceURI: String?,
                qualifiedName: String?, attributes a: [String: String] = [:]) {
        guard failure == nil else { return }
        let parent = stack.last
        stack.append(name)
        if stack.count > Self.maxDepth { return notXML(parser) }
        guard let parent else { return root(name, a) }
        switch tool {
        case .nmap: nmapStart(name, parent, a)
        case .nessus: nessusStart(name, parent, a)
        case nil: break
        }
    }

    func parser(_ parser: XMLParser, didEndElement name: String, namespaceURI: String?, qualifiedName: String?) {
        guard failure == nil else { return }
        if let t = target, stack.count == targetDepth {
            target = nil
            let value = ImportParser.clean(String(decoding: text, as: UTF8.self), max: t.cap)
            text.removeAll(keepingCapacity: true)
            finishText(t, value)
        }
        stack.removeLast()
        switch tool {
        case .nmap: nmapEnd(name)
        case .nessus: nessusEnd(name)
        case nil: break
        }
    }

    func parser(_ parser: XMLParser, foundCharacters string: String) {
        guard failure == nil, target != nil else { return }
        append(string.utf8)
    }

    func parser(_ parser: XMLParser, foundCDATA CDATABlock: Data) {
        guard failure == nil, target != nil else { return }
        append(CDATABlock)
    }

    func parser(_ parser: XMLParser, foundInternalEntityDeclarationWithName name: String, value: String?) {
        notXML(parser)
    }

    func parser(_ parser: XMLParser, foundExternalEntityDeclarationWithName name: String,
                publicID: String?, systemID: String?) {
        notXML(parser)
    }

    func parser(_ parser: XMLParser, foundUnparsedEntityDeclarationWithName name: String,
                publicID: String?, systemID: String?, notationName: String?) {
        notXML(parser)
    }

    func parser(_ parser: XMLParser, resolveExternalEntityName name: String, systemID: String?) -> Data? {
        notXML(parser)
        return nil
    }

    func parser(_ parser: XMLParser, parseErrorOccurred parseError: any Error) {
        if failure == nil, !stoppedAtRoot { failure = .notXML(line: parser.lineNumber) }
    }

    func parser(_ parser: XMLParser, validationErrorOccurred validationError: any Error) {
        if failure == nil { failure = .notXML(line: parser.lineNumber) }
    }

    // MARK: Root

    private func root(_ name: String, _ a: [String: String]) {
        switch name {
        case "nmaprun":
            tool = .nmap
            let v = ImportParser.clean(a["version"] ?? "", max: 59)
            scanner = v.isEmpty ? nil : "Nmap \(v)"
            startedMs = ImportParser.millis(a["start"])
        case "NessusClientData_v2":
            tool = .nessus
        default:
            fail(.unknownFormat(root: ImportParser.clean(name, max: 64)))
            return
        }
        if stopAtRoot {
            stoppedAtRoot = true
            parser?.abortParsing()
        }
    }

    // MARK: Nmap

    private func nmapStart(_ name: String, _ parent: String, _ a: [String: String]) {
        if name == "finished", parent == "runstats" {
            endedMs = ImportParser.millis(a["time"])
            return
        }
        if name == "host", parent == "nmaprun" {
            host = HostBuilder()
            return
        }
        guard let host else { return }
        switch (name, parent) {
        case ("status", "host"):
            host.up = a["state"] == "up"
        case ("address", "host"):
            let addr = a["addr"] ?? ""
            switch a["addrtype"] {
            case "ipv4": if host.ip == nil, ImportParser.isDottedIPv4(addr) { host.ip = addr }
            case "mac": if ImportParser.validMAC(addr.lowercased()) { host.mac = addr.lowercased() }
            case "ipv6": host.sawIPv6 = true
            default: break
            }
        case ("hostname", "hostnames"):
            host.addName(a["name"] ?? "")
        case ("port", "ports"):
            let p = NmapPort()
            if let n = a["portid"].flatMap({ Int($0) }), (1...65535).contains(n) { p.port = UInt16(n) }
            p.proto = a["protocol"].flatMap { ImportProto(rawValue: $0) }
            port = p
        case ("state", "port"):
            port?.open = a["state"] == "open"
        case ("service", "port"):
            guard let port else { return }
            let svc = a["name"] ?? ""
            port.service = ImportParser.clean(svc == "http" && a["tunnel"] == "ssl" ? "https" : svc, max: 32)
            port.product = nonEmpty(ImportParser.clean(a["product"] ?? "", max: 128))
            port.version = nonEmpty(ImportParser.clean(a["version"] ?? "", max: 128))
        case ("cpe", "service"):
            if port != nil { begin(.cpe) }
        case ("script", "port"), ("script", "hostscript"):
            let id = a["id"] ?? ""
            script = NmapScript(id: id, onPort: parent == "port")
            guard parent == "port", let port else { return }
            // Only these three single values are read from a script's `output`.
            switch id {
            case "banner": port.banner = nonEmpty(ImportParser.clean(a["output"] ?? "", max: 1024))
            case "http-server-header": port.httpServer = nonEmpty(ImportParser.clean(a["output"] ?? "", max: 256))
            case "http-title": port.httpTitle = nonEmpty(ImportParser.clean(a["output"] ?? "", max: 256))
            default: break
            }
        case ("table", _):
            guard let script else { return }
            script.tableDepth += 1
            if script.tableDepth == 1, parent == "script" {
                script.vuln = NmapVuln(key: a["key"])
            } else if script.tableDepth == 2, script.vuln != nil, a["key"] == "ids" {
                script.inIds = true
            }
        case ("elem", "table"):
            guard let script, script.vuln != nil else { return }
            if script.tableDepth == 1 {
                switch a["key"] {
                case "title": begin(.vulnTitle)
                case "state": begin(.vulnState)
                default: break
                }
            } else if script.tableDepth == 2, script.inIds {
                begin(.vulnId)
            }
        default:
            break
        }
    }

    private func nmapEnd(_ name: String) {
        switch name {
        case "table":
            guard let script, script.tableDepth > 0 else { return }
            if script.tableDepth == 2 { script.inIds = false }
            if script.tableDepth == 1, let vuln = script.vuln {
                script.vuln = nil
                nmapFinding(script, vuln)
            }
            script.tableDepth -= 1
        case "script":
            script = nil
        case "port":
            if let port, let host, stack.last == "ports" { finishPort(port, host) }
            port = nil
        case "host":
            guard stack.count == 1, let h = host else { return }
            host = nil
            port = nil
            script = nil
            emit(h)
        default:
            break
        }
    }

    private func finishPort(_ p: NmapPort, _ host: HostBuilder) {
        guard p.open, let number = p.port, let proto = p.proto, host.ports.count < ImportParser.maxPorts else { return }
        host.ports.append(ImportPort(port: number, proto: proto, service: p.service, product: p.product,
                                     version: p.version, cpes: p.cpes, banner: p.banner,
                                     httpServer: p.httpServer, httpTitle: p.httpTitle))
    }

    private func nmapFinding(_ s: NmapScript, _ v: NmapVuln) {
        let confidence: AssessConfidence
        switch v.state {
        case "VULNERABLE", "VULNERABLE (Exploitable)": confidence = .likely
        case "LIKELY VULNERABLE": confidence = .potential
        default: return
        }
        guard let host, let ref = ImportParser.ref(s.id) else { return }
        let onPort = s.onPort ? port : nil
        let number = onPort?.port
        host.addFinding(ImportFinding(
            port: number, proto: number == nil ? nil : onPort?.proto, ref: ref,
            title: v.title.isEmpty ? ref : v.title, severity: .medium, confidence: confidence, cves: v.cves))
    }

    // MARK: Nessus

    private func nessusStart(_ name: String, _ parent: String, _ a: [String: String]) {
        if name == "ReportHost", parent == "Report" {
            host = HostBuilder()
            return
        }
        guard host != nil else { return }
        switch (name, parent) {
        case ("tag", "HostProperties"):
            if let n = a["name"], Self.nessusTags.contains(n) { begin(.tag(n)) }
        case ("ReportItem", "ReportHost"):
            item = NessusItem(a)
        case (_, "ReportItem"):
            guard let item else { return }
            switch name {
            case "cve": begin(.cve)
            case "cvss3_base_score": begin(.cvss3)
            case "cvss_base_score": begin(.cvss2)
            case "synopsis": begin(.synopsis)
            case "solution": begin(.solution)
            case "compliance": item.skip = true
            default: if name.hasPrefix("cm:compliance") { item.skip = true }
            }
        default:
            break
        }
    }

    private func nessusEnd(_ name: String) {
        switch name {
        case "ReportItem":
            if let item, let host, stack.last == "ReportHost" { finishItem(item, host) }
            item = nil
        case "ReportHost":
            guard let h = host, stack.last == "Report" else { return }
            host = nil
            item = nil
            if let s = hostStartMs { startedMs = Swift.min(startedMs ?? s, s) }
            if let e = hostEndMs { endedMs = Swift.max(endedMs ?? e, e) }
            hostStartMs = nil
            hostEndMs = nil
            emit(h)
        default:
            break
        }
    }

    private func finishItem(_ i: NessusItem, _ host: HostBuilder) {
        guard !i.skip, let severity = i.severity, let ref = i.ref else { return }
        let cvss = (i.cvss3 ?? i.cvss2).flatMap { (0...10).contains($0) ? $0 : nil }
        host.addFinding(ImportFinding(
            port: i.port, proto: i.proto, ref: ref, title: i.title.isEmpty ? "Nessus plugin \(ref)" : i.title,
            severity: severity, confidence: .likely, cvss: cvss, cves: i.cves,
            synopsis: i.synopsis, solution: i.solution))
    }

    // MARK: Collected text

    private func finishText(_ t: Target, _ value: String) {
        switch t {
        case .cpe:
            if let port, !value.isEmpty, port.cpes.count < ImportParser.maxCPEs, !port.cpes.contains(value) {
                port.cpes.append(value)
            }
        case .vulnTitle: script?.vuln?.title = value
        case .vulnState: script?.vuln?.state = value
        case .vulnId:
            guard let vuln = script?.vuln, value.hasPrefix("CVE:") else { return }
            addCVE(String(value.dropFirst(4)), to: &vuln.cves)
        case .tag(let name): nessusTag(name, value)
        case .cve:
            if let item { addCVE(value, to: &item.cves) }
        case .cvss3: item?.cvss3 = Float(value)
        case .cvss2: item?.cvss2 = Float(value)
        case .synopsis: item?.synopsis = nonEmpty(value)
        case .solution: item?.solution = nonEmpty(value)
        }
    }

    private func addCVE(_ id: String, to list: inout [String]) {
        if list.count < ImportParser.maxCVEs, ImportParser.validCVE(id), !list.contains(id) { list.append(id) }
    }

    private func nessusTag(_ name: String, _ value: String) {
        guard let host else { return }
        switch name {
        case "host-ip":
            if ImportParser.isDottedIPv4(value) { host.ip = value } else if value.contains(":") { host.sawIPv6 = true }
        case "mac-address":
            // `clean` joins the lines with spaces; the first address is the first word.
            let first = value.split(separator: " ").first.map { $0.lowercased() } ?? ""
            if ImportParser.validMAC(first) { host.mac = first }
        case "host-fqdn", "netbios-name":
            host.addName(value)
        case "HOST_START_TIMESTAMP": hostStartMs = ImportParser.millis(value)
        case "HOST_END_TIMESTAMP": hostEndMs = ImportParser.millis(value)
        default: break
        }
    }

    private func nonEmpty(_ s: String) -> String? { s.isEmpty ? nil : s }
}
