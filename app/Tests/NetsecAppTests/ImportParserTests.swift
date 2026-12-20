// The Nmap and Nessus readers, on hand-written synthetic files (Fixtures/) and on
// files generated here (sizes, counts, hostile shapes).

import Foundation
import Testing
@testable import NetsecKit

private func fixtureURL(_ name: String) throws -> URL {
    let parts = name.split(separator: ".", maxSplits: 1).map(String.init)
    return try #require(Bundle.module.url(forResource: parts[0], withExtension: parts[1], subdirectory: "Fixtures"))
}

/// Writes `text` to a new file in a fresh temporary directory.
private func tempFile(_ text: String, ext: String = "xml") throws -> URL {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent("netsec-import-\(UUID().uuidString)")
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    let url = dir.appendingPathComponent("scan.\(ext)")
    try Data(text.utf8).write(to: url)
    return url
}

/// Parses `url`, collecting every batch.
private func parseAll(_ url: URL, batchHosts: Int = ImportParser.batchHosts) throws -> (ImportFileInfo, [[ImportHost]]) {
    var batches: [[ImportHost]] = []
    let info = try ImportParser.parse(url: url, batchHosts: batchHosts) { batches.append($0); return true }
    return (info, batches)
}

/// Runs `body` and returns the `ImportParseError` it threw, nil when it did not throw one.
private func parseError(_ body: () throws -> Void) -> ImportParseError? {
    do { try body(); return nil } catch let e as ImportParseError { return e } catch { return nil }
}

private func json(_ hosts: [ImportHost]) throws -> String {
    String(decoding: try JSONEncoder().encode(hosts), as: UTF8.self)
}

private func nmapHost(_ i: Int) -> String {
    """
    <host><status state="up"/><address addr="10.0.\(i / 256).\(i % 256)" addrtype="ipv4"/>\
    <ports><port protocol="tcp" portid="22"><state state="open"/><service name="ssh"/></port></ports></host>

    """
}

@Suite("ImportParser")
struct ImportParserTests {
    @Test func nmapSmall() throws {
        let (info, batches) = try parseAll(try fixtureURL("nmap_small.xml"))
        let hosts = batches.flatMap { $0 }
        #expect(info.tool == .nmap); #expect(info.hostsIPv6 == 1); #expect(hosts.count == 2)
        #expect(info.scanner == "Nmap 7.95")
        #expect(info.scanStartedMs == 1_765_820_000_000 && info.scanEndedMs == 1_765_820_300_000)
        #expect(hosts[0].ip == "192.168.1.1" && hosts[0].mac == "aa:bb:cc:dd:ee:01")
        #expect(hosts[0].names == ["router.lan"])
        #expect(hosts[0].ports.map(\.port) == [22, 443]); #expect(hosts[0].ports[1].service == "https")
        #expect(hosts[0].ports[0].cpes == ["cpe:/a:openbsd:openssh:8.9"]); #expect(hosts[0].ports[1].httpTitle == "Router")
        #expect(hosts[0].ports[0].service == "ssh" && hosts[0].ports[0].product == "OpenSSH")
        #expect(hosts[0].ports[0].version == "8.9" && hosts[0].ports[0].proto == .tcp)
        #expect(hosts[0].ports[1].httpServer == "lighttpd/1.4.59")
        #expect(hosts[1].mac == nil && hosts[1].ports.first?.banner == "220 Example FTP server ready")
    }

    @Test func nmapVulnScript() throws {
        let (_, batches) = try parseAll(try fixtureURL("nmap_small.xml"))
        let f = try #require(batches.flatMap { $0 }[1].findings.first { $0.ref == "smb-vuln-ms17-010" })
        #expect(f.confidence == .likely && f.severity == .medium)
        #expect(f.cves == ["CVE-2017-0143"])
        #expect(f.title == "SMBv1 remote code execution (synthetic test text)")
        #expect(f.port == nil && f.proto == nil)
        let likely = try #require(batches.flatMap { $0 }[1].findings.first { $0.ref == "ssl-example-likely" })
        #expect(likely.confidence == .potential && likely.port == 8443 && likely.proto == .tcp)
        #expect(likely.cves == ["CVE-2014-3566"])
    }

    @Test func nmapNotVulnerableIsSkipped() throws {
        let (_, batches) = try parseAll(try fixtureURL("nmap_small.xml"))
        let hosts = batches.flatMap { $0 }
        #expect(!hosts.flatMap(\.findings).contains { $0.ref == "smb-vuln-example" })
        #expect(hosts[1].findings.count == 2)
        #expect(hosts[0].findings.isEmpty)
    }

    @Test func nessusSmall() throws {
        let (info, batches) = try parseAll(try fixtureURL("nessus_small.nessus"))
        let hosts = batches.flatMap { $0 }
        #expect(info.tool == .nessus && info.scanner == nil && info.hostsIPv6 == 0)
        #expect(info.scanStartedMs == 1_765_820_000_000 && info.scanEndedMs == 1_765_823_000_000)
        #expect(hosts.count == 1 && hosts[0].ip == "192.168.1.40")
        #expect(hosts[0].names == ["nas.example.lan", "NAS01"])
        #expect(hosts[0].findings.count == 2); #expect(hosts[0].findings[1].severity == .critical)
        #expect(hosts[0].findings[1].cves.count == 3); #expect(hosts[0].findings[1].cvss == 9.8)
        #expect(hosts[0].findings[1].ref == "97833"); #expect(hosts[0].mac == "aa:bb:cc:dd:ee:01")
        let medium = hosts[0].findings[0]
        #expect(medium.severity == .medium && medium.confidence == .likely && medium.cvss == 6.4)
        #expect(medium.port == 443 && medium.proto == .tcp && medium.title == "Synthetic certificate problem")
        #expect(medium.synopsis == "The certificate cannot be trusted (synthetic).")
        #expect(medium.solution == "Install a certificate from a trusted authority (synthetic).")
        #expect(hosts[0].ports.isEmpty)
    }

    @Test func pluginOutputIsNeverRead() throws {
        let url = try fixtureURL("nessus_secret.nessus")
        #expect(try String(contentsOf: url, encoding: .utf8).contains("hunter2"))
        let (_, batches) = try parseAll(url)
        let hosts = batches.flatMap { $0 }
        #expect(hosts.first?.findings.count == 1)
        #expect(!(try json(hosts)).contains("hunter2"))
    }

    @Test func otherScriptOutputIsNeverRead() throws {
        let url = try fixtureURL("nmap_secret.xml")
        #expect(try String(contentsOf: url, encoding: .utf8).contains("hunter2"))
        let (_, batches) = try parseAll(url)
        let hosts = batches.flatMap { $0 }
        #expect(hosts.first?.findings.map(\.ref) == ["http-vuln-example"])
        #expect(!(try json(hosts)).contains("hunter2"))
    }

    @Test func rejectsOtherRoot() throws {
        let url = try tempFile("<html><body><host/></body></html>")
        #expect(parseError { _ = try parseAll(url) } == .unknownFormat(root: "html"))
    }

    @Test func truncatedFileThrows() throws {
        var delivered: [String] = []
        let error = parseError {
            _ = try ImportParser.parse(url: try fixtureURL("truncated.nessus"), batchHosts: 1) { batch in
                delivered += batch.map(\.ip); return true
            }
        }
        guard case .notXML = error else { Issue.record("expected notXML, got \(String(describing: error))"); return }
        #expect(delivered == ["192.168.1.81", "192.168.1.82"])
        // With the default batch size the two finished hosts are still pending: nothing is delivered.
        var count = 0
        let again = parseError { _ = try ImportParser.parse(url: try fixtureURL("truncated.nessus")) { count += $0.count; return true } }
        guard case .notXML = again else { Issue.record("expected notXML"); return }
        #expect(count == 0)
    }

    @Test func entityBombIsNotExpanded() throws {
        var count = 0
        let start = Date()
        let error = parseError { _ = try ImportParser.parse(url: try fixtureURL("entity_bomb.xml")) { count += $0.count; return true } }
        guard case .notXML(let line) = error else { Issue.record("expected notXML, got \(String(describing: error))"); return }
        #expect(line < 12)   // stopped inside the DOCTYPE, before the root element on line 12
        #expect(count == 0)
        #expect(Date().timeIntervalSince(start) < 2)
    }

    @Test func oversizedTextIsCut() throws {
        let big = String(repeating: "abcdefgh", count: 128 * 1024)   // 1 MiB
        let url = try tempFile("""
            <NessusClientData_v2><Report><ReportHost name="10.0.0.1"><HostProperties>\
            <tag name="host-ip">10.0.0.1</tag></HostProperties>\
            <ReportItem port="80" protocol="tcp" severity="2" pluginID="1" pluginName="\(big)">\
            <synopsis>\(big)</synopsis><solution>é\(big)</solution></ReportItem></ReportHost></Report></NessusClientData_v2>
            """, ext: "nessus")
        let (_, batches) = try parseAll(url)
        let f = try #require(batches.first?.first?.findings.first)
        #expect(f.synopsis?.utf8.count == 1024)
        #expect(f.solution?.utf8.count == 1024 && f.solution?.hasPrefix("abcd") == true)
        #expect(f.title.utf8.count == 256)
    }

    @Test func ipv6HostIsCounted() throws {
        let nmap = try tempFile("""
            <nmaprun version="7.95"><host><status state="up"/><address addr="2001:db8::1" addrtype="ipv6"/></host>\
            <host><status state="down"/><address addr="2001:db8::2" addrtype="ipv6"/></host></nmaprun>
            """)
        let (info, batches) = try parseAll(nmap)
        #expect(info.hostsIPv6 == 1 && batches.flatMap { $0 }.isEmpty)
        let nessus = try tempFile("""
            <NessusClientData_v2><Report><ReportHost name="2001:db8::3"><HostProperties>\
            <tag name="host-ip">2001:db8::3</tag></HostProperties>\
            <ReportItem port="22" protocol="tcp" severity="2" pluginID="5" pluginName="x"/></ReportHost>\
            <ReportHost name="10.0.0.9"><HostProperties><tag name="host-ip">10.0.0.9</tag></HostProperties></ReportHost>\
            </Report></NessusClientData_v2>
            """, ext: "nessus")
        let (info2, batches2) = try parseAll(nessus)
        #expect(info2.hostsIPv6 == 1 && batches2.flatMap { $0 }.map(\.ip) == ["10.0.0.9"])
    }

    @Test func stopsWhenOnBatchReturnsFalse() throws {
        let url = try tempFile("<nmaprun version=\"7.95\">" + (0..<150).map(nmapHost).joined() + "</nmaprun>")
        var calls = 0
        let error = parseError { _ = try ImportParser.parse(url: url) { _ in calls += 1; return false } }
        #expect(error == .cancelled)
        #expect(calls == 1)
    }

    @Test func batchesOf64() throws {
        let url = try tempFile("<nmaprun version=\"7.95\">" + (0..<150).map(nmapHost).joined() + "</nmaprun>")
        let (_, batches) = try parseAll(url, batchHosts: 64)
        #expect(batches.map(\.count) == [64, 64, 22])
        #expect(batches[2].last?.ip == "10.0.0.149")
    }

    @Test func defaultBatchIsTheProtocolMaximum() throws {
        #expect(ImportParser.batchHosts == 512)
        let url = try tempFile("<nmaprun version=\"7.95\">" + (0..<600).map(nmapHost).joined() + "</nmaprun>")
        let (_, batches) = try parseAll(url)
        #expect(batches.map(\.count) == [512, 88])
    }

    @Test func sha256OfFixture() throws {
        #expect(try ImportParser.sha256(url: try fixtureURL("nessus_small.nessus")) == nessusSmallSha256)
        let empty = try tempFile("")
        #expect(try ImportParser.sha256(url: empty) == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
        #expect(throws: ImportParseError.unreadable) {
            try ImportParser.sha256(url: URL(fileURLWithPath: "/nonexistent/scan.nessus"))
        }
    }

    @Test func unreadableAndEmptyFiles() throws {
        #expect(parseError { _ = try parseAll(URL(fileURLWithPath: "/nonexistent/scan.xml")) } == .unreadable)
        let empty = try tempFile("")
        guard case .notXML = parseError({ _ = try parseAll(empty) }) else { Issue.record("expected notXML"); return }
    }

    @Test func perHostCapsAreApplied() throws {
        let ports = (1...1100).map {
            "<port protocol=\"tcp\" portid=\"\($0)\"><state state=\"open\"/><service name=\"x\"/></port>"
        }.joined()
        let names = (0..<12).map { "<hostname name=\"h\($0).lan\"/>" }.joined()
        let url = try tempFile("""
            <nmaprun version="7.95"><host><status state="up"/><address addr="10.0.0.1" addrtype="ipv4"/>\
            <hostnames>\(names)<hostname name="bad name!"/></hostnames><ports>\(ports)</ports></host></nmaprun>
            """)
        let host = try #require(try parseAll(url).1.first?.first)
        #expect(host.ports.count == 1024 && host.names.count == 8)
        let cves = (0..<150).map { "<cve>CVE-2020-\(10000 + $0)</cve>" }.joined()
        let items = (0..<2100).map {
            "<ReportItem port=\"0\" protocol=\"tcp\" severity=\"1\" pluginID=\"\($0)\" pluginName=\"p\">\($0 == 0 ? cves + "<cve>bogus</cve>" : "")</ReportItem>"
        }.joined()
        let nessus = try tempFile("""
            <NessusClientData_v2><Report><ReportHost name="h"><HostProperties><tag name="host-ip">10.0.0.2</tag>\
            </HostProperties>\(items)</ReportHost></Report></NessusClientData_v2>
            """, ext: "nessus")
        let h2 = try #require(try parseAll(nessus).1.first?.first)
        #expect(h2.findings.count == 2000 && h2.findings[0].cves.count == 100)
        #expect(h2.findings[0].port == nil && h2.findings[0].proto == nil)
    }

    @Test func cleanKeepsPrintableASCIIWithinTheByteLimit() {
        #expect(ImportParser.clean("  a\tb\nc\u{7}d é ", max: 64) == "a b cd")
        #expect(ImportParser.clean("abcdef", max: 3) == "abc")
        #expect(ImportParser.clean("\u{202E}x", max: 8) == "x")
    }

    @Test func peekReadsOnlyTheRoot() throws {
        let nmap = try tempFile("<nmaprun version=\"7.95\" start=\"1700000000\"><host>")
        let head = try ImportParser.peek(url: nmap)
        #expect(head.tool == .nmap && head.scanner == "Nmap 7.95" && head.scanStartedMs == 1_700_000_000_000)
        #expect(try ImportParser.peek(url: tempFile("<NessusClientData_v2>", ext: "nessus")).tool == .nessus)
        #expect(parseError { _ = try ImportParser.peek(url: tempFile("<html/>")) } == .unknownFormat(root: "html"))
    }
}

/// `shasum -a 256 app/Tests/NetsecAppTests/Fixtures/nessus_small.nessus`
private let nessusSmallSha256 = "6d35967c8b25d60f540d1c219b9d1aa2ef67c6b219d2e3ad47bc00f4f2a02291"
