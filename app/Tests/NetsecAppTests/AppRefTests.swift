import Testing
@testable import NetsecKit

@Suite struct AppRefTests {
    private func app(status: SigningStatus, signingId: String?, exePath: String?, name: String = "curl") -> AppRef {
        AppRef(pid: 42, name: name, exePath: exePath, bundlePath: nil,
               signing: Signing(status: status, teamId: nil, signingId: signingId, platformBinary: false),
               details: nil)
    }

    /// Mirrors crates/daemon/src/convert.rs `app_key`.
    @Test func statsKeyMatchesDaemonAppKey() {
        #expect(app(status: .valid, signingId: "com.apple.curl", exePath: "/usr/bin/curl").statsKey == "com.apple.curl")
        #expect(app(status: .adhoc, signingId: "curl-123", exePath: "/usr/bin/curl").statsKey == "/usr/bin/curl")
        #expect(app(status: .valid, signingId: nil, exePath: "/usr/bin/curl").statsKey == "/usr/bin/curl")
        #expect(app(status: .unsigned, signingId: nil, exePath: nil, name: "Unknown").statsKey == "Unknown")
    }
}
