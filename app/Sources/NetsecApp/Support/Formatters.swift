import AppKit
import NetsecKit
import SwiftUI

enum Fmt {
    static func bytes(_ n: UInt64) -> String {
        ByteCountFormatter.string(fromByteCount: Int64(clamping: n), countStyle: .binary)
    }

    static func rate(_ bytesPerSecond: Double) -> String {
        ByteCountFormatter.string(fromByteCount: Int64(bytesPerSecond), countStyle: .binary) + "/s"
    }

    static func duration(ms: Int64) -> String {
        let s = max(0, ms / 1000)
        if s < 60 { return "\(s)s" }
        if s < 3600 { return "\(s / 60)m \(s % 60)s" }
        return "\(s / 3600)h \((s % 3600) / 60)m"
    }
}

/// App icons by bundle or executable path, cached for the session.
@MainActor
enum AppIcons {
    private static var cache: [String: NSImage] = [:]

    static func icon(for app: AppRef?) -> NSImage {
        guard let path = app?.bundlePath ?? app?.exePath else {
            return NSImage(systemSymbolName: "questionmark.app.dashed", accessibilityDescription: nil) ?? NSImage()
        }
        if let img = cache[path] { return img }
        let img = NSWorkspace.shared.icon(forFile: path)
        cache[path] = img
        return img
    }
}

extension SigningStatus {
    var label: String {
        switch self {
        case .valid: "Signed"
        case .adhoc: "Ad hoc"
        case .unsigned: "Unsigned"
        case .invalid: "Invalid signature"
        case .unknown: "Unknown"
        }
    }

    var symbol: String {
        switch self {
        case .valid: "checkmark.seal"
        case .adhoc: "seal"
        case .unsigned: "exclamationmark.triangle"
        case .invalid: "xmark.seal"
        case .unknown: "questionmark.circle"
        }
    }
}

extension Date {
    init(ms: Int64) { self.init(timeIntervalSince1970: TimeInterval(ms) / 1000) }
}

extension Severity {
    var label: String { self == .unknown ? "Unknown risk" : rawValue.capitalized }

    var symbol: String {
        switch self {
        case .info: "info.circle"
        case .low: "exclamationmark.circle"
        case .medium: "exclamationmark.triangle"
        case .high: "exclamationmark.triangle.fill"
        case .critical: "xmark.octagon.fill"
        case .unknown: "questionmark.diamond.fill"
        }
    }

    var tint: Color {
        switch self {
        case .info: .secondary
        case .low: .blue
        case .medium: .orange
        case .high, .critical, .unknown: .red
        }
    }
}

/// Severity as icon plus word (color never carries meaning alone).
struct SeverityLabel: View {
    let severity: Severity
    var showText = true

    var body: some View {
        Label {
            if showText { Text(severity.label) }
        } icon: {
            Image(systemName: severity.symbol).foregroundStyle(severity.tint)
        }
        .help("Severity: \(severity.label)")
        .accessibilityLabel("Severity \(severity.label)")
    }
}

extension EnforcementState {
    var title: String {
        switch self {
        case .disabled: "Blocking Off"
        case .idle: "Blocking Ready"
        case .active: "Blocking Active"
        case .unavailable: "Blocking Unavailable"
        case .error: "Blocking Error"
        }
    }

    var symbol: String {
        switch self {
        case .disabled: "shield.slash"
        case .idle: "shield"
        case .active: "shield.lefthalf.filled"
        case .unavailable, .error: "exclamationmark.shield"
        }
    }

    var tint: Color {
        switch self {
        case .disabled, .idle: .secondary
        case .active: .green
        case .unavailable, .error: .orange
        }
    }
}
