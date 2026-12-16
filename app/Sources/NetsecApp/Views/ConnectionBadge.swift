import NetsecKit
import SwiftUI

/// Daemon connection status, shown at the bottom of the sidebar.
struct ConnectionBadge: View {
    @Environment(NetworkStore.self) private var store

    var body: some View {
        let state = store.client.state
        HStack(spacing: 8) {
            Image(systemName: icon(state))
                .foregroundStyle(color(state))
                .symbolEffect(.pulse, isActive: state == .connecting)
            VStack(alignment: .leading, spacing: 1) {
                Text(title(state)).font(.callout.weight(.medium))
                if let detail = detail(state) {
                    Text(detail).font(.caption).foregroundStyle(.secondary).lineLimit(2)
                }
            }
            Spacer(minLength: 0)
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 8)
        .glassEffect(.regular, in: .rect(cornerRadius: 10))
        .help(store.client.socketPath)
        .accessibilityElement(children: .combine)
    }

    private func icon(_ s: ConnectionState) -> String {
        switch s {
        case .connected: "checkmark.circle.fill"
        case .connecting: "circle.dotted"
        case .disconnected: "xmark.circle.fill"
        }
    }

    private func color(_ s: ConnectionState) -> Color {
        switch s {
        case .connected: .green
        case .connecting: .secondary
        case .disconnected: .red
        }
    }

    private func title(_ s: ConnectionState) -> String {
        switch s {
        case .connected: "Connected"
        case .connecting: "Connecting…"
        case .disconnected: "Not connected"
        }
    }

    private func detail(_ s: ConnectionState) -> String? {
        switch s {
        case .connected(let v):
            let mode = store.status.map { " · \($0.captureMode.rawValue)" } ?? ""
            return "netsecd \(v)\(mode)"
        case .connecting: return nil
        case .disconnected(let reason): return reason ?? "Retrying…"
        }
    }
}
