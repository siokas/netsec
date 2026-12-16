import NetsecKit
import SwiftUI

struct SettingsView: View {
    @Environment(NetworkStore.self) private var store
    @AppStorage(Preferences.socketPathKey) private var socketPath = DaemonClient.defaultSocketPath

    var body: some View {
        Form {
            Section("Daemon") {
                TextField("Socket path", text: $socketPath)
                    .help("Where netsecd listens. Takes effect the next time Netsec opens.")
                LabeledContent("Connection") {
                    Text(store.client.state.isConnected ? "Connected" : "Not connected")
                }
                if let s = store.status {
                    LabeledContent("Capture mode", value: s.captureMode.rawValue)
                    LabeledContent("Interfaces", value: s.interfaces.filter(\.up).map(\.name).joined(separator: ", "))
                    LabeledContent("Packets") { Text("\(s.counters.pkts)").monospacedDigit() }
                    LabeledContent("Dropped") {
                        Text("\(s.counters.droppedRing + s.counters.droppedKernel)").monospacedDigit()
                    }
                }
            }
            Section("Keyboard shortcuts") {
                LabeledContent("Pause or resume live updates", value: "⇧⌘P")
                LabeledContent("Search flows", value: "⌘F")
            }
        }
        .formStyle(.grouped)
        .frame(minWidth: 420)
        .navigationTitle("Settings")
    }
}
