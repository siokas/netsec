import NetsecKit
import SwiftUI

@main
struct NetsecApp: App {
    @State private var store = NetworkStore(client: DaemonClient(socketPath: Preferences.socketPath))
    @State private var router = AppRouter()

    var body: some Scene {
        WindowGroup("Netsec", id: "main") {
            RootView()
                .environment(store)
                .environment(router)
                .task { store.start() }
                .frame(minWidth: 900, minHeight: 520)
        }
        .commands {
            SidebarCommands()
            ToolbarCommands()
            InspectorCommands()
            CommandGroup(after: .newItem) {
                Button("New Rule…") { router.newRule() }
                    .keyboardShortcut("n", modifiers: [.command, .option])
                    .disabled(!store.client.state.isConnected)
            }
            CommandMenu("Capture") {
                Button(store.isPaused ? "Resume Live Updates" : "Pause Live Updates") {
                    togglePause(store)
                }
                .keyboardShortcut("p", modifiers: [.command, .shift])
                Divider()
                Button("Acknowledge All Alerts") { store.acknowledgeAll() }
                    .keyboardShortcut("k", modifiers: [.command, .shift])
                    .disabled(store.unacknowledgedCount == 0)
            }
            CommandMenu("Network") {
                Button("Scan Network") { router.requestScan() }
                    .keyboardShortcut("s", modifiers: [.command, .option])
                    .disabled(!router.scanAvailability(store, network: store.networks.first(where: \.attached)).canScan)
                Button("Stop Scan") { store.cancelScan() }
                    .keyboardShortcut(".", modifiers: .command)
                    .disabled(store.activeScan == nil)
            }
        }

        Settings {
            SettingsView()
                .environment(store)
        }
    }
}

@MainActor
func togglePause(_ store: NetworkStore) {
    store.isPaused.toggle()
    if !store.isPaused { store.resync() }
}

enum Preferences {
    static let socketPathKey = "socketPath"

    /// `NETSEC_SOCKET` (development, e.g. a replay daemon) wins over the saved setting.
    static var socketPath: String {
        if let env = ProcessInfo.processInfo.environment["NETSEC_SOCKET"], !env.isEmpty { return env }
        return UserDefaults.standard.string(forKey: socketPathKey) ?? DaemonClient.defaultSocketPath
    }
}
