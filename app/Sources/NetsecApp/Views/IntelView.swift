import NetsecKit
import SwiftUI

/// The abuse.ch lists netsecd compares this Mac's connections with, and their update.
struct IntelView: View {
    @Environment(NetworkStore.self) private var store
    /// Optional abuse.ch Auth-Key. Memory only: not saved, not logged; sent with "Update" and cleared.
    @State private var key = ""

    private var model: IntelModel { store.intel }

    var body: some View {
        content
            .navigationTitle("Threat Intel")
            .alert("Threat Intel", isPresented: Binding(get: { model.actionError != nil }, set: { if !$0 { model.clearError() } })) {
                Button("OK") {}
            } message: {
                Text(model.actionError ?? "")
            }
            .task(id: store.client.state.isConnected) {
                if store.client.state.isConnected, model.supported == true { model.refresh() }
            }
    }

    @ViewBuilder private var content: some View {
        if model.supported == false {
            ContentUnavailableView("No Threat Intel", systemImage: "shield.slash",
                                   description: Text(IntelText.unsupported))
        } else if !store.client.state.isConnected {
            ContentUnavailableView("Not Connected", systemImage: "bolt.horizontal.circle",
                                   description: Text("BACKLOG netsec matches threat lists once the netsecd daemon is running."))
        } else {
            Form {
                listsSection
                updateSection
                aboutSection
            }
            .formStyle(.grouped)
        }
    }

    private var listsSection: some View {
        Section {
            if let s = model.status {
                ForEach(s.feeds) { f in
                    LabeledContent {
                        VStack(alignment: .trailing, spacing: 2) {
                            Text(IntelText.state(f)).monospacedDigit()
                            if let ms = f.updatedMs {
                                Text("Updated \(Date(ms: ms), format: .dateTime)")
                                    .font(.caption).foregroundStyle(.secondary)
                            }
                        }
                    } label: {
                        Label {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(f.name)
                                if let e = f.error {
                                    Text(e).font(.caption).foregroundStyle(.secondary).textSelection(.enabled)
                                }
                            }
                        } icon: {
                            stateIcon(f.state)
                        }
                    }
                }
                LabeledContent("Total", value: IntelText.entries(s.total)).monospacedDigit()
            } else {
                HStack { ProgressView().controlSize(.small); Text("Reading the threat lists…") }
            }
        } header: {
            Text("Lists")
        }
    }

    @ViewBuilder private func stateIcon(_ s: IntelFeedState) -> some View {
        switch s {
        case .ok: Image(systemName: "checkmark.circle").foregroundStyle(.green)
        case .needsKey: Image(systemName: "key").foregroundStyle(.secondary)
        case .failed: Image(systemName: "exclamationmark.triangle").foregroundStyle(.orange)
        case .never, .unknown: Image(systemName: "circle.dashed").foregroundStyle(.secondary)
        }
    }

    private var updateSection: some View {
        Section {
            SecureField("abuse.ch Auth-Key (optional)", text: $key)
                .help("Needed for URLhaus and ThreatFox. The key is sent for this update only and isn’t saved.")
                .autocorrectionDisabled()
            HStack {
                if model.isUpdating {
                    ProgressView().controlSize(.small)
                    Button("Cancel Update") { model.cancel() }
                } else {
                    Button("Update Lists") {
                        model.update(key: key)
                        key = ""
                    }
                    .help("Downloads the abuse.ch lists. Needs internet access; at most once every 5 minutes.")
                    .disabled(model.updateBlockedReason != nil)
                }
                if let s = model.status, let line = IntelText.progress(s) {
                    Text(line).font(.caption).foregroundStyle(.secondary)
                }
            }
        } header: {
            Text("Update")
        } footer: {
            Text("The abuse.ch Auth-Key is optional: Feodo Tracker works without one, URLhaus and ThreatFox need it. The key is used for this update and is not saved.")
                .foregroundStyle(.secondary)
        }
    }

    private var aboutSection: some View {
        Section {
            Text("Matches appear on the Alerts page. netsecd compares the addresses, server names and DNS lookups of this Mac’s own traffic with these lists, on this Mac; nothing is uploaded. A match is not proof of infection: many hosts on URLhaus are compromised legitimate sites.")
            Text("Feodo Tracker is free to use (CC0). URLhaus and ThreatFox need an abuse.ch Auth-Key, and their terms say commercial use may require a paid subscription, managed by Spamhaus.")
                .foregroundStyle(.secondary)
        } header: {
            Text("About")
        }
    }
}
