import NetsecKit
import SwiftUI

/// The two external scope fields, shared by the engagement sheet and the scope editor.
struct ExternalScopeFields: View {
    @Binding var domains: String
    @Binding var addresses: String

    var body: some View {
        TextField("Domains", text: $domains, prompt: Text("example.com"), axis: .vertical)
            .lineLimit(1...4)
            .font(.body.monospaced())
            .help("Up to 16 domain names, one per line or separated by commas. Letters, digits and hyphens; internationalised names in their xn-- form. Local names such as .local, .lan, .internal, .home.arpa and .localhost are refused.")
        TextField("Public addresses", text: $addresses, prompt: Text("203.0.113.10"), axis: .vertical)
            .lineLimit(1...4)
            .font(.body.monospaced())
            .help("Up to 32 single public IPv4 addresses, one per line or separated by commas. Private, loopback, link-local, CGNAT, multicast, reserved and documentation addresses are refused.")
    }
}

/// Sheet for changing an active engagement's domains and public addresses. Sends
/// `update_engagement` with those two lists only; the daemon's error text shows inline.
struct ExternalScopeEditor: View {
    @Environment(NetworkStore.self) private var store
    @Environment(\.dismiss) private var dismiss

    let engagement: Engagement

    @State private var domains: String
    @State private var addresses: String
    @State private var error: String?
    @State private var saving = false

    init(engagement: Engagement) {
        self.engagement = engagement
        _domains = State(initialValue: engagement.domains.joined(separator: "\n"))
        _addresses = State(initialValue: engagement.publicAddresses.joined(separator: "\n"))
    }

    private var domainList: [String] { ExternalText.parseDomains(domains) }
    private var addressList: [String] { ExternalText.parseAddresses(addresses) }
    /// An engagement must keep something in scope; the daemon refuses an empty one too.
    private var canSave: Bool {
        !saving && (!engagement.scope.isEmpty || !domainList.isEmpty || !addressList.isEmpty)
    }

    var body: some View {
        VStack(spacing: 0) {
            Form {
                Section {
                    ExternalScopeFields(domains: $domains, addresses: $addresses)
                } header: {
                    Text("External scope of \(engagement.client)")
                } footer: {
                    Text("Only list domains and addresses the client authorised. The change is written to the audit log.")
                        .foregroundStyle(.secondary)
                }

                if let error {
                    Section {
                        Label(error, systemImage: "exclamationmark.triangle")
                            .foregroundStyle(.red)
                            .textSelection(.enabled)
                    }
                }
            }
            .formStyle(.grouped)

            HStack {
                Spacer()
                Button("Cancel", role: .cancel) { dismiss() }
                    .keyboardShortcut(.cancelAction)
                Button("Save") { save() }
                    .keyboardShortcut(.defaultAction)
                    .disabled(!canSave)
            }
            .padding(20)
        }
        .frame(width: 540)
        .fixedSize(horizontal: false, vertical: true)
    }

    private func save() {
        saving = true
        error = nil
        store.external.updateScope(engagement.id, domains: domainList, publicAddresses: addressList) { result in
            saving = false
            switch result {
            case .success: dismiss()
            case .failure(let e): error = e.message
            }
        }
    }
}
