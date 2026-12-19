import NetsecKit
import SwiftUI

/// Sheet for creating an engagement: who the client is, what is in scope, who authorised
/// it and when. The daemon checks it again (private ranges, domains, public addresses,
/// window) and its error text shows inline. Domains and public addresses appear only
/// when the daemon has the `external` capability.
struct EngagementEditor: View {
    @Environment(NetworkStore.self) private var store
    @Environment(\.dismiss) private var dismiss

    @State private var client = ""
    @State private var scope = ""
    @State private var domains = ""
    @State private var addresses = ""
    @State private var authorisedBy = ""
    @State private var note = ""
    @State private var starts = Date()
    @State private var ends = Calendar.current.date(byAdding: .day, value: 7, to: Date()) ?? Date()
    @State private var intrusive: Set<String> = []
    @State private var error: String?
    @State private var saving = false

    private func trimmed(_ s: String) -> String { s.trimmingCharacters(in: .whitespacesAndNewlines) }
    private var cidrs: [String] { AssessText.parseScope(scope) }
    private var external: Bool { store.external.supported == true }
    /// Sent only to a daemon with `external`.
    private var domainList: [String] { external ? ExternalText.parseDomains(domains) : [] }
    private var addressList: [String] { external ? ExternalText.parseAddresses(addresses) : [] }
    private var hasScope: Bool { !cidrs.isEmpty || !domainList.isEmpty || !addressList.isEmpty }
    private var canSave: Bool {
        !trimmed(client).isEmpty && hasScope && !trimmed(authorisedBy).isEmpty && ends > starts && !saving
    }

    var body: some View {
        VStack(spacing: 0) {
            Form {
                Section {
                    TextField("Client", text: $client, prompt: Text("Company or person you are assessing for"))
                    TextField("Scope", text: $scope, prompt: Text("192.168.1.0/24"), axis: .vertical)
                        .lineLimit(2...5)
                        .font(.body.monospaced())
                        .help(external
                              ? "Private IPv4 ranges (CIDR), one per line or separated by commas. May be empty when you list domains or public addresses."
                              : "Private IPv4 ranges (CIDR), one per line or separated by commas")
                    TextField("Authorised by", text: $authorisedBy, prompt: Text("Name and role of the person who approved"))
                    TextField("Note", text: $note, prompt: Text("Optional: contract or ticket reference"))
                } footer: {
                    Text("Only assess networks you are authorised to test. netsec checks every device against this scope and refuses anything outside it.")
                        .foregroundStyle(.secondary)
                }

                if external {
                    Section {
                        ExternalScopeFields(domains: $domains, addresses: $addresses)
                    } header: {
                        Text("External scope")
                    } footer: {
                        Text("Domains and public addresses are looked up at third parties only; see External posture.")
                            .foregroundStyle(.secondary)
                    }
                }

                Section {
                    DatePicker("Starts", selection: $starts)
                    DatePicker("Ends", selection: $ends, in: starts...)
                } header: {
                    Text("Window")
                } footer: {
                    Text("Assessments run only inside this window.")
                        .foregroundStyle(.secondary)
                }

                Section {
                    IntrusiveChecksList(selected: $intrusive)
                } header: {
                    Text("Intrusive checks")
                } footer: {
                    Text("Off by default. Each one sends traffic to the devices; turn on only what the client agreed to.")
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
                Button("Create Engagement") { save() }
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
        let n = trimmed(note)
        let draft = EngagementDraft(
            client: trimmed(client), scope: cidrs, authorisedBy: trimmed(authorisedBy),
            note: n.isEmpty ? nil : n,
            startsMs: Int64(starts.timeIntervalSince1970 * 1000), endsMs: Int64(ends.timeIntervalSince1970 * 1000),
            intrusive: IntrusiveCheck.known.map(\.id).filter { intrusive.contains($0) },
            domains: domainList, publicAddresses: addressList)
        store.assess.createEngagement(draft) { result in
            saving = false
            switch result {
            case .success: dismiss()
            case .failure(let e): error = AssessText.requestError(e)
            }
        }
    }
}

/// One toggle per intrusive check, naming what it sends and warning about lockouts.
struct IntrusiveChecksList: View {
    @Binding var selected: Set<String>

    var body: some View {
        ForEach(IntrusiveCheck.known) { check in
            VStack(alignment: .leading, spacing: 2) {
                Toggle(check.title, isOn: Binding(
                    get: { selected.contains(check.id) },
                    set: { on in if on { selected.insert(check.id) } else { selected.remove(check.id) } }))
                Text("Sends: \(check.sends)")
                    .font(.callout)
                    .foregroundStyle(.secondary)
                if let w = check.warning {
                    Label(w, systemImage: "exclamationmark.triangle")
                        .font(.callout)
                        .foregroundStyle(.orange)
                }
            }
        }
    }
}
