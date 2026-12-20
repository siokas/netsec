import AppKit
import NetsecKit
import SwiftUI
import UniformTypeIdentifiers

/// The Imported results card of an engagement: one row per tool with records, Import…,
/// Match Again and Remove. Shown only when the daemon has the `import` capability.
struct ImportedResultsSection: View {
    @Environment(NetworkStore.self) private var store
    let engagement: Engagement

    @State private var picked: PickedFile?
    @State private var removing: ImportTool?

    private var model: ImportModel { store.imports }
    /// The list of this engagement only (the model may still hold another's for a moment).
    private var imports: Imports? {
        model.imports?.engagementId == engagement.id ? model.imports : nil
    }

    static let sentLine = "An import reads the file on this Mac and sends nothing on the network. Scanner output that can hold passwords is never imported."

    var body: some View {
        if model.supported == true {
            Section {
                ForEach(ImportTool.allKnown, id: \.self) { tool in
                    if let r = imports?.records.first(where: { $0.tool == tool }) {
                        LabeledContent {
                            Button("Remove…", role: .destructive) { removing = tool }
                                .disabled(model.isBusy)
                                .help("Removes the imported \(ImportModel.toolName(tool)) results from this engagement")
                        } label: {
                            Text(ImportModel.rowText(r)).textSelection(.enabled)
                        }
                    }
                }
                if imports?.records.isEmpty != false {
                    Text("Nothing imported yet.").foregroundStyle(.secondary)
                }
                controls
                if let r = model.actionResult { resultLines(r) }
                if let err = model.actionError {
                    Label(err, systemImage: "exclamationmark.triangle").foregroundStyle(.red).textSelection(.enabled)
                }
            } header: {
                Text("Imported results")
            } footer: {
                Text(Self.sentLine).foregroundStyle(.secondary)
            }
            .task(id: "\(engagement.id)-\(store.client.state.isConnected)") {
                if store.client.state.isConnected { model.load(engagement.id) }
            }
            .sheet(item: $picked) { file in
                ImportSheet(engagement: engagement, file: file.url)
            }
            .confirmationDialog("Remove imported results?", isPresented: Binding(
                get: { removing != nil }, set: { if !$0 { removing = nil } }), titleVisibility: .visible,
                presenting: removing) { tool in
                Button("Remove \(ImportModel.toolName(tool)) Results", role: .destructive) {
                    model.remove(engagement.id, tool: tool)
                }
            } message: { tool in
                Text("Remove the imported \(ImportModel.toolName(tool)) results from this engagement? Findings only \(ImportModel.toolName(tool)) reported are deleted.")
            }
        }
    }

    // MARK: Buttons

    @ViewBuilder private var controls: some View {
        HStack {
            Button("Import…") { chooseFile() }
                .disabled(engagement.state != .active || model.isBusy)
                .help(engagement.state == .active
                      ? "Reads an Nmap XML or Nessus file and adds its hosts and findings to this engagement"
                      : "This engagement is closed")
            if (imports?.nmapHosts ?? 0) > 0 {
                Button("Match Again") { model.rematch(engagement.id) }
                    .disabled(model.isBusy)
                    .help("Matches the imported Nmap services against the CVE database again")
            }
        }
    }

    @ViewBuilder private func resultLines(_ r: ImportResult) -> some View {
        Label(ImportModel.resultText(r), systemImage: "checkmark.circle").foregroundStyle(.secondary)
        ForEach(r.warnings ?? [], id: \.self) { w in
            Label(w, systemImage: "exclamationmark.triangle").foregroundStyle(.yellow).textSelection(.enabled)
        }
    }

    private func chooseFile() {
        let panel = NSOpenPanel()
        panel.title = "Import Nmap or Nessus Results"
        panel.message = "Choose an Nmap XML file or a .nessus file."
        panel.prompt = "Choose"
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = false
        panel.allowedContentTypes = [.xml, UTType(filenameExtension: "nessus")].compactMap { $0 }
        if panel.runModal() == .OK, let url = panel.url { picked = PickedFile(url: url) }
    }
}

/// A chosen file, so `sheet(item:)` opens a fresh sheet for each choice.
struct PickedFile: Identifiable {
    let id = UUID()
    let url: URL
}

extension ImportTool {
    /// The tools in the order the card lists them.
    static let allKnown: [ImportTool] = [.nmap, .nessus]
}
