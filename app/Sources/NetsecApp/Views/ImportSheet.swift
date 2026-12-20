import NetsecKit
import SwiftUI

/// The import sheet: reading, the preview, then Import or Cancel, then the result.
/// It cannot be closed while reading or committing except through Cancel.
struct ImportSheet: View {
    @Environment(NetworkStore.self) private var store
    @Environment(\.dismiss) private var dismiss

    let engagement: Engagement
    let file: URL

    @State private var minSeverity: Severity = .low

    private var model: ImportModel { store.imports }
    /// Info is not offered: the daemon keeps every finding above it.
    private static let levels: [Severity] = [.low, .medium, .high, .critical]

    var body: some View {
        VStack(spacing: 0) {
            Form {
                switch model.phase {
                case .idle, .reading:
                    reading
                case .preview(let p):
                    preview(p)
                case .committing:
                    HStack {
                        ProgressView().controlSize(.small)
                        Text("Importing…").foregroundStyle(.secondary)
                    }
                case .done(let r):
                    done(r)
                case .failed(let message):
                    Section {
                        Label(message, systemImage: "exclamationmark.triangle")
                            .foregroundStyle(.red).textSelection(.enabled)
                    }
                }
            }
            .formStyle(.grouped)

            HStack {
                Spacer()
                buttons
            }
            .padding(20)
        }
        .frame(width: 560)
        .fixedSize(horizontal: false, vertical: true)
        .interactiveDismissDisabled(model.isBusy)
        .onAppear { model.start(url: file, engagementID: engagement.id, minSeverity: minSeverity) }
        .onDisappear { model.cancel() }
    }

    // MARK: Phases

    @ViewBuilder private var reading: some View {
        Section {
            HStack {
                ProgressView().controlSize(.small)
                if case .reading(let n) = model.phase {
                    Text("Reading… \(n) hosts sent")
                } else {
                    Text("Reading…")
                }
            }
            .foregroundStyle(.secondary)
        } header: {
            Text(file.lastPathComponent)
        }
    }

    @ViewBuilder private func preview(_ p: ImportPreview) -> some View {
        let c = p.counts
        Section {
            LabeledContent("Hosts kept", value: "\(c.hostsKept)")
            LabeledContent("Hosts outside the scope", value: "\(c.hostsOutOfScope)")
            if !p.droppedSample.isEmpty {
                DisclosureGroup("Addresses not imported (\(p.droppedSample.count)\(c.hostsOutOfScope > p.droppedSample.count ? " of \(c.hostsOutOfScope)" : ""))") {
                    Text(p.droppedSample.joined(separator: "\n"))
                        .monospaced().textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
            }
            if c.hostsIpv6 > 0 { LabeledContent("IPv6 hosts skipped", value: "\(c.hostsIpv6)") }
        } header: {
            Text("\(file.lastPathComponent) → \(engagement.client)")
        } footer: {
            Text("Hosts outside the scope of this engagement are not imported.").foregroundStyle(.secondary)
        }

        Section("Findings") {
            let shown = Severity.allCases.enumerated().compactMap { i, s -> (Severity, UInt32)? in
                i < p.bySeverity.count && p.bySeverity[i] > 0 ? (s, p.bySeverity[i]) : nil
            }
            if shown.isEmpty {
                Text("No findings.").foregroundStyle(.secondary)
            }
            ForEach(shown, id: \.0) { s, n in
                LabeledContent { Text("\(n)") } label: { SeverityLabel(severity: s) }
            }
            if c.findingsBelowMin > 0 {
                LabeledContent("Below the minimum severity", value: "\(c.findingsBelowMin)")
            }
            Picker("Minimum severity", selection: $minSeverity) {
                ForEach(Self.levels, id: \.self) { Text($0.label).tag($0) }
            }
            .onChange(of: minSeverity) { _, new in
                model.cancel()
                model.start(url: file, engagementID: engagement.id, minSeverity: new)
            }
        }

        Section {
            Label("These findings come from the imported file. netsec did not check them and shows them as the tool reported them.",
                  systemImage: "info.circle")
                .foregroundStyle(.secondary)
        }

        if !p.warnings.isEmpty {
            Section {
                ForEach(p.warnings, id: \.self) { w in
                    Label(w, systemImage: "exclamationmark.triangle").foregroundStyle(.yellow).textSelection(.enabled)
                }
            }
        }
        if let e = model.commitError {
            Section {
                Label(e, systemImage: "exclamationmark.triangle").foregroundStyle(.red).textSelection(.enabled)
            }
        }
    }

    @ViewBuilder private func done(_ r: ImportResult) -> some View {
        Section {
            Label(ImportModel.resultText(r), systemImage: "checkmark.circle")
            ForEach(r.warnings ?? [], id: \.self) { w in
                Label(w, systemImage: "exclamationmark.triangle").foregroundStyle(.yellow).textSelection(.enabled)
            }
        } header: {
            Text("Imported \(file.lastPathComponent)")
        }
    }

    // MARK: Buttons

    @ViewBuilder private var buttons: some View {
        switch model.phase {
        case .done, .failed:
            Button(model.phase.isDone ? "Done" : "Close") { dismiss() }
                .keyboardShortcut(.defaultAction)
        case .preview(let p):
            Button("Cancel", role: .cancel) { dismiss() }
                .keyboardShortcut(.cancelAction)
            Button("Import") { model.commit() }
                .keyboardShortcut(.defaultAction)
                .disabled(p.counts.hostsKept == 0)
        case .committing:
            // A commit in progress cannot be stopped; the sheet closes when it ends.
            Button("Cancel", role: .cancel) {}.disabled(true)
        default:
            Button("Cancel", role: .cancel) { dismiss() }
                .keyboardShortcut(.cancelAction)
        }
    }
}

private extension ImportModel.Phase {
    var isDone: Bool { if case .done = self { true } else { false } }
}
