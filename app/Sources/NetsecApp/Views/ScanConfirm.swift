import NetsecKit
import SwiftUI

/// Asked before the first scan of a network (spec §7.8).
struct ScanConfirm: View {
    let target: String
    let onScan: (_ dontAskAgain: Bool) -> Void
    @Environment(\.dismiss) private var dismiss
    @State private var dontAskAgain = true

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            HStack(alignment: .top, spacing: 12) {
                Image(systemName: "dot.radiowaves.left.and.right")
                    .font(.title)
                    .foregroundStyle(.secondary)
                    .accessibilityHidden(true)
                VStack(alignment: .leading, spacing: 6) {
                    Text("Scan \(target)?").font(.headline)
                    Text("netsec will contact every address on this network and connect to common ports on each device it finds. Only scan networks you are responsible for.")
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            Toggle("Don’t ask again for this network", isOn: $dontAskAgain)
            HStack {
                Spacer()
                Button("Cancel", role: .cancel) { dismiss() }
                    .keyboardShortcut(.cancelAction)
                Button("Scan") {
                    dismiss()
                    onScan(dontAskAgain)
                }
                .keyboardShortcut(.defaultAction)
            }
        }
        .padding(20)
        .frame(width: 440)
        .noInitialFocus()
    }
}

/// A narrower range inside the chosen network, checked here with the daemon's
/// rules; the daemon still decides. Its only job is typing, so the field is focused.
struct CustomRangeSheet: View {
    let network: ScanNetwork
    let onScan: (_ cidr: String) -> Void
    @Environment(\.dismiss) private var dismiss
    @State private var text = ""
    @FocusState private var focused: Bool

    private var result: Result<String, CustomRangeError> { CustomRange.check(text, in: network) }

    private var cidr: String? {
        if case .success(let c) = result { c } else { nil }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Scan a Custom Range").font(.headline)
            Text("A part of \(network.cidr), or one address. Up to 4,096 addresses.")
                .foregroundStyle(.secondary)
            TextField("Range", text: $text, prompt: Text(network.cidr))
                .focused($focused)
                .onSubmit(submit)
            Group {
                if !text.trimmingCharacters(in: .whitespaces).isEmpty, case .failure(let e) = result {
                    Label(e.message, systemImage: "exclamationmark.circle")
                        .foregroundStyle(.secondary)
                } else {
                    Text(" ")
                }
            }
            .font(.callout)
            HStack {
                Spacer()
                Button("Cancel", role: .cancel) { dismiss() }
                    .keyboardShortcut(.cancelAction)
                Button("Scan", action: submit)
                    .keyboardShortcut(.defaultAction)
                    .disabled(cidr == nil)
            }
        }
        .padding(20)
        .frame(width: 400)
        .onAppear { focused = true }
    }

    private func submit() {
        guard let cidr else { return }
        dismiss()
        onScan(cidr)
    }
}
