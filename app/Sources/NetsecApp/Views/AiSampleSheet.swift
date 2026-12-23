import NetsecKit
import SwiftUI

/// Starts a timed AI usage sample: the interface on the mirror port and how long. The daemon
/// checks the engagement again; its refusal shows inline and the sheet stays open.
struct AiSampleSheet: View {
    let engagement: Engagement
    @Environment(NetworkStore.self) private var store
    @Environment(\.dismiss) private var dismiss
    @State private var interface = ""
    @State private var durationS: UInt32 = 3_600

    private var model: AiUsageModel { store.aiUsage }
    private var allowed: Bool { engagement.intrusive.contains(IntrusiveCheck.trafficSample) }
    private var chosen: CaptureInterface? { model.interfaces.first { $0.name == interface } }

    var body: some View {
        VStack(spacing: 0) {
            Form {
                Section {
                    Picker("Interface", selection: $interface) {
                        ForEach(model.interfaces) { i in Text(label(i)).tag(i.name) }
                    }
                    if let chosen, !chosen.hasAddress {
                        Label("This interface has no address: normal for a mirror port.", systemImage: "info.circle")
                            .font(.callout)
                            .foregroundStyle(.secondary)
                    }
                    if model.interfaces.isEmpty, !model.isBusy {
                        Text("No interface to sample was found.").foregroundStyle(.secondary)
                    }
                    Picker("Duration", selection: $durationS) {
                        ForEach(AiUsageModel.durations, id: \.self) { Text(AiUsageModel.durationLabel($0)).tag($0) }
                    }
                } header: {
                    Text("Start an AI usage sample")
                } footer: {
                    Text("A sample never runs past the end of the engagement, \(Date(ms: engagement.endsMs).formatted(date: .abbreviated, time: .shortened)).")
                        .foregroundStyle(.secondary)
                }

                Section {
                    LabeledContent("Client", value: engagement.client)
                    LabeledContent("Scope") {
                        Text(engagement.scope.isEmpty ? "None" : engagement.scope.joined(separator: ", "))
                            .monospaced().textSelection(.enabled)
                    }
                    Text("Watch mirrored network traffic to count AI service use per device. No content is recorded.")
                    if !allowed {
                        Label("This engagement doesn’t allow an AI usage sample. Turn it on for the engagement on the Assessment page.",
                              systemImage: "lock.circle")
                    }
                    Label("Only start a sample the client has agreed to in writing and has told its staff about.",
                          systemImage: "exclamationmark.triangle")
                }

                if let error = model.actionError {
                    Section {
                        Label(error, systemImage: "exclamationmark.triangle")
                            .foregroundStyle(.red)
                            .textSelection(.enabled)
                    }
                }
            }
            .formStyle(.grouped)

            HStack {
                if model.isBusy {
                    ProgressView().controlSize(.small).accessibilityLabel("Waiting for the daemon")
                }
                Spacer()
                Button("Cancel", role: .cancel) { dismiss() }
                    .keyboardShortcut(.cancelAction)
                Button("Start Sample") {
                    model.start(engagement: engagement.id, interface: interface, durationS: durationS)
                }
                .keyboardShortcut(.defaultAction)
                .disabled(!allowed || chosen == nil || model.isBusy)
            }
            .padding(20)
        }
        .frame(width: 500)
        .fixedSize(horizontal: false, vertical: true)
        .onAppear { model.loadInterfaces() }
        .onDisappear { model.clearError() }
        // The daemon lists wired interfaces first.
        .onChange(of: model.interfaces, initial: true) { _, list in
            if !list.contains(where: { $0.name == interface }) { interface = list.first?.name ?? "" }
        }
        // Started: the reply carries the running sample.
        .onChange(of: model.view?.running?.sampleId) { _, id in
            if id != nil { dismiss() }
        }
    }

    private func label(_ i: CaptureInterface) -> String {
        let name = i.description.map { "\(i.name) — \($0)" } ?? i.name
        return i.wired ? "\(name) (wired)" : name
    }
}
