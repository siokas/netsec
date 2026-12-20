import NetsecKit
import SwiftUI

/// Records, replaces or clears the answer for one control.
struct Nis2AnswerForm: View {
    let control: Nis2Control
    @Environment(NetworkStore.self) private var store

    @State private var status: String
    @State private var note: String
    @State private var owner: String
    @State private var priority: String
    @State private var hasTarget: Bool
    @State private var target: Date
    @State private var reason: String

    private static let statuses = ["met", "partly_met", "not_met", "not_applicable"]

    /// YYYY-MM-DD in the user's calendar day (not shifted by the time zone).
    private static let dateFormatter: DateFormatter = {
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.calendar = Calendar(identifier: .gregorian)
        f.dateFormat = "yyyy-MM-dd"
        return f
    }()

    init(control: Nis2Control) {
        self.control = control
        let a = control.answer
        _status = State(initialValue: a?.status ?? "not_met")
        _note = State(initialValue: a?.note ?? "")
        _owner = State(initialValue: a?.owner ?? "")
        _priority = State(initialValue: a?.priority ?? "medium")
        let date = a?.targetDate.flatMap { Self.dateFormatter.date(from: $0) }
        _hasTarget = State(initialValue: date != nil)
        _target = State(initialValue: date ?? Date())
        _reason = State(initialValue: a?.overrideReason ?? "")
    }

    private var isAuto: Bool { control.kind == "auto" }
    private var reasonMissing: Bool { isAuto && clean(reason).trimmingCharacters(in: .whitespacesAndNewlines).isEmpty }
    /// A field is over the daemon's limit (counted after normalising, as it is sent).
    private var overLimit: Bool {
        Nis2Text.remaining(clean(note), limit: Nis2Limits.note) < 0
            || Nis2Text.remaining(clean(owner), limit: Nis2Limits.owner) < 0
            || (isAuto && Nis2Text.remaining(clean(reason), limit: Nis2Limits.reason) < 0)
    }
    private var saveHelp: String {
        if reasonMissing { return "An override needs a reason" }
        if overLimit { return "Shorten the text marked in red" }
        if store.nis2.isBusy { return "Waiting for the daemon" }
        return "Save the answer"
    }

    private func clean(_ text: String) -> String { Nis2Text.normalise(text) }

    /// Characters left for a field; red once over the limit.
    private func counter(_ text: String, limit: Int) -> some View {
        let left = Nis2Text.remaining(clean(text), limit: limit)
        return Text(left >= 0 ? "\(left) characters left" : "\(-left) characters over the limit")
            .font(.caption2)
            .monospacedDigit()
            .foregroundStyle(left >= 0 ? AnyShapeStyle(.secondary) : AnyShapeStyle(.red))
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text(isAuto ? "Override" : "Answer").font(.subheadline).fontWeight(.semibold)
            Picker("Status", selection: $status) {
                ForEach(Self.statuses, id: \.self) { Text(Nis2Text.statusLabel($0)).tag($0) }
            }
            if isAuto {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Override reason (required)").font(.caption).foregroundStyle(.secondary)
                    TextField("Why the computed status does not apply", text: $reason, axis: .vertical)
                        .lineLimit(2...4)
                        .textFieldStyle(.roundedBorder)
                    counter(reason, limit: Nis2Limits.reason)
                }
            }
            VStack(alignment: .leading, spacing: 2) {
                Text("Note").font(.caption).foregroundStyle(.secondary)
                TextField("Note", text: $note, axis: .vertical)
                    .lineLimit(3...8)
                    .textFieldStyle(.roundedBorder)
                    .labelsHidden()
                counter(note, limit: Nis2Limits.note)
            }
            VStack(alignment: .leading, spacing: 2) {
                TextField("Owner", text: $owner)
                counter(owner, limit: Nis2Limits.owner)
            }
            Picker("Priority", selection: $priority) {
                Text("High").tag("high")
                Text("Medium").tag("medium")
                Text("Low").tag("low")
            }
            Toggle("Target date", isOn: $hasTarget)
            if hasTarget {
                DatePicker("Target", selection: $target, displayedComponents: .date)
            }
            if let error = store.nis2.actionError {
                Label(error, systemImage: "exclamationmark.triangle.fill")
                    .font(.callout)
                    .foregroundStyle(.red)
                    .accessibilityLabel("Error: \(error)")
            }
            HStack {
                Button("Clear") { store.nis2.clear(controlID: control.id) }
                    .disabled(control.answer == nil)
                    .help("Remove the answer; the control returns to its computed status or to not answered")
                Spacer()
                Button("Save") { save() }
                    .keyboardShortcut(.defaultAction)
                    .disabled(reasonMissing || overLimit || store.nis2.isBusy)
                    .help(saveHelp)
            }
        }
    }

    private func save() {
        guard !overLimit else { return }
        let trimmed = clean(reason).trimmingCharacters(in: .whitespacesAndNewlines)
        let answer = Nis2Answer(
            status: status, note: clean(note), owner: clean(owner), priority: priority,
            targetDate: hasTarget ? Self.dateFormatter.string(from: target) : nil,
            overrideReason: isAuto ? trimmed : nil)
        store.nis2.save(controlID: control.id, answer: answer)
    }
}
