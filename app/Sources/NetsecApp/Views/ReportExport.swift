import AppKit
import NetsecKit
import SwiftUI
import UniformTypeIdentifiers
import WebKit

/// Saves the assessment report. The daemon returns the report as HTML text; this app
/// asks where to save it (a save panel the user drives) and renders the PDF itself.
/// The daemon never writes a file. JavaScript is off while the HTML is shown or printed.
@MainActor
enum ReportExport {
    private final class Loader: NSObject, WKNavigationDelegate {
        var done: (@MainActor () -> Void)?
        func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) { done?() }
        func webView(_ webView: WKWebView, didFail navigation: WKNavigation!, withError error: Error) { done?() }
    }

    private final class PrintDone: NSObject {
        let finish: (Bool) -> Void
        init(_ finish: @escaping (Bool) -> Void) { self.finish = finish }
        @objc func finished(_ op: NSPrintOperation, success: Bool, contextInfo: UnsafeMutableRawPointer?) {
            finish(success)
        }
    }

    /// Asks where to save; nil when the user cancels.
    static func chooseURL(name: String, type: UTType) -> URL? {
        let panel = NSSavePanel()
        panel.allowedContentTypes = [type]
        panel.nameFieldStringValue = name
        panel.canCreateDirectories = true
        panel.title = "Save Assessment Report"
        return panel.runModal() == .OK ? panel.url : nil
    }

    static func saveHTML(_ html: String, to url: URL) throws {
        try Data(html.utf8).write(to: url, options: .atomic)
    }

    /// Renders `html` to a paginated A4 PDF at `url`.
    static func savePDF(_ html: String, to url: URL) async throws {
        let config = WKWebViewConfiguration()
        config.defaultWebpagePreferences.allowsContentJavaScript = false
        let page = NSSize(width: 595.28, height: 841.89)
        let web = WKWebView(frame: NSRect(origin: .zero, size: page), configuration: config)
        let loader = Loader()
        web.navigationDelegate = loader
        // WebKit prints from a view that belongs to a window; this one is never shown.
        let window = NSWindow(contentRect: NSRect(x: -20_000, y: -20_000, width: page.width, height: page.height),
                              styleMask: [.borderless], backing: .buffered, defer: false)
        window.contentView = web
        await withCheckedContinuation { (c: CheckedContinuation<Void, Never>) in
            loader.done = { c.resume() }
            web.loadHTMLString(html, baseURL: nil)
        }
        loader.done = nil

        try? FileManager.default.removeItem(at: url)
        let info = NSPrintInfo()
        info.paperSize = page
        info.topMargin = 40; info.bottomMargin = 40; info.leftMargin = 40; info.rightMargin = 40
        info.jobDisposition = .save
        info.dictionary()[NSPrintInfo.AttributeKey.jobSavingURL] = url
        let op = web.printOperation(with: info)
        op.showsPrintPanel = false
        op.showsProgressPanel = false
        op.view?.frame = NSRect(x: 0, y: 0, width: page.width - 80, height: page.height - 80)
        var holder: PrintDone?
        let ok: Bool = await withCheckedContinuation { c in
            let d = PrintDone { c.resume(returning: $0) }
            holder = d
            op.runModal(for: window, delegate: d, didRun: #selector(PrintDone.finished(_:success:contextInfo:)),
                        contextInfo: nil)
        }
        withExtendedLifetime(holder) {}
        withExtendedLifetime(window) {}
        if !ok { throw CocoaError(.fileWriteUnknown) }
    }
}

/// A read-only view of the report HTML (no JavaScript).
struct ReportWebView: NSViewRepresentable {
    let html: String

    func makeNSView(context: Context) -> WKWebView {
        let config = WKWebViewConfiguration()
        config.defaultWebpagePreferences.allowsContentJavaScript = false
        let web = WKWebView(frame: .zero, configuration: config)
        web.loadHTMLString(html, baseURL: nil)
        return web
    }

    func updateNSView(_ web: WKWebView, context: Context) {}
}

/// Shows the report and saves it as PDF or HTML.
struct ReportSheet: View {
    let html: String
    let client: String
    /// Put in front of the file name, e.g. "NIS2-"; empty keeps the Assessment name.
    var filenamePrefix = ""
    @Environment(\.dismiss) private var dismiss
    @State private var message: String?
    @State private var saving = false

    var body: some View {
        VStack(spacing: 0) {
            ReportWebView(html: html)
            Divider()
            HStack {
                if let message {
                    Label(message, systemImage: "info.circle").foregroundStyle(.secondary).lineLimit(2)
                }
                Spacer()
                Button("Close", role: .cancel) { dismiss() }
                    .keyboardShortcut(.cancelAction)
                Button("Save as HTML…") { saveHTML() }
                    .disabled(saving)
                Button("Save as PDF…") { savePDF() }
                    .keyboardShortcut(.defaultAction)
                    .disabled(saving)
            }
            .padding(16)
        }
        .frame(minWidth: 760, minHeight: 620)
    }

    private func name(_ ext: String) -> String {
        filenamePrefix + AssessText.reportFilename(client: client, date: Date(), ext: ext)
    }

    private func saveHTML() {
        guard let url = ReportExport.chooseURL(name: name("html"), type: .html) else { return }
        do {
            try ReportExport.saveHTML(html, to: url)
            message = "Saved \(url.lastPathComponent)"
        } catch {
            message = "Couldn’t save the report: \(error.localizedDescription)"
        }
    }

    private func savePDF() {
        guard let url = ReportExport.chooseURL(name: name("pdf"), type: .pdf) else { return }
        saving = true
        message = "Creating the PDF…"
        Task {
            do {
                try await ReportExport.savePDF(html, to: url)
                message = "Saved \(url.lastPathComponent)"
            } catch {
                message = "Couldn’t create the PDF."
            }
            saving = false
        }
    }
}
