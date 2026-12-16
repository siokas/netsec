import AppKit
import SwiftUI

extension View {
    /// Opens the window or sheet with nothing focused: no focus ring and no
    /// text cursor until the person clicks or presses Tab. Not for a sheet
    /// whose only job is typing.
    func noInitialFocus() -> some View {
        background(InitialFocusClearer())
    }
}

/// A zero-size view that clears the first responder AppKit picks when its window shows.
private struct InitialFocusClearer: NSViewRepresentable {
    func makeNSView(context: Context) -> Probe { Probe() }
    func updateNSView(_ probe: Probe, context: Context) {}

    final class Probe: NSView {
        override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow()
            guard let window else { return }
            DispatchQueue.main.async { window.makeFirstResponder(nil) }
        }
    }
}
