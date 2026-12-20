// Connection to netsecd over its Unix socket, with automatic reconnect.
//
// Network.framework callbacks run on the main queue, so all state lives on
// the main actor and the views can observe it directly.

import Foundation
import Network
import Observation

public enum ConnectionState: Equatable, Sendable {
    case disconnected(reason: String?)
    case connecting
    case connected(daemonVersion: String)

    public var isConnected: Bool {
        if case .connected = self { true } else { false }
    }
}

@MainActor
@Observable
public final class DaemonClient {
    public internal(set) var state: ConnectionState = .disconnected(reason: nil)
    public let socketPath: String
    /// The daemon's capabilities from its last `welcome`.
    public private(set) var capabilities: [String] = []

    /// Called for every message after the handshake.
    @ObservationIgnored public var onMessage: (@MainActor (ServerMessage) -> Void)?
    /// Called after each successful handshake (subscribe here).
    @ObservationIgnored public var onConnected: (@MainActor () -> Void)?
    /// Called when the connection fails or closes after it was set up (the daemon drops the
    /// state tied to it, such as an import session).
    @ObservationIgnored public var onDisconnected: (@MainActor () -> Void)?

    @ObservationIgnored private var connection: NWConnection?
    @ObservationIgnored private var decoder = FrameDecoder()
    @ObservationIgnored private var handshakeDone = false
    @ObservationIgnored private var backoff: Duration = .milliseconds(500)
    @ObservationIgnored private var reconnectTask: Task<Void, Never>?
    @ObservationIgnored private var nextID: UInt64 = 1
    @ObservationIgnored private var stopped = false

    public nonisolated static let defaultSocketPath = "/var/run/netsecd.sock"

    public init(socketPath: String = DaemonClient.defaultSocketPath) {
        self.socketPath = socketPath
    }

    public func start() {
        stopped = false
        connect()
    }

    public func stop() {
        stopped = true
        reconnectTask?.cancel()
        connection?.cancel()
        connection = nil
        state = .disconnected(reason: nil)
        onDisconnected?()
    }

    public func makeID() -> UInt64 {
        defer { nextID += 1 }
        return nextID
    }

    public func send(_ message: ClientMessage) {
        guard let connection, let data = try? Framing.encode(message.encoded()) else { return }
        connection.send(content: data, completion: .contentProcessed { _ in })
    }

    private func connect() {
        reconnectTask?.cancel()
        connection?.cancel()
        decoder = FrameDecoder()
        handshakeDone = false
        state = .connecting

        let conn = NWConnection(to: .unix(path: socketPath), using: .tcp)
        connection = conn
        conn.stateUpdateHandler = { [weak self] newState in
            MainActor.assumeIsolated { self?.handle(newState, for: conn) }
        }
        conn.start(queue: .main)
    }

    private func handle(_ newState: NWConnection.State, for conn: NWConnection) {
        guard conn === connection else { return }
        switch newState {
        case .ready:
            send(.hello(client: "NetsecApp/\(Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "dev")"))
            receive(on: conn)
        case .failed(let error):
            fail("\(error.localizedDescription)")
        case .waiting(let error):
            fail(Self.describe(error))
        case .cancelled:
            break
        default:
            break
        }
    }

    private static func describe(_ error: NWError) -> String {
        if case .posix(let code) = error {
            switch code {
            case .ENOENT, .ECONNREFUSED: return "The daemon is not running."
            case .EACCES, .EPERM: return "Permission denied on the daemon socket."
            default: break
            }
        }
        return error.localizedDescription
    }

    private func receive(on conn: NWConnection) {
        conn.receive(minimumIncompleteLength: 1, maximumLength: 256 * 1024) { [weak self] data, _, isComplete, error in
            MainActor.assumeIsolated {
                guard let self, conn === self.connection else { return }
                if let data, !data.isEmpty {
                    self.decoder.append(data)
                    do {
                        while let frame = try self.decoder.next() {
                            self.dispatch(frame)
                        }
                    } catch {
                        self.fail("Protocol error: \(error)")
                        return
                    }
                }
                if isComplete {
                    self.fail("The daemon closed the connection.")
                } else if let error {
                    self.fail(error.localizedDescription)
                } else {
                    self.receive(on: conn)
                }
            }
        }
    }

    private func dispatch(_ frame: Data) {
        guard let msg = try? ServerMessage.decode(frame) else { return }
        if !handshakeDone {
            switch msg {
            case .welcome(let w):
                handshakeDone = true
                backoff = .milliseconds(500)
                capabilities = w.capabilities
                state = .connected(daemonVersion: w.daemon)
                onConnected?()
            case .error(let e):
                fail(e.message)
            default:
                fail("Unexpected message before handshake.")
            }
            return
        }
        onMessage?(msg)
    }

    private func fail(_ reason: String) {
        connection?.cancel()
        connection = nil
        state = .disconnected(reason: reason)
        onDisconnected?()
        guard !stopped else { return }
        let delay = backoff
        backoff = min(backoff * 2, .seconds(5))
        reconnectTask = Task { [weak self] in
            try? await Task.sleep(for: delay)
            guard !Task.isCancelled else { return }
            self?.connect()
        }
    }
}
