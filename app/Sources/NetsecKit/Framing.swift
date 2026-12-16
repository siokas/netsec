import Foundation

/// `[u32 big-endian length][payload]` framing, matching crates/proto/src/frame.rs.
public enum Framing {
    public static let maxFrameLength = 1024 * 1024

    public enum FramingError: Error, Equatable {
        case frameTooLarge(Int)
    }

    public static func encode(_ payload: Data) throws -> Data {
        guard payload.count <= maxFrameLength else { throw FramingError.frameTooLarge(payload.count) }
        var out = Data(capacity: 4 + payload.count)
        var len = UInt32(payload.count).bigEndian
        withUnsafeBytes(of: &len) { out.append(contentsOf: $0) }
        out.append(payload)
        return out
    }
}

/// Accumulates bytes from the socket and yields complete frames.
public struct FrameDecoder: Sendable {
    private var buffer = Data()

    public init() {}

    public mutating func append(_ data: Data) {
        buffer.append(data)
    }

    /// Next complete payload, `nil` if more bytes are needed. Throws on an
    /// oversized frame (the connection must then be dropped).
    public mutating func next() throws -> Data? {
        guard buffer.count >= 4 else { return nil }
        let start = buffer.startIndex
        let len = buffer[start..<start + 4].reduce(0) { ($0 << 8) | Int($1) }
        guard len <= Framing.maxFrameLength else { throw Framing.FramingError.frameTooLarge(len) }
        guard buffer.count >= 4 + len else { return nil }
        let payload = Data(buffer[start + 4..<start + 4 + len])
        buffer.removeSubrange(start..<start + 4 + len)
        return payload
    }
}
