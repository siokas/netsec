import Foundation

/// Reverse DNS names (PTR) through the system resolver, for the selected flow
/// only. Results, misses included, are cached for the session.
@MainActor
final class ReverseDNS {
    static let shared = ReverseDNS()

    /// `.some(nil)` is a cached miss.
    private var cache: [String: String?] = [:]
    private var pending: [String: Task<String?, Never>] = [:]
    /// Blocking lookups run here, one at a time, so a slow resolver cannot
    /// tie up the Swift concurrency pool.
    nonisolated private static let queue = DispatchQueue(label: "netsec.reverse-dns", qos: .utility)

    private init() {}

    /// The cached answer, without a lookup: nil if never looked up.
    func cached(_ ip: String) -> String?? { cache[ip] }

    func name(for ip: String) async -> String? {
        if let hit = cache[ip] { return hit }
        if let task = pending[ip] { return await task.value }
        let task = Task { await Self.lookupOnQueue(ip) }
        pending[ip] = task
        let name = await task.value
        cache.updateValue(name, forKey: ip)
        pending[ip] = nil
        return name
    }

    nonisolated private static func lookupOnQueue(_ ip: String) async -> String? {
        await withCheckedContinuation { (cont: CheckedContinuation<String?, Never>) in
            queue.async { cont.resume(returning: lookup(ip)) }
        }
    }

    /// Blocking `getnameinfo` with `NI_NAMEREQD`; run on `queue`.
    nonisolated private static func lookup(_ ip: String) -> String? {
        var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
        var rc: Int32 = -1
        var v4 = sockaddr_in()
        var v6 = sockaddr_in6()
        if inet_pton(AF_INET, ip, &v4.sin_addr) == 1 {
            v4.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
            v4.sin_family = sa_family_t(AF_INET)
            let len = socklen_t(v4.sin_len)
            rc = withUnsafePointer(to: v4) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    getnameinfo($0, len, &host, socklen_t(host.count), nil, 0, NI_NAMEREQD)
                }
            }
        } else if inet_pton(AF_INET6, ip, &v6.sin6_addr) == 1 {
            v6.sin6_len = UInt8(MemoryLayout<sockaddr_in6>.size)
            v6.sin6_family = sa_family_t(AF_INET6)
            let len = socklen_t(v6.sin6_len)
            rc = withUnsafePointer(to: v6) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    getnameinfo($0, len, &host, socklen_t(host.count), nil, 0, NI_NAMEREQD)
                }
            }
        }
        guard rc == 0 else { return nil }
        let name = String(decoding: host.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
        return name.isEmpty ? nil : name
    }
}
