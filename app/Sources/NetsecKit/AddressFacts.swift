// Plain-language facts about an address or port, for the flow inspector.
// Pure and offline: classification uses the address bits, services a fixed table.

import Foundation

public enum AddressKind: Sendable, Equatable {
    case loopback, privateNet, linkLocal, multicast, broadcast, cgnat, gateway, publicNet, unspecified, unknown
}

/// When the flow inspector may ask the resolver for an address's name.
public enum ReverseDNSPolicy: Sendable, Equatable {
    /// Local addresses: looked up as soon as the flow is shown.
    case automatic
    /// Public addresses: the query leaves the Mac, so only on request.
    case onRequest
    /// No useful name (loopback, group or unreadable addresses): no row.
    case never
}

public enum AddressFacts {
    /// Classifies `ip`. The default gateway wins over the private/other classification.
    /// IPv4-mapped IPv6 (`::ffff:a.b.c.d`) is classified as its IPv4 address.
    public static func kind(_ ip: String, gateway: String?) -> AddressKind {
        guard let addr = parse(ip) else { return .unknown }
        if let gateway, let gw = parse(gateway), gw == addr { return .gateway }
        return addr.count == 4 ? classifyV4(addr) : classifyV6(addr)
    }

    /// Well-known service name for a port, or nil. Fixed table: `getservbyport`
    /// depends on /etc/services and names some ports (5223) wrongly.
    public static func service(port: UInt16, proto: L4Proto) -> String? {
        switch (port, proto) {
        case (443, .tcp): "HTTPS"
        case (443, .udp): "QUIC (HTTP/3)"
        case (53, .tcp), (53, .udp): "DNS"
        case (853, .tcp): "DNS over TLS"
        case (5353, .udp): "mDNS (Bonjour)"
        case (123, .udp): "NTP"
        case (22, .tcp): "SSH"
        case (80, .tcp): "HTTP"
        case (993, .tcp): "IMAPS"
        case (587, .tcp): "SMTP submission"
        case (3389, .tcp), (3389, .udp): "RDP"
        case (5223, .tcp): "Apple Push"
        case (5228, .tcp): "Google Push"
        case (67, .udp), (68, .udp): "DHCP"
        case (1900, .udp): "SSDP"
        default: nil
        }
    }

    /// Address bytes: 4 for IPv4 (also for IPv4-mapped IPv6), 16 for IPv6; nil if invalid.
    private static func parse(_ ip: String) -> [UInt8]? {
        var v4 = in_addr()
        if inet_pton(AF_INET, ip, &v4) == 1 {
            return withUnsafeBytes(of: &v4) { Array($0) }
        }
        var v6 = in6_addr()
        if inet_pton(AF_INET6, ip, &v6) == 1 {
            let b = withUnsafeBytes(of: &v6) { Array($0) }
            let mapped = b[0..<10].allSatisfy { $0 == 0 } && b[10] == 0xff && b[11] == 0xff
            return mapped ? Array(b[12..<16]) : b
        }
        return nil
    }

    private static func classifyV4(_ a: [UInt8]) -> AddressKind {
        switch (a[0], a[1]) {
        case (255, 255) where a[2] == 255 && a[3] == 255: .broadcast
        case (127, _): .loopback
        case (169, 254): .linkLocal
        case (224...239, _): .multicast
        case (10, _), (192, 168): .privateNet
        case (172, 16...31): .privateNet
        case (100, 64...127): .cgnat
        case (0, _): .unspecified
        default: .publicNet
        }
    }

    private static func classifyV6(_ a: [UInt8]) -> AddressKind {
        if a.dropLast().allSatisfy({ $0 == 0 }) {
            switch a[15] {
            case 1: return .loopback
            case 0: return .unspecified // ::
            default: break
            }
        }
        if a[0] == 0xfe && (a[1] & 0xc0) == 0x80 { return .linkLocal }
        if a[0] == 0xff { return .multicast }
        if (a[0] & 0xfe) == 0xfc { return .privateNet }
        return .publicNet
    }
}

extension AddressKind {
    public var label: String {
        switch self {
        case .loopback: "Loopback (this Mac)"
        case .privateNet: "Private network"
        case .linkLocal: "Link-local"
        case .multicast: "Multicast"
        case .broadcast: "Broadcast"
        case .cgnat: "Carrier-grade NAT"
        case .gateway: "Your router (default gateway)"
        case .publicNet: "Public internet"
        case .unspecified: "Unspecified"
        case .unknown: "Unknown"
        }
    }

    public var explanation: String {
        switch self {
        case .loopback: "This Mac talking to itself; the traffic never leaves the machine."
        case .privateNet: "An address on a local network, such as your home or office LAN; traffic stays inside that network."
        case .linkLocal: "A self-assigned address that only works on the directly connected network segment."
        case .multicast: "A group address: one message sent to every device on the network that has joined the group."
        case .broadcast: "A message sent to every device on the local network at once."
        case .cgnat: "A shared address used by internet providers to serve many customers behind one public address."
        case .gateway: "The device that connects your network to the internet, usually your router."
        case .publicNet: "An address on the public internet, outside your own network."
        case .unspecified: "An unspecified address (0.0.0.0 or ::), used before a device has an address."
        case .unknown: "This address could not be read, so it is not classified."
        }
    }

    public var reverseDNS: ReverseDNSPolicy {
        switch self {
        case .privateNet, .linkLocal, .cgnat, .gateway: .automatic
        case .publicNet: .onRequest
        case .loopback, .multicast, .broadcast, .unspecified, .unknown: .never
        }
    }
}
