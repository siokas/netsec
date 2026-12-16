import Testing
@testable import NetsecKit

@Suite struct AddressFactsTests {
    @Test(arguments: [
        ("127.0.0.1", AddressKind.loopback),
        ("::1", .loopback),
        ("10.0.79.1", .privateNet),
        ("172.16.5.5", .privateNet),
        ("192.168.1.20", .privateNet),
        ("fd12::1", .privateNet),
        ("169.254.3.3", .linkLocal),
        ("fe80::1", .linkLocal),
        ("224.0.0.251", .multicast),
        ("ff02::fb", .multicast),
        ("255.255.255.255", .broadcast),
        ("100.64.1.1", .cgnat),
        ("1.1.1.1", .publicNet),
        ("2606:4700::1111", .publicNet),
        ("172.32.0.1", .publicNet),
        ("::ffff:192.168.1.5", .privateNet),
        ("::ffff:8.8.8.8", .publicNet),
        ("0.0.0.0", .unspecified),
        ("0.1.2.3", .unspecified),
        ("::", .unspecified),
        ("nope", .unknown),
        ("", .unknown),
    ])
    func kinds(ip: String, expected: AddressKind) {
        #expect(AddressFacts.kind(ip, gateway: nil) == expected)
    }

    @Test func gatewayWinsOverPrivate() {
        #expect(AddressFacts.kind("10.0.79.1", gateway: "10.0.79.1") == .gateway)
        #expect(AddressFacts.kind("10.0.79.2", gateway: "10.0.79.1") == .privateNet)
        #expect(AddressFacts.kind("10.0.79.1", gateway: "garbage") == .privateNet)
    }

    @Test(arguments: [
        (UInt16(443), L4Proto.tcp, "HTTPS"),
        (443, .udp, "QUIC (HTTP/3)"),
        (53, .tcp, "DNS"),
        (53, .udp, "DNS"),
        (5353, .udp, "mDNS (Bonjour)"),
        (123, .udp, "NTP"),
        (22, .tcp, "SSH"),
        (3389, .tcp, "RDP"),
        (3389, .udp, "RDP"),
        (5223, .tcp, "Apple Push"),
    ])
    func services(port: UInt16, proto: L4Proto, name: String) {
        #expect(AddressFacts.service(port: port, proto: proto) == name)
    }

    @Test func unknownPortIsNil() {
        #expect(AddressFacts.service(port: 49152, proto: .tcp) == nil)
        #expect(AddressFacts.service(port: 22, proto: .udp) == nil)
    }

    @Test func everyKindHasText() {
        let all: [AddressKind] = [.loopback, .privateNet, .linkLocal, .multicast, .broadcast, .cgnat, .gateway, .publicNet, .unspecified, .unknown]
        for k in all {
            #expect(!k.label.isEmpty)
            #expect(!k.explanation.isEmpty)
        }
        #expect(AddressKind.gateway.label == "Your router (default gateway)")
        #expect(AddressKind.unspecified.label == "Unspecified")
        #expect(AddressKind.unspecified.explanation == "An unspecified address (0.0.0.0 or ::), used before a device has an address.")
    }

    @Test func reverseDNSOnlyAutomaticForLocalKinds() {
        for k: AddressKind in [.privateNet, .linkLocal, .cgnat, .gateway] {
            #expect(k.reverseDNS == .automatic)
        }
        #expect(AddressKind.publicNet.reverseDNS == .onRequest)
        for k: AddressKind in [.loopback, .multicast, .broadcast, .unspecified, .unknown] {
            #expect(k.reverseDNS == .never)
        }
    }
}
