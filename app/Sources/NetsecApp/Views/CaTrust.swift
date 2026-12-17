import Foundation
import NetsecKit
import Security

/// Checks, as the logged-in user, whether this Mac trusts the netsec inspection CA.
///
/// The CA certificate itself is evaluated, so the answer is what the system gives for a chain
/// that ends at it. It follows the user's trust settings and turns to "trusted" as soon as the
/// user sets "Always Trust" in Keychain Access.
///
/// 1. Evaluate the certificate with the system basic X.509 policy (`SecTrustEvaluateWithError`);
///    this builds the chain against the system roots plus the user and admin trust settings.
///    The SSL policy is not used here: it checks the certificate as a server certificate and
///    rejects any CA ("extended key usage does not match"), trusted or not.
/// 2. When step 1 fails, read the trust settings of the user and admin domains directly
///    (`SecTrustSettingsCopyTrustSettings`), because "Always Trust" can be limited to the SSL
///    policy, which the basic policy doesn't match: trusted if an entry that applies to SSL says
///    "trust as root", not trusted if one says "deny" or there is none.
///
/// Nothing is changed and no `security` command runs. A certificate that can't be read gives `.unknown`.
enum CaTrust {
    static func evaluate(certDER: Data) -> TrustState {
        guard let cert = SecCertificateCreateWithData(nil, certDER as CFData) else { return .unknown }
        if evaluateChain(cert) { return .trusted }
        for domain in [SecTrustSettingsDomain.user, .admin] {
            switch settingsVerdict(cert, domain) {
            case .trusted: return .trusted
            case .notTrusted: return .notTrusted
            case .unknown: continue
            }
        }
        return .notTrusted
    }

    private static func evaluateChain(_ cert: SecCertificate) -> Bool {
        var trust: SecTrust?
        guard SecTrustCreateWithCertificates(cert, SecPolicyCreateBasicX509(), &trust) == errSecSuccess,
              let trust else { return false }
        SecTrustSetNetworkFetchAllowed(trust, false)
        return SecTrustEvaluateWithError(trust, nil)
    }

    private static let sslPolicyOID = "1.2.840.113635.100.1.3"

    /// `.trusted` / `.notTrusted` when this domain has a setting for SSL, `.unknown` when it has none.
    private static func settingsVerdict(_ cert: SecCertificate, _ domain: SecTrustSettingsDomain) -> TrustState {
        var raw: CFArray?
        guard SecTrustSettingsCopyTrustSettings(cert, domain, &raw) == errSecSuccess,
              let settings = raw as? [[String: Any]] else { return .unknown }
        // An empty list means "always trust" for every use.
        if settings.isEmpty { return .trusted }
        var verdict = TrustState.unknown
        for entry in settings {
            if let policy = entry[kSecTrustSettingsPolicy as String] {
                let props = SecPolicyCopyProperties(policy as! SecPolicy) as? [String: Any]
                guard props?[kSecPolicyOid as String] as? String == sslPolicyOID else { continue }
            }
            let result = (entry[kSecTrustSettingsResult as String] as? NSNumber)?.uint32Value
                ?? SecTrustSettingsResult.trustRoot.rawValue
            switch result {
            case SecTrustSettingsResult.trustRoot.rawValue, SecTrustSettingsResult.trustAsRoot.rawValue:
                if verdict != .notTrusted { verdict = .trusted }
            case SecTrustSettingsResult.deny.rawValue:
                verdict = .notTrusted
            default:
                break
            }
        }
        return verdict
    }
}
