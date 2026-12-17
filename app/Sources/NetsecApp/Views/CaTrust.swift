import Foundation
import NetsecKit
import Security

/// Checks, as the logged-in user, whether this Mac trusts the netsec inspection CA.
///
/// The CA certificate itself is evaluated, so the answer follows the user's trust settings and turns
/// to "trusted" as soon as the user sets "Always Trust" in Keychain Access. The decision is
/// `TrustDecision.decide` (pure, tested); this file only extracts its inputs:
///
/// 1. The SSL trust settings of the user and admin domains (`SecTrustSettingsCopyTrustSettings`).
///    A deny for SSL wins over everything. Entries limited by application, policy string or key
///    usage are ignored: they are not full SSL trust.
/// 2. The validity dates: an expired or not yet valid CA is not trusted.
/// 3. A chain evaluation with the basic X.509 policy (`SecTrustEvaluateWithError`). The SSL policy
///    is not used: it checks the certificate as a server certificate and rejects any CA
///    ("extended key usage does not match"), trusted or not.
/// 4. Otherwise an explicit SSL trust-root setting, because "Always Trust" limited to the SSL policy
///    is not matched by the basic policy.
///
/// Nothing is changed and no `security` command runs. A certificate that can't be read gives `.unknown`.
enum CaTrust {
    static func evaluate(certDER: Data) -> TrustState {
        guard let cert = SecCertificateCreateWithData(nil, certDER as CFData),
              let (notBefore, notAfter) = validity(cert) else { return .unknown }
        return TrustDecision.decide(now: Date(), notBefore: notBefore, notAfter: notAfter,
                                    user: setting(cert, .user), admin: setting(cert, .admin),
                                    chainTrusted: evaluateChain(cert))
    }

    private static func validity(_ cert: SecCertificate) -> (Date, Date)? {
        guard let from = SecCertificateCopyNotValidBeforeDate(cert) as Date?,
              let to = SecCertificateCopyNotValidAfterDate(cert) as Date? else { return nil }
        return (from, to)
    }

    private static func evaluateChain(_ cert: SecCertificate) -> Bool {
        var trust: SecTrust?
        guard SecTrustCreateWithCertificates(cert, SecPolicyCreateBasicX509(), &trust) == errSecSuccess,
              let trust else { return false }
        SecTrustSetNetworkFetchAllowed(trust, false)
        return SecTrustEvaluateWithError(trust, nil)
    }

    private static func setting(_ cert: SecCertificate, _ domain: SecTrustSettingsDomain) -> SslSetting {
        var raw: CFArray?
        guard SecTrustSettingsCopyTrustSettings(cert, domain, &raw) == errSecSuccess,
              let list = raw as? [[String: Any]] else { return .none }
        return TrustDecision.sslSetting(list.map(entry))
    }

    private static func entry(_ d: [String: Any]) -> TrustSettingEntry {
        var oid: String?
        if let p = d[kSecTrustSettingsPolicy as String], CFGetTypeID(p as CFTypeRef) == SecPolicyGetTypeID() {
            let policy = p as! SecPolicy
            oid = (SecPolicyCopyProperties(policy) as? [String: Any])?[kSecPolicyOid as String] as? String
            // A policy whose OID can't be read is not SSL.
            if oid == nil { oid = "unknown" }
        }
        let constrained = d[kSecTrustSettingsApplication as String] != nil
            || d[kSecTrustSettingsPolicyString as String] != nil
            || d[kSecTrustSettingsKeyUsage as String] != nil
        return TrustSettingEntry(policyOID: oid, constrained: constrained,
                                 result: (d[kSecTrustSettingsResult as String] as? NSNumber)?.uint32Value)
    }
}
