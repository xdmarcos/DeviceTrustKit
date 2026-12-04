import CryptoKit
import DeviceCheck
import Foundation

/// App Attest is the root of trust: the other probes can be hooked, but an attestation
/// is signed by the Secure Enclave and verified by Apple, so the server can trust it.
///
/// Integration note for host apps: the HOST APP target needs the
/// `com.apple.developer.devicecheck.appattest-environment` entitlement
/// (`development` while testing, `production` for release). An SDK cannot carry it.
enum AppAttest {
    static func attest(challenge: Data) async throws -> AttestationResult {
        let service = DCAppAttestService.shared
        guard service.isSupported else { throw DeviceTrustError.appAttestUnsupported } // false on simulator
        let keyID = try await service.generateKey()
        let clientDataHash = Data(SHA256.hash(data: challenge))
        let attestation = try await service.attestKey(keyID, clientDataHash: clientDataHash)
        return AttestationResult(keyID: keyID, attestationObject: attestation)
    }

    /// Per-request proof that the call comes from the attested app instance.
    static func assertion(keyID: String, requestBody: Data) async throws -> Data {
        let clientDataHash = Data(SHA256.hash(data: requestBody))
        return try await DCAppAttestService.shared.generateAssertion(keyID, clientDataHash: clientDataHash)
    }
}
