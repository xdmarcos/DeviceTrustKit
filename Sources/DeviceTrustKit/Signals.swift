import Foundation

/// Raw device signals. The SDK never decides "fraud / not fraud" on device:
/// any on-device verdict can be hooked and flipped, so scoring belongs on the server.
///
/// Backward compatibility: only ever *add* optional fields and bump `currentSchemaVersion`.
/// Never rename or remove a field that shipped.
public struct DeviceSignals: Codable, Sendable, Equatable {
    public static let currentSchemaVersion = 1

    public let schemaVersion: Int
    public let collectedAt: Date

    // Integrity
    public let jailbreakIndicators: [String]
    public let hookIndicators: [String]
    public let debuggerAttached: Bool
    public let isSimulator: Bool
    public let repackagingIndicators: [String]
    public let screenCaptured: Bool

    // Identity
    public let installID: String
    public let reinstallDetected: Bool

    // Context the server needs to interpret the signals above
    public let osVersion: String
    public let hardwareModel: String
    public let sdkVersion: String
}

public struct AttestationResult: Sendable {
    public let keyID: String
    /// CBOR attestation object. Send it to your server, which verifies it against Apple.
    public let attestationObject: Data
}

public enum DeviceTrustError: Error, Sendable {
    case appAttestUnsupported
}
