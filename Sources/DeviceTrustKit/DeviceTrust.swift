import Foundation
import UIKit

/// The whole public surface of the SDK. Keep it this small: every public symbol is a
/// backward-compatibility promise to the apps that integrate it.
public enum DeviceTrust {
    /// Sent with every report. Bump it when a probe's coverage or output changes, not only the
    /// API: otherwise a silenced probe looks like an older SDK that never had it (CHANGELOG.md).
    public static let sdkVersion = "0.2.0"

    /// One identity resolution per process, shared by every `collectSignals()` call.
    static let launchIdentity = LaunchIdentity(identity: DeviceIdentity(store: KeychainStore(service: "dev.devicetrustkit")))

    /// Collects one snapshot of integrity, identity and context signals.
    @MainActor
    public static func collectSignals() async -> DeviceSignals {
        await collectSignals(
            environment: .live,
            identity: launchIdentity,
            vendorID: UIDevice.current.identifierForVendor?.uuidString,
            osVersion: UIDevice.current.systemVersion,
            screenCaptured: ScreenCaptureProbe.isCaptured()
        )
    }

    /// Generates an App Attest key and attestation for a server-issued challenge.
    public static func attest(challenge: Data) async throws -> AttestationResult {
        try await AppAttest.attest(challenge: challenge)
    }

    /// Signs a request body with a previously attested key.
    public static func assertion(keyID: String, requestBody: Data) async throws -> Data {
        try await AppAttest.assertion(keyID: keyID, requestBody: requestBody)
    }

    @MainActor public static func startBehaviorCapture() { BehaviorCapture.shared.start() }
    @MainActor public static func stopBehaviorCapture() { BehaviorCapture.shared.stop() }
    /// The gestures captured so far, without clearing them.
    @MainActor public static func behaviorSnapshot() -> BehaviorSnapshot { BehaviorCapture.shared.snapshot() }
    /// The gestures captured since the last drain, then clears them: call it when sending to the
    /// server, so each report carries only new gestures.
    @MainActor public static func drainBehaviorSnapshot() -> BehaviorSnapshot { BehaviorCapture.shared.drain() }

    // Internal seam for tests.
    static func collectSignals(
        environment env: ProbeEnvironment,
        identity: LaunchIdentity,
        vendorID: String?,
        osVersion: String,
        screenCaptured: Bool
    ) async -> DeviceSignals {
        // Socket connect and file probes are blocking: keep them off the main thread.
        let probed = await Task.detached(priority: .utility) {
            (jailbreak: JailbreakProbe.indicators(env),
             hooks: HookProbe.indicators(env),
             debugger: env.isDebuggerAttached(),
             simulator: EnvironmentProbe.isSimulator(env),
             repackaging: EnvironmentProbe.repackagingIndicators(env),
             model: env.hardwareModel())
        }.value
        let resolved = identity.resolve(currentVendorID: vendorID)

        return DeviceSignals(
            schemaVersion: DeviceSignals.currentSchemaVersion,
            collectedAt: Date(),
            jailbreakIndicators: probed.jailbreak,
            hookIndicators: probed.hooks,
            debuggerAttached: probed.debugger,
            isSimulator: probed.simulator,
            repackagingIndicators: probed.repackaging,
            screenCaptured: screenCaptured,
            installID: resolved.installID,
            reinstallDetected: resolved.reinstallDetected,
            osVersion: osVersion,
            hardwareModel: probed.model,
            sdkVersion: sdkVersion
        )
    }
}
