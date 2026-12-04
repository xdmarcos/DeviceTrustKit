import Foundation
import Testing
@testable import DeviceTrustKit

extension ProbeEnvironment {
    /// A clean, non-jailbroken, non-instrumented App Store device.
    static func clean() -> ProbeEnvironment {
        ProbeEnvironment(
            fileExists: { _ in false },
            canWriteOutsideSandbox: { false },
            loadedImages: { ["/usr/lib/libSystem.B.dylib", "/System/Library/Frameworks/UIKit.framework/UIKit"] },
            processEnvironment: { [:] },
            isDebuggerAttached: { false },
            isLocalPortOpen: { _ in false },
            hasEmbeddedProvisioningProfile: { false },
            mainBinaryCryptID: { 1 },
            hardwareModel: { "iPhone17,1" }
        )
    }
}

final class InMemoryStore: SecureStore, @unchecked Sendable {
    private let lock = NSLock()
    private var values: [String: String] = [:]
    func read(_ key: String) -> String? { lock.withLock { values[key] } }
    func write(_ value: String, for key: String) { lock.withLock { values[key] = value } }
}

@Suite("Integrity probes")
struct IntegrityProbeTests {
    @Test func cleanDeviceReportsNothing() {
        let env = ProbeEnvironment.clean()
        #expect(JailbreakProbe.indicators(env).isEmpty)
        #expect(HookProbe.indicators(env).isEmpty)
        #expect(EnvironmentProbe.repackagingIndicators(env).isEmpty)
    }

    @Test func rootlessJailbreakIsDetected() {
        var env = ProbeEnvironment.clean()
        env.fileExists = { $0 == "/var/jb" }
        #expect(JailbreakProbe.indicators(env) == ["path:/var/jb"])
    }

    @Test func sandboxEscapeAndInsertedLibrariesAreReported() {
        var env = ProbeEnvironment.clean()
        env.canWriteOutsideSandbox = { true }
        env.processEnvironment = { ["DYLD_INSERT_LIBRARIES": "/tmp/x.dylib"] }
        #expect(JailbreakProbe.indicators(env) == ["sandbox-write", "dyld-insert-libraries"])
    }

    @Test(arguments: [
        "/private/var/containers/Bundle/Application/X/App.app/Frameworks/FridaGadget.dylib",
        "/usr/lib/TweakInject/Foo.dylib",
        "/var/jb/usr/lib/libellekit.dylib",
    ])
    func hookingFrameworkImagesAreDetected(image: String) {
        var env = ProbeEnvironment.clean()
        env.loadedImages = { ["/usr/lib/libSystem.B.dylib", image] }
        #expect(HookProbe.indicators(env).count == 1)
    }

    @Test func fridaServerPortIsDetected() {
        var env = ProbeEnvironment.clean()
        env.isLocalPortOpen = { $0 == 27042 }
        #expect(HookProbe.indicators(env) == ["port:27042"])
    }

    @Test func repackagedBuildIsReported() {
        var env = ProbeEnvironment.clean()
        env.hasEmbeddedProvisioningProfile = { true }
        env.mainBinaryCryptID = { 0 }
        #expect(EnvironmentProbe.repackagingIndicators(env) == ["embedded-provisioning-profile", "unencrypted-main-binary"])
    }
}

@Suite("Device identity")
struct DeviceIdentityTests {
    @Test func installIDIsStableAcrossRuns() {
        let identity = DeviceIdentity(store: InMemoryStore())
        let first = identity.resolve(currentVendorID: "V1")
        let second = identity.resolve(currentVendorID: "V1")
        #expect(first.installID == second.installID)
        #expect(!first.reinstallDetected)
        #expect(!second.reinstallDetected)
    }

    @Test func vendorIDChangeWithSurvivingKeychainMeansReinstall() {
        let store = InMemoryStore()
        let identity = DeviceIdentity(store: store)
        let before = identity.resolve(currentVendorID: "V1")
        let after = identity.resolve(currentVendorID: "V2") // IDFV reset on uninstall, Keychain survived
        #expect(after.installID == before.installID)
        #expect(after.reinstallDetected)
    }
}

@Suite("Public schema")
struct SchemaTests {
    @Test func signalsRoundTripThroughJSON() async throws {
        let signals = await DeviceTrust.collectSignals(
            environment: .clean(),
            identity: DeviceIdentity(store: InMemoryStore()),
            vendorID: "V1",
            osVersion: "27.0",
            screenCaptured: false
        )
        #expect(signals.schemaVersion == DeviceSignals.currentSchemaVersion)
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        let data = try encoder.encode(signals)
        let decoded = try decoder.decode(DeviceSignals.self, from: data)
        #expect(decoded.installID == signals.installID)
        #expect(decoded.hookIndicators == signals.hookIndicators)
    }
}
