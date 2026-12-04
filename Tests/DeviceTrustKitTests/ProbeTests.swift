import Foundation
import MachO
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

@Suite("Mach-O inspection")
struct MachOInspectorTests {
    /// Regression (found on device 2026-12-04): with libraries injected, image 0 was not the app,
    /// so the cryptid probe read the wrong image and `unencrypted-main-binary` went missing.
    @Test func mainExecutableIsFoundByFileTypeNotByPosition() {
        let dylib = UInt32(MH_DYLIB), executable = UInt32(MH_EXECUTE)
        #expect(MachOInspector.mainExecutableIndex(fileTypes: [dylib, dylib, executable, dylib]) == 2)
        #expect(MachOInspector.mainExecutableIndex(fileTypes: [executable, dylib]) == 0)
        #expect(MachOInspector.mainExecutableIndex(fileTypes: [dylib, dylib]) == nil)
    }

    @Test(arguments: [UInt32(0), 1])
    func cryptIDIsReadFromEncryptionLoadCommand(cryptid: UInt32) {
        var image = SyntheticImage()
        image.encryption.cryptid = cryptid
        #expect(image.withHeader(MachOInspector.cryptID(of:)) == cryptid)
    }

    @Test func imageWithoutEncryptionCommandHasNoCryptID() {
        var image = SyntheticImage()
        image.encryption.cmd = UInt32(LC_UUID)
        #expect(image.withHeader(MachOInspector.cryptID(of:)) == nil)
    }
}

/// A minimal 64-bit Mach-O header followed by one encryption load command, laid out in memory.
private struct SyntheticImage {
    var header = mach_header_64(
        magic: MH_MAGIC_64, cputype: CPU_TYPE_ARM64, cpusubtype: 0, filetype: UInt32(MH_EXECUTE),
        ncmds: 1, sizeofcmds: UInt32(MemoryLayout<encryption_info_command_64>.size), flags: 0, reserved: 0)
    var encryption = encryption_info_command_64(
        cmd: UInt32(LC_ENCRYPTION_INFO_64), cmdsize: UInt32(MemoryLayout<encryption_info_command_64>.size),
        cryptoff: 16384, cryptsize: 16384, cryptid: 1, pad: 0)

    func withHeader<R>(_ body: (UnsafePointer<mach_header>) -> R) -> R {
        let headerSize = MemoryLayout<mach_header_64>.size
        let buffer = UnsafeMutableRawPointer.allocate(
            byteCount: headerSize + MemoryLayout<encryption_info_command_64>.size,
            alignment: MemoryLayout<mach_header_64>.alignment)
        defer { buffer.deallocate() }
        buffer.storeBytes(of: header, as: mach_header_64.self)
        buffer.storeBytes(of: encryption, toByteOffset: headerSize, as: encryption_info_command_64.self)
        return body(buffer.assumingMemoryBound(to: mach_header.self))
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

    /// Regression (found on device 2026-12-04): the first `collectSignals()` after a reinstall
    /// consumed the flag, and the next call in the same launch reported `false`.
    @Test func reinstallIsReportedByEveryCallInTheLaunch() async {
        let store = InMemoryStore()
        func launch() -> LaunchIdentity { LaunchIdentity(identity: DeviceIdentity(store: store)) }
        func collect(_ identity: LaunchIdentity, vendorID: String) async -> DeviceSignals {
            await DeviceTrust.collectSignals(
                environment: .clean(), identity: identity, vendorID: vendorID,
                osVersion: "27.0", screenCaptured: false)
        }

        let firstInstall = launch()
        #expect(await !collect(firstInstall, vendorID: "V1").reinstallDetected)

        let afterReinstall = launch() // IDFV reset on uninstall, Keychain survived
        #expect(await collect(afterReinstall, vendorID: "V2").reinstallDetected)
        #expect(await collect(afterReinstall, vendorID: "V2").reinstallDetected)

        let nextLaunch = launch()
        #expect(await !collect(nextLaunch, vendorID: "V2").reinstallDetected)
    }

    @Test func missingVendorIDIsNotCachedForTheLaunch() {
        let store = InMemoryStore()
        _ = DeviceIdentity(store: store).resolve(currentVendorID: "V1")
        let identity = LaunchIdentity(identity: DeviceIdentity(store: store))
        #expect(!identity.resolve(currentVendorID: nil).reinstallDetected) // before first unlock
        #expect(identity.resolve(currentVendorID: "V2").reinstallDetected)
    }
}

@Suite("Public schema")
struct SchemaTests {
    @Test func signalsRoundTripThroughJSON() async throws {
        let signals = await DeviceTrust.collectSignals(
            environment: .clean(),
            identity: LaunchIdentity(identity: DeviceIdentity(store: InMemoryStore())),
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
