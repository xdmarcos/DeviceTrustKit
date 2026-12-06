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
            hardwareModel: { "iPhone17,1" },
            executableRegions: { [MemoryRegion(start: 0x1_0000_0000, size: 0x4000, machOFileType: UInt32(MH_DYLIB))] },
            knownCodeRanges: { [0x1_0000_0000..<0x1_0000_8000] },
            knownImageUUIDs: { [] }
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

    // Regression for the iOS 26 Frida finding (2026-12-06): `frida -U -f` maps its gadget through
    // the debugger, so dyld never lists it and the name and port checks report nothing.
    @Test func debuggerMappedGadgetIsDetectedAsHiddenMachO() {
        var env = ProbeEnvironment.clean()
        env.executableRegions = {
            [MemoryRegion(start: 0x1_0000_0000, size: 0x4000, machOFileType: UInt32(MH_DYLIB)),   // the app: known
             MemoryRegion(start: 0x2_8000_0000, size: 0x2_0000, machOFileType: UInt32(MH_DYLIB),
                          installName: "FridaGadget.dylib")] // injected gadget
        }
        #expect(HookProbe.indicators(env) == ["hidden-macho:dylib:FridaGadget.dylib+128K"])
    }

    // Regression for the clean device run (2026-12-06): libobjc's block trampolines remap
    // libobjc-trampolines.dylib's first pages, Mach-O header included, to a new address.
    @Test func remappedAliasOfALoadedImageIsNotReported() {
        let trampolines = UUID()
        var env = ProbeEnvironment.clean()
        env.knownImageUUIDs = { [trampolines] }
        env.executableRegions = {
            [MemoryRegion(start: 0x1_00E9_C000, size: 0xC000, machOFileType: UInt32(MH_DYLIB),
                          installName: "libobjc-trampolines.dylib", uuid: trampolines)]
        }
        #expect(HookProbe.indicators(env).isEmpty)
    }

    // The name is attacker-controlled: a gadget renamed to look like the trampolines is still
    // caught because its UUID belongs to no loaded image.
    @Test func renamedGadgetIsStillReported() {
        var env = ProbeEnvironment.clean()
        env.knownImageUUIDs = { [UUID()] }
        env.executableRegions = {
            [MemoryRegion(start: 0x2_8000_0000, size: 0x2_0000, machOFileType: UInt32(MH_DYLIB),
                          installName: "libobjc-trampolines.dylib", uuid: UUID())]
        }
        #expect(HookProbe.indicators(env) == ["hidden-macho:dylib:libobjc-trampolines.dylib+128K"])
    }

    @Test func otherUnknownExecutableMemoryIsReportedWithLowerConfidence() {
        var env = ProbeEnvironment.clean()
        env.executableRegions = { [MemoryRegion(start: 0x3_0000_0000, size: 0x4000, machOFileType: nil)] }
        #expect(HookProbe.indicators(env) == ["unbacked-exec:1x+16K"])
    }

    // Regression for the Frida run on device (2026-12-06): 869 per-region entries, 33 KB, each
    // with an ASLR address. Now: image entries without addresses, one summary for the rest.
    @Test func injectedGadgetReportIsCompactAndHasNoAddresses() {
        var regions = [MemoryRegion(start: 0x1_0380_0000, size: 0x8000, machOFileType: UInt32(MH_DYLIB),
                                    installName: "FridaGadget.dylib", uuid: UUID())]
        regions += (1...863).map { MemoryRegion(start: 0x1_0380_0000 + UInt64($0) * 0x8000, size: 0x8000, machOFileType: nil) }
        regions.append(MemoryRegion(start: 0x3_0000_0000, size: 0x1C000, machOFileType: nil))
        let hits = HookProbe.unknownCodeIndicators(regions: regions, known: [])
        #expect(hits == ["hidden-macho:dylib:FridaGadget.dylib+32K", "unbacked-exec:864x+27728K"])
        #expect(!hits.contains { $0.contains("@") || $0.contains("0x") })
    }

    @Test func hiddenMachOEntriesAndNamesAreCapped() {
        let longName = String(repeating: "a", count: 500) + ".dylib"
        let regions = (0..<20).map {
            MemoryRegion(start: UInt64($0) * 0x1_0000, size: 0x4000, machOFileType: UInt32(MH_DYLIB),
                         installName: longName, uuid: UUID())
        }
        let hits = HookProbe.unknownCodeIndicators(regions: regions, known: [])
        #expect(hits.count == HookProbe.maxHiddenMachO + 1)
        #expect(hits.last == "hidden-macho:more:12")
        #expect(hits[0] == "hidden-macho:dylib:\(String(repeating: "a", count: HookProbe.maxInstallNameLength))+16K")
    }

    @Test func executableMemoryOverlappingKnownCodeIsNotReported() {
        // vm_region can merge or split regions differently from segment boundaries.
        let known: [Range<UInt64>] = [0x1_0000_0000..<0x1_0000_8000, 0x1_8000_0000..<0x1_9000_0000]
        let regions = [
            MemoryRegion(start: 0x1_0000_4000, size: 0x8000, machOFileType: nil),   // straddles the end
            MemoryRegion(start: 0x1_8800_0000, size: 0x4000, machOFileType: UInt32(MH_DYLIB)),    // inside the cache
        ]
        #expect(HookProbe.unknownCodeIndicators(regions: regions, known: known).isEmpty)
    }

    @Test func dylibInstallNameIsReadFromHeader() {
        // mach_header_64 + LC_ID_DYLIB with its path right after the command.
        let path = "@executable_path/Frameworks/FridaGadget.dylib"
        var command = dylib_command()
        command.cmd = UInt32(LC_ID_DYLIB)
        command.dylib.name.offset = UInt32(MemoryLayout<dylib_command>.size)
        let pathBytes = Array(path.utf8) + [0, 0, 0, 0, 0, 0, 0]
        command.cmdsize = UInt32(MemoryLayout<dylib_command>.size + pathBytes.count)
        var header = mach_header_64()
        header.magic = MH_MAGIC_64
        header.filetype = UInt32(MH_DYLIB)
        header.ncmds = 1
        header.sizeofcmds = command.cmdsize
        var bytes = withUnsafeBytes(of: header) { Array($0) }
        bytes += withUnsafeBytes(of: command) { Array($0) }
        bytes += pathBytes
        let name = bytes.withUnsafeBytes {
            MemoryScan.dylibInstallName(header: $0.baseAddress!, available: UInt64($0.count))
        }
        #expect(name == "FridaGadget.dylib")
        let identity = bytes.withUnsafeBytes {
            MemoryScan.identity(header: $0.baseAddress!, available: UInt64($0.count))
        }
        #expect(identity.uuid == nil)  // this header has no LC_UUID
        // Truncated: the load commands do not fit in the region, so nothing is read past it.
        let truncated = bytes.withUnsafeBytes {
            MemoryScan.dylibInstallName(header: $0.baseAddress!, available: 40)
        }
        #expect(truncated == nil)
    }

    @Test func executableSegmentsAreReadFromLoadCommandsAndSlid() {
        // mach_header_64 + __TEXT (r-x) + __DATA (rw-), built in memory.
        var header = mach_header_64()
        header.magic = MH_MAGIC_64
        header.ncmds = 2
        func segment(_ name: String, vmaddr: UInt64, vmsize: UInt64, prot: vm_prot_t) -> segment_command_64 {
            var command = segment_command_64()
            command.cmd = UInt32(LC_SEGMENT_64)
            command.cmdsize = UInt32(MemoryLayout<segment_command_64>.size)
            command.vmaddr = vmaddr
            command.vmsize = vmsize
            command.initprot = prot
            withUnsafeMutableBytes(of: &command.segname) { $0.copyBytes(from: Array(name.utf8)) }
            return command
        }
        let text = segment("__TEXT", vmaddr: 0x1_0000_0000, vmsize: 0x8000, prot: VM_PROT_READ | VM_PROT_EXECUTE)
        let data = segment("__DATA", vmaddr: 0x1_0000_8000, vmsize: 0x4000, prot: VM_PROT_READ | VM_PROT_WRITE)
        var bytes = withUnsafeBytes(of: header) { Array($0) }
        bytes += withUnsafeBytes(of: text) { Array($0) }
        bytes += withUnsafeBytes(of: data) { Array($0) }

        let ranges = bytes.withUnsafeBytes {
            MemoryScan.executableSegments(of: $0.baseAddress!.assumingMemoryBound(to: mach_header.self), slide: 0x4000)
        }
        #expect(ranges == [0x1_0000_4000..<0x1_0000_C000])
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

@Suite("Live memory scan")
struct LiveMemoryScanTests {
    /// Runs the real scan in the test process: an uninstrumented process must have no executable
    /// Mach-O image that the scan cannot account for. A device run reported the app's own main
    /// executable as `hidden-macho` (2026-12-06), so each hit is described for diagnosis.
    @Test func uninstrumentedProcessHasNoHiddenMachO() {
        let regions = MemoryScan.executableRegions()
        let known = MemoryScan.knownCodeRanges()
        #expect(!regions.isEmpty)
        #expect(!known.isEmpty)
        let hidden = HookProbe.unknownCodeIndicators(
            regions: regions, known: known, knownUUIDs: MemoryScan.knownImageUUIDs())
            .filter { $0.hasPrefix("hidden-macho:") }
        #expect(hidden.isEmpty, "hidden Mach-O regions: \(hidden)")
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
        #expect(decoded.sdkVersion == DeviceTrust.sdkVersion)
    }

    /// Regression (dump comparison, 2026-12-06): the memory scan and a new indicator format
    /// shipped under 0.1.0, so a Frida-bypassed report matched one from the older SDK.
    @Test func sdkVersionMatchesTheNewestChangelogEntry() throws {
        let changelog = URL(filePath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            .appending(path: "CHANGELOG.md")
        let text = try String(contentsOf: changelog, encoding: .utf8)
        let newest = try #require(text.split(separator: "\n").first { $0.hasPrefix("## ") })
        #expect(newest.hasPrefix("## \(DeviceTrust.sdkVersion) "))
    }
}
