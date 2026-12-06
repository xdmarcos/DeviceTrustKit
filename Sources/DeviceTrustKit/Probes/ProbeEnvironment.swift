import Foundation
import MachO

/// Every system call a probe makes goes through here, so tests can inject fakes
/// and the probes stay pure functions.
struct ProbeEnvironment: Sendable {
    var fileExists: @Sendable (String) -> Bool
    var canWriteOutsideSandbox: @Sendable () -> Bool
    var loadedImages: @Sendable () -> [String]
    var processEnvironment: @Sendable () -> [String: String]
    var isDebuggerAttached: @Sendable () -> Bool
    var isLocalPortOpen: @Sendable (UInt16) -> Bool
    var hasEmbeddedProvisioningProfile: @Sendable () -> Bool
    var mainBinaryCryptID: @Sendable () -> UInt32?
    var hardwareModel: @Sendable () -> String
    var executableRegions: @Sendable () -> [MemoryRegion]
    var knownCodeRanges: @Sendable () -> [Range<UInt64>]
    var knownImageUUIDs: @Sendable () -> Set<UUID>

    static let live = ProbeEnvironment(
        fileExists: { FileManager.default.fileExists(atPath: $0) },
        canWriteOutsideSandbox: {
            let path = "/private/dtk-\(UUID().uuidString)"
            guard (try? "x".write(toFile: path, atomically: true, encoding: .utf8)) != nil else { return false }
            try? FileManager.default.removeItem(atPath: path)
            return true
        },
        loadedImages: {
            (0..<_dyld_image_count()).compactMap { index in
                _dyld_get_image_name(index).map { String(cString: $0) }
            }
        },
        processEnvironment: { ProcessInfo.processInfo.environment },
        isDebuggerAttached: Sysctl.isTraced,
        isLocalPortOpen: Sockets.isLocalPortOpen,
        hasEmbeddedProvisioningProfile: {
            Bundle.main.path(forResource: "embedded", ofType: "mobileprovision") != nil
        },
        mainBinaryCryptID: MachOInspector.mainBinaryCryptID,
        hardwareModel: Sysctl.hardwareModel,
        executableRegions: MemoryScan.executableRegions,
        knownCodeRanges: MemoryScan.knownCodeRanges,
        knownImageUUIDs: MemoryScan.knownImageUUIDs
    )
}

enum Sysctl {
    /// True when a debugger (LLDB, or a tracer such as frida-server in some modes) is attached.
    @Sendable static func isTraced() -> Bool {
        var info = kinfo_proc()
        var size = MemoryLayout<kinfo_proc>.stride
        var mib: [Int32] = [CTL_KERN, KERN_PROC, KERN_PROC_PID, getpid()]
        guard sysctl(&mib, u_int(mib.count), &info, &size, nil, 0) == 0 else { return false }
        return (info.kp_proc.p_flag & P_TRACED) != 0
    }

    /// e.g. "iPhone17,1" on device; "arm64" / "x86_64" on the simulator.
    @Sendable static func hardwareModel() -> String {
        var size = 0
        guard sysctlbyname("hw.machine", nil, &size, nil, 0) == 0, size > 0 else { return "unknown" }
        var buffer = [CChar](repeating: 0, count: size)
        guard sysctlbyname("hw.machine", &buffer, &size, nil, 0) == 0 else { return "unknown" }
        let bytes = buffer.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }
        return String(decoding: bytes, as: UTF8.self)
    }
}

enum Sockets {
    /// Connect to 127.0.0.1:<port>. A refused connection returns immediately.
    /// Call off the main thread.
    @Sendable static func isLocalPortOpen(_ port: UInt16) -> Bool {
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { return false }
        defer { close(fd) }
        var address = sockaddr_in()
        address.sin_family = sa_family_t(AF_INET)
        address.sin_port = port.bigEndian
        address.sin_addr.s_addr = inet_addr("127.0.0.1")
        return withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) == 0
            }
        }
    }
}

enum MachOInspector {
    /// `cryptid` of the main executable's LC_ENCRYPTION_INFO_64, or nil if absent.
    /// App Store binaries ship encrypted (1). A 0 in a production build means the
    /// binary was decrypted and dumped, a classic first step of repackaging.
    /// Debug / development builds are always 0, so the server must weigh this with build context.
    ///
    /// The main executable is found by its Mach-O file type, not by assuming it is image 0:
    /// with libraries injected (Xcode's debug helpers, or an attacker's tweak) image 0 is not
    /// guaranteed to be the app, and the probe went silently blind (found on device, 2026-12-04).
    @Sendable static func mainBinaryCryptID() -> UInt32? {
        let fileTypes = (0..<_dyld_image_count()).map { index in
            _dyld_get_image_header(index)?.pointee.filetype ?? 0
        }
        guard let index = mainExecutableIndex(fileTypes: fileTypes),
              let header = _dyld_get_image_header(UInt32(index)) else { return nil }
        return cryptID(of: header)
    }

    /// Index of the first loaded image whose Mach-O file type is `MH_EXECUTE`.
    static func mainExecutableIndex(fileTypes: [UInt32]) -> Int? {
        fileTypes.firstIndex(of: UInt32(MH_EXECUTE))
    }

    /// `cryptid` from the image's LC_ENCRYPTION_INFO_64 load command, or nil if it has none.
    static func cryptID(of header: UnsafePointer<mach_header>) -> UInt32? {
        guard header.pointee.magic == MH_MAGIC_64 else { return nil }
        var cursor = UnsafeRawPointer(header).advanced(by: MemoryLayout<mach_header_64>.size)
        for _ in 0..<header.pointee.ncmds {
            let command = cursor.loadUnaligned(as: load_command.self)
            if command.cmd == UInt32(LC_ENCRYPTION_INFO_64) {
                return cursor.loadUnaligned(as: encryption_info_command_64.self).cryptid
            }
            cursor = cursor.advanced(by: Int(command.cmdsize))
        }
        return nil
    }
}
