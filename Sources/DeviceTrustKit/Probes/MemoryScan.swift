import Foundation
import MachO

/// One executable region of this process's address space.
struct MemoryRegion: Sendable, Equatable {
    let start: UInt64
    let size: UInt64
    /// `filetype` of the 64-bit Mach-O header the region begins with (a whole image is mapped
    /// here), or nil if it does not begin with one.
    let machOFileType: UInt32?
    /// Last path component of the image's LC_ID_DYLIB install name, if it has one.
    var installName: String? = nil
    /// The image's LC_UUID, if it has one.
    var uuid: UUID? = nil

    var startsWithMachO: Bool { machOFileType != nil }

    var range: Range<UInt64> { start..<(start + size) }
}

/// Live memory walks for `HookProbe`'s check for code that dyld does not know about.
///
/// Why: on iOS 26, Frida on a stock device runs only under its own debugger, which maps the
/// gadget into the process itself instead of asking dyld to load it. The gadget then never
/// appears in dyld's image list, so name-based checks miss it (found on device, 2026-12-06;
/// see docs/SPIKE.md). Its code must still live in executable memory, and a stock iOS app
/// cannot create executable memory on its own, so executable memory outside every known
/// image is the evidence.
enum MemoryScan {
    /// Every executable region in the task, from the bottom of the address space up.
    @Sendable static func executableRegions() -> [MemoryRegion] {
        let task = mach_task_self_
        var regions: [MemoryRegion] = []
        var address: vm_address_t = 0
        while true {
            var size: vm_size_t = 0
            var info = vm_region_basic_info_data_64_t()
            var count = mach_msg_type_number_t(
                MemoryLayout<vm_region_basic_info_data_64_t>.size / MemoryLayout<Int32>.size)
            var objectName: mach_port_t = 0
            let result = withUnsafeMutablePointer(to: &info) {
                $0.withMemoryRebound(to: Int32.self, capacity: Int(count)) {
                    vm_region_64(task, &address, &size, VM_REGION_BASIC_INFO_64, $0, &count, &objectName)
                }
            }
            guard result == KERN_SUCCESS else { break }
            if info.protection & VM_PROT_EXECUTE != 0 {
                var fileType: UInt32?
                var installName: String?
                var uuid: UUID?
                if info.protection & VM_PROT_READ != 0, size >= UInt(MemoryLayout<mach_header_64>.size),
                   let header = UnsafeRawPointer(bitPattern: UInt(address)),
                   header.loadUnaligned(as: UInt32.self) == MH_MAGIC_64 {
                    fileType = header.loadUnaligned(fromByteOffset: 12, as: UInt32.self)
                    (installName, uuid) = identity(header: header, available: UInt64(size))
                }
                #if targetEnvironment(simulator)
                // The simulator runs a second dynamic linker, dyld_sim, that no image list names.
                if fileType == UInt32(MH_DYLINKER) {
                    address += size
                    continue
                }
                #endif
                regions.append(MemoryRegion(
                    start: UInt64(address), size: UInt64(size), machOFileType: fileType,
                    installName: installName, uuid: uuid))
            }
            let next = address.addingReportingOverflow(size)
            guard !next.overflow, size > 0 else { break }
            address = next.partialValue
        }
        return regions
    }

    /// What a Mach-O header says about its image: the LC_ID_DYLIB install name (last path
    /// component) and the LC_UUID build ID. Reads only within the first `available` bytes.
    static func identity(header: UnsafeRawPointer, available: UInt64) -> (installName: String?, uuid: UUID?) {
        var installName: String?
        var uuid: UUID?
        let headerSize = UInt64(MemoryLayout<mach_header_64>.size)
        guard available >= headerSize, header.loadUnaligned(as: UInt32.self) == MH_MAGIC_64 else { return (nil, nil) }
        let ncmds = header.loadUnaligned(fromByteOffset: 16, as: UInt32.self)
        let end = headerSize + UInt64(header.loadUnaligned(fromByteOffset: 20, as: UInt32.self))
        guard end <= available else { return (nil, nil) }
        var offset = headerSize
        for _ in 0..<ncmds {
            guard offset + UInt64(MemoryLayout<load_command>.size) <= end else { break }
            let command = header.loadUnaligned(fromByteOffset: Int(offset), as: load_command.self)
            guard command.cmdsize >= UInt32(MemoryLayout<load_command>.size),
                  offset + UInt64(command.cmdsize) <= end else { break }
            switch command.cmd {
            case UInt32(LC_ID_DYLIB):
                let nameOffset = UInt64(header.loadUnaligned(fromByteOffset: Int(offset) + 8, as: UInt32.self))
                if nameOffset < UInt64(command.cmdsize) {
                    let bytes = UnsafeRawBufferPointer(
                        start: header.advanced(by: Int(offset + nameOffset)),
                        count: Int(UInt64(command.cmdsize) - nameOffset))
                    let path = String(decoding: bytes.prefix { $0 != 0 }, as: UTF8.self)
                    installName = (path as NSString).lastPathComponent
                }
            case UInt32(LC_UUID) where command.cmdsize >= UInt32(MemoryLayout<uuid_command>.size):
                uuid = UUID(uuid: header.loadUnaligned(fromByteOffset: Int(offset) + 8, as: uuid_t.self))
            default:
                break
            }
            offset += UInt64(command.cmdsize)
        }
        return (installName, uuid)
    }

    static func dylibInstallName(header: UnsafeRawPointer, available: UInt64) -> String? {
        identity(header: header, available: available).installName
    }

    /// LC_UUIDs of every image in dyld's list and of dyld itself. A Mach-O region outside known
    /// code that carries one of these is a remapped alias of a loaded image, not an injected one:
    /// libobjc's block trampolines remap libobjc-trampolines.dylib's first pages, header included
    /// (found on device, 2026-12-06). Matching by UUID, not by name: the name is attacker-controlled.
    @Sendable static func knownImageUUIDs() -> Set<UUID> {
        var uuids = Set<UUID>()
        for index in 0..<_dyld_image_count() {
            guard let header = _dyld_get_image_header(index) else { continue }
            if let uuid = identity(header: UnsafeRawPointer(header), available: .max).uuid { uuids.insert(uuid) }
        }
        if let dyld = dyldHeader(), let uuid = identity(header: UnsafeRawPointer(dyld.header), available: .max).uuid {
            uuids.insert(uuid)
        }
        return uuids
    }

    /// Address ranges of code the system knows about: the executable segments of every image in
    /// dyld's list, and dyld itself (which is not in that list).
    ///
    /// The dyld shared cache has no public range API. It needs none here: the loaded system
    /// libraries live inside it, so the cache's executable regions overlap their segments, and
    /// `HookProbe` treats any region that overlaps known code as known.
    @Sendable static func knownCodeRanges() -> [Range<UInt64>] {
        var ranges: [Range<UInt64>] = []

        for index in 0..<_dyld_image_count() {
            guard let header = _dyld_get_image_header(index) else { continue }
            let slide = Int64(_dyld_get_image_vmaddr_slide(index))
            ranges += executableSegments(of: header, slide: slide)
        }

        if let dyld = dyldHeader() {
            ranges += executableSegments(of: dyld.header, slide: dyld.slide)
        }
        return ranges
    }

    /// Ranges of the image's segments that are executable, moved by its ASLR slide.
    static func executableSegments(of header: UnsafePointer<mach_header>, slide: Int64) -> [Range<UInt64>] {
        guard header.pointee.magic == MH_MAGIC_64 else { return [] }
        var ranges: [Range<UInt64>] = []
        var cursor = UnsafeRawPointer(header).advanced(by: MemoryLayout<mach_header_64>.size)
        for _ in 0..<header.pointee.ncmds {
            let command = cursor.loadUnaligned(as: load_command.self)
            if command.cmd == UInt32(LC_SEGMENT_64) {
                let segment = cursor.loadUnaligned(as: segment_command_64.self)
                if segment.initprot & VM_PROT_EXECUTE != 0, segment.vmsize > 0 {
                    let start = UInt64(bitPattern: Int64(bitPattern: segment.vmaddr) &+ slide)
                    ranges.append(start..<(start + segment.vmsize))
                }
            }
            cursor = cursor.advanced(by: Int(command.cmdsize))
        }
        return ranges
    }

    /// dyld's own header and slide, from the task's `dyld_all_image_infos`.
    private static func dyldHeader() -> (header: UnsafePointer<mach_header>, slide: Int64)? {
        var info = task_dyld_info_data_t()
        var count = mach_msg_type_number_t(MemoryLayout<task_dyld_info_data_t>.size / MemoryLayout<natural_t>.size)
        let result = withUnsafeMutablePointer(to: &info) {
            $0.withMemoryRebound(to: integer_t.self, capacity: Int(count)) {
                task_info(mach_task_self_, task_flavor_t(TASK_DYLD_INFO), $0, &count)
            }
        }
        guard result == KERN_SUCCESS,
              let infos = UnsafePointer<dyld_all_image_infos>(bitPattern: UInt(info.all_image_info_addr)),
              let header = infos.pointee.dyldImageLoadAddress else { return nil }
        // dyld is linked at its __TEXT vmaddr; the slide is where it was loaded minus that.
        guard let textVMAddr = textSegmentVMAddr(of: header) else { return nil }
        let loaded = Int64(Int(bitPattern: header))
        return (header, loaded &- Int64(bitPattern: textVMAddr))
    }

    private static func textSegmentVMAddr(of header: UnsafePointer<mach_header>) -> UInt64? {
        guard header.pointee.magic == MH_MAGIC_64 else { return nil }
        var cursor = UnsafeRawPointer(header).advanced(by: MemoryLayout<mach_header_64>.size)
        for _ in 0..<header.pointee.ncmds {
            let command = cursor.loadUnaligned(as: load_command.self)
            if command.cmd == UInt32(LC_SEGMENT_64) {
                let segment = cursor.loadUnaligned(as: segment_command_64.self)
                let name = withUnsafeBytes(of: segment.segname) { String(decoding: $0.prefix { $0 != 0 }, as: UTF8.self) }
                if name == "__TEXT" { return segment.vmaddr }
            }
            cursor = cursor.advanced(by: Int(command.cmdsize))
        }
        return nil
    }
}
