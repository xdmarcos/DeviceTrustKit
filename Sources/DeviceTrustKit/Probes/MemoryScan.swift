import Foundation
import MachO

/// One executable region of this process's address space.
struct MemoryRegion: Sendable, Equatable {
    let start: UInt64
    let size: UInt64
    /// The region begins with a 64-bit Mach-O header: a whole image is mapped here.
    let startsWithMachO: Bool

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
                let readable = info.protection & VM_PROT_READ != 0 && size >= 4
                let magic = readable
                    ? UnsafeRawPointer(bitPattern: UInt(address))?.loadUnaligned(as: UInt32.self)
                    : nil
                regions.append(MemoryRegion(
                    start: UInt64(address), size: UInt64(size), startsWithMachO: magic == MH_MAGIC_64))
            }
            let next = address.addingReportingOverflow(size)
            guard !next.overflow, size > 0 else { break }
            address = next.partialValue
        }
        return regions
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
