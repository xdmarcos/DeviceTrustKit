import Foundation
import MachO

enum JailbreakProbe {
    /// Rootless jailbreaks (Dopamine, palera1n rootless) live under /var/jb and never touch
    /// /Applications, so the classic Cydia checks alone miss them.
    static let suspiciousPaths = [
        "/var/jb",
        "/Applications/Cydia.app",
        "/Applications/Sileo.app",
        "/usr/sbin/sshd",
        "/etc/apt",
        "/private/var/lib/apt/",
        "/usr/lib/libsubstrate.dylib",
    ]

    static func indicators(_ env: ProbeEnvironment) -> [String] {
        var hits = suspiciousPaths.filter(env.fileExists).map { "path:\($0)" }
        if env.canWriteOutsideSandbox() { hits.append("sandbox-write") }
        if env.processEnvironment()["DYLD_INSERT_LIBRARIES"] != nil { hits.append("dyld-insert-libraries") }
        return hits
    }
}

enum HookProbe {
    /// Substrings of dylib names injected by hooking frameworks.
    static let imageMarkers = [
        "frida", "fridagadget", "substrate", "substitute",
        "libhooker", "ellekit", "tweakinject", "cycript",
    ]
    static let fridaDefaultPort: UInt16 = 27042

    static func indicators(_ env: ProbeEnvironment) -> [String] {
        var hits = env.loadedImages()
            .filter { image in imageMarkers.contains { image.lowercased().contains($0) } }
            .map { "image:\(($0 as NSString).lastPathComponent)" }
        if env.isLocalPortOpen(fridaDefaultPort) { hits.append("port:\(fridaDefaultPort)") }
        hits += unknownCodeIndicators(
            regions: env.executableRegions(), known: env.knownCodeRanges(), knownUUIDs: env.knownImageUUIDs())
        return hits
    }

    /// Executable memory that no known image accounts for. Name checks miss a gadget that a
    /// debugger mapped in without dyld (Frida on stock iOS 26), but its code still has to be
    /// executable somewhere.
    /// - `hidden-macho:<type>[:<install name>]+<KB>K`: the region starts with a Mach-O header
    ///   (type `dylib`, `execute`, `bundle`, `dylinker` or `type<N>`) that dyld does not list,
    ///   i.e. a whole injected image. High confidence; Frida's gadget is a `dylib`. The install
    ///   name (last path component of LC_ID_DYLIB) is attacker-controlled: a hint, not proof.
    ///   At most `maxHiddenMachO` entries, then `hidden-macho:more:<N>`.
    /// - `unbacked-exec:<count>x+<KB>K`: one summary of all other executable memory outside
    ///   known code (region count, total size). Lower confidence on its own; under Frida it is
    ///   hundreds of regions (the gadget's code, mapped in chunks), so it is never listed per region.
    /// No addresses: they would leak this launch's ASLR layout in every payload, and the server
    /// does not need them to score.
    /// A region that overlaps known code counts as known, to stay on the side of no false alarms.
    /// So does a Mach-O region whose LC_UUID belongs to a loaded image: a remapped alias, such as
    /// libobjc's block trampolines (a copy of libobjc-trampolines.dylib's first pages).
    static func unknownCodeIndicators(
        regions: [MemoryRegion], known: [Range<UInt64>], knownUUIDs: Set<UUID> = []
    ) -> [String] {
        let unknown = regions
            .filter { region in !known.contains { $0.overlaps(region.range) } }
            .filter { region in region.uuid.map { !knownUUIDs.contains($0) } ?? true }

        let hidden = unknown.compactMap { region -> String? in
            guard let fileType = region.machOFileType else { return nil }
            let name = region.installName.map { ":\($0.prefix(maxInstallNameLength))" } ?? ""
            return "hidden-macho:\(machOFileTypeName(fileType))\(name)+\(region.size / 1024)K"
        }
        var hits = Array(hidden.prefix(maxHiddenMachO))
        if hidden.count > maxHiddenMachO { hits.append("hidden-macho:more:\(hidden.count - maxHiddenMachO)") }

        let unbacked = unknown.filter { $0.machOFileType == nil }
        if !unbacked.isEmpty {
            let totalKB = unbacked.reduce(UInt64(0)) { $0 + $1.size } / 1024
            hits.append("unbacked-exec:\(unbacked.count)x+\(totalKB)K")
        }
        return hits
    }

    /// Caps on attacker-influenced output, so a flood of regions or a long name cannot bloat
    /// the payload.
    static let maxHiddenMachO = 8
    static let maxInstallNameLength = 64

    static func machOFileTypeName(_ fileType: UInt32) -> String {
        switch Int32(bitPattern: fileType) {
        case MH_EXECUTE: "execute"
        case MH_DYLIB: "dylib"
        case MH_BUNDLE: "bundle"
        case MH_DYLINKER: "dylinker"
        default: "type\(fileType)"
        }
    }
}

enum EnvironmentProbe {
    static func isSimulator(_ env: ProbeEnvironment) -> Bool {
        #if targetEnvironment(simulator)
        return true
        #else
        return env.processEnvironment()["SIMULATOR_MODEL_IDENTIFIER"] != nil
        #endif
    }

    /// Raw facts, not a verdict: a development build legitimately has both.
    static func repackagingIndicators(_ env: ProbeEnvironment) -> [String] {
        var hits: [String] = []
        if env.hasEmbeddedProvisioningProfile() { hits.append("embedded-provisioning-profile") }
        if env.mainBinaryCryptID() == 0 { hits.append("unencrypted-main-binary") }
        return hits
    }
}
