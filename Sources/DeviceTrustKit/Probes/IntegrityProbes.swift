import Foundation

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
        hits += unknownCodeIndicators(regions: env.executableRegions(), known: env.knownCodeRanges())
        return hits
    }

    /// Executable memory that no known image accounts for. Name checks miss a gadget that a
    /// debugger mapped in without dyld (Frida on stock iOS 26), but its code still has to be
    /// executable somewhere.
    /// - `hidden-macho:<start>+<KB>K`: the region starts with a Mach-O header that dyld does not
    ///   list, i.e. a whole injected library. High confidence.
    /// - `unbacked-exec:<start>+<KB>K`: other executable memory outside known code. Lower
    ///   confidence: the system can remap legitimate code pages (e.g. trampolines).
    /// A region that overlaps known code counts as known, to stay on the side of no false alarms.
    static func unknownCodeIndicators(regions: [MemoryRegion], known: [Range<UInt64>]) -> [String] {
        regions
            .filter { region in !known.contains { $0.overlaps(region.range) } }
            .map { region in
                let kind = region.startsWithMachO ? "hidden-macho" : "unbacked-exec"
                return "\(kind):0x\(String(region.start, radix: 16))+\(region.size / 1024)K"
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
