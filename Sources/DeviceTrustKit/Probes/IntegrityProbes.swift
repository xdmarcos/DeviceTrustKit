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
        return hits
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
