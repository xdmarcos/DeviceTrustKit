import Foundation
import Security

protocol SecureStore: Sendable {
    func read(_ key: String) -> String?
    func write(_ value: String, for key: String)
}

/// Generic-password Keychain items, this-device-only (never synced or restored to another device).
/// Keychain items currently survive an app uninstall, while `identifierForVendor` does not.
/// That asymmetry is what lets us detect a reinstall. Re-verify it on every major iOS release.
struct KeychainStore: SecureStore {
    let service: String

    func read(_ key: String) -> String? {
        let query: [CFString: Any] = [
            kSecClass: kSecClassGenericPassword,
            kSecAttrService: service,
            kSecAttrAccount: key,
            kSecReturnData: true,
            kSecMatchLimit: kSecMatchLimitOne,
        ]
        var result: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &result) == errSecSuccess,
              let data = result as? Data else { return nil }
        return String(data: data, encoding: .utf8)
    }

    func write(_ value: String, for key: String) {
        let base: [CFString: Any] = [
            kSecClass: kSecClassGenericPassword,
            kSecAttrService: service,
            kSecAttrAccount: key,
        ]
        let data = Data(value.utf8)
        let status = SecItemUpdate(base as CFDictionary, [kSecValueData: data] as CFDictionary)
        if status == errSecItemNotFound {
            var add = base
            add[kSecValueData] = data
            add[kSecAttrAccessible] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
            SecItemAdd(add as CFDictionary, nil)
        }
    }
}

struct DeviceIdentity: Sendable {
    static let installIDKey = "install.id"
    static let vendorIDKey = "vendor.id"

    let store: SecureStore

    /// - Parameter currentVendorID: `UIDevice.current.identifierForVendor?.uuidString`
    /// - Returns: a stable install ID, and whether the app was reinstalled since the last run
    ///   (Keychain ID survived, vendor ID changed).
    /// - Important: this stores the current vendor ID, so a reinstall is reported by the first
    ///   call only. Go through `LaunchIdentity`, which resolves once per process.
    func resolve(currentVendorID: String?) -> (installID: String, reinstallDetected: Bool) {
        let installID: String
        if let existing = store.read(Self.installIDKey) {
            installID = existing
        } else {
            installID = UUID().uuidString
            store.write(installID, for: Self.installIDKey)
        }

        let previousVendorID = store.read(Self.vendorIDKey)
        let reinstallDetected = previousVendorID != nil && currentVendorID != nil && previousVendorID != currentVendorID
        if let currentVendorID { store.write(currentVendorID, for: Self.vendorIDKey) }
        return (installID, reinstallDetected)
    }
}

/// Resolves the identity once per process launch and caches it.
///
/// A reinstall is a fact about this launch, so every `collectSignals()` call in it must report it,
/// not only the first one. Without this cache the first call consumed the flag and every later
/// payload (login, payment) said `reinstallDetected: false` (found on device, 2026-12-04).
final class LaunchIdentity: @unchecked Sendable {
    private let identity: DeviceIdentity
    private let lock = NSLock()
    private var cached: (installID: String, reinstallDetected: Bool)?

    init(identity: DeviceIdentity) { self.identity = identity }

    func resolve(currentVendorID: String?) -> (installID: String, reinstallDetected: Bool) {
        lock.withLock {
            if let cached { return cached }
            let resolved = identity.resolve(currentVendorID: currentVendorID)
            // The IDFV can be nil early after a reboot, before first unlock. Don't cache that
            // answer, so a later call in the same launch can still compare vendor IDs.
            if currentVendorID != nil { cached = resolved }
            return resolved
        }
    }
}
