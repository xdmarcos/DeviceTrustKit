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
