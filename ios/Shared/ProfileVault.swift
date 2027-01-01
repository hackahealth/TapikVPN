import Foundation
import Security

// App and extension specify the same *provisioned* keychain access group.
enum ProfileVault {
    static func query() throws -> [String: Any] {
        guard let group = Bundle.main.object(forInfoDictionaryKey: "TapikKeychainGroup") as? String,
              !group.isEmpty, !group.contains("$") else { throw ProfileError.storage }
        return [kSecClass as String: kSecClassGenericPassword,
                kSecAttrAccessGroup as String: group,
                kSecAttrService as String: "tapik.ios.bridge.profile.v1",
                kSecAttrAccount as String: "manual-import",
                kSecAttrSynchronizable as String: false]
    }
    static func save(_ profile: BridgeProfile) throws {
        let q = try query()
        let attributes: [String: Any] = [kSecValueData as String: profile.bytes,
             kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly]
        let code = SecItemUpdate(q as CFDictionary, attributes as CFDictionary)
        if code == errSecItemNotFound {
            guard SecItemAdd(q.merging(attributes) { _, rhs in rhs } as CFDictionary, nil) == errSecSuccess else {
                throw ProfileError.storage
            }
        } else if code != errSecSuccess { throw ProfileError.storage }
    }
    static func read() throws -> BridgeProfile {
        var q = try query()
        q[kSecReturnData as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        var item: CFTypeRef?
        guard SecItemCopyMatching(q as CFDictionary, &item) == errSecSuccess,
              let data = item as? Data else { throw ProfileError.notAvailable }
        return try BridgeProfile(data)
    }
    static func forget() throws {
        let code = SecItemDelete(try query() as CFDictionary)
        guard code == errSecSuccess || code == errSecItemNotFound else { throw ProfileError.storage }
    }
}
