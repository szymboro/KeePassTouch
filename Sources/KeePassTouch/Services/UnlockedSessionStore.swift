import Foundation
import Security

// Shared between the main app and the AutoFill extension (copied verbatim there).
// Foundation + Security only — keep this file self-contained.

/// Hands the key of the database that is unlocked in the app to the AutoFill extension, so filling
/// doesn't ask for the master password again while the app hasn't locked.
///
/// One Keychain item per database (account = RecentDatabase.id), in the shared access group, readable
/// only while the device is unlocked and never synced or backed up. It holds the hashed key components
/// (SHA-256 of the password, the key-file key, any challenge-response) and the KDF output of the current
/// file version, never the plaintext password, and
/// an expiry that the app keeps in step with its lock timeout. The app deletes it when it locks; the
/// extension also ignores and deletes it once expired (the app can't run while suspended).
enum UnlockedSessionStore {
    static let service = "com.github.szymboro.keepasstouch.unlocked-session"

    struct Payload: Codable, Sendable {
        var passwordHash: Data?
        var keyFileKey: Data?
        var challengeResponse: Data?
        var expires: Date
        /// KDF output for the file version the app last read or wrote (TransformedKey), so AutoFill can
        /// skip Argon2. Ignored by the reader when the file's KDF salt has changed since.
        var transformFingerprint: Data?
        var transformValue: Data?
    }

    private static func base(for id: UUID?) -> [String: Any] {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
        ]
        if let id { query[kSecAttrAccount as String] = id.uuidString }
        if let group = AppGroup.keychainAccessGroup { query[kSecAttrAccessGroup as String] = group }
        return query
    }

    static func save(_ payload: Payload, for id: UUID) {
        guard let data = try? JSONEncoder().encode(payload) else { return }
        let query = base(for: id)
        let update: [String: Any] = [kSecValueData as String: data]
        var status = SecItemUpdate(query as CFDictionary, update as CFDictionary)
        if status == errSecItemNotFound {
            var attributes = query
            attributes[kSecValueData as String] = data
            attributes[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
            status = SecItemAdd(attributes as CFDictionary, nil)
        }
    }

    /// The payload if present and not expired; an expired item is deleted.
    static func load(for id: UUID, now: Date = Date()) -> Payload? {
        var query = base(for: id)
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &result) == errSecSuccess,
              let data = result as? Data,
              let payload = try? JSONDecoder().decode(Payload.self, from: data) else { return nil }
        guard payload.expires > now else {
            delete(for: id)
            return nil
        }
        return payload
    }

    static func delete(for id: UUID) {
        SecItemDelete(base(for: id) as CFDictionary)
    }

    static func deleteAll() {
        SecItemDelete(base(for: nil) as CFDictionary)
    }
}
