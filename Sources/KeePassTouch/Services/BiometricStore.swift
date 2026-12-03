import Foundation
import LocalAuthentication
import Security

/// Credentials saved for biometric quick unlock.
/// The key file comes from the RecentDatabase bookmark, so only the password is stored.
/// JSON: { "password": String?, "yubiKeyResponse": base64? } (shared with the AutoFill extension).
struct StoredCredential: Codable, Sendable {
    var password: String?
    /// Base64 HMAC-SHA1 response of the YubiKey; present only when `YubiKeySlotConfig.rememberResponse` is on.
    var yubiKeyResponse: String?

    init(password: String?, yubiKeyResponse: Data? = nil) {
        self.password = password
        self.yubiKeyResponse = yubiKeyResponse?.base64EncodedString()
    }

    var yubiKeyResponseData: Data? { yubiKeyResponse.flatMap { Data(base64Encoded: $0) } }
}

enum BiometricError: LocalizedError {
    case unavailable(String)
    case cancelled
    case notFound
    case keychain(OSStatus)

    var errorDescription: String? {
        switch self {
        case .unavailable(let reason): return reason
        case .cancelled: return "Authentication cancelled."
        case .notFound: return "No saved credentials. Unlock with your master key and enable biometric unlock again."
        case .keychain(let status):
            let message = SecCopyErrorMessageString(status, nil) as String? ?? "code \(status)"
            return "Keychain error: \(message)"
        }
    }
}

/// Keychain storage protected by `.biometryCurrentSet` (credentials vanish if enrolled biometrics change).
enum BiometricStore {
    private static let service = SharedStore.quickUnlockService
    /// nil when the App Group isn't really entitled (SideStore re-signing): use the default keychain group.
    private static var accessGroup: String? { AppGroup.keychainAccessGroup }

    private static func scoped(_ fields: [String: Any]) -> [String: Any] {
        var q = fields
        if let accessGroup { q[kSecAttrAccessGroup as String] = accessGroup }
        return q
    }
    private static let indexKey = "quickUnlockDatabaseIDs"

    /// Face ID / Touch ID name for the UI, or nil if unavailable.
    static var biometryName: String? {
        let context = LAContext()
        var error: NSError?
        guard context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error) else { return nil }
        switch context.biometryType {
        case .faceID: return "Face ID"
        case .touchID: return "Touch ID"
        case .opticID: return "Optic ID"
        default: return nil
        }
    }

    static var biometrySymbol: String {
        let context = LAContext()
        _ = context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
        switch context.biometryType {
        case .touchID: return "touchid"
        case .opticID: return "opticid"
        default: return "faceid"
        }
    }

    // Saved IDs are tracked outside the keychain so presence can be checked without prompting.
    static func hasCredential(for id: UUID) -> Bool {
        (SharedStore.defaults.stringArray(forKey: indexKey) ?? []).contains(id.uuidString)
    }

    private static func setIndexed(_ id: UUID, _ present: Bool) {
        var ids = Set(SharedStore.defaults.stringArray(forKey: indexKey) ?? [])
        if present { ids.insert(id.uuidString) } else { ids.remove(id.uuidString) }
        SharedStore.defaults.set(Array(ids), forKey: indexKey)
    }

    static func save(_ credential: StoredCredential, for id: UUID) throws {
        var cfError: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
                                                           .biometryCurrentSet, &cfError) else {
            throw BiometricError.unavailable("Unable to create access control.")
        }
        let data = try JSONEncoder().encode(credential)
        let base: [String: Any] = scoped([
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: id.uuidString,
        ])
        SecItemDelete(base as CFDictionary)
        var attributes = base
        attributes[kSecValueData as String] = data
        attributes[kSecAttrAccessControl as String] = access
        let status = SecItemAdd(attributes as CFDictionary, nil)
        guard status == errSecSuccess else { throw BiometricError.keychain(status) }
        setIndexed(id, true)
    }

    /// Prompts for biometrics and returns the stored credential. Blocking: call off the main thread.
    static func load(for id: UUID, reason: String) throws -> StoredCredential {
        let context = LAContext()
        context.localizedFallbackTitle = ""
        context.localizedReason = reason
        let query: [String: Any] = scoped([
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: id.uuidString,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
            kSecUseAuthenticationContext as String: context,
        ])
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        switch status {
        case errSecSuccess:
            guard let data = result as? Data else { throw BiometricError.notFound }
            return try JSONDecoder().decode(StoredCredential.self, from: data)
        case errSecUserCanceled:
            throw BiometricError.cancelled
        case errSecItemNotFound, errSecAuthFailed:
            // .biometryCurrentSet invalidates the item when enrolment changes.
            delete(for: id)
            throw BiometricError.notFound
        default:
            throw BiometricError.keychain(status)
        }
    }

    static func delete(for id: UUID) {
        let query: [String: Any] = scoped([
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: id.uuidString,
        ])
        SecItemDelete(query as CFDictionary)
        setIndexed(id, false)
    }

    static func deleteAll() {
        let query: [String: Any] = scoped([
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
        ])
        SecItemDelete(query as CFDictionary)
        SharedStore.defaults.removeObject(forKey: indexKey)
    }
}
