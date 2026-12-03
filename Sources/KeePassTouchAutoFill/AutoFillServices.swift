import Foundation
import LocalAuthentication
import Security

// MARK: - Recent databases (read-only view of the app's list)

enum AutoFillRecents {
    /// Recent databases written by the main app, most recent first.
    static func load() -> [RecentDatabase] {
        // Prefer the group that is really entitled (see AppGroup), fall back to the declared one.
        let suites = [AppGroup.identifier, SharedStore.appGroup].reduce(into: [String]()) {
            if !$0.contains($1) { $0.append($1) }
        }
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .custom { decoder in
            let string = try decoder.singleValueContainer().decode(String.self)
            let plain = ISO8601DateFormatter()
            let fractional = ISO8601DateFormatter()
            fractional.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
            if let date = plain.date(from: string) ?? fractional.date(from: string) { return date }
            throw DecodingError.dataCorrupted(.init(codingPath: decoder.codingPath, debugDescription: "Invalid date \(string)"))
        }
        for suite in suites {
            guard let defaults = UserDefaults(suiteName: suite) else { continue }
            let raw = defaults.data(forKey: SharedStore.recentDatabasesKey)
                ?? defaults.string(forKey: SharedStore.recentDatabasesKey).map { Data($0.utf8) }
            guard let raw, let items = try? decoder.decode([RecentDatabase].self, from: raw), !items.isEmpty else { continue }
            return items.sorted { $0.lastOpened > $1.lastOpened }
        }
        return []
    }
}

// MARK: - File access

enum AutoFillFileError: LocalizedError {
    case unresolvable
    case unreadable(String)
    case unwritable(String)

    var errorDescription: String? {
        switch self {
        case .unresolvable:
            return "The database location can't be accessed from AutoFill. Open the database once in KeePassTouch, then try again."
        case .unreadable(let detail):
            return "Unable to read the file. \(detail)"
        case .unwritable(let detail):
            return "Unable to save the file. \(detail)"
        }
    }
}

enum AutoFillFiles {
    static func resolve(_ bookmark: Data) throws -> URL {
        var stale = false
        do {
            return try URL(resolvingBookmarkData: bookmark, options: [], relativeTo: nil, bookmarkDataIsStale: &stale)
        } catch {
            throw AutoFillFileError.unresolvable
        }
    }

    /// Reads a file behind a security-scoped bookmark with file coordination. Blocking.
    static func read(bookmark: Data) throws -> Data {
        let url = try resolve(bookmark)
        let scoped = url.startAccessingSecurityScopedResource()
        defer { if scoped { url.stopAccessingSecurityScopedResource() } }
        var coordinationError: NSError?
        var result: Result<Data, Error> = .failure(AutoFillFileError.unreadable(""))
        NSFileCoordinator(filePresenter: nil).coordinate(readingItemAt: url, options: [.withoutChanges], error: &coordinationError) { readURL in
            result = Result { try Data(contentsOf: readURL) }
        }
        if let coordinationError { throw AutoFillFileError.unreadable(coordinationError.localizedDescription) }
        do { return try result.get() } catch { throw AutoFillFileError.unreadable(error.localizedDescription) }
    }
}

extension AutoFillFiles {
    /// Writes a file behind a security-scoped bookmark with file coordination (like the app's FileAccess.write). Blocking.
    static func write(_ data: Data, bookmark: Data) throws {
        let url = try resolve(bookmark)
        let scoped = url.startAccessingSecurityScopedResource()
        defer { if scoped { url.stopAccessingSecurityScopedResource() } }
        var coordinationError: NSError?
        var writeError: Error?
        NSFileCoordinator(filePresenter: nil).coordinate(writingItemAt: url, options: .forReplacing, error: &coordinationError) { writeURL in
            do {
                try data.write(to: writeURL, options: [.atomic])
            } catch {
                // Some file providers refuse rename-based atomic writes; fall back to in-place.
                do { try data.write(to: writeURL, options: []) } catch { writeError = error }
            }
        }
        if let coordinationError { throw AutoFillFileError.unwritable(coordinationError.localizedDescription) }
        if let writeError { throw AutoFillFileError.unwritable(writeError.localizedDescription) }
    }
}

// MARK: - Quick unlock (biometric keychain item written by the app)

enum QuickUnlockError: LocalizedError {
    case cancelled
    case notFound
    case keychain(OSStatus)

    var errorDescription: String? {
        switch self {
        case .cancelled: return "Authentication cancelled."
        case .notFound: return "No saved credentials for quick unlock. Enter the master password."
        case .keychain(let status):
            let message = SecCopyErrorMessageString(status, nil) as String? ?? "code \(status)"
            return "Keychain error: \(message)"
        }
    }
}

enum QuickUnlockStore {
    private struct Payload: Decodable { var password: String?; var yubiKeyResponse: String? }

    /// Quick-unlock item contents. `yubiKeyResponse` is present only if "Remember YubiKey response" is on.
    struct Credential: Sendable {
        var password: String?
        var yubiKeyResponse: Data?
    }

    private static func baseQuery(for id: UUID, group: String) -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: SharedStore.quickUnlockService,
            kSecAttrAccount as String: id.uuidString,
            kSecAttrAccessGroup as String: group,
        ]
    }

    private static var groups: [String] {
        AppGroup.identifier == SharedStore.appGroup ? [AppGroup.identifier] : [AppGroup.identifier, SharedStore.appGroup]
    }

    /// Checks for an item without triggering biometrics.
    static func hasCredential(for id: UUID) -> Bool {
        for group in groups {
            let context = LAContext()
            context.interactionNotAllowed = true
            var query = baseQuery(for: id, group: group)
            query[kSecReturnAttributes as String] = true
            query[kSecMatchLimit as String] = kSecMatchLimitOne
            query[kSecUseAuthenticationContext as String] = context
            let status = SecItemCopyMatching(query as CFDictionary, nil)
            if status == errSecSuccess || status == errSecInteractionNotAllowed { return true }
        }
        return false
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

    static var biometryName: String {
        let context = LAContext()
        _ = context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
        switch context.biometryType {
        case .touchID: return "Touch ID"
        case .opticID: return "Optic ID"
        default: return "Face ID"
        }
    }

    /// True when Face ID / Touch ID can be used (enrolled and allowed for this app).
    static var biometryAvailable: Bool {
        LAContext().canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
    }

    /// Same index key as the app's BiometricStore, so the app shows its quick-unlock button too.
    private static let indexKey = "quickUnlockDatabaseIDs"

    /// Saves the credential like the app's BiometricStore.save (no prompt: `.biometryCurrentSet` only
    /// gates reads). Lets the user turn on quick unlock from AutoFill instead of retyping the password.
    static func saveCredential(password: String?, for id: UUID) throws {
        var cfError: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
                                                           .biometryCurrentSet, &cfError) else {
            throw QuickUnlockError.keychain(errSecParam)
        }
        var payload: [String: String] = [:]
        if let password { payload["password"] = password }
        let data = try JSONSerialization.data(withJSONObject: payload)
        var base: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: SharedStore.quickUnlockService,
            kSecAttrAccount as String: id.uuidString,
        ]
        if let group = AppGroup.keychainAccessGroup { base[kSecAttrAccessGroup as String] = group }
        SecItemDelete(base as CFDictionary)
        var attributes = base
        attributes[kSecValueData as String] = data
        attributes[kSecAttrAccessControl as String] = access
        let status = SecItemAdd(attributes as CFDictionary, nil)
        guard status == errSecSuccess else { throw QuickUnlockError.keychain(status) }
        var ids = Set(AppGroup.defaults.stringArray(forKey: indexKey) ?? [])
        ids.insert(id.uuidString)
        AppGroup.defaults.set(Array(ids), forKey: indexKey)
    }

    /// Prompts for biometrics and returns the stored credential. Blocking: call off the main thread.
    static func loadCredential(for id: UUID, reason: String) throws -> Credential {
        var lastError: QuickUnlockError = .notFound
        for group in groups {
            let context = LAContext()
            context.localizedFallbackTitle = ""
            context.localizedReason = reason
            var query = baseQuery(for: id, group: group)
            query[kSecReturnData as String] = true
            query[kSecMatchLimit as String] = kSecMatchLimitOne
            query[kSecUseAuthenticationContext as String] = context
            var result: CFTypeRef?
            let status = SecItemCopyMatching(query as CFDictionary, &result)
            switch status {
            case errSecSuccess:
                guard let data = result as? Data,
                      let payload = try? JSONDecoder().decode(Payload.self, from: data) else { throw QuickUnlockError.notFound }
                return Credential(password: payload.password,
                                  yubiKeyResponse: payload.yubiKeyResponse.flatMap { Data(base64Encoded: $0) })
            case errSecUserCanceled:
                throw QuickUnlockError.cancelled
            case errSecItemNotFound, errSecAuthFailed:
                lastError = .notFound
            default:
                lastError = .keychain(status)
            }
        }
        throw lastError
    }
}

// MARK: - KDBX header inspection (KDF memory check before the expensive load)

/// Minimal KDBX outer-header reader. Only extracts what AutoFill needs to decide whether opening
/// the database fits in the extension memory budget (~120 MB).
struct KDBXHeaderInfo: Equatable {
    var majorVersion: UInt16
    var kdfName: String
    /// Argon2 memory in bytes (nil for AES-KDF / KDBX 3.x).
    var argon2Memory: UInt64?

    static let argon2d = Data([0xEF, 0x63, 0x6D, 0xDF, 0x8C, 0x29, 0x44, 0x4B, 0x91, 0xF7, 0xA9, 0xA4, 0x03, 0xE3, 0x0A, 0x0C])
    static let argon2id = Data([0x9E, 0x29, 0x8B, 0x19, 0x56, 0xDB, 0x47, 0x73, 0xB2, 0x3D, 0xFC, 0x3E, 0xC6, 0xF0, 0xA1, 0xE6])

    /// Returns nil when the data isn't a recognisable KDBX 3/4 header (let the real parser report it).
    static func parse(_ data: Data) -> KDBXHeaderInfo? {
        let bytes = [UInt8](data.prefix(64 * 1024))
        var offset = 0
        func u16() -> UInt16? {
            guard offset + 2 <= bytes.count else { return nil }
            defer { offset += 2 }
            return UInt16(bytes[offset]) | UInt16(bytes[offset + 1]) << 8
        }
        func u32() -> UInt32? {
            guard offset + 4 <= bytes.count else { return nil }
            defer { offset += 4 }
            return (0..<4).reduce(UInt32(0)) { $0 | UInt32(bytes[offset + $1]) << (8 * UInt32($1)) }
        }
        guard u32() == 0x9AA2_D903, u32() == 0xB54B_FB67, let _ = u16(), let major = u16() else { return nil }
        var info = KDBXHeaderInfo(majorVersion: major, kdfName: "AES-KDF", argon2Memory: nil)
        guard major >= 4 else { return info }
        while offset < bytes.count {
            let fieldID = bytes[offset]; offset += 1
            guard let size = u32().map(Int.init), offset + size <= bytes.count else { return info }
            let value = Array(bytes[offset..<offset + size])
            offset += size
            if fieldID == 0 { break }
            if fieldID == 11 { parseKdf(value, into: &info) }
        }
        return info
    }

    private static func parseKdf(_ bytes: [UInt8], into info: inout KDBXHeaderInfo) {
        var offset = 2 // VariantDictionary version
        func i32() -> Int? {
            guard offset + 4 <= bytes.count else { return nil }
            defer { offset += 4 }
            return Int(Int32(bitPattern: (0..<4).reduce(UInt32(0)) { $0 | UInt32(bytes[offset + $1]) << (8 * UInt32($1)) }))
        }
        var uuid = Data()
        var memory: UInt64?
        while offset < bytes.count {
            let type = bytes[offset]; offset += 1
            if type == 0 { break }
            guard let keyLength = i32(), keyLength >= 0, offset + keyLength <= bytes.count else { return }
            let key = String(decoding: bytes[offset..<offset + keyLength], as: UTF8.self)
            offset += keyLength
            guard let valueLength = i32(), valueLength >= 0, offset + valueLength <= bytes.count else { return }
            let value = bytes[offset..<offset + valueLength]
            offset += valueLength
            if key == "$UUID" { uuid = Data(value) }
            if key == "M", type == 0x05, valueLength == 8 {
                memory = value.enumerated().reduce(UInt64(0)) { $0 | UInt64($1.element) << (8 * UInt64($1.offset)) }
            }
        }
        if uuid == argon2d {
            info.kdfName = "Argon2d"; info.argon2Memory = memory
        } else if uuid == argon2id {
            info.kdfName = "Argon2id"; info.argon2Memory = memory
        }
    }
}
