import Foundation
#if canImport(Security)
import Security
#endif

/// A configured server. Non-secret part, stored as a JSON array in the App Group defaults
/// (key `remoteConnections`); the password lives in the Keychain (see `RemoteConnectionStore`).
public struct RemoteConnection: Codable, Identifiable, Hashable, Sendable {
    public enum Kind: String, Codable, Sendable, CaseIterable {
        case nextcloud
        case webdav

        public var title: String {
            switch self {
            case .nextcloud: return "Nextcloud"
            case .webdav: return "WebDAV"
            }
        }
    }

    public var id: UUID
    public var kind: Kind
    public var name: String
    /// WebDAV root (Nextcloud: `https://host/remote.php/dav/files/<user>/`).
    public var baseURL: String
    public var username: String
    /// Accept self-signed certificates (KeePassium: "Allow Untrusted Certificate"). Optional in JSON.
    public var allowUntrustedCertificate: Bool

    public init(id: UUID = UUID(), kind: Kind, name: String, baseURL: String, username: String,
                allowUntrustedCertificate: Bool = false) {
        self.id = id
        self.kind = kind
        self.name = name
        self.baseURL = baseURL
        self.username = username
        self.allowUntrustedCertificate = allowUntrustedCertificate
    }

    private enum CodingKeys: String, CodingKey { case id, kind, name, baseURL, username, allowUntrustedCertificate }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decode(UUID.self, forKey: .id)
        kind = (try? c.decode(Kind.self, forKey: .kind)) ?? .webdav
        name = try c.decode(String.self, forKey: .name)
        baseURL = try c.decode(String.self, forKey: .baseURL)
        username = try c.decode(String.self, forKey: .username)
        allowUntrustedCertificate = try c.decodeIfPresent(Bool.self, forKey: .allowUntrustedCertificate) ?? false
    }

    public var url: URL? { URL(string: baseURL) }

    /// Host for display ("cloud.example.com").
    public var host: String { url?.host ?? baseURL }

    public func makeClient(password: String, timeout: TimeInterval) throws -> WebDAVClient {
        guard let url, url.scheme == "https" || url.scheme == "http" else { throw WebDAVError.invalidURL(baseURL) }
        return WebDAVClient(baseURL: url, credentials: WebDAVCredentials(username: username, password: password),
                            timeout: timeout, allowUntrustedCertificate: allowUntrustedCertificate)
    }
}

/// Loads/saves the connection list and secrets.
public struct RemoteConnectionStore: @unchecked Sendable {
    public static let defaultsKey = "remoteConnections"
    public static let keychainService = "com.github.szymboro.keepasstouch.webdav"

    public let defaults: UserDefaults
    /// Keychain access group (the runtime App Group identifier); nil in tests.
    public let accessGroup: String?

    public init(defaults: UserDefaults, accessGroup: String?) {
        self.defaults = defaults
        self.accessGroup = accessGroup
    }

    public func load() -> [RemoteConnection] {
        guard let data = defaults.data(forKey: Self.defaultsKey) else { return [] }
        return (try? JSONDecoder().decode([RemoteConnection].self, from: data)) ?? []
    }

    public func save(_ connections: [RemoteConnection]) {
        if let data = try? JSONEncoder().encode(connections) { defaults.set(data, forKey: Self.defaultsKey) }
    }

    public func connection(id: UUID) -> RemoteConnection? { load().first { $0.id == id } }

    /// Builds a client for a connection, reading its password from the Keychain.
    public func client(for id: UUID, timeout: TimeInterval) throws -> WebDAVClient {
        guard let connection = connection(id: id) else {
            throw WebDAVError.other("The server connection for this database was deleted. Add it again in Settings › Network & Sync.")
        }
        guard let password = password(for: id) else { throw WebDAVError.authenticationFailed }
        return try connection.makeClient(password: password, timeout: timeout)
    }

    // MARK: Keychain (AfterFirstUnlockThisDeviceOnly, no biometry: AutoFill can refresh)

    #if canImport(Security)
    private func baseQuery(_ id: UUID?, group: String?) -> [String: Any] {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: Self.keychainService,
        ]
        if let id { query[kSecAttrAccount as String] = id.uuidString }
        if let group { query[kSecAttrAccessGroup as String] = group }
        return query
    }

    /// Shared group first, then the app's default keychain group. Re-signers (SideStore/AltStore)
    /// can leave the shared group un-entitled, which fails with errSecMissingEntitlement (-34018).
    private var groupsToTry: [String?] { accessGroup == nil ? [nil] : [accessGroup, nil] }

    public func password(for id: UUID) -> String? {
        for group in groupsToTry {
            var query = baseQuery(id, group: group)
            query[kSecReturnData as String] = true
            query[kSecMatchLimit as String] = kSecMatchLimitOne
            var result: CFTypeRef?
            if SecItemCopyMatching(query as CFDictionary, &result) == errSecSuccess, let data = result as? Data {
                return String(data: data, encoding: .utf8)
            }
        }
        return nil
    }

    public func setPassword(_ password: String, for id: UUID) throws {
        var status: OSStatus = errSecSuccess
        for group in groupsToTry {
            let query = baseQuery(id, group: group)
            SecItemDelete(query as CFDictionary)
            var attributes = query
            attributes[kSecValueData as String] = Data(password.utf8)
            attributes[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
            status = SecItemAdd(attributes as CFDictionary, nil)
            if status == errSecSuccess { return }
            if status != errSecMissingEntitlement { break }
        }
        let message = SecCopyErrorMessageString(status, nil) as String? ?? "code \(status)"
        throw WebDAVError.other("Unable to save the password in the Keychain: \(message)")
    }

    public func deletePassword(for id: UUID) {
        for group in groupsToTry { SecItemDelete(baseQuery(id, group: group) as CFDictionary) }
    }
    #else
    // Linux (tests): in-memory secrets.
    nonisolated(unsafe) private static var memory: [UUID: String] = [:]
    private static let lock = NSLock()
    public func password(for id: UUID) -> String? { Self.lock.withLock { Self.memory[id] } }
    public func setPassword(_ password: String, for id: UUID) throws { Self.lock.withLock { Self.memory[id] = password } }
    public func deletePassword(for id: UUID) { _ = Self.lock.withLock { Self.memory.removeValue(forKey: id) } }
    #endif
}

/// Network & sync preferences, stored in the App Group defaults so AutoFill honours them.
/// (KeePassium keeps "Allow Network Access" in its app-group defaults too.)
public struct SyncPreferences: Equatable, Sendable {
    public enum Keys {
        public static let networkAccessAllowed = "networkAccessAllowed"
        public static let syncOnOpen = "syncOnOpen"
        public static let useOfflineCopy = "useOfflineCopy"
        public static let networkTimeout = "networkTimeout"
        public static let conflictPolicy = "conflictPolicy"
        public static let autoFillRefresh = "autoFillRefresh"
        public static let autoFillRefreshInterval = "autoFillRefreshInterval"
        public static let backupOnSave = "backupOnSave"
        public static let backupKeepCount = "backupKeepCount"
        public static let faviconFallback = "faviconFallbackService"
    }

    public static let timeoutChoices: [Int] = [5, 10, 30, 60]
    public static let backupCountChoices: [Int] = [5, 10, 20, 50]
    public static let autoFillIntervalChoices: [Int] = [0, 5, 15, 60]   // minutes; 0 = always
    /// AutoFill must stay fast: refresh timeout is capped.
    public static let autoFillTimeout: TimeInterval = 3

    public var networkAccessAllowed = true
    public var syncOnOpen = true
    public var useOfflineCopy = true
    public var networkTimeout = 10
    public var conflictPolicy: ConflictPolicy = .merge
    public var autoFillRefresh = true
    public var autoFillRefreshInterval = 5
    public var backupOnSave = true
    public var backupKeepCount = 10
    /// Third-party icon service tried after the website itself ("Download icon from website"). Off by default.
    public var faviconFallback: FaviconFallbackService = .off

    public init() {}

    public static func load(from defaults: UserDefaults) -> SyncPreferences {
        var p = SyncPreferences()
        func bool(_ key: String, _ fallback: Bool) -> Bool { defaults.object(forKey: key) as? Bool ?? fallback }
        func int(_ key: String, _ fallback: Int) -> Int { defaults.object(forKey: key) as? Int ?? fallback }
        p.networkAccessAllowed = bool(Keys.networkAccessAllowed, p.networkAccessAllowed)
        p.syncOnOpen = bool(Keys.syncOnOpen, p.syncOnOpen)
        p.useOfflineCopy = bool(Keys.useOfflineCopy, p.useOfflineCopy)
        p.networkTimeout = int(Keys.networkTimeout, p.networkTimeout)
        p.conflictPolicy = ConflictPolicy(rawValue: defaults.string(forKey: Keys.conflictPolicy) ?? "") ?? p.conflictPolicy
        p.autoFillRefresh = bool(Keys.autoFillRefresh, p.autoFillRefresh)
        p.autoFillRefreshInterval = int(Keys.autoFillRefreshInterval, p.autoFillRefreshInterval)
        p.backupOnSave = bool(Keys.backupOnSave, p.backupOnSave)
        p.backupKeepCount = int(Keys.backupKeepCount, p.backupKeepCount)
        p.faviconFallback = FaviconFallbackService(rawValue: defaults.string(forKey: Keys.faviconFallback) ?? "") ?? p.faviconFallback
        return p
    }

    public func save(to defaults: UserDefaults) {
        defaults.set(networkAccessAllowed, forKey: Keys.networkAccessAllowed)
        defaults.set(syncOnOpen, forKey: Keys.syncOnOpen)
        defaults.set(useOfflineCopy, forKey: Keys.useOfflineCopy)
        defaults.set(networkTimeout, forKey: Keys.networkTimeout)
        defaults.set(conflictPolicy.rawValue, forKey: Keys.conflictPolicy)
        defaults.set(autoFillRefresh, forKey: Keys.autoFillRefresh)
        defaults.set(autoFillRefreshInterval, forKey: Keys.autoFillRefreshInterval)
        defaults.set(backupOnSave, forKey: Keys.backupOnSave)
        defaults.set(backupKeepCount, forKey: Keys.backupKeepCount)
        defaults.set(faviconFallback.rawValue, forKey: Keys.faviconFallback)
    }

    /// AutoFill: refresh the cache first only if network is allowed and the last sync is older than the interval.
    public func autoFillShouldRefresh(lastSynced: Date?, pendingUpload: Bool, now: Date = Date()) -> Bool {
        guard networkAccessAllowed, autoFillRefresh, !pendingUpload else { return false }
        guard let lastSynced else { return true }
        return now.timeIntervalSince(lastSynced) >= TimeInterval(autoFillRefreshInterval * 60)
    }
}
