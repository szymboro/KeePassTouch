import Foundation

// Shared between the main app and the AutoFill extension (copied verbatim there).
// Foundation only — keep this file self-contained.

/// App Group shared by the app and its extensions.
enum SharedStore {
    static let appGroup = "group.com.github.szymboro.keepasstouch"
    static let recentDatabasesKey = "recentDatabases"
    /// Keychain service for biometric quick-unlock items (account = RecentDatabase.id.uuidString).
    static let quickUnlockService = "com.github.szymboro.keepasstouch.quickunlock"

    /// Uses the App Group actually granted at install time (xtool prefixes it with "XTL-<team>."), see AppGroup.swift.
    static var defaults: UserDefaults { AppGroup.defaults }

    static func loadRecentDatabases() -> [RecentDatabase] {
        guard let data = defaults.data(forKey: recentDatabasesKey) else { return [] }
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        return ((try? decoder.decode([RecentDatabase].self, from: data)) ?? [])
            .sorted { $0.lastOpened > $1.lastOpened }
    }

    /// Local cache copy of a remote (Nextcloud/WebDAV) database, inside the App Group container so
    /// the AutoFill extension can read it offline: <group>/RemoteCache/<id>.kdbx
    static func remoteCacheURL(for id: UUID) -> URL? {
        guard let container = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: AppGroup.identifier)
        else { return nil }
        let dir = container.appendingPathComponent("RemoteCache", isDirectory: true)
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir.appendingPathComponent(id.uuidString + ".kdbx")
    }

    static func saveRecentDatabases(_ items: [RecentDatabase]) {
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        if let data = try? encoder.encode(items) {
            defaults.set(data, forKey: recentDatabasesKey)
        }
    }
}

/// A database the user opened before, remembered via security-scoped bookmarks.
/// JSON: { "id": UUID, "name": String, "bookmark": base64, "keyFileBookmark": base64?, "lastOpened": ISO8601 }
struct RecentDatabase: Codable, Identifiable, Hashable, Sendable {
    var id: UUID
    /// File name of the database (e.g. "Passwords.kdbx").
    var name: String
    /// `URL.bookmarkData()` (no options).
    var bookmark: Data
    /// Last key file used with this database (KeePassDX "remember key file locations").
    var keyFileBookmark: Data?
    /// Optional, app-only: display name of the key file.
    var keyFileName: String?
    var lastOpened: Date
    /// Set when the database is protected by a YubiKey HMAC-SHA1 challenge-response slot.
    var yubiKey: YubiKeySlotConfig?
    /// Set when the database lives on a Nextcloud/WebDAV server. Then `bookmark` is empty and the
    /// working copy is the local cache file at `SharedStore.remoteCacheURL(for: id)`.
    var remote: RemoteLocation?

    init(id: UUID = UUID(), name: String, bookmark: Data, keyFileBookmark: Data? = nil,
         keyFileName: String? = nil, lastOpened: Date = Date()) {
        self.id = id
        self.name = name
        self.bookmark = bookmark
        self.keyFileBookmark = keyFileBookmark
        self.keyFileName = keyFileName
        self.lastOpened = lastOpened
    }

    var displayName: String {
        let base = (name as NSString).deletingPathExtension
        return base.isEmpty ? name : base
    }

    func resolvedURL() -> URL? {
        if remote != nil { return SharedStore.remoteCacheURL(for: id) }
        var stale = false
        return try? URL(resolvingBookmarkData: bookmark, options: [], relativeTo: nil, bookmarkDataIsStale: &stale)
    }

    func resolvedKeyFileURL() -> URL? {
        guard let keyFileBookmark else { return nil }
        var stale = false
        return try? URL(resolvingBookmarkData: keyFileBookmark, options: [], relativeTo: nil, bookmarkDataIsStale: &stale)
    }
}

/// YubiKey challenge-response settings for one database (KeePassXC-compatible HMAC-SHA1).
struct YubiKeySlotConfig: Codable, Hashable, Sendable {
    /// OTP application slot, 1 or 2 (KeePassXC default: 2).
    var slot: Int = 2
    /// Opt-in: the key's response is stored in the Face ID-protected Keychain item so Face ID and
    /// AutoFill can unlock without the key.
    var rememberResponse: Bool = false
}

/// Where a remote database lives. Credentials are in the Keychain, keyed by `connectionID`.
struct RemoteLocation: Codable, Hashable, Sendable {
    var connectionID: UUID
    /// Server path of the file, relative to the connection's WebDAV root (e.g. "/Passwords/Main.kdbx").
    var path: String
    /// ETag of the server version the local cache was last synced with.
    var etag: String?
    var lastSynced: Date?
}
