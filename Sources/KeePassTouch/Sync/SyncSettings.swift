import Foundation
import Observation
import KeePassSync

/// Network & Sync and Backup preferences (KeePassium-style), stored in the App Group defaults so the
/// AutoFill extension follows the same "Allow network access" switch and timeouts.
@Observable @MainActor
final class SyncSettings {
    static let shared = SyncSettings()

    private(set) var prefs: SyncPreferences

    private init() {
        prefs = SyncPreferences.load(from: AppGroup.defaults)
    }

    private func update(_ change: (inout SyncPreferences) -> Void) {
        change(&prefs)
        prefs.save(to: AppGroup.defaults)
    }

    /// Master switch. Off = no network calls anywhere (app and AutoFill).
    var networkAccessAllowed: Bool {
        get { prefs.networkAccessAllowed }
        set { update { $0.networkAccessAllowed = newValue } }
    }
    var syncOnOpen: Bool {
        get { prefs.syncOnOpen }
        set { update { $0.syncOnOpen = newValue } }
    }
    var useOfflineCopy: Bool {
        get { prefs.useOfflineCopy }
        set { update { $0.useOfflineCopy = newValue } }
    }
    var networkTimeout: Int {
        get { prefs.networkTimeout }
        set { update { $0.networkTimeout = newValue } }
    }
    var conflictPolicy: ConflictPolicy {
        get { prefs.conflictPolicy }
        set { update { $0.conflictPolicy = newValue } }
    }
    var autoFillRefresh: Bool {
        get { prefs.autoFillRefresh }
        set { update { $0.autoFillRefresh = newValue } }
    }
    var autoFillRefreshInterval: Int {
        get { prefs.autoFillRefreshInterval }
        set { update { $0.autoFillRefreshInterval = newValue } }
    }
    /// Fallback icon service for "Download icon from website" (off by default, for privacy).
    var faviconFallback: FaviconFallbackService {
        get { prefs.faviconFallback }
        set { update { $0.faviconFallback = newValue } }
    }
    var backupOnSave: Bool {
        get { prefs.backupOnSave }
        set { update { $0.backupOnSave = newValue } }
    }
    var backupKeepCount: Int {
        get { prefs.backupKeepCount }
        set {
            update { $0.backupKeepCount = newValue }
            Backups.pruneAll(keep: newValue)
        }
    }
}

/// Observable list of server connections (App Group defaults key `remoteConnections` + Keychain secrets).
@Observable @MainActor
final class RemoteConnections {
    static let shared = RemoteConnections()

    nonisolated static var store: RemoteConnectionStore {
        RemoteConnectionStore(defaults: AppGroup.defaults, accessGroup: AppGroup.keychainAccessGroup)
    }

    private(set) var items: [RemoteConnection] = []

    private init() { reload() }

    func reload() { items = Self.store.load() }

    func connection(id: UUID) -> RemoteConnection? { items.first { $0.id == id } }

    func save(_ connection: RemoteConnection, password: String?) throws {
        if let password { try Self.store.setPassword(password, for: connection.id) }
        if let index = items.firstIndex(where: { $0.id == connection.id }) {
            items[index] = connection
        } else {
            items.append(connection)
        }
        Self.store.save(items)
    }

    func delete(_ id: UUID) {
        items.removeAll { $0.id == id }
        Self.store.save(items)
        Self.store.deletePassword(for: id)
    }

    /// A client honouring the network switch and timeout.
    func client(for id: UUID, timeout: Int? = nil) throws -> WebDAVClient {
        guard SyncSettings.shared.networkAccessAllowed else { throw WebDAVError.networkDisabled }
        return try Self.store.client(for: id, timeout: TimeInterval(timeout ?? SyncSettings.shared.networkTimeout))
    }

    func client(for connection: RemoteConnection, password: String) throws -> WebDAVClient {
        guard SyncSettings.shared.networkAccessAllowed else { throw WebDAVError.networkDisabled }
        return try connection.makeClient(password: password, timeout: TimeInterval(SyncSettings.shared.networkTimeout))
    }
}

/// Local backups in the app's own container: Application Support/Backups/<dbID>/<timestamp>.kdbx.
enum Backups {
    static var store: BackupStore {
        let support = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? FileManager.default.temporaryDirectory
        return BackupStore(root: support.appendingPathComponent("Backups", isDirectory: true))
    }

    /// Copies the current file content (before it is overwritten) into the backups. Blocking; never throws.
    static func backupBeforeSave(fileURL: URL, databaseID: UUID, keep: Int) {
        guard let data = try? FileAccess.read(fileURL), !data.isEmpty else { return }
        _ = try? store.add(data, for: databaseID, keep: keep)
    }

    static func pruneAll(keep: Int) {
        let store = store
        for id in store.databaseIDs() { store.prune(databaseID: id, keep: keep) }
    }
}
