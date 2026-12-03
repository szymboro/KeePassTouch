import Foundation
import Observation
import KeePassSync

/// Observable list of recent databases, persisted in the App Group defaults (see SharedStore).
@Observable @MainActor
final class RecentDatabaseStore {
    private(set) var items: [RecentDatabase] = []
    /// The one favourite (default) database, if any. Persisted under `favouriteKey` in the App Group
    /// defaults (kept out of the RecentDatabase JSON so the shared record format is unchanged).
    private(set) var favouriteID: UUID?

    static let favouriteKey = "favouriteDatabaseID"

    init() {
        items = SharedStore.loadRecentDatabases()
        favouriteID = Self.loadFavourite(in: items)
        refreshStaleBookmarks()
        Self.current = self
    }

    /// Re-reads the shared store (the AutoFill extension may have changed it).
    func reload() {
        items = SharedStore.loadRecentDatabases()
        favouriteID = Self.loadFavourite(in: items)
    }

    /// Items as shown on the home screen: the favourite first, then most recently opened.
    var displayItems: [RecentDatabase] {
        guard let favouriteID, let favourite = item(id: favouriteID) else { return items }
        return [favourite] + items.filter { $0.id != favouriteID }
    }

    func isFavourite(_ id: UUID) -> Bool { favouriteID == id }

    /// Marks `id` as the favourite (replacing any previous one), or clears it with nil.
    func setFavourite(_ id: UUID?) {
        let value = id.flatMap { item(id: $0) != nil ? $0 : nil }
        favouriteID = value
        if let value {
            SharedStore.defaults.set(value.uuidString, forKey: Self.favouriteKey)
        } else {
            SharedStore.defaults.removeObject(forKey: Self.favouriteKey)
        }
    }

    private static func loadFavourite(in items: [RecentDatabase]) -> UUID? {
        guard let string = SharedStore.defaults.string(forKey: favouriteKey),
              let id = UUID(uuidString: string), items.contains(where: { $0.id == id }) else { return nil }
        return id
    }

    private func persist() { SharedStore.saveRecentDatabases(items) }

    func item(id: UUID) -> RecentDatabase? { items.first { $0.id == id } }

    /// Adds (or refreshes) a database location. Returns the stored record.
    @discardableResult
    func add(url: URL) throws -> RecentDatabase {
        let bookmark = try FileAccess.bookmark(for: url)
        let path = url.standardizedFileURL.path
        if let index = items.firstIndex(where: { $0.resolvedURL()?.standardizedFileURL.path == path }) {
            items[index].bookmark = bookmark
            items[index].lastOpened = Date()
            let record = items[index]
            sortAndPersist()
            return record
        }
        let record = RecentDatabase(name: url.lastPathComponent, bookmark: bookmark)
        items.insert(record, at: 0)
        sortAndPersist()
        return record
    }

    func setKeyFile(_ url: URL?, for id: UUID) {
        guard let index = items.firstIndex(where: { $0.id == id }) else { return }
        if let url, let bookmark = try? FileAccess.bookmark(for: url) {
            items[index].keyFileBookmark = bookmark
            items[index].keyFileName = url.lastPathComponent
        } else {
            items[index].keyFileBookmark = nil
            items[index].keyFileName = nil
        }
        persist()
    }

    /// YubiKey challenge-response settings for a database (nil = not YubiKey-protected).
    func setYubiKey(_ config: YubiKeySlotConfig?, for id: UUID) {
        guard let index = items.firstIndex(where: { $0.id == id }), items[index].yubiKey != config else { return }
        items[index].yubiKey = config
        persist()
    }

    func touch(_ id: UUID) {
        guard let index = items.firstIndex(where: { $0.id == id }) else { return }
        items[index].lastOpened = Date()
        sortAndPersist()
    }

    /// Adds a database that lives on a server (Nextcloud/WebDAV); its working copy is the cache file.
    @discardableResult
    func addRemote(name: String, location: RemoteLocation) -> RecentDatabase {
        if let index = items.firstIndex(where: {
            $0.remote?.connectionID == location.connectionID && $0.remote?.path == location.path
        }) {
            items[index].lastOpened = Date()
            let record = items[index]
            sortAndPersist()
            return record
        }
        var record = RecentDatabase(name: name, bookmark: Data())
        record.remote = location
        items.insert(record, at: 0)
        sortAndPersist()
        return record
    }

    /// The app's store (sync code updates records through it so the in-memory list stays current).
    static weak var current: RecentDatabaseStore?

    func update(id: UUID, _ change: (inout RecentDatabase) -> Void) {
        guard let index = items.firstIndex(where: { $0.id == id }) else { return }
        change(&items[index])
        persist()
    }

    func updateRemote(id: UUID, _ change: (inout RemoteLocation) -> Void) {
        guard let index = items.firstIndex(where: { $0.id == id }), var remote = items[index].remote else { return }
        change(&remote)
        guard remote != items[index].remote else { return }
        items[index].remote = remote
        persist()
    }

    func remove(_ id: UUID) {
        if item(id: id)?.remote != nil, let cache = SharedStore.remoteCacheURL(for: id) {
            SyncMetadataStore.remove(cacheURL: cache)
        }
        items.removeAll { $0.id == id }
        persist()
        if favouriteID == id { setFavourite(nil) }
        let databaseID = id.uuidString
        UnlockedSessionStore.delete(for: id)
        Task { await AutoFillIdentityStore.forget(databaseID: databaseID) }
    }

    func removeAll() {
        items.removeAll()
        persist()
        setFavourite(nil)
        UnlockedSessionStore.deleteAll()
        Task { await AutoFillIdentityStore.removeAll() }
    }

    func forgetKeyFiles() {
        for index in items.indices {
            items[index].keyFileBookmark = nil
            items[index].keyFileName = nil
        }
        persist()
    }

    private func sortAndPersist() {
        items.sort { $0.lastOpened > $1.lastOpened }
        persist()
    }

    private func refreshStaleBookmarks() {
        var changed = false
        for index in items.indices {
            guard let resolved = try? FileAccess.resolve(items[index].bookmark), resolved.stale,
                  let fresh = try? FileAccess.bookmark(for: resolved.url) else { continue }
            items[index].bookmark = fresh
            changed = true
        }
        if changed { persist() }
    }
}
