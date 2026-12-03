import Foundation
import KeePassSync

/// Nextcloud/WebDAV databases in AutoFill: they open from the local cache in the App Group
/// (written by the app). If network access is allowed and the cache is older than the configured
/// interval, the cache is refreshed first with a short timeout (falls back to the cache).
enum AutoFillRemote {
    static func cacheURL(for db: RecentDatabase) -> URL? {
        db.remote != nil ? SharedStore.remoteCacheURL(for: db.id) : nil
    }

    /// Reads the cached copy of a remote database. Blocking.
    static func readCache(_ db: RecentDatabase) throws -> Data {
        guard let url = cacheURL(for: db), let data = try? Data(contentsOf: url) else {
            throw AutoFillFileError.unreadable("No local copy of this server database yet. Open it once in KeePassTouch.")
        }
        return data
    }

    /// Conditional GET into the cache when allowed and stale. Never throws; at most ~3 s.
    static func refreshIfNeeded(_ db: RecentDatabase) async {
        guard let remote = db.remote, let cacheURL = cacheURL(for: db) else { return }
        let prefs = SyncPreferences.load(from: AppGroup.defaults)
        let metadata = SyncMetadataStore.load(cacheURL: cacheURL)
        guard prefs.autoFillShouldRefresh(lastSynced: metadata.lastSynced, pendingUpload: metadata.pendingUpload) else { return }
        let store = RemoteConnectionStore(defaults: AppGroup.defaults, accessGroup: AppGroup.keychainAccessGroup)
        guard let client = try? store.client(for: remote.connectionID, timeout: SyncPreferences.autoFillTimeout) else { return }
        let refresh = Task {
            await RemoteCache.refresh(transport: client, path: remote.path, cacheURL: cacheURL,
                                      networkAllowed: true, syncOnOpen: true, useOfflineCopy: true)
        }
        // Hard cap in case the request lingers past its timeout.
        let watchdog = Task {
            try? await Task.sleep(for: .seconds(SyncPreferences.autoFillTimeout + 1))
            refresh.cancel()
        }
        _ = await refresh.value
        watchdog.cancel()
    }
}
