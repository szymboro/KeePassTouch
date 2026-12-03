import Foundation

/// What to do when a save hits a sync conflict (server copy changed since our last sync).
/// Mirrors KeePassium's conflict choices (Overwrite / Save As / Merge / Cancel) as a preset.
public enum ConflictPolicy: String, CaseIterable, Codable, Sendable, Identifiable {
    /// Download the server copy, merge it into ours (KeePass "synchronize"), upload the result.
    case merge
    /// Replace the server copy with ours.
    case overwrite
    /// Keep the server copy, upload ours next to it as "Name (conflict yyyy-MM-dd HHmm).kdbx".
    case saveCopy
    /// Ask every time.
    case ask

    public var id: String { rawValue }

    public var title: String {
        switch self {
        case .merge: return "Merge"
        case .overwrite: return "Overwrite server"
        case .saveCopy: return "Save as copy"
        case .ask: return "Ask"
        }
    }

    public var explanation: String {
        switch self {
        case .merge: return "Combine changes before saving."
        case .overwrite: return "Overwrite the server file with the local version."
        case .saveCopy: return "Save changes to another file on the server."
        case .ask: return "Ask what to do."
        }
    }
}

/// Per-database sync state, kept next to the cache file (`<id>.sync.json`) so the app and the
/// AutoFill extension share it.
public struct SyncMetadata: Codable, Equatable, Sendable {
    /// ETag of the server version the cache is based on.
    public var etag: String?
    public var lastSynced: Date?
    /// Local changes that are not on the server yet ("dirty").
    public var pendingUpload: Bool
    public var lastError: String?

    public init(etag: String? = nil, lastSynced: Date? = nil, pendingUpload: Bool = false, lastError: String? = nil) {
        self.etag = etag
        self.lastSynced = lastSynced
        self.pendingUpload = pendingUpload
        self.lastError = lastError
    }
}

public enum SyncMetadataStore {
    public static func url(forCache cacheURL: URL) -> URL {
        cacheURL.deletingPathExtension().appendingPathExtension("sync.json")
    }

    public static func load(cacheURL: URL) -> SyncMetadata {
        guard let data = try? Data(contentsOf: url(forCache: cacheURL)) else { return SyncMetadata() }
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        return (try? decoder.decode(SyncMetadata.self, from: data)) ?? SyncMetadata()
    }

    public static func save(_ metadata: SyncMetadata, cacheURL: URL) throws {
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        try encoder.encode(metadata).write(to: url(forCache: cacheURL), options: .atomic)
    }

    public static func update(cacheURL: URL, _ change: (inout SyncMetadata) -> Void) {
        var metadata = load(cacheURL: cacheURL)
        change(&metadata)
        try? save(metadata, cacheURL: cacheURL)
    }

    public static func remove(cacheURL: URL) {
        try? FileManager.default.removeItem(at: url(forCache: cacheURL))
        try? FileManager.default.removeItem(at: cacheURL)
    }
}

/// Pure sync decisions (no I/O), unit-tested on Linux.
public enum SyncEngine {
    // MARK: Generic decision

    public enum Action: Equatable, Sendable {
        case upToDate
        /// Server is newer, no local changes → replace the cache.
        case download
        /// Local changes, server unchanged (or missing) → upload.
        case upload
        /// Both changed → resolve per `ConflictPolicy`.
        case conflict
    }

    /// - Parameters:
    ///   - localETag: ETag the cache is based on (nil: never synced).
    ///   - dirty: the cache has changes not on the server.
    ///   - remoteETag: current server ETag; nil if the file doesn't exist on the server.
    public static func decide(localETag: String?, dirty: Bool, remoteETag: String?) -> Action {
        guard let remoteETag else { return dirty || localETag != nil ? .upload : .upToDate }
        if let localETag, localETag == remoteETag { return dirty ? .upload : .upToDate }
        return dirty ? .conflict : .download
    }

    // MARK: Opening a remote database

    public enum CacheReason: Equatable, Sendable {
        case networkDisabled
        case syncOnOpenDisabled
        /// Local edits wait for upload; the session uploads (and merges if needed) after unlock.
        case pendingLocalChanges
    }

    public enum OpenPlan: Equatable, Sendable {
        /// Conditional GET (If-None-Match when a cache exists).
        case fetch(ifNoneMatch: String?)
        case useCache(CacheReason)
        case fail(WebDAVError)
    }

    public static func openPlan(hasCache: Bool, metadata: SyncMetadata, networkAllowed: Bool, syncOnOpen: Bool) -> OpenPlan {
        guard networkAllowed else { return hasCache ? .useCache(.networkDisabled) : .fail(.networkDisabled) }
        if hasCache && metadata.pendingUpload { return .useCache(.pendingLocalChanges) }
        if hasCache && !syncOnOpen { return .useCache(.syncOnOpenDisabled) }
        return .fetch(ifNoneMatch: hasCache ? metadata.etag : nil)
    }

    public enum FetchResolution: Equatable, Sendable {
        case upToDate
        case replaceCache(Data, etag: String?)
        /// Open the cached copy and tell the user why ("Offline copy" banner).
        case useOfflineCopy(WebDAVError)
        case fail(WebDAVError)
    }

    public static func resolveFetch(_ result: Result<FetchResult, WebDAVError>, hasCache: Bool,
                                    useOfflineCopy: Bool) -> FetchResolution {
        switch result {
        case .success(.notModified):
            return hasCache ? .upToDate : .fail(.invalidResponse("Server answered 304 without a local copy."))
        case .success(.data(let data, let etag, _)):
            return .replaceCache(data, etag: etag)
        case .failure(.cancelled):
            return .fail(.cancelled)
        case .failure(let error):
            return hasCache && useOfflineCopy ? .useOfflineCopy(error) : .fail(error)
        }
    }

    /// "Passwords.kdbx" → "Passwords (conflict 2026-11-17 1530).kdbx" in the same folder.
    public static func conflictCopyPath(for path: String, date: Date, timeZone: TimeZone = .current, suffix: Int = 0) -> String {
        let normalized = WebDAVClient.normalize(path)
        let folder = (normalized as NSString).deletingLastPathComponent
        let fileName = (normalized as NSString).lastPathComponent
        let ext = (fileName as NSString).pathExtension
        let base = (fileName as NSString).deletingPathExtension
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.timeZone = timeZone
        formatter.dateFormat = "yyyy-MM-dd HHmm"
        var name = "\(base) (conflict \(formatter.string(from: date))"
        if suffix > 0 { name += " \(suffix + 1)" }
        name += ")"
        if !ext.isEmpty { name += "." + ext }
        return folder == "/" ? "/" + name : folder + "/" + name
    }
}

// MARK: - Cache refresh (shared by the app and AutoFill)

public enum RemoteCache {
    public enum RefreshOutcome: Equatable, Sendable {
        case upToDate
        case updated
        case usedCache(SyncEngine.CacheReason)
        case offline(WebDAVError)
        case failed(WebDAVError)

        public var canOpen: Bool {
            if case .failed = self { return false }
            return true
        }
    }

    /// Brings the cache file up to date before opening (conditional GET), honouring the settings.
    /// Writes the cache atomically, then the metadata.
    public static func refresh(transport: RemoteFileTransport?, path: String, cacheURL: URL,
                               networkAllowed: Bool, syncOnOpen: Bool, useOfflineCopy: Bool,
                               now: @Sendable () -> Date = Date.init) async -> RefreshOutcome {
        let hasCache = FileManager.default.fileExists(atPath: cacheURL.path)
        var metadata = SyncMetadataStore.load(cacheURL: cacheURL)
        let plan = SyncEngine.openPlan(hasCache: hasCache, metadata: metadata,
                                       networkAllowed: networkAllowed && transport != nil, syncOnOpen: syncOnOpen)
        switch plan {
        case .useCache(let reason):
            return .usedCache(reason)
        case .fail(let error):
            return .failed(error)
        case .fetch(let etag):
            guard let transport else { return .failed(.networkDisabled) }
            let result: Result<FetchResult, WebDAVError>
            do {
                result = .success(try await transport.fetch(path: path, ifNoneMatch: etag))
            } catch {
                result = .failure(WebDAVError.from(error))
            }
            switch SyncEngine.resolveFetch(result, hasCache: hasCache, useOfflineCopy: useOfflineCopy) {
            case .upToDate:
                metadata.lastSynced = now()
                metadata.lastError = nil
                try? SyncMetadataStore.save(metadata, cacheURL: cacheURL)
                return .upToDate
            case .replaceCache(let data, let newETag):
                do {
                    try data.write(to: cacheURL, options: .atomic)
                } catch {
                    return .failed(.other("Unable to write the local copy. \(error.localizedDescription)"))
                }
                metadata.etag = newETag
                metadata.lastSynced = now()
                metadata.pendingUpload = false
                metadata.lastError = nil
                try? SyncMetadataStore.save(metadata, cacheURL: cacheURL)
                return .updated
            case .useOfflineCopy(let error):
                metadata.lastError = error.localizedDescription
                try? SyncMetadataStore.save(metadata, cacheURL: cacheURL)
                return .offline(error)
            case .fail(let error):
                return .failed(error)
            }
        }
    }
}
