import Foundation
import Observation
import UIKit
import KeePassCore
import KeePassSync

/// Sync state shown in the database toolbar.
enum SyncStatus: Equatable {
    case synced(Date?)
    case uploading
    /// Local changes are saved on the device and wait for the server.
    case pending(String)
    case merged(String)
    case savedAsCopy(String)
    /// Policy "Ask": waiting for the user's decision.
    case conflict
    case offline(String)
    case error(String)
}

/// Uploads the local cache of a remote database after every save (PUT If-Match), resolving conflicts
/// per `SyncSettings.conflictPolicy`. One instance per open remote session (nil for local databases).
@Observable @MainActor
final class RemoteSessionSync {
    let recentID: UUID
    let cacheURL: URL
    private(set) var location: RemoteLocation
    private(set) var status: SyncStatus
    /// Set when policy is "Ask" and the server copy changed.
    var decisionNeeded = false
    private(set) var lastMergeReport: MergeReport?

    @ObservationIgnored weak var session: DatabaseSession?
    @ObservationIgnored private var uploadTask: Task<Void, Never>?
    @ObservationIgnored private var uploadAgain = false
    @ObservationIgnored private var foregroundTask: Task<Void, Never>?

    /// Returns nil for local (Files) databases.
    static func make(recentID: UUID) -> RemoteSessionSync? {
        guard let record = SharedStore.loadRecentDatabases().first(where: { $0.id == recentID }),
              let location = record.remote, let cacheURL = SharedStore.remoteCacheURL(for: recentID) else { return nil }
        return RemoteSessionSync(recentID: recentID, location: location, cacheURL: cacheURL)
    }

    private init(recentID: UUID, location: RemoteLocation, cacheURL: URL) {
        self.recentID = recentID
        self.location = location
        self.cacheURL = cacheURL
        let metadata = SyncMetadataStore.load(cacheURL: cacheURL)
        if metadata.pendingUpload {
            status = .pending("Changes not uploaded yet.")
        } else if let error = metadata.lastError {
            status = .offline(error)
        } else {
            status = .synced(metadata.lastSynced)
        }
    }

    /// Called once the session exists: uploads changes left from an offline session and retries when the
    /// app returns to the foreground.
    func attach(_ session: DatabaseSession) {
        self.session = session
        if SyncMetadataStore.load(cacheURL: cacheURL).pendingUpload, !session.readOnly {
            scheduleUpload()
        }
        foregroundTask = Task { [weak self] in
            for await _ in NotificationCenter.default.notifications(named: UIApplication.didBecomeActiveNotification) {
                guard let self else { return }
                self.retryIfPending()
            }
        }
    }

    func detach() {
        foregroundTask?.cancel()
        foregroundTask = nil
    }

    var serverDescription: String {
        let connection = RemoteConnections.shared.connection(id: location.connectionID)
        return "\(connection?.name ?? "Server"): \(location.path)"
    }

    // MARK: Save hooks (called by DatabaseSession)

    /// Before the cache file is overwritten: mark it dirty so a crash or lost connection never loses the edit.
    func willWriteCache() {
        SyncMetadataStore.update(cacheURL: cacheURL) { $0.pendingUpload = true }
    }

    /// After the cache file was written.
    func cacheDidChange() {
        scheduleUpload()
    }

    func retryIfPending() {
        guard SyncMetadataStore.load(cacheURL: cacheURL).pendingUpload, session?.readOnly == false else { return }
        scheduleUpload()
    }

    /// "Ask" dialog answer.
    func resolve(with policy: ConflictPolicy?) {
        decisionNeeded = false
        guard let policy else {
            status = .pending("Sync conflict: upload cancelled. Your changes are kept on this device.")
            return
        }
        scheduleUpload(policy: policy)
    }

    // MARK: Upload

    private func scheduleUpload(policy: ConflictPolicy? = nil) {
        if uploadTask != nil {
            uploadAgain = true
            return
        }
        uploadTask = Task { [weak self] in
            guard let self else { return }
            var override = policy
            repeat {
                self.uploadAgain = false
                await self.upload(policy: override)
                override = nil
            } while self.uploadAgain && !self.decisionNeeded
            self.uploadTask = nil
        }
    }

    private func upload(policy override: ConflictPolicy?) async {
        let settings = SyncSettings.shared
        guard settings.networkAccessAllowed else {
            status = .pending("Network access is off. Changes are saved on this device.")
            return
        }
        let client: WebDAVClient
        do {
            client = try RemoteConnections.shared.client(for: location.connectionID)
        } catch {
            status = .error(Format.message(for: error))
            return
        }
        status = .uploading
        let cacheURL = self.cacheURL
        guard let data = await Task.detached(operation: { try? Data(contentsOf: cacheURL) }).value else {
            status = .error("The local copy could not be read.")
            return
        }
        let metadata = SyncMetadataStore.load(cacheURL: cacheURL)
        let policy = override ?? settings.conflictPolicy
        lastMergeReport = nil
        let uploader = RemoteUploader(transport: client, path: location.path)
        let outcome = await uploader.upload(data: data, baseETag: metadata.etag, policy: policy) { [weak self] remote in
            guard let self else { throw CancellationError() }
            return try await self.mergeRemote(remote)
        }
        handle(outcome)
    }

    private func handle(_ outcome: RemoteUploader.Outcome) {
        let now = Date()
        switch outcome {
        case .uploaded(let etag):
            markSynced(etag: etag, at: now)
            status = .synced(now)
        case .merged(let etag, _):
            markSynced(etag: etag, at: now)
            let report = lastMergeReport
            var detail = "Merged with changes from the server."
            if let report, report.hasChanges {
                let parts = [(report.added, "added"), (report.updated, "updated"), (report.deleted, "deleted"),
                             (report.moved, "moved")].filter { $0.0 > 0 }.map { "\($0.0) \($0.1)" }
                if !parts.isEmpty { detail = "Merged: " + parts.joined(separator: ", ") + "." }
            }
            status = .merged(detail)
        case .savedAsCopy(let path, let etag):
            // Like KeePassium's "Save As": continue working with the new file.
            location.path = path
            markSynced(etag: etag, at: now)
            let name = (path as NSString).lastPathComponent
            updateRecord { record in
                record.remote?.path = path
                record.name = name
            }
            status = .savedAsCopy("Saved as \"\(name)\" on the server; this database now uses the copy.")
        case .pending(let error):
            SyncMetadataStore.update(cacheURL: cacheURL) { $0.lastError = error.localizedDescription }
            status = .pending("\(error.localizedDescription) Changes are saved on this device and will be uploaded later.")
        case .needsDecision:
            status = .conflict
            decisionNeeded = true
        case .failed(let error):
            SyncMetadataStore.update(cacheURL: cacheURL) { $0.lastError = error.localizedDescription }
            status = .error(error.localizedDescription)
        }
    }

    private func markSynced(etag: String?, at date: Date) {
        // A save that happened during the upload is still dirty (it is uploaded next).
        let stillDirty = uploadAgain
        SyncMetadataStore.update(cacheURL: cacheURL) {
            $0.etag = etag
            $0.lastSynced = date
            $0.pendingUpload = stillDirty
            $0.lastError = nil
        }
        location.etag = etag
        location.lastSynced = date
        updateRecord { record in
            record.remote?.etag = etag
            record.remote?.lastSynced = date
        }
    }

    private func updateRecord(_ change: (inout RecentDatabase) -> Void) {
        if let store = RecentDatabaseStore.current {
            store.update(id: recentID, change)
            return
        }
        var items = SharedStore.loadRecentDatabases()
        guard let index = items.firstIndex(where: { $0.id == recentID }) else { return }
        change(&items[index])
        SharedStore.saveRecentDatabases(items)
    }

    /// Conflict resolution "Merge": open the server copy with the session's key (it includes any YubiKey
    /// response, so no hardware is needed), merge it into the open database, save, and return the new bytes.
    private func mergeRemote(_ remote: Data) async throws -> Data {
        guard let session, !session.readOnly else { throw DatabaseSession.SessionError.readOnly }
        let key = session.key
        let remoteDatabase = try await Task.detached(priority: .userInitiated) {
            try Database.load(data: remote, key: key)
        }.value
        let report = try session.database.merge(from: remoteDatabase)
        lastMergeReport = report
        let data = try await session.saveAfterExternalChange()
        // The merged file contains every edit made so far; no extra upload needed for saves before it.
        uploadAgain = false
        return data
    }
}
