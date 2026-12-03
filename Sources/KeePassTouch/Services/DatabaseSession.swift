import Foundation
import Observation
import UIKit
import KeePassCore

/// An unlocked database plus the information needed to save it back to its file.
///
/// `Database` is not thread-safe, so it is only touched on the main actor. Saving serialises a
/// value snapshot (`Database(root:meta:settings:deletedObjects:)`) off the main thread, while a
/// "Saving" overlay blocks further edits, as in KeePassDX.
@Observable @MainActor
final class DatabaseSession {
    let database: Database
    let fileURL: URL
    let recentID: UUID
    private(set) var key: CompositeKey
    var readOnly: Bool

    /// Bumped after every mutation; views read data through accessors that depend on it.
    private(set) var revision = 0
    private(set) var isSaving = false
    var saveError: String?

    @ObservationIgnored private var saveTask: Task<Void, Never>?
    @ObservationIgnored private var dirty = false
    @ObservationIgnored private var iconCache: [UUID: UIImage] = [:]
    @ObservationIgnored var autoFillEnabled: () -> Bool = { true }
    /// Called after the key or the file's KDF output changes (key change, every save), so the key
    /// shared with AutoFill is replaced too.
    @ObservationIgnored var onKeyChanged: () -> Void = {}
    /// KDF output for the file as last read or written; lets AutoFill skip Argon2 (see TransformedKey).
    @ObservationIgnored private(set) var transformedKey: TransformedKey?
    /// When this session last read or wrote the file; AutoFill writes after that are merged in.
    @ObservationIgnored private var lastFileSync = Date()
    /// Nextcloud/WebDAV sync of a remote database (nil for local files). See Sync/RemoteSessionSync.swift.
    let remoteSync: RemoteSessionSync?

    init(database: Database, key: CompositeKey, fileURL: URL, recentID: UUID, readOnly: Bool) {
        self.database = database
        self.key = key
        self.transformedKey = database.transformedKey
        self.fileURL = fileURL
        self.recentID = recentID
        self.readOnly = readOnly
        self.remoteSync = RemoteSessionSync.make(recentID: recentID)
        remoteSync?.attach(self)
    }

    // MARK: Reading (dependency-tracked via `revision`)

    var displayName: String {
        _ = revision
        let name = database.meta.databaseName
        return name.isEmpty ? (fileURL.lastPathComponent as NSString).deletingPathExtension : name
    }

    var root: DBGroup { _ = revision; return database.root }
    var meta: DatabaseMeta { _ = revision; return database.meta }
    var settings: DatabaseSettings { _ = revision; return database.settings }

    func group(_ id: UUID) -> DBGroup? { _ = revision; return database.group(id: id) }
    func entry(_ id: UUID) -> Entry? { _ = revision; return database.entry(id: id) }
    func parentID(of id: UUID) -> UUID? { _ = revision; return database.parentGroupID(of: id) }

    var recycleBinID: UUID? { _ = revision; return database.recycleBinGroupID }

    func isInRecycleBin(_ nodeID: UUID) -> Bool { _ = revision; return database.isInRecycleBin(nodeID) }

    /// "Root › Internet › Mail" style path of the group containing `nodeID`.
    func path(of nodeID: UUID) -> String {
        var names: [String] = []
        var current = parentID(of: nodeID)
        while let id = current, let g = group(id) {
            names.insert(g.name, at: 0)
            current = parentID(of: id)
        }
        return names.joined(separator: " › ")
    }

    func search(_ query: String) -> [Entry] {
        _ = revision
        let trimmed = query.trimmingCharacters(in: .whitespaces)
        guard !trimmed.isEmpty else { return [] }
        return database.search(trimmed)
    }

    func customIcon(_ id: UUID?) -> UIImage? {
        guard let id else { return nil }
        if let cached = iconCache[id] { return cached }
        guard let data = database.meta.customIcons[id], let image = UIImage(data: data) else { return nil }
        iconCache[id] = image
        return image
    }

    /// All groups as a flattened tree (for pickers), depth-first.
    func flattenedGroups(excluding excludedID: UUID? = nil) -> [(group: DBGroup, depth: Int)] {
        var result: [(DBGroup, Int)] = []
        func walk(_ g: DBGroup, _ depth: Int) {
            if g.id == excludedID { return }
            result.append((g, depth))
            for child in g.groups { walk(child, depth + 1) }
        }
        walk(root, 0)
        return result
    }

    // MARK: Mutations

    enum SessionError: LocalizedError {
        case readOnly
        var errorDescription: String? { "The database is open in read-only mode." }
    }

    /// Applies a change to the database, then saves it back to the file.
    func mutate(_ change: (Database) throws -> Void) throws {
        guard !readOnly else { throw SessionError.readOnly }
        try change(database)
        revision += 1
        scheduleSave()
    }

    func changeKey(_ newKey: CompositeKey) {
        key = newKey
        transformedKey = nil
        database.meta.masterKeyChanged = Date()
        revision += 1
        BiometricStore.delete(for: recentID)
        onKeyChanged()
        scheduleSave()
    }

    /// Waits for any pending save to finish.
    func flush() async {
        await saveTask?.value
    }

    private func scheduleSave() {
        dirty = true
        let previous = saveTask
        saveTask = Task { [weak self] in
            await previous?.value
            await self?.performSave()
        }
    }

    private func performSave() async {
        guard dirty else { return }
        dirty = false
        isSaving = true
        defer { isSaving = false }
        // Value-type snapshot: the background save never touches the live object.
        let snapshot = Database(root: database.root, meta: database.meta, settings: database.settings,
                                deletedObjects: database.deletedObjects)
        let key = self.key
        let url = self.fileURL
        let databaseID = self.recentID
        let backupKeep = SyncSettings.shared.backupOnSave ? SyncSettings.shared.backupKeepCount : 0
        // Remote databases: mark the cache dirty before writing it, upload afterwards.
        remoteSync?.willWriteCache()
        let result: Result<Void, Error> = await Task.detached(priority: .userInitiated) {
            Result {
                let data = try snapshot.save(key: key)
                if backupKeep > 0 { Backups.backupBeforeSave(fileURL: url, databaseID: databaseID, keep: backupKeep) }
                try FileAccess.write(data, to: url)
            }
        }.value
        switch result {
        case .success:
            // save() refreshes the KDF salt and may upgrade the format version.
            database.settings = snapshot.settings
            transformedKey = snapshot.transformedKey
            lastFileSync = Date()
            onKeyChanged()
            refreshAutoFill()
            remoteSync?.cacheDidChange()
        case .failure(let error):
            saveError = Format.message(for: error)
        }
    }

    /// Sync hook: saves right away after the database was changed in place (a merge with the server
    /// copy) and returns the written bytes for upload.
    func saveAfterExternalChange() async throws -> Data {
        revision += 1
        await saveTask?.value
        let snapshot = Database(root: database.root, meta: database.meta, settings: database.settings,
                                deletedObjects: database.deletedObjects)
        let key = self.key
        let url = self.fileURL
        let data = try await Task.detached(priority: .userInitiated) { () throws -> Data in
            let data = try snapshot.save(key: key)
            try FileAccess.write(data, to: url)
            return data
        }.value
        database.settings = snapshot.settings
        transformedKey = snapshot.transformedKey
        lastFileSync = Date()
        onKeyChanged()
        refreshAutoFill()
        return data
    }

    /// The AutoFill extension saved into the file (a new passkey) after this session last read or wrote
    /// it. Merges the file into the open database, so the next save here keeps the extension's change.
    func mergeChangesFromAutoFill() async {
        let writes = SharedStore.defaults.dictionary(forKey: "autoFillWrites") as? [String: Double] ?? [:]
        guard let written = writes[recentID.uuidString], Date(timeIntervalSince1970: written) > lastFileSync else { return }
        await saveTask?.value
        let key = self.key, url = self.fileURL, cached = self.transformedKey
        do {
            let fileDatabase = try await Task.detached(priority: .userInitiated) {
                try Database.load(data: try FileAccess.read(url), key: key, cachedTransform: cached)
            }.value
            try database.merge(from: fileDatabase)
            // The file now holds the KDF salt the extension wrote; follow it so AutoFill's cache stays valid.
            database.settings = fileDatabase.settings
            transformedKey = fileDatabase.transformedKey
            lastFileSync = Date()
            revision += 1
            onKeyChanged()
            refreshAutoFill()
            remoteSync?.retryIfPending()
        } catch {
            saveError = "Couldn't load the change saved by AutoFill: \(Format.message(for: error))"
        }
    }

    // MARK: AutoFill

    func refreshAutoFill() {
        guard autoFillEnabled() else { return }
        let bin = database.recycleBinGroupID
        var identities: [AutoFillIdentityStore.Identity] = []
        func walk(_ g: DBGroup) {
            if let bin, g.id == bin { return }
            for e in g.entries {
                let record = "\(recentID.uuidString)/\(e.id.uuidString)"
                let passkey = e.passkey
                // TOTP/Steam only: HOTP would need its counter written back, which AutoFill can't do.
                let hasTimeOTP = !e.url.isEmpty && (e.otp.map { $0.kind != .hotp } ?? false)
                let hasLogin = !e.url.isEmpty && !e.username.isEmpty
                guard hasLogin || hasTimeOTP || passkey != nil else { continue }
                identities.append(.init(service: e.url.isEmpty ? (passkey?.relyingParty ?? "")
                                            : AutoFillIdentityStore.serviceIdentifier(for: e.url),
                                        user: hasLogin ? e.username : "",
                                        recordIdentifier: record,
                                        hasOneTimeCode: hasTimeOTP,
                                        passkeyRelyingParty: passkey?.relyingParty,
                                        passkeyUserName: passkey?.username,
                                        passkeyCredentialID: passkey?.credentialID,
                                        passkeyUserHandle: passkey?.userHandle))
            }
            for child in g.groups { walk(child) }
        }
        walk(database.root)
        let databaseID = recentID.uuidString
        Task { await AutoFillIdentityStore.update(databaseID: databaseID, identities: identities) }
    }
}
