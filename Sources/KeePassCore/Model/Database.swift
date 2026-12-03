import Foundation

/// An open KeePass database. Not thread-safe; confine to one actor.
public final class Database: @unchecked Sendable {
    public var root: Group
    public var meta: DatabaseMeta
    public var settings: DatabaseSettings
    public var deletedObjects: [DeletedObject]
    /// Master seed of the last file read / written. Reused on KDBX 3.1 saves with a challenge-response key
    /// (stable challenge rule); otherwise every save writes a fresh one. Starts random so `challengeSeed` of a new
    /// KDBX 3.1 database is always defined.
    var masterSeed: Data? = Random.bytes(32)
    /// KDF output of the last load/save: pass it to `load(data:key:cachedTransform:)` to skip the KDF
    /// when reopening the same file version (e.g. from the AutoFill extension). Secret: treat it like the key.
    public private(set) var transformedKey: TransformedKey?

    public init(root: Group, meta: DatabaseMeta, settings: DatabaseSettings, deletedObjects: [DeletedObject] = []) {
        self.root = root
        self.meta = meta
        self.settings = settings
        self.deletedObjects = deletedObjects
    }

    // MARK: - Load / create / save

    /// Decrypts and parses a KDBX 3.1 / 4.x file. Slow (runs the KDF); call off the main thread.
    /// Throws `DatabaseError.invalidCredentials` for a wrong password / key file.
    ///
    /// `cachedTransform`: a `transformedKey` from an earlier load/save of this database. When it matches the
    /// key and the file's KDF parameters, the KDF is skipped (otherwise it is ignored and the KDF runs).
    public static func load(data: Data, key: CompositeKey, cachedTransform: TransformedKey? = nil) throws -> Database {
        let r = try KDBXFile.read(data: data, key: key, cachedTransform: cachedTransform)
        let db = Database(root: r.content.root, meta: r.content.meta, settings: r.settings,
                          deletedObjects: r.content.deletedObjects)
        db.masterSeed = r.masterSeed
        db.transformedKey = r.transformedKey
        return db
    }

    /// New empty KDBX 4.1 database (AES-256, Argon2id, gzip) with a recycle bin enabled.
    public static func create(name: String, key: CompositeKey) -> Database {
        var meta = DatabaseMeta()
        meta.databaseName = name
        var root = Group(name: name.isEmpty ? "Root" : name)
        root.iconID = 49
        return Database(root: root, meta: meta, settings: DatabaseSettings())
    }

    /// Serialises the database with fresh seeds / IVs / KDF salt. Slow (runs the KDF).
    /// `settings` is updated with the new KDF salt (and version, if an upgrade was required).
    ///
    /// Stable challenge rule: if `key.hasChallengeResponse`, the source of `challengeSeed` is NOT rotated
    /// (KDBX4: the KDF salt; KDBX 3.1: the master seed), so the response in `key` (computed for
    /// `challengeSeed`) stays valid and saving never needs the hardware key. All other randomness
    /// (master seed on KDBX4, KDBX3 transform seed, IVs, inner stream key, stream start bytes) is fresh.
    /// KDBX 3.1 note: keeping the master seed is harmless — it is a public salt, and the final key
    /// SHA256(masterSeed || SHA256(resp) || transformed) still changes every save because the AES-KDF
    /// transform seed rotates. KeePassXC re-challenges on every save instead, but reads such files fine.
    /// If the settings change in a way that changes `challengeSeed` (e.g. a new KDF, or a 3.1 → 4.x upgrade),
    /// the caller must re-challenge with the new `challengeSeed` before saving.
    public func save(key: CompositeKey) throws -> Data {
        var s = settings
        var seed = masterSeed
        var transform: TransformedKey?
        let data = try KDBXFile.write(meta: meta, root: root, deletedObjects: deletedObjects, settings: &s, key: key,
                                      masterSeed: &seed, transformedKey: &transform)
        transformedKey = transform
        settings = s
        masterSeed = seed
        return data
    }

    /// The challenge seed of the database as it will be written by the next `save(key:)` with a
    /// challenge-response key: KDBX4 → `settings.kdf.salt`, KDBX 3.1 → the master seed (accounts for the
    /// 3.1 → 4.1 upgrade `save` performs for non-AES KDFs). Send `KDBXChallenge.challengeBytes(forSeed:)`
    /// of it to the hardware key. A missing seed source is created here, so the value is stable.
    public var challengeSeed: Data {
        let target = KDBXFile.targetVersion(settings: settings, meta: meta, root: root)
        if target.isV4 {
            if settings.kdf.salt.isEmpty { settings.kdf.salt = Random.bytes(32) }
            return KDBXFile.challengeSeed(version: target, masterSeed: Data(), kdf: settings.kdf)
        }
        if masterSeed?.count != 32 { masterSeed = Random.bytes(32) }
        return KDBXFile.challengeSeed(version: target, masterSeed: masterSeed!, kdf: settings.kdf)
    }

    // MARK: - Lookup

    public func group(id: UUID) -> Group? {
        Database.findGroup(id, in: root)
    }

    public func entry(id: UUID) -> Entry? {
        Database.findEntry(id, in: root)
    }

    public func parentGroupID(of nodeID: UUID) -> UUID? {
        Database.findParent(of: nodeID, in: root)
    }

    public var recycleBinGroupID: UUID? {
        guard let id = meta.recycleBinUUID, group(id: id) != nil else { return nil }
        return id
    }

    public func allEntries() -> [Entry] { root.allEntriesRecursive }

    /// True if the node is the recycle bin or inside it.
    public func isInRecycleBin(_ nodeID: UUID) -> Bool {
        guard let bin = recycleBinGroupID else { return false }
        var current: UUID? = nodeID
        while let c = current {
            if c == bin { return true }
            current = parentGroupID(of: c)
        }
        return false
    }

    private static func findGroup(_ id: UUID, in g: Group) -> Group? {
        if g.id == id { return g }
        for sub in g.groups {
            if let found = findGroup(id, in: sub) { return found }
        }
        return nil
    }

    private static func findEntry(_ id: UUID, in g: Group) -> Entry? {
        if let e = g.entries.first(where: { $0.id == id }) { return e }
        for sub in g.groups {
            if let found = findEntry(id, in: sub) { return found }
        }
        return nil
    }

    private static func findParent(of id: UUID, in g: Group) -> UUID? {
        if g.entries.contains(where: { $0.id == id }) || g.groups.contains(where: { $0.id == id }) { return g.id }
        for sub in g.groups {
            if let found = findParent(of: id, in: sub) { return found }
        }
        return nil
    }

    /// Applies `body` to the group with `id`. Returns nil if not found.
    @discardableResult
    private func mutateGroup<T>(_ id: UUID, _ body: (inout Group) throws -> T) rethrows -> T? {
        func walk(_ g: inout Group) throws -> T? {
            if g.id == id { return try body(&g) }
            for i in g.groups.indices {
                if let r = try walk(&g.groups[i]) { return r }
            }
            return nil
        }
        return try walk(&root)
    }

    private func containsNode(_ id: UUID) -> Bool {
        group(id: id) != nil || entry(id: id) != nil
    }

    // MARK: - Tree operations

    public func addGroup(_ g: Group, to parentID: UUID) throws {
        guard !containsNode(g.id) else { throw DatabaseOperationError.duplicateID(g.id) }
        var g = g
        g.times.locationChanged = Date.kdbxNow
        let ok: Bool? = mutateGroup(parentID) { $0.groups.append(g); return true }
        guard ok != nil else { throw DatabaseOperationError.groupNotFound(parentID) }
    }

    public func addEntry(_ e: Entry, to parentID: UUID) throws {
        guard !containsNode(e.id) else { throw DatabaseOperationError.duplicateID(e.id) }
        var e = e
        e.times.locationChanged = Date.kdbxNow
        let ok: Bool? = mutateGroup(parentID) { $0.entries.append(e); return true }
        guard ok != nil else { throw DatabaseOperationError.groupNotFound(parentID) }
    }

    /// Replaces the entry with the same id. If content changed, the previous version is pushed into
    /// history (respecting `historyMaxItems` / `historyMaxSize`) and LastModification is updated.
    public func updateEntry(_ e: Entry) throws {
        guard let parent = parentGroupID(of: e.id), let old = entry(id: e.id) else {
            throw DatabaseOperationError.nodeNotFound(e.id)
        }
        var updated = e
        if Database.contentDiffers(old, e) {
            var snapshot = old
            snapshot.history = []
            updated.history = e.history + [snapshot]
            let now = Date.kdbxNow
            updated.times.lastModification = now
            updated.times.lastAccess = now
            trimHistory(&updated)
        }
        mutateGroup(parent) { g in
            if let i = g.entries.firstIndex(where: { $0.id == e.id }) { g.entries[i] = updated }
        }
    }

    private static func contentDiffers(_ a: Entry, _ b: Entry) -> Bool {
        var a2 = a, b2 = b
        a2.history = []
        b2.history = []
        a2.times = b2.times
        return a2 != b2
    }

    func trimHistory(_ e: inout Entry) {
        let maxItems = Int(meta.historyMaxItems)
        if maxItems >= 0 {
            while e.history.count > maxItems { e.history.removeFirst() }
        }
        if meta.historyMaxSize >= 0 {
            func size(_ x: Entry) -> Int64 {
                var s: Int64 = 0
                for (k, v) in x.fields { s += Int64(k.utf8.count + v.value.utf8.count) }
                for a in x.attachments { s += Int64(a.name.utf8.count + a.data.count) }
                return s
            }
            var total = e.history.reduce(Int64(0)) { $0 + size($1) }
            while total > meta.historyMaxSize, !e.history.isEmpty {
                total -= size(e.history.removeFirst())
            }
        }
    }

    /// Updates a group's own properties (name, notes, icon, flags, tags, custom data, expiry);
    /// its children are left untouched.
    public func updateGroup(_ g: Group) throws {
        let found: Bool? = mutateGroup(g.id) { cur in
            cur.name = g.name
            cur.notes = g.notes
            cur.iconID = g.iconID
            cur.customIconID = g.customIconID
            cur.isExpanded = g.isExpanded
            cur.enableSearching = g.enableSearching
            cur.enableAutoType = g.enableAutoType
            cur.tags = g.tags
            cur.customData = g.customData
            cur.defaultAutoTypeSequence = g.defaultAutoTypeSequence
            cur.times.expires = g.times.expires
            cur.times.expiryTime = g.times.expiryTime
            cur.times.lastModification = Date.kdbxNow
            cur.times.lastAccess = cur.times.lastModification
            return true
        }
        guard found != nil else { throw DatabaseOperationError.groupNotFound(g.id) }
    }

    public func move(nodeID: UUID, to parentID: UUID) throws {
        guard nodeID != root.id else { throw DatabaseOperationError.cannotModifyRoot }
        guard let oldParent = parentGroupID(of: nodeID) else { throw DatabaseOperationError.nodeNotFound(nodeID) }
        guard group(id: parentID) != nil else { throw DatabaseOperationError.groupNotFound(parentID) }
        if let g = group(id: nodeID), Database.findGroup(parentID, in: g) != nil {
            throw DatabaseOperationError.cyclicMove
        }
        if oldParent == parentID { return }
        let now = Date.kdbxNow
        let trackParent = settings.version == .v4_1
        if var e = entry(id: nodeID) {
            mutateGroup(oldParent) { $0.entries.removeAll { $0.id == nodeID } }
            e.times.locationChanged = now
            if trackParent { e.previousParentGroup = oldParent }
            mutateGroup(parentID) { $0.entries.append(e) }
        } else if var g = group(id: nodeID) {
            mutateGroup(oldParent) { $0.groups.removeAll { $0.id == nodeID } }
            g.times.locationChanged = now
            if trackParent { g.previousParentGroup = oldParent }
            mutateGroup(parentID) { $0.groups.append(g) }
        }
    }

    /// Moves the node to the recycle bin (creating it if needed) when enabled and the node is not
    /// already in it; otherwise deletes it permanently and records DeletedObjects.
    public func delete(nodeID: UUID) throws {
        guard nodeID != root.id else { throw DatabaseOperationError.cannotModifyRoot }
        guard parentGroupID(of: nodeID) != nil else { throw DatabaseOperationError.nodeNotFound(nodeID) }
        if meta.recycleBinEnabled && !isInRecycleBin(nodeID) {
            let bin = ensureRecycleBin()
            try move(nodeID: nodeID, to: bin)
        } else {
            permanentlyDelete(nodeID)
        }
    }

    public func emptyRecycleBin() throws {
        guard let bin = recycleBinGroupID, let g = group(id: bin) else { return }
        for e in g.entries { permanentlyDelete(e.id) }
        for sub in g.groups { permanentlyDelete(sub.id) }
    }

    private func ensureRecycleBin() -> UUID {
        if let id = recycleBinGroupID { return id }
        var bin = Group(name: "Recycle Bin")
        bin.iconID = 43
        bin.enableAutoType = false
        bin.enableSearching = false
        bin.isExpanded = false
        root.groups.append(bin)
        meta.recycleBinUUID = bin.id
        meta.recycleBinChanged = Date.kdbxNow
        return bin.id
    }

    private func permanentlyDelete(_ nodeID: UUID) {
        guard let parent = parentGroupID(of: nodeID) else { return }
        let now = Date.kdbxNow
        if entry(id: nodeID) != nil {
            mutateGroup(parent) { $0.entries.removeAll { $0.id == nodeID } }
            deletedObjects.append(DeletedObject(uuid: nodeID, deletionTime: now))
        } else if let g = group(id: nodeID) {
            func record(_ g: Group) {
                for e in g.entries { deletedObjects.append(DeletedObject(uuid: e.id, deletionTime: now)) }
                for sub in g.groups { record(sub) }
                deletedObjects.append(DeletedObject(uuid: g.id, deletionTime: now))
            }
            record(g)
            mutateGroup(parent) { $0.groups.removeAll { $0.id == nodeID } }
            if meta.recycleBinUUID == nodeID {
                meta.recycleBinUUID = nil
                meta.recycleBinChanged = now
            }
        }
    }

    // MARK: - Search

    /// Case-insensitive search over title, user name, URL, notes, tags and non-protected custom fields.
    public func search(_ query: String, includeRecycleBin: Bool = false) -> [Entry] {
        let q = query.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !q.isEmpty else { return [] }
        let bin = includeRecycleBin ? nil : recycleBinGroupID
        var results: [Entry] = []
        func matches(_ s: String) -> Bool {
            !s.isEmpty && s.range(of: q, options: [.caseInsensitive, .diacriticInsensitive]) != nil
        }
        func visit(_ g: Group) {
            if let bin, g.id == bin { return }
            for e in g.entries {
                var hit = matches(e.title) || matches(e.username) || matches(e.url) || matches(e.notes)
                    || e.tags.contains(where: matches)
                if !hit {
                    for (k, v) in e.fields where !Entry.standardKeys.contains(k) && !v.isProtected {
                        if matches(v.value) || matches(k) { hit = true; break }
                    }
                }
                if hit { results.append(e) }
            }
            for sub in g.groups { visit(sub) }
        }
        visit(root)
        return results
    }
}

extension Database: Equatable {
    /// Content equality (tree, meta, settings except KDF salt and parameters irrelevant to the KDF kind, deleted objects).
    public static func == (a: Database, b: Database) -> Bool {
        func norm(_ s: DatabaseSettings) -> DatabaseSettings {
            var s = s
            s.kdf.salt = Data()
            if s.kdf.kind == .aesKdf {
                s.kdf.iterations = 0; s.kdf.memory = 0; s.kdf.parallelism = 0; s.kdf.version = 0
            } else {
                s.kdf.rounds = 0
            }
            return s
        }
        let sa = norm(a.settings), sb = norm(b.settings)
        return a.root == b.root && a.meta == b.meta && sa == sb && a.deletedObjects == b.deletedObjects
    }
}
