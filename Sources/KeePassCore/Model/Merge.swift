import Foundation

/// Outcome of `Database.merge(from:)`. Counts are computed by diffing the tree before and after the merge.
public struct MergeReport: Sendable, Equatable {
    /// Entries + groups that exist only after the merge.
    public var added: Int
    /// Entries + groups present before and after whose content (incl. entry history) changed.
    public var updated: Int
    /// Entries + groups removed (DeletedObjects from the other database).
    public var deleted: Int
    /// Entries + groups whose parent group changed.
    public var moved: Int
    /// Meta (name, recycle bin, custom icons, custom data, ...) or the DeletedObjects list changed.
    public var metadataChanged: Bool

    public init(added: Int = 0, updated: Int = 0, deleted: Int = 0, moved: Int = 0, metadataChanged: Bool = false) {
        self.added = added
        self.updated = updated
        self.deleted = deleted
        self.moved = moved
        self.metadataChanged = metadataChanged
    }

    /// True if the merged database differs from the database before the merge (i.e. it should be saved).
    public var hasChanges: Bool { added + updated + deleted + moved > 0 || metadataChanged }
}

extension Database {
    /// Merges `other` into `self` (KeePass "synchronize" semantics; port of KeePassDX
    /// `DatabaseKDBXMerger.merge(DatabaseKDBX)` with the fixes/semantics of KeePassXC `core/Merger.cpp`):
    ///
    /// - Entries: the version with the newer LastModificationTime (second precision) becomes current; the other
    ///   version and both histories are merged into its history, de-duplicated by modification time, then trimmed to
    ///   `historyMaxItems` / `historyMaxSize` like a normal edit. Equal times with different content (a real
    ///   conflict) keep ours as current and the other version in history.
    /// - Groups: properties from the newer LastModificationTime.
    /// - Moves: the side with the newer LocationChanged decides the parent group (cyclic moves are skipped).
    /// - New nodes from `other` are added under their parent (created groups come along).
    /// - DeletedObjects (union, earliest deletion time per UUID) remove nodes not modified/moved after the deletion;
    ///   a deleted group is only removed when nothing else remains in it.
    /// - Meta: name/description/default user/recycle bin/templates/key-change policy/history settings by their
    ///   `*Changed` timestamps; custom icons are added, replaced when newer (4.1 last-modified), removed by a
    ///   DeletedObject only when unused; meta custom data keys missing here are added. Cipher/KDF/compression are
    ///   NOT taken from `other` (they would change the challenge seed and the save cost).
    /// - Attachments travel with their entries/history items.
    ///
    /// `other` is not modified. Never throws today; `throws` is reserved for future validation.
    @discardableResult
    public func merge(from other: Database) throws -> MergeReport {
        let before = MergeTree(root)
        var dst = before
        let src = MergeTree(other.root)
        let metaBefore = meta
        let deletedBefore = deletedObjects

        mergeMeta(from: other.meta)

        // Root group: an unknown root is mapped onto ours (KeePassDX), properties by modification time.
        func map(_ id: UUID) -> UUID { id == src.rootID ? dst.rootID : id }
        if let sr = src.groups[src.rootID], var dr = dst.groups[dst.rootID], sec(sr.times.lastModification) > sec(dr.times.lastModification) {
            Database.copyGroupProperties(from: sr, to: &dr)
            dst.groups[dst.rootID] = dr
        }

        // Groups (pre-order, so parents exist before children).
        for gid in src.groupsPreOrder() where gid != src.rootID {
            guard let sg = src.groups[gid], let sp = src.parent[gid] else { continue }
            let p = map(sp)
            guard dst.groups[p] != nil, dst.entries[gid] == nil else { continue }
            if var dg = dst.groups[gid] {
                if sec(sg.times.locationChanged) > sec(dg.times.locationChanged), dst.parent[gid] != p, gid != dst.rootID,
                   !dst.isGroup(p, inside: gid) {
                    dst.move(gid, to: p)
                    dg.times.locationChanged = sg.times.locationChanged
                    dg.previousParentGroup = sg.previousParentGroup
                }
                if sec(sg.times.lastModification) > sec(dg.times.lastModification) {
                    Database.copyGroupProperties(from: sg, to: &dg)
                }
                dst.groups[gid] = dg
            } else {
                dst.addGroup(sg, to: p)
            }
        }

        // Entries.
        let deletionTimes = Database.mergedDeletions(deletedObjects, other.deletedObjects)
        for eid in src.entryOrder {
            guard let se = src.entries[eid], let sp = src.parent[eid] else { continue }
            let p = map(sp)
            guard dst.groups[p] != nil, dst.groups[eid] == nil else { continue }
            guard var de = dst.entries[eid] else {
                // Not here: add, unless we deleted it after its last change (saves an add+delete round trip).
                if let t = deletionTimes[eid], !Database.survives(se.times, deletion: t) { continue }
                var e = se
                trimHistory(&e)
                dst.addEntry(e, to: p)
                continue
            }
            // Location.
            var location = (changed: de.times.locationChanged, previous: de.previousParentGroup)
            if sec(se.times.locationChanged) > sec(de.times.locationChanged), dst.parent[eid] != p {
                dst.move(eid, to: p)
                location = (se.times.locationChanged, se.previousParentGroup)
            }
            // Content + history.
            de = mergeEntryVersions(local: de, remote: se)
            de.times.locationChanged = location.changed
            de.previousParentGroup = location.previous
            dst.entries[eid] = de
        }

        // Deletions (after adds: KeePassXC Merger::merge order — mergeGroup, mergeDeletions, mergeMetadata).
        var keptDeletions: [DeletedObject] = []
        var handled = Set<UUID>()
        for (uuid, t) in deletionTimes where dst.entries[uuid] != nil {
            handled.insert(uuid)
            if Database.survives(dst.entries[uuid]!.times, deletion: t) { continue }
            dst.removeEntry(uuid)
            keptDeletions.append(DeletedObject(uuid: uuid, deletionTime: t))
        }
        for gid in dst.groupsPreOrder().reversed() {      // children before parents
            guard let t = deletionTimes[gid] else { continue }
            handled.insert(gid)
            guard gid != dst.rootID, let g = dst.groups[gid] else { continue }
            if Database.survives(g.times, deletion: t) { continue }
            if !(dst.childGroups[gid] ?? []).isEmpty || !(dst.childEntries[gid] ?? []).isEmpty { continue }
            dst.removeGroup(gid)
            keptDeletions.append(DeletedObject(uuid: gid, deletionTime: t))
        }
        // Records for nodes that exist on neither side stay (icons are handled below).
        for (uuid, t) in deletionTimes where !handled.contains(uuid) {
            if meta.customIcons[uuid] != nil {
                let iconTime = meta.customIconInfo[uuid]?.lastModification
                let used = dst.usesIcon(uuid)
                if !used && (iconTime == nil || sec(iconTime!) < sec(t)) {
                    meta.customIcons[uuid] = nil
                    meta.customIconInfo[uuid] = nil
                    keptDeletions.append(DeletedObject(uuid: uuid, deletionTime: t))
                }
                continue
            }
            keptDeletions.append(DeletedObject(uuid: uuid, deletionTime: t))
        }
        // Keep the original order of our own records, then new ones by time.
        let ownOrder = Dictionary(deletedBefore.enumerated().map { ($1.uuid, $0) }, uniquingKeysWith: { a, _ in a })
        deletedObjects = keptDeletions.sorted {
            switch (ownOrder[$0.uuid], ownOrder[$1.uuid]) {
            case let (a?, b?): return a < b
            case (_?, nil): return true
            case (nil, _?): return false
            default: return ($0.deletionTime, $0.uuid.uuidString) < ($1.deletionTime, $1.uuid.uuidString)
            }
        }

        // A recycle bin UUID pointing to a group that no longer exists is cleared.
        if let bin = meta.recycleBinUUID, dst.groups[bin] == nil, before.groups[bin] != nil {
            meta.recycleBinUUID = nil
        }

        root = dst.build()
        var report = MergeTree.diff(before: before, after: dst)
        report.metadataChanged = meta != metaBefore || deletedObjects != deletedBefore
        return report
    }

    // MARK: - Entries

    /// Merges two versions of the same entry (KeePassXC `resolveEntryConflict_MergeHistories` + `mergeHistory`).
    private func mergeEntryVersions(local: Entry, remote: Entry) -> Entry {
        let lt = sec(local.times.lastModification), rt = sec(remote.times.lastModification)
        var winner: Entry, loser: Entry
        if rt > lt { winner = remote; loser = local } else { winner = local; loser = remote }
        let sameVersion = lt == rt && Database.sameContent(local, remote)

        // History: winner's items first (they take precedence on equal times), then the loser's, then the loser itself.
        var items: [Entry] = []
        func add(_ h: Entry) {
            var h = h
            h.history = []
            let t = sec(h.times.lastModification)
            if items.contains(where: { sec($0.times.lastModification) == t && Database.sameContent($0, h) }) { return }
            // Same time, different content: keep both (KeePassXC drops one and warns; we never lose data).
            items.append(h)
        }
        for h in winner.history { add(h) }
        for h in loser.history { add(h) }
        if !sameVersion { add(loser) }
        // A history item identical to the current version adds nothing.
        items.removeAll { sec($0.times.lastModification) == sec(winner.times.lastModification) && Database.sameContent($0, winner) }
        // Stable sort by modification time (oldest first, the KeePass history order).
        items = items.enumerated().sorted {
            let a = $0.element.times.lastModification, b = $1.element.times.lastModification
            return sec(a) != sec(b) ? sec(a) < sec(b) : $0.offset < $1.offset
        }.map(\.element)

        var result = winner
        if sameVersion {
            // Same version on both sides: keep the most recent access info.
            if remote.times.lastAccess > result.times.lastAccess { result.times.lastAccess = remote.times.lastAccess }
            result.times.usageCount = max(local.times.usageCount, remote.times.usageCount)
        }
        result.history = items
        trimHistory(&result)
        // Don't churn the history order if nothing was added.
        if result.history.count == local.history.count,
           zip(result.history, local.history).allSatisfy({ Database.sameContent($0, $1) && sec($0.times.lastModification) == sec($1.times.lastModification) }),
           rt <= lt {
            result.history = local.history
        }
        return result
    }

    /// Content equality ignoring history, access/usage/location info.
    static func sameContent(_ a: Entry, _ b: Entry) -> Bool {
        var a2 = a, b2 = b
        a2.history = []; b2.history = []
        a2.times.lastAccess = b2.times.lastAccess
        a2.times.usageCount = b2.times.usageCount
        a2.times.locationChanged = b2.times.locationChanged
        a2.previousParentGroup = b2.previousParentGroup
        a2.times.lastModification = b2.times.lastModification
        return a2 == b2
    }

    /// A node survives a deletion record if it was modified or moved after the deletion.
    fileprivate static func survives(_ times: Times, deletion t: Date) -> Bool {
        sec(times.lastModification) > sec(t) || sec(times.locationChanged) > sec(t)
    }

    /// Union of DeletedObjects, earliest deletion time per UUID (KeePassXC Merger::mergeDeletions).
    fileprivate static func mergedDeletions(_ a: [DeletedObject], _ b: [DeletedObject]) -> [UUID: Date] {
        var out: [UUID: Date] = [:]
        for d in a + b {
            if let t = out[d.uuid], t <= d.deletionTime { continue }
            out[d.uuid] = d.deletionTime
        }
        return out
    }

    fileprivate static func copyGroupProperties(from s: Group, to d: inout Group) {
        d.name = s.name
        d.notes = s.notes
        d.iconID = s.iconID
        d.customIconID = s.customIconID
        let location = d.times.locationChanged
        d.times = s.times
        d.times.locationChanged = location
        d.isExpanded = s.isExpanded
        d.enableSearching = s.enableSearching
        d.enableAutoType = s.enableAutoType
        d.tags = s.tags
        d.customData = s.customData
        d.defaultAutoTypeSequence = s.defaultAutoTypeSequence
        d.lastTopVisibleEntry = s.lastTopVisibleEntry
        d.unknownElements = s.unknownElements
    }

    // MARK: - Meta

    private func mergeMeta(from o: DatabaseMeta) {
        if sec(o.databaseNameChanged) > sec(meta.databaseNameChanged) {
            meta.databaseName = o.databaseName
            meta.databaseNameChanged = o.databaseNameChanged
        }
        if sec(o.databaseDescriptionChanged) > sec(meta.databaseDescriptionChanged) {
            meta.databaseDescription = o.databaseDescription
            meta.databaseDescriptionChanged = o.databaseDescriptionChanged
        }
        if sec(o.defaultUserNameChanged) > sec(meta.defaultUserNameChanged) {
            meta.defaultUserName = o.defaultUserName
            meta.defaultUserNameChanged = o.defaultUserNameChanged
        }
        if sec(o.masterKeyChanged) > sec(meta.masterKeyChanged) {
            // Policy only — the actual key is ours.
            meta.masterKeyChangeRec = o.masterKeyChangeRec
            meta.masterKeyChangeForce = o.masterKeyChangeForce
            meta.masterKeyChangeForceOnce = o.masterKeyChangeForceOnce
        }
        if sec(o.recycleBinChanged) > sec(meta.recycleBinChanged) {
            meta.recycleBinEnabled = o.recycleBinEnabled
            meta.recycleBinUUID = o.recycleBinUUID
            meta.recycleBinChanged = o.recycleBinChanged
        }
        if sec(o.entryTemplatesGroupChanged) > sec(meta.entryTemplatesGroupChanged) {
            meta.entryTemplatesGroup = o.entryTemplatesGroup
            meta.entryTemplatesGroupChanged = o.entryTemplatesGroupChanged
        }
        if let os = o.settingsChanged, meta.settingsChanged.map({ sec(os) > sec($0) }) ?? true {
            meta.color = o.color
            meta.historyMaxItems = o.historyMaxItems
            meta.historyMaxSize = o.historyMaxSize
            meta.maintenanceHistoryDays = o.maintenanceHistoryDays
            meta.settingsChanged = os
        }
        // Custom icons: add missing; replace when the other one is newer (KDBX 4.1 LastModificationTime).
        for (id, data) in o.customIcons {
            guard let mine = meta.customIcons[id] else {
                meta.customIcons[id] = data
                if let info = o.customIconInfo[id] { meta.customIconInfo[id] = info }
                continue
            }
            let myTime = meta.customIconInfo[id]?.lastModification, theirTime = o.customIconInfo[id]?.lastModification
            if let theirTime, myTime.map({ sec(theirTime) > sec($0) }) ?? true {
                if mine != data || meta.customIconInfo[id] != o.customIconInfo[id] {
                    meta.customIcons[id] = data
                    meta.customIconInfo[id] = o.customIconInfo[id]
                }
            }
        }
        // Meta custom data has no per-item timestamps in our model: add keys we don't have, ours win otherwise.
        for (k, v) in o.customData where meta.customData[k] == nil {
            meta.customData[k] = v
        }
    }
}

private func sec(_ d: Date) -> Int64 { Int64(d.timeIntervalSince1970.rounded(.down)) }

// MARK: - Flat tree used by the merge

/// The group tree flattened into lookup tables (children order preserved) for O(1) node access while merging.
struct MergeTree {
    var rootID: UUID
    var groups: [UUID: Group] = [:]          // children stripped
    var entries: [UUID: Entry] = [:]
    var parent: [UUID: UUID] = [:]
    var childGroups: [UUID: [UUID]] = [:]
    var childEntries: [UUID: [UUID]] = [:]
    /// Entry IDs in tree (pre-order) order.
    var entryOrder: [UUID] = []

    init(_ root: Group) {
        rootID = root.id
        func walk(_ g: Group) {
            var stripped = g
            stripped.groups = []
            stripped.entries = []
            groups[g.id] = stripped
            childEntries[g.id] = g.entries.map(\.id)
            childGroups[g.id] = g.groups.map(\.id)
            for e in g.entries {
                entries[e.id] = e
                parent[e.id] = g.id
                entryOrder.append(e.id)
            }
            for sub in g.groups {
                parent[sub.id] = g.id
                walk(sub)
            }
        }
        walk(root)
    }

    func groupsPreOrder() -> [UUID] {
        var out: [UUID] = []
        func walk(_ id: UUID) {
            out.append(id)
            for c in childGroups[id] ?? [] { walk(c) }
        }
        walk(rootID)
        return out
    }

    /// True if group `id` is `ancestor` or a descendant of it.
    func isGroup(_ id: UUID, inside ancestor: UUID) -> Bool {
        var cur: UUID? = id
        while let c = cur {
            if c == ancestor { return true }
            cur = parent[c]
        }
        return false
    }

    mutating func addGroup(_ g: Group, to p: UUID) {
        var stripped = g
        stripped.groups = []
        stripped.entries = []
        groups[g.id] = stripped
        childGroups[g.id] = childGroups[g.id] ?? []
        childEntries[g.id] = childEntries[g.id] ?? []
        parent[g.id] = p
        childGroups[p, default: []].append(g.id)
    }

    mutating func addEntry(_ e: Entry, to p: UUID) {
        entries[e.id] = e
        parent[e.id] = p
        childEntries[p, default: []].append(e.id)
        entryOrder.append(e.id)
    }

    mutating func move(_ id: UUID, to p: UUID) {
        guard let old = parent[id] else { return }
        if entries[id] != nil {
            childEntries[old]?.removeAll { $0 == id }
            childEntries[p, default: []].append(id)
        } else {
            childGroups[old]?.removeAll { $0 == id }
            childGroups[p, default: []].append(id)
        }
        parent[id] = p
    }

    mutating func removeEntry(_ id: UUID) {
        if let p = parent[id] { childEntries[p]?.removeAll { $0 == id } }
        entries[id] = nil
        parent[id] = nil
    }

    /// Removes an (empty) group.
    mutating func removeGroup(_ id: UUID) {
        if let p = parent[id] { childGroups[p]?.removeAll { $0 == id } }
        groups[id] = nil
        parent[id] = nil
        childGroups[id] = nil
        childEntries[id] = nil
    }

    func usesIcon(_ icon: UUID) -> Bool {
        groups.values.contains { $0.customIconID == icon }
            || entries.values.contains { $0.customIconID == icon || $0.history.contains { $0.customIconID == icon } }
    }

    func build() -> Group {
        func make(_ id: UUID) -> Group {
            var g = groups[id]!
            g.entries = (childEntries[id] ?? []).compactMap { entries[$0] }
            g.groups = (childGroups[id] ?? []).filter { groups[$0] != nil }.map(make)
            return g
        }
        return make(rootID)
    }

    static func diff(before: MergeTree, after: MergeTree) -> MergeReport {
        var r = MergeReport()
        for (id, e) in after.entries {
            guard let old = before.entries[id] else { r.added += 1; continue }
            if before.parent[id] != after.parent[id] { r.moved += 1 }
            var a = e, b = old
            a.times.locationChanged = b.times.locationChanged
            a.previousParentGroup = b.previousParentGroup
            if a != b { r.updated += 1 }
        }
        for (id, g) in after.groups {
            guard let old = before.groups[id] else { r.added += 1; continue }
            if before.parent[id] != after.parent[id] { r.moved += 1 }
            var a = g, b = old
            a.times.locationChanged = b.times.locationChanged
            a.previousParentGroup = b.previousParentGroup
            if a != b { r.updated += 1 }
        }
        r.deleted = before.entries.keys.filter { after.entries[$0] == nil }.count
            + before.groups.keys.filter { after.groups[$0] == nil }.count
        return r
    }
}
