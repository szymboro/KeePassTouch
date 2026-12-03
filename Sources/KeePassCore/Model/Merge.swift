import Foundation

/// Summary of what `Database.merge(from:)` changed in the receiving database.
public struct MergeReport: Sendable, Equatable {
    /// Nodes (entries and groups) that exist after the merge but did not before.
    public var added: Int
    /// Nodes present before and after whose own data changed (location excluded).
    public var updated: Int
    /// Nodes that existed before the merge and were removed by deletion records.
    public var deleted: Int
    /// Nodes present before and after that ended up in a different parent group.
    public var moved: Int
    /// Database metadata (name, settings, custom icons, ...) changed.
    public var metadataChanged: Bool

    public init(added: Int = 0, updated: Int = 0, deleted: Int = 0, moved: Int = 0, metadataChanged: Bool = false) {
        self.added = added
        self.updated = updated
        self.deleted = deleted
        self.moved = moved
        self.metadataChanged = metadataChanged
    }

    public var hasChanges: Bool {
        added > 0 || updated > 0 || deleted > 0 || moved > 0 || metadataChanged
    }
}

// MARK: - Merge

extension Database {
    /// Synchronizes this database with `other` (which is left untouched), in the spirit of KeePass 2
    /// "Synchronize": newer edits win, the losing versions are kept in entry history, moves follow the
    /// newer location change, new nodes are imported, and deletion records remove nodes that were not
    /// touched after their deletion. Encryption settings (cipher, KDF, compression) stay ours.
    ///
    /// The report is computed by comparing a snapshot of the tree taken before the merge with the result,
    /// so the counts are net effects (a node imported and then removed by a deletion record counts as nothing).
    @discardableResult
    public func merge(from other: Database) throws -> MergeReport {
        let snapshotBefore = NodeSnapshot(root)
        let metaBefore = meta

        mergeMetadata(from: other.meta)
        var tombstones = combinedDeletionRecords(with: other.deletedObjects)

        importGroups(from: other.root)
        importEntries(from: other.root)

        applyDeletions(tombstones)
        removeUnusedCustomIcons(tombstones)

        // A deletion record for something that still exists (it was changed after the deletion, or a
        // deleted group still holds survivors, or an icon is still in use) is obsolete.
        let present = NodeSnapshot(root)
        for id in Array(tombstones.keys) where present.nodes[id] != nil || meta.customIcons[id] != nil {
            tombstones[id] = nil
        }
        deletedObjects = rebuiltDeletionList(tombstones)

        var report = present.difference(from: snapshotBefore)
        report.metadataChanged = meta != metaBefore
        return report
    }
}

// MARK: - Time comparison

/// KDBX stores times with whole-second precision; compare at that precision so a file round trip never
/// turns equal times into "newer".
private func seconds(_ d: Date) -> Int64 { Int64(d.timeIntervalSince1970.rounded(.down)) }
private func isNewer(_ a: Date, than b: Date) -> Bool { seconds(a) > seconds(b) }

// MARK: - Metadata

private extension Database {
    func mergeMetadata(from theirs: DatabaseMeta) {
        var meta = self.meta
        defer { self.meta = meta }
        func adopt<T>(_ mine: inout T, _ mineStamp: inout Date, _ value: T, _ stamp: Date) {
            if isNewer(stamp, than: mineStamp) {
                mine = value
                mineStamp = stamp
            }
        }
        adopt(&meta.databaseName, &meta.databaseNameChanged, theirs.databaseName, theirs.databaseNameChanged)
        adopt(&meta.databaseDescription, &meta.databaseDescriptionChanged,
              theirs.databaseDescription, theirs.databaseDescriptionChanged)
        adopt(&meta.defaultUserName, &meta.defaultUserNameChanged, theirs.defaultUserName, theirs.defaultUserNameChanged)
        adopt(&meta.entryTemplatesGroup, &meta.entryTemplatesGroupChanged,
              theirs.entryTemplatesGroup, theirs.entryTemplatesGroupChanged)

        if isNewer(theirs.recycleBinChanged, than: meta.recycleBinChanged) {
            meta.recycleBinEnabled = theirs.recycleBinEnabled
            meta.recycleBinUUID = theirs.recycleBinUUID
            meta.recycleBinChanged = theirs.recycleBinChanged
        }

        // History / maintenance settings share the SettingsChanged stamp.
        if let theirStamp = theirs.settingsChanged,
           meta.settingsChanged.map({ isNewer(theirStamp, than: $0) }) ?? true {
            meta.historyMaxItems = theirs.historyMaxItems
            meta.historyMaxSize = theirs.historyMaxSize
            meta.maintenanceHistoryDays = theirs.maintenanceHistoryDays
            meta.color = theirs.color
            meta.settingsChanged = theirStamp
        }

        // The master-key change policy follows the side whose key changed last. The timestamp itself
        // stays ours: the merged database keeps our key.
        if isNewer(theirs.masterKeyChanged, than: meta.masterKeyChanged) {
            meta.masterKeyChangeRec = theirs.masterKeyChangeRec
            meta.masterKeyChangeForce = theirs.masterKeyChangeForce
            meta.masterKeyChangeForceOnce = theirs.masterKeyChangeForceOnce
        }

        for (key, value) in theirs.customData where meta.customData[key] == nil {
            meta.customData[key] = value
        }

        for (iconID, data) in theirs.customIcons {
            let theirInfo = theirs.customIconInfo[iconID]
            guard meta.customIcons[iconID] != nil else {
                meta.customIcons[iconID] = data
                if let theirInfo { meta.customIconInfo[iconID] = theirInfo }
                continue
            }
            guard let theirStamp = theirInfo?.lastModification else { continue }
            let mineStamp = meta.customIconInfo[iconID]?.lastModification
            if mineStamp.map({ isNewer(theirStamp, than: $0) }) ?? true {
                meta.customIcons[iconID] = data
                meta.customIconInfo[iconID] = theirInfo
            }
        }
    }

    func removeUnusedCustomIcons(_ tombstones: [UUID: Date]) {
        let candidates = tombstones.filter { meta.customIcons[$0.key] != nil }
        guard !candidates.isEmpty else { return }
        var used = Set<UUID>()
        func collect(_ e: Entry) {
            if let id = e.customIconID { used.insert(id) }
            e.history.forEach(collect)
        }
        func collect(_ g: Group) {
            if let id = g.customIconID { used.insert(id) }
            g.entries.forEach(collect)
            g.groups.forEach(collect)
        }
        collect(root)
        for (iconID, deletedAt) in candidates where !used.contains(iconID) {
            if let changed = meta.customIconInfo[iconID]?.lastModification, isNewer(changed, than: deletedAt) {
                continue   // replaced after the deletion
            }
            meta.customIcons[iconID] = nil
            meta.customIconInfo[iconID] = nil
        }
    }
}

// MARK: - Deletion records

private extension Database {
    /// Union of both sides' records; the earliest deletion time wins for a UUID present in both.
    func combinedDeletionRecords(with theirs: [DeletedObject]) -> [UUID: Date] {
        var result: [UUID: Date] = [:]
        for record in deletedObjects + theirs {
            if let existing = result[record.uuid], existing <= record.deletionTime { continue }
            result[record.uuid] = record.deletionTime
        }
        return result
    }

    /// Keeps the order of our existing records, then appends the newly learned ones in their time order.
    func rebuiltDeletionList(_ tombstones: [UUID: Date]) -> [DeletedObject] {
        var list: [DeletedObject] = []
        var emitted = Set<UUID>()
        for record in deletedObjects {
            guard let time = tombstones[record.uuid], !emitted.contains(record.uuid) else { continue }
            list.append(DeletedObject(uuid: record.uuid, deletionTime: time))
            emitted.insert(record.uuid)
        }
        let fresh = tombstones.filter { !emitted.contains($0.key) }
            .sorted { ($0.value, $0.key.uuidString) < ($1.value, $1.key.uuidString) }
        list += fresh.map { DeletedObject(uuid: $0.key, deletionTime: $0.value) }
        return list
    }

    /// Removes every node that has a deletion record and was neither modified nor moved after it.
    /// Groups are handled bottom-up and only removed once they are empty.
    func applyDeletions(_ tombstones: [UUID: Date]) {
        guard !tombstones.isEmpty else { return }
        func untouchedSince(_ times: Times, _ id: UUID) -> Bool {
            guard let deletedAt = tombstones[id] else { return false }
            return !isNewer(times.lastModification, than: deletedAt) && !isNewer(times.locationChanged, than: deletedAt)
        }
        func prune(_ g: inout Group) {
            g.entries.removeAll { untouchedSince($0.times, $0.id) }
            for i in g.groups.indices { prune(&g.groups[i]) }
            g.groups.removeAll { $0.groups.isEmpty && $0.entries.isEmpty && untouchedSince($0.times, $0.id) }
        }
        prune(&root)
    }
}

// MARK: - Tree import

private extension Database {
    /// Walks `theirRoot` parents-first, merging known groups and creating unknown ones.
    func importGroups(from theirRoot: Group) {
        // Their root corresponds to ours whatever its UUID.
        root = mergedGroupProperties(mine: root, theirs: theirRoot)

        func visit(_ theirGroup: Group, theirParent: UUID) {
            let target = resolveParent(theirParent, theirRootID: theirRoot.id)
            if theirGroup.id == root.id {
                // Our root appears below their root: nothing sensible to move; properties only.
                root = mergedGroupProperties(mine: root, theirs: theirGroup)
            } else if let mine = group(id: theirGroup.id) {
                let merged = mergedGroupProperties(mine: mine, theirs: theirGroup)
                root.modifyGroup(theirGroup.id) { $0 = merged }
                relocateGroup(theirGroup, to: target)
            } else if entry(id: theirGroup.id) == nil {
                var shell = theirGroup
                shell.groups = []
                shell.entries = []
                root.modifyGroup(target) { $0.groups.append(shell) }
            }
            for child in theirGroup.groups { visit(child, theirParent: theirGroup.id) }
        }
        for child in theirRoot.groups { visit(child, theirParent: theirRoot.id) }
    }

    func importEntries(from theirRoot: Group) {
        func visit(_ theirGroup: Group) {
            let target = resolveParent(theirGroup.id, theirRootID: theirRoot.id)
            for theirEntry in theirGroup.entries {
                if let mine = entry(id: theirEntry.id) {
                    mergeExistingEntry(mine: mine, theirs: theirEntry, theirParent: target)
                } else if group(id: theirEntry.id) == nil {
                    root.modifyGroup(target) { $0.entries.append(theirEntry) }
                }
            }
            theirGroup.groups.forEach(visit)
        }
        visit(theirRoot)
    }

    /// Maps a parent UUID from their tree to an existing group of ours (falling back to our root).
    func resolveParent(_ theirParent: UUID, theirRootID: UUID) -> UUID {
        if theirParent == theirRootID { return root.id }
        return group(id: theirParent) != nil ? theirParent : root.id
    }

    /// Group properties come from the side modified last; children and location are not touched here.
    func mergedGroupProperties(mine: Group, theirs: Group) -> Group {
        guard isNewer(theirs.times.lastModification, than: mine.times.lastModification) else { return mine }
        var merged = theirs
        merged.groups = mine.groups
        merged.entries = mine.entries
        merged.id = mine.id
        merged.times.locationChanged = mine.times.locationChanged
        merged.previousParentGroup = mine.previousParentGroup
        return merged
    }

    func relocateGroup(_ theirs: Group, to target: UUID) {
        guard let mine = group(id: theirs.id),
              isNewer(theirs.times.locationChanged, than: mine.times.locationChanged) else { return }
        let currentParent = parentGroupID(of: theirs.id)
        if currentParent != target {
            // Skip moves into the group itself or one of its descendants (would detach a cycle).
            guard mine.findGroup(target) == nil, var moving = root.detachGroup(theirs.id) else { return }
            moving.times.locationChanged = theirs.times.locationChanged
            moving.previousParentGroup = theirs.previousParentGroup
            root.modifyGroup(target) { $0.groups.append(moving) }
        } else {
            root.modifyGroup(theirs.id) {
                $0.times.locationChanged = theirs.times.locationChanged
                $0.previousParentGroup = theirs.previousParentGroup
            }
        }
    }

    func mergeExistingEntry(mine: Entry, theirs: Entry, theirParent: UUID) {
        guard let currentParent = parentGroupID(of: mine.id) else { return }
        var result = reconciledEntry(mine: mine, theirs: theirs)

        // Location: the newer LocationChanged decides.
        var destination = currentParent
        if isNewer(theirs.times.locationChanged, than: mine.times.locationChanged) {
            destination = theirParent
            result.times.locationChanged = theirs.times.locationChanged
            result.previousParentGroup = theirs.previousParentGroup
        } else {
            result.times.locationChanged = mine.times.locationChanged
            result.previousParentGroup = mine.previousParentGroup
        }

        if destination == currentParent {
            root.modifyGroup(currentParent) { g in
                if let i = g.entries.firstIndex(where: { $0.id == mine.id }) { g.entries[i] = result }
            }
        } else {
            root.modifyGroup(currentParent) { $0.entries.removeAll { $0.id == mine.id } }
            root.modifyGroup(destination) { $0.entries.append(result) }
        }
    }

    /// Chooses the current version and folds everything else into its history.
    func reconciledEntry(mine: Entry, theirs: Entry) -> Entry {
        let theirsWins = isNewer(theirs.times.lastModification, than: mine.times.lastModification)
        var current = theirsWins ? theirs : mine
        let loser = theirsWins ? mine : theirs

        var candidates = mine.history + theirs.history
        // Same time + same content means the same version; anything else is kept (including a
        // real same-time conflict, whose other version lands in history).
        if !EntryVersion(loser).matches(EntryVersion(current)) {
            candidates.append(loser)
        }
        let combined = Self.uniqueVersions(candidates, excluding: current)
        if combined == mine.history && !theirsWins {
            current = mine   // keep our history items exactly as they are
        } else {
            current.history = combined
        }
        // Like a normal edit, the result respects the (merged) history limits.
        trimHistory(&current)
        return current
    }

    /// History items without their own history, de-duplicated, oldest first (stable for equal times).
    static func uniqueVersions(_ items: [Entry], excluding current: Entry) -> [Entry] {
        let currentKey = EntryVersion(current)
        var kept: [EntryVersion] = []
        var out: [Entry] = []
        for var item in items {
            item.history = []
            let key = EntryVersion(item)
            if key.matches(currentKey) || kept.contains(where: { $0.matches(key) }) { continue }
            kept.append(key)
            out.append(item)
        }
        let order = Dictionary(uniqueKeysWithValues: out.indices.map { ($0, seconds(out[$0].times.lastModification)) })
        return out.indices.sorted { (order[$0]!, $0) < (order[$1]!, $1) }.map { out[$0] }
    }
}

/// Identity of an entry version for de-duplication: its modification second plus its content
/// (everything except history and timestamps).
private struct EntryVersion {
    let stamp: Int64
    let content: Entry

    init(_ e: Entry) {
        stamp = seconds(e.times.lastModification)
        var c = e
        c.history = []
        c.times = Times(creation: .distantPast, lastModification: .distantPast, lastAccess: .distantPast,
                        locationChanged: .distantPast, expiryTime: e.times.expiryTime,
                        expires: e.times.expires, usageCount: 0)
        c.previousParentGroup = nil
        content = c
    }

    func matches(_ other: EntryVersion) -> Bool { stamp == other.stamp && content == other.content }
}

// MARK: - Before/after comparison

/// Flat view of a tree: parent and location-independent data for every node.
private struct NodeSnapshot {
    enum Payload: Equatable {
        case entry(Entry)
        case group(Group)
    }
    struct Node {
        var parent: UUID?
        var payload: Payload
    }
    var nodes: [UUID: Node] = [:]

    init(_ root: Group) {
        func add(_ g: Group, parent: UUID?) {
            var props = g
            props.groups = []
            props.entries = []
            props.times.locationChanged = .distantPast
            props.previousParentGroup = nil
            nodes[g.id] = Node(parent: parent, payload: .group(props))
            for e in g.entries {
                var data = e
                data.times.locationChanged = .distantPast
                data.previousParentGroup = nil
                nodes[e.id] = Node(parent: g.id, payload: .entry(data))
            }
            for sub in g.groups { add(sub, parent: g.id) }
        }
        add(root, parent: nil)
    }

    func difference(from before: NodeSnapshot) -> MergeReport {
        var report = MergeReport()
        for (id, now) in nodes {
            guard let was = before.nodes[id] else { report.added += 1; continue }
            if was.parent != now.parent { report.moved += 1 }
            if was.payload != now.payload { report.updated += 1 }
        }
        report.deleted = before.nodes.keys.filter { nodes[$0] == nil }.count
        return report
    }
}

// MARK: - Tree helpers

private extension Group {
    func findGroup(_ id: UUID) -> Group? {
        if self.id == id { return self }
        for sub in groups {
            if let hit = sub.findGroup(id) { return hit }
        }
        return nil
    }

    /// Runs `body` on the group with `id` (self included). Returns false if there is no such group.
    @discardableResult
    mutating func modifyGroup(_ id: UUID, _ body: (inout Group) -> Void) -> Bool {
        if self.id == id { body(&self); return true }
        for i in groups.indices where groups[i].modifyGroup(id, body) { return true }
        return false
    }

    /// Removes and returns the descendant group with `id`.
    mutating func detachGroup(_ id: UUID) -> Group? {
        if let i = groups.firstIndex(where: { $0.id == id }) { return groups.remove(at: i) }
        for i in groups.indices {
            if let hit = groups[i].detachGroup(id) { return hit }
        }
        return nil
    }
}
