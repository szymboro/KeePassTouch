import Foundation
import Testing
@testable import KeePassCore

// MARK: - Helpers

private let mergeKey = CompositeKey(password: "merge", keyFileData: nil)
private let t0 = Date(timeIntervalSince1970: 1_700_000_000)
private func at(_ s: Int) -> Date { t0.addingTimeInterval(TimeInterval(s)) }

private func times(_ d: Date) -> Times {
    Times(creation: d, lastModification: d, lastAccess: d, locationChanged: d, expiryTime: d)
}

/// Deep copy through a save/load round trip (like two devices syncing the same file).
private func copy(_ db: Database) throws -> Database {
    try Database.load(data: db.save(key: mergeKey), key: mergeKey)
}

/// Base database: root → [Work (entries: Server), Personal (entries: Mail)], all at t0.
private struct Base {
    let db: Database
    let work: UUID, personal: UUID, server: UUID, mail: UUID

    init(version: KDBXVersion = .v4_1) throws {
        let db = Database.create(name: "Merge", key: mergeKey)
        db.settings = DatabaseSettings(kdf: version == .v3_1 ? .fastAes() : .fastArgon2(), version: version)
        db.meta.recycleBinEnabled = false
        db.meta.databaseNameChanged = t0; db.meta.databaseDescriptionChanged = t0
        db.meta.defaultUserNameChanged = t0; db.meta.recycleBinChanged = t0
        db.meta.entryTemplatesGroupChanged = t0; db.meta.settingsChanged = t0; db.meta.masterKeyChanged = t0
        db.root.times = times(t0)
        var w = Group(name: "Work"); w.times = times(t0)
        var p = Group(name: "Personal"); p.times = times(t0)
        var s = Entry(); s.title = "Server"; s.password = "pw0"; s.times = times(t0)
        var m = Entry(); m.title = "Mail"; m.password = "mail0"; m.times = times(t0)
        w.entries = [s]
        p.entries = [m]
        db.root.groups = [w, p]
        self.db = db
        work = w.id; personal = p.id; server = s.id; mail = m.id
    }
}

private func replaceEntry(_ e: Entry, in g: inout Group) -> Bool {
    if let i = g.entries.firstIndex(where: { $0.id == e.id }) { g.entries[i] = e; return true }
    for j in g.groups.indices where replaceEntry(e, in: &g.groups[j]) { return true }
    return false
}

private func replaceGroupProps(_ id: UUID, in g: inout Group, _ body: (inout Group) -> Void) -> Bool {
    if g.id == id { body(&g); return true }
    for j in g.groups.indices where replaceGroupProps(id, in: &g.groups[j], body) { return true }
    return false
}

/// Edits an entry like a client would (old version to history) with an explicit modification time.
private func edit(_ db: Database, _ id: UUID, at date: Date, _ body: (inout Entry) -> Void) {
    var e = db.entry(id: id)!
    var snapshot = e
    snapshot.history = []
    body(&e)
    e.history.append(snapshot)
    e.times.lastModification = date
    e.times.lastAccess = date
    _ = replaceEntry(e, in: &db.root)
}

private func moveNode(_ db: Database, _ id: UUID, to parent: UUID, at date: Date) throws {
    try db.move(nodeID: id, to: parent)
    if var e = db.entry(id: id) {
        e.times.locationChanged = date
        _ = replaceEntry(e, in: &db.root)
    } else {
        _ = replaceGroupProps(id, in: &db.root) { $0.times.locationChanged = date }
    }
}

private func deletePermanently(_ db: Database, _ id: UUID, at date: Date) throws {
    db.meta.recycleBinEnabled = false
    let n = db.deletedObjects.count
    try db.delete(nodeID: id)
    for i in n..<db.deletedObjects.count { db.deletedObjects[i].deletionTime = date }
}

/// Tree summary used to compare merge results: entry → (title, password, parent, history count); group → (name, parent).
struct TreeSummary: Equatable, CustomStringConvertible {
    var entries: [UUID: String] = [:]
    var groups: [UUID: String] = [:]

    init(_ db: Database) {
        func walk(_ g: Group, parent: UUID?) {
            if let parent { groups[g.id] = "\(g.name) in \(parent.uuidString.prefix(8))" }
            for e in g.entries {
                entries[e.id] = "\(e.title)/\(e.password) in \(g.id.uuidString.prefix(8)) hist=\(e.history.count)"
            }
            for s in g.groups { walk(s, parent: g.id) }
        }
        walk(db.root, parent: nil)
    }

    var description: String {
        (groups.values.sorted().map { "G " + $0 } + entries.values.sorted().map { "E " + $0 }).joined(separator: "\n")
    }
}

// MARK: - Scenarios

@Suite struct MergeTests {
    @Test func identicalCopiesHaveNoChanges() throws {
        let b = try Base()
        let other = try copy(b.db)
        let r = try b.db.merge(from: other)
        #expect(!r.hasChanges, "\(r)")
        #expect(r == MergeReport())
    }

    @Test func concurrentEditsNewerWinsOlderInHistory() throws {
        let b = try Base()
        let a = b.db, c = try copy(b.db)
        edit(a, b.server, at: at(10)) { $0.password = "pwA" }
        edit(c, b.server, at: at(20)) { $0.password = "pwC" }

        let a2 = try copy(a)
        let r = try a.merge(from: c)
        #expect(r.updated == 1 && r.added == 0 && r.deleted == 0 && r.moved == 0)
        let e = a.entry(id: b.server)!
        #expect(e.password == "pwC")
        #expect(e.history.map(\.password) == ["pw0", "pwA"])   // base deduplicated, local version kept
        #expect(e.times.lastModification == at(20))

        // The other direction converges.
        try c.merge(from: a2)
        let e2 = c.entry(id: b.server)!
        #expect(e2.password == "pwC")
        #expect(e2.history.map(\.password) == ["pw0", "pwA"])

        // Merging again is a no-op.
        #expect(!(try a.merge(from: c)).hasChanges)
    }

    @Test func addOnEachSide() throws {
        let b = try Base()
        let a = b.db, c = try copy(b.db)
        var ea = Entry(); ea.title = "A-new"; ea.times = times(at(5))
        try a.addEntry(ea, to: b.work)
        var gc = Group(name: "C-group"); gc.times = times(at(6))
        try c.addGroup(gc, to: c.root.id)
        var ec = Entry(); ec.title = "C-new"; ec.times = times(at(7))
        ec.attachments = [Attachment(name: "a.txt", data: Data("attachment".utf8))]
        try c.addEntry(ec, to: gc.id)

        let r = try a.merge(from: c)
        #expect(r.added == 2)
        #expect(a.entry(id: ea.id)?.title == "A-new")
        #expect(a.entry(id: ec.id)?.attachments.first?.data == Data("attachment".utf8))
        #expect(a.parentGroupID(of: ec.id) == gc.id)
        #expect(a.parentGroupID(of: gc.id) == a.root.id)
    }

    @Test func deleteVersusModifyLaterWins() throws {
        // Deletion after the modification → deleted (both directions).
        do {
            let b = try Base()
            let a = b.db, c = try copy(b.db)
            edit(a, b.server, at: at(10)) { $0.password = "pwA" }
            try deletePermanently(c, b.server, at: at(20))
            let a2 = try copy(a)
            let r = try a.merge(from: c)
            #expect(a.entry(id: b.server) == nil)
            #expect(r.deleted == 1)
            #expect(a.deletedObjects.contains { $0.uuid == b.server })
            try c.merge(from: a2)
            #expect(c.entry(id: b.server) == nil)
        }
        // Modification after the deletion → kept, deletion record dropped.
        do {
            let b = try Base()
            let a = b.db, c = try copy(b.db)
            try deletePermanently(a, b.server, at: at(10))
            edit(c, b.server, at: at(20)) { $0.password = "pwC" }
            let c2 = try copy(c)
            let r = try a.merge(from: c)
            #expect(a.entry(id: b.server)?.password == "pwC")
            #expect(a.parentGroupID(of: b.server) == b.work)
            #expect(r.added == 1)
            #expect(!a.deletedObjects.contains { $0.uuid == b.server })
            try c.merge(from: try copy(a))
            #expect(c.entry(id: b.server)?.password == "pwC")
            _ = c2
        }
    }

    @Test func deletedGroupKeepsLaterModifiedContent() throws {
        let b = try Base()
        let a = b.db, c = try copy(b.db)
        // C deletes the whole Work group at t+10; A modifies Server (inside Work) at t+20.
        try deletePermanently(c, b.work, at: at(10))
        edit(a, b.server, at: at(20)) { $0.password = "pwA" }
        try a.merge(from: c)
        #expect(a.entry(id: b.server)?.password == "pwA")
        #expect(a.group(id: b.work) != nil)           // kept: still holds a surviving entry
        // Without the later edit, the whole group goes away.
        let b2 = try Base()
        let x = b2.db, y = try copy(b2.db)
        try deletePermanently(y, b2.work, at: at(10))
        let r = try x.merge(from: y)
        #expect(x.group(id: b2.work) == nil && x.entry(id: b2.server) == nil)
        #expect(r.deleted == 2)
    }

    @Test func moveOnOneSide() throws {
        let b = try Base()
        let a = b.db, c = try copy(b.db)
        try moveNode(c, b.server, to: b.personal, at: at(10))
        let a2 = try copy(a)
        let r = try a.merge(from: c)
        #expect(a.parentGroupID(of: b.server) == b.personal)
        #expect(r.moved == 1 && r.updated == 0)
        // Reverse direction: the unmoved copy has the older LocationChanged → the move stays.
        let r2 = try c.merge(from: a2)
        #expect(c.parentGroupID(of: b.server) == b.personal)
        #expect(r2.moved == 0)
    }

    @Test func groupMoveAndRename() throws {
        let b = try Base()
        let a = b.db, c = try copy(b.db)
        _ = replaceGroupProps(b.work, in: &c.root) { $0.name = "Job"; $0.times.lastModification = at(10) }
        try moveNode(c, b.personal, to: b.work, at: at(11))
        let r = try a.merge(from: c)
        #expect(a.group(id: b.work)?.name == "Job")
        #expect(a.parentGroupID(of: b.personal) == b.work)
        #expect(r.updated == 1 && r.moved == 1)
        // Older rename on the other side does not win.
        let d = try copy(b.db)
        _ = replaceGroupProps(b.work, in: &d.root) { $0.name = "Old"; $0.times.lastModification = at(5) }
        try a.merge(from: d)
        #expect(a.group(id: b.work)?.name == "Job")
    }

    @Test func cyclicMovesAreSkipped() throws {
        let b = try Base()
        let a = b.db, c = try copy(b.db)
        try moveNode(a, b.personal, to: b.work, at: at(10))   // A: Personal under Work
        try moveNode(c, b.work, to: b.personal, at: at(20))   // C: Work under Personal
        try a.merge(from: c)
        // Every group still reachable, no node lost.
        #expect(a.group(id: b.work) != nil && a.group(id: b.personal) != nil)
        #expect(a.entry(id: b.server) != nil && a.entry(id: b.mail) != nil)
    }

    @Test func customIconAdded() throws {
        let b = try Base()
        let a = b.db, c = try copy(b.db)
        let icon = UUID()
        c.meta.customIcons[icon] = Data([0x89, 0x50, 0x4E, 0x47, 9])
        edit(c, b.mail, at: at(10)) { $0.customIconID = icon }
        let r = try a.merge(from: c)
        #expect(a.meta.customIcons[icon] == Data([0x89, 0x50, 0x4E, 0x47, 9]))
        #expect(a.entry(id: b.mail)?.customIconID == icon)
        #expect(r.metadataChanged)
        // Newer icon data (4.1 last-modified) replaces ours.
        let d = try copy(c)
        d.meta.customIcons[icon] = Data([1, 2, 3])
        d.meta.customIconInfo[icon] = CustomIconInfo(name: "new", lastModification: at(30))
        try a.merge(from: d)
        #expect(a.meta.customIcons[icon] == Data([1, 2, 3]))
        // A deletion record for a used icon does not remove it.
        let e = try copy(a)
        e.deletedObjects.append(DeletedObject(uuid: icon, deletionTime: at(40)))
        try a.merge(from: e)
        #expect(a.meta.customIcons[icon] != nil)
    }

    @Test func historyUnion() throws {
        let b = try Base()
        b.db.meta.historyMaxItems = 10
        let a = b.db, c = try copy(b.db)
        edit(a, b.server, at: at(10)) { $0.password = "a1" }
        edit(a, b.server, at: at(30)) { $0.password = "a2" }
        edit(c, b.server, at: at(20)) { $0.password = "c1" }
        edit(c, b.server, at: at(40)) { $0.password = "c2" }
        try a.merge(from: c)
        let e = a.entry(id: b.server)!
        #expect(e.password == "c2")
        #expect(e.history.map(\.password) == ["pw0", "a1", "c1", "a2"])   // sorted by modification time
        // History limit applies.
        let d = try copy(b.db)
        d.meta.historyMaxItems = 2
        d.meta.settingsChanged = at(50)
        try d.merge(from: a)
        #expect(d.meta.historyMaxItems == 2)
        #expect(d.entry(id: b.server)!.history.map(\.password) == ["c1", "a2"])
    }

    @Test func sameTimeConflictKeepsBoth() throws {
        let b = try Base()
        let a = b.db, c = try copy(b.db)
        edit(a, b.server, at: at(10)) { $0.password = "pwA" }
        edit(c, b.server, at: at(10)) { $0.password = "pwC" }
        try a.merge(from: c)
        let e = a.entry(id: b.server)!
        #expect(e.password == "pwA")
        #expect(e.history.map(\.password).contains("pwC"))
    }

    @Test func recycleBinRespected() throws {
        let b = try Base()
        let a = b.db, c = try copy(b.db)
        c.meta.recycleBinEnabled = true
        c.meta.recycleBinChanged = at(5)
        try c.delete(nodeID: b.mail)                   // → recycle bin (created), LocationChanged = now
        let bin = try #require(c.recycleBinGroupID)
        let r = try a.merge(from: c)
        #expect(a.recycleBinGroupID == bin)
        #expect(a.meta.recycleBinEnabled)
        #expect(a.isInRecycleBin(b.mail))
        #expect(r.moved == 1 && r.added == 1)
    }

    @Test func metaFieldsByTimestamp() throws {
        let b = try Base()
        let a = b.db, c = try copy(b.db)
        a.meta.databaseNameChanged = at(0)
        c.meta.databaseName = "Renamed"
        c.meta.databaseNameChanged = at(10)
        c.meta.customData["theirs"] = "1"
        a.meta.databaseDescription = "mine"
        a.meta.databaseDescriptionChanged = at(20)
        c.meta.databaseDescription = "theirs"
        c.meta.databaseDescriptionChanged = at(10)
        try a.merge(from: c)
        #expect(a.meta.databaseName == "Renamed")
        #expect(a.meta.databaseDescription == "mine")
        #expect(a.meta.customData["theirs"] == "1")
    }

    @Test func mergedResultRoundTrips() throws {
        let b = try Base(version: .v3_1)
        let a = b.db, c = try copy(b.db)
        edit(c, b.server, at: at(10)) { $0.password = "x"; $0.attachments = [Attachment(name: "f", data: Data([1, 2]))] }
        try a.merge(from: c)
        let reloaded = try copy(a)
        #expect(reloaded == a)
        #expect(reloaded.entry(id: b.server)?.attachments.first?.data == Data([1, 2]))
    }
}

// MARK: - Interop with keepassxc-cli merge

@Suite struct MergeInteropTests {
    /// Builds two divergent copies covering every scenario, merges them with keepassxc-cli and with us,
    /// and compares the trees. Differences are expected only where noted (deletions: keepassxc-cli's default
    /// merge mode is KeepNewer, which does not apply DeletedObjects).
    @Test(arguments: [false, true]) func compareWithKeePassXCMerge(reversed: Bool) throws {
        let b = try Base()
        var a = b.db, c = try copy(b.db)
        // Modify after the other side's deletion (kept by both implementations).
        try deletePermanently(a, b.mail, at: at(8))
        edit(c, b.mail, at: at(9)) { $0.notes = "edited after deletion" }
        // Concurrent edits.
        edit(a, b.server, at: at(10)) { $0.password = "pwA" }
        edit(c, b.server, at: at(20)) { $0.password = "pwC" }
        // Add on each side.
        var ea = Entry(); ea.title = "A-new"; ea.times = times(at(5)); try a.addEntry(ea, to: b.work)
        var gc = Group(name: "C-group"); gc.times = times(at(6)); try c.addGroup(gc, to: c.root.id)
        var ec = Entry(); ec.title = "C-new"; ec.times = times(at(7)); try c.addEntry(ec, to: gc.id)
        // Move on one side + group rename.
        try moveNode(c, b.server, to: b.personal, at: at(12))
        _ = replaceGroupProps(b.personal, in: &c.root) { $0.name = "Private"; $0.times.lastModification = at(13) }
        // History union.
        var eh = Entry(); eh.title = "Hist"; eh.password = "h0"; eh.times = times(t0)
        try a.addEntry(eh, to: b.personal)
        _ = replaceEntry({ var x = a.entry(id: eh.id)!; x.times = times(t0); return x }(), in: &a.root)
        try c.addEntry(a.entry(id: eh.id)!, to: b.personal)
        _ = replaceEntry(a.entry(id: eh.id)!, in: &c.root)
        edit(a, eh.id, at: at(30)) { $0.password = "ha" }
        edit(c, eh.id, at: at(31)) { $0.password = "hc" }
        if reversed { swap(&a, &c) }

        let urlA = tempFile("merge-a-\(reversed).kdbx"), urlC = tempFile("merge-c-\(reversed).kdbx")
        try a.save(key: mergeKey).write(to: urlA)
        try c.save(key: mergeKey).write(to: urlC)
        defer { try? FileManager.default.removeItem(at: urlA); try? FileManager.default.removeItem(at: urlC) }

        let ours = try copy(a)
        let report = try ours.merge(from: try copy(c))
        #expect(report.hasChanges)

        guard let out = runKeePassXCCLI(["merge", "-q", "-s", urlA.path, urlC.path], stdin: "merge\n") else {
            print("keepassxc-cli not available; skipping interop comparison")
            return
        }
        #expect(out.status == 0, "merge failed: \(out.err)")
        let theirs = try Database.load(data: Data(contentsOf: urlA), key: mergeKey)
        let so = TreeSummary(ours), st = TreeSummary(theirs)
        if so != st {
            print("--- ours ---\n\(so)\n--- keepassxc ---\n\(st)")
        }
        #expect(so == st)
    }

    /// Deletions: we apply DeletedObjects (KeePass synchronize); keepassxc-cli (KeepNewer) keeps the entry.
    @Test func deletionDifferenceIsDeliberate() throws {
        let b = try Base()
        let a = b.db, c = try copy(b.db)
        try deletePermanently(c, b.mail, at: at(20))
        let urlA = tempFile("merge-del-a.kdbx"), urlC = tempFile("merge-del-c.kdbx")
        try a.save(key: mergeKey).write(to: urlA)
        try c.save(key: mergeKey).write(to: urlC)
        defer { try? FileManager.default.removeItem(at: urlA); try? FileManager.default.removeItem(at: urlC) }
        let ours = try copy(a)
        try ours.merge(from: try copy(c))
        #expect(ours.entry(id: b.mail) == nil)
        guard let out = runKeePassXCCLI(["merge", "-q", "-s", urlA.path, urlC.path], stdin: "merge\n") else { return }
        #expect(out.status == 0, "merge failed: \(out.err)")
        let theirs = try Database.load(data: Data(contentsOf: urlA), key: mergeKey)
        print("keepassxc-cli merge keeps the deleted entry: \(theirs.entry(id: b.mail) != nil)")
    }
}
