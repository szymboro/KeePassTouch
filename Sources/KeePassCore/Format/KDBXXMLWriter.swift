import Foundation

/// Deduplicated attachment pool, in document order.
struct BinaryPool {
    private(set) var items: [Data] = []
    private var index: [Data: Int] = [:]

    init(root: Group) {
        collect(root)
    }

    private mutating func collect(_ g: Group) {
        for e in g.entries {
            add(e)
            for h in e.history { add(h) }
        }
        for sub in g.groups { collect(sub) }
    }

    private mutating func add(_ e: Entry) {
        for a in e.attachments where index[a.data] == nil {
            index[a.data] = items.count
            items.append(a.data)
        }
    }

    func ref(of data: Data) -> Int? { index[data] }
}

/// Serialises the model to KDBX XML, encrypting protected values with the inner stream in document order.
struct KDBXXMLWriter {
    let version: KDBXVersion
    let innerStream: InnerStreamCipher
    let pool: BinaryPool
    /// KDBX3 only: SHA-256 of the header, written to Meta/HeaderHash.
    let headerHash: Data?
    /// KDBX3 only: gzip binaries in Meta.
    let compressBinaries: Bool

    private var w = XMLWriter()
    private var v4: Bool { version.isV4 }
    private var v41: Bool { version == .v4_1 }

    init(version: KDBXVersion, innerStream: InnerStreamCipher, pool: BinaryPool, headerHash: Data?, compressBinaries: Bool) {
        self.version = version
        self.innerStream = innerStream
        self.pool = pool
        self.headerHash = headerHash
        self.compressBinaries = compressBinaries
    }

    mutating func write(meta: DatabaseMeta, root: Group, deletedObjects: [DeletedObject]) throws -> Data {
        w.open("KeePassFile")
        try writeMeta(meta)
        w.open("Root")
        writeGroup(root)
        w.open("DeletedObjects")
        for d in deletedObjects {
            w.open("DeletedObject")
            w.element("UUID", uuid(d.uuid))
            w.element("DeletionTime", date(d.deletionTime))
            w.close("DeletedObject")
        }
        w.close("DeletedObjects")
        w.close("Root")
        w.close("KeePassFile")
        return Data(w.output.utf8)
    }

    // MARK: helpers

    private func uuid(_ u: UUID?) -> String { (u ?? .zero).rawData.base64EncodedString() }
    private func date(_ d: Date) -> String { KDBXDate.encode(d, v4: v4) }
    private func bool(_ b: Bool) -> String { b ? "True" : "False" }
    private func nbool(_ b: Bool?) -> String { b.map(bool) ?? "null" }

    private mutating func customData(_ d: [String: String]) {
        guard !d.isEmpty else { return }
        w.open("CustomData")
        for k in d.keys.sorted() {
            w.open("Item")
            w.element("Key", k)
            w.element("Value", d[k] ?? "")
            w.close("Item")
        }
        w.close("CustomData")
    }

    private mutating func times(_ t: Times) {
        w.open("Times")
        w.element("LastModificationTime", date(t.lastModification))
        w.element("CreationTime", date(t.creation))
        w.element("LastAccessTime", date(t.lastAccess))
        w.element("ExpiryTime", date(t.expiryTime))
        w.element("Expires", bool(t.expires))
        w.element("UsageCount", String(t.usageCount))
        w.element("LocationChanged", date(t.locationChanged))
        w.close("Times")
    }

    // MARK: Meta

    private mutating func writeMeta(_ m: DatabaseMeta) throws {
        w.open("Meta")
        w.element("Generator", m.generator)
        if !v4, let h = headerHash { w.element("HeaderHash", h.base64EncodedString()) }
        if let s = m.settingsChanged { w.element("SettingsChanged", date(s)) }
        w.element("DatabaseName", m.databaseName)
        w.element("DatabaseNameChanged", date(m.databaseNameChanged))
        w.element("DatabaseDescription", m.databaseDescription)
        w.element("DatabaseDescriptionChanged", date(m.databaseDescriptionChanged))
        w.element("DefaultUserName", m.defaultUserName)
        w.element("DefaultUserNameChanged", date(m.defaultUserNameChanged))
        w.element("MaintenanceHistoryDays", String(m.maintenanceHistoryDays))
        w.element("Color", m.color)
        w.element("MasterKeyChanged", date(m.masterKeyChanged))
        w.element("MasterKeyChangeRec", String(m.masterKeyChangeRec))
        w.element("MasterKeyChangeForce", String(m.masterKeyChangeForce))
        if let once = m.masterKeyChangeForceOnce { w.element("MasterKeyChangeForceOnce", bool(once)) }
        w.open("MemoryProtection")
        w.element("ProtectTitle", bool(m.memoryProtection.protectTitle))
        w.element("ProtectUserName", bool(m.memoryProtection.protectUserName))
        w.element("ProtectPassword", bool(m.memoryProtection.protectPassword))
        w.element("ProtectURL", bool(m.memoryProtection.protectURL))
        w.element("ProtectNotes", bool(m.memoryProtection.protectNotes))
        w.close("MemoryProtection")
        if !m.customIcons.isEmpty {
            w.open("CustomIcons")
            for id in m.customIcons.keys.sorted(by: { $0.uuidString < $1.uuidString }) {
                w.open("Icon")
                w.element("UUID", uuid(id))
                w.element("Data", m.customIcons[id]!.base64EncodedString())
                if v41, let info = m.customIconInfo[id] {
                    if let n = info.name { w.element("Name", n) }
                    if let d = info.lastModification { w.element("LastModificationTime", date(d)) }
                }
                w.close("Icon")
            }
            w.close("CustomIcons")
        }
        w.element("RecycleBinEnabled", bool(m.recycleBinEnabled))
        w.element("RecycleBinUUID", uuid(m.recycleBinUUID))
        w.element("RecycleBinChanged", date(m.recycleBinChanged))
        w.element("EntryTemplatesGroup", uuid(m.entryTemplatesGroup))
        w.element("EntryTemplatesGroupChanged", date(m.entryTemplatesGroupChanged))
        w.element("HistoryMaxItems", String(m.historyMaxItems))
        w.element("HistoryMaxSize", String(m.historyMaxSize))
        w.element("LastSelectedGroup", uuid(m.lastSelectedGroup))
        w.element("LastTopVisibleGroup", uuid(m.lastTopVisibleGroup))
        if !v4 {
            w.open("Binaries")
            for (i, data) in pool.items.enumerated() {
                if compressBinaries {
                    w.element("Binary", try Gzip.compress(data).base64EncodedString(),
                              [("ID", String(i)), ("Compressed", "True")])
                } else {
                    w.element("Binary", data.base64EncodedString(), [("ID", String(i))])
                }
            }
            w.close("Binaries")
        }
        customData(m.customData)
        for u in m.unknownElements { w.raw(u) }
        w.close("Meta")
    }

    // MARK: Group / Entry

    private mutating func writeGroup(_ g: Group) {
        w.open("Group")
        w.element("UUID", uuid(g.id))
        w.element("Name", g.name)
        w.element("Notes", g.notes)
        w.element("IconID", String(g.iconID))
        if let c = g.customIconID { w.element("CustomIconUUID", uuid(c)) }
        times(g.times)
        w.element("IsExpanded", bool(g.isExpanded))
        w.element("DefaultAutoTypeSequence", g.defaultAutoTypeSequence)
        w.element("EnableAutoType", nbool(g.enableAutoType))
        w.element("EnableSearching", nbool(g.enableSearching))
        w.element("LastTopVisibleEntry", uuid(g.lastTopVisibleEntry))
        if v41 {
            if let p = g.previousParentGroup { w.element("PreviousParentGroup", uuid(p)) }
            if !g.tags.isEmpty { w.element("Tags", g.tags.joined(separator: ";")) }
        }
        if v4 { customData(g.customData) }
        for u in g.unknownElements { w.raw(u) }
        for e in g.entries { writeEntry(e, inHistory: false) }
        for sub in g.groups { writeGroup(sub) }
        w.close("Group")
    }

    private static let fieldOrder = [Entry.titleKey, Entry.userNameKey, Entry.passwordKey, Entry.urlKey, Entry.notesKey]

    private mutating func writeEntry(_ e: Entry, inHistory: Bool) {
        w.open("Entry")
        w.element("UUID", uuid(e.id))
        w.element("IconID", String(e.iconID))
        if let c = e.customIconID { w.element("CustomIconUUID", uuid(c)) }
        w.element("ForegroundColor", e.foregroundColor ?? "")
        w.element("BackgroundColor", e.backgroundColor ?? "")
        w.element("OverrideURL", e.overrideURL ?? "")
        if v41, let q = e.qualityCheck { w.element("QualityCheck", bool(q)) }
        w.element("Tags", e.tags.joined(separator: ";"))
        if v41, let p = e.previousParentGroup { w.element("PreviousParentGroup", uuid(p)) }
        times(e.times)
        let keys = KDBXXMLWriter.fieldOrder.filter { e.fields[$0] != nil }
            + e.fields.keys.filter { !Entry.standardKeys.contains($0) }.sorted()
        for k in keys {
            let f = e.fields[k]!
            w.open("String")
            w.element("Key", k)
            if f.isProtected {
                let enc = innerStream.process(Data(f.value.utf8))
                w.element("Value", enc.base64EncodedString(), [("Protected", "True")])
            } else {
                w.element("Value", f.value)
            }
            w.close("String")
        }
        for a in e.attachments {
            w.open("Binary")
            w.element("Key", a.name)
            w.element("Value", "", [("Ref", String(pool.ref(of: a.data) ?? 0))])
            w.close("Binary")
        }
        let at = e.autoType ?? AutoType()
        w.open("AutoType")
        w.element("Enabled", bool(at.enabled))
        w.element("DataTransferObfuscation", String(at.dataTransferObfuscation))
        if let s = at.defaultSequence { w.element("DefaultSequence", s) }
        for a in at.associations {
            w.open("Association")
            w.element("Window", a.window)
            w.element("KeystrokeSequence", a.keystrokeSequence)
            w.close("Association")
        }
        w.close("AutoType")
        if v4 { customData(e.customData) }
        for u in e.unknownElements { w.raw(u) }
        if !inHistory {
            w.open("History")
            for h in e.history { writeEntry(h, inHistory: true) }
            w.close("History")
        }
        w.close("Entry")
    }
}
