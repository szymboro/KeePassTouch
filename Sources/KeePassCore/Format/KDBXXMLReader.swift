import Foundation

/// Parsed XML payload.
struct KDBXContent {
    var meta: DatabaseMeta
    var root: Group
    var deletedObjects: [DeletedObject]
    /// Base64 HeaderHash from Meta (KDBX 3.x), if present.
    var headerHash: Data?
}

/// Maps the KDBX XML document to the model.
struct KDBXXMLReader {
    /// Binary pool (KDBX4 inner header). For KDBX3 it's filled from Meta/Binaries.
    var binaries: [Int: Data]
    /// Inner random stream used to decrypt protected values (nil for plain XML).
    let innerStream: InnerStreamCipher?

    init(binaries: [Int: Data], innerStream: InnerStreamCipher?) {
        self.binaries = binaries
        self.innerStream = innerStream
    }

    mutating func read(xml: Data) throws -> KDBXContent {
        let doc = try XMLTreeBuilder.parse(xml)
        guard doc.name == "KeePassFile" else { throw DatabaseError.corruptData("Root element is not KeePassFile") }

        // 1. Decrypt protected values in document order (Meta binaries, entries, history...).
        if let stream = innerStream {
            try doc.forEachInDocumentOrder { node in
                guard isTrue(node.attributes["Protected"]) else { return }
                let trimmed = node.text.trimmingCharacters(in: .whitespacesAndNewlines)
                guard let enc = Data(base64Encoded: trimmed, options: .ignoreUnknownCharacters) else {
                    throw DatabaseError.corruptData("Invalid base64 in protected value")
                }
                node.protectedData = stream.process(enc)
            }
        }

        // 2. Meta.
        var meta = DatabaseMeta()
        var headerHash: Data?
        if let metaNode = doc.child("Meta") {
            headerHash = try readMeta(metaNode, into: &meta)
        }

        // 3. Root.
        guard let rootNode = doc.child("Root"), let groupNode = rootNode.child("Group") else {
            throw DatabaseError.corruptData("Missing Root group")
        }
        let root = try readGroup(groupNode)
        var deleted: [DeletedObject] = []
        if let dn = rootNode.child("DeletedObjects") {
            for d in dn.children("DeletedObject") {
                guard let uuid = d.child("UUID").flatMap({ uuidValue($0.text) }) else { continue }
                let t = d.child("DeletionTime").flatMap { KDBXDate.decode($0.text) } ?? Date.kdbxNow
                deleted.append(DeletedObject(uuid: uuid, deletionTime: t))
            }
        }
        return KDBXContent(meta: meta, root: root, deletedObjects: deleted, headerHash: headerHash)
    }

    // MARK: - Value helpers

    private func isTrue(_ s: String?) -> Bool { s?.caseInsensitiveCompare("True") == .orderedSame }

    private func bool(_ n: XNode?, default def: Bool) -> Bool {
        guard let t = n?.text.trimmingCharacters(in: .whitespaces), !t.isEmpty else { return def }
        if t.caseInsensitiveCompare("True") == .orderedSame || t == "1" { return true }
        if t.caseInsensitiveCompare("False") == .orderedSame || t == "0" { return false }
        return def
    }

    private func nullableBool(_ n: XNode?) -> Bool? {
        guard let t = n?.text.trimmingCharacters(in: .whitespaces), !t.isEmpty else { return nil }
        if t.caseInsensitiveCompare("True") == .orderedSame { return true }
        if t.caseInsensitiveCompare("False") == .orderedSame { return false }
        return nil
    }

    private func uuidValue(_ s: String) -> UUID? {
        guard let d = Data(base64Encoded: s.trimmingCharacters(in: .whitespacesAndNewlines)),
              let u = UUID(rawData: d) else { return nil }
        return u
    }

    /// nil for missing or all-zero UUIDs.
    private func optionalUUID(_ n: XNode?) -> UUID? {
        guard let n, let u = uuidValue(n.text), u != .zero else { return nil }
        return u
    }

    private func date(_ n: XNode?) -> Date? { n.flatMap { KDBXDate.decode($0.text) } }

    private func int<T: FixedWidthInteger>(_ n: XNode?, _ def: T) -> T {
        guard let t = n?.text.trimmingCharacters(in: .whitespaces) else { return def }
        return T(t) ?? def
    }

    private func string(_ n: XNode) -> String {
        if let d = n.protectedData { return String(decoding: d, as: UTF8.self) }
        return n.text
    }

    private func tags(_ s: String) -> [String] {
        s.split(whereSeparator: { $0 == ";" || $0 == "," })
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty }
    }

    private func readCustomData(_ n: XNode) -> [String: String] {
        var out: [String: String] = [:]
        for item in n.children("Item") {
            guard let k = item.child("Key")?.text else { continue }
            out[k] = item.child("Value")?.text ?? ""
        }
        return out
    }

    private func readTimes(_ n: XNode?) -> Times {
        var t = Times.now()
        guard let n else { return t }
        if let d = date(n.child("CreationTime")) { t.creation = d }
        if let d = date(n.child("LastModificationTime")) { t.lastModification = d }
        if let d = date(n.child("LastAccessTime")) { t.lastAccess = d }
        if let d = date(n.child("LocationChanged")) { t.locationChanged = d }
        if let d = date(n.child("ExpiryTime")) { t.expiryTime = d }
        t.expires = bool(n.child("Expires"), default: false)
        t.usageCount = int(n.child("UsageCount"), UInt32(0))
        return t
    }

    // MARK: - Meta

    private static let knownMeta: Set<String> = [
        "Generator", "HeaderHash", "SettingsChanged", "DatabaseName", "DatabaseNameChanged",
        "DatabaseDescription", "DatabaseDescriptionChanged", "DefaultUserName", "DefaultUserNameChanged",
        "MaintenanceHistoryDays", "Color", "MasterKeyChanged", "MasterKeyChangeRec", "MasterKeyChangeForce",
        "MasterKeyChangeForceOnce", "MemoryProtection", "CustomIcons", "RecycleBinEnabled", "RecycleBinUUID",
        "RecycleBinChanged", "EntryTemplatesGroup", "EntryTemplatesGroupChanged", "HistoryMaxItems",
        "HistoryMaxSize", "LastSelectedGroup", "LastTopVisibleGroup", "Binaries", "CustomData",
    ]

    private mutating func readMeta(_ n: XNode, into m: inout DatabaseMeta) throws -> Data? {
        var headerHash: Data?
        m.settingsChanged = nil
        for c in n.children {
            switch c.name {
            case "Generator": m.generator = c.text
            case "HeaderHash": headerHash = Data(base64Encoded: c.text.trimmingCharacters(in: .whitespacesAndNewlines))
            case "SettingsChanged": m.settingsChanged = date(c)
            case "DatabaseName": m.databaseName = c.text
            case "DatabaseNameChanged": m.databaseNameChanged = date(c) ?? m.databaseNameChanged
            case "DatabaseDescription": m.databaseDescription = c.text
            case "DatabaseDescriptionChanged": m.databaseDescriptionChanged = date(c) ?? m.databaseDescriptionChanged
            case "DefaultUserName": m.defaultUserName = c.text
            case "DefaultUserNameChanged": m.defaultUserNameChanged = date(c) ?? m.defaultUserNameChanged
            case "MaintenanceHistoryDays": m.maintenanceHistoryDays = int(c, m.maintenanceHistoryDays)
            case "Color": m.color = c.text
            case "MasterKeyChanged": m.masterKeyChanged = date(c) ?? m.masterKeyChanged
            case "MasterKeyChangeRec": m.masterKeyChangeRec = int(c, m.masterKeyChangeRec)
            case "MasterKeyChangeForce": m.masterKeyChangeForce = int(c, m.masterKeyChangeForce)
            case "MasterKeyChangeForceOnce": m.masterKeyChangeForceOnce = nullableBool(c)
            case "MemoryProtection":
                m.memoryProtection.protectTitle = bool(c.child("ProtectTitle"), default: false)
                m.memoryProtection.protectUserName = bool(c.child("ProtectUserName"), default: false)
                m.memoryProtection.protectPassword = bool(c.child("ProtectPassword"), default: true)
                m.memoryProtection.protectURL = bool(c.child("ProtectURL"), default: false)
                m.memoryProtection.protectNotes = bool(c.child("ProtectNotes"), default: false)
            case "CustomIcons":
                for icon in c.children("Icon") {
                    guard let id = optionalUUID(icon.child("UUID")),
                          let data = icon.child("Data").flatMap({ Data(base64Encoded: $0.text, options: .ignoreUnknownCharacters) })
                    else { continue }
                    m.customIcons[id] = data
                    let name = icon.child("Name")?.text
                    let mod = date(icon.child("LastModificationTime"))
                    if name != nil || mod != nil {
                        m.customIconInfo[id] = CustomIconInfo(name: name, lastModification: mod)
                    }
                }
            case "RecycleBinEnabled": m.recycleBinEnabled = bool(c, default: true)
            case "RecycleBinUUID": m.recycleBinUUID = optionalUUID(c)
            case "RecycleBinChanged": m.recycleBinChanged = date(c) ?? m.recycleBinChanged
            case "EntryTemplatesGroup": m.entryTemplatesGroup = optionalUUID(c)
            case "EntryTemplatesGroupChanged": m.entryTemplatesGroupChanged = date(c) ?? m.entryTemplatesGroupChanged
            case "HistoryMaxItems": m.historyMaxItems = int(c, m.historyMaxItems)
            case "HistoryMaxSize": m.historyMaxSize = int(c, m.historyMaxSize)
            case "LastSelectedGroup": m.lastSelectedGroup = optionalUUID(c)
            case "LastTopVisibleGroup": m.lastTopVisibleGroup = optionalUUID(c)
            case "Binaries":
                for b in c.children("Binary") {
                    guard let idStr = b.attributes["ID"], let id = Int(idStr) else { continue }
                    var data: Data
                    if let p = b.protectedData {
                        data = p
                    } else {
                        guard let d = Data(base64Encoded: b.text, options: .ignoreUnknownCharacters) else {
                            throw DatabaseError.corruptData("Invalid base64 binary")
                        }
                        data = d
                    }
                    if isTrue(b.attributes["Compressed"]) { data = try Gzip.decompress(data) }
                    binaries[id] = data
                }
            case "CustomData": m.customData = readCustomData(c)
            default:
                m.unknownElements.append(c.raw)
            }
        }
        return headerHash
    }

    // MARK: - Group / Entry

    private func readGroup(_ n: XNode) throws -> Group {
        var g = Group(name: "")
        g.iconID = 0
        for c in n.children {
            switch c.name {
            case "UUID": g.id = uuidValue(c.text) ?? UUID()
            case "Name": g.name = c.text
            case "Notes": g.notes = c.text
            case "IconID": g.iconID = int(c, 0)
            case "CustomIconUUID": g.customIconID = optionalUUID(c)
            case "Times": g.times = readTimes(c)
            case "IsExpanded": g.isExpanded = bool(c, default: true)
            case "DefaultAutoTypeSequence": g.defaultAutoTypeSequence = c.text
            case "EnableAutoType": g.enableAutoType = nullableBool(c)
            case "EnableSearching": g.enableSearching = nullableBool(c)
            case "LastTopVisibleEntry": g.lastTopVisibleEntry = optionalUUID(c)
            case "PreviousParentGroup": g.previousParentGroup = optionalUUID(c)
            case "Tags": g.tags = tags(c.text)
            case "CustomData": g.customData = readCustomData(c)
            case "Entry": g.entries.append(try readEntry(c, isHistory: false))
            case "Group": g.groups.append(try readGroup(c))
            default: g.unknownElements.append(c.raw)
            }
        }
        return g
    }

    private func readEntry(_ n: XNode, isHistory: Bool) throws -> Entry {
        var e = Entry()
        e.fields = [:]
        for c in n.children {
            switch c.name {
            case "UUID": e.id = uuidValue(c.text) ?? UUID()
            case "IconID": e.iconID = int(c, 0)
            case "CustomIconUUID": e.customIconID = optionalUUID(c)
            case "ForegroundColor": e.foregroundColor = c.text.isEmpty ? nil : c.text
            case "BackgroundColor": e.backgroundColor = c.text.isEmpty ? nil : c.text
            case "OverrideURL": e.overrideURL = c.text.isEmpty ? nil : c.text
            case "QualityCheck": e.qualityCheck = nullableBool(c)
            case "Tags": e.tags = tags(c.text)
            case "PreviousParentGroup": e.previousParentGroup = optionalUUID(c)
            case "Times": e.times = readTimes(c)
            case "String":
                guard let key = c.child("Key")?.text else { continue }
                let valueNode = c.child("Value")
                let value = valueNode.map(string) ?? ""
                let prot = valueNode.map { isTrue($0.attributes["Protected"]) || isTrue($0.attributes["ProtectInMemory"]) } ?? false
                e.fields[key] = ProtectedString(value: value, isProtected: prot)
            case "Binary":
                guard let key = c.child("Key")?.text, let v = c.child("Value") else { continue }
                if let ref = v.attributes["Ref"] {
                    guard let idx = Int(ref), let data = binaries[idx] else {
                        throw DatabaseError.corruptData("Missing binary \(ref)")
                    }
                    e.attachments.append(Attachment(name: key, data: data))
                } else if let p = v.protectedData {
                    e.attachments.append(Attachment(name: key, data: p))
                } else {
                    var data = Data(base64Encoded: v.text, options: .ignoreUnknownCharacters) ?? Data()
                    if isTrue(v.attributes["Compressed"]) { data = try Gzip.decompress(data) }
                    e.attachments.append(Attachment(name: key, data: data))
                }
            case "AutoType":
                var at = AutoType()
                at.enabled = bool(c.child("Enabled"), default: true)
                at.dataTransferObfuscation = int(c.child("DataTransferObfuscation"), 0)
                at.defaultSequence = c.child("DefaultSequence")?.text
                for a in c.children("Association") {
                    at.associations.append(.init(window: a.child("Window")?.text ?? "",
                                                 keystrokeSequence: a.child("KeystrokeSequence")?.text ?? ""))
                }
                // A default auto-type block carries no information; keep nil so round-trips compare equal.
                e.autoType = at == AutoType() ? nil : at
            case "CustomData": e.customData = readCustomData(c)
            case "History":
                if !isHistory {
                    e.history = try c.children("Entry").map { try readEntry($0, isHistory: true) }
                }
            default: e.unknownElements.append(c.raw)
            }
        }
        // Standard fields are always present.
        for k in [Entry.titleKey, Entry.userNameKey, Entry.passwordKey, Entry.urlKey, Entry.notesKey] where e.fields[k] == nil {
            e.fields[k] = ProtectedString(value: "", isProtected: k == Entry.passwordKey)
        }
        return e
    }
}
