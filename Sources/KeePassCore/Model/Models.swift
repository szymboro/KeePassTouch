import Foundation

public struct ProtectedString: Sendable, Equatable, Hashable {
    public var value: String
    public var isProtected: Bool

    public init(value: String, isProtected: Bool = false) {
        self.value = value
        self.isProtected = isProtected
    }
}

public struct Attachment: Sendable, Equatable {
    public var name: String
    public var data: Data

    public init(name: String, data: Data) {
        self.name = name
        self.data = data
    }
}

public struct Times: Sendable, Equatable {
    public var creation: Date
    public var lastModification: Date
    public var lastAccess: Date
    public var locationChanged: Date
    public var expiryTime: Date
    public var expires: Bool
    public var usageCount: UInt32

    public init(creation: Date, lastModification: Date, lastAccess: Date, locationChanged: Date,
                expiryTime: Date, expires: Bool = false, usageCount: UInt32 = 0) {
        self.creation = creation
        self.lastModification = lastModification
        self.lastAccess = lastAccess
        self.locationChanged = locationChanged
        self.expiryTime = expiryTime
        self.expires = expires
        self.usageCount = usageCount
    }

    /// All timestamps set to the current time (whole seconds, as stored in KDBX).
    public static func now() -> Times {
        let n = Date.kdbxNow
        return Times(creation: n, lastModification: n, lastAccess: n, locationChanged: n, expiryTime: n)
    }

    /// Whether the node is expired at `date`.
    public func isExpired(at date: Date = Date()) -> Bool { expires && expiryTime <= date }
}

extension Date {
    /// Current date truncated to whole seconds (KDBX precision).
    static var kdbxNow: Date {
        Date(timeIntervalSince1970: Date().timeIntervalSince1970.rounded(.down))
    }
}

/// Auto-type settings of an entry, preserved for round-trip.
public struct AutoType: Sendable, Equatable {
    public struct Association: Sendable, Equatable {
        public var window: String
        public var keystrokeSequence: String
        public init(window: String, keystrokeSequence: String) {
            self.window = window
            self.keystrokeSequence = keystrokeSequence
        }
    }
    public var enabled: Bool
    public var dataTransferObfuscation: Int
    public var defaultSequence: String?
    public var associations: [Association]

    public init(enabled: Bool = true, dataTransferObfuscation: Int = 0, defaultSequence: String? = nil,
                associations: [Association] = []) {
        self.enabled = enabled
        self.dataTransferObfuscation = dataTransferObfuscation
        self.defaultSequence = defaultSequence
        self.associations = associations
    }
}

/// A raw XML element kept verbatim for lossless round-trip of unknown content.
struct RawXMLElement: Sendable, Equatable {
    var name: String
    var attributes: [(String, String)]
    var text: String
    var children: [RawXMLElement]

    static func == (a: RawXMLElement, b: RawXMLElement) -> Bool {
        a.name == b.name && a.text == b.text && a.children == b.children
            && a.attributes.count == b.attributes.count
            && zip(a.attributes, b.attributes).allSatisfy { $0.0 == $1.0 && $0.1 == $1.1 }
    }
}

public struct Entry: Identifiable, Sendable, Equatable {
    public static let titleKey = "Title"
    public static let userNameKey = "UserName"
    public static let passwordKey = "Password"
    public static let urlKey = "URL"
    public static let notesKey = "Notes"
    public static let standardKeys: Set<String> = [titleKey, userNameKey, passwordKey, urlKey, notesKey]

    public var id: UUID
    /// Standard KeePass icon index 0..68.
    public var iconID: Int
    public var customIconID: UUID?
    /// All string fields, including the standard Title, UserName, Password, URL, Notes.
    public var fields: [String: ProtectedString]
    public var tags: [String]
    public var attachments: [Attachment]
    public var times: Times
    public var foregroundColor: String?
    public var backgroundColor: String?
    public var overrideURL: String?
    public var autoType: AutoType?
    /// Previous versions, oldest first.
    public var history: [Entry]
    public var customData: [String: String]
    /// KDBX 4.1 QualityCheck flag (nil = not written).
    public var qualityCheck: Bool?
    /// KDBX 4.1 PreviousParentGroup.
    public var previousParentGroup: UUID?

    var unknownElements: [RawXMLElement] = []

    public init(id: UUID = UUID()) {
        self.id = id
        self.iconID = 0
        self.customIconID = nil
        self.fields = [
            Entry.titleKey: ProtectedString(value: ""),
            Entry.userNameKey: ProtectedString(value: ""),
            Entry.passwordKey: ProtectedString(value: "", isProtected: true),
            Entry.urlKey: ProtectedString(value: ""),
            Entry.notesKey: ProtectedString(value: ""),
        ]
        self.tags = []
        self.attachments = []
        self.times = .now()
        self.history = []
        self.customData = [:]
    }

    private func field(_ key: String) -> String { fields[key]?.value ?? "" }

    private mutating func setField(_ key: String, _ value: String, protected: Bool? = nil) {
        let p = protected ?? fields[key]?.isProtected ?? false
        fields[key] = ProtectedString(value: value, isProtected: p)
    }

    public var title: String {
        get { field(Entry.titleKey) }
        set { setField(Entry.titleKey, newValue) }
    }
    public var username: String {
        get { field(Entry.userNameKey) }
        set { setField(Entry.userNameKey, newValue) }
    }
    public var password: String {
        get { field(Entry.passwordKey) }
        set { setField(Entry.passwordKey, newValue, protected: true) }
    }
    public var url: String {
        get { field(Entry.urlKey) }
        set { setField(Entry.urlKey, newValue) }
    }
    public var notes: String {
        get { field(Entry.notesKey) }
        set { setField(Entry.notesKey, newValue) }
    }

    /// Non-standard field keys, sorted.
    public var customFieldKeys: [String] {
        fields.keys.filter { !Entry.standardKeys.contains($0) }.sorted()
    }

    /// OTP configuration parsed from the "otp" field (otpauth://) or KeePass/KeePassXC TimeOtp-* / HmacOtp-* fields.
    public var otp: OTPConfig? { OTPConfig(fields: fields.mapValues { $0.value }) }
}

public struct Group: Identifiable, Sendable, Equatable {
    public var id: UUID
    public var name: String
    public var notes: String
    public var iconID: Int
    public var customIconID: UUID?
    public var times: Times
    public var isExpanded: Bool
    public var groups: [Group]
    public var entries: [Entry]
    public var enableSearching: Bool?
    public var enableAutoType: Bool?
    public var tags: [String]
    public var customData: [String: String]
    public var defaultAutoTypeSequence: String
    public var lastTopVisibleEntry: UUID?
    public var previousParentGroup: UUID?

    var unknownElements: [RawXMLElement] = []

    public init(id: UUID = UUID(), name: String) {
        self.id = id
        self.name = name
        self.notes = ""
        self.iconID = 48 // folder
        self.customIconID = nil
        self.times = .now()
        self.isExpanded = true
        self.groups = []
        self.entries = []
        self.enableSearching = nil
        self.enableAutoType = nil
        self.tags = []
        self.customData = [:]
        self.defaultAutoTypeSequence = ""
        self.lastTopVisibleEntry = nil
        self.previousParentGroup = nil
    }

    /// Whether searching is enabled, resolving inheritance is up to the caller (nil = inherit).
    var allEntriesRecursive: [Entry] {
        var out = entries
        for g in groups { out.append(contentsOf: g.allEntriesRecursive) }
        return out
    }
}

public struct MemoryProtection: Sendable, Equatable {
    public var protectTitle = false
    public var protectUserName = false
    public var protectPassword = true
    public var protectURL = false
    public var protectNotes = false
    public init() {}

    func isProtected(_ key: String) -> Bool {
        switch key {
        case Entry.titleKey: return protectTitle
        case Entry.userNameKey: return protectUserName
        case Entry.passwordKey: return protectPassword
        case Entry.urlKey: return protectURL
        case Entry.notesKey: return protectNotes
        default: return false
        }
    }
}

public struct CustomIconInfo: Sendable, Equatable {
    public var name: String?
    public var lastModification: Date?
    public init(name: String? = nil, lastModification: Date? = nil) {
        self.name = name
        self.lastModification = lastModification
    }
}

public struct DatabaseMeta: Sendable, Equatable {
    public var generator: String
    public var databaseName: String
    public var databaseNameChanged: Date
    public var databaseDescription: String
    public var databaseDescriptionChanged: Date
    public var defaultUserName: String
    public var defaultUserNameChanged: Date
    public var settingsChanged: Date?
    public var maintenanceHistoryDays: UInt32
    public var color: String
    public var masterKeyChanged: Date
    public var masterKeyChangeRec: Int64
    public var masterKeyChangeForce: Int64
    public var masterKeyChangeForceOnce: Bool?
    public var recycleBinEnabled: Bool
    public var recycleBinUUID: UUID?
    public var recycleBinChanged: Date
    public var entryTemplatesGroup: UUID?
    public var entryTemplatesGroupChanged: Date
    public var historyMaxItems: Int32
    public var historyMaxSize: Int64
    public var lastSelectedGroup: UUID?
    public var lastTopVisibleGroup: UUID?
    /// PNG bytes by icon UUID.
    public var customIcons: [UUID: Data]
    /// KDBX 4.1 custom icon metadata (name, last modification).
    public var customIconInfo: [UUID: CustomIconInfo]
    public var customData: [String: String]
    public var memoryProtection: MemoryProtection

    var unknownElements: [RawXMLElement] = []

    public init() {
        let now = Date.kdbxNow
        generator = "KeePassTouch"
        databaseName = ""
        databaseNameChanged = now
        databaseDescription = ""
        databaseDescriptionChanged = now
        defaultUserName = ""
        defaultUserNameChanged = now
        settingsChanged = now
        maintenanceHistoryDays = 365
        color = ""
        masterKeyChanged = now
        masterKeyChangeRec = -1
        masterKeyChangeForce = -1
        masterKeyChangeForceOnce = nil
        recycleBinEnabled = true
        recycleBinUUID = nil
        recycleBinChanged = now
        entryTemplatesGroup = nil
        entryTemplatesGroupChanged = now
        historyMaxItems = 10
        historyMaxSize = 6 * 1024 * 1024
        lastSelectedGroup = nil
        lastTopVisibleGroup = nil
        customIcons = [:]
        customIconInfo = [:]
        customData = [:]
        memoryProtection = MemoryProtection()
    }
}

public enum KDBXVersion: Sendable, Equatable, Comparable, CustomStringConvertible {
    case v3_1, v4_0, v4_1

    var rawVersion: UInt32 {
        switch self {
        case .v3_1: return 0x0003_0001
        case .v4_0: return 0x0004_0000
        case .v4_1: return 0x0004_0001
        }
    }

    var isV4: Bool { self != .v3_1 }

    public var description: String {
        switch self {
        case .v3_1: return "KDBX 3.1"
        case .v4_0: return "KDBX 4.0"
        case .v4_1: return "KDBX 4.1"
        }
    }
}

public struct DatabaseSettings: Sendable, Equatable {
    public var cipher: CipherAlgorithm
    public var kdf: KdfParameters
    /// gzip compression of the payload.
    public var compression: Bool
    /// Format version; a database is saved in the version it was read in (new databases: 4.1).
    /// Saving a 3.1 database whose KDF is Argon2 upgrades it to 4.x.
    public var version: KDBXVersion
    /// KDBX4 public custom data (header field 12), preserved verbatim.
    public var publicCustomData: VariantDictionary?

    public init(cipher: CipherAlgorithm = .aes256, kdf: KdfParameters = .defaultArgon2id(),
                compression: Bool = true, version: KDBXVersion = .v4_1,
                publicCustomData: VariantDictionary? = nil) {
        self.cipher = cipher
        self.kdf = kdf
        self.compression = compression
        self.version = version
        self.publicCustomData = publicCustomData
    }
}

public struct DeletedObject: Sendable, Equatable {
    public var uuid: UUID
    public var deletionTime: Date
    public init(uuid: UUID, deletionTime: Date) {
        self.uuid = uuid
        self.deletionTime = deletionTime
    }
}
