import Foundation
import KeePassCore
import KeePassSync

/// A website asking to sign in with a passkey.
struct PasskeyAssertionRequest: Equatable, Sendable {
    var relyingParty: String
    var clientDataHash: Data
    /// Credential IDs the site accepts; empty = any passkey for this relying party.
    var allowedCredentials: [Data]

    func accepts(_ passkey: Passkey) -> Bool {
        passkey.relyingParty.caseInsensitiveCompare(relyingParty) == .orderedSame
            && (allowedCredentials.isEmpty || allowedCredentials.contains(passkey.credentialID))
    }
}

/// A website asking to create a passkey.
struct PasskeyRegistrationRequest: Equatable, Sendable {
    var relyingParty: String
    var userName: String
    var userHandle: Data
    var clientDataHash: Data
    /// COSE algorithm identifiers the site accepts (empty = unspecified).
    var supportedAlgorithms: [Int]
}

struct PasskeyAssertionResult: Sendable {
    var userHandle: Data
    var relyingParty: String
    var signature: Data
    var clientDataHash: Data
    var authenticatorData: Data
    var credentialID: Data

    init(passkey: Passkey, request: PasskeyAssertionRequest) throws {
        let (authData, signature) = try passkey.assertion(clientDataHash: request.clientDataHash)
        self.userHandle = passkey.userHandle
        self.relyingParty = passkey.relyingParty
        self.signature = signature
        self.clientDataHash = request.clientDataHash
        self.authenticatorData = authData
        self.credentialID = passkey.credentialID
    }
}

struct PasskeyRegistrationResult: Sendable {
    var relyingParty: String
    var clientDataHash: Data
    var credentialID: Data
    var attestationObject: Data
    /// For publishing the new identity: "<dbID>/<entryID>".
    var recordIdentifier: String
    var userName: String
    var userHandle: Data
}

/// Records which databases AutoFill has written to, so the app merges the file into its open copy
/// before saving again (otherwise its next save would drop the new passkey).
enum AutoFillWrites {
    static let key = "autoFillWrites"

    static func record(_ databaseID: UUID, at date: Date = Date()) {
        var writes = AppGroup.defaults.dictionary(forKey: key) as? [String: Double] ?? [:]
        writes[databaseID.uuidString] = date.timeIntervalSince1970
        AppGroup.defaults.set(writes, forKey: key)
    }
}

enum PasskeyStoreError: LocalizedError {
    case readOnlyLocation
    case entryNotFound

    var errorDescription: String? {
        switch self {
        case .readOnlyLocation: return "This database can't be changed from AutoFill. Open it in KeePassTouch to add the passkey."
        case .entryNotFound: return "The chosen entry no longer exists."
        }
    }
}

/// Saves a new passkey into the database file from the extension.
enum PasskeyWriter {
    /// Reads the current file, adds the passkey (to `entryID`, or a new entry), saves it with `key` and
    /// writes it back (a server database: its local copy, marked for upload by the app). Blocking.
    static func save(_ passkey: Passkey, into entryID: UUID?, db: RecentDatabase, key: CompositeKey,
                     transform: TransformedKey?) throws -> (entryID: UUID, transform: TransformedKey?) {
        let data = db.remote != nil ? try AutoFillRemote.readCache(db) : try AutoFillFiles.read(bookmark: db.bookmark)
        let database = try Database.load(data: data, key: key, cachedTransform: transform)
        let targetID: UUID
        if let entryID {
            guard var entry = database.entry(id: entryID) else { throw PasskeyStoreError.entryNotFound }
            entry.setPasskey(passkey)
            try database.updateEntry(entry)
            targetID = entryID
        } else {
            var entry = Entry()
            entry.title = passkey.relyingParty
            entry.username = passkey.username
            entry.url = "https://\(passkey.relyingParty)"
            entry.setPasskey(passkey)
            try database.addEntry(entry, to: database.root.id)
            targetID = entry.id
        }
        let saved = try database.save(key: key)
        if let cacheURL = AutoFillRemote.cacheURL(for: db) {
            SyncMetadataStore.update(cacheURL: cacheURL) { $0.pendingUpload = true }
            try saved.write(to: cacheURL, options: [.atomic])
        } else {
            try AutoFillFiles.write(saved, bookmark: db.bookmark)
        }
        AutoFillWrites.record(db.id)
        // Keep "fill without unlocking again" fast: the save rotated the KDF salt.
        if var payload = UnlockedSessionStore.load(for: db.id), let newTransform = database.transformedKey {
            payload.transformFingerprint = newTransform.fingerprint
            payload.transformValue = newTransform.value
            UnlockedSessionStore.save(payload, for: db.id)
        }
        return (targetID, database.transformedKey)
    }
}
