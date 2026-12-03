import Foundation
import Observation
import KeePassCore
import UIKit
import UniformTypeIdentifiers

/// What the system asked the extension to do.
enum AutoFillRequest: Equatable {
    /// Show a list of password credentials (filtered by services); with `passkeys`, the site also
    /// accepts a passkey and matching passkeys are listed first.
    case credentialList(services: [String], passkeys: PasskeyAssertionRequest? = nil)
    /// Show a list of one-time codes (iOS 18).
    case oneTimeCodeList(services: [String])
    /// Unlock and return a specific entry (QuickType suggestion).
    case provide(databaseID: UUID, entryID: UUID, kind: ProvideKind)
    /// A website wants to create a passkey: unlock, pick an entry, save it into the database.
    case registerPasskey(PasskeyRegistrationRequest)
    /// Settings ▸ Passwords ▸ Password Options ▸ KeePassDX enabled.
    case configuration
}

enum ProvideKind: Equatable, Sendable {
    case password
    case oneTimeCode
    case passkey(PasskeyAssertionRequest)
}

/// Parses "<dbID>/<entryUUID>" record identifiers written by the app.
func parseRecordIdentifier(_ identifier: String?) -> (UUID, UUID)? {
    guard let parts = identifier?.split(separator: "/"), parts.count == 2,
          let db = UUID(uuidString: String(parts[0])), let entry = UUID(uuidString: String(parts[1])) else { return nil }
    return (db, entry)
}

/// Callbacks into the extension context (owned by the view controller).
@MainActor
struct AutoFillActions {
    var completePassword: (_ user: String, _ password: String) -> Void
    var completeOneTimeCode: (_ code: String) -> Void
    var completePasskeyAssertion: (_ result: PasskeyAssertionResult) -> Void
    var completePasskeyRegistration: (_ result: PasskeyRegistrationResult) -> Void
    var cancel: () -> Void
    var fail: (_ notFound: Bool) -> Void
    var finishConfiguration: () -> Void
}

enum AutoFillError: LocalizedError {
    case kdfMemoryTooHigh(name: String, memory: UInt64)
    case noKey
    case yubiKeyRequired

    var errorDescription: String? {
        switch self {
        case .kdfMemoryTooHigh(let name, let memory):
            let mib = memory / (1024 * 1024)
            return "Database KDF memory too high for AutoFill (\(name), \(mib) MiB; limit \(AutoFillModel.maxKdfMemory / (1024 * 1024)) MiB). Lower it in database settings."
        case .noKey:
            return "Enter the master password or select a key file in KeePassTouch."
        case .yubiKeyRequired:
            return "This database needs your YubiKey. Turn on 'Remember YubiKey response' in KeePassTouch, or unlock in the app."
        }
    }
}

@Observable @MainActor
final class AutoFillModel {
    /// iOS kills AutoFill extensions above ~120 MB; Argon2 allocates its whole memory parameter.
    nonisolated static let maxKdfMemory: UInt64 = 64 * 1024 * 1024

    enum Screen: Equatable {
        case idle
        case noDatabases
        case pickDatabase
        case unlock
        case entries
        case registerPasskey
        /// A request we can't serve (message in `errorMessage`).
        case unsupported
        case configuration
    }

    private(set) var request: AutoFillRequest = .credentialList(services: [])
    private(set) var screen: Screen = .idle
    private(set) var databases: [RecentDatabase] = []
    private(set) var selected: RecentDatabase?
    private(set) var hasQuickUnlock = false
    private(set) var isUnlocking = false
    var errorMessage: String?
    var password = ""
    var searchText = ""
    /// Offered on the unlock screen when quick unlock isn't set up: save the typed password behind Face ID.
    var rememberWithBiometrics = true
    var canOfferRemember: Bool {
        guard let selected else { return false }
        return !hasQuickUnlock && selected.yubiKey == nil && QuickUnlockStore.biometryAvailable
    }

    /// Snapshot of entries after unlock. The Database object itself is not retained.
    private(set) var entries: [Entry] = []
    private(set) var matcher = ServiceMatcher(identifiers: [])
    private(set) var databaseName = ""
    private var autoQuickUnlockTried = false
    /// Registration only: the key that opened the database, kept until the passkey is saved.
    private var registrationKey: SessionKey?
    private(set) var isSavingPasskey = false

    var actions: AutoFillActions?

    init() {}

    var isOneTimeCodeMode: Bool {
        if case .oneTimeCodeList = request { return true }
        if case .provide(_, _, .oneTimeCode) = request { return true }
        return false
    }

    /// The site also accepts a passkey (credential list opened from a WebAuthn-capable page).
    var passkeyRequest: PasskeyAssertionRequest? {
        if case .credentialList(_, let passkeys) = request { return passkeys }
        return nil
    }

    var registration: PasskeyRegistrationRequest? {
        if case .registerPasskey(let r) = request { return r }
        return nil
    }

    // MARK: Start

    func start(_ request: AutoFillRequest) {
        self.request = request
        reset()
        defer { AutoFillLog.log.info("screen=\(String(describing: self.screen), privacy: .public) databases=\(self.databases.count)") }
        switch request {
        case .configuration:
            screen = .configuration
            return
        case .credentialList(let services, let passkeys):
            matcher = ServiceMatcher(identifiers: services + (passkeys.map { [$0.relyingParty] } ?? []))
        case .oneTimeCodeList(let services):
            matcher = ServiceMatcher(identifiers: services)
        case .registerPasskey(let r):
            guard r.supportedAlgorithms.isEmpty || r.supportedAlgorithms.contains(Passkey.es256) else {
                errorMessage = PasskeyError.unsupportedAlgorithm.errorDescription
                screen = .unsupported
                return
            }
            matcher = ServiceMatcher(identifiers: [r.relyingParty])
        case .provide:
            matcher = ServiceMatcher(identifiers: [])
        }
        databases = AutoFillRecents.load()
        if case .provide(let databaseID, _, _) = request {
            guard let db = databases.first(where: { $0.id == databaseID }) else {
                errorMessage = "The database for this suggestion isn't in KeePassTouch's recent list anymore."
                screen = databases.isEmpty ? .noDatabases : .pickDatabase
                return
            }
            select(db)
            return
        }
        if let first = databases.first {
            // Auto-select the last opened database; the user can switch from the unlock screen.
            select(first)
        } else {
            screen = .noDatabases
        }
    }

    private func reset() {
        entries = []
        password = ""
        searchText = ""
        errorMessage = nil
        selected = nil
        isUnlocking = false
        autoQuickUnlockTried = false
        databaseName = ""
        registrationKey = nil
        isSavingPasskey = false
    }

    func showDatabasePicker() {
        errorMessage = nil
        screen = .pickDatabase
    }

    func select(_ db: RecentDatabase) {
        selected = db
        password = ""
        errorMessage = nil
        autoQuickUnlockTried = false
        hasQuickUnlock = QuickUnlockStore.hasCredential(for: db.id)
        screen = .unlock
        if let key = Self.unlockedSessionKey(for: db.id) {
            // Unlocked in the app and not locked yet: open with that key, no prompt.
            autoQuickUnlockTried = true
            Task { await performUnlock(db: db, password: nil, yubiKeyResponse: nil, sessionKey: key) }
            return
        }
        if db.yubiKey != nil && !hasQuickUnlock { errorMessage = AutoFillError.yubiKeyRequired.errorDescription }
    }

    /// Key of the database while it is unlocked in the app (see UnlockedSessionStore), plus the KDF
    /// output of the file version the app last read or wrote, so opening it skips Argon2.
    struct SessionKey: Sendable {
        var key: CompositeKey
        var transform: TransformedKey?
    }

    nonisolated static func unlockedSessionKey(for id: UUID) -> SessionKey? {
        guard let payload = UnlockedSessionStore.load(for: id) else { return nil }
        let key = CompositeKey(passwordHash: payload.passwordHash, keyFileKey: payload.keyFileKey,
                               challengeResponse: payload.challengeResponse)
        var transform: TransformedKey?
        if let fingerprint = payload.transformFingerprint, let value = payload.transformValue {
            transform = TransformedKey(fingerprint: fingerprint, value: value)
        }
        return SessionKey(key: key, transform: transform)
    }

    enum SilentResult: Sendable {
        case password(user: String, password: String)
        case oneTimeCode(String)
        case passkey(PasskeyAssertionResult)
    }

    /// QuickType fill without any UI: only possible while the database is unlocked in the app.
    /// Returns nil when user interaction is needed (no shared key, entry missing, or any error).
    nonisolated static func provideSilently(databaseID: UUID, entryID: UUID, kind: ProvideKind) -> SilentResult? {
        guard let key = unlockedSessionKey(for: databaseID),
              let db = AutoFillRecents.load().first(where: { $0.id == databaseID }) else { return nil }
        do {
            let snapshot = try openDatabase(db: db, password: nil, yubiKeyResponse: nil, sessionKey: key)
            guard let entry = snapshot.entries.first(where: { $0.id == entryID }) else { return nil }
            switch kind {
            case .oneTimeCode:
                guard let otp = entry.timeBasedOTP else { return nil }
                return .oneTimeCode(otp.code(at: Date()))
            case .password:
                return .password(user: entry.username, password: entry.password)
            case .passkey(let request):
                guard let passkey = entry.passkey, request.accepts(passkey) else { return nil }
                return .passkey(try PasskeyAssertionResult(passkey: passkey, request: request))
            }
        } catch {
            if case DatabaseError.invalidCredentials = error { UnlockedSessionStore.delete(for: databaseID) }
            AutoFillLog.log.error("Silent fill failed: \(error.localizedDescription, privacy: .public)")
            return nil
        }
    }

    // MARK: Unlock

    /// Called when the unlock screen appears: tries biometrics once automatically.
    func unlockScreenAppeared() {
        guard hasQuickUnlock, !autoQuickUnlockTried, !isUnlocking else { return }
        autoQuickUnlockTried = true
        quickUnlock()
    }

    func quickUnlock() {
        guard let db = selected, !isUnlocking else { return }
        isUnlocking = true
        errorMessage = nil
        let reason = "Unlock \(db.displayName) to fill your password"
        Task {
            do {
                let stored = try await Task.detached(priority: .userInitiated) {
                    try QuickUnlockStore.loadCredential(for: db.id, reason: reason)
                }.value
                await self.performUnlock(db: db, password: stored.password, yubiKeyResponse: stored.yubiKeyResponse)
            } catch QuickUnlockError.cancelled {
                self.isUnlocking = false
            } catch {
                self.isUnlocking = false
                if case QuickUnlockError.notFound = error { self.hasQuickUnlock = false }
                self.errorMessage = error.localizedDescription
            }
        }
    }

    func unlockWithPassword() {
        guard let db = selected, !isUnlocking else { return }
        isUnlocking = true
        errorMessage = nil
        let typed = password
        Task {
            // Typed passwords can't answer a YubiKey challenge in the extension (Core NFC is unavailable to
            // app extensions; YubiKeys refuse challenge-response over USB-C), so reuse a remembered response.
            let password: String? = typed.isEmpty && db.keyFileBookmark != nil ? nil : typed
            let remember = canOfferRemember && rememberWithBiometrics
            await performUnlock(db: db, password: password, yubiKeyResponse: nil, remember: remember)
        }
    }

    private func performUnlock(db: RecentDatabase, password: String?, yubiKeyResponse: Data?,
                               remember: Bool = false, sessionKey: SessionKey? = nil) async {
        isUnlocking = true
        defer { isUnlocking = false }
        // Server databases: refresh the local copy first if allowed and stale (short timeout).
        if db.remote != nil { await AutoFillRemote.refreshIfNeeded(db) }
        do {
            let snapshot = try await Task.detached(priority: .userInitiated) { () throws -> DatabaseSnapshot in
                try Self.openDatabase(db: db, password: password, yubiKeyResponse: yubiKeyResponse, sessionKey: sessionKey)
            }.value
            self.password = ""
            if remember {
                // Only reached after the key opened the database, so a wrong password is never saved.
                do {
                    try QuickUnlockStore.saveCredential(password: password, for: db.id)
                    hasQuickUnlock = true
                    AutoFillLog.log.info("Saved quick-unlock credential from AutoFill")
                } catch {
                    AutoFillLog.log.error("Saving quick-unlock credential failed: \(error.localizedDescription, privacy: .public)")
                }
            }
            entries = snapshot.entries
            databaseName = snapshot.name.isEmpty ? db.displayName : snapshot.name
            if registration != nil { registrationKey = SessionKey(key: snapshot.key, transform: snapshot.transform) }
            didUnlock()
        } catch DatabaseError.invalidCredentials where sessionKey != nil {
            // The file's key changed since the app unlocked it: forget the shared key, ask normally.
            UnlockedSessionStore.delete(for: db.id)
            if hasQuickUnlock { quickUnlock() }
        } catch DatabaseError.invalidCredentials {
            errorMessage = db.yubiKey != nil
                ? "Invalid credentials or wrong YubiKey slot."
                : "Invalid master key. Check the password and key file."
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    private struct DatabaseSnapshot: Sendable {
        var name: String
        var entries: [Entry]
        /// The key and KDF output that opened the file (used only to save a new passkey).
        var key: CompositeKey
        var transform: TransformedKey?
    }

    /// Reads, checks and decrypts the database off the main thread. Only plain entry values leave
    /// this function; the Database object is released when it returns.
    nonisolated private static func openDatabase(db: RecentDatabase, password: String?, yubiKeyResponse: Data?,
                                                 sessionKey: SessionKey? = nil) throws -> DatabaseSnapshot {
        if sessionKey == nil && db.yubiKey != nil && yubiKeyResponse == nil { throw AutoFillError.yubiKeyRequired }
        let data = db.remote != nil ? try AutoFillRemote.readCache(db) : try AutoFillFiles.read(bookmark: db.bookmark)
        if let header = KDBXHeaderInfo.parse(data), let memory = header.argon2Memory, memory > maxKdfMemory {
            throw AutoFillError.kdfMemoryTooHigh(name: header.kdfName, memory: memory)
        }
        let key: CompositeKey
        if let sessionKey {
            key = sessionKey.key
        } else {
            let keyFileData = try db.keyFileBookmark.map { try AutoFillFiles.read(bookmark: $0) }
            guard password != nil || keyFileData != nil || yubiKeyResponse != nil else { throw AutoFillError.noKey }
            let challengeResponse = db.yubiKey != nil ? yubiKeyResponse : nil
            key = CompositeKey(password: password, keyFileData: keyFileData, challengeResponse: challengeResponse)
        }
        let started = Date()
        let database = try Database.load(data: data, key: key, cachedTransform: sessionKey?.transform)
        let reused = sessionKey?.transform != nil && database.transformedKey == sessionKey?.transform
        AutoFillLog.log.info("Opened database in \(Int(Date().timeIntervalSince(started) * 1000)) ms (KDF \(reused ? "skipped" : "ran", privacy: .public))")
        var excluded = Set<UUID>()
        if let binID = database.recycleBinGroupID, let bin = database.group(id: binID) {
            collectEntryIDs(bin, into: &excluded)
        }
        let entries = database.allEntries()
            .filter { !excluded.contains($0.id) }
            .map { entry -> Entry in
                var copy = entry
                copy.history = []          // keep the snapshot small
                copy.attachments = []
                return copy
            }
            .sorted { $0.title.localizedCaseInsensitiveCompare($1.title) == .orderedAscending }
        return DatabaseSnapshot(name: database.meta.databaseName, entries: entries, key: key,
                                transform: database.transformedKey)
    }

    nonisolated private static func collectEntryIDs(_ group: Group, into set: inout Set<UUID>) {
        group.entries.forEach { set.insert($0.id) }
        group.groups.forEach { collectEntryIDs($0, into: &set) }
    }

    private func didUnlock() {
        if case .provide(_, let entryID, let kind) = request {
            guard let entry = entries.first(where: { $0.id == entryID }) else {
                finish()
                actions?.fail(true)
                return
            }
            switch kind {
            case .password: choose(entry)
            case .oneTimeCode: chooseOneTimeCode(entry)
            case .passkey(let request): usePasskey(entry, for: request)
            }
            return
        }
        screen = registration != nil ? .registerPasskey : .entries
    }

    // MARK: Passkeys

    /// Entries with a passkey the current site accepts.
    var passkeyEntries: [Entry] {
        guard let request = passkeyRequest else { return [] }
        return entries.filter { $0.passkey.map(request.accepts) ?? false }
    }

    func usePasskey(_ entry: Entry, for request: PasskeyAssertionRequest) {
        do {
            guard let passkey = entry.passkey, request.accepts(passkey) else {
                errorMessage = "This entry has no passkey for \(request.relyingParty)."
                return
            }
            let result = try PasskeyAssertionResult(passkey: passkey, request: request)
            finish()
            actions?.completePasskeyAssertion(result)
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    /// Entries offered as the home of a new passkey: those matching the site first.
    var registrationCandidates: [Entry] {
        let base = entries.filter { $0.matches(query: searchText) }
        let matching = base.filter { matcher.score($0) > 0 }.sorted { matcher.score($0) > matcher.score($1) }
        return searchText.isEmpty ? matching : base
    }

    /// Creates the passkey, saves it into `entry` (or a new entry) and completes the registration.
    func savePasskey(into entry: Entry?) {
        guard let r = registration, let db = selected, let key = registrationKey, !isSavingPasskey else { return }
        isSavingPasskey = true
        errorMessage = nil
        let passkey = Passkey.generate(relyingParty: r.relyingParty, username: r.userName, userHandle: r.userHandle)
        let entryID = entry?.id
        Task {
            defer { isSavingPasskey = false }
            do {
                let saved = try await Task.detached(priority: .userInitiated) {
                    try PasskeyWriter.save(passkey, into: entryID, db: db, key: key.key, transform: key.transform)
                }.value
                let result = PasskeyRegistrationResult(
                    relyingParty: r.relyingParty, clientDataHash: r.clientDataHash, credentialID: passkey.credentialID,
                    attestationObject: try passkey.attestationObject(),
                    recordIdentifier: "\(db.id.uuidString)/\(saved.entryID.uuidString)",
                    userName: r.userName, userHandle: r.userHandle)
                AutoFillLog.log.info("Saved passkey for \(r.relyingParty, privacy: .public)")
                finish()
                actions?.completePasskeyRegistration(result)
            } catch {
                AutoFillLog.log.error("Saving passkey failed: \(error.localizedDescription, privacy: .public)")
                errorMessage = error.localizedDescription
            }
        }
    }

    // MARK: Entries

    /// Entries for the list: suggestions (matching the requested service) and the rest.
    var suggestedEntries: [Entry] {
        guard !matcher.isEmpty else { return [] }
        return visibleEntries
            .map { ($0, matcher.score($0)) }
            .filter { $0.1 > 0 }
            .sorted { $0.1 > $1.1 }
            .map(\.0)
    }

    var visibleEntries: [Entry] {
        let base = isOneTimeCodeMode ? entries.filter { $0.timeBasedOTP != nil } : entries
        return base.filter { $0.matches(query: searchText) }
    }

    func choose(_ entry: Entry) {
        if let otp = entry.timeBasedOTP {
            // Like KeePassDX: the current TOTP goes to the clipboard so it can be pasted on the next page.
            let code = otp.code(at: Date())
            UIPasteboard.general.setItems([[UTType.plainText.identifier: code]],
                                          options: [.localOnly: true, .expirationDate: Date().addingTimeInterval(120)])
        }
        let user = entry.username, secret = entry.password
        finish()
        actions?.completePassword(user, secret)
    }

    func chooseOneTimeCode(_ entry: Entry) {
        guard let otp = entry.timeBasedOTP else {
            errorMessage = "This entry has no time-based one-time password."
            return
        }
        let code = otp.code(at: Date())
        finish()
        actions?.completeOneTimeCode(code)
    }

    func cancel() {
        finish()
        actions?.cancel()
    }

    func finishConfiguration() {
        actions?.finishConfiguration()
    }

    /// Drops every decrypted value before handing control back to the system.
    private func finish() {
        entries = []
        password = ""
        searchText = ""
        registrationKey = nil
    }
}
