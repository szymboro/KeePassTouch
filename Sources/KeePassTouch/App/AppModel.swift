import SwiftUI
import Observation
import KeePassCore

/// Global app state: recent databases, the open session, and auto-lock bookkeeping.
@Observable @MainActor
final class AppModel {
    let settings = AppSettings()
    let recents = RecentDatabaseStore()

    var session: DatabaseSession?
    /// Navigation path of the home screen (unlock screens are pushed onto it).
    var homePath: [UUID] = []
    var alertMessage: String?
    /// A verification code handed over by iOS ("Set up in KeePassTouch", otpauth:// links), waiting to be
    /// saved into an entry. Shown as a sheet once a database is unlocked.
    var pendingOTP: PendingOTP?

    @ObservationIgnored private var backgroundedAt: Date?
    /// Favourite database opened automatically at cold start; its unlock screen must not auto-prompt
    /// for Face ID / Touch ID (one-shot, see `consumeLaunchFavourite`).
    @ObservationIgnored private var launchFavouriteID: UUID?

    init() {
        // Cold start only (AppModel lives for the whole process): show the favourite's unlock screen.
        // A file opened via URL replaces this path in `handleOpenURL`, so it takes priority.
        if settings.openFavouriteOnLaunch, let favourite = recents.favouriteID {
            homePath = [favourite]
            launchFavouriteID = favourite
        }
    }

    /// True once if `recentID`'s unlock screen was opened by the launch-time favourite navigation.
    func consumeLaunchFavourite(_ recentID: UUID) -> Bool {
        guard launchFavouriteID == recentID else { return false }
        launchFavouriteID = nil
        return true
    }

    func open(session: DatabaseSession) {
        session.autoFillEnabled = { [weak self] in self?.settings.autoFillIdentities ?? false }
        session.onKeyChanged = { [weak self] in self?.shareSessionWithAutoFill() }
        recents.touch(session.recentID)
        self.session = session
        homePath = []
        session.refreshAutoFill()
        shareSessionWithAutoFill()
    }

    /// Lets the AutoFill extension open the unlocked database without asking again, until the app
    /// would lock: the shared key expires after the lock timeout (renewed while the app is in use).
    func shareSessionWithAutoFill(from now: Date = Date()) {
        guard let session else { return }
        guard settings.autoFillUsesUnlockedDatabase, settings.lockTimeout != 0 else {
            UnlockedSessionStore.delete(for: session.recentID)
            return
        }
        let expires = settings.lockTimeout < 0 ? Date.distantFuture
            : now.addingTimeInterval(TimeInterval(settings.lockTimeout))
        let parts = session.key.components
        UnlockedSessionStore.save(.init(passwordHash: parts.passwordHash, keyFileKey: parts.keyFileKey,
                                        challengeResponse: parts.challengeResponse, expires: expires,
                                        transformFingerprint: session.transformedKey?.fingerprint,
                                        transformValue: session.transformedKey?.value),
                                  for: session.recentID)
    }

    func lock() {
        guard let current = session else { return }
        UnlockedSessionStore.delete(for: current.recentID)
        // Let an in-flight save finish in the background; it holds its own references.
        Task { await current.flush() }
        session = nil
        FileAccess.clearTemporaryShares()
    }

    /// A .kdbx handed over by Files / another app.
    func handleOpenURL(_ url: URL) {
        if let scheme = url.scheme?.lowercased(), scheme == "otpauth" || scheme == "otpauth-migration" {
            handleOTPURL(url)
            return
        }
        do {
            let record = try recents.add(url: url)
            launchFavouriteID = nil
            if session == nil {
                homePath = [record.id]
            } else {
                alertMessage = "\(record.name) was added to your databases. Lock the current database to open it."
            }
        } catch {
            alertMessage = Format.message(for: error)
        }
    }

    /// otpauth:// from the camera, a QR code or a website: keep it until a writable database is open.
    private func handleOTPURL(_ url: URL) {
        switch OTPQRPayload(scanned: url.absoluteString) {
        case .otp(let uri, let config):
            pendingOTP = PendingOTP(uri: uri, config: config)
            if session == nil {
                alertMessage = "Unlock a database to save the verification code for \(pendingOTP!.displayName)."
            } else if session?.readOnly == true {
                alertMessage = "The open database is read-only. Lock it and open it with editing allowed to save the verification code."
            }
        case .migration:
            alertMessage = "Bulk exports from authenticator apps aren't supported yet. Export each account's QR code separately."
        case .invalidOTP, .notOTP:
            alertMessage = "This verification code link isn't valid."
        }
    }

    func scenePhaseChanged(to phase: ScenePhase) {
        switch phase {
        case .background:
            backgroundedAt = Date()
            if settings.lockTimeout == 0 { lock() } else { shareSessionWithAutoFill() }
        case .active:
            if let since = backgroundedAt, settings.lockTimeout > 0,
               Date().timeIntervalSince(since) >= TimeInterval(settings.lockTimeout) {
                lock()
            }
            backgroundedAt = nil
            recents.reload()
            if let session { Task { await session.mergeChangesFromAutoFill() } }
            shareSessionWithAutoFill()
            // AutoFill may have been turned on in Settings since the database was opened.
            session?.refreshAutoFill()
        default:
            break
        }
    }
}

/// A verification code received via an otpauth:// link.
struct PendingOTP: Identifiable, Equatable {
    let id = UUID()
    let uri: String
    let config: OTPConfig

    var issuer: String { config.issuer?.trimmingCharacters(in: .whitespaces) ?? "" }
    var account: String { config.account?.trimmingCharacters(in: .whitespaces) ?? "" }
    var displayName: String {
        switch (issuer.isEmpty, account.isEmpty) {
        case (false, false): return "\(issuer) (\(account))"
        case (false, true): return issuer
        case (true, false): return account
        case (true, true): return "this account"
        }
    }
}
