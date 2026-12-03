import Foundation
import AuthenticationServices

/// Publishes entry identities to the system so the AutoFill extension can suggest them on QuickType.
enum AutoFillIdentityStore {
    struct Identity: Sendable, Codable {
        var service: String
        var user: String
        var recordIdentifier: String
        /// Also publish a one-time-code identity (iOS 18+) so TOTP codes are offered on OTP fields.
        /// Optional so caches written by older builds still decode.
        var hasOneTimeCode: Bool?
        /// Passkey stored in the entry (KPEX_PASSKEY_*), published as a passkey identity.
        var passkeyRelyingParty: String?
        var passkeyUserName: String?
        var passkeyCredentialID: Data?
        var passkeyUserHandle: Data?
    }

    /// Service identifier for an entry URL: the host when parseable, else the raw string.
    static func serviceIdentifier(for url: String) -> String {
        let trimmed = url.trimmingCharacters(in: .whitespacesAndNewlines)
        if let host = URL(string: trimmed)?.host, !host.isEmpty { return host }
        if let host = URL(string: "https://" + trimmed)?.host, !host.isEmpty, !trimmed.contains(" ") { return host }
        return trimmed
    }

    /// App-private cache of the identities published per database (key = RecentDatabase id), so
    /// unlocking one database doesn't drop the QuickType suggestions of the others.
    private static let cacheKey = "autoFillIdentitiesByDatabase"

    private static func loadCache() -> [String: [Identity]] {
        guard let data = UserDefaults.standard.data(forKey: cacheKey) else { return [:] }
        return (try? JSONDecoder().decode([String: [Identity]].self, from: data)) ?? [:]
    }

    private static func storeCache(_ cache: [String: [Identity]]) {
        UserDefaults.standard.set(try? JSONEncoder().encode(cache), forKey: cacheKey)
    }

    /// Replaces the identities of one database and republishes the union of all databases.
    static func update(databaseID: String, identities: [Identity]) async {
        var cache = loadCache()
        cache[databaseID] = identities
        storeCache(cache)
        await replace(with: cache.values.flatMap { $0 })
    }

    /// Forgets one database's identities (e.g. when it is removed from the recent list).
    static func forget(databaseID: String) async {
        var cache = loadCache()
        guard cache.removeValue(forKey: databaseID) != nil else { return }
        storeCache(cache)
        await replace(with: cache.values.flatMap { $0 })
    }

    static func replace(with identities: [Identity]) async {
        let store = ASCredentialIdentityStore.shared
        let state = await store.state()
        guard state.isEnabled else { return }
        var items: [any ASCredentialIdentity] = []
        for identity in identities {
            // A bare host must be a .domain identifier: iOS matches it against the site's domain and its
            // subdomains. As .URL it is not a parseable URL and never matches, so nothing shows on QuickType.
            let isHost = !identity.service.contains("/") && !identity.service.contains(" ")
                && identity.service.contains(".")
            let service = ASCredentialServiceIdentifier(identifier: identity.service, type: isHost ? .domain : .URL)
            if !identity.user.isEmpty {
                items.append(ASPasswordCredentialIdentity(serviceIdentifier: service, user: identity.user,
                                                          recordIdentifier: identity.recordIdentifier))
            }
            if let rp = identity.passkeyRelyingParty, let credentialID = identity.passkeyCredentialID {
                items.append(ASPasskeyCredentialIdentity(relyingPartyIdentifier: rp,
                                                         userName: identity.passkeyUserName ?? identity.user,
                                                         credentialID: credentialID,
                                                         userHandle: identity.passkeyUserHandle ?? Data(),
                                                         recordIdentifier: identity.recordIdentifier))
            }
            if #available(iOS 18.0, *), identity.hasOneTimeCode == true {
                let label = identity.user.isEmpty ? identity.service : identity.user
                items.append(ASOneTimeCodeCredentialIdentity(serviceIdentifier: service, label: label,
                                                             recordIdentifier: identity.recordIdentifier))
            }
        }
        do {
            try await store.replaceCredentialIdentities(items)
        } catch {
            NSLog("KeePassTouch: publishing %d AutoFill identities failed: %@", items.count, error.localizedDescription)
        }
    }

    static func removeAll() async {
        UserDefaults.standard.removeObject(forKey: cacheKey)
        let store = ASCredentialIdentityStore.shared
        let state = await store.state()
        guard state.isEnabled else { return }
        try? await store.removeAllCredentialIdentities()
    }
}
