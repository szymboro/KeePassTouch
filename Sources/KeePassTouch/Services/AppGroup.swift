import Foundation

// Self-contained (Foundation only) so it can be shared verbatim with the main app.
//
// Why this exists: when xtool signs the app it re-registers every identifier with Apple under an
// "XTL-<ID>." prefix: the bundle ID becomes "XTL-ABCD1234.com.github.szymboro.keepasstouch" and the
// App Group "group.com.github.szymboro.keepasstouch" becomes "group.XTL-ABCD1234.com.github.szymboro.keepasstouch"
// (see xtool Sources/XKit/Utilities/ProvisioningIdentifiers.swift). The hard-coded group name is then
// not in the signed entitlements, so UserDefaults(suiteName:) / keychain access groups must use the
// group that was actually granted.

enum AppGroup {
    /// Group name as written in the .entitlements files.
    static let declared = "group.com.github.szymboro.keepasstouch"

    /// The App Group this process is really entitled to (resolved once).
    static var identifier: String { resolved.identifier }

    /// True when the group's container exists, i.e. the signed entitlements really contain it.
    /// SideStore/AltStore may rename the group (e.g. append the team ID) or strip it entirely.
    static var isEntitled: Bool { resolved.entitled }

    /// Keychain access group to use, or nil to fall back to the app's default keychain group.
    /// Passing a group that isn't entitled makes SecItem* fail with errSecMissingEntitlement (-34018).
    static var keychainAccessGroup: String? { isEntitled ? identifier : nil }

    private static let resolved: (identifier: String, entitled: Bool) = resolve()

    static var defaults: UserDefaults { UserDefaults(suiteName: identifier) ?? .standard }

    private static func resolve() -> (identifier: String, entitled: Bool) {
        let suffix = String(declared.dropFirst("group.".count))
        var candidates: [String] = []
        // 1. Groups granted by the embedded provisioning profile (most reliable on device).
        // Matches xtool's "group.XTL-…<suffix>" and AltStore/SideStore's "group.<suffix>.<TEAMID>".
        candidates += provisionedGroups().filter { $0 == declared || $0.contains(suffix) }
        // 2. Derived from xtool's bundle ID prefix.
        if let first = Bundle.main.bundleIdentifier?.split(separator: ".").first, first.hasPrefix("XTL-") {
            candidates.append("group.\(first).\(suffix)")
        }
        candidates.append(declared)
        for candidate in candidates
        where FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: candidate) != nil {
            return (candidate, true)
        }
        return (candidates.first ?? declared, false)
    }

    /// `com.apple.security.application-groups` from embedded.mobileprovision (a CMS blob wrapping an XML plist).
    private static func provisionedGroups() -> [String] {
        guard let url = Bundle.main.url(forResource: "embedded", withExtension: "mobileprovision"),
              let data = try? Data(contentsOf: url),
              let start = data.range(of: Data("<?xml".utf8)),
              let end = data.range(of: Data("</plist>".utf8), in: start.lowerBound..<data.endIndex),
              let plist = try? PropertyListSerialization.propertyList(
                  from: data[start.lowerBound..<end.upperBound], format: nil) as? [String: Any],
              let entitlements = plist["Entitlements"] as? [String: Any],
              let groups = entitlements["com.apple.security.application-groups"] as? [String]
        else { return [] }
        return groups
    }
}
