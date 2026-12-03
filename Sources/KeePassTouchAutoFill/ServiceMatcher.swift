import Foundation
import KeePassCore

/// Matches entries against the services AutoFill was invoked for (web domains / URLs).
/// Domain match on the URL field (and KeePassDX/KP2A extra "URL…" fields) including subdomains,
/// plus a title match on the site's main label (e.g. "github" for login.github.com).
struct ServiceMatcher: Sendable {
    let hosts: [String]

    init(identifiers: [String]) {
        var seen = Set<String>()
        hosts = identifiers.compactMap(Self.host(from:)).filter { seen.insert($0).inserted }
    }

    var isEmpty: Bool { hosts.isEmpty }

    /// Human readable label for the UI ("github.com").
    var displayName: String? { hosts.first.map(Self.baseDomain(of:)) }

    static func host(from string: String) -> String? {
        let trimmed = string.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, !trimmed.contains(" ") else { return nil }
        let withScheme = trimmed.contains("://") ? trimmed : "https://" + trimmed
        guard var host = URLComponents(string: withScheme)?.host?.lowercased(), !host.isEmpty else { return nil }
        if host.hasPrefix("www.") { host.removeFirst(4) }
        while host.hasSuffix(".") { host.removeLast() }
        return host.isEmpty ? nil : host
    }

    private static let secondLevelLabels: Set<String> = ["co", "com", "org", "net", "gov", "ac", "edu", "ne", "or", "gv"]

    /// Registrable domain approximation ("login.example.co.uk" → "example.co.uk").
    static func baseDomain(of host: String) -> String {
        let labels = host.split(separator: ".").map(String.init)
        guard labels.count > 2 else { return host }
        // Leave IP addresses alone.
        if labels.allSatisfy({ Int($0) != nil }) { return host }
        let tld = labels[labels.count - 1], sld = labels[labels.count - 2]
        let keep = (tld.count == 2 && secondLevelLabels.contains(sld)) ? 3 : 2
        return labels.suffix(keep).joined(separator: ".")
    }

    static func mainLabel(of host: String) -> String {
        baseDomain(of: host).split(separator: ".").first.map(String.init) ?? host
    }

    static func entryURLs(_ entry: Entry) -> [String] {
        var urls = [entry.url]
        for (key, value) in entry.fields where key != Entry.urlKey {
            let upper = key.uppercased()
            if upper.hasPrefix("URL") || upper.hasPrefix("KP2A_URL") { urls.append(value.value) }
        }
        if let override = entry.overrideURL { urls.append(override) }
        return urls
    }

    static func hostsMatch(_ a: String, _ b: String) -> Bool {
        a == b || a.hasSuffix("." + b) || b.hasSuffix("." + a) || baseDomain(of: a) == baseDomain(of: b)
    }

    /// 0 = no match, 2 = URL/domain match, 1 = title-only match.
    func score(_ entry: Entry) -> Int {
        guard !hosts.isEmpty else { return 0 }
        let entryHosts = Self.entryURLs(entry).compactMap(Self.host(from:))
        if entryHosts.contains(where: { eh in hosts.contains { Self.hostsMatch($0, eh) } }) { return 2 }
        let title = entry.title.lowercased()
        guard !title.isEmpty else { return 0 }
        for host in hosts {
            let label = Self.mainLabel(of: host)
            if title.contains(host) || (label.count >= 3 && title.contains(label)) { return 1 }
        }
        return 0
    }
}

extension Entry {
    /// Case-insensitive search over the non-protected text of an entry.
    func matches(query: String) -> Bool {
        let q = query.trimmingCharacters(in: .whitespaces)
        guard !q.isEmpty else { return true }
        if tags.contains(where: { $0.localizedCaseInsensitiveContains(q) }) { return true }
        return fields.contains { _, value in !value.isProtected && value.value.localizedCaseInsensitiveContains(q) }
    }

    /// TOTP/Steam codes can be computed read-only; HOTP would need the counter written back.
    var timeBasedOTP: OTPConfig? {
        guard let otp, otp.kind != .hotp else { return nil }
        return otp
    }
}
