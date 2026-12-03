import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

/// Optional third-party icon service used only after the website itself had no usable icon
/// (KeePassXC "Download favicon" order: direct first, service as fallback).
public enum FaviconFallbackService: String, CaseIterable, Identifiable, Sendable {
    case off
    case duckDuckGo
    case google

    public var id: String { rawValue }

    public var title: String {
        switch self {
        case .off: return "Off"
        case .duckDuckGo: return "DuckDuckGo"
        case .google: return "Google"
        }
    }

    public func url(for host: String) -> URL? {
        switch self {
        case .off: return nil
        case .duckDuckGo: return URL(string: "https://icons.duckduckgo.com/ip3/\(host).ico")
        case .google: return URL(string: "https://www.google.com/s2/favicons?domain=\(host)&sz=128")
        }
    }
}

/// An icon declared by a page's `<link rel=...>` tag.
public struct FaviconLink: Sendable, Equatable {
    public var url: URL
    public var rel: String
    /// Largest declared edge in pixels (`sizes="180x180"`), estimated when absent; `Int.max` for `sizes="any"`.
    public var size: Int

    public init(url: URL, rel: String, size: Int) {
        self.url = url
        self.rel = rel
        self.size = size
    }
}

/// Pure (network-free) parts of favicon discovery: host extraction, `<link>` parsing, candidate ordering.
public enum FaviconLocator {

    /// Host of an entry URL ("https://Mail.Example.com/login" → "mail.example.com"). Accepts URLs without
    /// a scheme ("example.com/login"). Returns nil for non-web schemes and KeePass placeholders.
    public static func host(fromEntryURL raw: String) -> String? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, !trimmed.contains("{") else { return nil }
        var candidate = trimmed
        if let schemeEnd = trimmed.range(of: "://") {
            let scheme = trimmed[..<schemeEnd.lowerBound].lowercased()
            guard scheme == "http" || scheme == "https" else { return nil }
        } else {
            guard !trimmed.contains(":") || trimmed.range(of: #"^[^/]+:\d+"#, options: .regularExpression) != nil
            else { return nil }  // mailto:, androidapp: etc.
            candidate = "https://" + trimmed
        }
        guard let host = URLComponents(string: candidate)?.host?.lowercased(), !host.isEmpty else { return nil }
        let cleaned = host.hasSuffix(".") ? String(host.dropLast()) : host
        guard cleaned.contains(".") || cleaned == "localhost" else { return nil }
        guard cleaned.allSatisfy({ $0.isLetter || $0.isNumber || $0 == "." || $0 == "-" || $0 == ":" || $0 == "[" || $0 == "]" })
        else { return nil }
        return cleaned
    }

    /// "http" if the entry URL explicitly uses http, else "https".
    public static func scheme(fromEntryURL raw: String) -> String {
        raw.trimmingCharacters(in: .whitespaces).lowercased().hasPrefix("http://") ? "http" : "https"
    }

    /// Second-level labels under which registrations happen ("example.co.uk"). A heuristic, not the PSL.
    static let secondLevelSuffixes: Set<String> = [
        "co", "com", "net", "org", "gov", "edu", "ac", "or", "ne", "go", "gob", "mil", "nic", "ltd", "plc", "sch", "nom",
    ]

    static func isIPAddress(_ host: String) -> Bool {
        if host.contains(":") { return true }  // IPv6
        let parts = host.split(separator: ".")
        return parts.count == 4 && parts.allSatisfy { UInt8($0) != nil }
    }

    /// Registrable parent domain of a subdomain ("login.mail.example.com" → "example.com",
    /// "www.bbc.co.uk" → "bbc.co.uk"), or nil when `host` already is one (or is an IP address).
    public static func registrableDomain(of host: String) -> String? {
        guard !isIPAddress(host) else { return nil }
        let labels = host.split(separator: ".").map(String.init)
        guard labels.count > 2 else { return nil }
        let tld = labels[labels.count - 1]
        let second = labels[labels.count - 2]
        let keep = (tld.count == 2 && secondLevelSuffixes.contains(second)) ? 3 : 2
        guard labels.count > keep else { return nil }
        return labels.suffix(keep).joined(separator: ".")
    }

    /// Hosts to try, most specific first.
    public static func hosts(for host: String) -> [String] {
        var result = [host]
        if let parent = registrableDomain(of: host), parent != host { result.append(parent) }
        return result
    }

    // MARK: HTML

    /// Icons declared in `<link>` tags, best (largest) first. SVG and mask icons are skipped (not decodable).
    public static func parseIconLinks(html: String, baseURL: URL) -> [FaviconLink] {
        var base = baseURL
        var links: [FaviconLink] = []
        var order: [Int] = []
        for tag in tags(in: html, names: ["link", "base"]) {
            let attrs = tag.attributes
            if tag.name == "base" {
                if let href = attrs["href"], let url = URL(string: href, relativeTo: baseURL)?.absoluteURL { base = url }
                continue
            }
            guard let relValue = attrs["rel"]?.lowercased(), let href = attrs["href"], !href.isEmpty else { continue }
            let rels = Set(relValue.split(whereSeparator: { $0 == " " || $0 == "\t" || $0 == "\n" }).map(String.init))
            let isApple = rels.contains("apple-touch-icon") || rels.contains("apple-touch-icon-precomposed")
            guard isApple || rels.contains("icon") else { continue }
            if rels.contains("mask-icon") { continue }
            let type = attrs["type"]?.lowercased() ?? ""
            if type.contains("svg") { continue }
            let trimmedHref = href.trimmingCharacters(in: .whitespacesAndNewlines)
            if trimmedHref.lowercased().hasPrefix("data:") { continue }
            guard let url = URL(string: trimmedHref, relativeTo: base)?.absoluteURL,
                  let scheme = url.scheme?.lowercased(), scheme == "http" || scheme == "https" else { continue }
            if url.path.lowercased().hasSuffix(".svg") { continue }
            let size = declaredSize(attrs["sizes"]) ?? (isApple ? 180 : 0)
            links.append(FaviconLink(url: url, rel: isApple ? "apple-touch-icon" : "icon", size: size))
            order.append(links.count)
        }
        // Stable sort: largest first; ties keep document order.
        return zip(links, order).sorted { a, b in a.0.size != b.0.size ? a.0.size > b.0.size : a.1 < b.1 }.map(\.0)
            .reduce(into: [FaviconLink]()) { acc, link in if !acc.contains(where: { $0.url == link.url }) { acc.append(link) } }
    }

    static func declaredSize(_ sizes: String?) -> Int? {
        guard let sizes = sizes?.lowercased(), !sizes.isEmpty else { return nil }
        var best: Int?
        for token in sizes.split(separator: " ") {
            if token == "any" { return Int.max }
            let parts = token.split(separator: "x")
            if parts.count == 2, let w = Int(parts[0]), let h = Int(parts[1]) { best = max(best ?? 0, max(w, h)) }
        }
        return best
    }

    /// Candidate image URLs for one host, in order: the page's declared icons, then `/favicon.ico`.
    public static func directCandidates(links: [FaviconLink], scheme: String, host: String) -> [URL] {
        var urls = links.map(\.url)
        if let ico = URL(string: "\(scheme)://\(host)/favicon.ico"), !urls.contains(ico) { urls.append(ico) }
        return urls
    }

    // MARK: Minimal tag scanner

    struct Tag {
        var name: String
        var attributes: [String: String]
    }

    /// Scans `<name ...>` start tags (case-insensitive), skipping comments; stops at `</head>` or `<body`.
    static func tags(in html: String, names: Set<String>) -> [Tag] {
        var result: [Tag] = []
        let chars = Array(html.unicodeScalars)
        var i = 0
        let n = chars.count
        func lower(_ c: Unicode.Scalar) -> Character { Character(c).lowercased().first ?? Character(c) }
        while i < n {
            guard chars[i] == "<" else { i += 1; continue }
            // Comment
            if i + 3 < n, chars[i + 1] == "!", chars[i + 2] == "-", chars[i + 3] == "-" {
                var j = i + 4
                while j + 2 < n, !(chars[j] == "-" && chars[j + 1] == "-" && chars[j + 2] == ">") { j += 1 }
                i = j + 3
                continue
            }
            var j = i + 1
            var name = ""
            if j < n, chars[j] == "/" {
                j += 1
                while j < n, chars[j].properties.isAlphabetic { name.append(lower(chars[j])); j += 1 }
                if name == "head" { break }
                i = j
                continue
            }
            while j < n, chars[j].properties.isAlphabetic || ("0"..."9").contains(chars[j]) { name.append(lower(chars[j])); j += 1 }
            if name == "body" { break }
            // Find end of tag, honouring quotes.
            var k = j
            var quote: Unicode.Scalar?
            while k < n {
                let c = chars[k]
                if let q = quote { if c == q { quote = nil } } else if c == "\"" || c == "'" { quote = c } else if c == ">" { break }
                k += 1
            }
            if names.contains(name) {
                let body = String(String.UnicodeScalarView(chars[j..<min(k, n)]))
                result.append(Tag(name: name, attributes: parseAttributes(body)))
            }
            i = k + 1
        }
        return result
    }

    static func parseAttributes(_ s: String) -> [String: String] {
        var attrs: [String: String] = [:]
        let c = Array(s)
        var i = 0
        while i < c.count {
            while i < c.count, c[i].isWhitespace || c[i] == "/" { i += 1 }
            var name = ""
            while i < c.count, !c[i].isWhitespace, c[i] != "=", c[i] != "/" { name.append(c[i]); i += 1 }
            while i < c.count, c[i].isWhitespace { i += 1 }
            var value = ""
            if i < c.count, c[i] == "=" {
                i += 1
                while i < c.count, c[i].isWhitespace { i += 1 }
                if i < c.count, c[i] == "\"" || c[i] == "'" {
                    let q = c[i]; i += 1
                    while i < c.count, c[i] != q { value.append(c[i]); i += 1 }
                    i += 1
                } else {
                    while i < c.count, !c[i].isWhitespace { value.append(c[i]); i += 1 }
                }
            }
            if !name.isEmpty, attrs[name.lowercased()] == nil { attrs[name.lowercased()] = decodeEntities(value) }
        }
        return attrs
    }

    static func decodeEntities(_ s: String) -> String {
        guard s.contains("&") else { return s }
        return s.replacingOccurrences(of: "&amp;", with: "&")
            .replacingOccurrences(of: "&#38;", with: "&")
            .replacingOccurrences(of: "&quot;", with: "\"")
            .replacingOccurrences(of: "&#39;", with: "'")
            .replacingOccurrences(of: "&lt;", with: "<")
            .replacingOccurrences(of: "&gt;", with: ">")
    }
}

public enum FaviconError: Error, Equatable, LocalizedError {
    case invalidURL
    case networkDisabled
    case notFound

    public var errorDescription: String? {
        switch self {
        case .invalidURL: return "The entry's URL doesn't contain a website address."
        case .networkDisabled: return "Network access is turned off in Settings › Network & Sync."
        case .notFound: return "No icon found for this website."
        }
    }
}

/// Downloads a website's icon: the site's declared `<link>` icons (largest first) and `/favicon.ico`,
/// for the host and then its registrable parent domain, then (optionally) a fallback icon service.
/// Image decoding is injected (`accept`), so this stays Foundation-only and testable on Linux.
public final class FaviconFetcher: @unchecked Sendable {
    public static let maxHTMLBytes = 512 * 1024
    public static let maxImageBytes = 2 * 1024 * 1024

    private let session: URLSession
    public let fallback: FaviconFallbackService

    public init(timeout: TimeInterval = 10, fallback: FaviconFallbackService = .off,
                configuration: URLSessionConfiguration? = nil) {
        let config = configuration ?? .ephemeral
        config.timeoutIntervalForRequest = timeout
        config.timeoutIntervalForResource = timeout * 3
        config.httpCookieStorage = nil
        config.urlCache = nil
        self.session = URLSession(configuration: config)
        self.fallback = fallback
    }

    deinit { session.finishTasksAndInvalidate() }

    /// Returns the first downloaded image `accept` turns into a value (e.g. a validated PNG).
    public func fetch<T: Sendable>(entryURL: String, accept: @Sendable (Data) -> T?) async throws -> T {
        guard let host = FaviconLocator.host(fromEntryURL: entryURL) else { throw FaviconError.invalidURL }
        let scheme = FaviconLocator.scheme(fromEntryURL: entryURL)
        var tried = Set<URL>()
        let hosts = FaviconLocator.hosts(for: host)
        for h in hosts {
            try Task.checkCancellation()
            let links = await pageIcons(scheme: scheme, host: h)
            for url in FaviconLocator.directCandidates(links: links, scheme: scheme, host: h) where tried.insert(url).inserted {
                try Task.checkCancellation()
                if let data = await image(at: url), let value = accept(data) { return value }
            }
        }
        for h in hosts {
            guard let url = fallback.url(for: h), tried.insert(url).inserted else { continue }
            try Task.checkCancellation()
            if let data = await image(at: url), let value = accept(data) { return value }
        }
        throw FaviconError.notFound
    }

    private func pageIcons(scheme: String, host: String) async -> [FaviconLink] {
        guard let url = URL(string: "\(scheme)://\(host)/"),
              let (data, response) = await get(url, accept: "text/html,application/xhtml+xml"),
              data.count <= Self.maxHTMLBytes * 4 else { return [] }
        let prefix = data.prefix(Self.maxHTMLBytes)
        let html = String(decoding: prefix, as: UTF8.self)
        return FaviconLocator.parseIconLinks(html: html, baseURL: response.url ?? url)
    }

    private func image(at url: URL) async -> Data? {
        guard let (data, response) = await get(url, accept: "image/*,*/*;q=0.5"),
              !data.isEmpty, data.count <= Self.maxImageBytes else { return nil }
        let type = (response.value(forHTTPHeaderField: "Content-Type") ?? "").lowercased()
        if type.hasPrefix("text/") || type.contains("svg") || type.contains("json") { return nil }
        return data
    }

    private func get(_ url: URL, accept: String) async -> (Data, HTTPURLResponse)? {
        var request = URLRequest(url: url)
        request.setValue(accept, forHTTPHeaderField: "Accept")
        request.setValue("Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) KeePassTouch", forHTTPHeaderField: "User-Agent")
        guard let (data, response) = try? await session.data(for: request),
              let http = response as? HTTPURLResponse, (200..<300).contains(http.statusCode) else { return nil }
        return (data, http)
    }
}
