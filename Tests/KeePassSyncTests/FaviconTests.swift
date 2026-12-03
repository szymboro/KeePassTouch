import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif
import Testing
@testable import KeePassSync

@Suite struct FaviconLocatorTests {
    @Test func hostExtraction() {
        #expect(FaviconLocator.host(fromEntryURL: "https://Mail.Example.com/login?x=1") == "mail.example.com")
        #expect(FaviconLocator.host(fromEntryURL: "http://example.org") == "example.org")
        #expect(FaviconLocator.host(fromEntryURL: "  example.com/path ") == "example.com")
        #expect(FaviconLocator.host(fromEntryURL: "example.com:8443/x") == "example.com")
        #expect(FaviconLocator.host(fromEntryURL: "https://user:pw@sub.example.co.uk:8080/") == "sub.example.co.uk")
        #expect(FaviconLocator.host(fromEntryURL: "") == nil)
        #expect(FaviconLocator.host(fromEntryURL: "ftp://example.com") == nil)
        #expect(FaviconLocator.host(fromEntryURL: "mailto:jane@example.com") == nil)
        #expect(FaviconLocator.host(fromEntryURL: "androidapp://com.example.app") == nil)
        #expect(FaviconLocator.host(fromEntryURL: "{REF:U@I:1234}") == nil)
        #expect(FaviconLocator.host(fromEntryURL: "just some words") == nil)
        #expect(FaviconLocator.host(fromEntryURL: "https://192.168.1.10/admin") == "192.168.1.10")
    }

    @Test func scheme() {
        #expect(FaviconLocator.scheme(fromEntryURL: "http://example.com") == "http")
        #expect(FaviconLocator.scheme(fromEntryURL: "example.com") == "https")
        #expect(FaviconLocator.scheme(fromEntryURL: "HTTPS://example.com") == "https")
    }

    @Test func registrableDomain() {
        #expect(FaviconLocator.registrableDomain(of: "login.mail.example.com") == "example.com")
        #expect(FaviconLocator.registrableDomain(of: "www.example.com") == "example.com")
        #expect(FaviconLocator.registrableDomain(of: "example.com") == nil)
        #expect(FaviconLocator.registrableDomain(of: "www.bbc.co.uk") == "bbc.co.uk")
        #expect(FaviconLocator.registrableDomain(of: "bbc.co.uk") == nil)
        #expect(FaviconLocator.registrableDomain(of: "shop.example.com.au") == "example.com.au")
        #expect(FaviconLocator.registrableDomain(of: "a.b.example.de") == "example.de")
        #expect(FaviconLocator.registrableDomain(of: "10.0.0.1") == nil)
        #expect(FaviconLocator.hosts(for: "accounts.google.com") == ["accounts.google.com", "google.com"])
        #expect(FaviconLocator.hosts(for: "github.com") == ["github.com"])
    }

    @Test func parseLinksPrefersLargest() {
        let html = """
        <!doctype html><html><head>
        <!-- <link rel="icon" href="/commented.png" sizes="512x512"> -->
        <meta charset="utf-8">
        <LINK REL="shortcut icon" HREF="/favicon-16.ico">
        <link rel=icon href=/icon-32.png sizes=32x32>
        <link rel="apple-touch-icon" href="https://cdn.example.com/touch.png">
        <link rel="icon" type="image/png" sizes="16x16 192x192" href="icons/big.png?v=1&amp;x=2">
        <link rel="mask-icon" href="/mask.svg" color="#000">
        <link rel="icon" type="image/svg+xml" href="/logo.svg">
        <link rel="icon" href="data:image/png;base64,AAAA">
        <link rel="stylesheet" href="/style.css">
        <link rel='apple-touch-icon-precomposed' sizes='152x152' href='/touch-152.png' />
        </head><body><link rel="icon" href="/in-body.png"></body></html>
        """
        let links = FaviconLocator.parseIconLinks(html: html, baseURL: URL(string: "https://www.example.com/app/")!)
        #expect(links.map(\.url.absoluteString) == [
            "https://www.example.com/app/icons/big.png?v=1&x=2",
            "https://cdn.example.com/touch.png",
            "https://www.example.com/touch-152.png",
            "https://www.example.com/icon-32.png",
            "https://www.example.com/favicon-16.ico",
        ])
        #expect(links[0].size == 192)
        #expect(links[1].rel == "apple-touch-icon")
    }

    @Test func baseHrefAndProtocolRelative() {
        let html = #"<head><base href="https://static.example.net/assets/"><link rel="icon" href="fav.png"><link rel="icon" href="//other.example.org/a.ico" sizes="any"></head>"#
        let links = FaviconLocator.parseIconLinks(html: html, baseURL: URL(string: "https://example.net/")!)
        #expect(links.map(\.url.absoluteString) == ["https://other.example.org/a.ico", "https://static.example.net/assets/fav.png"])
    }

    @Test func candidates() {
        let links = [FaviconLink(url: URL(string: "https://example.com/a.png")!, rel: "icon", size: 64)]
        #expect(FaviconLocator.directCandidates(links: links, scheme: "https", host: "example.com").map(\.absoluteString)
                == ["https://example.com/a.png", "https://example.com/favicon.ico"])
        let ico = [FaviconLink(url: URL(string: "https://example.com/favicon.ico")!, rel: "icon", size: 0)]
        #expect(FaviconLocator.directCandidates(links: ico, scheme: "https", host: "example.com").count == 1)
    }

    @Test func services() {
        #expect(FaviconFallbackService.off.url(for: "example.com") == nil)
        #expect(FaviconFallbackService.duckDuckGo.url(for: "example.com")?.absoluteString == "https://icons.duckduckgo.com/ip3/example.com.ico")
        #expect(FaviconFallbackService.google.url(for: "example.com")?.absoluteString == "https://www.google.com/s2/favicons?domain=example.com&sz=128")
    }

    @Test func preferencePersistence() throws {
        let defaults = try #require(UserDefaults(suiteName: "favicon-test-\(UUID().uuidString)"))
        #expect(SyncPreferences.load(from: defaults).faviconFallback == .off)
        var p = SyncPreferences()
        p.faviconFallback = .duckDuckGo
        p.save(to: defaults)
        #expect(SyncPreferences.load(from: defaults).faviconFallback == .duckDuckGo)
    }
}

/// Network tests share MockURLProtocol's global handler, so they run in the serialized suite.
extension MockedHTTPTests {
    static let png = Data([0x89, 0x50, 0x4E, 0x47, 1, 2, 3])

    func fetcher(_ fallback: FaviconFallbackService = .off) -> FaviconFetcher {
        FaviconFetcher(timeout: 5, fallback: fallback, configuration: MockURLProtocol.configuration())
    }

    @Test func faviconFromDeclaredLink() async throws {
        MockURLProtocol.reset { r in
            switch r.url.absoluteString {
            case "https://login.example.com/":
                return .init(status: 200, headers: ["Content-Type": "text/html"],
                             body: Data(#"<head><link rel="icon" href="/big.png" sizes="96x96"></head>"#.utf8))
            case "https://login.example.com/big.png":
                return .init(status: 200, headers: ["Content-Type": "image/png"], body: Self.png)
            default: return .init(status: 404)
            }
        }
        let data = try await fetcher().fetch(entryURL: "https://login.example.com/signin") { $0 }
        #expect(data == Self.png)
        #expect(MockURLProtocol.recorded.map(\.url.absoluteString) == ["https://login.example.com/", "https://login.example.com/big.png"])
    }

    @Test func faviconOrderParentThenService() async throws {
        MockURLProtocol.reset { r in
            if r.url.absoluteString.hasPrefix("https://icons.duckduckgo.com/") {
                return .init(status: 200, headers: ["Content-Type": "image/x-icon"], body: Self.png)
            }
            if r.url.absoluteString == "https://example.com/favicon.ico" {
                // Rejected by `accept` below (pretend it is a 1x1 image).
                return .init(status: 200, headers: ["Content-Type": "image/x-icon"], body: Data([0]))
            }
            return .init(status: 404)
        }
        let data = try await fetcher(.duckDuckGo).fetch(entryURL: "a.example.com") { $0.count > 1 ? $0 : nil }
        #expect(data == Self.png)
        #expect(MockURLProtocol.recorded.map(\.url.absoluteString) == [
            "https://a.example.com/", "https://a.example.com/favicon.ico",
            "https://example.com/", "https://example.com/favicon.ico",
            "https://icons.duckduckgo.com/ip3/a.example.com.ico",
        ])
    }

    @Test func faviconNotFoundWithoutService() async {
        MockURLProtocol.reset { r in
            // HTML error pages served as 200 must not count as an icon.
            .init(status: 200, headers: ["Content-Type": "text/html"], body: Data("<html></html>".utf8))
        }
        await #expect(throws: FaviconError.notFound) {
            _ = try await fetcher().fetch(entryURL: "https://example.com") { $0 }
        }
        #expect(!MockURLProtocol.recorded.contains { $0.url.host?.contains("duckduckgo") == true })
        await #expect(throws: FaviconError.invalidURL) {
            _ = try await fetcher().fetch(entryURL: "not a url") { $0 }
        }
    }
}
