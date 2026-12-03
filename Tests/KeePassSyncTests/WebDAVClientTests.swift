import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif
import Testing
@testable import KeePassSync

/// All tests that use MockURLProtocol's global handler run serially in one suite.
@Suite(.serialized) struct MockedHTTPTests {
    static let root = URL(string: "https://cloud.example.com/remote.php/dav/files/jane%40example.com/")!

    func client(timeout: TimeInterval = 10) -> WebDAVClient {
        WebDAVClient(baseURL: Self.root, credentials: .init(username: "jane@example.com", password: "app-pass"),
                     timeout: timeout, configuration: MockURLProtocol.configuration())
    }

    static let multistatus = """
    <?xml version="1.0"?>
    <d:multistatus xmlns:d="DAV:" xmlns:s="http://sabredav.org/ns" xmlns:oc="http://owncloud.org/ns">
     <d:response>
      <d:href>/remote.php/dav/files/jane%40example.com/Keys/</d:href>
      <d:propstat><d:prop>
        <d:resourcetype><d:collection/></d:resourcetype>
        <d:getetag>&quot;6555a1b2c3&quot;</d:getetag>
        <d:getlastmodified>Fri, 13 Nov 2026 10:00:00 GMT</d:getlastmodified>
      </d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat>
      <d:propstat><d:prop><d:getcontentlength/></d:prop><d:status>HTTP/1.1 404 Not Found</d:status></d:propstat>
     </d:response>
     <d:response>
      <d:href>/remote.php/dav/files/jane%40example.com/Keys/My%20Passwords.kdbx</d:href>
      <d:propstat><d:prop>
        <d:displayname>My Passwords.kdbx</d:displayname>
        <d:resourcetype/>
        <d:getetag>"abc123"</d:getetag>
        <d:getlastmodified>Mon, 16 Nov 2026 08:30:15 GMT</d:getlastmodified>
        <d:getcontentlength>4096</d:getcontentlength>
      </d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat>
     </d:response>
     <d:response>
      <d:href>https://cloud.example.com/remote.php/dav/files/jane%40example.com/Keys/Archive/</d:href>
      <d:propstat><d:prop><d:resourcetype><d:collection/></d:resourcetype></d:prop>
      <d:status>HTTP/1.1 200 OK</d:status></d:propstat>
     </d:response>
     <d:response>
      <d:href>/remote.php/dav/files/jane%40example.com/Keys/.hidden.kdbx</d:href>
      <d:propstat><d:prop><d:resourcetype/></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat>
     </d:response>
     <d:response>
      <D:href xmlns:D="DAV:">/remote.php/dav/files/jane%40example.com/Keys/notes.txt</D:href>
      <D:propstat xmlns:D="DAV:"><D:prop><D:resourcetype/><D:getcontentlength>12</D:getcontentlength></D:prop>
      <D:status>HTTP/1.1 200 OK</D:status></D:propstat>
     </d:response>
    </d:multistatus>
    """

    @Test func propfindListing() async throws {
        MockURLProtocol.reset { _ in .init(status: 207, body: Data(Self.multistatus.utf8)) }
        let items = try await client().list(path: "Keys")
        let request = try #require(MockURLProtocol.recorded.first)
        #expect(request.method == "PROPFIND")
        #expect(request.headers["Depth"] == "1")
        #expect(request.url.absoluteString == "https://cloud.example.com/remote.php/dav/files/jane%40example.com/Keys/")
        let expectedAuth = "Basic " + Data("jane@example.com:app-pass".utf8).base64EncodedString()
        #expect(request.headers["Authorization"] == expectedAuth)
        #expect(String(decoding: request.body ?? Data(), as: UTF8.self).contains("getetag"))

        #expect(items.map(\.name) == ["Archive", "My Passwords.kdbx", "notes.txt"])   // self + hidden excluded, folders first
        let archive = items[0]
        #expect(archive.isCollection)
        #expect(archive.path == "/Keys/Archive")
        let db = items[1]
        #expect(db.path == "/Keys/My Passwords.kdbx")
        #expect(!db.isCollection)
        #expect(db.isKeePassDatabase)
        #expect(db.etag == "\"abc123\"")
        #expect(db.contentLength == 4096)
        #expect(db.lastModified == Date(timeIntervalSince1970: 1_794_817_815))
        #expect(items[2].contentLength == 12)   // other namespace prefix
    }

    @Test func pathEncoding() {
        let c = client()
        #expect(c.url(for: "/Keys/My Passwords #1.kdbx").absoluteString
                == "https://cloud.example.com/remote.php/dav/files/jane%40example.com/Keys/My%20Passwords%20%231.kdbx")
        #expect(c.url(for: "/", isCollection: true) == Self.root)
        #expect(WebDAVClient.normalize("a//b/") == "/a/b")
        #expect(PropfindParser.relativePath(href: "/dav/x%20y/", rootPath: "/dav/") == "/x y")
        #expect(PropfindParser.relativePath(href: "/dav/", rootPath: "/dav") == "/")
    }

    @Test func conditionalGet() async throws {
        MockURLProtocol.reset { req in
            if req.headers["If-None-Match"] == "\"e1\"" { return .init(status: 304) }
            return .init(status: 200, headers: ["ETag": "\"e2\"", "Last-Modified": "Tue, 17 Nov 2026 12:00:00 GMT"],
                         body: Data("DB".utf8))
        }
        let c = client()
        #expect(try await c.fetch(path: "/a.kdbx", ifNoneMatch: "\"e1\"") == .notModified)
        let result = try await c.fetch(path: "/a.kdbx", ifNoneMatch: "\"old\"")
        guard case .data(let data, let etag, let modified) = result else { Issue.record("expected data"); return }
        #expect(data == Data("DB".utf8))
        #expect(etag == "\"e2\"")
        #expect(modified != nil)
        #expect(MockURLProtocol.recorded.map(\.method) == ["GET", "GET"])
    }

    @Test func putPreconditions() async throws {
        MockURLProtocol.reset { req in
            if req.method == "PROPFIND" {
                return .init(status: 207, body: Data("""
                <d:multistatus xmlns:d="DAV:"><d:response><d:href>/remote.php/dav/files/jane%40example.com/new.kdbx</d:href>
                <d:propstat><d:prop><d:getetag>"fromprop"</d:getetag></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat>
                </d:response></d:multistatus>
                """.utf8))
            }
            if req.headers["If-Match"] == "\"stale\"" { return .init(status: 412) }
            if req.headers["If-None-Match"] == "*" { return .init(status: 201) }   // no ETag header → PROPFIND
            return .init(status: 204, headers: ["ETag": "\"new\""])
        }
        let c = client()
        #expect(try await c.upload(path: "/a.kdbx", data: Data([1]), precondition: .ifMatch("\"good\"")) == "\"new\"")
        await #expect(throws: WebDAVError.conflict) {
            try await c.upload(path: "/a.kdbx", data: Data([1]), precondition: .ifMatch("\"stale\""))
        }
        #expect(try await c.upload(path: "/new.kdbx", data: Data([1]), precondition: .ifNoneMatchAny) == "\"fromprop\"")
        let puts = MockURLProtocol.recorded.filter { $0.method == "PUT" }
        #expect(puts.count == 3)
        #expect(puts[0].headers["If-Match"] == "\"good\"")
        #expect(puts[2].headers["If-None-Match"] == "*")
        #expect(puts[0].body == Data([1]))
    }

    @Test func errorMapping() async {
        let c = client()
        let cases: [(MockURLProtocol.Reply, WebDAVError)] = [
            (.init(status: 401), .authenticationFailed),
            (.init(status: 403), .forbidden),
            (.init(status: 404), .notFound),
            (.init(status: 412), .conflict),
            (.init(status: 500), .server(status: 500)),
            (.init(status: 507), .insufficientStorage),
            (.init(status: 0, error: URLError(.notConnectedToInternet)), .offline),
            (.init(status: 0, error: URLError(.cannotConnectToHost)), .offline),
            (.init(status: 0, error: URLError(.timedOut)), .timedOut),
        ]
        for (reply, expected) in cases {
            MockURLProtocol.reset { _ in reply }
            await #expect(throws: expected) { try await c.fetch(path: "/a.kdbx", ifNoneMatch: nil) }
        }
        // TLS errors carry a message.
        MockURLProtocol.reset { _ in .init(status: 0, error: URLError(.serverCertificateUntrusted)) }
        do {
            _ = try await c.fetch(path: "/a.kdbx", ifNoneMatch: nil)
            Issue.record("expected TLS error")
        } catch let error as WebDAVError {
            if case .tls = error {} else { Issue.record("got \(error)") }
        } catch { Issue.record("got \(error)") }
        // A plain web server answering 200 to PROPFIND is not WebDAV.
        MockURLProtocol.reset { _ in .init(status: 200, body: Data("<html/>".utf8)) }
        await #expect(throws: WebDAVError.self) { try await c.testConnection() }
        #expect(WebDAVError.offline.isUnreachable)
        #expect(WebDAVError.server(status: 503).isUnreachable)
        #expect(!WebDAVError.authenticationFailed.isUnreachable)
    }

    // MARK: Nextcloud Login Flow v2

    @Test func loginFlow() async throws {
        var polls = 0
        MockURLProtocol.reset { req in
            switch req.url.path {
            case "/nc/index.php/login/v2":
                #expect(req.method == "POST")
                #expect(req.headers["User-Agent"] == "KeePassTouch (iOS)")
                return .init(status: 200, body: Data("""
                {"poll":{"token":"tok+en/1","endpoint":"https://cloud.example.com/nc/login/v2/poll"},
                 "login":"https://cloud.example.com/nc/login/v2/flow/abc"}
                """.utf8))
            case "/nc/login/v2/poll":
                #expect(String(decoding: req.body ?? Data(), as: UTF8.self) == "token=tok%2Ben%2F1")
                polls += 1
                if polls < 3 { return .init(status: 404) }
                return .init(status: 200, body: Data("""
                {"server":"https://cloud.example.com/nc","loginName":"jane@example.com","appPassword":"secret-app-pw"}
                """.utf8))
            default:
                return .init(status: 500)
            }
        }
        let flow = NextcloudLoginFlow(configuration: MockURLProtocol.configuration())
        let server = try #require(NextcloudLoginFlow.normalizeServerURL("cloud.example.com/nc/index.php/apps/files/"))
        #expect(server.absoluteString == "https://cloud.example.com/nc")
        let session = try await flow.start(server: server)
        #expect(session.loginURL.absoluteString == "https://cloud.example.com/nc/login/v2/flow/abc")
        #expect(session.token == "tok+en/1")
        let credentials = try await flow.waitForCredentials(session, interval: .milliseconds(10))
        #expect(credentials.loginName == "jane@example.com")
        #expect(credentials.appPassword == "secret-app-pw")
        #expect(credentials.webDAVRoot.absoluteString == "https://cloud.example.com/nc/remote.php/dav/files/jane%40example.com/")
        #expect(polls == 3)
    }

    @Test func loginFlowNotNextcloud() async {
        MockURLProtocol.reset { _ in .init(status: 404) }
        let flow = NextcloudLoginFlow(configuration: MockURLProtocol.configuration())
        await #expect(throws: WebDAVError.self) { try await flow.start(server: URL(string: "https://example.com")!) }
    }

    @Test func normalizeServer() {
        #expect(NextcloudLoginFlow.normalizeServerURL("http://192.168.1.5:8080/")?.absoluteString == "http://192.168.1.5:8080")
        #expect(NextcloudLoginFlow.normalizeServerURL("ftp://x") == nil)
        #expect(NextcloudLoginFlow.normalizeServerURL("  ") == nil)
        #expect(NextcloudLoginFlow.webDAVRoot(server: URL(string: "https://h/")!, loginName: "a b").absoluteString
                == "https://h/remote.php/dav/files/a%20b/")
    }
}
