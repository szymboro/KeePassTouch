import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

/// Nextcloud Login Flow v2 (https://docs.nextcloud.com/server/latest/developer_manual/client_apis/LoginFlow/).
///
/// 1. `start(server:)` → POST `{server}/index.php/login/v2`.
/// 2. Open `Session.loginURL` in a browser; the user logs in (2FA, SSO …) and grants access.
/// 3. `poll(_:)` POSTs the token to `poll.endpoint` (404 until granted) → server, loginName, appPassword.
public struct NextcloudLoginFlow: Sendable {
    public struct Session: Sendable, Equatable {
        public var loginURL: URL
        public var pollEndpoint: URL
        public var token: String
    }

    public struct Credentials: Sendable, Equatable {
        public var server: URL
        public var loginName: String
        public var appPassword: String
        /// `{server}/remote.php/dav/files/{loginName}/`
        public var webDAVRoot: URL { NextcloudLoginFlow.webDAVRoot(server: server, loginName: loginName) }
    }

    /// Shown by Nextcloud as the app password's name ("Devices & sessions").
    public var userAgent: String
    private let configuration: URLSessionConfiguration?

    public init(userAgent: String = "KeePassTouch (iOS)", configuration: URLSessionConfiguration? = nil) {
        self.userAgent = userAgent
        self.configuration = configuration
    }

    private func makeSession(timeout: TimeInterval) -> URLSession {
        let config = configuration ?? URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = timeout
        config.httpShouldSetCookies = false
        return URLSession(configuration: config)
    }

    // MARK: URLs

    /// Accepts "cloud.example.com", "https://cloud.example.com/", "https://example.com/nextcloud/index.php/apps/files".
    public static func normalizeServerURL(_ input: String) -> URL? {
        var string = input.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !string.isEmpty else { return nil }
        if !string.contains("://") { string = "https://" + string }
        guard var components = URLComponents(string: string), let scheme = components.scheme?.lowercased(),
              scheme == "https" || scheme == "http", let host = components.host, !host.isEmpty else { return nil }
        var path = components.path
        for marker in ["/index.php", "/remote.php", "/apps/", "/login"] {
            if let range = path.range(of: marker) { path = String(path[..<range.lowerBound]) }
        }
        while path.hasSuffix("/") { path.removeLast() }
        components.path = path
        components.query = nil
        components.fragment = nil
        return components.url
    }

    /// WebDAV root of a Nextcloud user. The login name is percent-encoded as one path segment.
    public static func webDAVRoot(server: URL, loginName: String) -> URL {
        var base = server.absoluteString
        while base.hasSuffix("/") { base.removeLast() }
        let user = WebDAVClient.encodeSegment(loginName)
        return URL(string: "\(base)/remote.php/dav/files/\(user)/")!
    }

    // MARK: Flow

    public func start(server: URL, timeout: TimeInterval = 30) async throws -> Session {
        var base = server.absoluteString
        while base.hasSuffix("/") { base.removeLast() }
        guard let url = URL(string: base + "/index.php/login/v2") else { throw WebDAVError.invalidURL(base) }
        var request = URLRequest(url: url, timeoutInterval: timeout)
        request.httpMethod = "POST"
        request.setValue(userAgent, forHTTPHeaderField: "User-Agent")
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        let (data, response) = try await send(request, timeout: timeout)
        guard response.statusCode == 200 else {
            if response.statusCode == 404 {
                throw WebDAVError.invalidResponse("No Nextcloud server found at this address.")
            }
            throw WebDAVError.from(status: response.statusCode)
        }
        struct Reply: Decodable {
            struct Poll: Decodable { var token: String; var endpoint: String }
            var poll: Poll
            var login: String
        }
        guard let reply = try? JSONDecoder().decode(Reply.self, from: data),
              let login = URL(string: reply.login), let endpoint = URL(string: reply.poll.endpoint) else {
            throw WebDAVError.invalidResponse("No Nextcloud server found at this address.")
        }
        return Session(loginURL: login, pollEndpoint: endpoint, token: reply.poll.token)
    }

    /// One poll. `nil` while the user hasn't granted access yet (HTTP 404).
    public func poll(_ session: Session, timeout: TimeInterval = 30) async throws -> Credentials? {
        var request = URLRequest(url: session.pollEndpoint, timeoutInterval: timeout)
        request.httpMethod = "POST"
        request.setValue(userAgent, forHTTPHeaderField: "User-Agent")
        request.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
        var allowed = CharacterSet.alphanumerics
        allowed.insert(charactersIn: "-._~")
        let token = session.token.addingPercentEncoding(withAllowedCharacters: allowed) ?? session.token
        request.httpBody = Data("token=\(token)".utf8)
        let (data, response) = try await send(request, timeout: timeout)
        switch response.statusCode {
        case 404:
            return nil
        case 200:
            struct Reply: Decodable { var server: String; var loginName: String; var appPassword: String }
            guard let reply = try? JSONDecoder().decode(Reply.self, from: data),
                  let server = URL(string: reply.server) else {
                throw WebDAVError.invalidResponse("Invalid login flow reply.")
            }
            return Credentials(server: server, loginName: reply.loginName, appPassword: reply.appPassword)
        default:
            throw WebDAVError.from(status: response.statusCode)
        }
    }

    /// Polls every `interval` until access is granted, the task is cancelled, or the token expires (20 min).
    public func waitForCredentials(_ session: Session, interval: Duration = .seconds(2),
                                   expiry: Duration = .seconds(20 * 60)) async throws -> Credentials {
        let clock = ContinuousClock()
        let deadline = clock.now.advanced(by: expiry)
        while clock.now < deadline {
            try Task.checkCancellation()
            do {
                if let credentials = try await poll(session) { return credentials }
            } catch let error as WebDAVError where error.isUnreachable {
                // Transient (e.g. the phone switched networks while in the browser): keep polling.
            }
            try await Task.sleep(for: interval)
        }
        throw WebDAVError.other("The login request expired. Please try again.")
    }

    private func send(_ request: URLRequest, timeout: TimeInterval) async throws -> (Data, HTTPURLResponse) {
        let session = makeSession(timeout: timeout)
        defer { session.finishTasksAndInvalidate() }
        do {
            let (data, response) = try await session.data(for: request)
            guard let http = response as? HTTPURLResponse else { throw WebDAVError.invalidResponse("Not an HTTP response.") }
            return (data, http)
        } catch {
            throw WebDAVError.from(error)
        }
    }
}
