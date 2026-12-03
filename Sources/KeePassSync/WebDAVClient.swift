import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

/// One resource from a PROPFIND listing.
public struct WebDAVItem: Sendable, Equatable, Hashable, Identifiable {
    /// Decoded path relative to the connection's WebDAV root, with a leading "/" (folders have no trailing "/").
    public var path: String
    public var name: String
    public var isCollection: Bool
    public var etag: String?
    public var lastModified: Date?
    public var contentLength: Int64?

    public var id: String { path }

    public init(path: String, name: String, isCollection: Bool, etag: String? = nil,
                lastModified: Date? = nil, contentLength: Int64? = nil) {
        self.path = path
        self.name = name
        self.isCollection = isCollection
        self.etag = etag
        self.lastModified = lastModified
        self.contentLength = contentLength
    }

    public var isKeePassDatabase: Bool { !isCollection && name.lowercased().hasSuffix(".kdbx") }
}

/// Result of a conditional GET.
public enum FetchResult: Sendable, Equatable {
    /// 304: the server copy still has the given ETag.
    case notModified
    case data(Data, etag: String?, lastModified: Date?)
}

/// Precondition of a PUT.
public enum UploadPrecondition: Sendable, Equatable {
    /// Unconditional overwrite.
    case none
    /// Only if the server copy still has this ETag (else 412 → `WebDAVError.conflict`).
    case ifMatch(String)
    /// Only if the file does not exist yet (`If-None-Match: *`).
    case ifNoneMatchAny
}

/// What the sync logic needs from a server. `WebDAVClient` implements it; tests use mocks.
public protocol RemoteFileTransport: Sendable {
    func fetch(path: String, ifNoneMatch: String?) async throws -> FetchResult
    /// Returns the new ETag if the server reported one.
    func upload(path: String, data: Data, precondition: UploadPrecondition) async throws -> String?
}

/// Basic-auth credentials (Nextcloud: login name + app password).
public struct WebDAVCredentials: Sendable, Equatable {
    public var username: String
    public var password: String
    public init(username: String, password: String) {
        self.username = username
        self.password = password
    }
}

/// Minimal async WebDAV client (RFC 4918 subset) on URLSession.
public final class WebDAVClient: RemoteFileTransport, @unchecked Sendable {
    public let baseURL: URL
    public let credentials: WebDAVCredentials
    public let timeout: TimeInterval
    private let session: URLSession

    /// - Parameters:
    ///   - baseURL: WebDAV root (Nextcloud: `https://host/remote.php/dav/files/<user>/`).
    ///   - configuration: tests inject `protocolClasses`; defaults to an ephemeral (cookie-less, cache-less) session.
    ///   - allowUntrustedCertificate: accept self-signed server certificates (Apple platforms only).
    public init(baseURL: URL, credentials: WebDAVCredentials, timeout: TimeInterval = 30,
                configuration: URLSessionConfiguration? = nil, allowUntrustedCertificate: Bool = false) {
        self.baseURL = baseURL.absoluteString.hasSuffix("/") ? baseURL : URL(string: baseURL.absoluteString + "/") ?? baseURL
        self.credentials = credentials
        self.timeout = timeout
        let config = configuration ?? URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = timeout
        config.timeoutIntervalForResource = max(timeout * 4, 60)
        config.requestCachePolicy = .reloadIgnoringLocalCacheData
        config.urlCache = nil
        config.httpShouldSetCookies = false
        config.httpCookieAcceptPolicy = .never
        #if canImport(FoundationNetworking)
        session = URLSession(configuration: config)
        #else
        session = URLSession(configuration: config,
                             delegate: allowUntrustedCertificate ? UntrustedCertificateDelegate() : nil,
                             delegateQueue: nil)
        #endif
    }

    deinit { session.finishTasksAndInvalidate() }

    // MARK: URLs

    /// Absolute URL of a root-relative path ("/Folder/My DB.kdbx"), each segment percent-encoded.
    public func url(for path: String, isCollection: Bool = false) -> URL {
        let segments = path.split(separator: "/", omittingEmptySubsequences: true).map { Self.encodeSegment(String($0)) }
        var string = baseURL.absoluteString + segments.joined(separator: "/")
        if isCollection && !segments.isEmpty { string += "/" }
        return URL(string: string) ?? baseURL
    }

    static func encodeSegment(_ segment: String) -> String {
        var allowed = CharacterSet.urlPathAllowed
        allowed.remove(charactersIn: "/;?#[]@!$&'()*+,=")
        return segment.addingPercentEncoding(withAllowedCharacters: allowed) ?? segment
    }

    /// Normalises a path: leading "/", no trailing "/", no empty segments.
    public static func normalize(_ path: String) -> String {
        "/" + path.split(separator: "/", omittingEmptySubsequences: true).joined(separator: "/")
    }

    // MARK: Requests

    private func request(_ method: String, url: URL, headers: [String: String] = [:], body: Data? = nil) -> URLRequest {
        var request = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: timeout)
        request.httpMethod = method
        let token = Data("\(credentials.username):\(credentials.password)".utf8).base64EncodedString()
        request.setValue("Basic \(token)", forHTTPHeaderField: "Authorization")
        request.setValue("KeePassTouch", forHTTPHeaderField: "User-Agent")
        for (key, value) in headers { request.setValue(value, forHTTPHeaderField: key) }
        request.httpBody = body
        return request
    }

    private func send(_ request: URLRequest) async throws -> (Data, HTTPURLResponse) {
        do {
            let (data, response) = try await session.data(for: request)
            guard let http = response as? HTTPURLResponse else { throw WebDAVError.invalidResponse("Not an HTTP response.") }
            return (data, http)
        } catch {
            throw WebDAVError.from(error)
        }
    }

    private static let propfindBody = Data("""
        <?xml version="1.0" encoding="utf-8"?>
        <d:propfind xmlns:d="DAV:">
          <d:prop>
            <d:displayname/>
            <d:resourcetype/>
            <d:getetag/>
            <d:getlastmodified/>
            <d:getcontentlength/>
          </d:prop>
        </d:propfind>
        """.utf8)

    private func propfind(path: String, depth: Int, isCollection: Bool) async throws -> [WebDAVItem] {
        let req = request("PROPFIND", url: url(for: path, isCollection: isCollection),
                          headers: ["Depth": String(depth), "Content-Type": "application/xml; charset=utf-8"],
                          body: Self.propfindBody)
        let (data, response) = try await send(req)
        guard response.statusCode == 207 else {
            if (200...299).contains(response.statusCode) {
                throw WebDAVError.invalidResponse("This does not look like a WebDAV server (HTTP \(response.statusCode)).")
            }
            throw WebDAVError.from(status: response.statusCode)
        }
        return try PropfindParser(rootPath: baseURL.path).parse(data)
    }

    /// Lists a folder (PROPFIND Depth: 1). The folder itself and hidden items (".name") are excluded.
    /// Folders first, then by name.
    public func list(path: String) async throws -> [WebDAVItem] {
        let folder = Self.normalize(path)
        let items = try await propfind(path: folder, depth: 1, isCollection: true)
        return items
            .filter { $0.path != folder && !$0.name.hasPrefix(".") }
            .sorted { lhs, rhs in
                if lhs.isCollection != rhs.isCollection { return lhs.isCollection }
                return lhs.name.localizedStandardCompare(rhs.name) == .orderedAscending
            }
    }

    /// Properties of one resource (PROPFIND Depth: 0).
    public func stat(path: String) async throws -> WebDAVItem {
        let normalized = Self.normalize(path)
        guard let item = try await propfind(path: normalized, depth: 0, isCollection: false).first else {
            throw WebDAVError.invalidResponse("Empty PROPFIND response.")
        }
        return item
    }

    /// Checks URL + credentials by listing the root.
    public func testConnection() async throws {
        _ = try await propfind(path: "/", depth: 0, isCollection: true)
    }

    /// GET, optionally conditional on `ifNoneMatch` (→ `.notModified` on 304).
    public func fetch(path: String, ifNoneMatch: String?) async throws -> FetchResult {
        var headers: [String: String] = [:]
        if let ifNoneMatch, !ifNoneMatch.isEmpty { headers["If-None-Match"] = ifNoneMatch }
        let (data, response) = try await send(request("GET", url: url(for: path), headers: headers))
        switch response.statusCode {
        case 304:
            return .notModified
        case 200...299:
            return .data(data, etag: Self.etag(from: response), lastModified: Self.lastModified(from: response))
        default:
            throw WebDAVError.from(status: response.statusCode)
        }
    }

    /// PUT with an optional precondition. Returns the new ETag (from the response, or a follow-up PROPFIND).
    @discardableResult
    public func upload(path: String, data: Data, precondition: UploadPrecondition) async throws -> String? {
        var headers = ["Content-Type": "application/octet-stream"]
        switch precondition {
        case .none: break
        case .ifMatch(let etag): headers["If-Match"] = etag
        case .ifNoneMatchAny: headers["If-None-Match"] = "*"
        }
        let (_, response) = try await send(request("PUT", url: url(for: path), headers: headers, body: data))
        switch response.statusCode {
        case 200...299:
            if let etag = Self.etag(from: response) { return etag }
            return try? await stat(path: path).etag
        case 409:
            throw WebDAVError.notFound     // parent collection missing
        default:
            throw WebDAVError.from(status: response.statusCode)
        }
    }

    /// DELETE (used by tests and for cleaning up).
    public func delete(path: String) async throws {
        let (_, response) = try await send(request("DELETE", url: url(for: path)))
        guard (200...299).contains(response.statusCode) else { throw WebDAVError.from(status: response.statusCode) }
    }

    /// MKCOL.
    public func createFolder(path: String) async throws {
        let (_, response) = try await send(request("MKCOL", url: url(for: path, isCollection: true)))
        guard (200...299).contains(response.statusCode) else { throw WebDAVError.from(status: response.statusCode) }
    }

    // MARK: Headers

    static func etag(from response: HTTPURLResponse) -> String? {
        let value = (response.value(forHTTPHeaderField: "ETag") ?? response.value(forHTTPHeaderField: "OC-ETag"))?
            .trimmingCharacters(in: .whitespaces)
        guard let value, !value.isEmpty else { return nil }
        return value
    }

    static func lastModified(from response: HTTPURLResponse) -> Date? {
        response.value(forHTTPHeaderField: "Last-Modified").flatMap(HTTPDate.parse)
    }
}

/// RFC 1123 dates used by HTTP / WebDAV.
public enum HTTPDate {
    private static func formatter(_ format: String) -> DateFormatter {
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.timeZone = TimeZone(secondsFromGMT: 0)
        formatter.dateFormat = format
        return formatter
    }

    public static func parse(_ string: String) -> Date? {
        let trimmed = string.trimmingCharacters(in: .whitespacesAndNewlines)
        for format in ["EEE, dd MMM yyyy HH:mm:ss zzz", "EEEE, dd-MMM-yy HH:mm:ss zzz", "EEE MMM d HH:mm:ss yyyy"] {
            if let date = formatter(format).date(from: trimmed) { return date }
        }
        return ISO8601DateFormatter().date(from: trimmed)
    }
}

#if !canImport(FoundationNetworking)
/// Accepts any server certificate (opt-in per connection, like KeePassium's "Allow Untrusted Certificate").
private final class UntrustedCertificateDelegate: NSObject, URLSessionDelegate, @unchecked Sendable {
    func urlSession(_ session: URLSession, didReceive challenge: URLAuthenticationChallenge,
                    completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        if challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust,
           let trust = challenge.protectionSpace.serverTrust {
            completionHandler(.useCredential, URLCredential(trust: trust))
        } else {
            completionHandler(.performDefaultHandling, nil)
        }
    }
}
#endif
