import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif
@testable import KeePassSync

/// Routes requests of sessions configured with `MockURLProtocol.configuration()` to a handler.
final class MockURLProtocol: URLProtocol {
    struct Reply {
        var status: Int
        var headers: [String: String] = [:]
        var body: Data = Data()
        var error: URLError?
    }

    struct Recorded {
        var method: String
        var url: URL
        var headers: [String: String]
        var body: Data?
    }

    nonisolated(unsafe) static var handler: ((Recorded) -> Reply)?
    nonisolated(unsafe) static var requests: [Recorded] = []
    private static let lock = NSLock()

    static func configuration() -> URLSessionConfiguration {
        let config = URLSessionConfiguration.ephemeral
        config.protocolClasses = [MockURLProtocol.self]
        return config
    }

    static func reset(_ handler: @escaping (Recorded) -> Reply) {
        lock.withLock {
            self.handler = handler
            requests = []
        }
    }

    static var recorded: [Recorded] { lock.withLock { requests } }

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

    override func startLoading() {
        var body = request.httpBody
        if body == nil, let stream = request.httpBodyStream {
            stream.open()
            var data = Data()
            var buffer = [UInt8](repeating: 0, count: 4096)
            while stream.hasBytesAvailable {
                let n = stream.read(&buffer, maxLength: buffer.count)
                if n <= 0 { break }
                data.append(buffer, count: n)
            }
            stream.close()
            body = data
        }
        let recorded = Recorded(method: request.httpMethod ?? "GET", url: request.url!,
                                headers: request.allHTTPHeaderFields ?? [:], body: body)
        let reply: Reply = Self.lock.withLock {
            Self.requests.append(recorded)
            return Self.handler?(recorded) ?? Reply(status: 500)
        }
        if let error = reply.error {
            client?.urlProtocol(self, didFailWithError: error)
            return
        }
        let response = HTTPURLResponse(url: request.url!, statusCode: reply.status, httpVersion: "HTTP/1.1",
                                       headerFields: reply.headers)!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: reply.body)
        client?.urlProtocolDidFinishLoading(self)
    }

    override func stopLoading() {}
}

/// In-memory transport for SyncEngine / RemoteUploader tests.
actor MockTransport: RemoteFileTransport {
    struct File { var data: Data; var etag: String }
    private(set) var files: [String: File] = [:]
    private(set) var puts: [(path: String, precondition: UploadPrecondition)] = []
    private var counter = 0
    var failure: WebDAVError?
    /// Called before each PUT; lets a test change the server copy concurrently.
    var beforePut: (@Sendable (inout [String: File]) -> Void)?

    init(files: [String: File] = [:]) { self.files = files }

    func setFailure(_ error: WebDAVError?) { failure = error }
    func setBeforePut(_ hook: (@Sendable (inout [String: File]) -> Void)?) { beforePut = hook }
    func setFile(_ path: String, _ data: Data, etag: String) { files[path] = File(data: data, etag: etag) }

    func fetch(path: String, ifNoneMatch: String?) async throws -> FetchResult {
        if let failure { throw failure }
        guard let file = files[path] else { throw WebDAVError.notFound }
        if let ifNoneMatch, ifNoneMatch == file.etag { return .notModified }
        return .data(file.data, etag: file.etag, lastModified: nil)
    }

    func upload(path: String, data: Data, precondition: UploadPrecondition) async throws -> String? {
        if let failure { throw failure }
        beforePut?(&files)
        puts.append((path, precondition))
        switch precondition {
        case .none: break
        case .ifMatch(let etag): guard files[path]?.etag == etag else { throw WebDAVError.conflict }
        case .ifNoneMatchAny: guard files[path] == nil else { throw WebDAVError.conflict }
        }
        counter += 1
        let etag = "\"v\(counter)-\(path.hashValue & 0xffff)\""
        files[path] = File(data: data, etag: etag)
        return etag
    }
}
