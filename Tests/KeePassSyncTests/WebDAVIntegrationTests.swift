import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif
import Testing
@testable import KeePassSync

/// Runs against a real WebDAV server when one is available, otherwise skips:
/// - `KEEPASSSYNC_WEBDAV_URL` (+ `KEEPASSSYNC_WEBDAV_USER`, `KEEPASSSYNC_WEBDAV_PASSWORD`): an existing server
///   (e.g. your Nextcloud: https://host/remote.php/dav/files/<user>/ with an app password). A scratch folder is
///   created and deleted.
/// - else `WSGIDAV` (path to the `wsgidav` executable, e.g. from `pip install wsgidav cheroot`) or `wsgidav` on
///   PATH: a throw-away local server with basic auth is started.
@Suite(.serialized, .enabled(if: LiveServer.isAvailable, "No WebDAV server (set KEEPASSSYNC_WEBDAV_URL or WSGIDAV)"))
struct WebDAVIntegrationTests {
    @Test func etagPreconditionsAgainstRealServer() async throws {
        let server = try LiveServer.start()
        defer { server.stop() }
        let client = server.client()
        let folder = "/keepasssync-test-\(UUID().uuidString.prefix(8))"
        try await client.createFolder(path: folder)

        try await client.testConnection()
        let path = folder + "/Test DB #1.kdbx"   // spaces and '#' must be encoded

        // Create: If-None-Match: * succeeds once, then 412.
        let e1 = try #require(try await client.upload(path: path, data: Data("version-1".utf8), precondition: .ifNoneMatchAny))
        await #expect(throws: WebDAVError.conflict) {
            try await client.upload(path: path, data: Data("x".utf8), precondition: .ifNoneMatchAny)
        }

        // Listing shows the file with the same ETag.
        let items = try await client.list(path: folder)
        let item = try #require(items.first { $0.name == "Test DB #1.kdbx" })
        #expect(item.path == path)
        #expect(item.etag == e1)
        #expect(item.contentLength == 9)
        #expect(item.isKeePassDatabase)

        // Conditional GET.
        #expect(try await client.fetch(path: path, ifNoneMatch: e1) == .notModified)
        guard case .data(let body, let etag, _) = try await client.fetch(path: path, ifNoneMatch: "\"stale\"") else {
            Issue.record("expected 200"); return
        }
        #expect(body == Data("version-1".utf8))
        #expect(etag == e1)

        // Update with the right ETag; then the old ETag is a conflict.
        // (wsgidav ETags are inode-mtime-size: change the size so the ETag changes within the same second.)
        let e2 = try #require(try await client.upload(path: path, data: Data("version-two".utf8), precondition: .ifMatch(e1)))
        #expect(e2 != e1)
        await #expect(throws: WebDAVError.conflict) {
            try await client.upload(path: path, data: Data("lost".utf8), precondition: .ifMatch(e1))
        }

        // Full uploader flow: a stale base ETag triggers GET + merge + PUT If-Match(new).
        let uploader = RemoteUploader(transport: client, path: path)
        let outcome = await uploader.upload(data: Data("local-edit".utf8), baseETag: e1, policy: .merge) { remote in
            #expect(remote == Data("version-two".utf8))
            return Data("merged-local+remote".utf8)
        }
        guard case .merged(let e3, 1) = outcome else { Issue.record("\(outcome)"); return }
        guard case .data(let merged, let etag3, _) = try await client.fetch(path: path, ifNoneMatch: nil) else { return }
        #expect(merged == Data("merged-local+remote".utf8))
        #expect(etag3 == e3)

        // Save as copy keeps the original.
        let copy = await uploader.upload(data: Data("copy!".utf8), baseETag: e1, policy: .saveCopy) { _ in Data() }
        guard case .savedAsCopy(let copyPath, _) = copy else { Issue.record("\(copy)"); return }
        guard case .data(let copied, _, _) = try await client.fetch(path: copyPath, ifNoneMatch: nil) else { return }
        #expect(copied == Data("copy!".utf8))

        // Cache refresh end-to-end.
        let cacheDir = FileManager.default.temporaryDirectory.appendingPathComponent("kpsync-live-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: cacheDir, withIntermediateDirectories: true)
        let cache = cacheDir.appendingPathComponent("db.kdbx")
        #expect(await RemoteCache.refresh(transport: client, path: path, cacheURL: cache, networkAllowed: true,
                                          syncOnOpen: true, useOfflineCopy: true) == .updated)
        #expect(await RemoteCache.refresh(transport: client, path: path, cacheURL: cache, networkAllowed: true,
                                          syncOnOpen: true, useOfflineCopy: true) == .upToDate)
        try? FileManager.default.removeItem(at: cacheDir)

        // Errors.
        await #expect(throws: WebDAVError.notFound) { try await client.fetch(path: folder + "/missing.kdbx", ifNoneMatch: nil) }
        let wrong = WebDAVClient(baseURL: client.baseURL, credentials: .init(username: "nobody", password: "wrong"), timeout: 5)
        await #expect(throws: WebDAVError.authenticationFailed) { try await wrong.testConnection() }

        try await client.delete(path: copyPath)
        try await client.delete(path: path)
        try await client.delete(path: folder)
    }

    @Test func unreachableServerIsOffline() async throws {
        let client = WebDAVClient(baseURL: URL(string: "http://127.0.0.1:9/")!, credentials: .init(username: "u", password: "p"), timeout: 3)
        do {
            _ = try await client.fetch(path: "/x.kdbx", ifNoneMatch: nil)
            Issue.record("expected failure")
        } catch let error as WebDAVError {
            #expect(error.isUnreachable, "got \(error)")
        }
    }
}

/// A live server: either configured via environment or a spawned wsgidav.
struct LiveServer {
    let url: URL
    let username: String
    let password: String
    let process: Process?
    let root: URL?

    static var wsgidavPath: String? {
        let env = ProcessInfo.processInfo.environment
        if let path = env["WSGIDAV"], FileManager.default.isExecutableFile(atPath: path) { return path }
        for dir in (env["PATH"] ?? "").split(separator: ":") {
            let candidate = "\(dir)/wsgidav"
            if FileManager.default.isExecutableFile(atPath: candidate) { return candidate }
        }
        return nil
    }

    static var isAvailable: Bool {
        ProcessInfo.processInfo.environment["KEEPASSSYNC_WEBDAV_URL"] != nil || wsgidavPath != nil
    }

    static func start() throws -> LiveServer {
        let env = ProcessInfo.processInfo.environment
        if let urlString = env["KEEPASSSYNC_WEBDAV_URL"], let url = URL(string: urlString) {
            return LiveServer(url: url, username: env["KEEPASSSYNC_WEBDAV_USER"] ?? "",
                              password: env["KEEPASSSYNC_WEBDAV_PASSWORD"] ?? "", process: nil, root: nil)
        }
        guard let wsgidav = wsgidavPath else { throw WebDAVError.other("wsgidav not found") }
        let base = FileManager.default.temporaryDirectory.appendingPathComponent("kpsync-dav-\(UUID().uuidString)")
        let root = base.appendingPathComponent("root")
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        let port = Int.random(in: 20000...40000)
        let config = """
        host: 127.0.0.1
        port: \(port)
        provider_mapping:
          "/": "\(root.path)"
        http_authenticator:
          accept_basic: true
          accept_digest: false
          default_to_digest: false
        simple_dc:
          user_mapping:
            "*":
              "tester":
                password: "secret"
        verbose: 0
        logging:
          enable_loggers: []
        """
        let configURL = base.appendingPathComponent("wsgidav.yaml")
        try config.write(to: configURL, atomically: true, encoding: .utf8)
        let process = Process()
        process.executableURL = URL(fileURLWithPath: wsgidav)
        process.arguments = ["--config", configURL.path]
        process.standardOutput = FileHandle.nullDevice
        process.standardError = FileHandle.nullDevice
        try process.run()
        // Wait until the port accepts connections (max ~10 s).
        let url = URL(string: "http://127.0.0.1:\(port)/")!
        let deadline = Date().addingTimeInterval(10)
        while Date() < deadline {
            if canConnect(url) { break }
            Thread.sleep(forTimeInterval: 0.2)
        }
        return LiveServer(url: url, username: "tester", password: "secret", process: process, root: base)
    }

    private static func canConnect(_ url: URL) -> Bool {
        let semaphore = DispatchSemaphore(value: 0)
        let ok = LockedFlag()
        var request = URLRequest(url: url, timeoutInterval: 1)
        request.httpMethod = "OPTIONS"
        let task = URLSession.shared.dataTask(with: request) { _, response, _ in
            if response != nil { ok.set() }
            semaphore.signal()
        }
        task.resume()
        _ = semaphore.wait(timeout: .now() + 2)
        return ok.value
    }

    func client() -> WebDAVClient {
        WebDAVClient(baseURL: url, credentials: .init(username: username, password: password), timeout: 15)
    }

    func stop() {
        // SIGKILL without waiting: Process.waitUntilExit can block forever inside async tests on Linux.
        if let process, process.isRunning { kill(process.processIdentifier, SIGKILL) }
        if let root { try? FileManager.default.removeItem(at: root) }
    }
}

final class LockedFlag: @unchecked Sendable {
    private let lock = NSLock()
    private var flag = false
    func set() { lock.withLock { flag = true } }
    var value: Bool { lock.withLock { flag } }
}
