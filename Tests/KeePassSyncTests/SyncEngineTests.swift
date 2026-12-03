import Foundation
import Testing
@testable import KeePassSync

@Suite struct SyncDecisionTests {
    @Test func decide() {
        #expect(SyncEngine.decide(localETag: "a", dirty: false, remoteETag: "a") == .upToDate)
        #expect(SyncEngine.decide(localETag: "a", dirty: true, remoteETag: "a") == .upload)
        #expect(SyncEngine.decide(localETag: "a", dirty: false, remoteETag: "b") == .download)
        #expect(SyncEngine.decide(localETag: "a", dirty: true, remoteETag: "b") == .conflict)
        #expect(SyncEngine.decide(localETag: nil, dirty: false, remoteETag: "b") == .download)
        #expect(SyncEngine.decide(localETag: nil, dirty: true, remoteETag: "b") == .conflict)
        #expect(SyncEngine.decide(localETag: "a", dirty: false, remoteETag: nil) == .upload)
        #expect(SyncEngine.decide(localETag: nil, dirty: true, remoteETag: nil) == .upload)
        #expect(SyncEngine.decide(localETag: nil, dirty: false, remoteETag: nil) == .upToDate)
    }

    @Test func openPlan() {
        let clean = SyncMetadata(etag: "e")
        let dirty = SyncMetadata(etag: "e", pendingUpload: true)
        #expect(SyncEngine.openPlan(hasCache: true, metadata: clean, networkAllowed: false, syncOnOpen: true) == .useCache(.networkDisabled))
        #expect(SyncEngine.openPlan(hasCache: false, metadata: clean, networkAllowed: false, syncOnOpen: true) == .fail(.networkDisabled))
        #expect(SyncEngine.openPlan(hasCache: true, metadata: dirty, networkAllowed: true, syncOnOpen: true) == .useCache(.pendingLocalChanges))
        #expect(SyncEngine.openPlan(hasCache: true, metadata: clean, networkAllowed: true, syncOnOpen: false) == .useCache(.syncOnOpenDisabled))
        #expect(SyncEngine.openPlan(hasCache: true, metadata: clean, networkAllowed: true, syncOnOpen: true) == .fetch(ifNoneMatch: "e"))
        #expect(SyncEngine.openPlan(hasCache: false, metadata: clean, networkAllowed: true, syncOnOpen: false) == .fetch(ifNoneMatch: nil))
    }

    @Test func resolveFetch() {
        let data = Data([1, 2])
        #expect(SyncEngine.resolveFetch(.success(.notModified), hasCache: true, useOfflineCopy: true) == .upToDate)
        #expect(SyncEngine.resolveFetch(.success(.data(data, etag: "x", lastModified: nil)), hasCache: true, useOfflineCopy: true)
                == .replaceCache(data, etag: "x"))
        #expect(SyncEngine.resolveFetch(.failure(.offline), hasCache: true, useOfflineCopy: true) == .useOfflineCopy(.offline))
        #expect(SyncEngine.resolveFetch(.failure(.authenticationFailed), hasCache: true, useOfflineCopy: true)
                == .useOfflineCopy(.authenticationFailed))
        #expect(SyncEngine.resolveFetch(.failure(.offline), hasCache: true, useOfflineCopy: false) == .fail(.offline))
        #expect(SyncEngine.resolveFetch(.failure(.offline), hasCache: false, useOfflineCopy: true) == .fail(.offline))
        #expect(SyncEngine.resolveFetch(.failure(.cancelled), hasCache: true, useOfflineCopy: true) == .fail(.cancelled))
    }

    @Test func conflictCopyName() {
        let date = Date(timeIntervalSince1970: 1_794_923_400)   // 2026-11-17 13:50 UTC
        let utc = TimeZone(secondsFromGMT: 0)!
        #expect(SyncEngine.conflictCopyPath(for: "/Keys/Main.kdbx", date: date, timeZone: utc)
                == "/Keys/Main (conflict 2026-11-17 1350).kdbx")
        #expect(SyncEngine.conflictCopyPath(for: "Main.kdbx", date: date, timeZone: utc, suffix: 1)
                == "/Main (conflict 2026-11-17 1350 2).kdbx")
    }

    @Test func preferencesRoundTripAndAutoFillRule() throws {
        let defaults = try #require(UserDefaults(suiteName: "keepasssync-tests-\(UUID().uuidString)"))
        var prefs = SyncPreferences.load(from: defaults)
        #expect(prefs == SyncPreferences())
        #expect(prefs.networkAccessAllowed && prefs.conflictPolicy == .merge && prefs.backupOnSave)
        prefs.networkAccessAllowed = false
        prefs.conflictPolicy = .ask
        prefs.networkTimeout = 60
        prefs.save(to: defaults)
        #expect(SyncPreferences.load(from: defaults) == prefs)

        var p = SyncPreferences()
        let now = Date()
        #expect(p.autoFillShouldRefresh(lastSynced: nil, pendingUpload: false, now: now))
        #expect(!p.autoFillShouldRefresh(lastSynced: now.addingTimeInterval(-60), pendingUpload: false, now: now))
        #expect(p.autoFillShouldRefresh(lastSynced: now.addingTimeInterval(-600), pendingUpload: false, now: now))
        #expect(!p.autoFillShouldRefresh(lastSynced: nil, pendingUpload: true, now: now))
        p.networkAccessAllowed = false
        #expect(!p.autoFillShouldRefresh(lastSynced: nil, pendingUpload: false, now: now))
    }

    @Test func connectionsStore() throws {
        let defaults = try #require(UserDefaults(suiteName: "keepasssync-tests-\(UUID().uuidString)"))
        let store = RemoteConnectionStore(defaults: defaults, accessGroup: nil)
        let c = RemoteConnection(kind: .nextcloud, name: "Home", baseURL: "https://h/remote.php/dav/files/u/", username: "u")
        store.save([c])
        #expect(store.load() == [c])
        try store.setPassword("pw", for: c.id)
        let client = try store.client(for: c.id, timeout: 5)
        #expect(client.credentials == WebDAVCredentials(username: "u", password: "pw"))
        store.deletePassword(for: c.id)
        #expect(throws: WebDAVError.authenticationFailed) { try store.client(for: c.id, timeout: 5) }
        // Contract JSON without the optional field decodes.
        let json = #"[{"id":"\#(UUID().uuidString)","kind":"webdav","name":"n","baseURL":"https://x/","username":"u"}]"#
        let decoded = try JSONDecoder().decode([RemoteConnection].self, from: Data(json.utf8))
        #expect(decoded.first?.allowUntrustedCertificate == false)
    }
}

@Suite struct RemoteUploaderTests {
    static let path = "/db.kdbx"
    static let local = Data("LOCAL".utf8)

    @Test func uploadWithMatchingETag() async {
        let t = MockTransport(files: [Self.path: .init(data: Data("OLD".utf8), etag: "e1")])
        let outcome = await RemoteUploader(transport: t, path: Self.path)
            .upload(data: Self.local, baseETag: "e1", policy: .merge) { _ in Issue.record("no merge expected"); return Data() }
        guard case .uploaded(let etag) = outcome else { Issue.record("\(outcome)"); return }
        #expect(await t.files[Self.path]?.data == Self.local)
        #expect(await t.files[Self.path]?.etag == etag)
        #expect(await t.puts.first?.precondition == .ifMatch("e1"))
    }

    @Test func newFileUsesIfNoneMatch() async {
        let t = MockTransport()
        let outcome = await RemoteUploader(transport: t, path: Self.path)
            .upload(data: Self.local, baseETag: nil, policy: .merge) { _ in Data() }
        guard case .uploaded = outcome else { Issue.record("\(outcome)"); return }
        #expect(await t.puts.first?.precondition == .ifNoneMatchAny)
    }

    @Test func conflictMerge() async {
        let t = MockTransport(files: [Self.path: .init(data: Data("REMOTE".utf8), etag: "e2")])
        let outcome = await RemoteUploader(transport: t, path: Self.path)
            .upload(data: Self.local, baseETag: "e1", policy: .merge) { remote in
                #expect(remote == Data("REMOTE".utf8))
                return Data("MERGED".utf8)
            }
        guard case .merged(_, let attempts) = outcome else { Issue.record("\(outcome)"); return }
        #expect(attempts == 1)
        #expect(await t.files[Self.path]?.data == Data("MERGED".utf8))
        #expect(await t.puts.map(\.precondition) == [.ifMatch("e1"), .ifMatch("e2")])
    }

    @Test func mergeGivesUpAfterThreeAttempts() async {
        let t = MockTransport(files: [Self.path: .init(data: Data("R".utf8), etag: "e2")])
        // Someone keeps changing the server copy right before each of our PUTs.
        await t.setBeforePut { files in
            let n = (files["/db.kdbx"]?.etag ?? "") + "x"
            files["/db.kdbx"] = .init(data: Data("R".utf8), etag: n)
        }
        let counter = Counter()
        let outcome = await RemoteUploader(transport: t, path: Self.path)
            .upload(data: Self.local, baseETag: "e1", policy: .merge) { _ in await counter.increment(); return Data("M".utf8) }
        #expect(outcome == .failed(.conflict))
        #expect(await counter.value == 3)
        #expect(await t.puts.count == 4)
    }

    @Test func conflictOverwrite() async {
        let t = MockTransport(files: [Self.path: .init(data: Data("REMOTE".utf8), etag: "e2")])
        let outcome = await RemoteUploader(transport: t, path: Self.path)
            .upload(data: Self.local, baseETag: "e1", policy: .overwrite) { _ in Data() }
        guard case .uploaded = outcome else { Issue.record("\(outcome)"); return }
        #expect(await t.files[Self.path]?.data == Self.local)
        #expect(await t.puts.last?.precondition == UploadPrecondition.none)
    }

    @Test func conflictSaveCopy() async {
        let date = Date(timeIntervalSince1970: 1_794_923_400)
        let firstCopy = SyncEngine.conflictCopyPath(for: Self.path, date: date)
        let t = MockTransport(files: [Self.path: .init(data: Data("REMOTE".utf8), etag: "e2"),
                                      firstCopy: .init(data: Data("OTHER".utf8), etag: "c")])
        let outcome = await RemoteUploader(transport: t, path: Self.path)
            .upload(data: Self.local, baseETag: "e1", policy: .saveCopy, now: date) { _ in Data() }
        guard case .savedAsCopy(let copyPath, _) = outcome else { Issue.record("\(outcome)"); return }
        #expect(copyPath == SyncEngine.conflictCopyPath(for: Self.path, date: date, suffix: 1))
        #expect(await t.files[Self.path]?.data == Data("REMOTE".utf8))   // original untouched
        #expect(await t.files[copyPath]?.data == Self.local)
    }

    @Test func conflictAsk() async {
        let t = MockTransport(files: [Self.path: .init(data: Data("REMOTE".utf8), etag: "e2")])
        let outcome = await RemoteUploader(transport: t, path: Self.path)
            .upload(data: Self.local, baseETag: "e1", policy: .ask) { _ in Data() }
        #expect(outcome == .needsDecision)
        #expect(await t.files[Self.path]?.data == Data("REMOTE".utf8))
    }

    @Test func offlineIsPending() async {
        let t = MockTransport()
        await t.setFailure(.offline)
        let outcome = await RemoteUploader(transport: t, path: Self.path)
            .upload(data: Self.local, baseETag: "e1", policy: .merge) { _ in Data() }
        #expect(outcome == .pending(.offline))
        await t.setFailure(.authenticationFailed)
        let failed = await RemoteUploader(transport: t, path: Self.path)
            .upload(data: Self.local, baseETag: "e1", policy: .merge) { _ in Data() }
        #expect(failed == .failed(.authenticationFailed))
    }

    @Test func mergeFailurePropagates() async {
        struct Boom: Error {}
        let t = MockTransport(files: [Self.path: .init(data: Data("REMOTE".utf8), etag: "e2")])
        let outcome = await RemoteUploader(transport: t, path: Self.path)
            .upload(data: Self.local, baseETag: "e1", policy: .merge) { _ in throw Boom() }
        guard case .failed(.other) = outcome else { Issue.record("\(outcome)"); return }
        #expect(await t.files[Self.path]?.data == Data("REMOTE".utf8))
    }

    @Test func deletedOnServerIsRecreated() async {
        let t = MockTransport()   // base etag known but the file is gone → 412 on If-Match, 404 on GET
        let outcome = await RemoteUploader(transport: t, path: Self.path)
            .upload(data: Self.local, baseETag: "e1", policy: .merge) { _ in Data() }
        guard case .merged = outcome else { Issue.record("\(outcome)"); return }
        #expect(await t.files[Self.path]?.data == Self.local)
        #expect(await t.puts.last?.precondition == .ifNoneMatchAny)
    }
}

actor Counter {
    var value = 0
    func increment() { value += 1 }
}

@Suite struct RemoteCacheTests {
    func tempCache() throws -> URL {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("kpsync-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir.appendingPathComponent("\(UUID().uuidString).kdbx")
    }

    @Test func refreshFlow() async throws {
        let cache = try tempCache()
        let t = MockTransport(files: ["/db.kdbx": .init(data: Data("V1".utf8), etag: "e1")])
        // First open: no cache → download.
        var outcome = await RemoteCache.refresh(transport: t, path: "/db.kdbx", cacheURL: cache,
                                                networkAllowed: true, syncOnOpen: true, useOfflineCopy: true)
        #expect(outcome == .updated)
        #expect(try Data(contentsOf: cache) == Data("V1".utf8))
        #expect(SyncMetadataStore.load(cacheURL: cache).etag == "e1")
        // Unchanged → 304.
        outcome = await RemoteCache.refresh(transport: t, path: "/db.kdbx", cacheURL: cache,
                                            networkAllowed: true, syncOnOpen: true, useOfflineCopy: true)
        #expect(outcome == .upToDate)
        // Changed on server.
        await t.setFile("/db.kdbx", Data("V2".utf8), etag: "e2")
        outcome = await RemoteCache.refresh(transport: t, path: "/db.kdbx", cacheURL: cache,
                                            networkAllowed: true, syncOnOpen: true, useOfflineCopy: true)
        #expect(outcome == .updated)
        #expect(try Data(contentsOf: cache) == Data("V2".utf8))
        // Offline → offline copy.
        await t.setFailure(.offline)
        outcome = await RemoteCache.refresh(transport: t, path: "/db.kdbx", cacheURL: cache,
                                            networkAllowed: true, syncOnOpen: true, useOfflineCopy: true)
        #expect(outcome == .offline(.offline))
        outcome = await RemoteCache.refresh(transport: t, path: "/db.kdbx", cacheURL: cache,
                                            networkAllowed: true, syncOnOpen: true, useOfflineCopy: false)
        #expect(outcome == .failed(.offline))
        #expect(!outcome.canOpen)
        // Network disabled → never touches the transport.
        outcome = await RemoteCache.refresh(transport: t, path: "/db.kdbx", cacheURL: cache,
                                            networkAllowed: false, syncOnOpen: true, useOfflineCopy: true)
        #expect(outcome == .usedCache(.networkDisabled))
        // Pending local changes are never overwritten by a download.
        await t.setFailure(nil)
        await t.setFile("/db.kdbx", Data("V3".utf8), etag: "e3")
        SyncMetadataStore.update(cacheURL: cache) { $0.pendingUpload = true }
        outcome = await RemoteCache.refresh(transport: t, path: "/db.kdbx", cacheURL: cache,
                                            networkAllowed: true, syncOnOpen: true, useOfflineCopy: true)
        #expect(outcome == .usedCache(.pendingLocalChanges))
        #expect(try Data(contentsOf: cache) == Data("V2".utf8))
        SyncMetadataStore.remove(cacheURL: cache)
    }
}

@Suite struct BackupStoreTests {
    @Test func addListPrune() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("kpbackup-\(UUID().uuidString)")
        let store = BackupStore(root: root)
        let id = UUID()
        let start = Date(timeIntervalSince1970: 1_795_000_000)
        for i in 0..<7 {
            try store.add(Data("v\(i)".utf8), for: id, date: start.addingTimeInterval(Double(i) * 60), keep: 5)
        }
        let list = store.list(for: id)
        #expect(list.count == 5)
        #expect(try Data(contentsOf: list[0].url) == Data("v6".utf8))   // newest first
        #expect(try Data(contentsOf: list[4].url) == Data("v2".utf8))
        #expect(list[0].date == start.addingTimeInterval(360))
        // Same timestamp twice doesn't overwrite.
        try store.add(Data("dup".utf8), for: id, date: start.addingTimeInterval(360), keep: 10)
        #expect(store.list(for: id).count == 6)
        #expect(store.databaseIDs() == [id])
        try store.delete(store.list(for: id)[0])
        #expect(store.list(for: id).count == 5)
        store.deleteAll(for: id)
        #expect(store.list(for: id).isEmpty)
        try? FileManager.default.removeItem(at: root)
    }
}
