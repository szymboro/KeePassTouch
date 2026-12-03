import Foundation

/// Uploads a saved database with optimistic concurrency (PUT If-Match: <etag>) and resolves
/// conflicts (HTTP 412) according to a `ConflictPolicy`.
public struct RemoteUploader: Sendable {
    public enum Outcome: Equatable, Sendable {
        /// Our data is on the server; `etag` is the new server ETag.
        case uploaded(etag: String?)
        /// The server copy changed; it was merged into ours and the result uploaded.
        case merged(etag: String?, attempts: Int)
        /// Our data went to a new file next to the original; the original is untouched.
        case savedAsCopy(path: String, etag: String?)
        /// Server unreachable: keep the dirty flag and retry later.
        case pending(WebDAVError)
        /// Policy `.ask`: the caller must ask the user and call `upload` again with a concrete policy.
        case needsDecision
        case failed(WebDAVError)
    }

    public let transport: RemoteFileTransport
    public let path: String
    public var maxMergeAttempts: Int

    public init(transport: RemoteFileTransport, path: String, maxMergeAttempts: Int = 3) {
        self.transport = transport
        self.path = path
        self.maxMergeAttempts = maxMergeAttempts
    }

    /// - Parameters:
    ///   - data: serialized local database.
    ///   - baseETag: ETag of the server version our data is based on (nil: file is new on the server).
    ///   - merge: given the current server bytes, merges them into the local database and returns the
    ///     newly serialized local database (the app: `Database.load` + `merge(from:)` + `save`).
    public func upload(data: Data, baseETag: String?, policy: ConflictPolicy, now: Date = Date(),
                       merge: @Sendable (Data) async throws -> Data) async -> Outcome {
        var payload = data
        var precondition: UploadPrecondition = baseETag.map { .ifMatch($0) } ?? .ifNoneMatchAny
        var mergeAttempts = 0
        while true {
            do {
                let etag = try await transport.upload(path: path, data: payload, precondition: precondition)
                return mergeAttempts == 0 ? .uploaded(etag: etag) : .merged(etag: etag, attempts: mergeAttempts)
            } catch let error as WebDAVError where error == .conflict {
                switch policy {
                case .ask:
                    return .needsDecision
                case .overwrite:
                    return await put(payload, to: path, precondition: .none)
                case .saveCopy:
                    return await saveCopy(payload, now: now)
                case .merge:
                    guard mergeAttempts < maxMergeAttempts else { return .failed(.conflict) }
                    mergeAttempts += 1
                    do {
                        switch try await transport.fetch(path: path, ifNoneMatch: nil) {
                        case .data(let remote, let remoteETag, _):
                            payload = try await merge(remote)
                            // A server without ETags: we just merged the freshest copy, so overwrite.
                            precondition = remoteETag.map { .ifMatch($0) } ?? .none
                        case .notModified:
                            return .failed(.invalidResponse("Unexpected 304 response."))
                        }
                    } catch let error as WebDAVError where error == .notFound {
                        // Deleted on the server meanwhile: recreate it with our data.
                        precondition = .ifNoneMatchAny
                    } catch let error as WebDAVError {
                        return error.isUnreachable ? .pending(error) : .failed(error)
                    } catch {
                        return .failed(.other("Merge failed. \(error.localizedDescription)"))
                    }
                }
            } catch {
                let davError = WebDAVError.from(error)
                return davError.isUnreachable ? .pending(davError) : .failed(davError)
            }
        }
    }

    private func put(_ data: Data, to path: String, precondition: UploadPrecondition) async -> Outcome {
        do {
            return .uploaded(etag: try await transport.upload(path: path, data: data, precondition: precondition))
        } catch {
            let davError = WebDAVError.from(error)
            return davError.isUnreachable ? .pending(davError) : .failed(davError)
        }
    }

    private func saveCopy(_ data: Data, now: Date) async -> Outcome {
        for suffix in 0..<5 {
            let copyPath = SyncEngine.conflictCopyPath(for: path, date: now, suffix: suffix)
            do {
                let etag = try await transport.upload(path: copyPath, data: data, precondition: .ifNoneMatchAny)
                return .savedAsCopy(path: copyPath, etag: etag)
            } catch let error as WebDAVError where error == .conflict {
                continue    // that name exists already
            } catch {
                let davError = WebDAVError.from(error)
                return davError.isUnreachable ? .pending(davError) : .failed(davError)
            }
        }
        return .failed(.conflict)
    }
}
