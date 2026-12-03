import Foundation
import UniformTypeIdentifiers

extension UTType {
    /// KeePass 2 database. Declared in Info.plist as an imported type.
    static let kdbx = UTType(importedAs: "org.keepass.kdbx", conformingTo: .data)
}

enum FileAccessError: LocalizedError {
    case unreadable(String)
    case unwritable(String)
    case bookmarkFailed

    var errorDescription: String? {
        switch self {
        case .unreadable(let detail): return "Unable to read the file. \(detail)"
        case .unwritable(let detail): return "Unable to save the file. \(detail)"
        case .bookmarkFailed: return "Unable to remember the location of the file."
        }
    }
}

/// Reading / writing files outside the sandbox through security-scoped URLs.
enum FileAccess {
    /// Creates a persistent bookmark for a security-scoped URL.
    static func bookmark(for url: URL) throws -> Data {
        let scoped = url.startAccessingSecurityScopedResource()
        defer { if scoped { url.stopAccessingSecurityScopedResource() } }
        do {
            return try url.bookmarkData(options: [], includingResourceValuesForKeys: nil, relativeTo: nil)
        } catch {
            throw FileAccessError.bookmarkFailed
        }
    }

    /// Resolves a bookmark. `stale` tells the caller to refresh the stored bookmark.
    static func resolve(_ bookmark: Data) throws -> (url: URL, stale: Bool) {
        var stale = false
        let url = try URL(resolvingBookmarkData: bookmark, options: [], relativeTo: nil, bookmarkDataIsStale: &stale)
        return (url, stale)
    }

    /// Reads the whole file with file coordination. Safe to call off the main thread.
    static func read(_ url: URL) throws -> Data {
        let scoped = url.startAccessingSecurityScopedResource()
        defer { if scoped { url.stopAccessingSecurityScopedResource() } }
        var coordinationError: NSError?
        var result: Result<Data, Error> = .failure(FileAccessError.unreadable(""))
        NSFileCoordinator(filePresenter: nil).coordinate(readingItemAt: url, options: [], error: &coordinationError) { readURL in
            result = Result { try Data(contentsOf: readURL) }
        }
        if let coordinationError { throw FileAccessError.unreadable(coordinationError.localizedDescription) }
        do { return try result.get() } catch { throw FileAccessError.unreadable(error.localizedDescription) }
    }

    /// Atomically replaces the file contents (temp file + rename), coordinated with other writers.
    static func write(_ data: Data, to url: URL) throws {
        let scoped = url.startAccessingSecurityScopedResource()
        defer { if scoped { url.stopAccessingSecurityScopedResource() } }
        var coordinationError: NSError?
        var writeError: Error?
        NSFileCoordinator(filePresenter: nil).coordinate(writingItemAt: url, options: .forReplacing, error: &coordinationError) { writeURL in
            do {
                try data.write(to: writeURL, options: [.atomic])
            } catch {
                // Some file providers refuse rename-based atomic writes; fall back to in-place.
                do { try data.write(to: writeURL, options: []) } catch { writeError = error }
            }
        }
        if let coordinationError { throw FileAccessError.unwritable(coordinationError.localizedDescription) }
        if let writeError { throw FileAccessError.unwritable(writeError.localizedDescription) }
    }

    /// Writes data into a fresh temporary file (for sharing attachments).
    static func temporaryFile(named name: String, data: Data) throws -> URL {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("share-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let safe = name.isEmpty ? "attachment" : name.replacingOccurrences(of: "/", with: "_")
        let url = dir.appendingPathComponent(safe)
        try data.write(to: url, options: [.atomic, .completeFileProtection])
        return url
    }

    static func clearTemporaryShares() {
        let tmp = FileManager.default.temporaryDirectory
        guard let items = try? FileManager.default.contentsOfDirectory(at: tmp, includingPropertiesForKeys: nil) else { return }
        for item in items where item.lastPathComponent.hasPrefix("share-") {
            try? FileManager.default.removeItem(at: item)
        }
    }
}
