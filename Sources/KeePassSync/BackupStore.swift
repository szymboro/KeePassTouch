import Foundation

/// Local backup copies of databases: `<root>/<databaseID>/<yyyyMMdd-HHmmss-SSS>.kdbx`.
/// The app uses `Application Support/Backups` in its own container (not the App Group).
public struct BackupStore: Sendable {
    public struct Backup: Identifiable, Hashable, Sendable {
        public var url: URL
        public var date: Date
        public var size: Int64
        public var id: URL { url }
    }

    public let root: URL

    public init(root: URL) {
        self.root = root
    }

    private static func formatter() -> DateFormatter {
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.timeZone = TimeZone(secondsFromGMT: 0)
        formatter.dateFormat = "yyyyMMdd-HHmmss-SSS"
        return formatter
    }

    public func directory(for databaseID: UUID) -> URL {
        root.appendingPathComponent(databaseID.uuidString, isDirectory: true)
    }

    /// Stores `data` as a new backup and prunes to the newest `keep` files. Returns the backup URL.
    @discardableResult
    public func add(_ data: Data, for databaseID: UUID, date: Date = Date(), keep: Int) throws -> URL {
        let dir = directory(for: databaseID)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        var name = Self.formatter().string(from: date)
        var url = dir.appendingPathComponent(name + ".kdbx")
        var counter = 1
        while FileManager.default.fileExists(atPath: url.path) {
            counter += 1
            name = Self.formatter().string(from: date) + "-\(counter)"
            url = dir.appendingPathComponent(name + ".kdbx")
        }
        try data.write(to: url, options: .atomic)
        prune(databaseID: databaseID, keep: keep)
        return url
    }

    /// Newest first.
    public func list(for databaseID: UUID) -> [Backup] {
        let dir = directory(for: databaseID)
        guard let files = try? FileManager.default.contentsOfDirectory(
            at: dir, includingPropertiesForKeys: [.fileSizeKey], options: [.skipsHiddenFiles]) else { return [] }
        let formatter = Self.formatter()
        return files
            .filter { $0.pathExtension == "kdbx" }
            .compactMap { url -> Backup? in
                let stem = url.deletingPathExtension().lastPathComponent
                guard let date = formatter.date(from: String(stem.prefix(19))) else { return nil }
                let size = (try? url.resourceValues(forKeys: [.fileSizeKey]).fileSize).map { Int64($0) } ?? 0
                return Backup(url: url, date: date, size: size)
            }
            .sorted { $0.date != $1.date ? $0.date > $1.date : $0.url.lastPathComponent > $1.url.lastPathComponent }
    }

    /// IDs of databases that have backups.
    public func databaseIDs() -> [UUID] {
        let dirs = (try? FileManager.default.contentsOfDirectory(at: root, includingPropertiesForKeys: nil)) ?? []
        return dirs.compactMap { UUID(uuidString: $0.lastPathComponent) }
    }

    public func prune(databaseID: UUID, keep: Int) {
        guard keep > 0 else { return }
        for backup in list(for: databaseID).dropFirst(keep) {
            try? FileManager.default.removeItem(at: backup.url)
        }
    }

    public func delete(_ backup: Backup) throws {
        try FileManager.default.removeItem(at: backup.url)
    }

    public func deleteAll(for databaseID: UUID) {
        try? FileManager.default.removeItem(at: directory(for: databaseID))
    }
}
