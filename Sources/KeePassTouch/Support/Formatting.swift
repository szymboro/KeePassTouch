import Foundation
import KeePassCore

enum Format {
    static func date(_ date: Date) -> String {
        date.formatted(date: .abbreviated, time: .shortened)
    }

    static func bytes(_ count: Int) -> String {
        ByteCountFormatter.string(fromByteCount: Int64(count), countStyle: .file)
    }

    /// User-facing message for any error thrown while opening or saving a database.
    static func message(for error: Error) -> String {
        if let dbError = error as? DatabaseError {
            switch dbError {
            case .invalidCredentials:
                return "Invalid credentials. Check your password and key file."
            case .invalidSignature:
                return "This file is not a KeePass database."
            case .unsupportedVersion(let version):
                return "Unsupported database version (0x\(String(version, radix: 16)))."
            case .corruptHeader(let detail):
                return "The database header is corrupt. \(detail)"
            case .corruptData(let detail):
                return "The database is corrupt. \(detail)"
            case .kdb1Unsupported:
                return "KeePass 1 (.kdb) databases are not supported yet."
            }
        }
        if let cryptoError = error as? CryptoError {
            switch cryptoError {
            case .invalidKey, .invalidIV, .invalidPadding: return "Invalid credentials. Check your password and key file."
            case .kdfFailed(let detail): return "Key derivation failed. \(detail)"
            case .unsupported(let detail): return "Unsupported encryption. \(detail)"
            }
        }
        return (error as? LocalizedError)?.errorDescription ?? error.localizedDescription
    }
}

extension Entry {
    var isExpired: Bool { times.expires && times.expiryTime < Date() }
    var displayTitle: String { title.isEmpty ? "(no title)" : title }
}

extension DBGroup {
    var isExpired: Bool { times.expires && times.expiryTime < Date() }
}
