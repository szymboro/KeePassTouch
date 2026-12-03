import Foundation

public enum DatabaseError: Error, LocalizedError, Equatable {
    case invalidSignature
    case unsupportedVersion(UInt32)
    case corruptHeader(String)
    /// HMAC / header-hash / stream-start mismatch: wrong password and/or key file.
    case invalidCredentials
    case corruptData(String)
    case kdb1Unsupported

    public var errorDescription: String? {
        switch self {
        case .invalidSignature: return "The file is not a KeePass database."
        case .unsupportedVersion(let v):
            return "Unsupported database version \(v >> 16).\(v & 0xFFFF)."
        case .corruptHeader(let s): return "The database header is corrupt: \(s)"
        case .invalidCredentials: return "Invalid credentials: wrong password or key file."
        case .corruptData(let s): return "The database is corrupt: \(s)"
        case .kdb1Unsupported: return "KeePass 1 (.kdb) databases are not supported."
        }
    }
}

/// Errors from tree operations on `Database`.
public enum DatabaseOperationError: Error, LocalizedError, Equatable {
    case nodeNotFound(UUID)
    case groupNotFound(UUID)
    case cannotModifyRoot
    case cyclicMove
    case duplicateID(UUID)

    public var errorDescription: String? {
        switch self {
        case .nodeNotFound: return "The item could not be found."
        case .groupNotFound: return "The group could not be found."
        case .cannotModifyRoot: return "The root group cannot be moved or deleted."
        case .cyclicMove: return "A group cannot be moved into itself or one of its subgroups."
        case .duplicateID: return "An item with the same identifier already exists."
        }
    }
}
