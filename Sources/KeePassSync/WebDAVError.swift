import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

/// Typed errors of the WebDAV / Nextcloud layer.
public enum WebDAVError: Error, Equatable, Sendable, LocalizedError {
    /// 401: wrong user name / (app) password.
    case authenticationFailed
    /// 403.
    case forbidden
    /// 404 (or 409 on PUT: parent folder missing).
    case notFound
    /// 412 Precondition Failed: the server copy changed (If-Match) or already exists (If-None-Match: *).
    case conflict
    /// No connection / host unreachable / DNS failure.
    case offline
    /// The request took longer than the configured timeout.
    case timedOut
    /// TLS handshake or certificate problem.
    case tls(String)
    /// Any other non-success HTTP status.
    case server(status: Int)
    /// 507 Insufficient Storage (quota).
    case insufficientStorage
    /// The server answered, but not in a way we understand.
    case invalidResponse(String)
    case invalidURL(String)
    case cancelled
    /// Network access is switched off in the app settings.
    case networkDisabled
    case other(String)

    /// Errors after which the local (offline) copy should be used.
    public var isUnreachable: Bool {
        switch self {
        case .offline, .timedOut: return true
        case .server(let status): return status == 502 || status == 503 || status == 504
        default: return false
        }
    }

    public var errorDescription: String? {
        switch self {
        case .authenticationFailed: return "Authentication failed. Check the user name and (app) password."
        case .forbidden: return "Access denied by the server."
        case .notFound: return "The file or folder was not found on the server."
        case .conflict: return "The file on the server has changed (sync conflict)."
        case .offline: return "The server is unreachable. Check your internet connection."
        case .timedOut: return "The server did not respond in time."
        case .tls(let detail): return "Secure connection failed. \(detail)"
        case .server(let status):
            return "Server error \(status) (\(HTTPURLResponse.localizedString(forStatusCode: status)))."
        case .insufficientStorage: return "Not enough storage space on the server."
        case .invalidResponse(let detail): return "Unexpected server response. \(detail)"
        case .invalidURL(let detail): return "Invalid server address. \(detail)"
        case .cancelled: return "Cancelled."
        case .networkDisabled: return "Network access is turned off in Settings › Network & Sync."
        case .other(let detail): return detail
        }
    }

    /// Maps a status code of a failed request.
    static func from(status: Int) -> WebDAVError {
        switch status {
        case 401: return .authenticationFailed
        case 403: return .forbidden
        case 404, 410: return .notFound
        case 412: return .conflict
        case 507: return .insufficientStorage
        default: return .server(status: status)
        }
    }

    /// Maps transport errors (URLError) to typed errors.
    static func from(_ error: Error) -> WebDAVError {
        if let dav = error as? WebDAVError { return dav }
        if error is CancellationError { return .cancelled }
        guard let urlError = error as? URLError else {
            let ns = error as NSError
            if ns.domain == NSURLErrorDomain {
                #if canImport(FoundationNetworking)
                if let code = URLError.Code(rawValue: ns.code) { return from(URLError(code)) }
                #else
                return from(URLError(URLError.Code(rawValue: ns.code)))
                #endif
            }
            return .other(error.localizedDescription)
        }
        switch urlError.code {
        case .notConnectedToInternet, .networkConnectionLost, .cannotFindHost, .cannotConnectToHost,
             .dnsLookupFailed, .internationalRoamingOff, .dataNotAllowed, .callIsActive:
            return .offline
        case .timedOut:
            return .timedOut
        case .cancelled:
            return .cancelled
        case .userAuthenticationRequired, .userCancelledAuthentication:
            return .authenticationFailed
        case .secureConnectionFailed, .serverCertificateHasBadDate, .serverCertificateUntrusted,
             .serverCertificateHasUnknownRoot, .serverCertificateNotYetValid, .clientCertificateRejected,
             .clientCertificateRequired, .appTransportSecurityRequiresSecureConnection:
            return .tls(urlError.localizedDescription)
        case .badURL, .unsupportedURL:
            return .invalidURL(urlError.localizedDescription)
        default:
            return .other(urlError.localizedDescription)
        }
    }
}
