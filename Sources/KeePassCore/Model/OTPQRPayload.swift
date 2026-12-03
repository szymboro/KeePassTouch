import Foundation

/// What a scanned QR code contains, for the "Scan QR code" OTP setup.
public enum OTPQRPayload: Sendable, Equatable {
    /// A valid `otpauth://` (or `steam://`) URI, trimmed, ready to store in the entry's "otp" field.
    case otp(uri: String, config: OTPConfig)
    /// Google Authenticator bulk export (`otpauth-migration://offline?data=...`), not supported.
    case migration
    /// An `otpauth://` URI that the parser rejects (missing/invalid secret, unknown type).
    case invalidOTP
    /// Something else (a website link, plain text, ...).
    case notOTP

    public init(scanned raw: String) {
        let text = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        let lower = text.lowercased()
        if lower.hasPrefix("otpauth-migration://") {
            self = .migration
        } else if lower.hasPrefix("otpauth://") || lower.hasPrefix("steam://") {
            if let config = OTPConfig(uri: text) {
                self = .otp(uri: text, config: config)
            } else {
                self = .invalidOTP
            }
        } else {
            self = .notOTP
        }
    }

    /// User-facing explanation for the non-success cases.
    public var errorMessage: String? {
        switch self {
        case .otp: return nil
        case .migration:
            return "This is a bulk export from an authenticator app, which KeePassTouch can't import. Export each account's individual QR code instead (or show the setup QR code on the service's website again)."
        case .invalidOTP:
            return "This two-factor QR code is incomplete or uses an unsupported format."
        case .notOTP:
            return "This QR code isn't a two-factor authentication code. Look for the QR code shown when you enable two-factor authentication (an otpauth:// link)."
        }
    }
}
