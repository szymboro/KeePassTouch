import Crypto
import Foundation

/// One-time password settings for an entry: HOTP (RFC 4226), TOTP (RFC 6238) or Steam Guard.
///
/// Read from an `otpauth://` URI (Google Authenticator "Key Uri Format") or from the entry fields used by
/// KeePass 2.47+ (`TimeOtp-*`, `HmacOtp-*`), the KeeOtp plugin (`otp` = `key=...&step=...`) and the
/// TrayTOTP plugin (`TOTP Seed` / `TOTP Settings`). Always written back as an `otpauth://` URI in `otp`.
public struct OTPConfig: Sendable, Equatable {
    public enum Kind: Sendable { case totp, hotp, steam }
    public enum Algorithm: String, Sendable { case sha1 = "SHA1", sha256 = "SHA256", sha512 = "SHA512" }

    public var kind: Kind
    public var secret: Data
    public var digits: Int
    public var period: Int
    public var counter: UInt64
    public var algorithm: Algorithm
    public var issuer: String?
    public var account: String?

    public static let defaultDigits = 6
    public static let steamDigits = 5
    public static let defaultPeriod = 30
    /// HOTP counter used when a stored configuration does not give one.
    public static let defaultCounter: UInt64 = 1

    /// Every entry field that may hold OTP settings in one of the supported formats.
    public static let storageFieldKeys: [String] = [
        "otp",
        "TimeOtp-Secret", "TimeOtp-Secret-Hex", "TimeOtp-Secret-Base32", "TimeOtp-Secret-Base64",
        "TimeOtp-Length", "TimeOtp-Period", "TimeOtp-Algorithm",
        "HmacOtp-Secret", "HmacOtp-Secret-Hex", "HmacOtp-Secret-Base32", "HmacOtp-Secret-Base64", "HmacOtp-Counter",
        "TOTP Seed", "TOTP Settings",
    ]

    /// Steam Guard output alphabet (26 symbols, no vowels or look-alike characters).
    private static let steamAlphabet = Array("23456789BCDFGHJKMNPQRTVWXY")
    private static let validDigits = 1...10

    public init(kind: Kind = .totp, secret: Data, digits: Int = OTPConfig.defaultDigits,
                period: Int = OTPConfig.defaultPeriod, counter: UInt64 = 0, algorithm: Algorithm = .sha1,
                issuer: String? = nil, account: String? = nil) {
        self.kind = kind
        self.secret = secret
        self.digits = digits
        self.period = period
        self.counter = counter
        self.algorithm = algorithm
        self.issuer = issuer
        self.account = account
    }

    // MARK: - Code generation

    /// The code valid at `date` (TOTP / Steam) or for the stored counter (HOTP).
    public func code(at date: Date) -> String {
        let value = truncatedHash(movingFactor: movingFactor(at: date))
        switch kind {
        case .steam:
            var v = Int(value)
            var out = ""
            for _ in 0..<OTPConfig.steamDigits {
                out.append(OTPConfig.steamAlphabet[v % OTPConfig.steamAlphabet.count])
                v /= OTPConfig.steamAlphabet.count
            }
            return out
        case .totp, .hotp:
            let length = min(max(digits, 1), 10)
            var modulus: UInt64 = 1
            for _ in 0..<length { modulus *= 10 }
            let number = String(UInt64(value) % modulus)
            return String(repeating: "0", count: max(0, length - number.count)) + number
        }
    }

    /// Seconds until the current time step ends.
    public func remainingSeconds(at date: Date) -> Int {
        let step = Int64(max(period, 1))
        let now = Int64(floor(date.timeIntervalSince1970))
        let elapsed = ((now % step) + step) % step
        return Int(step - elapsed)
    }

    /// RFC 4226 counter or RFC 6238 time step T = floor((now - T0) / X), with T0 = 0.
    private func movingFactor(at date: Date) -> UInt64 {
        if kind == .hotp { return counter }
        let seconds = date.timeIntervalSince1970
        guard seconds > 0 else { return 0 }
        return UInt64(floor(seconds)) / UInt64(max(period, 1))
    }

    /// HMAC over the big-endian 8-byte moving factor, then RFC 4226 section 5.3 dynamic truncation (31 bits).
    private func truncatedHash(movingFactor: UInt64) -> UInt32 {
        var big = movingFactor.bigEndian
        let message = withUnsafeBytes(of: &big) { Data($0) }
        let key = SymmetricKey(data: secret)
        let mac: [UInt8]
        switch kind == .steam ? .sha1 : algorithm {
        case .sha1: mac = Array(HMAC<Insecure.SHA1>.authenticationCode(for: message, using: key))
        case .sha256: mac = Array(HMAC<SHA256>.authenticationCode(for: message, using: key))
        case .sha512: mac = Array(HMAC<SHA512>.authenticationCode(for: message, using: key))
        }
        let offset = Int(mac[mac.count - 1] & 0x0F)
        return (UInt32(mac[offset] & 0x7F) << 24)
            | (UInt32(mac[offset + 1]) << 16)
            | (UInt32(mac[offset + 2]) << 8)
            | UInt32(mac[offset + 3])
    }

    // MARK: - URI

    /// Parses `otpauth://TYPE/LABEL?PARAMETERS` (TYPE = totp, hotp or steam) or `steam://SECRET`.
    public init?(uri: String) {
        let text = uri.trimmingCharacters(in: .whitespacesAndNewlines)
        let lower = text.lowercased()

        if lower.hasPrefix("steam://") {
            let raw = String(text.dropFirst("steam://".count))
            let secretText = raw.removingPercentEncoding ?? raw
            guard let secret = Base32.decode(secretText), !secret.isEmpty else { return nil }
            self.init(kind: .steam, secret: secret, digits: OTPConfig.steamDigits)
            return
        }

        guard lower.hasPrefix("otpauth://") else { return nil }
        let rest = text.dropFirst("otpauth://".count)
        let pathPart: Substring
        let queryPart: Substring
        if let q = rest.firstIndex(of: "?") {
            pathPart = rest[..<q]
            queryPart = rest[rest.index(after: q)...]
        } else {
            pathPart = rest
            queryPart = ""
        }

        let typeText: Substring
        let labelText: Substring
        if let slash = pathPart.firstIndex(of: "/") {
            typeText = pathPart[..<slash]
            labelText = pathPart[pathPart.index(after: slash)...]
        } else {
            typeText = pathPart
            labelText = ""
        }

        var kind: Kind
        switch typeText.lowercased() {
        case "totp": kind = .totp
        case "hotp": kind = .hotp
        case "steam": kind = .steam
        default: return nil
        }

        let params = OTPConfig.parseQuery(queryPart)

        guard let secretText = params["secret"], let secret = Base32.decode(secretText), !secret.isEmpty else {
            return nil
        }

        if kind == .totp, params["encoder"]?.lowercased() == "steam" { kind = .steam }

        var algorithm = Algorithm.sha1
        // Unknown names fall back to SHA-1 (the default) rather than hiding the entry's code.
        if let a = params["algorithm"] { algorithm = OTPConfig.parseAlgorithm(a) ?? .sha1 }

        var digits = OTPConfig.defaultDigits
        if let d = params["digits"] {
            guard let parsed = Int(d.trimmingCharacters(in: .whitespaces)), OTPConfig.validDigits.contains(parsed)
            else { return nil }
            digits = parsed
        }

        var period = OTPConfig.defaultPeriod
        if let p = params["period"] {
            guard let parsed = Int(p.trimmingCharacters(in: .whitespaces)), parsed > 0 else { return nil }
            period = parsed
        }

        var counter: UInt64 = 0
        if kind == .hotp {
            if let c = params["counter"] {
                guard let parsed = UInt64(c.trimmingCharacters(in: .whitespaces)) else { return nil }
                counter = parsed
            } else {
                counter = OTPConfig.defaultCounter
            }
        }

        if kind == .steam {
            digits = OTPConfig.steamDigits
            algorithm = .sha1
        }

        // Label: "Issuer:Account" or "Account", percent-encoded; the colon may itself be encoded.
        let label = String(labelText).removingPercentEncoding ?? String(labelText)
        var labelIssuer: String?
        var account: String?
        if let colon = label.firstIndex(of: ":") {
            labelIssuer = OTPConfig.nonEmpty(String(label[..<colon]))
            account = OTPConfig.nonEmpty(String(label[label.index(after: colon)...])
                .trimmingCharacters(in: .whitespaces))
        } else {
            account = OTPConfig.nonEmpty(label)
        }
        let issuer = OTPConfig.nonEmpty(params["issuer"] ?? "") ?? labelIssuer

        self.init(kind: kind, secret: secret, digits: digits, period: period, counter: counter,
                  algorithm: algorithm, issuer: issuer, account: account)
    }

    /// The configuration as an `otpauth://` URI. Steam is written as TOTP with `encoder=steam`.
    public var uri: String {
        let type = kind == .hotp ? "hotp" : "totp"
        var label = ""
        if let issuer { label = OTPConfig.percentEncode(issuer) + ":" }
        if let account { label += OTPConfig.percentEncode(account) }

        var items = ["secret=" + base32Secret]
        if let issuer { items.append("issuer=" + OTPConfig.percentEncode(issuer)) }
        items.append("algorithm=" + algorithm.rawValue)
        items.append("digits=\(kind == .steam ? OTPConfig.steamDigits : digits)")
        if kind == .hotp {
            items.append("counter=\(counter)")
        } else {
            items.append("period=\(period)")
        }
        if kind == .steam { items.append("encoder=steam") }
        return "otpauth://\(type)/\(label)?" + items.joined(separator: "&")
    }

    /// The secret as unpadded upper-case Base32.
    public var base32Secret: String { Base32.encode(secret) }

    // MARK: - Entry fields

    /// Reads OTP settings from entry fields. Priority: `otp` (otpauth URI, else KeeOtp parameters),
    /// KeePass `TimeOtp-*`, TrayTOTP `TOTP Seed` / `TOTP Settings`, KeePass `HmacOtp-*`.
    public init?(fields: [String: String]) {
        if let otp = fields["otp"]?.trimmingCharacters(in: .whitespacesAndNewlines), !otp.isEmpty {
            let lower = otp.lowercased()
            if lower.hasPrefix("otpauth://") || lower.hasPrefix("steam://") {
                if let config = OTPConfig(uri: otp) { self = config; return }
            } else if let config = OTPConfig(keeOtp: otp) {
                self = config
                return
            }
        }
        if let config = OTPConfig(keePassTimeFields: fields) { self = config; return }
        if let config = OTPConfig(trayTOTPFields: fields) { self = config; return }
        if let config = OTPConfig(keePassCounterFields: fields) { self = config; return }
        return nil
    }

    /// KeeOtp: `key=BASE32&type=totp|hotp&step=30&size=6&counter=N&otpHashMode=Sha1|Sha256|Sha512`.
    private init?(keeOtp text: String) {
        let params = OTPConfig.parseQuery(Substring(text))
        guard let key = params["key"], let secret = Base32.decode(key), !secret.isEmpty else { return nil }

        let kind: Kind
        switch params["type"]?.lowercased() ?? "totp" {
        case "totp": kind = .totp
        case "hotp": kind = .hotp
        default: return nil
        }

        var digits = OTPConfig.defaultDigits
        if let s = params["size"] {
            guard let v = Int(s), OTPConfig.validDigits.contains(v) else { return nil }
            digits = v
        }
        var period = OTPConfig.defaultPeriod
        if let s = params["step"] {
            guard let v = Int(s), v > 0 else { return nil }
            period = v
        }
        var algorithm = Algorithm.sha1
        if let s = params["otphashmode"] { algorithm = OTPConfig.parseAlgorithm(s) ?? .sha1 }
        var counter: UInt64 = 0
        if kind == .hotp {
            if let s = params["counter"] {
                guard let v = UInt64(s) else { return nil }
                counter = v
            } else {
                counter = OTPConfig.defaultCounter
            }
        }
        self.init(kind: kind, secret: secret, digits: digits, period: period, counter: counter, algorithm: algorithm)
    }

    /// KeePass 2.47+ `{TIMEOTP}` fields.
    private init?(keePassTimeFields fields: [String: String]) {
        guard let secret = OTPConfig.keePassSecret(prefix: "TimeOtp", fields: fields) else { return nil }
        var digits = OTPConfig.defaultDigits
        if let s = OTPConfig.trimmed(fields["TimeOtp-Length"]) {
            guard let v = Int(s), OTPConfig.validDigits.contains(v) else { return nil }
            digits = v
        }
        var period = OTPConfig.defaultPeriod
        if let s = OTPConfig.trimmed(fields["TimeOtp-Period"]) {
            guard let v = Int(s), v > 0 else { return nil }
            period = v
        }
        var algorithm = Algorithm.sha1
        if let s = OTPConfig.trimmed(fields["TimeOtp-Algorithm"]) { algorithm = OTPConfig.parseAlgorithm(s) ?? .sha1 }
        self.init(kind: .totp, secret: secret, digits: digits, period: period, algorithm: algorithm)
    }

    /// KeePass 2.47+ `{HMACOTP}` fields.
    private init?(keePassCounterFields fields: [String: String]) {
        guard let secret = OTPConfig.keePassSecret(prefix: "HmacOtp", fields: fields) else { return nil }
        var counter = OTPConfig.defaultCounter
        if let s = OTPConfig.trimmed(fields["HmacOtp-Counter"]) {
            guard let v = UInt64(s) else { return nil }
            counter = v
        }
        self.init(kind: .hotp, secret: secret, counter: counter)
    }

    /// TrayTOTP: `TOTP Seed` (Base32) and `TOTP Settings` = "period;digits" or "period;S" (Steam).
    private init?(trayTOTPFields fields: [String: String]) {
        guard let seed = OTPConfig.trimmed(fields["TOTP Seed"]),
              let secret = Base32.decode(seed), !secret.isEmpty else { return nil }
        var kind = Kind.totp
        var period = OTPConfig.defaultPeriod
        var digits = OTPConfig.defaultDigits
        if let settings = OTPConfig.trimmed(fields["TOTP Settings"]) {
            let parts = settings.split(separator: ";", omittingEmptySubsequences: false)
                .map { $0.trimmingCharacters(in: .whitespaces) }
            if let p = parts.first, !p.isEmpty {
                guard let v = Int(p), v > 0 else { return nil }
                period = v
            }
            if parts.count > 1, !parts[1].isEmpty {
                if parts[1].uppercased() == "S" {
                    kind = .steam
                    digits = OTPConfig.steamDigits
                } else {
                    guard let v = Int(parts[1]), OTPConfig.validDigits.contains(v) else { return nil }
                    digits = v
                }
            }
        }
        self.init(kind: kind, secret: secret, digits: digits, period: period)
    }

    // MARK: - Helpers

    /// KeePass secret fields: `<prefix>-Secret` (UTF-8 text), `-Hex`, `-Base32` or `-Base64`.
    private static func keePassSecret(prefix: String, fields: [String: String]) -> Data? {
        let data: Data?
        if let s = fields["\(prefix)-Secret"], !s.isEmpty {
            data = Data(s.utf8)
        } else if let s = trimmed(fields["\(prefix)-Secret-Hex"]) {
            data = Data(hexString: s)
        } else if let s = trimmed(fields["\(prefix)-Secret-Base32"]) {
            data = Base32.decode(s)
        } else if let s = trimmed(fields["\(prefix)-Secret-Base64"]) {
            data = Data(base64Encoded: s.filter { !$0.isWhitespace }, options: .ignoreUnknownCharacters)
        } else {
            data = nil
        }
        guard let data, !data.isEmpty else { return nil }
        return data
    }

    /// Accepts "SHA1", "SHA-256", "HMAC-SHA-512", "Sha256", ... (case-insensitive).
    private static func parseAlgorithm(_ text: String) -> Algorithm? {
        var s = text.uppercased().filter { $0 != "-" && $0 != "_" && $0 != " " }
        if s.hasPrefix("HMAC") { s.removeFirst(4) }
        return Algorithm(rawValue: s)
    }

    /// Splits `a=1&b=2`, percent-decoding names and values; names are lower-cased. Later duplicates do not override earlier ones.
    private static func parseQuery(_ query: Substring) -> [String: String] {
        var out: [String: String] = [:]
        for pair in query.split(separator: "&") {
            let name: Substring
            let value: Substring
            if let eq = pair.firstIndex(of: "=") {
                name = pair[..<eq]
                value = pair[pair.index(after: eq)...]
            } else {
                name = pair
                value = ""
            }
            let key = (String(name).removingPercentEncoding ?? String(name)).lowercased()
            if key.isEmpty || out[key] != nil { continue }
            out[key] = String(value).removingPercentEncoding ?? String(value)
        }
        return out
    }

    private static let unreserved: CharacterSet = {
        var set = CharacterSet()
        set.insert(charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~@")
        return set
    }()

    private static func percentEncode(_ s: String) -> String {
        s.addingPercentEncoding(withAllowedCharacters: unreserved) ?? s
    }

    private static func nonEmpty(_ s: String) -> String? { s.isEmpty ? nil : s }

    private static func trimmed(_ s: String?) -> String? {
        guard let t = s?.trimmingCharacters(in: .whitespacesAndNewlines), !t.isEmpty else { return nil }
        return t
    }
}

extension Entry {
    /// Replaces the entry's OTP settings: removes every OTP field of the supported formats, then stores
    /// `config` as an `otpauth://` URI in the protected `otp` field. `nil` only removes.
    public mutating func setOTP(_ config: OTPConfig?) {
        for key in OTPConfig.storageFieldKeys { fields.removeValue(forKey: key) }
        if let config {
            fields["otp"] = ProtectedString(value: config.uri, isProtected: true)
        }
    }
}
