import Foundation
import Crypto

/// One-time password configuration (port of KeePassDX OtpElement / OtpEntryFields / TokenCalculator).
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
    public static let defaultCounter: UInt64 = 1  // KeePassDX HOTP_INITIAL_COUNTER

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

    // MARK: - URI parsing

    /// Parses `otpauth://totp|hotp|steam/label?secret=BASE32&...` and `steam://SECRET`.
    public init?(uri rawURI: String) {
        let uri = rawURI.trimmingCharacters(in: .whitespacesAndNewlines)
        let lower = uri.lowercased()

        if lower.hasPrefix("steam://") {
            let secretPart = String(uri.dropFirst("steam://".count))
            guard let s = Base32.decode(secretPart), !s.isEmpty else { return nil }
            self.init(kind: .steam, secret: s, digits: OTPConfig.steamDigits)
            return
        }
        guard lower.hasPrefix("otpauth://") else { return nil }
        let rest = uri.dropFirst("otpauth://".count)
        guard let slashOrQ = rest.firstIndex(where: { $0 == "/" || $0 == "?" }) else { return nil }
        let authority = rest[rest.startIndex..<slashOrQ].lowercased()
        var kind: Kind
        switch authority {
        case "totp": kind = .totp
        case "hotp": kind = .hotp
        case "steam": kind = .steam
        default: return nil
        }
        let afterAuthority = rest[slashOrQ...]
        let pathPart: Substring
        let queryPart: Substring
        if let q = afterAuthority.firstIndex(of: "?") {
            pathPart = afterAuthority[afterAuthority.startIndex..<q]
            var qp = afterAuthority[afterAuthority.index(after: q)...]
            if let hash = qp.firstIndex(of: "#") { qp = qp[qp.startIndex..<hash] }
            queryPart = qp
        } else {
            return nil // secret is required
        }

        var params: [String: String] = [:]
        for pair in queryPart.split(separator: "&") {
            let kv = pair.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
            guard let k = kv.first else { continue }
            let key = OTPConfig.percentDecode(String(k)).lowercased()
            let value = kv.count > 1 ? OTPConfig.percentDecode(String(kv[1])) : ""
            if params[key] == nil { params[key] = value }
        }
        guard let secretString = params["secret"], let secret = Base32.decode(secretString), !secret.isEmpty else {
            return nil
        }

        var label = OTPConfig.percentDecode(String(pathPart.drop(while: { $0 == "/" })))
            .trimmingCharacters(in: .whitespaces)
        label = label.replacingOccurrences(of: "\n", with: "").replacingOccurrences(of: "\r", with: "")
        var issuer: String?
        var account: String?
        if !label.isEmpty {
            if let colon = label.firstIndex(of: ":") {
                issuer = String(label[label.startIndex..<colon])
                account = String(label[label.index(after: colon)...]).trimmingCharacters(in: .whitespaces)
            } else {
                account = label
            }
        }
        if let i = params["issuer"], !i.isEmpty { issuer = i }

        if let enc = params["encoder"]?.lowercased(), enc == "steam" || enc == "s" { kind = .steam }

        var digits = kind == .steam ? OTPConfig.steamDigits : OTPConfig.defaultDigits
        if let d = params["digits"].flatMap({ Int($0) }), (1...10).contains(d) { digits = d }
        var period = OTPConfig.defaultPeriod
        if let p = params["period"].flatMap({ Int($0) }), p > 0 { period = p }
        var counter = kind == .hotp ? OTPConfig.defaultCounter : 0
        if let c = params["counter"].flatMap({ UInt64($0) }) { counter = c }
        var algorithm = Algorithm.sha1
        if let a = params["algorithm"] { algorithm = OTPConfig.algorithm(from: a) }
        if kind == .steam { algorithm = .sha1 }

        self.init(kind: kind, secret: secret, digits: digits, period: period, counter: counter,
                  algorithm: algorithm, issuer: issuer, account: account)
    }

    /// Parses OTP settings from entry fields, in KeePassDX priority order:
    /// "otp" URI (KeePassXC/KeePassDX), KeePass 2.47+ TimeOtp-*, KeeOtp key=value "otp",
    /// "TOTP Seed"/"TOTP Settings" (TrayTOTP plugin), KeePass HmacOtp-*.
    public init?(fields: [String: String]) {
        if let otp = fields["otp"], !otp.isEmpty {
            let compact = otp.filter { !$0.isWhitespace }
            if let c = OTPConfig(uri: compact) { self = c; return }
        }
        if let c = OTPConfig.parseTimeOtp(fields) { self = c; return }
        if let otp = fields["otp"], let c = OTPConfig.parseKeyValues(otp) { self = c; return }
        if let c = OTPConfig.parsePluginFields(fields) { self = c; return }
        if let c = OTPConfig.parseHmacOtp(fields) { self = c; return }
        return nil
    }

    private static func secret(_ fields: [String: String], prefix: String) -> Data? {
        if let s = fields["\(prefix)-Secret"] { return Data(s.utf8) }
        if let s = fields["\(prefix)-Secret-Hex"] { return Data(hexString: s) }
        if let s = fields["\(prefix)-Secret-Base32"] { return Base32.decode(s) }
        if let s = fields["\(prefix)-Secret-Base64"] {
            return Data(base64Encoded: s.trimmingCharacters(in: .whitespacesAndNewlines), options: .ignoreUnknownCharacters)
        }
        return nil
    }

    private static func parseTimeOtp(_ fields: [String: String]) -> OTPConfig? {
        guard let s = secret(fields, prefix: "TimeOtp"), !s.isEmpty else { return nil }
        var c = OTPConfig(kind: .totp, secret: s)
        if let l = fields["TimeOtp-Length"].flatMap({ Int($0.trimmingCharacters(in: .whitespaces)) }) { c.digits = l }
        if let p = fields["TimeOtp-Period"].flatMap({ Int($0.trimmingCharacters(in: .whitespaces)) }), p > 0 { c.period = p }
        if let a = fields["TimeOtp-Algorithm"] {
            switch a.uppercased().trimmingCharacters(in: .whitespaces) {
            case "HMAC-SHA-256": c.algorithm = .sha256
            case "HMAC-SHA-512": c.algorithm = .sha512
            default: c.algorithm = .sha1
            }
        }
        return c
    }

    private static func parseHmacOtp(_ fields: [String: String]) -> OTPConfig? {
        guard let s = secret(fields, prefix: "HmacOtp"), !s.isEmpty else { return nil }
        var c = OTPConfig(kind: .hotp, secret: s, counter: defaultCounter)
        if let n = fields["HmacOtp-Counter"].flatMap({ UInt64($0.trimmingCharacters(in: .whitespaces)) }) { c.counter = n }
        return c
    }

    /// KeeOtp / old KeePassXC: `key=BASE32&size=6&step=30`.
    private static func parseKeyValues(_ s: String) -> OTPConfig? {
        guard s.contains("=") else { return nil }
        var q: [String: String] = [:]
        for pair in s.split(separator: "&") {
            let kv = pair.split(separator: "=", maxSplits: 1)
            guard kv.count == 2 else { return nil }
            q[kv[0].lowercased()] = String(kv[1])
        }
        guard let key = q["key"], let secret = Base32.decode(key), !secret.isEmpty else { return nil }
        var c = OTPConfig(kind: .totp, secret: secret)
        c.digits = q["size"].flatMap { Int($0) } ?? defaultDigits
        c.period = q["step"].flatMap { Int($0) } ?? defaultPeriod
        return c
    }

    /// TrayTOTP plugin: "TOTP Seed" + "TOTP Settings" = "30;6" or "30;S".
    private static func parsePluginFields(_ fields: [String: String]) -> OTPConfig? {
        guard let seed = fields["TOTP Seed"], let secret = Base32.decode(seed), !secret.isEmpty else { return nil }
        var c = OTPConfig(kind: .totp, secret: secret)
        if let settings = fields["TOTP Settings"] {
            let parts = settings.split(separator: ";")
            guard parts.count == 2, let p = Int(parts[0]) else { return nil }
            c.period = p
            if let d = Int(parts[1]) {
                c.digits = d
            } else if parts[1].lowercased() == "s" {
                c.kind = .steam
                c.digits = steamDigits
            } else {
                return nil
            }
        }
        return c
    }

    static func algorithm(from s: String) -> Algorithm {
        let cleaned = s.uppercased().filter { $0.isLetter || $0.isNumber }
        return Algorithm(rawValue: cleaned) ?? .sha1
    }

    private static func percentDecode(_ s: String) -> String {
        s.replacingOccurrences(of: "+", with: "%20").removingPercentEncoding ?? s
    }

    // MARK: - Codes

    private static let steamChars = Array("23456789BCDFGHJKMNPQRTVWXY")

    /// Current code. HOTP uses `counter`; TOTP/Steam use `date`.
    public func code(at date: Date) -> String {
        let movingFactor: UInt64
        switch kind {
        case .hotp: movingFactor = counter
        case .totp, .steam:
            let p = UInt64(max(period, 1))
            let t = date.timeIntervalSince1970
            movingFactor = t <= 0 ? 0 : UInt64(t) / p
        }
        var full = OTPConfig.truncatedHash(secret: secret, counter: movingFactor, algorithm: algorithm)
        if kind == .steam {
            var out = ""
            for _ in 0..<max(digits, 1) {
                out.append(OTPConfig.steamChars[Int(full % UInt32(OTPConfig.steamChars.count))])
                full /= UInt32(OTPConfig.steamChars.count)
            }
            return out
        }
        let d = min(max(digits, 1), 10)
        var mod: UInt64 = 1
        for _ in 0..<d { mod *= 10 }
        let value = UInt64(full) % mod
        var s = String(value)
        while s.count < d { s = "0" + s }
        return s
    }

    /// Seconds until the current TOTP code changes (period for HOTP).
    public func remainingSeconds(at date: Date) -> Int {
        let p = max(period, 1)
        guard kind != .hotp else { return p }
        let t = Int(date.timeIntervalSince1970.rounded(.down))
        return p - (((t % p) + p) % p)
    }

    static func truncatedHash(secret: Data, counter: UInt64, algorithm: Algorithm) -> UInt32 {
        var c = counter.bigEndian
        let msg = withUnsafeBytes(of: &c) { Data($0) }
        let key = SymmetricKey(data: secret)
        let mac: [UInt8]
        switch algorithm {
        case .sha1: mac = Array(HMAC<Insecure.SHA1>.authenticationCode(for: msg, using: key))
        case .sha256: mac = Array(HMAC<SHA256>.authenticationCode(for: msg, using: key))
        case .sha512: mac = Array(HMAC<SHA512>.authenticationCode(for: msg, using: key))
        }
        let offset = Int(mac[mac.count - 1] & 0x0F)
        return (UInt32(mac[offset] & 0x7F) << 24) | (UInt32(mac[offset + 1]) << 16)
            | (UInt32(mac[offset + 2]) << 8) | UInt32(mac[offset + 3])
    }

    // MARK: - Serialisation

    /// `otpauth://` URI (KeePassDX format: steam uses `encoder=steam` on a totp URI).
    public var uri: String {
        func enc(_ s: String) -> String {
            var allowed = CharacterSet.alphanumerics
            allowed.insert(charactersIn: "-._~")
            return s.addingPercentEncoding(withAllowedCharacters: allowed) ?? s
        }
        let authority = kind == .hotp ? "hotp" : "totp"
        var label = ""
        if let i = issuer, !i.isEmpty { label = enc(i) + ":" }
        label += enc(account ?? "")
        var s = "otpauth://\(authority)/\(label)?secret=\(Base32.encode(secret))"
        if kind == .hotp {
            s += "&counter=\(counter)"
        } else {
            s += "&period=\(period)"
        }
        s += "&digits=\(digits)"
        if let i = issuer, !i.isEmpty { s += "&issuer=\(enc(i))" }
        if kind == .steam {
            s += "&encoder=steam"
        } else {
            s += "&algorithm=\(algorithm.rawValue)"
        }
        return s
    }

    /// Base32 representation of the secret (convenience for UI).
    public var base32Secret: String { Base32.encode(secret) }
}

extension Entry {
    /// Stores `config` in the "otp" field (protected), KeePassXC/KeePassDX style; nil removes OTP fields.
    public mutating func setOTP(_ config: OTPConfig?) {
        for k in ["otp", "TimeOtp-Secret", "TimeOtp-Secret-Hex", "TimeOtp-Secret-Base32", "TimeOtp-Secret-Base64",
                  "TimeOtp-Length", "TimeOtp-Period", "TimeOtp-Algorithm", "TOTP Seed", "TOTP Settings",
                  "HmacOtp-Secret", "HmacOtp-Secret-Hex", "HmacOtp-Secret-Base32", "HmacOtp-Secret-Base64",
                  "HmacOtp-Counter"] {
            fields[k] = nil
        }
        if let config { fields["otp"] = ProtectedString(value: config.uri, isProtected: true) }
    }
}
