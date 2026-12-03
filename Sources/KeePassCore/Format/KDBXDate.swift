import Foundation

/// Date encoding used in KDBX XML.
/// KDBX 4: base64 of Int64 LE seconds since 0001-01-01T00:00:00Z.
/// KDBX 3.x: ISO 8601 `yyyy-MM-ddTHH:mm:ssZ`.
enum KDBXDate {
    /// Seconds between 0001-01-01 and 1970-01-01.
    static let epochOffset: Int64 = 62_135_596_800

    static func encode(_ date: Date, v4: Bool) -> String {
        if v4 {
            let secs = Int64(date.timeIntervalSince1970.rounded(.down)) + epochOffset
            return Data.le(secs).base64EncodedString()
        }
        return iso8601(date)
    }

    static func decode(_ string: String) -> Date? {
        let s = string.trimmingCharacters(in: .whitespacesAndNewlines)
        if s.isEmpty { return nil }
        if !s.contains("-") && !s.contains(":"), let d = Data(base64Encoded: s), d.count == 8,
           let secs = d.readLE(Int64.self) {
            return Date(timeIntervalSince1970: TimeInterval(secs - epochOffset))
        }
        return parseISO8601(s)
    }

    // MARK: ISO 8601 (manual, fast, UTC)

    static func iso8601(_ date: Date) -> String {
        let secs = Int64(date.timeIntervalSince1970.rounded(.down))
        let days = secs >= 0 ? secs / 86400 : (secs - 86399) / 86400
        let rem = secs - days * 86400
        let (y, m, d) = civilFromDays(days)
        let hh = rem / 3600, mm = (rem % 3600) / 60, ss = rem % 60
        func p2(_ v: Int64) -> String { v < 10 ? "0\(v)" : "\(v)" }
        var ys = String(y)
        while ys.count < 4 { ys = "0" + ys }
        return "\(ys)-\(p2(m))-\(p2(d))T\(p2(hh)):\(p2(mm)):\(p2(ss))Z"
    }

    static func parseISO8601(_ s: String) -> Date? {
        let u = Array(s.utf8)
        func num(_ from: Int, _ len: Int) -> Int64? {
            guard from + len <= u.count else { return nil }
            var v: Int64 = 0
            for i in from..<(from + len) {
                let c = u[i]
                guard c >= 48 && c <= 57 else { return nil }
                v = v * 10 + Int64(c - 48)
            }
            return v
        }
        guard u.count >= 19, let y = num(0, 4), let mo = num(5, 2), let d = num(8, 2),
              let h = num(11, 2), let mi = num(14, 2), let se = num(17, 2) else {
            // Fallback to Foundation for unusual forms.
            let f = ISO8601DateFormatter()
            if let date = f.date(from: s) { return date }
            f.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
            return f.date(from: s)
        }
        var secs = daysFromCivil(y, mo, d) * 86400 + h * 3600 + mi * 60 + se
        // Optional fraction and zone offset.
        var i = 19
        if i < u.count && u[i] == UInt8(ascii: ".") {
            i += 1
            while i < u.count && u[i] >= 48 && u[i] <= 57 { i += 1 }
        }
        if i < u.count && (u[i] == UInt8(ascii: "+") || u[i] == UInt8(ascii: "-")) {
            let sign: Int64 = u[i] == UInt8(ascii: "+") ? 1 : -1
            if let oh = num(i + 1, 2) {
                let om = num(i + 4, 2) ?? num(i + 3, 2) ?? 0
                secs -= sign * (oh * 3600 + om * 60)
            }
        }
        return Date(timeIntervalSince1970: TimeInterval(secs))
    }

    // Howard Hinnant's civil date algorithms.
    static func daysFromCivil(_ y0: Int64, _ m: Int64, _ d: Int64) -> Int64 {
        let y = m <= 2 ? y0 - 1 : y0
        let era = (y >= 0 ? y : y - 399) / 400
        let yoe = y - era * 400
        let mp = (m + 9) % 12
        let doy = (153 * mp + 2) / 5 + d - 1
        let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy
        return era * 146097 + doe - 719468
    }

    static func civilFromDays(_ z0: Int64) -> (Int64, Int64, Int64) {
        let z = z0 + 719468
        let era = (z >= 0 ? z : z - 146096) / 146097
        let doe = z - era * 146097
        let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365
        let y = yoe + era * 400
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100)
        let mp = (5 * doy + 2) / 153
        let d = doy - (153 * mp + 2) / 5 + 1
        let m = mp < 10 ? mp + 3 : mp - 9
        return (m <= 2 ? y + 1 : y, m, d)
    }
}
