import Foundation

/// Sequential little-endian reader over a `Data` buffer.
struct ByteReader {
    let data: Data
    private(set) var offset: Int

    init(_ data: Data) {
        // Normalise indices so offset arithmetic is zero based.
        self.data = data.startIndex == 0 ? data : Data(data)
        self.offset = 0
    }

    var remaining: Int { data.count - offset }
    var isAtEnd: Bool { offset >= data.count }

    mutating func readBytes(_ n: Int) throws -> Data {
        guard n >= 0, remaining >= n else { throw DatabaseError.corruptData("Unexpected end of data") }
        let out = data.subdata(in: offset..<(offset + n))
        offset += n
        return out
    }

    mutating func readUInt8() throws -> UInt8 {
        guard remaining >= 1 else { throw DatabaseError.corruptData("Unexpected end of data") }
        let v = data[offset]
        offset += 1
        return v
    }

    mutating func readUInt16() throws -> UInt16 {
        let b = try readBytes(2)
        return b.withUnsafeBytes { UInt16(littleEndian: $0.loadUnaligned(as: UInt16.self)) }
    }

    mutating func readUInt32() throws -> UInt32 {
        let b = try readBytes(4)
        return b.withUnsafeBytes { UInt32(littleEndian: $0.loadUnaligned(as: UInt32.self)) }
    }

    mutating func readUInt64() throws -> UInt64 {
        let b = try readBytes(8)
        return b.withUnsafeBytes { UInt64(littleEndian: $0.loadUnaligned(as: UInt64.self)) }
    }

    mutating func readInt32() throws -> Int32 { Int32(bitPattern: try readUInt32()) }

    mutating func readRest() -> Data {
        let out = data.subdata(in: offset..<data.count)
        offset = data.count
        return out
    }
}

extension Data {
    mutating func appendLE<T: FixedWidthInteger>(_ value: T) {
        var v = value.littleEndian
        Swift.withUnsafeBytes(of: &v) { append(contentsOf: $0) }
    }

    static func le<T: FixedWidthInteger>(_ value: T) -> Data {
        var d = Data()
        d.appendLE(value)
        return d
    }

    func readLE<T: FixedWidthInteger>(_: T.Type, at offset: Int = 0) -> T? {
        let size = MemoryLayout<T>.size
        guard count >= offset + size else { return nil }
        let start = startIndex + offset
        return self[start..<(start + size)].withUnsafeBytes { T(littleEndian: $0.loadUnaligned(as: T.self)) }
    }

    var hexString: String {
        let digits = Array("0123456789abcdef".utf8)
        var out = [UInt8]()
        out.reserveCapacity(count * 2)
        for b in self {
            out.append(digits[Int(b >> 4)])
            out.append(digits[Int(b & 0x0F)])
        }
        return String(decoding: out, as: UTF8.self)
    }

    /// Parses hex, ignoring whitespace. Returns nil on invalid characters or odd length.
    init?(hexString: String) {
        var bytes = [UInt8]()
        bytes.reserveCapacity(hexString.utf8.count / 2)
        var high: UInt8?
        for c in hexString.utf8 {
            let v: UInt8
            switch c {
            case UInt8(ascii: "0")...UInt8(ascii: "9"): v = c - UInt8(ascii: "0")
            case UInt8(ascii: "a")...UInt8(ascii: "f"): v = c - UInt8(ascii: "a") + 10
            case UInt8(ascii: "A")...UInt8(ascii: "F"): v = c - UInt8(ascii: "A") + 10
            case UInt8(ascii: " "), UInt8(ascii: "\n"), UInt8(ascii: "\r"), UInt8(ascii: "\t"): continue
            default: return nil
            }
            if let h = high {
                bytes.append(h << 4 | v)
                high = nil
            } else {
                high = v
            }
        }
        if high != nil { return nil }
        self.init(bytes)
    }

    /// Constant-time comparison.
    func constantTimeEquals(_ other: Data) -> Bool {
        guard count == other.count else { return false }
        var diff: UInt8 = 0
        for (a, b) in zip(self, other) { diff |= a ^ b }
        return diff == 0
    }
}

extension UUID {
    /// 16 raw bytes (big-endian / RFC 4122 order, as stored in KDBX).
    var rawData: Data {
        let u = uuid
        return Data([u.0, u.1, u.2, u.3, u.4, u.5, u.6, u.7, u.8, u.9, u.10, u.11, u.12, u.13, u.14, u.15])
    }

    init?(rawData d: Data) {
        guard d.count == 16 else { return nil }
        let b = [UInt8](d)
        self.init(uuid: (b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
                         b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]))
    }

    static let zero = UUID(uuid: (0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0))
}

/// RFC 4648 Base32.
enum Base32 {
    private static let alphabet = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".utf8)

    /// Decodes Base32, case-insensitive, ignoring spaces, dashes and `=` padding.
    static func decode(_ string: String) -> Data? {
        var buffer: UInt64 = 0
        var bits = 0
        var out = [UInt8]()
        for c in string.utf8 {
            let v: UInt8
            switch c {
            case UInt8(ascii: "A")...UInt8(ascii: "Z"): v = c - UInt8(ascii: "A")
            case UInt8(ascii: "a")...UInt8(ascii: "z"): v = c - UInt8(ascii: "a")
            case UInt8(ascii: "2")...UInt8(ascii: "7"): v = c - UInt8(ascii: "2") + 26
            case UInt8(ascii: "="), UInt8(ascii: " "), UInt8(ascii: "-"), UInt8(ascii: "\t"),
                 UInt8(ascii: "\n"), UInt8(ascii: "\r"): continue
            default: return nil
            }
            buffer = (buffer << 5) | UInt64(v)
            bits += 5
            if bits >= 8 {
                bits -= 8
                out.append(UInt8((buffer >> UInt64(bits)) & 0xFF))
            }
        }
        return Data(out)
    }

    static func encode(_ data: Data, padding: Bool = false) -> String {
        var out = [UInt8]()
        var buffer: UInt32 = 0
        var bits = 0
        for b in data {
            buffer = (buffer << 8) | UInt32(b)
            bits += 8
            while bits >= 5 {
                bits -= 5
                out.append(alphabet[Int((buffer >> UInt32(bits)) & 0x1F)])
            }
        }
        if bits > 0 {
            out.append(alphabet[Int((buffer << UInt32(5 - bits)) & 0x1F)])
        }
        if padding {
            while out.count % 8 != 0 { out.append(UInt8(ascii: "=")) }
        }
        return String(decoding: out, as: UTF8.self)
    }
}
