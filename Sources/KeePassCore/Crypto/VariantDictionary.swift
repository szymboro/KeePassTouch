import Foundation

/// KDBX4 VariantDictionary (version 0x0100). Ordered.
public struct VariantDictionary: Sendable, Equatable {
    public enum Value: Sendable, Equatable {
        case uint32(UInt32), uint64(UInt64), bool(Bool), int32(Int32), int64(Int64), string(String), bytes(Data)

        var typeCode: UInt8 {
            switch self {
            case .uint32: return 0x04
            case .uint64: return 0x05
            case .bool: return 0x08
            case .int32: return 0x0C
            case .int64: return 0x0D
            case .string: return 0x18
            case .bytes: return 0x42
            }
        }
    }

    static let version: UInt16 = 0x0100
    static let criticalMask: UInt16 = 0xFF00

    public var items: [(String, Value)]

    public init() { items = [] }

    public subscript(key: String) -> Value? {
        get { items.first(where: { $0.0 == key })?.1 }
        set {
            if let idx = items.firstIndex(where: { $0.0 == key }) {
                if let v = newValue { items[idx].1 = v } else { items.remove(at: idx) }
            } else if let v = newValue {
                items.append((key, v))
            }
        }
    }

    public static func == (lhs: VariantDictionary, rhs: VariantDictionary) -> Bool {
        lhs.items.count == rhs.items.count && zip(lhs.items, rhs.items).allSatisfy { $0.0 == $1.0 && $0.1 == $1.1 }
    }

    /// Parses a serialized dictionary. Entries with unknown type codes (or with a wrong length for a
    /// fixed-size type) are skipped, so files from newer writers still open.
    public init(data: Data) throws {
        let b = [UInt8](data)
        var pos = 0
        func take(_ n: Int) throws -> ArraySlice<UInt8> {
            guard n >= 0, pos + n <= b.count else { throw CryptoError.kdfFailed("VariantDictionary truncated") }
            defer { pos += n }
            return b[pos..<(pos + n)]
        }
        func le<T: FixedWidthInteger>(_ s: ArraySlice<UInt8>, _: T.Type) -> T {
            var v: T = 0
            for (i, byte) in s.enumerated() { v |= T(truncatingIfNeeded: byte) << (8 * i) }
            return v
        }
        let ver = le(try take(2), UInt16.self)
        if ver & VariantDictionary.criticalMask > VariantDictionary.version & VariantDictionary.criticalMask {
            throw CryptoError.unsupported("VariantDictionary version \(String(ver, radix: 16))")
        }
        items = []
        while true {
            let type = try take(1).first!
            if type == 0 { break }
            let nameLen = le(try take(4), UInt32.self)
            guard nameLen <= Int32.max else { throw CryptoError.kdfFailed("VariantDictionary bad key length") }
            let name = String(decoding: try take(Int(nameLen)), as: UTF8.self)
            let valueLen = le(try take(4), UInt32.self)
            guard valueLen <= Int32.max else { throw CryptoError.kdfFailed("VariantDictionary bad value length") }
            let v = try take(Int(valueLen))
            let value: Value?
            switch type {
            case 0x04: value = v.count == 4 ? .uint32(le(v, UInt32.self)) : nil
            case 0x05: value = v.count == 8 ? .uint64(le(v, UInt64.self)) : nil
            case 0x08: value = v.count == 1 ? .bool(v.first! != 0) : nil
            case 0x0C: value = v.count == 4 ? .int32(le(v, Int32.self)) : nil
            case 0x0D: value = v.count == 8 ? .int64(le(v, Int64.self)) : nil
            case 0x18: value = .string(String(decoding: v, as: UTF8.self))
            case 0x42: value = .bytes(Data(v))
            default: value = nil
            }
            if let value { self[name] = value }
        }
    }

    public func serialized() -> Data {
        var out = [UInt8]()
        func put<T: FixedWidthInteger>(_ v: T) {
            for i in 0..<(T.bitWidth / 8) { out.append(UInt8(truncatingIfNeeded: v >> (8 * i))) }
        }
        put(VariantDictionary.version)
        for (name, value) in items {
            out.append(value.typeCode)
            let nameBytes = Array(name.utf8)
            put(UInt32(nameBytes.count))
            out += nameBytes
            let vb: [UInt8]
            switch value {
            case .uint32(let x): vb = withUnsafeBytes(of: x.littleEndian, Array.init)
            case .uint64(let x): vb = withUnsafeBytes(of: x.littleEndian, Array.init)
            case .bool(let x): vb = [x ? 1 : 0]
            case .int32(let x): vb = withUnsafeBytes(of: x.littleEndian, Array.init)
            case .int64(let x): vb = withUnsafeBytes(of: x.littleEndian, Array.init)
            case .string(let s): vb = Array(s.utf8)
            case .bytes(let d): vb = [UInt8](d)
            }
            put(UInt32(vb.count))
            out += vb
        }
        out.append(0)
        return Data(out)
    }
}
