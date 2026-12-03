import Foundation
import Crypto

public enum CryptoError: Error {
    case invalidKey, invalidIV, invalidPadding, kdfFailed(String), unsupported(String)
}

/// Thin wrappers over swift-crypto hashes.
public enum Hash {
    public static func sha256(_ d: Data) -> Data {
        Data(SHA256.hash(data: d))
    }

    public static func sha512(_ d: Data) -> Data {
        Data(SHA512.hash(data: d))
    }

    public static func hmacSHA256(key: Data, data: Data) -> Data {
        Data(HMAC<SHA256>.authenticationCode(for: data, using: SymmetricKey(data: key)))
    }
}

public enum Random {
    /// Cryptographically secure random bytes (SystemRandomNumberGenerator).
    public static func bytes(_ n: Int) -> Data {
        guard n > 0 else { return Data() }
        var rng = SystemRandomNumberGenerator()
        var out = [UInt8](repeating: 0, count: n)
        var i = 0
        while i < n {
            var r = rng.next() as UInt64
            let take = min(8, n - i)
            for j in 0..<take {
                out[i + j] = UInt8(truncatingIfNeeded: r)
                r >>= 8
            }
            i += take
        }
        return Data(out)
    }
}

/// Constant-time equality (time depends only on lengths).
public func constantTimeEquals(_ a: Data, _ b: Data) -> Bool {
    guard a.count == b.count else { return false }
    var diff: UInt8 = 0
    for (x, y) in zip(a, b) { diff |= x ^ y }
    return diff == 0
}

// MARK: - internal helpers (prefixed to avoid clashes with other KeePassCore files)

@inline(__always) func cryptoRotl32(_ x: UInt32, _ n: UInt32) -> UInt32 { (x << n) | (x >> (32 - n)) }
@inline(__always) func cryptoRotr32(_ x: UInt32, _ n: UInt32) -> UInt32 { (x >> n) | (x << (32 - n)) }

@inline(__always) func cryptoLoadLE32(_ p: UnsafePointer<UInt8>, _ o: Int) -> UInt32 {
    UInt32(p[o]) | UInt32(p[o + 1]) << 8 | UInt32(p[o + 2]) << 16 | UInt32(p[o + 3]) << 24
}

@inline(__always) func cryptoStoreLE32(_ p: UnsafeMutablePointer<UInt8>, _ o: Int, _ v: UInt32) {
    p[o] = UInt8(truncatingIfNeeded: v)
    p[o + 1] = UInt8(truncatingIfNeeded: v >> 8)
    p[o + 2] = UInt8(truncatingIfNeeded: v >> 16)
    p[o + 3] = UInt8(truncatingIfNeeded: v >> 24)
}

func cryptoUUID(_ d: Data) -> UUID? {
    guard d.count == 16 else { return nil }
    let b = [UInt8](d)
    return UUID(uuid: (b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
                       b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]))
}

func cryptoUUIDBytes(_ u: UUID) -> Data {
    withUnsafeBytes(of: u.uuid) { Data($0) }
}

/// PKCS#7 pad to a 16-byte block size.
func cryptoPKCS7Pad(_ data: [UInt8], blockSize: Int = 16) -> [UInt8] {
    let pad = blockSize - data.count % blockSize
    return data + [UInt8](repeating: UInt8(pad), count: pad)
}

func cryptoPKCS7Unpad(_ data: [UInt8], blockSize: Int = 16) throws -> [UInt8] {
    guard !data.isEmpty, data.count % blockSize == 0, let last = data.last else { throw CryptoError.invalidPadding }
    let pad = Int(last)
    guard pad >= 1, pad <= blockSize else { throw CryptoError.invalidPadding }
    var bad: UInt8 = 0
    for i in (data.count - pad)..<data.count { bad |= data[i] ^ last }
    guard bad == 0 else { throw CryptoError.invalidPadding }
    return Array(data[0..<(data.count - pad)])
}
