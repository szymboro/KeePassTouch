import Foundation

/// Keystream generator protocol shared by ChaCha20 and Salsa20.
protocol KeystreamGenerator {
    /// Produces the next 64-byte block of keystream and advances the counter.
    mutating func nextBlock(_ out: UnsafeMutablePointer<UInt8>)
}

/// ChaCha20 per RFC 7539: 256-bit key, 96-bit nonce, 32-bit block counter.
struct ChaCha20: KeystreamGenerator {
    private var state: [UInt32]

    init(key: [UInt8], nonce: [UInt8], counter: UInt32 = 0) throws {
        guard key.count == 32 else { throw CryptoError.invalidKey }
        guard nonce.count == 12 else { throw CryptoError.invalidIV }
        var s = [UInt32](repeating: 0, count: 16)
        s[0] = 0x6170_7865; s[1] = 0x3320_646E; s[2] = 0x7962_2D32; s[3] = 0x6B20_6574
        key.withUnsafeBufferPointer { k in
            for i in 0..<8 { s[4 + i] = cryptoLoadLE32(k.baseAddress!, 4 * i) }
        }
        s[12] = counter
        nonce.withUnsafeBufferPointer { n in
            for i in 0..<3 { s[13 + i] = cryptoLoadLE32(n.baseAddress!, 4 * i) }
        }
        state = s
    }

    mutating func nextBlock(_ out: UnsafeMutablePointer<UInt8>) {
        state.withUnsafeBufferPointer { sp in
            let s = sp.baseAddress!
            var x0 = s[0], x1 = s[1], x2 = s[2], x3 = s[3], x4 = s[4], x5 = s[5], x6 = s[6], x7 = s[7]
            var x8 = s[8], x9 = s[9], x10 = s[10], x11 = s[11], x12 = s[12], x13 = s[13], x14 = s[14], x15 = s[15]
            @inline(__always) func qr(_ a: inout UInt32, _ b: inout UInt32, _ c: inout UInt32, _ d: inout UInt32) {
                a = a &+ b; d ^= a; d = cryptoRotl32(d, 16)
                c = c &+ d; b ^= c; b = cryptoRotl32(b, 12)
                a = a &+ b; d ^= a; d = cryptoRotl32(d, 8)
                c = c &+ d; b ^= c; b = cryptoRotl32(b, 7)
            }
            for _ in 0..<10 {
                qr(&x0, &x4, &x8, &x12); qr(&x1, &x5, &x9, &x13); qr(&x2, &x6, &x10, &x14); qr(&x3, &x7, &x11, &x15)
                qr(&x0, &x5, &x10, &x15); qr(&x1, &x6, &x11, &x12); qr(&x2, &x7, &x8, &x13); qr(&x3, &x4, &x9, &x14)
            }
            let r = [x0, x1, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x12, x13, x14, x15]
            for i in 0..<16 { cryptoStoreLE32(out, 4 * i, r[i] &+ s[i]) }
        }
        state[12] &+= 1
    }
}

/// Salsa20/20 with 256-bit key, 64-bit nonce and 64-bit block counter (as used by KDBX 3.x).
struct Salsa20: KeystreamGenerator {
    private var state: [UInt32]

    init(key: [UInt8], nonce: [UInt8]) throws {
        guard key.count == 32 else { throw CryptoError.invalidKey }
        guard nonce.count == 8 else { throw CryptoError.invalidIV }
        var s = [UInt32](repeating: 0, count: 16)
        key.withUnsafeBufferPointer { kp in
            let k = kp.baseAddress!
            s[1] = cryptoLoadLE32(k, 0); s[2] = cryptoLoadLE32(k, 4); s[3] = cryptoLoadLE32(k, 8); s[4] = cryptoLoadLE32(k, 12)
            s[11] = cryptoLoadLE32(k, 16); s[12] = cryptoLoadLE32(k, 20); s[13] = cryptoLoadLE32(k, 24); s[14] = cryptoLoadLE32(k, 28)
        }
        nonce.withUnsafeBufferPointer { np in
            s[6] = cryptoLoadLE32(np.baseAddress!, 0); s[7] = cryptoLoadLE32(np.baseAddress!, 4)
        }
        // "expand 32-byte k"
        s[0] = 0x6170_7865; s[5] = 0x3320_646E; s[10] = 0x7962_2D32; s[15] = 0x6B20_6574
        state = s
    }

    mutating func nextBlock(_ out: UnsafeMutablePointer<UInt8>) {
        var x = state
        @inline(__always) func qr(_ x: inout [UInt32], _ a: Int, _ b: Int, _ c: Int, _ d: Int) {
            x[b] ^= cryptoRotl32(x[a] &+ x[d], 7)
            x[c] ^= cryptoRotl32(x[b] &+ x[a], 9)
            x[d] ^= cryptoRotl32(x[c] &+ x[b], 13)
            x[a] ^= cryptoRotl32(x[d] &+ x[c], 18)
        }
        for _ in 0..<10 {
            qr(&x, 0, 4, 8, 12); qr(&x, 5, 9, 13, 1); qr(&x, 10, 14, 2, 6); qr(&x, 15, 3, 7, 11)
            qr(&x, 0, 1, 2, 3); qr(&x, 5, 6, 7, 4); qr(&x, 10, 11, 8, 9); qr(&x, 15, 12, 13, 14)
        }
        for i in 0..<16 { cryptoStoreLE32(out, 4 * i, x[i] &+ state[i]) }
        state[8] &+= 1
        if state[8] == 0 { state[9] &+= 1 }
    }
}

/// Wraps a keystream generator, XORing data with consecutive keystream bytes across calls.
struct KeystreamXOR<G: KeystreamGenerator> {
    var gen: G
    private var block = [UInt8](repeating: 0, count: 64)
    private var pos = 64

    init(_ gen: G) { self.gen = gen }

    mutating func process(_ input: [UInt8]) -> [UInt8] {
        var out = input
        let n = out.count
        out.withUnsafeMutableBufferPointer { op in
            block.withUnsafeMutableBufferPointer { bp in
                let o = op.baseAddress, b = bp.baseAddress!
                var i = 0
                while i < n {
                    if pos == 64 {
                        gen.nextBlock(b)
                        pos = 0
                    }
                    let take = min(64 - pos, n - i)
                    for j in 0..<take { o![i + j] ^= b[pos + j] }
                    pos += take
                    i += take
                }
            }
        }
        return out
    }
}
