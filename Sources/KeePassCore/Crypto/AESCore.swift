import Foundation

/// Table-based pure-Swift AES (encryption direction only), used for the AES-KDF hot loop where
/// millions of single-block ECB encryptions under one key are needed. Bulk CBC encryption uses
/// swift-crypto (`AES._CBC`) instead.
final class AESTables: @unchecked Sendable {
    static let shared = AESTables()

    /// te[0..<1024]: Te0..Te3 (256 each). sbox[0..<256].
    let te: UnsafeMutablePointer<UInt32>
    let sbox: UnsafeMutablePointer<UInt8>

    private init() {
        te = .allocate(capacity: 1024)
        sbox = .allocate(capacity: 256)
        func mul(_ a: UInt8, _ b: UInt8) -> UInt8 {
            var a = a, b = b, r: UInt8 = 0
            while b != 0 {
                if b & 1 != 0 { r ^= a }
                let hi = a & 0x80
                a <<= 1
                if hi != 0 { a ^= 0x1B }
                b >>= 1
            }
            return r
        }
        func rotl8(_ x: UInt8, _ n: UInt8) -> UInt8 { (x << n) | (x >> (8 - n)) }
        for x in 0..<256 {
            var inv: UInt8 = 0
            if x != 0 {
                for y in 1..<256 where mul(UInt8(x), UInt8(y)) == 1 { inv = UInt8(y); break }
            }
            sbox[x] = inv ^ rotl8(inv, 1) ^ rotl8(inv, 2) ^ rotl8(inv, 3) ^ rotl8(inv, 4) ^ 0x63
        }
        for x in 0..<256 {
            let s = sbox[x]
            let w = UInt32(mul(s, 2)) << 24 | UInt32(s) << 16 | UInt32(s) << 8 | UInt32(mul(s, 3))
            te[x] = w
            te[256 + x] = cryptoRotr32(w, 8)
            te[512 + x] = cryptoRotr32(w, 16)
            te[768 + x] = cryptoRotr32(w, 24)
        }
    }
}

/// AES encryptor with expanded key (128/192/256-bit keys).
final class AESEncryptor {
    let rounds: Int
    private let rk: UnsafeMutablePointer<UInt32>
    private let tables = AESTables.shared

    init(key: [UInt8]) throws {
        let nk = key.count / 4
        guard [16, 24, 32].contains(key.count) else { throw CryptoError.invalidKey }
        rounds = nk + 6
        let total = 4 * (rounds + 1)
        rk = .allocate(capacity: total)
        let sbox = tables.sbox
        for i in 0..<nk {
            rk[i] = UInt32(key[4 * i]) << 24 | UInt32(key[4 * i + 1]) << 16 | UInt32(key[4 * i + 2]) << 8 | UInt32(key[4 * i + 3])
        }
        func subWord(_ w: UInt32) -> UInt32 {
            UInt32(sbox[Int(w >> 24)]) << 24 | UInt32(sbox[Int((w >> 16) & 0xFF)]) << 16
                | UInt32(sbox[Int((w >> 8) & 0xFF)]) << 8 | UInt32(sbox[Int(w & 0xFF)])
        }
        var rcon: UInt32 = 0x01
        for i in nk..<total {
            var t = rk[i - 1]
            if i % nk == 0 {
                t = subWord(cryptoRotl32(t, 8)) ^ (rcon << 24)
                rcon = (rcon << 1) ^ ((rcon & 0x80) != 0 ? 0x1B : 0)
                rcon &= 0xFF
            } else if nk > 6 && i % nk == 4 {
                t = subWord(t)
            }
            rk[i] = rk[i - nk] ^ t
        }
    }

    deinit {
        rk.deinitialize(count: 4 * (rounds + 1))
        rk.deallocate()
    }

    /// Encrypts `count` times in place (ECB, single block).
    @inline(__always)
    func encryptBlock(_ b: UnsafeMutablePointer<UInt8>, times count: UInt64 = 1) {
        let te = tables.te, sb = tables.sbox, rk = self.rk, nr = rounds
        @inline(__always) func be(_ o: Int) -> UInt32 {
            UInt32(b[o]) << 24 | UInt32(b[o + 1]) << 16 | UInt32(b[o + 2]) << 8 | UInt32(b[o + 3])
        }
        var s0 = be(0), s1 = be(4), s2 = be(8), s3 = be(12)
        var n: UInt64 = 0
        while n < count {
            s0 ^= rk[0]; s1 ^= rk[1]; s2 ^= rk[2]; s3 ^= rk[3]
            var k = 4
            for _ in 1..<nr {
                let t0 = te[Int(s0 >> 24)] ^ te[256 + Int((s1 >> 16) & 0xFF)] ^ te[512 + Int((s2 >> 8) & 0xFF)] ^ te[768 + Int(s3 & 0xFF)] ^ rk[k]
                let t1 = te[Int(s1 >> 24)] ^ te[256 + Int((s2 >> 16) & 0xFF)] ^ te[512 + Int((s3 >> 8) & 0xFF)] ^ te[768 + Int(s0 & 0xFF)] ^ rk[k + 1]
                let t2 = te[Int(s2 >> 24)] ^ te[256 + Int((s3 >> 16) & 0xFF)] ^ te[512 + Int((s0 >> 8) & 0xFF)] ^ te[768 + Int(s1 & 0xFF)] ^ rk[k + 2]
                let t3 = te[Int(s3 >> 24)] ^ te[256 + Int((s0 >> 16) & 0xFF)] ^ te[512 + Int((s1 >> 8) & 0xFF)] ^ te[768 + Int(s2 & 0xFF)] ^ rk[k + 3]
                s0 = t0; s1 = t1; s2 = t2; s3 = t3
                k += 4
            }
            @inline(__always) func last(_ a: UInt32, _ b: UInt32, _ c: UInt32, _ d: UInt32, _ r: UInt32) -> UInt32 {
                (UInt32(sb[Int(a >> 24)]) << 24 | UInt32(sb[Int((b >> 16) & 0xFF)]) << 16
                    | UInt32(sb[Int((c >> 8) & 0xFF)]) << 8 | UInt32(sb[Int(d & 0xFF)])) ^ r
            }
            let u0 = last(s0, s1, s2, s3, rk[k])
            let u1 = last(s1, s2, s3, s0, rk[k + 1])
            let u2 = last(s2, s3, s0, s1, rk[k + 2])
            let u3 = last(s3, s0, s1, s2, rk[k + 3])
            s0 = u0; s1 = u1; s2 = u2; s3 = u3
            n &+= 1
        }
        @inline(__always) func put(_ o: Int, _ v: UInt32) {
            b[o] = UInt8(v >> 24); b[o + 1] = UInt8((v >> 16) & 0xFF); b[o + 2] = UInt8((v >> 8) & 0xFF); b[o + 3] = UInt8(v & 0xFF)
        }
        put(0, s0); put(4, s1); put(8, s2); put(12, s3)
    }

    func encrypt(block: [UInt8]) -> [UInt8] {
        precondition(block.count == 16)
        var out = block
        out.withUnsafeMutableBufferPointer { encryptBlock($0.baseAddress!) }
        return out
    }
}
