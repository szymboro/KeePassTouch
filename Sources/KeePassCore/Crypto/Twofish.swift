import Foundation

/// Pure-Swift Twofish block cipher (Schneier et al., 1998) with 128/192/256-bit keys.
/// The q0/q1 permutations are derived from the 4-bit t-tables given in the specification
/// (section 4.3.5) rather than transcribed, and key-dependent S-boxes are fully precomputed.
final class Twofish {
    private static let q: [[UInt8]] = {
        let t: [[[UInt8]]] = [
            [[0x8, 0x1, 0x7, 0xD, 0x6, 0xF, 0x3, 0x2, 0x0, 0xB, 0x5, 0x9, 0xE, 0xC, 0xA, 0x4],
             [0xE, 0xC, 0xB, 0x8, 0x1, 0x2, 0x3, 0x5, 0xF, 0x4, 0xA, 0x6, 0x7, 0x0, 0x9, 0xD],
             [0xB, 0xA, 0x5, 0xE, 0x6, 0xD, 0x9, 0x0, 0xC, 0x8, 0xF, 0x3, 0x2, 0x4, 0x7, 0x1],
             [0xD, 0x7, 0xF, 0x4, 0x1, 0x2, 0x6, 0xE, 0x9, 0xB, 0x3, 0x0, 0x8, 0x5, 0xC, 0xA]],
            [[0x2, 0x8, 0xB, 0xD, 0xF, 0x7, 0x6, 0xE, 0x3, 0x1, 0x9, 0x4, 0x0, 0xA, 0xC, 0x5],
             [0x1, 0xE, 0x2, 0xB, 0x4, 0xC, 0x3, 0x7, 0x6, 0xD, 0xA, 0x5, 0xF, 0x9, 0x0, 0x8],
             [0x4, 0xC, 0x7, 0x5, 0x1, 0x6, 0x9, 0xA, 0x0, 0xE, 0xD, 0x8, 0x2, 0xB, 0x3, 0xF],
             [0xB, 0x9, 0x5, 0x1, 0xC, 0x3, 0xD, 0xE, 0x6, 0x4, 0x7, 0xF, 0x2, 0x0, 0x8, 0xA]],
        ]
        func ror4(_ x: UInt8) -> UInt8 { ((x >> 1) | (x << 3)) & 0xF }
        return t.map { tt in
            (0..<256).map { xi -> UInt8 in
                let x = UInt8(xi)
                let a0 = x >> 4, b0 = x & 0xF
                let a1 = a0 ^ b0, b1 = (a0 ^ ror4(b0) ^ (a0 << 3)) & 0xF
                let a2 = tt[0][Int(a1)], b2 = tt[1][Int(b1)]
                let a3 = a2 ^ b2, b3 = (a2 ^ ror4(b2) ^ (a2 << 3)) & 0xF
                let a4 = tt[2][Int(a3)], b4 = tt[3][Int(b3)]
                return (b4 << 4) | a4
            }
        }
    }()

    private static func gfMul(_ a: UInt8, _ b: UInt8, _ poly: UInt16) -> UInt8 {
        var a = UInt16(a), b = b, r: UInt16 = 0
        while b != 0 {
            if b & 1 != 0 { r ^= a }
            a <<= 1
            if a & 0x100 != 0 { a ^= poly }
            b >>= 1
        }
        return UInt8(r)
    }

    private static let mds: [[UInt8]] = [
        [0x01, 0xEF, 0x5B, 0x5B],
        [0x5B, 0xEF, 0xEF, 0x01],
        [0xEF, 0x5B, 0x01, 0xEF],
        [0xEF, 0x01, 0xEF, 0x5B],
    ]
    private static let rs: [[UInt8]] = [
        [0x01, 0xA4, 0x55, 0x87, 0x5A, 0x58, 0xDB, 0x9E],
        [0xA4, 0x56, 0x82, 0xF3, 0x1E, 0xC6, 0x68, 0xE5],
        [0x02, 0xA1, 0xFC, 0xC1, 0x47, 0xAE, 0x3D, 0x19],
        [0xA4, 0x55, 0x87, 0x5A, 0x58, 0xDB, 0x9E, 0x03],
    ]

    /// MDS column multiplication: contribution of byte `y` at position `j` to the output word.
    private static func mdsColumn(_ j: Int, _ y: UInt8) -> UInt32 {
        var w: UInt32 = 0
        for i in 0..<4 { w |= UInt32(gfMul(mds[i][j], y, 0x169)) << (8 * UInt32(i)) }
        return w
    }

    /// The q/key chain of function h for byte position j (before MDS). L = (L0, ..., L_{k-1}).
    private static func hByte(_ j: Int, _ x: UInt8, _ l: [UInt32]) -> UInt8 {
        let q0 = q[0], q1 = q[1]
        func b(_ w: UInt32) -> UInt8 { UInt8(truncatingIfNeeded: w >> (8 * UInt32(j))) }
        var y = x
        let k = l.count
        if k == 4 {
            y = (j == 0 || j == 3 ? q1[Int(y)] : q0[Int(y)]) ^ b(l[3])
        }
        if k >= 3 {
            y = (j == 0 || j == 1 ? q1[Int(y)] : q0[Int(y)]) ^ b(l[2])
        }
        switch j {
        case 0: y = q1[Int(q0[Int(q0[Int(y)] ^ b(l[1]))] ^ b(l[0]))]
        case 1: y = q0[Int(q0[Int(q1[Int(y)] ^ b(l[1]))] ^ b(l[0]))]
        case 2: y = q1[Int(q1[Int(q0[Int(y)] ^ b(l[1]))] ^ b(l[0]))]
        default: y = q0[Int(q1[Int(q1[Int(y)] ^ b(l[1]))] ^ b(l[0]))]
        }
        return y
    }

    private static func h(_ x: UInt32, _ l: [UInt32]) -> UInt32 {
        var z: UInt32 = 0
        for j in 0..<4 { z ^= mdsColumn(j, hByte(j, UInt8(truncatingIfNeeded: x >> (8 * UInt32(j))), l)) }
        return z
    }

    private var subkeys = [UInt32](repeating: 0, count: 40)
    /// Key-dependent S-boxes combined with MDS: g(X) = sb[0][x0] ^ sb[1][x1] ^ sb[2][x2] ^ sb[3][x3].
    private var sb = [UInt32](repeating: 0, count: 1024)

    init(key: [UInt8]) throws {
        guard [16, 24, 32].contains(key.count) else { throw CryptoError.invalidKey }
        let k = key.count / 8
        let m: [UInt32] = key.withUnsafeBufferPointer { p in (0..<(2 * k)).map { cryptoLoadLE32(p.baseAddress!, 4 * $0) } }
        let me = (0..<k).map { m[2 * $0] }
        let mo = (0..<k).map { m[2 * $0 + 1] }
        var s = [UInt32](repeating: 0, count: k)
        for i in 0..<k {
            var w: UInt32 = 0
            for r in 0..<4 {
                var acc: UInt8 = 0
                for c in 0..<8 { acc ^= Twofish.gfMul(Twofish.rs[r][c], key[8 * i + c], 0x14D) }
                w |= UInt32(acc) << (8 * UInt32(r))
            }
            s[k - 1 - i] = w
        }
        let rho: UInt32 = 0x0101_0101
        for i in 0..<20 {
            let a = Twofish.h(UInt32(2 * i) &* rho, me)
            let b = cryptoRotl32(Twofish.h(UInt32(2 * i + 1) &* rho, mo), 8)
            subkeys[2 * i] = a &+ b
            subkeys[2 * i + 1] = cryptoRotl32(a &+ 2 &* b, 9)
        }
        for j in 0..<4 {
            for x in 0..<256 {
                sb[256 * j + x] = Twofish.mdsColumn(j, Twofish.hByte(j, UInt8(x), s))
            }
        }
    }

    @inline(__always) private func g(_ sbp: UnsafePointer<UInt32>, _ x: UInt32) -> UInt32 {
        sbp[Int(x & 0xFF)] ^ sbp[256 + Int((x >> 8) & 0xFF)] ^ sbp[512 + Int((x >> 16) & 0xFF)] ^ sbp[768 + Int(x >> 24)]
    }

    func encryptBlock(_ inp: UnsafePointer<UInt8>, _ out: UnsafeMutablePointer<UInt8>) {
        sb.withUnsafeBufferPointer { sbb in
            subkeys.withUnsafeBufferPointer { kb in
                let s = sbb.baseAddress!, k = kb.baseAddress!
                var x0 = cryptoLoadLE32(inp, 0) ^ k[0], x1 = cryptoLoadLE32(inp, 4) ^ k[1]
                var x2 = cryptoLoadLE32(inp, 8) ^ k[2], x3 = cryptoLoadLE32(inp, 12) ^ k[3]
                var r = 0
                while r < 16 {
                    var t0 = g(s, x0), t1 = g(s, cryptoRotl32(x1, 8))
                    x2 = cryptoRotr32(x2 ^ (t0 &+ t1 &+ k[2 * r + 8]), 1)
                    x3 = cryptoRotl32(x3, 1) ^ (t0 &+ 2 &* t1 &+ k[2 * r + 9])
                    t0 = g(s, x2); t1 = g(s, cryptoRotl32(x3, 8))
                    x0 = cryptoRotr32(x0 ^ (t0 &+ t1 &+ k[2 * r + 10]), 1)
                    x1 = cryptoRotl32(x1, 1) ^ (t0 &+ 2 &* t1 &+ k[2 * r + 11])
                    r += 2
                }
                cryptoStoreLE32(out, 0, x2 ^ k[4]); cryptoStoreLE32(out, 4, x3 ^ k[5])
                cryptoStoreLE32(out, 8, x0 ^ k[6]); cryptoStoreLE32(out, 12, x1 ^ k[7])
            }
        }
    }

    func decryptBlock(_ inp: UnsafePointer<UInt8>, _ out: UnsafeMutablePointer<UInt8>) {
        sb.withUnsafeBufferPointer { sbb in
            subkeys.withUnsafeBufferPointer { kb in
                let s = sbb.baseAddress!, k = kb.baseAddress!
                var x2 = cryptoLoadLE32(inp, 0) ^ k[4], x3 = cryptoLoadLE32(inp, 4) ^ k[5]
                var x0 = cryptoLoadLE32(inp, 8) ^ k[6], x1 = cryptoLoadLE32(inp, 12) ^ k[7]
                var r = 14
                while r >= 0 {
                    var t0 = g(s, x2), t1 = g(s, cryptoRotl32(x3, 8))
                    x1 = cryptoRotr32(x1 ^ (t0 &+ 2 &* t1 &+ k[2 * r + 11]), 1)
                    x0 = cryptoRotl32(x0, 1) ^ (t0 &+ t1 &+ k[2 * r + 10])
                    t0 = g(s, x0); t1 = g(s, cryptoRotl32(x1, 8))
                    x3 = cryptoRotr32(x3 ^ (t0 &+ 2 &* t1 &+ k[2 * r + 9]), 1)
                    x2 = cryptoRotl32(x2, 1) ^ (t0 &+ t1 &+ k[2 * r + 8])
                    r -= 2
                }
                cryptoStoreLE32(out, 0, x0 ^ k[0]); cryptoStoreLE32(out, 4, x1 ^ k[1])
                cryptoStoreLE32(out, 8, x2 ^ k[2]); cryptoStoreLE32(out, 12, x3 ^ k[3])
            }
        }
    }

    // MARK: CBC + PKCS7

    func encryptCBC(_ plain: [UInt8], iv: [UInt8]) -> [UInt8] {
        var data = cryptoPKCS7Pad(plain)
        var chain = iv
        let n = data.count
        data.withUnsafeMutableBufferPointer { dp in
            chain.withUnsafeMutableBufferPointer { cp in
                let d = dp.baseAddress!, c = cp.baseAddress!
                var off = 0
                while off < n {
                    for i in 0..<16 { d[off + i] ^= c[i] }
                    encryptBlock(d + off, d + off)
                    for i in 0..<16 { c[i] = d[off + i] }
                    off += 16
                }
            }
        }
        return data
    }

    func decryptCBC(_ cipher: [UInt8], iv: [UInt8]) throws -> [UInt8] {
        guard !cipher.isEmpty, cipher.count % 16 == 0 else { throw CryptoError.invalidPadding }
        var out = [UInt8](repeating: 0, count: cipher.count)
        let n = cipher.count
        cipher.withUnsafeBufferPointer { cp in
            iv.withUnsafeBufferPointer { ivp in
                out.withUnsafeMutableBufferPointer { op in
                    let c = cp.baseAddress!, o = op.baseAddress!
                    var prev = ivp.baseAddress!
                    var off = 0
                    while off < n {
                        decryptBlock(c + off, o + off)
                        for i in 0..<16 { o[off + i] ^= prev[i] }
                        prev = c + off
                        off += 16
                    }
                }
            }
        }
        return try cryptoPKCS7Unpad(out)
    }
}
