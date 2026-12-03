import Foundation
import Testing
@testable import KeePassCore

private func hex(_ s: String) -> Data {
    let c = Array(s.filter { !$0.isWhitespace })
    var d = Data(capacity: c.count / 2)
    var i = 0
    while i < c.count {
        d.append(UInt8(String(c[i..<(i + 2)]), radix: 16)!)
        i += 2
    }
    return d
}

private func toHex(_ d: Data) -> String { d.map { String(format: "%02x", $0) }.joined() }

@Suite struct CryptoHashTests {
    // FIPS 180-2 / RFC 4231 test vectors.
    @Test func sha256() {
        #expect(toHex(Hash.sha256(Data("abc".utf8))) == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
    }

    @Test func sha512() {
        #expect(toHex(Hash.sha512(Data("abc".utf8))) ==
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f")
    }

    @Test func hmac() {
        // RFC 4231 test case 2
        let mac = Hash.hmacSHA256(key: Data("Jefe".utf8), data: Data("what do ya want for nothing?".utf8))
        #expect(toHex(mac) == "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843")
    }

    @Test func constantTime() {
        #expect(constantTimeEquals(Data([1, 2, 3]), Data([1, 2, 3])))
        #expect(!constantTimeEquals(Data([1, 2, 3]), Data([1, 2, 4])))
        #expect(!constantTimeEquals(Data([1, 2]), Data([1, 2, 3])))
        #expect(Random.bytes(37).count == 37)
        #expect(Random.bytes(32) != Random.bytes(32))
    }
}

@Suite struct CryptoAESTests {
    // FIPS-197 Appendix C.3 (AES-256).
    @Test func fips197Block() throws {
        let aes = try AESEncryptor(key: [UInt8](hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")))
        let ct = aes.encrypt(block: [UInt8](hex("00112233445566778899aabbccddeeff")))
        #expect(toHex(Data(ct)) == "8ea2b7ca516745bfeafc49904b496089")
        // FIPS-197 C.1 (AES-128).
        let aes128 = try AESEncryptor(key: [UInt8](hex("000102030405060708090a0b0c0d0e0f")))
        #expect(toHex(Data(aes128.encrypt(block: [UInt8](hex("00112233445566778899aabbccddeeff"))))) == "69c4e0d86a7b0430d8cdb78070b4c55a")
    }

    // NIST SP 800-38A F.2.5 (CBC-AES256.Encrypt).
    @Test func cbcKAT() throws {
        let key = hex("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4")
        let iv = hex("000102030405060708090a0b0c0d0e0f")
        let pt = hex("6bc1bee22e409f96e93d7e117393172a ae2d8a571e03ac9c9eb76fac45af8e51 30c81c46a35ce411e5fbc1191a0a52ef f69f2445df4f9b17ad2b417be66c3710")
        let expected = "f58c4c04d6e5f1ba779eabfb5f7bfbd69cfc4e967edb808d679f777bc6702c7d39f23369a9d9bacfa530e26304231461b2eb05e2c39be9fcda6c19078c6a9d1b"
        let ct = try CipherAlgorithm.aes256.encrypt(pt, key: key, iv: iv)
        #expect(ct.count == 80) // + one PKCS7 padding block
        #expect(toHex(ct.prefix(64)) == expected)
        #expect(try CipherAlgorithm.aes256.decrypt(ct, key: key, iv: iv) == pt)
    }

    @Test func cbcRoundTripAndErrors() throws {
        let key = Random.bytes(32), iv = Random.bytes(16)
        for n in [0, 1, 15, 16, 17, 1000] {
            let p = Random.bytes(n)
            let c = try CipherAlgorithm.aes256.encrypt(p, key: key, iv: iv)
            #expect(c.count == (n / 16 + 1) * 16)
            #expect(try CipherAlgorithm.aes256.decrypt(c, key: key, iv: iv) == p)
        }
        #expect(throws: CryptoError.self) { try CipherAlgorithm.aes256.encrypt(Data(), key: Data(count: 16), iv: iv) }
        #expect(throws: CryptoError.self) { try CipherAlgorithm.aes256.encrypt(Data(), key: key, iv: Data(count: 12)) }
        let c = try CipherAlgorithm.aes256.encrypt(Data("hello".utf8), key: key, iv: iv)
        #expect(throws: CryptoError.self) { try CipherAlgorithm.aes256.decrypt(c, key: Random.bytes(32), iv: iv) }
    }

    @Test func uuids() {
        for c in CipherAlgorithm.allCases { #expect(CipherAlgorithm(uuid: c.uuid) == c) }
        #expect(CipherAlgorithm(uuid: UUID()) == nil)
        #expect(CipherAlgorithm.chaCha20.ivLength == 12)
    }
}

@Suite struct CryptoTwofishTests {
    // Twofish paper / ecb_tbl.txt known-answer tests (Schneier et al.).
    @Test func ecbKAT() throws {
        let cases: [(String, String, String)] = [
            ("00000000000000000000000000000000", "00000000000000000000000000000000", "9f589f5cf6122c32b6bfec2f2ae8c35a"),
            ("0000000000000000000000000000000000000000000000000000000000000000", "00000000000000000000000000000000", "57ff739d4dc92c1bd7fc01700cc8216f"),
            ("0123456789abcdeffedcba98765432100011223344556677", "00000000000000000000000000000000", "cfd1d2e5a9be9cdf501f13b892bd2248"),
            ("0123456789abcdeffedcba987654321000112233445566778899aabbccddeeff", "00000000000000000000000000000000", "37527be0052334b89f0cfccae87cfa20"),
        ]
        for (k, p, c) in cases {
            let tf = try Twofish(key: [UInt8](hex(k)))
            var out = [UInt8](repeating: 0, count: 16)
            let pt = [UInt8](hex(p))
            pt.withUnsafeBufferPointer { ip in out.withUnsafeMutableBufferPointer { tf.encryptBlock(ip.baseAddress!, $0.baseAddress!) } }
            #expect(toHex(Data(out)) == c)
            var back = [UInt8](repeating: 0, count: 16)
            out.withUnsafeBufferPointer { ip in back.withUnsafeMutableBufferPointer { tf.decryptBlock(ip.baseAddress!, $0.baseAddress!) } }
            #expect(back == pt)
        }
    }

    // ecb_tbl.txt / ecb_ival.txt iterated test, KEYSIZE=256: each step uses key = (prev CT || prev key[0..<16]),
    // PT = previous CT. After 49 iterations the CT is 37FE26FF1CF66175F5DDF4C33B97A205.
    @Test func iteratedKAT256() throws {
        var key = [UInt8](repeating: 0, count: 32)
        var pt = [UInt8](repeating: 0, count: 16)
        var ct = [UInt8](repeating: 0, count: 16)
        for _ in 0..<49 {
            let tf = try Twofish(key: key)
            pt.withUnsafeBufferPointer { ip in ct.withUnsafeMutableBufferPointer { tf.encryptBlock(ip.baseAddress!, $0.baseAddress!) } }
            key = pt + Array(key[0..<16])
            pt = ct
        }
        #expect(toHex(Data(ct)) == "37fe26ff1cf66175f5ddf4c33b97a205")
    }

    @Test func cbcRoundTrip() throws {
        let key = Random.bytes(32), iv = Random.bytes(16)
        for n in [0, 1, 16, 31, 4097] {
            let p = Random.bytes(n)
            let c = try CipherAlgorithm.twofish.encrypt(p, key: key, iv: iv)
            #expect(c.count == (n / 16 + 1) * 16)
            #expect(try CipherAlgorithm.twofish.decrypt(c, key: key, iv: iv) == p)
        }
        let c = try CipherAlgorithm.twofish.encrypt(Data("x".utf8), key: key, iv: iv)
        #expect(throws: CryptoError.self) { try CipherAlgorithm.twofish.decrypt(c.prefix(15), key: key, iv: iv) }
    }
}

@Suite struct CryptoStreamTests {
    // RFC 7539 §2.4.2.
    @Test func chacha20RFC7539() throws {
        let key = [UInt8](hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"))
        let nonce = [UInt8](hex("000000000000004a00000000"))
        let pt = Array("Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.".utf8)
        var x = KeystreamXOR(try ChaCha20(key: key, nonce: nonce, counter: 1))
        let ct = x.process(Array(pt[0..<7])) + x.process(Array(pt[7...]))   // split to exercise streaming
        #expect(toHex(Data(ct)) == """
            6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0bf91b65c5524733ab8f593dabcd62b3571639d624e65152ab\
            8f530c359f0861d807ca0dbf500d6a6156a38e088a22b65e52bc514d16ccf806818ce91ab77937365af90bbf74a35be6b40b8eedf2785e42874d
            """)
    }

    // RFC 7539 Appendix A.1 test vector #1 (all-zero key/nonce, counter 0) via the outer cipher API.
    @Test func chacha20OuterCounterZero() throws {
        let ct = try CipherAlgorithm.chaCha20.encrypt(Data(count: 64), key: Data(count: 32), iv: Data(count: 12))
        #expect(toHex(ct) == "76b8e0ada0f13d90405d6ae55386bd28bdd219b8a08ded1aa836efcc8b770dc7da41597c5157488d7724e03fb8d84a376a43b8f41518a11cc387b669b2ee6586")
        let p = Random.bytes(1000), k = Random.bytes(32), n = Random.bytes(12)
        #expect(try CipherAlgorithm.chaCha20.decrypt(CipherAlgorithm.chaCha20.encrypt(p, key: k, iv: n), key: k, iv: n) == p)
    }

    // eSTREAM Salsa20/20 256-bit, Set 1, vector #0: key = 80 00..00, IV = 0, stream[0..63].
    @Test func salsa20eSTREAM() throws {
        var key = [UInt8](repeating: 0, count: 32); key[0] = 0x80
        var x = KeystreamXOR(try Salsa20(key: key, nonce: [UInt8](repeating: 0, count: 8)))
        let ks = x.process([UInt8](repeating: 0, count: 30)) + x.process([UInt8](repeating: 0, count: 34))
        #expect(toHex(Data(ks)) == "e3be8fdd8beca2e3ea8ef9475b29a6e7003951e1097a5c38d23b7a5fad9f6844b22c97559e2723c7cbbd3fe4fc8d9a0744652a83e72a9c461876af4d7ef1a117")
    }

    @Test func innerStream() throws {
        let key = Random.bytes(64)
        for alg in [InnerStreamCipher.Algorithm.salsa20, .chaCha20] {
            let a = try InnerStreamCipher(algorithm: alg, key: key)
            let b = try InnerStreamCipher(algorithm: alg, key: key)
            let p1 = Data("secret password".utf8), p2 = Random.bytes(200)
            let c1 = a.process(p1), c2 = a.process(p2)
            #expect(c1 != p1)
            #expect(b.process(c1) == p1)
            #expect(b.process(c2) == p2)
        }
        // ChaCha20 inner stream: key/nonce from SHA-512(key), counter 0.
        let k = Data("inner".utf8)
        let h = Hash.sha512(k)
        let ref = try CipherAlgorithm.chaCha20.encrypt(Data(count: 100), key: h.prefix(32), iv: h.subdata(in: 32..<44))
        let s = try InnerStreamCipher(algorithm: .chaCha20, key: k)
        #expect(s.process(Data(count: 40)) + s.process(Data(count: 60)) == ref)
        #expect(throws: CryptoError.self) { try InnerStreamCipher(algorithm: .arc4, key: k) }
        #expect(try InnerStreamCipher(algorithm: .none, key: k).process(k) == k)
    }
}

@Suite struct CryptoKdfTests {
    // RFC 9106 §5.1 (Argon2d) and §5.3 (Argon2id) test vectors.
    @Test func argon2RFC9106() throws {
        let pwd = Data(repeating: 0x01, count: 32), salt = Data(repeating: 0x02, count: 16)
        let secret = Data(repeating: 0x03, count: 8), ad = Data(repeating: 0x04, count: 12)
        let d = try Argon2.hash(type: .d, password: pwd, salt: salt, secret: secret, associatedData: ad,
                                iterations: 3, memoryKiB: 32, parallelism: 4, version: 0x13, length: 32)
        #expect(toHex(d) == "512b391b6f1162975371d30919734294f868e3be3984f3c1a13a4db9fabe4acb")
        let id = try Argon2.hash(type: .id, password: pwd, salt: salt, secret: secret, associatedData: ad,
                                 iterations: 3, memoryKiB: 32, parallelism: 4, version: 0x13, length: 32)
        #expect(toHex(id) == "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659")
    }

    // Reference implementation test.c: Argon2id v0x13, t=2, m=2^16 KiB, p=1, "password"/"somesalt".
    @Test func argon2idReferenceViaKdfParameters() throws {
        let p = KdfParameters(kind: .argon2id, salt: Data("somesalt".utf8), rounds: 0, iterations: 2,
                              memory: 65536 * 1024, parallelism: 1, version: 0x13)
        #expect(toHex(try p.transform(Data("password".utf8))) == "09316115d5cf24ed5a15a31a3ba326e5cf32edc24702987c02b6566f61913cf7")
    }

    @Test func argon2Defaults() throws {
        let p = KdfParameters.defaultArgon2id()
        #expect(p.kind == .argon2id && p.iterations == 3 && p.memory == 16 * 1024 * 1024 && p.parallelism == 4 && p.version == 0x13)
        #expect(p.salt.count == 32)
        let out = try p.transform(Data(count: 32))
        #expect(out.count == 32)
        var d = p; d.kind = .argon2d
        #expect(try d.transform(Data(count: 32)) != out)
        var bad = p; bad.memory = 1024
        #expect(throws: CryptoError.self) { try bad.transform(Data(count: 32)) }
    }

    // Reference value computed with `openssl enc -aes-256-ecb -nopad` applied 100 times, then sha256sum.
    @Test func aesKdfKAT() throws {
        let seed = hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
        let key = hex(String(repeating: "ff", count: 16) + String(repeating: "11", count: 16))
        let p = KdfParameters(kind: .aesKdf, salt: seed, rounds: 100, iterations: 0, memory: 0, parallelism: 0, version: 0)
        #expect(toHex(try p.transform(key)) == "59195d4b8e4bf8c0ccf72583edea115e71ddb186687008f91e25ce9907d60ccb")
    }

    // Cross-check pure-Swift AES-KDF against BoringSSL (CBC with zero IV on one block == ECB).
    @Test func aesKdfMatchesBoringSSL() throws {
        let seed = Random.bytes(32), key = Random.bytes(32)
        var blocks = [key.prefix(16), key.suffix(16)].map { Data($0) }
        for _ in 0..<500 {
            blocks = try blocks.map { try CipherAlgorithm.aes256.encrypt($0, key: seed, iv: Data(count: 16)).prefix(16) }.map { Data($0) }
        }
        let expected = Hash.sha256(blocks[0] + blocks[1])
        let p = KdfParameters(kind: .aesKdf, salt: seed, rounds: 500, iterations: 0, memory: 0, parallelism: 0, version: 0)
        #expect(try p.transform(key) == expected)
        #expect(KdfParameters.defaultAesKdf().rounds == 500_000)
    }

    @Test func aesKdfPerformance() throws {
        let p = KdfParameters(kind: .aesKdf, salt: Random.bytes(32), rounds: 1_000_000, iterations: 0, memory: 0, parallelism: 0, version: 0)
        let start = Date()
        _ = try p.transform(Random.bytes(32))
        let elapsed = Date().timeIntervalSince(start)
        print("AES-KDF 1,000,000 rounds: \(String(format: "%.3f", elapsed)) s")
        #expect(elapsed < 30) // generous: debug builds are much slower than release
    }

    @Test func variantDictionaryFormat() throws {
        var vd = VariantDictionary()
        vd["A"] = .uint32(1)
        vd["B"] = .bytes(Data([0xAA]))
        vd["A"] = .uint32(2) // replaces in place, keeps order
        #expect(vd.items.map(\.0) == ["A", "B"])
        let bytes = vd.serialized()
        #expect(toHex(bytes) == "0001" + "04" + "01000000" + "41" + "04000000" + "02000000"
            + "42" + "01000000" + "42" + "01000000" + "aa" + "00")
        let all: VariantDictionary = {
            var v = VariantDictionary()
            v["u32"] = .uint32(.max); v["u64"] = .uint64(0x0102030405060708); v["b"] = .bool(true)
            v["i32"] = .int32(-5); v["i64"] = .int64(-1); v["s"] = .string("zażółć"); v["d"] = .bytes(Data())
            return v
        }()
        #expect(try VariantDictionary(data: all.serialized()) == all)
        vd["A"] = nil
        #expect(vd.items.count == 1)
        #expect(throws: CryptoError.self) { try VariantDictionary(data: hex("0002 00")) }
        #expect(throws: CryptoError.self) { try VariantDictionary(data: hex("0001 04 01000000")) }
        // Unknown type 0x99 is skipped.
        let withUnknown = hex("0001" + "99" + "01000000" + "58" + "01000000" + "00" + "04" + "01000000" + "41" + "04000000" + "07000000" + "00")
        #expect(try VariantDictionary(data: withUnknown).items.count == 1)
    }

    @Test func kdfParametersRoundTrip() throws {
        for p in [KdfParameters.defaultAesKdf(), .defaultArgon2id(), { var x = KdfParameters.defaultArgon2id(); x.kind = .argon2d; return x }()] {
            let vd = p.toVariantDictionary()
            let back = try KdfParameters(variantDictionary: try VariantDictionary(data: vd.serialized()))
            #expect(back.kind == p.kind && back.salt == p.salt && back.uuid == p.uuid)
            if p.kind == .aesKdf { #expect(back.rounds == p.rounds) } else { #expect(back == p) }
        }
        #expect(KdfParameters.defaultAesKdf().toVariantDictionary()["$UUID"] == .bytes(hex("c9d9f39a628a4460bf740d08c18a4fea")))
        #expect(throws: CryptoError.self) { try KdfParameters(variantDictionary: VariantDictionary()) }
    }
}
