import Foundation
import Testing
import Crypto
@testable import KeePassCore

/// Software stand-in for a YubiKey slot programmed for HMAC-SHA1 challenge-response.
struct SoftwareYubiKey {
    var secret: Data
    /// Variable-length input mode (the KeePassXC default `ykman otp chalresp --generate 2`): the key treats the last
    /// byte of the 64-byte challenge and all equal bytes before it as padding (keepassxc
    /// src/keys/drivers/YubiKeyInterfacePCSC.cpp:741-751).
    var variableLength = true

    func respond(to challenge: Data) -> Data {
        var input = [UInt8](challenge)
        if variableLength, challenge.count == 64, let last = input.last {
            while input.last == last { input.removeLast() }
        }
        let mac = HMAC<Insecure.SHA1>.authenticationCode(for: input, using: SymmetricKey(data: secret))
        return Data(mac)
    }

    /// Full flow the app performs: seed → padded challenge → response.
    func response(forSeed seed: Data) -> Data {
        respond(to: KDBXChallenge.challengeBytes(forSeed: seed))
    }
}

@Suite struct ChallengeResponseTests {
    static let yubiKey = SoftwareYubiKey(secret: Data((1...20).map { UInt8($0) }))
    static let password = "hunter2"

    /// RFC 2202 test case 1 – sanity check of the HMAC-SHA1 responder itself.
    @Test func hmacSHA1Vector() {
        let k = SoftwareYubiKey(secret: Data(repeating: 0x0B, count: 20), variableLength: false)
        #expect(k.respond(to: Data("Hi There".utf8)).hexString == "b617318655057264e28bc0b6fb378c8ef146be00")
    }

    @Test func challengePadding() {
        let seed = Data((0..<32).map { UInt8($0) })
        let c = KDBXChallenge.challengeBytes(forSeed: seed)
        #expect(c.count == 64)
        #expect(c.prefix(32) == seed)
        #expect(c.suffix(32) == Data(repeating: 0x20, count: 32))
        #expect(KDBXChallenge.challengeBytes(forSeed: Data(count: 64)) == Data(count: 64))
        let short = KDBXChallenge.challengeBytes(forSeed: Data([0xAA]))
        #expect(short.count == 64 && short.dropFirst().allSatisfy { $0 == 63 })
    }

    static func makeDB(_ version: KDBXVersion) -> Database {
        let db = Database.create(name: "CR", key: CompositeKey(password: password, keyFileData: nil))
        db.settings = DatabaseSettings(kdf: version == .v3_1 ? .fastAes() : .fastArgon2(), version: version)
        var e = Entry()
        e.title = "Bank"
        e.password = "s3cret"
        try! db.addEntry(e, to: db.root.id)
        return db
    }

    static func crKey(for seed: Data, keyFile: Data? = nil) -> CompositeKey {
        CompositeKey(password: password, keyFileData: keyFile, challengeResponse: yubiKey.response(forSeed: seed))
    }

    @Test(arguments: [KDBXVersion.v3_1, .v4_0, .v4_1])
    func roundTrip(_ version: KDBXVersion) throws {
        let db = Self.makeDB(version)
        let key = Self.crKey(for: db.challengeSeed)
        #expect(key.hasChallengeResponse)
        #expect(!CompositeKey(password: "x", keyFileData: nil).hasChallengeResponse)
        let file = try db.save(key: key)
        #expect(db.settings.version == version)

        // Unlock flow: read the seed from the file, challenge, open.
        let seed = try KDBXChallenge.seed(forFileData: file)
        #expect(seed == db.challengeSeed)
        let loaded = try Database.load(data: file, key: Self.crKey(for: seed))
        #expect(loaded.allEntries().first?.password == "s3cret")
        #expect(loaded == db)

        // Missing response.
        #expect(throws: DatabaseError.invalidCredentials) {
            try Database.load(data: file, key: CompositeKey(password: Self.password, keyFileData: nil))
        }
        // Wrong response (other secret).
        let other = SoftwareYubiKey(secret: Data(repeating: 7, count: 20))
        #expect(throws: DatabaseError.invalidCredentials) {
            try Database.load(data: file, key: CompositeKey(password: Self.password, keyFileData: nil,
                                                            challengeResponse: other.response(forSeed: seed)))
        }
        // Right response, wrong password.
        #expect(throws: DatabaseError.invalidCredentials) {
            try Database.load(data: file, key: CompositeKey(password: "nope", keyFileData: nil,
                                                            challengeResponse: Self.yubiKey.response(forSeed: seed)))
        }
        // A response to a different challenge (e.g. stale remembered response).
        #expect(throws: DatabaseError.invalidCredentials) {
            try Database.load(data: file, key: Self.crKey(for: Random.bytes(32)))
        }
    }

    @Test func roundTripWithKeyFile() throws {
        let db = Self.makeDB(.v4_1)
        let kf = CompositeKey.generateKeyFile()
        let file = try db.save(key: Self.crKey(for: db.challengeSeed, keyFile: kf))
        let seed = try KDBXChallenge.seed(forFileData: file)
        _ = try Database.load(data: file, key: Self.crKey(for: seed, keyFile: kf))
        #expect(throws: DatabaseError.invalidCredentials) {
            try Database.load(data: file, key: Self.crKey(for: seed))
        }
    }

    /// The challenge seed stays the same across saves (so a remembered response stays valid) while the rest of
    /// the header randomness rotates; without a CR key everything rotates.
    @Test(arguments: [KDBXVersion.v3_1, .v4_1])
    func seedStability(_ version: KDBXVersion) throws {
        let db = Self.makeDB(version)
        let seed0 = db.challengeSeed
        let key = Self.crKey(for: seed0)
        let f1 = try db.save(key: key)
        var e = db.allEntries()[0]
        e.title = "Changed"
        try db.updateEntry(e)
        let f2 = try db.save(key: key)
        let h1 = try KDBXFile.readHeader(f1), h2 = try KDBXFile.readHeader(f2)
        #expect(try KDBXChallenge.seed(forFileData: f1) == seed0)
        #expect(try KDBXChallenge.seed(forFileData: f2) == seed0)
        #expect(db.challengeSeed == seed0)
        #expect(h1.iv != h2.iv)
        if version == .v3_1 {
            #expect(h1.masterSeed == h2.masterSeed)
            #expect(h1.kdf.salt != h2.kdf.salt)               // transform seed still rotates
            #expect(h1.protectedStreamKey != h2.protectedStreamKey)
            #expect(h1.streamStartBytes != h2.streamStartBytes)
        } else {
            #expect(h1.kdf.salt == h2.kdf.salt)
            #expect(h1.masterSeed != h2.masterSeed)
        }
        // A reload with the remembered response opens the second file.
        let reloaded = try Database.load(data: f2, key: key)
        #expect(reloaded.allEntries()[0].title == "Changed")
        // Saving the reloaded DB keeps the seed too.
        let f3 = try reloaded.save(key: key)
        #expect(try KDBXChallenge.seed(forFileData: f3) == seed0)

        // Without a challenge-response key everything rotates.
        let plain = CompositeKey(password: Self.password, keyFileData: nil)
        let p1 = try db.save(key: plain), p2 = try db.save(key: plain)
        #expect(try KDBXChallenge.seed(forFileData: p1) != KDBXChallenge.seed(forFileData: p2))
    }

    /// Changing the KDF (or upgrading 3.1 → 4.1) changes the seed; the app must re-challenge with `challengeSeed`.
    @Test func seedChangesWithKdfAndUpgrade() throws {
        let db = Self.makeDB(.v3_1)
        let s3 = db.challengeSeed
        db.settings.kdf = .fastArgon2()           // save will upgrade to 4.1 → seed becomes the Argon2 salt
        let s4 = db.challengeSeed
        #expect(s4 == db.settings.kdf.salt)
        #expect(s3 != s4)
        let file = try db.save(key: Self.crKey(for: s4))
        #expect(db.settings.version == .v4_1)
        #expect(try KDBXChallenge.seed(forFileData: file) == s4)
        _ = try Database.load(data: file, key: Self.crKey(for: s4))
    }

    /// Reproduces KeePassXC's key derivation step by step from its source, independently of KDBXFile's helpers,
    /// and checks it against a file written by KeePassCore.
    @Test func keePassXCKeyDerivationKDBX4() throws {
        let db = Self.makeDB(.v4_1)
        let seed = db.challengeSeed
        let response = Self.yubiKey.response(forSeed: seed)
        let file = try db.save(key: CompositeKey(password: Self.password, keyFileData: nil, challengeResponse: response))
        let h = try KDBXFile.readHeader(file)

        // Challenge = KDF seed (CompositeKey.cpp:129) padded to 64 bytes with 0x20 (YubiKeyInterfaceUSB.cpp:278-281).
        #expect(h.kdf.salt == seed)
        let challenge = seed + Data(repeating: 0x20, count: 32)
        #expect(response == Self.yubiKey.respond(to: challenge))
        #expect(response.count == 20)
        // CompositeKey::challenge (CompositeKey.cpp:144-158): SHA256 over the responses.
        let crKey = Data(SHA256.hash(data: response))
        // CompositeKey::rawKey(&seed) (CompositeKey.cpp:87-106): SHA256(PasswordKey || [FileKey] || crKey);
        // PasswordKey::rawKey = SHA256(UTF-8 password).
        let passwordKey = Data(SHA256.hash(data: Data(Self.password.utf8)))
        let raw = Data(SHA256.hash(data: passwordKey + crKey))
        // kdf.transform(raw) (CompositeKey.cpp:132).
        let transformed = try h.kdf.transform(raw)
        // Header HMAC key: KeePass2::hmacKey = SHA512(masterSeed || transformed || 0x01) (Kdbx4Writer.cpp:108-110).
        let hmacBase = Data(SHA512.hash(data: h.masterSeed + transformed + Data([1])))
        let blockKey = Data(SHA512.hash(data: Data(repeating: 0xFF, count: 8) + hmacBase))
        let storedHMAC = file[h.endOffset + 32 ..< h.endOffset + 64]
        let mac = HMAC<SHA256>.authenticationCode(for: h.headerBytes, using: SymmetricKey(data: blockKey))
        #expect(Data(mac) == Data(storedHMAC))
        // Final key = SHA256(masterSeed || transformed) (Kdbx4Writer.cpp:57-61); first HMAC block decrypts.
        let finalKey = Data(SHA256.hash(data: h.masterSeed + transformed))
        var r = ByteReader(file)
        _ = try r.readBytes(h.endOffset + 64 + 32)
        let len = Int(try r.readUInt32())
        let block = try r.readBytes(len)
        let plain = try h.cipher.decrypt(block, key: finalKey, iv: h.iv)
        #expect(!plain.isEmpty)
    }

    @Test func keePassXCKeyDerivationKDBX3() throws {
        let db = Self.makeDB(.v3_1)
        let seed = db.challengeSeed
        let response = Self.yubiKey.response(forSeed: seed)
        let file = try db.save(key: CompositeKey(password: Self.password, keyFileData: nil, challengeResponse: response))
        let h = try KDBXFile.readHeader(file)

        // Challenge = master seed (Kdbx3Writer.cpp:49 / Kdbx3Reader.cpp:56), padded like any challenge.
        #expect(h.masterSeed == seed)
        #expect(response == Self.yubiKey.respond(to: seed + Data(repeating: 0x20, count: 32)))
        // Legacy KDBX3 AES-KDF: transform rawKey() WITHOUT the CR component (CompositeKey.cpp:124-127).
        let passwordKey = Data(SHA256.hash(data: Data(Self.password.utf8)))
        let raw = Data(SHA256.hash(data: passwordKey))
        let transformed = try h.kdf.transform(raw)
        // finalKey = SHA256(masterSeed || challengeResponseKey || transformed), challengeResponseKey =
        // SHA256(response) (Kdbx3Writer.cpp:60-65, Database.cpp:909-928, CompositeKey.cpp:144-158).
        let finalKey = Data(SHA256.hash(data: h.masterSeed + Data(SHA256.hash(data: response)) + transformed))
        let plain = try h.cipher.decrypt(Data(file[h.endOffset...]), key: finalKey, iv: h.iv)
        #expect(plain.prefix(32) == h.streamStartBytes)
        // The KDBX4-style derivation must NOT open it.
        let wrongTransformed = try h.kdf.transform(Data(SHA256.hash(data: passwordKey + Data(SHA256.hash(data: response)))))
        let wrongKey = Data(SHA256.hash(data: h.masterSeed + wrongTransformed))
        let wrongPlain = try? h.cipher.decrypt(Data(file[h.endOffset...]), key: wrongKey, iv: h.iv)
        #expect(wrongPlain?.prefix(32) != h.streamStartBytes)
    }

    /// Opening a non-CR fixture still works with the plain key, and rawKey() is unchanged by a CR component.
    @Test func nonCRUnchanged() throws {
        let data = try Fixtures.data("kxc_kdbx41_argon2id_aes.kdbx")
        _ = try Database.load(data: data, key: CompositeKey(password: Fixtures.password, keyFileData: nil))
        let a = CompositeKey(password: "p", keyFileData: nil)
        let b = CompositeKey(password: "p", keyFileData: nil, challengeResponse: Data(count: 20))
        #expect(a.rawKey() == b.rawKey())
        #expect(a.rawKeyIncludingChallengeResponse() == a.rawKey())
        #expect(b.rawKeyIncludingChallengeResponse() != b.rawKey())
    }
}
