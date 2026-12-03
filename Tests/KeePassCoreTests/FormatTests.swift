import Foundation
import Testing
@testable import KeePassCore

@Suite struct FixtureTests {
    @Test func loadKeePassXC31() throws {
        let db = try Database.load(data: Fixtures.data("kxc_kdbx31_aes.kdbx"),
                                   key: CompositeKey(password: Fixtures.password, keyFileData: nil))
        #expect(db.settings.version == .v3_1)
        #expect(db.settings.cipher == .aes256)
        #expect(db.settings.kdf.kind == .aesKdf)
        #expect(db.meta.generator == "KeePassXC")
        let example = try #require(db.allEntries().first { $0.title == "Example" })
        #expect(example.username == "alice")
        #expect(example.password == "s3cr3t!<&>")
        #expect(example.fields["Password"]?.isProtected == true)
        #expect(example.url == "https://example.com")
        #expect(example.notes == "line1\nline2")
        let work = try #require(db.root.groups.first { $0.name == "Work" })
        #expect(work.entries.first?.title == "Server")
        #expect(work.entries.first?.username == "bob")
        #expect(work.entries.first?.password == "workpw")
    }

    @Test func loadKeePassXC40Rich() throws {
        let db = try Database.load(data: Fixtures.data("kxc_kdbx40_rich.kdbx"),
                                   key: CompositeKey(password: Fixtures.password, keyFileData: nil))
        #expect(db.settings.version == .v4_0)
        #expect(db.meta.databaseName == "Rich DB")
        let gh = try #require(db.allEntries().first { $0.title == "GitHub" })
        #expect(gh.username == "octocat")
        #expect(gh.password == "gh-pässwörd")
        #expect(gh.notes == "Some notes & stuff")
        #expect(gh.tags == ["tag1", "tag2"])
        #expect(gh.fields["Custom"]?.value == "custom value")
        #expect(gh.customFieldKeys == ["Custom", "otp"])
        #expect(gh.attachments == [Attachment(name: "hello.txt", data: Data("Hello attachment".utf8))])
        #expect(gh.customData["KPEX_TEST"] == "x")
        #expect(gh.history.count == 1)
        #expect(gh.history.first?.title == "GitHub old")
        #expect(gh.history.first?.password == "oldpass")
        let otp = try #require(gh.otp)
        #expect(otp.kind == .totp)
        #expect(otp.issuer == "GitHub")
        #expect(otp.account == "octocat")
        #expect(otp.secret == Data("12345678901234567890".utf8))
        #expect(otp.digits == 6)
        let bank = try #require(db.group(id: UUID(uuidString: "00010203-0405-0607-0809-0A0B0C0D0E0F")!))
        #expect(bank.name == "Sub")
        #expect(bank.entries.first?.password == "1234")
    }

    @Test func loadKeyFileProtected() throws {
        let kf = try Fixtures.data("kxc_keyfile.keyx")
        let db = try Database.load(data: Fixtures.data("kxc_keyfile.kdbx"),
                                   key: CompositeKey(password: Fixtures.password, keyFileData: kf))
        let e = try #require(db.allEntries().first { $0.title == "KeyFile Entry" })
        #expect(e.username == "kfuser")
        #expect(e.password == "kfpass")

        #expect(throws: DatabaseError.invalidCredentials) {
            _ = try Database.load(data: Fixtures.data("kxc_keyfile.kdbx"),
                                  key: CompositeKey(password: Fixtures.password, keyFileData: nil))
        }
    }

    @Test func wrongPasswordV31() throws {
        #expect(throws: DatabaseError.invalidCredentials) {
            _ = try Database.load(data: Fixtures.data("kxc_kdbx31_aes.kdbx"),
                                  key: CompositeKey(password: "wrong", keyFileData: nil))
        }
    }

    @Test func wrongPasswordV4() throws {
        #expect(throws: DatabaseError.invalidCredentials) {
            _ = try Database.load(data: Fixtures.data("kxc_kdbx40_rich.kdbx"),
                                  key: CompositeKey(password: "wrong", keyFileData: nil))
        }
    }

    @Test func roundTripFixtures() throws {
        for name in ["kxc_kdbx31_aes.kdbx", "kxc_kdbx40_rich.kdbx"] {
            let key = CompositeKey(password: Fixtures.password, keyFileData: nil)
            let db = try Database.load(data: Fixtures.data(name), key: key)
            // Keep the format but make the KDF cheap for the re-save.
            db.settings.kdf.rounds = 1000
            let saved = try db.save(key: key)
            let db2 = try Database.load(data: saved, key: key)
            #expect(db2 == db, "round trip of \(name)")
            #expect(db2.settings.version == db.settings.version)
        }
    }

    @Test func invalidFiles() {
        #expect(throws: DatabaseError.invalidSignature) {
            _ = try Database.load(data: Data("not a database at all".utf8), key: CompositeKey(password: "", keyFileData: nil))
        }
        var kdb = Data()
        kdb.appendLE(UInt32(0x9AA2_D903))
        kdb.appendLE(UInt32(0xB54B_FB65))
        kdb.append(Data(count: 120))
        #expect(throws: DatabaseError.kdb1Unsupported) {
            _ = try Database.load(data: kdb, key: CompositeKey(password: "", keyFileData: nil))
        }
    }
}

@Suite struct WriterTests {
    static let combos: [(KDBXVersion, CipherAlgorithm)] = [
        (.v3_1, .aes256), (.v3_1, .chaCha20), (.v3_1, .twofish),
        (.v4_0, .aes256), (.v4_0, .chaCha20), (.v4_0, .twofish),
        (.v4_1, .aes256), (.v4_1, .chaCha20), (.v4_1, .twofish),
    ]

    @Test(arguments: 0..<9) func roundTrip(_ i: Int) throws {
        let (version, cipher) = WriterTests.combos[i]
        let kdf: KdfParameters = version == .v3_1 ? .fastAes() : .fastArgon2()
        for compression in [true, false] {
            let (db, key) = try makeSampleDatabase(version: version, cipher: cipher, kdf: kdf, compression: compression)
            let data = try db.save(key: key)
            let db2 = try Database.load(data: data, key: key)
            #expect(db2.settings.version == version)
            #expect(db2.settings.cipher == cipher)
            #expect(db2.settings.compression == compression)
            #expect(db2.root == db.root)
            #expect(db2.meta == db.meta)
            #expect(db2 == db)
            // Saving twice yields different bytes (fresh seeds) but identical content.
            let data2 = try db2.save(key: key)
            #expect(data2 != data)
            #expect(try Database.load(data: data2, key: key) == db)

            #expect(throws: DatabaseError.invalidCredentials) {
                _ = try Database.load(data: data, key: CompositeKey(password: "nope", keyFileData: nil))
            }
        }
    }

    @Test func historyAndAttachmentsSurvive() throws {
        let (db, key) = try makeSampleDatabase(version: .v4_1, cipher: .aes256, kdf: .fastArgon2())
        let db2 = try Database.load(data: try db.save(key: key), key: key)
        let server = try #require(db2.allEntries().first { $0.title == "Server" })
        #expect(server.password == "new password")
        #expect(server.history.count == 1)
        #expect(server.history[0].password == "p@ss<w>rd&\"'")
        #expect(server.history[0].attachments.count == 2)
        #expect(server.fields["Secret PIN"] == ProtectedString(value: "4321", isProtected: true))
        #expect(server.notes == "multi\nline\n  indented  ")
        #expect(server.otp?.secret == Base32.decode("JBSWY3DPEHPK3PXP"))
    }

    @Test func argon2dAndV3Upgrade() throws {
        let (db, key) = try makeSampleDatabase(version: .v3_1, cipher: .aes256, kdf: .fastArgon2(.argon2d))
        let data = try db.save(key: key)
        #expect(db.settings.version == .v4_1) // Argon2 requires KDBX 4
        let db2 = try Database.load(data: data, key: key)
        #expect(db2.settings.kdf.kind == .argon2d)
    }

    @Test func keyFileDatabase() throws {
        let keyFile = CompositeKey.generateKeyFile()
        let key = CompositeKey(password: nil, keyFileData: keyFile)
        let db = Database.create(name: "KF", key: key)
        db.settings.kdf = .fastArgon2()
        let data = try db.save(key: key)
        #expect(try Database.load(data: data, key: key) == db)
        #expect(throws: DatabaseError.invalidCredentials) {
            _ = try Database.load(data: data, key: CompositeKey(password: "", keyFileData: keyFile))
        }
    }

    @Test func invalidXMLCharactersAreStripped() throws {
        let key = CompositeKey(password: "x", keyFileData: nil)
        let db = Database.create(name: "X", key: key)
        db.settings.kdf = .fastArgon2()
        var e = Entry()
        e.title = "bad\u{0001}chars\u{FFFF}ok"
        e.notes = "cr\r\nlf"
        try db.addEntry(e, to: db.root.id)
        let db2 = try Database.load(data: try db.save(key: key), key: key)
        let e2 = try #require(db2.entry(id: e.id))
        #expect(e2.title == "badcharsok")
        #expect(e2.notes == "cr\r\nlf")
    }

    @Test func thousandEntriesPerformance() throws {
        let key = CompositeKey(password: "perf", keyFileData: nil)
        let db = Database.create(name: "Perf", key: key)
        db.settings.kdf = .fastArgon2()
        for g in 0..<10 {
            var group = Group(name: "Group \(g)")
            for i in 0..<100 {
                var e = Entry()
                e.title = "Entry \(g)-\(i)"
                e.username = "user\(i)@example.com"
                e.password = String(repeating: "x", count: 16) + "\(i)"
                e.url = "https://site\(i).example.com"
                e.notes = "Notes for entry \(i)"
                e.fields["Extra"] = ProtectedString(value: "extra \(i)", isProtected: true)
                var h = e
                h.password = "old"
                e.history = [h]
                group.entries.append(e)
            }
            try db.addGroup(group, to: db.root.id)
        }
        let data = try db.save(key: key)
        let start = Date()
        let db2 = try Database.load(data: data, key: key)
        let elapsed = Date().timeIntervalSince(start)
        #expect(db2.allEntries().count == 1000)
        #expect(db2 == db)
        print("Loaded 1000 entries (+1000 history) in \(elapsed)s")
        #expect(elapsed < 5)
    }
}

@Suite struct DateTests {
    @Test func v4Dates() {
        let d = Date(timeIntervalSince1970: 1_700_000_000)
        let s = KDBXDate.encode(d, v4: true)
        #expect(KDBXDate.decode(s) == d)
        // 0001-01-01 is zero.
        #expect(KDBXDate.decode(Data(count: 8).base64EncodedString()) == Date(timeIntervalSince1970: -62_135_596_800))
    }

    @Test func isoDates() {
        let d = Date(timeIntervalSince1970: 1_700_000_000)
        #expect(KDBXDate.encode(d, v4: false) == "2023-11-14T22:13:20Z")
        #expect(KDBXDate.decode("2023-11-14T22:13:20Z") == d)
        #expect(KDBXDate.decode("2023-11-14T23:13:20+01:00") == d)
        #expect(KDBXDate.decode("1969-12-31T23:59:59Z") == Date(timeIntervalSince1970: -1))
        #expect(KDBXDate.encode(Date(timeIntervalSince1970: -1), v4: false) == "1969-12-31T23:59:59Z")
    }
}

@Suite struct UtilTests {
    @Test func gzipRoundTrip() throws {
        let input = Data((0..<200_000).map { UInt8($0 % 7) })
        let c = try Gzip.compress(input)
        #expect(c.count < input.count)
        #expect(c.prefix(2) == Data([0x1F, 0x8B]))
        #expect(try Gzip.decompress(c) == input)
        #expect(throws: DatabaseError.self) { _ = try Gzip.decompress(Data([1, 2, 3, 4])) }
    }

    @Test func base32() {
        #expect(Base32.decode("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ") == Data("12345678901234567890".utf8))
        #expect(Base32.decode("mzxw6ytboi======") == Data("foobar".utf8))
        #expect(Base32.encode(Data("foobar".utf8)) == "MZXW6YTBOI")
        #expect(Base32.encode(Data("foobar".utf8), padding: true) == "MZXW6YTBOI======")
        #expect(Base32.decode("not base32!") == nil)
    }

    @Test func xmlEscape() {
        #expect(XMLWriter.escape("a<b>&\"'", attribute: false) == "a&lt;b&gt;&amp;&quot;&apos;")
        #expect(XMLWriter.escape("x\u{0}y\u{1B}z", attribute: false) == "xyz")
        #expect(XMLWriter.escape("plain", attribute: false) == "plain")
    }
}

@Suite struct CompositeKeyTests {
    @Test func passwordOnly() {
        let k = CompositeKey(password: "abc", keyFileData: nil)
        #expect(k.rawKey() == Hash.sha256(Hash.sha256(Data("abc".utf8))))
    }

    @Test func keyFileFormats() throws {
        let raw32 = Data((0..<32).map { UInt8($0) })
        #expect(CompositeKey.keyFromKeyFile(raw32) == raw32)
        let hex64 = Data(raw32.hexString.utf8)
        #expect(CompositeKey.keyFromKeyFile(hex64) == raw32)
        let other = Data("some arbitrary file contents".utf8)
        #expect(CompositeKey.keyFromKeyFile(other) == Hash.sha256(other))

        let v1 = """
        <?xml version="1.0" encoding="utf-8"?>
        <KeyFile><Meta><Version>1.00</Version></Meta><Key><Data>\(raw32.base64EncodedString())</Data></Key></KeyFile>
        """
        #expect(CompositeKey.keyFromKeyFile(Data(v1.utf8)) == raw32)

        let kxc = try Fixtures.data("kxc_keyfile.keyx")
        #expect(CompositeKey.keyFromKeyFile(kxc) == Data(hexString: "81A4276BFF692451B65CCAE919359DBF32AB4C0CAC04585C285E26F62FF94C29"))

        let generated = CompositeKey.generateKeyFile()
        let key = CompositeKey.keyFromKeyFile(generated)
        #expect(key.count == 32)
        #expect(key != Hash.sha256(generated))

        // Bad hash → not accepted as XML v2 key; falls back to hashing the file.
        let bad = String(decoding: generated, as: UTF8.self).replacingOccurrences(of: "Hash=\"", with: "Hash=\"0")
        let badData = Data(bad.utf8)
        #expect(CompositeKey.keyFromKeyFile(badData) == Hash.sha256(badData))
    }
}

/// Files we wrote, then modified and re-saved by KeePassXC (KDBX 4.1, Argon2id/AES and Argon2d/ChaCha20).
@Suite struct KeePassXCResavedFixtureTests {
    @Test(arguments: [("kxc_kdbx41_argon2id_aes.kdbx", CipherAlgorithm.aes256, KdfParameters.Kind.argon2id),
                      ("kxc_kdbx41_chacha20_argon2d.kdbx", CipherAlgorithm.chaCha20, KdfParameters.Kind.argon2d)])
    func load(_ name: String, _ cipher: CipherAlgorithm, _ kind: KdfParameters.Kind) throws {
        let key = CompositeKey(password: Fixtures.password, keyFileData: nil)
        let db = try Database.load(data: Fixtures.data(name), key: key)
        #expect(db.settings.version == .v4_1)
        #expect(db.settings.cipher == cipher)
        #expect(db.settings.kdf.kind == kind)
        let added = try #require(db.allEntries().first { $0.title == "Written by KeePassXC" })
        #expect(added.username == "kxc")
        #expect(added.password == "fromkxc")
        let server = try #require(db.allEntries().first { $0.title == "Server" })
        #expect(server.fields["Secret PIN"]?.value == "4321")
        #expect(server.history.count == 1)
        #expect(server.otp != nil)
        // Round trip.
        let db2 = try Database.load(data: try db.save(key: key), key: key)
        #expect(db2 == db)
    }
}
