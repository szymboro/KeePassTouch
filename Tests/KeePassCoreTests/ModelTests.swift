import Foundation
import Testing
@testable import KeePassCore

@Suite struct OTPTests {
    static let sha1Secret = Data("12345678901234567890".utf8)
    static let sha256Secret = Data("12345678901234567890123456789012".utf8)
    static let sha512Secret = Data("1234567890123456789012345678901234567890123456789012345678901234".utf8)

    // RFC 6238 Appendix B.
    static let vectors: [(Int64, String, String, String)] = [
        (59, "94287082", "46119246", "90693936"),
        (1_111_111_109, "07081804", "68084774", "25091201"),
        (1_111_111_111, "14050471", "67062674", "99943326"),
        (1_234_567_890, "89005924", "91819424", "93441116"),
        (2_000_000_000, "69279037", "90698825", "38618901"),
        (20_000_000_000, "65353130", "77737706", "47863826"),
    ]

    @Test func rfc6238() {
        for (t, s1, s256, s512) in OTPTests.vectors {
            let date = Date(timeIntervalSince1970: TimeInterval(t))
            #expect(OTPConfig(secret: OTPTests.sha1Secret, digits: 8, algorithm: .sha1).code(at: date) == s1)
            #expect(OTPConfig(secret: OTPTests.sha256Secret, digits: 8, algorithm: .sha256).code(at: date) == s256)
            #expect(OTPConfig(secret: OTPTests.sha512Secret, digits: 8, algorithm: .sha512).code(at: date) == s512)
        }
    }

    @Test func rfc4226() {
        let expected = ["755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583", "399871", "520489"]
        for (i, code) in expected.enumerated() {
            let c = OTPConfig(kind: .hotp, secret: OTPTests.sha1Secret, counter: UInt64(i))
            #expect(c.code(at: Date()) == code)
        }
    }

    @Test func parseURI() throws {
        let c = try #require(OTPConfig(uri: "otpauth://totp/ACME%20Co:john.doe@email.com?secret=HXDMVJECJJWSRB3HWIZR4IFUGFTMXBOZ&issuer=ACME%20Co&algorithm=SHA256&digits=8&period=60"))
        #expect(c.kind == .totp)
        #expect(c.issuer == "ACME Co")
        #expect(c.account == "john.doe@email.com")
        #expect(c.algorithm == .sha256)
        #expect(c.digits == 8)
        #expect(c.period == 60)
        #expect(c.secret == Base32.decode("HXDMVJECJJWSRB3HWIZR4IFUGFTMXBOZ"))
        // Round trip through `uri`.
        #expect(OTPConfig(uri: c.uri) == c)

        let h = try #require(OTPConfig(uri: "otpauth://hotp/Test?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&counter=5"))
        #expect(h.kind == .hotp)
        #expect(h.counter == 5)
        #expect(h.account == "Test")
        #expect(OTPConfig(uri: h.uri) == h)

        #expect(OTPConfig(uri: "otpauth://totp/x?digits=6") == nil)
        #expect(OTPConfig(uri: "https://example.com") == nil)
    }

    @Test func steam() throws {
        let s1 = try #require(OTPConfig(uri: "otpauth://totp/Steam:me?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&encoder=steam"))
        #expect(s1.kind == .steam)
        #expect(s1.digits == 5)
        let s2 = try #require(OTPConfig(uri: "steam://GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"))
        #expect(s2.kind == .steam)
        let code = s1.code(at: Date(timeIntervalSince1970: 59))
        #expect(code.count == 5)
        #expect(code.allSatisfy { "23456789BCDFGHJKMNPQRTVWXY".contains($0) })
        #expect(code == s2.code(at: Date(timeIntervalSince1970: 59)))
        #expect(OTPConfig(uri: s1.uri)?.kind == .steam)
    }

    @Test func keePassXCFields() throws {
        var e = Entry()
        e.fields["TimeOtp-Secret-Base32"] = ProtectedString(value: "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", isProtected: true)
        e.fields["TimeOtp-Period"] = ProtectedString(value: "30")
        e.fields["TimeOtp-Length"] = ProtectedString(value: "8")
        e.fields["TimeOtp-Algorithm"] = ProtectedString(value: "HMAC-SHA-256")
        let c = try #require(e.otp)
        #expect(c.kind == .totp && c.digits == 8 && c.algorithm == .sha256)
        #expect(c.secret == OTPTests.sha1Secret)

        var e2 = Entry()
        e2.fields["TOTP Seed"] = ProtectedString(value: "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")
        e2.fields["TOTP Settings"] = ProtectedString(value: "30;S")
        #expect(e2.otp?.kind == .steam)

        var e3 = Entry()
        e3.fields["otp"] = ProtectedString(value: "key=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&size=8&step=60")
        #expect(e3.otp?.digits == 8)
        #expect(e3.otp?.period == 60)

        var e4 = Entry()
        e4.fields["HmacOtp-Secret"] = ProtectedString(value: "12345678901234567890")
        e4.fields["HmacOtp-Counter"] = ProtectedString(value: "1")
        #expect(e4.otp?.code(at: Date()) == "287082")

        var e5 = Entry()
        #expect(e5.otp == nil)
        e5.setOTP(c)
        #expect(e5.otp == c)
        #expect(e5.fields["otp"]?.isProtected == true)
    }

    @Test func otherFormats() throws {
        // KeeOtp HOTP with hash mode, counter defaults when absent.
        let k = try #require(OTPConfig(fields: ["otp": "key=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&type=hotp&otpHashMode=Sha256"]))
        #expect(k.kind == .hotp && k.algorithm == .sha256 && k.counter == OTPConfig.defaultCounter)
        // Issuer taken from the label when the parameter is missing; issuer-only config round-trips.
        let l = try #require(OTPConfig(uri: "otpauth://totp/Example%3Aalice?secret=JBSWY3DPEHPK3PXP"))
        #expect(l.issuer == "Example" && l.account == "alice")
        let i = OTPConfig(secret: OTPTests.sha1Secret, issuer: "Only Issuer")
        #expect(OTPConfig(uri: i.uri) == i)
        // Unknown algorithm falls back to SHA-1; HOTP via KeePass hex secret.
        #expect(OTPConfig(uri: "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&algorithm=MD5")?.algorithm == .sha1)
        #expect(OTPConfig(fields: ["TimeOtp-Secret-Base32": "JBSWY3DPEHPK3PXP", "TimeOtp-Algorithm": "HMAC-MD5"])?.algorithm == .sha1)
        let h = try #require(OTPConfig(fields: ["HmacOtp-Secret-Hex": "3132333435363738393031323334353637383930",
                                                "HmacOtp-Counter": "9"]))
        #expect(h.code(at: Date()) == "520489")
    }

    @Test func remaining() {
        let c = OTPConfig(secret: OTPTests.sha1Secret)
        #expect(c.remainingSeconds(at: Date(timeIntervalSince1970: 59)) == 1)
        #expect(c.remainingSeconds(at: Date(timeIntervalSince1970: 60)) == 30)
    }
}

@Suite struct PasswordGeneratorTests {
    @Test func charsets() {
        var o = PasswordGenerator.Options()
        o.length = 64
        o.upper = false; o.lower = false; o.special = false; o.digits = true
        let p = PasswordGenerator.generate(o)
        #expect(p.count == 64)
        #expect(p.allSatisfy { $0.isNumber })

        var all = PasswordGenerator.Options()
        all.length = 12
        all.minus = true; all.underline = true; all.space = true; all.brackets = true; all.extended = true
        for _ in 0..<50 {
            let s = PasswordGenerator.generate(all)
            #expect(s.count == 12)
            // At least one of each of the 10... selected sets (9 here).
            #expect(s.contains { PasswordGenerator.uppercaseChars.contains($0) })
            #expect(s.contains { PasswordGenerator.lowercaseChars.contains($0) })
            #expect(s.contains { PasswordGenerator.digitChars.contains($0) })
            #expect(s.contains("-") && s.contains("_") && s.contains(" "))
            #expect(s.contains { PasswordGenerator.extendedChars.contains($0) })
        }
    }

    @Test func ambiguous() {
        var o = PasswordGenerator.Options()
        o.length = 200
        o.excludeAmbiguous = true
        let p = PasswordGenerator.generate(o)
        #expect(!p.contains { "iI|lLoO01".contains($0) })
    }

    @Test func emptyOptions() {
        var o = PasswordGenerator.Options()
        o.upper = false; o.lower = false; o.digits = false; o.special = false
        #expect(PasswordGenerator.generate(o) == "")
        o.upper = true
        o.length = 0
        #expect(PasswordGenerator.generate(o) == "")
    }

    @Test func entropy() {
        #expect(PasswordGenerator.entropyBits(of: "") == 0)
        let e = PasswordGenerator.entropyBits(of: "abcdefgh")
        #expect(abs(e - 8 * log2(26.0)) < 0.001)
        #expect(PasswordGenerator.entropyBits(of: "Abc123!?xyZ") > PasswordGenerator.entropyBits(of: "abcdefghijk"))
        #expect(PasswordGenerator.entropyBits(of: "aaaaaaaaaaaaaaaa") < 20)
    }
}

@Suite struct TreeTests {
    func makeDB() -> Database {
        let db = Database.create(name: "Tree", key: CompositeKey(password: "x", keyFileData: nil))
        db.settings.kdf = .fastArgon2()
        return db
    }

    @Test func generatorIsKeePassTouch() {
        #expect(makeDB().meta.generator == "KeePassTouch")
    }

    @Test func addFindMove() throws {
        let db = makeDB()
        let a = Group(name: "A"), b = Group(name: "B")
        try db.addGroup(a, to: db.root.id)
        try db.addGroup(b, to: a.id)
        var e = Entry()
        e.title = "E"
        try db.addEntry(e, to: b.id)
        #expect(db.parentGroupID(of: e.id) == b.id)
        #expect(db.parentGroupID(of: b.id) == a.id)
        #expect(throws: DatabaseOperationError.duplicateID(e.id)) { try db.addEntry(e, to: a.id) }
        #expect(throws: DatabaseOperationError.cyclicMove) { try db.move(nodeID: a.id, to: b.id) }
        #expect(throws: DatabaseOperationError.cannotModifyRoot) { try db.move(nodeID: db.root.id, to: a.id) }
        try db.move(nodeID: e.id, to: db.root.id)
        #expect(db.parentGroupID(of: e.id) == db.root.id)
        #expect(db.entry(id: e.id)?.previousParentGroup == b.id)
        #expect(db.group(id: b.id)?.entries.isEmpty == true)
    }

    @Test func updateEntryHistory() throws {
        let db = makeDB()
        db.meta.historyMaxItems = 3
        var e = Entry()
        e.title = "v0"
        try db.addEntry(e, to: db.root.id)
        for i in 1...5 {
            var cur = db.entry(id: e.id)!
            cur.title = "v\(i)"
            try db.updateEntry(cur)
        }
        let final = db.entry(id: e.id)!
        #expect(final.title == "v5")
        #expect(final.history.map(\.title) == ["v2", "v3", "v4"])
        #expect(final.history.allSatisfy { $0.history.isEmpty })
        // No change → no new history.
        try db.updateEntry(final)
        #expect(db.entry(id: e.id)!.history.count == 3)
    }

    @Test func updateGroupKeepsChildren() throws {
        let db = makeDB()
        var g = Group(name: "G")
        try db.addGroup(g, to: db.root.id)
        try db.addEntry(Entry(), to: g.id)
        g.name = "Renamed"
        g.entries = []
        try db.updateGroup(g)
        #expect(db.group(id: g.id)?.name == "Renamed")
        #expect(db.group(id: g.id)?.entries.count == 1)
    }

    @Test func recycleBin() throws {
        let db = makeDB()
        let g = Group(name: "G")
        try db.addGroup(g, to: db.root.id)
        var e = Entry()
        e.title = "Trash me"
        try db.addEntry(e, to: g.id)
        #expect(db.recycleBinGroupID == nil)
        try db.delete(nodeID: e.id)
        let bin = try #require(db.recycleBinGroupID)
        #expect(db.parentGroupID(of: e.id) == bin)
        #expect(db.group(id: bin)?.name == "Recycle Bin")
        #expect(db.parentGroupID(of: bin) == db.root.id)
        #expect(db.deletedObjects.isEmpty)
        #expect(db.search("trash").isEmpty)
        #expect(db.search("trash", includeRecycleBin: true).count == 1)

        // Group deletion also goes to the bin; deleting from the bin is permanent.
        try db.delete(nodeID: g.id)
        #expect(db.parentGroupID(of: g.id) == bin)
        try db.delete(nodeID: e.id)
        #expect(db.entry(id: e.id) == nil)
        #expect(db.deletedObjects.map(\.uuid) == [e.id])
        try db.emptyRecycleBin()
        #expect(db.group(id: bin)?.groups.isEmpty == true)
        #expect(db.deletedObjects.map(\.uuid).contains(g.id))

        // Persisted.
        let key = CompositeKey(password: "x", keyFileData: nil)
        let db2 = try Database.load(data: try db.save(key: key), key: key)
        #expect(db2.recycleBinGroupID == bin)
        #expect(db2.deletedObjects == db.deletedObjects)
    }

    @Test func permanentDeleteWithoutBin() throws {
        let db = makeDB()
        db.meta.recycleBinEnabled = false
        var g = Group(name: "G")
        let e = Entry()
        g.entries = [e]
        try db.addGroup(g, to: db.root.id)
        try db.delete(nodeID: g.id)
        #expect(db.group(id: g.id) == nil)
        #expect(Set(db.deletedObjects.map(\.uuid)) == [g.id, e.id])
        #expect(db.recycleBinGroupID == nil)
    }

    @Test func search() throws {
        let db = makeDB()
        var e = Entry()
        e.title = "My Bank"
        e.username = "JohnDoe"
        e.url = "https://bank.example"
        e.tags = ["Finance"]
        e.fields["Account"] = ProtectedString(value: "IBAN123")
        e.fields["PIN"] = ProtectedString(value: "9999", isProtected: true)
        try db.addEntry(e, to: db.root.id)
        #expect(db.search("bank").count == 1)
        #expect(db.search("johndoe").count == 1)
        #expect(db.search("finance").count == 1)
        #expect(db.search("iban").count == 1)
        #expect(db.search("9999").isEmpty)
        #expect(db.search("").isEmpty)
        #expect(db.allEntries().count == 1)
    }

    @Test func entryAccessors() {
        var e = Entry()
        e.password = "x"
        #expect(e.fields["Password"]?.isProtected == true)
        e.fields["Zeta"] = ProtectedString(value: "z")
        e.fields["Alpha"] = ProtectedString(value: "a")
        #expect(e.customFieldKeys == ["Alpha", "Zeta"])
    }
}

@Suite struct OTPQRPayloadTests {
    @Test func classifiesScannedText() {
        let uri = "otpauth://totp/ACME%20Co:john@example.com?secret=HXDMVJECJJWSRB3HWIZR4IFUGFTMXBOZ&issuer=ACME%20Co&algorithm=SHA1&digits=6&period=30"
        guard case .otp(let stored, let config) = OTPQRPayload(scanned: "  \(uri)\n") else {
            Issue.record("expected otp"); return
        }
        #expect(stored == uri)
        #expect(config.issuer == "ACME Co")
        #expect(config.account == "john@example.com")
        #expect(config.kind == .totp)

        if case .otp(_, let hotp) = OTPQRPayload(scanned: "OTPAUTH://hotp/x?secret=JBSWY3DPEHPK3PXP&counter=7") {
            #expect(hotp.kind == .hotp)
            #expect(hotp.counter == 7)
        } else {
            Issue.record("expected hotp")
        }
        #expect(OTPQRPayload(scanned: "otpauth-migration://offline?data=CjEKCkhlbGxvId6tvu8") == .migration)
        #expect(OTPQRPayload(scanned: "otpauth://totp/x?issuer=nosecret") == .invalidOTP)
        #expect(OTPQRPayload(scanned: "otpauth://foo/x?secret=JBSWY3DPEHPK3PXP") == .invalidOTP)
        #expect(OTPQRPayload(scanned: "https://example.com") == .notOTP)
        #expect(OTPQRPayload(scanned: "https://example.com").errorMessage != nil)
        #expect(OTPQRPayload(scanned: uri).errorMessage == nil)
    }
}
