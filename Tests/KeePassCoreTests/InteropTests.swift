import Foundation
import Testing
@testable import KeePassCore

/// Verifies that databases written by KeePassCore open in KeePassXC (keepassxc-cli), when installed.
@Suite struct InteropTests {
    @Test(arguments: 0..<9) func keepassxcOpensOurFiles(_ i: Int) throws {
        let (version, cipher) = WriterTests.combos[i]
        // KeePassXC's AES-KDF minimum is fine at 1000 rounds; Argon2 needs >= 8 KiB.
        let kdf: KdfParameters = version == .v3_1 ? .fastAes() : .fastArgon2(i % 2 == 0 ? .argon2id : .argon2d)
        let (db, key) = try makeSampleDatabase(version: version, cipher: cipher, kdf: kdf)
        let url = tempFile("interop-\(i).kdbx")
        try db.save(key: key).write(to: url)
        defer { try? FileManager.default.removeItem(at: url) }

        guard let ls = runKeePassXCCLI(["ls", "-R", "-q", url.path], stdin: "pässword ✓\n") else {
            print("keepassxc-cli not available; skipping")
            return
        }
        #expect(ls.status == 0, "ls failed: \(ls.err)")
        #expect(ls.out.contains("Server"))
        #expect(ls.out.contains("Work/"))

        let show = runKeePassXCCLI(["show", "-q", "-s", "-a", "Password", "-a", "Secret PIN", "-a", "Notes",
                                    url.path, "Work/Server"], stdin: "pässword ✓\n")
        #expect(show?.status == 0, "show failed: \(show?.err ?? "")")
        #expect(show?.out == "new password\n4321\nmulti\nline\n  indented  \n")

        let info = runKeePassXCCLI(["db-info", "-q", url.path], stdin: "pässword ✓\n")
        #expect(info?.out.contains("Sample <DB>") == true)

        let totp = runKeePassXCCLI(["show", "-q", "-t", url.path, "Work/Server"], stdin: "pässword ✓\n")
        let expected = OTPConfig(uri: "otpauth://totp/Ex:me?secret=JBSWY3DPEHPK3PXP&issuer=Ex")!
        let codeNow = totp?.out.trimmingCharacters(in: .whitespacesAndNewlines)
        let now = Date()
        #expect([expected.code(at: now), expected.code(at: now.addingTimeInterval(-30))].contains(codeNow ?? ""))
    }

    /// Modifications made by KeePassXC to a file we wrote load back correctly.
    @Test func keepassxcModifiesOurFile() throws {
        let (db, key) = try makeSampleDatabase(version: .v4_1, cipher: .chaCha20, kdf: .fastArgon2())
        let url = tempFile("interop-modify.kdbx")
        try db.save(key: key).write(to: url)
        defer { try? FileManager.default.removeItem(at: url) }
        guard let add = runKeePassXCCLI(["add", "-q", "-u", "kxcuser", "-p", url.path, "Added By KXC"],
                                        stdin: "pässword ✓\nkxc-pw\n") else {
            print("keepassxc-cli not available; skipping")
            return
        }
        #expect(add.status == 0, "add failed: \(add.err)")
        let db2 = try Database.load(data: Data(contentsOf: url), key: key)
        let added = try #require(db2.allEntries().first { $0.title == "Added By KXC" })
        #expect(added.username == "kxcuser")
        #expect(added.password == "kxc-pw")
        let server = try #require(db2.allEntries().first { $0.title == "Server" })
        #expect(server.history.count == 1)
        #expect(server.attachments.count == 2)
    }
}

/// Fixtures written by KeePassCore (KeePassXC's CLI cannot choose cipher/KDF), verified with keepassxc-cli.
/// Regenerate with `KEEPASSCORE_GENERATE_FIXTURES=1 swift test --build-system native --filter OwnFixtureTests`.
@Suite struct OwnFixtureTests {
    static let files: [(String, KDBXVersion, CipherAlgorithm, KdfParameters.Kind)] = [
        ("kpc_kdbx41_argon2id_aes.kdbx", .v4_1, .aes256, .argon2id),
        ("kpc_kdbx41_chacha20.kdbx", .v4_1, .chaCha20, .argon2d),
        ("kpc_kdbx31_twofish.kdbx", .v3_1, .twofish, .aesKdf),
    ]

    @Test func generateIfRequested() throws {
        guard ProcessInfo.processInfo.environment["KEEPASSCORE_GENERATE_FIXTURES"] == "1" else { return }
        for (name, version, cipher, kind) in OwnFixtureTests.files {
            let kdf: KdfParameters = kind == .aesKdf ? .fastAes() : .fastArgon2(kind)
            let (db, _) = try makeSampleDatabase(version: version, cipher: cipher, kdf: kdf)
            let key = CompositeKey(password: Fixtures.password, keyFileData: nil)
            try db.save(key: key).write(to: Fixtures.dir.appendingPathComponent(name))
        }
    }

    @Test(arguments: 0..<3) func load(_ i: Int) throws {
        let (name, version, cipher, kind) = OwnFixtureTests.files[i]
        let db = try Database.load(data: Fixtures.data(name), key: CompositeKey(password: Fixtures.password, keyFileData: nil))
        #expect(db.settings.version == version)
        #expect(db.settings.cipher == cipher)
        #expect(db.settings.kdf.kind == kind)
        let server = try #require(db.allEntries().first { $0.title == "Server" })
        #expect(server.username == "root")
        #expect(server.password == "new password")
        #expect(server.history.first?.password == "p@ss<w>rd&\"'")
        #expect(server.attachments.map(\.name) == ["file.bin", "dup.bin"])
        #expect(server.otp?.issuer == "Ex")
        #expect(db.meta.databaseName == "Sample <DB> & \"quotes\"")
    }
}
