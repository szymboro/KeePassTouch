import Foundation
@testable import KeePassCore

enum Fixtures {
    static let dir = URL(fileURLWithPath: #filePath).deletingLastPathComponent().appendingPathComponent("Fixtures")

    static func data(_ name: String) throws -> Data {
        try Data(contentsOf: dir.appendingPathComponent(name))
    }

    static let password = "test123"
}

extension KdfParameters {
    /// Very cheap KDF settings so tests run fast.
    static func fastArgon2(_ kind: Kind = .argon2id) -> KdfParameters {
        KdfParameters(kind: kind, salt: Random.bytes(32), rounds: 0, iterations: 1, memory: 64 * 1024,
                      parallelism: 1, version: 0x13)
    }

    static func fastAes() -> KdfParameters {
        KdfParameters(kind: .aesKdf, salt: Random.bytes(32), rounds: 1000, iterations: 1, memory: 64 * 1024,
                      parallelism: 1, version: 0x13)
    }
}

/// Runs keepassxc-cli if installed. Returns nil if the tool is unavailable.
func runKeePassXCCLI(_ args: [String], stdin: String) -> (status: Int32, out: String, err: String)? {
    let candidates = ["/usr/bin/keepassxc-cli", "/usr/local/bin/keepassxc-cli", "/opt/homebrew/bin/keepassxc-cli"]
    guard let exe = candidates.first(where: { FileManager.default.isExecutableFile(atPath: $0) }) else {
        print("keepassxc-cli not found")
        return nil
    }
    let p = Process()
    p.executableURL = URL(fileURLWithPath: exe)
    p.arguments = args
    let inPipe = Pipe(), outPipe = Pipe(), errPipe = Pipe()
    p.standardInput = inPipe
    p.standardOutput = outPipe
    p.standardError = errPipe
    var env = ProcessInfo.processInfo.environment
    env["QT_QPA_PLATFORM"] = "offscreen"
    p.environment = env
    do { try p.run() } catch {
        print("keepassxc-cli failed to launch: \(error)")
        return nil
    }
    inPipe.fileHandleForWriting.write(Data(stdin.utf8))
    try? inPipe.fileHandleForWriting.close()
    let out = outPipe.fileHandleForReading.readDataToEndOfFile()
    let err = errPipe.fileHandleForReading.readDataToEndOfFile()
    p.waitUntilExit()
    return (p.terminationStatus, String(decoding: out, as: UTF8.self), String(decoding: err, as: UTF8.self))
}

func tempFile(_ name: String) -> URL {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent("KeePassCoreTests-\(ProcessInfo.processInfo.processIdentifier)")
    try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    return dir.appendingPathComponent(name)
}

/// A database with a variety of content for round-trip tests.
func makeSampleDatabase(version: KDBXVersion, cipher: CipherAlgorithm, kdf: KdfParameters,
                        compression: Bool = true) throws -> (Database, CompositeKey) {
    let key = CompositeKey(password: "pässword ✓", keyFileData: nil)
    let db = Database.create(name: "Sample <DB> & \"quotes\"", key: key)
    db.settings = DatabaseSettings(cipher: cipher, kdf: kdf, compression: compression, version: version)
    db.meta.customIcons[UUID()] = Data([0x89, 0x50, 0x4E, 0x47, 1, 2, 3])
    db.meta.customData["plugin.key"] = "value"

    var work = Group(name: "Work")
    work.notes = "Work notes"
    work.tags = version == .v4_1 ? ["office"] : []
    try db.addGroup(work, to: db.root.id)

    var e = Entry()
    e.title = "Server"
    e.username = "root"
    e.password = "p@ss<w>rd&\"'"
    e.url = "ssh://example.com"
    e.notes = "multi\nline\n  indented  "
    e.fields["Custom"] = ProtectedString(value: "plain custom")
    e.fields["Secret PIN"] = ProtectedString(value: "4321", isProtected: true)
    e.fields["otp"] = ProtectedString(value: "otpauth://totp/Ex:me?secret=JBSWY3DPEHPK3PXP&issuer=Ex", isProtected: true)
    e.tags = ["a", "b c"]
    e.attachments = [Attachment(name: "file.bin", data: Data((0..<300).map { UInt8($0 % 256) })),
                     Attachment(name: "dup.bin", data: Data("same".utf8))]
    e.foregroundColor = "#FF0000"
    e.autoType = AutoType(enabled: true, dataTransferObfuscation: 1, defaultSequence: "{USERNAME}{TAB}{PASSWORD}{ENTER}",
                          associations: [.init(window: "Firefox*", keystrokeSequence: "{PASSWORD}")])
    if version.isV4 { e.customData["k"] = "v" }
    try db.addEntry(e, to: work.id)
    // Generate history.
    var e2 = db.entry(id: e.id)!
    e2.password = "new password"
    try db.updateEntry(e2)

    var e3 = Entry()
    e3.title = "Unicode ✓ 日本語 \u{1F511}"
    e3.password = ""
    e3.attachments = [Attachment(name: "dup2.bin", data: Data("same".utf8))]
    try db.addEntry(e3, to: db.root.id)
    return (db, key)
}
