import Foundation

/// Master key built from a password, a key file and/or a (YubiKey HMAC-SHA1) challenge-response.
public struct CompositeKey: Sendable {
    /// SHA-256 of the UTF-8 password, if any.
    let passwordHash: Data?
    /// 32-byte key derived from the key file, if any.
    let keyFileKey: Data?
    /// Raw challenge-response output (20-byte HMAC-SHA1) for this file's challenge, if any.
    let challengeResponse: Data?

    /// - Parameters:
    ///   - password: nil means "no password component" (an empty string is a valid component).
    ///   - keyFileData: key file contents: XML v1.0/v2.0, 32 raw bytes, 64 hex chars, or any file (SHA-256).
    public init(password: String?, keyFileData: Data?) {
        self.init(password: password, keyFileData: keyFileData, challengeResponse: nil)
    }

    /// - Parameter challengeResponse: the raw HMAC-SHA1 response (20 bytes) of the hardware key to
    ///   `KDBXChallenge.challengeBytes(forSeed:)` of this file's / database's challenge seed. nil = no
    ///   challenge-response component.
    public init(password: String?, keyFileData: Data?, challengeResponse: Data?) {
        passwordHash = password.map { Hash.sha256(Data($0.utf8)) }
        keyFileKey = keyFileData.map(CompositeKey.keyFromKeyFile)
        self.challengeResponse = challengeResponse
    }

    /// True if the key has a challenge-response component.
    public var hasChallengeResponse: Bool { challengeResponse != nil }

    /// The already-hashed components, for handing an unlocked key to another process (the AutoFill
    /// extension) without keeping the plaintext password. Restore with `init(passwordHash:keyFileKey:challengeResponse:)`.
    public var components: (passwordHash: Data?, keyFileKey: Data?, challengeResponse: Data?) {
        (passwordHash, keyFileKey, challengeResponse)
    }

    /// Rebuilds a key from `components`.
    public init(passwordHash: Data?, keyFileKey: Data?, challengeResponse: Data?) {
        self.passwordHash = passwordHash
        self.keyFileKey = keyFileKey
        self.challengeResponse = challengeResponse
    }

    /// SHA-256 of the concatenation of the static component hashes (password, key file).
    /// Like KeePassXC's `CompositeKey::rawKey()` this excludes the challenge-response component
    /// (keepassxc src/keys/CompositeKey.cpp:55-68).
    public func rawKey() -> Data {
        var d = Data()
        if let p = passwordHash { d.append(p) }
        if let k = keyFileKey { d.append(k) }
        return Hash.sha256(d)
    }

    /// KeePassXC's challenge result: SHA-256 over the responses of all CR keys (we support one).
    /// keepassxc src/keys/CompositeKey.cpp:135-160 (`challenge`): `cryptoHash.addData(key->rawKey())`
    /// for each ChallengeResponseKey, where rawKey() is the raw 20-byte response (ChallengeResponseKey.cpp:31-34).
    var challengeResponseHash: Data? {
        challengeResponse.map { Hash.sha256($0) }
    }

    /// KeePassXC `CompositeKey::rawKey(&seed, ...)` (CompositeKey.cpp:85-107):
    /// SHA256(passwordHash || keyFileKey || SHA256(response)). Used as KDF input for KDBX4.
    func rawKeyIncludingChallengeResponse() -> Data {
        var d = Data()
        if let p = passwordHash { d.append(p) }
        if let k = keyFileKey { d.append(k) }
        if let c = challengeResponseHash { d.append(c) }
        return Hash.sha256(d)
    }

    /// Generates a new random KeePass XML v2.0 key file.
    public static func generateKeyFile() -> Data {
        let key = Random.bytes(32)
        let hash = Hash.sha256(key).prefix(4).hexString.uppercased()
        let hex = key.hexString.uppercased()
        var groups: [String] = []
        var i = hex.startIndex
        while i < hex.endIndex {
            let j = hex.index(i, offsetBy: 8, limitedBy: hex.endIndex) ?? hex.endIndex
            groups.append(String(hex[i..<j]))
            i = j
        }
        let line1 = groups.prefix(4).joined(separator: " ")
        let line2 = groups.dropFirst(4).joined(separator: " ")
        let xml = """
        <?xml version="1.0" encoding="utf-8"?>
        <KeyFile>
        \t<Meta>
        \t\t<Version>2.0</Version>
        \t</Meta>
        \t<Key>
        \t\t<Data Hash="\(hash)">
        \t\t\t\(line1)
        \t\t\t\(line2)
        \t\t</Data>
        \t</Key>
        </KeyFile>

        """
        return Data(xml.utf8)
    }

    static func keyFromKeyFile(_ data: Data) -> Data {
        if let xmlKey = parseXMLKeyFile(data) { return xmlKey }
        if data.count == 32 { return data }
        if data.count == 64, let s = String(data: data, encoding: .ascii), let hex = Data(hexString: s), hex.count == 32 {
            return hex
        }
        return Hash.sha256(data)
    }

    private static func parseXMLKeyFile(_ data: Data) -> Data? {
        // Quick reject for binary files.
        let firstNonSpace = data.prefix(64).first { ![0x20, 0x09, 0x0A, 0x0D, 0xEF, 0xBB, 0xBF].contains($0) }
        guard firstNonSpace == UInt8(ascii: "<") else { return nil }
        guard let doc = try? XMLTreeBuilder.parse(data), doc.name == "KeyFile",
              let keyNode = doc.child("Key"), let dataNode = keyNode.child("Data") else { return nil }
        let versionText = doc.child("Meta")?.child("Version")?.text.trimmingCharacters(in: .whitespacesAndNewlines) ?? "1.0"
        let text = dataNode.text.trimmingCharacters(in: .whitespacesAndNewlines)
        if versionText.hasPrefix("2") {
            guard let key = Data(hexString: text) else { return nil }
            if let expected = dataNode.attributes["Hash"] {
                guard let expData = Data(hexString: expected), !expData.isEmpty,
                      Hash.sha256(key).prefix(expData.count) == expData else { return nil }
            }
            return key
        }
        guard versionText.hasPrefix("1"), let key = Data(base64Encoded: text, options: .ignoreUnknownCharacters) else {
            return nil
        }
        return key
    }
}
