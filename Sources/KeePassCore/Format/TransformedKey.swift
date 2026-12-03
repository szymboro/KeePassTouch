import Foundation

/// Output of the KDF for one composite key and one set of KDF parameters. Opening a file with the same
/// key and unchanged KDF parameters (salt included, which rotates on every save) can reuse it and skip
/// Argon2 / AES-KDF. Knowing `value` is enough to decrypt that file version: keep it as secret as the key.
public struct TransformedKey: Sendable, Equatable {
    /// SHA-256 over the format version, the serialized KDF parameters and the KDF input.
    public let fingerprint: Data
    public let value: Data

    public init(fingerprint: Data, value: Data) {
        self.fingerprint = fingerprint
        self.value = value
    }

    static func fingerprint(input: Data, kdf: KdfParameters, version: KDBXVersion) -> Data {
        var d = Data("KeePassTouch.TransformedKey.v1".utf8)
        var raw = version.rawVersion.littleEndian
        withUnsafeBytes(of: &raw) { d.append(contentsOf: $0) }
        d.append(kdf.toVariantDictionary().serialized())
        d.append(input)
        return Hash.sha256(d)
    }
}
