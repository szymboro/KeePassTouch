import Foundation
import Crypto
import _CryptoExtras

/// Outer (payload) ciphers. UUIDs per KDBX spec.
public enum CipherAlgorithm: Sendable, CaseIterable {
    case aes256, chaCha20, twofish

    public var uuid: UUID {
        switch self {
        case .aes256: return UUID(uuidString: "31C1F2E6-BF71-4350-BE58-05216AFC5AFF")!
        case .chaCha20: return UUID(uuidString: "D6038A2B-8B6F-4CB5-A524-339A31DBB59A")!
        case .twofish: return UUID(uuidString: "AD68F29F-576F-4BB9-A36A-D47AF965346C")!
        }
    }

    public init?(uuid: UUID) {
        guard let c = CipherAlgorithm.allCases.first(where: { $0.uuid == uuid }) else { return nil }
        self = c
    }

    public var ivLength: Int {
        switch self {
        case .aes256, .twofish: return 16
        case .chaCha20: return 12
        }
    }

    public var displayName: String {
        switch self {
        case .aes256: return "AES-256"
        case .chaCha20: return "ChaCha20"
        case .twofish: return "Twofish"
        }
    }

    /// AES/Twofish: CBC + PKCS7. ChaCha20: raw RFC7539 stream (counter 0), no padding.
    public func encrypt(_ plain: Data, key: Data, iv: Data) throws -> Data {
        guard key.count == 32 else { throw CryptoError.invalidKey }
        guard iv.count == ivLength else { throw CryptoError.invalidIV }
        switch self {
        case .aes256:
            do {
                return try AES._CBC.encrypt(plain, using: SymmetricKey(data: key), iv: AES._CBC.IV(ivBytes: iv))
            } catch {
                throw CryptoError.invalidKey
            }
        case .twofish:
            return Data(try Twofish(key: [UInt8](key)).encryptCBC([UInt8](plain), iv: [UInt8](iv)))
        case .chaCha20:
            var x = KeystreamXOR(try ChaCha20(key: [UInt8](key), nonce: [UInt8](iv)))
            return Data(x.process([UInt8](plain)))
        }
    }

    public func decrypt(_ cipher: Data, key: Data, iv: Data) throws -> Data {
        guard key.count == 32 else { throw CryptoError.invalidKey }
        guard iv.count == ivLength else { throw CryptoError.invalidIV }
        switch self {
        case .aes256:
            guard !cipher.isEmpty, cipher.count % 16 == 0 else { throw CryptoError.invalidPadding }
            do {
                return try AES._CBC.decrypt(cipher, using: SymmetricKey(data: key), iv: AES._CBC.IV(ivBytes: iv))
            } catch {
                throw CryptoError.invalidPadding
            }
        case .twofish:
            return Data(try Twofish(key: [UInt8](key)).decryptCBC([UInt8](cipher), iv: [UInt8](iv)))
        case .chaCha20:
            var x = KeystreamXOR(try ChaCha20(key: [UInt8](key), nonce: [UInt8](iv)))
            return Data(x.process([UInt8](cipher)))
        }
    }
}

/// Inner random stream (protected values). Stateful: XOR consumes keystream sequentially.
public final class InnerStreamCipher {
    public enum Algorithm: UInt32, Sendable { case none = 0, arc4 = 1, salsa20 = 2, chaCha20 = 3 }

    private enum Engine {
        case none
        case salsa(KeystreamXOR<Salsa20>)
        case chacha(KeystreamXOR<ChaCha20>)
    }

    private var engine: Engine
    public let algorithm: Algorithm

    private static let salsaNonce: [UInt8] = [0xE8, 0x30, 0x09, 0x4B, 0x97, 0x20, 0x5D, 0x2A]

    /// salsa20: key = SHA256(innerKey), nonce = E830094B97205D2A. chaCha20: h = SHA512(innerKey),
    /// key = h[0..<32], nonce = h[32..<44].
    public init(algorithm: Algorithm, key: Data) throws {
        self.algorithm = algorithm
        switch algorithm {
        case .none:
            engine = .none
        case .arc4:
            throw CryptoError.unsupported("ArcFour inner stream is not supported")
        case .salsa20:
            let k = [UInt8](Hash.sha256(key))
            engine = .salsa(KeystreamXOR(try Salsa20(key: k, nonce: InnerStreamCipher.salsaNonce)))
        case .chaCha20:
            let h = [UInt8](Hash.sha512(key))
            engine = .chacha(KeystreamXOR(try ChaCha20(key: Array(h[0..<32]), nonce: Array(h[32..<44]))))
        }
    }

    /// XOR with next keystream bytes.
    public func process(_ data: Data) -> Data {
        switch engine {
        case .none:
            return data
        case .salsa(var x):
            let r = x.process([UInt8](data))
            engine = .salsa(x)
            return Data(r)
        case .chacha(var x):
            let r = x.process([UInt8](data))
            engine = .chacha(x)
            return Data(r)
        }
    }
}
