import Foundation
import Crypto

/// A WebAuthn passkey (ES256 / P-256) stored in an entry, in the KeePassXC format that KeePassDX also
/// reads and writes (KeePassXC src/browser/BrowserPasskeys.h, `KPEX_PASSKEY_*` attributes):
/// credential ID and user handle as unpadded base64url, the private key as PKCS#8 PEM.
public struct Passkey: Sendable, Equatable {
    public static let usernameKey = "KPEX_PASSKEY_USERNAME"
    public static let credentialIDKey = "KPEX_PASSKEY_CREDENTIAL_ID"
    public static let privateKeyKey = "KPEX_PASSKEY_PRIVATE_KEY_PEM"
    public static let relyingPartyKey = "KPEX_PASSKEY_RELYING_PARTY"
    public static let userHandleKey = "KPEX_PASSKEY_USER_HANDLE"
    public static let fieldKeys: [String] = [usernameKey, credentialIDKey, privateKeyKey, relyingPartyKey, userHandleKey]

    /// COSE algorithm identifier for ES256, the only algorithm supported (as in KeePassXC).
    public static let es256: Int = -7

    public var relyingParty: String
    public var username: String
    public var credentialID: Data
    public var userHandle: Data
    /// PKCS#8 PEM ("-----BEGIN PRIVATE KEY-----").
    public var privateKeyPEM: String

    public init(relyingParty: String, username: String, credentialID: Data, userHandle: Data, privateKeyPEM: String) {
        self.relyingParty = relyingParty
        self.username = username
        self.credentialID = credentialID
        self.userHandle = userHandle
        self.privateKeyPEM = privateKeyPEM
    }

    /// A new passkey with a fresh P-256 key and a random 32-byte credential ID.
    public static func generate(relyingParty: String, username: String, userHandle: Data) -> Passkey {
        let key = P256.Signing.PrivateKey()
        return Passkey(relyingParty: relyingParty, username: username, credentialID: Random.bytes(32),
                       userHandle: userHandle, privateKeyPEM: key.pemRepresentation)
    }

    func privateKey() throws -> P256.Signing.PrivateKey {
        do { return try P256.Signing.PrivateKey(pemRepresentation: privateKeyPEM) } catch {
            throw PasskeyError.invalidPrivateKey
        }
    }

    // MARK: WebAuthn authenticator operations

    /// Flags: user present, user verified, backup eligible and backed up (the key lives in the database
    /// file, which syncs like any other KeePass data).
    static let baseFlags: UInt8 = 0x01 | 0x04 | 0x08 | 0x10
    static let attestedCredentialDataFlag: UInt8 = 0x40

    /// Authenticator data (WebAuthn §6.1): SHA-256(rpID) | flags | signCount(0) [| attested credential data].
    func authenticatorData(attested: Bool) throws -> Data {
        var data = Hash.sha256(Data(relyingParty.utf8))
        data.append(attested ? Passkey.baseFlags | Passkey.attestedCredentialDataFlag : Passkey.baseFlags)
        data.append(contentsOf: [0, 0, 0, 0]) // signature counter: always 0, like synced passkeys
        if attested {
            data.append(Data(count: 16)) // AAGUID: all zeros (no attestation)
            data.append(UInt8(credentialID.count >> 8))
            data.append(UInt8(credentialID.count & 0xFF))
            data.append(credentialID)
            data.append(try coseKey())
        }
        return data
    }

    /// COSE_Key for the public key: {1: 2 (EC2), 3: -7 (ES256), -1: 1 (P-256), -2: x, -3: y}.
    func coseKey() throws -> Data {
        let point = try privateKey().publicKey.x963Representation // 0x04 | x | y
        let x = point.subdata(in: 1..<33), y = point.subdata(in: 33..<65)
        return CBOR.map([
            (.int(1), .int(2)), (.int(3), .int(-7)), (.int(-1), .int(1)),
            (.int(-2), .bytes(x)), (.int(-3), .bytes(y)),
        ]).encoded
    }

    /// "none" attestation object for a registration: {"fmt": "none", "attStmt": {}, "authData": …}.
    public func attestationObject() throws -> Data {
        CBOR.map([
            (.text("fmt"), .text("none")),
            (.text("attStmt"), .map([])),
            (.text("authData"), .bytes(try authenticatorData(attested: true))),
        ]).encoded
    }

    /// An assertion over `clientDataHash`: the authenticator data and the DER ECDSA signature of
    /// authenticatorData || clientDataHash.
    public func assertion(clientDataHash: Data) throws -> (authenticatorData: Data, signature: Data) {
        let authData = try authenticatorData(attested: false)
        let signature = try privateKey().signature(for: authData + clientDataHash)
        return (authData, signature.derRepresentation)
    }
}

public enum PasskeyError: Error, Equatable, LocalizedError {
    case invalidPrivateKey
    case unsupportedAlgorithm

    public var errorDescription: String? {
        switch self {
        case .invalidPrivateKey: return "The passkey's private key is missing or damaged."
        case .unsupportedAlgorithm: return "This website asks for a passkey type that isn't supported (only ES256)."
        }
    }
}

extension Entry {
    /// The passkey stored in this entry, if its KPEX_PASSKEY_* fields are present and well-formed.
    public var passkey: Passkey? {
        guard let rp = fields[Passkey.relyingPartyKey]?.value, !rp.isEmpty,
              let credentialID = fields[Passkey.credentialIDKey].flatMap({ Base64URL.decode($0.value) }), !credentialID.isEmpty,
              let pem = fields[Passkey.privateKeyKey]?.value, !pem.isEmpty else { return nil }
        let userHandle = fields[Passkey.userHandleKey].flatMap { Base64URL.decode($0.value) } ?? Data()
        return Passkey(relyingParty: rp, username: fields[Passkey.usernameKey]?.value ?? username,
                       credentialID: credentialID, userHandle: userHandle, privateKeyPEM: pem)
    }

    /// Stores `passkey` in the KPEX_PASSKEY_* fields (private key and user handle protected, as KeePassXC
    /// does); nil removes them.
    public mutating func setPasskey(_ passkey: Passkey?) {
        for key in Passkey.fieldKeys { fields[key] = nil }
        guard let passkey else { return }
        fields[Passkey.usernameKey] = ProtectedString(value: passkey.username)
        fields[Passkey.credentialIDKey] = ProtectedString(value: Base64URL.encode(passkey.credentialID))
        fields[Passkey.privateKeyKey] = ProtectedString(value: passkey.privateKeyPEM, isProtected: true)
        fields[Passkey.relyingPartyKey] = ProtectedString(value: passkey.relyingParty)
        fields[Passkey.userHandleKey] = ProtectedString(value: Base64URL.encode(passkey.userHandle), isProtected: true)
    }
}

/// Unpadded base64url (RFC 4648 §5), as used by WebAuthn and the KPEX_PASSKEY_* fields. Decoding also
/// accepts padding and standard base64 characters.
public enum Base64URL {
    public static func encode(_ data: Data) -> String {
        data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    public static func decode(_ string: String) -> Data? {
        var s = string.trimmingCharacters(in: .whitespacesAndNewlines)
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
            .replacingOccurrences(of: "=", with: "")
        s += String(repeating: "=", count: (4 - s.count % 4) % 4)
        return Data(base64Encoded: s)
    }
}

/// Minimal deterministic CBOR encoder (RFC 8949) for attestation objects and COSE keys.
enum CBOR {
    case int(Int)
    case bytes(Data)
    case text(String)
    indirect case map([(CBOR, CBOR)])

    var encoded: Data {
        var out = Data()
        encode(into: &out)
        return out
    }

    private static func head(_ major: UInt8, _ value: UInt64, into out: inout Data) {
        switch value {
        case 0..<24: out.append(major << 5 | UInt8(value))
        case 24..<0x100: out.append(major << 5 | 24); out.append(UInt8(value))
        case 0x100..<0x1_0000:
            out.append(major << 5 | 25)
            out.append(contentsOf: [UInt8(value >> 8), UInt8(value & 0xFF)])
        case 0x1_0000..<0x1_0000_0000:
            out.append(major << 5 | 26)
            out.append(contentsOf: (0..<4).reversed().map { UInt8((value >> (8 * UInt64($0))) & 0xFF) })
        default:
            out.append(major << 5 | 27)
            out.append(contentsOf: (0..<8).reversed().map { UInt8((value >> (8 * UInt64($0))) & 0xFF) })
        }
    }

    private func encode(into out: inout Data) {
        switch self {
        case .int(let v):
            if v >= 0 { CBOR.head(0, UInt64(v), into: &out) } else { CBOR.head(1, UInt64(-1 - v), into: &out) }
        case .bytes(let d):
            CBOR.head(2, UInt64(d.count), into: &out); out.append(d)
        case .text(let s):
            let d = Data(s.utf8)
            CBOR.head(3, UInt64(d.count), into: &out); out.append(d)
        case .map(let pairs):
            CBOR.head(5, UInt64(pairs.count), into: &out)
            for (k, v) in pairs { k.encode(into: &out); v.encode(into: &out) }
        }
    }
}
