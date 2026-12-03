import Foundation
import Crypto
import Testing
@testable import KeePassCore

@Suite struct PasskeyTests {
    @Test func cborMatchesRFC8949Examples() {
        #expect(CBOR.int(10).encoded == Data([0x0A]))
        #expect(CBOR.int(100).encoded == Data([0x18, 0x64]))
        #expect(CBOR.int(1000).encoded == Data([0x19, 0x03, 0xE8]))
        #expect(CBOR.int(-1).encoded == Data([0x20]))
        #expect(CBOR.int(-7).encoded == Data([0x26]))
        #expect(CBOR.int(-100).encoded == Data([0x38, 0x63]))
        #expect(CBOR.text("a").encoded == Data([0x61, 0x61]))
        #expect(CBOR.bytes(Data([1, 2, 3, 4])).encoded == Data([0x44, 1, 2, 3, 4]))
        #expect(CBOR.map([]).encoded == Data([0xA0]))
        #expect(CBOR.map([(.int(1), .int(2)), (.int(3), .int(4))]).encoded == Data([0xA2, 0x01, 0x02, 0x03, 0x04]))
    }

    @Test func base64URLRoundTrip() {
        let data = Data((0..<64).map { UInt8($0 * 7 & 0xFF) })
        let encoded = Base64URL.encode(data)
        #expect(!encoded.contains("+") && !encoded.contains("/") && !encoded.contains("="))
        #expect(Base64URL.decode(encoded) == data)
        #expect(Base64URL.decode("-_8") == Data([0xFB, 0xFF]))
        #expect(Base64URL.decode("+/8=") == Data([0xFB, 0xFF]))
    }

    @Test func assertionSignatureVerifies() throws {
        let passkey = Passkey.generate(relyingParty: "github.com", username: "octocat", userHandle: Data([9, 9, 9]))
        let clientDataHash = Hash.sha256(Data("{\"type\":\"webauthn.get\"}".utf8))
        let (authData, signatureDER) = try passkey.assertion(clientDataHash: clientDataHash)

        #expect(authData.count == 37)
        #expect(authData.prefix(32) == Hash.sha256(Data("github.com".utf8)))
        #expect(authData[32] == 0x1D) // UP | UV | BE | BS
        #expect(authData.suffix(4) == Data([0, 0, 0, 0]))

        let publicKey = try P256.Signing.PrivateKey(pemRepresentation: passkey.privateKeyPEM).publicKey
        let signature = try P256.Signing.ECDSASignature(derRepresentation: signatureDER)
        #expect(publicKey.isValidSignature(signature, for: authData + clientDataHash))
        #expect(!publicKey.isValidSignature(signature, for: authData + Hash.sha256(Data("other".utf8))))
    }

    @Test func attestationObjectLayout() throws {
        let passkey = Passkey.generate(relyingParty: "example.com", username: "alice", userHandle: Data([1]))
        let object = try passkey.attestationObject()
        // {"fmt": "none", "attStmt": {}, "authData": h'…'}
        var prefix = Data([0xA3, 0x63])
        prefix.append(Data("fmt".utf8))
        prefix.append(0x64)
        prefix.append(Data("none".utf8))
        prefix.append(0x67)
        prefix.append(Data("attStmt".utf8))
        prefix.append(contentsOf: [0xA0, 0x68])
        prefix.append(Data("authData".utf8))
        #expect(object.prefix(prefix.count) == prefix)

        let authData = try passkey.authenticatorData(attested: true)
        #expect(authData[32] == 0x5D) // UP | UV | BE | BS | AT
        #expect(authData.subdata(in: 37..<53) == Data(count: 16)) // AAGUID
        #expect(authData.subdata(in: 53..<55) == Data([0, 32]))
        #expect(authData.subdata(in: 55..<87) == passkey.credentialID)
        let cose = authData.subdata(in: 87..<authData.count)
        #expect(cose.prefix(7) == Data([0xA5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01]))
        let point = try P256.Signing.PrivateKey(pemRepresentation: passkey.privateKeyPEM).publicKey.x963Representation
        #expect(cose.subdata(in: 7..<10) == Data([0x21, 0x58, 0x20]))
        #expect(cose.subdata(in: 10..<42) == point.subdata(in: 1..<33))
        #expect(cose.subdata(in: 42..<45) == Data([0x22, 0x58, 0x20]))
        #expect(cose.subdata(in: 45..<77) == point.subdata(in: 33..<65))
        #expect(object.suffix(authData.count) == authData)
    }

    @Test func storedInKeePassXCFieldsAndSurvivesSave() throws {
        let (db, key) = try makeSampleDatabase(version: .v4_1, cipher: .aes256, kdf: .fastArgon2())
        let passkey = Passkey.generate(relyingParty: "github.com", username: "octocat", userHandle: Data("user-1".utf8))
        var entry = Entry()
        entry.title = "GitHub"
        entry.setPasskey(passkey)
        #expect(entry.fields[Passkey.privateKeyKey]?.isProtected == true)
        #expect(entry.fields[Passkey.credentialIDKey]?.value == Base64URL.encode(passkey.credentialID))
        #expect(entry.fields[Passkey.privateKeyKey]?.value.hasPrefix("-----BEGIN PRIVATE KEY-----") == true)
        try db.addEntry(entry, to: db.root.id)

        let reopened = try Database.load(data: try db.save(key: key), key: key)
        #expect(reopened.entry(id: entry.id)?.passkey == passkey)

        entry.setPasskey(nil)
        #expect(entry.passkey == nil)
        #expect(Passkey.fieldKeys.allSatisfy { entry.fields[$0] == nil })
    }

    @Test func damagedPrivateKeyThrows() {
        let broken = Passkey(relyingParty: "a.example", username: "u", credentialID: Data([1]), userHandle: Data(),
                             privateKeyPEM: "garbage")
        #expect(throws: PasskeyError.invalidPrivateKey) { _ = try broken.assertion(clientDataHash: Data(count: 32)) }
    }
}
