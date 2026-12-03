import Foundation
import Testing
@testable import KeePassCore

@Suite struct TransformedKeyTests {
    @Test(arguments: [KDBXVersion.v3_1, .v4_1])
    func reusesTransformAfterSave(version: KDBXVersion) throws {
        let kdf = version.isV4 ? KdfParameters.fastArgon2() : KdfParameters.fastAes()
        let (db, key) = try makeSampleDatabase(version: version, cipher: .aes256, kdf: kdf)
        let data = try db.save(key: key)
        let saved = try #require(db.transformedKey)

        let reopened = try Database.load(data: data, key: key, cachedTransform: saved)
        #expect(reopened.transformedKey == saved)
        #expect(reopened.allEntries().count == db.allEntries().count)
    }

    @Test func matchingCacheIsUsedInsteadOfTheKdf() throws {
        let (db, key) = try makeSampleDatabase(version: .v4_1, cipher: .chaCha20, kdf: KdfParameters.fastArgon2())
        let data = try db.save(key: key)
        let saved = try #require(db.transformedKey)
        // Right fingerprint, wrong value: only fails if the cache short-circuits the KDF.
        let tampered = TransformedKey(fingerprint: saved.fingerprint, value: Data(repeating: 0, count: 32))
        #expect(throws: DatabaseError.self) { try Database.load(data: data, key: key, cachedTransform: tampered) }
    }

    @Test func staleCacheIsIgnored() throws {
        let (db, key) = try makeSampleDatabase(version: .v4_1, cipher: .aes256, kdf: KdfParameters.fastArgon2())
        _ = try db.save(key: key)
        let first = try #require(db.transformedKey)
        let data = try db.save(key: key) // new KDF salt → new fingerprint
        #expect(db.transformedKey?.fingerprint != first.fingerprint)
        let reopened = try Database.load(data: data, key: key, cachedTransform: first)
        #expect(reopened.transformedKey == db.transformedKey)
    }

    @Test func wrongKeyDoesNotMatchCache() throws {
        let (db, key) = try makeSampleDatabase(version: .v4_1, cipher: .aes256, kdf: KdfParameters.fastArgon2())
        let data = try db.save(key: key)
        let wrong = CompositeKey(password: "nope", keyFileData: nil)
        #expect(throws: DatabaseError.self) { try Database.load(data: data, key: wrong, cachedTransform: db.transformedKey) }
    }

    @Test func componentsRoundTrip() throws {
        let key = CompositeKey(password: "pw", keyFileData: Data(repeating: 7, count: 32), challengeResponse: Data(repeating: 1, count: 20))
        let p = key.components
        let copy = CompositeKey(passwordHash: p.passwordHash, keyFileKey: p.keyFileKey, challengeResponse: p.challengeResponse)
        #expect(copy.rawKeyIncludingChallengeResponse() == key.rawKeyIncludingChallengeResponse())
    }
}
