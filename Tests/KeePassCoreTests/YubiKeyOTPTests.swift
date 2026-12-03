import Foundation
import Testing
import Crypto
@testable import KeePassCore

private func ykHex(_ s: String) -> Data {
    let c = Array(s.filter { !$0.isWhitespace })
    var d = Data()
    var i = 0
    while i < c.count {
        d.append(UInt8(String(c[i..<(i + 2)]), radix: 16)!)
        i += 2
    }
    return d
}

private func ykToHex(_ d: Data) -> String { d.map { String(format: "%02x", $0) }.joined() }

/// Minimal software model of a YubiKey's OTP applet over ISO 7816 (HMAC-SHA1, variable-length "LT64" mode).
private struct SoftYubiKey {
    var secrets: [Int: Data] = [:]      // slot -> 20-byte HMAC secret
    var requiresTouch: Set<Int> = []    // rejected over NFC with 6985
    var version: [UInt8] = [5, 4, 3]
    var selected = false

    /// YubiKey HMAC_LT64: the last byte and all equal bytes before it are padding.
    static func stripPadding(_ challenge: Data) -> Data {
        let bytes = [UInt8](challenge)
        guard let last = bytes.last else { return challenge }
        var end = bytes.count
        while end > 0 && bytes[end - 1] == last { end -= 1 }
        return Data(bytes[0..<end])
    }

    mutating func transmit(_ apdu: Data) -> Data {
        let b = [UInt8](apdu)
        guard b.count >= 4 else { return Data([0x67, 0x00]) }
        let lc = b.count > 4 ? Int(b[4]) : 0
        let body = lc > 0 ? Data(b[5..<(5 + lc)]) : Data()
        switch (b[0], b[1], b[2]) {
        case (0x00, 0xA4, 0x04):
            guard body == YubiKeyOTP.aid else { return Data([0x6A, 0x82]) }
            selected = true
            var touchLevel: UInt16 = 0
            if secrets[1] != nil { touchLevel |= 0x01 }
            if secrets[2] != nil { touchLevel |= 0x02 }
            return Data(version + [7, UInt8(touchLevel & 0xFF), UInt8(touchLevel >> 8)] + [0x90, 0x00])
        case (0x00, 0x01, let p1) where p1 == 0x30 || p1 == 0x38:
            guard selected else { return Data([0x6D, 0x00]) }
            guard body.count == 64 else { return Data([0x67, 0x00]) }
            let slot = p1 == 0x30 ? 1 : 2
            guard let secret = secrets[slot] else { return Data([0x90, 0x00]) }
            if requiresTouch.contains(slot) { return Data([0x69, 0x85]) }
            let mac = HMAC<Insecure.SHA1>.authenticationCode(for: Self.stripPadding(body), using: SymmetricKey(data: secret))
            return Data(mac) + Data([0x90, 0x00])
        default:
            return Data([0x6D, 0x00])
        }
    }
}

/// Drives the protocol exactly as the iOS NFC transport does.
private func challengeResponse(_ key: inout SoftYubiKey, challenge: Data, slot: Int) throws -> Data {
    let select = try YubiKeyOTP.ResponseAPDU(raw: key.transmit(YubiKeyOTP.selectAPDU().bytes))
    let status = try YubiKeyOTP.parseSelectResponse(select)
    let s = try YubiKeyOTP.Slot(number: slot)
    if status?.isSlotConfigured(s, overNFC: true) == false { throw YubiKeyOTPError.slotNotConfigured }
    let apdu = try YubiKeyOTP.hmacChallengeAPDU(challenge: challenge, slot: s)
    return try YubiKeyOTP.parseHMACResponse(YubiKeyOTP.ResponseAPDU(raw: key.transmit(apdu.bytes)))
}

@Suite struct YubiKeyOTPAPDUTests {
    @Test func selectAPDUBytes() {
        #expect(ykToHex(YubiKeyOTP.selectAPDU().bytes) == "00a4040007a0000005272001")
    }

    @Test func hmacAPDUSlots() throws {
        let challenge = Data(repeating: 0xAB, count: 64)
        let a1 = try YubiKeyOTP.hmacChallengeAPDU(challenge: challenge, slot: .one).bytes
        let a2 = try YubiKeyOTP.hmacChallengeAPDU(challenge: challenge, slot: .two).bytes
        #expect(ykToHex(a1.prefix(5)) == "0001300040")
        #expect(ykToHex(a2.prefix(5)) == "0001380040")
        #expect(a1.count == 69)        // no Le, like KeePassXC / yubikit
        #expect(a1.suffix(64) == challenge)
    }

    @Test func keePassXCPadding() throws {
        // 32-byte seed -> 32 bytes of 0x20 (KeePassXC performChallenge).
        let seed = Data((0..<32).map { UInt8($0) })
        let padded = try YubiKeyOTP.paddedChallenge(seed)
        #expect(padded.count == 64)
        #expect(padded.prefix(32) == seed)
        #expect(padded.suffix(32) == Data(repeating: 0x20, count: 32))
        // Already 64 bytes: unchanged; > 64: rejected.
        #expect(try YubiKeyOTP.paddedChallenge(padded) == padded)
        #expect(throws: YubiKeyOTPError.challengeTooLong(65)) { try YubiKeyOTP.paddedChallenge(Data(count: 65)) }
    }

    @Test func slotNumbers() throws {
        #expect(try YubiKeyOTP.Slot(number: 1) == .one)
        #expect(try YubiKeyOTP.Slot(number: 2).hmacCommand == 0x38)
        #expect(throws: YubiKeyOTPError.invalidSlot(3)) { try YubiKeyOTP.Slot(number: 3) }
    }

    @Test func getResponseAPDU() {
        #expect(ykToHex(YubiKeyOTP.getResponseAPDU(length: 0x14).bytes) == "00c0000014")
    }
}

@Suite struct YubiKeyOTPResponseTests {
    @Test func parsesRawResponse() throws {
        let r = try YubiKeyOTP.ResponseAPDU(raw: ykHex("0102 9000"))
        #expect(r.data == Data([1, 2]))
        #expect(r.isSuccess)
        #expect(throws: YubiKeyOTPError.malformedResponse) { try YubiKeyOTP.ResponseAPDU(raw: Data([0x90])) }
        #expect(try YubiKeyOTP.ResponseAPDU(raw: ykHex("6110")).moreDataAvailable == 16)
    }

    @Test func selectStatus() throws {
        let r = YubiKeyOTP.ResponseAPDU(data: ykHex("050403 07 0200"), sw1: 0x90, sw2: 0x00)
        let status = try #require(try YubiKeyOTP.parseSelectResponse(r))
        #expect(status.version == "5.4.3")
        #expect(status.programmingSequence == 7)
        #expect(status.isSlotConfigured(.one, overNFC: true) == false)
        #expect(status.isSlotConfigured(.two, overNFC: true) == true)
    }

    @Test func unreliableSlotStateOverNFC() throws {
        let status = try #require(YubiKeyOTP.Status(selectResponse: ykHex("050201 01 0000")))
        #expect(status.isSlotConfigured(.two, overNFC: true) == nil)
        #expect(status.isSlotConfigured(.two, overNFC: false) == false)
    }

    @Test func selectErrors() {
        #expect(throws: YubiKeyOTPError.appletNotFound) {
            try YubiKeyOTP.parseSelectResponse(.init(data: Data(), sw1: 0x6A, sw2: 0x82))
        }
        #expect(throws: YubiKeyOTPError.unexpectedStatus(0x6F00)) {
            try YubiKeyOTP.parseSelectResponse(.init(data: Data(), sw1: 0x6F, sw2: 0x00))
        }
    }

    @Test func hmacErrors() {
        #expect(throws: YubiKeyOTPError.slotNotConfigured) {
            try YubiKeyOTP.parseHMACResponse(.init(data: Data(), sw1: 0x90, sw2: 0x00))
        }
        #expect(throws: YubiKeyOTPError.touchRequired) {
            try YubiKeyOTP.parseHMACResponse(.init(data: Data(), sw1: 0x69, sw2: 0x85))
        }
        #expect(throws: YubiKeyOTPError.malformedResponse) {
            try YubiKeyOTP.parseHMACResponse(.init(data: Data(count: 5), sw1: 0x90, sw2: 0x00))
        }
    }
}

@Suite struct YubiKeySoftwareKeyTests {
    let secret = ykHex("303132333435363738393a3b3c3d3e3f40414243")

    @Test func roundTripMatchesHMACOfUnpaddedChallenge() throws {
        var key = SoftYubiKey(secrets: [2: secret])
        let seed = Data((0..<32).map { UInt8($0 * 7 & 0xFF) })
        let response = try challengeResponse(&key, challenge: seed, slot: 2)
        let expected = Data(HMAC<Insecure.SHA1>.authenticationCode(for: seed, using: SymmetricKey(data: secret)))
        #expect(response == expected)
        #expect(response.count == 20)
    }

    @Test func emptySlotIsReported() {
        var key = SoftYubiKey(secrets: [2: secret])
        #expect(throws: YubiKeyOTPError.slotNotConfigured) {
            try challengeResponse(&key, challenge: Data(count: 32), slot: 1)
        }
    }

    @Test func touchSlotRejectedOverNFC() {
        var key = SoftYubiKey(secrets: [2: secret], requiresTouch: [2])
        #expect(throws: YubiKeyOTPError.touchRequired) {
            try challengeResponse(&key, challenge: Data(count: 32), slot: 2)
        }
    }

    @Test func coreChallengeBytesAreAcceptedByTheKey() throws {
        // Core's padding must produce a 64-byte buffer the applet accepts, equivalent to ours.
        let seed = Data((0..<32).map { UInt8(255 - $0) })
        let bytes = KDBXChallenge.challengeBytes(forSeed: seed)
        #expect(bytes.count <= YubiKeyOTP.challengeSize)
        #expect(try YubiKeyOTP.paddedChallenge(bytes) == YubiKeyOTP.paddedChallenge(seed))
    }
}

@Suite struct YubiKeyDatabaseFlowTests {
    /// App flow end to end with a software key: create → challenge seed → APDUs → save → reopen from file bytes.
    @Test func createSaveAndReopenWithSoftKey() throws {
        var key = SoftYubiKey(secrets: [2: Data((1...20).map { UInt8($0) })])
        let database = Database.create(name: "YK", key: CompositeKey(password: "pw", keyFileData: nil))
        database.settings.kdf.iterations = 2
        database.settings.kdf.memory = 1024 * 1024
        let createResponse = try challengeResponse(&key, challenge: KDBXChallenge.challengeBytes(forSeed: database.challengeSeed), slot: 2)
        let file = try database.save(key: CompositeKey(password: "pw", keyFileData: nil, challengeResponse: createResponse))

        let seed = try KDBXChallenge.seed(forFileData: file)
        let unlockResponse = try challengeResponse(&key, challenge: KDBXChallenge.challengeBytes(forSeed: seed), slot: 2)
        #expect(unlockResponse == createResponse)
        let reopened = try Database.load(data: file, key: CompositeKey(password: "pw", keyFileData: nil, challengeResponse: unlockResponse))
        #expect(reopened.meta.databaseName == "YK")
        #expect(throws: DatabaseError.invalidCredentials) {
            try Database.load(data: file, key: CompositeKey(password: "pw", keyFileData: nil))
        }
    }
}
