import Foundation

/// YubiKey OTP application ("YubiOTP"/challenge-response applet) over ISO 7816 APDUs.
///
/// Transport-independent and Foundation-only, so it is tested on Linux. iOS transports
/// (Core NFC) send `apdu.bytes` and feed the reply into `ResponseAPDU`.
///
/// Protocol references (verified):
/// - Yubico yubikey-manager `yubikit/yubiotp.py` (`CONFIG_SLOT.CHAL_HMAC_1 = 0x30`, `CHAL_HMAC_2 = 0x38`,
///   `INS_CONFIG = 0x01`, 64-byte challenge, 20-byte response, status struct from SELECT) and
///   `yubikit/core/smartcard` (`AID.OTP = a0000005272001`, SELECT `00 A4 04 00`).
/// - Yubico yubikit-ios `YKFHMAC1ChallengeResponseAPDU` (CLA 0, INS 0x01, P1 0x30/0x38, P2 0).
/// - KeePassXC `src/keys/drivers/YubiKeyInterfacePCSC.cpp` (same APDUs, Lc = 64, no Le; `6985` = touch/locked,
///   `9000` with no data = slot not configured for HMAC-SHA1, `6A82`/`6Dxx` = applet missing).
public enum YubiKeyOTP {
    /// Yubico OTP application AID (SELECT by name; the key also matches the 8-byte `…200101` form).
    public static let aid = Data([0xA0, 0x00, 0x00, 0x05, 0x27, 0x20, 0x01])
    /// AIDs to declare in Info.plist `com.apple.developer.nfc.readersession.iso7816.select-identifiers`
    /// (Yubico's docs list the 8-byte form; we SELECT the 7-byte form, so both are declared).
    public static let selectIdentifiers = ["A000000527200101", "A0000005272001"]

    public static let challengeSize = 64
    public static let responseSize = 20

    static let claISO: UInt8 = 0x00
    static let insSelect: UInt8 = 0xA4
    static let p1SelectByName: UInt8 = 0x04
    static let insConfig: UInt8 = 0x01
    static let insGetResponse: UInt8 = 0xC0
    static let cmdHMAC1: UInt8 = 0x30
    static let cmdHMAC2: UInt8 = 0x38

    /// OTP slot ("short touch" = 1, "long touch" = 2). KeePassXC's default for challenge-response is slot 2.
    public enum Slot: Int, Sendable, CaseIterable {
        case one = 1
        case two = 2

        public init(number: Int) throws {
            guard let slot = Slot(rawValue: number) else { throw YubiKeyOTPError.invalidSlot(number) }
            self = slot
        }

        /// P1 of the HMAC-SHA1 challenge APDU.
        public var hmacCommand: UInt8 { self == .one ? cmdHMAC1 : cmdHMAC2 }
    }

    /// A short command APDU (case 1 or case 3: no Le, like KeePassXC and yubikit).
    public struct CommandAPDU: Sendable, Equatable {
        public var cla: UInt8
        public var ins: UInt8
        public var p1: UInt8
        public var p2: UInt8
        public var data: Data
        /// Expected response length (nil = no Le field).
        public var le: UInt8?

        public init(cla: UInt8, ins: UInt8, p1: UInt8, p2: UInt8, data: Data = Data(), le: UInt8? = nil) {
            precondition(data.count <= 255, "short APDUs only")
            self.cla = cla
            self.ins = ins
            self.p1 = p1
            self.p2 = p2
            self.data = data
            self.le = le
        }

        /// Serialised APDU bytes.
        public var bytes: Data {
            var out = Data([cla, ins, p1, p2])
            if !data.isEmpty {
                out.append(UInt8(data.count))
                out.append(data)
            }
            if let le { out.append(le) }
            return out
        }
    }

    /// `00 A4 04 00 07 A0 00 00 05 27 20 01`
    public static func selectAPDU() -> CommandAPDU {
        CommandAPDU(cla: claISO, ins: insSelect, p1: p1SelectByName, p2: 0x00, data: aid)
    }

    /// `00 01 30|38 00 40 <64-byte challenge>`.
    ///
    /// `challenge` must be the exact bytes to send (use `KDBXChallenge.challengeBytes(forSeed:)`, which applies
    /// KeePassXC's padding). Shorter challenges are padded the way KeePassXC does it (`64 - n` bytes of value
    /// `64 - n`) so the result stays KeePassXC-compatible; longer ones are rejected.
    public static func hmacChallengeAPDU(challenge: Data, slot: Slot) throws -> CommandAPDU {
        CommandAPDU(cla: claISO, ins: insConfig, p1: slot.hmacCommand, p2: 0x00,
                    data: try paddedChallenge(challenge))
    }

    /// KeePassXC padding (YubiKeyInterfacePCSC/USB `performChallenge`): append `64 - n` bytes of value `64 - n`.
    /// The YubiKey (HMAC_LT64 mode) treats the last byte and all equal bytes before it as padding.
    public static func paddedChallenge(_ challenge: Data) throws -> Data {
        guard challenge.count <= challengeSize else { throw YubiKeyOTPError.challengeTooLong(challenge.count) }
        let padLength = challengeSize - challenge.count
        guard padLength > 0 else { return Data(challenge) }
        return Data(challenge) + Data(repeating: UInt8(padLength), count: padLength)
    }

    /// `00 C0 00 00 <le>` — fetch remaining bytes after a `61xx` status.
    public static func getResponseAPDU(length: UInt8) -> CommandAPDU {
        CommandAPDU(cla: claISO, ins: insGetResponse, p1: 0, p2: 0, le: length)
    }

    // MARK: Responses

    /// ISO 7816 status words used by the OTP applet.
    public enum StatusWord {
        public static let ok: UInt16 = 0x9000
        /// Conditions of use not satisfied: slot needs touch (rejected over NFC) / touch timed out / locked.
        public static let conditionsNotSatisfied: UInt16 = 0x6985
        public static let securityConditionNotSatisfied: UInt16 = 0x6982
        public static let fileNotFound: UInt16 = 0x6A82
        public static let incorrectParameters: UInt16 = 0x6A80
        public static let wrongParametersP1P2: UInt16 = 0x6B00
        public static let insNotSupported: UInt16 = 0x6D00
        public static let claNotSupported: UInt16 = 0x6E00
        public static let appletSelectFailed: UInt16 = 0x6999
        public static let wrongLength: UInt16 = 0x6700
    }

    /// Response data plus status word.
    public struct ResponseAPDU: Sendable, Equatable {
        public var data: Data
        public var sw: UInt16

        public init(data: Data, sw1: UInt8, sw2: UInt8) {
            self.data = data
            self.sw = UInt16(sw1) << 8 | UInt16(sw2)
        }

        /// Parses `<data> SW1 SW2`.
        public init(raw: Data) throws {
            guard raw.count >= 2 else { throw YubiKeyOTPError.malformedResponse }
            let bytes = [UInt8](raw)
            self.init(data: Data(bytes.dropLast(2)), sw1: bytes[bytes.count - 2], sw2: bytes[bytes.count - 1])
        }

        public var sw1: UInt8 { UInt8(sw >> 8) }
        public var sw2: UInt8 { UInt8(sw & 0xFF) }
        public var isSuccess: Bool { sw == StatusWord.ok }
        /// `61xx`: xx more bytes are available via GET RESPONSE (0 = 256).
        public var moreDataAvailable: Int? { sw1 == 0x61 ? (sw2 == 0 ? 256 : Int(sw2)) : nil }
    }

    /// OTP application status, returned by SELECT: version (3), programming sequence (1), touch level (2, LE).
    public struct Status: Sendable, Equatable {
        public var major: UInt8
        public var minor: UInt8
        public var patch: UInt8
        public var programmingSequence: UInt8
        public var touchLevel: UInt16

        public init?(selectResponse data: Data) {
            guard data.count >= 6 else { return nil }
            let b = [UInt8](data)
            major = b[0]; minor = b[1]; patch = b[2]
            programmingSequence = b[3]
            touchLevel = UInt16(b[4]) | UInt16(b[5]) << 8
        }

        public var version: String { "\(major).\(minor).\(patch)" }

        /// Whether the slot holds a configuration (CFGSTATE SLOT1_VALID 0x01 / SLOT2_VALID 0x02).
        /// nil when the firmware can't report it: before 2.1, and over NFC on 5.0.0–5.2.4 (yubikit-swift
        /// `usesDummyStatus`), where both slots always look configured.
        public func isSlotConfigured(_ slot: Slot, overNFC: Bool) -> Bool? {
            let v = (Int(major), Int(minor), Int(patch))
            if v < (2, 1, 0) { return nil }
            if overNFC, v >= (5, 0, 0), v < (5, 2, 5) { return nil }
            let bit: UInt16 = slot == .one ? 0x01 : 0x02
            return touchLevel & bit != 0
        }
    }

    /// Validates the SELECT reply. Throws `.appletNotFound` if the key has no OTP application.
    @discardableResult
    public static func parseSelectResponse(_ response: ResponseAPDU) throws -> Status? {
        switch response.sw {
        case StatusWord.ok:
            return Status(selectResponse: response.data)
        case StatusWord.fileNotFound, StatusWord.appletSelectFailed, StatusWord.insNotSupported,
             StatusWord.claNotSupported, StatusWord.wrongParametersP1P2, StatusWord.incorrectParameters:
            throw YubiKeyOTPError.appletNotFound
        default:
            throw YubiKeyOTPError.unexpectedStatus(response.sw)
        }
    }

    /// Extracts the 20-byte HMAC-SHA1 response.
    public static func parseHMACResponse(_ response: ResponseAPDU) throws -> Data {
        switch response.sw {
        case StatusWord.ok:
            // KeePassXC: success without data = slot not programmed for HMAC-SHA1 (empty or OTP mode).
            guard !response.data.isEmpty else { throw YubiKeyOTPError.slotNotConfigured }
            guard response.data.count >= responseSize else { throw YubiKeyOTPError.malformedResponse }
            return Data(response.data.prefix(responseSize))
        case StatusWord.conditionsNotSatisfied, StatusWord.securityConditionNotSatisfied:
            throw YubiKeyOTPError.touchRequired
        case StatusWord.fileNotFound, StatusWord.insNotSupported, StatusWord.wrongParametersP1P2,
             StatusWord.incorrectParameters:
            throw YubiKeyOTPError.slotNotConfigured
        default:
            throw YubiKeyOTPError.unexpectedStatus(response.sw)
        }
    }
}

public enum YubiKeyOTPError: Error, Equatable, Sendable {
    /// The key (or card) has no Yubico OTP application.
    case appletNotFound
    /// The slot isn't programmed for HMAC-SHA1 challenge-response.
    case slotNotConfigured
    /// `6985`: the slot requires a touch (never possible over NFC), the touch timed out, or the applet is locked.
    case touchRequired
    case invalidSlot(Int)
    case challengeTooLong(Int)
    case malformedResponse
    case unexpectedStatus(UInt16)
}
