import Foundation
@preconcurrency import CryptoTokenKit
import KeePassCore

/// YubiKey over the USB-C smart-card (CCID) interface, via CryptoTokenKit.
///
/// On iOS `TKSmartCardSlotManager.default` is available without an entitlement (TKSmartCard.h:
/// "iOS: The defaultManager instance is always accessible"); this is what yubikit-ios/yubikit-swift use for
/// USB-C. Caveat: YubiKeys don't compute HMAC-SHA1 challenge-response over CCID on USB (Yubico's
/// yubikit-swift transport table; ykman "Calculate over USB is only available over OtpConnection";
/// KeePassXC "in USB mode, the PCSC challenge-response interface is usually locked") — they answer `6985`,
/// which we report as `YubiKeyError.usbRefused`. Kept so compatible tokens / future firmware work.
enum USBYubiKeyReader {
    /// A YubiKey can block for ~15 s waiting for a touch.
    static let timeout: TimeInterval = 20

    static func challengeResponse(_ challenge: Data, slot: YubiKeyOTP.Slot) async throws -> Data {
        guard let manager = TKSmartCardSlotManager.default,
              let name = manager.slotNames.first else { throw YubiKeyError.noKeyFound }
        let slotBox = await withCheckedContinuation { (c: CheckedContinuation<Box<TKSmartCardSlot?>, Never>) in
            manager.getSlot(withName: name) { c.resume(returning: Box($0)) }
        }
        guard let readerSlot = slotBox.value, readerSlot.state == .validCard || readerSlot.state == .probing,
              let card = readerSlot.makeSmartCard() else {
            throw YubiKeyError.noKeyFound
        }
        let box = Box(card)
        let began: Bool = try await withCheckedThrowingContinuation { c in
            box.value.beginSession { ok, error in
                if let error { c.resume(throwing: YubiKeyError.communication(error.localizedDescription)) }
                else { c.resume(returning: ok) }
            }
        }
        guard began else { throw YubiKeyError.communication("Couldn't open a session with the YubiKey.") }
        defer { box.value.endSession() }

        do {
            let select = try await transmit(YubiKeyOTP.selectAPDU(), on: box)
            let status = try YubiKeyOTP.parseSelectResponse(select)
            if status?.isSlotConfigured(slot, overNFC: false) == false { throw YubiKeyOTPError.slotNotConfigured }
            let response = try await transmit(try YubiKeyOTP.hmacChallengeAPDU(challenge: challenge, slot: slot), on: box)
            return try YubiKeyOTP.parseHMACResponse(response)
        } catch let error as YubiKeyOTPError {
            throw YubiKeyError.from(error, slot: slot.rawValue, transport: .usb)
        }
    }

    /// CryptoTokenKit objects aren't Sendable; they're used from one task at a time here.
    private final class Box<T>: @unchecked Sendable {
        let value: T
        init(_ value: T) { self.value = value }
    }

    private static func transmit(_ apdu: YubiKeyOTP.CommandAPDU, on box: Box<TKSmartCard>,
                                 accumulated: Data = Data()) async throws -> YubiKeyOTP.ResponseAPDU {
        let raw: Data = try await withThrowingTaskGroup(of: Data.self) { group in
            group.addTask {
                try await withCheckedThrowingContinuation { c in
                    box.value.transmit(apdu.bytes) { data, error in
                        if let error { c.resume(throwing: YubiKeyError.communication(error.localizedDescription)) }
                        else if let data { c.resume(returning: data) }
                        else { c.resume(throwing: YubiKeyError.communication("No response.")) }
                    }
                }
            }
            group.addTask {
                try await Task.sleep(for: .seconds(timeout))
                throw YubiKeyError.timeout
            }
            defer { group.cancelAll() }
            return try await group.next()!
        }
        let parsed = try YubiKeyOTP.ResponseAPDU(raw: raw)
        let response = YubiKeyOTP.ResponseAPDU(data: accumulated + parsed.data, sw1: parsed.sw1, sw2: parsed.sw2)
        if let more = response.moreDataAvailable {
            return try await transmit(YubiKeyOTP.getResponseAPDU(length: UInt8(more & 0xFF)), on: box,
                                      accumulated: response.data)
        }
        return response
    }
}
