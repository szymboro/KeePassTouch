import Foundation
import Observation
import CryptoTokenKit
import KeePassCore

/// How the YubiKey is reached.
enum YubiKeyTransport: String, Codable, CaseIterable, Sendable {
    /// Core NFC (`NFCTagReaderSession`, ISO 7816). Needs the NFC entitlement (paid developer account).
    case nfc
    /// USB-C smart-card (CCID) interface via CryptoTokenKit (iPhone 15+ / USB-C iPad).
    case usb

    var displayName: String { self == .nfc ? "NFC" : "USB-C" }
}

enum YubiKeyError: LocalizedError, Equatable {
    /// NFC can't be used: unsupported device, NFC off, or the build lacks the NFC entitlement (free account).
    case nfcUnavailable(String)
    case noKeyFound
    /// The key has no Yubico OTP application (e.g. a FIDO-only Security Key or another NFC card).
    case notAYubiKey
    case slotNotConfigured(Int)
    /// `6985` over NFC: the slot is configured to require a touch, which YubiKeys reject over NFC.
    case touchRequiredOverNFC(Int)
    /// `6985` over USB-C: the key refused challenge-response on its smart-card interface (or the touch timed out).
    case usbRefused(Int)
    case timeout
    case cancelled
    case communication(String)

    var errorDescription: String? {
        switch self {
        case .nfcUnavailable(let reason): return reason
        case .noKeyFound: return "No YubiKey found. Plug it into the USB-C port or hold it near the top of the iPhone."
        case .notAYubiKey: return "This key doesn't support challenge-response (no YubiKey OTP application)."
        case .slotNotConfigured(let slot):
            return "Slot \(slot) of this YubiKey isn't configured for HMAC-SHA1 challenge-response."
        case .touchRequiredOverNFC(let slot):
            return "Slot \(slot) requires touching the YubiKey, which isn't possible over NFC. Reconfigure the slot without \"require touch\" (YubiKey Manager)."
        case .usbRefused(let slot):
            return "The YubiKey refused the challenge for slot \(slot) over USB-C (or the touch timed out). YubiKeys only answer challenge-response over NFC on iPhone — use NFC instead."
        case .timeout: return "Timed out waiting for the YubiKey."
        case .cancelled: return "YubiKey request cancelled."
        case .communication(let detail): return "YubiKey communication failed. \(detail)"
        }
    }

    static func from(_ error: YubiKeyOTPError, slot: Int, transport: YubiKeyTransport) -> YubiKeyError {
        switch error {
        case .appletNotFound: return .notAYubiKey
        case .slotNotConfigured: return .slotNotConfigured(slot)
        case .touchRequired: return transport == .nfc ? .touchRequiredOverNFC(slot) : .usbRefused(slot)
        case .invalidSlot(let n): return .communication("Invalid slot \(n).")
        case .challengeTooLong: return .communication("Challenge too long.")
        case .malformedResponse: return .communication("Unexpected response.")
        case .unexpectedStatus(let sw): return .communication(String(format: "Status %04X.", sw))
        }
    }
}

/// HMAC-SHA1 challenge-response with a YubiKey (KeePassXC-compatible).
///
/// Transports: NFC (Core NFC) and USB-C (CryptoTokenKit smart card). Note Yubico documents that the
/// USB smart-card interface does not perform HMAC-SHA1 challenge-response (yubikit-swift YubiOTP docs,
/// KeePassXC YubiKeyInterfacePCSC.cpp), so USB-C is attempted but usually refused; NFC is the reliable path.
@Observable @MainActor
final class YubiKeyService {
    static let shared = YubiKeyService()

    /// True while a smart-card reader (a plugged-in USB-C YubiKey) is present.
    private(set) var usbKeyConnected = false
    /// Prompt shown while waiting for the key (e.g. "Touch your YubiKey").
    private(set) var prompt: String?

    @ObservationIgnored private var slotObservation: NSKeyValueObservation?

    private init() {
        startUSBMonitoring()
    }

    /// NFC tag reading is supported by this device (the entitlement is only checked when a session starts).
    nonisolated static var isNFCSupported: Bool { NFCYubiKeyReader.isSupported }

    /// USB-C if a key is plugged in, otherwise NFC.
    var preferredTransport: YubiKeyTransport {
        refreshUSBState()
        return usbKeyConnected ? .usb : .nfc
    }

    /// Sends `challenge` (already padded, see `KDBXChallenge.challengeBytes`) to `slot` and returns the 20-byte response.
    func challengeResponse(_ challenge: Data, slot: Int, via transport: YubiKeyTransport) async throws -> Data {
        let otpSlot: YubiKeyOTP.Slot
        do { otpSlot = try YubiKeyOTP.Slot(number: slot) } catch { throw YubiKeyError.communication("Invalid slot \(slot).") }
        switch transport {
        case .nfc:
            return try await NFCYubiKeyReader().challengeResponse(challenge, slot: otpSlot)
        case .usb:
            prompt = "Touch your YubiKey if it flashes"
            defer { prompt = nil }
            return try await USBYubiKeyReader.challengeResponse(challenge, slot: otpSlot)
        }
    }

    /// Picks the transport automatically (USB-C when plugged in, else NFC).
    func challengeResponse(_ challenge: Data, slot: Int) async throws -> Data {
        try await challengeResponse(challenge, slot: slot, via: preferredTransport)
    }

    /// Challenge for a database file: reads its seed and sends `KDBXChallenge.challengeBytes`.
    func challengeResponse(forSeed seed: Data, slot: Int) async throws -> Data {
        try await challengeResponse(KDBXChallenge.challengeBytes(forSeed: seed), slot: slot)
    }

    // MARK: USB insertion

    private func startUSBMonitoring() {
        guard let manager = TKSmartCardSlotManager.default else { return }
        refreshUSBState()
        slotObservation = manager.observe(\.slotNames, options: [.new]) { _, _ in
            Task { @MainActor in YubiKeyService.shared.refreshUSBState() }
        }
    }

    private func refreshUSBState() {
        let connected = !(TKSmartCardSlotManager.default?.slotNames.isEmpty ?? true)
        if connected != usbKeyConnected { usbKeyConnected = connected }
    }
}

/// Maps the generic "invalid credentials" error for YubiKey-protected databases.
enum YubiKeyMessages {
    static let invalidCredentials = "Invalid credentials or wrong YubiKey slot."
    static let rememberTradeOff = "Stores the key's response in the Face ID-protected Keychain so Face ID and AutoFill work without the YubiKey, at the cost of the key no longer being required on this device."

    static func message(for error: Error, yubiKey: Bool) -> String {
        if yubiKey, case DatabaseError.invalidCredentials = error { return invalidCredentials }
        if yubiKey, let crypto = error as? CryptoError {
            switch crypto {
            case .invalidKey, .invalidIV, .invalidPadding: return invalidCredentials
            default: break
            }
        }
        return Format.message(for: error)
    }
}
