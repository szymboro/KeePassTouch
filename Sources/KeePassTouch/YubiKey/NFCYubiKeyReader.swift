import Foundation
@preconcurrency import CoreNFC
import KeePassCore

/// One Core NFC tag-reader session that performs a single HMAC-SHA1 challenge-response.
///
/// Flow: `NFCTagReaderSession(pollingOption: .iso14443)` → ISO 7816 tag → SELECT OTP AID
/// (`A0 00 00 05 27 20 01`, declared in Info.plist) → `00 01 30|38 00 40 <challenge>` → 20-byte response.
/// All state is confined to `queue` (the session's delegate queue).
final class NFCYubiKeyReader: NSObject, NFCTagReaderSessionDelegate, @unchecked Sendable {
    static let holdNearMessage = "Hold your YubiKey near the top of the iPhone"

    static var isSupported: Bool { NFCTagReaderSession.readingAvailable }

    /// iOS fails a session started while the previous sheet is still dismissing (yubikit-swift waits 2 s).
    nonisolated(unsafe) private static var lastInvalidation: Date?
    private static let cooldown: TimeInterval = 2

    private let queue = DispatchQueue(label: "KeePassTouch.YubiKey.NFC")
    private var session: NFCTagReaderSession?
    private var tag: NFCISO7816Tag?
    private var continuation: CheckedContinuation<Data, Error>?
    private var challenge = Data()
    private var slot: YubiKeyOTP.Slot = .two

    func challengeResponse(_ challenge: Data, slot: YubiKeyOTP.Slot) async throws -> Data {
        guard Self.isSupported else {
            throw YubiKeyError.nfcUnavailable("NFC isn't available on this device.")
        }
        if let last = Self.lastInvalidation {
            let wait = Self.cooldown - Date().timeIntervalSince(last)
            if wait > 0 { try? await Task.sleep(for: .seconds(wait)) }
        }
        try Task.checkCancellation()
        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Data, Error>) in
                queue.async {
                    self.continuation = continuation
                    self.challenge = challenge
                    self.slot = slot
                    guard let session = NFCTagReaderSession(pollingOption: .iso14443, delegate: self, queue: self.queue) else {
                        self.finish(.failure(YubiKeyError.nfcUnavailable("Unable to start an NFC session.")))
                        return
                    }
                    session.alertMessage = Self.holdNearMessage
                    self.session = session
                    session.begin()
                }
            }
        } onCancel: {
            queue.async { self.fail(YubiKeyError.cancelled, message: nil) }
        }
    }

    // MARK: Completion (queue-confined)

    private func finish(_ result: Result<Data, Error>) {
        guard let continuation else { return }
        self.continuation = nil
        continuation.resume(with: result)
    }

    private func fail(_ error: YubiKeyError, message: String?) {
        if let session {
            if let message { session.invalidate(errorMessage: message) } else { session.invalidate() }
        }
        finish(.failure(error))
    }

    // MARK: NFCTagReaderSessionDelegate

    func tagReaderSessionDidBecomeActive(_ session: NFCTagReaderSession) {}

    func tagReaderSession(_ session: NFCTagReaderSession, didInvalidateWithError error: Error) {
        Self.lastInvalidation = Date()
        self.session = nil
        self.tag = nil
        finish(.failure(Self.map(error)))   // no-op if we already finished
    }

    func tagReaderSession(_ session: NFCTagReaderSession, didDetect tags: [NFCTag]) {
        guard let tag = tags.first(where: { if case .iso7816 = $0 { return true } else { return false } }),
              case .iso7816(let iso) = tag else {
            session.alertMessage = "This isn't a YubiKey. " + Self.holdNearMessage
            session.restartPolling()
            return
        }
        self.tag = iso
        session.connect(to: tag) { [self] error in
            if let error {
                fail(.communication(error.localizedDescription), message: "Connection lost. Try again.")
                return
            }
            self.session?.alertMessage = "Reading YubiKey…"
            send(YubiKeyOTP.selectAPDU()) { [self] result in
                switch result {
                case .failure(let error):
                    fail(.communication(error.localizedDescription), message: "Connection lost. Try again.")
                case .success(let response):
                    do {
                        let status = try YubiKeyOTP.parseSelectResponse(response)
                        if status?.isSlotConfigured(slot, overNFC: true) == false {
                            throw YubiKeyOTPError.slotNotConfigured
                        }
                        let apdu = try YubiKeyOTP.hmacChallengeAPDU(challenge: challenge, slot: slot)
                        sendChallenge(apdu)
                    } catch let error as YubiKeyOTPError {
                        failOTP(error)
                    } catch {
                        fail(.communication(error.localizedDescription), message: "YubiKey error.")
                    }
                }
            }
        }
    }

    private func sendChallenge(_ apdu: YubiKeyOTP.CommandAPDU) {
        send(apdu) { [self] result in
            switch result {
            case .failure(let error):
                fail(.communication(error.localizedDescription), message: "Connection lost. Try again.")
            case .success(let response):
                do {
                    let mac = try YubiKeyOTP.parseHMACResponse(response)
                    session?.alertMessage = "YubiKey read"
                    session?.invalidate()
                    finish(.success(mac))
                } catch let error as YubiKeyOTPError {
                    failOTP(error)
                } catch {
                    fail(.communication(error.localizedDescription), message: "YubiKey error.")
                }
            }
        }
    }

    private func failOTP(_ error: YubiKeyOTPError) {
        let mapped = YubiKeyError.from(error, slot: slot.rawValue, transport: .nfc)
        fail(mapped, message: mapped.errorDescription)
    }

    /// Sends an APDU; follows `61xx` with GET RESPONSE.
    private func send(_ apdu: YubiKeyOTP.CommandAPDU, accumulated: Data = Data(),
                      completion: @escaping @Sendable (Result<YubiKeyOTP.ResponseAPDU, Error>) -> Void) {
        guard let tag, let command = NFCISO7816APDU(data: apdu.bytes) else {
            completion(.failure(YubiKeyError.communication("Invalid APDU.")))
            return
        }
        tag.sendCommand(apdu: command) { [self] data, sw1, sw2, error in
            if let error {
                completion(.failure(error))
                return
            }
            let response = YubiKeyOTP.ResponseAPDU(data: accumulated + data, sw1: sw1, sw2: sw2)
            if let more = response.moreDataAvailable {
                send(YubiKeyOTP.getResponseAPDU(length: UInt8(more & 0xFF)),
                     accumulated: response.data, completion: completion)
            } else {
                completion(.success(response))
            }
        }
    }

    // MARK: Error mapping

    static func map(_ error: Error) -> YubiKeyError {
        guard let nfc = error as? NFCReaderError else { return .communication(error.localizedDescription) }
        switch nfc.code {
        case .readerSessionInvalidationErrorUserCanceled:
            return .cancelled
        case .readerSessionInvalidationErrorSessionTimeout:
            return .timeout
        case .readerErrorSecurityViolation:
            // Missing com.apple.developer.nfc.readersession.formats entitlement (free developer account).
            return .nfcUnavailable("NFC isn't available in this build: reading a YubiKey over NFC requires the app to be signed with a paid Apple Developer account.")
        case .readerErrorUnsupportedFeature:
            return .nfcUnavailable("NFC isn't available on this device.")
        case .readerErrorRadioDisabled:
            return .nfcUnavailable("NFC is turned off. Enable it in Control Center or Settings.")
        case .readerSessionInvalidationErrorSystemIsBusy:
            return .communication("NFC is busy. Try again in a moment.")
        default:
            return .communication(nfc.localizedDescription)
        }
    }
}
