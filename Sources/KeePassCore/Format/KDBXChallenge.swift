import Foundation

/// KeePassXC-compatible YubiKey HMAC-SHA1 challenge-response helpers.
///
/// Algorithm (keepassxreboot/keepassxc, src/):
/// - Challenge seed: KDBX 3.1 → header master seed (format/Kdbx3Reader.cpp:56, Kdbx3Writer.cpp:49);
///   KDBX 4.x → KDF seed "S" (keys/CompositeKey.cpp:129-132).
/// - Bytes sent to the key: the seed PKCS#7-padded to 64 bytes, i.e. a 32-byte seed followed by 32 × 0x20
///   (keys/drivers/YubiKeyInterfaceUSB.cpp:266-281, YubiKeyInterfacePCSC.cpp:735-755). KeePassDX does the same
///   (app/.../HardwareKeyLauncherViewModel.kt:52-56: `ByteArray(64)`, seed copied, `fill(32, 32, 64)`).
///   A YubiKey slot in variable-length HMAC mode strips the trailing padding before computing the HMAC.
/// - Response: 20-byte HMAC-SHA1. Its SHA-256 is mixed into the key: KDBX4 before the KDF
///   (CompositeKey.cpp:85-107), KDBX3 after it, SHA256(masterSeed || SHA256(resp) || transformed)
///   (Kdbx3Reader.cpp:61-65).
public enum KDBXChallenge {
    /// The seed KeePassXC challenges the key with for this file: KDBX4 → KDF seed (Argon2 salt / AES-KDF seed);
    /// KDBX 3.1 → the master seed. Only the outer header is parsed (no key needed).
    public static func seed(forFileData data: Data) throws -> Data {
        let h = try KDBXFile.readHeader(data)
        return KDBXFile.challengeSeed(version: h.version, masterSeed: h.masterSeed, kdf: h.kdf)
    }

    /// Bytes actually sent to the key: the seed padded to 64 bytes with PKCS#7 padding
    /// (pad length N = 64 - seed.count, N bytes of value N). Seeds of 64+ bytes are sent unchanged.
    public static func challengeBytes(forSeed seed: Data) -> Data {
        var out = Data(seed)
        let padLen = 64 - seed.count
        if padLen > 0 { out.append(Data(repeating: UInt8(padLen), count: padLen)) }
        return out
    }
}
