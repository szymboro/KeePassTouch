import Foundation
import CArgon2

public struct KdfParameters: Sendable, Equatable {
    public enum Kind: Sendable, Equatable { case aesKdf, argon2d, argon2id }

    public var kind: Kind
    /// AES-KDF: 32-byte seed. Argon2: salt (32 bytes default).
    public var salt: Data
    /// AES-KDF rounds (ignored for argon2).
    public var rounds: UInt64
    /// Argon2 iterations.
    public var iterations: UInt64
    /// Argon2 memory, in BYTES.
    public var memory: UInt64
    /// Argon2 parallelism (lanes).
    public var parallelism: UInt32
    /// Argon2 version (0x10 or 0x13).
    public var version: UInt32

    // KeePassDX defaults (database/crypto/kdf/AesKdf.kt, Argon2Kdf.kt).
    static let defaultAesRounds: UInt64 = 500_000
    static let defaultArgon2Iterations: UInt64 = 3
    static let defaultArgon2Memory: UInt64 = 16 * 1024 * 1024   // 16 MiB
    static let defaultArgon2Parallelism: UInt32 = 4
    static let argon2MinVersion: UInt32 = 0x10
    static let argon2MaxVersion: UInt32 = 0x13

    static let aesKdfUUID = UUID(uuidString: "C9D9F39A-628A-4460-BF74-0D08C18A4FEA")!
    static let argon2dUUID = UUID(uuidString: "EF636DDF-8C29-444B-91F7-A9A403E30A0C")!
    static let argon2idUUID = UUID(uuidString: "9E298B19-56DB-4773-B23D-FC3EC6F0A1E6")!

    public init(kind: Kind, salt: Data, rounds: UInt64, iterations: UInt64, memory: UInt64,
                parallelism: UInt32, version: UInt32) {
        self.kind = kind
        self.salt = salt
        self.rounds = rounds
        self.iterations = iterations
        self.memory = memory
        self.parallelism = parallelism
        self.version = version
    }

    /// Argon2id, 3 iterations, 16 MiB, 4 lanes, v0x13, random 32-byte salt (KeePassDX defaults).
    public static func defaultArgon2id() -> KdfParameters {
        KdfParameters(kind: .argon2id, salt: Random.bytes(32), rounds: defaultAesRounds,
                      iterations: defaultArgon2Iterations, memory: defaultArgon2Memory,
                      parallelism: defaultArgon2Parallelism, version: argon2MaxVersion)
    }

    /// AES-KDF, 500 000 rounds, random 32-byte seed (KeePassDX defaults).
    public static func defaultAesKdf() -> KdfParameters {
        KdfParameters(kind: .aesKdf, salt: Random.bytes(32), rounds: defaultAesRounds,
                      iterations: defaultArgon2Iterations, memory: defaultArgon2Memory,
                      parallelism: defaultArgon2Parallelism, version: argon2MaxVersion)
    }

    public var uuid: UUID {
        switch kind {
        case .aesKdf: return KdfParameters.aesKdfUUID
        case .argon2d: return KdfParameters.argon2dUUID
        case .argon2id: return KdfParameters.argon2idUUID
        }
    }

    /// Parses KDBX4 KDF parameters ($UUID, S, R / S, P, M, I, V). Missing values take defaults.
    public init(variantDictionary vd: VariantDictionary) throws {
        guard case .bytes(let u)? = vd["$UUID"], let uuid = cryptoUUID(u) else {
            throw CryptoError.kdfFailed("Missing KDF UUID")
        }
        switch uuid {
        case KdfParameters.aesKdfUUID: self = .defaultAesKdf()
        case KdfParameters.argon2dUUID: self = .defaultArgon2id(); kind = .argon2d
        case KdfParameters.argon2idUUID: self = .defaultArgon2id()
        default: throw CryptoError.unsupported("KDF \(uuid.uuidString)")
        }
        if case .bytes(let s)? = vd["S"] { salt = s } else { salt = Data() }
        func u64(_ k: String) -> UInt64? {
            switch vd[k] {
            case .uint64(let v)?: return v
            case .uint32(let v)?: return UInt64(v)
            case .int64(let v)? where v >= 0: return UInt64(v)
            case .int32(let v)? where v >= 0: return UInt64(v)
            default: return nil
            }
        }
        if kind == .aesKdf {
            if let r = u64("R") { rounds = r }
        } else {
            if let i = u64("I") { iterations = i }
            if let m = u64("M") { memory = m }
            if let p = u64("P") {
                guard p <= UInt64(UInt32.max) else { throw CryptoError.kdfFailed("Argon2 parallelism out of range") }
                parallelism = UInt32(p)
            }
            if let v = u64("V") {
                guard v <= UInt64(UInt32.max) else { throw CryptoError.kdfFailed("Argon2 version out of range") }
                version = UInt32(v)
            }
        }
    }

    public func toVariantDictionary() -> VariantDictionary {
        var vd = VariantDictionary()
        vd["$UUID"] = .bytes(cryptoUUIDBytes(uuid))
        switch kind {
        case .aesKdf:
            vd["R"] = .uint64(rounds)
            vd["S"] = .bytes(salt)
        case .argon2d, .argon2id:
            vd["S"] = .bytes(salt)
            vd["P"] = .uint32(parallelism)
            vd["M"] = .uint64(memory)
            vd["I"] = .uint64(iterations)
            vd["V"] = .uint32(version)
        }
        return vd
    }

    /// Transforms the 32-byte composite key. Slow; call off main thread.
    public func transform(_ compositeKey: Data) throws -> Data {
        switch kind {
        case .aesKdf:
            return try AesKdf.transform(key: compositeKey, seed: salt, rounds: rounds)
        case .argon2d, .argon2id:
            guard iterations >= 1, iterations <= UInt64(UInt32.max) else {
                throw CryptoError.kdfFailed("Argon2 iterations out of range")
            }
            guard memory >= 8 * 1024, memory / 1024 <= UInt64(UInt32.max) else {
                throw CryptoError.kdfFailed("Argon2 memory out of range")
            }
            guard parallelism >= 1, parallelism <= 0xFF_FFFF else {
                throw CryptoError.kdfFailed("Argon2 parallelism out of range")
            }
            guard version >= KdfParameters.argon2MinVersion, version <= KdfParameters.argon2MaxVersion else {
                throw CryptoError.kdfFailed("Argon2 version out of range")
            }
            return try Argon2.hash(type: kind == .argon2d ? .d : .id, password: compositeKey, salt: salt,
                                   iterations: UInt32(iterations), memoryKiB: UInt32(memory / 1024),
                                   parallelism: parallelism, version: version, length: 32)
        }
    }
}

enum AesKdf {
    /// KeePass AES-KDF: AES-256-ECB encrypt the key `rounds` times with `seed`, then SHA-256.
    /// Non-32-byte seeds/keys are hashed first (as KeePassDX does).
    static func transform(key: Data, seed: Data, rounds: UInt64) throws -> Data {
        let s = seed.count == 32 ? seed : Hash.sha256(seed)
        let k = key.count == 32 ? key : Hash.sha256(key)
        let aes = try AESEncryptor(key: [UInt8](s))
        var buf = [UInt8](k)
        buf.withUnsafeMutableBufferPointer { p in
            aes.encryptBlock(p.baseAddress!, times: rounds)
            aes.encryptBlock(p.baseAddress! + 16, times: rounds)
        }
        let out = Hash.sha256(Data(buf))
        for i in buf.indices { buf[i] = 0 }
        return out
    }
}

enum Argon2 {
    enum Variant { case d, i, id }

    static func hash(type: Variant, password: Data, salt: Data, secret: Data = Data(), associatedData: Data = Data(),
                     iterations: UInt32, memoryKiB: UInt32, parallelism: UInt32, version: UInt32,
                     length: Int) throws -> Data {
        var out = [UInt8](repeating: 0, count: length)
        var pwd = [UInt8](password)
        var sal = [UInt8](salt)
        var sec = [UInt8](secret)
        var ad = [UInt8](associatedData)
        let t: argon2_type
        switch type {
        case .d: t = Argon2_d
        case .i: t = Argon2_i
        case .id: t = Argon2_id
        }
        let rc: Int32 = out.withUnsafeMutableBufferPointer { o in
            pwd.withUnsafeMutableBufferPointer { p in
                sal.withUnsafeMutableBufferPointer { s in
                    sec.withUnsafeMutableBufferPointer { k in
                        ad.withUnsafeMutableBufferPointer { a in
                            var ctx = argon2_context()
                            ctx.out = o.baseAddress
                            ctx.outlen = UInt32(length)
                            ctx.pwd = p.baseAddress
                            ctx.pwdlen = UInt32(p.count)
                            ctx.salt = s.baseAddress
                            ctx.saltlen = UInt32(s.count)
                            ctx.secret = k.count > 0 ? k.baseAddress : nil
                            ctx.secretlen = UInt32(k.count)
                            ctx.ad = a.count > 0 ? a.baseAddress : nil
                            ctx.adlen = UInt32(a.count)
                            ctx.t_cost = iterations
                            ctx.m_cost = memoryKiB
                            ctx.lanes = parallelism
                            ctx.threads = parallelism
                            ctx.version = version
                            ctx.allocate_cbk = nil
                            ctx.free_cbk = nil
                            ctx.flags = 0 // ARGON2_DEFAULT_FLAGS
                            return argon2_ctx(&ctx, t)
                        }
                    }
                }
            }
        }
        for i in pwd.indices { pwd[i] = 0 }
        guard rc == ARGON2_OK.rawValue else {
            let msg = argon2_error_message(rc).map { String(cString: $0) } ?? "error \(rc)"
            throw CryptoError.kdfFailed("Argon2: \(msg)")
        }
        return Data(out)
    }
}
