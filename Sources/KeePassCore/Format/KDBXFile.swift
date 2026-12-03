import Foundation

/// KDBX 3.1 / 4.x container (outer header, block streams, inner header).
enum KDBXFile {
    static let signature1: UInt32 = 0x9AA2_D903
    static let signature2KDBX: UInt32 = 0xB54B_FB67
    static let signature2KDB1: UInt32 = 0xB54B_FB65
    static let signature2KDBXPre: UInt32 = 0xB54B_FB66

    enum HeaderID: UInt8 {
        case end = 0, comment = 1, cipherID = 2, compressionFlags = 3, masterSeed = 4, transformSeed = 5,
             transformRounds = 6, encryptionIV = 7, protectedStreamKey = 8, streamStartBytes = 9,
             innerRandomStreamID = 10, kdfParameters = 11, publicCustomData = 12
    }

    enum InnerHeaderID: UInt8 {
        case end = 0, innerRandomStreamID = 1, innerRandomStreamKey = 2, binary = 3
    }

    static let blockSize = 1024 * 1024

    struct Result {
        var content: KDBXContent
        var settings: DatabaseSettings
        /// Master seed of the file read (kept for the stable-challenge rule on KDBX 3.1).
        var masterSeed: Data
        /// KDF output used to open the file, reusable while the KDF parameters stay the same.
        var transformedKey: TransformedKey
    }

    // MARK: - Reading

    /// Parsed outer header (everything before the encrypted payload).
    struct OuterHeader {
        var version: KDBXVersion
        var cipher: CipherAlgorithm
        var compression: Bool
        var masterSeed: Data
        var iv: Data
        var kdf: KdfParameters
        var protectedStreamKey: Data?
        var streamStartBytes: Data?
        var innerAlgorithm: InnerStreamCipher.Algorithm
        var publicCustomData: VariantDictionary?
        /// Raw header bytes (signature through end-of-header field), for the header hash / HMAC.
        var headerBytes: Data
        /// Offset of the first byte after the header.
        var endOffset: Int
    }

    static func readHeader(_ data: Data) throws -> OuterHeader {
        var r = ByteReader(data)
        guard data.count >= 12 else { throw DatabaseError.invalidSignature }
        let sig1 = try r.readUInt32(), sig2 = try r.readUInt32()
        guard sig1 == signature1 else { throw DatabaseError.invalidSignature }
        if sig2 == signature2KDB1 { throw DatabaseError.kdb1Unsupported }
        guard sig2 == signature2KDBX else { throw DatabaseError.invalidSignature }
        let rawVersion = try r.readUInt32()
        let major = rawVersion >> 16, minor = rawVersion & 0xFFFF
        let version: KDBXVersion
        switch major {
        case 3: version = .v3_1
        case 4: version = minor == 0 ? .v4_0 : .v4_1
        default: throw DatabaseError.unsupportedVersion(rawVersion)
        }
        let v4 = version.isV4

        // Outer header fields.
        var cipher: CipherAlgorithm?
        var compression = false
        var masterSeed: Data?
        var transformSeed: Data?
        var transformRounds: UInt64?
        var iv: Data?
        var protectedStreamKey: Data?
        var streamStartBytes: Data?
        var innerAlgorithm: InnerStreamCipher.Algorithm = .salsa20
        var kdf: KdfParameters?
        var publicCustomData: VariantDictionary?

        func headerError(_ s: String) -> DatabaseError { .corruptHeader(s) }
        do {
            loop: while true {
                let idByte = try r.readUInt8()
                let len = v4 ? Int(try r.readUInt32()) : Int(try r.readUInt16())
                let value = try r.readBytes(len)
                guard let id = HeaderID(rawValue: idByte) else { continue }
                switch id {
                case .end: break loop
                case .comment: break
                case .cipherID:
                    guard let u = UUID(rawData: value), let c = CipherAlgorithm(uuid: u) else {
                        throw headerError("Unsupported cipher")
                    }
                    cipher = c
                case .compressionFlags:
                    guard let f = value.readLE(UInt32.self) else { throw headerError("Invalid compression flags") }
                    guard f <= 1 else { throw headerError("Unsupported compression \(f)") }
                    compression = f == 1
                case .masterSeed:
                    guard value.count == 32 else { throw headerError("Invalid master seed") }
                    masterSeed = value
                case .transformSeed: transformSeed = value
                case .transformRounds:
                    guard let v = value.readLE(UInt64.self) else { throw headerError("Invalid transform rounds") }
                    transformRounds = v
                case .encryptionIV: iv = value
                case .protectedStreamKey: protectedStreamKey = value
                case .streamStartBytes: streamStartBytes = value
                case .innerRandomStreamID:
                    guard let v = value.readLE(UInt32.self), let a = InnerStreamCipher.Algorithm(rawValue: v) else {
                        throw headerError("Invalid inner random stream ID")
                    }
                    innerAlgorithm = a
                case .kdfParameters:
                    do {
                        kdf = try KdfParameters(variantDictionary: try VariantDictionary(data: value))
                    } catch {
                        throw headerError("Invalid KDF parameters: \(error)")
                    }
                case .publicCustomData:
                    publicCustomData = try? VariantDictionary(data: value)
                }
            }
        } catch let e as DatabaseError {
            if case .corruptData = e { throw DatabaseError.corruptHeader("Truncated header") }
            throw e
        }

        guard let cipher else { throw headerError("Missing cipher") }
        guard let masterSeed else { throw headerError("Missing master seed") }
        guard let iv, iv.count == cipher.ivLength else { throw headerError("Invalid encryption IV") }
        if !v4 {
            guard let transformSeed, transformSeed.count == 32, let transformRounds else {
                throw headerError("Missing AES-KDF parameters")
            }
            var p = KdfParameters.defaultAesKdf()
            p.salt = transformSeed
            p.rounds = transformRounds
            kdf = p
        }
        guard let kdf else { throw headerError("Missing KDF parameters") }
        return OuterHeader(version: version, cipher: cipher, compression: compression, masterSeed: masterSeed, iv: iv,
                           kdf: kdf, protectedStreamKey: protectedStreamKey, streamStartBytes: streamStartBytes,
                           innerAlgorithm: innerAlgorithm, publicCustomData: publicCustomData,
                           headerBytes: Data(data.prefix(r.offset)), endOffset: r.offset)
    }

    // MARK: - Key derivation (incl. KeePassXC challenge-response)

    /// The bytes a challenge-response key is challenged with, exactly as KeePassXC does it:
    /// - KDBX 3.1: the 32-byte **master seed**. keepassxc src/format/Kdbx3Reader.cpp:56
    ///   `db->challengeMasterSeed(m_masterSeed)`, Kdbx3Writer.cpp:49 (same on write).
    /// - KDBX 4.x: the **KDF seed** (AES-KDF "S" / Argon2 salt "S"). keepassxc src/keys/CompositeKey.cpp:129-132
    ///   `QByteArray seed = kdf.seed(); ... kdf.transform(rawKey(&seed, &ok, error), result)`.
    ///   (A KDBX4 AES-KDF, even with the classic c9d9f39a UUID, is mapped to KDF_AES_KDBX4 on read —
    ///   src/format/KeePass2.cpp:78-81 — so it takes this branch, not the legacy one.)
    static func challengeSeed(version: KDBXVersion, masterSeed: Data, kdf: KdfParameters) -> Data {
        version.isV4 ? kdf.salt : masterSeed
    }

    /// Transformed key. KDBX4: the challenge-response hash is part of the KDF input
    /// (CompositeKey.cpp:85-107,129-132). KDBX3: KDF input excludes it (CompositeKey.cpp:124-127, "legacy KDBX3
    /// AES-KDF, challenge response is added later to the hash").
    static func transformedKey(key: CompositeKey, kdf: KdfParameters, version: KDBXVersion) throws -> Data {
        try transformedKey(key: key, kdf: kdf, version: version, cached: nil).value
    }

    /// Same, but returns `cached` without running the KDF when it was derived from the same key, KDF
    /// parameters (incl. salt) and format version. The result carries its fingerprint for reuse.
    static func transformedKey(key: CompositeKey, kdf: KdfParameters, version: KDBXVersion,
                               cached: TransformedKey?) throws -> TransformedKey {
        let input = version.isV4 ? key.rawKeyIncludingChallengeResponse() : key.rawKey()
        let fingerprint = TransformedKey.fingerprint(input: input, kdf: kdf, version: version)
        if let cached, cached.fingerprint.constantTimeEquals(fingerprint) { return cached }
        do {
            return TransformedKey(fingerprint: fingerprint, value: try kdf.transform(input))
        } catch {
            throw DatabaseError.corruptHeader("Key derivation failed: \(error)")
        }
    }

    /// Final cipher key. KDBX4: SHA256(masterSeed || transformed) (Kdbx4Reader.cpp:59-62).
    /// KDBX3: SHA256(masterSeed || challengeResponseKey || transformed) where challengeResponseKey is
    /// SHA256(response) or empty without a CR key (Kdbx3Reader.cpp:61-65, Kdbx3Writer.cpp:60-65,
    /// core/Database.cpp:909-928 `challengeMasterSeed`).
    static func finalKey(key: CompositeKey, masterSeed: Data, transformed: Data, version: KDBXVersion) -> Data {
        if version.isV4 { return Hash.sha256(masterSeed + transformed) }
        return Hash.sha256(masterSeed + (key.challengeResponseHash ?? Data()) + transformed)
    }

    static func read(data: Data, key: CompositeKey, cachedTransform: TransformedKey? = nil) throws -> Result {
        let h = try readHeader(data)
        var r = ByteReader(data)
        _ = try r.readBytes(h.endOffset)
        let version = h.version, v4 = version.isV4, cipher = h.cipher, compression = h.compression
        let masterSeed = h.masterSeed, iv = h.iv, kdf = h.kdf, headerBytes = h.headerBytes
        let protectedStreamKey = h.protectedStreamKey, streamStartBytes = h.streamStartBytes
        let innerAlgorithm = h.innerAlgorithm, publicCustomData = h.publicCustomData
        func headerError(_ s: String) -> DatabaseError { .corruptHeader(s) }

        // Key derivation.
        let transform = try transformedKey(key: key, kdf: kdf, version: version, cached: cachedTransform)
        let transformed = transform.value
        let encryptionKey = finalKey(key: key, masterSeed: masterSeed, transformed: transformed, version: version)

        var content: KDBXContent
        if v4 {
            let storedHash = try r.readBytes(32)
            guard Hash.sha256(headerBytes).constantTimeEquals(storedHash) else {
                throw DatabaseError.corruptHeader("Header hash mismatch")
            }
            let storedHMAC = try r.readBytes(32)
            let hmacBase = Hash.sha512(masterSeed + transformed + Data([1]))
            let headerKey = hmacKey(blockIndex: UInt64.max, base: hmacBase)
            guard Hash.hmacSHA256(key: headerKey, data: headerBytes).constantTimeEquals(storedHMAC) else {
                throw DatabaseError.invalidCredentials
            }
            let encrypted = try readHMACBlocks(&r, hmacBase: hmacBase)
            var payload: Data
            do {
                payload = try cipher.decrypt(encrypted, key: encryptionKey, iv: iv)
            } catch {
                throw DatabaseError.corruptData("Decryption failed")
            }
            if compression { payload = try Gzip.decompress(payload) }

            // Inner header.
            var ir = ByteReader(payload)
            var innerKey: Data?
            var innerAlgo: InnerStreamCipher.Algorithm = .chaCha20
            var binaries: [Int: Data] = [:]
            innerLoop: while true {
                let idByte = try ir.readUInt8()
                let len = Int(try ir.readUInt32())
                let value = try ir.readBytes(len)
                switch InnerHeaderID(rawValue: idByte) {
                case .end?: break innerLoop
                case .innerRandomStreamID?:
                    guard let v = value.readLE(UInt32.self), let a = InnerStreamCipher.Algorithm(rawValue: v) else {
                        throw DatabaseError.corruptData("Invalid inner random stream ID")
                    }
                    innerAlgo = a
                case .innerRandomStreamKey?: innerKey = value
                case .binary?:
                    binaries[binaries.count] = value.count > 0 ? Data(value.dropFirst()) : Data()
                case nil: continue
                }
            }
            guard let innerKey else { throw DatabaseError.corruptData("Missing inner stream key") }
            let stream = try makeInnerStream(innerAlgo, innerKey)
            var xr = KDBXXMLReader(binaries: binaries, innerStream: stream)
            content = try xr.read(xml: ir.readRest())
        } else {
            guard let protectedStreamKey, let streamStartBytes else {
                throw headerError("Missing stream key or start bytes")
            }
            let encrypted = r.readRest()
            var payload: Data
            do {
                payload = try cipher.decrypt(encrypted, key: encryptionKey, iv: iv)
            } catch {
                throw DatabaseError.invalidCredentials
            }
            guard payload.count >= streamStartBytes.count,
                  payload.prefix(streamStartBytes.count).constantTimeEquals(streamStartBytes) else {
                throw DatabaseError.invalidCredentials
            }
            payload = try readHashedBlocks(payload.dropFirst(streamStartBytes.count))
            if compression { payload = try Gzip.decompress(payload) }
            let stream = try makeInnerStream(innerAlgorithm, protectedStreamKey)
            var xr = KDBXXMLReader(binaries: [:], innerStream: stream)
            content = try xr.read(xml: payload)
            if let hh = content.headerHash, !hh.isEmpty, !hh.constantTimeEquals(Hash.sha256(headerBytes)) {
                throw DatabaseError.corruptHeader("Header hash in XML does not match")
            }
        }
        content.headerHash = nil
        let settings = DatabaseSettings(cipher: cipher, kdf: kdf, compression: compression, version: version,
                                        publicCustomData: publicCustomData)
        return Result(content: content, settings: settings, masterSeed: masterSeed, transformedKey: transform)
    }

    private static func makeInnerStream(_ a: InnerStreamCipher.Algorithm, _ key: Data) throws -> InnerStreamCipher {
        do {
            return try InnerStreamCipher(algorithm: a, key: key)
        } catch {
            throw DatabaseError.corruptData("Unsupported inner random stream")
        }
    }

    static func hmacKey(blockIndex: UInt64, base: Data) -> Data {
        Hash.sha512(Data.le(blockIndex) + base)
    }

    private static func readHMACBlocks(_ r: inout ByteReader, hmacBase: Data) throws -> Data {
        var out = Data()
        out.reserveCapacity(r.remaining)
        var index: UInt64 = 0
        while true {
            let mac = try r.readBytes(32)
            let lenRaw = try r.readUInt32()
            guard lenRaw <= Int32.max else { throw DatabaseError.corruptData("Invalid block size") }
            let block = try r.readBytes(Int(lenRaw))
            var msg = Data.le(index)
            msg.appendLE(lenRaw)
            msg.append(block)
            guard Hash.hmacSHA256(key: hmacKey(blockIndex: index, base: hmacBase), data: msg).constantTimeEquals(mac) else {
                throw DatabaseError.corruptData("Block \(index) HMAC mismatch")
            }
            if lenRaw == 0 { break }
            out.append(block)
            index += 1
        }
        return out
    }

    private static func readHashedBlocks(_ data: Data) throws -> Data {
        var r = ByteReader(data)
        var out = Data()
        out.reserveCapacity(data.count)
        var expected: UInt32 = 0
        while true {
            let index = try r.readUInt32()
            guard index == expected else { throw DatabaseError.corruptData("Invalid block index") }
            let hash = try r.readBytes(32)
            let size = try r.readInt32()
            guard size >= 0 else { throw DatabaseError.corruptData("Invalid block size") }
            if size == 0 {
                guard hash.allSatisfy({ $0 == 0 }) else { throw DatabaseError.corruptData("Invalid final block") }
                break
            }
            let block = try r.readBytes(Int(size))
            guard Hash.sha256(block) == hash else { throw DatabaseError.corruptData("Block \(index) hash mismatch") }
            out.append(block)
            expected += 1
        }
        return out
    }

    // MARK: - Writing

    /// Version the database will be written as (3.1 with a non-AES KDF → 4.1; 4.0 using 4.1 features → 4.1).
    static func targetVersion(settings: DatabaseSettings, meta: DatabaseMeta, root: Group) -> KDBXVersion {
        if settings.version == .v3_1 && settings.kdf.kind != .aesKdf { return .v4_1 }
        if settings.version == .v4_0 && requiresV41(meta: meta, root: root) { return .v4_1 }
        return settings.version
    }

    /// Serialises the database. `settings` may be adjusted (fresh KDF salt, version upgrade).
    ///
    /// Stable challenge rule: when `key.hasChallengeResponse`, the challenge seed source is kept
    /// (KDBX4: `settings.kdf.salt`; KDBX3: `masterSeed`, if it holds a valid 32-byte seed) so the
    /// response the caller already has stays valid. Everything else is fresh. `masterSeed` is set to
    /// the master seed actually written.
    static func write(meta: DatabaseMeta, root: Group, deletedObjects: [DeletedObject],
                      settings: inout DatabaseSettings, key: CompositeKey, masterSeed stableMasterSeed: inout Data?,
                      transformedKey transformOut: inout TransformedKey?) throws -> Data {
        // Version adjustments.
        settings.version = targetVersion(settings: settings, meta: meta, root: root)
        let version = settings.version
        let v4 = version.isV4
        let cipher = settings.cipher

        // Fresh randomness every save (except the challenge seed source, see above).
        let keepChallengeSeed = key.hasChallengeResponse
        let masterSeed: Data
        if keepChallengeSeed, !v4, let s = stableMasterSeed, s.count == 32 {
            masterSeed = s
        } else {
            masterSeed = Random.bytes(32)
        }
        stableMasterSeed = masterSeed
        let iv = Random.bytes(cipher.ivLength)
        if !(keepChallengeSeed && v4 && !settings.kdf.salt.isEmpty) {
            settings.kdf.salt = Random.bytes(32)
        }

        let transform = try transformedKey(key: key, kdf: settings.kdf, version: version, cached: nil)
        transformOut = transform
        let transformed = transform.value
        let encryptionKey = finalKey(key: key, masterSeed: masterSeed, transformed: transformed, version: version)
        let pool = BinaryPool(root: root)

        // Outer header.
        var header = Data()
        header.appendLE(signature1)
        header.appendLE(signature2KDBX)
        header.appendLE(version.rawVersion)
        func field(_ id: HeaderID, _ value: Data) {
            header.append(id.rawValue)
            if v4 { header.appendLE(UInt32(value.count)) } else { header.appendLE(UInt16(value.count)) }
            header.append(value)
        }
        field(.cipherID, cipher.uuid.rawData)
        field(.compressionFlags, .le(UInt32(settings.compression ? 1 : 0)))
        field(.masterSeed, masterSeed)

        if v4 {
            field(.encryptionIV, iv)
            field(.kdfParameters, settings.kdf.toVariantDictionary().serialized())
            if let pcd = settings.publicCustomData, !pcd.items.isEmpty {
                field(.publicCustomData, pcd.serialized())
            }
            field(.end, Data([0x0D, 0x0A, 0x0D, 0x0A]))

            let hmacBase = Hash.sha512(masterSeed + transformed + Data([1]))
            var out = header
            out.append(Hash.sha256(header))
            out.append(Hash.hmacSHA256(key: hmacKey(blockIndex: UInt64.max, base: hmacBase), data: header))

            // Inner header + XML.
            let innerKey = Random.bytes(64)
            var payload = Data()
            func innerField(_ id: InnerHeaderID, _ value: Data) {
                payload.append(id.rawValue)
                payload.appendLE(UInt32(value.count))
                payload.append(value)
            }
            innerField(.innerRandomStreamID, .le(InnerStreamCipher.Algorithm.chaCha20.rawValue))
            innerField(.innerRandomStreamKey, innerKey)
            for b in pool.items { innerField(.binary, Data([0x00]) + b) }
            innerField(.end, Data())
            let stream = try InnerStreamCipher(algorithm: .chaCha20, key: innerKey)
            var xw = KDBXXMLWriter(version: version, innerStream: stream, pool: pool, headerHash: nil,
                                   compressBinaries: false)
            payload.append(try xw.write(meta: meta, root: root, deletedObjects: deletedObjects))
            if settings.compression { payload = try Gzip.compress(payload) }
            let encrypted = try cipher.encrypt(payload, key: encryptionKey, iv: iv)
            writeHMACBlocks(encrypted, hmacBase: hmacBase, into: &out)
            return out
        } else {
            let protectedStreamKey = Random.bytes(32)
            let streamStart = Random.bytes(32)
            field(.transformSeed, settings.kdf.salt)
            field(.transformRounds, .le(settings.kdf.rounds))
            field(.encryptionIV, iv)
            field(.protectedStreamKey, protectedStreamKey)
            field(.streamStartBytes, streamStart)
            field(.innerRandomStreamID, .le(InnerStreamCipher.Algorithm.salsa20.rawValue))
            field(.end, Data([0x0D, 0x0A, 0x0D, 0x0A]))

            let stream = try InnerStreamCipher(algorithm: .salsa20, key: protectedStreamKey)
            var xw = KDBXXMLWriter(version: version, innerStream: stream, pool: pool,
                                   headerHash: Hash.sha256(header), compressBinaries: settings.compression)
            var xml = try xw.write(meta: meta, root: root, deletedObjects: deletedObjects)
            if settings.compression { xml = try Gzip.compress(xml) }
            var plain = streamStart
            writeHashedBlocks(xml, into: &plain)
            var out = header
            out.append(try cipher.encrypt(plain, key: encryptionKey, iv: iv))
            return out
        }
    }

    private static func writeHMACBlocks(_ data: Data, hmacBase: Data, into out: inout Data) {
        var index: UInt64 = 0
        var offset = data.startIndex
        while true {
            let end = min(offset + blockSize, data.endIndex)
            let block = data[offset..<end]
            var msg = Data.le(index)
            msg.appendLE(UInt32(block.count))
            msg.append(block)
            out.append(Hash.hmacSHA256(key: hmacKey(blockIndex: index, base: hmacBase), data: msg))
            out.appendLE(UInt32(block.count))
            out.append(block)
            if block.isEmpty { break }
            offset = end
            index += 1
        }
    }

    private static func writeHashedBlocks(_ data: Data, into out: inout Data) {
        var index: UInt32 = 0
        var offset = data.startIndex
        while offset < data.endIndex {
            let end = min(offset + blockSize, data.endIndex)
            let block = Data(data[offset..<end])
            out.appendLE(index)
            out.append(Hash.sha256(block))
            out.appendLE(Int32(block.count))
            out.append(block)
            offset = end
            index += 1
        }
        out.appendLE(index)
        out.append(Data(count: 32))
        out.appendLE(Int32(0))
    }

    private static func requiresV41(meta: DatabaseMeta, root: Group) -> Bool {
        if meta.customIconInfo.values.contains(where: { $0.name != nil || $0.lastModification != nil }) { return true }
        func check(_ g: Group) -> Bool {
            if !g.tags.isEmpty || g.previousParentGroup != nil { return true }
            for e in g.entries where e.qualityCheck != nil || e.previousParentGroup != nil { return true }
            return g.groups.contains(where: check)
        }
        return check(root)
    }
}
