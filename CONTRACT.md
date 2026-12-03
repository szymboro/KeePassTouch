# KeePassTouch — module contract

KeePass password manager for iOS 17+, built with **xtool** (SwiftPM, no Xcode).

## Build / test commands (Linux host)
- Core build: `swift build --build-system native --target KeePassCore`
- Core tests: `swift test --build-system native`
  (`--build-system native` is REQUIRED: the default build system fails on this host's GNU ld.)
- iOS app build: `xtool dev build`  (output: `xtool/KeePassTouch.app`)
- Fixture DBs: `keepassxc-cli` is installed — use it to generate KDBX 4 / 3.1 fixtures and to
  verify that files we write open in another client.

## Targets
| Target | Path | Owner | Notes |
|---|---|---|---|
| `CArgon2` | `Sources/CArgon2` | crypto | Vendored reference Argon2 (C). Don't modify except to fix build. |
| `KeePassCore` / Crypto | `Sources/KeePassCore/Crypto/` | crypto agent | Primitives + KDFs. |
| `KeePassCore` / Format+Model | `Sources/KeePassCore/{Model,Format,Util}/` | format agent | KDBX read/write, model. |
| `KeePassTouch` | `Sources/KeePassTouch/` | UI agent | SwiftUI. Must import only `KeePassCore` public API below. |

KeePassCore must stay platform-independent (Foundation + swift-crypto + zlib only; no UIKit,
no CryptoKit/CommonCrypto/Security imports) so it tests on Linux. Use `import Crypto` /
`import _CryptoExtras` (swift-crypto) for SHA-256/512, HMAC-SHA256, AES-CBC.

## Crypto API (Sources/KeePassCore/Crypto) — crypto agent
```swift
public enum CryptoError: Error { case invalidKey, invalidIV, invalidPadding, kdfFailed(String), unsupported(String) }

public enum Hash {                       // thin wrappers
    public static func sha256(_ d: Data) -> Data
    public static func sha512(_ d: Data) -> Data
    public static func hmacSHA256(key: Data, data: Data) -> Data
}

/// Outer (payload) ciphers. UUIDs per KDBX spec.
public enum CipherAlgorithm: Sendable, CaseIterable {
    case aes256, chaCha20, twofish
    public var uuid: UUID          // AES 31C1F2E6-BF71-4350-BE58-05216AFC5AFF,
                                   // ChaCha20 D6038A2B-8B6F-4CB5-A524-339A31DBB59A,
                                   // Twofish AD68F29F-576F-4BB9-A36A-D47AF965346C
    public init?(uuid: UUID)
    public var ivLength: Int       // 16, 12, 16
    public var displayName: String
    /// AES/Twofish: CBC + PKCS7. ChaCha20: raw RFC7539 stream (counter 0), no padding.
    public func encrypt(_ plain: Data, key: Data, iv: Data) throws -> Data
    public func decrypt(_ cipher: Data, key: Data, iv: Data) throws -> Data
}

/// Inner random stream (protected values). Stateful: XOR consumes keystream sequentially.
public final class InnerStreamCipher {
    public enum Algorithm: UInt32, Sendable { case none = 0, arc4 = 1, salsa20 = 2, chaCha20 = 3 }
    /// salsa20: key = SHA256(innerKey), nonce = E830094B97205D2A. chaCha20: h = SHA512(innerKey),
    /// key = h[0..<32], nonce = h[32..<44].
    public init(algorithm: Algorithm, key: Data) throws
    public func process(_ data: Data) -> Data      // XOR with next keystream bytes
}

public struct KdfParameters: Sendable, Equatable {
    public enum Kind: Sendable, Equatable { case aesKdf, argon2d, argon2id }
    public var kind: Kind
    public var salt: Data          // AES-KDF: 32-byte seed. Argon2: salt (32 bytes default)
    public var rounds: UInt64      // AES-KDF rounds (ignored for argon2)
    public var iterations: UInt64  // argon2
    public var memory: UInt64      // argon2, BYTES
    public var parallelism: UInt32 // argon2
    public var version: UInt32     // argon2 0x13
    public static func defaultArgon2id() -> KdfParameters   // Argon2id defaults for new databases
    public static func defaultAesKdf() -> KdfParameters
    public var uuid: UUID          // AES-KDF C9D9F39A-628A-4460-BF74-0D08C18A4FEA,
                                   // Argon2d EF636DDF-8C29-444B-91F7-A9A403E30A0C,
                                   // Argon2id 9E298B19-56DB-4773-B23D-FC3EC6F0A1E6
    /// KDBX4 VariantDictionary round-trip (keys $UUID, S, R, I, M, P, V, ...)
    public init(variantDictionary: VariantDictionary) throws
    public func toVariantDictionary() -> VariantDictionary
    /// Transforms the 32-byte composite key. Slow; call off main thread.
    public func transform(_ compositeKey: Data) throws -> Data
}

/// KDBX4 VariantDictionary (version 0x0100). Ordered.
public struct VariantDictionary: Sendable, Equatable {
    public enum Value: Sendable, Equatable { case uint32(UInt32), uint64(UInt64), bool(Bool), int32(Int32), int64(Int64), string(String), bytes(Data) }
    public var items: [(String, Value)]   // implement Equatable manually
    public subscript(key: String) -> Value? { get set }
    public init()
    public init(data: Data) throws
    public func serialized() -> Data
}

public enum Random { public static func bytes(_ n: Int) -> Data }   // SystemRandomNumberGenerator
```
Tests (Linux): known-answer vectors for AES-CBC, Twofish (spec KAT), ChaCha20 (RFC 7539 §2.4.2),
Salsa20 (eSTREAM), Argon2d/id (RFC 9106 or reference test.c), AES-KDF.

## Model + Format API (Sources/KeePassCore/{Model,Format}) — format agent
```swift
public struct ProtectedString: Sendable, Equatable, Hashable { public var value: String; public var isProtected: Bool }

public struct Entry: Identifiable, Sendable, Equatable {
    public var id: UUID
    public var iconID: Int                 // standard KeePass icon index 0..68
    public var customIconID: UUID?
    public var fields: [String: ProtectedString]   // includes Title, UserName, Password, URL, Notes
    public var title: String { get set }   // convenience over fields; Password/ setter keeps isProtected=true
    public var username: String { get set }
    public var password: String { get set }
    public var url: String { get set }
    public var notes: String { get set }
    public var customFieldKeys: [String] { get }   // non-standard keys, sorted
    public var tags: [String]
    public var attachments: [Attachment]
    public var times: Times
    public var foregroundColor: String?, backgroundColor: String?, overrideURL: String?
    public var autoType: AutoType?        // preserve verbatim for round-trip
    public var history: [Entry]
    public var customData: [String: String]
    public var otp: OTPConfig? { get }    // parsed from "otp" field (otpauth://) or KeePassXC TimeOtp-* fields
    public init(id: UUID = UUID())
}
public struct Attachment: Sendable, Equatable { public var name: String; public var data: Data }
public struct Times: Sendable, Equatable {
    public var creation, lastModification, lastAccess, locationChanged: Date
    public var expiryTime: Date; public var expires: Bool; public var usageCount: UInt32
    public static func now() -> Times
}
public struct Group: Identifiable, Sendable, Equatable {
    public var id: UUID; public var name: String; public var notes: String
    public var iconID: Int; public var customIconID: UUID?
    public var times: Times; public var isExpanded: Bool
    public var groups: [Group]; public var entries: [Entry]
    public var enableSearching: Bool?; public var enableAutoType: Bool?
    public var tags: [String]; public var customData: [String: String]
    public init(id: UUID = UUID(), name: String)
}
public struct DatabaseMeta: Sendable, Equatable {
    public var generator: String, databaseName: String, databaseDescription: String, defaultUserName: String
    public var recycleBinEnabled: Bool, recycleBinUUID: UUID?
    public var historyMaxItems: Int32, historyMaxSize: Int64
    public var customIcons: [UUID: Data]   // PNG bytes
    public var customData: [String: String]
    public var memoryProtection: MemoryProtection   // which std fields are protected
    // + any other Meta fields needed for lossless round-trip
}
public struct DatabaseSettings: Sendable, Equatable {
    public var cipher: CipherAlgorithm; public var kdf: KdfParameters
    public var compression: Bool           // gzip
    public var version: KDBXVersion        // .v3_1, .v4_0, .v4_1 ; save in the version read (new DBs: 4.1)
}
public struct DeletedObject: Sendable, Equatable { public var uuid: UUID; public var deletionTime: Date }

public struct CompositeKey: Sendable {
    public init(password: String?, keyFileData: Data?)   // keyfile: XML v1.0/v2.0, 32 raw, 64 hex, else SHA256(file)
    public func rawKey() -> Data                        // SHA256(concat of component hashes)
    public static func generateKeyFile() -> Data        // XML v2.0 keyfile
}

public final class Database: @unchecked Sendable {     // not thread-safe; UI confines to main actor
    public var root: Group
    public var meta: DatabaseMeta
    public var settings: DatabaseSettings
    public var deletedObjects: [DeletedObject]
    public static func load(data: Data, key: CompositeKey) throws -> Database   // slow (KDF)
    public static func create(name: String, key: CompositeKey) -> Database
    public func save(key: CompositeKey) throws -> Data                          // fresh seeds/IVs every save
    // Tree operations (keep LocationChanged/LastModification timestamps & history correct):
    public func group(id: UUID) -> Group?
    public func entry(id: UUID) -> Entry?
    public func parentGroupID(of nodeID: UUID) -> UUID?
    public func addGroup(_ g: Group, to parentID: UUID) throws
    public func addEntry(_ e: Entry, to parentID: UUID) throws
    public func updateEntry(_ e: Entry) throws        // pushes previous version into history (respect max items)
    public func updateGroup(_ g: Group) throws        // name/notes/icon only; children untouched
    public func move(nodeID: UUID, to parentID: UUID) throws
    public func delete(nodeID: UUID) throws           // to recycle bin if enabled (creating it), else permanent + DeletedObject
    public func emptyRecycleBin() throws
    public var recycleBinGroupID: UUID? { get }
    public func search(_ query: String, includeRecycleBin: Bool = false) -> [Entry]  // title/user/url/notes/tags/custom (non-protected), case-insensitive
    public func allEntries() -> [Entry]
}

public enum DatabaseError: Error, LocalizedError {
    case invalidSignature, unsupportedVersion(UInt32), corruptHeader(String),
         invalidCredentials,      // HMAC/header-hash/stream-start mismatch
         corruptData(String), kdb1Unsupported
}
public enum KDBXVersion: Sendable { case v3_1, v4_0, v4_1 }

public struct OTPConfig: Sendable, Equatable {
    public enum Kind: Sendable { case totp, hotp, steam }
    public enum Algorithm: String, Sendable { case sha1 = "SHA1", sha256 = "SHA256", sha512 = "SHA512" }
    public var kind: Kind; public var secret: Data; public var digits: Int; public var period: Int
    public var counter: UInt64; public var algorithm: Algorithm; public var issuer: String?; public var account: String?
    public init?(uri: String)               // otpauth://totp/...?secret=BASE32&...
    public func code(at date: Date) -> String
    public func remainingSeconds(at date: Date) -> Int
    public var uri: String
}

public struct PasswordGenerator {           // password/passphrase generator
    public struct Options: Sendable, Equatable { public var length = 20; public var upper = true, lower = true,
        digits = true, minus = false, underline = false, space = false, special = true, brackets = false,
        extended = false; public var excludeAmbiguous = false; public init() }
    public static func generate(_ o: Options) -> String
    public static func entropyBits(of password: String) -> Double
}
```
Format requirements: KDBX 3.1 and 4.x read+write (header fields, HMAC block stream for v4,
hashed block stream for v3, gzip, inner header + binaries for v4, Meta/Binaries + HeaderHash for
v3.1, XML with protected values via inner stream). Lossless round-trip of unknown-but-valid
content where reasonable. KDB (KeePass 1) not required → `kdb1Unsupported`.
XML: Foundation `XMLParser` is available on Linux (FoundationXML: `#if canImport(FoundationXML) import FoundationXML #endif`).
Write XML by hand (string building with escaping) — don't depend on XMLDocument.

## UI (Sources/KeePassTouch) — UI agent
See UI agent brief. Uses only the public API above. While core is incomplete, the UI agent may
add `Sources/KeePassTouch/Preview/MockData.swift` but must compile against the real API.

## API changes (format agent)
All contract signatures are implemented as written. Additions (all source-compatible):
- **Package**: new `CZlib` system-library target (`Sources/CZlib`, module map `link "z"`) used by
  KeePassCore for gzip; the `linkedLibrary("z")` linker setting was removed. Works on Linux and with `xtool dev build`.
- **Tests on Linux**: the app/extension targets don't build on Linux, so run core tests with
  `swift build --build-system native --product KeePassTouchPackageTests && swift test --build-system native --skip-build`.
- `ProtectedString.init(value:isProtected: = false)`, `Attachment.init(name:data:)`,
  `Times.init(creation:lastModification:lastAccess:locationChanged:expiryTime:expires:usageCount:)`,
  `Times.isExpired(at:)`, `DeletedObject.init(uuid:deletionTime:)`, `MemoryProtection` (struct: `protectTitle`,
  `protectUserName`, `protectPassword`, `protectURL`, `protectNotes`).
- `Entry`: constants `titleKey/userNameKey/passwordKey/urlKey/notesKey/standardKeys`; extra round-trip props
  `qualityCheck: Bool?`, `previousParentGroup: UUID?`; `mutating func setOTP(_ config: OTPConfig?)`
  (writes protected "otp" field, removes other OTP fields). `Entry()` starts with the 5 standard fields
  (Password protected) and `autoType == nil` (nil = default auto-type block).
- `Group`: extra `defaultAutoTypeSequence: String`, `lastTopVisibleEntry: UUID?`, `previousParentGroup: UUID?`.
  NOTE: `Group` collides with `SwiftUI.Group` — UI code should write `KeePassCore.Group` where ambiguous.
- `AutoType` struct (`enabled`, `dataTransferObfuscation`, `defaultSequence`, `associations: [Association(window:keystrokeSequence:)]`).
- `DatabaseMeta` extra fields: `databaseNameChanged`, `databaseDescriptionChanged`, `defaultUserNameChanged`,
  `settingsChanged: Date?`, `maintenanceHistoryDays`, `color`, `masterKeyChanged`, `masterKeyChangeRec`,
  `masterKeyChangeForce`, `masterKeyChangeForceOnce: Bool?`, `recycleBinChanged`, `entryTemplatesGroup`,
  `entryTemplatesGroupChanged`, `lastSelectedGroup`, `lastTopVisibleGroup`,
  `customIconInfo: [UUID: CustomIconInfo]` (4.1 name / last-modified). `DatabaseMeta.init()` gives defaults.
- `DatabaseSettings.init(cipher: = .aes256, kdf: = .defaultArgon2id(), compression: = true, version: = .v4_1, publicCustomData: = nil)`
  and `publicCustomData: VariantDictionary?` (KDBX4 header field 12, preserved).
- `KDBXVersion` is also `Equatable, Comparable, CustomStringConvertible` ("KDBX 4.1").
- `DatabaseError` is `Equatable`. New `DatabaseOperationError` (`nodeNotFound`, `groupNotFound`,
  `cannotModifyRoot`, `cyclicMove`, `duplicateID`) thrown by tree operations.
- `Database`: public `init(root:meta:settings:deletedObjects:)`, `isInRecycleBin(_ nodeID:) -> Bool`, and
  `Equatable` (content equality, ignoring KDF salt).
- `save(key:)` updates `settings.kdf.salt` (fresh every save) and may bump `settings.version`: a 3.1 DB with an
  Argon2 KDF is written as 4.1; a 4.0 DB using 4.1-only features (group tags, PreviousParentGroup,
  QualityCheck, custom icon names) is written as 4.1. `move` sets `previousParentGroup` only on 4.1 DBs.
- `OTPConfig`: memberwise `init(kind:secret:digits:period:counter:algorithm:issuer:account:)` with defaults,
  `init?(fields: [String: String])` (otp URI → TimeOtp-* → KeeOtp key=value → "TOTP Seed/Settings" → HmacOtp-*),
  `base32Secret`, statics `defaultDigits`, `steamDigits`, `defaultPeriod`, `defaultCounter`. `uri` is the standard otpauth
  form (steam = totp URI with `encoder=steam`). Also parses `steam://SECRET`.
- `PasswordGenerator.Options`: extra `customCharacters`, `excludedCharacters`, `atLeastOneFromEach = true`.
  `generate` returns "" if no set selected / length <= 0. `entropyBits` is a charset-pool estimate
  (no dictionary-based strength estimator).
- Search ignores groups' `enableSearching` flag; skips the recycle bin unless `includeRecycleBin`.

---

# Phase 2: YubiKey + Nextcloud/WebDAV sync (2026-11-17)

The app is now **KeePassTouch** (targets `KeePassTouch`, `KeePassTouchAutoFill`; bundle ID
`com.github.szymboro.keepasstouch`; App Group declared `group.com.github.szymboro.keepasstouch`,
but ALWAYS use `AppGroup.identifier` at runtime because xtool adds an `XTL-<id>.` prefix).
Core tests: `swift build --build-system native --product KeePassTouchPackageTests && swift test --build-system native --skip-build`.
iOS build: `xtool dev build`. xtool is a locally patched build (source: ~/Development/tools/xtool,
branch `autofill-credential-provider`; original binary backed up at ~/.local/bin/xtool-1.24.0).

Accent colour: `Color.brandAccent` (amber). Orange is reserved for the brand; use red/yellow/green for status.

## Shared records (already added — Sources/KeePassTouch/Services/SharedStore.swift, copied verbatim into the AutoFill target; keep both copies identical)
- `RecentDatabase.yubiKey: YubiKeySlotConfig?` — `{ slot: Int = 2, rememberResponse: Bool = false }`
- `RecentDatabase.remote: RemoteLocation?` — `{ connectionID: UUID, path: String, etag: String?, lastSynced: Date? }`.
  For remote DBs `bookmark` is empty and `resolvedURL()` returns `SharedStore.remoteCacheURL(for: id)`
  (`<AppGroup container>/RemoteCache/<id>.kdbx`), readable offline by AutoFill.
- Quick-unlock Keychain item (service `com.github.szymboro.keepasstouch.quickunlock`, account = db id,
  access group = `AppGroup.identifier`, biometry-protected): JSON `{ "password": String?, "yubiKeyResponse": base64? }`.
  `yubiKeyResponse` is present only when `rememberResponse` is on.
- Server connections: non-secret list in `AppGroup.defaults` key `remoteConnections` (JSON array of
  `RemoteConnection { id: UUID, kind: "nextcloud"|"webdav", name: String, baseURL: String (WebDAV root), username: String }`);
  secret in Keychain service `com.github.szymboro.keepasstouch.webdav`, account = connection id,
  access group = `AppGroup.identifier`, `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` (no biometry, so AutoFill can refresh).

## Core additions (KeePassCore) — core agent
```swift
// Challenge-response (KeePassXC-compatible YubiKey HMAC-SHA1). Verify every detail against
// KeePassXC source (keepassxreboot/keepassxc: src/keys/ChallengeResponseKey.cpp, src/keys/drivers/YubiKey*.cpp,
// src/format/Kdbx3Reader.cpp, Kdbx4Reader.cpp, Kdbx*Writer.cpp).
extension CompositeKey {
    public init(password: String?, keyFileData: Data?, challengeResponse: Data?)   // raw HMAC-SHA1 response (20 bytes)
    public var hasChallengeResponse: Bool { get }
}
public enum KDBXChallenge {
    /// The seed KeePassXC challenges the key with for this file (e.g. KDBX4: KDF seed; KDBX3: master/transform seed — VERIFY).
    public static func seed(forFileData data: Data) throws -> Data
    /// Bytes actually sent to the key (including any padding KeePassXC applies — VERIFY).
    public static func challengeBytes(forSeed seed: Data) -> Data
}
extension Database {
    /// Seed of the in-memory database as it will be written by the next save (for re-challenging after KDF changes).
    public var challengeSeed: Data { get }
}
```
**Stable challenge rule:** when `key.hasChallengeResponse`, `save(key:)` must NOT rotate whatever the
challenge seed is derived from (so the remembered/in-session response stays valid and saving never needs the
key). Everything else (master seed if not the challenge source, IVs, inner stream key) still rotates.
If the user changes KDF settings (which would change the seed), the app re-challenges with `challengeSeed` before saving.
Tests: software HMAC-SHA1 responder; round-trip; DB with response can't open without it (`invalidCredentials`);
seed stability across saves; a KeePassXC-produced challenge-response fixture is impossible without hardware — instead
reproduce KeePassXC's key derivation from its source in a test with a known secret.

```swift
// Merge (KeePass "synchronize" semantics)
public struct MergeReport: Sendable, Equatable { public var added, updated, deleted, moved: Int; public var hasChanges: Bool { get } }
extension Database {
    /// Merges `other` into `self`. Newer LastModificationTime wins, the loser is kept in history (dedup by
    /// modification time), DeletedObjects remove nodes not modified after deletion, LocationChanged decides moves,
    /// custom icons/custom data/meta merged by timestamp, recycle bin respected. Never loses data.
    @discardableResult public func merge(from other: Database) throws -> MergeReport
}
```
Interop check: `keepassxc-cli merge` exists — compare results on the same scenarios.

## YubiKey hardware — yubikey agent
- **Removed 2026-12-03.** The YubiKey UI, the NFC/USB transports (`Sources/KeePassTouch/YubiKey/`), the OTP-applet code
  (`KeePassCore/Hardware/YubiKeyOTP.swift` + tests), `RecentDatabase.yubiKey`, the stored `yubiKeyResponse`, the NFC
  entitlement and the Info.plist NFC keys are gone. KeePassCore still supports a challenge-response component
  (`CompositeKey.challengeResponse`, `KDBXChallenge`, the stable-seed save rule), but nothing in the app supplies one.
  The notes below describe the removed implementation.
- Foundation-only OTP-applet protocol in `Sources/KeePassCore/Hardware/YubiKeyOTP.swift` (APDU build/parse:
  SELECT AID A0 00 00 05 27 20 01, HMAC challenge INS 0x01 P1 0x30 (slot 1) / 0x38 (slot 2), status words),
  tested on Linux in `Tests/KeePassCoreTests/YubiKey*Tests.swift`.
- iOS transports in `Sources/KeePassTouch/YubiKey/`: NFC (CoreNFC `NFCTagReaderSession` ISO7816) and USB-C (CryptoTokenKit smart card / or Yubico's SDK if it is SwiftPM-source and builds with xtool — research first).
- NFC needs the paid account: entitlement `com.apple.developer.nfc.readersession.formats` = [TAG] and Info.plist
  `com.apple.developer.nfc.readersession.iso7816.select-identifiers` + `NFCReaderUsageDescription`. xtool must also be
  patched to map that entitlement to capability `NFC_TAG_READING` (same pattern as the AutoFill patch).

## Sync — sync agent
- New Foundation-only target `KeePassSync` (Linux-testable; used by app and AutoFill): WebDAV client
  (PROPFIND/GET/PUT with If-Match/If-None-Match, ETags), Nextcloud Login Flow v2, sync decision logic.
- App UI in `Sources/KeePassTouch/Sync/`. KeePassium-style settings: network access master switch (off = no network at all),
  connections management, sync on open, offline cache, network timeout, conflict policy (merge default), local backups.

## Shared-file etiquette (three agents edit concurrently)
Re-read a shared file right before editing it; make small, local edits (never rewrite a whole shared file);
don't reformat others' code. Shared files: Package.swift, Info.plist, *.entitlements, xtool.yml, UnlockView.swift,
AppSettingsView.swift, DatabaseSession.swift, BiometricStore.swift, SharedStore.swift (both copies), AutoFill sources.
The yubikey agent owns UnlockView's layout; the sync agent hooks in without restructuring it.

## Phase 2 API changes (core agent)
All Phase 2 core signatures are implemented as written (`CompositeKey.init(password:keyFileData:challengeResponse:)`,
`hasChallengeResponse`, `KDBXChallenge.seed(forFileData:)` / `challengeBytes(forSeed:)`, `Database.challengeSeed`,
`MergeReport`, `Database.merge(from:)`). Files: `Model/CompositeKey.swift`, `Format/KDBXChallenge.swift`,
`Format/KDBXFile.swift`, `Model/Database.swift`, `Model/Merge.swift`.

**Challenge-response (verified against KeePassXC source, see comments in KDBXFile.swift / KDBXChallenge.swift):**
- Seed: KDBX 4.x = KDF seed (`settings.kdf.salt`, Argon2 "S" / AES-KDF "S"); **KDBX 3.1 = header master seed**.
- Bytes sent to the key: `challengeBytes(forSeed:)` = seed PKCS#7-padded to 64 bytes (32-byte seed + 32 × 0x20).
  Send all 64 bytes to the slot (HMAC-SHA1, variable-length mode strips the padding on the key); pass the raw
  20-byte response as `challengeResponse`.
- Key mixing: KDBX4 `KDF(SHA256(H(pw) ‖ keyfile ‖ SHA256(resp)))`; KDBX3 `KDF(SHA256(H(pw) ‖ keyfile))`, then
  final key `SHA256(masterSeed ‖ SHA256(resp) ‖ transformed)`. `rawKey()` still excludes the response (as KeePassXC).
- Some other KeePass apps differ on KDBX 3.1 (they challenge with the transform seed and mix before the KDF), so
  KDBX 3.1 + YubiKey files are KeePassXC-compatible but may not open there; KDBX4 is the same everywhere.
- Stable challenge rule: with a CR key, `save` keeps the KDF salt (v4) / master seed (v3.1); a database remembers
  the master seed of the file it loaded. `challengeSeed` predicts the seed of the next save, including the
  3.1 → 4.1 upgrade a non-AES KDF causes, and creates a missing seed source so it stays stable. After changing
  `settings.kdf` (new salt) the app must re-challenge with `challengeSeed` before `save`.
- Wrong/missing response → `DatabaseError.invalidCredentials` (as for a wrong password).

**Merge additions/semantics:**
- `MergeReport` has an extra `metadataChanged: Bool` (meta / DeletedObjects changed) and `init(added:updated:deleted:moved:metadataChanged:)`
  with zero defaults; `hasChanges` = any count > 0 || metadataChanged. Counts come from diffing the tree before/after
  (entries + groups; an entry can count as both moved and updated).
- `merge(from:)` never throws today; `other` is not modified. Cipher/KDF/compression are never taken from `other`.
- Deliberate differences from `keepassxc-cli merge` (whose default mode KeepNewer ignores DeletedObjects): we apply
  DeletedObjects (synchronize); a node also survives a deletion if it was *moved* after it; same-timestamp conflicting
  versions keep ours current and the other one in history (KeePassXC drops one); a deleted group is kept while it still
  contains surviving nodes; custom icons are removed by a DeletedObject only if unused. Otherwise trees match
  keepassxc-cli merge in both directions (tested in `MergeInteropTests`).

## Phase 2 API changes (sync agent)
- **Package**: new target `KeePassSync` (Foundation + FoundationNetworking/FoundationXML on Linux, no deps) and test
  target `KeePassSyncTests`; both app targets depend on it. Tests: `... swift test --build-system native --skip-build --filter KeePassSync`.
  The live-server test runs when `WSGIDAV=<path to wsgidav>` (pip `wsgidav cheroot`) or `KEEPASSSYNC_WEBDAV_URL`
  (+`_USER`, `_PASSWORD`) is set, otherwise it is skipped.
- `KeePassSync` public API: `WebDAVClient` (list/stat/fetch(If-None-Match)/upload(`UploadPrecondition` .none/.ifMatch/.ifNoneMatchAny)/
  delete/createFolder/testConnection), `WebDAVError`, `WebDAVItem`, `NextcloudLoginFlow` (v2), `SyncEngine` (pure decisions),
  `RemoteCache.refresh` (open-time conditional GET into the cache), `RemoteUploader` (PUT If-Match + `ConflictPolicy`
  merge/overwrite/saveCopy/ask, merge retried max 3×), `SyncMetadata`/`SyncMetadataStore`, `BackupStore`,
  `RemoteConnection`/`RemoteConnectionStore` (Keychain), `SyncPreferences`.
- `RemoteConnection` JSON gains optional `allowUntrustedCertificate` (absent = false).
- Cache sidecar `<group>/RemoteCache/<id>.sync.json` = `SyncMetadata { etag, lastSynced, pendingUpload, lastError }`
  is the source of truth for the cache's base ETag and the dirty flag (shared by app and AutoFill);
  `RecentDatabase.remote.etag/lastSynced` are mirrored for display.
- Sync/backup preferences live in `AppGroup.defaults` (keys in `SyncPreferences.Keys`; `networkAccessAllowed`
  default true) so AutoFill honours the network switch.
- Backups: `Application Support/Backups/<dbID>/<yyyyMMdd-HHmmss-SSS>.kdbx` in the app container.
- `DatabaseSession`: `remoteSync: RemoteSessionSync?` (set in init for remote records), backup + dirty-mark before each
  write, upload after; `saveAfterExternalChange() async throws -> Data` (used after a merge).
- `RecentDatabaseStore`: `addRemote(name:location:)`, `update(id:_:)`, `updateRemote(id:_:)`, `static weak var current`;
  `remove` deletes a remote record's cache.
- Info.plist (app + AutoFill): `NSLocalNetworkUsageDescription`, ATS `NSAllowsLocalNetworking` only.

---

# Phase 3 (recycle bin, credits, favourite) — 2026-11-17

- **Recycle bin placement** (`Support/Sorting.swift`): `NodeSorter` lost `recycleBinBottom`. Nodes are ordered by a
  fixed band before the sort key. Groups first: regular groups → recycle bin → entries (the bin is the last folder,
  right above the entries, whatever the sort key/direction). Groups not first (mixed list): the bin goes to the end.
  The "Recycle bin at the bottom" sort-menu toggle and `AppSettings.recycleBinBottom` are gone; the old
  `recycleBinBottom` UserDefaults key is deleted on launch.
- **Credits** (`Screens/CreditsView.swift`): About › "Credits & Licenses" lists KeePassTouch's licence (MIT)
  and third-party components (`CreditItem.all`: Argon2 reference (CC0/Apache 2.0), swift-crypto, swift-asn1,
  zlib, Twofish (own implementation of the public-domain algorithm), KeePassXC as a reference) with a detail screen
  (summary + licence/project links). Add new dependencies there.
- **KDBX generator**: `DatabaseMeta.init()` now writes `Generator = "KeePassTouch"` (test `TreeTests.generatorIsKeePassTouch`).
  Loaded databases keep the generator they were read with.
- **Favourite database**: `RecentDatabaseStore.favouriteID` (at most one), persisted as a UUID string under
  `RecentDatabaseStore.favouriteKey` = `"favouriteDatabaseID"` in `AppGroup.defaults` — the `RecentDatabase` JSON is
  unchanged (SharedStore.swift untouched). `displayItems` puts the favourite first; `setFavourite(_:)`; removing the
  record or "Clear recent databases" clears it. Home: leading swipe + context menu, amber star badge.
- **Open favourite on launch**: `AppSettings.openFavouriteOnLaunch` (default true). `AppModel.init` (cold start only)
  sets `homePath = [favourite]`, so the normal `RemoteOpenGate { UnlockView }` destination is used (remote DBs
  download first as usual). `handleOpenURL` replaces the path, so a file opened from Files/another app wins.
  `AppModel.consumeLaunchFavourite(_:)` (one-shot) makes UnlockView skip its automatic Face ID prompt and focus the
  password field instead; the biometric button is still there.

# Phase 3 (favicons, QR)

## Website icons ("Download icon from website", KeePassXC "Download favicon")
- **KeePassSync/Favicon.swift** (Foundation-only, Linux-tested in `Tests/KeePassSyncTests/FaviconTests.swift`):
  - `FaviconFallbackService` (`off` default / `duckDuckGo` / `google`; `url(for: host)`).
  - `FaviconLocator` (pure): `host(fromEntryURL:)` (scheme-less OK; nil for non-http schemes, placeholders, mailto),
    `scheme(fromEntryURL:)`, `registrableDomain(of:)` (heuristic: last 2 labels, 3 for `co.uk`-style ccTLDs; nil for IPs),
    `hosts(for:)` = [host, parent], `parseIconLinks(html:baseURL:) -> [FaviconLink]` (rel icon / shortcut icon /
    apple-touch-icon(-precomposed); honours `<base>`, `&amp;`; skips SVG, mask-icon, data:; largest `sizes` first,
    apple-touch-icon without sizes = 180), `directCandidates(links:scheme:host:)` (+ `/favicon.ico`).
  - `FaviconFetcher(timeout:fallback:configuration:)` → `fetch(entryURL:accept:)`: order = for host, then parent:
    page `<link>` icons, `/favicon.ico`; then the fallback service (host, parent). `accept` decodes/validates (UIKit side).
    Throws `FaviconError.invalidURL / .networkDisabled / .notFound`. Ephemeral session, no cookies/cache, HTML ≤ 512 KB, images ≤ 2 MB.
  - `SyncPreferences.faviconFallback` (App Group defaults key `faviconFallbackService`), exposed as `SyncSettings.faviconFallback`,
    UI: Settings › Network & Sync › "Website icons".
- **KeePassTouch/Services/FaviconService.swift**: `downloadIcon(for:)` (honours the network master switch, 10 s timeout),
  `normalizedPNG(from:)` (ImageIO, picks the largest frame of an ICO, rejects < 16 px or blank/flat images, scales to ≤ 128 px, PNG).
- EntryEditView: the downloaded PNG is deduplicated against `meta.customIcons` (byte-identical); a new icon is held as
  pending and inserted into `meta.customIcons` in the same `session.mutate` as the entry save (so Cancel leaves no orphan
  icon). On KDBX 4.1 files `customIconInfo` gets name = host and LastModificationTime = now; older files get no info
  (avoids a 4.0 → 4.1 upgrade). Merge/writer need no changes (icons merge by UUID).

## QR codes for OTP
- **KeePassCore/Model/OTPQRPayload.swift**: `OTPQRPayload(scanned:)` → `.otp(uri:config:)` / `.migration`
  (`otpauth-migration://`, unsupported, explained) / `.invalidOTP` / `.notOTP`; `errorMessage`. Tested in ModelTests.
- **KeePassTouch/Components/QRCodeScanner.swift**: `QRScannerSheet(onCode: (String) -> String?)` (AVFoundation
  `AVCaptureMetadataOutput` `.qr`; returning an error keeps scanning and shows it), `CameraPermission.request()`,
  `QRImageReader.codes(in:)` (Vision `VNDetectBarcodesRequest`, CIDetector fallback).
- OTPSetupView: "Scan QR code" (permission denied → alert with Open Settings) and "Choose from Photos" (PhotosPicker);
  an accepted URI goes through the same `save()` as a pasted one. Info.plist: `NSCameraUsageDescription`.
