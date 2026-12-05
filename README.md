# KeePassTouch

A KeePass password manager for iOS. It reads and writes KeePass 2 databases (`.kdbx`, KDBX 3.1 / 4.0 / 4.1)
stored anywhere the Files app can reach: iCloud Drive, local storage, or a third-party file provider,
and its files are compatible with [KeePassXC](https://keepassxc.org).

- **KeePassCore**: a KDBX engine that runs on any platform (Foundation, swift-crypto, zlib, and the reference Argon2 C code). It
  builds and tests on Linux.
- **KeePassTouch**: the SwiftUI app (iOS 17+, `@Observable`).
- **KeePassTouchAutoFill**: a credential provider extension for Password AutoFill.

## Screenshots

<p align="center">
<img src="docs/screenshots/1-vault.jpg" width="260" alt="Vault">
<img src="docs/screenshots/2-autofill.jpg" width="260" alt="AutoFill">
<img src="docs/screenshots/3-faceid.jpg" width="260" alt="Face ID unlock">
<img src="docs/screenshots/4-totp.jpg" width="260" alt="2FA codes">
<img src="docs/screenshots/5-generator.jpg" width="260" alt="Password generator">
<img src="docs/screenshots/6-sync.jpg" width="260" alt="Nextcloud sync">
</p>

## Building

The project is a Swift package built with [xtool](https://github.com/xtool-org/xtool). You don't need
Xcode, and it works on a Linux host.

```sh
# Build the signed .app  → xtool/KeePassTouch.app
xtool dev build

# Build, install and launch on a connected device
xtool dev

# Build and run on a connected device (release: much faster unlocking than debug)
xtool dev run -c release

# Core library + tests (Linux; the native build system is required on this host).
# Build the test product only: a plain `swift test` also tries to build the UIKit targets.
swift build --build-system native --product KeePassTouchPackageTests
swift test  --build-system native --skip-build
```

Configuration lives in `xtool.yml`: the bundle ID, `Resources/Info.plist`, the app icon, the
entitlements (App Group `group.dev.szymonb.keepasstouch`, which the app shares with the AutoFill
extension), and the extension itself.

## AutoFill requires a paid Apple Developer account

The AutoFill Credential Provider capability is not available to free Apple Developer accounts
(see Apple's "Supported capabilities (iOS)" table), so the extension only activates when the app
is signed by a paid Apple Developer Program team.

- **Install with a patched xtool**. Stock xtool 1.24 never registers the
  `AUTOFILL_CREDENTIAL_PROVIDER` capability.
  The patch is branch `autofill-credential-provider` in `~/Development/tools/xtool`: it maps
  `com.apple.developer.authentication-services.autofill-credential-provider` to the capability
  (paid teams only). Build it with
  `swift build --build-system native -c release --product xtool --static-swift-stdlib`
  (needs `libimobiledevice-devel libimobiledevice-glue-devel libplist-devel libusbmuxd-devel`).
- Sign in with the paid account (`xtool auth logout && xtool auth login`), then run `xtool dev`.
- On the phone: Settings › General › AutoFill & Passwords › enable KeePassTouch.
- xtool registers IDs as `XTL-<id>.<bundle id>` (also the App Group); the app and extension resolve
  the granted group at runtime (`AppGroup.swift`), so nothing needs changing.
- Free accounts: everything else works; the extension installs but iOS won't offer it.

## Branding

Palette "Amber on Graphite": accent `#A65605` (light) / `#F2A93B` (dark), icon key `#F2A93B` on a
`#33373E → #131518` graphite gradient. Orange is reserved for the brand; semantic states use red,
yellow and green. Colours live in `Sources/KeePassTouch/Support/Brand.swift` (copied into the
AutoFill target). The icon is a placeholder: `Resources/Branding/AppIcon.svg`, rendered with
`magick -density 300 Resources/Branding/AppIcon.svg -resize 1024x1024 Resources/AppIcon.png`
(and 120/180/152/167 px into `Resources/Icons/`).

## Project layout

```
Sources/KeePassCore/        KDBX format, crypto, model (platform independent)
Sources/KeePassTouch/
  App/                      @main app, AppModel (recents, session, auto-lock)
  Screens/                  Home, Unlock, Create, Group browser, Entry view/edit, Settings…
  Components/               Icons, field rows, TOTP, strength meter, documents
  Services/                 DatabaseSession, file access, Keychain/biometrics, clipboard,
                            shared store (App Group), AutoFill identity store, settings
  Support/                  Icon table, sorting, formatting
Sources/KeePassTouchAutoFill/  Credential provider extension
Resources/                  Info.plist, entitlements, app icons
```

## Features

| Feature | Status |
|---|---|
| Open KDBX 3.1 / 4.0 / 4.1 (AES-256, ChaCha20, Twofish; AES-KDF, Argon2d, Argon2id) | Done |
| Save in the original format, written atomically back to the original file (security-scoped bookmarks, NSFileCoordinator) | Done |
| Create a new database (with optional generated XML v2 key file) | Done |
| Password and key file credentials, remember key file per database | Done |
| Recent databases list, open from Files / "Open in" (`.kdbx` document type) | Done |
| Biometric quick unlock (Face ID / Touch ID, Keychain item protected by `.biometryCurrentSet`) | Done |
| Read-only mode | Done |
| Group browser with sorting (title, username, creation, modification, access; groups first; the recycle bin is listed after the other groups, above the entries) | Done |
| Search across the database, with each result's group path | Done |
| Entry view: copy with clipboard timeout (local-only, expiring), open URL, custom fields, attachments (share/save), tags, timestamps, expiry | Done |
| TOTP / HOTP / Steam codes with countdown; OTP setup from an `otpauth://` URI or a secret | Done |
| Entry history: view past versions and restore them | Done |
| Create and edit entries and groups, standard icons (69, mapped to SF Symbols), custom icons (display and pick) | Done |
| Move nodes (tree picker), recycle bin, empty recycle bin, permanent delete | Done |
| Password generator (length, character classes, entropy meter) | Done |
| Database settings: name, description, default username, recycle bin, history limits, cipher, KDF parameters, compression | Done |
| Change master key | Done |
| App settings: lock timeout, clipboard timeout, hide passwords, biometrics, appearance, app switcher privacy screen | Done |
| Password AutoFill (credential provider extension + QuickType identities, TOTP codes on one-time-code fields, fills without asking again while the database is unlocked in the app) | Done (separate extension target; needs a paid developer account, see above) |
| Set up verification codes from `otpauth://` links and QR codes (iOS "Set up in KeePassTouch") | Done |
| Passphrase generator (word lists) | Not yet |
| Adding new custom icons from images | Not yet |
| Entry templates | Not yet |
| Merge databases / reload on external change | Not yet |
| Save a copy to another location | Not yet |
| KeePass 1 (`.kdb`) databases | Not yet |
| Hardware keys (YubiKey challenge-response) | Not yet |
| Custom keyboard | Not yet |
| Passkeys: create and sign in through AutoFill (ES256, stored in KeePassXC's `KPEX_PASSKEY_*` format, so they also work in KeePassXC) | Done |
| Localisations (English only for now) | Not yet |

## License

MIT. See [LICENSE](LICENSE). Bundled third-party code keeps its own licence: the Argon2 reference
implementation (CC0 1.0 / Apache 2.0), swift-crypto and swift-asn1 (Apache 2.0). The full list is in
the app under Settings › Credits & Licenses.
