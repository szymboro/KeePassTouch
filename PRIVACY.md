# KeePassTouch Privacy Policy

_Last updated: 5 December 2026_

KeePassTouch does not collect, store, sell or share any personal data. There is no account, no
analytics, no advertising and no tracking of any kind.

## Your data stays yours

- Your passwords live in a KeePass database file (`.kdbx`) that you choose: on your iPhone, in iCloud
  Drive, in another Files provider, or on a Nextcloud/WebDAV server you configure. The file is
  encrypted with your master key; the developer never has access to it.
- The app does not contact any server operated by the developer. It connects only to:
  - the storage locations and Nextcloud/WebDAV servers **you** add;
  - a website, when you tap "Download icon from website" on an entry, to fetch that site's icon;
  - DuckDuckGo or Google, only if you turn on "Fallback icon service" in Settings (off by default):
    when a website has no usable icon, its domain name (for example `example.com`) is sent to the
    service you picked to look one up. Nothing else from your database is sent.
- Face ID / Touch ID quick unlock keeps a key in the iOS Keychain on your device, protected by
  biometrics. Biometric data itself is handled by iOS and is never available to the app.
- Server credentials (for Nextcloud/WebDAV) are stored in the iOS Keychain on your device.
- AutoFill runs on your device. iOS shows the app only the website or app domain you are signing
  into, so it can suggest matching entries.

## Data collection

None. KeePassTouch contains no third-party SDKs, analytics or crash reporting.

## Children

The app does not knowingly collect information from anyone, including children.

## Changes

If this policy changes, the updated version will be published at this address.

## Contact

Questions: open an issue at <https://github.com/szymboro/KeePassTouch/issues>.
