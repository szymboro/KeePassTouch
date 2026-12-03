import os

/// Extension diagnostics. Read on Linux with `idevicesyslog -m KeePassTouchAutoFill`.
enum AutoFillLog {
    static let log = Logger(subsystem: "com.github.szymboro.keepasstouch.autofill", category: "AutoFill")
}
