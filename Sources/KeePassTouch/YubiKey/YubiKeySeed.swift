import Foundation
import KeePassCore

/// Keeps a YubiKey-protected database's challenge seed stable across database-settings changes, so the
/// response held in the session (and the remembered one) stays valid and saving never needs the key.
enum YubiKeySeed {
    /// `newSettings` with the KDF salt set so that the challenge seed stays `database.challengeSeed`
    /// (KDBX4 seed = KDF salt; KDBX 3.1 seed = master seed, which settings don't touch; a 3.1 → 4.x upgrade
    /// carries the old master seed over as the new KDF salt). nil if the seed can't be preserved.
    @MainActor
    static func preservingChallengeSeed(of database: Database, newSettings: DatabaseSettings,
                                        meta: DatabaseMeta) -> DatabaseSettings? {
        let current = database.challengeSeed
        var settings = newSettings
        settings.kdf.salt = current
        let probe = Database(root: database.root, meta: meta, settings: settings,
                             deletedObjects: database.deletedObjects)
        if probe.challengeSeed == current { return settings }
        // KDBX 3.1 stays 3.1: the seed is the database's master seed, unaffected by settings.
        if database.settings.version == .v3_1, newSettings.version == .v3_1, newSettings.kdf.kind == .aesKdf {
            return newSettings
        }
        return nil
    }
}
