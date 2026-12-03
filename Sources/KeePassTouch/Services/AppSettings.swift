import SwiftUI
import Observation
import KeePassCore

enum Appearance: String, CaseIterable, Identifiable {
    case system, light, dark
    var id: String { rawValue }
    var title: String {
        switch self {
        case .system: return "System"
        case .light: return "Light"
        case .dark: return "Dark"
        }
    }
    var colorScheme: ColorScheme? {
        switch self {
        case .system: return nil
        case .light: return .light
        case .dark: return .dark
        }
    }
}

/// Node sort order, mirroring KeePassDX's sort dialog.
enum SortKey: String, CaseIterable, Identifiable, Codable {
    case title, username, creation, modification, access
    var id: String { rawValue }
    var title: String {
        switch self {
        case .title: return "Title"
        case .username: return "Username"
        case .creation: return "Creation time"
        case .modification: return "Modification time"
        case .access: return "Access time"
        }
    }
}

/// Timeout choices (seconds). 0 = immediately, -1 = never.
enum TimeoutOption {
    static let lock: [Int] = [0, 30, 60, 300, 600, 1800, 3600, -1]
    static let clipboard: [Int] = [10, 30, 60, 120, 300, -1]

    static func label(_ seconds: Int) -> String {
        switch seconds {
        case -1: return "Never"
        case 0: return "Immediately"
        case ..<60: return "\(seconds) seconds"
        case 60: return "1 minute"
        case ..<3600: return "\(seconds / 60) minutes"
        case 3600: return "1 hour"
        default: return "\(seconds / 3600) hours"
        }
    }
}

/// User preferences, persisted in UserDefaults.
@Observable @MainActor
final class AppSettings {
    private let defaults = UserDefaults.standard

    var lockTimeout: Int { didSet { defaults.set(lockTimeout, forKey: "lockTimeout") } }
    var clipboardTimeout: Int { didSet { defaults.set(clipboardTimeout, forKey: "clipboardTimeout") } }
    var hidePasswords: Bool { didSet { defaults.set(hidePasswords, forKey: "hidePasswords") } }
    var biometricUnlock: Bool { didSet { defaults.set(biometricUnlock, forKey: "biometricUnlock") } }
    var appearance: Appearance { didSet { defaults.set(appearance.rawValue, forKey: "appearance") } }
    var privacyScreen: Bool { didSet { defaults.set(privacyScreen, forKey: "privacyScreen") } }
    var rememberKeyFiles: Bool { didSet { defaults.set(rememberKeyFiles, forKey: "rememberKeyFiles") } }
    var showUsernames: Bool { didSet { defaults.set(showUsernames, forKey: "showUsernames") } }
    var showOTPToken: Bool { didSet { defaults.set(showOTPToken, forKey: "showOTPToken") } }
    var readOnlyByDefault: Bool { didSet { defaults.set(readOnlyByDefault, forKey: "readOnlyByDefault") } }
    var autoFillIdentities: Bool { didSet { defaults.set(autoFillIdentities, forKey: "autoFillIdentities") } }
    /// AutoFill reuses the key of the database unlocked in the app (until the app locks) instead of asking again.
    var autoFillUsesUnlockedDatabase: Bool {
        didSet { defaults.set(autoFillUsesUnlockedDatabase, forKey: "autoFillUsesUnlockedDatabase") }
    }
    var openFavouriteOnLaunch: Bool { didSet { defaults.set(openFavouriteOnLaunch, forKey: "openFavouriteOnLaunch") } }

    var sortKey: SortKey { didSet { defaults.set(sortKey.rawValue, forKey: "sortKey") } }
    var sortAscending: Bool { didSet { defaults.set(sortAscending, forKey: "sortAscending") } }
    var groupsFirst: Bool { didSet { defaults.set(groupsFirst, forKey: "groupsFirst") } }

    var generatorOptions: PasswordGenerator.Options { didSet { saveGeneratorOptions() } }

    init() {
        defaults.register(defaults: [
            "lockTimeout": 300,
            "clipboardTimeout": 30,
            "hidePasswords": true,
            "biometricUnlock": true,
            "appearance": Appearance.system.rawValue,
            "privacyScreen": true,
            "rememberKeyFiles": true,
            "showUsernames": true,
            "showOTPToken": true,
            "readOnlyByDefault": false,
            "autoFillIdentities": true,
            "autoFillUsesUnlockedDatabase": true,
            "openFavouriteOnLaunch": true,
            "sortKey": SortKey.title.rawValue,
            "sortAscending": true,
            "groupsFirst": true,
        ])
        lockTimeout = defaults.integer(forKey: "lockTimeout")
        clipboardTimeout = defaults.integer(forKey: "clipboardTimeout")
        hidePasswords = defaults.bool(forKey: "hidePasswords")
        biometricUnlock = defaults.bool(forKey: "biometricUnlock")
        appearance = Appearance(rawValue: defaults.string(forKey: "appearance") ?? "") ?? .system
        privacyScreen = defaults.bool(forKey: "privacyScreen")
        rememberKeyFiles = defaults.bool(forKey: "rememberKeyFiles")
        showUsernames = defaults.bool(forKey: "showUsernames")
        showOTPToken = defaults.bool(forKey: "showOTPToken")
        readOnlyByDefault = defaults.bool(forKey: "readOnlyByDefault")
        autoFillIdentities = defaults.bool(forKey: "autoFillIdentities")
        autoFillUsesUnlockedDatabase = defaults.bool(forKey: "autoFillUsesUnlockedDatabase")
        openFavouriteOnLaunch = defaults.bool(forKey: "openFavouriteOnLaunch")
        sortKey = SortKey(rawValue: defaults.string(forKey: "sortKey") ?? "") ?? .title
        sortAscending = defaults.bool(forKey: "sortAscending")
        groupsFirst = defaults.bool(forKey: "groupsFirst")
        // The recycle bin now always sits after the regular groups (see NodeSorter); drop the old toggle.
        defaults.removeObject(forKey: "recycleBinBottom")
        generatorOptions = Self.loadGeneratorOptions(defaults)
    }

    private static func loadGeneratorOptions(_ defaults: UserDefaults) -> PasswordGenerator.Options {
        var options = PasswordGenerator.Options()
        guard let dict = defaults.dictionary(forKey: "generatorOptions") else { return options }
        if let v = dict["length"] as? Int { options.length = v }
        if let v = dict["upper"] as? Bool { options.upper = v }
        if let v = dict["lower"] as? Bool { options.lower = v }
        if let v = dict["digits"] as? Bool { options.digits = v }
        if let v = dict["minus"] as? Bool { options.minus = v }
        if let v = dict["underline"] as? Bool { options.underline = v }
        if let v = dict["space"] as? Bool { options.space = v }
        if let v = dict["special"] as? Bool { options.special = v }
        if let v = dict["brackets"] as? Bool { options.brackets = v }
        if let v = dict["extended"] as? Bool { options.extended = v }
        if let v = dict["excludeAmbiguous"] as? Bool { options.excludeAmbiguous = v }
        return options
    }

    private func saveGeneratorOptions() {
        let o = generatorOptions
        defaults.set([
            "length": o.length, "upper": o.upper, "lower": o.lower, "digits": o.digits,
            "minus": o.minus, "underline": o.underline, "space": o.space, "special": o.special,
            "brackets": o.brackets, "extended": o.extended, "excludeAmbiguous": o.excludeAmbiguous,
        ] as [String: Any], forKey: "generatorOptions")
    }
}
