import Foundation

/// Random password generation from user-selected character classes, plus a
/// rough strength estimate for arbitrary passwords.
public struct PasswordGenerator {
    public struct Options: Sendable, Equatable {
        public var length = 20
        public var upper = true, lower = true, digits = true
        public var minus = false, underline = false, space = false
        public var special = true, brackets = false, extended = false
        /// Drop characters that are easily confused with each other (see `ambiguousChars`).
        public var excludeAmbiguous = false
        /// Extra characters to add to the pool, treated as one more class.
        public var customCharacters = ""
        /// Characters that must never appear in the output.
        public var excludedCharacters = ""
        /// Guarantee at least one character from every selected class (as far as length allows).
        public var atLeastOneFromEach = true
        public init() {}
    }

    // MARK: Character classes

    static let uppercaseChars = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    static let lowercaseChars = "abcdefghijklmnopqrstuvwxyz"
    static let digitChars = "0123456789"
    static let minusChars = "-"
    static let underlineChars = "_"
    static let spaceChars = " "
    /// Printable ASCII punctuation, excluding what the minus, underline and bracket classes cover.
    static let specialChars = "!\"#$%&'*+,./:;=?@\\^`|~"
    static let bracketChars = "[]{}()<>"
    /// Printable Latin-1 supplement: U+00A1 through U+00FF, without the invisible soft hyphen U+00AD.
    static let extendedChars: String = {
        var s = ""
        for v in UInt32(0xA1)...UInt32(0xFF) where v != 0xAD {
            s.unicodeScalars.append(Unicode.Scalar(v)!)
        }
        return s
    }()
    /// Glyphs that are commonly mistaken for one another in many fonts.
    static let ambiguousChars = "0OoDQIil1L|"

    // MARK: Generation

    /// Builds the list of character classes the options select, after removing
    /// excluded/ambiguous characters and duplicates. Empty classes are dropped.
    static func characterClasses(for o: Options) -> [[Character]] {
        var selected: [String] = []
        if o.upper { selected.append(uppercaseChars) }
        if o.lower { selected.append(lowercaseChars) }
        if o.digits { selected.append(digitChars) }
        if o.minus { selected.append(minusChars) }
        if o.underline { selected.append(underlineChars) }
        if o.space { selected.append(spaceChars) }
        if o.special { selected.append(specialChars) }
        if o.brackets { selected.append(bracketChars) }
        if o.extended { selected.append(extendedChars) }
        if !o.customCharacters.isEmpty { selected.append(o.customCharacters) }

        var banned = Set(o.excludedCharacters)
        if o.excludeAmbiguous { banned.formUnion(ambiguousChars) }

        var used = Set<Character>()
        var classes: [[Character]] = []
        for chars in selected {
            var members: [Character] = []
            for c in chars where !banned.contains(c) && !used.contains(c) {
                used.insert(c)
                members.append(c)
            }
            if !members.isEmpty { classes.append(members) }
        }
        return classes
    }

    /// Generates a password. Returns "" if `length <= 0` or no characters are available.
    public static func generate(_ o: Options) -> String {
        guard o.length > 0 else { return "" }
        let classes = characterClasses(for: o)
        guard !classes.isEmpty else { return "" }

        var rng = SystemRandomNumberGenerator()
        let pool = classes.flatMap { $0 }
        var result: [Character] = []
        result.reserveCapacity(o.length)

        if o.atLeastOneFromEach {
            // If there are more classes than positions, a random subset gets represented.
            for members in classes.shuffled(using: &rng).prefix(o.length) {
                result.append(members.randomElement(using: &rng)!)
            }
        }
        while result.count < o.length {
            result.append(pool.randomElement(using: &rng)!)
        }
        // Mix the guaranteed characters into random positions.
        result.shuffle(using: &rng)
        return String(result)
    }

    // MARK: Strength estimate

    /// Rough entropy estimate in bits.
    ///
    /// The alphabet size is the sum of the sizes of the character classes that occur in
    /// the password. Each character seen for the first time contributes log2(alphabet);
    /// a repeat of an earlier character only contributes log2(distinct characters seen so
    /// far), so long runs of the same few characters are not rated as strong.
    public static func entropyBits(of password: String) -> Double {
        guard !password.isEmpty else { return 0 }

        var hasLower = false, hasUpper = false, hasDigit = false
        var hasAsciiSymbol = false, hasLatin1 = false, hasOther = false
        for scalar in password.unicodeScalars {
            switch scalar.value {
            case 0x61...0x7A: hasLower = true
            case 0x41...0x5A: hasUpper = true
            case 0x30...0x39: hasDigit = true
            case 0x20...0x7E: hasAsciiSymbol = true
            case 0xA0...0xFF: hasLatin1 = true
            default: hasOther = true
            }
        }
        var alphabet = 0
        if hasLower { alphabet += 26 }
        if hasUpper { alphabet += 26 }
        if hasDigit { alphabet += 10 }
        if hasAsciiSymbol { alphabet += 33 }   // space plus 32 punctuation characters
        if hasLatin1 { alphabet += 96 }
        if hasOther { alphabet += 128 }        // arbitrary allowance for any other script

        let fullBits = log2(Double(alphabet))
        var seen = Set<Character>()
        var bits = 0.0
        for c in password {
            if seen.insert(c).inserted {
                bits += fullBits
            } else {
                bits += log2(Double(seen.count))
            }
        }
        return bits
    }
}
