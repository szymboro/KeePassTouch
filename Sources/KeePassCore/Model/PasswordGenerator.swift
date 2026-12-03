import Foundation

/// Port of KeePassDX's PasswordGenerator (character sets and selection algorithm).
public struct PasswordGenerator {
    public struct Options: Sendable, Equatable {
        public var length = 20
        public var upper = true
        public var lower = true
        public var digits = true
        public var minus = false
        public var underline = false
        public var space = false
        public var special = true
        public var brackets = false
        public var extended = false
        public var excludeAmbiguous = false
        /// Additional characters to include (KeePassDX "consider chars").
        public var customCharacters = ""
        /// Characters never to use (KeePassDX "ignore chars").
        public var excludedCharacters = ""
        /// Guarantee at least one character from each selected set (when length allows).
        public var atLeastOneFromEach = true
        public init() {}
    }

    static let uppercaseChars = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    static let lowercaseChars = "abcdefghijklmnopqrstuvwxyz"
    static let digitChars = "0123456789"
    static let minusChar = "-"
    static let underlineChar = "_"
    static let spaceChar = " "
    static let specialChars = "&/,^@.#:%\\='$!?*`;+\"|~"
    static let bracketChars = "[]{}()<>"
    static let ambiguousChars = "iI|lLoO01"

    /// U+00A1...U+00AC and U+00AE...U+00FF (from KeePassXC).
    static let extendedChars: String = {
        var s = String.UnicodeScalarView()
        for v in 0xA1...0xAC { s.append(Unicode.Scalar(UInt8(v))) }
        for v in 0xAE...0xFF { s.append(Unicode.Scalar(UInt8(v))) }
        return String(s)
    }()

    private struct Filter {
        var chars: [Character]
        var minNeeded: Int
    }

    /// Generates a random password. Returns "" when no character set is selected or length <= 0.
    public static func generate(_ o: Options) -> String {
        var rng = SystemRandomNumberGenerator()
        return generate(o, using: &rng)
    }

    static func generate<R: RandomNumberGenerator>(_ o: Options, using rng: inout R) -> String {
        guard o.length > 0 else { return "" }
        var ignore = Set(o.excludedCharacters)
        if o.excludeAmbiguous { ignore.formUnion(ambiguousChars) }

        var sets: [String] = []
        if o.upper { sets.append(uppercaseChars) }
        if o.lower { sets.append(lowercaseChars) }
        if o.digits { sets.append(digitChars) }
        if o.minus { sets.append(minusChar) }
        if o.underline { sets.append(underlineChar) }
        if o.space { sets.append(spaceChar) }
        if o.special { sets.append(specialChars) }
        if o.brackets { sets.append(bracketChars) }
        if o.extended { sets.append(extendedChars) }
        if !o.customCharacters.isEmpty { sets.append(o.customCharacters) }

        var filters = sets.map { Filter(chars: $0.filter { !ignore.contains($0) }, minNeeded: 0) }
            .filter { !$0.chars.isEmpty }
        guard !filters.isEmpty else { return "" }
        if o.atLeastOneFromEach && filters.count <= o.length {
            for i in filters.indices { filters[i].minNeeded = 1 }
        }

        var result = [Character](repeating: " ", count: o.length)
        var positions = Array(0..<o.length)
        var requiredLeft = filters.reduce(0) { $0 + $1.minNeeded }

        for i in 0..<o.length {
            let selectable: [Character]
            if requiredLeft < o.length - i {
                selectable = filters.flatMap { $0.chars }
            } else {
                selectable = filters.filter { $0.minNeeded > 0 }.flatMap { $0.chars }
            }
            let next = selectable[Int.random(in: 0..<selectable.count, using: &rng)]
            let posIndex = Int.random(in: 0..<positions.count, using: &rng)
            result[positions.remove(at: posIndex)] = next
            if let fi = filters.firstIndex(where: { $0.chars.contains(next) }), filters[fi].minNeeded > 0 {
                filters[fi].minNeeded -= 1
                requiredLeft -= 1
            }
        }
        return String(result)
    }

    /// Estimated entropy in bits: length × log2(size of the character pool the password draws from).
    public static func entropyBits(of password: String) -> Double {
        guard !password.isEmpty else { return 0 }
        var pool = 0
        var hasLower = false, hasUpper = false, hasDigit = false, hasSpecial = false, hasExtended = false
        var other = Set<Character>()
        let specials = Set(specialChars + bracketChars + minusChar + underlineChar + spaceChar)
        let extended = Set(extendedChars)
        for c in password {
            if lowercaseChars.contains(c) { hasLower = true }
            else if uppercaseChars.contains(c) { hasUpper = true }
            else if digitChars.contains(c) { hasDigit = true }
            else if specials.contains(c) { hasSpecial = true }
            else if extended.contains(c) { hasExtended = true }
            else { other.insert(c) }
        }
        if hasLower { pool += 26 }
        if hasUpper { pool += 26 }
        if hasDigit { pool += 10 }
        if hasSpecial { pool += specials.count }
        if hasExtended { pool += extended.count }
        pool += other.count
        guard pool > 1 else { return 0 }
        // Penalise repetition: count distinct-run length rather than raw length for very repetitive input.
        let effectiveLength = Double(min(password.count, max(Set(password).count * 2, 1)))
        return effectiveLength * log2(Double(pool))
    }
}
