import SwiftUI
import KeePassCore

/// Entropy-based strength bar: under 40 bits very weak, 60 weak, 80 reasonable, 112 strong.
struct StrengthMeter: View {
    let password: String

    private var bits: Double { password.isEmpty ? 0 : PasswordGenerator.entropyBits(of: password) }

    private var level: (label: String, color: Color, fraction: Double) {
        switch bits {
        case ..<1: return ("", .gray, 0)
        case ..<40: return ("Very weak", .red, 0.15)
        case ..<60: return ("Weak", .red, 0.35)
        case ..<80: return ("Reasonable", .yellow, 0.55)
        case ..<112: return ("Strong", .green, 0.8)
        default: return ("Very strong", .mint, 1)
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            GeometryReader { geo in
                ZStack(alignment: .leading) {
                    Capsule().fill(Color.secondary.opacity(0.2))
                    Capsule().fill(level.color).frame(width: geo.size.width * level.fraction)
                }
            }
            .frame(height: 6)
            .animation(.easeInOut, value: level.fraction)
            if !password.isEmpty {
                HStack {
                    Text(level.label)
                    Spacer()
                    Text("Entropy: \(Int(bits.rounded())) bits")
                }
                .font(.caption)
                .foregroundStyle(.secondary)
            }
        }
    }
}
