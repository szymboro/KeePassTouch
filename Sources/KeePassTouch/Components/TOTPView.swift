import SwiftUI
import KeePassCore

/// Live OTP code with a circular countdown.
struct TOTPView: View {
    let config: OTPConfig
    var onCopy: (String) -> Void

    var body: some View {
        TimelineView(.periodic(from: .now, by: 1)) { context in
            let code = config.code(at: context.date)
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text(config.kind == .hotp ? "HOTP" : "TOTP").font(.caption).foregroundStyle(.secondary)
                    Text(formatted(code))
                        .font(.title2.monospacedDigit().weight(.semibold))
                        .contentTransition(.numericText())
                }
                Spacer()
                if config.kind != .hotp {
                    let remaining = config.remainingSeconds(at: context.date)
                    let period = max(config.period, 1)
                    ZStack {
                        Circle().stroke(Color.secondary.opacity(0.25), lineWidth: 4)
                        Circle()
                            .trim(from: 0, to: CGFloat(remaining) / CGFloat(period))
                            .stroke(remaining <= 5 ? Color.red : Color.brandAccent,
                                    style: StrokeStyle(lineWidth: 4, lineCap: .round))
                            .rotationEffect(.degrees(-90))
                            .animation(.linear(duration: 1), value: remaining)
                        Text("\(remaining)").font(.caption.monospacedDigit())
                    }
                    .frame(width: 36, height: 36)
                }
                Button { onCopy(code) } label: { Image(systemName: "doc.on.doc") }
                    .buttonStyle(.borderless)
                    .accessibilityLabel("Copy code")
            }
            .contentShape(Rectangle())
            .onTapGesture { onCopy(code) }
        }
    }

    private func formatted(_ code: String) -> String {
        guard code.count == 6 || code.count == 8, code.allSatisfy(\.isNumber) else { return code }
        let mid = code.index(code.startIndex, offsetBy: code.count / 2)
        return code[..<mid] + " " + code[mid...]
    }
}
