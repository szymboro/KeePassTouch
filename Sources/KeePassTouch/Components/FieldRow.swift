import SwiftUI

/// A labelled value row: tap to copy, optional masking with a reveal toggle.
struct FieldRow: View {
    @Environment(AppSettings.self) private var settings
    let label: String
    let value: String
    var isProtected: Bool = false
    var monospaced: Bool = false
    var onCopied: (String) -> Void = { _ in }

    @State private var revealed = false

    var body: some View {
        HStack(alignment: .center) {
            VStack(alignment: .leading, spacing: 2) {
                Text(label).font(.caption).foregroundStyle(.secondary)
                Group {
                    if isProtected && !revealed {
                        Text(String(repeating: "•", count: min(max(value.count, 6), 16)))
                    } else {
                        Text(value)
                            .font(monospaced || isProtected ? .body.monospaced() : .body)
                            .textSelection(.enabled)
                    }
                }
            }
            Spacer(minLength: 8)
            if isProtected {
                Button {
                    revealed.toggle()
                } label: {
                    Image(systemName: revealed ? "eye.slash" : "eye")
                }
                .buttonStyle(.borderless)
                .accessibilityLabel(revealed ? "Hide" : "Show")
            }
            Button {
                copy()
            } label: {
                Image(systemName: "doc.on.doc")
            }
            .buttonStyle(.borderless)
            .accessibilityLabel("Copy \(label)")
        }
        .contentShape(Rectangle())
        .onTapGesture { copy() }
        .onAppear { revealed = isProtected && !settings.hidePasswords }
    }

    private func copy() {
        Clipboard.copy(value, timeout: settings.clipboardTimeout)
        onCopied(label)
    }
}

/// Small transient banner ("Password copied").
struct ToastModifier: ViewModifier {
    @Binding var message: String?

    func body(content: Content) -> some View {
        content.overlay(alignment: .bottom) {
            if let message {
                Text(message)
                    .font(.subheadline.weight(.medium))
                    .padding(.horizontal, 16)
                    .padding(.vertical, 10)
                    .background(.thinMaterial, in: Capsule())
                    .padding(.bottom, 24)
                    .transition(.move(edge: .bottom).combined(with: .opacity))
                    .task(id: message) {
                        try? await Task.sleep(for: .seconds(2))
                        withAnimation { self.message = nil }
                    }
            }
        }
        .animation(.default, value: message)
    }
}

extension View {
    func toast(_ message: Binding<String?>) -> some View { modifier(ToastModifier(message: message)) }
}
