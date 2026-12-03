import SwiftUI
import KeePassCore

/// Password generator (KeePassDX KeyGeneratorActivity). `onUse` nil = standalone mode.
struct PasswordGeneratorView: View {
    @Environment(AppSettings.self) private var settings
    @Environment(\.dismiss) private var dismiss
    let onUse: ((String) -> Void)?

    @State private var options = PasswordGenerator.Options()
    @State private var password = ""
    @State private var toast: String?
    @State private var loaded = false

    var body: some View {
        Form {
            Section {
                Text(password.isEmpty ? " " : password)
                    .font(.title3.monospaced())
                    .textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .contentTransition(.opacity)
                StrengthMeter(password: password)
                HStack {
                    Button { regenerate() } label: { Label("Regenerate", systemImage: "arrow.clockwise") }
                    Spacer()
                    Button {
                        Clipboard.copy(password, timeout: settings.clipboardTimeout)
                        toast = "Password copied"
                    } label: { Label("Copy", systemImage: "doc.on.doc") }
                }
                .buttonStyle(.borderless)
            }

            Section("Length: \(options.length)") {
                Slider(value: Binding(get: { Double(options.length) },
                                      set: { options.length = Int($0) }), in: 4...64, step: 1)
                Stepper("Length", value: $options.length, in: 1...256)
            }

            Section("Characters") {
                Toggle("Upper case (A-Z)", isOn: $options.upper)
                Toggle("Lower case (a-z)", isOn: $options.lower)
                Toggle("Digits (0-9)", isOn: $options.digits)
                Toggle("Minus (-)", isOn: $options.minus)
                Toggle("Underline (_)", isOn: $options.underline)
                Toggle("Space", isOn: $options.space)
                Toggle("Special (!, $, %, …)", isOn: $options.special)
                Toggle("Brackets ([, ], {, }, …)", isOn: $options.brackets)
                Toggle("Extended ASCII", isOn: $options.extended)
                Toggle("Exclude ambiguous (0, O, l, 1, …)", isOn: $options.excludeAmbiguous)
            }
        }
        .navigationTitle("Password generator")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .cancellationAction) {
                Button(onUse == nil ? "Done" : "Cancel") { dismiss() }
            }
            if let onUse {
                ToolbarItem(placement: .confirmationAction) {
                    Button("Use") {
                        onUse(password)
                        dismiss()
                    }
                    .bold()
                    .disabled(password.isEmpty)
                }
            }
        }
        .toast($toast)
        .onAppear {
            guard !loaded else { return }
            loaded = true
            options = settings.generatorOptions
            regenerate()
        }
        .onChange(of: options) { _, newValue in
            settings.generatorOptions = newValue
            regenerate()
        }
    }

    private func regenerate() {
        let noClassSelected = !(options.upper || options.lower || options.digits || options.minus || options.underline
            || options.space || options.special || options.brackets || options.extended)
        password = noClassSelected ? "" : PasswordGenerator.generate(options)
    }
}
