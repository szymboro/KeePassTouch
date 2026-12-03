import SwiftUI

/// Application settings (KeePassDX "App settings").
struct AppSettingsView: View {
    @Environment(AppSettings.self) private var settings
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @State private var confirmClear = false

    var body: some View {
        @Bindable var settings = settings
        NavigationStack {
            Form {
                Section {
                    Picker("Lock timeout", selection: $settings.lockTimeout) {
                        ForEach(TimeoutOption.lock, id: \.self) { Text(TimeoutOption.label($0)).tag($0) }
                    }
                    .onChange(of: settings.lockTimeout) { _, _ in model.shareSessionWithAutoFill() }
                    Toggle("Hide app content in app switcher", isOn: $settings.privacyScreen)
                } header: {
                    Text("Lock")
                } footer: {
                    Text("The database is locked when the app has been in the background for this long.")
                }

                Section {
                    Picker("Clipboard timeout", selection: $settings.clipboardTimeout) {
                        ForEach(TimeoutOption.clipboard, id: \.self) { Text(TimeoutOption.label($0)).tag($0) }
                    }
                } header: {
                    Text("Clipboard")
                } footer: {
                    Text("Copied values stay on this device only (no Universal Clipboard) and are cleared after the timeout.")
                }

                Section("Display") {
                    Toggle("Hide passwords by default", isOn: $settings.hidePasswords)
                    Toggle("Show usernames in lists", isOn: $settings.showUsernames)
                    Toggle("Show OTP indicator", isOn: $settings.showOTPToken)
                    Picker("Appearance", selection: $settings.appearance) {
                        ForEach(Appearance.allCases) { Text($0.title).tag($0) }
                    }
                }

                Section {
                    Toggle("Open databases read-only", isOn: $settings.readOnlyByDefault)
                    Toggle("Open favourite database on launch", isOn: $settings.openFavouriteOnLaunch)
                    Toggle("Remember key file locations", isOn: $settings.rememberKeyFiles)
                        .onChange(of: settings.rememberKeyFiles) { _, enabled in
                            if !enabled { model.recents.forgetKeyFiles() }
                        }
                } header: {
                    Text("Database")
                } footer: {
                    Text("Mark a database as favourite with a swipe or long press on the home screen. When the app starts, its unlock screen opens right away.")
                }

                Section {
                    if let name = BiometricStore.biometryName {
                        Toggle("\(name) unlock", isOn: $settings.biometricUnlock)
                            .onChange(of: settings.biometricUnlock) { _, enabled in
                                if !enabled { BiometricStore.deleteAll() }
                            }
                    } else {
                        Text("Biometric authentication is not available on this device.")
                            .foregroundStyle(.secondary)
                    }
                } header: {
                    Text("Biometric unlock")
                } footer: {
                    Text("After unlocking with your master key you'll be offered to save it in the Keychain, protected by biometrics. Turning this off deletes all saved credentials.")
                }

                Section {
                    Toggle("Suggest entries in AutoFill", isOn: $settings.autoFillIdentities)
                        .onChange(of: settings.autoFillIdentities) { _, enabled in
                            if enabled {
                                model.session?.refreshAutoFill()
                            } else {
                                Task { await AutoFillIdentityStore.removeAll() }
                            }
                        }
                    Toggle("Fill without unlocking again", isOn: $settings.autoFillUsesUnlockedDatabase)
                        .onChange(of: settings.autoFillUsesUnlockedDatabase) { _, enabled in
                            if enabled {
                                model.shareSessionWithAutoFill()
                            } else {
                                UnlockedSessionStore.deleteAll()
                            }
                        }
                } header: {
                    Text("AutoFill")
                } footer: {
                    Text("Enable in Settings › General › AutoFill & Passwords. When on, the usernames and websites of the last unlocked database are offered above the keyboard; passwords stay encrypted until you pick one. While a database is unlocked here, AutoFill fills from it without asking for the master password again, until the app locks (lock timeout).")
                }

                Section {
                    NavigationLink { NetworkSyncSettingsView() } label: {
                        Label("Network & Sync", systemImage: "network")
                    }
                    NavigationLink { BackupSettingsView() } label: {
                        Label("Backups", systemImage: "clock.arrow.circlepath")
                    }
                } header: {
                    Text("Sync")
                }

                Section {
                    Button("Clear recent databases", role: .destructive) { confirmClear = true }
                }

                Section("About") {
                    LabeledContent("App", value: "KeePassTouch")
                    LabeledContent("Version", value: Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "1.0")
                    NavigationLink { CreditsView() } label: {
                        Label("Credits & Licenses", systemImage: "doc.text")
                    }
                    Text("Free and open source, licensed under the MIT License.")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }
            }
            .navigationTitle("Settings")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) { Button("Done") { dismiss() } }
            }
            .confirmationDialog("Clear the list of recent databases?", isPresented: $confirmClear, titleVisibility: .visible) {
                Button("Clear", role: .destructive) {
                    BiometricStore.deleteAll()
                    model.recents.removeAll()
                }
            } message: {
                Text("The database files themselves are not deleted.")
            }
        }
    }
}
