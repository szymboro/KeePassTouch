import SwiftUI
import UniformTypeIdentifiers
import KeePassCore

/// Master key entry: password and/or key file, or biometric quick unlock.
struct UnlockView: View {
    @Environment(AppModel.self) private var model
    @Environment(AppSettings.self) private var settings
    let recentID: UUID

    @State private var password = ""
    @State private var keyFileURL: URL?
    @State private var readOnly = false
    @State private var isLoading = false
    @State private var errorMessage: String?
    @State private var showKeyFileImporter = false
    @State private var pendingSession: DatabaseSession?
    @State private var pendingPassword: String?
    @State private var offerBiometric = false
    @State private var didAutoPrompt = false
    @FocusState private var passwordFocused: Bool

    private var record: RecentDatabase? { model.recents.item(id: recentID) }
    private var hasBiometricCredential: Bool {
        settings.biometricUnlock && BiometricStore.hasCredential(for: recentID) && BiometricStore.biometryName != nil
    }

    var body: some View {
        Form {
            Section {
                VStack(spacing: 8) {
                    Image(systemName: "lock.shield.fill")
                        .font(.system(size: 52))
                        .foregroundStyle(Color.brandAccent)
                    Text(record?.displayName ?? "Database").font(.title3.bold())
                    Text(record?.name ?? "").font(.caption).foregroundStyle(.secondary)
                }
                .frame(maxWidth: .infinity)
                .padding(.vertical, 8)
                .listRowBackground(Color.clear)
            }

            Section("Master key") {
                SecureInputField(title: "Password", text: $password)
                    .focused($passwordFocused)
                    .submitLabel(.go)
                    .onSubmit(unlockWithPassword)
                HStack {
                    Label(keyFileURL?.lastPathComponent ?? "No key file", systemImage: "doc.badge.ellipsis")
                        .foregroundStyle(keyFileURL == nil ? .secondary : .primary)
                        .lineLimit(1)
                    Spacer()
                    Menu {
                        Button("Select key file…") { showKeyFileImporter = true }
                        if keyFileURL != nil {
                            Button("Remove key file", role: .destructive) { keyFileURL = nil }
                        }
                    } label: {
                        Text(keyFileURL == nil ? "Select" : "Change")
                    }
                }
            }

            Section {
                Toggle(isOn: $readOnly) {
                    Label("Open read-only", systemImage: readOnly ? "lock.doc" : "pencil")
                }
            }

            if let errorMessage {
                Section {
                    Label(errorMessage, systemImage: "exclamationmark.triangle.fill")
                        .foregroundStyle(.red)
                }
            }

            Section {
                Button(action: unlockWithPassword) {
                    HStack {
                        Spacer()
                        if isLoading {
                            ProgressView().padding(.trailing, 6)
                            Text("Unlocking…")
                        } else {
                            Text("Unlock").bold()
                        }
                        Spacer()
                    }
                }
                .disabled(isLoading)
                if hasBiometricCredential {
                    Button(action: unlockWithBiometrics) {
                        HStack {
                            Spacer()
                            Label("Unlock with \(BiometricStore.biometryName ?? "biometrics")",
                                  systemImage: BiometricStore.biometrySymbol)
                            Spacer()
                        }
                    }
                    .disabled(isLoading)
                }
            }
        }
        .navigationTitle("Unlock")
        .navigationBarTitleDisplayMode(.inline)
        .fileImporter(isPresented: $showKeyFileImporter, allowedContentTypes: [.item]) { result in
            if case .success(let url) = result { keyFileURL = url }
        }
        .onAppear {
            readOnly = settings.readOnlyByDefault
            if keyFileURL == nil, settings.rememberKeyFiles { keyFileURL = record?.resolvedKeyFileURL() }
            if model.consumeLaunchFavourite(recentID) {
                // Opened automatically at launch (favourite): ask for the password, never auto-unlock.
                didAutoPrompt = true
                Task {
                    try? await Task.sleep(for: .milliseconds(500))
                    passwordFocused = true
                }
            } else if hasBiometricCredential, !didAutoPrompt {
                didAutoPrompt = true
                unlockWithBiometrics()
            } else {
                passwordFocused = true
            }
        }
        .alert("Enable \(BiometricStore.biometryName ?? "biometric") unlock?", isPresented: $offerBiometric) {
            Button("Enable") {
                if let pendingPassword {
                    do {
                        try BiometricStore.save(StoredCredential(password: pendingPassword), for: recentID)
                    } catch {
                        model.alertMessage = Format.message(for: error)
                    }
                }
                finish()
            }
            Button("Not now", role: .cancel) { finish() }
        } message: {
            Text("Unlock this database next time without typing the master password. The password is stored in the Keychain on this device and protected by biometrics.")
        }
    }

    private func unlockWithPassword() {
        let keyFile = keyFileURL
        let pass: String? = (password.isEmpty && keyFile != nil) ? nil : password
        unlock(password: pass, keyFileURL: keyFile, viaBiometrics: false)
    }

    private func unlockWithBiometrics() {
        let id = recentID
        let reason = "Unlock \(record?.displayName ?? "database")"
        isLoading = true
        errorMessage = nil
        Task {
            let result = await Task.detached { Result { try BiometricStore.load(for: id, reason: reason) } }.value
            switch result {
            case .success(let credential):
                let keyFile = keyFileURL ?? record?.resolvedKeyFileURL()
                unlock(password: credential.password, keyFileURL: keyFile, viaBiometrics: true)
            case .failure(let error):
                isLoading = false
                if case BiometricError.cancelled = error { passwordFocused = true; return }
                errorMessage = Format.message(for: error)
            }
        }
    }

    /// Reads the file, then decrypts off the main thread.
    private func unlock(password: String?, keyFileURL: URL?, viaBiometrics: Bool) {
        guard let record, let dbURL = record.resolvedURL() else {
            errorMessage = "The database file can no longer be found. Open it again from Files."
            return
        }
        isLoading = true
        errorMessage = nil
        let readOnly = self.readOnly
        Task {
            do {
                let (fileData, keyData) = try await Task.detached(priority: .userInitiated) {
                    (try FileAccess.read(dbURL), try keyFileURL.map { try FileAccess.read($0) })
                }.value
                let key = CompositeKey(password: password, keyFileData: keyData)
                let database = try await Task.detached(priority: .userInitiated) {
                    try Database.load(data: fileData, key: key)
                }.value
                isLoading = false
                unlocked(database: database, key: key, record: record, dbURL: dbURL, password: password,
                         keyFileURL: keyFileURL, viaBiometrics: viaBiometrics, readOnly: readOnly)
            } catch {
                isLoading = false
                errorMessage = Format.message(for: error)
                if viaBiometrics, case DatabaseError.invalidCredentials = error {
                    BiometricStore.delete(for: record.id)
                    errorMessage = "Saved credentials are out of date. Unlock with your master key."
                }
            }
        }
    }

    private func unlocked(database: Database, key: CompositeKey, record: RecentDatabase, dbURL: URL,
                          password: String?, keyFileURL: URL?, viaBiometrics: Bool, readOnly: Bool) {
        if settings.rememberKeyFiles {
            model.recents.setKeyFile(keyFileURL, for: record.id)
        }
        let session = DatabaseSession(database: database, key: key, fileURL: dbURL,
                                      recentID: record.id, readOnly: readOnly)
        pendingSession = session
        self.password = ""
        if BiometricStore.hasCredential(for: record.id) {
            finish()
        } else if !viaBiometrics, settings.biometricUnlock, BiometricStore.biometryName != nil {
            pendingPassword = password
            offerBiometric = true
        } else {
            finish()
        }
    }

    private func finish() {
        pendingPassword = nil
        if let session = pendingSession {
            pendingSession = nil
            model.open(session: session)
        }
    }
}
