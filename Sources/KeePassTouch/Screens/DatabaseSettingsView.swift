import SwiftUI
import KeePassCore

/// Database settings (KeePassDX "Database settings" screen).
struct DatabaseSettingsView: View {
    @Environment(DatabaseSession.self) private var session
    @Environment(\.dismiss) private var dismiss

    @State private var meta = DatabaseMeta()
    @State private var dbSettings = DatabaseSettings()
    @State private var loaded = false
    @State private var unlimitedHistory = false
    @State private var historyMaxItems = 10
    @State private var historyMaxSizeMiB = 6
    @State private var showChangeKey = false
    @State private var errorMessage: String?

    private var readOnly: Bool { session.readOnly }

    var body: some View {
        NavigationStack {
            Form {
                Section("General") {
                    TextField("Database name", text: $meta.databaseName)
                    TextField("Description", text: $meta.databaseDescription, axis: .vertical)
                    TextField("Default username", text: $meta.defaultUserName)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                }

                Section {
                    Toggle("Recycle bin", isOn: $meta.recycleBinEnabled)
                } footer: {
                    Text("Deleted entries and groups are moved to the recycle bin before being permanently removed.")
                }

                Section("History") {
                    Toggle("Unlimited items", isOn: $unlimitedHistory)
                    if !unlimitedHistory {
                        Stepper("Max items: \(historyMaxItems)", value: $historyMaxItems, in: 0...999)
                    }
                    Stepper("Max size: \(historyMaxSizeMiB == 0 ? "unlimited" : "\(historyMaxSizeMiB) MiB")",
                            value: $historyMaxSizeMiB, in: 0...1024)
                }

                Section {
                    Picker("Encryption", selection: $dbSettings.cipher) {
                        ForEach(CipherAlgorithm.allCases, id: \.self) { Text($0.displayName).tag($0) }
                    }
                    Picker("Key derivation", selection: kdfKind) {
                        Text("AES-KDF").tag(KdfParameters.Kind.aesKdf)
                        Text("Argon2d").tag(KdfParameters.Kind.argon2d)
                        Text("Argon2id").tag(KdfParameters.Kind.argon2id)
                    }
                    if dbSettings.kdf.kind == .aesKdf {
                        LabeledContent("Transform rounds") {
                            TextField("Rounds", value: $dbSettings.kdf.rounds, format: .number)
                                .keyboardType(.numberPad)
                                .multilineTextAlignment(.trailing)
                        }
                    } else {
                        LabeledContent("Iterations") {
                            TextField("Iterations", value: $dbSettings.kdf.iterations, format: .number)
                                .keyboardType(.numberPad)
                                .multilineTextAlignment(.trailing)
                        }
                        LabeledContent("Memory (MiB)") {
                            TextField("Memory", value: memoryMiB, format: .number)
                                .keyboardType(.numberPad)
                                .multilineTextAlignment(.trailing)
                        }
                        Stepper("Parallelism: \(dbSettings.kdf.parallelism)", value: $dbSettings.kdf.parallelism, in: 1...64)
                    }
                    Toggle("Compression (GZip)", isOn: $dbSettings.compression)
                    LabeledContent("Format", value: dbSettings.version.description)
                } header: {
                    Text("Security")
                } footer: {
                    if session.settings.version == .v3_1 && dbSettings.kdf.kind != .aesKdf {
                        Text("Argon2 requires KDBX 4; the database will be upgraded when saved.")
                    } else {
                        Text("Higher values make brute-force attacks slower but unlocking takes longer.")
                    }
                }

                Section {
                    Button { showChangeKey = true } label: {
                        Label("Change master key", systemImage: "key.horizontal")
                    }
                }

                Section("Statistics") {
                    LabeledContent("Entries", value: "\(statistics.entries)")
                    LabeledContent("Groups", value: "\(statistics.groups)")
                    LabeledContent("Generator", value: meta.generator)
                }

                if let errorMessage {
                    Section { Text(errorMessage).foregroundStyle(.red) }
                }
            }
            .disabled(readOnly)
            .navigationTitle("Database settings")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Save", action: save).bold().disabled(readOnly)
                }
            }
            .sheet(isPresented: $showChangeKey) { ChangeMasterKeyView() }
            .onAppear(perform: load)
        }
    }

    private var statistics: (entries: Int, groups: Int) {
        var entries = 0, groups = 0
        func walk(_ g: DBGroup) {
            entries += g.entries.count
            groups += g.groups.count
            g.groups.forEach(walk)
        }
        walk(session.root)
        return (entries, groups)
    }

    private var kdfKind: Binding<KdfParameters.Kind> {
        Binding {
            dbSettings.kdf.kind
        } set: { kind in
            guard kind != dbSettings.kdf.kind else { return }
            var params = kind == .aesKdf ? KdfParameters.defaultAesKdf() : KdfParameters.defaultArgon2id()
            params.kind = kind
            dbSettings.kdf = params
        }
    }

    private var memoryMiB: Binding<UInt64> {
        Binding { dbSettings.kdf.memory / (1024 * 1024) } set: { dbSettings.kdf.memory = max($0, 1) * 1024 * 1024 }
    }

    private func load() {
        guard !loaded else { return }
        loaded = true
        meta = session.meta
        dbSettings = session.settings
        unlimitedHistory = meta.historyMaxItems < 0
        historyMaxItems = meta.historyMaxItems < 0 ? 10 : Int(meta.historyMaxItems)
        historyMaxSizeMiB = meta.historyMaxSize < 0 ? 0 : Int(meta.historyMaxSize / (1024 * 1024))
    }

    private func save() {
        var newMeta = meta
        newMeta.historyMaxItems = unlimitedHistory ? -1 : Int32(historyMaxItems)
        newMeta.historyMaxSize = historyMaxSizeMiB == 0 ? -1 : Int64(historyMaxSizeMiB) * 1024 * 1024
        let original = session.meta
        let now = Date()
        if newMeta.databaseName != original.databaseName { newMeta.databaseNameChanged = now }
        if newMeta.databaseDescription != original.databaseDescription { newMeta.databaseDescriptionChanged = now }
        if newMeta.defaultUserName != original.defaultUserName { newMeta.defaultUserNameChanged = now }
        if newMeta.recycleBinEnabled != original.recycleBinEnabled { newMeta.recycleBinChanged = now }
        if dbSettings.kdf.kind != .aesKdf { dbSettings.kdf.iterations = max(dbSettings.kdf.iterations, 1) }
        else { dbSettings.kdf.rounds = max(dbSettings.kdf.rounds, 1) }

        var newSettings = dbSettings
        guard newMeta != original || newSettings != session.settings else { dismiss(); return }
        newMeta.settingsChanged = now
        if session.key.hasChallengeResponse {
            // YubiKey: the in-session response answers the current challenge seed (KDBX4: the KDF salt). Keep
            // that seed for the new KDF settings so saving doesn't need the key again.
            guard let kept = YubiKeySeed.preservingChallengeSeed(of: session.database, newSettings: newSettings,
                                                                 meta: newMeta) else {
                errorMessage = "These settings change the YubiKey challenge. Use \"Change master key\" with your YubiKey to apply them."
                return
            }
            newSettings = kept
        }
        do {
            try session.mutate { db in
                db.meta = newMeta
                db.settings = newSettings
            }
            dismiss()
        } catch {
            errorMessage = Format.message(for: error)
        }
    }
}

/// New master password and/or key file.
struct ChangeMasterKeyView: View {
    @Environment(DatabaseSession.self) private var session
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss

    @State private var usePassword = true
    @State private var password = ""
    @State private var confirmation = ""
    @State private var useKeyFile = false
    @State private var keyFileURL: URL?
    @State private var showImporter = false
    @State private var showExporter = false
    @State private var generatedKeyFile: DataDocument?
    @State private var showGenerator = false
    @State private var working = false
    @State private var errorMessage: String?
    @State private var useYubiKey = false
    @State private var yubiKeySlot = 2
    @State private var loadedYubiKey = false

    private var valid: Bool {
        (usePassword || useKeyFile || useYubiKey) && (!usePassword || password == confirmation)
            && (!useKeyFile || keyFileURL != nil)
    }

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    Toggle("Password", isOn: $usePassword)
                    if usePassword {
                        SecureInputField(title: "New password", text: $password)
                        SecureInputField(title: "Confirm password", text: $confirmation)
                        if !confirmation.isEmpty && password != confirmation {
                            Text("Passwords do not match").font(.caption).foregroundStyle(.red)
                        }
                        StrengthMeter(password: password)
                        Button { showGenerator = true } label: { Label("Generate password", systemImage: "dice") }
                    }
                }
                Section {
                    Toggle("Key file", isOn: $useKeyFile)
                    if useKeyFile {
                        Text(keyFileURL?.lastPathComponent ?? "No key file selected")
                            .foregroundStyle(keyFileURL == nil ? .secondary : .primary)
                        Button("Select existing key file…") { showImporter = true }
                        Button("Generate new key file…") {
                            generatedKeyFile = DataDocument(data: CompositeKey.generateKeyFile())
                            showExporter = true
                        }
                    }
                }
                YubiKeySection(enabled: $useYubiKey, slot: $yubiKeySlot, title: "Protect with YubiKey")
                if working && useYubiKey {
                    Section { YubiKeyPromptLabel() }
                }
                if let errorMessage {
                    Section { Text(errorMessage).foregroundStyle(.red) }
                }
            }
            .onAppear {
                guard !loadedYubiKey else { return }
                loadedYubiKey = true
                if let config = model.recents.item(id: session.recentID)?.yubiKey {
                    useYubiKey = true
                    yubiKeySlot = config.slot
                }
            }
            .navigationTitle("Change master key")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } }
                ToolbarItem(placement: .confirmationAction) {
                    if working { ProgressView() } else { Button("Change", action: apply).disabled(!valid) }
                }
            }
            .fileImporter(isPresented: $showImporter, allowedContentTypes: [.item]) { result in
                if case .success(let url) = result { keyFileURL = url }
            }
            .fileExporter(isPresented: $showExporter, document: generatedKeyFile, contentType: .xml,
                          defaultFilename: "\(session.displayName).keyx") { result in
                switch result {
                case .success(let url): keyFileURL = url
                case .failure(let error): errorMessage = error.localizedDescription
                }
            }
            .sheet(isPresented: $showGenerator) {
                NavigationStack {
                    PasswordGeneratorView { password = $0; confirmation = $0 }
                }
            }
        }
    }

    private func apply() {
        guard !session.readOnly else { errorMessage = "The database is open in read-only mode."; return }
        working = true
        let pass: String? = usePassword ? password : nil
        let keyURL = useKeyFile ? keyFileURL : nil
        let yubiKeySlot: Int? = useYubiKey ? self.yubiKeySlot : nil
        errorMessage = nil
        Task {
            do {
                let keyFileData = try await Task.detached {
                    try keyURL.map { try FileAccess.read($0) }
                }.value
                var response: Data?
                if let yubiKeySlot {
                    // Challenge the seed the next save will write (no save may rotate it in between).
                    await session.flush()
                    response = try await YubiKeyService.shared.challengeResponse(forSeed: session.database.challengeSeed,
                                                                                 slot: yubiKeySlot)
                }
                working = false
                let key = CompositeKey(password: pass, keyFileData: keyFileData, challengeResponse: response)
                session.changeKey(key)
                model.recents.setKeyFile(keyURL, for: session.recentID)
                let previous = model.recents.item(id: session.recentID)?.yubiKey
                model.recents.setYubiKey(yubiKeySlot.map {
                    YubiKeySlotConfig(slot: $0, rememberResponse: previous?.rememberResponse ?? false)
                }, for: session.recentID)
                dismiss()
            } catch {
                working = false
                if case YubiKeyError.cancelled = error { return }
                errorMessage = Format.message(for: error)
            }
        }
    }
}
