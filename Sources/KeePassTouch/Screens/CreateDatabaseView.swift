import SwiftUI
import UniformTypeIdentifiers
import KeePassCore
import KeePassSync

/// New database: name + master key, then pick where to save (KeePassDX "Create new database").
struct CreateDatabaseView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss

    @State private var name = "Passwords"
    @State private var password = ""
    @State private var confirmation = ""
    @State private var useKeyFile = false
    @State private var existingKeyFileURL: URL?
    @State private var generateKeyFile = true
    @State private var showKeyFileImporter = false
    @State private var showGenerator = false
    @State private var useYubiKey = false
    @State private var yubiKeySlot = 2

    @State private var working = false
    @State private var errorMessage: String?

    // Export flow
    private enum ExportStep { case keyFile, database }
    @State private var exportStep: ExportStep = .keyFile
    @State private var exportDocument: DataDocument?
    @State private var showExporter = false
    @State private var generatedKeyFileData: Data?
    @State private var keyFileURL: URL?
    @State private var builtDatabase: Database?
    @State private var builtKey: CompositeKey?
    // Save to server (Nextcloud/WebDAV) instead of Files.
    @State private var serverTarget: (connection: RemoteConnection, folder: String)?
    @State private var showServerPicker = false

    private var passwordsMatch: Bool { password == confirmation }
    private var canCreate: Bool {
        !name.trimmingCharacters(in: .whitespaces).isEmpty && passwordsMatch
            && (!password.isEmpty || useKeyFile || useYubiKey) && !working
    }

    var body: some View {
        NavigationStack {
            Form {
                Section("Database") {
                    TextField("Name", text: $name)
                        .autocorrectionDisabled()
                    Button { showServerPicker = true } label: {
                        LabeledContent("Save to", value: serverTarget.map { "\($0.connection.name): \($0.folder)" } ?? "Files")
                    }
                    if serverTarget != nil {
                        Button("Save to Files instead") { serverTarget = nil }
                    }
                }
                Section {
                    SecureInputField(title: "Password", text: $password)
                    SecureInputField(title: "Confirm password", text: $confirmation)
                    if !passwordsMatch && !confirmation.isEmpty {
                        Text("Passwords do not match").font(.caption).foregroundStyle(.red)
                    }
                    StrengthMeter(password: password)
                    Button { showGenerator = true } label: {
                        Label("Generate password", systemImage: "dice")
                    }
                } header: {
                    Text("Password")
                } footer: {
                    Text("Remember your master password. If you lose it, your data cannot be recovered.")
                }
                Section {
                    Toggle("Use a key file", isOn: $useKeyFile)
                    if useKeyFile {
                        Picker("Key file", selection: $generateKeyFile) {
                            Text("Generate new").tag(true)
                            Text("Use existing").tag(false)
                        }
                        .pickerStyle(.segmented)
                        if !generateKeyFile {
                            Button(existingKeyFileURL?.lastPathComponent ?? "Select key file…") {
                                showKeyFileImporter = true
                            }
                        }
                    }
                } footer: {
                    if useKeyFile && generateKeyFile {
                        Text("A new XML key file (version 2.0) is created. You'll choose where to save it first, then the database. Keep a backup of it.")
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
            .navigationTitle("New database")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } }
                ToolbarItem(placement: .confirmationAction) {
                    if working { ProgressView() } else {
                        Button("Create", action: start).disabled(!canCreate)
                    }
                }
            }
            .fileImporter(isPresented: $showKeyFileImporter, allowedContentTypes: [.item]) { result in
                if case .success(let url) = result { existingKeyFileURL = url }
            }
            .sheet(isPresented: $showServerPicker) {
                ServerFolderPicker { connection, folder in serverTarget = (connection, folder) }
            }
            .fileExporter(isPresented: $showExporter, document: exportDocument,
                          contentType: exportStep == .database ? .kdbx : .xml,
                          defaultFilename: exportStep == .database ? fileName : keyFileName) { result in
                exported(result)
            }
            .sheet(isPresented: $showGenerator) {
                NavigationStack {
                    PasswordGeneratorView { generated in
                        password = generated
                        confirmation = generated
                    }
                }
            }
        }
        .interactiveDismissDisabled(working)
    }

    private var baseName: String { name.trimmingCharacters(in: .whitespaces).replacingOccurrences(of: "/", with: "-") }
    private var fileName: String { baseName + ".kdbx" }
    private var keyFileName: String { baseName + ".keyx" }

    private func start() {
        errorMessage = nil
        if useKeyFile && generateKeyFile {
            let data = CompositeKey.generateKeyFile()
            generatedKeyFileData = data
            exportStep = .keyFile
            exportDocument = DataDocument(data: data)
            showExporter = true
        } else if useKeyFile {
            guard let url = existingKeyFileURL else {
                errorMessage = "Select a key file."
                return
            }
            keyFileURL = url
            buildDatabase(keyFileURL: url, keyData: nil)
        } else {
            buildDatabase(keyFileURL: nil, keyData: nil)
        }
    }

    private func exported(_ result: Result<URL, Error>) {
        switch result {
        case .failure(let error):
            working = false
            errorMessage = error.localizedDescription
        case .success(let url):
            switch exportStep {
            case .keyFile:
                keyFileURL = url
                buildDatabase(keyFileURL: url, keyData: generatedKeyFileData)
            case .database:
                finish(url: url)
            }
        }
    }

    /// Builds and serialises the new database off the main thread (the KDF is slow).
    private func buildDatabase(keyFileURL: URL?, keyData: Data?) {
        working = true
        let dbName = name.trimmingCharacters(in: .whitespaces)
        let pass: String? = password.isEmpty ? nil : password
        let yubiKeySlot: Int? = useYubiKey ? self.yubiKeySlot : nil
        Task {
            do {
                let keyFileData = try await Task.detached(priority: .userInitiated) {
                    try keyData ?? keyFileURL.map { try FileAccess.read($0) }
                }.value
                let staticKey = CompositeKey(password: pass, keyFileData: keyFileData)
                let database = Database.create(name: dbName, key: staticKey)
                var key = staticKey
                if let yubiKeySlot {
                    // The first save needs the response to the new database's challenge seed.
                    let response = try await YubiKeyService.shared.challengeResponse(forSeed: database.challengeSeed,
                                                                                     slot: yubiKeySlot)
                    key = CompositeKey(password: pass, keyFileData: keyFileData, challengeResponse: response)
                }
                let saveKey = key
                let data = try await Task.detached(priority: .userInitiated) { try database.save(key: saveKey) }.value
                builtDatabase = database
                builtKey = key
                if let serverTarget {
                    let (record, cacheURL) = try await RemoteDatabaseCreator.create(
                        data: data, fileName: fileName, folder: serverTarget.folder,
                        connection: serverTarget.connection, recents: model.recents)
                    finish(url: cacheURL, record: record)
                    return
                }
                exportStep = .database
                exportDocument = DataDocument(data: data)
                // Let the previous exporter finish dismissing before presenting again.
                try? await Task.sleep(for: .milliseconds(400))
                showExporter = true
            } catch {
                working = false
                if case YubiKeyError.cancelled = error { return }
                errorMessage = Format.message(for: error)
            }
        }
    }

    private func finish(url: URL, record existingRecord: RecentDatabase? = nil) {
        working = false
        guard let database = builtDatabase, let key = builtKey else { return }
        do {
            let record = try existingRecord ?? model.recents.add(url: url)
            if let keyFileURL { model.recents.setKeyFile(keyFileURL, for: record.id) }
            model.recents.setYubiKey(useYubiKey ? YubiKeySlotConfig(slot: yubiKeySlot) : nil, for: record.id)
            let session = DatabaseSession(database: database, key: key, fileURL: url,
                                          recentID: record.id, readOnly: false)
            dismiss()
            model.open(session: session)
        } catch {
            errorMessage = Format.message(for: error)
        }
    }
}
