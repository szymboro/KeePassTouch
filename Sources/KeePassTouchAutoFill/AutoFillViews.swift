import SwiftUI
import KeePassCore

struct AutoFillRootView: View {
    @Bindable var model: AutoFillModel

    var body: some View {
        NavigationStack {
            content
                .toolbar {
                    if model.screen != .configuration {
                        ToolbarItem(placement: .cancellationAction) {
                            Button("Cancel") { model.cancel() }
                        }
                    }
                }
                .navigationBarTitleDisplayMode(.inline)
        }
        .tint(.brandAccent)
    }

    @ViewBuilder private var content: some View {
        switch model.screen {
        case .idle:
            ProgressView()
        case .noDatabases:
            NoDatabasesView(message: model.errorMessage)
                .navigationTitle("KeePassTouch")
        case .pickDatabase:
            DatabasePickerView(model: model)
                .navigationTitle("Select database")
        case .unlock:
            UnlockView(model: model)
                .navigationTitle("Unlock")
        case .entries:
            EntryListView(model: model)
                .navigationTitle(model.databaseName)
        case .registerPasskey:
            RegisterPasskeyView(model: model)
                .navigationTitle("Save passkey")
        case .unsupported:
            ContentUnavailableView("Not supported", systemImage: "exclamationmark.triangle",
                                   description: Text(model.errorMessage ?? ""))
        case .configuration:
            ConfigurationView { model.finishConfiguration() }
                .navigationTitle("KeePassTouch AutoFill")
        }
    }
}

// MARK: - No databases

private struct NoDatabasesView: View {
    var message: String?

    var body: some View {
        ContentUnavailableView {
            Label("No database", systemImage: "key.fill")
        } description: {
            Text(message ?? "Open a database in the KeePassTouch app first. Recently opened databases are available here.")
        }
    }
}

// MARK: - Database picker

private struct DatabasePickerView: View {
    @Bindable var model: AutoFillModel

    var body: some View {
        List {
            if let message = model.errorMessage {
                Section { Label(message, systemImage: "exclamationmark.triangle").foregroundStyle(.red) }
            }
            Section("Recent databases") {
                ForEach(model.databases) { db in
                    Button {
                        model.select(db)
                    } label: {
                        HStack {
                            Image(systemName: "cylinder.split.1x2")
                                .foregroundStyle(.tint)
                            VStack(alignment: .leading) {
                                Text(db.displayName).foregroundStyle(.primary)
                                Text(db.lastOpened, format: .relative(presentation: .named))
                                    .font(.caption).foregroundStyle(.secondary)
                            }
                            Spacer()
                            if db.id == model.selected?.id {
                                Image(systemName: "checkmark").foregroundStyle(.tint)
                            }
                        }
                    }
                }
            }
        }
    }
}

// MARK: - Unlock

private struct UnlockView: View {
    @Bindable var model: AutoFillModel
    @FocusState private var passwordFocused: Bool

    var body: some View {
        Form {
            if let db = model.selected {
                Section {
                    HStack(spacing: 12) {
                        Image(systemName: "lock.fill")
                            .font(.title2).foregroundStyle(.tint)
                        VStack(alignment: .leading) {
                            Text(db.displayName).font(.headline)
                            if db.keyFileBookmark != nil {
                                Label(db.keyFileName ?? "Key file", systemImage: "doc.badge.key")
                                    .font(.caption).foregroundStyle(.secondary)
                            }
                        }
                        Spacer()
                        if model.databases.count > 1 {
                            Button("Change") { model.showDatabasePicker() }
                                .buttonStyle(.borderless)
                        }
                    }
                }
            }

            if model.hasQuickUnlock {
                Section {
                    Button {
                        model.quickUnlock()
                    } label: {
                        Label("Unlock with \(QuickUnlockStore.biometryName)", systemImage: QuickUnlockStore.biometrySymbol)
                    }
                    .disabled(model.isUnlocking)
                }
            }

            Section {
                SecureField("Master password", text: $model.password)
                    .textContentType(.password)
                    .focused($passwordFocused)
                    .submitLabel(.go)
                    .onSubmit { model.unlockWithPassword() }
                Button {
                    model.unlockWithPassword()
                } label: {
                    HStack {
                        Text("Unlock")
                        Spacer()
                        if model.isUnlocking { ProgressView() }
                    }
                }
                .disabled(model.isUnlocking)
                if model.canOfferRemember {
                    Toggle("Remember with \(QuickUnlockStore.biometryName)", isOn: $model.rememberWithBiometrics)
                }
            } footer: {
                Text(model.canOfferRemember
                     ? "The database is opened read-only and closed as soon as a credential is filled. With \(QuickUnlockStore.biometryName) on, the master password is stored in this device's Keychain so you won't have to type it next time; this also turns on quick unlock in the app."
                     : "The database is opened read-only and closed as soon as a credential is filled.")
            }

            if let message = model.errorMessage {
                Section {
                    Label(message, systemImage: "exclamationmark.triangle")
                        .foregroundStyle(.red)
                }
            }
        }
        .onAppear {
            if model.hasQuickUnlock {
                model.unlockScreenAppeared()
            } else {
                passwordFocused = true
            }
        }
    }
}

// MARK: - Entries

private struct EntryListView: View {
    @Bindable var model: AutoFillModel

    var body: some View {
        let suggestions = model.searchText.isEmpty ? model.suggestedEntries : []
        let all = model.visibleEntries
        List {
            if let message = model.errorMessage {
                Section { Label(message, systemImage: "exclamationmark.triangle").foregroundStyle(.red) }
            }
            if let request = model.passkeyRequest, !model.passkeyEntries.isEmpty, model.searchText.isEmpty {
                Section("Passkeys for \(request.relyingParty)") {
                    ForEach(model.passkeyEntries) { entry in
                        Button { model.usePasskey(entry, for: request) } label: {
                            HStack(spacing: 12) {
                                Image(systemName: "person.badge.key.fill").foregroundStyle(.tint).frame(width: 28)
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(entry.passkey?.username ?? entry.username).foregroundStyle(.primary)
                                    Text(entry.title).font(.caption).foregroundStyle(.secondary)
                                }
                            }
                        }
                    }
                }
            }
            if !suggestions.isEmpty {
                Section {
                    ForEach(suggestions) { EntryRow(entry: $0, model: model) }
                } header: {
                    Text("Suggestions for \(model.matcher.displayName ?? "this site")")
                }
            }
            Section {
                if all.isEmpty {
                    Text(model.isOneTimeCodeMode ? "No entries with a one-time password." : "No entries found.")
                        .foregroundStyle(.secondary)
                }
                ForEach(all) { EntryRow(entry: $0, model: model) }
            } header: {
                Text(model.searchText.isEmpty ? "All entries" : "Search results")
            } footer: {
                if !model.isOneTimeCodeMode {
                    Text("For entries with a one-time password (TOTP), the current code is also copied to the clipboard for 2 minutes.")
                }
            }
        }
        .searchable(text: $model.searchText, placement: .navigationBarDrawer(displayMode: .always))
        .autocorrectionDisabled()
        .textInputAutocapitalization(.never)
    }
}

private struct EntryRow: View {
    let entry: Entry
    let model: AutoFillModel

    var body: some View {
        Button {
            if model.isOneTimeCodeMode { model.chooseOneTimeCode(entry) } else { model.choose(entry) }
        } label: {
            HStack(spacing: 12) {
                Image(systemName: "key.fill")
                    .foregroundStyle(.tint)
                    .frame(width: 28)
                VStack(alignment: .leading, spacing: 2) {
                    Text(entry.title.isEmpty ? "(no title)" : entry.title)
                        .foregroundStyle(.primary)
                    if !entry.username.isEmpty {
                        Text(entry.username).font(.caption).foregroundStyle(.secondary)
                    }
                    if let host = ServiceMatcher.host(from: entry.url) {
                        Text(host).font(.caption2).foregroundStyle(.tertiary)
                    }
                }
                Spacer()
                if entry.timeBasedOTP != nil {
                    Label(model.isOneTimeCodeMode ? "Code" : "TOTP copied", systemImage: "clock.badge.checkmark")
                        .labelStyle(.iconOnly)
                        .foregroundStyle(.secondary)
                        .accessibilityLabel(model.isOneTimeCodeMode ? "One-time code" : "One-time code will be copied")
                }
            }
        }
    }
}

// MARK: - Passkey registration

private struct RegisterPasskeyView: View {
    @Bindable var model: AutoFillModel
    @State private var replaceTarget: Entry?

    var body: some View {
        List {
            if let r = model.registration {
                Section {
                    Label {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(r.relyingParty).font(.headline)
                            Text(r.userName).foregroundStyle(.secondary)
                        }
                    } icon: {
                        Image(systemName: "person.badge.key.fill").foregroundStyle(.tint)
                    }
                } footer: {
                    Text("The passkey is saved in \(model.databaseName), in KeePassXC's passkey format, so it also works in KeePassXC.")
                }
            }
            if let message = model.errorMessage {
                Section { Label(message, systemImage: "exclamationmark.triangle").foregroundStyle(.red) }
            }
            Section {
                Button { model.savePasskey(into: nil) } label: {
                    HStack {
                        Label("Save as new entry", systemImage: "plus.circle")
                        Spacer()
                        if model.isSavingPasskey { ProgressView() }
                    }
                }
                .disabled(model.isSavingPasskey)
            }
            let candidates = model.registrationCandidates
            Section {
                if candidates.isEmpty {
                    Text(model.searchText.isEmpty ? "No entries for this website. Search to pick another one." : "No entries found.")
                        .foregroundStyle(.secondary)
                }
                ForEach(candidates) { entry in
                    Button {
                        if entry.passkey != nil { replaceTarget = entry } else { model.savePasskey(into: entry) }
                    } label: {
                        VStack(alignment: .leading, spacing: 2) {
                            HStack {
                                Text(entry.title.isEmpty ? "(no title)" : entry.title).foregroundStyle(.primary)
                                if entry.passkey != nil {
                                    Image(systemName: "person.badge.key").foregroundStyle(.secondary)
                                }
                            }
                            if !entry.username.isEmpty {
                                Text(entry.username).font(.caption).foregroundStyle(.secondary)
                            }
                        }
                    }
                    .disabled(model.isSavingPasskey)
                }
            } header: {
                Text("Add to an existing entry")
            }
        }
        .searchable(text: $model.searchText, placement: .navigationBarDrawer(displayMode: .always))
        .autocorrectionDisabled()
        .textInputAutocapitalization(.never)
        .confirmationDialog("Replace the passkey in \(replaceTarget?.title ?? "this entry")?",
                            isPresented: Binding(get: { replaceTarget != nil }, set: { if !$0 { replaceTarget = nil } }),
                            titleVisibility: .visible) {
            Button("Replace", role: .destructive) { if let target = replaceTarget { model.savePasskey(into: target) } }
        } message: {
            Text("The entry's current passkey stops working. The old one stays in the entry's history.")
        }
    }
}

// MARK: - Configuration

private struct ConfigurationView: View {
    var done: () -> Void

    var body: some View {
        List {
            Section {
                Label("KeePassTouch AutoFill is enabled", systemImage: "checkmark.seal.fill")
                    .foregroundStyle(.green)
            }
            Section("How it works") {
                Text("When you sign in to an app or website, tap the key icon or the Passwords suggestion and pick KeePassTouch.")
                Text("Your most recently opened database is offered first. Unlock it with \(QuickUnlockStore.biometryName) if quick unlock is enabled in the app, otherwise with the master password.")
                Text("AutoFill only reads the database; it never modifies it. If the entry has a one-time password, the current code is copied to the clipboard.")
            }
            Section("Limits") {
                Text("AutoFill extensions have about 120 MB of memory. Databases whose Argon2 memory setting is above 64 MiB can't be opened here; lower it in the database settings in KeePassTouch.")
            }
        }
        .toolbar {
            ToolbarItem(placement: .confirmationAction) {
                Button("Done", action: done)
            }
        }
    }
}
