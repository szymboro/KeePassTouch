import SwiftUI
import KeePassSync

/// Settings › Network & Sync (modelled on KeePassium's "Network Access" + database file-access settings).
struct NetworkSyncSettingsView: View {
    @State private var settings = SyncSettings.shared
    @State private var connections = RemoteConnections.shared
    @State private var editing: RemoteConnection?
    @State private var showAdd = false
    @State private var pendingDelete: RemoteConnection?

    var body: some View {
        @Bindable var settings = settings
        Form {
            Section {
                Toggle("Allow network access", isOn: $settings.networkAccessAllowed)
            } footer: {
                Text(settings.networkAccessAllowed
                     ? "KeePassTouch connects only to the servers you add below, and to a website when you download its icon. Nothing else is sent anywhere."
                     : "Stay offline: KeePassTouch makes no network connections at all, also not in AutoFill. Server databases open from their local copy.")
            }

            Section {
                ForEach(connections.items) { connection in
                    Button { editing = connection } label: { ConnectionRow(connection: connection) }
                        .foregroundStyle(.primary)
                        .swipeActions {
                            Button(role: .destructive) { pendingDelete = connection } label: {
                                Label("Delete", systemImage: "trash")
                            }
                        }
                }
                Button { showAdd = true } label: { Label("Add connection", systemImage: "plus.circle") }
            } header: {
                Text("Server connections")
            } footer: {
                Text("Nextcloud (log in with the browser or an app password) or any WebDAV server. Passwords are stored in the Keychain on this device only.")
            }

            Section {
                Toggle("Sync on open", isOn: $settings.syncOnOpen)
                Toggle("Use offline copy if server is unreachable", isOn: $settings.useOfflineCopy)
                Picker("Consider server unreachable after", selection: $settings.networkTimeout) {
                    ForEach(SyncPreferences.timeoutChoices, id: \.self) { Text("\($0) seconds").tag($0) }
                }
            } header: {
                Text("File sync")
            } footer: {
                Text("Sync on open downloads the server version when it changed (only the ETag is checked otherwise). If the server can't be reached in time, the local copy opens with an \"Offline copy\" notice; your changes are uploaded later.")
            }

            Section {
                Picker("If the server file has changed", selection: $settings.conflictPolicy) {
                    ForEach(ConflictPolicy.allCases) { Text($0.title).tag($0) }
                }
            } header: {
                Text("Conflict handling")
            } footer: {
                Text(settings.conflictPolicy.explanation + " A conflict happens when the database was changed on the server (e.g. by another device) since it was opened here. Merge combines both versions entry by entry, like KeePass \"Synchronize\"; nothing is lost.")
            }

            Section {
                Toggle("Refresh before AutoFill", isOn: $settings.autoFillRefresh)
                if settings.autoFillRefresh {
                    Picker("If local copy is older than", selection: $settings.autoFillRefreshInterval) {
                        ForEach(SyncPreferences.autoFillIntervalChoices, id: \.self) { minutes in
                            Text(minutes == 0 ? "Always" : "\(minutes) minutes").tag(minutes)
                        }
                    }
                }
            } header: {
                Text("AutoFill")
            } footer: {
                Text("AutoFill opens server databases from the local copy. With this on it first checks the server (at most \(Int(SyncPreferences.autoFillTimeout)) seconds) and falls back to the local copy.")
            }
            .disabled(!settings.networkAccessAllowed)

            Section {
                Picker("Fallback icon service", selection: $settings.faviconFallback) {
                    ForEach(FaviconFallbackService.allCases) { Text($0.title).tag($0) }
                }
            } header: {
                Text("Website icons")
            } footer: {
                Text(settings.faviconFallback == .off
                     ? "\"Download icon from website\" (when editing an entry) asks only the website itself for its icon."
                     : "\"Download icon from website\" asks the website first. If it has no usable icon, the website's address is sent to \(settings.faviconFallback.title) to look one up.")
            }
            .disabled(!settings.networkAccessAllowed)
        }
        .navigationTitle("Network & Sync")
        .navigationBarTitleDisplayMode(.inline)
        .sheet(item: $editing) { connection in
            NavigationStack {
                ConnectionEditView(existing: connection)
                    .toolbar { ToolbarItem(placement: .cancellationAction) { Button("Cancel") { editing = nil } } }
            }
        }
        .sheet(isPresented: $showAdd) {
            NavigationStack {
                ConnectionEditView()
                    .toolbar { ToolbarItem(placement: .cancellationAction) { Button("Cancel") { showAdd = false } } }
            }
        }
        .confirmationDialog("Delete this connection?", isPresented: Binding(get: { pendingDelete != nil },
                                                                           set: { if !$0 { pendingDelete = nil } }),
                            titleVisibility: .visible) {
            Button("Delete", role: .destructive) {
                if let pendingDelete { connections.delete(pendingDelete.id) }
            }
        } message: {
            Text("Databases on this server stay in the list with their local copies, but can't sync until you add the connection again.")
        }
    }
}

/// Settings › Backups.
struct BackupSettingsView: View {
    @Environment(AppModel.self) private var model
    @State private var settings = SyncSettings.shared

    var body: some View {
        @Bindable var settings = settings
        Form {
            Section {
                Toggle("Make backup before saving", isOn: $settings.backupOnSave)
                Picker("Keep last", selection: $settings.backupKeepCount) {
                    ForEach(SyncPreferences.backupCountChoices, id: \.self) { Text("\($0) backups").tag($0) }
                }
            } footer: {
                Text("Before each save the previous version of the database is copied into the app's private storage (per database, for local and server databases). Backups are encrypted like the database itself.")
            }

            Section("Databases") {
                let ids = Backups.store.databaseIDs()
                if ids.isEmpty {
                    Text("No backups yet.").foregroundStyle(.secondary)
                }
                ForEach(ids, id: \.self) { id in
                    NavigationLink {
                        BackupListView(databaseID: id, name: model.recents.item(id: id)?.displayName ?? "Removed database")
                    } label: {
                        LabeledContent(model.recents.item(id: id)?.displayName ?? "Removed database",
                                       value: "\(Backups.store.list(for: id).count)")
                    }
                }
            }
        }
        .navigationTitle("Backups")
        .navigationBarTitleDisplayMode(.inline)
    }
}

/// Backups of one database: export (share) or restore.
struct BackupListView: View {
    @Environment(AppModel.self) private var model
    let databaseID: UUID
    let name: String

    @State private var backups: [BackupStore.Backup] = []
    @State private var restoreCandidate: BackupStore.Backup?
    @State private var exportDocument: DataDocument?
    @State private var exportName = ""
    @State private var showExporter = false
    @State private var message: String?

    var body: some View {
        List {
            ForEach(backups) { backup in
                HStack {
                    VStack(alignment: .leading) {
                        Text(Format.date(backup.date))
                        Text(Format.bytes(Int(backup.size))).font(.caption).foregroundStyle(.secondary)
                    }
                    Spacer()
                    Menu {
                        Button { export(backup) } label: { Label("Export…", systemImage: "square.and.arrow.up") }
                        if model.recents.item(id: databaseID) != nil {
                            Button { restoreCandidate = backup } label: {
                                Label("Restore", systemImage: "clock.arrow.circlepath")
                            }
                        }
                        Button(role: .destructive) {
                            try? Backups.store.delete(backup)
                            reload()
                        } label: { Label("Delete", systemImage: "trash") }
                    } label: {
                        Image(systemName: "ellipsis.circle")
                    }
                }
            }
        }
        .overlay { if backups.isEmpty { ContentUnavailableView("No backups", systemImage: "clock.arrow.circlepath") } }
        .navigationTitle(name)
        .navigationBarTitleDisplayMode(.inline)
        .onAppear(perform: reload)
        .fileExporter(isPresented: $showExporter, document: exportDocument, contentType: .kdbx,
                      defaultFilename: exportName) { result in
            if case .failure(let error) = result { message = error.localizedDescription }
        }
        .confirmationDialog("Restore this backup?", isPresented: Binding(get: { restoreCandidate != nil },
                                                                        set: { if !$0 { restoreCandidate = nil } }),
                            titleVisibility: .visible) {
            Button("Restore") { if let restoreCandidate { restore(restoreCandidate) } }
        } message: {
            Text("The current database file is replaced by this backup (the current version is backed up first). For server databases the restored version is uploaded the next time you open and save it, or overwrites the server copy on the next sync.")
        }
        .alert("Backups", isPresented: Binding(get: { message != nil }, set: { if !$0 { message = nil } })) {
            Button("OK", role: .cancel) {}
        } message: {
            Text(message ?? "")
        }
    }

    private func reload() { backups = Backups.store.list(for: databaseID) }

    private func export(_ backup: BackupStore.Backup) {
        guard let data = try? Data(contentsOf: backup.url) else { return }
        let base = (name as NSString).deletingPathExtension
        let stamp = backup.date.formatted(.iso8601.year().month().day().dateSeparator(.dash))
        exportName = "\(base) backup \(stamp).kdbx"
        exportDocument = DataDocument(data: data)
        showExporter = true
    }

    private func restore(_ backup: BackupStore.Backup) {
        guard model.session?.recentID != databaseID else {
            message = "Lock the database before restoring a backup."
            return
        }
        guard let record = model.recents.item(id: databaseID), let target = record.resolvedURL(),
              let data = try? Data(contentsOf: backup.url) else {
            message = "The database file can no longer be found."
            return
        }
        do {
            Backups.backupBeforeSave(fileURL: target, databaseID: databaseID, keep: max(SyncSettings.shared.backupKeepCount, backups.count + 1))
            if record.remote != nil {
                // Mark as local change; the next open uploads it (conflict policy applies).
                SyncMetadataStore.update(cacheURL: target) { $0.pendingUpload = true }
            }
            try FileAccess.write(data, to: target)
            reload()
            message = record.remote != nil
                ? "Backup restored to the local copy. It is uploaded to the server the next time you open the database."
                : "Backup restored."
        } catch {
            message = Format.message(for: error)
        }
    }
}
