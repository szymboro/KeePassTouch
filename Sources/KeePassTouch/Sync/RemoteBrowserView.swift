import SwiftUI
import KeePassSync

/// Browses a server folder (PROPFIND Depth 1). Shows sub-folders and .kdbx files.
struct RemoteBrowserView: View {
    enum Mode {
        /// Pick an existing database file.
        case pickDatabase((RemoteConnection, WebDAVItem) -> Void)
        /// Pick a folder (e.g. to create a new database in it).
        case pickFolder(actionTitle: String, (RemoteConnection, String) -> Void)
    }

    let connection: RemoteConnection
    let path: String
    let mode: Mode

    @State private var items: [WebDAVItem] = []
    @State private var loading = false
    @State private var errorMessage: String?
    @State private var showAllFiles = false

    var body: some View {
        List {
            if let errorMessage {
                Section {
                    Label(errorMessage, systemImage: "exclamationmark.triangle.fill").foregroundStyle(.red)
                    Button("Try again") { Task { await load() } }
                }
            }
            Section {
                ForEach(visibleItems) { item in
                    if item.isCollection {
                        NavigationLink {
                            RemoteBrowserView(connection: connection, path: item.path, mode: mode)
                        } label: {
                            Label(item.name, systemImage: "folder.fill")
                        }
                    } else {
                        Button {
                            if case .pickDatabase(let pick) = mode, item.isKeePassDatabase { pick(connection, item) }
                        } label: {
                            FileRow(item: item)
                        }
                        .disabled(!item.isKeePassDatabase || !isPickingDatabase)
                    }
                }
            } footer: {
                if !loading && errorMessage == nil && visibleItems.isEmpty {
                    Text(isPickingDatabase ? "No KeePass databases (.kdbx) in this folder." : "This folder is empty.")
                }
            }
        }
        .overlay { if loading && items.isEmpty { ProgressView() } }
        .navigationTitle(path == "/" ? connection.name : (path as NSString).lastPathComponent)
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .primaryAction) {
                Menu {
                    Toggle("Show all files", isOn: $showAllFiles)
                    Button { Task { await load() } } label: { Label("Refresh", systemImage: "arrow.clockwise") }
                } label: {
                    Image(systemName: "ellipsis.circle")
                }
            }
            if case .pickFolder(let title, let pick) = mode {
                ToolbarItem(placement: .bottomBar) {
                    Button(title) { pick(connection, path) }
                        .buttonStyle(.borderedProminent)
                }
            }
        }
        .refreshable { await load() }
        .task { if items.isEmpty { await load() } }
    }

    private var isPickingDatabase: Bool {
        if case .pickDatabase = mode { return true }
        return false
    }

    private var visibleItems: [WebDAVItem] {
        showAllFiles ? items : items.filter { $0.isCollection || $0.isKeePassDatabase }
    }

    private func load() async {
        loading = true
        defer { loading = false }
        do {
            let client = try RemoteConnections.shared.client(for: connection.id)
            items = try await client.list(path: path)
            errorMessage = nil
        } catch {
            errorMessage = Format.message(for: error)
        }
    }
}

private struct FileRow: View {
    let item: WebDAVItem

    var body: some View {
        HStack(spacing: 12) {
            Image(systemName: item.isKeePassDatabase ? "cylinder.split.1x2.fill" : "doc")
                .foregroundStyle(item.isKeePassDatabase ? Color.brandAccent : .secondary)
                .frame(width: 24)
            VStack(alignment: .leading, spacing: 2) {
                Text(item.name).foregroundStyle(item.isKeePassDatabase ? .primary : .secondary)
                HStack(spacing: 6) {
                    if let size = item.contentLength { Text(Format.bytes(Int(size))) }
                    if let date = item.lastModified { Text(Format.date(date)) }
                }
                .font(.caption)
                .foregroundStyle(.secondary)
            }
        }
    }
}

/// "Connect to Server": choose a connection (or add one), then browse it and pick a database.
struct ConnectToServerView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    /// Called with the new record id after a database was picked.
    var onOpen: (UUID) -> Void

    @State private var connections = RemoteConnections.shared
    @State private var path: [RemoteConnection] = []
    @State private var showAdd = false

    var body: some View {
        NavigationStack(path: $path) {
            List {
                if !SyncSettings.shared.networkAccessAllowed {
                    Section {
                        Label("Network access is off. Turn on \"Allow network access\" in Settings › Network & Sync.",
                              systemImage: "wifi.slash")
                            .foregroundStyle(.yellow)
                    }
                }
                Section {
                    ForEach(connections.items) { connection in
                        NavigationLink(value: connection) {
                            ConnectionRow(connection: connection)
                        }
                    }
                    Button { showAdd = true } label: { Label("Add connection", systemImage: "plus.circle") }
                } header: {
                    Text("Servers")
                } footer: {
                    Text("Open a KeePass database stored on Nextcloud or another WebDAV server. A local copy is kept for offline use and AutoFill; changes are uploaded when you save.")
                }
            }
            .navigationTitle("Connect to Server")
            .navigationBarTitleDisplayMode(.inline)
            .navigationDestination(for: RemoteConnection.self) { connection in
                RemoteBrowserView(connection: connection, path: "/", mode: .pickDatabase(pick))
            }
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } }
            }
            .sheet(isPresented: $showAdd) {
                NavigationStack {
                    ConnectionEditView { connection in
                        path = [connection]
                    }
                    .toolbar {
                        ToolbarItem(placement: .cancellationAction) { Button("Cancel") { showAdd = false } }
                    }
                }
            }
        }
    }

    private func pick(_ connection: RemoteConnection, _ item: WebDAVItem) {
        let record = model.recents.addRemote(
            name: item.name, location: RemoteLocation(connectionID: connection.id, path: item.path, etag: nil, lastSynced: nil))
        dismiss()
        onOpen(record.id)
    }
}

struct ConnectionRow: View {
    let connection: RemoteConnection

    var body: some View {
        HStack(spacing: 12) {
            Image(systemName: connection.kind == .nextcloud ? "cloud.fill" : "server.rack")
                .foregroundStyle(Color.brandAccent)
                .frame(width: 28)
            VStack(alignment: .leading, spacing: 2) {
                Text(connection.name)
                Text("\(connection.username) · \(connection.kind.title)")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }
        }
    }
}

/// Sheet: choose a server folder (used by "Create new database" › Save to server).
struct ServerFolderPicker: View {
    @Environment(\.dismiss) private var dismiss
    var onPick: (RemoteConnection, String) -> Void
    @State private var connections = RemoteConnections.shared
    @State private var showAdd = false

    var body: some View {
        NavigationStack {
            List {
                Section {
                    ForEach(connections.items) { connection in
                        NavigationLink {
                            RemoteBrowserView(connection: connection, path: "/",
                                              mode: .pickFolder(actionTitle: "Save here") { c, folder in
                                onPick(c, folder)
                                dismiss()
                            })
                        } label: {
                            ConnectionRow(connection: connection)
                        }
                    }
                    Button { showAdd = true } label: { Label("Add connection", systemImage: "plus.circle") }
                } header: {
                    Text("Servers")
                }
            }
            .navigationTitle("Save to Server")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar { ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } } }
            .sheet(isPresented: $showAdd) {
                NavigationStack {
                    ConnectionEditView()
                        .toolbar { ToolbarItem(placement: .cancellationAction) { Button("Cancel") { showAdd = false } } }
                }
            }
        }
    }
}

/// Uploads a newly created database to the server (If-None-Match: *) and registers it as a remote database
/// with a filled cache. Returns the record and the cache URL.
@MainActor
enum RemoteDatabaseCreator {
    static func create(data: Data, fileName: String, folder: String, connection: RemoteConnection,
                       recents: RecentDatabaseStore) async throws -> (RecentDatabase, URL) {
        let client = try RemoteConnections.shared.client(for: connection.id)
        let path = WebDAVClient.normalize(folder + "/" + fileName)
        let etag: String?
        do {
            etag = try await client.upload(path: path, data: data, precondition: .ifNoneMatchAny)
        } catch WebDAVError.conflict {
            throw WebDAVError.other("\"\(fileName)\" already exists in this folder on the server. Choose another name.")
        }
        let now = Date()
        let record = recents.addRemote(name: fileName,
                                       location: RemoteLocation(connectionID: connection.id, path: path, etag: etag, lastSynced: now))
        guard let cacheURL = SharedStore.remoteCacheURL(for: record.id) else {
            throw WebDAVError.other("The App Group container is not available.")
        }
        try data.write(to: cacheURL, options: .atomic)
        try SyncMetadataStore.save(SyncMetadata(etag: etag, lastSynced: now), cacheURL: cacheURL)
        return (record, cacheURL)
    }
}
