import SwiftUI
import UniformTypeIdentifiers

/// Recent databases (KeePassDX "File selection" screen).
struct HomeView: View {
    @Environment(AppModel.self) private var model
    @State private var showImporter = false
    @State private var showCreate = false
    @State private var showSettings = false
    @State private var showGenerator = false
    @State private var showConnect = false

    var body: some View {
        @Bindable var model = model
        NavigationStack(path: $model.homePath) {
            List {
                if model.recents.items.isEmpty {
                    emptyState
                } else {
                    Section("Recent databases") {
                        ForEach(model.recents.displayItems) { item in
                            let isFavourite = model.recents.isFavourite(item.id)
                            NavigationLink(value: item.id) {
                                RecentRow(item: item, isFavourite: isFavourite)
                            }
                            .swipeActions {
                                Button(role: .destructive) {
                                    remove(item)
                                } label: {
                                    Label("Remove", systemImage: "trash")
                                }
                            }
                            .swipeActions(edge: .leading) {
                                Button { toggleFavourite(item) } label: {
                                    Label(isFavourite ? "Remove Favourite" : "Favourite",
                                          systemImage: isFavourite ? "star.slash" : "star")
                                }
                                .tint(Color.brandAccent)
                            }
                            .contextMenu {
                                Button { toggleFavourite(item) } label: {
                                    Label(isFavourite ? "Remove Favourite" : "Set as Favourite",
                                          systemImage: isFavourite ? "star.slash" : "star")
                                }
                                Button(role: .destructive) { remove(item) } label: {
                                    Label("Remove", systemImage: "trash")
                                }
                            }
                        }
                    }
                }
                Section {
                    Button { showImporter = true } label: {
                        Label("Open existing database", systemImage: "folder")
                    }
                    Button { showCreate = true } label: {
                        Label("Create new database", systemImage: "plus.circle")
                    }
                    Button { showConnect = true } label: {
                        Label("Connect to Server", systemImage: "network")
                    }
                }
            }
            .navigationTitle("KeePassTouch")
            .navigationDestination(for: UUID.self) { id in
                RemoteOpenGate(recentID: id) { UnlockView(recentID: id) }
            }
            .toolbar {
                ToolbarItem(placement: .topBarLeading) {
                    Menu {
                        Button { showSettings = true } label: { Label("Settings", systemImage: "gearshape") }
                        Button { showGenerator = true } label: { Label("Password generator", systemImage: "dice") }
                    } label: {
                        Image(systemName: "ellipsis.circle")
                    }
                }
                ToolbarItem(placement: .primaryAction) {
                    Menu {
                        Button { showImporter = true } label: { Label("Open existing", systemImage: "folder") }
                        Button { showCreate = true } label: { Label("Create new", systemImage: "plus.circle") }
                        Button { showConnect = true } label: { Label("Connect to Server", systemImage: "network") }
                    } label: {
                        Image(systemName: "plus")
                    }
                }
            }
            .fileImporter(isPresented: $showImporter, allowedContentTypes: [.kdbx, .data, .item]) { result in
                switch result {
                case .success(let url):
                    do {
                        let record = try model.recents.add(url: url)
                        model.homePath = [record.id]
                    } catch {
                        model.alertMessage = Format.message(for: error)
                    }
                case .failure(let error):
                    model.alertMessage = error.localizedDescription
                }
            }
            .sheet(isPresented: $showCreate) { CreateDatabaseView() }
            .sheet(isPresented: $showSettings) { AppSettingsView() }
            .sheet(isPresented: $showConnect) {
                ConnectToServerView { id in model.homePath = [id] }
            }
            .sheet(isPresented: $showGenerator) {
                NavigationStack { PasswordGeneratorView(onUse: nil) }
            }
        }
    }

    private func toggleFavourite(_ item: RecentDatabase) {
        model.recents.setFavourite(model.recents.isFavourite(item.id) ? nil : item.id)
    }

    private func remove(_ item: RecentDatabase) {
        BiometricStore.delete(for: item.id)
        model.recents.remove(item.id)
    }

    private var emptyState: some View {
        VStack(spacing: 12) {
            Image(systemName: "lock.shield")
                .font(.system(size: 56))
                .foregroundStyle(Color.brandAccent)
            Text("No databases yet").font(.headline)
            Text("Open an existing KeePass database (.kdbx) from Files, or create a new one.")
                .font(.subheadline)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
        }
        .frame(maxWidth: .infinity)
        .padding(.vertical, 24)
        .listRowBackground(Color.clear)
    }
}

private struct RecentRow: View {
    let item: RecentDatabase
    var isFavourite = false

    var body: some View {
        HStack(spacing: 12) {
            Image(systemName: item.remote != nil ? "externaldrive.fill.badge.icloud" : "cylinder.split.1x2.fill")
                .font(.title2)
                .foregroundStyle(Color.brandAccent)
                .frame(width: 32)
            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 4) {
                    Text(item.displayName).font(.body.weight(.medium))
                    if isFavourite {
                        Image(systemName: "star.fill")
                            .font(.caption)
                            .foregroundStyle(Color.brandAccent)
                            .accessibilityLabel("Favourite")
                    }
                }
                HStack(spacing: 4) {
                    Text(item.name)
                    if let keyFile = item.keyFileName {
                        Image(systemName: "key.fill")
                        Text(keyFile)
                    }
                }
                .font(.caption)
                .foregroundStyle(.secondary)
                .lineLimit(1)
                RemoteRecordStatus(record: item)
            }
            Spacer()
            if BiometricStore.hasCredential(for: item.id) {
                Image(systemName: BiometricStore.biometrySymbol).foregroundStyle(.secondary)
            }
        }
    }
}
