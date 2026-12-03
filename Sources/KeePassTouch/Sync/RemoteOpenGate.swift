import SwiftUI
import KeePassSync

/// Wraps the unlock screen. For remote databases it first brings the local cache up to date
/// (conditional GET with a progress indicator and timeout); if the server is unreachable it falls
/// back to the cached copy with an "Offline copy" banner. Local databases pass straight through.
struct RemoteOpenGate<Content: View>: View {
    @Environment(AppModel.self) private var model
    let recentID: UUID
    @ViewBuilder var content: () -> Content

    private enum Phase: Equatable {
        case checking
        case downloading
        case ready(offline: String?)
        case failed(String)
    }

    @State private var phase: Phase = .checking
    @State private var task: Task<Void, Never>?

    private var record: RecentDatabase? { model.recents.item(id: recentID) }

    var body: some View {
        Group {
            switch phase {
            case .checking:
                Color.clear
            case .downloading:
                VStack(spacing: 16) {
                    ProgressView().controlSize(.large).tint(Color.brandAccent)
                    Text("Downloading from server…").font(.headline)
                    if let record { Text(record.name).font(.subheadline).foregroundStyle(.secondary) }
                    Button("Cancel", role: .cancel) { task?.cancel() }
                        .buttonStyle(.bordered)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            case .ready(let offline):
                content()
                    .safeAreaInset(edge: .top) {
                        if let offline {
                            OfflineBanner(message: offline, lastSynced: lastSynced)
                        }
                    }
            case .failed(let message):
                ContentUnavailableView {
                    Label("Unable to open", systemImage: "exclamationmark.icloud")
                } description: {
                    Text(message)
                } actions: {
                    Button("Try again") { start() }
                        .buttonStyle(.borderedProminent)
                    if hasCache {
                        Button("Open offline copy") { phase = .ready(offline: message) }
                    }
                }
            }
        }
        .onAppear { if phase == .checking { start() } }
        .onDisappear { task?.cancel() }
    }

    private var hasCache: Bool {
        guard let url = SharedStore.remoteCacheURL(for: recentID) else { return false }
        return FileManager.default.fileExists(atPath: url.path)
    }

    private var lastSynced: Date? {
        SharedStore.remoteCacheURL(for: recentID).flatMap { SyncMetadataStore.load(cacheURL: $0).lastSynced }
    }

    private func start() {
        guard let record, let remote = record.remote, let cacheURL = SharedStore.remoteCacheURL(for: recentID) else {
            phase = .ready(offline: nil)
            return
        }
        let settings = SyncSettings.shared
        let transport: WebDAVClient?
        var clientError: Error?
        do {
            transport = settings.networkAccessAllowed ? try RemoteConnections.shared.client(for: remote.connectionID) : nil
        } catch {
            transport = nil
            clientError = error
        }
        if let clientError, !hasCache {
            phase = .failed(Format.message(for: clientError))
            return
        }
        phase = .downloading
        let path = remote.path
        let networkAllowed = settings.networkAccessAllowed && transport != nil
        let syncOnOpen = settings.syncOnOpen
        let useOffline = settings.useOfflineCopy
        task = Task {
            let outcome = await RemoteCache.refresh(transport: transport, path: path, cacheURL: cacheURL,
                                                    networkAllowed: networkAllowed, syncOnOpen: syncOnOpen,
                                                    useOfflineCopy: useOffline)
            let metadata = SyncMetadataStore.load(cacheURL: cacheURL)
            model.recents.updateRemote(id: recentID) {
                $0.etag = metadata.etag
                $0.lastSynced = metadata.lastSynced
            }
            switch outcome {
            case .upToDate, .updated:
                phase = .ready(offline: nil)
            case .usedCache(let reason):
                switch reason {
                case .networkDisabled where clientError != nil:
                    phase = .ready(offline: Format.message(for: clientError!))
                case .networkDisabled:
                    phase = .ready(offline: "Network access is off (Settings › Network & Sync).")
                case .syncOnOpenDisabled, .pendingLocalChanges:
                    phase = .ready(offline: nil)
                }
            case .offline(let error):
                phase = .ready(offline: error.localizedDescription)
            case .failed(let error):
                phase = error == .cancelled && hasCache ? .ready(offline: "Download cancelled.") : .failed(error.localizedDescription)
            }
        }
    }
}
