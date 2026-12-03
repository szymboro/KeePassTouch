import SwiftUI
import KeePassSync

extension SyncStatus {
    var symbol: String {
        switch self {
        case .synced: return "checkmark.icloud"
        case .uploading: return "arrow.up.icloud"
        case .pending: return "icloud.and.arrow.up"
        case .merged: return "arrow.triangle.merge"
        case .savedAsCopy: return "doc.on.doc"
        case .conflict: return "exclamationmark.icloud"
        case .offline: return "icloud.slash"
        case .error: return "exclamationmark.icloud"
        }
    }

    /// Accent for activity; green/yellow/red for status.
    var color: Color {
        switch self {
        case .synced, .merged: return .green
        case .uploading: return .brandAccent
        case .pending, .offline, .savedAsCopy, .conflict: return .yellow
        case .error: return .red
        }
    }

    var title: String {
        switch self {
        case .synced: return "Synced"
        case .uploading: return "Uploading…"
        case .pending: return "Upload pending"
        case .merged: return "Synced (merged)"
        case .savedAsCopy: return "Saved as copy"
        case .conflict: return "Sync conflict"
        case .offline: return "Offline copy"
        case .error: return "Sync error"
        }
    }

    var detail: String {
        switch self {
        case .synced(let date):
            return date.map { "Last synced \(Format.date($0))." } ?? "The local copy matches the server."
        case .uploading: return "Uploading changes to the server."
        case .pending(let message), .merged(let message), .savedAsCopy(let message),
             .offline(let message), .error(let message):
            return message
        case .conflict: return "The database was changed on the server since it was opened."
        }
    }
}

/// Toolbar button with the sync state of a remote database (nothing for local files).
struct SyncToolbarItem: ToolbarContent {
    @Environment(DatabaseSession.self) private var session

    var body: some ToolbarContent {
        ToolbarItem(placement: .status) {
            if let sync = session.remoteSync {
                SyncStatusButton(sync: sync)
            }
        }
    }
}

struct SyncStatusButton: View {
    @Bindable var sync: RemoteSessionSync
    @State private var showDetails = false

    var body: some View {
        Button { showDetails = true } label: {
            HStack(spacing: 6) {
                if sync.status == .uploading {
                    ProgressView().controlSize(.small).tint(Color.brandAccent)
                } else {
                    Image(systemName: sync.status.symbol).foregroundStyle(sync.status.color)
                }
                Text(sync.status.title).font(.caption).foregroundStyle(.secondary)
            }
        }
        .accessibilityLabel("Sync status: \(sync.status.title)")
        .alert(sync.status.title, isPresented: $showDetails) {
            if canRetry {
                Button("Sync now") { sync.retryIfPending() }
            }
            Button("OK", role: .cancel) {}
        } message: {
            Text(sync.status.detail + "\n\n" + sync.serverDescription)
        }
        .confirmationDialog("Sync Conflict", isPresented: $sync.decisionNeeded, titleVisibility: .visible) {
            ForEach([ConflictPolicy.merge, .overwrite, .saveCopy]) { policy in
                Button(policy.title) { sync.resolve(with: policy) }
            }
            Button("Cancel", role: .cancel) { sync.resolve(with: nil) }
        } message: {
            Text("The database has changed on the server since it was loaded. Merge: combine changes before saving. Overwrite: replace the server file with this version. Save as copy: keep the server file and save your version next to it. Cancel: keep your changes on this device only.")
        }
    }

    private var canRetry: Bool {
        switch sync.status {
        case .pending, .error, .offline: return true
        default: return false
        }
    }
}

/// "Offline copy" banner shown above the unlock screen when the server could not be reached.
struct OfflineBanner: View {
    let message: String
    var lastSynced: Date?

    var body: some View {
        HStack(alignment: .top, spacing: 10) {
            Image(systemName: "icloud.slash").foregroundStyle(.yellow)
            VStack(alignment: .leading, spacing: 2) {
                Text("Offline copy").font(.subheadline.bold())
                Text(message).font(.caption).foregroundStyle(.secondary)
                if let lastSynced {
                    Text("Last synced \(Format.date(lastSynced))").font(.caption).foregroundStyle(.secondary)
                }
            }
            Spacer(minLength: 0)
        }
        .padding(12)
        .background(.yellow.opacity(0.15), in: RoundedRectangle(cornerRadius: 12))
        .padding(.horizontal)
        .padding(.top, 4)
    }
}

/// Small status line for remote databases in the home list.
struct RemoteRecordStatus: View {
    let record: RecentDatabase

    var body: some View {
        if let remote = record.remote {
            let metadata = SharedStore.remoteCacheURL(for: record.id).map { SyncMetadataStore.load(cacheURL: $0) }
            HStack(spacing: 4) {
                if metadata?.pendingUpload == true {
                    Image(systemName: "icloud.and.arrow.up").foregroundStyle(.yellow)
                    Text("Upload pending")
                } else if let synced = metadata?.lastSynced ?? remote.lastSynced {
                    Image(systemName: "checkmark.icloud").foregroundStyle(.green)
                    Text(synced.formatted(.relative(presentation: .named)))
                } else {
                    Image(systemName: "icloud").foregroundStyle(.secondary)
                    Text("Not synced yet")
                }
                Text("·")
                Text(RemoteConnections.shared.connection(id: remote.connectionID)?.name ?? "Missing server")
            }
            .font(.caption2)
            .foregroundStyle(.secondary)
            .lineLimit(1)
        }
    }
}
