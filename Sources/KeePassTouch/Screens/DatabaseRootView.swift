import SwiftUI
import KeePassCore

enum Route: Hashable {
    case group(UUID)
    case entry(UUID)
    case history(entryID: UUID, index: Int)
}

/// Navigation container for an unlocked database.
struct DatabaseRootView: View {
    @Environment(DatabaseSession.self) private var session
    @State private var path: [Route] = []

    var body: some View {
        @Bindable var session = session
        NavigationStack(path: $path) {
            GroupView(groupID: session.root.id)
                .navigationDestination(for: Route.self) { route in
                    switch route {
                    case .group(let id): GroupView(groupID: id)
                    case .entry(let id): EntryDetailView(entryID: id)
                    case .history(let id, let index): HistoryEntryView(entryID: id, index: index)
                    }
                }
        }
        .overlay {
            if session.isSaving {
                ZStack {
                    Color.black.opacity(0.25).ignoresSafeArea()
                    VStack(spacing: 12) {
                        ProgressView()
                        Text("Saving database…").font(.subheadline)
                    }
                    .padding(24)
                    .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 16))
                }
                .transition(.opacity)
            }
        }
        .animation(.easeInOut(duration: 0.15), value: session.isSaving)
        .alert("Unable to save database", isPresented: Binding(get: { session.saveError != nil },
                                                             set: { if !$0 { session.saveError = nil } })) {
            Button("OK", role: .cancel) {}
        } message: {
            Text(session.saveError ?? "")
        }
    }
}
