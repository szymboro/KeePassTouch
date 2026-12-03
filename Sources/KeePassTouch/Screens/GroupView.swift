import SwiftUI
import KeePassCore

/// Sheets presented from the group browser.
enum BrowserSheet: Identifiable {
    case newEntry(parentID: UUID)
    case newGroup(parentID: UUID)
    case editEntry(UUID)
    case editGroup(UUID)
    case move(UUID)
    case databaseSettings
    case appSettings
    case generator

    var id: String {
        switch self {
        case .newEntry(let id): return "newEntry-\(id)"
        case .newGroup(let id): return "newGroup-\(id)"
        case .editEntry(let id): return "editEntry-\(id)"
        case .editGroup(let id): return "editGroup-\(id)"
        case .move(let id): return "move-\(id)"
        case .databaseSettings: return "dbSettings"
        case .appSettings: return "appSettings"
        case .generator: return "generator"
        }
    }
}

extension BrowserSheet {
    @MainActor @ViewBuilder
    var view: some View {
        switch self {
        case .newEntry(let parentID): EntryEditView(entryID: nil, parentID: parentID)
        case .newGroup(let parentID): GroupEditView(groupID: nil, parentID: parentID)
        case .editEntry(let id): EntryEditView(entryID: id, parentID: nil)
        case .editGroup(let id): GroupEditView(groupID: id, parentID: nil)
        case .move(let id): MoveNodeView(nodeID: id)
        case .databaseSettings: DatabaseSettingsView()
        case .appSettings: AppSettingsView()
        case .generator: NavigationStack { PasswordGeneratorView(onUse: nil) }
        }
    }
}

/// Group browser (KeePassDX GroupActivity).
struct GroupView: View {
    @Environment(AppModel.self) private var model
    @Environment(AppSettings.self) private var settings
    @Environment(DatabaseSession.self) private var session
    let groupID: UUID

    @State private var query = ""
    @State private var sheet: BrowserSheet?
    @State private var pendingDelete: Node?
    @State private var confirmEmptyBin = false
    @State private var errorMessage: String?

    private var sorter: NodeSorter {
        NodeSorter(key: settings.sortKey, ascending: settings.sortAscending, groupsFirst: settings.groupsFirst,
                   recycleBinID: session.recycleBinID)
    }

    private var isRoot: Bool { groupID == session.root.id }
    private var isRecycleBin: Bool { groupID == session.recycleBinID }
    private var canEdit: Bool { !session.readOnly }

    var body: some View {
        Group {
            if let group = session.group(groupID) {
                list(for: group)
                    .navigationTitle(isRoot ? session.displayName : group.name)
            } else {
                ContentUnavailableView("Group not found", systemImage: "folder.badge.questionmark")
            }
        }
        .searchable(text: $query, prompt: "Search entries")
        .toolbar { toolbar }
        .toolbar { SyncToolbarItem() }
        .sheet(item: $sheet) { $0.view }
        .confirmationDialog(deleteTitle, isPresented: Binding(get: { pendingDelete != nil },
                                                             set: { if !$0 { pendingDelete = nil } }),
                            titleVisibility: .visible) {
            Button("Delete", role: .destructive) {
                if let node = pendingDelete { performDelete(node.id) }
            }
        } message: {
            Text("This cannot be undone.")
        }
        .confirmationDialog("Empty the recycle bin?", isPresented: $confirmEmptyBin, titleVisibility: .visible) {
            Button("Empty recycle bin", role: .destructive) {
                run { try $0.emptyRecycleBin() }
            }
        } message: {
            Text("All items in the recycle bin will be permanently deleted.")
        }
        .alert("Error", isPresented: Binding(get: { errorMessage != nil }, set: { if !$0 { errorMessage = nil } })) {
            Button("OK", role: .cancel) {}
        } message: {
            Text(errorMessage ?? "")
        }
    }

    // MARK: List

    @ViewBuilder
    private func list(for group: DBGroup) -> some View {
        if !query.isEmpty {
            SearchResultsList(query: query)
        } else {
            let nodes = sorter.sorted(group)
            List {
                if session.readOnly && isRoot {
                    Label("Read-only mode", systemImage: "lock.doc")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }
                ForEach(nodes) { node in
                    row(node)
                }
            }
            .overlay {
                if nodes.isEmpty {
                    ContentUnavailableView(isRecycleBin ? "Recycle bin is empty" : "No entries",
                                           systemImage: isRecycleBin ? "trash" : "tray",
                                           description: Text(canEdit && !isRecycleBin ? "Tap + to add an entry or a group." : ""))
                }
            }
        }
    }

    @ViewBuilder
    private func row(_ node: Node) -> some View {
        switch node {
        case .group(let g):
            NavigationLink(value: Route.group(g.id)) {
                GroupRow(group: g, isRecycleBin: g.id == session.recycleBinID)
            }
            .swipeActions(edge: .trailing, allowsFullSwipe: false) { swipeButtons(node) }
            .contextMenu { contextButtons(node) }
        case .entry(let e):
            NavigationLink(value: Route.entry(e.id)) {
                EntryRow(entry: e)
            }
            .swipeActions(edge: .trailing, allowsFullSwipe: false) { swipeButtons(node) }
            .contextMenu { contextButtons(node) }
        }
    }

    @ViewBuilder
    private func swipeButtons(_ node: Node) -> some View {
        if canEdit && node.id != session.recycleBinID {
            Button(role: .destructive) { requestDelete(node) } label: { Label("Delete", systemImage: "trash") }
            Button { sheet = .move(node.id) } label: { Label("Move", systemImage: "folder") }
                .tint(.indigo)
            Button { edit(node) } label: { Label("Edit", systemImage: "pencil") }
                .tint(.brandAccent)
        }
    }

    @ViewBuilder
    private func contextButtons(_ node: Node) -> some View {
        if case .entry(let e) = node {
            if !e.username.isEmpty {
                Button { copy(e.username, "Username") } label: { Label("Copy username", systemImage: "person") }
            }
            if !e.password.isEmpty {
                Button { copy(e.password, "Password") } label: { Label("Copy password", systemImage: "key") }
            }
        }
        if canEdit && node.id != session.recycleBinID {
            Button { edit(node) } label: { Label("Edit", systemImage: "pencil") }
            Button { sheet = .move(node.id) } label: { Label("Move", systemImage: "folder") }
            Button(role: .destructive) { requestDelete(node) } label: { Label("Delete", systemImage: "trash") }
        }
    }

    // MARK: Toolbar

    @ToolbarContentBuilder
    private var toolbar: some ToolbarContent {
        ToolbarItemGroup(placement: .primaryAction) {
            if canEdit && !isRecycleBin {
                Menu {
                    Button { sheet = .newEntry(parentID: groupID) } label: { Label("New entry", systemImage: "key") }
                    Button { sheet = .newGroup(parentID: groupID) } label: { Label("New group", systemImage: "folder.badge.plus") }
                } label: {
                    Image(systemName: "plus")
                }
                .accessibilityLabel("Add")
            }
            Menu {
                sortMenu
                if isRecycleBin && canEdit {
                    Button(role: .destructive) { confirmEmptyBin = true } label: {
                        Label("Empty recycle bin", systemImage: "trash.slash")
                    }
                }
                if !isRoot && canEdit && !isRecycleBin {
                    Button { sheet = .editGroup(groupID) } label: { Label("Edit group", systemImage: "pencil") }
                }
                Divider()
                Button { sheet = .generator } label: { Label("Password generator", systemImage: "dice") }
                Button { sheet = .databaseSettings } label: { Label("Database settings", systemImage: "cylinder.split.1x2") }
                Button { sheet = .appSettings } label: { Label("Settings", systemImage: "gearshape") }
            } label: {
                Image(systemName: "ellipsis.circle")
            }
            Button { model.lock() } label: { Image(systemName: "lock.fill") }
                .accessibilityLabel("Lock database")
        }
    }

    @ViewBuilder
    private var sortMenu: some View {
        @Bindable var settings = settings
        Menu {
            Picker("Sort by", selection: $settings.sortKey) {
                ForEach(SortKey.allCases) { Text($0.title).tag($0) }
            }
            Toggle("Ascending", isOn: $settings.sortAscending)
            Toggle("Groups before", isOn: $settings.groupsFirst)
        } label: {
            Label("Sort", systemImage: "arrow.up.arrow.down")
        }
    }

    // MARK: Actions

    private var deleteTitle: String {
        guard let node = pendingDelete else { return "" }
        return "Permanently delete “\(node.sortTitle)”?"
    }

    private func edit(_ node: Node) {
        switch node {
        case .group(let g): sheet = .editGroup(g.id)
        case .entry(let e): sheet = .editEntry(e.id)
        }
    }

    private func requestDelete(_ node: Node) {
        let goesToBin = session.meta.recycleBinEnabled && !session.isInRecycleBin(node.id)
        if goesToBin {
            performDelete(node.id)
        } else {
            pendingDelete = node
        }
    }

    private func performDelete(_ id: UUID) {
        run { try $0.delete(nodeID: id) }
    }

    private func run(_ change: (Database) throws -> Void) {
        do { try session.mutate(change) } catch { errorMessage = Format.message(for: error) }
    }

    private func copy(_ value: String, _ label: String) {
        Clipboard.copy(value, timeout: settings.clipboardTimeout)
    }
}

struct GroupRow: View {
    let group: DBGroup
    var isRecycleBin = false

    var body: some View {
        HStack(spacing: 12) {
            if isRecycleBin {
                Image(systemName: "trash.fill")
                    .font(.title3)
                    .foregroundStyle(.secondary)
                    .frame(width: 28, height: 28)
            } else {
                NodeIcon(group: group)
            }
            VStack(alignment: .leading, spacing: 2) {
                Text(isRecycleBin && group.name.isEmpty ? "Recycle Bin" : group.name)
                    .strikethrough(group.isExpired)
                Text(summary).font(.caption).foregroundStyle(.secondary)
            }
        }
    }

    private var summary: String {
        var parts: [String] = []
        if !group.groups.isEmpty { parts.append("\(group.groups.count) group\(group.groups.count == 1 ? "" : "s")") }
        parts.append("\(group.entries.count) entr\(group.entries.count == 1 ? "y" : "ies")")
        return parts.joined(separator: " · ")
    }
}

struct EntryRow: View {
    @Environment(AppSettings.self) private var settings
    let entry: Entry
    var subtitle: String?

    var body: some View {
        HStack(spacing: 12) {
            NodeIcon(entry: entry)
            VStack(alignment: .leading, spacing: 2) {
                Text(entry.displayTitle)
                    .strikethrough(entry.isExpired)
                    .lineLimit(1)
                if settings.showUsernames && !entry.username.isEmpty {
                    Text(entry.username).font(.caption).foregroundStyle(.secondary).lineLimit(1)
                }
                if let subtitle, !subtitle.isEmpty {
                    Label(subtitle, systemImage: "folder").font(.caption2).foregroundStyle(.secondary).lineLimit(1)
                }
            }
            Spacer()
            if entry.otp != nil && settings.showOTPToken {
                Image(systemName: "clock.badge.checkmark").foregroundStyle(.secondary)
            }
            if !entry.attachments.isEmpty {
                Image(systemName: "paperclip").foregroundStyle(.secondary)
            }
        }
    }
}

/// Database-wide search results, showing each entry's group path.
struct SearchResultsList: View {
    @Environment(DatabaseSession.self) private var session
    @Environment(AppSettings.self) private var settings
    let query: String

    var body: some View {
        let sorter = NodeSorter(key: settings.sortKey, ascending: settings.sortAscending, groupsFirst: false,
                                recycleBinID: nil)
        let results = sorter.sortedEntries(session.search(query))
        List(results) { entry in
            NavigationLink(value: Route.entry(entry.id)) {
                EntryRow(entry: entry, subtitle: session.path(of: entry.id))
            }
        }
        .overlay {
            if results.isEmpty { ContentUnavailableView.search(text: query) }
        }
    }
}
