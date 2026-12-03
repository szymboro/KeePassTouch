import SwiftUI
import KeePassCore

/// Create / edit a group (name, notes, icon, expiry).
struct GroupEditView: View {
    @Environment(DatabaseSession.self) private var session
    @Environment(\.dismiss) private var dismiss
    let groupID: UUID?
    let parentID: UUID?

    @State private var draft = DBGroup(name: "")
    @State private var loaded = false
    @State private var showIconPicker = false
    @State private var errorMessage: String?

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    HStack(spacing: 12) {
                        Button { showIconPicker = true } label: {
                            NodeIcon(iconID: draft.iconID, customIconID: draft.customIconID, size: 36, tint: .brandAccent)
                                .padding(6)
                                .background(Color(.secondarySystemBackground), in: RoundedRectangle(cornerRadius: 8))
                        }
                        .buttonStyle(.plain)
                        .accessibilityLabel("Change icon")
                        TextField("Name", text: $draft.name).font(.title3)
                    }
                }
                Section("Notes") {
                    TextField("Notes", text: $draft.notes, axis: .vertical).lineLimit(3...10)
                }
                Section {
                    Toggle("Expires", isOn: $draft.times.expires)
                    if draft.times.expires {
                        DatePicker("Expiry date", selection: $draft.times.expiryTime)
                    }
                }
                if let errorMessage {
                    Section { Text(errorMessage).foregroundStyle(.red) }
                }
            }
            .navigationTitle(groupID == nil ? "New group" : "Edit group")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Save", action: save)
                        .bold()
                        .disabled(draft.name.trimmingCharacters(in: .whitespaces).isEmpty)
                }
            }
            .sheet(isPresented: $showIconPicker) {
                IconPickerView(iconID: $draft.iconID, customIconID: $draft.customIconID)
            }
            .onAppear {
                guard !loaded else { return }
                loaded = true
                if let groupID, let existing = session.group(groupID) {
                    draft = existing
                } else {
                    var group = DBGroup(name: "")
                    group.iconID = IconTable.folderID
                    group.times = .now()
                    group.times.expiryTime = Calendar.current.date(byAdding: .year, value: 1, to: Date()) ?? Date()
                    draft = group
                }
            }
        }
    }

    private func save() {
        var group = draft
        group.name = group.name.trimmingCharacters(in: .whitespaces)
        group.times.lastModification = Date()
        do {
            if groupID == nil {
                guard let parentID else { return }
                try session.mutate { try $0.addGroup(group, to: parentID) }
            } else {
                try session.mutate { try $0.updateGroup(group) }
            }
            dismiss()
        } catch {
            errorMessage = Format.message(for: error)
        }
    }
}

/// Destination picker for moving an entry or group (tree of groups).
struct MoveNodeView: View {
    @Environment(DatabaseSession.self) private var session
    @Environment(\.dismiss) private var dismiss
    let nodeID: UUID
    @State private var errorMessage: String?

    var body: some View {
        NavigationStack {
            let isGroup = session.group(nodeID) != nil
            let currentParent = session.parentID(of: nodeID)
            List {
                if let errorMessage {
                    Text(errorMessage).foregroundStyle(.red)
                }
                ForEach(session.flattenedGroups(excluding: isGroup ? nodeID : nil), id: \.group.id) { item in
                    Button {
                        move(to: item.group.id)
                    } label: {
                        HStack(spacing: 10) {
                            NodeIcon(group: item.group, size: 22)
                            Text(item.depth == 0 ? session.displayName : item.group.name)
                                .foregroundStyle(.primary)
                            Spacer()
                            if item.group.id == currentParent {
                                Image(systemName: "checkmark").foregroundStyle(Color.brandAccent)
                            }
                        }
                        .padding(.leading, CGFloat(item.depth) * 18)
                    }
                    .disabled(item.group.id == currentParent)
                }
            }
            .navigationTitle("Move to")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } }
            }
        }
    }

    private func move(to parentID: UUID) {
        do {
            try session.mutate { try $0.move(nodeID: nodeID, to: parentID) }
            dismiss()
        } catch {
            errorMessage = Format.message(for: error)
        }
    }
}
