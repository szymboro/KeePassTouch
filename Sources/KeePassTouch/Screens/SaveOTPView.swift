import SwiftUI
import KeePassCore

/// Saves a verification code from an otpauth:// link (iOS "Set up in KeePassTouch") into an existing
/// entry or a new one.
struct SaveOTPView: View {
    let pending: PendingOTP
    @Environment(DatabaseSession.self) private var session
    @Environment(\.dismiss) private var dismiss
    @State private var search = ""
    @State private var replaceTarget: Entry?
    @State private var errorMessage: String?

    private var candidates: [Entry] {
        let bin = session.database.recycleBinGroupID
        var excluded = Set<UUID>()
        if let bin, let group = session.database.group(id: bin) { collect(group, into: &excluded) }
        let all = session.database.allEntries().filter { !excluded.contains($0.id) }
        let query = search.trimmingCharacters(in: .whitespaces)
        let filtered = query.isEmpty ? all : all.filter {
            $0.title.localizedCaseInsensitiveContains(query) || $0.username.localizedCaseInsensitiveContains(query)
                || $0.url.localizedCaseInsensitiveContains(query)
        }
        return filtered.sorted { score($0) != score($1) ? score($0) > score($1)
            : $0.title.localizedCaseInsensitiveCompare($1.title) == .orderedAscending }
    }

    /// Entries that look like the code's service come first.
    private func score(_ entry: Entry) -> Int {
        let issuer = pending.issuer.lowercased()
        var s = 0
        if !issuer.isEmpty {
            if entry.title.lowercased().contains(issuer) { s += 2 }
            if entry.url.lowercased().contains(issuer) { s += 2 }
        }
        if !pending.account.isEmpty, entry.username.caseInsensitiveCompare(pending.account) == .orderedSame { s += 1 }
        return s
    }

    var body: some View {
        NavigationStack {
            List {
                Section {
                    LabeledContent("Service", value: pending.issuer.isEmpty ? "—" : pending.issuer)
                    LabeledContent("Account", value: pending.account.isEmpty ? "—" : pending.account)
                } footer: {
                    Text("Choose the entry this verification code belongs to. KeePassTouch then fills the code in AutoFill.")
                }
                if let errorMessage {
                    Section { Label(errorMessage, systemImage: "exclamationmark.triangle").foregroundStyle(.red) }
                }
                Section {
                    Button { save(into: nil) } label: {
                        Label("New entry", systemImage: "plus.circle")
                    }
                }
                Section("Add to an existing entry") {
                    ForEach(candidates) { entry in
                        Button {
                            if entry.otp != nil { replaceTarget = entry } else { save(into: entry) }
                        } label: {
                            VStack(alignment: .leading, spacing: 2) {
                                HStack {
                                    Text(entry.title.isEmpty ? "(no title)" : entry.title).foregroundStyle(.primary)
                                    if entry.otp != nil {
                                        Image(systemName: "clock.badge.checkmark").foregroundStyle(.secondary)
                                    }
                                }
                                if !entry.username.isEmpty {
                                    Text(entry.username).font(.caption).foregroundStyle(.secondary)
                                }
                            }
                        }
                    }
                }
            }
            .searchable(text: $search)
            .navigationTitle("Save verification code")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } }
            }
            .confirmationDialog("Replace the verification code of \(replaceTarget?.title ?? "this entry")?",
                                isPresented: Binding(get: { replaceTarget != nil }, set: { if !$0 { replaceTarget = nil } }),
                                titleVisibility: .visible) {
                Button("Replace", role: .destructive) { if let target = replaceTarget { save(into: target) } }
            } message: {
                Text("The entry's current code stops working in KeePassTouch. The old one stays in the entry's history.")
            }
        }
    }

    private func save(into target: Entry?) {
        do {
            try session.mutate { db in
                if var entry = target {
                    entry.setOTP(nil)
                    entry.fields["otp"] = ProtectedString(value: pending.uri, isProtected: true)
                    try db.updateEntry(entry)
                } else {
                    var entry = Entry()
                    entry.title = pending.issuer.isEmpty ? "Verification code" : pending.issuer
                    entry.username = pending.account
                    entry.fields["otp"] = ProtectedString(value: pending.uri, isProtected: true)
                    try db.addEntry(entry, to: db.root.id)
                }
            }
            dismiss()
        } catch {
            errorMessage = Format.message(for: error)
        }
    }

    private func collect(_ group: KeePassCore.Group, into set: inout Set<UUID>) {
        group.entries.forEach { set.insert($0.id) }
        group.groups.forEach { collect($0, into: &set) }
    }
}
