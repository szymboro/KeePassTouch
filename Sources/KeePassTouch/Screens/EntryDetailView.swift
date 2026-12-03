import SwiftUI
import KeePassCore

/// Entry view (KeePassDX EntryActivity).
struct EntryDetailView: View {
    @Environment(DatabaseSession.self) private var session
    @Environment(\.dismiss) private var dismiss
    let entryID: UUID

    @State private var sheet: BrowserSheet?
    @State private var toast: String?
    @State private var confirmDelete = false
    @State private var errorMessage: String?

    var body: some View {
        Group {
            if let entry = session.entry(entryID) {
                EntryContent(entry: entry, showHistory: true, toast: $toast)
                    .navigationTitle(entry.displayTitle)
                    .navigationBarTitleDisplayMode(.inline)
                    .toolbar {
                        if !session.readOnly {
                            ToolbarItemGroup(placement: .primaryAction) {
                                Button("Edit") { sheet = .editEntry(entryID) }
                                Menu {
                                    Button { sheet = .move(entryID) } label: { Label("Move", systemImage: "folder") }
                                    Button(role: .destructive) { requestDelete() } label: {
                                        Label("Delete", systemImage: "trash")
                                    }
                                } label: {
                                    Image(systemName: "ellipsis.circle")
                                }
                            }
                        }
                    }
            } else {
                ContentUnavailableView("Entry not found", systemImage: "key.slash")
            }
        }
        .toast($toast)
        .sheet(item: $sheet) { $0.view }
        .confirmationDialog("Permanently delete this entry?", isPresented: $confirmDelete, titleVisibility: .visible) {
            Button("Delete", role: .destructive) { delete() }
        }
        .alert("Error", isPresented: Binding(get: { errorMessage != nil }, set: { if !$0 { errorMessage = nil } })) {
            Button("OK", role: .cancel) {}
        } message: {
            Text(errorMessage ?? "")
        }
    }

    private func requestDelete() {
        if session.meta.recycleBinEnabled && !session.isInRecycleBin(entryID) {
            delete()
        } else {
            confirmDelete = true
        }
    }

    private func delete() {
        do {
            try session.mutate { try $0.delete(nodeID: entryID) }
            dismiss()
        } catch {
            errorMessage = Format.message(for: error)
        }
    }
}

/// Read-only view of a past version, with "Restore".
struct HistoryEntryView: View {
    @Environment(DatabaseSession.self) private var session
    @Environment(\.dismiss) private var dismiss
    let entryID: UUID
    let index: Int
    @State private var toast: String?
    @State private var errorMessage: String?
    @State private var confirmRestore = false

    var body: some View {
        Group {
            if let current = session.entry(entryID), current.history.indices.contains(index) {
                let past = current.history[index]
                EntryContent(entry: past, showHistory: false, toast: $toast)
                    .navigationTitle("History")
                    .navigationBarTitleDisplayMode(.inline)
                    .toolbar {
                        if !session.readOnly {
                            Button("Restore") { confirmRestore = true }
                        }
                    }
                    .confirmationDialog("Restore this version?", isPresented: $confirmRestore, titleVisibility: .visible) {
                        Button("Restore") { restore(past, into: current) }
                    } message: {
                        Text("The current version will be kept in the history.")
                    }
            } else {
                ContentUnavailableView("Version not found", systemImage: "clock.badge.xmark")
            }
        }
        .toast($toast)
        .alert("Error", isPresented: Binding(get: { errorMessage != nil }, set: { if !$0 { errorMessage = nil } })) {
            Button("OK", role: .cancel) {}
        } message: {
            Text(errorMessage ?? "")
        }
    }

    private func restore(_ past: Entry, into current: Entry) {
        var restored = past
        restored.id = current.id
        restored.history = current.history
        restored.times.lastModification = Date()
        do {
            try session.mutate { try $0.updateEntry(restored) }
            dismiss()
        } catch {
            errorMessage = Format.message(for: error)
        }
    }
}

/// The body of an entry, shared by the live and history views.
struct EntryContent: View {
    @Environment(DatabaseSession.self) private var session
    @Environment(AppSettings.self) private var settings
    @Environment(\.openURL) private var openURL
    let entry: Entry
    let showHistory: Bool
    @Binding var toast: String?

    var body: some View {
        List {
            Section {
                HStack(spacing: 14) {
                    NodeIcon(entry: entry, size: 44)
                    VStack(alignment: .leading, spacing: 4) {
                        Text(entry.displayTitle).font(.title3.bold())
                        let path = session.path(of: entry.id)
                        if !path.isEmpty {
                            Label(path, systemImage: "folder").font(.caption).foregroundStyle(.secondary)
                        }
                    }
                }
                if entry.isExpired {
                    Label("Expired on \(Format.date(entry.times.expiryTime))", systemImage: "exclamationmark.triangle.fill")
                        .foregroundStyle(.red)
                }
            }

            Section {
                if !entry.username.isEmpty {
                    FieldRow(label: "Username", value: entry.username, onCopied: copied)
                }
                if !entry.password.isEmpty {
                    FieldRow(label: "Password", value: entry.password, isProtected: true, onCopied: copied)
                }
                if !entry.url.isEmpty {
                    HStack {
                        FieldRow(label: "URL", value: entry.url, onCopied: copied)
                        if let url = Self.openableURL(entry.url) {
                            Button { openURL(url) } label: { Image(systemName: "arrow.up.right.square") }
                                .buttonStyle(.borderless)
                                .accessibilityLabel("Open URL")
                        }
                    }
                }
                if let otp = entry.otp {
                    TOTPView(config: otp) { code in
                        Clipboard.copy(code, timeout: settings.clipboardTimeout)
                        copied("OTP")
                    }
                }
            }

            if !entry.notes.isEmpty {
                Section("Notes") {
                    Text(entry.notes).textSelection(.enabled)
                }
            }

            if let passkey = entry.passkey {
                Section("Passkey") {
                    LabeledContent("Website", value: passkey.relyingParty)
                    LabeledContent("Account", value: passkey.username)
                }
            }

            let customKeys = entry.customFieldKeys.filter { !Self.structuredFieldKeys.contains($0) }
            if !customKeys.isEmpty {
                Section("Custom fields") {
                    ForEach(customKeys, id: \.self) { key in
                        let field = entry.fields[key] ?? ProtectedString(value: "", isProtected: false)
                        FieldRow(label: key, value: field.value, isProtected: field.isProtected, onCopied: copied)
                    }
                }
            }

            if !entry.attachments.isEmpty {
                Section("Attachments") {
                    ForEach(Array(entry.attachments.enumerated()), id: \.offset) { _, attachment in
                        AttachmentRow(attachment: attachment)
                    }
                }
            }

            if !entry.tags.isEmpty {
                Section("Tags") {
                    TagList(tags: entry.tags)
                }
            }

            Section("Details") {
                LabeledContent("Created", value: Format.date(entry.times.creation))
                LabeledContent("Modified", value: Format.date(entry.times.lastModification))
                LabeledContent("Accessed", value: Format.date(entry.times.lastAccess))
                if entry.times.expires {
                    LabeledContent("Expires", value: Format.date(entry.times.expiryTime))
                }
                LabeledContent("UUID") {
                    Text(entry.id.uuidString).font(.caption2.monospaced()).textSelection(.enabled)
                }
            }

            if showHistory && !entry.history.isEmpty {
                Section("History") {
                    ForEach(Array(entry.history.enumerated()).reversed(), id: \.offset) { index, past in
                        NavigationLink(value: Route.history(entryID: entry.id, index: index)) {
                            VStack(alignment: .leading) {
                                Text(past.displayTitle)
                                Text(Format.date(past.times.lastModification))
                                    .font(.caption).foregroundStyle(.secondary)
                            }
                        }
                    }
                }
            }
        }
    }

    /// KeePassXC TOTP storage fields are represented by the OTP row.
    static let hiddenFieldKeys: Set<String> = ["otp", "TimeOtp-Secret", "TimeOtp-Secret-Hex", "TimeOtp-Secret-Base32",
                                               "TimeOtp-Secret-Base64", "TimeOtp-Length", "TimeOtp-Period",
                                               "TimeOtp-Algorithm", "HmacOtp-Secret", "HmacOtp-Secret-Hex",
                                               "HmacOtp-Secret-Base32", "HmacOtp-Secret-Base64", "HmacOtp-Counter",
                                               "TOTP Seed", "TOTP Settings"]
    /// Fields shown by dedicated rows instead of "Custom fields", and kept intact by the editor:
    /// the OTP fields and the passkey (KPEX_PASSKEY_*). Removing OTP only clears `hiddenFieldKeys`.
    static let structuredFieldKeys: Set<String> = hiddenFieldKeys.union(Passkey.fieldKeys)

    static func openableURL(_ string: String) -> URL? {
        let trimmed = string.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, !trimmed.contains(" ") else { return nil }
        if trimmed.contains("://") || trimmed.hasPrefix("mailto:") || trimmed.hasPrefix("tel:") {
            return URL(string: trimmed)
        }
        return URL(string: "https://" + trimmed)
    }

    private func copied(_ label: String) {
        toast = "\(label) copied"
    }
}

struct AttachmentRow: View {
    let attachment: Attachment

    var body: some View {
        HStack(spacing: 12) {
            if let image = UIImage(data: attachment.data) {
                Image(uiImage: image)
                    .resizable()
                    .scaledToFill()
                    .frame(width: 40, height: 40)
                    .clipShape(RoundedRectangle(cornerRadius: 6))
            } else {
                Image(systemName: "doc").font(.title2).frame(width: 40, height: 40)
            }
            VStack(alignment: .leading) {
                Text(attachment.name).lineLimit(1)
                Text(Format.bytes(attachment.data.count)).font(.caption).foregroundStyle(.secondary)
            }
            Spacer()
            ShareLink(item: AttachmentFile(name: attachment.name, data: attachment.data),
                      preview: SharePreview(attachment.name)) {
                Image(systemName: "square.and.arrow.up")
            }
            .buttonStyle(.borderless)
        }
    }
}

struct TagList: View {
    let tags: [String]

    var body: some View {
        ScrollView(.horizontal, showsIndicators: false) {
            HStack {
                ForEach(tags, id: \.self) { tag in
                    Text(tag)
                        .font(.caption)
                        .padding(.horizontal, 10)
                        .padding(.vertical, 4)
                        .background(Color.brandAccent.opacity(0.15), in: Capsule())
                }
            }
        }
    }
}
