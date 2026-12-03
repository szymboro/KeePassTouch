import SwiftUI
import UniformTypeIdentifiers
import PhotosUI
import KeePassCore
import KeePassSync

private struct CustomFieldDraft: Identifiable {
    let id = UUID()
    var key: String
    var value: String
    var isProtected: Bool
}

/// A downloaded website icon, added to the database's custom icons only when the entry is saved.
private struct PendingIcon {
    let id: UUID
    let png: Data
    let name: String?
    let image: UIImage?
}

/// Create / edit an entry (KeePassDX EntryEditActivity).
struct EntryEditView: View {
    @Environment(DatabaseSession.self) private var session
    @Environment(\.dismiss) private var dismiss
    let entryID: UUID?
    let parentID: UUID?

    @State private var draft = Entry()
    @State private var customFields: [CustomFieldDraft] = []
    @State private var tagsText = ""
    @State private var loaded = false
    @State private var showIconPicker = false
    @State private var showGenerator = false
    @State private var showOTPSetup = false
    @State private var showAttachmentImporter = false
    @State private var errorMessage: String?
    @State private var pendingIcon: PendingIcon?
    @State private var iconTask: Task<Void, Never>?
    @State private var iconMessage: String?

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    HStack(spacing: 12) {
                        Button { showIconPicker = true } label: {
                            headerIcon
                                .padding(6)
                                .background(Color(.secondarySystemBackground), in: RoundedRectangle(cornerRadius: 8))
                        }
                        .buttonStyle(.plain)
                        .accessibilityLabel("Change icon")
                        TextField("Title", text: $draft.title)
                            .font(.title3)
                    }
                    Button(action: downloadIcon) {
                        HStack {
                            Label("Download icon from website", systemImage: "arrow.down.circle")
                            Spacer()
                            if iconTask != nil { ProgressView() }
                        }
                    }
                    .disabled(!canDownloadIcon || iconTask != nil)
                } footer: {
                    if let iconFooter { Text(iconFooter) }
                }

                Section {
                    TextField("Username", text: $draft.username)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .textContentType(.username)
                    HStack {
                        SecureInputField(title: "Password", text: $draft.password, revealed: draft.password.isEmpty)
                        Button { showGenerator = true } label: { Image(systemName: "dice") }
                            .buttonStyle(.borderless)
                            .accessibilityLabel("Generate password")
                    }
                    if !draft.password.isEmpty { StrengthMeter(password: draft.password) }
                    TextField("URL", text: $draft.url)
                        .keyboardType(.URL)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                }

                Section("Notes") {
                    TextField("Notes", text: $draft.notes, axis: .vertical)
                        .lineLimit(3...12)
                }

                Section {
                    if let otp = draft.otp {
                        LabeledContent(otp.kind == .hotp ? "HOTP" : "TOTP",
                                       value: "\(otp.digits) digits · \(otp.kind == .hotp ? "counter \(otp.counter)" : "\(otp.period) s") · \(otp.algorithm.rawValue)")
                        Button("Change OTP") { showOTPSetup = true }
                        Button("Remove OTP", role: .destructive) { removeOTP() }
                    } else {
                        Button { showOTPSetup = true } label: { Label("Set up OTP", systemImage: "clock.badge.checkmark") }
                    }
                } header: {
                    Text("One-time password")
                }

                if let passkey = draft.passkey {
                    Section {
                        LabeledContent("Website", value: passkey.relyingParty)
                        LabeledContent("Account", value: passkey.username)
                        Button("Remove passkey", role: .destructive) { draft.setPasskey(nil) }
                    } header: {
                        Text("Passkey")
                    } footer: {
                        Text("Passkeys are created when a website offers one and you choose KeePassTouch.")
                    }
                }

                Section {
                    ForEach($customFields) { $field in
                        VStack(alignment: .leading, spacing: 6) {
                            TextField("Field name", text: $field.key)
                                .font(.caption.weight(.semibold))
                                .autocorrectionDisabled()
                            if field.isProtected {
                                SecureInputField(title: "Value", text: $field.value)
                            } else {
                                TextField("Value", text: $field.value, axis: .vertical)
                            }
                            Toggle("Protected", isOn: $field.isProtected).font(.caption)
                        }
                    }
                    .onDelete { customFields.remove(atOffsets: $0) }
                    Button {
                        customFields.append(CustomFieldDraft(key: "", value: "", isProtected: false))
                    } label: {
                        Label("Add field", systemImage: "plus.circle")
                    }
                } header: {
                    Text("Custom fields")
                }

                Section {
                    ForEach(Array(draft.attachments.enumerated()), id: \.offset) { _, attachment in
                        HStack {
                            Image(systemName: "paperclip")
                            Text(attachment.name).lineLimit(1)
                            Spacer()
                            Text(Format.bytes(attachment.data.count)).font(.caption).foregroundStyle(.secondary)
                        }
                    }
                    .onDelete { draft.attachments.remove(atOffsets: $0) }
                    Button { showAttachmentImporter = true } label: {
                        Label("Add attachment", systemImage: "paperclip.badge.ellipsis")
                    }
                } header: {
                    Text("Attachments")
                }

                Section {
                    TextField("Tags (comma separated)", text: $tagsText)
                        .textInputAutocapitalization(.never)
                    Toggle("Expires", isOn: $draft.times.expires)
                    if draft.times.expires {
                        DatePicker("Expiry date", selection: $draft.times.expiryTime)
                    }
                }

                if let errorMessage {
                    Section { Text(errorMessage).foregroundStyle(.red) }
                }
            }
            .navigationTitle(entryID == nil ? "New entry" : "Edit entry")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } }
                ToolbarItem(placement: .confirmationAction) { Button("Save", action: save).bold() }
            }
            .sheet(isPresented: $showIconPicker) {
                IconPickerView(iconID: $draft.iconID, customIconID: $draft.customIconID)
            }
            .sheet(isPresented: $showGenerator) {
                NavigationStack { PasswordGeneratorView { draft.password = $0 } }
            }
            .sheet(isPresented: $showOTPSetup) {
                OTPSetupView(title: draft.title, account: draft.username) { uri in setOTP(uri) }
            }
            .fileImporter(isPresented: $showAttachmentImporter, allowedContentTypes: [.item],
                          allowsMultipleSelection: true) { result in
                addAttachments(result)
            }
            .onAppear(perform: load)
            .onDisappear { iconTask?.cancel() }
            .interactiveDismissDisabled()
        }
    }

    /// Entry icon, including a downloaded icon that is not in the database yet.
    @ViewBuilder private var headerIcon: some View {
        if let pendingIcon, pendingIcon.id == draft.customIconID, let image = pendingIcon.image {
            Image(uiImage: image)
                .resizable()
                .interpolation(.high)
                .scaledToFit()
                .frame(width: 36, height: 36)
        } else {
            NodeIcon(iconID: draft.iconID, customIconID: draft.customIconID, size: 36)
        }
    }

    private var hasWebsite: Bool { FaviconLocator.host(fromEntryURL: draft.url) != nil }
    private var canDownloadIcon: Bool { FaviconService.isAvailable && hasWebsite && !session.readOnly }

    private var iconFooter: String? {
        if !FaviconService.isAvailable {
            return "Network access is off. Turn it on in Settings › Network & Sync to download website icons."
        }
        if !hasWebsite { return draft.url.isEmpty ? nil : "The URL doesn't contain a website address." }
        return iconMessage
    }

    private func downloadIcon() {
        let url = draft.url
        iconMessage = nil
        iconTask = Task {
            defer { iconTask = nil }
            do {
                let png = try await FaviconService.downloadIcon(for: url)
                if let existing = session.meta.customIcons.first(where: { $0.value == png })?.key {
                    draft.customIconID = existing
                } else {
                    let icon = PendingIcon(id: UUID(), png: png, name: FaviconService.iconName(for: url),
                                           image: UIImage(data: png))
                    pendingIcon = icon
                    draft.customIconID = icon.id
                }
                iconMessage = "Icon downloaded. It is added to the database when you save the entry."
            } catch is CancellationError {
            } catch {
                if (error as? URLError)?.code == .cancelled { return }
                iconMessage = (error as? LocalizedError)?.errorDescription ?? "No icon found for this website."
            }
        }
    }

    private func load() {
        guard !loaded else { return }
        loaded = true
        if let entryID, let existing = session.entry(entryID) {
            draft = existing
        } else {
            var entry = Entry()
            entry.iconID = IconTable.keyID
            entry.username = session.meta.defaultUserName
            entry.times = .now()
            entry.times.expiryTime = Calendar.current.date(byAdding: .year, value: 1, to: Date()) ?? Date()
            draft = entry
        }
        customFields = draft.customFieldKeys
            .filter { !EntryContent.structuredFieldKeys.contains($0) }
            .map { key in
                let field = draft.fields[key] ?? ProtectedString(value: "", isProtected: false)
                return CustomFieldDraft(key: key, value: field.value, isProtected: field.isProtected)
            }
        tagsText = draft.tags.joined(separator: ", ")
    }

    private func setOTP(_ uri: String) {
        removeOTP()
        draft.fields["otp"] = ProtectedString(value: uri, isProtected: true)
    }

    private func removeOTP() {
        for key in EntryContent.hiddenFieldKeys { draft.fields.removeValue(forKey: key) }
    }

    private func addAttachments(_ result: Result<[URL], Error>) {
        switch result {
        case .success(let urls):
            for url in urls {
                do {
                    draft.attachments.append(Attachment(name: url.lastPathComponent, data: try FileAccess.read(url)))
                } catch {
                    errorMessage = Format.message(for: error)
                }
            }
        case .failure(let error):
            errorMessage = error.localizedDescription
        }
    }

    private func save() {
        // Validate custom field names.
        var seen = Set<String>()
        for field in customFields {
            let key = field.key.trimmingCharacters(in: .whitespaces)
            if key.isEmpty { errorMessage = "Custom fields need a name."; return }
            if Entry.standardKeys.contains(key) || EntryContent.structuredFieldKeys.contains(key) {
                errorMessage = "“\(key)” is a reserved field name."
                return
            }
            if !seen.insert(key).inserted { errorMessage = "Duplicate field name “\(key)”."; return }
        }

        var entry = draft
        for key in entry.customFieldKeys where !EntryContent.structuredFieldKeys.contains(key) {
            entry.fields.removeValue(forKey: key)
        }
        for field in customFields {
            entry.fields[field.key.trimmingCharacters(in: .whitespaces)] =
                ProtectedString(value: field.value, isProtected: field.isProtected)
        }
        entry.tags = tagsText.split(whereSeparator: { $0 == "," || $0 == ";" })
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty }
        let now = Date()
        entry.times.lastModification = now
        entry.times.lastAccess = now

        // A downloaded icon is stored only if the entry still uses it.
        let newIcon = pendingIcon.flatMap { $0.id == entry.customIconID ? $0 : nil }
        func addIcon(_ db: Database) {
            guard let newIcon, db.meta.customIcons[newIcon.id] == nil else { return }
            db.meta.customIcons[newIcon.id] = newIcon.png
            // KDBX 4.1 icon name / modification time (not set on older files to avoid a format upgrade).
            if db.settings.version >= .v4_1 {
                db.meta.customIconInfo[newIcon.id] = CustomIconInfo(name: newIcon.name, lastModification: now)
            }
        }

        do {
            if entryID == nil {
                guard let parentID else { return }
                try session.mutate { db in
                    addIcon(db)
                    try db.addEntry(entry, to: parentID)
                }
            } else if entry != session.entry(entry.id) {
                try session.mutate { db in
                    addIcon(db)
                    try db.updateEntry(entry)
                }
            }
            dismiss()
        } catch {
            errorMessage = Format.message(for: error)
        }
    }
}

/// Paste an otpauth:// URI or enter a secret manually.
struct OTPSetupView: View {
    @Environment(\.dismiss) private var dismiss
    let title: String
    let account: String
    let onSave: (String) -> Void

    @State private var input = ""
    @State private var isHOTP = false
    @State private var digits = 6
    @State private var period = 30
    @State private var counter = 0
    @State private var algorithm: OTPConfig.Algorithm = .sha1
    @State private var errorMessage: String?
    @State private var showScanner = false
    @State private var showCameraDenied = false
    @State private var photoItem: PhotosPickerItem?
    @State private var readingPhoto = false
    @State private var scannedURI: String?

    var body: some View {
        let busy = readingPhoto  // PhotosPicker's label closure is nonisolated
        NavigationStack {
            Form {
                Section {
                    Button(action: scanQRCode) {
                        Label("Scan QR code", systemImage: "qrcode.viewfinder")
                    }
                    PhotosPicker(selection: $photoItem, matching: .images) {
                        HStack {
                            Label("Choose from Photos", systemImage: "photo.on.rectangle")
                            Spacer()
                            if busy { ProgressView() }
                        }
                    }
                    .disabled(readingPhoto)
                } footer: {
                    Text("Scan the QR code the service shows when you turn on two-factor authentication, or pick a screenshot of it.")
                }
                Section {
                    TextField("otpauth:// URI or Base32 secret", text: $input, axis: .vertical)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .font(.body.monospaced())
                    Button {
                        if let pasted = UIPasteboard.general.string { input = pasted }
                    } label: {
                        Label("Paste", systemImage: "doc.on.clipboard")
                    }
                } footer: {
                    Text("Paste the otpauth:// link from the service's QR code, or type the secret key.")
                }
                if !input.lowercased().hasPrefix("otpauth://") {
                    Section("Parameters") {
                        Picker("Type", selection: $isHOTP) {
                            Text("TOTP").tag(false)
                            Text("HOTP").tag(true)
                        }
                        .pickerStyle(.segmented)
                        Stepper("Digits: \(digits)", value: $digits, in: 6...10)
                        if isHOTP {
                            Stepper("Counter: \(counter)", value: $counter, in: 0...Int(Int32.max))
                        } else {
                            Stepper("Period: \(period) s", value: $period, in: 1...900)
                        }
                        Picker("Algorithm", selection: $algorithm) {
                            Text("SHA-1").tag(OTPConfig.Algorithm.sha1)
                            Text("SHA-256").tag(OTPConfig.Algorithm.sha256)
                            Text("SHA-512").tag(OTPConfig.Algorithm.sha512)
                        }
                    }
                }
                if let errorMessage {
                    Section { Text(errorMessage).foregroundStyle(.red) }
                }
            }
            .navigationTitle("OTP")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } }
                ToolbarItem(placement: .confirmationAction) { Button("Save", action: save) }
            }
            .fullScreenCover(isPresented: $showScanner, onDismiss: {
                if let uri = scannedURI {
                    scannedURI = nil
                    accept(uri)
                }
            }) {
                QRScannerSheet { code in
                    let payload = OTPQRPayload(scanned: code)
                    if case .otp(let uri, _) = payload {
                        scannedURI = uri
                        showScanner = false
                        return nil
                    }
                    return payload.errorMessage
                }
            }
            .alert("Camera access is off", isPresented: $showCameraDenied) {
                Button("Open Settings") {
                    if let url = URL(string: UIApplication.openSettingsURLString) { UIApplication.shared.open(url) }
                }
                Button("Cancel", role: .cancel) {}
            } message: {
                Text("Allow KeePassTouch to use the camera in Settings to scan QR codes, or use “Choose from Photos” with a screenshot.")
            }
            .onChange(of: photoItem) { _, item in
                if let item { readPhoto(item) }
            }
        }
    }

    private func scanQRCode() {
        errorMessage = nil
        Task {
            switch await CameraPermission.request() {
            case .authorized: showScanner = true
            case .denied: showCameraDenied = true
            case .unavailable:
                errorMessage = "This device has no camera. Use “Choose from Photos” with a screenshot of the QR code."
            }
        }
    }

    private func readPhoto(_ item: PhotosPickerItem) {
        errorMessage = nil
        readingPhoto = true
        Task {
            defer {
                readingPhoto = false
                photoItem = nil
            }
            guard let data = try? await item.loadTransferable(type: Data.self) else {
                errorMessage = "The image couldn't be loaded."
                return
            }
            let codes = await Task.detached(priority: .userInitiated) { QRImageReader.codes(in: data) }.value
            guard !codes.isEmpty else {
                errorMessage = "No QR code found in this image."
                return
            }
            let payloads = codes.map { OTPQRPayload(scanned: $0) }
            for payload in payloads {
                if case .otp(let uri, _) = payload { accept(uri); return }
            }
            errorMessage = payloads.first?.errorMessage
        }
    }

    /// A scanned otpauth:// URI: saved exactly like a pasted one.
    private func accept(_ uri: String) {
        input = uri
        save()
    }

    private func save() {
        let trimmed = input.trimmingCharacters(in: .whitespacesAndNewlines)
        let uri: String
        if trimmed.lowercased().hasPrefix("otpauth://") {
            uri = trimmed
        } else {
            let secret = trimmed.replacingOccurrences(of: " ", with: "").uppercased()
            guard !secret.isEmpty else { errorMessage = "Enter a secret."; return }
            var components = URLComponents()
            components.scheme = "otpauth"
            components.host = isHOTP ? "hotp" : "totp"
            let label = [title, account].filter { !$0.isEmpty }.joined(separator: ":")
            components.path = "/" + (label.isEmpty ? "KeePassTouch" : label)
            var items = [URLQueryItem(name: "secret", value: secret),
                         URLQueryItem(name: "digits", value: String(digits)),
                         URLQueryItem(name: "algorithm", value: algorithm.rawValue)]
            if isHOTP {
                items.append(URLQueryItem(name: "counter", value: String(counter)))
            } else {
                items.append(URLQueryItem(name: "period", value: String(period)))
            }
            if !title.isEmpty { items.append(URLQueryItem(name: "issuer", value: title)) }
            components.queryItems = items
            uri = components.url?.absoluteString ?? ""
        }
        guard OTPConfig(uri: uri) != nil else {
            errorMessage = "Invalid OTP data. Check the URI or secret."
            return
        }
        onSave(uri)
        dismiss()
    }
}
