import SwiftUI
import SafariServices
import KeePassSync

/// Add / edit a server connection: Nextcloud (Login Flow v2 in the browser, or a manual app password)
/// or a generic WebDAV URL with user name and password.
struct ConnectionEditView: View {
    @Environment(\.dismiss) private var dismiss
    let existing: RemoteConnection?
    var onSave: ((RemoteConnection) -> Void)?

    @State private var kind: RemoteConnection.Kind = .nextcloud
    @State private var name = ""
    @State private var server = ""          // Nextcloud server address
    @State private var webDAVURL = ""       // generic WebDAV root
    @State private var username = ""
    @State private var password = ""
    @State private var allowUntrusted = false

    @State private var loginSession: NextcloudLoginFlow.Session?
    @State private var loginTask: Task<Void, Never>?
    @State private var showBrowser = false
    @State private var working = false
    @State private var testResult: (ok: Bool, message: String)?
    @State private var errorMessage: String?

    init(existing: RemoteConnection? = nil, onSave: ((RemoteConnection) -> Void)? = nil) {
        self.existing = existing
        self.onSave = onSave
    }

    var body: some View {
        Form {
            if existing == nil {
                Section {
                    Picker("Type", selection: $kind) {
                        ForEach(RemoteConnection.Kind.allCases, id: \.self) { Text($0.title).tag($0) }
                    }
                    .pickerStyle(.segmented)
                }
            }

            if kind == .nextcloud {
                Section {
                    TextField("https://cloud.example.com", text: $server)
                        .textContentType(.URL)
                        .keyboardType(.URL)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                    Button {
                        startLoginFlow()
                    } label: {
                        HStack {
                            Label("Log in with browser", systemImage: "safari")
                            Spacer()
                            if loginSession != nil { ProgressView() }
                        }
                    }
                    .disabled(NextcloudLoginFlow.normalizeServerURL(server) == nil || working)
                } header: {
                    Text("Nextcloud server")
                } footer: {
                    Text("Logs in on the Nextcloud website (supports two-factor authentication) and creates an app password for KeePassTouch. You can revoke it in Nextcloud › Settings › Security.")
                }
            } else {
                Section {
                    TextField("https://example.com/webdav/", text: $webDAVURL)
                        .textContentType(.URL)
                        .keyboardType(.URL)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                } header: {
                    Text("WebDAV URL")
                } footer: {
                    Text("Folder URL of your WebDAV server, e.g. https://cloud.example.com/remote.php/dav/files/USER/")
                }
            }

            Section {
                TextField("User name", text: $username)
                    .textContentType(.username)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                SecureField(existing == nil ? (kind == .nextcloud ? "App password" : "Password") : "Password (unchanged)",
                            text: $password)
                    .textContentType(.password)
            } header: {
                Text("Credentials")
            } footer: {
                if kind == .nextcloud {
                    Text("Filled in automatically by \"Log in with browser\". To enter them manually, create an app password in Nextcloud › Settings › Security › Devices & sessions.")
                }
            }

            Section {
                TextField("Name", text: $name, prompt: Text(defaultName))
                Toggle("Allow untrusted certificate", isOn: $allowUntrusted)
            } footer: {
                Text("Allow self-signed certificates only for servers on your own network.")
            }

            Section {
                Button {
                    testConnection()
                } label: {
                    HStack {
                        Text("Test connection")
                        Spacer()
                        if working { ProgressView() }
                    }
                }
                .disabled(!canSave || working)
                if let testResult {
                    Label(testResult.message, systemImage: testResult.ok ? "checkmark.circle.fill" : "xmark.octagon.fill")
                        .foregroundStyle(testResult.ok ? .green : .red)
                        .font(.footnote)
                }
            }

            if let errorMessage {
                Section { Text(errorMessage).foregroundStyle(.red) }
            }
        }
        .navigationTitle(existing == nil ? "Connect to Server" : "Edit Connection")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .confirmationAction) {
                Button("Save", action: save).disabled(!canSave)
            }
        }
        .sheet(isPresented: $showBrowser, onDismiss: browserDismissed) {
            if let url = loginSession?.loginURL {
                SafariView(url: url).ignoresSafeArea()
            }
        }
        .onAppear(perform: load)
        .onDisappear { loginTask?.cancel() }
    }

    // MARK: State

    private var defaultName: String {
        URL(string: resolvedBaseURL ?? "")?.host ?? kind.title
    }

    private var resolvedBaseURL: String? {
        switch kind {
        case .nextcloud:
            guard let serverURL = NextcloudLoginFlow.normalizeServerURL(server), !username.isEmpty else { return nil }
            return NextcloudLoginFlow.webDAVRoot(server: serverURL, loginName: username).absoluteString
        case .webdav:
            let trimmed = webDAVURL.trimmingCharacters(in: .whitespaces)
            guard let url = URL(string: trimmed), let scheme = url.scheme?.lowercased(),
                  scheme == "https" || scheme == "http", url.host != nil else { return nil }
            return trimmed.hasSuffix("/") ? trimmed : trimmed + "/"
        }
    }

    private var canSave: Bool {
        resolvedBaseURL != nil && (existing != nil || !password.isEmpty)
    }

    private func load() {
        guard let existing, name.isEmpty, username.isEmpty else { return }
        kind = existing.kind
        name = existing.name
        username = existing.username
        allowUntrusted = existing.allowUntrustedCertificate
        switch existing.kind {
        case .nextcloud:
            // ".../remote.php/dav/files/<user>/" → server
            if let range = existing.baseURL.range(of: "/remote.php/") {
                server = String(existing.baseURL[..<range.lowerBound])
            } else {
                server = existing.baseURL
            }
        case .webdav:
            webDAVURL = existing.baseURL
        }
    }

    private func buildConnection() -> RemoteConnection? {
        guard let base = resolvedBaseURL else { return nil }
        let trimmedName = name.trimmingCharacters(in: .whitespaces)
        return RemoteConnection(id: existing?.id ?? UUID(), kind: kind,
                                name: trimmedName.isEmpty ? defaultName : trimmedName,
                                baseURL: base, username: username, allowUntrustedCertificate: allowUntrusted)
    }

    private func effectivePassword(for connection: RemoteConnection) -> String? {
        if !password.isEmpty { return password }
        return RemoteConnections.store.password(for: connection.id)
    }

    // MARK: Actions

    private func save() {
        guard let connection = buildConnection() else { return }
        do {
            try RemoteConnections.shared.save(connection, password: password.isEmpty ? nil : password)
            onSave?(connection)
            dismiss()
        } catch {
            errorMessage = Format.message(for: error)
        }
    }

    private func testConnection() {
        guard let connection = buildConnection(), let secret = effectivePassword(for: connection) else { return }
        working = true
        testResult = nil
        Task {
            defer { working = false }
            do {
                let client = try RemoteConnections.shared.client(for: connection, password: secret)
                try await client.testConnection()
                let count = try await client.list(path: "/").count
                testResult = (true, "Connected. \(count) item\(count == 1 ? "" : "s") in the root folder.")
            } catch {
                testResult = (false, Format.message(for: error))
            }
        }
    }

    private func startLoginFlow() {
        guard SyncSettings.shared.networkAccessAllowed else {
            errorMessage = WebDAVError.networkDisabled.localizedDescription
            return
        }
        guard let serverURL = NextcloudLoginFlow.normalizeServerURL(server) else { return }
        errorMessage = nil
        working = true
        loginTask?.cancel()
        loginTask = Task {
            let flow = NextcloudLoginFlow()
            do {
                let session = try await flow.start(server: serverURL, timeout: TimeInterval(SyncSettings.shared.networkTimeout))
                loginSession = session
                working = false
                showBrowser = true
                let credentials = try await flow.waitForCredentials(session)
                server = credentials.server.absoluteString
                username = credentials.loginName
                password = credentials.appPassword
                loginSession = nil
                showBrowser = false
                testResult = (true, "Logged in as \(credentials.loginName). Tap Save.")
            } catch is CancellationError {
                loginSession = nil
            } catch WebDAVError.cancelled {
                loginSession = nil
            } catch {
                working = false
                loginSession = nil
                showBrowser = false
                errorMessage = Format.message(for: error)
            }
        }
    }

    private func browserDismissed() {
        // The user closed the browser: give the poll a few seconds to pick up a just-granted login.
        guard loginSession != nil else { return }
        let task = loginTask
        Task {
            try? await Task.sleep(for: .seconds(5))
            if loginSession != nil {
                task?.cancel()
                loginSession = nil
            }
        }
    }
}

/// In-app browser for the Nextcloud login page.
struct SafariView: UIViewControllerRepresentable {
    let url: URL

    func makeUIViewController(context: Context) -> SFSafariViewController {
        let controller = SFSafariViewController(url: url)
        controller.preferredControlTintColor = UIColor(Color.brandAccent)
        controller.dismissButtonStyle = .close
        return controller
    }

    func updateUIViewController(_ controller: SFSafariViewController, context: Context) {}
}
