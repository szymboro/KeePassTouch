import SwiftUI

@main
struct KeePassTouchApp: App {
    @State private var model = AppModel()
    @Environment(\.scenePhase) private var scenePhase

    var body: some Scene {
        WindowGroup {
            RootView()
                .environment(model)
                .environment(model.settings)
                .preferredColorScheme(model.settings.appearance.colorScheme)
                .tint(.brandAccent)
                .overlay {
                    if model.settings.privacyScreen && scenePhase != .active {
                        PrivacyOverlay()
                    }
                }
                .onOpenURL { url in model.handleOpenURL(url) }
                .onChange(of: scenePhase) { _, phase in model.scenePhaseChanged(to: phase) }
        }
    }
}

struct RootView: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        Group {
            if let session = model.session {
                DatabaseRootView()
                    .environment(session)
                    .id(ObjectIdentifier(session))
                    .sheet(item: Binding(get: { session.readOnly ? nil : model.pendingOTP },
                                         set: { model.pendingOTP = $0 })) { pending in
                        SaveOTPView(pending: pending).environment(session)
                    }
            } else {
                HomeView()
            }
        }
        .alert("KeePassTouch", isPresented: Binding(get: { model.alertMessage != nil },
                                                set: { if !$0 { model.alertMessage = nil } })) {
            Button("OK", role: .cancel) {}
        } message: {
            Text(model.alertMessage ?? "")
        }
    }
}

/// Covers the UI in the app switcher.
struct PrivacyOverlay: View {
    var body: some View {
        ZStack {
            Rectangle().fill(.ultraThickMaterial)
            VStack(spacing: 12) {
                Image(systemName: "lock.shield.fill")
                    .font(.system(size: 64))
                    .foregroundStyle(Color.brandAccent)
                Text("KeePassTouch").font(.title2.bold())
            }
        }
        .ignoresSafeArea()
    }
}

