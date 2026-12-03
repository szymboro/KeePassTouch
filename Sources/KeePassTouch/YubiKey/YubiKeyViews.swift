import SwiftUI

/// "YubiKey" form section: toggle, slot picker, connection status and (optionally) "Remember response".
struct YubiKeySection: View {
    @Binding var enabled: Bool
    @Binding var slot: Int
    /// Only on the unlock screen.
    var rememberResponse: Binding<Bool>?
    var title = "YubiKey"

    private var service: YubiKeyService { YubiKeyService.shared }

    var body: some View {
        Section {
            Toggle(isOn: $enabled.animation()) {
                Label(title, systemImage: "key.radiowaves.forward")
            }
            .tint(Color.brandAccent)
            if enabled {
                Picker("Slot", selection: $slot) {
                    Text("Slot 1").tag(1)
                    Text("Slot 2").tag(2)
                }
                .pickerStyle(.segmented)
                LabeledContent("Connection") {
                    if service.usbKeyConnected {
                        Label("USB-C", systemImage: "cable.connector").foregroundStyle(Color.brandAccent)
                    } else {
                        Label("NFC", systemImage: "wave.3.right").foregroundStyle(Color.brandAccent)
                    }
                }
                if let rememberResponse {
                    Toggle("Remember YubiKey response", isOn: rememberResponse)
                        .tint(Color.brandAccent)
                }
            }
        } footer: {
            if enabled {
                VStack(alignment: .leading, spacing: 4) {
                    Text(connectionHint)
                    if rememberResponse?.wrappedValue == true {
                        Text(YubiKeyMessages.rememberTradeOff)
                    }
                }
            } else {
                Text("HMAC-SHA1 challenge-response, compatible with KeePassXC.")
            }
        }
    }

    private var connectionHint: String {
        if service.usbKeyConnected {
            return "USB-C key detected. Touch it if it flashes. If it refuses, unplug it and use NFC."
        }
        if !YubiKeyService.isNFCSupported {
            return "This device can't read NFC. Plug a YubiKey into the USB-C port."
        }
        return "You'll be asked to hold your YubiKey near the top of the iPhone."
    }
}

/// Inline "Waiting for YubiKey" status used inside unlock/create buttons.
struct YubiKeyPromptLabel: View {
    var body: some View {
        if let prompt = YubiKeyService.shared.prompt {
            Label(prompt, systemImage: "hand.tap")
                .font(.footnote)
                .foregroundStyle(Color.brandAccent)
        }
    }
}
