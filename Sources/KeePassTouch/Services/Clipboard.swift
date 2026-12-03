import UIKit
import UniformTypeIdentifiers

@MainActor
enum Clipboard {
    /// Copies text to the general pasteboard, local-only, expiring after `timeout` seconds (-1 = never).
    static func copy(_ text: String, timeout: Int) {
        var options: [UIPasteboard.OptionsKey: Any] = [.localOnly: true]
        if timeout > 0 {
            options[.expirationDate] = Date().addingTimeInterval(TimeInterval(timeout))
        }
        UIPasteboard.general.setItems([[UTType.plainText.identifier: text]], options: options)
    }
}
