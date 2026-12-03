import SwiftUI
import UIKit

// KeePassTouch palette "Amber on Graphite". Keep in sync with Sources/KeePassTouchAutoFill/Brand.swift.
// Orange is reserved for the brand: semantic states use red (bad), yellow (fair), green/mint (good).
extension UIColor {
    /// Accent: #A65605 in light mode (5.3:1 on white), #F2A93B in dark mode (8.5:1 on #1C1C1E).
    static let brandAccent = UIColor { traits in
        traits.userInterfaceStyle == .dark
            ? UIColor(red: 0xF2 / 255, green: 0xA9 / 255, blue: 0x3B / 255, alpha: 1)
            : UIColor(red: 0xA6 / 255, green: 0x56 / 255, blue: 0x05 / 255, alpha: 1)
    }
}

extension Color {
    static let brandAccent = Color(uiColor: .brandAccent)
    /// Graphite used behind the app icon's key (#33373E → #131518).
    static let brandGraphite = Color(red: 0x23 / 255, green: 0x26 / 255, blue: 0x2B / 255)
}
