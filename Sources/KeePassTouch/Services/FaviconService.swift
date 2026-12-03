import Foundation
import UIKit
import ImageIO
import KeePassCore
import KeePassSync

/// "Download icon from website" (KeePassXC "Download favicon"): finds the site's icon with
/// `FaviconFetcher` (direct first, optional fallback service), validates and normalises it to a PNG.
enum FaviconService {
    static let maxEdge = 128
    static let minEdge = 16
    static let timeout: TimeInterval = 10

    /// True when the master network switch allows downloads.
    @MainActor static var isAvailable: Bool { SyncSettings.shared.networkAccessAllowed }

    /// Downloads the icon for `entryURL` and returns PNG data (max 128×128).
    @MainActor static func downloadIcon(for entryURL: String) async throws -> Data {
        guard SyncSettings.shared.networkAccessAllowed else { throw FaviconError.networkDisabled }
        let fetcher = FaviconFetcher(timeout: timeout, fallback: SyncSettings.shared.faviconFallback)
        return try await fetcher.fetch(entryURL: entryURL) { normalizedPNG(from: $0) }
    }

    /// Host name used as the KDBX 4.1 custom icon name.
    static func iconName(for entryURL: String) -> String? { FaviconLocator.host(fromEntryURL: entryURL) }

    /// Decodes any ImageIO format (PNG, JPEG, GIF, ICO with several sizes, WebP...), picks the largest frame,
    /// rejects tiny or blank images and re-encodes as PNG scaled down to `maxEdge`.
    static func normalizedPNG(from data: Data) -> Data? {
        guard let source = CGImageSourceCreateWithData(data as CFData, nil) else { return nil }
        var best: CGImage?
        for index in 0..<CGImageSourceGetCount(source) {
            guard let image = CGImageSourceCreateImageAtIndex(source, index, nil) else { continue }
            if best.map({ image.width * image.height > $0.width * $0.height }) ?? true { best = image }
        }
        guard let image = best, min(image.width, image.height) >= minEdge, !isBlank(image) else { return nil }
        let longest = max(image.width, image.height)
        let scale = min(1, CGFloat(maxEdge) / CGFloat(longest))
        let size = CGSize(width: max(1, (CGFloat(image.width) * scale).rounded()),
                          height: max(1, (CGFloat(image.height) * scale).rounded()))
        let format = UIGraphicsImageRendererFormat()
        format.scale = 1
        format.opaque = false
        let renderer = UIGraphicsImageRenderer(size: size, format: format)
        return renderer.pngData { context in
            context.cgContext.interpolationQuality = .high
            UIImage(cgImage: image).draw(in: CGRect(origin: .zero, size: size))
        }
    }

    /// Fully transparent or a single flat colour (placeholder "no icon" images some servers return).
    static func isBlank(_ image: CGImage) -> Bool {
        let side = 16
        var pixels = [UInt8](repeating: 0, count: side * side * 4)
        let drawn: Bool = pixels.withUnsafeMutableBytes { buffer in
            guard let context = CGContext(data: buffer.baseAddress, width: side, height: side, bitsPerComponent: 8,
                                          bytesPerRow: side * 4, space: CGColorSpaceCreateDeviceRGB(),
                                          bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue) else { return false }
            context.draw(image, in: CGRect(x: 0, y: 0, width: side, height: side))
            return true
        }
        guard drawn else { return true }
        var minValue = [UInt8](repeating: 255, count: 4), maxValue = [UInt8](repeating: 0, count: 4)
        for i in stride(from: 0, to: pixels.count, by: 4) {
            for c in 0..<4 {
                minValue[c] = min(minValue[c], pixels[i + c])
                maxValue[c] = max(maxValue[c], pixels[i + c])
            }
        }
        if maxValue[3] < 8 { return true }   // invisible
        return (0..<4).allSatisfy { Int(maxValue[$0]) - Int(minValue[$0]) < 6 }
    }
}
