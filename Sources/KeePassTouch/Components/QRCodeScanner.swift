import SwiftUI
import UIKit
@preconcurrency import AVFoundation
import Vision
import CoreImage

/// Camera QR scanner (AVFoundation `AVCaptureMetadataOutput`, `.qr`) for setting up two-factor codes.
/// `onCode` returns nil to accept a code (the caller closes the scanner) or an error message, which is
/// shown while scanning continues.
struct QRScannerSheet: View {
    @Environment(\.dismiss) private var dismiss
    let onCode: (String) -> String?

    @State private var message: String?
    @State private var failed: String?

    var body: some View {
        NavigationStack {
            ZStack {
                Color.black.ignoresSafeArea()
                if let failed {
                    ContentUnavailableView("Camera unavailable", systemImage: "camera.badge.ellipsis",
                                           description: Text(failed))
                        .foregroundStyle(.white)
                } else {
                    QRCameraView(onCode: { code in
                        if let error = onCode(code) {
                            message = error
                            UINotificationFeedbackGenerator().notificationOccurred(.error)
                        } else {
                            UINotificationFeedbackGenerator().notificationOccurred(.success)
                        }
                    }, onFailure: { failed = $0 })
                    .ignoresSafeArea()
                    RoundedRectangle(cornerRadius: 20)
                        .strokeBorder(Color.brandAccent, lineWidth: 4)
                        .frame(width: 250, height: 250)
                        .accessibilityHidden(true)
                    VStack {
                        Spacer()
                        Text(message ?? "Point the camera at the QR code shown by the service when you turn on two-factor authentication.")
                            .font(.callout)
                            .multilineTextAlignment(.center)
                            .foregroundStyle(message == nil ? Color.white : Color.yellow)
                            .padding()
                            .background(.black.opacity(0.6), in: RoundedRectangle(cornerRadius: 12))
                            .padding()
                    }
                }
            }
            .navigationTitle("Scan QR code")
            .navigationBarTitleDisplayMode(.inline)
            .toolbarBackground(.visible, for: .navigationBar)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } }
            }
        }
    }
}

enum CameraPermission {
    enum State { case authorized, denied, unavailable }

    /// Asks for camera access if needed.
    static func request() async -> State {
        guard AVCaptureDevice.default(for: .video) != nil else { return .unavailable }
        switch AVCaptureDevice.authorizationStatus(for: .video) {
        case .authorized: return .authorized
        case .notDetermined:
            return await AVCaptureDevice.requestAccess(for: .video) ? .authorized : .denied
        default: return .denied
        }
    }
}

/// Reads QR codes from a still image (a screenshot from Photos): Vision, with Core Image as fallback.
enum QRImageReader {
    static func codes(in data: Data) -> [String] {
        guard let image = CIImage(data: data, options: [.applyOrientationProperty: true]) else { return [] }
        let request = VNDetectBarcodesRequest()
        request.symbologies = [.qr]
        let handler = VNImageRequestHandler(ciImage: image, options: [:])
        if (try? handler.perform([request])) != nil {
            let found = (request.results ?? []).compactMap(\.payloadStringValue)
            if !found.isEmpty { return found }
        }
        let detector = CIDetector(ofType: CIDetectorTypeQRCode, context: nil,
                                  options: [CIDetectorAccuracy: CIDetectorAccuracyHigh])
        return (detector?.features(in: image) ?? []).compactMap { ($0 as? CIQRCodeFeature)?.messageString }
    }
}

private struct QRCameraView: UIViewControllerRepresentable {
    let onCode: (String) -> Void
    let onFailure: (String) -> Void

    func makeUIViewController(context: Context) -> QRCameraViewController {
        let controller = QRCameraViewController()
        controller.onCode = onCode
        controller.onFailure = onFailure
        return controller
    }

    func updateUIViewController(_ controller: QRCameraViewController, context: Context) {
        controller.onCode = onCode
        controller.onFailure = onFailure
    }
}

final class QRCameraViewController: UIViewController, AVCaptureMetadataOutputObjectsDelegate {
    var onCode: ((String) -> Void)?
    var onFailure: ((String) -> Void)?

    private let session = AVCaptureSession()
    private let sessionQueue = DispatchQueue(label: "KeePassTouch.qr-camera")
    private var previewLayer: AVCaptureVideoPreviewLayer?
    private var lastCode: String?
    private var lastCodeTime = Date.distantPast

    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = .black
        guard let device = AVCaptureDevice.default(for: .video),
              let input = try? AVCaptureDeviceInput(device: device), session.canAddInput(input) else {
            onFailure?("This device has no usable camera. Use “Choose from Photos” with a screenshot of the QR code instead.")
            return
        }
        session.addInput(input)
        let output = AVCaptureMetadataOutput()
        guard session.canAddOutput(output) else {
            onFailure?("The camera can't scan QR codes on this device.")
            return
        }
        session.addOutput(output)
        output.setMetadataObjectsDelegate(self, queue: .main)
        if output.availableMetadataObjectTypes.contains(.qr) { output.metadataObjectTypes = [.qr] }

        let layer = AVCaptureVideoPreviewLayer(session: session)
        layer.videoGravity = .resizeAspectFill
        layer.frame = view.bounds
        view.layer.addSublayer(layer)
        previewLayer = layer
    }

    override func viewDidLayoutSubviews() {
        super.viewDidLayoutSubviews()
        previewLayer?.frame = view.bounds
    }

    override func viewWillAppear(_ animated: Bool) {
        super.viewWillAppear(animated)
        let session = self.session
        sessionQueue.async { if !session.isRunning, !session.inputs.isEmpty { session.startRunning() } }
    }

    override func viewWillDisappear(_ animated: Bool) {
        super.viewWillDisappear(animated)
        let session = self.session
        sessionQueue.async { if session.isRunning { session.stopRunning() } }
    }

    nonisolated func metadataOutput(_ output: AVCaptureMetadataOutput, didOutput metadataObjects: [AVMetadataObject],
                                    from connection: AVCaptureConnection) {
        let codes = metadataObjects.compactMap { ($0 as? AVMetadataMachineReadableCodeObject)?.stringValue }
        guard let code = codes.first else { return }
        MainActor.assumeIsolated { handle(code) }
    }

    private func handle(_ code: String) {
        // The same code is reported many times per second: report it again only after a pause.
        let now = Date()
        if code == lastCode, now.timeIntervalSince(lastCodeTime) < 3 { return }
        lastCode = code
        lastCodeTime = now
        onCode?(code)
    }
}
