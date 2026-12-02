import AVFoundation
import IOSWalletCore
import SwiftUI
import UIKit

/// Live camera QR reader for verifier engagement codes: an `AVCaptureSession` with a single
/// `AVCaptureMetadataOutput` restricted to `.qr`. The first QR code ends the scan and is validated
/// by `EngagementURIParser` before anything is shown; no frame is stored or sent anywhere.
final class CameraQrEngagementScanner: NSObject, AVCaptureMetadataOutputObjectsDelegate, @unchecked Sendable {
    enum Failure: Error, Equatable {
        case permissionDenied
        case unavailable
    }

    let session = AVCaptureSession()
    private let queue = DispatchQueue(label: "bg.openwallet.camera-qr")
    private let onEngagement: @MainActor @Sendable (ScannedEngagement) -> Void
    private let onInvalidCode: @MainActor @Sendable () -> Void
    private let onFailure: @MainActor @Sendable (Failure) -> Void
    /// Confined to `queue`.
    private var delivered = false
    private var configured = false

    init(onEngagement: @escaping @MainActor @Sendable (ScannedEngagement) -> Void,
         onInvalidCode: @escaping @MainActor @Sendable () -> Void,
         onFailure: @escaping @MainActor @Sendable (Failure) -> Void) {
        self.onEngagement = onEngagement
        self.onInvalidCode = onInvalidCode
        self.onFailure = onFailure
        super.init()
    }

    func start() {
        switch AVCaptureDevice.authorizationStatus(for: .video) {
        case .authorized:
            run()
        case .notDetermined:
            AVCaptureDevice.requestAccess(for: .video) { [weak self] granted in
                if granted { self?.run() } else { self?.fail(.permissionDenied) }
            }
        default:
            fail(.permissionDenied)
        }
    }

    func stop() {
        queue.async { [weak self] in
            guard let self else { return }
            self.delivered = true
            if self.session.isRunning { self.session.stopRunning() }
        }
    }

    private func run() {
        queue.async { [weak self] in
            guard let self else { return }
            self.delivered = false
            if !self.configured {
                guard self.configure() else {
                    self.fail(.unavailable)
                    return
                }
                self.configured = true
            }
            if !self.session.isRunning { self.session.startRunning() }
        }
    }

    /// Must run on `queue`.
    private func configure() -> Bool {
        guard let device = AVCaptureDevice.default(.builtInWideAngleCamera, for: .video, position: .back)
                ?? AVCaptureDevice.default(for: .video),
              let input = try? AVCaptureDeviceInput(device: device) else { return false }
        session.beginConfiguration()
        defer { session.commitConfiguration() }
        guard session.canAddInput(input) else { return false }
        session.addInput(input)
        let output = AVCaptureMetadataOutput()
        guard session.canAddOutput(output) else { return false }
        session.addOutput(output)
        guard output.availableMetadataObjectTypes.contains(.qr) else { return false }
        output.setMetadataObjectsDelegate(self, queue: queue)
        output.metadataObjectTypes = [.qr]
        return true
    }

    func metadataOutput(_ output: AVCaptureMetadataOutput, didOutput metadataObjects: [AVMetadataObject],
                        from connection: AVCaptureConnection) {
        guard !delivered else { return }
        for case let code as AVMetadataMachineReadableCodeObject in metadataObjects where code.type == .qr {
            guard let value = code.stringValue else { continue }
            delivered = true
            session.stopRunning()
            let parsed = try? EngagementURIParser.parse(value)
            let onEngagement = onEngagement
            let onInvalidCode = onInvalidCode
            Task { @MainActor in
                if let parsed { onEngagement(parsed) } else { onInvalidCode() }
            }
            return
        }
    }

    private func fail(_ failure: Failure) {
        let onFailure = onFailure
        Task { @MainActor in onFailure(failure) }
    }
}

/// Camera preview bound to a scanner's capture session.
struct CameraQrPreview: UIViewRepresentable {
    let session: AVCaptureSession

    func makeUIView(context: Context) -> PreviewView {
        let view = PreviewView()
        view.previewLayer.session = session
        view.previewLayer.videoGravity = .resizeAspectFill
        return view
    }

    func updateUIView(_ uiView: PreviewView, context: Context) {}

    final class PreviewView: UIView {
        override class var layerClass: AnyClass { AVCaptureVideoPreviewLayer.self }
        // swiftlint:disable:next force_cast
        var previewLayer: AVCaptureVideoPreviewLayer { layer as! AVCaptureVideoPreviewLayer }
    }
}
