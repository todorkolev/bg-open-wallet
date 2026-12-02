import LocalAuthentication
import IOSWalletCore
import SwiftUI
import CoreImage
import CoreImage.CIFilterBuiltins
import UIKit

struct PeerExchangeView: View {
    private enum BleRadioState {
        case idle
        case advertising
        case connected
        case unavailable
    }

    let model: WalletViewModel
    @Environment(\.walletLanguage) private var language
    @State private var engagement: PeerEngagement?
    @State private var trust = PeerTrust.current
    @State private var confirmed = false
    @State private var result: PeerDisclosure?
    @State private var bleShared = false
    @State private var refusal: MdocRefusalReason?
    @State private var denied = false
    @State private var bleState: BleRadioState = .idle
    @State private var pendingIncomingRequest: IncomingMdocSessionRequest?
    /// True while the OS device-owner prompt for Allow is on screen; incoming frames are dropped meanwhile.
    @State private var ownerAuthenticationInFlight = false
    @State private var scanner: CameraQrEngagementScanner?
    @State private var scanned: ScannedEngagement?
    @State private var scanIssue: String?
    #if canImport(CoreBluetooth)
    @State private var bleController: Iso18013BlePeripheralController?
    #endif

    var body: some View {
        WalletCard {
            if model.state.mode == .demo {
                LabeledContent(walletText("peer.trust", language)) {
                    Picker(walletText("peer.trust", language), selection: $trust) {
                        ForEach(PeerTrust.allCases, id: \.self) { trust in WalletLabel("peer.trust." + trust.rawValue).tag(trust) }
                    }
                    .labelsHidden()
                }
            }
            if engagement == nil {
                WalletAction(key: "peer.holder", icon: "qrcode", disabled: model.state.isRunning()) {
                    confirmed = false
                    result = nil
                    bleShared = false
                    denied = false
                    refusal = nil
                    pendingIncomingRequest?.close()
                    pendingIncomingRequest = nil
                    Task {
                        if let started = await model.perform({ try await $0.startPeer() }) {
                            engagement = started
                            startBlePeripheral(for: started)
                        }
                    }
                }
                if model.state.mode == .demo {
                    WalletAction(key: "peer.verifier", icon: "qrcode.viewfinder", prominent: false, disabled: model.state.isRunning()) {
                        result = nil
                        bleShared = false
                        refusal = nil
                        denied = false
                        Task { result = await model.perform { try await $0.verifyFixturePeer(trust: trust) } }
                    }
                }
                WalletAction(key: scanner == nil ? "peer.scan" : "peer.scan.stop", icon: "camera.viewfinder",
                             prominent: false, disabled: model.state.isRunning()) {
                    if scanner == nil { startScanning() } else { stopScanning() }
                }
                if let scanner {
                    CameraQrPreview(session: scanner.session)
                        .frame(maxWidth: .infinity, minHeight: 220, maxHeight: 260)
                        .clipShape(RoundedRectangle(cornerRadius: 8))
                        .accessibilityIdentifier("peer-camera-preview")
                    WalletLabel("peer.scan.active").font(.footnote).foregroundStyle(.secondary)
                }
                if let scanIssue {
                    WalletStatus(key: scanIssue, icon: "camera.badge.ellipsis", tint: .orange)
                }
                switch scanned {
                case .mdocDeviceEngagement:
                    WalletStatus(key: "peer.scan.mdoc", icon: "qrcode", tint: .blue)
                    WalletAction(key: "peer.scan.dismiss", icon: "xmark", prominent: false) { scanned = nil }
                case let .openID4VPRequest(_, clientID, _, _):
                    WalletStatus(key: "peer.scan.openid4vp", icon: "link", tint: .blue)
                    WalletField(key: "peer.incoming.reader", value: clientID)
                    WalletAction(key: "peer.scan.dismiss", icon: "xmark", prominent: false) { scanned = nil }
                case nil:
                    EmptyView()
                }
            }
            if let pending = pendingIncomingRequest {
                WalletSectionTitle("peer.incoming.title")
                WalletField(key: "peer.incoming.reader",
                            value: verifiedReaderName(pending.parsedRequest) ?? walletText("peer.incoming.unverified", language))
                let requestedList = pending.parsedRequest.allElementIdentifiers.joined(separator: ", ")
                WalletField(key: "peer.incoming.attributes",
                            value: requestedList.isEmpty ? walletText("claim.age_over_18", language) : requestedList)
                WalletLabel("peer.incoming.hint")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                Toggle(isOn: $confirmed) { WalletLabel("claim.age_over_18") }
                WalletDecision(allow: confirmed && !ownerAuthenticationInFlight,
                               busy: model.state.isRunning() || ownerAuthenticationInFlight,
                               didDeny: { respondToIncomingBleRequest(pending, allow: false) },
                               didAllow: { respondToIncomingBleRequest(pending, allow: true) })
            } else if let engagement {
                if let image = qr(engagement.qrURI) {
                    Image(uiImage: image)
                        .resizable().interpolation(.none).scaledToFit().frame(maxWidth: 240, maxHeight: 240)
                        .padding(10).background(.white, in: RoundedRectangle(cornerRadius: 8))
                        .frame(maxWidth: .infinity)
                        .accessibilityLabel(walletText("peer.qr", language))
                        .accessibilityIdentifier("peer-holder-qr")
                }
                switch bleState {
                case .advertising:
                    WalletStatus(key: "peer.radio.ready", icon: "antenna.radiowaves.left.and.right", tint: .blue)
                case .connected:
                    WalletStatus(key: "peer.radio.connected", icon: "checkmark.circle", tint: .green)
                case .unavailable:
                    WalletStatus(key: "peer.radio.unavailable", icon: "qrcode", tint: .secondary)
                case .idle:
                    EmptyView()
                }
                WalletField(key: "field.expires",
                            value: engagement.expires.formatted(Date.FormatStyle(date: .omitted, time: .shortened).locale(walletLocale(language))))
                if model.state.mode == .demo {
                    // Fixture peer exchange only; a live release happens solely through the BLE request above.
                    Toggle(isOn: $confirmed) { WalletLabel("claim.age_over_18") }
                    if trust != .current {
                        WalletStatus(key: "peer.trustWarning", icon: "exclamationmark.triangle.fill", tint: .orange)
                    }
                    WalletDecision(allow: confirmed && trust == .current,
                                   busy: model.state.isRunning(),
                                   didDeny: { authorize(engagement, allow: false) },
                                   didAllow: { authorize(engagement, allow: true) })
                }
            }
            if result?.ageOver18 == true {
                WalletStatus(key: "peer.verified", icon: "checkmark.shield", tint: .green)
            } else if bleShared {
                // The holder only knows the response was sent; the verifier's own result is not visible here.
                WalletStatus(key: "peer.shared", icon: "paperplane", tint: .blue)
            } else if let refusal {
                WalletStatus(key: "peer.refusal." + refusal.rawValue, icon: "xmark.octagon", tint: .red)
            } else if denied {
                WalletStatus(key: "disclosure.denied", icon: "hand.raised", tint: .orange)
            }
        }
        .onChange(of: trust) { _, _ in
            result = nil
            denied = false
        }
        .onDisappear {
            stopScanning()
            stopBlePeripheral()
        }
    }

    private func startBlePeripheral(for engagement: PeerEngagement) {
        stopBlePeripheral()
        #if canImport(CoreBluetooth)
        guard let uuidString = engagement.bleServiceUUID,
              let serviceUUID = UUID(uuidString: uuidString),
              let eDeviceKeyBytes = engagement.eDeviceKeyBytes,
              let ident = try? Iso18013BleFramer.deriveBleIdent(eDeviceKeyBytes: eDeviceKeyBytes) else {
            bleState = .unavailable
            return
        }
        let activeMdocEngagement = engagement.mdocEngagement
        do {
            let controller = try Iso18013BlePeripheralController(
                serviceUUID: serviceUUID,
                identValue: ident,
                onSessionStarted: {
                    Task { @MainActor in bleState = .connected }
                },
                onMessageReceived: { payload in
                    // Decrypt, verify ReaderAuth and parse SessionEstablishment for explicit user
                    // consent; NEVER auto-release PID. Any refusal sends status 20 and no consent.
                    Task { @MainActor in
                        handleIncomingSessionEstablishment(payload, engagement: activeMdocEngagement)
                    }
                },
                onSessionEnded: {
                    Task { @MainActor in
                        pendingIncomingRequest?.close()
                        pendingIncomingRequest = nil
                        bleState = .idle
                    }
                },
                onError: { _ in
                    Task { @MainActor in
                        pendingIncomingRequest?.close()
                        pendingIncomingRequest = nil
                        bleState = .unavailable
                    }
                }
            )
            bleController = controller
            bleState = .advertising
            controller.start()
        } catch {
            bleState = .unavailable
        }
        #else
        bleState = .unavailable
        #endif
    }

    private func handleIncomingSessionEstablishment(_ payload: Data, engagement activeMdocEngagement: WalletOwnedMdocEngagement?) {
        // One request per engagement: while a verified request awaits the holder's decision (or the
        // owner-authentication prompt is up) further frames are dropped, never processed or swapped in.
        guard pendingIncomingRequest == nil, !ownerAuthenticationInFlight else { return }
        guard let activeMdocEngagement else {
            terminateBleSession()
            bleState = .unavailable
            return
        }
        do {
            let opened = try model.openIncomingBlePresentation(
                activeMdocEngagement,
                sessionEstablishment: payload,
                sendMessage: { message in
                    #if canImport(CoreBluetooth)
                    bleController?.sendMessage(message)
                    #endif
                }
            )
            bleState = .connected
            confirmed = false
            refusal = nil
            pendingIncomingRequest?.close()
            pendingIncomingRequest = opened
        } catch {
            refusal = (error as? MdocRequestRefused)?.reason ?? .malformed
            engagement = nil
            // The refusal status was queued by the model; let it reach the reader before teardown.
            stopBlePeripheralAfterFlush()
        }
    }

    private func verifiedReaderName(_ request: ParsedMdocDeviceRequest) -> String? {
        guard request.readerAuthVerified, let identity = request.readerIdentity,
              !identity.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { return nil }
        return identity
    }

    private func respondToIncomingBleRequest(_ pending: IncomingMdocSessionRequest, allow: Bool) {
        guard !ownerAuthenticationInFlight, pendingIncomingRequest === pending else { return }
        if !allow {
            pendingIncomingRequest = nil
            engagement = nil
            confirmed = false
            pending.close()
            terminateBleSession()
            denied = true
            return
        }
        // Allow requires a fresh OS device-owner authentication (biometry or passcode). Without a
        // device passcode the model refuses with SCREEN_LOCK_REQUIRED and nothing is released.
        ownerAuthenticationInFlight = true
        Task { @MainActor in
            let deviceSecured = SecureEnclaveOperationFacade.deviceOwnerAuthenticationAvailable()
            let authenticated = deviceSecured
                ? await SecureEnclaveOperationFacade.authenticateDeviceOwner(reason: walletText("peer.auth.reason", language))
                : nil
            defer { authenticated?.context.invalidate() }
            ownerAuthenticationInFlight = false
            guard pendingIncomingRequest === pending else {
                pending.close()
                return
            }
            pendingIncomingRequest = nil
            engagement = nil
            confirmed = false
            defer { pending.close() }
            guard !deviceSecured || authenticated != nil else {
                terminateBleSession()
                denied = true
                return
            }
            do {
                try CredentialUserPresence.$current.withValue(authenticated) {
                    try model.approveIncomingBlePresentation(
                        pending,
                        deviceSecured: SecureEnclaveOperationFacade.deviceOwnerAuthenticationAvailable(),
                        signDeviceAuth: SecureEnclaveOperationFacade.signPidDeviceAuth,
                        sendMessage: { payload in
                            #if canImport(CoreBluetooth)
                            bleController?.sendMessage(payload)
                            #endif
                        }
                    )
                }
                bleShared = true
            } catch let refused as MdocRequestRefused {
                refusal = refused.reason
                stopBlePeripheralAfterFlush()
            } catch {
                stopBlePeripheralAfterFlush()
                model.reportIssue(error)
            }
        }
    }

    /// Sends ISO/IEC 18013-5 session termination and tears the radio down only after it is flushed.
    private func terminateBleSession() {
        #if canImport(CoreBluetooth)
        bleController?.sendMessage(EstablishedMdocSession.encodeSessionTermination())
        #endif
        stopBlePeripheralAfterFlush()
    }

    private func stopBlePeripheralAfterFlush() {
        pendingIncomingRequest?.close()
        pendingIncomingRequest = nil
        #if canImport(CoreBluetooth)
        bleController?.stopAfterFlush(timeout: 2)
        bleController = nil
        #endif
        bleState = .idle
    }

    private func startScanning() {
        stopScanning()
        scanned = nil
        scanIssue = nil
        let camera = CameraQrEngagementScanner(
            onEngagement: { parsed in
                scanner = nil
                scanned = parsed
            },
            onInvalidCode: {
                scanner = nil
                scanIssue = "peer.scan.invalid"
            },
            onFailure: { _ in
                scanner = nil
                scanIssue = "peer.scan.unavailable"
            }
        )
        scanner = camera
        camera.start()
    }

    private func stopScanning() {
        scanner?.stop()
        scanner = nil
    }

    private func stopBlePeripheral() {
        pendingIncomingRequest?.close()
        pendingIncomingRequest = nil
        #if canImport(CoreBluetooth)
        bleController?.stop()
        bleController = nil
        #endif
        bleState = .idle
    }

    private func authorize(_ engagement: PeerEngagement, allow: Bool) {
        stopBlePeripheral()
        Task {
            let outcome = await model.perform { try await $0.authorizePeer(qrURI: engagement.qrURI, trust: trust, consent: allow) }
            result = outcome ?? nil
            denied = !allow && model.state.issueCode == nil
            self.engagement = nil
        }
    }

    private func qr(_ uri: String) -> UIImage? {
        let filter = CIFilter.qrCodeGenerator()
        filter.message = Data(uri.utf8)
        filter.correctionLevel = "M"
        guard let output = filter.outputImage?.transformed(by: CGAffineTransform(scaleX: 8, y: 8)),
              let raster = CIContext().createCGImage(output, from: output.extent) else { return nil }
        return UIImage(cgImage: raster)
    }
}
