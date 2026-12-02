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
    @State private var denied = false
    @State private var bleState: BleRadioState = .idle
    @State private var pendingIncomingRequest: IncomingMdocSessionRequest?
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
                        denied = false
                        Task { result = await model.perform { try await $0.verifyFixturePeer(trust: trust) } }
                    }
                }
            }
            if let pending = pendingIncomingRequest {
                WalletSectionTitle("peer.incoming.title")
                WalletField(key: "peer.incoming.reader",
                            value: walletText("peer.incoming.unverified", language))
                let requestedList = pending.parsedRequest.allElementIdentifiers.joined(separator: ", ")
                WalletField(key: "peer.incoming.attributes",
                            value: requestedList.isEmpty ? walletText("claim.age_over_18", language) : requestedList)
                WalletLabel("peer.incoming.hint")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                Toggle(isOn: $confirmed) { WalletLabel("claim.age_over_18") }
                WalletDecision(allow: confirmed,
                               busy: model.state.isRunning(),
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
                Toggle(isOn: $confirmed) { WalletLabel("claim.age_over_18") }
                if trust != .current {
                    WalletStatus(key: "peer.trustWarning", icon: "exclamationmark.triangle.fill", tint: .orange)
                }
                WalletDecision(allow: confirmed && trust == .current,
                               busy: model.state.isRunning(),
                               didDeny: { authorize(engagement, allow: false) },
                               didAllow: { authorize(engagement, allow: true) })
            }
            if result?.ageOver18 == true || bleShared {
                WalletStatus(key: "peer.verified", icon: "checkmark.shield", tint: .green)
            } else if denied {
                WalletStatus(key: "disclosure.denied", icon: "hand.raised", tint: .orange)
            }
        }
        .onChange(of: trust) { _, _ in
            result = nil
            denied = false
        }
        .onDisappear {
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
                    // Decrypt and parse SessionEstablishment for explicit user consent; NEVER auto-release PID!
                    guard let activeMdocEngagement,
                          let opened = try? activeMdocEngagement.openIncomingSessionEstablishment(payload) else {
                        Task { @MainActor in
                            stopBlePeripheral()
                            bleState = .unavailable
                        }
                        return
                    }
                    Task { @MainActor in
                        bleState = .connected
                        confirmed = false
                        pendingIncomingRequest?.close()
                        pendingIncomingRequest = opened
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

    private func respondToIncomingBleRequest(_ pending: IncomingMdocSessionRequest, allow: Bool) {
        pendingIncomingRequest = nil
        engagement = nil
        confirmed = false
        defer { pending.close() }
        if !allow {
            #if canImport(CoreBluetooth)
            bleController?.sendMessage(EstablishedMdocSession.encodeSessionTermination())
            #endif
            stopBlePeripheral()
            denied = true
            return
        }
        do {
            try model.approveIncomingBlePresentation(
                pending,
                signDeviceAuth: SecureEnclaveOperationFacade.signPidDeviceAuth,
                sendMessage: { payload in
                    #if canImport(CoreBluetooth)
                    bleController?.sendMessage(payload)
                    #endif
                }
            )
            bleShared = true
        } catch {
            stopBlePeripheral()
            model.reportIssue(error)
        }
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
