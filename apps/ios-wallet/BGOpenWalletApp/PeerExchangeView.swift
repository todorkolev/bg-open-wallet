import IOSWalletCore
import SwiftUI
import CoreImage
import CoreImage.CIFilterBuiltins
import UIKit

struct PeerExchangeView: View {
    let model: WalletViewModel
    @Environment(\.walletLanguage) private var language
    @State private var engagement: PeerEngagement?
    @State private var trust = PeerTrust.current
    @State private var confirmed = false
    @State private var result: PeerDisclosure?
    @State private var denied = false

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
                    denied = false
                    Task { engagement = await model.perform { try await $0.startPeer() } }
                }
                if model.state.mode == .demo {
                    WalletAction(key: "peer.verifier", icon: "qrcode.viewfinder", prominent: false, disabled: model.state.isRunning()) {
                        result = nil
                        denied = false
                        Task { result = await model.perform { try await $0.verifyFixturePeer(trust: trust) } }
                    }
                }
            }
            if let engagement {
                if let image = qr(engagement.qrURI) {
                    Image(uiImage: image)
                        .resizable().interpolation(.none).scaledToFit().frame(maxWidth: 240, maxHeight: 240)
                        .padding(10).background(.white, in: RoundedRectangle(cornerRadius: 8))
                        .frame(maxWidth: .infinity)
                        .accessibilityLabel(walletText("peer.qr", language))
                        .accessibilityIdentifier("peer-holder-qr")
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
            if result?.ageOver18 == true {
                WalletStatus(key: "peer.verified", icon: "checkmark.shield", tint: .green)
            } else if denied {
                WalletStatus(key: "disclosure.denied", icon: "hand.raised", tint: .orange)
            }
        }
        .onChange(of: trust) { _, _ in
            result = nil
            denied = false
        }
    }

    private func authorize(_ engagement: PeerEngagement, allow: Bool) {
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
