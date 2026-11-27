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

    var body: some View {
        WalletCard {
            WalletSectionTitle("peer.trust")
            Picker(walletText("peer.trust", language), selection: $trust) {
                ForEach(PeerTrust.allCases, id: \.self) { trust in WalletLabel("peer.trust." + trust.rawValue).tag(trust) }
            }
            WalletAction(key: "peer.holder", icon: "qrcode", disabled: model.state.isRunning()) {
                confirmed = false
                result = nil
                Task { engagement = await model.perform { try await $0.startPeer() } }
            }
            if let engagement {
                if let image = qr(engagement.qrURI) {
                    Image(uiImage: image)
                        .resizable().interpolation(.none).scaledToFit().frame(maxWidth: 240, maxHeight: 240)
                        .padding(10).background(.white, in: RoundedRectangle(cornerRadius: 8))
                        .accessibilityLabel(walletText("peer.qr", language))
                        .accessibilityIdentifier("peer-holder-qr")
                }
                WalletField(key: "field.expires", value: engagement.expires.formatted(date: .omitted, time: .shortened))
                Toggle(isOn: $confirmed) { WalletLabel("claim.age_over_18") }
                WalletDecision(allow: confirmed && trust == .current && !model.state.isRunning(),
                               didDeny: { authorize(engagement, allow: false) },
                               didAllow: { authorize(engagement, allow: true) })
                    .disabled(model.state.isRunning())
            }
            WalletAction(key: "peer.verifier", icon: "qrcode.viewfinder", prominent: false, disabled: model.state.isRunning()) {
                Task { result = await model.perform { try await $0.verifyFixturePeer(trust: trust) } }
            }
            if result?.ageOver18 == true {
                WalletStatus(key: "peer.verified", icon: "checkmark.shield")
            }
        }
    }

    private func authorize(_ engagement: PeerEngagement, allow: Bool) {
        Task {
            let outcome = await model.perform { try await $0.authorizePeer(qrURI: engagement.qrURI, trust: trust, consent: allow) }
            result = outcome ?? nil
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
