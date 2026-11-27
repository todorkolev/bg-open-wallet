import IOSWalletCore
import PDFKit
import SwiftUI

struct SigningView: View {
    let model: WalletViewModel
    @Environment(\.walletLanguage) private var language
    @Environment(\.dismiss) private var dismiss
    @State private var review: WalletSigningReview?
    @State private var result: WalletSigningResult?

    var body: some View {
        WalletPage {
            if let result {
                WalletCard {
                    WalletStatus(key: "signing.valid", icon: "checkmark.shield")
                    WalletLabel("signing.test")
                    WalletField(key: "field.digest", value: result.digest)
                    WalletField(key: "field.assurance", value: result.assurance.rawValue)
                    WalletLabel("signing.effect")
                    WalletAction(key: "action.done") { dismiss() }
                }
            } else if let review {
                WalletCard {
                    WalletSectionTitle("signing.review")
                    PDFPreview(bytes: review.pdf)
                        .frame(height: 320)
                        .accessibilityLabel(walletText("signing.pdf", language))
                    WalletField(key: "field.digest", value: review.digest)
                    WalletField(key: "field.profile", value: review.profile)
                    WalletField(key: "field.assurance", value: AssuranceClaim.none.rawValue)
                    WalletLabel("signing.effect")
                    WalletAction(key: "signing.authorize", icon: "signature", disabled: model.state.busy) {
                        Task {
                            result = await model.perform { gateway in
                                let proof = try await SecureEnclaveOperationFacade.authorize(
                                    challenge: review.id, reason: walletText("signing.authorize", language)
                                )
                                return try await gateway.sign(reviewID: review.id, authorization: proof)
                            }
                        }
                    }
                    WalletAction(key: "action.cancel", prominent: false, disabled: model.state.busy) {
                        Task {
                            await model.perform { await $0.cancelSigning() }
                            dismiss()
                        }
                    }
                }
            } else {
                WalletAction(key: "signing.prepare", icon: "doc", disabled: model.state.busy) { prepare() }
            }
            WalletProblem(model: model)
        }
        .navigationTitle(walletText("signing.title", language))
        .navigationBarTitleDisplayMode(.inline)
        .task {
            if review == nil { review = await model.perform { try await $0.reviewSigning() } }
        }
        .onDisappear {
            if review != nil && result == nil { Task { await model.perform { await $0.cancelSigning() } } }
        }
    }

    private func prepare() {
        Task { review = await model.perform { try await $0.reviewSigning() } }
    }
}

private struct PDFPreview: UIViewRepresentable {
    let bytes: Data

    func makeUIView(context: Context) -> PDFView {
        let view = PDFView()
        view.autoScales = true
        view.displayMode = .singlePage
        view.document = PDFDocument(data: bytes)
        return view
    }

    func updateUIView(_ view: PDFView, context: Context) {}
}
