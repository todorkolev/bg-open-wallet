import IOSWalletCore
import PDFKit
import SwiftUI
import UniformTypeIdentifiers

struct SigningView: View {
    let model: WalletViewModel
    @Environment(\.walletLanguage) private var language
    @Environment(\.dismiss) private var dismiss
    @State private var review: WalletSigningReview?
    @State private var result: WalletSigningResult?
    @State private var exporting = false
    @State private var saved = false

    var body: some View {
        WalletPage {
            WalletProblem(model: model)
            if let result {
                WalletCard {
                    WalletStatus(key: validationKey(result.validation),
                                 icon: result.validation == .valid ? "checkmark.shield" : "exclamationmark.shield",
                                 tint: validationTint(result.validation))
                    WalletLabel("signing.effect")
                    DisclosureGroup(walletText("details.technical", language)) {
                        WalletField(key: "field.digest", value: result.digest)
                            .padding(.top, 8)
                    }
                    if saved {
                        WalletStatus(key: "file.saved", icon: "checkmark.circle", tint: .green)
                    }
                    if result.validation == .valid {
                        WalletAction(key: "signing.save", icon: "square.and.arrow.down") { exporting = true }
                    }
                    WalletAction(key: "action.done", prominent: false) { dismiss() }
                }
            } else if let review {
                WalletCard {
                    WalletSectionTitle("signing.review")
                    if language == .bg && isSamplePDF(review.pdf) {
                        LocalizedSampleDocumentPreview(
                            title: walletText("signing.sampleTitle", language),
                            bodyText: walletText("signing.sampleBody", language)
                        )
                        .accessibilityLabel(walletText("signing.pdf", language))
                    } else {
                        PDFPreview(bytes: review.pdf)
                            .frame(height: 320)
                            .accessibilityLabel(walletText("signing.pdf", language))
                    }
                    WalletField(key: "field.signingCertificate", value: walletText("signing.sampleCertificate", language))
                    WalletLabel("signing.effect")
                    DisclosureGroup(walletText("details.technical", language)) {
                        WalletField(key: "field.digest", value: review.digest)
                            .padding(.top, 8)
                    }
                    WalletAction(key: "signing.authorize", icon: "signature", disabled: model.state.isRunning(.signing)) {
                        saved = false
                        Task {
                            result = await model.perform(.signing) { gateway in
                                let proof = try await SecureEnclaveOperationFacade.authorize(
                                    challenge: review.id, reason: walletText("signing.authorize", language),
                                    unit: model.state.snapshot.units.first
                                )
                                try Task.checkCancellation()
                                return try await gateway.sign(reviewID: review.id, authorization: proof)
                            }
                        }
                    }
                    WalletAction(key: "action.cancel", prominent: false) {
                        Task { await model.cancelSigning(); dismiss() }
                    }
                }
            } else if model.state.isRunning(.signing) {
                ProgressView(walletText("action.loading", language))
                WalletAction(key: "action.cancel", prominent: false) {
                    Task { await model.cancelSigning(); dismiss() }
                }
            } else {
                WalletAction(key: "signing.prepare", icon: "doc", disabled: model.state.isRunning(.signing)) {
                    Task { await prepare() }
                }
            }
        }
        .navigationTitle(walletText("signing.title", language))
        .navigationBarTitleDisplayMode(.inline)
        .task { if review == nil { await prepare() } }
        .onDisappear { if result == nil { Task { await model.cancelSigning() } } }
        .fileExporter(isPresented: $exporting, document: result.map { SignedPDF(bytes: $0.pdf) },
                      contentType: .pdf, defaultFilename: "signed-wallet-document.pdf") { outcome in
            switch outcome {
            case .success: saved = true
            case let .failure(error): model.reportIssue(error)
            }
        }
    }

    private func prepare() async {
        saved = false
        review = await model.perform(.signing) { try await $0.reviewSigning() }
    }

    private func isSamplePDF(_ bytes: Data) -> Bool {
        bytes.range(of: Data("Sample document for signing".utf8)) != nil
    }

    private func validationKey(_ validation: TypedValidationResult) -> String {
        switch validation {
        case .valid: "signing.valid"
        case .invalid: "signing.invalid"
        case .indeterminate: "signing.indeterminate"
        case .invalidRevoked: "signing.revoked"
        }
    }

    private func validationTint(_ validation: TypedValidationResult) -> Color {
        switch validation {
        case .valid: .green
        case .indeterminate: .orange
        case .invalid, .invalidRevoked: .red
        }
    }
}

private struct SignedPDF: FileDocument {
    static let readableContentTypes: [UTType] = [.pdf]
    let bytes: Data

    init(bytes: Data) { self.bytes = bytes }

    init(configuration: ReadConfiguration) throws {
        guard let bytes = configuration.file.regularFileContents else { throw WalletIssue.storage }
        self.bytes = bytes
    }

    func fileWrapper(configuration: WriteConfiguration) throws -> FileWrapper {
        FileWrapper(regularFileWithContents: bytes)
    }
}

private struct LocalizedSampleDocumentPreview: View {
    let title: String
    let bodyText: String

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("BG Open Wallet")
                .font(.title2.bold())
            Text(title)
                .font(.headline)
            Text(bodyText)
                .font(.subheadline)
                .foregroundStyle(.secondary)
            Spacer(minLength: 48)
        }
        .padding(20)
        .frame(maxWidth: .infinity, minHeight: 220, alignment: .topLeading)
        .background(.primary.opacity(0.04), in: RoundedRectangle(cornerRadius: 14))
        .overlay(RoundedRectangle(cornerRadius: 14).strokeBorder(.primary.opacity(0.08)))
        .accessibilityElement(children: .combine)
    }
}

private struct PDFPreview: UIViewRepresentable {
    let bytes: Data

    @MainActor
    final class Coordinator {
        var lastBytes: Data?
    }

    func makeCoordinator() -> Coordinator { Coordinator() }

    func makeUIView(context: Context) -> PDFView {
        let view = PDFView()
        view.autoScales = true
        view.displayMode = .singlePage
        view.document = PDFDocument(data: bytes)
        context.coordinator.lastBytes = bytes
        return view
    }

    func updateUIView(_ view: PDFView, context: Context) {
        if context.coordinator.lastBytes != bytes {
            view.document = PDFDocument(data: bytes)
            context.coordinator.lastBytes = bytes
        }
    }
}
